# ============================================================
# modules/jwt_scanner.py — JWT / session token audit
# Maps to: OWASP WSTG-SESS-04 / WSTG-ATHN, OWASP API2:2023 (Broken Auth)
# ============================================================
#
# Passively harvests JSON Web Tokens the target already hands out (Set-Cookie
# headers and response bodies on the crawled surface), decodes them, and checks
# for the configuration mistakes that make a token forgeable or long-lived:
#
#   alg:none accepted .......... high   (CWE-347  signature not verified)
#   default / weak signing key . high   (CWE-321  weak crypto key)
#   no exp claim ............... medium (CWE-613  insufficient expiration)
#   very long lifetime ......... low    (CWE-613)
#   sensitive data in claims ... low    (CWE-200  info exposure)
#   kid path / URL injection ... medium (CWE-22 / CWE-918) header hygiene
#   jku / x5u remote key URL ... medium (CWE-345) key-source spoof risk
#
# Everything is offline and evidence-first:
#   - decoding a token is just base64url + JSON; we never verify against a
#     server, we read what the token itself declares.
#   - the "weak key" check only tries a short list of well-known DEFAULT secrets
#     (the ones people copy out of framework quick-starts and forget) against the
#     token's own HS256/384/512 signature. It is a "did you ship the default
#     signing key" audit, not a cracker — no wordlist cracking, no network.
#
# stdlib only (base64, json, hmac, hashlib, asyncio) + curl for the fetch.
# ============================================================

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import logging
import re

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

_CVSS: dict[str, float] = {
    "critical": 9.1,
    "high": 7.5,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")

_DEFAULT_SECRETS = [
    "secret",
    "your-256-bit-secret",
    "your_jwt_secret",
    "changeme",
    "jwt_secret",
    "jwt-secret",
    "supersecret",
    "s3cr3t",
    "password",
    "admin",
    "test",
    "secretkey",
    "mysecret",
    "HS256",
    "123456",
    "qwerty",
    "default",
    "key",
    "private",
    "shared-secret",
]

_SENSITIVE_CLAIM_HINTS = (
    "password", "passwd", "secret", "ssn", "credit", "api_key", "apikey",
    "private_key", "refresh_token", "access_token",
)

_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_LONG_LIFETIME = 365 * 24 * 3600
_CONCURRENCY = 8


class JWTScanner:
    """Harvests and audits JWTs exposed by the target."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        seen_tokens: set[str] = set()
        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _one(url: str) -> list[tuple[str, str]]:
            fetch_url = url if url.startswith("http") else f"http://{url}"
            async with sem:
                tokens = await self._harvest_tokens(fetch_url)
            return [(t, fetch_url) for t in tokens]

        batches = await asyncio.gather(*[_one(u) for u in targets], return_exceptions=True)
        for batch in batches:
            if isinstance(batch, Exception):
                log.debug("jwt harvest error: %s", batch)
                continue
            for token, fetch_url in batch:
                if token in seen_tokens:
                    continue
                seen_tokens.add(token)
                vulns.extend(self._audit_token(token, fetch_url))
        log.info("JWT scanner reported %s findings", len(vulns))
        return vulns

    async def _harvest_tokens(self, url: str) -> list[str]:
        """Fetch url with headers+body and pull any JWT-shaped strings out."""
        t = min(self.config.timeout, 15)
        result = await run_tool(
            ["curl", "-s", "-i", "-L", "-A", "Mozilla/5.0",
             "--max-time", str(t), url],
            timeout=t + 5,
            quiet=True,
        )
        out = result.get("stdout") or ""
        if not out:
            return []
        tokens = _JWT_RE.findall(out)
        uniq: list[str] = []
        for tok in tokens:
            if tok not in uniq and self._decode_segment(tok.split(".")[1]) is not None:
                uniq.append(tok)
        return uniq

    def _audit_token(self, token: str, url: str) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        parts = token.split(".")
        if len(parts) != 3:
            return vulns
        header = self._decode_segment(parts[0]) or {}
        payload = self._decode_segment(parts[1]) or {}
        alg = str(header.get("alg", "")).strip()
        short = token[:16] + "…"

        if alg.lower() == "none":
            vulns.append(Vulnerability(
                vuln_type="jwt_alg_none",
                severity="high",
                url=url,
                parameter="Authorization/JWT",
                description=(
                    "A JWT is issued with the \"none\" algorithm (unsigned). If the application "
                    "accepts unsigned tokens, an attacker can mint a token with any claims "
                    "(e.g. a different user id or an admin role) and have it trusted."
                ),
                remediation=(
                    "Reject the \"none\" algorithm server-side and pin verification to the single "
                    "expected algorithm; never let the token header choose it."
                ),
                evidence=f"Token header alg=none ({short}) served from {url}",
                tool="jwt_scanner",
                cwe_id="CWE-347",
                cvss_score=_CVSS["high"],
            ))

        if alg.upper() in _HMAC_ALGS:
            secret = self._find_default_secret(parts, alg.upper())
            if secret is not None:
                vulns.append(Vulnerability(
                    vuln_type="jwt_weak_secret",
                    severity="high",
                    url=url,
                    parameter="Authorization/JWT",
                    description=(
                        "A JWT is signed with a well-known default secret "
                        f"(\"{secret}\"). The signing key is public knowledge, so an attacker "
                        "can forge valid tokens for any user."
                    ),
                    remediation=(
                        "Rotate the signing key to a long, random, secret value kept out of "
                        "source control and framework examples; invalidate existing tokens."
                    ),
                    evidence=f"{alg.upper()} signature verifies against default secret \"{secret}\" ({short})",
                    tool="jwt_scanner",
                    cwe_id="CWE-321",
                    cvss_score=_CVSS["high"],
                ))

        exp = payload.get("exp")
        iat = payload.get("iat")
        if iat is None:
            iat = payload.get("nbf")
        if exp is None:
            vulns.append(Vulnerability(
                vuln_type="jwt_no_expiry",
                severity="medium",
                url=url,
                parameter="exp",
                description=(
                    "A JWT is issued without an \"exp\" (expiration) claim. A stolen or leaked "
                    "token stays valid indefinitely, with no server-side way to time it out."
                ),
                remediation="Set a short \"exp\" on every token and enforce it on verification.",
                evidence=f"Decoded payload has no exp claim ({short})",
                tool="jwt_scanner",
                cwe_id="CWE-613",
                cvss_score=_CVSS["medium"],
            ))
        elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and (exp - iat) > _LONG_LIFETIME:
            days = int((exp - iat) / 86400)
            vulns.append(Vulnerability(
                vuln_type="jwt_long_lifetime",
                severity="low",
                url=url,
                parameter="exp",
                description=(
                    f"A JWT has a very long lifetime (~{days} days). A long-lived token widens "
                    "the window in which a leaked token can be abused."
                ),
                remediation="Shorten token lifetime and use refresh tokens for longer sessions.",
                evidence=f"exp - iat ≈ {days} days ({short})",
                tool="jwt_scanner",
                cwe_id="CWE-613",
                cvss_score=_CVSS["low"],
            ))

        hit = self._sensitive_claim(payload)
        if hit:
            vulns.append(Vulnerability(
                vuln_type="jwt_sensitive_claim",
                severity="low",
                url=url,
                parameter=hit,
                description=(
                    f"A JWT payload carries a potentially sensitive claim (\"{hit}\"). JWT payloads "
                    "are only base64-encoded, not encrypted — anyone holding the token can read it."
                ),
                remediation="Keep secrets out of JWT claims; store them server-side keyed by a session id.",
                evidence=f"Claim \"{hit}\" present in decoded payload ({short})",
                tool="jwt_scanner",
                cwe_id="CWE-200",
                cvss_score=_CVSS["low"],
            ))

        # Header hygiene: kid with path/URL characters, jku/x5u remote key URLs.
        kid = header.get("kid")
        if isinstance(kid, str) and kid and (
            ".." in kid or "/" in kid or "\\" in kid or kid.startswith("http")
        ):
            vulns.append(Vulnerability(
                vuln_type="jwt_kid_injection",
                severity="medium",
                url=url,
                parameter="kid",
                description=(
                    "A JWT header \"kid\" (key id) contains path or URL characters. If the verifier "
                    "loads signing keys from a filesystem path or URL derived from kid, this enables "
                    "path traversal or SSRF against the key store."
                ),
                remediation=(
                    "Treat kid as an opaque allow-listed identifier; never resolve it as a path or URL."
                ),
                evidence=f"kid={kid!r} ({short})",
                tool="jwt_scanner",
                cwe_id="CWE-22",
                cvss_score=_CVSS["medium"],
            ))

        for claim in ("jku", "x5u"):
            val = header.get(claim)
            if isinstance(val, str) and val.startswith(("http://", "https://")):
                vulns.append(Vulnerability(
                    vuln_type=f"jwt_{claim}_remote",
                    severity="medium",
                    url=url,
                    parameter=claim,
                    description=(
                        f"A JWT header carries a remote \"{claim}\" URL ({val}). If the verifier "
                        "fetches signing keys from that URL without an allow-list, an attacker who "
                        "can influence the header can supply their own key material."
                    ),
                    remediation=(
                        f"Ignore client-supplied {claim}; pin JWKS / certificate URLs server-side."
                    ),
                    evidence=f"{claim}={val} ({short})",
                    tool="jwt_scanner",
                    cwe_id="CWE-345",
                    cvss_score=_CVSS["medium"],
                ))

        return vulns

    def _find_default_secret(self, parts: list[str], alg: str) -> str | None:
        digestmod = _HMAC_ALGS.get(alg)
        if digestmod is None:
            return None
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii", "ignore")
        try:
            actual_sig = _b64url_decode(parts[2])
        except (binascii.Error, ValueError):
            return None
        for secret in _DEFAULT_SECRETS:
            expected = hmac.new(secret.encode(), signing_input, digestmod).digest()
            if hmac.compare_digest(expected, actual_sig):
                return secret
        return None

    @staticmethod
    def _sensitive_claim(payload: dict) -> str | None:
        for key in payload:
            lowered = str(key).lower()
            if any(hint in lowered for hint in _SENSITIVE_CLAIM_HINTS):
                return str(key)
        return None

    @staticmethod
    def _decode_segment(segment: str):
        try:
            raw = _b64url_decode(segment)
            data = json.loads(raw)
        except (binascii.Error, ValueError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) else None


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)
