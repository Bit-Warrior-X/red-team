# ============================================================
# modules/antibot_scanner.py — Anti-bot / challenge-wall fingerprint
# Maps to: OWASP WSTG-INFO-08 (Fingerprint Web App Framework), CWE-200
# ============================================================
#
# Detects when a target sits behind a proof-of-work / JavaScript anti-bot
# challenge wall. Recon context, not a target vulnerability: a challenge wall
# gates the scan surface so operators know downstream modules may be seeing
# interstitials rather than the real app.
#
# Fingerprints: Anubis, Cloudflare, Imperva, Akamai, DataDome, AWS WAF, generic.
# Never solves a challenge and never hits Anubis honeypot paths.
# ============================================================

from __future__ import annotations

import asyncio
import logging
import re

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

_CVSS: dict[str, float] = {"low": 3.1, "info": 0.0}

_ANUBIS_PATH = "/.within.website/x/cmd/anubis/"

_SIGNATURES: dict[str, tuple[str, ...]] = {
    "Anubis (TecharoHQ)": (
        "protected by anubis",
        "within.website",
        "made with ❤",
        "x-anubis-",
        "anubis-cookie",
        "reject.webp",
    ),
    "Cloudflare challenge": (
        "cf-mitigated",
        "just a moment...",
        "/cdn-cgi/challenge-platform/",
        "__cf_chl",
        "cf_chl_opt",
    ),
    "Imperva / Incapsula": (
        "incapsula incident id",
        "_incap_ses",
        "visid_incap",
        "imperva",
        "/_incapsula_resource",
    ),
    "Akamai Bot Manager": (
        "akamai",
        "_abck=",
        "ak_bmsc",
        "edgesuite.net",
        "access denied (akamai)",
    ),
    "DataDome": (
        "datadome",
        "dd_cookie",
        "geo.captcha-delivery.com",
        "ct.captcha-delivery.com",
    ),
    "AWS WAF / Bot Control": (
        "aws-waf-token",
        "x-amzn-waf",
        "awswaf",
        "request blocked by aws waf",
    ),
    "Generic JS/PoW wall": (
        "checking your browser before accessing",
        "ddos protection by",
        "enable javascript and cookies to continue",
        "please wait while we verify",
        "proof of work",
    ),
}

_ANUBIS_VERSION_RE = re.compile(r"anubis version[^0-9v]*[`'\"]?(v[\w.\-]+)", re.IGNORECASE)
_CONCURRENCY = 6


class AntiBotScanner:
    """Fingerprints anti-bot / challenge-wall layers in front of a host."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        seen_hosts: set[str] = set()
        bases: list[str] = []
        for target in targets:
            base = target if target.startswith("http") else f"http://{target}"
            base = base.rstrip("/")
            if base in seen_hosts:
                continue
            seen_hosts.add(base)
            bases.append(base)

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _one(base: str) -> list[Vulnerability]:
            async with sem:
                return await self._fingerprint(base)

        batches = await asyncio.gather(*[_one(b) for b in bases], return_exceptions=True)
        vulns: list[Vulnerability] = []
        for batch in batches:
            if isinstance(batch, Exception):
                log.debug("antibot error: %s", batch)
                continue
            vulns.extend(batch)
        log.info("Anti-bot scanner reported %s findings", len(vulns))
        return vulns

    async def _fingerprint(self, base: str) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        blob = await self._fetch(base)
        product = self._match_product(blob)

        anubis_probe = ""
        if product is None:
            anubis_probe = await self._fetch(f"{base}{_ANUBIS_PATH}")
            if any(sig in anubis_probe for sig in _SIGNATURES["Anubis (TecharoHQ)"]):
                product = "Anubis (TecharoHQ)"

        if product is None:
            return vulns

        vulns.append(Vulnerability(
            vuln_type="antibot_challenge_wall",
            severity="info",
            url=base,
            parameter=None,
            description=(
                f"The host is behind an anti-bot / challenge wall ({product}). Requests may be "
                "answered with a proof-of-work or JavaScript interstitial instead of the real "
                "application, so downstream scanner coverage can be gated — treat 'alive' hosts "
                "and 200 responses with care and plan an authenticated/allow-listed scan path."
            ),
            remediation=(
                "No action on the target — informational. For the engagement, request an "
                "allow-list entry (source IP / header / bypass token) so automated testing sees "
                "the real application surface."
            ),
            evidence=f"{product} signature matched on {base}",
            tool="antibot_scanner",
            cwe_id=None,
            cvss_score=_CVSS["info"],
        ))

        version = self._anubis_version(blob) or self._anubis_version(anubis_probe)
        if version:
            vulns.append(Vulnerability(
                vuln_type="antibot_version_disclosure",
                severity="low",
                url=base,
                parameter=None,
                description=(
                    f"The anti-bot layer discloses its exact version ({version}) on its challenge/deny "
                    "page. A precise version lets an attacker look the proxy up against its published "
                    "security advisories and known policy-bypass classes."
                ),
                remediation="Suppress the version string on the challenge/deny page if the product allows it.",
                evidence=f"Version string '{version}' present in challenge-wall response",
                tool="antibot_scanner",
                cwe_id="CWE-200",
                cvss_score=_CVSS["low"],
            ))
        return vulns

    def _match_product(self, blob: str) -> str | None:
        for product, sigs in _SIGNATURES.items():
            if any(sig in blob for sig in sigs):
                return product
        return None

    @staticmethod
    def _anubis_version(blob: str) -> str | None:
        m = _ANUBIS_VERSION_RE.search(blob)
        return m.group(1) if m else None

    async def _fetch(self, url: str) -> str:
        t = min(self.config.timeout, 12)
        result = await run_tool(
            ["curl", "-s", "-i", "-L", "-A", "Mozilla/5.0",
             "--max-time", str(t), url],
            timeout=t + 5,
            quiet=True,
        )
        return (result.get("stdout") or "").lower()
