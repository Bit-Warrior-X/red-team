# ============================================================
# modules/open_redirect_scanner.py — Open redirect audit
# Maps to: OWASP WSTG-CLIENT-04 (Client-Side URL Redirect), CWE-601
# ============================================================
#
# Tests URLs that carry a redirect-style parameter (?next=, ?url=, ?return=, …)
# to see whether the application will bounce a user to an arbitrary external host.
# Open redirects are the classic building block for convincing phishing links and
# for slipping past OAuth / SSO allow-lists.
#
# Evidence-first:
#   - Finding only when the server issues a 30x whose Location header points at
#     our off-site canary host — body reflection alone is NOT enough.
#   - A benign canary host is used (example.com); nothing is followed.
#
# Speed: candidate set is capped and probes run concurrently.
# ============================================================

from __future__ import annotations

import asyncio
import logging
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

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

_REDIRECT_PARAMS = [
    "next", "url", "redirect", "redirect_uri", "redirect_url", "return",
    "returnurl", "return_url", "returnto", "dest", "destination", "continue",
    "goto", "target", "to", "r", "u", "callback", "forward", "out",
]

_CANARY_HOST = "example.com"
# Several encodings: absolute HTTPS, scheme-relative, and userinfo form.
_CANARY_PAYLOADS = [
    f"https://{_CANARY_HOST}/redscanner-canary",
    f"//{_CANARY_HOST}/redscanner-canary",
    f"https://{_CANARY_HOST}%2f@trusted.invalid/",
]

_MAX_CANDIDATES = 40
_CONCURRENCY = 10


class OpenRedirectScanner:
    """Confirms parameter-based open redirects via the Location header."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        candidates: list[tuple[str, str, str]] = []  # (origin, test_url, param)
        tested: set[str] = set()

        for target in targets:
            base = target if target.startswith("http") else f"http://{target}"
            for test_url, param in self._candidate_requests(base):
                key = f"{urlparse(test_url).path}|{param}|{urlparse(test_url).query[:80]}"
                if key in tested:
                    continue
                tested.add(key)
                candidates.append((target, test_url, param))
                if len(candidates) >= _MAX_CANDIDATES:
                    break
            if len(candidates) >= _MAX_CANDIDATES:
                break

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _probe(item: tuple[str, str, str]) -> Vulnerability | None:
            target, test_url, param = item
            async with sem:
                if await self._redirects_offsite(test_url):
                    return self._finding(target, test_url, param)
            return None

        results = await asyncio.gather(*[_probe(c) for c in candidates], return_exceptions=True)
        vulns: list[Vulnerability] = []
        seen_findings: set[str] = set()
        for r in results:
            if isinstance(r, Exception) or r is None:
                continue
            fk = f"{r.url}|{r.parameter}"
            if fk in seen_findings:
                continue
            seen_findings.add(fk)
            vulns.append(r)

        log.info("Open redirect scanner reported %s findings (%s probes)", len(vulns), len(candidates))
        return vulns

    def _candidate_requests(self, url: str):
        """Yield (test_url, param) pairs — existing redirect params first, then common set."""
        parsed = urlparse(url)
        existing = parse_qsl(parsed.query, keep_blank_values=True)
        existing_keys = {k.lower() for k, _ in existing}
        primary = _CANARY_PAYLOADS[0]

        for key, _ in existing:
            if key.lower() in _REDIRECT_PARAMS:
                for payload in _CANARY_PAYLOADS:
                    new_q = [(k, payload if k == key else v) for k, v in existing]
                    yield urlunparse(parsed._replace(query=urlencode(new_q))), key

        root = parsed._replace(query="", fragment="")
        # Prefer high-signal params first when capping.
        priority = ["next", "redirect", "redirect_uri", "return", "url", "continue", "goto"]
        ordered = priority + [p for p in _REDIRECT_PARAMS if p not in priority]
        for param in ordered:
            if param in existing_keys:
                continue
            q = urlencode([(param, primary)])
            yield urlunparse(root._replace(query=q)), param

    async def _redirects_offsite(self, url: str) -> bool:
        t = min(self.config.timeout, 12)
        result = await run_tool(
            ["curl", "-s", "-i", "-A", "Mozilla/5.0",
             "--max-time", str(t), url],
            timeout=t + 5,
            quiet=True,
        )
        out = result.get("stdout") or ""
        if not out:
            return False
        head = out.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
        status_ok = False
        location = None
        for line in head.splitlines():
            s = line.strip()
            if s.upper().startswith("HTTP/"):
                parts = s.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status_ok = parts[1].startswith("30")
            elif s.lower().startswith("location:"):
                location = s.split(":", 1)[1].strip()
        if not status_ok or not location:
            return False
        return self._location_is_canary(location)

    @staticmethod
    def _location_is_canary(location: str) -> bool:
        loc = location.strip()
        if loc.startswith("//"):
            loc = "http:" + loc
        host = urlparse(loc).netloc.lower()
        host = host.split("@")[-1].split(":")[0]
        return host == _CANARY_HOST or host.endswith("." + _CANARY_HOST)

    def _finding(self, target: str, test_url: str, param: str) -> Vulnerability:
        return Vulnerability(
            vuln_type="open_redirect",
            severity="medium",
            url=test_url,
            parameter=param,
            payload=_CANARY_PAYLOADS[0],
            description=(
                f"The \"{param}\" parameter drives an open redirect: the server returns a 3xx "
                f"whose Location points at an attacker-controlled external host. This is readily "
                "abused for phishing (a link on the trusted domain that lands on a hostile site) "
                "and to bypass OAuth/SSO redirect allow-lists."
            ),
            remediation=(
                "Do not redirect to a user-supplied absolute URL. Allow only relative paths or "
                "match the target against a server-side allow-list of permitted destinations."
            ),
            evidence=f"GET {test_url} → 30x Location: {_CANARY_HOST} (off-site)",
            tool="open_redirect_scanner",
            cwe_id="CWE-601",
            cvss_score=_CVSS["medium"],
        )
