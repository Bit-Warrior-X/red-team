# ============================================================
# modules/tech_fingerprint_scanner.py — stack fingerprint & version disclosure
# Maps to: OWASP WSTG-INFO-02/08, CWE-200
# ============================================================
#
# Flags version banners (CWE-200) and names the CMS/framework stack so follow-up
# modules (cve_probe, js_secrets) and the analyst can target the right issues.
# Concurrent per-host; read-only GET.
# ============================================================

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import urlparse

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

_CVSS = {"low": 3.1, "info": 0.0}

_VERSION_HEADERS = [
    "server", "x-powered-by", "x-generator", "x-aspnet-version",
    "x-aspnetmvc-version", "x-drupal-dynamic-cache", "x-shopify-stage",
]
_VERSION_RE = re.compile(r"[A-Za-z][A-Za-z0-9 .+_-]*?[/ ]v?\d+\.\d+(?:\.\d+)?")
_META_GEN_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE)

_STACK_SIGS: dict[str, tuple[str, ...]] = {
    "WordPress": ("/wp-content/", "/wp-includes/", "wp-json", "wp-emoji", "wordpress"),
    "Drupal":    ("drupal.settings", "x-generator: drupal", "/sites/default/files", "drupal.js"),
    "Joomla":    ("/media/jui/", "joomla!", "/media/system/js/", "option=com_"),
    "Laravel":   ("laravel_session", "xsrf-token", "laravel_"),
    "Symfony":   ("x-debug-token", "sf-toolbar", "symfony profiler"),
    "Next.js":   ("/_next/", "__next_data__", "x-powered-by: next.js", "__next"),
    "Nuxt":      ("__nuxt", "/_nuxt/", "nuxt.js"),
    "React":     ("data-reactroot", "react-dom", "__REACT_DEVTOOLS"),
    "Vue.js":    ("data-v-", "__vue__", "vue.runtime"),
    "Angular":   ("ng-version=", "ng-app=", "@angular/"),
    "Express":   ("x-powered-by: express", "express"),
    "PHP":       ("x-powered-by: php", "phpsessid"),
    "ASP.NET":   ("x-aspnet-version", "asp.net_sessionid", "__viewstate"),
    "Shopify":   ("cdn.shopify.com", "shopify.theme", "x-shopify"),
}

_CONCURRENCY = 6


class TechFingerprintScanner:
    """Fingerprints the stack and flags version-banner disclosure."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        seen: set[str] = set()
        bases: list[str] = []
        for target in targets:
            base = target if target.startswith("http") else f"http://{target}"
            base = base.rstrip("/")
            host = urlparse(base).netloc
            if host in seen:
                continue
            seen.add(host)
            bases.append(base)

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _one(base: str) -> list[Vulnerability]:
            async with sem:
                return await self._fingerprint(base)

        batches = await asyncio.gather(*[_one(b) for b in bases], return_exceptions=True)
        vulns: list[Vulnerability] = []
        for batch in batches:
            if isinstance(batch, Exception):
                log.debug("tech_fingerprint error: %s", batch)
                continue
            vulns.extend(batch)
        log.info("Tech fingerprint scanner reported %s findings", len(vulns))
        return vulns

    async def _fingerprint(self, base: str) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        head, body = await self._fetch(base)
        if head is None:
            return vulns
        blob = (head + "\n" + body).lower()

        seen_banners: set[str] = set()
        for line in head.splitlines():
            name, _, value = line.partition(":")
            if name.strip().lower() in _VERSION_HEADERS and value.strip():
                m = _VERSION_RE.search(value.strip())
                if m:
                    banner = m.group(0).strip()
                    if banner.lower() in seen_banners:
                        continue
                    seen_banners.add(banner.lower())
                    vulns.append(self._version_finding(base, name.strip(), banner))

        mg = _META_GEN_RE.search(body)
        if mg and re.search(r"\d+\.\d+", mg.group(1)):
            banner = mg.group(1).strip()
            if banner.lower() not in seen_banners:
                vulns.append(self._version_finding(base, "meta generator", banner))

        detected = [label for label, sigs in _STACK_SIGS.items() if any(s in blob for s in sigs)]
        # Prefer specific CMS over bare PHP when both match.
        if "WordPress" in detected or "Drupal" in detected or "Joomla" in detected or "Laravel" in detected:
            detected = [d for d in detected if d != "PHP"]
        if "Next.js" in detected:
            detected = [d for d in detected if d != "React"]

        if detected:
            vulns.append(Vulnerability(
                vuln_type="technology_detected",
                severity="info",
                url=base,
                parameter=None,
                description=(
                    "Detected technology stack: " + ", ".join(detected) + ". Recorded so stack-specific "
                    "checks (cve_probe catalog, js_secrets, CMS exposures) and the analyst can target "
                    "known issues for this platform."
                ),
                remediation="Informational — reduce fingerprintable banners/paths where practical.",
                evidence="Signatures matched: " + ", ".join(detected),
                tool="tech_fingerprint_scanner",
                cwe_id=None,
                cvss_score=_CVSS["info"],
            ))
        return vulns

    def _version_finding(self, base: str, source: str, banner: str) -> Vulnerability:
        return Vulnerability(
            vuln_type="software_version_disclosure",
            severity="low",
            url=base,
            parameter=source,
            description=(
                f"The '{source}' response field discloses an exact software version ('{banner}'). "
                "A precise version lets an attacker map the host straight onto that product's known "
                "CVEs and tune exploits, with no extra work."
            ),
            remediation=(
                "Suppress or genericise version banners (e.g. Apache ServerTokens Prod / "
                "ServerSignature Off; unset X-Powered-By; remove the generator meta tag)."
            ),
            evidence=f"{source}: {banner}",
            tool="tech_fingerprint_scanner",
            cwe_id="CWE-200",
            cvss_score=_CVSS["low"],
        )

    async def _fetch(self, url: str) -> tuple[str | None, str]:
        t = min(self.config.timeout, 12)
        result = await run_tool(
            ["curl", "-s", "-i", "-L", "-A", "Mozilla/5.0", "--max-time", str(t), url],
            timeout=t + 5,
            quiet=True,
        )
        out = result.get("stdout") or ""
        if not out:
            return None, ""
        head, _, body = out.partition("\r\n\r\n")
        if not body and "\n\n" in out:
            head, _, body = out.partition("\n\n")
        return head, body
