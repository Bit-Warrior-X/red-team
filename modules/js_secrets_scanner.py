# ============================================================
# modules/js_secrets_scanner.py — JS bundle source-map & config exposure
# Maps to: OWASP WSTG-CONF-/INFO, CWE-540, CWE-200
# ============================================================
#
# Complements api_leak_scanner by looking at SPA build leaks:
#   source_map_exposed, firebase_config_exposed, client_env_secret
# Concurrent bundle fetches; deduped findings per host.
# ============================================================

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import urljoin, urlparse

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

_CVSS = {"high": 7.5, "medium": 5.3, "low": 3.1}

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
_SOURCEMAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
_MAP_CONTENT_RE = re.compile(r"\"version\"\s*:\s*3|\"sources\"\s*:\s*\[")

_FIREBASE_RE = re.compile(r"apiKey\s*:\s*[\"'][^\"']+[\"']")
_FIREBASE_SUPPORT_RE = re.compile(r"(authDomain|projectId|appId|messagingSenderId)\s*:\s*[\"'][^\"']+[\"']")

_CLIENT_ENV_RE = re.compile(
    r"((?:REACT_APP_|NEXT_PUBLIC_|VUE_APP_|VITE_|NUXT_PUBLIC_)[A-Z0-9_]*"
    r"(?:SECRET|KEY|TOKEN|PASSWORD|PRIVATE|CREDENTIAL|API_KEY|APIKEY)[A-Z0-9_]*)"
    r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
)

# Placeholder / public values we should not flag as secrets.
_BORING_VALUES = {
    "undefined", "null", "true", "false", "example", "changeme",
    "your_api_key", "xxxxxxxx", "placeholder",
}

_MAX_BUNDLES = 12
_MAX_ENV_PER_HOST = 8
_CONCURRENCY = 6


class JSSecretsScanner:
    """Finds source-map exposure and framework config/secret leaks in JS bundles."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        seen_hosts: set[str] = set()
        bases: list[str] = []
        for target in targets:
            base = target if target.startswith("http") else f"http://{target}"
            host = urlparse(base).netloc
            if host in seen_hosts:
                continue
            seen_hosts.add(host)
            bases.append(base)

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _one(base: str) -> list[Vulnerability]:
            async with sem:
                return await self._scan_site(base)

        batches = await asyncio.gather(*[_one(b) for b in bases], return_exceptions=True)
        vulns: list[Vulnerability] = []
        for batch in batches:
            if isinstance(batch, Exception):
                log.debug("js_secrets error: %s", batch)
                continue
            vulns.extend(batch)
        log.info("JS secrets scanner reported %s findings", len(vulns))
        return vulns

    async def _scan_site(self, base: str) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        html = await self._fetch(base)
        if not html:
            return vulns

        seen_types: set[str] = set()
        env_count = 0

        for v in self._scan_content(base, html, inline=True):
            if v.vuln_type == "client_env_secret":
                if env_count >= _MAX_ENV_PER_HOST:
                    continue
                env_count += 1
            # One firebase finding per host is enough.
            if v.vuln_type == "firebase_config_exposed" and v.vuln_type in seen_types:
                continue
            seen_types.add(v.vuln_type)
            vulns.append(v)

        base_host = urlparse(base).netloc
        script_urls: list[str] = []
        seen_js: set[str] = set()
        for src in _SCRIPT_SRC_RE.findall(html):
            js_url = urljoin(base, src)
            if urlparse(js_url).netloc != base_host:
                continue
            if js_url in seen_js:
                continue
            seen_js.add(js_url)
            script_urls.append(js_url)
            if len(script_urls) >= _MAX_BUNDLES:
                break

        # Also try a few common Next/webpack paths if the HTML had few scripts.
        if len(script_urls) < 3:
            for path in ("/_next/static/chunks/main.js", "/static/js/main.js", "/assets/index.js"):
                u = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
                if u not in seen_js:
                    script_urls.append(u)

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _bundle(js_url: str) -> list[Vulnerability]:
            async with sem:
                body = await self._fetch(js_url)
            if not body or len(body) < 40:
                return []
            return await self._scan_bundle(js_url, body)

        results = await asyncio.gather(*[_bundle(u) for u in script_urls], return_exceptions=True)
        for batch in results:
            if isinstance(batch, Exception):
                continue
            for v in batch:
                if v.vuln_type == "client_env_secret":
                    if env_count >= _MAX_ENV_PER_HOST:
                        continue
                    env_count += 1
                if v.vuln_type == "firebase_config_exposed" and "firebase_config_exposed" in seen_types:
                    continue
                if v.vuln_type == "source_map_exposed" and v.url in {x.url for x in vulns if x.vuln_type == "source_map_exposed"}:
                    continue
                seen_types.add(v.vuln_type)
                vulns.append(v)
        return vulns

    async def _scan_bundle(self, js_url: str, body: str) -> list[Vulnerability]:
        vulns = self._scan_content(js_url, body, inline=False)
        m = _SOURCEMAP_RE.search(body)
        if m:
            map_url = urljoin(js_url, m.group(1).strip())
            if not map_url.lower().startswith("data:"):
                map_body = await self._fetch(map_url)
                if map_body and _MAP_CONTENT_RE.search(map_body):
                    vulns.append(Vulnerability(
                        vuln_type="source_map_exposed",
                        severity="medium",
                        url=map_url,
                        parameter=None,
                        description=(
                            "A JavaScript source map is published to production and is publicly "
                            "fetchable. It reconstructs the original, un-minified source — including "
                            "comments, file structure, internal API routes and sometimes secrets — "
                            "greatly easing reverse engineering of the front-end."
                        ),
                        remediation=(
                            "Do not deploy .map files to production (set devtool:false / "
                            "productionSourceMap:false / disable source maps in the build), or block "
                            "*.map at the edge."
                        ),
                        evidence=f"{js_url} → sourceMappingURL {map_url} returns a valid source map",
                        tool="js_secrets_scanner",
                        cwe_id="CWE-540",
                        cvss_score=_CVSS["medium"],
                    ))
        return vulns

    def _scan_content(self, url: str, content: str, inline: bool) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []

        if _FIREBASE_RE.search(content) and _FIREBASE_SUPPORT_RE.search(content):
            vulns.append(Vulnerability(
                vuln_type="firebase_config_exposed",
                severity="low",
                url=url,
                parameter=None,
                description=(
                    "A full Firebase configuration object is embedded in the client code. While the "
                    "Firebase apiKey is designed to be public, the exposed project identifiers let an "
                    "attacker probe the backend directly — confirm Firestore/Storage security rules "
                    "and that no privileged services share the project."
                ),
                remediation="Lock down Firebase security rules and App Check; keep privileged keys server-side.",
                evidence=f"Firebase config (apiKey + authDomain/projectId) present in {'inline script' if inline else url}",
                tool="js_secrets_scanner",
                cwe_id="CWE-200",
                cvss_score=_CVSS["low"],
            ))

        seen_names: set[str] = set()
        for name, value in _CLIENT_ENV_RE.findall(content):
            if name in seen_names:
                continue
            if value.lower() in _BORING_VALUES or value.startswith("${"):
                continue
            seen_names.add(name)
            redacted = value[:4] + "…" + value[-2:] if len(value) > 8 else "…"
            vulns.append(Vulnerability(
                vuln_type="client_env_secret",
                severity="medium",
                url=url,
                parameter=name,
                description=(
                    f"A build-time environment variable named like a secret ('{name}') is compiled "
                    "into the client bundle, where any visitor can read it. Anything prefixed "
                    "REACT_APP_/NEXT_PUBLIC_/VUE_APP_/VITE_ is shipped to the browser — secrets must "
                    "never use those prefixes."
                ),
                remediation=(
                    "Move the secret server-side (a backend route / server action) and rotate the "
                    "exposed value; never prefix a secret with a public build-time prefix."
                ),
                evidence=f"{name}={redacted} in {'inline script' if inline else url}",
                tool="js_secrets_scanner",
                cwe_id="CWE-200",
                cvss_score=_CVSS["medium"],
            ))
        return vulns

    async def _fetch(self, url: str) -> str:
        t = min(self.config.timeout, 12)
        result = await run_tool(
            ["curl", "-s", "-L", "-A", "Mozilla/5.0", "--max-time", str(t),
             "-H", "Accept: */*", url],
            timeout=t + 5,
            quiet=True,
        )
        return result.get("stdout") or ""
