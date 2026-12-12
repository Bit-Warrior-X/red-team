# ============================================================
# modules/xss_scanner.py - Dalfox Integration (speed-capped)
# ============================================================

from __future__ import annotations

import json
import logging
import shutil
import tempfile
from urllib.parse import urlparse

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

_FILE_MODE_TIMEOUT = 90
_URL_MODE_TIMEOUT = 45
_MAX_URL_MODE = 3


class XSSScanner:
    """Runs dalfox for XSS vulnerability detection."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str], crawled_urls: list[str] | None = None) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        param_urls = self._extract_parameterized_urls(crawled_urls or [])

        if param_urls:
            log.info("XSS scanner: feeding %s parameterized URLs to dalfox file mode", len(param_urls))
            vulns.extend(await self._run_file_mode(param_urls))
            # File mode already covered the interesting surface — only spot-check
            # a couple of base targets instead of re-scanning every deep URL.
            spot = targets[:1]
        else:
            spot = targets[:_MAX_URL_MODE]

        for target in spot:
            result = await run_tool(
                [self.config.dalfox_path, "url", target,
                 "--format", "json", "--silence",
                 "--timeout", "10",
                 "--worker", str(min(self.config.threads, 20)),
                 "--skip-mining-all", "--skip-bav"],
                timeout=_URL_MODE_TIMEOUT,
                parse_json_lines=True,
                quiet=True,
            )
            for item in result.get("json_lines") or []:
                vulns.append(self._parse_finding(item, target))

        return vulns

    async def _run_file_mode(self, urls: list[str]) -> list[Vulnerability]:
        if not shutil.which(self.config.dalfox_path):
            log.warning("dalfox not on PATH — skipping file mode")
            return []

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(urls))
            url_file = f.name

        result = await run_tool(
            [self.config.dalfox_path, "file", url_file,
             "--format", "json", "--silence",
             "--timeout", "10",
             "--worker", str(min(self.config.threads, 20)),
             "--skip-mining-all", "--skip-bav"],
            timeout=_FILE_MODE_TIMEOUT,
            parse_json_lines=True,
            quiet=True,
        )
        return [self._parse_finding(item, item.get("data", ""))
                for item in (result.get("json_lines") or [])]

    def _extract_parameterized_urls(self, crawled_urls: list[str]) -> list[str]:
        cap = max(1, min(self.config.max_deep_scan_urls, 8))
        param_urls: list[str] = []
        seen: set[str] = set()
        for url in crawled_urls:
            if len(param_urls) >= cap:
                break
            try:
                parsed = urlparse(url)
                if parsed.query and url not in seen:
                    seen.add(url)
                    param_urls.append(url)
            except Exception:
                continue
        return param_urls

    def _parse_finding(self, item: dict, fallback_url: str) -> Vulnerability:
        return Vulnerability(
            vuln_type="xss",
            severity=self._map_severity(item.get("severity", "")),
            url=item.get("data", fallback_url),
            parameter=item.get("param", ""),
            payload=item.get("payload", ""),
            evidence=item.get("evidence", ""),
            description=f"XSS vulnerability found by dalfox: {item.get('type', 'reflected')}",
            remediation="Encode output, use CSP headers, validate input",
            tool="dalfox",
            raw_output=json.dumps(item),
        )

    def _map_severity(self, sev: str) -> str:
        mapping = {"high": "high", "medium": "medium", "low": "low", "verified": "high"}
        return mapping.get(sev.lower(), "medium")
