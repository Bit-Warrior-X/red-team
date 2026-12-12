# ============================================================
# modules/sqli_scanner.py - sqlmap (capped, fast defaults)
# ============================================================

from __future__ import annotations

import asyncio
import logging

from core.config import ScanConfig
from core.models import Vulnerability
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

# sqlmap is the most expensive per-URL tool. Cap hard for full-profile speed.
_MAX_TARGETS = 3
_SQLMAP_TIMEOUT = 45
_CONCURRENCY = 2


class SQLiScanner:
    """Runs sqlmap in batch mode against a small URL sample."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        sample = targets[:_MAX_TARGETS]
        if not sample:
            return []
        if len(targets) > _MAX_TARGETS:
            log.info("sqlmap: capping to %s/%s deep targets for speed", _MAX_TARGETS, len(targets))

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _one(url: str) -> list[Vulnerability]:
            async with sem:
                return await self._scan_url(url)

        batches = await asyncio.gather(*[_one(u) for u in sample], return_exceptions=True)
        vulns: list[Vulnerability] = []
        for batch in batches:
            if isinstance(batch, Exception):
                log.debug("sqlmap error: %s", batch)
                continue
            vulns.extend(batch)
        return vulns

    async def _scan_url(self, target: str) -> list[Vulnerability]:
        result = await run_tool(
            [self.config.sqlmap_path, "-u", target,
             "--batch", "--smart", "--level", "1", "--risk", "1",
             "--technique=BEU",          # drop T (time-based) — slowest
             "--output-dir", str(self.config.output_dir / "sqlmap"),
             "--crawl=0",
             "--time-sec=3",
             "--threads", "2"],
            timeout=_SQLMAP_TIMEOUT,
            quiet=True,
        )

        vulns: list[Vulnerability] = []
        stdout = result.get("stdout") or ""
        if "is vulnerable" in stdout.lower() or "injectable" in stdout.lower():
            for line in stdout.split("\n"):
                if "parameter" in line.lower() and "injectable" in line.lower():
                    vulns.append(Vulnerability(
                        vuln_type="sqli",
                        severity="critical",
                        url=target,
                        parameter=self._extract_param(line),
                        description=f"SQL injection found: {line.strip()}",
                        remediation="Use parameterized queries / prepared statements",
                        tool="sqlmap",
                        raw_output=stdout[:2000],
                    ))
        return vulns

    def _extract_param(self, line: str) -> str:
        for marker in ["parameter '", 'parameter "']:
            if marker in line.lower():
                start = line.lower().index(marker) + len(marker)
                end = line.index("'", start) if "'" in line[start:] else len(line)
                return line[start:end]
        return "unknown"
