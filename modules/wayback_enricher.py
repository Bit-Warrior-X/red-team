# ============================================================
# modules/wayback_enricher.py — waybackurls + gau
# ============================================================
#
# Historical URL discovery to widen the scan surface. Kept deliberately
# small-scope: running waybackurls/gau against every discovered subdomain
# with a 120s timeout was the dominant cost of a full profile (~20 minutes
# on a typical engagement host).
# ============================================================

from __future__ import annotations

import asyncio
import logging
import shutil

from core.config import ScanConfig
from core.tool_runner import run_tool

log = logging.getLogger("redscanner")

# Hard cap on how many hostnames we ask CDX/gau about. Apex + a couple of
# high-value hosts is enough — historical noise from random subs rarely helps
# and each hung waybackurls call costs a full timeout.
_MAX_WAYBACK_DOMAINS = 3
_TOOL_TIMEOUT = 25


class WaybackEnricher:
    """Historical URL discovery via waybackurls and gau (bounded, fast)."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.output_dir = config.output_dir / "recon"

    async def run(self, domains: set[str]) -> list[str]:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        cap = max(1, self.config.max_wayback_urls)
        hosts = self._pick_hosts(domains)
        log.info("Wayback/gau: querying %s host(s) (cap %s URLs, %ss tool timeout)",
                 len(hosts), cap, _TOOL_TIMEOUT)

        urls: list[str] = []
        for domain in hosts:
            if len(urls) >= cap:
                break
            batch = await self._collect_domain(domain, cap - len(urls))
            urls.extend(batch)

        seen: set[str] = set()
        unique: list[str] = []
        for u in urls:
            if u not in seen:
                seen.add(u)
                unique.append(u)

        out_file = self.output_dir / "wayback_gau_urls.txt"
        out_file.write_text("\n".join(unique), encoding="utf-8")
        log.info("Wayback/gau collected %s URLs (cap %s)", len(unique), cap)
        return unique[:cap]

    def _pick_hosts(self, domains: set[str]) -> list[str]:
        """Prefer the engagement apex / base_url host, then www, then others."""
        apex = (self.config.target or "").lower().strip(".")
        preferred: list[str] = []
        if self.config.base_url:
            try:
                from urllib.parse import urlparse
                host = (urlparse(self.config.base_url).hostname or "").lower()
                if host:
                    preferred.append(host)
            except Exception:
                pass
        if apex:
            preferred.append(apex)
            preferred.append(f"www.{apex}")

        rest = sorted(d.lower() for d in domains if d)
        ordered: list[str] = []
        seen: set[str] = set()
        for d in preferred + rest:
            if not d or d in seen:
                continue
            seen.add(d)
            ordered.append(d)
            if len(ordered) >= _MAX_WAYBACK_DOMAINS:
                break
        return ordered

    async def _collect_domain(self, domain: str, remaining: int) -> list[str]:
        """Run waybackurls + gau for one host concurrently; take whatever returns first-ish."""
        tasks = []
        if shutil.which(self.config.waybackurls_path):
            tasks.append(self._waybackurls(domain))
        if shutil.which(self.config.gau_path):
            tasks.append(self._gau(domain))
        if not tasks:
            return []

        results = await asyncio.gather(*tasks, return_exceptions=True)
        out: list[str] = []
        for r in results:
            if isinstance(r, Exception):
                continue
            for line in r:
                if len(out) >= remaining:
                    return out
                out.append(line)
        return out

    async def _waybackurls(self, domain: str) -> list[str]:
        r = await run_tool(
            [self.config.waybackurls_path],
            timeout=_TOOL_TIMEOUT,
            stdin_input=f"{domain}\n",
            quiet=True,
        )
        return [ln.strip() for ln in (r.get("stdout") or "").splitlines()
                if ln.strip().startswith("http")]

    async def _gau(self, domain: str) -> list[str]:
        r = await run_tool(
            [self.config.gau_path, domain],
            timeout=_TOOL_TIMEOUT,
            quiet=True,
        )
        return [ln.strip() for ln in (r.get("stdout") or "").splitlines()
                if ln.strip().startswith("http")]
