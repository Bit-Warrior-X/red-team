# ============================================================
# modules/subdomain_takeover_scanner.py — dangling DNS / subdomain takeover
# Maps to: OWASP WSTG-CONF-10 (Test for Subdomain Takeover)
# ============================================================
#
# A subdomain takeover happens when a DNS record (usually a CNAME) still points
# at a third-party service — GitHub Pages, S3, Heroku, Azure, etc. — that no
# longer has the resource provisioned. An attacker who can (re)claim that
# resource then serves content from your subdomain.
#
# Detection here is fingerprint-based and evidence-first: we only raise a
# takeover finding when a known "unclaimed resource" body signature is present.
# CNAME context (via dig/host when available) is added as supporting evidence
# but never used alone to claim a takeover.
#
# Uses curl for the HTTP fetch and, when present, dig/host for the CNAME —
# both optional, so no hard dependency beyond curl.
# ============================================================

from __future__ import annotations

import logging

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

# service → (cname substrings, response-body signature of an *unclaimed* resource)
# Signatures are the pages a provider serves when the CNAME target does not map
# to a live resource. Sourced from the well-known can-i-take-over-xyz matrix.
_FINGERPRINTS: list[tuple[str, tuple[str, ...], str]] = [
    ("GitHub Pages", ("github.io",), "there isn't a github pages site here"),
    ("Amazon S3", ("amazonaws.com", "s3."), "nosuchbucket"),
    ("Heroku", ("herokuapp.com", "herokudns.com"), "no such app"),
    ("Fastly", ("fastly.net", "fastly"), "fastly error: unknown domain"),
    ("Shopify", ("myshopify.com",), "sorry, this shop is currently unavailable"),
    ("Zendesk", ("zendesk.com",), "help center closed"),
    ("Surge.sh", ("surge.sh",), "project not found"),
    ("Bitbucket", ("bitbucket.io",), "repository not found"),
    ("Ghost", ("ghost.io",), "the thing you were looking for is no longer here"),
    ("Pantheon", ("pantheonsite.io",), "the gods are wise, but do not know of the site"),
    ("Tumblr", ("domains.tumblr.com",), "there's nothing here."),
    ("Unbounce", ("unbouncepages.com",), "the requested url was not found on this server"),
    ("Cargo", ("cargocollective.com",), "404 not found"),
    ("Wordpress", ("wordpress.com",), "do you want to register"),
]


class TakeoverScanner:
    """Fingerprint-based subdomain takeover detection (WSTG-CONF-10)."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, domains: set[str] | list[str]) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        seen: set[str] = set()
        for raw in sorted(set(domains)):
            host = _hostname(raw)
            if not host or host in seen:
                continue
            seen.add(host)
            finding = await self._check_host(host)
            if finding:
                vulns.append(finding)
        log.info("Subdomain takeover scanner reported %s findings", len(vulns))
        return vulns

    async def _check_host(self, host: str) -> Vulnerability | None:
        cname = await self._cname(host)
        body = await self._fetch_body(host)
        if not body:
            return None
        body_lc = body.lower()

        for service, cname_hints, signature in _FINGERPRINTS:
            if signature not in body_lc:
                continue

            # Signature matched. If we have a CNAME, prefer one that also points
            # at this provider (high confidence). A signature match with no
            # CNAME evidence is still worth reporting, but as medium.
            cname_match = bool(cname) and any(h in cname.lower() for h in cname_hints)
            if cname_match:
                severity = "high"
                evidence = (
                    f"{host} → CNAME {cname} ({service}); response body contains "
                    f"unclaimed-resource marker \"{signature}\""
                )
            else:
                severity = "medium"
                cname_note = f"CNAME {cname}; " if cname else "no CNAME resolved; "
                evidence = (
                    f"{host}: {cname_note}response body contains {service} "
                    f"unclaimed-resource marker \"{signature}\""
                )

            return Vulnerability(
                vuln_type="subdomain_takeover",
                severity=severity,
                url=f"https://{host}",
                parameter=service,
                description=(
                    f"Possible subdomain takeover on {host} via {service}. The host serves "
                    f"the provider's \"resource does not exist\" page while DNS still delegates "
                    f"the name to that provider, so an attacker who registers the missing "
                    f"resource can serve arbitrary content from this subdomain (phishing, "
                    f"cookie theft, OAuth redirect abuse)."
                ),
                remediation=(
                    "Remove or repoint the dangling DNS record, or (re)claim the resource at "
                    f"{service}. Audit all CNAMEs to decommissioned third-party services."
                ),
                evidence=evidence,
                tool="subdomain_takeover_scanner",
                cwe_id="CWE-350",
                cvss_score=_CVSS[severity],
            )
        return None

    async def _cname(self, host: str) -> str:
        """Best-effort CNAME lookup via dig, then host; empty string if neither
        tool is present or nothing resolves."""
        dig = await run_tool(["dig", "+short", "CNAME", host], timeout=15, quiet=True)
        out = (dig["stdout"] or "").strip()
        if out:
            return out.splitlines()[0].strip().rstrip(".")

        h = await run_tool(["host", "-t", "CNAME", host], timeout=15, quiet=True)
        for line in (h["stdout"] or "").splitlines():
            # "<host> is an alias for <target>."
            if "alias for" in line:
                return line.rsplit("alias for", 1)[1].strip().rstrip(".")
        return ""

    async def _fetch_body(self, host: str) -> str:
        """Fetch the host over HTTPS then HTTP; return the first non-empty body."""
        for scheme in ("https", "http"):
            result = await run_tool(
                ["curl", "-s", "-L", "-A", "Mozilla/5.0",
                 "--max-time", str(self.config.timeout), f"{scheme}://{host}"],
                timeout=self.config.timeout + 5,
                quiet=True,
            )
            body = result["stdout"] or ""
            if body.strip():
                return body
        return ""


def _hostname(raw: str) -> str:
    """Strip scheme / path / port down to a bare hostname."""
    h = raw.strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    h = h.split(":", 1)[0]
    return h.lower()
