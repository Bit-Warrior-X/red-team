"""
modules/report_generator.py — RedScanner v0.9.0
Generates HTML, JSON, Markdown, SARIF, and CSV reports from scan results.
v0.3: CVSS score column added to HTML vulnerability table.
v0.4: SARIF 2.1.0 export (report.sarif) for CI/CD code-scanning integration.
      report.json carries verification_status default ("unverified") so it
      lines up with the schema triage.py writes back after manual review.
v0.5: CWE IDs carried through report.json and SARIF (taxa/tags); flat
      report.csv export for spreadsheet triage and ticket import.
v0.6: authentication/session findings from the new jwt and open_redirect
      modules flow through unchanged (CWE-347/321/613/601 populate the CWE
      columns and SARIF relationships added in v0.5).
v0.7: anti-bot fingerprint (antibot), proxy trust-boundary bypass
      (trust_header) and read-only known-CVE probes (cve_probe) flow through
      unchanged (CWE-200/290/22/94 and cve_id populate the CWE/CVE columns
      and SARIF relationships).
v0.7.1: HTML redesigned as a client-ready red-team deliverable (executive
      summary, risk posture, finding cards with CWE/CVE/evidence/remediation,
      collapsible attack surface, methodology appendix).
v0.8: SSRF (ssrf, CWE-918) and expanded/externalised known-CVE probes flow
      through unchanged — cve_id + CWE-918/22 populate the CVE/CWE columns
      and SARIF relationships.
v0.9: framework-aware findings (tech_fingerprint version disclosure,
      js_secrets source-map/config exposure, Next.js CVE-2025-29927, and the
      expanded PHP/CMS CVE catalog) flow through unchanged (CWE-200/540/285).
"""

import csv
import html
import json
import logging
from datetime import datetime
from urllib.parse import urlparse, urlunparse

from core.config import ScanConfig
from core.models import ScanResult, Vulnerability
from core.surface import aggregate_parameters, asset_to_dict

log = logging.getLogger("redscanner.report")

REDSCANNER_VERSION = "0.9.0"

# SARIF severity levels (SARIF only defines error/warning/note/none) mapped
# from RedScanner severities, plus the numeric security-severity CI tools rank on.
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "warning",
    "info": "note",
}
SARIF_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "0.0",
}

SEVERITY_ORDER  = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high":     "#ea580c",
    "medium":   "#d97706",
    "low":      "#2563eb",
    "info":     "#6b7280",
}

LIST_CAP = 250


def _cap_note(total: int, shown: int) -> str:
    if total <= shown:
        return ""
    return f"\n\n*… and {total - shown} more (see report.json for full lists).*"


class ReportGenerator:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.output_dir = config.output_dir

    def _rewrite_localhost_to_target(self, url: str) -> str:
        if not url or not url.startswith(("http://", "https://")):
            return url
        try:
            p = urlparse(url)
            h = (p.hostname or "").lower()
            if h in ("localhost", "127.0.0.1") or (h and h.startswith("127.")):
                base = (self.config.base_url or f"http://{self.config.target}").rstrip("/")
                b = urlparse(base)
                path = p.path if p.path else "/"
                return urlunparse((b.scheme, b.netloc, path, p.params, p.query, p.fragment))
        except Exception:
            pass
        return url

    def _html_url_link(self, url: str) -> str:
        if not url:
            return ""
        href = self._rewrite_localhost_to_target(url)
        if href.startswith(("http://", "https://")):
            eh = html.escape(href, quote=True)
            el = html.escape(href)
            return (
                f'<a href="{eh}" target="_blank" rel="noopener noreferrer" '
                f'style="color:#38bdf8;text-decoration:underline;word-break:break-all">{el}</a>'
            )
        return html.escape(url)

    def _md_url_line(self, url: str) -> str:
        h = self._rewrite_localhost_to_target(url)
        if h.startswith(("http://", "https://")):
            return f"- [{h}]({h})"
        return f"- `{url}`"

    def generate(self, results: ScanResult):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        sorted_vulns = sorted(results.vulnerabilities, key=lambda v: SEVERITY_ORDER.get(v.severity, 5))
        self._generate_json(results, sorted_vulns)
        self._generate_markdown(results, sorted_vulns)
        self._generate_html(results, sorted_vulns)
        self._generate_sarif(results, sorted_vulns)
        self._generate_csv(results, sorted_vulns)
        log.info(f"Reports written to {self.output_dir}")

    def _surface_payload(self, results: ScanResult, vulns: list[Vulnerability]) -> dict:
        params = aggregate_parameters(vulns, results.urls_scan_surface)
        return {
            "domains":                 results.domains,
            "domain_count":            len(results.domains),
            "urls_crawled":            results.urls_crawled,
            "urls_crawled_count":      len(results.urls_crawled),
            "urls_historical":         results.urls_historical,
            "urls_historical_count":   len(results.urls_historical),
            "urls_scan_surface":       results.urls_scan_surface,
            "urls_scan_surface_count": len(results.urls_scan_surface),
            "open_ports":              results.open_ports,
            "open_port_count":         len(results.open_ports),
            "http_assets":             [asset_to_dict(a) for a in results.assets_discovered],
            "parameters_observed":     params,
        }

    # ── JSON ──────────────────────────────────────────────────

    def _generate_json(self, results: ScanResult, vulns: list[Vulnerability]):
        surface = self._surface_payload(results, vulns)
        data = {
            "redscanner_version": REDSCANNER_VERSION,
            "scan_id":            results.scan_id,
            "target":             results.target,
            "strict_domain_reports": self.config.strict_domain_reports,
            "plan_title":         self.config.plan_title,
            "plan_description":   self.config.plan_description,
            "started_at":         results.started_at.isoformat(),
            "finished_at":        results.finished_at.isoformat() if results.finished_at else None,
            "modules_run":        results.modules_run,
            "summary":            self._severity_counts(vulns),
            "assets_discovered":  len(results.assets_discovered),
            "methodology_frameworks": self.config.methodology_frameworks or None,
            "manual_phases":      self.config.manual_phases or None,
            "research_references": self.config.research_references or None,
            "surface":            surface,
            "vulnerabilities": [
                {
                    "type":        v.vuln_type,
                    "severity":    v.severity,
                    "cvss_score":  v.cvss_score,
                    "cve_id":      v.cve_id,
                    "cwe_id":      v.cwe_id,
                    "url":         v.url,
                    "parameter":   v.parameter,
                    "payload":     v.payload,
                    "evidence":    v.evidence,
                    "description": v.description,
                    "remediation": v.remediation,
                    "tool":        v.tool,
                    # v0.4: unset here on every fresh scan; triage.py apply
                    # fills this in from a completed triage_template.json.
                    "verification_status": "unverified",
                    "verification_note": "",
                }
                for v in vulns
            ],
        }
        path = self.output_dir / "report.json"
        path.write_text(json.dumps(data, indent=2))
        log.info(f"JSON report: {path}")

        surf_path = self.output_dir / "surface.json"
        surf_path.write_text(json.dumps(surface, indent=2))
        log.info(f"Surface JSON: {surf_path}")

    # ── SARIF (CI/CD) ─────────────────────────────────────────

    def _generate_sarif(self, results: ScanResult, vulns: list[Vulnerability]):
        """Emit SARIF 2.1.0 so findings surface in CI/CD (e.g. GitHub code
        scanning). Each distinct vuln_type becomes a rule; each finding a result."""
        rules: dict[str, dict] = {}
        sarif_results: list[dict] = []

        for v in vulns:
            rule_id = v.vuln_type or "finding"
            if rule_id not in rules:
                tags = ["security"]
                if v.tool:
                    tags.append(v.tool)
                # v0.5: expose CWE as an external classification (tag +
                # security taxonomy reference) so code-scanning UIs group by it.
                if v.cwe_id:
                    tags.append(v.cwe_id)
                rule = {
                    "id": rule_id,
                    "name": rule_id.replace("_", " ").title().replace(" ", ""),
                    "shortDescription": {"text": rule_id.replace("_", " ")},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(v.severity, "warning")},
                    "properties": {
                        "tags": tags,
                        "security-severity": SARIF_SECURITY_SEVERITY.get(v.severity, "0.0"),
                    },
                }
                if v.cwe_id:
                    rule["relationships"] = [{
                        "target": {
                            "id": v.cwe_id,
                            "toolComponent": {"name": "CWE"},
                        },
                        "kinds": ["superset"],
                    }]
                rules[rule_id] = rule

            uri = self._rewrite_localhost_to_target(v.url) or v.url or self.config.target
            message_parts = [v.description or v.vuln_type]
            if v.parameter:
                message_parts.append(f"Parameter: {v.parameter}")
            if v.evidence:
                message_parts.append(f"Evidence: {v.evidence[:300]}")
            if v.remediation:
                message_parts.append(f"Remediation: {v.remediation}")

            sarif_results.append({
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(v.severity, "warning"),
                "message": {"text": " | ".join(message_parts)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    },
                }],
                "properties": {
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "cve_id": v.cve_id,
                    "cwe_id": v.cwe_id,
                    "tool": v.tool,
                },
            })

        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "RedScanner",
                        "version": REDSCANNER_VERSION,
                        "informationUri": "https://owasp.org/www-project-web-security-testing-guide/",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }],
        }

        path = self.output_dir / "report.sarif"
        path.write_text(json.dumps(sarif, indent=2))
        log.info(f"SARIF report: {path}")

    # ── CSV (spreadsheet / ticket import) ─────────────────────

    def _generate_csv(self, results: ScanResult, vulns: list[Vulnerability]):
        """Flat one-row-per-finding CSV for spreadsheet triage and bulk ticket
        import. Kept intentionally simple (no nested surface data — that stays
        in report.json / surface.json)."""
        path = self.output_dir / "report.csv"
        fields = [
            "scan_id", "target", "severity", "cvss_score", "type",
            "cwe_id", "cve_id", "url", "parameter", "tool",
            "description", "evidence", "remediation",
        ]
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for v in vulns:
                writer.writerow({
                    "scan_id":     results.scan_id,
                    "target":      results.target,
                    "severity":    v.severity,
                    "cvss_score":  "" if v.cvss_score is None else f"{v.cvss_score:.1f}",
                    "type":        v.vuln_type,
                    "cwe_id":      v.cwe_id or "",
                    "cve_id":      v.cve_id or "",
                    "url":         self._rewrite_localhost_to_target(v.url),
                    "parameter":   v.parameter or "",
                    "tool":        v.tool,
                    "description": (v.description or "").replace("\n", " ").strip(),
                    "evidence":    (v.evidence or "").replace("\n", " ").strip(),
                    "remediation": (v.remediation or "").replace("\n", " ").strip(),
                })
        log.info(f"CSV report: {path}")

    # ── Markdown ──────────────────────────────────────────────

    def _generate_markdown(self, results: ScanResult, vulns: list[Vulnerability]):
        counts   = self._severity_counts(vulns)
        duration = ""
        if results.finished_at:
            duration = f"{(results.finished_at - results.started_at).total_seconds():.1f}s"

        params = aggregate_parameters(vulns, results.urls_scan_surface)
        lines  = [f"# RedScanner Report — {results.target}", ""]

        if self.config.plan_title:
            lines += [f"**Engagement:** {self.config.plan_title}", ""]
        if self.config.plan_description:
            lines += [self.config.plan_description, ""]
        if self.config.methodology_frameworks:
            lines += ["## Methodology frameworks", ""]
            for fw in self.config.methodology_frameworks:
                lines.append(f"- {fw}")
            lines.append("")

        lines += [
            f"**Scan ID:** {results.scan_id}",
            f"**Date:** {results.started_at.strftime('%Y-%m-%d %H:%M')}",
            f"**Duration:** {duration}",
            f"**Modules:** {', '.join(results.modules_run)}",
            f"**HTTP assets (httpx):** {len(results.assets_discovered)}",
            "",
        ]
        if self.config.strict_domain_reports:
            lines += [
                "**Domain scope:** Vulnerabilities section only includes findings on the target or its subdomains.",
                "",
            ]

        lines += ["## Summary", "", "| Severity | Count |", "|----------|-------|"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            lines.append(f"| {sev.capitalize()} | {counts.get(sev, 0)} |")

        lines += [
            "", "## Attack surface", "",
            f"- **Domains / hostnames:** {len(results.domains)}",
            f"- **Open ports (naabu):** {len(results.open_ports)}",
            f"- **Crawled URLs (recon):** {len(results.urls_crawled)}",
            f"- **Historical URLs (wayback/gau):** {len(results.urls_historical)}",
            f"- **Full scan URL list:** {len(results.urls_scan_surface)}",
            "",
        ]

        dom = results.domains[:LIST_CAP]
        lines += ["### Domains", ""]
        for d in dom:
            lines.append(f"- `{d}`")
        lines.append(_cap_note(len(results.domains), len(dom)))

        if results.open_ports:
            lines += ["", "### Open ports", "", "| Host | Port | Protocol |", "|------|------|----------|"]
            for row in results.open_ports[:LIST_CAP]:
                lines.append(f"| {row.get('host','')} | {row.get('port','')} | {row.get('protocol','tcp')} |")
            lines.append(_cap_note(len(results.open_ports), min(len(results.open_ports), LIST_CAP)))

        lines += ["", "### HTTP services (httpx)", "",
                  "| URL | IP | Port | Status | Title | Tech |",
                  "|-----|-----|------|--------|-------|------|"]
        for a in results.assets_discovered[:LIST_CAP]:
            tech  = ", ".join(a.tech[:5]) if a.tech else ""
            if len(tech) > 80:
                tech = tech[:77] + "..."
            port  = str(a.port) if a.port is not None else ""
            title = (a.title or "")[:60].replace("|", "\\|")
            href  = self._rewrite_localhost_to_target(a.url)
            url_cell = f"[{href}]({href})" if href.startswith(("http://", "https://")) else f"`{a.url}`"
            lines.append(f"| {url_cell} | {a.ip or ''} | {port} | {a.status_code or ''} | {title} | {tech} |")
        lines.append(_cap_note(len(results.assets_discovered), min(len(results.assets_discovered), LIST_CAP)))

        cr = results.urls_crawled[:LIST_CAP]
        if cr:
            lines += ["", "### Crawled resources (clickable in HTML report)", ""]
            for u in cr:
                lines.append(self._md_url_line(u))
            lines.append(_cap_note(len(results.urls_crawled), len(cr)))

        hi = results.urls_historical[:LIST_CAP]
        if hi:
            lines += ["", "### Historical URLs (wayback / gau)", ""]
            for u in hi:
                lines.append(self._md_url_line(u))
            lines.append(_cap_note(len(results.urls_historical), len(hi)))

        ss = results.urls_scan_surface[:LIST_CAP]
        if ss:
            lines += ["", "### URLs in scanner scope", ""]
            for u in ss:
                lines.append(self._md_url_line(u))
            lines.append(_cap_note(len(results.urls_scan_surface), len(ss)))

        if params:
            lines += ["", "### Query parameters observed", "",
                      "| Parameter | Occurrences | Example URLs | Tools |",
                      "|-----------|-------------|--------------|-------|"]
            for p in params[:LIST_CAP]:
                ex    = ", ".join(f"`{x}`" for x in p["example_urls"][:3])
                tools = ", ".join(p.get("tools") or [])
                lines.append(f"| `{p['name']}` | {p['occurrences']} | {ex} | {tools} |")
            lines.append(_cap_note(len(params), min(len(params), LIST_CAP)))

        if self.config.research_references:
            lines += ["## Tool / reference links", ""]
            for ref in self.config.research_references[:40]:
                lines.append(f"- {ref}")
            lines.append("")

        lines += ["", "## Vulnerabilities", ""]
        for i, v in enumerate(vulns, 1):
            lines.append(f"### {i}. [{v.severity.upper()}] {v.vuln_type}")
            lines.append("")
            vhref = self._rewrite_localhost_to_target(v.url)
            if vhref.startswith(("http://", "https://")):
                lines.append(f"- **URL:** [{vhref}]({vhref})")
            else:
                lines.append(f"- **URL:** {v.url}")
            if v.parameter:
                lines.append(f"- **Parameter:** {v.parameter}")
            if v.cve_id:
                lines.append(f"- **CVE:** {v.cve_id}")
            if v.cwe_id:
                lines.append(f"- **CWE:** {v.cwe_id}")
            if v.cvss_score is not None:
                lines.append(f"- **CVSS v3.1:** {v.cvss_score:.1f}")
            lines.append(f"- **Tool:** {v.tool}")
            lines.append(f"- **Description:** {v.description}")
            if v.evidence:
                lines.append(f"- **Evidence:** `{v.evidence[:200]}`")
            lines.append(f"- **Remediation:** {v.remediation}")
            lines.append("")

        path = self.output_dir / "report.md"
        path.write_text("\n".join(lines))
        log.info(f"Markdown report: {path}")

    # ── HTML ──────────────────────────────────────────────────

    def _generate_html(self, results: ScanResult, vulns: list[Vulnerability]):
        counts = self._severity_counts(vulns)
        duration = ""
        if results.finished_at:
            secs = (results.finished_at - results.started_at).total_seconds()
            if secs >= 3600:
                duration = f"{secs / 3600:.1f}h"
            elif secs >= 60:
                duration = f"{secs / 60:.1f}m"
            else:
                duration = f"{secs:.0f}s"

        critical = counts.get("critical", 0)
        high = counts.get("high", 0)
        medium = counts.get("medium", 0)
        low = counts.get("low", 0)
        info = counts.get("info", 0)
        actionable = critical + high + medium

        if critical:
            posture = "Critical exposure"
            posture_blurb = (
                f"Automated assessment identified {critical} critical and {high} high-severity "
                f"issue(s) on {html.escape(results.target)}. Immediate remediation is recommended "
                "before any production change window closes."
            )
        elif high:
            posture = "Elevated risk"
            posture_blurb = (
                f"Assessment identified {high} high-severity finding(s) that can enable "
                "privilege abuse, session compromise, or perimeter bypass. Prioritise fix "
                "verification within the next change cycle."
            )
        elif medium:
            posture = "Moderate risk"
            posture_blurb = (
                f"{medium} medium-severity finding(s) were confirmed. Alone they may not yield "
                "full compromise, but they chain with phishing, OAuth abuse, or lateral movement."
            )
        elif low or info:
            posture = "Limited findings"
            posture_blurb = (
                "No critical or high issues were confirmed by automated evidence gates. "
                "Residual low/info items remain for hardening and engagement context."
            )
        else:
            posture = "No automated findings"
            posture_blurb = (
                "This run produced no evidence-gated findings. Absence of automated hits does "
                "not equal a clean bill of health — authenticated and business-logic testing "
                "remain out of band."
            )

        # Severity filter chips + finding cards
        filter_btns = "".join(
            f'<button type="button" class="chip" data-sev="{sev}" onclick="filterSev(this)">'
            f'{sev} <span>{counts.get(sev, 0)}</span></button>'
            for sev in ("critical", "high", "medium", "low", "info")
        )

        finding_cards = []
        for idx, v in enumerate(vulns, start=1):
            fid = f"F-{idx:03d}"
            sev = (v.severity or "info").lower()
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            cvss = f"{v.cvss_score:.1f}" if v.cvss_score is not None else "—"
            cwe = html.escape(v.cwe_id) if getattr(v, "cwe_id", None) else "—"
            cve = html.escape(v.cve_id) if getattr(v, "cve_id", None) else "—"
            title = html.escape(str(v.vuln_type or "finding").replace("_", " "))
            desc = html.escape(v.description or "No description provided.")
            rem = html.escape(v.remediation or "See engagement notes for remediation guidance.")
            evidence = html.escape((v.evidence or v.raw_output or "")[:600] or "See tool output in report.json.")
            param = html.escape(str(v.parameter)) if v.parameter else "—"
            tool = html.escape(str(v.tool or "—"))
            finding_cards.append(f"""
<article class="finding" data-sev="{sev}" id="{fid}">
  <header class="finding-head">
    <span class="sev" style="--sev:{color}">{html.escape(sev.upper())}</span>
    <span class="fid">{fid}</span>
    <h3>{title}</h3>
    <div class="meta-row">
      <span>CVSS {cvss}</span>
      <span>CWE {cwe}</span>
      <span>CVE {cve}</span>
      <span>{tool}</span>
    </div>
  </header>
  <div class="finding-body">
    <p class="desc">{desc}</p>
    <dl>
      <dt>Affected asset</dt><dd>{self._html_url_link(v.url)}</dd>
      <dt>Parameter</dt><dd><code>{param}</code></dd>
      <dt>Evidence</dt><dd><pre>{evidence}</pre></dd>
      <dt>Remediation</dt><dd>{rem}</dd>
    </dl>
  </div>
</article>""")
        findings_html = "".join(finding_cards) if finding_cards else (
            '<p class="empty">No vulnerabilities matched the evidence gates for this run.</p>'
        )

        # Attack surface (collapsible)
        def rows_hostnames() -> str:
            return "".join(
                f"<tr><td>{html.escape(d)}</td></tr>" for d in results.domains[:LIST_CAP]
            ) or "<tr><td>None recorded.</td></tr>"

        def rows_ports() -> str:
            if not results.open_ports:
                return "<tr><td colspan='3'>No open ports recorded.</td></tr>"
            return "".join(
                f"<tr><td>{html.escape(str(r.get('host','')))}</td>"
                f"<td>{r.get('port','')}</td>"
                f"<td>{html.escape(str(r.get('protocol','tcp')))}</td></tr>"
                for r in results.open_ports[:LIST_CAP]
            )

        def rows_assets() -> str:
            if not results.assets_discovered:
                return "<tr><td colspan='5'>No HTTP assets.</td></tr>"
            out = []
            for a in results.assets_discovered[:LIST_CAP]:
                tech = html.escape(", ".join(a.tech[:6]) if a.tech else "—")
                out.append(
                    f"<tr><td>{self._html_url_link(a.url)}</td>"
                    f"<td>{html.escape(str(a.ip or '—'))}</td>"
                    f"<td>{a.status_code if a.status_code is not None else '—'}</td>"
                    f"<td>{html.escape((a.title or '')[:60]) or '—'}</td>"
                    f"<td>{tech}</td></tr>"
                )
            return "".join(out)

        params = aggregate_parameters(vulns, results.urls_scan_surface)
        param_rows = "".join(
            f"<tr><td><code>{html.escape(p['name'])}</code></td>"
            f"<td>{p['occurrences']}</td>"
            f"<td>{html.escape(', '.join((p.get('tools') or [])[:4]) or '—')}</td></tr>"
            for p in params[:LIST_CAP]
        ) or "<tr><td colspan='3'>No query parameters extracted.</td></tr>"

        frameworks = "".join(
            f"<li>{html.escape(fw)}</li>" for fw in (self.config.methodology_frameworks or [])
        ) or "<li>OWASP WSTG · PTES · MITRE ATT&amp;CK</li>"

        plan_title = html.escape(self.config.plan_title or "Web Application Security Assessment")
        plan_desc = html.escape(
            self.config.plan_description
            or "Automated red-team oriented reconnaissance and vulnerability discovery."
        )
        modules = html.escape(", ".join(results.modules_run) or "—")
        target_esc = html.escape(results.target)
        scan_id = html.escape(results.scan_id)
        started = results.started_at.strftime("%Y-%m-%d %H:%M UTC")

        risk_bar = ""
        total_w = max(actionable + low + info, 1)
        for sev, n in (("critical", critical), ("high", high), ("medium", medium), ("low", low), ("info", info)):
            if not n:
                continue
            pct = max(4, int(100 * n / total_w))
            risk_bar += (
                f'<div class="rb-seg" style="width:{pct}%;background:{SEVERITY_COLORS[sev]}" '
                f'title="{sev}: {n}"></div>'
            )

        html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confidential — Red Team Assessment · {target_esc}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&family=Source+Serif+4:opsz,wght@8..60,600;8..60,700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg: #141210;
  --panel: #1c1916;
  --panel2: #241f1b;
  --line: #3a322c;
  --text: #ebe4d9;
  --muted: #9a8f82;
  --accent: #c45c26;
  --accent-dim: #8a3f16;
  --ok: #3d7a5a;
  --link: #d4a574;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0; background: var(--bg); color: var(--text);
  font-family: "IBM Plex Sans", "Segoe UI", sans-serif;
  font-size: 15px; line-height: 1.55;
  background-image:
    radial-gradient(ellipse 80% 50% at 10% -10%, #2a1a12 0%, transparent 55%),
    linear-gradient(180deg, #161310 0%, #141210 100%);
  min-height: 100vh;
}}
a {{ color: var(--link); text-decoration: none; word-break: break-all; }}
a:hover {{ text-decoration: underline; }}
.wrap {{ max-width: 1080px; margin: 0 auto; padding: 0 24px 64px; }}
.banner {{
  background: linear-gradient(90deg, #6b1d12, #a33a1c 40%, #6b1d12);
  color: #fff5eb; text-align: center; font-size: 11px; letter-spacing: .18em;
  text-transform: uppercase; font-weight: 600; padding: 8px 12px;
}}
.nav {{
  position: sticky; top: 0; z-index: 20;
  backdrop-filter: blur(10px); background: rgba(20,18,16,.88);
  border-bottom: 1px solid var(--line);
  display: flex; gap: 18px; flex-wrap: wrap; padding: 10px 24px; font-size: 13px;
}}
.nav a {{ color: var(--muted); text-decoration: none; }}
.nav a:hover {{ color: var(--text); }}
.cover {{
  padding: 48px 0 28px; border-bottom: 1px solid var(--line); margin-bottom: 36px;
}}
.eyebrow {{
  font-size: 12px; letter-spacing: .14em; text-transform: uppercase;
  color: var(--accent); font-weight: 600; margin: 0 0 10px;
}}
.cover h1 {{
  font-family: "Source Serif 4", Georgia, serif;
  font-size: clamp(28px, 4vw, 40px); font-weight: 700; line-height: 1.15;
  margin: 0 0 12px; color: #f6efe4;
}}
.cover .sub {{ color: var(--muted); max-width: 62ch; margin: 0 0 28px; }}
.meta-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 14px 24px; font-size: 13px;
}}
.meta-grid dt {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .08em; margin: 0 0 2px; }}
.meta-grid dd {{ margin: 0; font-family: "IBM Plex Mono", monospace; font-size: 13px; }}
section {{ margin: 40px 0; }}
h2 {{
  font-family: "Source Serif 4", Georgia, serif;
  font-size: 22px; margin: 0 0 14px; color: #f6efe4;
  padding-bottom: 8px; border-bottom: 1px solid var(--line);
}}
h3 {{ margin: 0; font-size: 16px; font-weight: 600; }}
.exec {{
  display: grid; grid-template-columns: 1.4fr .9fr; gap: 20px;
}}
@media (max-width: 820px) {{ .exec {{ grid-template-columns: 1fr; }} }}
.panel {{
  background: var(--panel); border: 1px solid var(--line); padding: 20px 22px;
}}
.posture-label {{
  font-size: 11px; letter-spacing: .12em; text-transform: uppercase;
  color: var(--accent); font-weight: 700; margin-bottom: 6px;
}}
.posture-title {{
  font-family: "Source Serif 4", Georgia, serif; font-size: 26px; margin: 0 0 10px;
}}
.sev-cards {{
  display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-top: 16px;
}}
@media (max-width: 700px) {{ .sev-cards {{ grid-template-columns: repeat(3, 1fr); }} }}
.sev-card {{
  text-align: center; padding: 12px 6px; background: var(--panel2); border: 1px solid var(--line);
}}
.sev-card .n {{ font-size: 22px; font-weight: 700; font-family: "IBM Plex Mono", monospace; }}
.sev-card .l {{ font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }}
.riskbar {{ display: flex; height: 8px; background: var(--panel2); margin: 14px 0 6px; overflow: hidden; }}
.rb-seg {{ height: 100%; }}
.chips {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 18px; }}
.chip {{
  background: var(--panel2); border: 1px solid var(--line); color: var(--muted);
  font: inherit; font-size: 12px; padding: 6px 12px; cursor: pointer;
  text-transform: uppercase; letter-spacing: .06em;
}}
.chip span {{ color: var(--text); font-family: "IBM Plex Mono", monospace; margin-left: 6px; }}
.chip.active, .chip:hover {{ border-color: var(--accent); color: var(--text); }}
.finding {{
  background: var(--panel); border: 1px solid var(--line); margin-bottom: 14px;
  border-left: 3px solid var(--line);
}}
.finding .sev {{ --sev: #6b7280; }}
.finding[data-sev="critical"] {{ border-left-color: #dc2626; }}
.finding[data-sev="high"] {{ border-left-color: #ea580c; }}
.finding[data-sev="medium"] {{ border-left-color: #d97706; }}
.finding[data-sev="low"] {{ border-left-color: #2563eb; }}
.finding[data-sev="info"] {{ border-left-color: #6b7280; }}
.finding-head {{ padding: 14px 18px 10px; border-bottom: 1px solid var(--line); }}
.finding-head .sev {{
  display: inline-block; font-size: 10px; font-weight: 700; letter-spacing: .1em;
  padding: 3px 8px; margin-right: 8px; background: color-mix(in srgb, var(--sev) 18%, transparent);
  color: var(--sev); border: 1px solid color-mix(in srgb, var(--sev) 40%, transparent);
}}
.fid {{ font-family: "IBM Plex Mono", monospace; font-size: 12px; color: var(--muted); margin-right: 10px; }}
.finding-head h3 {{ display: inline; font-size: 15px; text-transform: capitalize; }}
.meta-row {{ display: flex; flex-wrap: wrap; gap: 14px; margin-top: 8px; font-size: 12px; color: var(--muted); font-family: "IBM Plex Mono", monospace; }}
.finding-body {{ padding: 14px 18px 18px; }}
.finding-body .desc {{ margin: 0 0 14px; }}
.finding-body dl {{ margin: 0; display: grid; grid-template-columns: 120px 1fr; gap: 8px 12px; font-size: 13px; }}
.finding-body dt {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; padding-top: 4px; }}
.finding-body dd {{ margin: 0; }}
.finding-body pre {{
  margin: 0; white-space: pre-wrap; word-break: break-word;
  background: var(--panel2); border: 1px solid var(--line); padding: 10px 12px;
  font-family: "IBM Plex Mono", monospace; font-size: 12px; color: #d8cfc3;
}}
code {{ font-family: "IBM Plex Mono", monospace; font-size: 12px; }}
details.surface {{
  background: var(--panel); border: 1px solid var(--line); margin-bottom: 10px;
}}
details.surface > summary {{
  cursor: pointer; padding: 12px 16px; font-weight: 600; list-style: none;
  display: flex; justify-content: space-between; align-items: center;
}}
details.surface > summary::-webkit-details-marker {{ display: none; }}
details.surface > summary::after {{ content: "+"; color: var(--muted); font-weight: 400; }}
details.surface[open] > summary::after {{ content: "–"; }}
.surface-body {{ padding: 0 16px 16px; overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th {{ text-align: left; padding: 8px 10px; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .06em; border-bottom: 1px solid var(--line); }}
td {{ padding: 8px 10px; border-bottom: 1px solid #2a241f; vertical-align: top; }}
.empty {{ color: var(--muted); font-style: italic; }}
.appendix p, .appendix li {{ color: var(--muted); font-size: 14px; }}
.footer {{
  margin-top: 48px; padding-top: 18px; border-top: 1px solid var(--line);
  font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
}}
@media print {{
  .banner, .nav, .chips {{ display: none !important; }}
  body {{ background: #fff; color: #111; }}
  .panel, .finding, details.surface {{ border-color: #ccc; background: #fff; break-inside: avoid; }}
  a {{ color: #000; }}
}}
</style>
</head>
<body>
<div class="banner">Confidential — Client Deliverable · Red Team Assessment</div>
<nav class="nav">
  <a href="#executive">Executive summary</a>
  <a href="#findings">Findings</a>
  <a href="#surface">Attack surface</a>
  <a href="#methodology">Methodology</a>
</nav>
<div class="wrap">
  <header class="cover">
    <p class="eyebrow">RedScanner · Offensive Security Engagement</p>
    <h1>{plan_title}</h1>
    <p class="sub">{plan_desc}</p>
    <dl class="meta-grid">
      <div><dt>Target</dt><dd>{target_esc}</dd></div>
      <div><dt>Scan ID</dt><dd>{scan_id}</dd></div>
      <div><dt>Started</dt><dd>{started}</dd></div>
      <div><dt>Duration</dt><dd>{html.escape(duration or "—")}</dd></div>
      <div><dt>Modules</dt><dd>{len(results.modules_run)}</dd></div>
      <div><dt>HTTP assets</dt><dd>{len(results.assets_discovered)}</dd></div>
      <div><dt>Findings</dt><dd>{len(vulns)}</dd></div>
      <div><dt>Tooling</dt><dd>RedScanner v{REDSCANNER_VERSION}</dd></div>
    </dl>
  </header>

  <section id="executive">
    <h2>1. Executive summary</h2>
    <div class="exec">
      <div class="panel">
        <div class="posture-label">Risk posture</div>
        <div class="posture-title">{html.escape(posture)}</div>
        <p style="margin:0;color:var(--muted)">{posture_blurb}</p>
        <div class="riskbar" title="Severity distribution">{risk_bar}</div>
        <div class="sev-cards">
          <div class="sev-card"><div class="n" style="color:#dc2626">{critical}</div><div class="l">Critical</div></div>
          <div class="sev-card"><div class="n" style="color:#ea580c">{high}</div><div class="l">High</div></div>
          <div class="sev-card"><div class="n" style="color:#d97706">{medium}</div><div class="l">Medium</div></div>
          <div class="sev-card"><div class="n" style="color:#2563eb">{low}</div><div class="l">Low</div></div>
          <div class="sev-card"><div class="n" style="color:#6b7280">{info}</div><div class="l">Info</div></div>
        </div>
      </div>
      <div class="panel">
        <div class="posture-label">Engagement notes</div>
        <ul style="margin:8px 0 0;padding-left:18px;color:var(--muted);font-size:13px">
          <li>Findings are evidence-gated (confirmed response signatures / headers). Unverified tool noise is excluded.</li>
          <li>Verification status defaults to <em>unverified</em> until triage.py / analyst review.</li>
          <li>Machine-readable exports: <code>report.json</code>, <code>report.sarif</code>, <code>report.csv</code>.</li>
          <li>Modules run: {modules}</li>
        </ul>
      </div>
    </div>
  </section>

  <section id="findings">
    <h2>2. Findings</h2>
    <div class="chips">
      <button type="button" class="chip active" data-sev="all" onclick="filterSev(this)">all <span>{len(vulns)}</span></button>
      {filter_btns}
    </div>
    <div id="finding-list">{findings_html}</div>
  </section>

  <section id="surface">
    <h2>3. Attack surface</h2>
    <details class="surface" open>
      <summary>HTTP services / assets <span style="color:var(--muted);font-weight:400">{len(results.assets_discovered)}</span></summary>
      <div class="surface-body"><table><tr><th>URL</th><th>IP</th><th>HTTP</th><th>Title</th><th>Tech</th></tr>{rows_assets()}</table></div>
    </details>
    <details class="surface">
      <summary>Domains <span style="color:var(--muted);font-weight:400">{len(results.domains)}</span></summary>
      <div class="surface-body"><table><tr><th>Hostname</th></tr>{rows_hostnames()}</table></div>
    </details>
    <details class="surface">
      <summary>Open ports <span style="color:var(--muted);font-weight:400">{len(results.open_ports)}</span></summary>
      <div class="surface-body"><table><tr><th>Host</th><th>Port</th><th>Protocol</th></tr>{rows_ports()}</table></div>
    </details>
    <details class="surface">
      <summary>Query parameters observed <span style="color:var(--muted);font-weight:400">{len(params)}</span></summary>
      <div class="surface-body"><table><tr><th>Parameter</th><th>Count</th><th>Tools</th></tr>{param_rows}</table></div>
    </details>
    <details class="surface">
      <summary>Crawled / historical URL counts</summary>
      <div class="surface-body">
        <p style="color:var(--muted);font-size:13px;margin:0">
          Crawled: <strong style="color:var(--text)">{len(results.urls_crawled)}</strong> ·
          Historical (wayback/gau): <strong style="color:var(--text)">{len(results.urls_historical)}</strong> ·
          Scanner surface: <strong style="color:var(--text)">{len(results.urls_scan_surface)}</strong>
          — full lists in <code>surface.json</code> / <code>report.json</code>.
        </p>
      </div>
    </details>
  </section>

  <section id="methodology" class="appendix">
    <h2>4. Methodology &amp; scope</h2>
    <div class="panel">
      <p style="margin-top:0">This assessment follows the engagement plan frameworks below. Automated modules map to OWASP WSTG categories (recon, configuration, authentication/session, client-side, authorization, known CVEs). Destructive exploitation and authenticated business-logic abuse are out of scope for the automated pass and remain manual.</p>
      <ul>{frameworks}</ul>
      <p>Classification: <strong style="color:var(--text)">CONFIDENTIAL</strong>. Redistribute only to authorised client stakeholders. Evidence in this report must be re-validated before public disclosure or ticket closure.</p>
    </div>
  </section>

  <footer class="footer">
    <span>RedScanner v{REDSCANNER_VERSION} · {target_esc} · {scan_id}</span>
    <span>Generated {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</span>
  </footer>
</div>
<script>
function filterSev(btn) {{
  const sev = btn.getAttribute("data-sev");
  document.querySelectorAll(".chip").forEach(c => c.classList.remove("active"));
  btn.classList.add("active");
  document.querySelectorAll(".finding").forEach(f => {{
    f.style.display = (sev === "all" || f.getAttribute("data-sev") === sev) ? "" : "none";
  }});
}}
</script>
</body>
</html>"""

        path = self.output_dir / "report.html"
        path.write_text(html_page)
        log.info(f"HTML report: {path}")

    def _severity_counts(self, vulns: list[Vulnerability]) -> dict:
        counts: dict[str, int] = {}
        for v in vulns:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts
