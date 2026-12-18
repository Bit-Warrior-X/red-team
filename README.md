# RedScanner v0.10.0

Async Python security orchestrator for web application and CDN red team engagements.
Chains external recon/vuln tools into a single pipeline with structured JSON, HTML,
Markdown, SARIF, and CSV output.

## What's new in v0.10.0

Edge and infrastructure exposure: the read-only `cve_probe` catalog grows past the
web-framework bugs into enterprise appliances, classic server CVEs, and the
"left the admin surface open" findings that start real incidents. The scanner can
now send **request headers** on a probe, so header-triggered CVEs are detectable
without ever sending a request body — and a new **LFI / path-traversal** module
turns traversal from a per-CVE path into a vector that follows discovered params.

| Feature | Details |
|---------|---------|
| LFI / path traversal (new module) | `lfi` — points file-ish params (`file`, `path`, `page`, `template`, `include`, …) at traversal payloads for `/etc/passwd`, `win.ini`, and `php://filter` source disclosure. `path_traversal_lfi` (high, **CWE-22**, WSTG-ATHZ-01). Evidence-first: fires only on **file content** (`root:…:0:0:`, win.ini section headers, a base64'd `<?php`) — never a reflected payload. Payload is injected raw so plain/encoded/null-byte variants stay distinct. New `lfi-check` profile; folds into `full` / `red-team` |
| Header-aware probes | `cve_probe_scanner` accepts an optional `headers[]` (list of `Name: value`) per check and sends them on the GET. Still read-only — no body is ever sent. Validated like every other field; a malformed header skips the entry, the scan continues |
| Apache 2.4.50 traversal | **CVE-2021-42013** (**CWE-22**) — the double-encoded `%%32%65` bypass of the incomplete 2.4.49 fix (CVE-2021-41773). Confirms on `root:…:0:0:`; with `mod_cgi` enabled it is also RCE |
| IIS HTTP.sys (MS15-034) | **CVE-2015-1635** (**CWE-119**) — the first header-based probe: `Range: bytes=0-18446744073709551615` → HTTP **416** `Requested Range Not Satisfiable` on an unpatched host. Detection only; the DoS/large-range variant is never sent |
| MOVEit Transfer | **CVE-2023-34362** (**CWE-89**) — a reachable `/human.aspx` console is the Cl0p SQLi surface; flagged `high` so the build gets verified and `human2.aspx` webshells get hunted |
| Grafana plugin LFI | **CVE-2021-43798** (**CWE-22**) — `/public/plugins/<plugin>/../../…/etc/passwd` reads arbitrary files; confirms on `root:…:0:0:`. Carries `references[]` to NVD + the Grafana advisory |
| Orchestrator & secret exposure (+8) | **Spring Cloud Gateway** Actuator (**CVE-2022-22947** surface), unauthenticated **Kubernetes API** and **etcd** (**CWE-306**, critical — full cluster compromise), plus classic secret leaks: **SSH private keys** (`/.ssh/id_rsa`, **CWE-312**), **`.aws/credentials`** (**CWE-522**), exposed **`.svn`** working copy (**CWE-538**), **`.htpasswd`** hashes and **`.DS_Store`** directory listings |
| Unauth admin/control planes | Jenkins **`/script`** Groovy console reachable unauthenticated (**CWE-306**, critical — remote code as the Jenkins user) and the **Docker Engine API** `/version` exposed (**CWE-306**, critical — remote root via a privileged container) |
| Infra exposure (+3) | Exposed **`.git`** directory (**CWE-538**, source + history + secrets), Apache **`mod_status`** `/server-status` (**CWE-200**), and unauthenticated **Elasticsearch** REST API (**CWE-306**) |
| Finding references | Optional `references[]` (URLs) on any catalog entry are appended to the finding description, so a report links straight to the advisory |
| Catalog linter | `python main.py --validate-catalog` loads and validates `cve_probes.json` without scanning, prints built-in/external/total counts, and **exits non-zero** listing any skipped entry and why — drop it into CI |
| Catalog table | `python main.py --list-cves` prints the active catalog (severity-sorted) with CVE, CWE, CVSS, matcher type and name — a quick inventory for scoping / reporting |
| Offline test suite | `tests/` — dependency-free, deterministic tests for the `lfi` and `cve_probe` modules (raw-injection, echo guards, marker fire, header passing, `references[]`, validator, catalog shape). Run `python tests/run_tests.py` (or `pytest tests/`); exits non-zero on failure |
| New profile | `edge-cves` (`recon, tech_fingerprint, cve_probe`) — fingerprint the stack, then fire the whole read-only CVE catalog (now **36 checks**: 7 built-in + 29 in `cve_probes.json`) |

```bash
python main.py --profile edge-cves          # stack fingerprint + full CVE catalog
python main.py --profile lfi-check          # LFI / path traversal on crawled params
python main.py --profile known-cves         # read-only CVE probes only
python main.py --validate-catalog           # lint cve_probes.json (CI-friendly)
python main.py --list-cves                  # print the active CVE catalog as a table
python main.py --profile full               # 25 modules (adds lfi)
python tests/run_tests.py                   # offline module tests (no network)
```

## What's new in v0.9.0

Framework/CMS-aware: know the stack (PHP, WordPress, Drupal, Laravel, Symfony,
React, Next.js, …), then look for the bugs that stack actually ships.

| Feature | Details |
|---------|---------|
| Tech fingerprint + version disclosure | `tech_fingerprint` — turns stack detection into findings: `software_version_disclosure` (low, **CWE-200**) for `Server` / `X-Powered-By` / `X-Generator` / `<meta generator>` version banners, plus a `technology_detected` summary (WordPress/Drupal/Joomla/Laravel/Symfony/React/Next.js/Vue/Angular/PHP/ASP.NET) to target follow-ups |
| React / Next JS exposure | `js_secrets` — pulls same-origin bundles and flags **`source_map_exposed`** (medium, **CWE-540** — a fetchable `.map` reconstructs the original source), **`firebase_config_exposed`** (low), and **`client_env_secret`** (medium — a `REACT_APP_*`/`NEXT_PUBLIC_*`/`VITE_*` var named like a secret, baked into the bundle). Complements `api_leak`'s generic key regexes |
| Next.js middleware bypass | `trust_header` adds **CVE-2025-29927** — a spoofed `x-middleware-subrequest` header that skips Next.js middleware auth. `nextjs_middleware_bypass` (high, **CWE-285**), evidence-first: a denied path that becomes reachable with the header |
| PHP / CMS CVE catalog (+10) | `assets/cve_probes.json` gains read-only exposure checks: Laravel `.env` / Ignition, Symfony profiler, phpinfo, phpMyAdmin, Adminer, WordPress user-enum / debug.log, Drupal version, PHP-CGI source disclosure (CVE-2012-1823). `match_all` requires every marker |
| New profiles | `php-stack` (`recon, tech_fingerprint, cve_probe, header_check`); `js-recon` (`recon, tech_fingerprint, js_secrets, api_leak`); both new modules fold into `full` / `red-team` (now **24 modules**) |

```bash
python main.py --profile php-stack          # PHP/CMS fingerprint + CVE catalog
python main.py --profile js-recon           # React/Next bundle & source-map exposure
python main.py --profile full               # 24 modules
```

## What's new in v0.8.0

| Feature | Details |
|---------|---------|
| SSRF — cloud metadata | OWASP WSTG-INPV-19 — `ssrf` module points URL-ish parameters (`url`, `redirect`, `image`, `dest`, …) at AWS/GCP/Azure/Alibaba instance-metadata endpoints and confirms via **metadata content in the response** (`ami-id`, `iam/security-credentials`, GCP `Metadata-Flavor`, Azure compute JSON). A reflected payload never matches — canary is stripped before matching. `ssrf_cloud_metadata`, **CWE-918**: critical when live credentials come back, otherwise high |
| Expanded CVE catalog | `cve_probe` gains **CVE-2020-3452** (Cisco ASA/FTD WebVPN file read, dual-marker) and **CVE-2021-21972** (VMware vCenter endpoint). WebLogic CVE-2020-14882 was evaluated and **left out** — its detection needs an OAST callback, which breaks the read-only rule |
| Externalised CVE definitions | Extra checks load from `assets/cve_probes.json` and merge with the built-ins — add a CVE by editing JSON, no code change. Entries are validated (paths/severity/cvss/matcher, regex compiles); a bad entry is logged and skipped. New `match_all` matcher requires every marker to be present |
| New profiles | `ssrf-check` (`recon, wayback, ssrf`); `ssrf` + the two CVEs fold into `full` / `red-team` (now **22 modules**) |

```bash
python main.py --profile ssrf-check         # cloud-metadata SSRF
python main.py --profile known-cves         # read-only CVE probes (+Cisco/vCenter)
python main.py --profile full               # 22 modules
```

### SSRF (`ssrf`)

Evidence-first and infrastructure-free: no Burp Collaborator / OAST needed. The
module only reports when the **content** of a metadata endpoint appears in the
response, so a parameter that merely echoes the URL back is not a finding.
Confirm by hand with
`curl -s 'https://<host>/<path>?url=http://169.254.169.254/latest/meta-data/'`.
A `critical` finding means instance-role credentials were returned — rotate them
and enable IMDSv2 before the code fix lands.

### Adding a CVE (`assets/cve_probes.json`)

```json
{ "checks": [ {
  "cve": "CVE-2020-3452", "cwe": "CWE-22", "severity": "high", "cvss": 7.5,
  "name": "Cisco ASA/FTD WebVPN path traversal",
  "paths": ["/+CSCOT+/translation-table?...lang=../"],
  "match_all": ["INTERNAL_PASSWORD_ENABLED", "CONF_VIRTUAL_KEYBOARD"],
  "remediation": "Apply the fixed ASA/FTD release."
} ] }
```

Matchers: `match` (one regex), `match_all` (every regex must be present), or
`exposure_only` (reachability, optional `require_status`). `require_status` gates
on an exact HTTP status. Optional `headers` (a list of `"Name: value"` strings,
v0.10+) are sent on the GET — handy for header-triggered CVEs such as MS15-034's
`Range` probe, which pairs `headers` with `require_status: 416`:

```json
{ "cve": "CVE-2015-1635", "cwe": "CWE-119", "severity": "high", "cvss": 7.5,
  "name": "IIS HTTP.sys range overflow (MS15-034)",
  "paths": ["/", "/iisstart.htm"],
  "headers": ["Range: bytes=0-18446744073709551615"],
  "match": "Requested Range Not Satisfiable", "require_status": 416,
  "remediation": "Apply MS15-034." }
```

Optional `references` (a list of URL strings) are appended to the finding
description — link straight to the NVD entry / vendor advisory. Run
`python main.py --validate-catalog` after editing to confirm every entry loads
(it exits non-zero and names anything skipped).

Keep entries **read-only** (a benign GET confirming a file read / exposed
endpoint). `headers` carry no request body. Do not add active RCE/OAST payloads.

## What's new in v0.7.1

| Feature | Details |
|---------|---------|
| Speed | Default `max_deep=5`, `max_wayback=50`; wayback capped to 3 hosts / 25s; sqlmap ≤3 URLs / 45s; nikto 30s; testssl `--fast` 50s; dirbust 60s; nuclei 180s |
| Client HTML | `report.html` is a confidential red-team deliverable — executive summary, risk posture, F-NNN finding cards (CWE/CVE/evidence/remediation), collapsible attack surface, methodology |
| JWT / open redirect enhancements | More default secrets; `kid` / `jku` / `x5u` hygiene; capped concurrent redirect probes with multiple canary encodings |
| Anti-bot / trust / CVE | Imperva/Akamai/DataDome/AWS WAF fingerprints; Pulse Secure + Actuator probes; concurrent trust-header baselines |

```bash
python main.py --profile auth-security      # jwt + open_redirect
python main.py --profile access-control     # trust_header
python main.py --profile known-cves         # read-only CVE probes
python main.py --profile full               # 21 modules
```

## What's new in v0.7

| Feature | Details |
|---------|---------|
| Anti-bot fingerprint | `antibot` — Anubis / Cloudflare / generic PoW walls (WSTG-INFO-08) |
| Trust-header bypass | `trust_header` — X-Original-URL / X-Forwarded-For style access-control bypass (WSTG-ATHZ-02, CWE-290) |
| Known-CVE probes | `cve_probe` — read-only GET indicators for CISA KEV regulars (`--path-as-is`); no RCE payloads |

## What's new in v0.6

| Feature | Details |
|---------|---------|
| JWT audit | `jwt` — alg:none, default signing key, expiry/claims (WSTG-SESS-04) |
| Open redirect | `open_redirect` — Location-header evidence only (WSTG-CLIENT-04, CWE-601) |
| Profile | `auth-security` |

## What's new in v0.5

| Feature | Details |
|---------|---------|
| GraphQL audit | OWASP WSTG-APIT-01 — `graphql` module discovers GraphQL endpoints (`/graphql`, `/api/graphql`, …), reports **introspection enabled** (high), an exposed **GraphiQL / Playground** IDE (medium), and a reachable endpoint with introspection off (info). curl-only, no new tool dependency |
| Subdomain takeover | OWASP WSTG-CONF-10 — `takeover` module fingerprints dangling DNS over discovered subdomains against the *can-i-take-over-xyz* matrix (GitHub Pages, S3, Heroku, Fastly, Shopify, …). Evidence-first: a finding needs the provider's unclaimed-resource page; a matching CNAME (via `dig`/`host`) raises it to high confidence |
| CWE mapping | Findings now carry a `cwe_id` (e.g. `CWE-200`, `CWE-350`, `CWE-489`), surfaced in `report.json`, `report.csv`, and SARIF (rule `relationships` + tags) so code-scanning UIs group by weakness |
| CSV export | `report.csv` written alongside the other reports — one flat row per finding for spreadsheet triage and bulk ticket import |
| New modules in profiles | `takeover` + `graphql` added to `full` / `red-team`; new `api-security` and `takeover-check` profiles (default and `red_plan.json`) |

### GraphQL audit (`graphql`)

```bash
python main.py --plan assets/red_plan.json --profile api-security
```

Probes common GraphQL mount points and confirms each is really GraphQL (a
structured `data`/`errors` response) before testing it. Introspection is
verified with a live `{__schema{...}}` query, not guessed from the path.

### Subdomain takeover (`takeover`)

```bash
python main.py --plan assets/red_plan.json --profile takeover-check
```

Runs over the subdomains recon discovered. Always verify a `subdomain_takeover`
finding by hand (`dig CNAME <host>`) before reporting — the module is
deliberately conservative and only fires on a known unclaimed-resource page.

## What's new in v0.4

| Feature | Details |
|---------|---------|
| Manual finding verification | `triage.py` export/apply workflow — record confirmed / false_positive / unverified on critical/high findings without touching the scan pipeline (closes the March SQLi manual-verification carry-forward) |
| HTTP method audit | OWASP WSTG-CONF-06 — enumerates accepted methods via OPTIONS, flags PUT / DELETE / CONNECT / PATCH, and actively confirms TRACE (Cross-Site Tracing / XST) before reporting. curl-only, no new tool dependency |
| SARIF export | `report.sarif` (SARIF 2.1.0) written alongside JSON/HTML/MD — one rule per vuln type, `security-severity` set for GitHub code scanning and other SARIF-aware pipelines |
| `--fail-on <severity>` | CI/CD gating: process exits with code `2` when any finding is at or above the given severity (`critical`/`high`/`medium`/`low`/`info`); otherwise exits `0`. Works for single, `--resume`, and `--target-file` runs |
| New module in profiles | `http_methods` added to `full`, `red-team`, and `web-hardening` profiles (default and `red_plan.json`) |
| `verification_status` in report.json | Fresh findings default to `"unverified"` so schema matches what `triage.py apply` writes back |

### Manual finding verification (`triage.py`)

Automated tools flag things that need a human to confirm before they're client-ready —
this has been an open item since the March scan (7 critical SQLi findings flagged for
manual Burp Suite validation). `triage.py` closes that without touching `--resume` or
`results.db`:

```bash
# 1. Export critical/high findings from a scan for manual review
python triage.py export output/<target>/<scan_id>/report.json

# 2. Edit triage_template.json — set each finding's "status" to
#    "confirmed" or "false_positive" and add a "note"

# 3. Apply the completed triage back onto the report
python triage.py apply output/<target>/<scan_id>/report.json \
                        output/<target>/<scan_id>/triage_template.json
```

`apply` writes `report.verified.json` and `verification_summary.md`. Findings are
matched with the same stable identity `scan_diff.py` uses (url + type + parameter +
evidence + tool).

## What's new in v0.3

| Feature | Details |
|---------|---------|
| CORS scanner | OWASP WSTG-CLIENT-07 — wildcard, origin reflection, credentialed CORS, suffix spoofing |
| TLS scanner | OWASP WSTG-CRYP-01 — testssl.sh primary, openssl fallback; legacy protocol + cert checks |
| Directory brute-force | OWASP WSTG-CONF-05 — gobuster → ffuf → built-in 50-path probe |
| CDN bypass scanner | Origin IP exposure, IP header spoofing, Host injection, cache deception |
| CVSS v3.1 scores | All new modules populate `cvss_score`; HTML report now includes CVSS column |
| `--resume` | Resumes an interrupted scan from the last completed module |
| `--target-file` | Batch scan from a text file of targets (one per line) |
| New profiles | `web-hardening`, `discovery`, `cdn-test` added to red_plan.json |

## v0.3.1 — wiring &amp; resume fixes

The v0.3 modules above (`cors`, `tls`, `dirbust`, `cdn_bypass`) and the
`--resume` / `--target-file` flags were implemented but never actually wired
into `main.py` — running any v0.3 profile silently skipped them with an
"Unknown module skipped" warning, and `--resume`/`--target-file` didn't exist
as CLI flags at all. This pass fixes that:

| Fix | Details |
|-----|---------|
| Module wiring | `cors`, `tls`, `dirbust`, `cdn_bypass` are now imported, ordered, and dispatched by `main.py`; `full`/`red-team` profiles run all 13 modules end to end |
| `--resume` implemented | Reads/writes `resume.cfg` next to `main.py`; restores recon/wayback state from output files and per-module findings from `results.db` instead of re-running completed modules |
| `--target-file` implemented | Batch-scans a newline-delimited target list sequentially, one output directory per target |
| Incremental result persistence | Findings are now written to `results.db` after each module (tagged with a new `module` column), not just once at the very end — so an interrupted run leaves an accurate on-disk record for `--resume` |
| Dirbust false-positive fix | `.env` / `.git` / config paths that return `HTTP 403` (access denied) were being reported as **critical — sensitive file exposed**; a 403 means the server correctly blocked the request, so this is now `low — sensitive_path_blocked` |
| `--resume` base URL fix | `resume.cfg` now stores the resolved `base_url`, so resuming without repeating `--base-url` no longer silently re-resolves to a different URL (was flipping `https://` → `http://` in testing) |
| `--plan` / `--plan-file` | Both flags now work (the README always documented `--plan`, the code only accepted `--plan-file`) |

## Architecture

```
main.py
├── core/
│   ├── config.py        ScanConfig dataclass (all scan parameters)
│   ├── models.py        Vulnerability / ScanResult dataclasses
│   ├── tool_runner.py   async subprocess wrapper
│   ├── red_plan.py      red_plan.json loader
│   ├── db.py            SQLite state store
│   ├── surface.py       URL surface aggregation helpers
│   ├── domain_scope.py  in-scope domain filter
│   └── crawl_fallback.py built-in crawler (when xcrawl3r absent)
└── modules/
    ├── recon.py              subfinder+assetfinder+httpx+xcrawl3r
    ├── wayback_enricher.py   waybackurls+gau URL enrichment
    ├── naabu_scanner.py      port scan
    ├── vuln_scanner.py       nuclei
    ├── xss_scanner.py        dalfox
    ├── sqli_scanner.py       sqlmap
    ├── api_leak_scanner.py   endpoint / key leak detection
    ├── subdomain_takeover_scanner.py dangling DNS / takeover (WSTG-CONF-10) ← v0.5
    ├── graphql_scanner.py    GraphQL introspection audit (WSTG-APIT-01)   ← v0.5
    ├── jwt_scanner.py        JWT / session audit (WSTG-SESS-04)           ← v0.6
    ├── open_redirect_scanner.py Open redirect (WSTG-CLIENT-04)            ← v0.6
    ├── ssrf_scanner.py       SSRF — cloud metadata (WSTG-INPV-19, CWE-918) ← v0.8
    ├── tech_fingerprint_scanner.py Stack fingerprint + version disclosure ← v0.9
    ├── js_secrets_scanner.py React/Next source-map & config exposure      ← v0.9
    ├── antibot_scanner.py    Challenge-wall fingerprint                   ← v0.7
    ├── trust_header_scanner.py Proxy trust-header bypass + Next.js bypass ← v0.7/0.9
    ├── cve_probe_scanner.py  Read-only known-CVE probes (+cve_probes.json) ← v0.7/0.8
    ├── header_scanner.py     HTTP security header audit (WSTG-CONF-07)
    ├── http_methods_scanner.py HTTP method audit (WSTG-CONF-06)         ← v0.4
    ├── cors_scanner.py       CORS misconfiguration (WSTG-CLIENT-07)   ← v0.3
    ├── tls_scanner.py        TLS/SSL assessment (WSTG-CRYP-01)        ← v0.3
    ├── dirbust_scanner.py    directory enumeration (WSTG-CONF-05)     ← v0.3
    ├── cdn_bypass_scanner.py CDN/WAF bypass tests                     ← v0.3
    ├── nikto_scanner.py      nikto web server scan
    └── report_generator.py   Client HTML + JSON + MD + SARIF + CSV        ← v0.7.1

triage.py     manual finding verification workflow (export/apply)      ← v0.4
scan_diff.py  compare two report.json runs for regressions
```

## Module execution order

```
recon → wayback → naabu → takeover → antibot → tech_fingerprint → nuclei →
cve_probe → xss → sqli → api_leak → js_secrets → graphql → jwt → header_check →
http_methods → open_redirect → ssrf → cors → tls → dirbust → cdn_bypass →
trust_header → nikto
```

After each module completes, `resume.cfg` is updated. On `--resume`, completed
modules are skipped and recon state is restored from output files.

## Setup

### Required (core pipeline)

```bash
# Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

# Python tools
pip install dalfox   # or go install github.com/hahwul/dalfox/v2@latest
pip install sqlmap

# Other
apt install nikto
```

### Optional (v0.3 new modules)

```bash
# TLS assessment
git clone https://github.com/drwetter/testssl.sh
chmod +x testssl.sh/testssl.sh
# set testssl_path in red_plan.json or ensure testssl.sh is on PATH
# openssl fallback works without testssl.sh

# Directory brute-force
go install github.com/OJ/gobuster/v3@latest
go install github.com/ffuf/ffuf/v2@latest
# built-in probe (~50 critical paths) runs without either tool
```

### Python dependencies

```bash
pip install httpx asyncio aiofiles
```

## Configuration

All scan parameters live in `assets/red_plan.json`. Key fields:

```json
{
  "domain": "sec-test.skycloud.tw",
  "base_url": "http://sec-test.skycloud.tw",
  "cdn_origin_ip": "38.60.218.193",
  "profiles": {
    "full":          ["recon","wayback","naabu","nuclei","xss","sqli","api_leak","header_check","cors","tls","dirbust","cdn_bypass","nikto"],
    "web-hardening": ["recon","header_check","cors","tls"],
    "discovery":     ["recon","naabu","dirbust"],
    "cdn-test":      ["recon","cors","tls","cdn_bypass","header_check"]
  }
}
```

`cdn_origin_ip` is required for the `cdn_bypass` module's origin-direct test.

## Usage

```bash
# Standard scan using a profile
python main.py --plan assets/red_plan.json --profile web-hardening

# Full pipeline
python main.py --plan assets/red_plan.json --profile full

# CDN-specific tests
python main.py --plan assets/red_plan.json --profile cdn-test

# Resume an interrupted scan
python main.py --plan assets/red_plan.json --resume

# Batch scan from file (one target per line)
python main.py --plan assets/red_plan.json --target-file targets.txt --profile full

# Single module run
python main.py --plan assets/red_plan.json --modules cors,tls

# HTTP method audit only (WSTG-CONF-06)
python main.py --plan assets/red_plan.json --modules recon,http_methods

# CI/CD: fail the build (exit code 2) if any high or critical finding exists
python main.py --plan assets/red_plan.json --profile full --fail-on high

# Specify output directory
python main.py --plan assets/red_plan.json --profile full --output output/june-run

# Test specific domain
python main.py -t apex.api.macrocosmos.ai --base-url https://apex.api.macrocosmos.ai --profile full
```

### resume.cfg format

`resume.cfg` lives next to `main.py` (not inside the per-scan output directory,
since `--resume` needs to find it before it knows which output directory to
use). It is rewritten after every completed module and deleted once the scan
finishes successfully:

```
target=sec-test.skycloud.tw
output_dir=output/sec-test.skycloud.tw/20260622_123456
scan_id=20260622_123456
base_url=https://sec-test.skycloud.tw
modules=recon,wayback,naabu,nuclei,xss,sqli,api_leak,header_check,cors,tls,dirbust,cdn_bypass,nikto
completed_modules=recon,wayback,naabu
```

`--resume` reuses the stored `scan_id`, `output_dir`, `base_url`, and full
`modules` list, so a bare `python main.py --resume` continues the interrupted
scan exactly as it was invoked — you don't need to re-pass `--profile` or
`--base-url`. Passing an explicit `--profile`/`--modules` or `--base-url` on
the resume command overrides the stored value.

**Known limitation:** only `target`, `output_dir`, `scan_id`, `base_url`, and
the module list are persisted. Other tuning flags from the original
invocation (`--threads`, `--timeout`, `--rate-limit`, `--max-deep`,
`--max-wayback`, `--strict-domain`, `--no-header-check`) are *not* stored —
repeat them on the `--resume` command if the original run used non-default
values.

### targets.txt format

```
# SkyCloud web assets
sec-test.skycloud.tw
api.skycloud.com.tw
# staging.skycloud.tw  (commented out)
```

## Output

Each scan produces a timestamped directory under `output/<target>/<datetime>/`:

```
output/sec-test.skycloud.tw/20260622_143022/
├── report.html      full report with CVSS column (open in browser)
├── report.json      structured data for automation / diff
├── report.md        Markdown summary
├── report.sarif     SARIF 2.1.0 for CI/CD code scanning
├── surface.json     attack surface data (domains, ports, URLs, params)
├── subdomains.txt   discovered hostnames
├── crawled_urls.txt URLs from xcrawl3r/fallback crawler
└── wayback_gau_urls.txt  historical URLs
```

Compare two runs for regressions:
```bash
python scan_diff.py output/sec-test.skycloud.tw/old/report.json \
                    output/sec-test.skycloud.tw/new/report.json \
                    --output diff.json
```

Verify critical/high findings manually and record the outcome:
```bash
python triage.py export output/sec-test.skycloud.tw/<scan_id>/report.json
python triage.py apply  output/sec-test.skycloud.tw/<scan_id>/report.json \
                         output/sec-test.skycloud.tw/<scan_id>/triage_template.json
```

## CVSS scoring reference (v0.3 modules)

| Finding | Severity | CVSS v3.1 |
|---------|----------|-----------|
| Credentialed CORS | Critical | 9.1 |
| .env / .git / web.config exposed | Critical | 9.1 |
| Origin server bypasses CDN | High | 7.5 |
| Arbitrary CORS origin reflection | High | 7.5 |
| Host header injection | High | 7.5 |
| Expired TLS certificate | High | 8.2 |
| TLS 1.0 / 1.1 accepted | Medium | 5.9 |
| IP spoofing header accepted | Medium | 5.3 |
| CORS wildcard (no credentials) | Medium | 5.3 |
| Cache-Control missing on cookies | Medium | 5.3 |
| HTTP PUT / DELETE enabled | High | 7.5 |
| TRACE enabled (confirmed XST) | Medium | 5.3 |
| CONNECT method enabled | Medium | 5.3 |
| Admin panel exposed | High | 7.5 |
| Backup file exposed | High | 8.2 |
| Sensitive path exists but blocked (403 on .env/.git/etc.) | Low | 3.1 |

## CI/CD integration (v0.4)

RedScanner can run as a gate in a pipeline:

```bash
# Exit code 2 when a high+ finding exists, 0 otherwise
python main.py --plan assets/red_plan.json --profile full --fail-on high
```

`--fail-on` accepts `critical`, `high`, `medium`, `low`, or `info`. The exit
code is evaluated across every scanned target (so it also works with
`--target-file` batch runs and `--resume`). Without `--fail-on`, RedScanner
always exits `0`.

Every run also writes `report.sarif` (SARIF 2.1.0). Upload it to GitHub code
scanning or any SARIF-aware tool — each vulnerability type becomes a rule and
carries a `security-severity` score so findings rank correctly:

```yaml
# GitHub Actions example
- run: python main.py --profile full --fail-on high
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: output/<target>/<datetime>/report.sarif
```

## Methodology frameworks

- MITRE ATT&CK (Enterprise + Cloud + Recon)
- PTES — Penetration Testing Execution Standard
- OWASP Web Security Testing Guide (WSTG)
- NIST SP 800-115 — Technical Guide for Security Testing
