# ============================================================
# modules/graphql_scanner.py — GraphQL endpoint & introspection audit
# Maps to: OWASP WSTG-APIT-01 (API Testing), OWASP API8:2023
# ============================================================
#
# Discovers GraphQL endpoints on a host and checks whether introspection is
# enabled — an exposed schema hands an attacker the full type/field map of the
# API, which is exactly what they need to craft targeted queries. Also flags an
# exposed GraphiQL / Playground IDE.
#
# Uses curl only — no extra tool dependency.
#
# Per host root:
#   1. Probe common GraphQL paths for a live endpoint
#   2. POST a minimal introspection query; a returned __schema => introspection on
#   3. GET the same path; an HTML IDE (GraphiQL / Playground / Apollo) => exposure
# ============================================================

from __future__ import annotations

import json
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

# Common mount points for a GraphQL API. Ordered most→least likely.
_GRAPHQL_PATHS = [
    "/graphql",
    "/graphql/",
    "/api/graphql",
    "/v1/graphql",
    "/v2/graphql",
    "/query",
    "/graphiql",
    "/graphql/console",
    "/playground",
    "/api/gql",
]

# Minimal introspection query — enough to prove __schema is queryable without
# pulling the full (potentially huge) type map.
_INTROSPECTION_QUERY = json.dumps(
    {"query": "{__schema{queryType{name} types{name}}}"}
)

# A trivially malformed query. A GraphQL server answers this with a structured
# {"errors":[...]} body even when introspection is off, which lets us confirm
# "this really is GraphQL" separately from "introspection is enabled".
_PROBE_QUERY = json.dumps({"query": "{__typename}"})

# Signatures that mark an HTML response as a hosted GraphQL IDE.
_IDE_SIGNATURES = ("graphiql", "graphql playground", "apollo sandbox", "__apollo_devtools")


class GraphQLScanner:
    """Finds GraphQL endpoints and reports introspection / IDE exposure."""

    def __init__(self, config: ScanConfig):
        self.config = config

    async def run(self, targets: list[str]) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        seen_hosts: set[str] = set()
        for target in targets:
            base = target if target.startswith("http") else f"http://{target}"
            base = base.rstrip("/")
            if base in seen_hosts:
                continue
            seen_hosts.add(base)
            vulns.extend(await self._audit_host(base))
        log.info("GraphQL scanner reported %s findings", len(vulns))
        return vulns

    async def _audit_host(self, base: str) -> list[Vulnerability]:
        vulns: list[Vulnerability] = []
        for path in _GRAPHQL_PATHS:
            url = f"{base}{path}"
            endpoint = await self._looks_like_graphql(url)
            if not endpoint:
                continue

            log.info("graphql: live endpoint at %s", url)

            # 1) Introspection — the high-value check.
            if await self._introspection_enabled(url):
                vulns.append(Vulnerability(
                    vuln_type="graphql_introspection_enabled",
                    severity="high",
                    url=url,
                    parameter="__schema",
                    description=(
                        "GraphQL introspection is enabled. Any client can download the full "
                        "schema (all types, queries, mutations and fields), removing the guesswork "
                        "an attacker would otherwise need and greatly widening the attack surface "
                        "for injection, IDOR and mass-assignment testing."
                    ),
                    remediation=(
                        "Disable introspection in production (e.g. Apollo: introspection:false; "
                        "graphql-js: validationRules NoSchemaIntrospection) and restrict the IDE "
                        "to authenticated internal users."
                    ),
                    evidence=f"POST {url} {{__schema…}} → 200 with data.__schema present",
                    tool="graphql_scanner",
                    cwe_id="CWE-200",
                    cvss_score=_CVSS["high"],
                ))
            else:
                vulns.append(Vulnerability(
                    vuln_type="graphql_endpoint",
                    severity="info",
                    url=url,
                    parameter=None,
                    description=(
                        "A GraphQL endpoint is exposed. Introspection appears to be disabled, but "
                        "the endpoint is still reachable and should be reviewed for authentication, "
                        "rate limiting and query-depth/complexity limits."
                    ),
                    remediation=(
                        "Confirm authentication is enforced and add query depth/complexity limits "
                        "and rate limiting to mitigate resource-exhaustion (DoS) queries."
                    ),
                    evidence=f"{url} responds to a GraphQL query with a structured JSON result",
                    tool="graphql_scanner",
                    cwe_id="CWE-200",
                    cvss_score=_CVSS["info"],
                ))

            # 2) Hosted IDE (GraphiQL / Playground) reachable over GET.
            ide = await self._ide_exposed(url)
            if ide:
                vulns.append(Vulnerability(
                    vuln_type="graphql_ide_exposed",
                    severity="medium",
                    url=url,
                    parameter=None,
                    description=(
                        f"A GraphQL IDE ({ide}) is served at this path. An interactive query console "
                        "in production makes schema exploration and query crafting trivial for an attacker."
                    ),
                    remediation="Disable the GraphQL IDE in production or gate it behind authentication.",
                    evidence=f"GET {url} → HTML containing '{ide}'",
                    tool="graphql_scanner",
                    cwe_id="CWE-489",
                    cvss_score=_CVSS["medium"],
                ))

            # One live endpoint per host is enough — avoid duplicate findings
            # across aliased paths (/graphql and /graphql/ etc.).
            break
        return vulns

    async def _looks_like_graphql(self, url: str) -> bool:
        """POST a trivial query; treat a structured GraphQL response as a hit.

        A real GraphQL server answers {__typename} with either
        {"data":{"__typename":...}} or {"errors":[...]} — both prove it speaks
        GraphQL, unlike a generic 404/HTML page.
        """
        status, body = await self._post(url, _PROBE_QUERY)
        if status is None:
            return False
        data = _try_json(body)
        if isinstance(data, dict) and ("data" in data or "errors" in data):
            return True
        return False

    async def _introspection_enabled(self, url: str) -> bool:
        status, body = await self._post(url, _INTROSPECTION_QUERY)
        if status != 200:
            return False
        data = _try_json(body)
        if not isinstance(data, dict):
            return False
        schema = data.get("data", {})
        return isinstance(schema, dict) and schema.get("__schema") is not None

    async def _ide_exposed(self, url: str) -> str | None:
        """GET the endpoint; return the IDE name if the response is an HTML console."""
        result = await run_tool(
            ["curl", "-s", "-L", "-A", "Mozilla/5.0",
             "--max-time", str(self.config.timeout), url],
            timeout=self.config.timeout + 5,
        )
        body = (result["stdout"] or "").lower()
        for sig in _IDE_SIGNATURES:
            if sig in body:
                return sig
        return None

    async def _post(self, url: str, payload: str) -> tuple[int | None, str]:
        """POST a JSON GraphQL query; return (status_code, body)."""
        result = await run_tool(
            ["curl", "-s", "-i", "-X", "POST",
             "-H", "Content-Type: application/json",
             "-A", "Mozilla/5.0",
             "--max-time", str(self.config.timeout),
             "-d", payload, url],
            timeout=self.config.timeout + 5,
        )
        out = result["stdout"]
        if not out:
            return None, ""
        head, _, body = out.partition("\r\n\r\n")
        if not body and "\n\n" in out:
            head, _, body = out.partition("\n\n")
        status: int | None = None
        for line in head.splitlines():
            line = line.strip()
            if line.upper().startswith("HTTP/"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    status = int(parts[1])
        return status, body


def _try_json(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
