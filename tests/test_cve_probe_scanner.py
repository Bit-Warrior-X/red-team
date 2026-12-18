"""Offline tests for modules/cve_probe_scanner.py — no network, deterministic.

Covers the v0.10 additions: per-check request headers, references[], the
validator, catalog_report() and all_checks(). Run via python tests/run_tests.py.
"""
from __future__ import annotations

from types import SimpleNamespace

import modules.cve_probe_scanner as cve
from modules.cve_probe_scanner import (
    CVEProbeScanner,
    _validate_check,
    all_checks,
    catalog_report,
)


def _scanner():
    return CVEProbeScanner(SimpleNamespace(timeout=10))


# ----------------------------- headers on the GET ---------------------------

async def test_headers_reach_curl(monkeypatch=None):
    """_fetch must pass each header as a curl -H and keep --path-as-is."""
    captured = {}

    async def fake_run_tool(cmd, *a, **k):
        captured["cmd"] = cmd
        return {"stdout": "HTTP/1.1 200\r\n\r\nok", "stderr": "", "returncode": 0}

    orig = cve.run_tool
    cve.run_tool = fake_run_tool
    try:
        await _scanner()._fetch("http://h/x", ["Range: bytes=0-1"])
    finally:
        cve.run_tool = orig
    cmd = captured["cmd"]
    assert "-H" in cmd and "Range: bytes=0-1" in cmd, "header not passed to curl"
    assert "--path-as-is" in cmd, "path-as-is must stay (traversal probes rely on it)"


async def test_ms15034_fires_on_416_only():
    check = [c for c in all_checks() if c.get("cve") == "CVE-2015-1635"][0]
    s = _scanner()

    async def vuln(url, headers=None):
        return 416, "HTTP/1.1 416\r\n\r\n<h2>Requested Range Not Satisfiable</h2>"
    s._fetch = vuln  # type: ignore[assignment]
    v = await s._run_check("http://victim", check)
    assert v is not None and v.cve_id == "CVE-2015-1635" and v.cwe_id == "CWE-119"

    async def patched(url, headers=None):
        return 200, "ok"
    s._fetch = patched  # type: ignore[assignment]
    assert await s._run_check("http://ok", check) is None, "patched host must not fire"


# ----------------------------- references[] ---------------------------------

async def test_references_appended_to_description():
    check = {
        "cve": "", "cwe": "CWE-200", "name": "demo", "severity": "high",
        "cvss": 7.5, "paths": ["/x"], "match": "SECRET", "remediation": "",
        "references": ["https://example.com/advisory"],
    }
    s = _scanner()

    async def fetch(url, headers=None):
        return 200, "...SECRET..."
    s._fetch = fetch  # type: ignore[assignment]
    v = await s._run_check("http://h", check)
    assert v is not None
    assert "References: https://example.com/advisory" in v.description


async def test_match_all_requires_every_marker():
    check = {
        "cwe": "CWE-200", "name": "two", "severity": "high", "cvss": 7.5,
        "paths": ["/x"], "match_all": ["AAA", "BBB"], "remediation": "",
    }
    s = _scanner()

    async def one(url, headers=None):
        return 200, "has AAA only"
    s._fetch = one  # type: ignore[assignment]
    assert await s._run_check("http://h", check) is None, "one marker must not fire"

    async def both(url, headers=None):
        return 200, "has AAA and BBB"
    s._fetch = both  # type: ignore[assignment]
    assert await s._run_check("http://h", check) is not None, "both markers must fire"


# ----------------------------- validator ------------------------------------

def test_validator_accepts_and_rejects():
    base = {"paths": ["/x"], "severity": "high", "cvss": 7.5, "match": "ok"}
    assert _validate_check(dict(base))[0] is True
    # headers
    assert _validate_check({**base, "headers": ["R: 1"]})[0] is True
    assert _validate_check({**base, "headers": ["no-colon"]})[0] is False
    assert _validate_check({**base, "headers": "R: 1"})[0] is False
    # references
    assert _validate_check({**base, "references": ["http://a"]})[0] is True
    assert _validate_check({**base, "references": "http://a"})[0] is False
    # structural
    assert _validate_check({**base, "severity": "nope"})[0] is False
    assert _validate_check({**base, "match": "(unclosed"})[0] is False
    assert _validate_check({"paths": ["/x"], "severity": "high", "cvss": 7.5})[0] is False  # no matcher


# ----------------------------- catalog shape --------------------------------

def test_catalog_loads_clean():
    rep = catalog_report()
    assert rep["skipped"] == [], f"catalog has skipped entries: {rep['skipped']}"
    assert rep["total"] == rep["builtin"] + rep["external_loaded"]
    assert rep["total"] == len(all_checks())
    assert rep["builtin"] >= 7 and rep["external_loaded"] >= 1


def test_every_check_has_a_matcher():
    for c in all_checks():
        assert c.get("match") or c.get("match_all") or c.get("exposure_only"), \
            f"check without a matcher: {c.get('name')}"
        assert c.get("severity") in {"critical", "high", "medium", "low", "info"}
