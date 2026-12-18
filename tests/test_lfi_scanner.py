"""Offline tests for modules/lfi_scanner.py — no network, deterministic.

The scanner's _fetch is stubbed so we assert on detection logic and on the exact
bytes the module would put on the wire. Run via: python tests/run_tests.py
(or pytest, if installed).
"""
from __future__ import annotations

from types import SimpleNamespace

from modules.lfi_scanner import LFIScanner, _PROBES


def _scanner(fetch):
    s = LFIScanner(SimpleNamespace(timeout=10))
    s._fetch = fetch  # type: ignore[assignment]
    return s


def _passwd_when(predicate):
    """Return a fake _fetch that serves /etc/passwd only when predicate(url)."""
    sent: list[str] = []

    async def fetch(url, *a, **k):
        sent.append(url)
        if predicate(url):
            return 200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"
        return 404, "not found"

    fetch.sent = sent  # type: ignore[attr-defined]
    return fetch


async def test_fires_on_file_content():
    fetch = _passwd_when(lambda u: "etc/passwd" in u and "file=" in u)
    vulns = await _scanner(fetch).run(["http://t/view.php?file=home"])
    assert len(vulns) >= 1, "expected an LFI finding on real passwd content"
    v = vulns[0]
    assert v.vuln_type == "path_traversal_lfi"
    assert v.severity == "high"
    assert v.cwe_id == "CWE-22"
    assert v.parameter == "file"


async def test_payload_injected_raw():
    """urlencode would turn ../ into ..%2F and double-encode %2f; the module must
    send the payload bytes literally, and keep sibling params intact."""
    fetch = _passwd_when(lambda u: "etc/passwd" in u and "file=" in u)
    await _scanner(fetch).run(["http://t/view.php?file=home&id=7"])
    hit = [u for u in fetch.sent if "passwd" in u][0]
    assert "../" in hit, "plain traversal must stay literal, not percent-encoded"
    assert "%252f" not in hit, "pre-encoded variant must not be double-encoded"
    assert "id=7" in hit, "sibling parameter must be preserved"


async def test_echo_only_is_not_a_finding():
    """An app that reflects the payload but returns no file content → 0 findings."""
    async def echo(url, *a, **k):
        return 200, "you requested: " + url
    vulns = await _scanner(echo).run(["http://t/p?file=x"])
    assert vulns == [], "reflected payload must not false-positive"


async def test_windows_winini_marker():
    async def fetch(url, *a, **k):
        if "win.ini" in url:
            return 200, "; for 16-bit app support\n[extensions]\n[fonts]"
        return 404, "nf"
    vulns = await _scanner(fetch).run(["http://t/d?page=main"])
    assert any(v.vuln_type == "path_traversal_lfi" for v in vulns)


async def test_php_filter_source_disclosure():
    # base64 of "<?php ..." starts with PD9waHA
    async def fetch(url, *a, **k):
        if "php://filter" in url:
            return 200, "PD9waHAgZWNobyAnaGknOw=="
        return 404, "nf"
    vulns = await _scanner(fetch).run(["http://t/d?file=home"])
    assert any(v.vuln_type == "path_traversal_lfi" for v in vulns)


async def test_appends_params_when_none_present():
    """A URL with no file-ish param still gets probed via appended params."""
    fetch = _passwd_when(lambda u: "etc/passwd" in u)
    vulns = await _scanner(fetch).run(["http://t/index"])
    assert len(vulns) >= 1, "expected a finding via an appended file-ish param"


def test_probes_marker_safe():
    """No probe's marker may match its own payload (would echo-FP)."""
    import re
    for p in _PROBES:
        rx = re.compile(p["marker"])
        for payload in p["payloads"]:
            assert not rx.search(payload), f"marker matches payload in {p['os']}"
