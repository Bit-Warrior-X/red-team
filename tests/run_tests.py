#!/usr/bin/env python3
"""Zero-dependency test runner for RedScanner's offline suite.

Discovers test_*.py in this directory, runs every test_* function (awaiting the
async ones), and exits non-zero if any fail. Works without pytest; if pytest is
installed you can also just run `pytest tests/`.

    python tests/run_tests.py            # all suites
    python tests/run_tests.py lfi        # only files matching a substring
"""
from __future__ import annotations

import asyncio
import importlib
import inspect
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _discover(filter_sub: str | None):
    for path in sorted(Path(__file__).resolve().parent.glob("test_*.py")):
        if filter_sub and filter_sub not in path.stem:
            continue
        mod = importlib.import_module(f"tests.{path.stem}")
        for name, fn in sorted(vars(mod).items()):
            if name.startswith("test_") and callable(fn):
                yield f"{path.stem}.{name}", fn


def main() -> int:
    filter_sub = sys.argv[1] if len(sys.argv) > 1 else None
    passed = failed = 0
    failures: list[str] = []
    for label, fn in _discover(filter_sub):
        try:
            if inspect.iscoroutinefunction(fn):
                asyncio.run(fn())
            else:
                fn()
            passed += 1
            print(f"  PASS  {label}")
        except Exception:
            failed += 1
            failures.append(label)
            print(f"  FAIL  {label}")
            traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    for f in failures:
        print(f"  - {f}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
