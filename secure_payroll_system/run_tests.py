"""run_tests.py - run the whole automated test suite and save the real output.

    python run_tests.py            run everything, save evidence/01_test_results/
    python run_tests.py -q         quieter console output

Equivalent without the saved report:  python -m unittest discover -s tests -v
"""
from __future__ import annotations

import io
import platform
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class _Tee(io.TextIOBase):
    def __init__(self, *streams):
        self._streams = streams

    def write(self, text: str) -> int:
        for stream in self._streams:
            stream.write(text)
            stream.flush()
        return len(text)


def main(argv: list[str]) -> int:
    verbosity = 1 if "-q" in argv else 2
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    buffer = io.StringIO()
    started = time.time()
    result = unittest.TextTestRunner(stream=_Tee(sys.stderr, buffer),
                                     verbosity=verbosity).run(suite)
    duration = time.time() - started

    passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)
    header = [
        "Secure Payroll System - automated test results",
        f"Generated : {datetime.now(timezone.utc).isoformat(timespec='seconds')} by "
        "run_tests.py (genuine unittest output, not edited)",
        f"Platform  : {platform.platform()}, Python {platform.python_version()}",
        f"Summary   : {result.testsRun} tests run, {passed} passed, "
        f"{len(result.failures)} failed, {len(result.errors)} errors, "
        f"{len(result.skipped)} skipped, {duration:.1f} seconds",
        f"Outcome   : {'ALL TESTS PASSED' if result.wasSuccessful() else 'FAILURES PRESENT'}",
        "=" * 78, "",
    ]
    target = ROOT / "evidence" / "01_test_results"
    target.mkdir(parents=True, exist_ok=True)
    report = target / "unittest_results.txt"
    report.write_text("\n".join(header) + buffer.getvalue(), encoding="utf-8")
    print(f"\n{header[3]}\n{header[4]}\nSaved: {report.relative_to(ROOT)}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
