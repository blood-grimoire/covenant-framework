"""Run every conformance suite and aggregate the result.

Usage: python3 tests/run_all.py
Exit code 0 only if every suite passes. Tallies are read from the
suites' own reports; nothing here asserts on their behalf.
"""

import os
import subprocess
import sys

SUITES = [
    "test_fixtures",
    "test_lifecycle",
    "test_acceptance",
    "test_freshness",
    "test_verifier",
    "test_demo",
    "test_separation",
]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    failed = []
    for name in SUITES:
        proc = subprocess.run([sys.executable, os.path.join(here, name + ".py")],
                              capture_output=True, text=True)
        headline = proc.stdout.splitlines()[0] if proc.stdout else "(no output)"
        print(f"{name}: exit {proc.returncode} :: {headline}")
        if proc.returncode != 0:
            failed.append(name)
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
    if failed:
        print(f"RUN_ALL: FAIL ({', '.join(failed)})")
        return 1
    print("RUN_ALL: all suites pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
