#!/usr/bin/env python3
"""Strict fail-closed verifier for TLAPS (`tlapm`) proof runs.

Verifies BOTH:
1. Process exit status is strictly 0.
2. Output log contains `"All <N> obligations proved"` with `N > 0` and no
   unproved/failed obligation diagnostics.

Exits non-zero on any mismatch so `run_tlapm.sh` never fails open.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ALL_PROVED_RE = re.compile(r"All\s+(\d+)\s+obligations?\s+proved")
FAILURE_MARKERS = (
    re.compile(r"\bobligations?\s+failed\b", re.IGNORECASE),
    re.compile(r"\bunproved\b", re.IGNORECASE),
    re.compile(r"\[ERROR\]", re.IGNORECASE),
)


def verify_tlapm_output(exit_code: int, log_text: str) -> tuple[bool, str]:
    """Return `(ok, message)` for a TLAPS proof run."""
    if exit_code != 0:
        return False, f"tlapm exited with non-zero status {exit_code}"

    matches = ALL_PROVED_RE.findall(log_text)
    if not matches:
        return False, "tlapm exited 0 but log is missing 'All <N> obligations proved' confirmation"

    proved_counts = [int(m) for m in matches]
    if any(count <= 0 for count in proved_counts):
        return False, f"tlapm reported non-positive proved obligation count: {proved_counts}"

    for marker in FAILURE_MARKERS:
        found = marker.search(log_text)
        if found:
            return False, f"tlapm log contains failure/unproved marker: {found.group(0)!r}"

    return True, f"All {proved_counts[-1]} obligations proved"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strict fail-closed verifier for TLAPS (tlapm) proof exit status and output log."
    )
    parser.add_argument(
        "--exit-code", type=int, required=True, help="Exit status returned by tlapm."
    )
    parser.add_argument("--log", type=Path, required=True, help="Path to tlapm output log file.")
    args = parser.parse_args(argv)

    if not args.log.is_file():
        print(f"[FAIL] tlapm log file missing: {args.log}", file=sys.stderr)
        return 1

    log_text = args.log.read_text(encoding="utf-8", errors="replace")
    ok, message = verify_tlapm_output(args.exit_code, log_text)
    if ok:
        print(f"[OK] {message}")
        print("     SpecSafety is machine-checked: THEOREM, non-bounded.")
        return 0

    print(f"[FAIL] Strict TLAPS proof verification failed: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
