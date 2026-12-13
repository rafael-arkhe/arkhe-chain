#!/usr/bin/env python3
"""Verify that formal Python proof dependencies are strictly hash-pinned.

Checks:
1. `formal/requirements-proofs.lock` exists, pins `z3-solver` and `numpy` with
   exact `==` versions, and attaches `--hash=sha256:<64-hex>` to every package.
2. `.github/workflows/formal.yml` installs exclusively from
   `formal/requirements-proofs.lock` with `--require-hashes` and contains no
   unpinned `pip install z3-solver` / `pip install numpy` commands.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
LOCKFILE_REL = "formal/requirements-proofs.lock"
FORMAL_WORKFLOW_REL = ".github/workflows/formal.yml"
REQUIRED_PACKAGES = frozenset({"z3-solver", "numpy"})

PINNED_PKG_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)$")
SHA256_HASH_RE = re.compile(r"^--hash=sha256:([0-9a-f]{64})$")


def validate_lockfile(lockfile_path: Path) -> list[str]:
    errors: list[str] = []
    if not lockfile_path.is_file():
        return [f"Missing formal proof lockfile: {lockfile_path}"]

    raw_lines = lockfile_path.read_text(encoding="utf-8").splitlines()
    logical_entries: list[str] = []
    buf: list[str] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if buf:
                logical_entries.append(" ".join(buf))
                buf = []
            continue
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].strip())
        else:
            buf.append(stripped)
            logical_entries.append(" ".join(buf))
            buf = []
    if buf:
        logical_entries.append(" ".join(buf))

    if not logical_entries:
        return [f"Formal proof lockfile is empty: {lockfile_path}"]

    seen_packages: set[str] = set()
    for idx, entry in enumerate(logical_entries, start=1):
        tokens = entry.split()
        pkg_spec = tokens[0]
        match = PINNED_PKG_RE.match(pkg_spec)
        if not match:
            errors.append(
                f"{lockfile_path}: entry #{idx} is not strictly version-pinned (`pkg==ver`): {pkg_spec!r}"
            )
            continue
        pkg_name = match.group(1).lower()
        seen_packages.add(pkg_name)
        hash_tokens = tokens[1:]
        if not hash_tokens:
            errors.append(f"{lockfile_path}: package {pkg_spec!r} has no --hash=sha256:... entries")
            continue
        for tok in hash_tokens:
            if not SHA256_HASH_RE.match(tok):
                errors.append(
                    f"{lockfile_path}: package {pkg_spec!r} has invalid hash token {tok!r}"
                )

    missing = sorted(REQUIRED_PACKAGES - seen_packages)
    if missing:
        errors.append(
            f"{lockfile_path}: missing required formal proof package(s): {', '.join(missing)}"
        )

    return errors


def validate_formal_workflow(workflow_path: Path) -> list[str]:
    errors: list[str] = []
    if not workflow_path.is_file():
        return [f"Missing formal workflow: {workflow_path}"]

    text = workflow_path.read_text(encoding="utf-8")
    if "--require-hashes" not in text or LOCKFILE_REL not in text:
        errors.append(
            f"{workflow_path}: must install Python proof dependencies via `--require-hashes` from `{LOCKFILE_REL}`"
        )
    if re.search(r"pip\s+install[^\n]*(?:z3-solver|numpy)", text):
        errors.append(f"{workflow_path}: unpinned `pip install` of z3-solver/numpy is forbidden")
    if re.search(r"pip\s+install\s+--upgrade\s+pip", text):
        errors.append(f"{workflow_path}: unpinned `pip install --upgrade pip` is forbidden")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify hash-pinned formal proof Python lockfile and formal.yml."
    )
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Repository root directory."
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    errors: list[str] = []
    errors.extend(validate_lockfile(root / LOCKFILE_REL))
    errors.extend(validate_formal_workflow(root / FORMAL_WORKFLOW_REL))

    if errors:
        print(
            f"FAIL: Formal lockfile verification failed ({len(errors)} error(s)):", file=sys.stderr
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: Formal proof lockfile ({LOCKFILE_REL}) and {FORMAL_WORKFLOW_REL} are strictly hash-pinned."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
