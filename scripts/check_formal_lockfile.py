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

ADR_KOTLIN_EXCEPTION_REL = "docs/adr/ADR-033-admissao-excepcional-kotlin-mobile-android.md"
ALLOWED_KOTLIN_MOBILE_PATHS = frozenset(
    {
        "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainActivity.kt",
        "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainApplication.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/attestation/StrongBoxAttestation.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/mmr/LocalMmr.kt",
        "p2p/mobile/app/src/main/java/space/arkhe/mobile/wer/MobileWerManager.kt",
    }
)
EXCLUDED_LANGUAGE_EXTENSIONS: dict[str, str] = {
    ".jl": "Julia",
    ".r": "R",
    ".rmd": "R",
    ".java": "Java",
    ".kt": "Kotlin",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".ml": "OCaml",
    ".mli": "OCaml",
    ".scala": "Scala",
    ".sc": "Scala",
}
EXCLUDED_LANGUAGE_ADR_ALLOWLISTS: dict[str, tuple[str, frozenset[str]]] = {
    "Kotlin": (ADR_KOTLIN_EXCEPTION_REL, ALLOWED_KOTLIN_MOBILE_PATHS),
}
LANG_INVENTORY_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "vendor",
        "archive",
        "__pycache__",
        ".quadratic-agi",
    }
)
LANG_I06_SKIP_PREFIXES = (
    "cognition/arkhe-main/DeepInfer-main/",
    "packaging/skills/claims-ledger-workspace/",
)
GO_MOD_REQUIRE_RE = re.compile(r"^\s*require(?:\s+\(|\s+\S+\s+v\S+)")
PINNED_PKG_WITH_EXTRAS_RE = re.compile(
    r"^([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?)==([A-Za-z0-9_.+-]+)$"
)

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


def _is_skipped_lang_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(part in LANG_INVENTORY_SKIP_DIRS for part in parts[:-1]):
        return True
    return any(rel_posix.startswith(prefix) for prefix in LANG_I06_SKIP_PREFIXES)


def _go_mod_has_requires(go_mod_path: Path) -> bool:
    in_require_block = False
    for raw in go_mod_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            return True
        if line == "require (" or line.startswith("require ("):
            in_require_block = True
            continue
        if GO_MOD_REQUIRE_RE.match(line):
            return True
    return False


def validate_python_requirements_hashes(req_path: Path, rel_path: str) -> list[str]:
    """Validate that every entry in a requirements*.txt file is pinned and SHA-256 hashed."""
    errors: list[str] = []
    raw_lines = req_path.read_text(encoding="utf-8", errors="replace").splitlines()
    logical_entries: list[tuple[int, str]] = []
    buf: list[str] = []
    entry_start = 1

    for lineno, raw in enumerate(raw_lines, start=1):
        code_only = raw.split("#", 1)[0].strip()
        if not code_only:
            if buf:
                logical_entries.append((entry_start, " ".join(buf)))
                buf = []
            continue
        if not buf:
            entry_start = lineno
        if code_only.endswith("\\"):
            buf.append(code_only[:-1].strip())
        else:
            buf.append(code_only)
            logical_entries.append((entry_start, " ".join(buf)))
            buf = []
    if buf:
        logical_entries.append((entry_start, " ".join(buf)))

    for lineno, entry in logical_entries:
        tokens = entry.split()
        if not tokens:
            continue
        if tokens[0].startswith("-"):
            errors.append(
                f"{rel_path}:{lineno}: unhashed pip directive `{tokens[0]}` violates LANG-I06"
            )
            continue
        first_hash_idx = next(
            (i for i, tok in enumerate(tokens) if tok.startswith("--hash=")),
            None,
        )
        if first_hash_idx is None:
            errors.append(
                f"{rel_path}:{lineno}: requirement `{tokens[0]}` missing `--hash=sha256:...` (LANG-I06)"
            )
            continue
        spec_part = " ".join(tokens[:first_hash_idx]).split(";", 1)[0].strip()
        if not PINNED_PKG_WITH_EXTRAS_RE.match(spec_part):
            errors.append(
                f"{rel_path}:{lineno}: requirement `{spec_part}` is not strictly version-pinned (`pkg==ver`)"
            )
            continue
        for tok in tokens[first_hash_idx:]:
            if not SHA256_HASH_RE.match(tok):
                errors.append(
                    f"{rel_path}:{lineno}: package `{spec_part}` has invalid hash token {tok!r}"
                )
    return errors


def validate_lang_inventory_and_lockfiles(root: Path) -> list[str]:
    """Validate LANG-001..015 (9 excluded languages + ADR-033 allowlist) and F6/LANG-I06 lockfiles."""
    errors: list[str] = []
    found_adr_languages: dict[tuple[str, str], list[str]] = {}

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_posix = path.relative_to(root).as_posix()
        if _is_skipped_lang_path(rel_posix):
            continue

        suffix_lower = path.suffix.lower()
        if suffix_lower in EXCLUDED_LANGUAGE_EXTENSIONS:
            lang_name = EXCLUDED_LANGUAGE_EXTENSIONS[suffix_lower]
            adr_entry = EXCLUDED_LANGUAGE_ADR_ALLOWLISTS.get(lang_name)
            if adr_entry is not None:
                adr_rel, allowed_paths = adr_entry
                found_adr_languages.setdefault((lang_name, adr_rel), []).append(rel_posix)
                if rel_posix not in allowed_paths:
                    errors.append(
                        f"LANG-001..015 violation: unregistered {lang_name} file `{rel_posix}` "
                        "(outside ADR-033 isolated mobile Android allowlist)"
                    )
            else:
                errors.append(
                    f"LANG-001..015 violation: excluded language {lang_name} file `{rel_posix}` "
                    f"({suffix_lower}) is forbidden without a formal ADR allowlist"
                )
        elif path.name == "go.mod":
            go_sum = path.with_name("go.sum")
            if not go_sum.is_file():
                errors.append(
                    f"LANG-I06 violation: Go module `{rel_posix}` is missing sibling `go.sum`"
                )
            elif (
                _go_mod_has_requires(path)
                and not go_sum.read_text(encoding="utf-8", errors="replace").strip()
            ):
                errors.append(
                    f"LANG-I06 violation: `{go_sum.relative_to(root).as_posix()}` is empty "
                    f"while `{rel_posix}` declares `require` directives"
                )
        elif path.name.startswith("requirements") and path.suffix == ".txt":
            errors.extend(validate_python_requirements_hashes(path, rel_posix))

    for (lang_name, adr_rel), matched_paths in sorted(found_adr_languages.items()):
        if not (root / adr_rel).is_file():
            errors.append(
                f"LANG-001..015 violation: {lang_name} files present ({len(matched_paths)}) but "
                f"`{adr_rel}` is missing"
            )

    if (root / "pyproject.toml").is_file() and not (root / "uv.lock").is_file():
        errors.append(
            "LANG-I06 violation: root `pyproject.toml` present without versioned `uv.lock`"
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify hash-pinned formal proof lockfile, LANG-001..015 inventory, and LANG-I06 lockfiles."
    )
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Repository root directory."
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    errors: list[str] = []
    errors.extend(validate_lockfile(root / LOCKFILE_REL))
    errors.extend(validate_formal_workflow(root / FORMAL_WORKFLOW_REL))
    errors.extend(validate_lang_inventory_and_lockfiles(root))

    if errors:
        print(
            f"FAIL: Lockfile & LANG-001..015/LANG-I06 verification failed ({len(errors)} error(s)):",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: Formal proof lockfile ({LOCKFILE_REL}), {FORMAL_WORKFLOW_REL}, "
        "LANG-001..015 inventory, and LANG-I06 lockfiles are compliant."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
