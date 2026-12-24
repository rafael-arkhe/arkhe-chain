#!/usr/bin/env python3
"""Repository hygiene guard against zero-byte files, snapshots, mirrors, ephemeral artifacts, and placeholder submodules.

Checks all git-tracked files in the repository and fails with exit code 1 if:
1. Any git-tracked regular file has 0 bytes outside the allowlist (``__init__.py`` is allowed).
2. Any git-tracked file lives under a forbidden top-level directory
   (``output/``, ``aegis-main/``, ``vendor/``, ``arkhe-agi-p2p/``) outside the allowlist.
3. Any git-tracked file matches a forbidden ephemeral artifact pattern
   (``/.next/``, ``/TestResults/``, ``/*.log``, ``/work/*.log``, ``/work/*.stderr``,
   ``/work/*.index``, ``/work/nixpkgs-arkhe-before-*/``, ``/releases/*.bundle``)
   outside the allowlist.
4. ``.gitmodules`` contains a submodule URL pointing to a placeholder domain or owner
   such as ``example`` (for example, ``https://github.com/example/lib.git`` or
   ``https://example.com/...``).
5. Root ``Cargo.toml`` defines a virtual Cargo ``[workspace]`` (without ``[package]``)
   and any git-tracked file lives under root ``src/`` or any git-tracked ``.rs`` file
   lives under root ``tests/`` (including ``tests/common/*.rs``).
6. Any tracked Python file (``.py``) invokes ``pickle.load``, ``pickle.loads``,
   ``joblib.load``, ``torch.load``, or passes ``allow_pickle=True`` outside the
   explicitly audited ``unsafe-pickle:`` allowlist.

Uses only the Python 3 standard library (offline, no external dependencies).

Usage (from repository root):
    python3 tools/scripts/check_repo_hygiene.py
"""

from __future__ import annotations

import argparse
import ast
import configparser
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWLIST_FILE = ".github/repo-hygiene-allowlist.txt"

FORBIDDEN_TOP_LEVEL_DIRS: frozenset[str] = frozenset(
    {
        "output",
        "aegis-main",
        "vendor",
        "arkhe-agi-p2p",
        ".next",
        "TestResults",
    }
)

FORBIDDEN_ARTIFACT_TOP_LEVEL_DIRS: frozenset[str] = frozenset(
    {
        ".next",
        "TestResults",
    }
)

FORBIDDEN_WORK_EXTENSIONS: tuple[str, ...] = (".log", ".stderr", ".index")
FORBIDDEN_WORK_SNAPSHOT_PREFIX = "nixpkgs-arkhe-before-"
FORBIDDEN_RELEASES_EXTENSION = ".bundle"
FORBIDDEN_ARTIFACT_PATTERNS_DESC = (
    "/.next/, /TestResults/, /*.log, /work/*.log, /work/*.stderr, "
    "/work/*.index, /work/nixpkgs-arkhe-before-*/, /releases/*.bundle"
)

PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {
        "example",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
    }
)

PLACEHOLDER_OWNERS: frozenset[str] = frozenset({"example"})

FORBIDDEN_UNSAFE_DESERIALIZATION_CALLS: frozenset[str] = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "dill.load",
        "dill.loads",
        "joblib.load",
        "torch.load",
        "torch.serialization.load",
    }
)

_UNSAFE_DESERIALIZATION_FAST_TOKENS: tuple[str, ...] = (
    "pickle",
    "joblib",
    "torch",
    "dill",
)


def list_tracked_files(root: Path) -> list[str]:
    """Return sorted repository-relative paths of all git-tracked files."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    paths = [p.decode("utf-8") for p in out.split(b"\0") if p]
    return sorted(paths)


def load_allowlist(
    allowlist_path: Path | None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    """Load (zero_byte, forbidden_dir, forbidden_artifact, unsafe_pickle) allowlists."""
    zero_byte: set[str] = set()
    forbidden_dir: set[str] = set()
    forbidden_artifact: set[str] = set()
    unsafe_pickle: set[str] = set()
    if allowlist_path is None or not allowlist_path.is_file():
        return frozenset(), frozenset(), frozenset(), frozenset()

    for raw_line in allowlist_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("zero-byte:"):
            zero_byte.add(line.removeprefix("zero-byte:").strip())
        elif line.startswith("forbidden-dir:"):
            forbidden_dir.add(line.removeprefix("forbidden-dir:").strip())
        elif line.startswith("forbidden-artifact:"):
            forbidden_artifact.add(line.removeprefix("forbidden-artifact:").strip())
        elif line.startswith("unsafe-pickle:"):
            unsafe_pickle.add(line.removeprefix("unsafe-pickle:").strip())
        else:
            zero_byte.add(line)

    return (
        frozenset(zero_byte),
        frozenset(forbidden_dir),
        frozenset(forbidden_artifact),
        frozenset(unsafe_pickle),
    )


def find_zero_byte_files(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    """Return (offending_paths, allowlisted_paths) among tracked regular files."""
    offending: list[str] = []
    allowlisted: list[str] = []

    for rel in files:
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            size = full.stat().st_size
        except OSError:
            continue
        if size == 0:
            if Path(rel).name == "__init__.py" or rel in allowlist:
                allowlisted.append(rel)
            else:
                offending.append(rel)

    return offending, allowlisted


def find_forbidden_dir_files(
    files: list[str],
    forbidden_dirs: frozenset[str] = FORBIDDEN_TOP_LEVEL_DIRS,
    allowlist: frozenset[str] = frozenset(),
) -> list[str]:
    """Return tracked paths located inside forbidden top-level directories."""
    offending: list[str] = []
    for rel in files:
        parts = rel.split("/", 1)
        if len(parts) >= 2 and parts[0] in forbidden_dirs:
            if rel not in allowlist:
                offending.append(rel)
    return offending


def is_forbidden_artifact_path(rel: str) -> bool:
    """Return True if a repository-relative path matches a forbidden ephemeral artifact pattern."""
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in FORBIDDEN_ARTIFACT_TOP_LEVEL_DIRS:
        return True
    if len(parts) == 1 and parts[0].endswith(".log"):
        return True
    if len(parts) == 2 and parts[0] == "work" and parts[1].endswith(FORBIDDEN_WORK_EXTENSIONS):
        return True
    if (
        len(parts) >= 3
        and parts[0] == "work"
        and parts[1].startswith(FORBIDDEN_WORK_SNAPSHOT_PREFIX)
    ):
        return True
    if (
        len(parts) == 2
        and parts[0] == "releases"
        and parts[1].endswith(FORBIDDEN_RELEASES_EXTENSION)
    ):
        return True
    return False


def find_forbidden_artifact_files(
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[str]:
    """Return tracked paths matching forbidden ephemeral artifact patterns."""
    return [rel for rel in files if is_forbidden_artifact_path(rel) and rel not in allowlist]


def is_placeholder_submodule_url(url: str) -> bool:
    """Return True if a .gitmodules URL points to a placeholder host or owner."""
    cleaned = url.strip()
    if not cleaned:
        return True

    host = ""
    path = ""

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        path = parsed.path.lstrip("/")
    elif ":" in cleaned and "@" in cleaned.split(":", 1)[0]:
        # SCP-like syntax: git@github.com:example/lib.git
        user_host, path = cleaned.split(":", 1)
        host = user_host.split("@", 1)[1].lower()
    else:
        return False

    if host in PLACEHOLDER_HOSTS or host.endswith(".example") or host.endswith(".example.com"):
        return True

    first_segment = path.split("/", 1)[0].lower() if path else ""
    if first_segment in PLACEHOLDER_OWNERS:
        return True

    return False


def find_invalid_gitmodules(root: Path) -> list[tuple[str, str]]:
    """Return list of (section, url) pairs in .gitmodules with placeholder URLs."""
    gitmodules = root / ".gitmodules"
    if not gitmodules.is_file():
        return []

    parser = configparser.ConfigParser(interpolation=None)
    parser.read(gitmodules, encoding="utf-8")

    invalid: list[tuple[str, str]] = []
    for section in parser.sections():
        url = parser.get(section, "url", fallback="").strip()
        if is_placeholder_submodule_url(url):
            invalid.append((section, url))
    return invalid


def is_virtual_cargo_workspace(root: Path) -> bool:
    """Return True if root Cargo.toml defines a virtual [workspace] without [package]."""
    cargo_toml = root / "Cargo.toml"
    if not cargo_toml.is_file():
        return False
    try:
        manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return False
    return isinstance(manifest.get("workspace"), dict) and "package" not in manifest


def find_orphaned_root_rust_files(root: Path, files: list[str]) -> list[str]:
    """Return tracked root src/ files or root tests/*.rs files in a virtual Cargo workspace."""
    if not is_virtual_cargo_workspace(root):
        return []

    offending: list[str] = []
    for rel in files:
        parts = rel.split("/")
        if len(parts) >= 2 and parts[0] == "src":
            offending.append(rel)
        elif len(parts) >= 2 and parts[0] == "tests" and rel.endswith(".rs"):
            offending.append(rel)
    return offending


def _resolve_attr_chain(node: ast.AST) -> list[str] | None:
    """Resolve a dotted Name/Attribute expression into its identifier segments."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _resolve_attr_chain(node.value)
        if base is not None:
            return [*base, node.attr]
    return None


def find_unsafe_pickle_calls_in_source(
    source: str,
    filename: str = "<string>",
) -> list[tuple[int, str]]:
    """Return sorted ``(lineno, rule)`` tuples for forbidden unsafe deserialization calls in AST."""
    lowered = source.lower()
    if not any(token in lowered for token in _UNSAFE_DESERIALIZATION_FAST_TOKENS):
        return []

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"

    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)

        chain = _resolve_attr_chain(node.func)
        if chain:
            resolved_head = aliases.get(chain[0], chain[0])
            resolved_full = ".".join([resolved_head, *chain[1:]])
            if resolved_full in FORBIDDEN_UNSAFE_DESERIALIZATION_CALLS:
                violations.append((lineno, resolved_full))

        for kw in node.keywords:
            if (
                kw.arg == "allow_pickle"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                violations.append((lineno, "allow_pickle=True"))

    violations.sort()
    return violations


def find_unsafe_pickle_calls(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, int, str]]:
    """Return ``(rel_path, lineno, rule)`` violations for tracked Python files outside allowlist."""
    violations: list[tuple[str, int, str]] = []
    for rel in files:
        if not rel.endswith(".py") or rel in allowlist:
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            source = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, rule in find_unsafe_pickle_calls_in_source(source, filename=rel):
            violations.append((rel, lineno, rule))
    return violations


def check_repo(
    root: Path,
    allowlist_file: Path | None = None,
) -> tuple[
    list[str],
    list[str],
    list[str],
    list[tuple[str, str]],
    list[str],
    list[tuple[str, int, str]],
    int,
    int,
]:
    """Run all hygiene checks and return violations plus scan counts."""
    files = list_tracked_files(root)
    zero_allow, dir_allow, artifact_allow, unsafe_pickle_allow = load_allowlist(allowlist_file)
    zero_offending, zero_allowlisted = find_zero_byte_files(root, files, zero_allow)
    dir_offending = find_forbidden_dir_files(files, FORBIDDEN_TOP_LEVEL_DIRS, dir_allow)
    artifact_offending = find_forbidden_artifact_files(files, artifact_allow)
    invalid_submodules = find_invalid_gitmodules(root)
    orphaned_root_rust = find_orphaned_root_rust_files(root, files)
    unsafe_pickle_calls = find_unsafe_pickle_calls(root, files, unsafe_pickle_allow)
    return (
        zero_offending,
        dir_offending,
        artifact_offending,
        invalid_submodules,
        orphaned_root_rust,
        unsafe_pickle_calls,
        len(files),
        len(zero_allowlisted),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate repository hygiene (zero-byte files, forbidden dirs, "
            "ephemeral artifacts, .gitmodules, virtual-workspace root Rust files, "
            "unsafe pickle/torch deserialization AST guard)."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help=f"Repository root directory (default: {ROOT}).",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        help=f"Optional allowlist file (default: <root>/{DEFAULT_ALLOWLIST_FILE} if present).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    allowlist_path = args.allowlist.resolve() if args.allowlist else root / DEFAULT_ALLOWLIST_FILE

    (
        zero_offending,
        dir_offending,
        artifact_offending,
        invalid_submodules,
        orphaned_root_rust,
        unsafe_pickle_calls,
        total_files,
        total_allowlisted,
    ) = check_repo(root, allowlist_path)

    if (
        not zero_offending
        and not dir_offending
        and not artifact_offending
        and not invalid_submodules
        and not orphaned_root_rust
        and not unsafe_pickle_calls
    ):
        print(
            f"ok: repo hygiene guard passed ({total_files} tracked file(s) scanned; "
            f"{total_allowlisted} allowlisted zero-byte file(s))."
        )
        return 0

    if zero_offending:
        print(f"repo hygiene FAILED: found {len(zero_offending)} unexempted zero-byte file(s):")
        for rel in zero_offending:
            print(f"::error file={rel}::Unexempted zero-byte tracked file: {rel}")
            print(f"  - {rel}")

    if dir_offending:
        print(
            f"repo hygiene FAILED: found {len(dir_offending)} tracked file(s) in forbidden "
            f"directories ({', '.join(sorted(FORBIDDEN_TOP_LEVEL_DIRS))}):"
        )
        for rel in dir_offending[:20]:
            print(f"::error file={rel}::Tracked file in forbidden directory: {rel}")
            print(f"  - {rel}")
        if len(dir_offending) > 20:
            print(f"  ... and {len(dir_offending) - 20} more.")

    if artifact_offending:
        print(
            f"repo hygiene FAILED: found {len(artifact_offending)} tracked ephemeral artifact(s) "
            f"matching forbidden patterns ({FORBIDDEN_ARTIFACT_PATTERNS_DESC}):"
        )
        for rel in artifact_offending[:20]:
            print(f"::error file={rel}::Tracked forbidden ephemeral artifact: {rel}")
            print(f"  - {rel}")
        if len(artifact_offending) > 20:
            print(f"  ... and {len(artifact_offending) - 20} more.")

    if invalid_submodules:
        print(f"repo hygiene FAILED: found {len(invalid_submodules)} invalid .gitmodules URL(s):")
        for section, url in invalid_submodules:
            print(
                f"::error file=.gitmodules::Placeholder or empty submodule URL in "
                f"[{section}]: {url!r}"
            )
            print(f"  - [{section}] url = {url!r}")

    if orphaned_root_rust:
        print(
            f"repo hygiene FAILED: found {len(orphaned_root_rust)} orphaned root Rust file(s) "
            "in a virtual Cargo workspace (move or edit active crate files under "
            "kernel/arkhe-chain/):"
        )
        for rel in orphaned_root_rust[:20]:
            print(
                f"::error file={rel}::Orphaned root file in virtual Cargo workspace; "
                f"use kernel/arkhe-chain/ instead: {rel}"
            )
            print(f"  - {rel}")
        if len(orphaned_root_rust) > 20:
            print(f"  ... and {len(orphaned_root_rust) - 20} more.")

    if unsafe_pickle_calls:
        print(
            f"repo hygiene FAILED: found {len(unsafe_pickle_calls)} unallowlisted unsafe "
            "pickle/torch deserialization call(s):"
        )
        for rel, lineno, rule in unsafe_pickle_calls[:20]:
            print(
                f"::error file={rel},line={lineno}::FAIL_CLOSED: unallowlisted unsafe "
                f"deserialization call `{rule}` (use safetensors/JSON or audit in "
                f"{DEFAULT_ALLOWLIST_FILE} with `unsafe-pickle:{rel}`)"
            )
            print(f"  - {rel}:{lineno}: {rule}")
        if len(unsafe_pickle_calls) > 20:
            print(f"  ... and {len(unsafe_pickle_calls) - 20} more.")

    return 1


if __name__ == "__main__":
    sys.exit(main())
