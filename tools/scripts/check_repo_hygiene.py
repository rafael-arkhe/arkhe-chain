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
import hashlib
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath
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

RULE_REGEX_DOLLAR_MATCH = "regex-dollar-match"
REGEX_DOLLAR_GUARD_DIR_NAMES: frozenset[str] = frozenset({"ledger_v0616", "aaca_ledger"})
REGEX_DOLLAR_GUARD_RECOVERY_PREFIX = "orch_m1_m4_recovery_"
SOFTSPACE2_MANIFEST_REL_PATH = "docs/contracts/SOFTSPACE2-MANIFEST.sha256"
SOFTSPACE2_RESEAL_COMMAND = "python3 scripts/source_manifest.py --scope softspace2 --write"
_HEX_LOWER_CHARS: frozenset[str] = frozenset("0123456789abcdef")

# SSOT: rafael-arkhe/arkhe-os:docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json
# Classes A-D (LANG-001..015); IMPLEMENTATION = NOT_AUTHORIZED, PARSERS = NOT_AUTHORIZED, FREEZE = NOT_AUTHORIZED.
CANONICAL_LANGUAGE_INVENTORY: dict[str, tuple[str, frozenset[str]]] = {
    "LANG-001": ("Go", frozenset({".go"})),
    "LANG-002": ("Rust", frozenset({".rs"})),
    "LANG-003": ("Python", frozenset({".py", ".pyi"})),
    "LANG-004": ("Lean 4", frozenset({".lean"})),
    "LANG-005": ("C", frozenset({".c", ".h"})),
    "LANG-006": ("C++", frozenset({".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx"})),
    "LANG-007": ("TypeScript", frozenset({".ts", ".tsx", ".mts", ".cts"})),
    "LANG-008": ("SQL", frozenset({".sql"})),
    "LANG-009": ("SystemVerilog", frozenset({".sv", ".svh"})),
    "LANG-010": ("Solidity", frozenset({".sol"})),
    "LANG-011": ("Assembly", frozenset({".s", ".asm"})),
    "LANG-012": ("Nix", frozenset({".nix"})),
    "LANG-013": ("HCL", frozenset({".hcl", ".tf", ".tfvars"})),
    "LANG-014": ("Bash", frozenset({".sh", ".bash"})),
    "LANG-015": ("CUDA C++", frozenset({".cu", ".cuh"})),
}

CANONICAL_LANGUAGE_EXTENSIONS: frozenset[str] = frozenset(
    ext for _, exts in CANONICAL_LANGUAGE_INVENTORY.values() for ext in exts
)

# Legitimate auxiliary/domain DSL extensions present in the repository outside LANG-001..015.
# Must never include any of the 9 excluded languages (e.g. Kotlin .kt/.kts).
AUXILIARY_NON_BASELINE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".bat",
        ".cairo",
        ".cjs",
        ".cls",
        ".cs",
        ".css",
        ".gd",
        ".gradle",
        ".html",
        ".ino",
        ".js",
        ".mjs",
        ".php",
        ".pl",
        ".pro",
        ".prolog",
        ".proto",
        ".ps1",
        ".qasm",
        ".rego",
        ".rhai",
        ".scad",
        ".shader",
        ".tcl",
        ".tla",
        ".trigger",
        ".v",
        ".vhd",
    }
)

MONITORED_OUT_OF_INVENTORY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".R",
        ".ada",
        ".clj",
        ".cob",
        ".cr",
        ".dart",
        ".erl",
        ".ex",
        ".exs",
        ".f90",
        ".fs",
        ".groovy",
        ".hrl",
        ".hs",
        ".java",
        ".jl",
        ".kt",
        ".kts",
        ".lhs",
        ".lua",
        ".ml",
        ".mli",
        ".nim",
        ".pas",
        ".r",
        ".rb",
        ".rmd",
        ".sc",
        ".scala",
        ".swift",
        ".vb",
        ".zig",
    }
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
) -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    """Load (zero_byte, forbidden_dir, forbidden_artifact, unsafe_pickle, lang_inventory) allowlists."""
    zero_byte: set[str] = set()
    forbidden_dir: set[str] = set()
    forbidden_artifact: set[str] = set()
    unsafe_pickle: set[str] = set()
    lang_inventory: set[str] = set()
    if allowlist_path is None or not allowlist_path.is_file():
        return frozenset(), frozenset(), frozenset(), frozenset(), frozenset()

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
        elif line.startswith("lang-inventory:"):
            lang_inventory.add(line.removeprefix("lang-inventory:").strip())
        else:
            zero_byte.add(line)

    return (
        frozenset(zero_byte),
        frozenset(forbidden_dir),
        frozenset(forbidden_artifact),
        frozenset(unsafe_pickle),
        frozenset(lang_inventory),
    )


def _sibling_posix_path(rel: str, sibling_name: str) -> str:
    parent = PurePosixPath(rel).parent
    return sibling_name if str(parent) == "." else str(parent / sibling_name)


def go_mod_has_external_requires(go_mod_path: Path) -> bool:
    """Return True if a go.mod file declares at least one external require entry."""
    try:
        lines = go_mod_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return True

    in_require_block = False
    for raw_line in lines:
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            if line.endswith(")"):
                in_require_block = False
                line = line[:-1].strip()
                if not line:
                    continue
            return True
        if line == "require (" or (line.startswith("require") and "(" in line):
            after_paren = line.split("(", 1)[1].strip()
            if ")" in after_paren:
                inner = after_paren.split(")", 1)[0].strip()
                if inner:
                    return True
            else:
                in_require_block = True
                if after_paren:
                    return True
        elif line.startswith(("require ", "require\t")):
            rest = line[len("require") :].strip()
            if rest:
                return True
    return False


def _is_stdlib_only_go_sum(root: Path, rel: str, tracked_set: frozenset[str]) -> bool:
    """Return True if ``rel`` is a tracked ``go.sum`` adjacent to a stdlib-only ``go.mod``."""
    if PurePosixPath(rel).name != "go.sum":
        return False
    sibling_mod = _sibling_posix_path(rel, "go.mod")
    if sibling_mod not in tracked_set:
        return False
    go_mod_path = root / sibling_mod
    if not go_mod_path.is_file():
        return False
    return not go_mod_has_external_requires(go_mod_path)


def find_missing_go_sums(root: Path, files: list[str]) -> list[tuple[str, str]]:
    """Return ``(go_mod_rel, reason)`` for every tracked ``go.mod`` lacking a valid sibling ``go.sum``."""
    tracked_set = frozenset(files)
    violations: list[tuple[str, str]] = []
    for rel in files:
        if PurePosixPath(rel).name != "go.mod":
            continue
        sibling_sum = _sibling_posix_path(rel, "go.sum")
        if sibling_sum not in tracked_set:
            violations.append(
                (rel, f"FAIL_CLOSED: go.mod sem go.sum adjacente rastreado ({sibling_sum})")
            )
            continue
        go_sum_path = root / sibling_sum
        if not go_sum_path.is_file():
            violations.append(
                (rel, f"FAIL_CLOSED: go.sum adjacente ausente em disco ({sibling_sum})")
            )
            continue
        go_mod_path = root / rel
        if go_mod_has_external_requires(go_mod_path):
            try:
                content = go_sum_path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):
                content = ""
            if not content:
                violations.append(
                    (
                        rel,
                        f"FAIL_CLOSED: go.sum vazio para go.mod com dependências externas ({sibling_sum})",
                    )
                )
    return violations


def find_polyglot_inventory_drift(
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Return ``(rel_path, reason)`` for tracked files outside LANG-001..015 or stale allowlist entries."""
    tracked_set = frozenset(files)
    violations: list[tuple[str, str]] = []
    for rel in files:
        ext = PurePosixPath(rel).suffix.lower()
        if (
            ext in MONITORED_OUT_OF_INVENTORY_EXTENSIONS
            and ext not in CANONICAL_LANGUAGE_EXTENSIONS
            and rel not in allowlist
        ):
            violations.append(
                (
                    rel,
                    f"FAIL_CLOSED: extensão {ext!r} fora do inventário canônico LANG-001..015 "
                    f"(reconcilie em {DEFAULT_ALLOWLIST_FILE} com `lang-inventory:{rel}` ou remova o desvio)",
                )
            )
    for entry in sorted(allowlist):
        if entry not in tracked_set:
            violations.append(
                (
                    entry,
                    "FAIL_CLOSED: entrada `lang-inventory:` obsoleta em "
                    f"{DEFAULT_ALLOWLIST_FILE} (arquivo não rastreado)",
                )
            )
    return violations


def find_zero_byte_files(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    """Return (offending_paths, allowlisted_paths) among tracked regular files."""
    offending: list[str] = []
    allowlisted: list[str] = []
    tracked_set = frozenset(files)

    for rel in files:
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            size = full.stat().st_size
        except OSError:
            continue
        if size == 0:
            if (
                Path(rel).name == "__init__.py"
                or rel in allowlist
                or _is_stdlib_only_go_sum(root, rel, tracked_set)
            ):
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


def is_regex_dollar_guard_target(rel_posix: str) -> bool:
    """Return True if ``rel_posix`` is in the ledger/verification AST regex guard scope."""
    if not rel_posix.endswith(".py"):
        return False
    parts = tuple(p for p in rel_posix.split("/") if p)
    if not parts:
        return False
    filename = parts[-1]
    if filename.startswith("test_") or filename.endswith("_test.py"):
        return False
    if any(part in REGEX_DOLLAR_GUARD_DIR_NAMES for part in parts[:-1]):
        return True
    if len(parts) == 2 and parts[0] == "scripts" and filename.startswith("verify_"):
        return True
    if filename.startswith(REGEX_DOLLAR_GUARD_RECOVERY_PREFIX):
        return True
    return False


def _ends_with_unescaped_dollar(pattern: str) -> bool:
    if not pattern.endswith("$"):
        return False
    backslashes = 0
    idx = len(pattern) - 2
    while idx >= 0 and pattern[idx] == "\\":
        backslashes += 1
        idx -= 1
    return (backslashes % 2) == 0


def _expr_has_multiline_flag(node: ast.AST | None, re_aliases: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _expr_has_multiline_flag(node.left, re_aliases) or _expr_has_multiline_flag(
            node.right, re_aliases
        )
    if isinstance(node, ast.Attribute):
        return (
            isinstance(node.value, ast.Name)
            and node.value.id in re_aliases
            and node.attr in {"MULTILINE", "M"}
        )
    if isinstance(node, ast.Name):
        return node.id in {"MULTILINE", "M"}
    return False


def _extract_anchored_dollar_pattern(arg: ast.AST) -> str | None:
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        pat = arg.value
        if pat.startswith("^") and _ends_with_unescaped_dollar(pat):
            return pat
        return None
    if isinstance(arg, ast.JoinedStr) and arg.values:
        first = arg.values[0]
        last = arg.values[-1]
        if (
            isinstance(first, ast.Constant)
            and isinstance(first.value, str)
            and first.value.startswith("^")
            and isinstance(last, ast.Constant)
            and isinstance(last.value, str)
            and _ends_with_unescaped_dollar(last.value)
        ):
            return f"{first.value}...{last.value}"
    return None


def _is_re_compile_call(
    call: ast.Call,
    re_aliases: set[str],
    compile_aliases: set[str],
) -> bool:
    if isinstance(call.func, ast.Attribute):
        return (
            isinstance(call.func.value, ast.Name)
            and call.func.value.id in re_aliases
            and call.func.attr == "compile"
        )
    if isinstance(call.func, ast.Name):
        return call.func.id in compile_aliases
    return False


def _extract_vulnerable_compile_pattern(
    call: ast.Call,
    re_aliases: set[str],
    compile_aliases: set[str],
) -> str | None:
    if not _is_re_compile_call(call, re_aliases, compile_aliases):
        return None
    pattern_arg: ast.AST | None = call.args[0] if call.args else None
    flags_arg: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "pattern" and pattern_arg is None:
            pattern_arg = kw.value
        elif kw.arg == "flags":
            flags_arg = kw.value
    if pattern_arg is None:
        return None
    if _expr_has_multiline_flag(flags_arg, re_aliases):
        return None
    return _extract_anchored_dollar_pattern(pattern_arg)


def find_unsafe_regex_dollar_match_in_source(
    source: str,
    *,
    filename: str = "<unknown>",
) -> list[tuple[int, str]]:
    """Return ``(lineno, rule)`` violations for ``re.compile(r\"^...$\")`` combined with ``.match()``."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [(exc.lineno or 1, f"{RULE_REGEX_DOLLAR_MATCH}:syntax-error")]

    re_aliases: set[str] = {"re"}
    compile_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re":
                    re_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                if alias.name == "compile":
                    compile_aliases.add(alias.asname or alias.name)

    anchored_vars: dict[str, tuple[int, str]] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            pat = _extract_vulnerable_compile_pattern(node.value, re_aliases, compile_aliases)
            if pat is not None:
                anchored_vars[node.targets[0].id] = (node.lineno, pat)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            pat = _extract_vulnerable_compile_pattern(node.value, re_aliases, compile_aliases)
            if pat is not None:
                anchored_vars[node.target.id] = (node.lineno, pat)

    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "match"
        ):
            continue
        target = node.func.value
        if isinstance(target, ast.Name) and target.id in anchored_vars:
            def_line, _pat = anchored_vars[target.id]
            hits.append((node.lineno, f"{RULE_REGEX_DOLLAR_MATCH}:{target.id}@L{def_line}"))
        elif isinstance(target, ast.Call):
            pat = _extract_vulnerable_compile_pattern(target, re_aliases, compile_aliases)
            if pat is not None:
                hits.append((node.lineno, f"{RULE_REGEX_DOLLAR_MATCH}:inline"))

    hits.sort()
    return hits


def find_unsafe_regex_dollar_match(
    root: Path,
    files: list[str],
) -> list[tuple[str, int, str]]:
    """Return ``(rel_path, lineno, rule)`` violations for scoped Python ledger/verification files."""
    violations: list[tuple[str, int, str]] = []
    for rel in files:
        if not is_regex_dollar_guard_target(rel):
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            source = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            violations.append((rel, 1, f"{RULE_REGEX_DOLLAR_MATCH}:read-error"))
            continue
        for lineno, rule in find_unsafe_regex_dollar_match_in_source(source, filename=rel):
            violations.append((rel, lineno, rule))
    return violations


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_softspace2_manifest_integrity(repo_root: Path) -> list[tuple[str, str]]:
    """Validate SHA-256 digests recorded in ``docs/contracts/SOFTSPACE2-MANIFEST.sha256``.

    Returns an empty list when the manifest file is not present in ``repo_root``.
    """
    root_resolved = repo_root.resolve()
    manifest_path = (root_resolved / SOFTSPACE2_MANIFEST_REL_PATH).resolve()
    if not manifest_path.is_file():
        return []
    if not manifest_path.is_relative_to(root_resolved):
        return [
            (
                SOFTSPACE2_MANIFEST_REL_PATH,
                "FAIL_CLOSED: caminho do manifesto Softspace2 escapa da raiz do repositório",
            )
        ]

    try:
        lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        return [
            (
                SOFTSPACE2_MANIFEST_REL_PATH,
                f"FAIL_CLOSED: erro ao ler manifesto Softspace2 ({exc})",
            )
        ]

    violations: list[tuple[str, str]] = []
    seen: set[str] = set()
    entries = 0
    for lineno, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        if "  " not in raw_line:
            violations.append(
                (
                    SOFTSPACE2_MANIFEST_REL_PATH,
                    f"FAIL_CLOSED: linha malformada no manifesto Softspace2 (linha {lineno})",
                )
            )
            continue
        expected_sha256, rel_path = raw_line.split("  ", 1)
        if len(expected_sha256) != 64 or not all(ch in _HEX_LOWER_CHARS for ch in expected_sha256):
            violations.append(
                (
                    SOFTSPACE2_MANIFEST_REL_PATH,
                    f"FAIL_CLOSED: digest SHA-256 inválido no manifesto Softspace2 (linha {lineno})",
                )
            )
            continue
        if rel_path in seen:
            violations.append(
                (
                    rel_path,
                    f"FAIL_CLOSED: entrada duplicada em {SOFTSPACE2_MANIFEST_REL_PATH}",
                )
            )
            continue
        seen.add(rel_path)
        entries += 1

        target = (root_resolved / rel_path).resolve()
        if not target.is_relative_to(root_resolved):
            violations.append(
                (
                    rel_path,
                    f"FAIL_CLOSED: caminho selado escapa da raiz do repositório ({rel_path})",
                )
            )
            continue
        if not target.is_file():
            violations.append(
                (
                    rel_path,
                    f"FAIL_CLOSED: arquivo selado ausente em disco ({rel_path})",
                )
            )
            continue
        try:
            actual_sha256 = _sha256_file(target)
        except OSError as exc:
            violations.append(
                (
                    rel_path,
                    f"FAIL_CLOSED: erro ao calcular SHA-256 de {rel_path} ({exc})",
                )
            )
            continue
        if actual_sha256 != expected_sha256:
            violations.append(
                (
                    rel_path,
                    f"FAIL_CLOSED: drift SHA-256 em {rel_path} "
                    f"(esperado {expected_sha256[:12]}..., atual {actual_sha256[:12]}...)",
                )
            )

    if entries == 0 and not violations:
        violations.append(
            (
                SOFTSPACE2_MANIFEST_REL_PATH,
                f"FAIL_CLOSED: {SOFTSPACE2_MANIFEST_REL_PATH} não contém entradas válidas",
            )
        )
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
    list[tuple[str, str]],
    list[tuple[str, str]],
    int,
    int,
]:
    """Run all hygiene checks and return violations plus scan counts."""
    files = list_tracked_files(root)
    (
        zero_allow,
        dir_allow,
        artifact_allow,
        unsafe_pickle_allow,
        lang_inventory_allow,
    ) = load_allowlist(allowlist_file)
    zero_offending, zero_allowlisted = find_zero_byte_files(root, files, zero_allow)
    dir_offending = find_forbidden_dir_files(files, FORBIDDEN_TOP_LEVEL_DIRS, dir_allow)
    artifact_offending = find_forbidden_artifact_files(files, artifact_allow)
    invalid_submodules = find_invalid_gitmodules(root)
    orphaned_root_rust = find_orphaned_root_rust_files(root, files)
    unsafe_pickle_calls = find_unsafe_pickle_calls(root, files, unsafe_pickle_allow)
    missing_go_sums = find_missing_go_sums(root, files)
    polyglot_inventory_drift = find_polyglot_inventory_drift(files, lang_inventory_allow)
    return (
        zero_offending,
        dir_offending,
        artifact_offending,
        invalid_submodules,
        orphaned_root_rust,
        unsafe_pickle_calls,
        missing_go_sums,
        polyglot_inventory_drift,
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
        missing_go_sums,
        polyglot_inventory_drift,
        total_files,
        total_allowlisted,
    ) = check_repo(root, allowlist_path)
    unsafe_regex_dollar_matches = find_unsafe_regex_dollar_match(root, list_tracked_files(root))
    softspace2_manifest_drift = check_softspace2_manifest_integrity(root)

    if (
        not zero_offending
        and not dir_offending
        and not artifact_offending
        and not invalid_submodules
        and not orphaned_root_rust
        and not unsafe_pickle_calls
        and not missing_go_sums
        and not polyglot_inventory_drift
        and not unsafe_regex_dollar_matches
        and not softspace2_manifest_drift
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

    if missing_go_sums:
        print(
            f"repo hygiene FAILED: found {len(missing_go_sums)} go.mod file(s) without valid go.sum:"
        )
        for rel, reason in missing_go_sums[:20]:
            print(f"::error file={rel}::{reason}")
            print(f"  - {rel}: {reason}")
        if len(missing_go_sums) > 20:
            print(f"  ... and {len(missing_go_sums) - 20} more.")

    if polyglot_inventory_drift:
        print(
            f"repo hygiene FAILED: found {len(polyglot_inventory_drift)} polyglot inventory "
            "drift violation(s) outside LANG-001..015:"
        )
        for rel, reason in polyglot_inventory_drift[:20]:
            print(f"::error file={rel}::{reason}")
            print(f"  - {rel}: {reason}")
        if len(polyglot_inventory_drift) > 20:
            print(f"  ... and {len(polyglot_inventory_drift) - 20} more.")

    if unsafe_regex_dollar_matches:
        print(
            f"repo hygiene FAILED: found {len(unsafe_regex_dollar_matches)} unsafe "
            "regex `$` + `.match()` violation(s) in ledger/verification scope:"
        )
        for rel, lineno, rule in unsafe_regex_dollar_matches[:20]:
            print(
                f"::error file={rel},line={lineno}::FAIL_CLOSED: [{rule}] "
                "re.compile(r\"^...$\") with .match() accepts trailing '\\n'; "
                "use \\A...\\Z and .fullmatch()."
            )
            print(f"  - {rel}:{lineno}: {rule}")
        if len(unsafe_regex_dollar_matches) > 20:
            print(f"  ... and {len(unsafe_regex_dollar_matches) - 20} more.")

    if softspace2_manifest_drift:
        print(
            f"repo hygiene FAILED: found {len(softspace2_manifest_drift)} "
            f"Softspace2 manifest integrity violation(s) in {SOFTSPACE2_MANIFEST_REL_PATH} "
            f"(execute `{SOFTSPACE2_RESEAL_COMMAND}` para resselar):"
        )
        for rel, reason in softspace2_manifest_drift[:20]:
            print(
                f"::error file={rel}::{reason} (ressele executando `{SOFTSPACE2_RESEAL_COMMAND}`)"
            )
            print(f"  - {rel}: {reason}")
        if len(softspace2_manifest_drift) > 20:
            print(f"  ... and {len(softspace2_manifest_drift) - 20} more.")

    return 1


if __name__ == "__main__":
    sys.exit(main())
