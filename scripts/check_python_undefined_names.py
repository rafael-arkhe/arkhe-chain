#!/usr/bin/env python3
"""Static undefined-name checker for governance Python scripts (stdlib only).

Uses Python's built-in `symtable` and `ast` modules to detect undefined global
symbol references (equivalent to Ruff `F821`) without requiring external tools
or network downloads.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import symtable
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGETS = (
    "scripts/release_governance_contract.py",
    "scripts/check_release_gates.py",
    "scripts/check_gate0_report.py",
    "scripts/check_architecture_registry.py",
    "scripts/verify_release_evidence.py",
    "scripts/check_python_undefined_names.py",
    "scripts/check_formal_lockfile.py",
    "scripts/generate_release_policies.py",
    "tools/scripts",
    "packaging/core/scripts",
    "formal/proof/detinfer/verify_tlapm_log.py",
    "scripts/tests/test_release_gates.py",
    "scripts/tests/test_check_gate0_report.py",
    "scripts/tests/test_gate0_report_verify.py",
    "scripts/tests/test_verify_release_evidence.py",
    "scripts/tests/test_governance_meta_gate.py",
    "ops/multicloud/tests/test_admission_policy.py",
)
BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins)) | {
    "__annotations__",
    "__build_class__",
    "__builtins__",
    "__cached__",
    "__class__",
    "__doc__",
    "__file__",
    "__loader__",
    "__name__",
    "__package__",
    "__path__",
    "__spec__",
}


def _collect_star_import_modules(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                return True
    return False


def _collect_load_lines(tree: ast.AST) -> dict[str, list[int]]:
    lines: dict[str, list[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            lines.setdefault(node.id, []).append(node.lineno)
    return lines


def _collect_module_bound_names(table: symtable.SymbolTable) -> set[str]:
    bound: set[str] = set()
    for sym in table.get_symbols():
        if sym.is_assigned() or sym.is_imported() or sym.is_parameter() or sym.is_namespace():
            bound.add(sym.get_name())
    return bound


def _collect_undefined_in_table(
    table: symtable.SymbolTable,
    enclosing_bound: set[str],
    module_bound: set[str],
    undefined: set[str],
) -> None:
    local_bound: set[str] = set()
    for sym in table.get_symbols():
        if sym.is_assigned() or sym.is_imported() or sym.is_parameter() or sym.is_namespace():
            local_bound.add(sym.get_name())

    for sym in table.get_symbols():
        name = sym.get_name()
        if not sym.is_referenced():
            continue
        if name in BUILTIN_NAMES:
            continue
        if (
            sym.is_local()
            or sym.is_imported()
            or sym.is_parameter()
            or sym.is_assigned()
            or sym.is_namespace()
        ):
            continue
        if sym.is_free() and name in enclosing_bound:
            continue
        if sym.is_global() and name in module_bound:
            continue
        if name in enclosing_bound or name in module_bound:
            continue
        undefined.add(name)

    next_enclosing = enclosing_bound | (local_bound if table.get_type() != "class" else set())
    for child in table.get_children():
        _collect_undefined_in_table(child, next_enclosing, module_bound, undefined)


def check_file_undefined_names(path: Path) -> list[tuple[int, str]]:
    """Return sorted list of `(lineno, name)` for undefined symbols in `path`."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    if _collect_star_import_modules(tree):
        return []
    table = symtable.symtable(source, str(path), "exec")
    module_bound = _collect_module_bound_names(table)
    undefined: set[str] = set()
    _collect_undefined_in_table(table, set(), module_bound, undefined)
    if not undefined:
        return []
    load_lines = _collect_load_lines(tree)
    findings: list[tuple[int, str]] = []
    for name in sorted(undefined):
        line_nums = load_lines.get(name, [1])
        findings.append((min(line_nums), name))
    return sorted(findings)


def iter_python_files(root: Path, targets: list[str]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        p = (root / target).resolve()
        if p.is_file() and p.suffix == ".py":
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*.py")):
                if "__pycache__" in child.parts or ".venv" in child.parts:
                    continue
                files.append(child)
    return sorted(set(files))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static undefined-name linter (Python 3.12 stdlib) for governance scripts."
    )
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Repository root directory."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=list(DEFAULT_TARGETS),
        help="Relative directories or files to scan (default: scripts, tools/scripts, packaging/core/scripts).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    files = iter_python_files(root, list(args.targets))

    total_errors = 0
    for py_file in files:
        try:
            findings = check_file_undefined_names(py_file)
        except SyntaxError as exc:
            rel = (
                py_file.relative_to(root).as_posix()
                if py_file.is_relative_to(root)
                else str(py_file)
            )
            print(f"{rel}:{exc.lineno or 1}: SyntaxError: {exc.msg}", file=sys.stderr)
            total_errors += 1
            continue
        for lineno, name in findings:
            rel = (
                py_file.relative_to(root).as_posix()
                if py_file.is_relative_to(root)
                else str(py_file)
            )
            print(f"{rel}:{lineno}: F821 undefined name `{name}`", file=sys.stderr)
            total_errors += 1

    if total_errors:
        print(
            f"FAIL: Found {total_errors} undefined-name error(s) across {len(files)} file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"PASS: Static undefined-name check passed ({len(files)} Python file(s) scanned, 0 errors)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
