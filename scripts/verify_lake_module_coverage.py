#!/usr/bin/env python3
"""Verify that Lake's resolved build plan covers every non-nested `.lean` file in a package.

Uses Lake itself (via ``lean --stdin`` importing ``Lake`` and ``Lake.Load.Package``) as the
source of truth for package configuration (`lakefile.toml` or `lakefile.lean`,
custom `srcDir`, `roots`, `globs`, `lean_lib`, `lean_exe`, and transitive local imports)
without triggering Mathlib rebuilds. When ``lean`` is unavailable locally and the package
uses ``lakefile.toml``, falls back to a fail-closed ``tomllib`` + local-import resolver.

Usage:
    python3 scripts/verify_lake_module_coverage.py --package formal/lean-llm-agi
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAKEFILE_NAMES = ("lakefile.toml", "lakefile.lean")
IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)")

LAKE_PLAN_QUERY_SCRIPT = r"""
import Lake
import Lake.Load.Package
import Lean.Elab.Import
open Lake

#eval show IO Unit from do
  let (elan?, lean?, lake?) ← findInstall?
  let some lean := lean? | throw (IO.userError "lean install not found")
  let some lake := lake? | throw (IO.userError "lake install not found")
  let env ← match ← (Env.compute lake lean elan?).toBaseIO with
    | .ok e => pure e
    | .error msg => throw (IO.userError msg)
  let wsDir ← IO.currentDir
  let cfg : LoadConfig :=
    match (← IO.getEnv "LAKE_CONFIG_OVERRIDE") with
    | some path => { lakeEnv := env, wsDir := wsDir, configFile := path, configLang? := some .toml }
    | none => { lakeEnv := env, wsDir := wsDir }
  let pkg ← match (← (loadPackage cfg).run) with
    | .ok p _ => pure p
    | .error _ log =>
      for entry in log.entries do
        IO.eprintln entry.message
      throw (IO.userError "failed to load Lake package")
  let mut queue : Array Module := #[]
  for target in pkg.defaultTargets do
    if let some lib := pkg.findLeanLib? target then
      let mods ← lib.getModuleArray
      queue := queue ++ mods
    else if let some exe := pkg.findLeanExe? target then
      queue := queue.push exe.root
    else if let some mod := pkg.findModule? target then
      queue := queue.push mod
  let mut visited : Lean.NameSet := {}
  let mut i : Nat := 0
  while h : i < queue.size do
    let mod := queue[i]
    i := i + 1
    if !visited.contains mod.name then
      visited := visited.insert mod.name
      IO.println s!"MODULE\t{mod.name}\t{mod.leanFile}\t{mod.oleanFile}"
      if ← mod.leanFile.pathExists then
        let contents ← IO.FS.readFile mod.leanFile
        let (imports, _, _) ← Lean.Elab.parseImports contents (some mod.leanFile.toString)
        for imp in imports do
          if let some depMod := pkg.findModule? imp.module then
            if !visited.contains depMod.name then
              queue := queue.push depMod
"""


@dataclass(frozen=True)
class PlannedModule:
    """A module resolved by Lake from a package's ``defaultTargets``."""

    name: str
    lean_file: Path
    olean_file: Path


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def find_lean_binary() -> Path | None:
    """Locate the ``lean`` executable on PATH or under ``~/.elan/bin``."""
    found = shutil.which("lean")
    if found:
        return Path(found)
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.is_file():
        return elan_lean
    return None


def has_lakefile(pkg_dir: Path) -> bool:
    """Return True if ``pkg_dir`` contains a ``lakefile.toml`` or ``lakefile.lean``."""
    return any((pkg_dir / name).is_file() for name in LAKEFILE_NAMES)


def discover_package_lean_files(pkg_dir: Path) -> list[Path]:
    """Return sorted non-nested ``.lean`` proof files inside ``pkg_dir``.

    Excludes ``.lake`` build/dependency directories, root ``lakefile.lean``, and
    any nested Lake package subdirectory containing ``lakefile.toml`` or
    ``lakefile.lean``.
    """
    pkg_root = pkg_dir.resolve()
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(pkg_root):
        current = Path(dirpath)
        pruned: list[str] = []
        for dirname in sorted(dirnames):
            if dirname == ".lake":
                continue
            subdir = current / dirname
            if has_lakefile(subdir):
                continue
            pruned.append(dirname)
        dirnames[:] = pruned

        for filename in sorted(filenames):
            if not filename.endswith(".lean"):
                continue
            if current == pkg_root and filename == "lakefile.lean":
                continue
            files.append(current / filename)
    return sorted(files)


def parse_lake_plan_output(stdout: str) -> list[PlannedModule]:
    """Parse ``MODULE\\t<name>\\t<leanFile>\\t<oleanFile>`` lines emitted by Lake."""
    modules: list[PlannedModule] = []
    for line in stdout.splitlines():
        if not line.startswith("MODULE\t"):
            continue
        parts = line.split("\t", 3)
        if len(parts) != 4:
            continue
        _, name, lean_file, olean_file = parts
        modules.append(
            PlannedModule(
                name=name,
                lean_file=Path(lean_file).resolve(),
                olean_file=Path(olean_file).resolve(),
            )
        )
    return modules


def _parse_local_imports(lean_file: Path) -> list[str]:
    """Extract top-level ``import <Module>`` names from a Lean source file."""
    imports: list[str] = []
    in_block_comment = False
    for raw_line in lean_file.read_text(encoding="utf-8").splitlines():
        line = raw_line
        while True:
            if in_block_comment:
                end_idx = line.find("-/")
                if end_idx == -1:
                    line = ""
                    break
                line = line[end_idx + 2 :]
                in_block_comment = False
            else:
                start_idx = line.find("/-")
                if start_idx == -1:
                    break
                end_idx = line.find("-/", start_idx + 2)
                if end_idx == -1:
                    line = line[:start_idx]
                    in_block_comment = True
                    break
                line = line[:start_idx] + line[end_idx + 2 :]
        stripped = line.split("--", 1)[0].strip()
        if not stripped:
            continue
        match = IMPORT_RE.match(stripped)
        if match:
            imports.append(match.group(1))
    return imports


def _module_to_path(src_root: Path, module_name: str) -> Path:
    parts = module_name.split(".")
    return (src_root.joinpath(*parts[:-1]) / f"{parts[-1]}.lean").resolve()


def _expand_glob_modules(src_root: Path, glob_expr: str) -> list[tuple[str, Path]]:
    """Expand a Lake module glob expression (``Foo``, ``Foo.+``, ``Foo.*``)."""
    if glob_expr.endswith(".+"):
        prefix = glob_expr[:-2]
        base_dir = src_root.joinpath(*prefix.split("."))
        results: list[tuple[str, Path]] = []
        if base_dir.is_dir():
            for child in sorted(base_dir.rglob("*.lean")):
                rel = child.relative_to(src_root).with_suffix("")
                results.append((".".join(rel.parts), child.resolve()))
        return results
    if glob_expr.endswith(".*"):
        prefix = glob_expr[:-2]
        results = []
        root_file = _module_to_path(src_root, prefix)
        if root_file.is_file():
            results.append((prefix, root_file))
        results.extend(_expand_glob_modules(src_root, f"{prefix}.+"))
        return results
    mod_file = _module_to_path(src_root, glob_expr)
    return [(glob_expr, mod_file)] if mod_file.is_file() else []


def resolve_lakefile_toml_plan(pkg_dir: Path) -> list[PlannedModule]:
    """Resolve ``defaultTargets`` and transitive local imports directly from ``lakefile.toml``."""
    pkg_root = pkg_dir.resolve()
    lakefile_path = pkg_root / "lakefile.toml"
    if not lakefile_path.is_file():
        raise RuntimeError(
            f"lakefile.toml not found in {pkg_root} and Lean executable is unavailable."
        )

    try:
        config = tomllib.loads(lakefile_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"Failed to parse {lakefile_path}: {exc}") from exc

    default_targets = config.get("defaultTargets")
    if not isinstance(default_targets, list) or not all(
        isinstance(target, str) for target in default_targets
    ):
        raise RuntimeError(f"{lakefile_path}: defaultTargets must be a list of target names.")

    pkg_src_dir = (pkg_root / str(config.get("srcDir", "."))).resolve()
    libs_by_name: dict[str, dict[str, object]] = {}
    for lib in config.get("lean_lib", []):
        if isinstance(lib, dict) and isinstance(lib.get("name"), str):
            libs_by_name[lib["name"]] = lib

    exes_by_name: dict[str, dict[str, object]] = {}
    for exe in config.get("lean_exe", []):
        if isinstance(exe, dict) and isinstance(exe.get("name"), str):
            exes_by_name[exe["name"]] = exe

    queue: deque[tuple[str, Path, Path]] = deque()
    for target in default_targets:
        if target in libs_by_name:
            lib = libs_by_name[target]
            lib_src_dir = (pkg_src_dir / str(lib.get("srcDir", "."))).resolve()
            globs = lib.get("globs")
            roots = lib.get("roots")
            if isinstance(globs, list) and globs:
                for expr in globs:
                    if isinstance(expr, str):
                        for mod_name, mod_file in _expand_glob_modules(lib_src_dir, expr):
                            queue.append((mod_name, mod_file, lib_src_dir))
            else:
                root_names = (
                    [r for r in roots if isinstance(r, str)]
                    if isinstance(roots, list) and roots
                    else [target]
                )
                for root_name in root_names:
                    mod_file = _module_to_path(lib_src_dir, root_name)
                    if not mod_file.is_file():
                        raise RuntimeError(
                            f"{lakefile_path}: defaultTarget library '{target}' references "
                            f"missing module file '{mod_file}'."
                        )
                    queue.append((root_name, mod_file, lib_src_dir))
        elif target in exes_by_name:
            exe = exes_by_name[target]
            exe_src_dir = (pkg_src_dir / str(exe.get("srcDir", "."))).resolve()
            root_name = str(exe.get("root", target))
            mod_file = _module_to_path(exe_src_dir, root_name)
            if not mod_file.is_file():
                raise RuntimeError(
                    f"{lakefile_path}: defaultTarget executable '{target}' references "
                    f"missing root module file '{mod_file}'."
                )
            queue.append((root_name, mod_file, exe_src_dir))
        else:
            mod_file = _module_to_path(pkg_src_dir, target)
            if not mod_file.is_file():
                raise RuntimeError(
                    f"{lakefile_path}: defaultTarget '{target}' does not match any declared "
                    f"lean_lib, lean_exe, or local module."
                )
            queue.append((target, mod_file, pkg_src_dir))

    visited: set[str] = set()
    planned: list[PlannedModule] = []
    build_lib_dir = pkg_root / ".lake" / "build" / "lib"

    while queue:
        mod_name, mod_file, src_root = queue.popleft()
        if mod_name in visited:
            continue
        visited.add(mod_name)
        olean_file = (
            build_lib_dir.joinpath(*mod_name.split(".")[:-1]) / f"{mod_name.split('.')[-1]}.olean"
        ).resolve()
        planned.append(PlannedModule(name=mod_name, lean_file=mod_file, olean_file=olean_file))
        if mod_file.is_file():
            for imp_name in _parse_local_imports(mod_file):
                if imp_name in visited:
                    continue
                dep_file = _module_to_path(src_root, imp_name)
                if not dep_file.is_file():
                    dep_file = _module_to_path(pkg_src_dir, imp_name)
                if dep_file.is_file():
                    queue.append((imp_name, dep_file, src_root))

    return planned


def resolve_lake_module_plan(
    pkg_dir: Path, *, allow_static_fallback: bool = True
) -> list[PlannedModule]:
    """Query Lake natively for all modules built by ``pkg_dir``'s ``defaultTargets``."""
    pkg_root = pkg_dir.resolve()
    lean_bin = find_lean_binary()
    if lean_bin is None:
        if allow_static_fallback and (pkg_root / "lakefile.toml").is_file():
            return resolve_lakefile_toml_plan(pkg_root)
        raise RuntimeError(
            "Lean executable not found on PATH or in ~/.elan/bin (install elan before verifying Lake plans)."
        )

    env = os.environ.copy()
    lean_dir = str(lean_bin.parent)
    path_entries = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
    if lean_dir not in path_entries:
        env["PATH"] = os.pathsep.join([lean_dir, *path_entries]) if path_entries else lean_dir

    with tempfile.TemporaryDirectory(prefix="arkhe-lake-plan-") as tmp_dir:
        # Lean's IR interpreter cannot dynamically elaborate `lakefile.lean` inside `#eval`;
        # translate Lean-DSL Lakefiles via compiled `lake translate-config toml` into a temp file.
        if (pkg_root / "lakefile.lean").is_file() and not (pkg_root / "lakefile.toml").is_file():
            lake_bin = shutil.which("lake", path=env["PATH"])
            if lake_bin is None:
                raise RuntimeError(
                    "Lake executable not found on PATH or in ~/.elan/bin (required for lakefile.lean)."
                )
            translated_toml = Path(tmp_dir) / "lakefile.toml"
            tr_proc = subprocess.run(
                [lake_bin, "translate-config", "toml", str(translated_toml)],
                cwd=str(pkg_root),
                text=True,
                capture_output=True,
                check=False,
                env=env,
            )
            if tr_proc.returncode != 0:
                details = (tr_proc.stderr or tr_proc.stdout).strip()
                raise RuntimeError(
                    f"lake translate-config toml failed in {pkg_root} "
                    f"(exit {tr_proc.returncode}):\n{details}"
                )
            env["LAKE_CONFIG_OVERRIDE"] = str(translated_toml)

        proc = subprocess.run(
            [str(lean_bin), "--stdin"],
            cwd=str(pkg_root),
            input=LAKE_PLAN_QUERY_SCRIPT,
            text=True,
            capture_output=True,
            check=False,
            env=env,
        )
    if proc.returncode != 0:
        details = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(
            f"Lake build plan query failed in {pkg_root} (exit {proc.returncode}):\n{details}"
        )

    return parse_lake_plan_output(proc.stdout)


def verify_package_module_coverage(
    pkg_dir: Path,
    root: Path = ROOT,
    *,
    planned_modules: list[PlannedModule] | None = None,
    allow_static_fallback: bool = True,
) -> tuple[list[str], int, int]:
    """Compare Lake's resolved ``defaultTargets`` modules against all non-nested ``.lean`` files.

    Returns ``(errors, covered_count, total_discovered_count)``.
    """
    pkg_root = pkg_dir.resolve()
    discovered = discover_package_lean_files(pkg_root)
    if not discovered:
        return (
            [f"{_display_path(pkg_root, root)}: no non-nested .lean files found in Lake package"],
            0,
            0,
        )

    if planned_modules is None:
        try:
            planned_modules = resolve_lake_module_plan(
                pkg_root, allow_static_fallback=allow_static_fallback
            )
        except RuntimeError as exc:
            return [str(exc)], 0, len(discovered)

    planned_files = {mod.lean_file.resolve() for mod in planned_modules}
    unbuilt = [path for path in discovered if path.resolve() not in planned_files]
    covered = len(discovered) - len(unbuilt)

    if not unbuilt:
        return [], covered, len(discovered)

    pkg_label = _display_path(pkg_root, root)
    errors = [
        f"{pkg_label}: {len(unbuilt)} non-nested .lean file(s) are omitted from Lake defaultTargets:"
    ]
    for path in unbuilt:
        errors.append(
            f"  unbuilt module: {_display_path(path, root)} "
            "(add it to lakefile defaultTargets / library imports or remove stale duplicate files)"
        )
    return errors, covered, len(discovered)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify that Lake's defaultTargets build plan covers every non-nested .lean file."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    parser.add_argument(
        "--package",
        type=Path,
        default=Path("."),
        help="Lake package directory to verify (defaults to current working directory).",
    )
    parser.add_argument(
        "--require-lean",
        action="store_true",
        help="Fail closed if the lean binary is unavailable instead of falling back to lakefile.toml.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    pkg_dir = (args.package if args.package.is_absolute() else Path.cwd() / args.package).resolve()

    if not pkg_dir.exists():
        print(f"::error::Lake package directory does not exist: {pkg_dir}", file=sys.stderr)
        return 1
    if not has_lakefile(pkg_dir):
        print(
            f"::error::No lakefile.toml or lakefile.lean found in {_display_path(pkg_dir, root)}",
            file=sys.stderr,
        )
        return 1

    errors, covered, total = verify_package_module_coverage(
        pkg_dir,
        root,
        allow_static_fallback=not args.require_lean,
    )
    if errors:
        print("ERROR: Lake module coverage verification failed:", file=sys.stderr)
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"OK: Lake defaultTargets cover {covered}/{total} non-nested .lean file(s) "
        f"in {_display_path(pkg_dir, root)}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
