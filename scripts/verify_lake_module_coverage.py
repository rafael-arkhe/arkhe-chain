#!/usr/bin/env python3
"""Verifica que o plano de build do Lake cobre 100% dos `.lean` e valida `canonical-agi-kernel.json`.

Utiliza o próprio Lake (via `lean --stdin` importando `Lake` e `Lake.Load.Package`) como
fonte única de verdade para a configuração do pacote (`lakefile.toml` ou `lakefile.lean`,
`defaultTargets`, `lean_lib`, `lean_exe` e imports locais transitivos), com fallback estático
determinístico via `tomllib` quando `lean` não estiver disponível no ambiente (a menos que
`--require-lean` seja informado).

Quando `canonical-agi-kernel.json` está presente no pacote, valida de forma fail-closed:
  - `schema_version`, `canonical_repo`, `canonical_rev` (SHA hexadecimal de 40 caracteres);
  - existência local e integridade SHA-256 de cada fonte declarada em `sources`;
  - presença de todos os símbolos de `required_abi_symbols` em `agi_validators.h` e via
    `@[export <símbolo>]` em `AGIKernel.lean`.

Uso:
    python3 scripts/verify_lake_module_coverage.py --package formal/lean-llm-agi
    python3 scripts/verify_lake_module_coverage.py --package formal/lean-llm-agi --require-lean
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LAKEFILE_NAMES = ("lakefile.toml", "lakefile.lean")
CANONICAL_MANIFEST_NAME = "canonical-agi-kernel.json"
EXPECTED_CANONICAL_SCHEMA = "arkhe-canonical-agi-kernel-pin-v2"

HEX_40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
HEX_64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)")
LEAN_EXPORT_RE = re.compile(r"@\[export\s+([A-Za-z0-9_]+)\s*\]")
C_SYMBOL_RE = re.compile(r"\bextern\s+[A-Za-z0-9_*\s]+\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
FORBIDDEN_KEYWORD_RE = re.compile(r"\b(axiom|sorry|admit|native_decide|bv_decide|vcgen|mvcgen)\b")
FORBIDDEN_HASH_COMMAND_RE = re.compile(r"(?<!\S)#(eval|check|print|reduce)\b")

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
    """Módulo resolvido pelo Lake a partir de `defaultTargets` do pacote."""

    name: str
    lean_file: Path
    olean_file: Path


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_lean_binary() -> Path | None:
    """Localiza o executável `lean` no PATH ou em `~/.elan/bin`."""
    found = shutil.which("lean")
    if found:
        return Path(found)
    elan_lean = Path.home() / ".elan" / "bin" / "lean"
    if elan_lean.is_file():
        return elan_lean
    return None


def has_lakefile(pkg_dir: Path) -> bool:
    """Retorna True se `pkg_dir` contém `lakefile.toml` ou `lakefile.lean`."""
    return any((pkg_dir / name).is_file() for name in LAKEFILE_NAMES)


def discover_package_lean_files(pkg_dir: Path) -> list[Path]:
    """Retorna arquivos `.lean` não aninhados dentro de `pkg_dir`, ordenados.

    Exclui `.lake`, `lakefile.lean` na raiz e subdiretórios que contenham um
    pacote Lake aninhado próprio.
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
    """Analisa linhas `MODULE\\t<name>\\t<leanFile>\\t<oleanFile>` emitidas pelo Lake."""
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


def _module_to_lean_path(src_root: Path, mod_name: str) -> Path:
    parts = mod_name.split(".")
    return src_root.joinpath(*parts[:-1], f"{parts[-1]}.lean")


def _parse_local_imports(lean_file: Path) -> list[str]:
    imports: list[str] = []
    for line in lean_file.read_text(encoding="utf-8").splitlines():
        match = IMPORT_RE.match(line)
        if match:
            imports.append(match.group(1))
    return imports


def resolve_toml_module_plan(pkg_dir: Path) -> list[PlannedModule]:
    """Resolve `defaultTargets` estaticamente a partir de `lakefile.toml` via `tomllib`."""
    pkg_root = pkg_dir.resolve()
    lakefile = pkg_root / "lakefile.toml"
    if not lakefile.is_file():
        raise RuntimeError(
            f"lakefile.toml não encontrado em {pkg_root} para resolução estática sem lean."
        )

    config = tomllib.loads(lakefile.read_text(encoding="utf-8"))
    default_targets = config.get("defaultTargets")
    if not isinstance(default_targets, list):
        raise RuntimeError(f"defaultTargets ausente ou inválido em {lakefile}")

    pkg_src_dir = pkg_root / str(config.get("srcDir", "."))
    libs: dict[str, dict[str, Any]] = {}
    for entry in config.get("lean_lib", []):
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            libs[entry["name"]] = entry

    exes: dict[str, dict[str, Any]] = {}
    for entry in config.get("lean_exe", []):
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            exes[entry["name"]] = entry

    queue: list[tuple[str, Path]] = []
    for target in default_targets:
        if not isinstance(target, str):
            continue
        if target in libs:
            lib = libs[target]
            lib_src = pkg_root / str(lib.get("srcDir", config.get("srcDir", ".")))
            roots = lib.get("roots") or [target]
            for root_mod in roots:
                queue.append((str(root_mod), _module_to_lean_path(lib_src, str(root_mod))))
        elif target in exes:
            exe = exes[target]
            exe_src = pkg_root / str(exe.get("srcDir", config.get("srcDir", ".")))
            root_mod = str(exe.get("root", target))
            queue.append((root_mod, _module_to_lean_path(exe_src, root_mod)))
        else:
            candidate = _module_to_lean_path(pkg_src_dir, target)
            if candidate.is_file():
                queue.append((target, candidate))
            else:
                raise RuntimeError(
                    f"FAIL_CLOSED: defaultTarget desconhecido em {lakefile}: {target!r}"
                )

    visited: set[str] = set()
    planned: list[PlannedModule] = []
    idx = 0
    while idx < len(queue):
        mod_name, lean_file = queue[idx]
        idx += 1
        if mod_name in visited:
            continue
        visited.add(mod_name)
        resolved_lean = lean_file.resolve()
        olean_file = (pkg_root / ".lake" / "build" / "lib" / f"{mod_name}.olean").resolve()
        planned.append(PlannedModule(name=mod_name, lean_file=resolved_lean, olean_file=olean_file))
        if resolved_lean.is_file():
            for imp in _parse_local_imports(resolved_lean):
                dep_file = _module_to_lean_path(pkg_src_dir, imp)
                if dep_file.is_file() and imp not in visited:
                    queue.append((imp, dep_file))

    return planned


def resolve_lake_module_plan(pkg_dir: Path, *, require_lean: bool = False) -> list[PlannedModule]:
    """Consulta o Lake nativamente para todos os módulos cobertos por `defaultTargets`."""
    pkg_root = pkg_dir.resolve()
    lean_bin = find_lean_binary()
    if lean_bin is None:
        if not require_lean and (pkg_root / "lakefile.toml").is_file():
            return resolve_toml_module_plan(pkg_root)
        raise RuntimeError(
            "FAIL_CLOSED: executável lean não encontrado no PATH ou em ~/.elan/bin "
            "(instale o elan antes de verificar o plano do Lake)."
        )

    env = os.environ.copy()
    lean_dir = str(lean_bin.parent)
    path_entries = env.get("PATH", "").split(os.pathsep) if env.get("PATH") else []
    if lean_dir not in path_entries:
        env["PATH"] = os.pathsep.join([lean_dir, *path_entries]) if path_entries else lean_dir

    with tempfile.TemporaryDirectory(prefix="arkhe-lake-plan-") as tmp_dir:
        if (pkg_root / "lakefile.lean").is_file() and not (pkg_root / "lakefile.toml").is_file():
            lake_bin = shutil.which("lake", path=env["PATH"])
            if lake_bin is None:
                raise RuntimeError(
                    "FAIL_CLOSED: executável lake não encontrado no PATH ou em ~/.elan/bin "
                    "(necessário para lakefile.lean)."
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
                    f"lake translate-config toml falhou em {pkg_root} "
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
            f"Consulta do plano de build Lake falhou em {pkg_root} "
            f"(exit {proc.returncode}):\n{details}"
        )

    return parse_lake_plan_output(proc.stdout)


def verify_canonical_agi_kernel(
    pkg_dir: Path,
    root: Path = ROOT,
    *,
    require_manifest: bool = False,
) -> list[str]:
    """Valida `canonical-agi-kernel.json` contra os arquivos locais sincronizados."""
    pkg_root = pkg_dir.resolve()
    manifest_path = pkg_root / CANONICAL_MANIFEST_NAME
    if not manifest_path.is_file():
        if require_manifest:
            return [
                f"FAIL_CLOSED: manifesto canônico ausente: {_display_path(manifest_path, root)}"
            ]
        return []

    try:
        data = loads_strict_json_object(
            manifest_path.read_text(encoding="utf-8"),
            context=_display_path(manifest_path, root),
        )
    except (OSError, ValueError) as exc:
        return [f"FAIL_CLOSED: JSON inválido em {_display_path(manifest_path, root)}: {exc}"]

    errors: list[str] = []
    manifest_label = _display_path(manifest_path, root)

    schema_version = data.get("schema_version")
    if schema_version != EXPECTED_CANONICAL_SCHEMA:
        errors.append(
            f"{manifest_label}: schema_version inválido {schema_version!r} "
            f"(esperado {EXPECTED_CANONICAL_SCHEMA!r})"
        )

    canonical_rev = data.get("canonical_rev")
    if not isinstance(canonical_rev, str) or not HEX_40_RE.fullmatch(canonical_rev):
        errors.append(
            f"{manifest_label}: canonical_rev deve ser um commit SHA hexadecimal de 40 caracteres "
            f"(obtido {canonical_rev!r})"
        )

    sources = data.get("sources")
    if not isinstance(sources, dict) or not sources:
        errors.append(f"{manifest_label}: mapa 'sources' ausente ou vazio")
        return errors

    for rel_name, meta in sorted(sources.items()):
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            errors.append(f"{manifest_label}: digest sha256 ausente para fonte {rel_name!r}")
            continue
        expected_sha = meta["sha256"].lower()
        if not HEX_64_RE.fullmatch(expected_sha):
            errors.append(f"{manifest_label}: sha256 inválido para {rel_name!r}: {expected_sha!r}")
            continue
        local_file = (pkg_root / rel_name).resolve()
        if pkg_root not in local_file.parents and local_file != pkg_root:
            errors.append(f"{manifest_label}: caminho fora do pacote: {rel_name!r}")
            continue
        if not local_file.is_file():
            errors.append(
                f"{manifest_label}: arquivo sincronizado ausente: {_display_path(local_file, root)}"
            )
            continue
        actual_sha = _sha256_file(local_file)
        if actual_sha != expected_sha:
            errors.append(
                f"{manifest_label}: SHA-256 divergente para {_display_path(local_file, root)}: "
                f"esperado {expected_sha}, obtido {actual_sha}"
            )

    required_symbols = data.get("required_abi_symbols")
    if (
        not isinstance(required_symbols, list)
        or not required_symbols
        or not all(isinstance(sym, str) and sym for sym in required_symbols)
    ):
        errors.append(f"{manifest_label}: required_abi_symbols ausente ou inválido")
        return errors

    if len(set(required_symbols)) != len(required_symbols):
        errors.append(f"{manifest_label}: required_abi_symbols contém símbolos duplicados")

    kernel_lean = pkg_root / "AGIKernel.lean"
    if kernel_lean.is_file():
        exported_lean = set(LEAN_EXPORT_RE.findall(kernel_lean.read_text(encoding="utf-8")))
        missing_lean = [sym for sym in required_symbols if sym not in exported_lean]
        extra_lean = sorted(exported_lean - set(required_symbols))
        if missing_lean:
            errors.append(
                f"{manifest_label}: símbolos ABI ausentes em AGIKernel.lean (@[export]): "
                f"{', '.join(missing_lean)}"
            )
        if extra_lean:
            errors.append(
                f"{manifest_label}: símbolos @[export] em AGIKernel.lean não listados em "
                f"required_abi_symbols: {', '.join(extra_lean)}"
            )

    header_file = pkg_root / "agi_validators.h"
    if header_file.is_file():
        declared_c = set(C_SYMBOL_RE.findall(header_file.read_text(encoding="utf-8")))
        missing_c = [sym for sym in required_symbols if sym not in declared_c]
        extra_c = sorted(declared_c - set(required_symbols))
        if missing_c:
            errors.append(
                f"{manifest_label}: símbolos ABI ausentes em agi_validators.h: "
                f"{', '.join(missing_c)}"
            )
        if extra_c:
            errors.append(
                f"{manifest_label}: símbolos declarados em agi_validators.h não listados em "
                f"required_abi_symbols: {', '.join(extra_c)}"
            )

    return errors


def verify_package_module_coverage(
    pkg_dir: Path,
    root: Path = ROOT,
    *,
    planned_modules: list[PlannedModule] | None = None,
    require_lean: bool = False,
) -> tuple[list[str], int, int]:
    """Compara os módulos de `defaultTargets` contra todos os `.lean` não aninhados.

    Retorna `(errors, covered_count, total_discovered_count)`.
    """
    pkg_root = pkg_dir.resolve()
    discovered = discover_package_lean_files(pkg_root)
    if not discovered:
        return (
            [
                f"{_display_path(pkg_root, root)}: nenhum arquivo .lean não aninhado encontrado no pacote Lake"
            ],
            0,
            0,
        )

    if planned_modules is None:
        try:
            planned_modules = resolve_lake_module_plan(pkg_root, require_lean=require_lean)
        except RuntimeError as exc:
            return [str(exc)], 0, len(discovered)

    planned_files = {mod.lean_file.resolve() for mod in planned_modules}
    unbuilt = [path for path in discovered if path.resolve() not in planned_files]
    covered = len(discovered) - len(unbuilt)

    errors: list[str] = []
    if unbuilt:
        pkg_label = _display_path(pkg_root, root)
        errors.append(
            f"{pkg_label}: {len(unbuilt)} arquivo(s) .lean não aninhado(s) omitido(s) de defaultTargets:"
        )
        for path in unbuilt:
            errors.append(
                f"  módulo não compilado: {_display_path(path, root)} "
                "(adicione ao defaultTargets ou imports de biblioteca no lakefile)"
            )

    return errors, covered, len(discovered)


def strip_lean_comments_and_strings(src: str) -> str:
    """Remove comentários de linha (`--`), blocos aninhados (`/- ... -/`) e strings Lean.

    Preserva as quebras de linha 1:1 para manter a numeração exata nos diagnósticos.
    Alinhada a `arkhe/tools/scripts/audit_lean_soundness.py`.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                if src[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if src[i] == '"':
                in_string = False
                out.append(" ")
            elif src[i] == "\n":
                out.append("\n")
            i += 1
            continue

        if block_depth > 0:
            if src[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if src[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue

        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue

        if src[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue

        if src[i] == "'" and i + 2 < n and src[i + 1] == '"' and src[i + 2] == "'":
            out.append("   ")
            i += 3
            continue

        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue

        out.append(src[i])
        i += 1

    return "".join(out)


def verify_package_lean_syntax(pkg_dir: Path, root: Path = ROOT) -> list[str]:
    """Escaneia todos os `.lean` do pacote por palavras-chave/táticas e comandos `#` proibidos."""
    pkg_root = pkg_dir.resolve()
    errors: list[str] = []
    for lean_file in discover_package_lean_files(pkg_root):
        rel = _display_path(lean_file, root)
        cleaned = strip_lean_comments_and_strings(lean_file.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            for match in FORBIDDEN_KEYWORD_RE.finditer(line):
                errors.append(
                    f"{rel}:{lineno}: palavra-chave/tática Lean proibida '{match.group(1)}'"
                )
            for hash_match in FORBIDDEN_HASH_COMMAND_RE.finditer(line):
                errors.append(f"{rel}:{lineno}: comando Lean proibido '#{hash_match.group(1)}'")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verifica cobertura de 100% dos arquivos .lean em defaultTargets do Lake "
            "e valida canonical-agi-kernel.json contra os arquivos locais sincronizados."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--package",
        type=Path,
        default=Path("formal/lean-llm-agi"),
        help="Diretório do pacote Lake a verificar (padrão: formal/lean-llm-agi).",
    )
    parser.add_argument(
        "--require-lean",
        action="store_true",
        help="Falha fechado caso o binário lean não esteja disponível (desativa fallback tomllib).",
    )
    parser.add_argument(
        "--require-canonical-manifest",
        action="store_true",
        help="Exige a presença de canonical-agi-kernel.json no pacote.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    pkg_dir = (args.package if args.package.is_absolute() else Path.cwd() / args.package).resolve()

    if not pkg_dir.exists():
        print(f"::error::Diretório de pacote Lake inexistente: {pkg_dir}", file=sys.stderr)
        return 1
    if not has_lakefile(pkg_dir):
        print(
            f"::error::Nenhum lakefile.toml ou lakefile.lean encontrado em {_display_path(pkg_dir, root)}",
            file=sys.stderr,
        )
        return 1

    coverage_errors, covered, total = verify_package_module_coverage(
        pkg_dir, root, require_lean=args.require_lean
    )
    syntax_errors = verify_package_lean_syntax(pkg_dir, root)
    manifest_errors = verify_canonical_agi_kernel(
        pkg_dir, root, require_manifest=args.require_canonical_manifest
    )
    all_errors = [*coverage_errors, *syntax_errors, *manifest_errors]

    if all_errors:
        print(
            "FAIL_CLOSED: verificação de cobertura Lake / sintaxe Lean / kernel canônico falhou:",
            file=sys.stderr,
        )
        for err in all_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"OK: Lake defaultTargets cobrem {covered}/{total} arquivo(s) .lean (100%), "
        f"gate sintático Lean aprovado e manifesto canônico validado em {_display_path(pkg_dir, root)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
