#!/usr/bin/env python3
"""Guarda unificada dos 4 workspaces Rust independentes do repositório arkhe-chain.

Valida, para cada workspace (`Cargo.toml`, `packaging/core/Cargo.toml`,
`integration/arkhe-ritual/Cargo.toml` e `integration/arkhe-pix/Cargo.toml`):
1. Sintaxe TOML válida e ausência de chaves duplicadas no manifesto raiz e nos membros.
2. Unicidade de nomes de pacote (`[package].name`) dentro de cada workspace.
3. Integridade do `Cargo.lock` correspondente (TOML válido e sem entradas `[[package]]`
   duplicadas para a mesma tupla `(name, version, source)`).
4. Resolução determinística via `cargo metadata --format-version 1 --locked`.
"""

from __future__ import annotations

import argparse
import glob
import subprocess
import sys
import tomllib
from pathlib import Path

WORKSPACES: tuple[str, ...] = (
    "Cargo.toml",
    "packaging/core/Cargo.toml",
    "integration/arkhe-ritual/Cargo.toml",
    "integration/arkhe-pix/Cargo.toml",
)


def parse_toml_strict(path: Path) -> dict:
    """Faz o parse de um arquivo TOML falhando em sintaxe inválida ou chaves duplicadas."""
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{path}: TOML inválido ou chave duplicada: {exc}") from exc


def resolve_member_manifests(ws_manifest: Path, ws_data: dict) -> list[Path]:
    """Resolve todos os manifestos `Cargo.toml` pertencentes ao workspace."""
    ws_dir = ws_manifest.parent
    manifests: list[Path] = []
    if "package" in ws_data:
        manifests.append(ws_manifest)

    workspace_tbl = ws_data.get("workspace")
    if isinstance(workspace_tbl, dict):
        excludes = {
            (ws_dir / pattern).resolve()
            for pattern in workspace_tbl.get("exclude", [])
        }
        for member in workspace_tbl.get("members", []):
            matches = sorted(glob.glob(str(ws_dir / member)))
            if not matches:
                raise ValueError(f"{ws_manifest}: membro de workspace inexistente: {member}")
            for match in matches:
                member_dir = Path(match).resolve()
                if member_dir in excludes:
                    continue
                member_toml = member_dir / "Cargo.toml"
                if not member_toml.is_file():
                    raise ValueError(f"{ws_manifest}: manifesto ausente em membro: {member_toml}")
                if member_toml.resolve() != ws_manifest.resolve():
                    manifests.append(member_toml)
    return manifests


def validate_lockfile(lock_path: Path) -> list[str]:
    """Verifica se o Cargo.lock existe, é TOML válido e não possui pacotes duplicados."""
    errors: list[str] = []
    if not lock_path.is_file():
        return [f"{lock_path}: Cargo.lock ausente"]
    try:
        data = parse_toml_strict(lock_path)
    except ValueError as exc:
        return [str(exc)]

    packages = data.get("package", [])
    if not isinstance(packages, list):
        return [f"{lock_path}: seção [[package]] inválida"]

    seen: set[tuple[str, str, str]] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            errors.append(f"{lock_path}: entrada [[package]] não é tabela TOML")
            continue
        key = (
            str(pkg.get("name", "")),
            str(pkg.get("version", "")),
            str(pkg.get("source", "")),
        )
        if key in seen:
            errors.append(
                f"{lock_path}: entrada [[package]] duplicada para "
                f"{key[0]} {key[1]} ({key[2] or 'path'})"
            )
        seen.add(key)
    return errors


def check_workspace(
    repo_root: Path,
    manifest_rel: str,
    *,
    run_cargo_metadata: bool = True,
) -> list[str]:
    """Executa todas as validações em um workspace Rust independente."""
    errors: list[str] = []
    ws_manifest = (repo_root / manifest_rel).resolve()
    if not ws_manifest.is_file():
        return [f"{manifest_rel}: manifesto de workspace ausente"]

    try:
        ws_data = parse_toml_strict(ws_manifest)
    except ValueError as exc:
        return [str(exc)]

    try:
        member_manifests = resolve_member_manifests(ws_manifest, ws_data)
    except ValueError as exc:
        return [str(exc)]

    seen_names: dict[str, Path] = {}
    for member_toml in member_manifests:
        try:
            member_data = parse_toml_strict(member_toml)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        pkg = member_data.get("package")
        if isinstance(pkg, dict) and "name" in pkg:
            pkg_name = str(pkg["name"])
            if pkg_name in seen_names:
                errors.append(
                    f"{manifest_rel}: nome de pacote duplicado '{pkg_name}' em "
                    f"{seen_names[pkg_name]} e {member_toml}"
                )
            else:
                seen_names[pkg_name] = member_toml

    errors.extend(validate_lockfile(ws_manifest.parent / "Cargo.lock"))

    if run_cargo_metadata and not errors:
        proc = subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
                str(ws_manifest),
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.strip() or proc.stdout.strip()
            errors.append(
                f"{manifest_rel}: cargo metadata --locked falhou (exit {proc.returncode}): {stderr}"
            )
    return errors


def check_all_workspaces(
    repo_root: Path,
    workspaces: tuple[str, ...] = WORKSPACES,
    *,
    run_cargo_metadata: bool = True,
) -> list[str]:
    """Valida todos os workspaces independentes configurados."""
    all_errors: list[str] = []
    for manifest_rel in workspaces:
        all_errors.extend(
            check_workspace(
                repo_root,
                manifest_rel,
                run_cargo_metadata=run_cargo_metadata,
            )
        )
    return all_errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida manifestos TOML, nomes de pacote e Cargo.lock dos 4 workspaces Rust."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Raiz do repositório arkhe-chain.",
    )
    parser.add_argument(
        "--skip-cargo-metadata",
        action="store_true",
        help="Pula a execução de `cargo metadata --locked` (uso em testes unitários).",
    )
    args = parser.parse_args(argv)

    errors = check_all_workspaces(
        args.repo_root,
        run_cargo_metadata=not args.skip_cargo_metadata,
    )
    if errors:
        for err in errors:
            print(f"[ERRO] {err}", file=sys.stderr)
        return 1

    print(
        f"[OK] Todos os {len(WORKSPACES)} workspaces Rust independentes validados com --locked."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
