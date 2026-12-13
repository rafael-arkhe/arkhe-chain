#!/usr/bin/env python3
"""Guarda de CI que bloqueia artefatos EVM compilados órfãos (sem fontes `.sol`)
e valida a presença do pacote canônico `integration/arkhe-rbb/contracts`."""

from __future__ import annotations

import os
import sys
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".next",
    "dist",
    "pkg",
    ".venv",
    "__pycache__",
}

CANONICAL_EVM_FILES = (
    "integration/arkhe-rbb/contracts/ArkheCheckpointAnchor.sol",
    "integration/arkhe-rbb/contracts/foundry.toml",
    "integration/arkhe-rbb/contracts/script/DeployArkheCheckpointAnchor.s.sol",
    "integration/arkhe-rbb/contracts/test/ArkheCheckpointAnchor.t.sol",
)


def find_evm_artifact_violations(root: Path) -> list[str]:
    violations: list[str] = []

    for rel in CANONICAL_EVM_FILES:
        if not (root / rel).is_file():
            violations.append(f"arquivo canônico EVM ausente: {rel}")

    foundry_toml = root / "integration/arkhe-rbb/contracts/foundry.toml"
    if foundry_toml.is_file():
        text = foundry_toml.read_text(encoding="utf-8")
        if 'solc_version = "0.8.30"' not in text:
            violations.append(
                'foundry.toml canônico deve fixar solc_version = "0.8.30"'
            )

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        current = Path(dirpath)
        rel_dir = current.relative_to(root)

        # Bloqueia cache de compilação Solidity (ex.: Foundry `solidity-files-cache.json`).
        if "solidity-files-cache.json" in filenames or "solidity-files-cache.json.abi.lock" in filenames:
            parent_dir = current.parent
            has_sol = any(
                p.is_file() and "out" not in p.parts
                for p in parent_dir.rglob("*.sol")
            )
            if not has_sol:
                violations.append(
                    f"cache EVM órfão sem arquivos .sol correspondentes: {rel_dir.as_posix()}"
                )
            else:
                violations.append(
                    f"cache de compilação Solidity não deve ser versionado: {rel_dir.as_posix()}"
                )

        # Bloqueia diretórios `out/*.sol/*.json` (artefatos ABI/bytecode compilados do Foundry).
        if current.name.endswith(".sol") and current.parent.name == "out":
            has_json = any(name.endswith(".json") for name in filenames)
            if has_json:
                project_root = current.parent.parent
                sol_sources = [
                    p
                    for p in project_root.rglob("*.sol")
                    if p.is_file() and "out" not in p.parts
                ]
                if not sol_sources:
                    violations.append(
                        f"artefato EVM compilado sem código-fonte .sol: {rel_dir.as_posix()}"
                    )
                else:
                    violations.append(
                        f"artefato EVM compilado em out/ não deve ser versionado: {rel_dir.as_posix()}"
                    )

    return violations


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]).resolve() if argv else Path(__file__).resolve().parent.parent
    violations = find_evm_artifact_violations(root)
    if violations:
        print("Falha na verificação de artefatos EVM:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("Verificação de artefatos EVM aprovada (sem artefatos órfãos).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
