#!/usr/bin/env python3
"""Exporta ABIs JSON determinísticos e versionados da pilha canônica AGIEVM/AGI-N1 via `forge inspect`.

Uso:
  python3 contracts/agi-n1/scripts/export_abis.py          # regenera contracts/agi-n1/abi/
  python3 contracts/agi-n1/scripts/export_abis.py --check  # valida ausência de drift em CI
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCHEMA_VERSION = "agi-n1-abi-v1"
SOURCE_REPO = "rafael-arkhe/arkhe-chain"
SOLC_VERSION = "0.8.28"
EVM_VERSION = "cancun"

AGI_N1_ROOT = Path(__file__).resolve().parent.parent
AGIEVM_ROOT = AGI_N1_ROOT.parent / "agievm"
ABI_DIR = AGI_N1_ROOT / "abi"

# (nome_logico, workspace_foundry, ref_forge_inspect, caminho_fonte_no_repo)
CONTRACTS: tuple[tuple[str, Path, str, str], ...] = (
    (
        "AgiN1GateFacade",
        AGIEVM_ROOT,
        "src/AgiN1GateFacade.sol:AgiN1GateFacade",
        "contracts/agievm/src/AgiN1GateFacade.sol",
    ),
    (
        "SafetyPlane",
        AGIEVM_ROOT,
        "src/SafetyPlane.sol:SafetyPlane",
        "contracts/agievm/src/SafetyPlane.sol",
    ),
    (
        "ModelRegistry",
        AGIEVM_ROOT,
        "src/ModelRegistry.sol:ModelRegistry",
        "contracts/agievm/src/ModelRegistry.sol",
    ),
    (
        "N1EpisodeAnchor",
        AGI_N1_ROOT,
        "N1EpisodeAnchor.sol:N1EpisodeAnchor",
        "contracts/agi-n1/N1EpisodeAnchor.sol",
    ),
)


def inspect_abi(workspace_root: Path, contract_ref: str) -> list[dict]:
    """Executa `forge inspect <contrato> abi --json` no workspace Foundry apropriado."""
    result = subprocess.run(
        ["forge", "inspect", contract_ref, "abi", "--json"],
        cwd=workspace_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def canonical_abi_bytes(abi: list[dict]) -> bytes:
    """Serializa a ABI de forma canônica minificada para cálculo determinístico de SHA-256."""
    return json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")


def render_contract_payload(
    contract_name: str, source_path: str, abi: list[dict]
) -> tuple[str, str]:
    """Gera o conteúdo JSON versionado de um contrato e seu SHA-256 canônico."""
    abi_sha256 = hashlib.sha256(canonical_abi_bytes(abi)).hexdigest()
    payload = {
        "schema_version": SCHEMA_VERSION,
        "source_repo": SOURCE_REPO,
        "source": source_path,
        "contract": contract_name,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "abi_sha256": abi_sha256,
        "abi": abi,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    return rendered, abi_sha256


def render_all() -> dict[Path, str]:
    """Gera todos os arquivos JSON determinísticos em memória."""
    outputs: dict[Path, str] = {}
    manifest_contracts: dict[str, dict[str, str]] = {}

    for contract_name, workspace_root, contract_ref, source_path in CONTRACTS:
        abi = inspect_abi(workspace_root, contract_ref)
        rendered, abi_sha256 = render_contract_payload(contract_name, source_path, abi)
        rel_file = f"{contract_name}.json"
        outputs[ABI_DIR / rel_file] = rendered
        manifest_contracts[contract_name] = {
            "file": rel_file,
            "source": source_path,
            "abi_sha256": abi_sha256,
            "file_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
        }

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "source_repo": SOURCE_REPO,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "contracts": manifest_contracts,
    }
    outputs[ABI_DIR / "manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta ou valida ABIs JSON determinísticos da pilha canônica AGIEVM/AGI-N1."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida se os arquivos versionados em contracts/agi-n1/abi/ estão sem drift.",
    )
    args = parser.parse_args(argv)

    expected_outputs = render_all()

    if args.check:
        drifts: list[str] = []
        for path, expected_content in expected_outputs.items():
            if not path.is_file():
                drifts.append(f"arquivo ausente: {path.relative_to(AGI_N1_ROOT)}")
                continue
            actual_content = path.read_text(encoding="utf-8")
            if actual_content != expected_content:
                drifts.append(f"drift detectado em: {path.relative_to(AGI_N1_ROOT)}")

        if ABI_DIR.is_dir():
            expected_paths = set(expected_outputs.keys())
            for existing in sorted(ABI_DIR.iterdir()):
                if existing.is_file() and existing not in expected_paths:
                    drifts.append(f"arquivo órfão em abi/: {existing.relative_to(AGI_N1_ROOT)}")

        if drifts:
            print("Falha na verificação de drift de ABIs AGI-N1:", file=sys.stderr)
            for item in drifts:
                print(f"  - {item}", file=sys.stderr)
            print(
                "Execute `python3 contracts/agi-n1/scripts/export_abis.py` para atualizar.",
                file=sys.stderr,
            )
            return 1

        names = ", ".join(name for name, _, _, _ in CONTRACTS)
        print(f"ABIs AGI-N1 verificados sem drift ({names}, manifest).")
        return 0

    ABI_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in expected_outputs.items():
        path.write_text(content, encoding="utf-8")
        print(f"ABI exportado: {path.relative_to(AGI_N1_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
