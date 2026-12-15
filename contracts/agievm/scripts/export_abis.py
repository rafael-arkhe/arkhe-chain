#!/usr/bin/env python3
"""Exporta ABIs JSON determinísticos e versionados do AGIEVM Stage 0 via `forge inspect`.

Uso:
  python3 contracts/agievm/scripts/export_abis.py          # regenera contracts/agievm/abi/
  python3 contracts/agievm/scripts/export_abis.py --check  # valida ausência de drift em CI
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SCHEMA_VERSION = "agievm-abi-v1"
SOLC_VERSION = "0.8.28"
EVM_VERSION = "cancun"
CONTRACTS = (
    "IChatModel",
    "ActionGate",
    "SafetyPlane",
    "AgiN1GateFacade",
    "AegisPolicyRegistry",
    "ModelRegistry",
    "WavsSgxTeeVerifier",
    "Uni7BridgeReceiver",
    "MetacognitiveGate",
    "ProofSchemeRouter",
    "Bn254Groth16Adapter",
    "Bls12381VerifierAdapter",
    "PqStarkVerifierAdapter",
)

AGIEVM_ROOT = Path(__file__).resolve().parent.parent
ABI_DIR = AGIEVM_ROOT / "abi"
README_PATH = AGIEVM_ROOT / "README.md"
README_ABI_START = "<!-- BEGIN:AGIEVM_ABI_HASHES -->"
README_ABI_END = "<!-- END:AGIEVM_ABI_HASHES -->"


def inspect_abi(contract_name: str) -> list[dict]:
    """Executa `forge inspect <contrato> abi --json` no workspace contracts/agievm/."""
    result = subprocess.run(
        ["forge", "inspect", contract_name, "abi", "--json"],
        cwd=AGIEVM_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def canonical_abi_bytes(abi: list[dict]) -> bytes:
    """Serializa a ABI de forma canônica minificada para cálculo determinístico de SHA-256."""
    return json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")


def render_contract_payload(contract_name: str, abi: list[dict]) -> tuple[str, str]:
    """Gera o conteúdo JSON versionado de um contrato e seu SHA-256 canônico."""
    abi_sha256 = hashlib.sha256(canonical_abi_bytes(abi)).hexdigest()
    payload = {
        "schema_version": SCHEMA_VERSION,
        "contract": contract_name,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "abi_sha256": abi_sha256,
        "abi": abi,
    }
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    return rendered, abi_sha256


def render_readme_abi_table(manifest_contracts: dict[str, dict[str, str]]) -> str:
    """Renderiza o bloco Markdown determinístico de hashes ABI para contracts/agievm/README.md."""
    lines = [
        README_ABI_START,
        "| Contrato / Interface | Arquivo ABI | `abi_sha256` | `file_sha256` |",
        "| --- | --- | --- | --- |",
    ]
    for contract_name in sorted(manifest_contracts):
        entry = manifest_contracts[contract_name]
        lines.append(
            f"| `{contract_name}` | `{entry['file']}` | `{entry['abi_sha256']}` | `{entry['file_sha256']}` |"
        )
    lines.append(README_ABI_END)
    return "\n".join(lines)


def update_readme_abi_block(readme_text: str, manifest_contracts: dict[str, dict[str, str]]) -> str:
    """Substitui o bloco marcado de hashes ABI no README.md de forma determinística."""
    start_idx = readme_text.find(README_ABI_START)
    end_idx = readme_text.find(README_ABI_END)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError(
            f"Marcadores {README_ABI_START} / {README_ABI_END} ausentes ou inválidos em README.md."
        )
    end_idx += len(README_ABI_END)
    table_block = render_readme_abi_table(manifest_contracts)
    return readme_text[:start_idx] + table_block + readme_text[end_idx:]


def render_all() -> tuple[dict[Path, str], dict[str, dict[str, str]]]:
    """Gera todos os arquivos JSON determinísticos em memória."""
    outputs: dict[Path, str] = {}
    manifest_contracts: dict[str, dict[str, str]] = {}

    for contract_name in CONTRACTS:
        abi = inspect_abi(contract_name)
        rendered, abi_sha256 = render_contract_payload(contract_name, abi)
        rel_file = f"{contract_name}.json"
        outputs[ABI_DIR / rel_file] = rendered
        manifest_contracts[contract_name] = {
            "file": rel_file,
            "abi_sha256": abi_sha256,
            "file_sha256": hashlib.sha256(rendered.encode("utf-8")).hexdigest(),
        }

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "solc_version": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "contracts": manifest_contracts,
    }
    outputs[ABI_DIR / "manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    return outputs, manifest_contracts


def check_readme_drift(manifest_contracts: dict[str, dict[str, str]]) -> list[str]:
    """Valida se contracts/agievm/README.md contém a tabela marcada sincronizada com manifest.json."""
    if not README_PATH.is_file():
        return [f"arquivo ausente: {README_PATH.relative_to(AGIEVM_ROOT)}"]

    actual_readme = README_PATH.read_text(encoding="utf-8")
    try:
        expected_readme = update_readme_abi_block(actual_readme, manifest_contracts)
    except ValueError as exc:
        return [f"drift detectado em README.md: {exc}"]

    drifts: list[str] = []
    if actual_readme != expected_readme:
        drifts.append(f"drift detectado em: {README_PATH.relative_to(AGIEVM_ROOT)}")

    for contract_name in sorted(manifest_contracts):
        abi_sha256 = manifest_contracts[contract_name]["abi_sha256"]
        if abi_sha256 not in actual_readme:
            drifts.append(
                f"abi_sha256 ausente ou divergente em README.md para {contract_name}: {abi_sha256}"
            )
    return drifts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta ou valida ABIs JSON determinísticos do AGIEVM Stage 0."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida se os arquivos versionados em contracts/agievm/abi/ e README.md estão sem drift.",
    )
    args = parser.parse_args(argv)

    expected_outputs, manifest_contracts = render_all()

    if args.check:
        drifts: list[str] = []
        for path, expected_content in expected_outputs.items():
            if not path.is_file():
                drifts.append(f"arquivo ausente: {path.relative_to(AGIEVM_ROOT)}")
                continue
            actual_content = path.read_text(encoding="utf-8")
            if actual_content != expected_content:
                drifts.append(f"drift detectado em: {path.relative_to(AGIEVM_ROOT)}")

        drifts.extend(check_readme_drift(manifest_contracts))

        if drifts:
            print("Falha na verificação de drift de ABIs AGIEVM:", file=sys.stderr)
            for item in drifts:
                print(f"  - {item}", file=sys.stderr)
            print(
                "Execute `python3 contracts/agievm/scripts/export_abis.py` para atualizar.",
                file=sys.stderr,
            )
            return 1

        print(f"ABIs AGIEVM verificados sem drift ({', '.join(CONTRACTS)}, manifest, README.md).")
        return 0

    ABI_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in expected_outputs.items():
        path.write_text(content, encoding="utf-8")
        print(f"ABI exportado: {path.relative_to(AGIEVM_ROOT)}")

    if not README_PATH.is_file():
        print(f"Arquivo ausente: {README_PATH.relative_to(AGIEVM_ROOT)}", file=sys.stderr)
        return 1
    actual_readme = README_PATH.read_text(encoding="utf-8")
    updated_readme = update_readme_abi_block(actual_readme, manifest_contracts)
    README_PATH.write_text(updated_readme, encoding="utf-8")
    print(f"Tabela ABI sincronizada: {README_PATH.relative_to(AGIEVM_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
