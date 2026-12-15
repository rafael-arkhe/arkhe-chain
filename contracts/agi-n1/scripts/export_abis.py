#!/usr/bin/env python3
"""Exporta ABIs JSON determinísticos e versionados do AGI-N1 Stage 0 via `forge inspect`.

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
SOLC_VERSION = "0.8.28"
EVM_VERSION = "cancun"
CONTRACTS: tuple[tuple[str, str], ...] = (
    ("AgiN1ActionGate", "AgiN1ActionGate.sol:AgiN1ActionGate"),
    ("AgiN1SafetyPlane", "AgiN1SafetyPlane.sol:AgiN1SafetyPlane"),
    ("AgiN1Stage3SafetyPlane", "AgiN1SafetyPlane.sol:AgiN1Stage3SafetyPlane"),
    ("ModelVersionRegistry", "ModelVersionRegistry.sol:ModelVersionRegistry"),
    ("N1EpisodeAnchor", "N1EpisodeAnchor.sol:N1EpisodeAnchor"),
)

AGI_N1_ROOT = Path(__file__).resolve().parent.parent
ABI_DIR = AGI_N1_ROOT / "abi"


def inspect_abi(contract_ref: str) -> list[dict]:
    """Executa `forge inspect <contrato> abi --json` no workspace contracts/agi-n1/."""
    result = subprocess.run(
        ["forge", "inspect", contract_ref, "abi", "--json"],
        cwd=AGI_N1_ROOT,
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


def render_all() -> dict[Path, str]:
    """Gera todos os arquivos JSON determinísticos em memória."""
    outputs: dict[Path, str] = {}
    manifest_contracts: dict[str, dict[str, str]] = {}

    for contract_name, contract_ref in CONTRACTS:
        abi = inspect_abi(contract_ref)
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
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta ou valida ABIs JSON determinísticos do AGI-N1 Stage 0."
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

        contract_list = ", ".join(name for name, _ in CONTRACTS)
        print(f"ABIs AGI-N1 verificados sem drift ({contract_list}, manifest).")
        return 0

    ABI_DIR.mkdir(parents=True, exist_ok=True)
    for path, content in expected_outputs.items():
        path.write_text(content, encoding="utf-8")
        print(f"ABI exportado: {path.relative_to(AGI_N1_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
