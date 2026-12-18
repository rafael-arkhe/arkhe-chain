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
import re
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
    "AutomataDcapQuoteAdapter",
    "Uni7BridgeReceiver",
    "MetacognitiveGate",
    "ProofSchemeRouter",
    "Bn254Groth16Adapter",
    "Bls12381VerifierAdapter",
    "PqStarkVerifierAdapter",
    "IOpenACVerifier",
    "LeanIMTPlus",
    "ISeamS6",
    "SeamS6AxiomaticCore",
)

AGIEVM_ROOT = Path(__file__).resolve().parent.parent
ABI_DIR = AGIEVM_ROOT / "abi"
README_PATH = AGIEVM_ROOT / "README.md"
M4_FORK_CONFIG_PATH = AGIEVM_ROOT / "m4-fork-config.json"
README_ABI_START = "<!-- BEGIN:AGIEVM_ABI_HASHES -->"
README_ABI_END = "<!-- END:AGIEVM_ABI_HASHES -->"
ARBITRUM_SEPOLIA_CHAIN_ID = 421614
FORBIDDEN_README_SUBSTRINGS = (
    "123456789",
    "0x3165ad...",
    "src/PinnedSkillRegistry.sol",
)
_HEX_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_ADDRESS = "0x" + ("0" * 40)
_MASK64 = (1 << 64) - 1
_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak256(data: bytes) -> bytes:
    """Calcula Keccak-256 (padding Ethereum 0x01) sem dependências externas."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        for rc in _KECCAK_RC:
            c = [
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                for x in range(5)
            ]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    )
            state[0] ^= rc

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def to_eip55_checksum(address: str) -> str:
    """Retorna o endereço Ethereum no formato EIP-55."""
    addr_lower = address[2:].lower()
    digest_hex = _keccak256(addr_lower.encode("ascii")).hex()
    checksummed = "".join(
        ch.upper() if int(digest_hex[idx], 16) >= 8 else ch for idx, ch in enumerate(addr_lower)
    )
    return "0x" + checksummed


def validate_m4_fork_config() -> tuple[list[str], dict | None]:
    """Valida o manifesto canônico contracts/agievm/m4-fork-config.json."""
    rel = (
        M4_FORK_CONFIG_PATH.relative_to(AGIEVM_ROOT)
        if M4_FORK_CONFIG_PATH.is_relative_to(AGIEVM_ROOT)
        else M4_FORK_CONFIG_PATH.name
    )
    if not M4_FORK_CONFIG_PATH.is_file():
        return [f"arquivo ausente: {rel}"], None

    try:
        data = json.loads(M4_FORK_CONFIG_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"JSON inválido em {rel}: {exc}"], None

    if not isinstance(data, dict):
        return [f"manifesto inválido em {rel}: esperado objeto JSON"], None

    errors: list[str] = []
    chain_id = data.get("chain_id")
    if isinstance(chain_id, bool) or chain_id != ARBITRUM_SEPOLIA_CHAIN_ID:
        errors.append(
            f"chain_id inválido em {rel}: esperado {ARBITRUM_SEPOLIA_CHAIN_ID}, recebido {chain_id!r}"
        )

    pinned_block = data.get("pinned_block")
    if isinstance(pinned_block, bool) or not isinstance(pinned_block, int) or pinned_block <= 0:
        errors.append(
            f"pinned_block inválido em {rel}: esperado inteiro > 0, recebido {pinned_block!r}"
        )
    elif pinned_block == 123456789:
        errors.append(f"pinned_block placeholder (123456789) proibido em {rel}")

    chatevm_address = data.get("chatevm_address")
    if not isinstance(chatevm_address, str) or not _HEX_ADDRESS_RE.match(chatevm_address):
        errors.append(f"chatevm_address malformado em {rel}: {chatevm_address!r}")
    elif chatevm_address.lower() == _ZERO_ADDRESS:
        errors.append(f"chatevm_address não pode ser o endereço zero em {rel}")
    else:
        expected_checksum = to_eip55_checksum(chatevm_address)
        if chatevm_address != expected_checksum:
            errors.append(
                f"chatevm_address fora do formato EIP-55 em {rel}: "
                f"recebido {chatevm_address}, esperado {expected_checksum}"
            )

    return errors, data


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
    """Valida README.md (tabela ABI, contagem de contratos, ausência de placeholders) e m4-fork-config.json."""
    drifts: list[str] = []
    m4_errors, m4_config = validate_m4_fork_config()
    drifts.extend(m4_errors)

    if not README_PATH.is_file():
        drifts.append(f"arquivo ausente: {README_PATH.relative_to(AGIEVM_ROOT)}")
        return drifts

    actual_readme = README_PATH.read_text(encoding="utf-8")
    try:
        expected_readme = update_readme_abi_block(actual_readme, manifest_contracts)
    except ValueError as exc:
        drifts.append(f"drift detectado em README.md: {exc}")
        return drifts

    if actual_readme != expected_readme:
        drifts.append(f"drift detectado em: {README_PATH.relative_to(AGIEVM_ROOT)}")

    expected_count = len(manifest_contracts)
    expected_count_phrase = f"{expected_count} contratos exportados"
    if expected_count_phrase not in actual_readme:
        drifts.append(
            f"contagem de contratos exportados desatualizada em README.md: esperado '{expected_count_phrase}'"
        )

    for match in re.finditer(r"\b(\d+)\s+contratos\s+exportados\b", actual_readme):
        found_count = int(match.group(1))
        if found_count != expected_count:
            drifts.append(
                f"contagem divergente em README.md: '{match.group(0)}' (esperado {expected_count})"
            )

    for forbidden in FORBIDDEN_README_SUBSTRINGS:
        if forbidden in actual_readme:
            drifts.append(
                f"referência obsoleta ou placeholder proibido em README.md: '{forbidden}'"
            )

    if m4_config is not None and not m4_errors:
        pinned_block_str = str(m4_config["pinned_block"])
        chatevm_addr = m4_config["chatevm_address"]
        if f"PINNED_BLOCK={pinned_block_str}" not in actual_readme:
            drifts.append(
                f"README.md não referencia PINNED_BLOCK={pinned_block_str} de m4-fork-config.json"
            )
        if chatevm_addr not in actual_readme:
            drifts.append(
                f"README.md não referencia chatevm_address={chatevm_addr} de m4-fork-config.json"
            )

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

        print(
            f"ABIs AGIEVM verificados sem drift ({', '.join(CONTRACTS)}, manifest, m4-fork-config.json, README.md)."
        )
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
