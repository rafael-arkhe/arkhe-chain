#!/usr/bin/env python3
"""Exporta ABIs JSON determinísticos e versionados do AGIEVM Stage 0 via `forge inspect`.

Uso:
  python3 contracts/agievm/scripts/export_abis.py                              # regenera contracts/agievm/abi/
  python3 contracts/agievm/scripts/export_abis.py --check                      # valida ausência de drift em CI
  python3 contracts/agievm/scripts/export_abis.py --check-breaking origin/main # bloqueia quebra de ABI contra base_ref
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

SCHEMA_VERSION = "agievm-abi-v1"
SEAMS_SCHEMA_VERSION = "agievm-seams-v1"
ABI_BREAKING_SCHEMA_VERSION = "arkhe-abi-breaking-v1"
BREAKING_OVERRIDE_LABEL = "contract-breaking-approved"
SUBPROCESS_TIMEOUT_SECS = 30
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
    "ISeamS7",
    "SeamS7AuthorityVerifier",
)

AGIEVM_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = AGIEVM_ROOT / "src"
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
_REASON_CODE_CONST_RE = re.compile(
    r'\bbytes32\s+(?:(?:internal|public|private)\s+)?constant\s+([A-Z][A-Z0-9_]*)\s*=\s*keccak256\(\s*"([^"]+)"\s*\)\s*;',
    re.MULTILINE,
)
_STRUCT_ANSWER_HEADER_RE = re.compile(r"\bstruct\s+Answer\b")
_STRUCT_FIELD_RE = re.compile(
    r"\b(?:bytes\d*|uint\d*|int\d*|bool|address|string)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;"
)
_PREFLIGHT_FN_HEADER_RE = re.compile(r"\bfunction\s+_preflightAndExecute\s*\(")
_IS_ACTION_ALLOWED_INTERNAL_FN_HEADER_RE = re.compile(r"\bfunction\s+_isActionAllowed\s*\(")
_IS_ACTION_ALLOWED_FN_HEADER_RE = re.compile(r"\bfunction\s+isActionAllowed\s*\(")
_NON_DECISION_PREFIXES = ("PROOF_SCHEME_", "SCHEME_")
_ACTION_GATE_STEP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("verify_identity_g0", re.compile(r"\b_verifyIdentityG0\s*\(")),
    (
        "safety_plane_evaluate_action",
        re.compile(r"\b(?:safetyPlane\.evaluateAction|_evaluateSafetyPlane)\s*\("),
    ),
    ("verify_signature", re.compile(r"\b_verifySignature\s*\(")),
    ("verify_attested_trust", re.compile(r"\b_verifyAttestedTrust\s*\(")),
    ("monotonic_nonce", re.compile(r"\breq\.nonce\s*<=\s*lastNonce\s*\[")),
    ("capabilities_and_skill_pin", re.compile(r"\b_verifyAegisSkill\s*\(")),
    ("model_registry_and_proof_scheme", re.compile(r"\bmodelRegistry\.resolve\s*\(")),
    ("verify_seam_s7", re.compile(r"\b_verifySeamS7\s*\(")),
    ("safety_plane_consume_action_budget", re.compile(r"\bsafetyPlane\.consumeActionBudget\s*\(")),
    ("consume_identity_g0", re.compile(r"\b_consumeIdentityG0\s*\(")),
    ("chat_model_chat", re.compile(r"\b(?:IChatModel\s*\([^)]*\)\.chat|_invokeChatModel)\s*\(")),
)
_SAFETY_PLANE_CHECK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("permanent_safety_veto", re.compile(r"\bpermanentSafetyVeto\s*\[")),
    ("circuit_breaker", re.compile(r"\bcircuitBreakerTripped\b")),
    ("proposal_hold", re.compile(r"\bProposalHoldState\.HELD\b")),
    ("heartbeat_fresh", re.compile(r"!\s*isHeartbeatFresh\s*\(")),
    ("vetoed_proposal_or_paused_model", re.compile(r"\bvetoedProposal\s*\[")),
    ("policy_version_active", re.compile(r"\bpolicyRegistry\.isPolicyVersionActive\s*\(")),
    ("policy_model_match", re.compile(r"\brecord\.modelId\s*!=\s*modelId\b")),
    ("require_registered_claim", re.compile(r"\brequireRegisteredClaim\b")),
    ("allowed_models", re.compile(r"!\s*allowedModels\s*\[")),
    ("action_budget_window", re.compile(r"\bwindowActionCount\s*\[")),
)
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


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                "FAIL_CLOSED: chave JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
            ) from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def _loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1)."""
    if not isinstance(raw_text, str):
        raise ValueError(
            f"FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str, obtido {type(raw_text).__name__}"
        )
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1"
        ) from exc
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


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
        data = _loads_strict_json(M4_FORK_CONFIG_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError) as exc:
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
    try:
        result = subprocess.run(
            ["forge", "inspect", contract_name, "abi", "--json"],
            cwd=AGIEVM_ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"FAIL_CLOSED: timeout ({SUBPROCESS_TIMEOUT_SECS}s) ao executar forge inspect para {contract_name}"
        ) from exc
    return _loads_strict_json(result.stdout)


def canonical_abi_bytes(abi: list[dict]) -> bytes:
    """Serializa a ABI de forma canônica minificada para cálculo determinístico de SHA-256."""
    return json.dumps(abi, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")


@dataclass(frozen=True)
class AbiBreakingDiff:
    """Divergência incompatível detectada entre a ABI base e a ABI atual."""

    code: str
    contract: str
    kind: str
    signature: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "contract": self.contract,
            "kind": self.kind,
            "signature": self.signature,
            "detail": self.detail,
        }


def _canonical_abi_type(param: dict) -> str:
    """Normaliza o tipo Solidity de um parâmetro ABI (incluindo tuplas aninhadas e arrays)."""
    param_type = str(param.get("type", ""))
    if param_type.startswith("tuple"):
        suffix = param_type[len("tuple") :]
        components = param.get("components") or []
        inner = ",".join(_canonical_abi_type(comp) for comp in components)
        return f"({inner}){suffix}"
    return param_type


def canonical_abi_signatures(abi: list[dict]) -> dict[str, dict[str, dict[str, object]]]:
    """Extrai assinaturas canônicas determinísticas de funções, eventos e erros de uma ABI."""
    signatures: dict[str, dict[str, dict[str, object]]] = {
        "function": {},
        "event": {},
        "error": {},
    }
    for entry in abi:
        if not isinstance(entry, dict):
            continue
        item_type = entry.get("type")
        if item_type not in signatures:
            continue
        name = str(entry.get("name", ""))
        inputs = entry.get("inputs") or []
        input_types = [_canonical_abi_type(param) for param in inputs]
        sig = f"{name}({','.join(input_types)})"
        if item_type == "function":
            outputs = entry.get("outputs") or []
            signatures["function"][sig] = {
                "outputs": [_canonical_abi_type(param) for param in outputs],
                "stateMutability": str(entry.get("stateMutability", "")),
            }
        elif item_type == "event":
            signatures["event"][sig] = {
                "indexed": [bool(param.get("indexed", False)) for param in inputs],
                "anonymous": bool(entry.get("anonymous", False)),
            }
        else:
            signatures["error"][sig] = {}
    return signatures


def diff_abi_compatibility(
    contract_name: str,
    base_abi: list[dict],
    head_abi: list[dict],
) -> list[AbiBreakingDiff]:
    """Compara ABIs base vs head e retorna todas as quebras de compatibilidade retroativa."""
    base_sigs = canonical_abi_signatures(base_abi)
    head_sigs = canonical_abi_signatures(head_abi)
    diffs: list[AbiBreakingDiff] = []

    for sig, base_meta in sorted(base_sigs["function"].items()):
        head_meta = head_sigs["function"].get(sig)
        if head_meta is None:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_REMOVED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=f"função removida ou assinatura de entrada alterada em {contract_name}: {sig}",
                )
            )
            continue
        if head_meta["outputs"] != base_meta["outputs"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_OUTPUT_CHANGED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=(
                        f"retorno alterado em {contract_name}.{sig}: "
                        f"base={base_meta['outputs']} head={head_meta['outputs']}"
                    ),
                )
            )
        if head_meta["stateMutability"] != base_meta["stateMutability"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_FUNCTION_MUTABILITY_CHANGED",
                    contract=contract_name,
                    kind="function",
                    signature=sig,
                    detail=(
                        f"stateMutability alterado em {contract_name}.{sig}: "
                        f"base={base_meta['stateMutability']} head={head_meta['stateMutability']}"
                    ),
                )
            )

    for sig, base_meta in sorted(base_sigs["event"].items()):
        head_meta = head_sigs["event"].get(sig)
        if head_meta is None:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_EVENT_REMOVED",
                    contract=contract_name,
                    kind="event",
                    signature=sig,
                    detail=f"evento removido ou assinatura alterada em {contract_name}: {sig}",
                )
            )
            continue
        if (
            head_meta["indexed"] != base_meta["indexed"]
            or head_meta["anonymous"] != base_meta["anonymous"]
        ):
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_EVENT_SIGNATURE_CHANGED",
                    contract=contract_name,
                    kind="event",
                    signature=sig,
                    detail=(
                        f"metadados de tópico alterados no evento {contract_name}.{sig}: "
                        f"base={base_meta} head={head_meta}"
                    ),
                )
            )

    for sig in sorted(base_sigs["error"]):
        if sig not in head_sigs["error"]:
            diffs.append(
                AbiBreakingDiff(
                    code="ABI_ERROR_REMOVED",
                    contract=contract_name,
                    kind="error",
                    signature=sig,
                    detail=f"erro customizado removido ou alterado em {contract_name}: {sig}",
                )
            )

    diffs.sort(key=lambda item: (item.contract, item.kind, item.signature, item.code))
    return diffs


def _extract_abi_entries(raw_json: str, source_label: str) -> list[dict]:
    """Extrai a lista `abi` de um arquivo JSON versionado (ou lista ABI direta)."""
    parsed = _loads_strict_json(raw_json)
    if isinstance(parsed, dict) and isinstance(parsed.get("abi"), list):
        return parsed["abi"]
    if isinstance(parsed, list):
        return parsed
    raise ValueError(f"formato ABI JSON inválido em {source_label}")


def _resolve_git_repo_root(start_dir: Path) -> Path | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(start_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    root = proc.stdout.strip()
    return Path(root).resolve() if root else None


def check_breaking_against_ref(
    base_ref: str,
    *,
    allow_breaking: bool = False,
    abi_dir: Path | None = None,
    repo_root: Path | None = None,
) -> tuple[int, dict[str, object]]:
    """Compara ABIs atuais em `abi_dir` contra `<base_ref>` via git em modo fail-closed."""
    target_abi_dir = (abi_dir or ABI_DIR).resolve()
    resolved_repo_root = (
        repo_root.resolve() if repo_root is not None else _resolve_git_repo_root(target_abi_dir)
    )
    if resolved_repo_root is None:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"repositório git não encontrado para resolver base_ref '{base_ref}'",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        verify_proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved_repo_root),
                "rev-parse",
                "--verify",
                f"{base_ref}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"timeout ou falha ao resolver base_ref '{base_ref}' no git: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }
    if verify_proc.returncode != 0:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"base_ref inválido ou inacessível no git: '{base_ref}'",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        abi_rel_dir = target_abi_dir.relative_to(resolved_repo_root).as_posix()
    except ValueError as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"diretório ABI fora do repositório git: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    try:
        ls_proc = subprocess.run(
            [
                "git",
                "-C",
                str(resolved_repo_root),
                "ls-tree",
                "--name-only",
                base_ref,
                "--",
                f"{abi_rel_dir}/",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT_SECS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"timeout ou falha ao listar ABIs em {base_ref}:{abi_rel_dir}: {exc}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }
    if ls_proc.returncode != 0:
        diff = AbiBreakingDiff(
            code="ABI_INVALID_BASE_REF",
            contract="*",
            kind="contract",
            signature=base_ref,
            detail=f"falha ao listar ABIs em {base_ref}:{abi_rel_dir}: {ls_proc.stderr.strip()}",
        )
        return 1, {
            "schema_version": ABI_BREAKING_SCHEMA_VERSION,
            "status": "breaking_rejected",
            "base_ref": base_ref,
            "allow_breaking": allow_breaking,
            "contracts_checked": 0,
            "breaking_changes": [diff.to_dict()],
        }

    base_paths = [
        line.strip()
        for line in ls_proc.stdout.splitlines()
        if line.strip().endswith(".json") and Path(line.strip()).name != "manifest.json"
    ]

    all_diffs: list[AbiBreakingDiff] = []
    contracts_checked = 0
    hard_failure = False

    for rel_path in sorted(base_paths):
        filename = Path(rel_path).name
        contract_name = Path(filename).stem
        contracts_checked += 1

        try:
            show_proc = subprocess.run(
                ["git", "-C", str(resolved_repo_root), "show", f"{base_ref}:{rel_path}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=SUBPROCESS_TIMEOUT_SECS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_BASE_REF",
                    contract=contract_name,
                    kind="contract",
                    signature=rel_path,
                    detail=f"timeout ou falha ao ler {base_ref}:{rel_path}: {exc}",
                )
            )
            continue
        if show_proc.returncode != 0:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_BASE_REF",
                    contract=contract_name,
                    kind="contract",
                    signature=rel_path,
                    detail=f"falha ao ler {base_ref}:{rel_path}",
                )
            )
            continue

        head_file = target_abi_dir / filename
        if not head_file.is_file():
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_CONTRACT_REMOVED",
                    contract=contract_name,
                    kind="contract",
                    signature=filename,
                    detail=f"arquivo ABI removido em relação a {base_ref}: {rel_path}",
                )
            )
            continue

        try:
            base_abi = _extract_abi_entries(show_proc.stdout, f"{base_ref}:{rel_path}")
            head_abi = _extract_abi_entries(head_file.read_text(encoding="utf-8"), str(head_file))
        except (json.JSONDecodeError, ValueError) as exc:
            hard_failure = True
            all_diffs.append(
                AbiBreakingDiff(
                    code="ABI_INVALID_JSON",
                    contract=contract_name,
                    kind="contract",
                    signature=filename,
                    detail=f"ABI JSON inválido em {rel_path}: {exc}",
                )
            )
            continue
        all_diffs.extend(diff_abi_compatibility(contract_name, base_abi, head_abi))

    all_diffs.sort(key=lambda item: (item.contract, item.kind, item.signature, item.code))

    if not all_diffs:
        status = "ok"
        rc = 0
    elif allow_breaking and not hard_failure:
        status = "breaking_allowed"
        rc = 0
    else:
        status = "breaking_rejected"
        rc = 1

    report: dict[str, object] = {
        "schema_version": ABI_BREAKING_SCHEMA_VERSION,
        "status": status,
        "base_ref": base_ref,
        "allow_breaking": allow_breaking,
        "contracts_checked": contracts_checked,
        "breaking_changes": [item.to_dict() for item in all_diffs],
    }
    return rc, report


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
    rendered = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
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


def strip_solidity_comments(source: str) -> str:
    """Remove comentários Solidity (`//` e `/* ... */`) preservando literais de string."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_string = False

    while i < n:
        if in_string:
            if source[i] == "\\" and i + 1 < n:
                out.append(source[i : i + 2])
                i += 2
                continue
            if source[i] == '"':
                in_string = False
            out.append(source[i])
            i += 1
            continue

        if source[i : i + 2] == "//":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if source[i : i + 2] == "/*":
            i += 2
            while i + 1 < n and source[i : i + 2] != "*/":
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue

        if source[i] == '"':
            in_string = True
            out.append(source[i])
            i += 1
            continue

        out.append(source[i])
        i += 1

    return "".join(out)


def extract_solidity_block(source: str, header_re: re.Pattern[str], label: str) -> str:
    """Extrai o corpo delimitado por chaves `{ ... }` da primeira declaração que casar `header_re`."""
    cleaned = strip_solidity_comments(source)
    match = header_re.search(cleaned)
    if not match:
        raise ValueError(f"declaração Solidity ausente para {label}")
    brace_start = cleaned.find("{", match.end())
    if brace_start == -1:
        raise ValueError(f"bloco `{{ ... }}` não encontrado para {label}")
    depth = 0
    in_string = False
    i = brace_start
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return cleaned[brace_start + 1 : i]
        i += 1
    raise ValueError(f"bloco `{{ ... }}` não fechado para {label}")


def extract_reason_codes(source: str) -> list[str]:
    """Extrai os códigos canônicos de decisão de `ReasonCodes.sol` (excluindo esquemas de prova/assinatura)."""
    cleaned = strip_solidity_comments(source)
    codes: list[str] = []
    seen: set[str] = set()
    for match in _REASON_CODE_CONST_RE.finditer(cleaned):
        name, literal = match.group(1), match.group(2)
        if name.startswith(_NON_DECISION_PREFIXES):
            continue
        if name != literal:
            raise ValueError(
                f"constante `{name}` em ReasonCodes.sol diverge do literal keccak256(`{literal}`)"
            )
        if name in seen:
            raise ValueError(f"constante duplicada em ReasonCodes.sol: `{name}`")
        seen.add(name)
        codes.append(name)
    if not codes:
        raise ValueError("nenhum código de decisão extraído de ReasonCodes.sol")
    return codes


def extract_answer_fields(source: str) -> list[str]:
    """Extrai a lista ordenada de campos de `IChatModel.Answer`."""
    body = extract_solidity_block(source, _STRUCT_ANSWER_HEADER_RE, "IChatModel.Answer")
    fields = _STRUCT_FIELD_RE.findall(body)
    if not fields:
        raise ValueError("nenhum campo extraído de struct Answer em IChatModel.sol")
    return fields


def extract_ordered_steps(
    body: str, patterns: tuple[tuple[str, re.Pattern[str]], ...], label: str
) -> list[str]:
    """Retorna os identificadores de etapas encontrados em `body` na ordem exata de aparição."""
    located: list[tuple[int, str]] = []
    for step_id, pattern in patterns:
        match = pattern.search(body)
        if match is not None:
            located.append((match.start(), step_id))
    located.sort(key=lambda item: item[0])
    steps = [step_id for _, step_id in located]
    if not steps:
        raise ValueError(f"nenhuma etapa extraída de {label}")
    return steps


def build_seams_manifest(src_dir: Path = SRC_DIR) -> dict:
    """Constrói o manifesto canônico de seams AGIEVM diretamente das fontes Solidity."""
    source_files = (
        ("ActionGate.sol", src_dir / "ActionGate.sol"),
        ("IChatModel.sol", src_dir / "IChatModel.sol"),
        ("ReasonCodes.sol", src_dir / "ReasonCodes.sol"),
        ("SafetyPlane.sol", src_dir / "SafetyPlane.sol"),
    )
    texts: dict[str, str] = {}
    sources_meta: dict[str, dict[str, str]] = {}
    for filename, path in source_files:
        if not path.is_file():
            raise FileNotFoundError(f"fonte Solidity obrigatória ausente: {path}")
        raw_bytes = path.read_bytes()
        texts[filename] = raw_bytes.decode("utf-8")
        sources_meta[filename] = {
            "path": f"contracts/agievm/src/{filename}",
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }

    reason_codes = extract_reason_codes(texts["ReasonCodes.sol"])
    answer_fields = extract_answer_fields(texts["IChatModel.sol"])
    preflight_body = extract_solidity_block(
        texts["ActionGate.sol"],
        _PREFLIGHT_FN_HEADER_RE,
        "ActionGate._preflightAndExecute",
    )
    action_gate_steps = extract_ordered_steps(
        preflight_body,
        _ACTION_GATE_STEP_PATTERNS,
        "ActionGate._preflightAndExecute",
    )
    if _IS_ACTION_ALLOWED_INTERNAL_FN_HEADER_RE.search(texts["SafetyPlane.sol"]):
        safety_body = extract_solidity_block(
            texts["SafetyPlane.sol"],
            _IS_ACTION_ALLOWED_INTERNAL_FN_HEADER_RE,
            "SafetyPlane._isActionAllowed",
        )
    else:
        safety_body = extract_solidity_block(
            texts["SafetyPlane.sol"],
            _IS_ACTION_ALLOWED_FN_HEADER_RE,
            "SafetyPlane.isActionAllowed",
        )
    safety_plane_checks = extract_ordered_steps(
        safety_body,
        _SAFETY_PLANE_CHECK_PATTERNS,
        "SafetyPlane.isActionAllowed",
    )

    seams_body = {
        "schema_version": SEAMS_SCHEMA_VERSION,
        "sources": sources_meta,
        "reason_codes": reason_codes,
        "answer_fields": answer_fields,
        "action_gate_steps": action_gate_steps,
        "safety_plane_checks": safety_plane_checks,
    }
    seams_sha256 = hashlib.sha256(
        json.dumps(seams_body, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
            "utf-8"
        )
    ).hexdigest()
    return {**seams_body, "seams_sha256": seams_sha256}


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
        "seams": build_seams_manifest(),
    }
    outputs[ABI_DIR / "manifest.json"] = (
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n"
    )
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
    parser.add_argument(
        "--check-breaking",
        metavar="BASE_REF",
        default=None,
        help="Compara funções, eventos e erros das ABIs atuais contra BASE_REF e bloqueia quebras retroativas.",
    )
    parser.add_argument(
        "--allow-breaking",
        action="store_true",
        help=(
            "Dispensa explícita para quebras de ABI em --check-breaking "
            f"(acionada em CI apenas com label `{BREAKING_OVERRIDE_LABEL}`)."
        ),
    )
    args = parser.parse_args(argv)

    if args.check_breaking is not None and not args.check:
        rc, report = check_breaking_against_ref(
            args.check_breaking,
            allow_breaking=args.allow_breaking,
        )
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        if rc != 0:
            print(
                f"Falha no gate de compatibilidade ABI AGIEVM contra {args.check_breaking} "
                f"(use --allow-breaking / label `{BREAKING_OVERRIDE_LABEL}` para dispensa explícita).",
                file=sys.stderr,
            )
        elif report["status"] == "breaking_allowed":
            print(
                f"AVISO: quebras de ABI AGIEVM dispensadas explicitamente via --allow-breaking ({BREAKING_OVERRIDE_LABEL}).",
                file=sys.stderr,
            )
        return rc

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
        if args.check_breaking is not None:
            rc, report = check_breaking_against_ref(
                args.check_breaking,
                allow_breaking=args.allow_breaking,
            )
            print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
            return rc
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
