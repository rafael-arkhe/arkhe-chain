"""Verificação offline MMR e gate de autorização assinado apoiados por `arkhe-native` e `arkhe-attestation`."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from typing import Any

from arkhe_attestation.contract import decode_strict_hex
from arkhe_attestation.gate import AuthorizationRejected, SignedAttestationGate
from arkhe_native import AKG_MMR_V2_PROFILE_ID, verify_mmr_v2_inclusion

from .perception import FusedPerceptionSnapshot, ObstacleDetection

FORBIDDEN_PRODUCER_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "arkhe",
    "agi_n1_copilot",
)
ALLOWED_AGI_CORE_MODULES: frozenset[str] = frozenset({"agi_core", "agi_core.receipt_kernel"})
OBSERVATIONAL_TELEMETRY_KINDS: frozenset[str] = frozenset(
    {
        "telemetry",
        "observational_telemetry",
        "observational",
        "metrics",
        "metric",
        "trace",
        "log",
        "logs",
        "self_report",
        "unattested_telemetry",
    }
)
ERR_TCB_ISOLATION_VIOLATION: str = "TCB_ISOLATION_VIOLATION"
ERR_TELEMETRY_AS_PROOF_REJECTED: str = "TELEMETRY_AS_PROOF_REJECTED"
_TELEMETRY_KIND_KEYS: tuple[str, ...] = (
    "evidence_kind",
    "record_kind",
    "payload_kind",
    "kind",
    "source",
    "attestation_kind",
    "proof_kind",
)


class VerificationError(ValueError):
    """Erro determinístico levantado na validação de provas MMR."""


def assert_verifier_tcb_isolated(loaded_modules: Mapping[str, Any] | None = None) -> None:
    """Impõe fail-closed o isolamento de TCB contra módulos do runtime produtor."""
    modules = sys.modules if loaded_modules is None else loaded_modules
    leaked: list[str] = []
    for mod in sorted(modules.keys()):
        if any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
        ):
            leaked.append(mod)
            continue
        if (mod == "agi_core" or mod.startswith("agi_core.")) and (
            mod not in ALLOWED_AGI_CORE_MODULES
        ):
            leaked.append(mod)
    if leaked:
        raise AssertionError(
            f"[{ERR_TCB_ISOLATION_VIOLATION}] Violação de fronteira TCB em arkhe_verify: {leaked}"
        )


def reject_observational_telemetry_payload(payload: Mapping[str, Any]) -> None:
    """Rejeita fail-closed payloads de telemetria observacional tentando se passar por prova."""
    if not isinstance(payload, Mapping):
        raise VerificationError(f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] payload inválido")
    if payload.get("telemetry_only") is True or payload.get("observational_only") is True:
        raise VerificationError(
            f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] telemetria observacional não é prova válida"
        )
    for key in _TELEMETRY_KIND_KEYS:
        raw_val = payload.get(key)
        if isinstance(raw_val, str) and raw_val.strip().lower() in OBSERVATIONAL_TELEMETRY_KINDS:
            raise VerificationError(
                f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] campo {key}={raw_val!r} indica telemetria observacional"
            )
    for label_key in ("epistemic_label", "tau_label", "epistemic_status"):
        raw_label = payload.get(label_key)
        if isinstance(raw_label, str) and raw_label.strip().upper() in {"CONFIRMADO", "CONFIRMED"}:
            raise VerificationError(
                f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] rótulo CONFIRMADO sem prova criptográfica atestada"
            )


def _normalize_hash_hex(item: object) -> str:
    """Normaliza um hash de prova MMR de 32 bytes para hexadecimal ASCII minúsculo estrito.

    Quando ``item`` é ``str``, exige hexadecimal ASCII minúsculo canônico de 64 caracteres
    (sem espaços, tabulações, quebras de linha ou letras maiúsculas), levantando
    ``VerificationError`` em modo fail-closed caso contrário.
    """
    if isinstance(item, str):
        try:
            raw = decode_strict_hex(item, field_name="mmr_hash", expected_bytes=32)
        except ValueError as exc:
            raise VerificationError(
                "each MMR proof hash must be a canonical 64-char lowercase hex string"
            ) from exc
    elif isinstance(item, (bytes, bytearray)):
        raw = bytes(item)
    elif isinstance(item, list):
        raw = bytes(item)
    else:
        raise VerificationError("each MMR proof hash must be a 32-byte sequence or hex string")
    if len(raw) != 32:
        raise VerificationError("each MMR proof hash must contain 32 bytes")
    return raw.hex()


class MmrVerifier:
    """Verificador fail-closed `AKG-MMR-v2` apoiado diretamente pelo kernel Rust `arkhe-native`."""

    def __init__(self, _module_path: object = None) -> None:
        # Mantém parâmetro opcional apenas para compatibilidade de assinatura legada.
        pass

    def verify(self, leaf: bytes, proof: dict, trusted_root: bytes) -> bool:
        assert_verifier_tcb_isolated()
        if not isinstance(leaf, (bytes, bytearray)):
            raise VerificationError("leaf must be bytes")
        if len(leaf) > 65536:
            raise VerificationError("proof request exceeds 64 KiB")
        if not isinstance(trusted_root, (bytes, bytearray)) or len(trusted_root) != 32:
            raise VerificationError("trusted_root must contain 32 bytes")
        if not isinstance(proof, dict):
            raise VerificationError("proof must be an AKG-MMR-v2 InclusionProof object")
        reject_observational_telemetry_payload(proof)
        expected_keys = {"profile", "leaf_index", "total_leaves", "hashes", "directions"}
        if set(proof.keys()) != expected_keys:
            raise VerificationError("proof must contain exact AKG-MMR-v2 InclusionProof fields")
        if proof.get("profile") != AKG_MMR_V2_PROFILE_ID:
            raise VerificationError(f"unsupported MMR profile: expected {AKG_MMR_V2_PROFILE_ID}")
        leaf_index = proof["leaf_index"]
        total_leaves = proof["total_leaves"]
        if type(total_leaves) is not int or total_leaves <= 0:
            raise VerificationError("total_leaves must be a positive integer")
        if type(leaf_index) is not int or not 0 <= leaf_index < total_leaves:
            raise VerificationError("leaf_index must satisfy 0 <= leaf_index < total_leaves")
        hashes = proof["hashes"]
        directions = proof["directions"]
        if not isinstance(hashes, list) or not isinstance(directions, list):
            raise VerificationError("hashes and directions must be lists")
        if len(hashes) != len(directions) or not all(isinstance(d, str) for d in directions):
            raise VerificationError("hashes and directions length mismatch")
        try:
            hashes_hex = [_normalize_hash_hex(h) for h in hashes]
            return bool(
                verify_mmr_v2_inclusion(
                    bytes(leaf),
                    leaf_index,
                    total_leaves,
                    hashes_hex,
                    directions,
                    bytes(trusted_root).hex(),
                    AKG_MMR_V2_PROFILE_ID,
                )
            )
        except VerificationError:
            raise
        except (ValueError, KeyError, TypeError) as error:
            raise VerificationError("invalid MMR proof encoding") from error


__all__ = [
    "ALLOWED_AGI_CORE_MODULES",
    "ERR_TCB_ISOLATION_VIOLATION",
    "ERR_TELEMETRY_AS_PROOF_REJECTED",
    "FORBIDDEN_PRODUCER_MODULE_PREFIXES",
    "OBSERVATIONAL_TELEMETRY_KINDS",
    "MmrVerifier",
    "VerificationError",
    "SignedAttestationGate",
    "AuthorizationRejected",
    "FusedPerceptionSnapshot",
    "ObstacleDetection",
    "assert_verifier_tcb_isolated",
    "reject_observational_telemetry_payload",
]
