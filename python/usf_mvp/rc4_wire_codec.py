"""Contrato de codec raw-wire Protobuf, perfil normativo e projetor JCS para USF-CANON-1 RC4.

Módulo folha do grafo de dependências de `usf_mvp.rc4_*` (zero importações circulares e
zero nós `ast.Assert`, ativo sob `python -O`).
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DOMAIN_SEP_EVIDENCE_ID = b"USF-CANON-1-EVIDENCE-V1\x00"
DOMAIN_SEP_SIGNATURE_PREFIX = b"USF-CANON-1-SIG-V1\x00"
DOMAIN_SEP_CHECKPOINT = b"USF-CANON-1-CHECKPOINT-V1\x00"

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
JSON_SAFE_UINT_MAX = (1 << 53) - 1

SCALAR_TYPES = frozenset({"string", "bytes", "uint64", "uint32", "bool"})
VARINT_SCALAR_TYPES = frozenset({"uint64", "uint32", "bool"})

OCI_SHA256_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")

IDENTIFIER_SET_REPEATED_FIELDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("Scope", "resource_ids"),
        ("Scope", "control_ids"),
        ("RootPinRecord", "mount_flags"),
        ("AuthorityRecord", "allowed_roles"),
        ("RevocationRecord", "revoked_key_ids"),
        ("ThreatProfile", "required_independence_dimensions"),
        ("ThreatProfile", "mandatory_control_ids"),
        ("ThreatProfile", "explicitly_not_applicable_controls"),
        ("PolicyDecision", "mandatory_control_ids"),
        ("PolicyDecision", "optional_control_ids"),
        ("PolicyDecision", "not_applicable_control_ids"),
        ("ExecutionManifest", "test_ids"),
        ("ResourceMeasurement", "missing_metrics"),
        ("GraphCompletenessProof", "unobservable_gap_ids"),
        ("GraphCompletenessProof", "expected_entity_ids"),
        ("GraphCompletenessProof", "observed_entity_ids"),
        ("LUKSAttestation", "alternative_unlock_paths"),
    }
)

TERMINAL_VERIFIED_DOMAIN_STATES: dict[str, str] = {
    "root_pin_state": "ROOT_PIN_STATE_VERIFIED",
    "trusted_floor_state": "TRUSTED_FLOOR_STATE_COMMITTED",
    "nonce_state": "NONCE_TRANSACTION_STATE_COMMIT_CONFIRMED",
    "key_epoch_state": "KEY_EPOCH_STATE_FINALIZED",
    "tpm_quote_state": "T_P_M_QUOTE_STATE_ACCEPTED",
    "graph_state": "GRAPH_STATE_COMPLETE",
    "execution_state": "EXECUTION_STATE_VERIFIED",
    "luks_subcontrol_state": "LUKS_SUBCONTROL_STATE_VERIFIED",
}


class Rc4ValidationError(ValueError):
    """Erro determinístico fail-closed da validação USF-CANON-1 RC4."""

    def __init__(self, code: str, message: str, path: str = "$") -> None:
        super().__init__(f"[{code}] {path}: {message}")
        self.code = code
        self.detail = message
        self.path = path


def require_rc4(condition: bool, code: str, message: str, path: str = "$") -> None:
    """Verificação ativa sob `python -O` (substitui `assert`)."""
    if not condition:
        raise Rc4ValidationError(code, message, path)


def default_rc4_schema_dir() -> Path:
    """Localiza `schemas/usf/canon_v1_rc4` a partir da árvore do repositório."""
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "schemas" / "usf" / "canon_v1_rc4"


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_strict_nfc(text: str, path: str) -> None:
    require_rc4(isinstance(text, str), "TYPE_MISMATCH", "esperado str UTF-8", path)
    require_rc4(
        unicodedata.is_normalized("NFC", text),
        "NFC_VIOLATION",
        "string fora da forma normal Unicode NFC",
        path,
    )


@dataclass(frozen=True)
class FieldSpec:
    number: int
    name: str
    field_type: str
    label: str  # "optional" | "repeated" | "singular_message" | "oneof_member"
    oneof: str | None
    presence_class: str  # "REQ" | "OPT" | "COND"
    preimage_projection: str
    producer_declared_non_authoritative: bool
    condition_predicate: dict[str, Any] | None
    repeated_cardinality: dict[str, Any] | None
    digest_constraint: str | None


@dataclass(frozen=True)
class MessageSpec:
    name: str
    oneofs: tuple[str, ...]
    fields_by_number: dict[int, FieldSpec]
    fields_by_name: dict[str, FieldSpec]
    ordered_fields: tuple[FieldSpec, ...] = ()
    field_names: frozenset[str] = frozenset()
    oneof_members: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class EnumSpec:
    name: str
    number_to_name: dict[int, str]
    name_to_number: dict[str, int]
    provisional_numbers: frozenset[int]


class Rc4NormativeProfile:
    """Registro normativo em memória carregado de `usf_canon_v1_rc4_normative_profile.json`."""

    raw: dict[str, Any]
    enums: dict[str, EnumSpec]
    messages: dict[str, MessageSpec]

    def __init__(self, raw: dict[str, Any]) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def is_enum(self, type_name: str) -> bool:
        raise NotImplementedError("implementação movida no Commit 2")

    def is_message(self, type_name: str) -> bool:
        raise NotImplementedError("implementação movida no Commit 2")


def load_rc4_normative_profile(schema_dir: Path | None = None) -> Rc4NormativeProfile:
    raise NotImplementedError("implementação movida no Commit 2")


class StrictProtoWireCodec:
    """Codificador e decodificador raw-wire Protobuf fail-closed para `usf.canon.v1`."""

    profile: Rc4NormativeProfile

    def __init__(self, profile: Rc4NormativeProfile) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def expected_wire_type(self, field_type: str) -> int:
        raise NotImplementedError("implementação movida no Commit 2")

    def resolve_enum_to_number(
        self,
        enum_name: str,
        val: int | str,
        path: str,
        *,
        allow_unspecified: bool = False,
        allow_provisional_enums: bool = True,
    ) -> int:
        raise NotImplementedError("implementação movida no Commit 2")

    def resolve_enum_to_name(
        self,
        enum_name: str,
        val: int | str,
        path: str,
        *,
        allow_unspecified: bool = False,
        allow_provisional_enums: bool = True,
    ) -> str:
        raise NotImplementedError("implementação movida no Commit 2")

    def encode_message(self, message_name: str, data: dict[str, Any], path: str = "$") -> bytes:
        raise NotImplementedError("implementação movida no Commit 2")

    def decode_strict_wire(self, message_name: str, wire: bytes, path: str = "$") -> dict[str, Any]:
        raise NotImplementedError("implementação movida no Commit 2")


def serialize_rfc8785_jcs(obj: Any) -> bytes:
    """Serializa uma estrutura JSON (sem floats) conforme RFC 8785 (JCS)."""
    raise NotImplementedError("implementação movida no Commit 2")


class UsfCanon1Rc4Projector:
    """Projetor determinístico para JCS (assinatura e derivação de `evidence_id`)."""

    profile: Rc4NormativeProfile
    codec: StrictProtoWireCodec

    def __init__(self, profile: Rc4NormativeProfile) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def evaluate_condition(
        self,
        message_name: str,
        field_name: str,
        data: dict[str, Any],
        path: str,
    ) -> bool:
        raise NotImplementedError("implementação movida no Commit 2")

    def project_message_to_json_obj(
        self,
        message_name: str,
        data: dict[str, Any],
        *,
        projection_mode: str = "signature",
        path: str = "$",
    ) -> dict[str, Any]:
        raise NotImplementedError("implementação movida no Commit 2")

    def signature_preimage_bytes(self, message_name: str, data: dict[str, Any]) -> bytes:
        raise NotImplementedError("implementação movida no Commit 2")

    def signature_preimage_sha256(self, message_name: str, data: dict[str, Any]) -> bytes:
        raise NotImplementedError("implementação movida no Commit 2")

    def derive_evidence_id(self, envelope: dict[str, Any]) -> str:
        raise NotImplementedError("implementação movida no Commit 2")

    def compute_checkpoint_digest(self, checkpoint: dict[str, Any]) -> bytes:
        raise NotImplementedError("implementação movida no Commit 2")


__all__ = [
    "DOMAIN_SEP_CHECKPOINT",
    "DOMAIN_SEP_EVIDENCE_ID",
    "DOMAIN_SEP_SIGNATURE_PREFIX",
    "HEX_LOWER_RE",
    "IDENTIFIER_SET_REPEATED_FIELDS",
    "JSON_SAFE_UINT_MAX",
    "OCI_SHA256_RE",
    "SCALAR_TYPES",
    "TERMINAL_VERIFIED_DOMAIN_STATES",
    "UINT32_MAX",
    "UINT64_MAX",
    "VARINT_SCALAR_TYPES",
    "EnumSpec",
    "FieldSpec",
    "MessageSpec",
    "Rc4NormativeProfile",
    "Rc4ValidationError",
    "StrictProtoWireCodec",
    "UsfCanon1Rc4Projector",
    "default_rc4_schema_dir",
    "load_rc4_normative_profile",
    "require_rc4",
    "serialize_rfc8785_jcs",
    "sha256_bytes",
    "sha256_hex",
    "validate_strict_nfc",
]
