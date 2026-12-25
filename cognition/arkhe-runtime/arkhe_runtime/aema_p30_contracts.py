"""Interfaces, tipos fechados e 10 JSON Schemas canônicos do AEMA-001/P30.

Este módulo declara exclusivamente os contratos públicos (enums, dataclasses
imutáveis, protocolos, exceções tipadas e o catálogo fechado dos 10 JSON Schemas
Draft 2020-12 com `additionalProperties: false`) especificados em:
- `AEMA-001-P30-O0-ARCHITECTURAL-REVIEW-ADDENDUM-v1.3.7-draft` / `v1.3.6-draft`;
- `Coverage Framework v1.1-draft`;
- `Verification Spec v1.0`;
- `P30 Foundation Spec v1.0`.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# =============================================================================
# Constantes Canônicas AEMA-001/P30
# =============================================================================

JSON_SCHEMA_DRAFT_2020_12: str = "https://json-schema.org/draft/2020-12/schema"
AEMA_SCHEMA_BASE_URI: str = "https://arkhe.io/schemas/aema-001-p30"

IRRELEVANCE_PROOF_DOMAIN: str = "aema/irrelevance-proof/v1"
IDEMPOTENCY_FINGERPRINT_DOMAIN: str = "aema/idempotency-fingerprint"
IDEMPOTENCY_FINGERPRINT_VERSION: str = "1.0.0"

HKDF_INFO_C2S: bytes = b"aema/hs-c2s/v1"
HKDF_INFO_S2C: bytes = b"aema/hs-s2c/v1"
CONFIRM_INIT_DOMAIN: bytes = b"aema/confirm-init/v1"
CONFIRM_RESP_DOMAIN: bytes = b"aema/confirm-resp/v1"
CONFIRM_INIT_ROLE: bytes = b"INITIATOR"
CONFIRM_RESP_ROLE: bytes = b"RESPONDER"

MLKEM_768_PUBLIC_KEY_BYTES: int = 1184
MLKEM_768_CIPHERTEXT_BYTES: int = 1088

STRICT_JSON_MAX_DEPTH: int = 32
STRICT_JSON_MAX_BYTES: int = 1_048_576

UINT64_MAX: int = (1 << 64) - 1
SHA256_HEX_PATTERN: str = r"^[a-f0-9]{64}$"
LOWER_HEX_PATTERN: str = r"^[a-f0-9]+$"
UTC_RFC3339_PATTERN: str = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$"
CHECK_ID_KEY_PATTERN: str = r"^[A-Za-z0-9._:-]+$"
NON_EMPTY_KEY_PATTERN: str = r"^.+$"


# =============================================================================
# Exceções Tipadas
# =============================================================================


class AemaP30Error(ValueError):
    """Erro determinístico fail-closed para violações de contrato AEMA-001/P30."""

    def __init__(self, message: str, *, reason_code: str = "AEMA_CONTRACT_VIOLATION") -> None:
        super().__init__(message)
        self.reason_code = reason_code


class AemaStrictJsonError(AemaP30Error):
    """Erro determinístico lançado pelo parser StrictJSON / canonicalizador JCS AEMA."""


# =============================================================================
# Enums Fechados (`V45-01`–`V45-05`, `O0-I15`, Handshake, `O0-I17`)
# =============================================================================


class TriBool(str, Enum):
    """Lógica trivalorada fechada para verificações e validação de evidências."""

    TRUE = "TRUE"
    FALSE = "FALSE"
    UNAVAILABLE = "UNAVAILABLE"


class EvidenceStatus(str, Enum):
    """Estado de evidência associada a um check de verificação."""

    VALID = "VALID"
    INVALID = "INVALID"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_REQUIRED = "NOT_REQUIRED"


class HistoricalEvidence(str, Enum):
    """Estado da evidência histórica para classificação de veredito."""

    PROVEN = "PROVEN"
    FALSE = "FALSE"
    UNAVAILABLE = "UNAVAILABLE"
    INSUFFICIENT = "INSUFFICIENT"
    NOT_REQUIRED = "NOT_REQUIRED"


class ErrorClass(str, Enum):
    """Taxonomia fechada de classe de erro separada de `internal_fault`."""

    NONE = "NONE"
    DETERMINISTIC_INPUT_VIOLATION = "DETERMINISTIC_INPUT_VIOLATION"
    KNOWN_TRANSIENT_INFRA_ERROR = "KNOWN_TRANSIENT_INFRA_ERROR"
    DEPENDENCY_UNAVAILABLE_NON_INFRA = "DEPENDENCY_UNAVAILABLE_NON_INFRA"
    UNKNOWN_OR_INTERNAL_ERROR = "UNKNOWN_OR_INTERNAL_ERROR"


class Verdict(str, Enum):
    """Veredito final fechado emitido por `ClassifyVerdict` e primitivas correlatas."""

    ACCEPT = "ACCEPT"
    REJECT = "REJECT"
    BLOCKED = "BLOCKED"
    INCONCLUSIVE = "INCONCLUSIVE"


class KeyStatus(str, Enum):
    """Estado de ciclo de vida de uma chave no `KeyRegistrySnapshot`."""

    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class RevocationReason(str, Enum):
    """Motivo canônico de revogação de chave."""

    ADMINISTRATIVE = "ADMINISTRATIVE"
    COMPROMISED = "COMPROMISED"
    UNKNOWN = "UNKNOWN"


class KeyPermission(str, Enum):
    """Permissões explícitas atribuídas a entradas do `KeyRegistrySnapshot`."""

    IRRELEVANCE_ATTESTER = "IRRELEVANCE_ATTESTER"
    ATTESTATION_SIGNER = "ATTESTATION_SIGNER"
    HANDSHAKE_SIGNER = "HANDSHAKE_SIGNER"
    POLICY_SIGNER = "POLICY_SIGNER"
    AUDIT_SIGNER = "AUDIT_SIGNER"


class HandshakeMessageType(str, Enum):
    """Tipos de mensagem da máquina de estados de handshake M1..M4."""

    M1 = "M1"
    M2 = "M2"
    M3 = "M3"
    M4 = "M4"


class HandshakeState(str, Enum):
    """Estados fechados da máquina de estados do handshake AEMA."""

    INIT = "INIT"
    M1_SENT = "M1_SENT"
    M2_RECEIVED = "M2_RECEIVED"
    M3_SENT = "M3_SENT"
    ESTABLISHED = "ESTABLISHED"
    ABORTED = "ABORTED"


class AuditState(str, Enum):
    """Os 8 estados fechados da classificação de auditoria `O0-I17`."""

    CORRUPT = "CORRUPT"
    UNAVAILABLE = "UNAVAILABLE"
    HISTORY_INCOMPLETE = "HISTORY_INCOMPLETE"
    RESTORE_PENDING = "RESTORE_PENDING"
    INCONSISTENT = "INCONSISTENT"
    TOMBSTONE = "TOMBSTONE"
    FULL = "FULL"
    ABSENT = "ABSENT"


class ProofResolutionStatus(str, Enum):
    """Resultado de resolução de artefato de prova de irrelevância."""

    FOUND = "FOUND"
    MISSING = "MISSING"
    UNAVAILABLE = "UNAVAILABLE"


class TransformationStatus(str, Enum):
    """Estado de uma transformação na allowlist autorizada (`O0-I15`)."""

    ACTIVE = "ACTIVE"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


class EffectVerificationStatus(str, Enum):
    """Resultado da etapa `EffectVerification` na cadeia `O0-I20`."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"


class DispatchOutcome(str, Enum):
    """Resultado do evento `DispatchConsumptionEvent`."""

    DISPATCHED = "DISPATCHED"
    DUPLICATE_BLOCKED = "DUPLICATE_BLOCKED"
    EXPIRED_REJECTED = "EXPIRED_REJECTED"
    FAILED = "FAILED"


# =============================================================================
# Dataclasses Imutáveis de Contrato
# =============================================================================


@dataclass(frozen=True)
class EvidenceValidationResult:
    """Resultado simétrico de validação de evidência com os 6 campos `TriBool`."""

    resolved: TriBool
    content_hash_matched: TriBool
    bound_to_check_id: TriBool
    issuer_authorized: TriBool
    signature_valid: TriBool
    not_expired: TriBool


@dataclass(frozen=True)
class CheckInput:
    """Item individual de verificação submetido a `ClassifyVerdict`."""

    check_id: str
    result: TriBool
    evidence_required: bool
    evidence_status: EvidenceStatus
    evidence_ref: str | None = None
    irrelevance_proof_ref: str | None = None


@dataclass(frozen=True)
class ClassifyVerdictResult:
    """Saída estruturada e fechada de `ClassifyVerdict` e `ValidateClassifyInputs`."""

    verdict: Verdict
    reason_code: str
    error_class: ErrorClass
    internal_fault: bool
    failed_checks: tuple[str, ...] = ()
    unavailable_checks: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProofResolutionResult:
    """Retorno tipado de um resolvedor de `OptionalIrrelevanceProof`."""

    status: ProofResolutionStatus
    proof: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class IrrelevanceProofVerificationResult:
    """Resultado fail-closed de `VerifyIrrelevanceProof`."""

    verdict: Verdict
    reason_code: str
    error_class: ErrorClass
    internal_fault: bool


@dataclass(frozen=True)
class KeyRegistryEntry:
    """Entrada individual do `KeyRegistrySnapshot`."""

    key_id: str
    key_version: int
    signer_id: str
    key_epoch: int
    algorithm: str
    public_key_hex: str
    status: KeyStatus
    permissions: tuple[KeyPermission, ...]
    revocation_reason: RevocationReason | None = None
    revoked_at_utc: str | None = None


@dataclass(frozen=True)
class KeyRegistrySnapshotModel:
    """Snapshot imutável de registro de chaves para verificação de assinaturas."""

    snapshot_version: int
    generated_at_utc: str
    entries: tuple[KeyRegistryEntry, ...]


@dataclass(frozen=True)
class AuthorizedTransformation:
    """Entrada autorizada em `AuthorizedTransformations(d)` para `O0-I15`."""

    transformation_ref: str
    transformation_version: str
    transformation_sha256: str
    status: TransformationStatus
    allowlist_version: str


@dataclass(frozen=True)
class TransformationDecision:
    """Decisão de política `d` que autoriza faixa SemVer e versão da allowlist."""

    allowlist_version: str
    required_transformation_range: str


@dataclass(frozen=True)
class TransformationRequest:
    """Requisição `r` avaliada por `TransformationCorrectness(r, d)`."""

    transformation_ref: str
    authorized_arguments: Mapping[str, Any]
    execution_arguments: Mapping[str, Any]


@dataclass(frozen=True)
class TransformationCorrectnessResult:
    """Resultado de `TransformationCorrectness(r, d)`."""

    verdict: Verdict
    reason_code: str
    error_class: ErrorClass
    internal_fault: bool


@dataclass(frozen=True)
class HandshakeDerivedKeys:
    """Chaves direcionais derivadas via `HKDF-SHA256` no handshake AEMA."""

    k_c2s: bytes
    k_s2c: bytes


@dataclass(frozen=True)
class HandshakeConfirmTags:
    """Tags HMAC-SHA256 de confirmação mútua do handshake AEMA."""

    confirm_init_hex: str
    confirm_resp_hex: str
    transcript_digest_sha256: str


@dataclass(frozen=True)
class AuditStateSignals:
    """Sinais de entrada da tabela verdade total de `O0-I17` (`classify_audit_state`)."""

    integrity_corrupt: bool = False
    storage_unavailable: bool = False
    history_incomplete: bool = False
    restore_pending: bool = False
    state_inconsistent: bool = False
    has_tombstone: bool = False
    has_snapshot: bool = False
    tombstone_seq: int | None = None
    snapshot_seq: int | None = None


@dataclass(frozen=True)
class AuditStateClassificationResult:
    """Classificação determinística emitida por `classify_audit_state` (`O0-I17`)."""

    state: AuditState
    precedence_rank: int
    reason_code: str
    snapshot_seq: int | None = None
    tombstone_seq: int | None = None


# =============================================================================
# Protocolos Públicos (Injeção de Dependência Fail-Closed)
# =============================================================================


@runtime_checkable
class IrrelevanceProofResolverProtocol(Protocol):
    """Protocolo para resolução de `OptionalIrrelevanceProof` a partir de `proof_ref` SHA-256."""

    def __call__(self, proof_ref: str) -> ProofResolutionResult: ...


@runtime_checkable
class IrrelevanceSignatureVerifierProtocol(Protocol):
    """Protocolo para verificação criptográfica de `OptionalIrrelevanceProof`."""

    def __call__(self, proof: Mapping[str, Any], key_entry: KeyRegistryEntry) -> Verdict: ...


@runtime_checkable
class TransformationArtifactResolverProtocol(Protocol):
    """Protocolo para resolução dos bytes do artefato de transformação."""

    def __call__(self, transformation_ref: str) -> bytes | None: ...


@runtime_checkable
class TransformationApplierProtocol(Protocol):
    """Protocolo para execução determinística `ApplyTransform(transformation_ref, args)`."""

    def __call__(
        self,
        transformation_ref: str,
        authorized_arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]: ...


# =============================================================================
# Catálogo Canônico dos 10 JSON Schemas Fechados (Draft 2020-12)
# =============================================================================

_TRIBOOL_ENUM: list[str] = [item.value for item in TriBool]
_EVIDENCE_STATUS_ENUM: list[str] = [item.value for item in EvidenceStatus]
_HISTORICAL_EVIDENCE_ENUM: list[str] = [item.value for item in HistoricalEvidence]
_KEY_STATUS_ENUM: list[str] = [item.value for item in KeyStatus]
_REVOCATION_REASON_ENUM: list[str] = [item.value for item in RevocationReason]
_KEY_PERMISSION_ENUM: list[str] = [item.value for item in KeyPermission]
_HANDSHAKE_MSG_TYPE_ENUM: list[str] = [item.value for item in HandshakeMessageType]
_HANDSHAKE_STATE_ENUM: list[str] = [item.value for item in HandshakeState]
_AUDIT_STATE_ENUM: list[str] = [item.value for item in AuditState]
_EFFECT_VERIFICATION_STATUS_ENUM: list[str] = [item.value for item in EffectVerificationStatus]
_DISPATCH_OUTCOME_ENUM: list[str] = [item.value for item in DispatchOutcome]

_SHA256_SCHEMA: dict[str, Any] = {
    "type": "string",
    "pattern": SHA256_HEX_PATTERN,
}

_UTC_DATETIME_SCHEMA: dict[str, Any] = {
    "type": "string",
    "format": "date-time",
    "pattern": UTC_RFC3339_PATTERN,
}

_NON_EMPTY_STR_SCHEMA: dict[str, Any] = {
    "type": "string",
    "minLength": 1,
}

_UINT64_SCHEMA: dict[str, Any] = {
    "type": "integer",
    "minimum": 0,
    "maximum": UINT64_MAX,
}

_EVIDENCE_VALIDATION_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "resolved",
        "content_hash_matched",
        "bound_to_check_id",
        "issuer_authorized",
        "signature_valid",
        "not_expired",
    ],
    "properties": {
        "resolved": {"type": "string", "enum": _TRIBOOL_ENUM},
        "content_hash_matched": {"type": "string", "enum": _TRIBOOL_ENUM},
        "bound_to_check_id": {"type": "string", "enum": _TRIBOOL_ENUM},
        "issuer_authorized": {"type": "string", "enum": _TRIBOOL_ENUM},
        "signature_valid": {"type": "string", "enum": _TRIBOOL_ENUM},
        "not_expired": {"type": "string", "enum": _TRIBOOL_ENUM},
    },
}

CLASSIFY_VERDICT_INPUT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/classify-verdict-input.schema.json",
    "title": "ClassifyVerdictInput",
    "type": "object",
    "additionalProperties": False,
    "required": ["checks", "historical_status", "validation_results", "now_utc"],
    "properties": {
        "checks": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "check_id",
                    "result",
                    "evidence_required",
                    "evidence_status",
                ],
                "properties": {
                    "check_id": {
                        "type": "string",
                        "minLength": 1,
                        "pattern": CHECK_ID_KEY_PATTERN,
                    },
                    "result": {"type": "string", "enum": _TRIBOOL_ENUM},
                    "evidence_required": {"type": "boolean"},
                    "evidence_status": {"type": "string", "enum": _EVIDENCE_STATUS_ENUM},
                    "evidence_ref": {"type": ["string", "null"], "minLength": 1},
                    "irrelevance_proof_ref": {
                        "type": ["string", "null"],
                        "pattern": SHA256_HEX_PATTERN,
                    },
                },
            },
        },
        "historical_status": {"type": "string", "enum": _HISTORICAL_EVIDENCE_ENUM},
        "validation_results": {
            "type": "object",
            "additionalProperties": False,
            "patternProperties": {
                CHECK_ID_KEY_PATTERN: _EVIDENCE_VALIDATION_RESULT_SCHEMA,
            },
        },
        "now_utc": _UTC_DATETIME_SCHEMA,
    },
}

OPTIONAL_IRRELEVANCE_PROOF_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/optional-irrelevance-proof.schema.json",
    "title": "OptionalIrrelevanceProof",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "domain",
        "proof_id",
        "check_id",
        "reason_code",
        "rationale",
        "issuer_id",
        "key_id",
        "issued_at_utc",
        "expires_at_utc",
        "signature_hex",
    ],
    "properties": {
        "domain": {"const": IRRELEVANCE_PROOF_DOMAIN},
        "proof_id": _NON_EMPTY_STR_SCHEMA,
        "check_id": {
            "type": "string",
            "minLength": 1,
            "pattern": CHECK_ID_KEY_PATTERN,
        },
        "reason_code": _NON_EMPTY_STR_SCHEMA,
        "rationale": _NON_EMPTY_STR_SCHEMA,
        "issuer_id": _NON_EMPTY_STR_SCHEMA,
        "key_id": _NON_EMPTY_STR_SCHEMA,
        "issued_at_utc": _UTC_DATETIME_SCHEMA,
        "expires_at_utc": _UTC_DATETIME_SCHEMA,
        "signature_hex": {
            "type": "string",
            "minLength": 64,
            "pattern": LOWER_HEX_PATTERN,
        },
    },
}

TRUST_BUNDLE_MANIFEST_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/trust-bundle-manifest.schema.json",
    "title": "TrustBundleManifest",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "bundle_version",
        "valid_from_utc",
        "valid_until_utc",
        "root_keys",
        "quorum_threshold",
    ],
    "properties": {
        "bundle_version": _UINT64_SCHEMA,
        "valid_from_utc": _UTC_DATETIME_SCHEMA,
        "valid_until_utc": _UTC_DATETIME_SCHEMA,
        "root_keys": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["key_id", "algorithm", "public_key_hex", "key_epoch"],
                "properties": {
                    "key_id": _NON_EMPTY_STR_SCHEMA,
                    "algorithm": _NON_EMPTY_STR_SCHEMA,
                    "public_key_hex": {
                        "type": "string",
                        "minLength": 64,
                        "pattern": LOWER_HEX_PATTERN,
                    },
                    "key_epoch": _UINT64_SCHEMA,
                },
            },
        },
        "quorum_threshold": {
            "type": "integer",
            "minimum": 1,
        },
    },
}

KEY_REGISTRY_SNAPSHOT_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/key-registry-snapshot.schema.json",
    "title": "KeyRegistrySnapshot",
    "type": "object",
    "additionalProperties": False,
    "required": ["snapshot_version", "generated_at_utc", "entries"],
    "properties": {
        "snapshot_version": _UINT64_SCHEMA,
        "generated_at_utc": _UTC_DATETIME_SCHEMA,
        "entries": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "key_id",
                    "key_version",
                    "signer_id",
                    "key_epoch",
                    "algorithm",
                    "public_key_hex",
                    "status",
                    "permissions",
                ],
                "properties": {
                    "key_id": _NON_EMPTY_STR_SCHEMA,
                    "key_version": {"type": "integer", "minimum": 1},
                    "signer_id": _NON_EMPTY_STR_SCHEMA,
                    "key_epoch": _UINT64_SCHEMA,
                    "algorithm": _NON_EMPTY_STR_SCHEMA,
                    "public_key_hex": {
                        "type": "string",
                        "minLength": 64,
                        "pattern": LOWER_HEX_PATTERN,
                    },
                    "status": {"type": "string", "enum": _KEY_STATUS_ENUM},
                    "permissions": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {"type": "string", "enum": _KEY_PERMISSION_ENUM},
                    },
                    "revocation_reason": {
                        "type": "string",
                        "enum": _REVOCATION_REASON_ENUM,
                    },
                    "revoked_at_utc": _UTC_DATETIME_SCHEMA,
                },
                "if": {
                    "properties": {"status": {"const": KeyStatus.REVOKED.value}},
                    "required": ["status"],
                },
                "then": {
                    "required": ["revocation_reason", "revoked_at_utc"],
                },
            },
        },
    },
}

HANDSHAKE_MESSAGE_M1_M4_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/handshake-message-m1-m4.schema.json",
    "title": "HandshakeMessageM1M4",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "message_type",
        "handshake_state",
        "session_id",
        "session_nonce_hex",
        "protocol_version",
    ],
    "properties": {
        "message_type": {"type": "string", "enum": _HANDSHAKE_MSG_TYPE_ENUM},
        "handshake_state": {"type": "string", "enum": _HANDSHAKE_STATE_ENUM},
        "session_id": _NON_EMPTY_STR_SCHEMA,
        "session_nonce_hex": _SHA256_SCHEMA,
        "protocol_version": _NON_EMPTY_STR_SCHEMA,
        "mlkem_pk_hex": {
            "type": "string",
            "minLength": MLKEM_768_PUBLIC_KEY_BYTES * 2,
            "maxLength": MLKEM_768_PUBLIC_KEY_BYTES * 2,
            "pattern": LOWER_HEX_PATTERN,
        },
        "mlkem_ct_hex": {
            "type": "string",
            "minLength": MLKEM_768_CIPHERTEXT_BYTES * 2,
            "maxLength": MLKEM_768_CIPHERTEXT_BYTES * 2,
            "pattern": LOWER_HEX_PATTERN,
        },
        "confirm_init_hex": _SHA256_SCHEMA,
        "confirm_resp_hex": _SHA256_SCHEMA,
        "transcript_digest_sha256": _SHA256_SCHEMA,
        "signer_key_id": _NON_EMPTY_STR_SCHEMA,
        "signature_hex": {
            "type": "string",
            "minLength": 64,
            "pattern": LOWER_HEX_PATTERN,
        },
    },
}

IDEMPOTENCY_CANONICAL_PAYLOAD_PR_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/idempotency-canonical-payload.schema.json",
    "title": "IdempotencyCanonicalPayloadPr",
    "type": "object",
    "additionalProperties": False,
    "required": ["domain", "version", "canonical_payload"],
    "properties": {
        "domain": {"const": IDEMPOTENCY_FINGERPRINT_DOMAIN},
        "version": {"const": IDEMPOTENCY_FINGERPRINT_VERSION},
        "canonical_payload": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "authenticated_tenant_id",
                "subject_id",
                "action_type",
                "target_ref",
                "authorized_arguments",
                "execution_arguments",
                "transformation_ref",
                "adapter_id",
                "adapter_version",
            ],
            "properties": {
                "authenticated_tenant_id": _NON_EMPTY_STR_SCHEMA,
                "subject_id": _NON_EMPTY_STR_SCHEMA,
                "action_type": _NON_EMPTY_STR_SCHEMA,
                "target_ref": _NON_EMPTY_STR_SCHEMA,
                "authorized_arguments": {
                    "type": "object",
                    "additionalProperties": False,
                    "patternProperties": {NON_EMPTY_KEY_PATTERN: {}},
                },
                "execution_arguments": {
                    "type": "object",
                    "additionalProperties": False,
                    "patternProperties": {NON_EMPTY_KEY_PATTERN: {}},
                },
                "transformation_ref": _NON_EMPTY_STR_SCHEMA,
                "adapter_id": _NON_EMPTY_STR_SCHEMA,
                "adapter_version": _NON_EMPTY_STR_SCHEMA,
            },
        },
    },
}

O0_I20_EVIDENCE_CHAIN_ENVELOPE_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/o0-i20-evidence-chain.schema.json",
    "title": "O0I20EvidenceChainEnvelope",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "chain_id",
        "envelope_version",
        "transform_execution_attestation",
        "delivery_evidence",
        "provider_receipt_payload",
        "effect_verification",
    ],
    "properties": {
        "chain_id": _NON_EMPTY_STR_SCHEMA,
        "envelope_version": {"const": "1.0.0"},
        "transform_execution_attestation": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "step_type",
                "prev_evidence_digest_sha256",
                "evidence_digest_sha256",
                "transformation_ref",
                "transformation_sha256",
                "executed_at_utc",
                "signer_key_id",
                "signature_hex",
            ],
            "properties": {
                "step_type": {"const": "TransformExecutionAttestation"},
                "prev_evidence_digest_sha256": {
                    "type": ["string", "null"],
                    "pattern": SHA256_HEX_PATTERN,
                },
                "evidence_digest_sha256": _SHA256_SCHEMA,
                "transformation_ref": _NON_EMPTY_STR_SCHEMA,
                "transformation_sha256": _SHA256_SCHEMA,
                "executed_at_utc": _UTC_DATETIME_SCHEMA,
                "signer_key_id": _NON_EMPTY_STR_SCHEMA,
                "signature_hex": {
                    "type": "string",
                    "minLength": 64,
                    "pattern": LOWER_HEX_PATTERN,
                },
            },
        },
        "delivery_evidence": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "step_type",
                "prev_evidence_digest_sha256",
                "evidence_digest_sha256",
                "target_ref",
                "delivered_at_utc",
                "transport_status",
            ],
            "properties": {
                "step_type": {"const": "DeliveryEvidence"},
                "prev_evidence_digest_sha256": _SHA256_SCHEMA,
                "evidence_digest_sha256": _SHA256_SCHEMA,
                "target_ref": _NON_EMPTY_STR_SCHEMA,
                "delivered_at_utc": _UTC_DATETIME_SCHEMA,
                "transport_status": _NON_EMPTY_STR_SCHEMA,
            },
        },
        "provider_receipt_payload": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "step_type",
                "prev_evidence_digest_sha256",
                "evidence_digest_sha256",
                "provider_id",
                "provider_receipt_id",
                "received_at_utc",
                "receipt_digest_sha256",
            ],
            "properties": {
                "step_type": {"const": "ProviderReceiptPayload"},
                "prev_evidence_digest_sha256": _SHA256_SCHEMA,
                "evidence_digest_sha256": _SHA256_SCHEMA,
                "provider_id": _NON_EMPTY_STR_SCHEMA,
                "provider_receipt_id": _NON_EMPTY_STR_SCHEMA,
                "received_at_utc": _UTC_DATETIME_SCHEMA,
                "receipt_digest_sha256": _SHA256_SCHEMA,
            },
        },
        "effect_verification": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "step_type",
                "prev_evidence_digest_sha256",
                "evidence_digest_sha256",
                "verified_at_utc",
                "verification_status",
                "verifier_id",
            ],
            "properties": {
                "step_type": {"const": "EffectVerification"},
                "prev_evidence_digest_sha256": _SHA256_SCHEMA,
                "evidence_digest_sha256": _SHA256_SCHEMA,
                "verified_at_utc": _UTC_DATETIME_SCHEMA,
                "verification_status": {
                    "type": "string",
                    "enum": _EFFECT_VERIFICATION_STATUS_ENUM,
                },
                "verifier_id": _NON_EMPTY_STR_SCHEMA,
            },
        },
    },
}

DISPATCH_AUTHORIZATION_AND_CONSUMPTION_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/dispatch-authorization.schema.json",
    "title": "DispatchAuthorizationAndConsumption",
    "type": "object",
    "additionalProperties": False,
    "required": ["authorization", "consumption_event"],
    "properties": {
        "authorization": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "authz_id",
                "action_request_digest",
                "policy_decision_digest",
                "idempotency_fingerprint_sha256",
                "issued_at_utc",
                "expires_at_utc",
                "issuer_key_id",
                "signature_hex",
                "immutable",
            ],
            "properties": {
                "authz_id": _NON_EMPTY_STR_SCHEMA,
                "action_request_digest": _SHA256_SCHEMA,
                "policy_decision_digest": _SHA256_SCHEMA,
                "idempotency_fingerprint_sha256": _SHA256_SCHEMA,
                "issued_at_utc": _UTC_DATETIME_SCHEMA,
                "expires_at_utc": _UTC_DATETIME_SCHEMA,
                "issuer_key_id": _NON_EMPTY_STR_SCHEMA,
                "signature_hex": {
                    "type": "string",
                    "minLength": 64,
                    "pattern": LOWER_HEX_PATTERN,
                },
                "immutable": {"const": True},
            },
        },
        "consumption_event": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "event_id",
                "authz_id",
                "consumed_at_utc",
                "consumer_id",
                "dispatch_attempt_seq",
                "outcome",
            ],
            "properties": {
                "event_id": _NON_EMPTY_STR_SCHEMA,
                "authz_id": _NON_EMPTY_STR_SCHEMA,
                "consumed_at_utc": _UTC_DATETIME_SCHEMA,
                "consumer_id": _NON_EMPTY_STR_SCHEMA,
                "dispatch_attempt_seq": {"type": "integer", "minimum": 1},
                "outcome": {"type": "string", "enum": _DISPATCH_OUTCOME_ENUM},
            },
        },
    },
}

LP_COMMIT_RECORD_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/lp-commit-record.schema.json",
    "title": "LPCommitRecord",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "lp_tx_id",
        "control_commit_seq",
        "policy_decision_digest",
        "action_request_digest",
        "dispatch_authz_digest",
    ],
    "properties": {
        "lp_tx_id": _NON_EMPTY_STR_SCHEMA,
        "control_commit_seq": _UINT64_SCHEMA,
        "policy_decision_digest": _SHA256_SCHEMA,
        "action_request_digest": _SHA256_SCHEMA,
        "dispatch_authz_digest": _SHA256_SCHEMA,
    },
}

AUDIT_STATE_CLASSIFICATION_SCHEMA: dict[str, Any] = {
    "$schema": JSON_SCHEMA_DRAFT_2020_12,
    "$id": f"{AEMA_SCHEMA_BASE_URI}/audit-state-classification.schema.json",
    "title": "AuditStateClassification",
    "type": "object",
    "additionalProperties": False,
    "required": ["state", "precedence_rank", "reason_code", "classified_at_utc"],
    "properties": {
        "state": {"type": "string", "enum": _AUDIT_STATE_ENUM},
        "precedence_rank": {"type": "integer", "minimum": 1, "maximum": 6},
        "reason_code": _NON_EMPTY_STR_SCHEMA,
        "classified_at_utc": _UTC_DATETIME_SCHEMA,
        "snapshot_seq": {"type": ["integer", "null"], "minimum": 0, "maximum": UINT64_MAX},
        "tombstone_seq": {"type": ["integer", "null"], "minimum": 0, "maximum": UINT64_MAX},
    },
}

AEMA_P30_SCHEMA_FILENAMES: Mapping[str, str] = {
    "ClassifyVerdictInput": "classify-verdict-input.schema.json",
    "OptionalIrrelevanceProof": "optional-irrelevance-proof.schema.json",
    "TrustBundleManifest": "trust-bundle-manifest.schema.json",
    "KeyRegistrySnapshot": "key-registry-snapshot.schema.json",
    "HandshakeMessageM1M4": "handshake-message-m1-m4.schema.json",
    "IdempotencyCanonicalPayloadPr": "idempotency-canonical-payload.schema.json",
    "O0I20EvidenceChainEnvelope": "o0-i20-evidence-chain.schema.json",
    "DispatchAuthorizationAndConsumption": "dispatch-authorization.schema.json",
    "LPCommitRecord": "lp-commit-record.schema.json",
    "AuditStateClassification": "audit-state-classification.schema.json",
}

AEMA_P30_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "ClassifyVerdictInput": CLASSIFY_VERDICT_INPUT_SCHEMA,
    "OptionalIrrelevanceProof": OPTIONAL_IRRELEVANCE_PROOF_SCHEMA,
    "TrustBundleManifest": TRUST_BUNDLE_MANIFEST_SCHEMA,
    "KeyRegistrySnapshot": KEY_REGISTRY_SNAPSHOT_SCHEMA,
    "HandshakeMessageM1M4": HANDSHAKE_MESSAGE_M1_M4_SCHEMA,
    "IdempotencyCanonicalPayloadPr": IDEMPOTENCY_CANONICAL_PAYLOAD_PR_SCHEMA,
    "O0I20EvidenceChainEnvelope": O0_I20_EVIDENCE_CHAIN_ENVELOPE_SCHEMA,
    "DispatchAuthorizationAndConsumption": DISPATCH_AUTHORIZATION_AND_CONSUMPTION_SCHEMA,
    "LPCommitRecord": LP_COMMIT_RECORD_SCHEMA,
    "AuditStateClassification": AUDIT_STATE_CLASSIFICATION_SCHEMA,
}


def list_aema_schema_names() -> tuple[str, ...]:
    """Retorna os nomes canônicos dos 10 JSON Schemas AEMA-001/P30 em ordem determinística."""
    return tuple(AEMA_P30_SCHEMAS.keys())


def get_aema_schema(schema_name: str) -> dict[str, Any]:
    """Retorna cópia defensiva de um dos 10 JSON Schemas fechados AEMA-001/P30."""
    if schema_name not in AEMA_P30_SCHEMAS:
        raise AemaP30Error(
            f"Schema AEMA-001/P30 desconhecido: {schema_name!r}.",
            reason_code="UNKNOWN_AEMA_SCHEMA",
        )
    return copy.deepcopy(dict(AEMA_P30_SCHEMAS[schema_name]))


__all__ = [
    "AEMA_P30_SCHEMAS",
    "AEMA_P30_SCHEMA_FILENAMES",
    "AEMA_SCHEMA_BASE_URI",
    "AUDIT_STATE_CLASSIFICATION_SCHEMA",
    "AemaP30Error",
    "AemaStrictJsonError",
    "AuditState",
    "AuditStateClassificationResult",
    "AuditStateSignals",
    "AuthorizedTransformation",
    "CHECK_ID_KEY_PATTERN",
    "CLASSIFY_VERDICT_INPUT_SCHEMA",
    "CONFIRM_INIT_DOMAIN",
    "CONFIRM_INIT_ROLE",
    "CONFIRM_RESP_DOMAIN",
    "CONFIRM_RESP_ROLE",
    "CheckInput",
    "ClassifyVerdictResult",
    "DISPATCH_AUTHORIZATION_AND_CONSUMPTION_SCHEMA",
    "DispatchOutcome",
    "EffectVerificationStatus",
    "ErrorClass",
    "EvidenceStatus",
    "EvidenceValidationResult",
    "HANDSHAKE_MESSAGE_M1_M4_SCHEMA",
    "HKDF_INFO_C2S",
    "HKDF_INFO_S2C",
    "HandshakeConfirmTags",
    "HandshakeDerivedKeys",
    "HandshakeMessageType",
    "HandshakeState",
    "HistoricalEvidence",
    "IDEMPOTENCY_CANONICAL_PAYLOAD_PR_SCHEMA",
    "IDEMPOTENCY_FINGERPRINT_DOMAIN",
    "IDEMPOTENCY_FINGERPRINT_VERSION",
    "IRRELEVANCE_PROOF_DOMAIN",
    "IrrelevanceProofResolverProtocol",
    "IrrelevanceProofVerificationResult",
    "IrrelevanceSignatureVerifierProtocol",
    "JSON_SCHEMA_DRAFT_2020_12",
    "KEY_REGISTRY_SNAPSHOT_SCHEMA",
    "KeyPermission",
    "KeyRegistryEntry",
    "KeyRegistrySnapshotModel",
    "KeyStatus",
    "LOWER_HEX_PATTERN",
    "LP_COMMIT_RECORD_SCHEMA",
    "MLKEM_768_CIPHERTEXT_BYTES",
    "MLKEM_768_PUBLIC_KEY_BYTES",
    "NON_EMPTY_KEY_PATTERN",
    "O0_I20_EVIDENCE_CHAIN_ENVELOPE_SCHEMA",
    "OPTIONAL_IRRELEVANCE_PROOF_SCHEMA",
    "ProofResolutionResult",
    "ProofResolutionStatus",
    "RevocationReason",
    "SHA256_HEX_PATTERN",
    "STRICT_JSON_MAX_BYTES",
    "STRICT_JSON_MAX_DEPTH",
    "TRUST_BUNDLE_MANIFEST_SCHEMA",
    "TransformationApplierProtocol",
    "TransformationArtifactResolverProtocol",
    "TransformationCorrectnessResult",
    "TransformationDecision",
    "TransformationRequest",
    "TransformationStatus",
    "TriBool",
    "UINT64_MAX",
    "UTC_RFC3339_PATTERN",
    "Verdict",
    "get_aema_schema",
    "list_aema_schema_names",
]
