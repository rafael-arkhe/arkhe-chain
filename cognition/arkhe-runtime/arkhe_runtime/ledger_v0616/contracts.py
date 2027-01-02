"""Contratos, constantes, exceções e protocolos públicos do LedgerV0616 (v0.6.16).

Este módulo declara exclusivamente a superfície de interface congelada do
subpacote `arkhe_runtime.ledger_v0616` (constantes de política e schema,
exceções tipadas e protocolos `@runtime_checkable`), separado da implementação
concreta conforme o guardrail de interface em commit anterior.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, ItemsView, Iterator, KeysView, ValuesView
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes de política, escopo e schemas canônicos (v0.6.16 / v0.6.17)
# ---------------------------------------------------------------------------

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z")
_COMMIT_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")
_SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")

POLICY_VERSION = "ocrh-policy-v0.6.16"
AUTHORITY_SCOPE = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
ANCHOR_DEPLOYMENT_SCOPE = "LOCAL_SIGNED_ANCHOR_FILE_NOT_REMOTE_IMMUTABLE_SERVICE"
ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY = "LOCAL_DEV_ONLY_NO_EXTERNAL_WITNESS"
NCA_001_CONTROLLED_PROFILE = "NCA_001_CONTROLLED"

DEFAULT_MAX_JSON_BYTES: int = 1_048_576  # 1 MiB (AACA-F0.1 MAX_PAYLOAD_BYTES)
DEFAULT_MAX_JSON_DEPTH: int = 32  # Raiz = nível 1 (AACA-F0.1 MAX_JSON_DEPTH)

EVENT_SIGN_DOMAIN = "AACA-LEDGER-EVENT-v0.6.16"
ANCHOR_SIGN_DOMAIN = "AACA-ANCHOR-REGISTRY-v0.6.16"
APPROVAL_SIGN_DOMAIN = "AACA-RECOVERY-APPROVAL-v0.6.16"
NCA001_REPORT_SIGN_DOMAIN = "AACA-NCA001-GATE-REPORT-v0.6.17"
PLATFORM_ATTESTATION_SIGN_DOMAIN = "AACA-PLATFORM-LOCK-ATTESTATION-v0.6.17"
ADVERSARIAL_ATTESTATION_DOMAIN_TAG = "ARKHE_LEDGER_V0617_ADVERSARIAL_RESULTS_V1"

ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.16"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.16"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.16"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.16"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.16"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.16"
ROTATION_INTENT_SCHEMA = "aaca-rotation-intent-journal-v0.6.17"
ROTATION_FAULT_POINTS: frozenset[str] = frozenset(
    {
        "AFTER_ROTATION_INTENT",
        "AFTER_ARCHIVE_WRITTEN",
        "AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR",
    }
)
PLATFORM_ATTESTATION_SCHEMA = "aaca-platform-lock-attestation-v0.6.17"
ADVERSARIAL_ATTESTATION_SCHEMA = "aaca-adversarial-results-attestation-v0.6.17"
PLATFORM_ATTESTATION_OS_NAMES: frozenset[str] = frozenset({"posix", "nt"})
PLATFORM_ATTESTATION_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "policy_version",
        "os_name",
        "platform_info",
        "commit_sha",
        "executed",
        "passed",
        "lock_probe_sha256",
        "signer_principal_id",
        "signer_role",
        "signature_ed25519",
    }
)
ADVERSARIAL_ATTESTATION_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "policy_version",
        "domain_tag",
        "commit_sha",
        "h173_h184_results",
        "fault_matrix",
        "signer_key_id",
        "signer_role",
        "signature_hex",
    }
)
H173_H184_CHECK_IDS: tuple[str, ...] = tuple(f"H-{idx}" for idx in range(173, 185))
CANONICAL_H173_H184_IDS: frozenset[str] = frozenset(H173_H184_CHECK_IDS)
# Invariante contratual de base de sequência contígua (`base_segment_id >= 0`):
# - Ledgers nativos (`REGISTERED_CLEAN`) ou recuperados do segmento 0 preservam
#   `base_segment_id == 0`, rejeitando cabeçalho `SegmentCheckpoint` no segmento 0
#   e exigindo segmentos arquivados contíguos `0..M-1`.
# - Ledgers recuperados de segmentos rotacionados (`CLEAN_VERIFIED` / `APPROVED`
#   com `SegmentCheckpoint` herdado de `source_ledger_id` e `segment_id = K >= 1`)
#   mantêm sequência contígua `base_segment_id .. base_segment_id + M` (sem lacunas),
#   com o primeiro segmento preservando `source_ledger_id` e todos os segmentos
#   subsequentes (`seg_idx >= 1`) vinculados exclusivamente a `anchor_entry["ledger_id"]`.
CANONICAL_FAULT_BOUNDARY_IDS: frozenset[str] = frozenset(
    {
        "recovery:AFTER_STARTED",
        "recovery:AFTER_QUARANTINE_PUBLISHED",
        "recovery:AFTER_RECOVERED_PUBLISHED",
        "recovery:AFTER_MANIFEST_PUBLISHED",
        "recovery:AFTER_PENDING_PUBLISHED",
        "recovery:AFTER_ANCHOR_COMMITTED",
        "approval:AFTER_APPROVAL_JOURNAL",
        "approval:AFTER_APPROVAL_PUBLISHED",
        "approval:AFTER_ANCHOR_APPROVED",
        "approval:AFTER_MARKER_REMOVED",
        "approval:BETWEEN_PUBLISH_AND_JOURNAL_UPDATE",
        "tx:AFTER_TX_INTENT",
        "tx:DURING_APPEND_PARTIAL_WRITE",
        "tx:DURING_APPEND_FSYNC_ERROR",
        "tx:AFTER_EVENT_APPENDED",
        "tx:AFTER_ANCHOR_HEAD_UPDATED",
        "rotation:AFTER_ROTATION_INTENT",
        "rotation:AFTER_ARCHIVE_WRITTEN",
        "rotation:AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR",
    }
)

VALID_ROLES = frozenset(
    {
        "observer",
        "adjudicator",
        "m4_gate",
        "orchestrator",
        "operator",
        "recovery_approver",
        "anchor_authority",
    }
)

OPERATION_ROLES: dict[str, frozenset[str]] = {
    "REGISTER_EVIDENCE": frozenset({"observer"}),
    "ADJUDICATE_EVIDENCE": frozenset({"adjudicator"}),
    "ISSUE_RECEIPT": frozenset({"m4_gate"}),
    "TRANSITION_HYPOTHESIS": frozenset({"orchestrator", "m4_gate"}),
    "MANAGE_DEPENDENCY": frozenset({"operator", "orchestrator"}),
    "MANAGE_INVESTIGATION": frozenset({"operator", "adjudicator"}),
    "APPROVE_RECOVERY": frozenset({"recovery_approver"}),
    "SIGN_ANCHOR_REGISTRY": frozenset({"anchor_authority"}),
    "SIGN_NCA001_REPORT": frozenset({"m4_gate", "anchor_authority"}),
    "SIGN_PLATFORM_ATTESTATION": frozenset({"m4_gate", "anchor_authority"}),
    "SIGN_ADVERSARIAL_RESULTS": frozenset({"m4_gate", "anchor_authority"}),
    "APPROVE_G12_HOMOLOGATION": frozenset({"recovery_approver", "adjudicator", "anchor_authority"}),
}

RETENTION_ENUM = frozenset({"REQUIRED", "NOT_RETAINED"})
ANCHOR_STATUSES = frozenset(
    {
        "RESERVED",
        "REGISTERED_CLEAN",
        "QUARANTINED_SUPERSEDED",
        "CLEAN_VERIFIED",
        "PENDING",
        "APPROVED",
    }
)
BRANCH_B_RESUMABLE_APPROVAL_PHASES = frozenset({"JOURNAL_RECORDED", "APPROVAL_PUBLISHED"})

# ---------------------------------------------------------------------------
# Matriz fechada de pré-condições de recuperação (P0-01) e pós-condições
# do ramo APPROVED em resume_from_recovery() (P0-04)
# ---------------------------------------------------------------------------

QUARANTINE_ALLOWED_SOURCE_STATUSES = frozenset(
    {
        "REGISTERED_CLEAN",
        "CLEAN_VERIFIED",
        "APPROVED",
    }
)
QUARANTINE_BLOCKED_SOURCE_STATUSES = frozenset(
    {
        "RESERVED",
        "PENDING",
        "QUARANTINED_SUPERSEDED",
    }
)

# Códigos de falha fail-closed (P0-01 / P0-04 / G1 / G3 / NCA-001 / V617-I13)
SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR = "SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR"
APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH = "APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH"
WITNESS_REQUIRED_FOR_NCA001_CONTROLLED = "WITNESS_REQUIRED_FOR_NCA001_CONTROLLED"
WITNESS_DIRECTORY_NOT_DISJOINT = "WITNESS_DIRECTORY_NOT_DISJOINT"
CLI_EVIDENCE_EXECUTION_REQUIRED = "CLI_EVIDENCE_EXECUTION_REQUIRED"
REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT: int = 19
# Re-segmentação / re-ancoragem fail-closed de segmentos rotacionados recuperados (Rank 2):
# - Na recuperação de um segmento rotacionado (`segment_id = K >= 1`), a autoridade re-ancora o
#   `SegmentCheckpoint` para `segment_id = 0` e `ledger_id = recovered_ledger_id` preservando a
#   proveniência imutável do segmento anterior (`prev_segment_file_sha256`, `base_sequence`,
#   `state_digest`, `anchor_epoch`).
# - Caso uma rotação seja invocada em segmento recuperado legado sem base 0 (`segment_id > 0`
#   sem cadeia arquivada contígua `0..segment_id-1`), `_rotate_segment_unlocked()` falha fechado
#   com `V0617_ROTATION_REQUIRES_RESEGMENTATION` antes de escrever `.rotation_intent.json`.
V0617_ROTATION_REQUIRES_RESEGMENTATION = "V0617_ROTATION_REQUIRES_RESEGMENTATION"
PRINCIPAL_REVOKED_REUSE_FORBIDDEN = "PRINCIPAL_REVOKED_REUSE_FORBIDDEN"
PRINCIPAL_ALREADY_REGISTERED = "PRINCIPAL_ALREADY_REGISTERED"
PRINCIPAL_ALREADY_REVOKED = "PRINCIPAL_ALREADY_REVOKED"

# ---------------------------------------------------------------------------
# Contrato de bloqueio fail-closed para filesystems de rede (NFS/SMB/CIFS)
# ---------------------------------------------------------------------------

BLOCKED_NETWORK_FILESYSTEM_TYPES: frozenset[str] = frozenset(
    {
        "nfs",
        "nfs4",
        "cifs",
        "smb",
        "smb2",
        "smb3",
        "smbfs",
    }
)
BLOCKED_NETWORK_FILESYSTEM_PREFIXES: tuple[str, ...] = ("nfs",)
NFS_UNSUPPORTED_FAIL_CLOSED = "NFS_UNSUPPORTED_FAIL_CLOSED"
NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED = "NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED"
G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION = "G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION"

# Itens explicitamente marcados como BLOCKED para fase dedicada (fora desta correção tática Linux):
# - F_FULLFSYNC em macOS APFS (`sync_parent_dir`)
# - Validação da matriz J1–J12
MACOS_APFS_FULLFSYNC_STATUS = "BLOCKED"
MATRIX_J1_J12_VALIDATION_STATUS = "BLOCKED"

# Limites anti-DoS fail-closed de desserialização JSON estrita (K1–K24) e teto de segmento
# (DEFAULT_MAX_JSON_BYTES e DEFAULT_MAX_JSON_DEPTH declarados uma única vez no topo do módulo)
JSON_DOS_LIMIT_EXCEEDED: str = "JSON_DOS_LIMIT_EXCEEDED"
MAX_EVENTS_PER_SEGMENT: int = 1_000
SEGMENT_EVENT_LIMIT_EXCEEDED: str = "SEGMENT_EVENT_LIMIT_EXCEEDED"


@dataclass(frozen=True)
class SourceRecoveryPreconditionResult:
    """Resultado imutável da validação fail-closed de pré-condições de origem (P0-01).

    Matriz fechada de pré-condições de `quarantine_and_recover_segment()` (P0-01),
    validada integralmente ANTES da criação de `.recovery_op.json` ou da cópia de quarentena:
      1. Status de origem no anchor:
         - Permitidos para nova operação: `REGISTERED_CLEAN`, `CLEAN_VERIFIED`, `APPROVED`.
         - Bloqueados explicitamente: `RESERVED`, `PENDING`, `QUARANTINED_SUPERSEDED`
           (exceto retomada idempotente de crash com `.recovery_op.json` existente em
           `phase == "ANCHOR_COMMITTED"` e entrada recuperada vinculada ao mesmo `recovery_op_id`).
      2. Compromisso de conteúdo contra `src_entry["current_file_sha256"]`,
         `src_entry["current_head_digest"]` e `src_entry["current_event_count"]`:
         - Se `actual_file_sha256 == current_file_sha256`: exige replay completo sem erro de cauda
           (`tail_integrity_failed is False`), `valid_prefix_event_count == current_event_count`
           e `valid_prefix_head_digest == current_head_digest` (`recovery_mode="CLEAN_VERIFIED"`).
         - Se `actual_file_sha256 != current_file_sha256`: exige falha de integridade de cauda
           (`tail_integrity_failed is True`) com prefixo válido recuperável preservando
           integralmente os `current_event_count` eventos já ancorados (contagem >= ancorada,
           bytes de prefixo ancorado com SHA-256 == `current_file_sha256` e digest do evento
           `current_event_count` igual a `current_head_digest`). Qualquer substituição total,
           mutação não ancorada sem cauda corrompida ou truncamento abaixo do compromisso ancorado
           falha de forma fechada com `IntegrityError(SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR)`.

    Pós-condições do ramo `APPROVED` em `resume_from_recovery()` (P0-04), exigidas ANTES de
    qualquer remoção de `.pending_recovery` ou `.approval_op.json` e do retorno
    `IDEMPOTENT_RESUME_COMPLETED`:
      - Replay completo de `self.persist_path` contra o trust store.
      - Derivação do prefixo de snapshot: `actual_event_count >= snapshot_event_count`,
        `sha256(prefix[:snapshot_event_count]) == mf["recovered_sha256"] == anchor["snapshot_recovered_sha256"]`
        e `head_at_snapshot == anchor["snapshot_head_digest"] == mf["last_valid_event_digest"]`.
      - Compromisso corrente integral do anchor:
        `actual_file_sha256 == anchor["current_file_sha256"]`,
        `actual_head == anchor["current_head_digest"]` e
        `actual_event_count == anchor["current_event_count"]`.
      - Qualquer divergência levanta `IntegrityError(APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH)`
        preservando os sidecars em disco intactos.
    """

    source_status: str
    actual_file_sha256: str
    anchored_file_sha256: str
    anchored_head_digest: str
    anchored_event_count: int
    valid_prefix_event_count: int
    valid_prefix_head_digest: str
    tail_integrity_failed: bool
    recovery_mode: Literal["CLEAN_VERIFIED", "CORRUPT_TAIL_PREFIX_PRESERVED"]
    resumed_after_anchor_commit: bool = False


TX_INTENT_KEYS = frozenset(
    {
        "schema",
        "prev_head_digest",
        "prev_event_count",
        "prev_file_sha256",
        "new_head_digest",
        "new_event_count",
        "new_file_sha256",
        "signed_event",
    }
)

ROTATION_INTENT_KEYS = frozenset(
    {
        "schema",
        "ledger_id",
        "prev_segment_id",
        "next_segment_id",
        "prev_head_digest",
        "prev_event_count",
        "prev_file_sha256",
        "archive_path",
        "new_file_sha256",
        "checkpoint",
    }
)

RECOVERY_OP_KEYS = frozenset(
    {
        "schema",
        "recovery_op_id",
        "source_ledger_id",
        "recovered_ledger_id",
        "original_path",
        "original_sha256",
        "quarantine_path",
        "recovered_path",
        "original_retention_policy",
        "phase",
    }
)

RECOVERY_OP_PHASE_ORDER: tuple[str, ...] = (
    "STARTED",
    "QUARANTINE_PUBLISHED",
    "RECOVERED_PUBLISHED",
    "MANIFEST_PUBLISHED",
    "PENDING_PUBLISHED",
    "ANCHOR_COMMITTED",
)

RECOVERY_OP_PHASES = frozenset(RECOVERY_OP_PHASE_ORDER)

APPROVAL_OP_KEYS = frozenset(
    {
        "schema",
        "manifest_sha256",
        "approval_digest",
        "phase",
    }
)

APPROVAL_OP_PHASES = frozenset(
    {
        "JOURNAL_RECORDED",
        "APPROVAL_PUBLISHED",
        "ANCHOR_APPROVED",
    }
)

QUARANTINED_SUPERSEDED_RECOVERY_FIELDS: tuple[str, ...] = (
    "recovery_op_id",
    "manifest_sha256",
    "snapshot_recovered_sha256",
    "snapshot_head_digest",
    "snapshot_event_count",
    "expected_original_path",
    "expected_quarantine_path",
)

QUARANTINED_SUPERSEDED_VARIANTS = frozenset(
    {
        "REGISTERED_CLEAN_ORIGIN",
        "RECOVERED_ORIGIN",
    }
)

FAULT_RECOVERY_OUTCOMES: frozenset[str] = frozenset({"CONSISTENT", "FAIL_CLOSED"})
NCA001_GATE_IDS: frozenset[str] = frozenset({"G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8"})
NCA001_GATE_VERDICTS: frozenset[str] = frozenset({"PASS", "FAIL"})
NCA001_GATE_REPORT_SCHEMA = "aaca-nca001-gate-report-v0.6.17"
NCA001_DEFAULT_EPISTEMIC_BOUNDARY = (
    "LEDGER_V0617_PHASE1_ADVERSARIAL_ONLY | NCA001_DRAFT_NOT_PREREGISTERED | "
    "G7_FAIL_PENDING_NCA001_INTEGRATION | AGI_NOT_DEMONSTRATED"
)
EVENT_COMMON_KEYS: frozenset[str] = frozenset(
    {
        "event_id",
        "event_kind",
        "policy_version",
        "actor_principal_id",
        "actor_role",
        "previous_event_digest",
        "actor_signature_ed25519",
        "event_digest",
    }
)

EVENT_ALLOWED_KEYS_BY_KIND: dict[str, frozenset[str]] = {
    "EVIDENCE_REGISTERED": EVENT_COMMON_KEYS
    | frozenset({"evidence_id", "hypothesis_id", "evidence_record", "state_digest"}),
    "EVIDENCE_ADJUDICATED": EVENT_COMMON_KEYS
    | frozenset(
        {
            "evidence_id",
            "hypothesis_id",
            "previous_state_digest",
            "qualification_status",
            "adjudication_status",
            "superseded_by_evidence_id",
            "new_state_digest",
        }
    ),
    "M4_RECEIPT_RECORDED": EVENT_COMMON_KEYS
    | frozenset({"receipt_id", "hypothesis_id", "receipt", "receipt_digest"}),
    "HYPOTHESIS_TRANSITION": EVENT_COMMON_KEYS
    | frozenset(
        {
            "hypothesis_id",
            "episode_id",
            "from_state_version",
            "to_state_version",
            "to_state_digest",
            "state_version_record",
            "transition_type",
            "reason_code",
            "receipt_id",
            "receipt_digest",
            "evidence_ids",
        }
    ),
    "DEPENDENCY_REGISTERED": EVENT_COMMON_KEYS | frozenset({"depends_on", "dependent"}),
    "DEPENDENCY_CLOSED": EVENT_COMMON_KEYS | frozenset({"depends_on", "dependent", "reason_code"}),
    "MANDATORY_INVESTIGATION_OPENED": EVENT_COMMON_KEYS
    | frozenset({"investigation_id", "hypothesis_id"}),
    "MANDATORY_INVESTIGATION_CLOSED": EVENT_COMMON_KEYS
    | frozenset({"investigation_id", "hypothesis_id", "reason_code"}),
}


# ---------------------------------------------------------------------------
# Exceções tipadas fail-closed
# ---------------------------------------------------------------------------


class IntegrityError(Exception):
    """Levantada quando qualquer invariante estrutural, criptográfico, de linhagem ou recuperação falha."""


class AdjudicationError(IntegrityError):
    """Levantada quando regras de autorização de papel ou adjudicação de evidências falham."""


class FaultInjectedError(RuntimeError):
    """Levantada deterministicamente por hooks de injeção de falha em testes."""


# ---------------------------------------------------------------------------
# Contratos v0.6.17 — Gates NCA-001 (G1..G8), Matriz de Falhas e Promoção
# ---------------------------------------------------------------------------


class NCA001GateStatus(str, Enum):
    """Status explícito por gate de entrada do NCA-001 (sem skips silenciosos)."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_EXECUTED = "NOT_EXECUTED"
    PARTIAL = "PARTIAL"


class FaultRecoveryStatus(str, Enum):
    """Resultado permitido de recuperação sob injeção de falha: Recovery(f) ∈ {CONSISTENT, FAIL_CLOSED}."""

    CONSISTENT = "CONSISTENT"
    FAIL_CLOSED = "FAIL_CLOSED"


class EpistemicPromotionStatus(str, Enum):
    """Status epistêmico de promoção impedindo afirmações prematuras sem G1..G8 e H-173..H-184 verdes."""

    BLOCKED_INCOMPLETE_GATES = "BLOCKED_INCOMPLETE_GATES"
    VERIFIED_IN_SCOPE_ONLY = "VERIFIED_IN_SCOPE_ONLY"
    ALL_P0_RESOLVED = "ALL_P0_RESOLVED"
    HOMOLOGATED = "HOMOLOGATED"
    FROZEN = "FROZEN"


RESTRICTED_PROMOTION_STATUSES: frozenset[EpistemicPromotionStatus] = frozenset(
    {
        EpistemicPromotionStatus.ALL_P0_RESOLVED,
        EpistemicPromotionStatus.HOMOLOGATED,
        EpistemicPromotionStatus.FROZEN,
    }
)


FsTypeDetector = Callable[[str], str | None]


@dataclass(frozen=True)
class SignedPlatformAttestation:
    """Contrato imutável de atestação criptográfica Ed25519 da matriz de travas G3 (v0.6.17).

    Substitui dicts crus não assinados na promoção de `G3=PASS`, vinculando
    plataforma (`posix|nt`), commit git, hash SHA-256 da sonda de trava e
    assinatura Ed25519 emitida por principal autorizado no `AuthorityTrustStore`.
    """

    os_name: Literal["posix", "nt"]
    platform_info: str
    commit_sha: str
    executed: bool
    passed: bool
    lock_probe_sha256: str
    signer_principal_id: str
    signer_role: str
    signature_ed25519: str
    schema: str = PLATFORM_ATTESTATION_SCHEMA
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.schema != PLATFORM_ATTESTATION_SCHEMA:
            raise IntegrityError(f"INVALID_PLATFORM_ATTESTATION_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_PLATFORM_ATTESTATION_POLICY ({self.policy_version!r})")
        if self.os_name not in PLATFORM_ATTESTATION_OS_NAMES:
            raise IntegrityError(f"INVALID_PLATFORM_ATTESTATION_OS_NAME ({self.os_name!r})")
        if not isinstance(self.platform_info, str) or not self.platform_info.strip():
            raise IntegrityError(
                f"INVALID_PLATFORM_ATTESTATION_PLATFORM_INFO ({self.platform_info!r})"
            )
        if not isinstance(self.commit_sha, str) or not _COMMIT_SHA_RE.fullmatch(self.commit_sha):
            raise IntegrityError(f"INVALID_PLATFORM_ATTESTATION_COMMIT_SHA ({self.commit_sha!r})")
        if not isinstance(self.executed, bool):
            raise IntegrityError(f"PLATFORM_ATTESTATION_EXECUTED_MUST_BE_BOOL ({self.executed!r})")
        if not isinstance(self.passed, bool):
            raise IntegrityError(f"PLATFORM_ATTESTATION_PASSED_MUST_BE_BOOL ({self.passed!r})")
        if self.passed and not self.executed:
            raise IntegrityError("PLATFORM_ATTESTATION_PASSED_WITHOUT_EXECUTION")
        if not isinstance(self.lock_probe_sha256, str) or not _HEX64_RE.fullmatch(
            self.lock_probe_sha256
        ):
            raise IntegrityError(
                f"INVALID_PLATFORM_ATTESTATION_LOCK_PROBE_SHA256 ({self.lock_probe_sha256!r})"
            )
        if not isinstance(self.signer_principal_id, str) or not _SAFE_ID_RE.fullmatch(
            self.signer_principal_id
        ):
            raise IntegrityError(
                f"INVALID_PLATFORM_ATTESTATION_SIGNER_ID ({self.signer_principal_id!r})"
            )
        if not isinstance(self.signer_role, str) or self.signer_role not in VALID_ROLES:
            raise IntegrityError(f"INVALID_PLATFORM_ATTESTATION_SIGNER_ROLE ({self.signer_role!r})")
        if not isinstance(self.signature_ed25519, str) or not _HEX128_RE.fullmatch(
            self.signature_ed25519
        ):
            raise IntegrityError("INVALID_PLATFORM_ATTESTATION_SIGNATURE_HEX")

    def unsigned_payload_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "os_name": self.os_name,
            "platform_info": self.platform_info,
            "commit_sha": self.commit_sha,
            "executed": self.executed,
            "passed": self.passed,
            "lock_probe_sha256": self.lock_probe_sha256,
            "signer_principal_id": self.signer_principal_id,
            "signer_role": self.signer_role,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.unsigned_payload_dict()
        payload["signature_ed25519"] = self.signature_ed25519
        return payload

    @classmethod
    def from_dict(cls, data: object) -> SignedPlatformAttestation:
        if not isinstance(data, dict) or set(data.keys()) != PLATFORM_ATTESTATION_KEYS:
            raise IntegrityError("INVALID_PLATFORM_ATTESTATION_KEYS")
        return cls(
            os_name=data["os_name"],
            platform_info=data["platform_info"],
            commit_sha=data["commit_sha"],
            executed=data["executed"],
            passed=data["passed"],
            lock_probe_sha256=data["lock_probe_sha256"],
            signer_principal_id=data["signer_principal_id"],
            signer_role=data["signer_role"],
            signature_ed25519=data["signature_ed25519"],
            schema=data["schema"],
            policy_version=data["policy_version"],
        )


@dataclass(frozen=True)
class SignedAdversarialResultsAttestation:
    """Contrato imutável e fechado de atestação Ed25519 dos resultados adversariais `v0.6.17`.

    Substitui JSONs não assinados e contagens permissivas (`len(fault_matrix) >= 16`)
    por um envelope criptográfico vinculado a `commit_sha`, `domain_tag` dedicado
    (`ADVERSARIAL_ATTESTATION_DOMAIN_TAG`), conjunto exato `CANONICAL_H173_H184_IDS`
    (12 checks) e conjunto fechado `CANONICAL_FAULT_BOUNDARY_IDS` (19 fronteiras reais
    de persistência, incluindo as 3 fronteiras de rotação de segmento).
    """

    commit_sha: str
    h173_h184_results: dict[str, bool]
    fault_matrix: dict[str, FaultRecoveryStatus]
    signer_key_id: str
    signature_hex: str
    signer_role: str = "m4_gate"
    domain_tag: str = ADVERSARIAL_ATTESTATION_DOMAIN_TAG
    schema: str = ADVERSARIAL_ATTESTATION_SCHEMA
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.schema != ADVERSARIAL_ATTESTATION_SCHEMA:
            raise IntegrityError(f"INVALID_ADVERSARIAL_ATTESTATION_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(
                f"INVALID_ADVERSARIAL_ATTESTATION_POLICY ({self.policy_version!r})"
            )
        if self.domain_tag != ADVERSARIAL_ATTESTATION_DOMAIN_TAG:
            raise IntegrityError(
                f"INVALID_ADVERSARIAL_ATTESTATION_DOMAIN_TAG ({self.domain_tag!r})"
            )
        if not isinstance(self.commit_sha, str) or not _COMMIT_SHA_RE.fullmatch(self.commit_sha):
            raise IntegrityError(
                f"INVALID_ADVERSARIAL_ATTESTATION_COMMIT_SHA ({self.commit_sha!r})"
            )
        if (
            not isinstance(self.h173_h184_results, dict)
            or frozenset(self.h173_h184_results.keys()) != CANONICAL_H173_H184_IDS
        ):
            raise IntegrityError("ADVERSARIAL_ATTESTATION_H173_H184_INCOMPLETE_OR_EXTRA")
        for check_id, passed in self.h173_h184_results.items():
            if not isinstance(passed, bool):
                raise IntegrityError(
                    f"ADVERSARIAL_ATTESTATION_H173_H184_MUST_BE_BOOL ({check_id}={passed!r})"
                )
        if (
            not isinstance(self.fault_matrix, dict)
            or frozenset(self.fault_matrix.keys()) != CANONICAL_FAULT_BOUNDARY_IDS
        ):
            raise IntegrityError("ADVERSARIAL_ATTESTATION_FAULT_MATRIX_NON_CANONICAL")
        for boundary, outcome in self.fault_matrix.items():
            if not isinstance(outcome, FaultRecoveryStatus):
                raise IntegrityError(
                    f"ADVERSARIAL_ATTESTATION_INVALID_FAULT_OUTCOME ({boundary}={outcome!r})"
                )
        if not isinstance(self.signer_key_id, str) or not _SAFE_ID_RE.fullmatch(self.signer_key_id):
            raise IntegrityError(
                f"INVALID_ADVERSARIAL_ATTESTATION_SIGNER_KEY_ID ({self.signer_key_id!r})"
            )
        if not isinstance(self.signer_role, str) or self.signer_role not in VALID_ROLES:
            raise IntegrityError(
                f"INVALID_ADVERSARIAL_ATTESTATION_SIGNER_ROLE ({self.signer_role!r})"
            )
        if not isinstance(self.signature_hex, str) or not _HEX128_RE.fullmatch(self.signature_hex):
            raise IntegrityError("INVALID_ADVERSARIAL_ATTESTATION_SIGNATURE_HEX")

    def unsigned_payload_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico sem `signature_hex` submetido à assinatura Ed25519."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "domain_tag": self.domain_tag,
            "commit_sha": self.commit_sha,
            "h173_h184_results": {c: self.h173_h184_results[c] for c in H173_H184_CHECK_IDS},
            "fault_matrix": {k: self.fault_matrix[k].value for k in sorted(self.fault_matrix)},
            "signer_key_id": self.signer_key_id,
            "signer_role": self.signer_role,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa a atestação adversarial assinada em dicionário JSON-compatível."""
        payload = self.unsigned_payload_dict()
        payload["signature_hex"] = self.signature_hex
        return payload

    @classmethod
    def from_dict(cls, data: object) -> SignedAdversarialResultsAttestation:
        """Desserializa e valida em schema fechado uma `SignedAdversarialResultsAttestation`."""
        if not isinstance(data, dict) or frozenset(data.keys()) != ADVERSARIAL_ATTESTATION_KEYS:
            raise IntegrityError("INVALID_ADVERSARIAL_ATTESTATION_KEYS")
        raw_faults = data["fault_matrix"]
        if (
            not isinstance(raw_faults, dict)
            or frozenset(raw_faults.keys()) != CANONICAL_FAULT_BOUNDARY_IDS
        ):
            raise IntegrityError("ADVERSARIAL_ATTESTATION_FAULT_MATRIX_NON_CANONICAL")
        parsed_faults: dict[str, FaultRecoveryStatus] = {}
        for boundary, outcome_str in raw_faults.items():
            if not isinstance(outcome_str, str) or outcome_str not in FAULT_RECOVERY_OUTCOMES:
                raise IntegrityError(
                    f"ADVERSARIAL_ATTESTATION_INVALID_FAULT_OUTCOME ({boundary}={outcome_str!r})"
                )
            parsed_faults[boundary] = FaultRecoveryStatus(outcome_str)
        return cls(
            commit_sha=data["commit_sha"],
            h173_h184_results=data["h173_h184_results"],
            fault_matrix=parsed_faults,
            signer_key_id=data["signer_key_id"],
            signature_hex=data["signature_hex"],
            signer_role=data["signer_role"],
            domain_tag=data["domain_tag"],
            schema=data["schema"],
            policy_version=data["policy_version"],
        )


@dataclass(frozen=True)
class NCA001SignedGateReport:
    """Relatório tipado, assinado em Ed25519 e fail-closed dos gates G1..G8 do NCA-001 e checks H-173..H-184.

    Bloqueia estruturalmente a emissão de `ALL_P0_RESOLVED`, `HOMOLOGATED` ou `FROZEN`
    enquanto qualquer gate `G1..G8` não estiver em `PASS` ou qualquer check `H-173..H-184`
    não tiver sido executado e aprovado.
    """

    gates: dict[str, NCA001GateStatus]
    h173_h184_results: dict[str, bool]
    fault_injection_outcomes: dict[str, FaultRecoveryStatus]
    promotion_status: EpistemicPromotionStatus
    platform_matrix: dict[str, str] = field(default_factory=dict)
    gate_details: dict[str, str] = field(default_factory=dict)
    schema: str = NCA001_GATE_REPORT_SCHEMA
    policy_version: str = POLICY_VERSION
    report_sha256: str | None = None
    signature_ed25519: str | None = None
    signer_principal_id: str | None = None
    signer_role: str | None = None

    def __post_init__(self) -> None:
        if self.schema != NCA001_GATE_REPORT_SCHEMA:
            raise IntegrityError(f"INVALID_NCA001_REPORT_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_NCA001_REPORT_POLICY ({self.policy_version!r})")

        if not isinstance(self.gates, dict) or set(self.gates.keys()) != NCA001_GATE_IDS:
            raise IntegrityError(
                f"NCA001_GATES_INCOMPLETE_OR_EXTRA (got={sorted(self.gates.keys()) if isinstance(self.gates, dict) else type(self.gates).__name__})"
            )
        for gate_id, status in self.gates.items():
            if not isinstance(status, NCA001GateStatus):
                raise IntegrityError(f"INVALID_GATE_STATUS ({gate_id}={status!r})")

        if not isinstance(self.h173_h184_results, dict) or set(
            self.h173_h184_results.keys()
        ) != set(H173_H184_CHECK_IDS):
            raise IntegrityError("H173_H184_RESULTS_INCOMPLETE_OR_EXTRA")
        for check_id, passed in self.h173_h184_results.items():
            if not isinstance(passed, bool):
                raise IntegrityError(f"H173_H184_RESULT_MUST_BE_BOOL ({check_id}={passed!r})")

        if not isinstance(self.fault_injection_outcomes, dict):
            raise IntegrityError("FAULT_INJECTION_OUTCOMES_MUST_BE_DICT")
        for boundary, outcome in self.fault_injection_outcomes.items():
            if not isinstance(boundary, str) or not boundary.strip():
                raise IntegrityError(f"INVALID_FAULT_BOUNDARY_KEY ({boundary!r})")
            if not isinstance(outcome, FaultRecoveryStatus):
                raise IntegrityError(f"INVALID_FAULT_INJECTION_OUTCOME ({boundary}={outcome!r})")

        if not isinstance(self.promotion_status, EpistemicPromotionStatus):
            raise IntegrityError(f"INVALID_PROMOTION_STATUS ({self.promotion_status!r})")

        if self.platform_matrix and self.gates["G3"] is NCA001GateStatus.PASS:
            if (
                self.platform_matrix.get("posix") != "EXECUTED_PASS"
                or self.platform_matrix.get("windows") != "EXECUTED_PASS"
                or self.platform_matrix.get("nfs_negative") != "PASS"
            ):
                raise IntegrityError(
                    "G3_CANNOT_PASS_WITHOUT_BOTH_PLATFORMS_AND_NFS_NEGATIVE "
                    f"(posix={self.platform_matrix.get('posix')!r}, "
                    f"windows={self.platform_matrix.get('windows')!r}, "
                    f"nfs_negative={self.platform_matrix.get('nfs_negative')!r})"
                )

        if self.promotion_status in RESTRICTED_PROMOTION_STATUSES and not self.can_promote():
            failing_gates = [
                g for g in sorted(NCA001_GATE_IDS) if self.gates[g] is not NCA001GateStatus.PASS
            ]
            failing_checks = [c for c in H173_H184_CHECK_IDS if not self.h173_h184_results[c]]
            raise IntegrityError(
                "EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS "
                f"(status={self.promotion_status.value}, gates={failing_gates}, checks={failing_checks})"
            )

    def all_gates_passed(self) -> bool:
        return all(self.gates[g] is NCA001GateStatus.PASS for g in NCA001_GATE_IDS)

    def all_h173_h184_passed(self) -> bool:
        return all(self.h173_h184_results[c] is True for c in H173_H184_CHECK_IDS)

    def can_promote(self) -> bool:
        return self.all_gates_passed() and self.all_h173_h184_passed()

    def unsigned_payload_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "gates": {g: self.gates[g].value for g in sorted(NCA001_GATE_IDS)},
            "h173_h184_results": {c: self.h173_h184_results[c] for c in H173_H184_CHECK_IDS},
            "fault_injection_outcomes": {
                k: v.value for k, v in sorted(self.fault_injection_outcomes.items())
            },
            "promotion_status": self.promotion_status.value,
            "platform_matrix": dict(sorted(self.platform_matrix.items())),
            "gate_details": dict(sorted(self.gate_details.items())),
            "can_promote": self.can_promote(),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.unsigned_payload_dict()
        payload.update(
            {
                "report_sha256": self.report_sha256,
                "signature_ed25519": self.signature_ed25519,
                "signer_principal_id": self.signer_principal_id,
                "signer_role": self.signer_role,
            }
        )
        return payload


# ---------------------------------------------------------------------------
# Validadores de schema fechado para journals e variantes QUARANTINED_SUPERSEDED (v0.6.17)
# ---------------------------------------------------------------------------


def _is_nonneg_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_pos_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _is_hex64(val: object) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.fullmatch(val))


def _is_safe_id(val: object) -> bool:
    return isinstance(val, str) and bool(_SAFE_ID_RE.fullmatch(val))


def _is_abs_path_str(val: object) -> bool:
    return isinstance(val, str) and bool(val) and "\x00" not in val and os.path.isabs(val)


def _check_head_vs_count(head: object, count: object, label: str, prefix: str) -> None:
    if not _is_nonneg_int(count):
        raise IntegrityError(f"{prefix}: INVALID_COUNT_INT ({label})")
    if count == 0:
        if head != "GENESIS":
            raise IntegrityError(f"{prefix}: ZERO_COUNT_REQUIRES_GENESIS ({label})")
    elif not _is_hex64(head):
        raise IntegrityError(f"{prefix}: NONZERO_COUNT_REQUIRES_HEX64_HEAD ({label})")


def validate_tx_intent_v0617(intent: object) -> dict[str, Any]:
    """P1-02: Valida `.tx_intent.json` em schema fechado com tipos, contagens e hex64."""
    prefix = "TX_INTENT_CORRUPT_FAIL_CLOSED (CORRUPT_TX_INTENT_JOURNAL)"
    if not isinstance(intent, dict) or set(intent.keys()) != TX_INTENT_KEYS:
        raise IntegrityError(f"{prefix}: INVALID_TX_INTENT_KEYS")
    if intent["schema"] != TX_INTENT_SCHEMA:
        raise IntegrityError(f"{prefix}: INVALID_TX_INTENT_SCHEMA")

    prev_cnt = intent["prev_event_count"]
    new_cnt = intent["new_event_count"]
    _check_head_vs_count(intent["prev_head_digest"], prev_cnt, "tx_intent.prev", prefix)
    if not _is_pos_int(new_cnt) or new_cnt != prev_cnt + 1:
        raise IntegrityError(f"{prefix}: INVALID_EVENT_COUNT_TRANSITION")
    if not _is_hex64(intent["new_head_digest"]):
        raise IntegrityError(f"{prefix}: INVALID_NEW_HEAD_DIGEST")
    if not _is_hex64(intent["prev_file_sha256"]) or not _is_hex64(intent["new_file_sha256"]):
        raise IntegrityError(f"{prefix}: INVALID_FILE_SHA256")

    ev = intent["signed_event"]
    if not isinstance(ev, dict):
        raise IntegrityError(f"{prefix}: SIGNED_EVENT_MUST_BE_DICT")
    if ev.get("event_digest") != intent["new_head_digest"]:
        raise IntegrityError(f"{prefix}: SIGNED_EVENT_DIGEST_MISMATCH")
    if ev.get("previous_event_digest") != intent["prev_head_digest"]:
        raise IntegrityError(f"{prefix}: SIGNED_EVENT_PREV_HEAD_MISMATCH")
    return intent


def validate_rotation_intent_v0617(intent: object) -> dict[str, Any]:
    """Valida `.rotation_intent.json` em schema fechado para rotação fail-closed de segmento."""
    prefix = "ROTATION_INTENT_CORRUPT_FAIL_CLOSED (CORRUPT_ROTATION_INTENT_JOURNAL)"
    if not isinstance(intent, dict) or set(intent.keys()) != ROTATION_INTENT_KEYS:
        raise IntegrityError(f"{prefix}: INVALID_ROTATION_INTENT_KEYS")
    if intent["schema"] != ROTATION_INTENT_SCHEMA:
        raise IntegrityError(f"{prefix}: INVALID_ROTATION_INTENT_SCHEMA")
    if not _is_safe_id(intent["ledger_id"]):
        raise IntegrityError(f"{prefix}: INVALID_LEDGER_ID")

    prev_seg_id = intent["prev_segment_id"]
    next_seg_id = intent["next_segment_id"]
    if not _is_nonneg_int(prev_seg_id):
        raise IntegrityError(f"{prefix}: INVALID_PREV_SEGMENT_ID")
    if not _is_pos_int(next_seg_id) or next_seg_id != prev_seg_id + 1:
        raise IntegrityError(f"{prefix}: INVALID_SEGMENT_ID_TRANSITION")

    prev_cnt = intent["prev_event_count"]
    if not _is_pos_int(prev_cnt):
        raise IntegrityError(f"{prefix}: INVALID_PREV_EVENT_COUNT")
    if not _is_hex64(intent["prev_head_digest"]):
        raise IntegrityError(f"{prefix}: INVALID_PREV_HEAD_DIGEST")
    if not _is_hex64(intent["prev_file_sha256"]) or not _is_hex64(intent["new_file_sha256"]):
        raise IntegrityError(f"{prefix}: INVALID_FILE_SHA256")
    if not _is_abs_path_str(intent["archive_path"]):
        raise IntegrityError(f"{prefix}: INVALID_ARCHIVE_PATH")

    cp = intent["checkpoint"]
    if not isinstance(cp, dict):
        raise IntegrityError(f"{prefix}: CHECKPOINT_MUST_BE_DICT")
    if cp.get("ledger_id") != intent["ledger_id"]:
        raise IntegrityError(f"{prefix}: CHECKPOINT_LEDGER_ID_MISMATCH")
    if cp.get("segment_id") != next_seg_id:
        raise IntegrityError(f"{prefix}: CHECKPOINT_SEGMENT_ID_MISMATCH")
    if cp.get("prev_segment_head_digest") != intent["prev_head_digest"]:
        raise IntegrityError(f"{prefix}: CHECKPOINT_PREV_HEAD_MISMATCH")
    if cp.get("prev_segment_file_sha256") != intent["prev_file_sha256"]:
        raise IntegrityError(f"{prefix}: CHECKPOINT_PREV_FILE_SHA256_MISMATCH")
    if cp.get("base_sequence") != prev_cnt:
        raise IntegrityError(f"{prefix}: CHECKPOINT_BASE_SEQUENCE_MISMATCH")
    if not _is_hex64(cp.get("state_digest")):
        raise IntegrityError(f"{prefix}: INVALID_CHECKPOINT_STATE_DIGEST")
    if not _is_pos_int(cp.get("anchor_epoch")):
        raise IntegrityError(f"{prefix}: INVALID_CHECKPOINT_ANCHOR_EPOCH")
    sig_hex = cp.get("signature_ed25519")
    if not isinstance(sig_hex, str) or not _HEX128_RE.fullmatch(sig_hex):
        raise IntegrityError(f"{prefix}: INVALID_CHECKPOINT_SIGNATURE_HEX")
    return intent


def validate_recovery_op_v0617(jdoc: object) -> dict[str, Any]:
    """P1-03: Valida `.recovery_op.json` em schema fechado, identificadores, paths e fase."""
    if not isinstance(jdoc, dict) or set(jdoc.keys()) != RECOVERY_OP_KEYS:
        raise IntegrityError("RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_RECOVERY_OP_KEYS")
    if jdoc["schema"] != RECOVERY_OP_SCHEMA:
        raise IntegrityError("RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_RECOVERY_OP_SCHEMA")
    for id_field in ("recovery_op_id", "source_ledger_id", "recovered_ledger_id"):
        if not _is_safe_id(jdoc[id_field]):
            raise IntegrityError(f"RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_{id_field.upper()}")
    if not _is_hex64(jdoc["original_sha256"]):
        raise IntegrityError("RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_ORIGINAL_SHA256")
    for path_field in ("original_path", "quarantine_path", "recovered_path"):
        if not _is_abs_path_str(jdoc[path_field]):
            raise IntegrityError(f"RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_{path_field.upper()}")
    if jdoc["original_retention_policy"] not in RETENTION_ENUM:
        raise IntegrityError("RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_RETENTION_POLICY")
    if jdoc["phase"] not in RECOVERY_OP_PHASES:
        raise IntegrityError(f"RECOVERY_OP_CORRUPT_FAIL_CLOSED: INVALID_PHASE ({jdoc['phase']!r})")
    return jdoc


def validate_approval_op_v0617(jdoc: object) -> dict[str, Any]:
    """P1-07: Valida `.approval_op.json` em schema fechado, digests hex64 e fase."""
    if not isinstance(jdoc, dict) or set(jdoc.keys()) != APPROVAL_OP_KEYS:
        raise IntegrityError("P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED (INVALID_APPROVAL_OP_KEYS)")
    if jdoc["schema"] != APPROVAL_OP_SCHEMA:
        raise IntegrityError("P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED (INVALID_APPROVAL_OP_SCHEMA)")
    if not _is_hex64(jdoc["manifest_sha256"]) or not _is_hex64(jdoc["approval_digest"]):
        raise IntegrityError("P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED (INVALID_HEX64_DIGEST)")
    if jdoc["phase"] not in APPROVAL_OP_PHASES:
        raise IntegrityError(
            f"P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED (INVALID_PHASE: {jdoc['phase']!r})"
        )
    return jdoc


def classify_quarantined_superseded_variant_v0617(
    entry: dict[str, Any], ledger_key: str = "<entry>"
) -> str:
    """P1-05: Impõe variantes fechadas para `QUARANTINED_SUPERSEDED`.

    Variantes admitidas:
      1. `REGISTERED_CLEAN_ORIGIN`: todos os 7 campos de recuperação são `None` e
         `approval_digest` é `None`.
      2. `RECOVERED_ORIGIN` (derivado de `CLEAN_VERIFIED` ou `APPROVED`): todos os 7 campos
         de recuperação são não-nulos e estritamente válidos (`current_event_count >=
         snapshot_event_count`), e `approval_digest` é `None` (`CLEAN_VERIFIED`) ou `hex64`
         (`APPROVED`).

    Qualquer combinação híbrida falha fechado com `IntegrityError`.
    """
    rec_values = [entry[field] for field in QUARANTINED_SUPERSEDED_RECOVERY_FIELDS]
    all_null = all(v is None for v in rec_values)
    all_present = all(v is not None for v in rec_values)
    if not all_null and not all_present:
        raise IntegrityError(f"P1-05: HYBRID_QUARANTINED_SUPERSEDED_FIELDS ({ledger_key})")

    ap_dig = entry["approval_digest"]
    if all_null:
        if ap_dig is not None:
            raise IntegrityError(
                f"P1-05: FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_ORIGIN_QUARANTINED ({ledger_key})"
            )
        return "REGISTERED_CLEAN_ORIGIN"

    if not _is_safe_id(entry["recovery_op_id"]):
        raise IntegrityError(f"P1-05: INVALID_RECOVERY_OP_ID_ON_QUARANTINED ({ledger_key})")
    if not _is_hex64(entry["manifest_sha256"]) or not _is_hex64(entry["snapshot_recovered_sha256"]):
        raise IntegrityError(f"P1-05: INVALID_RECOVERY_HASHES_ON_QUARANTINED ({ledger_key})")
    _check_head_vs_count(
        entry["snapshot_head_digest"],
        entry["snapshot_event_count"],
        f"{ledger_key}.snapshot",
        "P1-05",
    )
    if entry["current_event_count"] < entry["snapshot_event_count"]:
        raise IntegrityError(f"P1-05: CURRENT_COUNT_BELOW_SNAPSHOT_ON_QUARANTINED ({ledger_key})")
    for path_key in ("expected_original_path", "expected_quarantine_path"):
        if not _is_abs_path_str(entry[path_key]):
            raise IntegrityError(f"P1-05: INVALID_EXPECTED_PATH_ON_QUARANTINED ({path_key})")
    if ap_dig is not None and not _is_hex64(ap_dig):
        raise IntegrityError(f"P1-05: INVALID_APPROVAL_DIGEST_ON_QUARANTINED ({ledger_key})")
    return "RECOVERED_ORIGIN"


def assert_disjoint_directories(
    dir_a: str,
    dir_b: str,
    label_a: str = "dir_a",
    label_b: str = "dir_b",
) -> None:
    """Contrato fail-closed de disjunção lógica de caminhos (V617-I13: DIRECTORY_PATH_DISJOINTNESS).

    Garante em O(L) (via `os.path.realpath` + `os.path.commonpath`) que `dir_a` e `dir_b`
    não coincidem nem possuem relação ancestral/descendente entre si, impedindo que
    `nca001_monotonic_witness.json` fique dentro ou sob a mesma árvore de
    `nca001_anchor_registry.json`. Levanta `IntegrityError(WITNESS_DIRECTORY_NOT_DISJOINT)`
    em caso de sobreposição ou caminho inválido.

    Nota de escopo (V617-I13): esta verificação comprova apenas `DIRECTORY_PATH_DISJOINTNESS`;
    não reivindica independência de volume (`st_dev`) nem de domínio físico de falha.
    """
    if (
        not isinstance(dir_a, str)
        or not dir_a.strip()
        or "\x00" in dir_a
        or not isinstance(dir_b, str)
        or not dir_b.strip()
        or "\x00" in dir_b
    ):
        raise IntegrityError(
            f"{WITNESS_DIRECTORY_NOT_DISJOINT} ({label_a}={dir_a!r}, {label_b}={dir_b!r})"
        )
    ca = os.path.normcase(os.path.realpath(os.path.abspath(dir_a)))
    cb = os.path.normcase(os.path.realpath(os.path.abspath(dir_b)))
    try:
        common = os.path.commonpath([ca, cb])
    except ValueError:
        return  # Unidades distintas no Windows -> diretórios disjuntos
    if common == ca or common == cb:
        raise IntegrityError(
            f"{WITNESS_DIRECTORY_NOT_DISJOINT} ({label_a}={dir_a} sobrepõe {label_b}={dir_b})"
        )


# ---------------------------------------------------------------------------
# Protocolos públicos de consumo
# ---------------------------------------------------------------------------


@runtime_checkable
class StrictJsonLoaderProtocol(Protocol):
    """Contrato F0.1 de desserialização JSON estrita (rejeita chaves duplicadas, NaN/Infinity e limites anti-DoS de bytes e profundidade)."""

    def __call__(
        self,
        raw: str | bytes | bytearray,
        max_bytes: int = DEFAULT_MAX_JSON_BYTES,
        max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ) -> Any: ...


@runtime_checkable
class SerializationContractProtocol(Protocol):
    """Contrato de serialização/desserialização canônica estrita do LedgerV0616."""

    def canonical_json(self, obj: Any) -> str: ...

    def strict_json_loads(
        self,
        raw: str | bytes | bytearray,
        max_bytes: int = DEFAULT_MAX_JSON_BYTES,
        max_depth: int = DEFAULT_MAX_JSON_DEPTH,
    ) -> Any: ...


@runtime_checkable
class PrincipalSignerProtocol(Protocol):
    """Contrato de assinante Ed25519 por principal."""

    principal_id: str
    role: str

    def public_key_hex(self) -> str: ...

    def sign_obj(self, domain: str, obj: Any) -> str: ...


@runtime_checkable
class AuthorityTrustStoreProtocol(Protocol):
    """Contrato do trust store local de chaves públicas, papéis e ciclo de vida por época."""

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Any,
        active: bool = True,
        revoked_at_anchor_seq: int | None = None,
    ) -> None: ...

    def revoke_principal(
        self,
        principal_id: str,
        revoked_at_anchor_seq: int | None = None,
    ) -> None: ...

    def trust_store_digest(self) -> str: ...

    def trust_store_digest_at_epoch(self, anchor_seq: int) -> str: ...

    def verify_action_signature(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict[str, Any],
        signature_hex: str,
    ) -> None: ...

    def verify_action_signature_at_epoch(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict[str, Any],
        signature_hex: str,
        anchor_seq: int | None = None,
    ) -> None: ...


class AntiRollbackPolicy(str, Enum):
    """Política anti-rollback aplicada ao serviço de registro de âncoras."""

    EXTERNAL_WITNESS_REQUIRED = "EXTERNAL_WITNESS_REQUIRED"
    LOCAL_DEV_ONLY_RESTRICTED = "LOCAL_DEV_ONLY_RESTRICTED"


class V0617ManifestFailureReason(str, Enum):
    """Razões canônicas de falha fail-closed na verificação de `MANIFEST.sha256` (M1–M24 / G11)."""

    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    SYMLINK_REJECTED = "SYMLINK_REJECTED"
    INVALID_SHA256_FORMAT = "INVALID_SHA256_FORMAT"
    DUPLICATE_ENTRY = "DUPLICATE_ENTRY"
    UNMANIFESTED_EXTRA_FILE = "UNMANIFESTED_EXTRA_FILE"
    MISSING_FILE = "MISSING_FILE"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"


@runtime_checkable
class MonotonicEpochWitnessProtocol(Protocol):
    """Contrato de testemunha monotônica externa anti-rollback para `registry_epoch`."""

    def read_min_epoch(self) -> int: ...

    def advance_epoch(self, new_epoch: int, registry_digest: str) -> None: ...


@runtime_checkable
class AnchorAuthorityServiceProtocol(Protocol):
    """Contrato do serviço de registro de âncoras assinado em Ed25519."""

    allowed_root: str | None
    trust_store: Any
    lock_timeout_sec: float
    monotonic_witness: MonotonicEpochWitnessProtocol | None
    anti_rollback_policy: AntiRollbackPolicy
    deployment_scope: str

    def initialize_empty_registry(self) -> dict[str, Any]: ...

    def get_entry(self, ledger_path: str) -> dict[str, Any] | None: ...

    def commit_head_advance(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        new_event: dict[str, Any],
        new_file_sha256: str,
    ) -> dict[str, Any]:
        """Avança o head de forma monotônica exigindo verificação independente de `new_event`,
        recálculo de `event_digest`, assinatura Ed25519 e validação de `new_file_sha256`."""
        ...


@runtime_checkable
class LedgerV0616Protocol(Protocol):
    """Contrato operacional público do LedgerV0616 (H-172).

    Invariante de encadeamento multi-segmento:
      - Ledgers nativos mantêm base de sequência `base_segment_id = 0` (`0..M`).
      - Ledgers recuperados de segmentos rotacionados (`segment_id = K >= 1`,
        status `CLEAN_VERIFIED` / `APPROVED`) mantêm base contígua explícita
        `base_segment_id .. base_segment_id + M`, validando o `SegmentCheckpoint`
        inicial herdado (`source_ledger_id`) e exigindo `anchor_entry["ledger_id"]`
        nos segmentos rotacionados subsequentes sem lacunas.
    """

    persist_path: str
    max_events_per_segment: int

    def register_evidence(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def adjudicate_evidence(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def issue_m4_receipt(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def transition(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def register_dependency(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def close_dependency(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def open_mandatory_inv(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def close_mandatory_inv(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def resume_from_recovery(
        self,
        approver_signer: Any,
        approved: bool,
        fault_at: str | None = None,
    ) -> dict[str, Any]: ...

    def verify_integrity_read_only(self) -> dict[str, Any]: ...

    def verify_writable_state(self) -> dict[str, Any]: ...

    def verify_ledger_integrity(self) -> dict[str, Any]:
        """Fachada compatível delegando para `verify_writable_state()`."""
        ...


@runtime_checkable
class FilesystemTypeDetectorProtocol(Protocol):
    """Contrato de detector injetável do tipo de filesystem POSIX (sem monkeypatch)."""

    def __call__(self, path: str) -> str | None: ...


@runtime_checkable
class PlatformLockMatrixEvaluatorProtocol(Protocol):
    """Contrato público de `evaluate_platform_lock_matrix()` (v0.6.17).

    Exige `trust_store` sempre que `windows_attestation` ou `posix_attestation`
    for fornecido e aceita injeção explícita de `fs_type_detector` sem monkey-patching.
    """

    def __call__(
        self,
        work_dir: str,
        windows_attestation: SignedPlatformAttestation | str | bytes | None = None,
        posix_attestation: SignedPlatformAttestation | str | bytes | None = None,
        trust_store: AuthorityTrustStoreProtocol | None = None,
        expected_commit_sha: str | None = None,
        fs_type_detector: FsTypeDetector | None = None,
    ) -> tuple[NCA001GateStatus, dict[str, str], str]: ...


@runtime_checkable
class NCA001AdapterProtocol(Protocol):
    """Contrato mínimo do adaptador NCA-001 sobre LedgerV0616 real (sem mocks).

    Invariante fail-closed (``WITNESS_REQUIRED_FOR_NCA001_CONTROLLED``):
      - ``run_controlled_cycle()`` e aprovações de gates controlados/promoção em
        ``emit_signed_gate_report()`` devem falhar fechado com
        ``IntegrityError(WITNESS_REQUIRED_FOR_NCA001_CONTROLLED)`` sempre que
        ``monotonic_witness is None`` ou o perfil de implantação não corresponder a
        ``NCA_001_CONTROLLED_PROFILE``.
    """

    def run_controlled_cycle(self, cycle_id: str) -> dict[str, Any]: ...

    def emit_signed_gate_report(
        self,
        gates: dict[str, NCA001GateStatus],
        h173_h184_results: dict[str, bool],
        fault_injection_outcomes: dict[str, FaultRecoveryStatus],
        platform_matrix: dict[str, str],
        gate_details: dict[str, str],
        signer: PrincipalSignerProtocol,
        output_dir: str,
        requested_promotion: EpistemicPromotionStatus | None = None,
    ) -> tuple[NCA001SignedGateReport, str, str]: ...


# ---------------------------------------------------------------------------
# Contratos da Fase 1 v0.6.17 — Matriz de Falhas e Relatório de Gates NCA-001
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FaultInjectionOutcome:
    """Resultado estruturado de injeção de falha em uma fronteira de persistência.

    Enforça o invariante fail-closed ``Recovery(f) ∈ {CONSISTENT, FAIL_CLOSED}``:
    qualquer outro estado de recuperação é rejeitado imediatamente com ``IntegrityError``.
    """

    boundary: str
    operation: str
    fault_point: str
    fault_injected: bool
    mid_state_fail_closed: bool
    recovery_status: Literal["CONSISTENT", "FAIL_CLOSED"]
    recovered_event_count: int | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        for field_name in ("boundary", "operation", "fault_point"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise IntegrityError(f"INVALID_FAULT_OUTCOME_FIELD ({field_name}={value!r})")
        if not isinstance(self.fault_injected, bool):
            raise IntegrityError("FAULT_INJECTED_MUST_BE_BOOL")
        if not isinstance(self.mid_state_fail_closed, bool):
            raise IntegrityError("MID_STATE_FAIL_CLOSED_MUST_BE_BOOL")
        if self.recovery_status not in FAULT_RECOVERY_OUTCOMES:
            raise IntegrityError(
                f"INVALID_FAULT_RECOVERY_STATUS ({self.recovery_status!r} not in {sorted(FAULT_RECOVERY_OUTCOMES)})"
            )
        if self.recovered_event_count is not None and (
            isinstance(self.recovered_event_count, bool)
            or not isinstance(self.recovered_event_count, int)
            or self.recovered_event_count < 0
        ):
            raise IntegrityError(f"INVALID_RECOVERED_EVENT_COUNT ({self.recovered_event_count!r})")
        if not isinstance(self.detail, str):
            raise IntegrityError("FAULT_OUTCOME_DETAIL_MUST_BE_STR")

    def is_safe_outcome(self) -> bool:
        """Retorna ``True`` sse a falha foi injetada, o estado intermediário falhou fechado e a recuperação foi segura."""
        return (
            self.fault_injected
            and self.mid_state_fail_closed
            and self.recovery_status in FAULT_RECOVERY_OUTCOMES
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado em dicionário canônico JSON-compatível."""
        return {
            "boundary": self.boundary,
            "operation": self.operation,
            "fault_point": self.fault_point,
            "fault_injected": self.fault_injected,
            "mid_state_fail_closed": self.mid_state_fail_closed,
            "recovery_status": self.recovery_status,
            "recovered_event_count": self.recovered_event_count,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class NCA001GateReport:
    """Relatório fail-closed dos gates G1–G8 do contrato experimental NCA-001 (v0.6.17).

    Enforça conjunto fechado de gates ``G1..G8`` com vereditos ``PASS``/``FAIL`` e
    proíbe a promoção de ``G7`` para ``PASS`` enquanto ``nca001_preregistration_status``
    não for ``PREREGISTERED``.
    """

    gates: dict[str, str]
    nca001_preregistration_status: str = "NOT_PREREGISTERED"
    h173_h184_passed: int = 0
    h173_h184_total: int = 12
    fault_matrix_outcomes: tuple[FaultInjectionOutcome, ...] = ()
    schema: str = NCA001_GATE_REPORT_SCHEMA
    policy_version: str = POLICY_VERSION
    epistemic_boundary: str = NCA001_DEFAULT_EPISTEMIC_BOUNDARY

    def __post_init__(self) -> None:
        if not isinstance(self.gates, dict) or set(self.gates.keys()) != NCA001_GATE_IDS:
            raise IntegrityError(
                f"INVALID_NCA001_GATE_KEYS (expected={sorted(NCA001_GATE_IDS)}, got={sorted(self.gates.keys()) if isinstance(self.gates, dict) else type(self.gates).__name__})"
            )
        for gate_id, verdict in self.gates.items():
            if verdict not in NCA001_GATE_VERDICTS:
                raise IntegrityError(f"INVALID_NCA001_GATE_VERDICT ({gate_id}={verdict!r})")
        if (
            not isinstance(self.nca001_preregistration_status, str)
            or not self.nca001_preregistration_status.strip()
        ):
            raise IntegrityError("INVALID_NCA001_PREREGISTRATION_STATUS")
        if self.nca001_preregistration_status != "PREREGISTERED" and self.gates["G7"] != "FAIL":
            raise IntegrityError(
                "NCA001_G7_CANNOT_PASS_WITHOUT_PREREGISTRATION "
                f"(status={self.nca001_preregistration_status!r})"
            )
        for count_name in ("h173_h184_passed", "h173_h184_total"):
            count_val = getattr(self, count_name)
            if isinstance(count_val, bool) or not isinstance(count_val, int) or count_val < 0:
                raise IntegrityError(f"INVALID_NCA001_COUNT ({count_name}={count_val!r})")
        if self.h173_h184_passed > self.h173_h184_total:
            raise IntegrityError(
                f"INVALID_NCA001_PASSED_EXCEEDS_TOTAL ({self.h173_h184_passed} > {self.h173_h184_total})"
            )
        if not isinstance(self.fault_matrix_outcomes, tuple):
            raise IntegrityError("FAULT_MATRIX_OUTCOMES_MUST_BE_TUPLE")
        for outcome in self.fault_matrix_outcomes:
            if not isinstance(outcome, FaultInjectionOutcome) or not outcome.is_safe_outcome():
                raise IntegrityError(f"UNSAFE_OR_INVALID_FAULT_OUTCOME ({outcome!r})")
        if self.schema != NCA001_GATE_REPORT_SCHEMA:
            raise IntegrityError(f"INVALID_NCA001_GATE_REPORT_SCHEMA ({self.schema!r})")

    @property
    def passed_gates(self) -> int:
        return sum(1 for verdict in self.gates.values() if verdict == "PASS")

    @property
    def total_gates(self) -> int:
        return len(self.gates)

    @property
    def g7_status(self) -> str:
        return self.gates["G7"]

    @property
    def all_gates_passed(self) -> bool:
        return all(verdict == "PASS" for verdict in self.gates.values())

    @property
    def release_ready(self) -> bool:
        return self.all_gates_passed and self.nca001_preregistration_status == "PREREGISTERED"

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de gates em dicionário canônico JSON-compatível."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "nca001_preregistration_status": self.nca001_preregistration_status,
            "gates": {k: self.gates[k] for k in sorted(self.gates.keys())},
            "passed_gates": self.passed_gates,
            "total_gates": self.total_gates,
            "g7_status": self.g7_status,
            "all_gates_passed": self.all_gates_passed,
            "release_ready": self.release_ready,
            "h173_h184_passed": self.h173_h184_passed,
            "h173_h184_total": self.h173_h184_total,
            "fault_matrix_count": len(self.fault_matrix_outcomes),
            "fault_matrix_outcomes": [o.to_dict() for o in self.fault_matrix_outcomes],
            "epistemic_boundary": self.epistemic_boundary,
        }


@dataclass(frozen=True)
class V0617ManifestVerificationResult:
    """Resultado contratual da verificação de `MANIFEST.sha256` (v0.6.17).

    Expõe `verified_files` (caminhos relativos verificados -> digest SHA-256),
    `unmanifested_files` (arquivos extras encontrados em disco fora do manifesto)
    e `warnings` associados, preservando compatibilidade de leitura como mapeamento
    sobre `verified_files` para consumidores existentes.
    """

    verified_files: dict[str, str]
    unmanifested_files: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.verified_files, dict):
            raise IntegrityError("V0617_MANIFEST_VERIFIED_FILES_MUST_BE_DICT")
        for rel_path, digest in self.verified_files.items():
            if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
                raise IntegrityError(f"V0617_MANIFEST_INVALID_VERIFIED_PATH ({rel_path!r})")
            if not _is_hex64(digest):
                raise IntegrityError(f"V0617_MANIFEST_INVALID_VERIFIED_HEX64 ({rel_path!r})")
        if not isinstance(self.unmanifested_files, tuple) or any(
            not isinstance(p, str) or not p or "\x00" in p for p in self.unmanifested_files
        ):
            raise IntegrityError("V0617_MANIFEST_UNMANIFESTED_FILES_MUST_BE_STR_TUPLE")
        if not isinstance(self.warnings, tuple) or any(
            not isinstance(w, str) or not w for w in self.warnings
        ):
            raise IntegrityError("V0617_MANIFEST_WARNINGS_MUST_BE_STR_TUPLE")

    def __contains__(self, key: object) -> bool:
        return key in self.verified_files

    def __getitem__(self, key: str) -> str:
        return self.verified_files[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.verified_files)

    def __len__(self) -> int:
        return len(self.verified_files)

    def get(self, key: str, default: str | None = None) -> str | None:
        return self.verified_files.get(key, default)

    def keys(self) -> KeysView[str]:
        return self.verified_files.keys()

    def values(self) -> ValuesView[str]:
        return self.verified_files.values()

    def items(self) -> ItemsView[str, str]:
        return self.verified_files.items()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da verificação em dicionário JSON-compatível."""
        return {
            "verified_files": dict(sorted(self.verified_files.items())),
            "unmanifested_files": list(self.unmanifested_files),
            "warnings": list(self.warnings),
        }


__all__ = [
    "ADVERSARIAL_ATTESTATION_DOMAIN_TAG",
    "ADVERSARIAL_ATTESTATION_KEYS",
    "ADVERSARIAL_ATTESTATION_SCHEMA",
    "ANCHOR_DEPLOYMENT_SCOPE",
    "ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY",
    "ANCHOR_SCHEMA",
    "ANCHOR_SIGN_DOMAIN",
    "ANCHOR_STATUSES",
    "APPROVAL_OP_KEYS",
    "APPROVAL_OP_PHASES",
    "APPROVAL_OP_SCHEMA",
    "APPROVAL_SCHEMA",
    "APPROVAL_SIGN_DOMAIN",
    "APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityServiceProtocol",
    "AntiRollbackPolicy",
    "AuthorityTrustStoreProtocol",
    "BLOCKED_NETWORK_FILESYSTEM_PREFIXES",
    "BLOCKED_NETWORK_FILESYSTEM_TYPES",
    "BRANCH_B_RESUMABLE_APPROVAL_PHASES",
    "CANONICAL_FAULT_BOUNDARY_IDS",
    "CANONICAL_H173_H184_IDS",
    "CLI_EVIDENCE_EXECUTION_REQUIRED",
    "EVENT_ALLOWED_KEYS_BY_KIND",
    "EVENT_COMMON_KEYS",
    "EVENT_SIGN_DOMAIN",
    "EpistemicPromotionStatus",
    "FAULT_RECOVERY_OUTCOMES",
    "FaultInjectedError",
    "FaultInjectionOutcome",
    "FaultRecoveryStatus",
    "FilesystemTypeDetectorProtocol",
    "FsTypeDetector",
    "G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION",
    "H173_H184_CHECK_IDS",
    "IntegrityError",
    "LedgerV0616Protocol",
    "MACOS_APFS_FULLFSYNC_STATUS",
    "MANIFEST_SCHEMA",
    "MATRIX_J1_J12_VALIDATION_STATUS",
    "MonotonicEpochWitnessProtocol",
    "NCA001AdapterProtocol",
    "NCA001GateReport",
    "NCA001GateStatus",
    "NCA001SignedGateReport",
    "NCA001_DEFAULT_EPISTEMIC_BOUNDARY",
    "NCA001_GATE_IDS",
    "NCA001_GATE_REPORT_SCHEMA",
    "NCA001_GATE_VERDICTS",
    "NCA001_REPORT_SIGN_DOMAIN",
    "NCA_001_CONTROLLED_PROFILE",
    "NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED",
    "NFS_UNSUPPORTED_FAIL_CLOSED",
    "OPERATION_ROLES",
    "PLATFORM_ATTESTATION_KEYS",
    "PLATFORM_ATTESTATION_OS_NAMES",
    "PLATFORM_ATTESTATION_SCHEMA",
    "PLATFORM_ATTESTATION_SIGN_DOMAIN",
    "POLICY_VERSION",
    "PRINCIPAL_ALREADY_REGISTERED",
    "PRINCIPAL_ALREADY_REVOKED",
    "PRINCIPAL_REVOKED_REUSE_FORBIDDEN",
    "PlatformLockMatrixEvaluatorProtocol",
    "PrincipalSignerProtocol",
    "QUARANTINE_ALLOWED_SOURCE_STATUSES",
    "QUARANTINE_BLOCKED_SOURCE_STATUSES",
    "QUARANTINED_SUPERSEDED_RECOVERY_FIELDS",
    "QUARANTINED_SUPERSEDED_VARIANTS",
    "RECOVERY_OP_KEYS",
    "RECOVERY_OP_PHASES",
    "RECOVERY_OP_PHASE_ORDER",
    "RECOVERY_OP_SCHEMA",
    "REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT",
    "RESTRICTED_PROMOTION_STATUSES",
    "RETENTION_ENUM",
    "ROTATION_FAULT_POINTS",
    "ROTATION_INTENT_KEYS",
    "ROTATION_INTENT_SCHEMA",
    "SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR",
    "SerializationContractProtocol",
    "SignedAdversarialResultsAttestation",
    "SignedPlatformAttestation",
    "SourceRecoveryPreconditionResult",
    "StrictJsonLoaderProtocol",
    "TX_INTENT_KEYS",
    "TX_INTENT_SCHEMA",
    "V0617ManifestFailureReason",
    "V0617ManifestVerificationResult",
    "V0617_ROTATION_REQUIRES_RESEGMENTATION",
    "VALID_ROLES",
    "WITNESS_DIRECTORY_NOT_DISJOINT",
    "WITNESS_REQUIRED_FOR_NCA001_CONTROLLED",
    "assert_disjoint_directories",
    "classify_quarantined_superseded_variant_v0617",
    "validate_approval_op_v0617",
    "validate_recovery_op_v0617",
    "validate_rotation_intent_v0617",
    "validate_tx_intent_v0617",
]
