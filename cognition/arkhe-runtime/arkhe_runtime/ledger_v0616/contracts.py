"""Contratos, constantes, exceções e protocolos públicos do LedgerV0616 (v0.6.16).

Este módulo declara exclusivamente a superfície de interface congelada do
subpacote `arkhe_runtime.ledger_v0616` (constantes de política e schema,
exceções tipadas e protocolos `@runtime_checkable`), separado da implementação
concreta conforme o guardrail de interface em commit anterior.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes de política, escopo e schemas canônicos (v0.6.16)
# ---------------------------------------------------------------------------

POLICY_VERSION = "ocrh-policy-v0.6.16"
AUTHORITY_SCOPE = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
ANCHOR_DEPLOYMENT_SCOPE = "LOCAL_SIGNED_ANCHOR_FILE_NOT_REMOTE_IMMUTABLE_SERVICE"

EVENT_SIGN_DOMAIN = "AACA-LEDGER-EVENT-v0.6.16"
ANCHOR_SIGN_DOMAIN = "AACA-ANCHOR-REGISTRY-v0.6.16"
APPROVAL_SIGN_DOMAIN = "AACA-RECOVERY-APPROVAL-v0.6.16"

ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.16"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.16"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.16"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.16"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.16"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.16"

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

# Códigos de falha fail-closed (P0-01 / P0-04)
SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR = "SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR"
APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH = "APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH"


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
# Protocolos públicos de consumo
# ---------------------------------------------------------------------------


@runtime_checkable
class StrictJsonLoaderProtocol(Protocol):
    """Contrato F0.1 de desserialização JSON estrita (rejeita chaves duplicadas e NaN/Infinity)."""

    def __call__(self, raw: str | bytes | bytearray) -> Any: ...


@runtime_checkable
class SerializationContractProtocol(Protocol):
    """Contrato de serialização/desserialização canônica estrita do LedgerV0616."""

    def canonical_json(self, obj: Any) -> str: ...

    def strict_json_loads(self, raw: str | bytes | bytearray) -> Any: ...


@runtime_checkable
class PrincipalSignerProtocol(Protocol):
    """Contrato de assinante Ed25519 por principal."""

    principal_id: str
    role: str

    def public_key_hex(self) -> str: ...

    def sign_obj(self, domain: str, obj: Any) -> str: ...


@runtime_checkable
class AuthorityTrustStoreProtocol(Protocol):
    """Contrato do trust store local de chaves públicas e papéis."""

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Any,
        active: bool = True,
    ) -> None: ...

    def trust_store_digest(self) -> str: ...

    def verify_action_signature(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict[str, Any],
        signature_hex: str,
    ) -> None: ...


@runtime_checkable
class AnchorAuthorityServiceProtocol(Protocol):
    """Contrato do serviço de registro de âncoras assinado em Ed25519."""

    allowed_root: str
    trust_store: Any
    lock_timeout_sec: float

    def initialize_empty_registry(self) -> dict[str, Any]: ...

    def get_entry(self, ledger_path: str) -> dict[str, Any] | None: ...


@runtime_checkable
class LedgerV0616Protocol(Protocol):
    """Contrato operacional público do LedgerV0616 (H-172)."""

    persist_path: str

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


__all__ = [
    "ANCHOR_DEPLOYMENT_SCOPE",
    "ANCHOR_SCHEMA",
    "ANCHOR_SIGN_DOMAIN",
    "ANCHOR_STATUSES",
    "APPROVAL_OP_SCHEMA",
    "APPROVAL_SCHEMA",
    "APPROVAL_SIGN_DOMAIN",
    "APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityServiceProtocol",
    "AuthorityTrustStoreProtocol",
    "BRANCH_B_RESUMABLE_APPROVAL_PHASES",
    "EVENT_ALLOWED_KEYS_BY_KIND",
    "EVENT_COMMON_KEYS",
    "EVENT_SIGN_DOMAIN",
    "FaultInjectedError",
    "IntegrityError",
    "LedgerV0616Protocol",
    "MANIFEST_SCHEMA",
    "OPERATION_ROLES",
    "POLICY_VERSION",
    "PrincipalSignerProtocol",
    "QUARANTINE_ALLOWED_SOURCE_STATUSES",
    "QUARANTINE_BLOCKED_SOURCE_STATUSES",
    "RECOVERY_OP_SCHEMA",
    "RETENTION_ENUM",
    "SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR",
    "SerializationContractProtocol",
    "SourceRecoveryPreconditionResult",
    "StrictJsonLoaderProtocol",
    "TX_INTENT_SCHEMA",
    "VALID_ROLES",
]
