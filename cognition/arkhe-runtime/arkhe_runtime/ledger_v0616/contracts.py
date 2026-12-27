"""Contratos, constantes, exceções e protocolos públicos do LedgerV0616 (v0.6.16).

Este módulo declara exclusivamente a superfície de interface congelada do
subpacote `arkhe_runtime.ledger_v0616` (constantes de política e schema,
exceções tipadas e protocolos `@runtime_checkable`), separado da implementação
concreta conforme o guardrail de interface em commit anterior.
"""

from __future__ import annotations

import os
import re
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes de política, escopo e schemas canônicos (v0.6.16 / v0.6.17)
# ---------------------------------------------------------------------------

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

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
# Validadores de schema fechado para journals e variantes QUARANTINED_SUPERSEDED (v0.6.17)
# ---------------------------------------------------------------------------


def _is_nonneg_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_pos_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _is_hex64(val: object) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _is_safe_id(val: object) -> bool:
    return isinstance(val, str) and bool(_SAFE_ID_RE.match(val))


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
    if not isinstance(intent, dict) or set(intent.keys()) != TX_INTENT_KEYS:
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: INVALID_TX_INTENT_KEYS")
    if intent["schema"] != TX_INTENT_SCHEMA:
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: INVALID_TX_INTENT_SCHEMA")

    prev_cnt = intent["prev_event_count"]
    new_cnt = intent["new_event_count"]
    _check_head_vs_count(
        intent["prev_head_digest"], prev_cnt, "tx_intent.prev", "TX_INTENT_CORRUPT_FAIL_CLOSED"
    )
    if not _is_pos_int(new_cnt) or new_cnt != prev_cnt + 1:
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: INVALID_EVENT_COUNT_TRANSITION")
    if not _is_hex64(intent["new_head_digest"]):
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: INVALID_NEW_HEAD_DIGEST")
    if not _is_hex64(intent["prev_file_sha256"]) or not _is_hex64(intent["new_file_sha256"]):
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: INVALID_FILE_SHA256")

    ev = intent["signed_event"]
    if not isinstance(ev, dict):
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: SIGNED_EVENT_MUST_BE_DICT")
    if ev.get("event_digest") != intent["new_head_digest"]:
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: SIGNED_EVENT_DIGEST_MISMATCH")
    if ev.get("previous_event_digest") != intent["prev_head_digest"]:
        raise IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED: SIGNED_EVENT_PREV_HEAD_MISMATCH")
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
    "APPROVAL_OP_KEYS",
    "APPROVAL_OP_PHASES",
    "APPROVAL_OP_SCHEMA",
    "APPROVAL_SCHEMA",
    "APPROVAL_SIGN_DOMAIN",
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
    "QUARANTINED_SUPERSEDED_RECOVERY_FIELDS",
    "QUARANTINED_SUPERSEDED_VARIANTS",
    "RECOVERY_OP_KEYS",
    "RECOVERY_OP_PHASES",
    "RECOVERY_OP_PHASE_ORDER",
    "RECOVERY_OP_SCHEMA",
    "RETENTION_ENUM",
    "SerializationContractProtocol",
    "StrictJsonLoaderProtocol",
    "TX_INTENT_KEYS",
    "TX_INTENT_SCHEMA",
    "VALID_ROLES",
    "classify_quarantined_superseded_variant_v0617",
    "validate_approval_op_v0617",
    "validate_recovery_op_v0617",
    "validate_tx_intent_v0617",
]
