"""Contratos, constantes, exceções e protocolos públicos do LedgerV0616 (v0.6.16).

Este módulo declara exclusivamente a superfície de interface congelada do
subpacote `arkhe_runtime.ledger_v0616` (constantes de política e schema,
exceções tipadas e protocolos `@runtime_checkable`), separado da implementação
concreta conforme o guardrail de interface em commit anterior.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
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
NCA001_REPORT_SIGN_DOMAIN = "AACA-NCA001-GATE-REPORT-v0.6.17"

ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.16"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.16"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.16"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.16"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.16"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.16"
H173_H184_CHECK_IDS: tuple[str, ...] = tuple(f"H-{idx}" for idx in range(173, 185))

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


@runtime_checkable
class NCA001AdapterProtocol(Protocol):
    """Contrato mínimo do adaptador NCA-001 sobre LedgerV0616 real (sem mocks)."""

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


__all__ = [
    "ANCHOR_DEPLOYMENT_SCOPE",
    "ANCHOR_SCHEMA",
    "ANCHOR_SIGN_DOMAIN",
    "ANCHOR_STATUSES",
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
    "EpistemicPromotionStatus",
    "FAULT_RECOVERY_OUTCOMES",
    "FaultInjectedError",
    "FaultInjectionOutcome",
    "FaultRecoveryStatus",
    "H173_H184_CHECK_IDS",
    "IntegrityError",
    "LedgerV0616Protocol",
    "MANIFEST_SCHEMA",
    "NCA001AdapterProtocol",
    "NCA001GateReport",
    "NCA001GateStatus",
    "NCA001SignedGateReport",
    "NCA001_DEFAULT_EPISTEMIC_BOUNDARY",
    "NCA001_GATE_IDS",
    "NCA001_GATE_REPORT_SCHEMA",
    "NCA001_GATE_VERDICTS",
    "NCA001_REPORT_SIGN_DOMAIN",
    "OPERATION_ROLES",
    "POLICY_VERSION",
    "PrincipalSignerProtocol",
    "RECOVERY_OP_SCHEMA",
    "RESTRICTED_PROMOTION_STATUSES",
    "RETENTION_ENUM",
    "SerializationContractProtocol",
    "StrictJsonLoaderProtocol",
    "TX_INTENT_SCHEMA",
    "VALID_ROLES",
]
