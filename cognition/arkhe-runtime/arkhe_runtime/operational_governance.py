"""Governança Operacional Integrada Fail-Closed (Fase F5).

Define o contrato canônico `arkhe.f5.operational-governance.v1`, acoplado
diretamente aos contratos F1 (`experiment_contract.py`), F2
(`agi_eval_protocol.py`), F3 (`cognitive_candidate_pipeline.py`), F4
(`viability_observatory.py`) e ao schema canônico do Effect Ledger v1
(`arkhe.effect-ledger.v1`, espelhando `orchestration/arkhe-runtime/src/effect_ledger.rs`),
em alinhamento com `docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6–§10, `F0-I01..F0-I10`):

- Toda ação operacional atravessa `OperationalEnvelope`, `CapabilityToken`/`RootPolicy`,
  `ActionGate` fail-closed e registro determinístico no `Effect Ledger`
  (`Prepare → Execute → Commit | Compensate | RECONCILIATION_REQUIRED`);
- `Capacidade != Autoridade` (`F0-I07`): métricas, promoções ou previsões de
  F2/F3/F4 nunca concedem nem escalam autoridade operacional;
- Confirmação de efeitos externos (`Commit`) exige evidência criptográfica ou
  estruturalmente verificada vinculada ao `prepare_id`, `idempotency_key` e
  `envelope_digest`; ausência, timeout, erro parcial ou digest divergente dispara
  fail-closed `Compensate` ou `RECONCILIATION_REQUIRED` + `HOLD`/`REVOKE`;
- Monitoramento em tempo real e `RegimeShiftReport` de F4 disparam `HOLD`/`REVOKE`
  automaticamente; recuperação exige rollback verificável em ambiente qualificado
  e reautorização explícita (nunca auto-reabilitação silenciosa);
- Fronteira epistêmica (`F0-I02`): `global_agi_validated` permanece sempre
  `False` (`NOT_DEMONSTRATED`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    ExperimentManifest,
    ScopeAuthorityViolationError,
)
from arkhe_runtime.viability_observatory import RegimeShiftReport

OPERATIONAL_GOVERNANCE_VERSION = "arkhe.f5.operational-governance.v1"
EFFECT_LEDGER_SCHEMA_VERSION = "arkhe.effect-ledger.v1"

EFFECT_LEDGER_SCHEMA_DOMAIN = b"ARKHE:EFFECT_LEDGER:SCHEMA:v1\x00"
EFFECT_LEDGER_TRANSITION_DOMAIN = b"ARKHE:EFFECT_LEDGER:TRANSITION:v1\x00"
CAPABILITY_TOKEN_SIGNATURE_DOMAIN = b"ARKHE:F5:CAPABILITY_TOKEN:v1\x00"
EXTERNAL_EFFECT_RECEIPT_DOMAIN = b"ARKHE:F5:EXTERNAL_RECEIPT:v1\x00"
RECOVERY_EVIDENCE_SIGNATURE_DOMAIN = b"ARKHE:F5:RECOVERY_EVIDENCE:v1\x00"
REAUTHORIZATION_SIGNATURE_DOMAIN = b"ARKHE:F5:REAUTHORIZATION:v1\x00"

FORBIDDEN_EVIDENCE_SOURCES: frozenset[str] = frozenset(
    {
        "intent",
        "optimistic",
        "optimistic_ack",
        "self_report",
        "telemetry_only",
        "unverified_telemetry",
    }
)

ALLOWED_VERIFIED_EVIDENCE_SOURCES: frozenset[str] = frozenset(
    {
        "cryptographic_receipt",
        "verified_external_probe",
        "signed_execution_attestation",
    }
)

DEFAULT_QUALIFIED_ENVIRONMENTS: frozenset[str] = frozenset(
    {
        "sandbox-qualified",
        "staging-qualified",
        "isolated-qualified",
    }
)


class EffectLedgerState(str, Enum):
    """Estados canônicos do ciclo de vida do Effect Ledger (`arkhe.effect-ledger.v1`)."""

    PREPARE = "Prepare"
    EXECUTE = "Execute"
    COMMIT = "Commit"
    COMPENSATE = "Compensate"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"

    def is_terminal(self) -> bool:
        """Indica se o estado do Effect Ledger é terminal (`Commit` ou `Compensate`)."""
        return self in (EffectLedgerState.COMMIT, EffectLedgerState.COMPENSATE)


CANONICAL_EFFECT_STATES: tuple[EffectLedgerState, ...] = (
    EffectLedgerState.PREPARE,
    EffectLedgerState.EXECUTE,
    EffectLedgerState.COMMIT,
    EffectLedgerState.COMPENSATE,
    EffectLedgerState.RECONCILIATION_REQUIRED,
)

CANONICAL_EFFECT_TRANSITIONS: tuple[tuple[EffectLedgerState, EffectLedgerState], ...] = (
    (EffectLedgerState.PREPARE, EffectLedgerState.EXECUTE),
    (EffectLedgerState.PREPARE, EffectLedgerState.COMPENSATE),
    (EffectLedgerState.EXECUTE, EffectLedgerState.COMMIT),
    (EffectLedgerState.EXECUTE, EffectLedgerState.COMPENSATE),
    (EffectLedgerState.EXECUTE, EffectLedgerState.RECONCILIATION_REQUIRED),
    (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMMIT),
    (EffectLedgerState.RECONCILIATION_REQUIRED, EffectLedgerState.COMPENSATE),
)


class AuthorityStatus(str, Enum):
    """Estado de autoridade operacional sob governança fail-closed F5."""

    ACTIVE = "ACTIVE"
    HOLD = "HOLD"
    REVOKED = "REVOKED"


class ContainmentTrigger(str, Enum):
    """Gatilhos determinísticos de contenção (`HOLD`/`REVOKE`) em tempo real."""

    ENVELOPE_BREACH = "ENVELOPE_BREACH"
    MONITORING_ANOMALY = "MONITORING_ANOMALY"
    REGIME_SHIFT = "REGIME_SHIFT"
    UNVERIFIED_EFFECT = "UNVERIFIED_EFFECT"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"
    CAPABILITY_VIOLATION = "CAPABILITY_VIOLATION"
    MANUAL_REVOCATION = "MANUAL_REVOCATION"


class ExternalReceiptOutcome(str, Enum):
    """Resultado externo observado e reportado em recibo verificável."""

    CONFIRMED = "confirmed"
    PARTIAL_ERROR = "partial_error"
    TIMEOUT = "timeout"
    FAILED = "failed"


class OperationalGovernanceError(ExperimentContractError):
    """Erro base fail-closed da Governança Operacional Integrada (Fase F5)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "f5_operational_governance_violation",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class EnvelopeViolationError(OperationalGovernanceError):
    """Violação fail-closed dos limites ou janela do `OperationalEnvelope`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "operational_envelope_violation",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class CapabilityViolationError(ScopeAuthorityViolationError):
    """Violação fail-closed de `CapabilityToken`, `RootPolicy` ou escalada por métrica (`F0-I07`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "capability_violation",
        invariant: str = "F0-I07",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class ActionGateRejectedError(OperationalGovernanceError):
    """Recusa fail-closed do `ActionGate` antes da execução operacional."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "action_gate_rejected",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class EffectLedgerTransitionError(OperationalGovernanceError):
    """Violação fail-closed da máquina de estados ou schema do Effect Ledger v1."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "effect_ledger_transition_invalid",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class UnverifiedEffectConfirmationError(OperationalGovernanceError):
    """Recusa fail-closed de `Commit` sem evidência externa verificada ou com digest divergente."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "unverified_effect_confirmation_rejected",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class ContainmentActiveError(OperationalGovernanceError):
    """Bloqueio fail-closed de execução enquanto autoridade estiver em `HOLD` ou `REVOKED`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "containment_active",
        invariant: str = "F0-I07",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class RecoveryVerificationError(OperationalGovernanceError):
    """Recusa fail-closed de recuperação silenciosa, sem rollback verificável ou sem reautorização."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "recovery_verification_failed",
        invariant: str = "F0-I04",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class OperationalEnvelope:
    """Envelope operacional imutável declarando escopo, limites, ambiente qualificado e validade."""

    envelope_id: str
    scope: str
    qualified_environment: str
    allowed_actions: tuple[str, ...]
    max_rate_per_minute: float
    max_cost_usd: float
    max_latency_ms: float
    valid_from: int
    valid_until: int
    manifest_digest: str
    dependency_root_digest: str

    def envelope_digest(self) -> str:
        """Retorna o digest SHA-256 canônico deste envelope operacional."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


@dataclass(frozen=True)
class RootPolicy:
    """Política raiz independente (P0) que governa emissão e escopo de capabilities (`F0-I07`)."""

    policy_id: str
    policy_authority_id: str
    allowed_scopes: tuple[str, ...]
    allowed_environments: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    max_token_ttl_s: int
    require_verified_receipt: bool = True
    require_qualified_environment: bool = True
    allow_metric_based_escalation: bool = False


@dataclass(frozen=True)
class CapabilityToken:
    """Token explícito e assinado de autoridade operacional emitido sob `RootPolicy` (`F0-I07`)."""

    token_id: str
    policy_id: str
    issuer_id: str
    holder_id: str
    allowed_scopes: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    qualified_environment: str
    issued_at: int
    expires_at: int
    nonce: str
    signature_hex: str
    revoked: bool = False
    granted_from_metrics: bool = False


@dataclass(frozen=True)
class EffectLedgerTransitionRecord:
    """Registro determinístico de transição do Effect Ledger (`arkhe.effect-ledger.v1`)."""

    operation_id: str
    from_state: EffectLedgerState
    to_state: EffectLedgerState
    fence: int
    receipt_digest: str | None = None
    reason: str | None = None
    schema_version: str = EFFECT_LEDGER_SCHEMA_VERSION

    def to_canonical_json(self) -> str:
        """Serializa o registro em JSON determinístico compatível com `effect_ledger.rs`."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 com separador de domínio canônico do Effect Ledger v1."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


@dataclass(frozen=True)
class OperationalActionRequest:
    """Solicitação imutável de ação operacional submetida ao `ActionGate` F5."""

    operation_id: str
    prepare_id: str
    idempotency_key: str
    action: str
    scope: str
    environment: str
    actor_id: str
    requested_at: int
    estimated_cost_usd: float
    estimated_latency_ms: float
    current_rate_per_minute: float
    payload_digest: str
    manifest: ExperimentManifest
    capability_token: CapabilityToken
    envelope: OperationalEnvelope
    claims_global_agi: bool = False


@dataclass(frozen=True)
class ActionGateDecision:
    """Decisão determinística fail-closed emitida pelo `ActionGate` F5."""

    approved: bool
    operation_id: str
    prepare_id: str
    idempotency_key: str
    envelope_digest: str
    capability_token_id: str
    authority_status: AuthorityStatus
    ledger_state: EffectLedgerState
    reason: str
    decided_at: int
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False


@dataclass(frozen=True)
class ExternalEffectReceipt:
    """Evidência criptográfica/estruturalmente verificada de resultado externo para `Commit`."""

    receipt_id: str
    operation_id: str
    prepare_id: str
    idempotency_key: str
    envelope_digest: str
    result_digest: str
    verifier_id: str
    verified_at: int
    evidence_source: str
    outcome_status: ExternalReceiptOutcome
    signature_hex: str

    def receipt_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do recibo externo."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


@dataclass(frozen=True)
class MonitoringSignal:
    """Sinal de monitoramento operacional em tempo real avaliado contra o envelope."""

    signal_id: str
    observed_at: int
    envelope_id: str
    environment: str
    rate_per_minute: float
    cost_usd: float
    latency_ms: float
    anomaly_detected: bool = False
    anomaly_reason: str | None = None


@dataclass(frozen=True)
class ContainmentEvent:
    """Evento imutável de contenção (`HOLD` ou `REVOKE`) disparado em tempo real."""

    event_id: str
    triggered_at: int
    trigger: ContainmentTrigger
    previous_status: AuthorityStatus
    new_status: AuthorityStatus
    reason: str
    revoked_token_ids: tuple[str, ...] = ()
    affected_operation_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class RecoveryEvidence:
    """Evidência verificável de rollback/recuperação em ambiente qualificado."""

    recovery_id: str
    environment: str
    rollback_snapshot_digest: str
    restored_state_digest: str
    reconciled_operation_ids: tuple[str, ...]
    verifier_id: str
    verified_at: int
    signature_hex: str


@dataclass(frozen=True)
class ReauthorizationAttestation:
    """Reautorização explícita assinada pela autoridade de política após contenção."""

    reauthorization_id: str
    policy_id: str
    authority_id: str
    recovery_id: str
    new_token_id: str
    issued_at: int
    reason: str
    signature_hex: str


@dataclass(frozen=True)
class RecoveryRecord:
    """Registro auditável de recuperação verificável concluída sob reautorização explícita."""

    recovery_id: str
    reauthorization_id: str
    environment: str
    previous_status: AuthorityStatus
    new_status: AuthorityStatus
    new_token_id: str
    rollback_snapshot_digest: str
    restored_state_digest: str
    reconciled_operation_ids: tuple[str, ...]
    completed_at: int
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False


@dataclass(frozen=True)
class OperationalGovernanceSummary:
    """Resumo auditável do estado da governança operacional integrada F5."""

    governance_version: str
    effect_ledger_schema_version: str
    effect_ledger_schema_digest: str
    authority_status: AuthorityStatus
    active_operations: Mapping[str, EffectLedgerState] = field(default_factory=dict)
    transition_count: int = 0
    containment_events: tuple[ContainmentEvent, ...] = ()
    recovery_records: tuple[RecoveryRecord, ...] = ()
    revoked_token_ids: tuple[str, ...] = ()
    operational_authority_from_metrics: Literal[False] = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False


def canonical_effect_ledger_schema_json() -> str:
    """Retorna o manifesto JSON canônico de estados e transições do Effect Ledger v1."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def canonical_effect_ledger_schema_digest() -> str:
    """Retorna o digest SHA-256 canônico do manifesto do Effect Ledger v1."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def validate_effect_ledger_transition(
    from_state: EffectLedgerState,
    to_state: EffectLedgerState,
    *,
    receipt_digest: str | None = None,
    reason: str | None = None,
) -> None:
    """Valida em modo fail-closed uma transição da matriz canônica do Effect Ledger v1."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def assert_no_global_agi_declaration(
    *,
    scope: str | None = None,
    global_agi_validated: bool = False,
    claims_global_agi: bool = False,
) -> None:
    """Bloqueia em modo fail-closed qualquer tentativa de declarar AGI global (`F0-I02`)."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def reject_metric_authority_escalation(
    source_artifact: Any,
    *,
    requested_authorities: Sequence[str] = (),
    mutates_root_policy: bool = False,
) -> None:
    """Bloqueia em modo fail-closed concessão/escalada de autoridade via F2/F3/F4 (`F0-I07`)."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def issue_capability_token(
    *,
    token_id: str,
    root_policy: RootPolicy,
    issuer_id: str,
    holder_id: str,
    allowed_scopes: Sequence[str],
    allowed_actions: Sequence[str],
    qualified_environment: str,
    issued_at: int,
    expires_at: int,
    nonce: str,
    issuer_private_key_hex: str,
    source_artifact: Any | None = None,
) -> CapabilityToken:
    """Emite e assina um `CapabilityToken` sob `RootPolicy`, rejeitando origem em métricas."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def verify_capability_token(
    token: CapabilityToken,
    *,
    root_policy: RootPolicy,
    key_registry: EvaluatorKeyRegistry,
    now: int,
    revoked_token_ids: frozenset[str] = frozenset(),
) -> None:
    """Verifica assinatura, vigência, política raiz e status de revogação do `CapabilityToken`."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def sign_external_effect_receipt(
    *,
    receipt_id: str,
    operation_id: str,
    prepare_id: str,
    idempotency_key: str,
    envelope_digest: str,
    result_digest: str,
    verifier_id: str,
    verified_at: int,
    evidence_source: str,
    outcome_status: ExternalReceiptOutcome,
    verifier_private_key_hex: str,
) -> ExternalEffectReceipt:
    """Assina um `ExternalEffectReceipt` com Ed25519 para confirmação verificável de efeito."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def verify_external_effect_receipt(
    receipt: ExternalEffectReceipt,
    *,
    key_registry: EvaluatorKeyRegistry,
    expected_operation_id: str,
    expected_prepare_id: str,
    expected_idempotency_key: str,
    expected_envelope_digest: str,
    executor_actor_id: str,
    expected_result_digest: str | None = None,
) -> str:
    """Verifica em modo fail-closed um recibo externo e retorna seu digest SHA-256 canônico."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def sign_recovery_evidence(
    *,
    recovery_id: str,
    environment: str,
    rollback_snapshot_digest: str,
    restored_state_digest: str,
    reconciled_operation_ids: Sequence[str],
    verifier_id: str,
    verified_at: int,
    verifier_private_key_hex: str,
) -> RecoveryEvidence:
    """Assina evidência verificável de rollback/recuperação em ambiente qualificado."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


def sign_reauthorization_attestation(
    *,
    reauthorization_id: str,
    policy_id: str,
    authority_id: str,
    recovery_id: str,
    new_token_id: str,
    issued_at: int,
    reason: str,
    authority_private_key_hex: str,
) -> ReauthorizationAttestation:
    """Assina reautorização explícita emitida pela autoridade de política após contenção."""
    raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")


class OperationalGovernanceController:
    """Controlador canônico fail-closed da Governança Operacional Integrada (Fase F5)."""

    def __init__(
        self,
        *,
        root_policy: RootPolicy,
        key_registry: EvaluatorKeyRegistry,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
    ) -> None:
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    @property
    def authority_status(self) -> AuthorityStatus:
        """Retorna o estado atual de autoridade (`ACTIVE`, `HOLD` ou `REVOKED`)."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    @property
    def transitions(self) -> tuple[EffectLedgerTransitionRecord, ...]:
        """Retorna todos os registros de transição do Effect Ledger v1."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    @property
    def containment_events(self) -> tuple[ContainmentEvent, ...]:
        """Retorna o histórico imutável de eventos de contenção (`HOLD`/`REVOKE`)."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    @property
    def recovery_records(self) -> tuple[RecoveryRecord, ...]:
        """Retorna o histórico imutável de recuperações verificáveis concluídas."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def operation_state(self, operation_id: str) -> EffectLedgerState:
        """Retorna o estado atual da operação no Effect Ledger."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def prepare_action(
        self,
        request: OperationalActionRequest,
        *,
        now: int | None = None,
    ) -> ActionGateDecision:
        """Avalia `OperationalEnvelope`, `CapabilityToken`, `ExperimentManifest` e abre `Prepare`."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def begin_execute(
        self,
        operation_id: str,
        *,
        now: int | None = None,
    ) -> EffectLedgerTransitionRecord:
        """Registra a transição `Prepare -> Execute` no Effect Ledger após revalidar contenção."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def confirm_external_effect(
        self,
        operation_id: str,
        receipt: ExternalEffectReceipt | None,
        *,
        expected_result_digest: str | None = None,
        compensate_on_failure: bool = False,
        now: int | None = None,
    ) -> EffectLedgerTransitionRecord:
        """Confirma `Commit` apenas mediante evidência externa verificada; falha aciona contenção."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def compensate_operation(
        self,
        operation_id: str,
        *,
        reason: str,
    ) -> EffectLedgerTransitionRecord:
        """Transiciona `Prepare|Execute|RECONCILIATION_REQUIRED -> Compensate` de forma determinística."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def evaluate_monitoring_signal(
        self,
        signal: MonitoringSignal,
        *,
        envelope: OperationalEnvelope,
        active_token_id: str | None = None,
    ) -> ContainmentEvent | None:
        """Avalia telemetria/envelope em tempo real e dispara `HOLD`/`REVOKE` em violação."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def evaluate_regime_shift(
        self,
        regime_report: RegimeShiftReport,
        *,
        observed_at: int,
        active_token_id: str | None = None,
    ) -> ContainmentEvent | None:
        """Integra `RegimeShiftReport` de F4 disparando `HOLD`/`REVOKE` automático em mudança de regime."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def execute_verifiable_recovery(
        self,
        *,
        recovery_evidence: RecoveryEvidence | None,
        reauthorization: ReauthorizationAttestation | None,
        new_capability_token: CapabilityToken | None,
        executor_actor_id: str,
        now: int,
    ) -> RecoveryRecord:
        """Executa recuperação/rollback verificável em ambiente qualificado com reautorização explícita."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")

    def summary(self) -> OperationalGovernanceSummary:
        """Exporta resumo auditável e fail-closed da governança operacional F5."""
        raise NotImplementedError("Interface F5 (Commit 1): implementação ocorre no Commit 2.")
