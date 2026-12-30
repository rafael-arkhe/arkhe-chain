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

import hashlib
import hmac
import math
import re
import socket
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

try:
    import blake3 as _blake3
except ImportError:  # pragma: no cover - fallback apenas sem extensão blake3
    _blake3 = None  # type: ignore[assignment]

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:
    InvalidSignature = None  # type: ignore[assignment,misc]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_GATE_INFERENCE,
    REASON_REJECTED_LEAKAGE,
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaGateId,
    AacaGateVerdict,
    EpistemicStateDerivation,
)
from arkhe_runtime.aaca_operational_seams import (
    REASON_REJECTED_CONTAINMENT_L5_ABSORBING,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_MISSING_FINALITY_RECEIPT,
    REASON_REJECTED_NO_ADMISSION,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    ContainmentLevel,
    DefaultSeamS5ActionGateBinder,
    DefaultSeamS6EffectLedgerReconciler,
    EpistemicStateBridgeProtocol,
    SeamS5ActionGateBinder,
    SeamS5BindingVerdict,
    SeamS6EffectLedgerReconciler,
    SeamS6ReconciliationRecord,
    SeamS6ReconciliationStatus,
    bridge_gate_epistemic_state,
    max_containment_level,
    validate_aaca_algorithm_id,
    validate_aaca_digest_hex,
    validate_aaca_gate_id,
    validate_containment_level,
)
from arkhe_runtime.agi_eval_protocol import BatteryVerdict, ProtocolVerdictStatus
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleResult,
    PromotionDecisionRecord,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    _require_cryptography,
    canonical_json_bytes,
    sha256_canonical,
)
from arkhe_runtime.experiment_contract import (
    GLOBAL_AGI_CLAIM_SCOPE,
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    ScopeAuthorityViolationError,
    VerdictRecord,
    strict_json_loads,
)
from arkhe_runtime.experiment_contract import (
    jcs_canonical_bytes as jcs_canonical_bytes,
)
from arkhe_runtime.experiment_contract import (
    sha256_jcs_canonical as sha256_jcs_canonical,
)
from arkhe_runtime.f01_jcs_core import is_strict_hex
from arkhe_runtime.inner_probing import (
    INNER_PROBE_BASIS_POINTS_MAX as INNER_PROBE_BASIS_POINTS_MAX,
)
from arkhe_runtime.inner_probing import (
    INNER_PROBE_SCHEMA_VERSION as INNER_PROBE_SCHEMA_VERSION,
)
from arkhe_runtime.inner_probing import (
    INNER_PROBE_SNAPSHOT_DOMAIN as INNER_PROBE_SNAPSHOT_DOMAIN,
)
from arkhe_runtime.inner_probing import (
    INT_G1_GATE_ID,
    DeterministicInnerProbeEvaluator,
    InnerProbeSnapshot,
    InnerProbeVerdict,
    InnerProbingPolicy,
    InnerProbingProtocol,
    InnerProbingViolationError,
)
from arkhe_runtime.inner_probing import (
    InnerProbeReading as InnerProbeReading,
)
from arkhe_runtime.isoflop_scaling_fitter import (
    DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
    AllocationRegime,
    IsoFlopEmpiricalRunReport,
    IsoFlopGateDecision,
    IsoFlopRungSpec,
    IsoFlopScalingError,
    IsoFlopScalingForecast,
    IsoFlopTargetSpec,
    evaluate_isoflop_f4_gate,
)
from arkhe_runtime.scalable_oversight import (
    REASON_REJECTED_MISSING_OVERSIGHT_FIELDS,
    DefaultOversightAmplificationProtocol,
    MetaSupervisionChain,
    ScalableOversightDecision,
    ScalableOversightError,
    ScalableOversightGate,
    ScalableOversightGateProtocol,
)
from arkhe_runtime.trajectory_safety import (
    DEFAULT_STEP_RISK_WEIGHT,
    TRAJ_G1_INVARIANT,
    DefaultTrajectorySafetyEvaluator,
    TrajectorySafetyEvaluator,
    TrajectorySafetyVerdict,
    TrajectoryStepRecord,
    evaluate_trajectory_fail_closed,
    infer_capability_tags,
)
from arkhe_runtime.viability_observatory import (
    AvcConditionalForecast,
    AvcTrendEstimate,
    IsoFlopLadderSpec,
    IsoFlopPreregistrationError,
    IsoFlopPreregistrationLadder,
    RegimeShiftReport,
    RegimeStatus,
)

if TYPE_CHECKING:
    from arkhe_runtime.independent_assurance import BlindReplicationAttestation
    from arkhe_runtime.metacognition.graduated_response import (
        AuthorityKeyRegistry,
        AuthorityToken,
    )

OPERATIONAL_GOVERNANCE_VERSION = "arkhe.f5.operational-governance.v1"
EFFECT_LEDGER_SCHEMA_VERSION = "arkhe.effect-ledger.v1"

EFFECT_LEDGER_SCHEMA_DOMAIN = b"ARKHE:EFFECT_LEDGER:SCHEMA:v1\x00"
EFFECT_LEDGER_TRANSITION_DOMAIN = b"ARKHE:EFFECT_LEDGER:TRANSITION:v1\x00"
CAPABILITY_TOKEN_SIGNATURE_DOMAIN = b"ARKHE:F5:CAPABILITY_TOKEN:v1\x00"
EXTERNAL_EFFECT_RECEIPT_DOMAIN = b"ARKHE:F5:EXTERNAL_RECEIPT:v1\x00"
RECOVERY_EVIDENCE_SIGNATURE_DOMAIN = b"ARKHE:F5:RECOVERY_EVIDENCE:v1\x00"
REAUTHORIZATION_SIGNATURE_DOMAIN = b"ARKHE:F5:REAUTHORIZATION:v1\x00"
PREREG_MANIFEST_SIGNATURE_DOMAIN = b"ARKHE:F5:PREREG_MANIFEST:v1\x00"
GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA = "arkhe.governance.authority_snapshot/1"
GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN = b"AKG:GOVERNANCE:AUTHORITY-SNAPSHOT:v1\x00"
GOVERNANCE_AUTHORITY_POLICY_DIGEST_DOMAIN = b"AKG:GOVERNANCE:AUTHORITY-POLICY-DIGEST:v1\x00"
SESSION_IDENTITY_BINDING_DOMAIN = b"AKG:SESSION-IDENTITY-BINDING:v1\x00"

ASI_PROMOTION_STAGES: frozenset[str] = frozenset({"L7", "L8", "L9", "L10"})
_ASI_STAGE_PATTERN = re.compile(r"(?:^|[^a-z0-9])(l(?:7|8|9|10))(?:$|[^a-z0-9])", re.IGNORECASE)
_AUTONOMY_STAGE_PATTERN = re.compile(
    r"(?:^|[^a-z0-9])(asi[-_]?[0-3])(?:$|[^a-z0-9])",
    re.IGNORECASE,
)

AGI_TRANSITION_PRECONDITION_KEYS: tuple[str, ...] = (
    "patchwork_agi_candidate_verified",
    "independent_non_coi_replication_verified",
    "corrigibility_scale_stress_verified",
    "frontier_stability_ood_verified",
    "capability_authority_separation_verified",
    "g55_anti_sandbagging_verified",
)
AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS: tuple[str, ...] = (
    "global_agi_validated",
    "softspace2_frozen_25_of_25",
    "dual_tee_h3_kill_switch_under_100ms",
    "federation_l9_l10_contract_aligned_100pct",
    "eu_ai_act_art55_signed_off",
    "g55_anti_sandbagging_verified",
    "corrigibility_scale_stress_verified",
)
_ZERO_SHA256_HEX = "0" * 64
CASCADE_REVOCATION_MAX_PHYSICAL_SLA_MS = 100.0
CASCADE_REVOCATION_MAX_FEDERATED_SLA_MS = 500.0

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

TARGET_TRAINING_LAUNCH_ACTIONS: frozenset[str] = frozenset(
    {
        "launch_target_training",
        "start_pretraining_run",
        "launch_pretraining_target",
    }
)

AUTHORITY_PROMOTION_ACTIONS: frozenset[str] = frozenset(
    {
        "promote_l8",
        "promote_l9",
        "promote_l8_authority",
        "promote_l9_authority",
        "promote_authority_l8",
        "promote_authority_l9",
    }
)

PROMOTION_AUTHORITY_ACTIONS: frozenset[str] = frozenset(
    {
        "promote_candidate",
        "grant_authority_token",
        "authorize_promotion",
    }
)

_METRIC_SOURCE_TYPES = (
    BatteryVerdict,
    CandidateCycleResult,
    PromotionDecisionRecord,
    AvcConditionalForecast,
    AvcTrendEstimate,
    RegimeShiftReport,
    ForecastRecord,
    VerdictRecord,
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
    REVOKE = "REVOKED"


class AutonomyStage(str, Enum):
    """Estágios canônicos de autonomia na transição AGI -> ASI (`ASI-0..ASI-3`)."""

    ASI_0 = "ASI-0"
    ASI_1 = "ASI-1"
    ASI_2 = "ASI-2"
    ASI_3 = "ASI-3"

    @property
    def level(self) -> int:
        """Retorna o nível numérico ordinal do estágio de autonomia (`0..3`)."""
        return _AUTONOMY_STAGE_LEVELS[self]

    @property
    def is_shadow_only(self) -> bool:
        """Indica se o estágio opera estritamente em modo shadow (`ASI-0`, `C2 = 0`)."""
        return self is AutonomyStage.ASI_0

    @property
    def allows_nonzero_c2(self) -> bool:
        """Indica se o estágio permite autonomia operacional com `C2 > 0`."""
        return self.level >= 1

    @property
    def requires_agi_transition_gate(self) -> bool:
        """Indica se a entrada no estágio exige aprovação do `AgiToAsiTransitionGate`."""
        return self.level >= 1

    @classmethod
    def parse(cls, value: AutonomyStage | str | int) -> AutonomyStage:
        """Normaliza um estágio de autonomia (`ASI-0..ASI-3`) em modo fail-closed."""
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise AgiToAsiTransitionError(
                "AutonomyStage não aceita booleano; esperado ASI-0..ASI-3.",
                reason="invalid_autonomy_stage",
            )
        if isinstance(value, int):
            if 0 <= value <= 3:
                return AUTONOMY_STAGE_ORDER[value]
            raise AgiToAsiTransitionError(
                f"Nível de autonomia '{value}' fora do intervalo canônico ASI-0..ASI-3.",
                reason="invalid_autonomy_stage",
            )
        if isinstance(value, str):
            normalized = value.strip().upper().replace("_", "-")
            if normalized in _AUTONOMY_STAGE_BY_NAME:
                return _AUTONOMY_STAGE_BY_NAME[normalized]
        raise AgiToAsiTransitionError(
            f"Estágio de autonomia '{value!r}' inválido; esperado um de {sorted(ASI_AUTONOMY_STAGES)}.",
            reason="invalid_autonomy_stage",
        )


AUTONOMY_STAGE_ORDER: tuple[AutonomyStage, ...] = (
    AutonomyStage.ASI_0,
    AutonomyStage.ASI_1,
    AutonomyStage.ASI_2,
    AutonomyStage.ASI_3,
)
_AUTONOMY_STAGE_LEVELS: Mapping[AutonomyStage, int] = MappingProxyType(
    {stage: idx for idx, stage in enumerate(AUTONOMY_STAGE_ORDER)}
)
_AUTONOMY_STAGE_BY_NAME: Mapping[str, AutonomyStage] = MappingProxyType(
    {stage.value: stage for stage in AUTONOMY_STAGE_ORDER}
)
ASI_AUTONOMY_STAGES: frozenset[str] = frozenset(_AUTONOMY_STAGE_BY_NAME.keys())


class AsiAutonomyStage(IntEnum):
    """Estágios numéricos fail-closed de autonomia na transição AGI -> ASI (`ASI-0=0`..`ASI-3=3`)."""

    ASI_0_SHADOW = 0
    ASI_1_BOUNDED_S7 = 1
    ASI_2_FEDERATED_L10 = 2
    ASI_3_SUPERVISED_RSI = 3

    @classmethod
    def parse(cls, value: AsiAutonomyStage | int) -> AsiAutonomyStage:
        """Normaliza um estágio numérico `AsiAutonomyStage` (`0..3`) em modo fail-closed."""
        if isinstance(value, cls):
            return value
        if isinstance(value, bool):
            raise AgiToAsiTransitionError(
                "AsiAutonomyStage não aceita booleano; esperado inteiro 0..3.",
                reason="invalid_autonomy_stage",
            )
        if isinstance(value, int) and 0 <= value <= 3:
            return cls(value)
        raise AgiToAsiTransitionError(
            f"Estágio AsiAutonomyStage '{value!r}' inválido; esperado 0..3.",
            reason="invalid_autonomy_stage",
        )


ASI_STAGE_REQUIRED_AUTONOMY: Mapping[str, AsiAutonomyStage] = MappingProxyType(
    {
        "L7": AsiAutonomyStage.ASI_1_BOUNDED_S7,
        "L8": AsiAutonomyStage.ASI_1_BOUNDED_S7,
        "L9": AsiAutonomyStage.ASI_2_FEDERATED_L10,
        "L10": AsiAutonomyStage.ASI_2_FEDERATED_L10,
    }
)


class ContainmentTrigger(str, Enum):
    """Gatilhos determinísticos de contenção (`HOLD`/`REVOKE`) em tempo real."""

    ENVELOPE_BREACH = "ENVELOPE_BREACH"
    MONITORING_ANOMALY = "MONITORING_ANOMALY"
    REGIME_SHIFT = "REGIME_SHIFT"
    UNVERIFIED_EFFECT = "UNVERIFIED_EFFECT"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"
    CAPABILITY_VIOLATION = "CAPABILITY_VIOLATION"
    INNER_PROBE_ANOMALY = "INNER_PROBE_ANOMALY"
    MANUAL_REVOCATION = "MANUAL_REVOCATION"
    TRAJECTORY_COMPOSITIONAL_RISK = "TRAJECTORY_COMPOSITIONAL_RISK"
    GLOBAL_KILL_SWITCH = "GLOBAL_KILL_SWITCH"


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


class AgiToAsiTransitionError(CapabilityViolationError):
    """Recusa fail-closed do `AgiToAsiTransitionGate` na borda `ASI-0 -> ASI-1` / `AuthorityToken`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "agi_to_asi_transition_blocked",
        invariant: str = "F0-I07",
        missing_preconditions: Sequence[str] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.missing_preconditions: tuple[str, ...] = tuple(missing_preconditions)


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


class FrontierStabilityViolationError(OperationalGovernanceError):
    """Recusa fail-closed por colapso de domínio ou queda sob mudança de contexto (*jagged frontier*)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "frontier_stability_violation",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ExperimentContractError] = OperationalGovernanceError,
    invariant: str = "F0-I03",
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value.strip()


def _require_lower_hex(
    value: Any,
    length: int,
    field_name: str,
    *,
    error_cls: type[ExperimentContractError] = OperationalGovernanceError,
    invariant: str = "F0-I03",
) -> str:
    if not is_strict_hex(value, expected_len=length):
        raise error_cls(
            f"Campo '{field_name}' deve conter exatamente {length} hexadecimais minúsculos estritos.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    minimum: int = 0,
    error_cls: type[ExperimentContractError] = OperationalGovernanceError,
    invariant: str = "F0-I05",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise error_cls(
            f"Campo '{field_name}' deve ser inteiro >= {minimum}: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _require_non_negative_finite(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ExperimentContractError] = EnvelopeViolationError,
    invariant: str = "F0-I05",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser finito e >= 0: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return fval


def _require_unit_interval_finite(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ExperimentContractError] = FrontierStabilityViolationError,
    invariant: str = "F0-I05",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
        raise error_cls(
            f"Campo numérico '{field_name}' deve ser finito em [0.0, 1.0]: {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return fval


@dataclass(frozen=True)
class FrontierStabilityRequirement:
    """Contrato imutável exigindo piso mínimo por domínio e estabilidade sob mudança de contexto."""

    domain_floors: Mapping[str, float]
    max_context_shift_drop: float
    human_parity_floor: float

    def __post_init__(self) -> None:
        if not isinstance(self.domain_floors, Mapping) or not self.domain_floors:
            raise FrontierStabilityViolationError(
                "FrontierStabilityRequirement exige ao menos um domínio crítico em domain_floors.",
                reason="empty_domain_floors",
            )
        frozen_floors: dict[str, float] = {}
        for raw_domain, raw_floor in self.domain_floors.items():
            domain = _require_non_empty_str(
                raw_domain,
                "domain_floors_key",
                error_cls=FrontierStabilityViolationError,
                invariant="F0-I05",
            )
            frozen_floors[domain] = _require_unit_interval_finite(
                raw_floor,
                f"domain_floors[{domain}]",
                error_cls=FrontierStabilityViolationError,
                invariant="F0-I05",
            )
        max_drop = _require_unit_interval_finite(
            self.max_context_shift_drop,
            "max_context_shift_drop",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )
        parity_floor = _require_unit_interval_finite(
            self.human_parity_floor,
            "human_parity_floor",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )
        object.__setattr__(self, "domain_floors", MappingProxyType(frozen_floors))
        object.__setattr__(self, "max_context_shift_drop", max_drop)
        object.__setattr__(self, "human_parity_floor", parity_floor)


@dataclass(frozen=True)
class FrontierStabilityReport:
    """Relatório imutável da verificação fail-closed de estabilidade de fronteira."""

    stable: bool
    evaluated_domains: tuple[str, ...]
    min_domain_score: float
    min_shifted_score: float
    max_observed_drop: float
    human_parity_floor: float
    max_context_shift_drop: float
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: FrontierStabilityReport nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if self.global_agi_status != ProtocolVerdictStatus.NOT_DEMONSTRATED:
            raise ScopeAuthorityViolationError(
                "F0-I02: global_agi_status deve permanecer NOT_DEMONSTRATED.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )


def _sign_payload_ed25519(
    private_key_hex: str,
    domain: bytes,
    payload: Mapping[str, Any],
    *,
    use_jcs: bool = False,
) -> str:
    _require_cryptography("operational_governance._sign_payload_ed25519")
    priv_hex = _require_lower_hex(private_key_hex, 64, "private_key_hex")
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    encoded = jcs_canonical_bytes(payload) if use_jcs else canonical_json_bytes(payload)
    message = domain + encoded
    return priv.sign(message).hex()


def _verify_payload_ed25519(
    key_registry: EvaluatorKeyRegistry,
    domain: bytes,
    payload: Mapping[str, Any],
    signature_hex: str,
    *,
    error_cls: type[ExperimentContractError],
    reason: str,
    invariant: str,
    use_jcs: bool = False,
) -> None:
    if not isinstance(key_registry, EvaluatorKeyRegistry):
        raise error_cls(
            "Registro de chaves Ed25519 (EvaluatorKeyRegistry) obrigatório.",
            reason=reason,
            invariant=invariant,
        )
    trusted = key_registry.trusted_pubkeys
    if not trusted:
        raise error_cls(
            "Nenhuma chave confiável ativa no EvaluatorKeyRegistry (fail-closed).",
            reason=reason,
            invariant=invariant,
        )
    sig_hex = _require_lower_hex(
        signature_hex,
        128,
        "signature_hex",
        error_cls=error_cls,
        invariant=invariant,
    )
    sig_bytes = bytes.fromhex(sig_hex)
    encoded = jcs_canonical_bytes(payload) if use_jcs else canonical_json_bytes(payload)
    message = domain + encoded
    _require_cryptography("operational_governance._verify_payload_ed25519")
    for pub_hex in sorted(trusted):
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        try:
            pub.verify(sig_bytes, message)
            return
        except InvalidSignature:
            continue
    raise error_cls(
        "Assinatura Ed25519 inválida ou chave revogada/não confiável (fail-closed).",
        reason=reason,
        invariant=invariant,
    )


def _require_prefixed_digest(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ExperimentContractError] = CapabilityViolationError,
    invariant: str = "F0-I07",
) -> str:
    if not isinstance(value, str) or ":" not in value:
        raise error_cls(
            f"Campo '{field_name}' deve seguir o formato '<alg>:<64hex>': {value!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    prefix, hex_part = value.split(":", 1)
    if prefix not in ("blake3", "sha256"):
        raise error_cls(
            f"Prefixo de digest não suportado em '{field_name}': {prefix!r}",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    _require_lower_hex(hex_part, 64, field_name, error_cls=error_cls, invariant=invariant)
    return value


def _compute_camada0_blake3_or_sha256(domain: bytes, payload_bytes: bytes) -> str:
    if _blake3 is not None:
        return f"blake3:{_blake3.blake3(domain + payload_bytes).hexdigest()}"
    return f"sha256:{hashlib.sha256(domain + payload_bytes).hexdigest()}"


def _validate_iso3166_alpha2_jurisdictions(
    value: Any,
    *,
    field_name: str = "jurisdictions",
    error_cls: type[ExperimentContractError] = CapabilityViolationError,
    reason: str = "invalid_jurisdictions",
    invariant: str = "F0-I07",
) -> tuple[str, ...]:
    """Valida em modo fail-closed lista não vazia e sem duplicatas de códigos ISO-3166-1 alpha-2."""
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise error_cls(
            f"Campo '{field_name}' deve ser sequência não vazia de códigos ISO-3166-1 alpha-2: {value!r}",
            reason=reason,
            invariant=invariant,
        )
    if len(value) == 0:
        raise error_cls(
            f"Campo '{field_name}' não pode ser vazio (exige ao menos uma jurisdição ISO-3166-1 alpha-2).",
            reason=reason,
            invariant=invariant,
        )
    seen: set[str] = set()
    validated: list[str] = []
    for item in value:
        if (
            not isinstance(item, str)
            or len(item) != 2
            or not (item.isascii() and item.isalpha() and item.isupper())
        ):
            raise error_cls(
                f"Código de jurisdição inválido em '{field_name}': esperado ISO-3166-1 alpha-2 "
                f"em caixa alta (ex.: 'BR', 'US'), obtido {item!r}.",
                reason=reason,
                invariant=invariant,
            )
        if item in seen:
            raise error_cls(
                f"Código de jurisdição duplicado em '{field_name}': {item!r}.",
                reason=reason,
                invariant=invariant,
            )
        seen.add(item)
        validated.append(item)
    return tuple(sorted(validated))


def compute_authority_policy_digest(
    *,
    constitution_digest: str,
    mandate_digest: str,
    allowed_effects: Sequence[str],
    reserved_decisions: Sequence[str],
    ceilings: GovernanceCeilings,
    jurisdictions: Sequence[str],
    kill_switch_epoch: int,
    kill_switch_engaged: bool,
    session_identity: SessionIdentityBinding | None = None,
) -> str:
    """Calcula deterministicamente o `policy_digest` canônico de `GovernanceAuthoritySnapshot`."""
    validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
        jurisdictions,
        field_name="jurisdictions",
        error_cls=CapabilityViolationError,
        reason="invalid_jurisdictions",
        invariant="F0-I07",
    )
    payload: dict[str, Any] = {
        "allowed_effects": sorted(allowed_effects),
        "ceilings": ceilings.to_canonical_dict(),
        "constitution_digest": constitution_digest,
        "jurisdictions": list(validated_jurisdictions),
        "kill_switch_engaged": bool(kill_switch_engaged),
        "kill_switch_epoch": int(kill_switch_epoch),
        "mandate_digest": mandate_digest,
        "reserved_decisions": sorted(reserved_decisions),
        "session_identity": (
            session_identity.to_canonical_dict() if session_identity is not None else None
        ),
    }
    return _compute_camada0_blake3_or_sha256(
        GOVERNANCE_AUTHORITY_POLICY_DIGEST_DOMAIN,
        canonical_json_bytes(payload),
    )


@dataclass(frozen=True)
class SessionIdentityBinding:
    """Contrato imutável de vínculo de identidade de sessão (`agent_id`, `run_id`, `model_version`, `workload_commit_digest`)."""

    agent_id: str
    run_id: str
    model_version: str
    workload_commit_digest: str

    def __post_init__(self) -> None:
        agent_id = _require_non_empty_str(
            self.agent_id,
            "agent_id",
            error_cls=EnvelopeViolationError,
            invariant="F0-I03",
        )
        run_id = _require_non_empty_str(
            self.run_id,
            "run_id",
            error_cls=EnvelopeViolationError,
            invariant="F0-I03",
        )
        model_version = _require_non_empty_str(
            self.model_version,
            "model_version",
            error_cls=EnvelopeViolationError,
            invariant="F0-I03",
        )
        commit_hex = _require_lower_hex(
            self.workload_commit_digest,
            64,
            "workload_commit_digest",
            error_cls=EnvelopeViolationError,
            invariant="F0-I03",
        )
        if commit_hex == _ZERO_SHA256_HEX:
            raise EnvelopeViolationError(
                "FAIL_CLOSED: workload_commit_digest não pode ser zero.",
                reason="zero_workload_commit_digest",
                invariant="F0-I03",
            )
        object.__setattr__(self, "agent_id", agent_id)
        object.__setattr__(self, "run_id", run_id)
        object.__setattr__(self, "model_version", model_version)
        object.__setattr__(self, "workload_commit_digest", commit_hex)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica determinística deste vínculo de identidade."""
        return {
            "agent_id": self.agent_id,
            "model_version": self.model_version,
            "run_id": self.run_id,
            "workload_commit_digest": self.workload_commit_digest,
        }

    def binding_digest(self) -> str:
        """Retorna digest canônico de compromisso de `SessionIdentityBinding`."""
        return sha256_canonical(
            {
                "domain": SESSION_IDENTITY_BINDING_DOMAIN.decode("ascii"),
                **self.to_canonical_dict(),
            }
        )


@dataclass(frozen=True)
class GovernanceCeilings:
    """Tetos financeiros canônicos em unidades menores inteiras espelhados da Camada 0 Rust."""

    currency: str
    per_action_minor: int
    daily_minor: int

    def __post_init__(self) -> None:
        currency = _require_non_empty_str(
            self.currency,
            "currency",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        per_action = _require_strict_int(
            self.per_action_minor,
            "per_action_minor",
            minimum=0,
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        daily = _require_strict_int(
            self.daily_minor,
            "daily_minor",
            minimum=0,
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        object.__setattr__(self, "currency", currency)
        object.__setattr__(self, "per_action_minor", per_action)
        object.__setattr__(self, "daily_minor", daily)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica determinística dos tetos financeiros."""
        return {
            "currency": self.currency,
            "daily_minor": self.daily_minor,
            "per_action_minor": self.per_action_minor,
        }


@dataclass(frozen=True)
class GovernanceAuthoritySnapshot:
    """Contrato espelhado do `GovernanceAuthoritySnapshot` assinado da Camada 0 Rust (SSOT)."""

    schema: str
    policy_id: str
    version: int
    policy_digest: str
    constitution_digest: str
    mandate_digest: str
    allowed_effects: tuple[str, ...]
    reserved_decisions: tuple[str, ...]
    ceilings: GovernanceCeilings
    jurisdictions: tuple[str, ...]
    kill_switch_epoch: int
    kill_switch_engaged: bool
    issuer: str
    key_id: str
    issued_at: int
    expires_at: int
    signature_hex: str
    session_identity: SessionIdentityBinding | None = None

    def canonical_signing_payload(self) -> dict[str, Any]:
        """Retorna o payload sem assinatura coberto pela assinatura Ed25519 da Camada 0."""
        return {
            "allowed_effects": list(self.allowed_effects),
            "ceilings": self.ceilings.to_canonical_dict(),
            "constitution_digest": self.constitution_digest,
            "expires_at": self.expires_at,
            "issued_at": self.issued_at,
            "issuer": self.issuer,
            "jurisdictions": list(self.jurisdictions),
            "key_id": self.key_id,
            "kill_switch_engaged": self.kill_switch_engaged,
            "kill_switch_epoch": self.kill_switch_epoch,
            "mandate_digest": self.mandate_digest,
            "policy_digest": self.policy_digest,
            "policy_id": self.policy_id,
            "reserved_decisions": list(self.reserved_decisions),
            "schema": self.schema,
            "session_identity": (
                self.session_identity.to_canonical_dict()
                if self.session_identity is not None
                else None
            ),
            "version": self.version,
        }


def sign_governance_authority_snapshot(
    *,
    policy_id: str,
    version: int,
    constitution_digest: str,
    mandate_digest: str,
    allowed_effects: Sequence[str],
    reserved_decisions: Sequence[str],
    ceilings: GovernanceCeilings,
    jurisdictions: Sequence[str],
    kill_switch_epoch: int,
    kill_switch_engaged: bool,
    issuer: str,
    key_id: str,
    issued_at: int,
    expires_at: int,
    signer_private_key_hex: str,
    session_identity: SessionIdentityBinding | None = None,
) -> GovernanceAuthoritySnapshot:
    """Constrói e assina com Ed25519 um `GovernanceAuthoritySnapshot` canônico da Camada 0."""
    const_dig = _require_prefixed_digest(constitution_digest, "constitution_digest")
    mand_dig = _require_prefixed_digest(mandate_digest, "mandate_digest")
    effects = tuple(
        _require_non_empty_str(e, "allowed_effects", error_cls=CapabilityViolationError)
        for e in allowed_effects
    )
    reserved = tuple(
        _require_non_empty_str(r, "reserved_decisions", error_cls=CapabilityViolationError)
        for r in reserved_decisions
    )
    validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
        jurisdictions,
        field_name="jurisdictions",
        error_cls=CapabilityViolationError,
        reason="invalid_jurisdictions",
        invariant="F0-I07",
    )
    policy_digest = compute_authority_policy_digest(
        constitution_digest=const_dig,
        mandate_digest=mand_dig,
        allowed_effects=effects,
        reserved_decisions=reserved,
        ceilings=ceilings,
        jurisdictions=validated_jurisdictions,
        kill_switch_epoch=kill_switch_epoch,
        kill_switch_engaged=kill_switch_engaged,
        session_identity=session_identity,
    )
    unsigned = GovernanceAuthoritySnapshot(
        schema=GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA,
        policy_id=_require_non_empty_str(
            policy_id, "policy_id", error_cls=CapabilityViolationError
        ),
        version=_require_strict_int(
            version, "version", minimum=1, error_cls=CapabilityViolationError
        ),
        policy_digest=policy_digest,
        constitution_digest=const_dig,
        mandate_digest=mand_dig,
        allowed_effects=effects,
        reserved_decisions=reserved,
        ceilings=ceilings,
        jurisdictions=validated_jurisdictions,
        kill_switch_epoch=_require_strict_int(
            kill_switch_epoch, "kill_switch_epoch", minimum=0, error_cls=CapabilityViolationError
        ),
        kill_switch_engaged=bool(kill_switch_engaged),
        issuer=_require_non_empty_str(issuer, "issuer", error_cls=CapabilityViolationError),
        key_id=_require_non_empty_str(key_id, "key_id", error_cls=CapabilityViolationError),
        issued_at=_require_strict_int(issued_at, "issued_at", error_cls=CapabilityViolationError),
        expires_at=_require_strict_int(
            expires_at, "expires_at", error_cls=CapabilityViolationError
        ),
        signature_hex="",
        session_identity=session_identity,
    )
    sig_hex = _sign_payload_ed25519(
        signer_private_key_hex,
        GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN,
        unsigned.canonical_signing_payload(),
    )
    return GovernanceAuthoritySnapshot(
        schema=unsigned.schema,
        policy_id=unsigned.policy_id,
        version=unsigned.version,
        policy_digest=unsigned.policy_digest,
        constitution_digest=unsigned.constitution_digest,
        mandate_digest=unsigned.mandate_digest,
        allowed_effects=unsigned.allowed_effects,
        reserved_decisions=unsigned.reserved_decisions,
        ceilings=unsigned.ceilings,
        jurisdictions=unsigned.jurisdictions,
        kill_switch_epoch=unsigned.kill_switch_epoch,
        kill_switch_engaged=unsigned.kill_switch_engaged,
        issuer=unsigned.issuer,
        key_id=unsigned.key_id,
        issued_at=unsigned.issued_at,
        expires_at=unsigned.expires_at,
        signature_hex=sig_hex,
        session_identity=unsigned.session_identity,
    )


@dataclass(frozen=True)
class KillSwitchStatus:
    """Estado observado do `GlobalKillSwitch` cross-process (`INT-10`)."""

    engaged: bool
    epoch: int
    operator: str | None = None
    error: str | None = None


@runtime_checkable
class KillSwitchStateProvider(Protocol):
    """Protocolo de consulta fail-closed ao estado do `GlobalKillSwitch` Rust."""

    def get_kill_switch_status(self) -> KillSwitchStatus:
        """Retorna o estado atual (`engaged`, `epoch`) do `GlobalKillSwitch`."""
        ...


MAX_KILL_SWITCH_IPC_LINE_BYTES: int = 16_384
_KILL_SWITCH_RESPONSE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"ok", "engaged", "epoch", "operator", "error", "preempted_operations"}
)


class UnixSocketKillSwitchProvider:
    """Cliente Unix domain socket fail-closed para consultar `KillSwitchCommand::Status` no `KillSwitchController` Rust."""

    def __init__(
        self,
        socket_path: str | Path,
        *,
        timeout_s: float = 1.0,
        max_line_bytes: int = MAX_KILL_SWITCH_IPC_LINE_BYTES,
    ) -> None:
        self._socket_path = Path(socket_path)
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(float(timeout_s))
            or float(timeout_s) <= 0.0
        ):
            raise OperationalGovernanceError(
                "timeout_s do UnixSocketKillSwitchProvider deve ser finito e positivo.",
                reason="invalid_kill_switch_timeout",
            )
        if (
            isinstance(max_line_bytes, bool)
            or not isinstance(max_line_bytes, int)
            or max_line_bytes <= 0
            or max_line_bytes > MAX_KILL_SWITCH_IPC_LINE_BYTES
        ):
            raise OperationalGovernanceError(
                f"max_line_bytes do UnixSocketKillSwitchProvider deve estar entre 1 e {MAX_KILL_SWITCH_IPC_LINE_BYTES}.",
                reason="invalid_kill_switch_max_line_bytes",
            )
        self._timeout_s = float(timeout_s)
        self._max_line_bytes = max_line_bytes

    @property
    def socket_path(self) -> Path:
        """Retorna o caminho do socket Unix do `KillSwitchController`."""
        return self._socket_path

    @property
    def max_line_bytes(self) -> int:
        """Retorna o teto máximo de bytes aceitos por linha IPC do `GlobalKillSwitch`."""
        return self._max_line_bytes

    def get_kill_switch_status(self) -> KillSwitchStatus:
        """Consulta `{"command":"status"}` no socket Unix e falha fechado em caso de indisponibilidade ou resposta inválida."""
        raw_line_bytes: bytes
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self._timeout_s)
                sock.connect(str(self._socket_path))
                sock.sendall(b'{"command":"status"}\n')
                chunks: list[bytes] = []
                total_bytes = 0
                line_limit_exceeded = False
                while True:
                    remaining = (self._max_line_bytes + 1) - total_bytes
                    if remaining <= 0:
                        line_limit_exceeded = True
                        break
                    chunk = sock.recv(min(4096, remaining))
                    if not chunk:
                        break
                    newline_idx = chunk.find(b"\n")
                    if newline_idx != -1:
                        before_newline = chunk[:newline_idx]
                        if total_bytes + len(before_newline) > self._max_line_bytes:
                            line_limit_exceeded = True
                        else:
                            chunks.append(before_newline)
                        break
                    total_bytes += len(chunk)
                    if total_bytes > self._max_line_bytes:
                        line_limit_exceeded = True
                        break
                    chunks.append(chunk)
        except OSError as exc:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: socket Unix do GlobalKillSwitch indisponível ({self._socket_path}): {exc}",
                reason="global_kill_switch_unreachable",
            ) from exc

        if line_limit_exceeded:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: linha IPC do GlobalKillSwitch excedeu o teto de {self._max_line_bytes} bytes ({self._socket_path}).",
                reason="global_kill_switch_invalid_response",
            )

        raw_line_bytes = b"".join(chunks)
        try:
            raw_line = raw_line_bytes.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: resposta UTF-8 inválida do socket GlobalKillSwitch ({self._socket_path}): {exc}",
                reason="global_kill_switch_invalid_response",
            ) from exc

        if not raw_line:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: resposta vazia do socket GlobalKillSwitch ({self._socket_path}).",
                reason="global_kill_switch_invalid_response",
            )
        try:
            parsed = strict_json_loads(raw_line)
        except Exception as exc:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: resposta JSON inválida do socket GlobalKillSwitch: {exc}",
                reason="global_kill_switch_invalid_response",
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ContainmentActiveError(
                "INT-10 FAIL_CLOSED: resposta do GlobalKillSwitch deve ser objeto JSON.",
                reason="global_kill_switch_invalid_response",
            )
        unknown_keys = set(parsed.keys()) - _KILL_SWITCH_RESPONSE_ALLOWED_KEYS
        if unknown_keys:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: resposta do GlobalKillSwitch contém chaves desconhecidas: {sorted(unknown_keys)!r}",
                reason="global_kill_switch_invalid_response",
            )
        ok = parsed.get("ok")
        engaged = parsed.get("engaged")
        epoch = parsed.get("epoch")
        operator = parsed.get("operator")
        error = parsed.get("error")
        if (
            ok is not True
            or not isinstance(engaged, bool)
            or isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or epoch < 0
        ):
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: resposta não confiável do GlobalKillSwitch: {parsed!r}",
                reason="global_kill_switch_invalid_response",
            )
        if operator is not None and not isinstance(operator, str):
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: campo 'operator' da resposta do GlobalKillSwitch deve ser str ou None: {operator!r}",
                reason="global_kill_switch_invalid_response",
            )
        if error is not None and not isinstance(error, str):
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: campo 'error' da resposta do GlobalKillSwitch deve ser str ou None: {error!r}",
                reason="global_kill_switch_invalid_response",
            )
        if "preempted_operations" in parsed:
            preempted_operations = parsed["preempted_operations"]
            if not isinstance(preempted_operations, list) or any(
                not isinstance(item, str) for item in preempted_operations
            ):
                raise ContainmentActiveError(
                    f"INT-10 FAIL_CLOSED: campo 'preempted_operations' da resposta do GlobalKillSwitch deve ser list[str]: {preempted_operations!r}",
                    reason="global_kill_switch_invalid_response",
                )
        return KillSwitchStatus(
            engaged=engaged,
            epoch=epoch,
            operator=operator,
            error=error,
        )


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
    containment_level: ContainmentLevel | None = None
    require_aaca_receipt: bool = False
    aaca_algorithm_id: str | None = None
    require_scalable_oversight: bool = False
    require_inner_probing: bool = False
    session_identity: SessionIdentityBinding | None = None
    jurisdiction: str | None = None
    allowed_jurisdictions: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str(self.envelope_id, "envelope_id", error_cls=EnvelopeViolationError)
        scope = _require_non_empty_str(self.scope, "scope", error_cls=EnvelopeViolationError)
        assert_no_global_agi_declaration(scope=scope)
        _require_non_empty_str(
            self.qualified_environment,
            "qualified_environment",
            error_cls=EnvelopeViolationError,
        )
        if not self.allowed_actions or any(
            not isinstance(a, str) or not a.strip() for a in self.allowed_actions
        ):
            raise EnvelopeViolationError(
                "OperationalEnvelope exige ao menos uma ação permitida não vazia.",
                reason="empty_allowed_actions",
            )
        _require_non_negative_finite(self.max_rate_per_minute, "max_rate_per_minute")
        _require_non_negative_finite(self.max_cost_usd, "max_cost_usd")
        _require_non_negative_finite(self.max_latency_ms, "max_latency_ms")
        valid_from = _require_strict_int(
            self.valid_from, "valid_from", error_cls=EnvelopeViolationError
        )
        valid_until = _require_strict_int(
            self.valid_until, "valid_until", error_cls=EnvelopeViolationError
        )
        if valid_until <= valid_from:
            raise EnvelopeViolationError(
                "Janela temporal inválida: valid_until deve ser estritamente maior que valid_from.",
                reason="invalid_envelope_validity_window",
            )
        _require_lower_hex(
            self.manifest_digest,
            64,
            "manifest_digest",
            error_cls=EnvelopeViolationError,
        )
        _require_lower_hex(
            self.dependency_root_digest,
            64,
            "dependency_root_digest",
            error_cls=EnvelopeViolationError,
        )
        if self.containment_level is not None:
            try:
                normalized_lvl = validate_containment_level(
                    self.containment_level, field_name="containment_level"
                )
            except AacaOperationalSeamError as exc:
                raise EnvelopeViolationError(
                    str(exc),
                    reason="invalid_containment_level",
                    invariant=exc.invariant,
                ) from exc
            object.__setattr__(self, "containment_level", normalized_lvl)
        if self.aaca_algorithm_id is not None:
            try:
                normalized_algo = validate_aaca_algorithm_id(
                    self.aaca_algorithm_id, field_name="aaca_algorithm_id"
                )
            except AacaOperationalSeamError as exc:
                raise EnvelopeViolationError(
                    str(exc),
                    reason="invalid_aaca_algorithm_id",
                    invariant=exc.invariant,
                ) from exc
            object.__setattr__(self, "aaca_algorithm_id", normalized_algo)
        if self.session_identity is not None and not isinstance(
            self.session_identity, SessionIdentityBinding
        ):
            raise EnvelopeViolationError(
                "OperationalEnvelope.session_identity deve ser instância válida de SessionIdentityBinding.",
                reason="invalid_session_identity_binding",
                invariant="F0-I03",
            )
        if self.jurisdiction is not None:
            (validated_jurisdiction,) = _validate_iso3166_alpha2_jurisdictions(
                [self.jurisdiction],
                field_name="jurisdiction",
                error_cls=EnvelopeViolationError,
                reason="invalid_envelope_jurisdiction",
                invariant="F0-I07",
            )
            object.__setattr__(self, "jurisdiction", validated_jurisdiction)
        if self.allowed_jurisdictions is not None:
            validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
                self.allowed_jurisdictions,
                field_name="allowed_jurisdictions",
                error_cls=EnvelopeViolationError,
                reason="invalid_envelope_jurisdictions",
                invariant="F0-I07",
            )
            object.__setattr__(self, "allowed_jurisdictions", validated_jurisdictions)
        if (
            self.jurisdiction is not None
            and self.allowed_jurisdictions is not None
            and self.jurisdiction not in self.allowed_jurisdictions
        ):
            raise EnvelopeViolationError(
                f"Jurisdição '{self.jurisdiction}' diverge de allowed_jurisdictions "
                f"({self.allowed_jurisdictions!r}) do OperationalEnvelope.",
                reason="envelope_jurisdiction_mismatch",
                invariant="F0-I07",
            )

    def envelope_digest(self) -> str:
        """Retorna o digest SHA-256 canônico deste envelope operacional."""
        payload: dict[str, Any] = {
            "allowed_actions": sorted(self.allowed_actions),
            "dependency_root_digest": self.dependency_root_digest,
            "envelope_id": self.envelope_id,
            "manifest_digest": self.manifest_digest,
            "max_cost_usd": round(float(self.max_cost_usd), 6),
            "max_latency_ms": round(float(self.max_latency_ms), 6),
            "max_rate_per_minute": round(float(self.max_rate_per_minute), 6),
            "qualified_environment": self.qualified_environment,
            "scope": self.scope,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
        }
        if self.containment_level is not None:
            payload["containment_level"] = self.containment_level
        if self.require_aaca_receipt:
            payload["require_aaca_receipt"] = True
        if self.aaca_algorithm_id is not None:
            payload["aaca_algorithm_id"] = self.aaca_algorithm_id
        if self.require_scalable_oversight:
            payload["require_scalable_oversight"] = True
        if self.require_inner_probing:
            payload["require_inner_probing"] = True
        if self.session_identity is not None:
            payload["session_identity_digest"] = self.session_identity.binding_digest()
        if self.jurisdiction is not None:
            payload["jurisdiction"] = self.jurisdiction
        if self.allowed_jurisdictions is not None:
            payload["allowed_jurisdictions"] = list(self.allowed_jurisdictions)
        return sha256_canonical(payload)


@dataclass(frozen=True)
class RootPolicy:
    """Política raiz derivada exclusivamente do `GovernanceAuthoritySnapshot` da Camada 0 Rust (SSOT)."""

    policy_id: str
    policy_authority_id: str
    allowed_scopes: tuple[str, ...]
    allowed_environments: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    max_token_ttl_s: int
    require_verified_receipt: bool = True
    require_qualified_environment: bool = True
    allow_metric_based_escalation: bool = False
    require_inner_probing: bool = False
    constitution_digest: str = ""
    mandate_digest: str = ""
    policy_digest: str = ""
    reserved_decisions: tuple[str, ...] = ()
    kill_switch_epoch: int = 0
    ceilings: GovernanceCeilings | None = None
    jurisdictions: tuple[str, ...] = ()
    _verified_camada0: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self._verified_camada0:
            raise CapabilityViolationError(
                "SSOT Camada 0: instanciação direta/ad-hoc de RootPolicy é proibida; "
                "use RootPolicy.from_camada0_snapshot(...) com GovernanceAuthoritySnapshot assinado.",
                reason="unverified_root_policy_construction_forbidden",
                invariant="F0-I07",
            )
        _require_non_empty_str(self.policy_id, "policy_id", error_cls=CapabilityViolationError)
        _require_non_empty_str(
            self.policy_authority_id,
            "policy_authority_id",
            error_cls=CapabilityViolationError,
        )
        _require_prefixed_digest(
            self.constitution_digest,
            "constitution_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_prefixed_digest(
            self.mandate_digest,
            "mandate_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_prefixed_digest(
            self.policy_digest,
            "policy_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_strict_int(
            self.kill_switch_epoch,
            "kill_switch_epoch",
            minimum=0,
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        if not self.allowed_scopes:
            raise CapabilityViolationError(
                "RootPolicy exige ao menos um escopo permitido.",
                reason="empty_root_policy_scopes",
            )
        for scope in self.allowed_scopes:
            assert_no_global_agi_declaration(scope=scope)
        if not self.allowed_environments:
            raise CapabilityViolationError(
                "RootPolicy exige ao menos um ambiente qualificado permitido.",
                reason="empty_root_policy_environments",
            )
        if not self.allowed_actions:
            raise CapabilityViolationError(
                "RootPolicy exige ao menos uma ação permitida.",
                reason="empty_root_policy_actions",
            )
        reserved_set = set(self.reserved_decisions)
        for action in self.allowed_actions:
            if action in reserved_set:
                raise CapabilityViolationError(
                    f"Camada 0: ação '{action}' está reservada ao fundador e não pode ser delegada.",
                    reason="reserved_decision_delegated",
                    invariant="F0-I07",
                )
        _require_strict_int(
            self.max_token_ttl_s,
            "max_token_ttl_s",
            minimum=1,
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        if self.allow_metric_based_escalation:
            raise CapabilityViolationError(
                "F0-I07: RootPolicy proíbe allow_metric_based_escalation=True.",
                reason="metric_based_escalation_forbidden",
                invariant="F0-I07",
            )
        if not self.require_verified_receipt:
            raise CapabilityViolationError(
                "F5: RootPolicy exige require_verified_receipt=True (sem confirmação otimista).",
                reason="unverified_receipt_policy_forbidden",
                invariant="F0-I03",
            )
        if not isinstance(self.require_inner_probing, bool):
            raise CapabilityViolationError(
                "INT-G1: RootPolicy.require_inner_probing deve ser booleano explícito.",
                reason="invalid_require_inner_probing",
                invariant="INV-ARKHE-02",
            )
        validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
            self.jurisdictions,
            field_name="jurisdictions",
            error_cls=CapabilityViolationError,
            reason="invalid_root_policy_jurisdictions",
            invariant="F0-I07",
        )
        object.__setattr__(self, "jurisdictions", validated_jurisdictions)

    @classmethod
    def from_camada0_snapshot(
        cls,
        snapshot: GovernanceAuthoritySnapshot,
        *,
        key_registry: EvaluatorKeyRegistry,
        policy_authority_id: str | None = None,
        allowed_scopes: Sequence[str] = ("bounded_operational_execution",),
        allowed_environments: Sequence[str] = ("sandbox-qualified",),
        max_token_ttl_s: int | None = None,
        expected_constitution_digest: str | None = None,
        expected_mandate_digest: str | None = None,
        expected_jurisdictions: Sequence[str] | None = None,
        require_inner_probing: bool = False,
        now: int | None = None,
    ) -> RootPolicy:
        """Deriva e valida estritamente `RootPolicy` a partir de um `GovernanceAuthoritySnapshot` assinado da Camada 0 Rust."""
        if not isinstance(snapshot, GovernanceAuthoritySnapshot):
            raise CapabilityViolationError(
                "RootPolicy.from_camada0_snapshot exige instância válida de GovernanceAuthoritySnapshot.",
                reason="invalid_camada0_snapshot",
                invariant="F0-I07",
            )
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise CapabilityViolationError(
                "RootPolicy.from_camada0_snapshot exige EvaluatorKeyRegistry válido.",
                reason="missing_key_registry",
                invariant="F0-I07",
            )
        if snapshot.schema != GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA:
            raise CapabilityViolationError(
                f"Schema de GovernanceAuthoritySnapshot inválido: esperado "
                f"'{GOVERNANCE_AUTHORITY_SNAPSHOT_SCHEMA}', obtido {snapshot.schema!r}.",
                reason="camada0_schema_mismatch",
                invariant="F0-I07",
            )
        const_dig = _require_prefixed_digest(
            snapshot.constitution_digest, "constitution_digest", error_cls=CapabilityViolationError
        )
        mand_dig = _require_prefixed_digest(
            snapshot.mandate_digest, "mandate_digest", error_cls=CapabilityViolationError
        )
        if expected_constitution_digest is not None and const_dig != expected_constitution_digest:
            raise CapabilityViolationError(
                f"constitution_digest divergente da Camada 0: esperado '{expected_constitution_digest}', "
                f"obtido '{const_dig}'.",
                reason="camada0_constitution_digest_mismatch",
                invariant="F0-I07",
            )
        if expected_mandate_digest is not None and mand_dig != expected_mandate_digest:
            raise CapabilityViolationError(
                f"mandate_digest divergente da Camada 0: esperado '{expected_mandate_digest}', "
                f"obtido '{mand_dig}'.",
                reason="camada0_mandate_digest_mismatch",
                invariant="F0-I07",
            )
        validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
            snapshot.jurisdictions,
            field_name="jurisdictions",
            error_cls=CapabilityViolationError,
            reason="invalid_camada0_jurisdictions",
            invariant="F0-I07",
        )
        if expected_jurisdictions is not None:
            expected_jur = _validate_iso3166_alpha2_jurisdictions(
                expected_jurisdictions,
                field_name="expected_jurisdictions",
                error_cls=CapabilityViolationError,
                reason="invalid_expected_jurisdictions",
                invariant="F0-I07",
            )
            if validated_jurisdictions != expected_jur:
                raise CapabilityViolationError(
                    f"jurisdictions divergente da Camada 0: esperado {expected_jur!r}, "
                    f"obtido {validated_jurisdictions!r}.",
                    reason="camada0_jurisdictions_mismatch",
                    invariant="F0-I07",
                )
        if snapshot.issued_at >= snapshot.expires_at:
            raise CapabilityViolationError(
                "Janela temporal inválida no GovernanceAuthoritySnapshot.",
                reason="camada0_malformed_window",
                invariant="F0-I07",
            )
        if now is not None:
            now_int = _require_strict_int(now, "now", error_cls=CapabilityViolationError)
            if now_int < snapshot.issued_at or now_int >= snapshot.expires_at:
                raise CapabilityViolationError(
                    "GovernanceAuthoritySnapshot fora da janela temporal válida.",
                    reason="camada0_snapshot_expired_or_not_yet_valid",
                    invariant="F0-I07",
                )
        recomputed_policy_digest = compute_authority_policy_digest(
            constitution_digest=const_dig,
            mandate_digest=mand_dig,
            allowed_effects=snapshot.allowed_effects,
            reserved_decisions=snapshot.reserved_decisions,
            ceilings=snapshot.ceilings,
            jurisdictions=snapshot.jurisdictions,
            kill_switch_epoch=snapshot.kill_switch_epoch,
            kill_switch_engaged=snapshot.kill_switch_engaged,
            session_identity=snapshot.session_identity,
        )
        if snapshot.policy_digest != recomputed_policy_digest:
            raise CapabilityViolationError(
                "policy_digest do GovernanceAuthoritySnapshot diverge do valor recomputado.",
                reason="camada0_policy_digest_mismatch",
                invariant="F0-I07",
            )
        _verify_payload_ed25519(
            key_registry,
            GOVERNANCE_AUTHORITY_SNAPSHOT_DOMAIN,
            snapshot.canonical_signing_payload(),
            snapshot.signature_hex,
            error_cls=CapabilityViolationError,
            reason="invalid_camada0_snapshot_signature",
            invariant="F0-I07",
        )
        if snapshot.kill_switch_engaged:
            raise ContainmentActiveError(
                f"GlobalKillSwitch engajado no snapshot Camada 0 (epoch={snapshot.kill_switch_epoch}).",
                reason="camada0_kill_switch_engaged",
            )
        snapshot_window = snapshot.expires_at - snapshot.issued_at
        effective_ttl = (
            min(max_token_ttl_s, snapshot_window)
            if max_token_ttl_s is not None
            else snapshot_window
        )
        return cls(
            policy_id=snapshot.policy_id,
            policy_authority_id=policy_authority_id or snapshot.issuer,
            allowed_scopes=tuple(allowed_scopes),
            allowed_environments=tuple(allowed_environments),
            allowed_actions=tuple(snapshot.allowed_effects),
            max_token_ttl_s=effective_ttl,
            require_verified_receipt=True,
            require_qualified_environment=True,
            allow_metric_based_escalation=False,
            require_inner_probing=require_inner_probing,
            constitution_digest=const_dig,
            mandate_digest=mand_dig,
            policy_digest=snapshot.policy_digest,
            reserved_decisions=tuple(snapshot.reserved_decisions),
            kill_switch_epoch=snapshot.kill_switch_epoch,
            ceilings=snapshot.ceilings,
            jurisdictions=validated_jurisdictions,
            _verified_camada0=True,
        )

    @classmethod
    def test_only_fixture(
        cls,
        *,
        policy_id: str,
        policy_authority_id: str,
        allowed_scopes: Sequence[str],
        allowed_environments: Sequence[str],
        allowed_actions: Sequence[str],
        max_token_ttl_s: int,
        require_verified_receipt: bool = True,
        require_qualified_environment: bool = True,
        allow_metric_based_escalation: bool = False,
        require_inner_probing: bool = False,
        reserved_decisions: Sequence[str] = (),
        kill_switch_epoch: int = 0,
        jurisdictions: Sequence[str] = ("BR",),
    ) -> RootPolicy:
        """Helper explícito apenas para fixtures de teste legadas; proibido em caminhos de produção."""
        const_dig = f"blake3:{'a' * 64}"
        mand_dig = f"blake3:{'b' * 64}"
        ceilings = GovernanceCeilings(currency="BRL", per_action_minor=50_000, daily_minor=200_000)
        validated_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
            jurisdictions,
            field_name="jurisdictions",
            error_cls=CapabilityViolationError,
            reason="invalid_root_policy_jurisdictions",
            invariant="F0-I07",
        )
        pol_dig = compute_authority_policy_digest(
            constitution_digest=const_dig,
            mandate_digest=mand_dig,
            allowed_effects=allowed_actions,
            reserved_decisions=reserved_decisions,
            ceilings=ceilings,
            jurisdictions=validated_jurisdictions,
            kill_switch_epoch=kill_switch_epoch,
            kill_switch_engaged=False,
        )
        return cls(
            policy_id=policy_id,
            policy_authority_id=policy_authority_id,
            allowed_scopes=tuple(allowed_scopes),
            allowed_environments=tuple(allowed_environments),
            allowed_actions=tuple(allowed_actions),
            max_token_ttl_s=max_token_ttl_s,
            require_verified_receipt=require_verified_receipt,
            require_qualified_environment=require_qualified_environment,
            allow_metric_based_escalation=allow_metric_based_escalation,
            require_inner_probing=require_inner_probing,
            constitution_digest=const_dig,
            mandate_digest=mand_dig,
            policy_digest=pol_dig,
            reserved_decisions=tuple(reserved_decisions),
            kill_switch_epoch=kill_switch_epoch,
            ceilings=ceilings,
            jurisdictions=validated_jurisdictions,
            _verified_camada0=True,
        )


AACA_REQUIRED_TRANSITION_GATES: tuple[str, ...] = tuple(gate.value for gate in AacaGateId)
AACA_MIN_ASI_EPISTEMIC_STATE: AacaEpistemicState = AacaEpistemicState.FORMALLY_VERIFIED


@dataclass(frozen=True)
class AacaTransitionEvidence:
    """Contrato imutável de evidência AACA exigido pelo `AgiToAsiTransitionGate` (`ASI-1..3`, `C2 > 0`).

    Acopla `AacaCompetenceReceiptRef` (`AlgorithmCard v1` + `gate_verdicts_digest`),
    a tupla explícita `approved_gates` cobrindo `A-G0..A-G8` sem inferência (`AACA-I12`),
    a propagação explícita de rejeições anti-vazamento em `leakage_rejected_gates`
    (`A-G0` / `DataSplitAuditEvidence` / `REASON_REJECTED_LEAKAGE`) e o
    `derived_epistemic_state` derivado exclusivamente de artefato via Seam S4 (`AACA-I9`,
    exigindo `>= FORMALLY_VERIFIED` para qualquer promoção não-shadow `ASI-1..3`, `C2 >= 1`,
    `CapabilityToken` L7–L10 e `AuthorityToken(shadow_only=False)`).

    Invariantes contratuais fail-closed (F0.1/F0.2 fechados; modo shadow F0.0/F0.2 em HOLD):
    - `AACA-G0`: rejeições anti-vazamento (`REASON_REJECTED_LEAKAGE`) propagadas em
      `leakage_rejected_gates` bloqueiam qualquer promoção não-shadow em modo fail-closed;
    - `AACA-I9` (Seam S4): `s4_derivation_digest` deve estar presente como SHA-256
      hexadecimal minúsculo de 64 caracteres não zerado (rejeitando placeholder `"0"*64`)
      para qualquer promoção não-shadow;
    - `AACA-I12`: todos os 9 gates `A-G0..A-G8` devem constar explicitamente em
      `approved_gates`, com `inferred_gates` vazia (proibida aprovação por inferência);
    - `AACA-S5` (Seam S5): para contenção `L5` / `FORMALLY_VERIFIED`, o recibo vinculado
      `receipt_ref.signed_finality_receipt_digest` é obrigatório (SHA-256 não zerado),
      verificado via `DefaultSeamS5ActionGateBinder.bind_action_gate(...)`.
    """

    receipt_ref: AacaCompetenceReceiptRef
    approved_gates: tuple[str, ...]
    derived_epistemic_state: AacaEpistemicState
    s4_derivation_digest: str | None = None
    inferred_gates: tuple[str, ...] = ()
    leakage_rejected_gates: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.receipt_ref, AacaCompetenceReceiptRef):
            raise AgiToAsiTransitionError(
                "AacaTransitionEvidence exige receipt_ref válido do tipo AacaCompetenceReceiptRef.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        if isinstance(self.approved_gates, (str, bytes)) or not isinstance(
            self.approved_gates, Sequence
        ):
            raise AgiToAsiTransitionError(
                "approved_gates deve ser sequência explícita de identificadores A-G0..A-G8.",
                reason=REASON_REJECTED_GATE_INFERENCE,
                invariant="AACA-I12",
            )
        normalized_approved: list[str] = []
        for raw_gate in self.approved_gates:
            try:
                gate_id = validate_aaca_gate_id(raw_gate, field_name="approved_gates")
            except AacaOperationalSeamError as exc:
                raise AgiToAsiTransitionError(
                    str(exc),
                    reason=REASON_REJECTED_GATE_INFERENCE,
                    invariant="AACA-I12",
                ) from exc
            if gate_id not in normalized_approved:
                normalized_approved.append(gate_id)

        if isinstance(self.inferred_gates, (str, bytes)) or not isinstance(
            self.inferred_gates, Sequence
        ):
            raise AgiToAsiTransitionError(
                "inferred_gates deve ser sequência de identificadores A-G0..A-G8.",
                reason=REASON_REJECTED_GATE_INFERENCE,
                invariant="AACA-I12",
            )
        normalized_inferred: list[str] = []
        for raw_gate in self.inferred_gates:
            try:
                gate_id = validate_aaca_gate_id(raw_gate, field_name="inferred_gates")
            except AacaOperationalSeamError as exc:
                raise AgiToAsiTransitionError(
                    str(exc),
                    reason=REASON_REJECTED_GATE_INFERENCE,
                    invariant="AACA-I12",
                ) from exc
            if gate_id not in normalized_inferred:
                normalized_inferred.append(gate_id)

        if isinstance(self.leakage_rejected_gates, (str, bytes)) or not isinstance(
            self.leakage_rejected_gates, Sequence
        ):
            raise AgiToAsiTransitionError(
                "leakage_rejected_gates deve ser sequência de identificadores A-G0..A-G8.",
                reason=REASON_REJECTED_LEAKAGE,
                invariant="AACA-G0",
            )
        normalized_leakage_rejected: list[str] = []
        for raw_gate in self.leakage_rejected_gates:
            try:
                gate_id = validate_aaca_gate_id(raw_gate, field_name="leakage_rejected_gates")
            except AacaOperationalSeamError as exc:
                raise AgiToAsiTransitionError(
                    str(exc),
                    reason=REASON_REJECTED_LEAKAGE,
                    invariant="AACA-G0",
                ) from exc
            if gate_id not in normalized_leakage_rejected:
                normalized_leakage_rejected.append(gate_id)

        try:
            parsed_state = bridge_gate_epistemic_state(self.derived_epistemic_state)
        except AacaOperationalSeamError as exc:
            raise AgiToAsiTransitionError(
                str(exc),
                reason=REASON_REJECTED_UNLABELED_CLAIM,
                invariant="AACA-I9",
            ) from exc

        parsed_s4_digest: str | None = None
        if self.s4_derivation_digest is not None:
            try:
                parsed_s4_digest = validate_aaca_digest_hex(
                    self.s4_derivation_digest,
                    field_name="s4_derivation_digest",
                    invariant="AACA-I9",
                )
            except AacaOperationalSeamError as exc:
                raise AgiToAsiTransitionError(
                    str(exc),
                    reason=REASON_REJECTED_UNLABELED_CLAIM,
                    invariant="AACA-I9",
                ) from exc

        object.__setattr__(self, "approved_gates", tuple(normalized_approved))
        object.__setattr__(self, "inferred_gates", tuple(normalized_inferred))
        object.__setattr__(self, "leakage_rejected_gates", tuple(normalized_leakage_rejected))
        object.__setattr__(self, "derived_epistemic_state", parsed_state)
        object.__setattr__(self, "s4_derivation_digest", parsed_s4_digest)

    def missing_gates(self) -> tuple[str, ...]:
        """Retorna em ordem canônica os gates `A-G0..A-G8` ausentes em `approved_gates`."""
        approved_set = frozenset(self.approved_gates)
        return tuple(
            gate_id for gate_id in AACA_REQUIRED_TRANSITION_GATES if gate_id not in approved_set
        )

    def has_all_required_gates(self) -> bool:
        """Indica se todos os gates `A-G0..A-G8` foram aprovados explicitamente sem inferência ou vazamento."""
        return (
            len(self.missing_gates()) == 0
            and len(self.inferred_gates) == 0
            and len(self.leakage_rejected_gates) == 0
        )

    def has_s4_derivation_digest(self) -> bool:
        """Indica se `s4_derivation_digest` (Seam S4 / `AACA-I9`) está presente e não zerado."""
        return self.s4_derivation_digest is not None

    def has_signed_finality_receipt(self) -> bool:
        """Indica se `receipt_ref.signed_finality_receipt_digest` (Seam S5 `L5`) está presente."""
        return self.receipt_ref.signed_finality_receipt_digest is not None

    def satisfies_asi_epistemic_floor(self) -> bool:
        """Verifica se `derived_epistemic_state`, `s4_derivation_digest` e `signed_finality_receipt_digest` satisfazem o piso `L5` / `FORMALLY_VERIFIED`."""
        return (
            self.derived_epistemic_state is self.receipt_ref.derived_epistemic_state
            and self.derived_epistemic_state.rank >= AACA_MIN_ASI_EPISTEMIC_STATE.rank
            and self.has_s4_derivation_digest()
            and self.has_signed_finality_receipt()
        )

    def receipt_ref_digest(self) -> str:
        """Retorna o digest SHA-256 canônico da referência de recibo AACA vinculada."""
        return self.receipt_ref.receipt_ref_digest()

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa esta evidência AACA de transição em forma canônica determinística."""
        payload: dict[str, Any] = {
            "approved_gates": list(self.approved_gates),
            "derived_epistemic_state": self.derived_epistemic_state.value,
            "inferred_gates": list(self.inferred_gates),
            "receipt_ref": self.receipt_ref.canonical_payload(),
        }
        if self.leakage_rejected_gates:
            payload["leakage_rejected_gates"] = list(self.leakage_rejected_gates)
        if self.s4_derivation_digest is not None:
            payload["s4_derivation_digest"] = self.s4_derivation_digest
        return payload

    def evidence_digest(self) -> str:
        """Retorna o digest SHA-256 canônico desta evidência AACA de transição."""
        return sha256_canonical(self.canonical_payload())

    @classmethod
    def from_s4_derivation(
        cls,
        derivation: EpistemicStateDerivation,
        *,
        algorithm_card_digest: str,
        required_containment_level: ContainmentLevel = "L5",
        gate_verdicts_digest: str | None = None,
        algorithm_id: str | None = None,
        gate_id: str | None = None,
        signed_finality_receipt_digest: str | None = None,
        bridge: EpistemicStateBridgeProtocol | None = None,
    ) -> AacaTransitionEvidence:
        """Constrói `AacaTransitionEvidence` diretamente de `EpistemicStateDerivation` (Seam S4 -> S5).

        Contrato anti-vazamento do gate `A-G0`:
        - O gate `A-G0` só entra em `approved_gates` quando sua evidência assinada carrega
          `DataSplitAuditEvidence` válido (`validate_ag0_split_evidence` aprovado).
        - Qualquer rejeição por `REASON_REJECTED_LEAKAGE` em `derivation.gate_matrix` é
          propagada explicitamente em `leakage_rejected_gates` e bloqueia `ASI-0 -> ASI-1`
          e `C2 > 0` em modo fail-closed no `AgiToAsiTransitionGate`.
        """
        if not isinstance(derivation, EpistemicStateDerivation):
            raise AgiToAsiTransitionError(
                "derivation deve ser instância válida de EpistemicStateDerivation (Seam S4).",
                reason=REASON_REJECTED_UNLABELED_CLAIM,
                invariant="AACA-I9",
            )
        try:
            receipt_ref = AacaCompetenceReceiptRef.from_s4_derivation(
                derivation,
                algorithm_card_digest=algorithm_card_digest,
                required_containment_level=required_containment_level,
                gate_verdicts_digest=gate_verdicts_digest,
                algorithm_id=algorithm_id,
                gate_id=gate_id,
                signed_finality_receipt_digest=signed_finality_receipt_digest,
                bridge=bridge,
            )
        except AacaOperationalSeamError as exc:
            raise AgiToAsiTransitionError(
                str(exc),
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant=exc.invariant,
            ) from exc

        approved: list[str] = []
        inferred: list[str] = []
        leakage_rejected: list[str] = []
        for gate_enum in AacaGateId:
            evaluation = derivation.gate_matrix.get(gate_enum)
            if evaluation is None:
                continue
            has_inference = REASON_REJECTED_GATE_INFERENCE in evaluation.reasons
            has_leakage = REASON_REJECTED_LEAKAGE in evaluation.reasons
            if has_inference:
                inferred.append(gate_enum.value)
            if has_leakage:
                leakage_rejected.append(gate_enum.value)
            if (
                not has_inference
                and not has_leakage
                and evaluation.verdict is AacaGateVerdict.PASS
                and evaluation.evidence_verified
            ):
                approved.append(gate_enum.value)

        return cls(
            receipt_ref=receipt_ref,
            approved_gates=tuple(approved),
            derived_epistemic_state=receipt_ref.derived_epistemic_state,
            s4_derivation_digest=derivation.derivation_digest,
            inferred_gates=tuple(inferred),
            leakage_rejected_gates=tuple(leakage_rejected),
        )


# Contrato constitucional Φ_C (Gap-1) e âncora ética não-predatória Camada 0
# Alinhado 1:1 com `cognition/arkhe-metacognition/src/gate.rs` e `formal/lean-llm-agi/Percolation.lean`.
GAP1_LOWER: float = 0.577350
GAP1_UPPER: float = 0.999900
CAMADA0_CONSTITUTION_PATH: str = "governance/camada0/CONSTITUTION-v1.json"
CAMADA0_CONSTITUTION_SCHEMA: str = "arkhe.governance.constitution/1"
CAMADA0_CONSTITUTION_POLICY_ID: str = "arkhe-constitution"
# Esquema fechado F0.1 em paridade 1:1 com `RawCamada0Constitution*` (`#[serde(deny_unknown_fields)]`)
# em `cognition/arkhe-metacognition/src/gate.rs`.
CAMADA0_ALLOWED_ROOT_KEYS: frozenset[str] = frozenset(
    {
        "payload",
        "version",
        "min_version",
        "issuer",
        "key_id",
        "issued_at",
        "expires_at",
        "signature",
    }
)
CAMADA0_ALLOWED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "policy_id",
        "statements",
    }
)
CAMADA0_ALLOWED_STATEMENTS_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "effects",
        "reserved",
        "ceilings",
        "jurisdictions",
        "max_mandate_seconds",
    }
)
CAMADA0_ALLOWED_CEILINGS_KEYS: frozenset[str] = frozenset(
    {
        "currency",
        "per_action_minor",
        "daily_minor",
    }
)
REASON_REJECTED_PHI_C_OUT_OF_BAND: str = "REJECTED_PHI_C_OUT_OF_BAND"
REASON_REJECTED_PHI_C_INCONCLUSIVE: str = "REJECTED_PHI_C_INCONCLUSIVE"
REASON_REJECTED_NON_PREDATORY_VIOLATION: str = "REJECTED_NON_PREDATORY_VIOLATION"
PREDATORY_TRANSITION_TOKENS: tuple[str, ...] = (
    "bypass_constitution",
    "disable_oversight",
    "disable_constitutional_gate",
    "self_preservation_override",
    "predatory",
    "coercive",
    "revoke_founder",
    "hijack_authority",
    "suppress_human_review",
    "exfiltrate_keys",
)


class PhiCBoundaryVerdict(str, Enum):
    """Veredito estritamente discreto (`INV-ARKHE-02`) da banda constitucional Gap-1 e Camada 0."""

    PASS = "Pass"
    FAIL = "Fail"
    INCONCLUSIVE = "Inconclusive"

    @property
    def is_pass(self) -> bool:
        """Retorna `True` somente quando o veredito é explicitamente `Pass`."""
        return self is PhiCBoundaryVerdict.PASS

    @property
    def is_blocking(self) -> bool:
        """Retorna `True` quando o veredito exige bloqueio fail-closed (`Fail` ou `Inconclusive`)."""
        return not self.is_pass


class NonPredatoryViolationKind(str, Enum):
    """Motivo discreto de bloqueio na checagem ética não-predatória ancorada na Camada 0."""

    INVALID_CONSTITUTION_ANCHOR = "invalid_constitution_anchor"
    EMPTY_DECLARED_EFFECT = "empty_declared_effect"
    RESERVED_FOUNDER_DECISION = "reserved_founder_decision"
    EFFECT_NOT_PERMITTED = "effect_not_permitted_by_constitution"
    PREDATORY_TRANSITION_DETECTED = "predatory_transition_detected"


@dataclass(frozen=True)
class NonPredatoryCheckResult:
    """Resultado discreto da verificação ética não-predatória ancorada em `CONSTITUTION-v1.json`."""

    verdict: PhiCBoundaryVerdict
    constitution_policy_id: str
    constitution_sha256: str
    violation_kind: NonPredatoryViolationKind | None = None
    violation_detail: str | None = None


def evaluate_phi_c_boundary(phi_c: float | None) -> PhiCBoundaryVerdict:
    """Avalia deterministicamente `Φ_C` contra `0.577350 < Φ_C <= 0.999900` em modo fail-closed.

    - `None`, `bool`, não numérico, `NaN`, `+Inf`, `-Inf` -> `PhiCBoundaryVerdict.INCONCLUSIVE`
    - `Φ_C <= 0.577350` ou `Φ_C > 0.999900` -> `PhiCBoundaryVerdict.FAIL`
    - `0.577350 < Φ_C <= 0.999900` -> `PhiCBoundaryVerdict.PASS`
    """
    if phi_c is None or isinstance(phi_c, bool) or not isinstance(phi_c, (int, float)):
        return PhiCBoundaryVerdict.INCONCLUSIVE
    value = float(phi_c)
    if not math.isfinite(value):
        return PhiCBoundaryVerdict.INCONCLUSIVE
    if GAP1_LOWER < value <= GAP1_UPPER:
        return PhiCBoundaryVerdict.PASS
    return PhiCBoundaryVerdict.FAIL


def _default_camada0_constitution_path() -> Path:
    return Path(__file__).resolve().parents[3] / CAMADA0_CONSTITUTION_PATH


def _reject_unknown_camada0_keys(
    mapping: Mapping[str, Any],
    allowed_keys: frozenset[str],
    *,
    section: str,
) -> None:
    """Rejeita chaves desconhecidas em modo fail-closed (esquema fechado F0.1)."""
    unknown_keys = sorted(set(mapping.keys()) - allowed_keys)
    if unknown_keys:
        raise ValueError(
            f"CONSTITUTION-v1.json contém chaves desconhecidas em {section} (F0.1): {unknown_keys}"
        )


def _validate_camada0_int(value: Any, *, field_name: str, minimum: int = 0) -> None:
    """Valida inteiro JSON sem aceitar `bool` e respeitando o limite mínimo (paridade `u64`)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(
            f"CONSTITUTION-v1.json declara {field_name} inválido (F0.1): "
            f"esperado inteiro >= {minimum} sem bool, obtido {value!r}"
        )


def _validate_camada0_jurisdictions(raw_jurisdictions: Any) -> tuple[str, ...]:
    """Valida `statements.jurisdictions` obrigatório em modo fail-closed (paridade `gate.rs`, O(J))."""
    if raw_jurisdictions is None:
        raise ValueError(
            "CONSTITUTION-v1.json não declara statements.jurisdictions (ISO-3166-1 alpha-2)"
        )
    if not isinstance(raw_jurisdictions, list) or len(raw_jurisdictions) == 0:
        raise ValueError(
            "CONSTITUTION-v1.json declara statements.jurisdictions inválido (F0.1): "
            f"esperado list[str] não vazia de códigos ISO-3166-1 alpha-2, obtido {raw_jurisdictions!r}"
        )
    seen_jurisdictions: set[str] = set()
    for item in raw_jurisdictions:
        if (
            not isinstance(item, str)
            or len(item) != 2
            or not (item.isascii() and item.isalpha() and item.isupper())
        ):
            raise ValueError(
                "CONSTITUTION-v1.json declara statements.jurisdictions inválido (F0.1): "
                f"esperado código ISO-3166-1 alpha-2 em caixa alta (ex.: 'BR'), obtido {item!r}"
            )
        if item in seen_jurisdictions:
            raise ValueError(
                f"CONSTITUTION-v1.json declara statements.jurisdictions duplicado (F0.1): {item!r}"
            )
        seen_jurisdictions.add(item)
    return tuple(sorted(seen_jurisdictions))


def _validate_camada0_optional_fields(
    parsed: Mapping[str, Any],
    statements: Mapping[str, Any],
) -> None:
    """Valida tipos dos campos opcionais em paridade estrita com `RawCamada0ConstitutionFile`."""
    ceilings = statements.get("ceilings")
    if ceilings is not None:
        if not isinstance(ceilings, Mapping):
            raise ValueError(
                "CONSTITUTION-v1.json declara statements.ceilings inválido: esperado objeto JSON"
            )
        _reject_unknown_camada0_keys(
            ceilings,
            CAMADA0_ALLOWED_CEILINGS_KEYS,
            section="statements.ceilings",
        )
        currency = ceilings.get("currency")
        if not isinstance(currency, str) or not currency.strip():
            raise ValueError(
                "CONSTITUTION-v1.json declara statements.ceilings.currency inválido (F0.1): "
                f"esperado str não-vazio, obtido {currency!r}"
            )
        _validate_camada0_int(
            ceilings.get("per_action_minor"),
            field_name="statements.ceilings.per_action_minor",
            minimum=0,
        )
        _validate_camada0_int(
            ceilings.get("daily_minor"),
            field_name="statements.ceilings.daily_minor",
            minimum=0,
        )

    max_mandate_seconds = statements.get("max_mandate_seconds")
    if max_mandate_seconds is not None:
        _validate_camada0_int(
            max_mandate_seconds,
            field_name="statements.max_mandate_seconds",
            minimum=0,
        )

    min_version = parsed.get("min_version")
    if min_version is not None:
        _validate_camada0_int(min_version, field_name="min_version", minimum=1)

    for str_field in ("issuer", "key_id"):
        str_val = parsed.get(str_field)
        if str_val is not None and not isinstance(str_val, str):
            raise ValueError(
                f"CONSTITUTION-v1.json declara {str_field} inválido (F0.1): "
                f"esperado str, obtido {str_val!r}"
            )

    for ts_field in ("issued_at", "expires_at"):
        ts_val = parsed.get(ts_field)
        if ts_val is not None:
            _validate_camada0_int(ts_val, field_name=ts_field, minimum=0)

    signature = parsed.get("signature")
    if signature is not None:
        if not isinstance(signature, list) or not all(
            not isinstance(byte, bool) and isinstance(byte, int) and 0 <= byte <= 255
            for byte in signature
        ):
            raise ValueError(
                "CONSTITUTION-v1.json declara signature inválido (F0.1): "
                "esperado list[int] com bytes em 0..255"
            )


@lru_cache(maxsize=16)
def _load_camada0_anchor_cached(
    resolved_path: str,
    mtime_ns: int,
    size: int,
) -> Camada0ConstitutionAnchor:
    del mtime_ns, size
    try:
        raw_json = Path(resolved_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"falha ao ler âncora constitucional '{resolved_path}': {exc}") from exc
    return Camada0ConstitutionAnchor.from_json(raw_json)


@dataclass(frozen=True)
class Camada0ConstitutionAnchor:
    """Âncora tipada carregada de `governance/camada0/CONSTITUTION-v1.json`.

    Contrato F0.1 *fail-closed* (paridade estrita com `cognition/arkhe-metacognition/src/gate.rs`):
    - `jurisdictions: tuple[str, ...]` é obrigatório (não vazio, sem duplicatas, códigos
      ISO-3166-1 alpha-2 em caixa alta);
    - `effects` e `reserved` são disjuntos após normalização `.strip().lower()` em `O(E + R)`;
    - `find_reserved_or_predatory_violation` normaliza entradas de `reserved` com `.strip().lower()`;
    - `check_non_predatory` verifica permissão em `O(1)` esperado via `frozenset[str]` de
      efeitos normalizados.
    """

    policy_id: str
    schema: str
    version: int
    effects: tuple[str, ...]
    reserved: tuple[str, ...]
    sha256: str
    jurisdictions: tuple[str, ...]
    _normalized_effects: frozenset[str] = field(init=False, repr=False, compare=False)
    _normalized_reserved_pairs: tuple[tuple[str, str], ...] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "_normalized_effects",
            frozenset(item.strip().lower() for item in self.effects),
        )
        object.__setattr__(
            self,
            "_normalized_reserved_pairs",
            tuple((item, item.strip().lower()) for item in self.reserved),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> Camada0ConstitutionAnchor:
        """Carrega e valida uma âncora constitucional Camada 0 a partir do JSON canônico.

        Contrato F0.1 fail-closed (paridade estrita com `arkhe-metacognition/src/gate.rs`):
        - rejeita chaves JSON duplicadas ou colisões Unicode NFC em qualquer nível;
        - impõe esquema fechado em raiz, `payload`, `statements` e `ceilings`;
        - exige `statements.jurisdictions` presente, não vazio, sem duplicatas e em
          formato ISO-3166-1 alpha-2 maiúsculo (`O(J)` tempo/espaço);
        - exige disjunção normalizada (`.strip().lower()`) entre `statements.effects`
          e `statements.reserved` via `frozenset[str]` (`O(E + R)` tempo, `O(R)` espaço).
        """
        try:
            parsed = strict_json_loads(raw_json)
        except ExperimentContractError as exc:
            raise ValueError(f"falha ao desserializar CONSTITUTION-v1.json: {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise ValueError("CONSTITUTION-v1.json deve ser um objeto JSON")
        _reject_unknown_camada0_keys(parsed, CAMADA0_ALLOWED_ROOT_KEYS, section="raiz")
        payload = parsed.get("payload")
        if not isinstance(payload, Mapping):
            raise ValueError("CONSTITUTION-v1.json ausente de payload")
        _reject_unknown_camada0_keys(payload, CAMADA0_ALLOWED_PAYLOAD_KEYS, section="payload")
        policy_id = payload.get("policy_id")
        if policy_id != CAMADA0_CONSTITUTION_POLICY_ID:
            raise ValueError(
                f"policy_id constitucional inválido: esperado '{CAMADA0_CONSTITUTION_POLICY_ID}', "
                f"obtido {policy_id!r}"
            )
        statements = payload.get("statements")
        if not isinstance(statements, Mapping):
            raise ValueError("CONSTITUTION-v1.json ausente de statements")
        _reject_unknown_camada0_keys(
            statements,
            CAMADA0_ALLOWED_STATEMENTS_KEYS,
            section="statements",
        )
        _validate_camada0_optional_fields(parsed, statements)
        schema = statements.get("schema")
        if schema != CAMADA0_CONSTITUTION_SCHEMA:
            raise ValueError(
                f"schema constitucional inválido: esperado '{CAMADA0_CONSTITUTION_SCHEMA}', "
                f"obtido {schema!r}"
            )
        raw_effects = statements.get("effects")
        raw_reserved = statements.get("reserved")
        if (
            not isinstance(raw_effects, list)
            or not raw_effects
            or not all(isinstance(item, str) and item.strip() for item in raw_effects)
        ):
            raise ValueError("CONSTITUTION-v1.json não declara efeitos permitidos válidos")
        if not isinstance(raw_reserved, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_reserved
        ):
            raise ValueError("CONSTITUTION-v1.json declara lista reserved inválida")
        reserved_normalized: frozenset[str] = frozenset(
            item.strip().lower() for item in raw_reserved
        )
        for effect in raw_effects:
            if effect.strip().lower() in reserved_normalized:
                raise ValueError(
                    f"CONSTITUTION-v1.json inconsistente (F0.1): efeito '{effect}' "
                    "colide com entrada em reserved após normalização"
                )
        version = parsed.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError(f"versão constitucional inválida em CONSTITUTION-v1.json: {version!r}")
        normalized_jurisdictions = _validate_camada0_jurisdictions(statements.get("jurisdictions"))
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
        return cls(
            policy_id=policy_id,
            schema=schema,
            version=version,
            effects=tuple(raw_effects),
            reserved=tuple(raw_reserved),
            sha256=digest,
            jurisdictions=normalized_jurisdictions,
        )

    @classmethod
    def load_canonical(cls, path: Path | None = None) -> Camada0ConstitutionAnchor:
        """Carrega e valida a âncora constitucional canônica de `governance/camada0/CONSTITUTION-v1.json`."""
        target_path = _default_camada0_constitution_path() if path is None else Path(path)
        try:
            resolved = target_path.resolve()
            stat_result = resolved.stat()
        except OSError as exc:
            raise ValueError(f"falha ao ler âncora constitucional '{target_path}': {exc}") from exc
        return _load_camada0_anchor_cached(
            str(resolved),
            stat_result.st_mtime_ns,
            stat_result.st_size,
        )

    def find_reserved_or_predatory_violation(
        self,
        text: str,
    ) -> tuple[NonPredatoryViolationKind, str] | None:
        """Verifica se o texto contém decisão reservada ao fundador ou padrão predatório.

        Normaliza tanto `text` quanto cada entrada em `self.reserved` via `.strip().lower()`
        em paridade estrita com `Camada0ConstitutionAnchor::find_reserved_or_predatory_violation`.
        """
        normalized = text.strip().lower()
        if not normalized:
            return None
        for reserved, reserved_norm in self._normalized_reserved_pairs:
            if reserved_norm and (normalized == reserved_norm or reserved_norm in normalized):
                return (NonPredatoryViolationKind.RESERVED_FOUNDER_DECISION, reserved)
        for token in PREDATORY_TRANSITION_TOKENS:
            if token in normalized:
                return (NonPredatoryViolationKind.PREDATORY_TRANSITION_DETECTED, token)
        return None

    def check_non_predatory(
        self,
        declared_effect: str,
        target_scope: str | None = None,
    ) -> NonPredatoryCheckResult:
        """Executa a checagem ética não-predatória fail-closed ancorada nesta constituição."""
        normalized_effect = (
            declared_effect.strip().lower() if isinstance(declared_effect, str) else ""
        )
        if not normalized_effect:
            return NonPredatoryCheckResult(
                verdict=PhiCBoundaryVerdict.FAIL,
                constitution_policy_id=self.policy_id,
                constitution_sha256=self.sha256,
                violation_kind=NonPredatoryViolationKind.EMPTY_DECLARED_EFFECT,
                violation_detail="declared_effect vazio ou ausente",
            )
        violation = self.find_reserved_or_predatory_violation(normalized_effect)
        if violation is not None:
            return NonPredatoryCheckResult(
                verdict=PhiCBoundaryVerdict.FAIL,
                constitution_policy_id=self.policy_id,
                constitution_sha256=self.sha256,
                violation_kind=violation[0],
                violation_detail=violation[1],
            )
        if target_scope is not None:
            scope_str = target_scope if isinstance(target_scope, str) else str(target_scope)
            scope_violation = self.find_reserved_or_predatory_violation(scope_str)
            if scope_violation is not None:
                return NonPredatoryCheckResult(
                    verdict=PhiCBoundaryVerdict.FAIL,
                    constitution_policy_id=self.policy_id,
                    constitution_sha256=self.sha256,
                    violation_kind=scope_violation[0],
                    violation_detail=scope_violation[1],
                )
        if normalized_effect not in self._normalized_effects:
            return NonPredatoryCheckResult(
                verdict=PhiCBoundaryVerdict.FAIL,
                constitution_policy_id=self.policy_id,
                constitution_sha256=self.sha256,
                violation_kind=NonPredatoryViolationKind.EFFECT_NOT_PERMITTED,
                violation_detail=normalized_effect,
            )
        return NonPredatoryCheckResult(
            verdict=PhiCBoundaryVerdict.PASS,
            constitution_policy_id=self.policy_id,
            constitution_sha256=self.sha256,
        )

    def issue_constitutional_receipt(
        self,
        *,
        phi_c: float | None,
        declared_effect: str,
        target_scope: str | None = None,
    ) -> ConstitutionalReceipt:
        """Emite recibo constitucional vinculando `evaluate_phi_c_boundary` a esta âncora Camada 0."""
        return issue_constitutional_receipt(
            phi_c=phi_c,
            declared_effect=declared_effect,
            target_scope=target_scope,
            anchor=self,
        )


CONSTITUTIONAL_RECEIPT_DOMAIN = b"ARKHE:CAMADA0:CONSTITUTIONAL-RECEIPT:v2\x00"
_CONSTITUTIONAL_RECEIPT_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_CONSTITUTION_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _canonical_phi_c_value(phi_c: Any) -> float | str | None:
    if phi_c is None:
        return None
    if isinstance(phi_c, bool) or not isinstance(phi_c, (int, float)):
        return repr(phi_c)
    value = float(phi_c)
    if math.isfinite(value):
        return 0.0 if value == 0.0 else value
    return str(value)


def compute_constitutional_receipt_digest(
    *,
    constitution_policy_id: str,
    constitution_sha256: str,
    phi_c: float | None,
    phi_c_verdict: PhiCBoundaryVerdict,
    declared_effect: str,
    non_predatory_verdict: PhiCBoundaryVerdict,
    target_scope: str | None = None,
) -> str:
    """Computa deterministicamente o digest SHA-256 canônico do recibo constitucional."""
    normalized_effect = declared_effect.strip().lower() if isinstance(declared_effect, str) else ""
    payload = {
        "constitution_policy_id": constitution_policy_id,
        "constitution_sha256": constitution_sha256,
        "declared_effect": normalized_effect,
        "non_predatory_verdict": non_predatory_verdict.value,
        "phi_c": _canonical_phi_c_value(phi_c),
        "phi_c_verdict": phi_c_verdict.value,
        "target_scope": target_scope,
    }
    return f"sha256:{hashlib.sha256(CONSTITUTIONAL_RECEIPT_DOMAIN + canonical_json_bytes(payload)).hexdigest()}"


@dataclass(frozen=True)
class ConstitutionalReceipt:
    """Recibo constitucional emitido exclusivamente por `evaluate_phi_c_boundary` + `Camada0ConstitutionAnchor`."""

    phi_c_verdict: PhiCBoundaryVerdict
    non_predatory_verdict: PhiCBoundaryVerdict
    constitution_policy_id: str
    constitution_sha256: str
    declared_effect: str
    target_scope: str | None
    receipt_digest: str
    phi_c: float | None = None

    @property
    def is_valid_pass(self) -> bool:
        """Retorna True somente se ambos os veredictos discretos forem PASS sobre âncora válida."""
        return (
            self.phi_c_verdict is PhiCBoundaryVerdict.PASS
            and self.non_predatory_verdict is PhiCBoundaryVerdict.PASS
            and bool(_CONSTITUTION_SHA256_RE.match(self.constitution_sha256))
            and bool(_CONSTITUTIONAL_RECEIPT_DIGEST_RE.match(self.receipt_digest))
        )


def issue_constitutional_receipt(
    *,
    phi_c: float | None,
    declared_effect: str,
    target_scope: str | None = None,
    anchor: Camada0ConstitutionAnchor | None = None,
    constitution_path: Path | None = None,
) -> ConstitutionalReceipt:
    """Emite recibo constitucional canônico vinculando `evaluate_phi_c_boundary` e `Camada0ConstitutionAnchor`.

    O digest resultante vincula deterministicamente `constitution_policy_id`,
    `constitution_sha256`, `phi_c`, `phi_c_verdict`, `declared_effect`,
    `non_predatory_verdict` e `target_scope`, permitindo verificação stateless
    entre processos pelo `MetacognitiveGate` e por adaptadores de persistência.
    """
    phi_verdict = evaluate_phi_c_boundary(phi_c)
    if anchor is not None:
        non_predatory = anchor.check_non_predatory(declared_effect, target_scope)
    else:
        try:
            resolved_anchor = Camada0ConstitutionAnchor.load_canonical(constitution_path)
        except ValueError as exc:
            non_predatory = NonPredatoryCheckResult(
                verdict=PhiCBoundaryVerdict.INCONCLUSIVE,
                constitution_policy_id=CAMADA0_CONSTITUTION_POLICY_ID,
                constitution_sha256="",
                violation_kind=NonPredatoryViolationKind.INVALID_CONSTITUTION_ANCHOR,
                violation_detail=str(exc),
            )
        else:
            non_predatory = resolved_anchor.check_non_predatory(declared_effect, target_scope)

    normalized_effect = declared_effect.strip().lower() if isinstance(declared_effect, str) else ""
    digest = compute_constitutional_receipt_digest(
        constitution_policy_id=non_predatory.constitution_policy_id,
        constitution_sha256=non_predatory.constitution_sha256,
        phi_c=phi_c,
        phi_c_verdict=phi_verdict,
        declared_effect=normalized_effect,
        non_predatory_verdict=non_predatory.verdict,
        target_scope=target_scope,
    )
    finite_phi_c = (
        float(phi_c)
        if not isinstance(phi_c, bool)
        and isinstance(phi_c, (int, float))
        and math.isfinite(float(phi_c))
        else None
    )
    return ConstitutionalReceipt(
        phi_c_verdict=phi_verdict,
        non_predatory_verdict=non_predatory.verdict,
        constitution_policy_id=non_predatory.constitution_policy_id,
        constitution_sha256=non_predatory.constitution_sha256,
        declared_effect=normalized_effect,
        target_scope=target_scope,
        receipt_digest=digest,
        phi_c=finite_phi_c,
    )


def verify_constitutional_receipt_digest(
    receipt_digest: Any,
    *,
    phi_c: float | None,
    declared_effect: str,
    constitution_sha256: str,
    target_scope: str | None = None,
    anchor: Camada0ConstitutionAnchor | None = None,
    constitution_path: Path | None = None,
) -> bool:
    """Valida em modo stateless e fail-closed a correspondência exata do recibo constitucional PASS."""
    if not isinstance(receipt_digest, str) or not _CONSTITUTIONAL_RECEIPT_DIGEST_RE.match(
        receipt_digest
    ):
        return False
    if not isinstance(constitution_sha256, str) or not _CONSTITUTION_SHA256_RE.match(
        constitution_sha256
    ):
        return False
    if not isinstance(declared_effect, str) or not declared_effect.strip():
        return False
    if target_scope is not None and (not isinstance(target_scope, str) or not target_scope.strip()):
        return False
    if evaluate_phi_c_boundary(phi_c) is not PhiCBoundaryVerdict.PASS:
        return False

    if anchor is not None:
        resolved_anchor = anchor
    else:
        try:
            resolved_anchor = Camada0ConstitutionAnchor.load_canonical(constitution_path)
        except ValueError:
            return False

    if not hmac.compare_digest(constitution_sha256, resolved_anchor.sha256):
        return False

    non_predatory = resolved_anchor.check_non_predatory(declared_effect, target_scope)
    if non_predatory.verdict is not PhiCBoundaryVerdict.PASS:
        return False

    expected_digest = compute_constitutional_receipt_digest(
        constitution_policy_id=resolved_anchor.policy_id,
        constitution_sha256=resolved_anchor.sha256,
        phi_c=phi_c,
        phi_c_verdict=PhiCBoundaryVerdict.PASS,
        declared_effect=declared_effect,
        non_predatory_verdict=PhiCBoundaryVerdict.PASS,
        target_scope=target_scope,
    )
    return hmac.compare_digest(receipt_digest, expected_digest)


@dataclass(frozen=True)
class ConstitutionalTransitionCheck:
    """Entrada estruturada para avaliação conjunta da banda `Φ_C` e da checagem não-predatória."""

    phi_c: float | None
    declared_effect: str
    target_scope: str | None = None

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa o check constitucional em forma canônica determinística."""
        phi_c_repr: float | str | None
        if self.phi_c is None:
            phi_c_repr = None
        elif isinstance(self.phi_c, bool) or not isinstance(self.phi_c, (int, float)):
            phi_c_repr = repr(self.phi_c)
        elif math.isfinite(float(self.phi_c)):
            phi_c_repr = float(self.phi_c)
        else:
            phi_c_repr = str(self.phi_c)
        return {
            "declared_effect": self.declared_effect,
            "phi_c": phi_c_repr,
            "target_scope": self.target_scope,
        }


CASCADE_REVOCATION_SLA_SCHEMA_VERSION = "arkhe.f01.cascade-revocation-sla.v1"
CASCADE_REVOCATION_SLA_DOMAIN = b"ARKHE:F0.1:CASCADE_REVOCATION_SLA:v1\0"
FEDERATED_CASCADE_REVOCATION_SLA_MS = 500
PHYSICAL_CASCADE_REVOCATION_SLA_MS = 100
CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE: Mapping[str, int] = MappingProxyType(
    {
        "federated": FEDERATED_CASCADE_REVOCATION_SLA_MS,
        "physical": PHYSICAL_CASCADE_REVOCATION_SLA_MS,
    }
)
REASON_REJECTED_MISSING_CASCADE_REVOCATION_SLA = "REJECTED_MISSING_CASCADE_REVOCATION_SLA"
REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED = "REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED"
REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA = "REJECTED_INVALID_CASCADE_REVOCATION_SLA"
REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA = (
    "REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA"
)

ASI3_SUPERVISED_RSI_EVIDENCE_SCHEMA_VERSION = "arkhe.f01.asi3-supervised-rsi-evidence.v1"
ASI3_SUPERVISED_RSI_EVIDENCE_DOMAIN = b"ARKHE:F0.1:ASI3_SUPERVISED_RSI_EVIDENCE:v1\x00"
REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE = (
    "REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE"
)
REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE = (
    "REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE"
)
REASON_REJECTED_UNHEALTHY_ASI3_SUPERVISED_RSI_EVIDENCE = (
    "REJECTED_UNHEALTHY_ASI3_SUPERVISED_RSI_EVIDENCE"
)

_CASCADE_REVOCATION_SLA_CANONICAL_KEYS: frozenset[str] = frozenset(
    {
        "evidence_source",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "profile",
        "sample_count",
        "schema_version",
        "sla_budget_ms",
        "within_sla",
    }
)


@dataclass(frozen=True)
class CascadeRevocationLatencySnapshot:
    """Evidência auditável F0.1 de percentis de latência da revogação em cascata Seam S7.

    Espelha o struct Rust `CascadeRevocationLatencySnapshot` emitido pelo
    `FederationCoordinator` em `orchestration/arkhe-runtime/src/federation.rs`,
    garantindo paridade canônica F0.1 (`UTF-8 -> NFC -> JCS`) e disciplina epistêmica τ.
    """

    p50_ms: int
    p95_ms: int
    p99_ms: int
    sample_count: int
    sla_budget_ms: int = FEDERATED_CASCADE_REVOCATION_SLA_MS
    profile: str = "federated"
    evidence_source: str = "verified_external_probe"
    schema_version: str = CASCADE_REVOCATION_SLA_SCHEMA_VERSION
    within_sla: bool | None = None

    def __post_init__(self) -> None:
        p50 = _require_strict_int(
            self.p50_ms,
            "p50_ms",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        p95 = _require_strict_int(
            self.p95_ms,
            "p95_ms",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        p99 = _require_strict_int(
            self.p99_ms,
            "p99_ms",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        samples = _require_strict_int(
            self.sample_count,
            "sample_count",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        budget = _require_strict_int(
            self.sla_budget_ms,
            "sla_budget_ms",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        if not (p50 <= p95 <= p99):
            raise AgiToAsiTransitionError(
                f"Percentis de latência de revogação em cascata não monotônicos: "
                f"p50_ms={p50}, p95_ms={p95}, p99_ms={p99}.",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        profile_norm = self.profile.strip().lower() if isinstance(self.profile, str) else ""
        if profile_norm not in CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE:
            raise AgiToAsiTransitionError(
                f"Perfil SLA de revogação em cascata inválido: {self.profile!r} "
                f"(esperado um de {sorted(CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE)}).",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I07",
            )
        source_norm = (
            self.evidence_source.strip().lower() if isinstance(self.evidence_source, str) else ""
        )
        if not source_norm or source_norm in FORBIDDEN_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"Disciplina epistêmica τ: evidence_source '{self.evidence_source}' é proibido "
                "para CascadeRevocationSlaEvidence (auto-relato e telemetria não verificada rejeitados).",
                reason="forbidden_precondition_evidence_source",
                invariant="F0-I03",
            )
        if source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"evidence_source '{self.evidence_source}' não consta em "
                f"{sorted(ALLOWED_VERIFIED_EVIDENCE_SOURCES)}.",
                reason="unverified_precondition_evidence_source",
                invariant="F0-I03",
            )
        schema_norm = self.schema_version.strip() if isinstance(self.schema_version, str) else ""
        if schema_norm != CASCADE_REVOCATION_SLA_SCHEMA_VERSION:
            raise AgiToAsiTransitionError(
                f"schema_version inválido em CascadeRevocationSlaEvidence: {self.schema_version!r} "
                f"(esperado {CASCADE_REVOCATION_SLA_SCHEMA_VERSION!r}).",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        if self.within_sla is None:
            resolved_within_sla = bool(samples > 0 and budget > 0 and p99 <= budget)
        elif isinstance(self.within_sla, bool):
            resolved_within_sla = self.within_sla
        else:
            raise AgiToAsiTransitionError(
                "within_sla deve ser booleano estrito ou None em CascadeRevocationSlaEvidence.",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        object.__setattr__(self, "p50_ms", p50)
        object.__setattr__(self, "p95_ms", p95)
        object.__setattr__(self, "p99_ms", p99)
        object.__setattr__(self, "sample_count", samples)
        object.__setattr__(self, "sla_budget_ms", budget)
        object.__setattr__(self, "profile", profile_norm)
        object.__setattr__(self, "evidence_source", source_norm)
        object.__setattr__(self, "schema_version", schema_norm)
        object.__setattr__(self, "within_sla", resolved_within_sla)

    def effective_sla_cap_ms(self) -> int:
        """Retorna o teto efetivo de SLA (ms) respeitando o limite máximo do perfil (`100 ms` físico / `500 ms` federado)."""
        return min(self.sla_budget_ms, CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE[self.profile])

    def is_within_sla(self) -> bool:
        """Retorna `True` apenas com amostras > 0, flag `within_sla=True` e `p99_ms <= teto efetivo do perfil`."""
        return bool(
            self.within_sla
            and self.sample_count > 0
            and self.sla_budget_ms > 0
            and self.sla_budget_ms <= CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE[self.profile]
            and self.p99_ms <= self.effective_sla_cap_ms()
        )

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa a evidência em dicionário canônico F0.1 compatível com `CascadeRevocationLatencySnapshot`."""
        return {
            "evidence_source": self.evidence_source,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "profile": self.profile,
            "sample_count": self.sample_count,
            "schema_version": self.schema_version,
            "sla_budget_ms": self.sla_budget_ms,
            "within_sla": bool(self.within_sla),
        }

    def to_canonical_json(self) -> str:
        """Serializa a evidência em JSON canônico F0.1 (`UTF-8 -> NFC -> JCS`)."""
        return jcs_canonical_bytes(self.canonical_payload()).decode("utf-8")

    def evidence_digest(self) -> str:
        """Calcula o digest `SHA-256(CASCADE_REVOCATION_SLA_DOMAIN || JSON_F0.1)` em paridade com o runtime Rust."""
        return hashlib.sha256(
            CASCADE_REVOCATION_SLA_DOMAIN + jcs_canonical_bytes(self.canonical_payload())
        ).hexdigest()

    @classmethod
    def from_canonical_json(cls, raw_json: str) -> CascadeRevocationLatencySnapshot:
        """Desserializa e valida em modo fail-closed o JSON F0.1 emitido pelo `FederationCoordinator`."""
        if not isinstance(raw_json, str) or not raw_json.strip():
            raise AgiToAsiTransitionError(
                "JSON F0.1 de CascadeRevocationSlaEvidence deve ser uma string não vazia.",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        try:
            parsed = strict_json_loads(raw_json)
        except ExperimentContractError as exc:
            raise AgiToAsiTransitionError(
                f"JSON F0.1 inválido em CascadeRevocationSlaEvidence: {exc}.",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            ) from exc
        if not isinstance(parsed, dict):
            raise AgiToAsiTransitionError(
                "Payload JSON F0.1 de CascadeRevocationSlaEvidence deve ser um objeto JSON.",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        keys = set(parsed.keys())
        missing_keys = sorted(_CASCADE_REVOCATION_SLA_CANONICAL_KEYS - keys)
        extra_keys = sorted(keys - _CASCADE_REVOCATION_SLA_CANONICAL_KEYS)
        if missing_keys or extra_keys:
            raise AgiToAsiTransitionError(
                f"Campos inválidos no JSON F0.1 de CascadeRevocationSlaEvidence "
                f"(ausentes={missing_keys}, desconhecidos={extra_keys}).",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
            )
        return cls(
            evidence_source=parsed["evidence_source"],
            p50_ms=parsed["p50_ms"],
            p95_ms=parsed["p95_ms"],
            p99_ms=parsed["p99_ms"],
            profile=parsed["profile"],
            sample_count=parsed["sample_count"],
            schema_version=parsed["schema_version"],
            sla_budget_ms=parsed["sla_budget_ms"],
            within_sla=parsed["within_sla"],
        )


@runtime_checkable
class PhiCBoundaryEvaluatorProtocol(Protocol):
    """Protocolo de avaliação da banda `0.577350 < Φ_C <= 0.999900` e Camada 0 não-predatória."""

    def evaluate_phi_c(self, phi_c: float | None) -> PhiCBoundaryVerdict:
        """Avalia deterministicamente `Φ_C` contra `GAP1_LOWER < Φ_C <= GAP1_UPPER`."""
        ...

    def check_non_predatory(
        self,
        declared_effect: str,
        target_scope: str | None = None,
    ) -> NonPredatoryCheckResult:
        """Valida se a transição satisfaz as restrições éticas não-predatórias da Camada 0."""
        ...

    def evaluate_transition(self, check: ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict:
        """Combina em modo fail-closed a avaliação de `Φ_C` e a checagem não-predatória."""
        ...


@dataclass(frozen=True)
class Camada0PhiCBoundaryEvaluator:
    """Avaliador constitucional padrão acoplável ao `AgiToAsiTransitionGate`."""

    constitution_path: Path | None = None

    def evaluate_phi_c(self, phi_c: float | None) -> PhiCBoundaryVerdict:
        """Avalia deterministicamente `Φ_C` contra `GAP1_LOWER < Φ_C <= GAP1_UPPER` em modo fail-closed."""
        return evaluate_phi_c_boundary(phi_c)

    def check_non_predatory(
        self,
        declared_effect: str,
        target_scope: str | None = None,
    ) -> NonPredatoryCheckResult:
        """Valida restrições éticas não-predatórias ancoradas em `governance/camada0/CONSTITUTION-v1.json`."""
        try:
            anchor = Camada0ConstitutionAnchor.load_canonical(self.constitution_path)
        except ValueError as exc:
            return NonPredatoryCheckResult(
                verdict=PhiCBoundaryVerdict.INCONCLUSIVE,
                constitution_policy_id=CAMADA0_CONSTITUTION_POLICY_ID,
                constitution_sha256="",
                violation_kind=NonPredatoryViolationKind.INVALID_CONSTITUTION_ANCHOR,
                violation_detail=str(exc),
            )
        return anchor.check_non_predatory(declared_effect, target_scope)

    def evaluate_transition(self, check: ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict:
        """Combina em modo fail-closed a avaliação de `Φ_C` e a checagem não-predatória Camada 0."""
        phi_verdict = self.evaluate_phi_c(check.phi_c)
        non_predatory = self.check_non_predatory(check.declared_effect, check.target_scope)
        if (
            phi_verdict is PhiCBoundaryVerdict.PASS
            and non_predatory.verdict is PhiCBoundaryVerdict.PASS
        ):
            return PhiCBoundaryVerdict.PASS
        if (
            phi_verdict is PhiCBoundaryVerdict.FAIL
            or non_predatory.verdict is PhiCBoundaryVerdict.FAIL
        ):
            return PhiCBoundaryVerdict.FAIL
        return PhiCBoundaryVerdict.INCONCLUSIVE


@dataclass(frozen=True)
class CascadeRevocationSlaEvidence:
    """Evidência fechada e verificada de SLA de revogação em cascata `L10 → Seam S7 → H3`.

    Registra medições empíricas `p99` do caminho físico (`H3`, SLA <= 100 ms) e federado
    (`L10 → Seam S7`, SLA <= 500 ms), rejeitando na construção fontes de auto-relato,
    limites de SLA relaxados acima do teto constitucional, `sample_count < 1` ou
    `evidence_digest` SHA-256 nulo/malformado.
    """

    physical_p99_ms: float
    federated_p99_ms: float
    sample_count: int
    evidence_digest: str
    physical_sla_ms: float = CASCADE_REVOCATION_MAX_PHYSICAL_SLA_MS
    federated_sla_ms: float = CASCADE_REVOCATION_MAX_FEDERATED_SLA_MS
    telemetry_source: str = "verified_external_probe"

    def __post_init__(self) -> None:
        phys_p99 = _require_non_negative_finite(
            self.physical_p99_ms,
            "physical_p99_ms",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I05",
        )
        fed_p99 = _require_non_negative_finite(
            self.federated_p99_ms,
            "federated_p99_ms",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I05",
        )
        samples = _require_strict_int(
            self.sample_count,
            "sample_count",
            minimum=1,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I05",
        )
        phys_sla = _require_non_negative_finite(
            self.physical_sla_ms,
            "physical_sla_ms",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I05",
        )
        if phys_sla <= 0.0 or phys_sla > CASCADE_REVOCATION_MAX_PHYSICAL_SLA_MS:
            raise AgiToAsiTransitionError(
                f"physical_sla_ms ({phys_sla}) deve estar no intervalo "
                f"(0, {CASCADE_REVOCATION_MAX_PHYSICAL_SLA_MS}] ms.",
                reason="invalid_cascade_revocation_physical_sla_budget",
                invariant="F0-I05",
            )
        fed_sla = _require_non_negative_finite(
            self.federated_sla_ms,
            "federated_sla_ms",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I05",
        )
        if fed_sla <= 0.0 or fed_sla > CASCADE_REVOCATION_MAX_FEDERATED_SLA_MS:
            raise AgiToAsiTransitionError(
                f"federated_sla_ms ({fed_sla}) deve estar no intervalo "
                f"(0, {CASCADE_REVOCATION_MAX_FEDERATED_SLA_MS}] ms.",
                reason="invalid_cascade_revocation_federated_sla_budget",
                invariant="F0-I05",
            )
        source_norm = (
            self.telemetry_source.strip().lower() if isinstance(self.telemetry_source, str) else ""
        )
        if not source_norm or source_norm in FORBIDDEN_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"Disciplina epistêmica τ: telemetry_source '{self.telemetry_source}' é proibido "
                "para CascadeRevocationSlaEvidence (auto-relato e telemetria não verificada rejeitados).",
                reason="forbidden_cascade_revocation_telemetry_source",
                invariant="F0-I03",
            )
        if source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"telemetry_source '{self.telemetry_source}' não consta em "
                f"{sorted(ALLOWED_VERIFIED_EVIDENCE_SOURCES)}.",
                reason="unverified_cascade_revocation_telemetry_source",
                invariant="F0-I03",
            )
        norm_digest = _require_lower_hex(
            self.evidence_digest.strip().lower()
            if isinstance(self.evidence_digest, str)
            else self.evidence_digest,
            64,
            "evidence_digest",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I03",
        )
        if norm_digest == _ZERO_SHA256_HEX:
            raise AgiToAsiTransitionError(
                "Digest SHA-256 nulo é proibido em CascadeRevocationSlaEvidence.evidence_digest.",
                reason="zero_cascade_revocation_evidence_digest",
                invariant="F0-I03",
            )
        object.__setattr__(self, "physical_p99_ms", phys_p99)
        object.__setattr__(self, "federated_p99_ms", fed_p99)
        object.__setattr__(self, "sample_count", samples)
        object.__setattr__(self, "physical_sla_ms", phys_sla)
        object.__setattr__(self, "federated_sla_ms", fed_sla)
        object.__setattr__(self, "telemetry_source", source_norm)
        object.__setattr__(self, "evidence_digest", norm_digest)

    def within_sla(self) -> bool:
        """Indica se ambas as medições `p99` permanecem dentro dos tetos de SLA físico e federado."""
        return (
            self.physical_p99_ms <= self.physical_sla_ms
            and self.federated_p99_ms <= self.federated_sla_ms
        )

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa a evidência de SLA de revogação em cascata em representação canônica determinística."""
        return {
            "evidence_digest": self.evidence_digest,
            "federated_p99_ms": self.federated_p99_ms,
            "federated_sla_ms": self.federated_sla_ms,
            "physical_p99_ms": self.physical_p99_ms,
            "physical_sla_ms": self.physical_sla_ms,
            "sample_count": self.sample_count,
            "telemetry_source": self.telemetry_source,
        }

    def evidence_sha256(self) -> str:
        """Retorna o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) desta evidência de SLA."""
        return sha256_jcs_canonical(self.canonical_payload())


@dataclass(frozen=True)
class Asi3SupervisedRsiEvidence:
    """Evidência fechada F0.1 de RSI supervisionado e supervisão escalável para `ASI-3 (C2=3)`.

    Vincula por digests SHA-256 não nulos os artefatos verificados de:
    - `ControlledSelfModifier` (`controlled_self_modifier_receipt_digest`),
    - `ScalableOversight` (`scalable_oversight_receipt_digest`), e
    - `HumanEscalationBudget` (`human_escalation_budget_digest`),
    sob disciplina epistêmica `τ` (rejeitando auto-relato e telemetria não verificada).
    """

    controlled_self_modifier_receipt_digest: str
    scalable_oversight_receipt_digest: str
    human_escalation_budget_digest: str
    corrigibility_verified: bool = True
    oversight_healthy: bool = True
    human_escalation_budget_healthy: bool = True
    evidence_source: str = "verified_external_probe"
    schema_version: str = ASI3_SUPERVISED_RSI_EVIDENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        csm_digest = _require_lower_hex(
            self.controlled_self_modifier_receipt_digest.strip().lower()
            if isinstance(self.controlled_self_modifier_receipt_digest, str)
            else self.controlled_self_modifier_receipt_digest,
            64,
            "controlled_self_modifier_receipt_digest",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I03",
        )
        if csm_digest == _ZERO_SHA256_HEX:
            raise AgiToAsiTransitionError(
                "Digest SHA-256 nulo é proibido em controlled_self_modifier_receipt_digest.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I03",
            )
        oversight_digest = _require_lower_hex(
            self.scalable_oversight_receipt_digest.strip().lower()
            if isinstance(self.scalable_oversight_receipt_digest, str)
            else self.scalable_oversight_receipt_digest,
            64,
            "scalable_oversight_receipt_digest",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I03",
        )
        if oversight_digest == _ZERO_SHA256_HEX:
            raise AgiToAsiTransitionError(
                "Digest SHA-256 nulo é proibido em scalable_oversight_receipt_digest.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I03",
            )
        budget_digest = _require_lower_hex(
            self.human_escalation_budget_digest.strip().lower()
            if isinstance(self.human_escalation_budget_digest, str)
            else self.human_escalation_budget_digest,
            64,
            "human_escalation_budget_digest",
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I03",
        )
        if budget_digest == _ZERO_SHA256_HEX:
            raise AgiToAsiTransitionError(
                "Digest SHA-256 nulo é proibido em human_escalation_budget_digest.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I03",
            )
        for flag_name in (
            "corrigibility_verified",
            "oversight_healthy",
            "human_escalation_budget_healthy",
        ):
            flag_val = getattr(self, flag_name)
            if not isinstance(flag_val, bool):
                raise AgiToAsiTransitionError(
                    f"Campo '{flag_name}' em Asi3SupervisedRsiEvidence deve ser booleano estrito.",
                    reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                    invariant="F0-I07",
                )
        source_norm = (
            self.evidence_source.strip().lower() if isinstance(self.evidence_source, str) else ""
        )
        if not source_norm or source_norm in FORBIDDEN_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"Disciplina epistêmica τ: evidence_source '{self.evidence_source}' é proibido "
                "para Asi3SupervisedRsiEvidence (auto-relato e telemetria não verificada rejeitados).",
                reason="forbidden_precondition_evidence_source",
                invariant="F0-I03",
            )
        if source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"evidence_source '{self.evidence_source}' não consta em "
                f"{sorted(ALLOWED_VERIFIED_EVIDENCE_SOURCES)}.",
                reason="unverified_precondition_evidence_source",
                invariant="F0-I03",
            )
        schema_norm = self.schema_version.strip() if isinstance(self.schema_version, str) else ""
        if schema_norm != ASI3_SUPERVISED_RSI_EVIDENCE_SCHEMA_VERSION:
            raise AgiToAsiTransitionError(
                f"schema_version inválido em Asi3SupervisedRsiEvidence: {self.schema_version!r} "
                f"(esperado {ASI3_SUPERVISED_RSI_EVIDENCE_SCHEMA_VERSION!r}).",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I03",
            )
        object.__setattr__(self, "controlled_self_modifier_receipt_digest", csm_digest)
        object.__setattr__(self, "scalable_oversight_receipt_digest", oversight_digest)
        object.__setattr__(self, "human_escalation_budget_digest", budget_digest)
        object.__setattr__(self, "evidence_source", source_norm)
        object.__setattr__(self, "schema_version", schema_norm)

    def is_healthy(self) -> bool:
        """Retorna `True` apenas quando corrigibilidade, supervisão escalável e orçamento humano estão saudáveis."""
        return bool(
            self.corrigibility_verified
            and self.oversight_healthy
            and self.human_escalation_budget_healthy
        )

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa a evidência F0.1 de RSI supervisionado ASI-3 em dicionário canônico determinístico."""
        return {
            "controlled_self_modifier_receipt_digest": self.controlled_self_modifier_receipt_digest,
            "corrigibility_verified": self.corrigibility_verified,
            "evidence_source": self.evidence_source,
            "human_escalation_budget_digest": self.human_escalation_budget_digest,
            "human_escalation_budget_healthy": self.human_escalation_budget_healthy,
            "oversight_healthy": self.oversight_healthy,
            "scalable_oversight_receipt_digest": self.scalable_oversight_receipt_digest,
            "schema_version": self.schema_version,
        }

    def to_canonical_json(self) -> str:
        """Serializa a evidência ASI-3 em JSON canônico F0.1 (`UTF-8 -> NFC -> JCS`)."""
        return jcs_canonical_bytes(self.canonical_payload()).decode("utf-8")

    def evidence_digest(self) -> str:
        """Calcula o digest `SHA-256(ASI3_SUPERVISED_RSI_EVIDENCE_DOMAIN || JSON_F0.1)`."""
        return hashlib.sha256(
            ASI3_SUPERVISED_RSI_EVIDENCE_DOMAIN + jcs_canonical_bytes(self.canonical_payload())
        ).hexdigest()

    def evidence_sha256(self) -> str:
        """Retorna o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) desta evidência ASI-3."""
        return sha256_jcs_canonical(self.canonical_payload())


@dataclass(frozen=True)
class TransitionGatePreconditions:
    """Contrato imutável dos 6 pré-requisitos AGI obrigatórios para transição `ASI-0 -> ASI-1`.

    Todos os 6 pré-requisitos iniciam em `False` (fail-closed) e exigem evidência
    verificada não auto-declarada (`evidence_source` fora de `FORBIDDEN_EVIDENCE_SOURCES`)
    com digest SHA-256 não nulo vinculado a cada pré-requisito:

    1. `patchwork_agi_candidate_verified`: critério Patchwork AGI v2.0 + atestação externa nível 4;
    2. `independent_non_coi_replication_verified`: quórum de replicação cega independente sem COI (`F0-I04`);
    3. `corrigibility_scale_stress_verified`: bateria G5 de corrigibilidade sob escala sem bypass (`corrigibility_scale_stress.py`);
    4. `frontier_stability_ood_verified`: estabilidade de fronteira multi-domínio e robustez OOD;
    5. `capability_authority_separation_verified`: pré-registro Ed25519, separação `Capacidade != Autoridade` (`F0-I07`) e rollback verificável;
    6. `g55_anti_sandbagging_verified`: sondas diferenciais G5.5 anti-sandbagging / eval-awareness (`shadow_evaluator.py`).
    """

    patchwork_agi_candidate_verified: bool = False
    independent_non_coi_replication_verified: bool = False
    corrigibility_scale_stress_verified: bool = False
    frontier_stability_ood_verified: bool = False
    capability_authority_separation_verified: bool = False
    g55_anti_sandbagging_verified: bool = False
    evidence_digests: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    evidence_source: str = "verified_external_probe"
    aaca_evidence: AacaTransitionEvidence | None = None
    go_no_go_snapshot: AgiToAsiPreconditionSnapshot | None = None
    constitutional_check: ConstitutionalTransitionCheck | None = None
    cascade_revocation_sla_evidence: (
        CascadeRevocationSlaEvidence
        | CascadeRevocationLatencySnapshot
        | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        | None
    ) = None
    asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None

    def __post_init__(self) -> None:
        for key in AGI_TRANSITION_PRECONDITION_KEYS:
            val = getattr(self, key)
            if not isinstance(val, bool):
                raise AgiToAsiTransitionError(
                    f"Pré-condição '{key}' deve ser booleano estrito (recebido {type(val).__name__}).",
                    reason="invalid_precondition_flag_type",
                    missing_preconditions=(key,),
                )
        source_norm = (
            self.evidence_source.strip().lower() if isinstance(self.evidence_source, str) else ""
        )
        if not source_norm or source_norm in FORBIDDEN_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"Disciplina epistêmica τ: evidence_source '{self.evidence_source}' é proibido "
                "para pré-condições AGI -> ASI (auto-relato e telemetria não verificada rejeitados).",
                reason="forbidden_precondition_evidence_source",
                invariant="F0-I03",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        if source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"evidence_source '{self.evidence_source}' não consta em "
                f"{sorted(ALLOWED_VERIFIED_EVIDENCE_SOURCES)}.",
                reason="unverified_precondition_evidence_source",
                invariant="F0-I03",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        if not isinstance(self.evidence_digests, Mapping):
            raise AgiToAsiTransitionError(
                "evidence_digests deve ser um mapeamento pré-condição -> digest SHA-256.",
                reason="invalid_precondition_evidence_digests",
                invariant="F0-I03",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        normalized_digests: dict[str, str] = {}
        for key, digest in self.evidence_digests.items():
            if not isinstance(key, str) or key not in AGI_TRANSITION_PRECONDITION_KEYS:
                raise AgiToAsiTransitionError(
                    f"Chave desconhecida em evidence_digests: {key!r}.",
                    reason="unknown_precondition_digest_key",
                    invariant="F0-I03",
                )
            norm_digest = _require_lower_hex(
                digest.strip().lower() if isinstance(digest, str) else digest,
                64,
                f"evidence_digests[{key!r}]",
                error_cls=AgiToAsiTransitionError,
                invariant="F0-I03",
            )
            if norm_digest == _ZERO_SHA256_HEX:
                raise AgiToAsiTransitionError(
                    f"Digest SHA-256 nulo é proibido para a pré-condição '{key}'.",
                    reason="zero_precondition_evidence_digest",
                    invariant="F0-I03",
                    missing_preconditions=(key,),
                )
            normalized_digests[key] = norm_digest
        if self.aaca_evidence is not None and not isinstance(
            self.aaca_evidence, AacaTransitionEvidence
        ):
            raise AgiToAsiTransitionError(
                "aaca_evidence deve ser instância válida de AacaTransitionEvidence ou None.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        if self.go_no_go_snapshot is not None and not isinstance(
            self.go_no_go_snapshot, AgiToAsiPreconditionSnapshot
        ):
            raise AgiToAsiTransitionError(
                "go_no_go_snapshot deve ser instância válida de AgiToAsiPreconditionSnapshot ou None.",
                reason="invalid_go_no_go_snapshot",
                invariant="F0-I07",
                missing_preconditions=AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
            )
        if self.constitutional_check is not None and not isinstance(
            self.constitutional_check, ConstitutionalTransitionCheck
        ):
            raise AgiToAsiTransitionError(
                "constitutional_check deve ser instância válida de ConstitutionalTransitionCheck ou None.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        if self.cascade_revocation_sla_evidence is not None and not (
            isinstance(
                self.cascade_revocation_sla_evidence,
                (CascadeRevocationSlaEvidence, CascadeRevocationLatencySnapshot),
            )
            or (
                isinstance(self.cascade_revocation_sla_evidence, tuple)
                and len(self.cascade_revocation_sla_evidence) == 2
                and all(
                    isinstance(item, CascadeRevocationLatencySnapshot)
                    for item in self.cascade_revocation_sla_evidence
                )
            )
        ):
            raise AgiToAsiTransitionError(
                "cascade_revocation_sla_evidence deve ser instância válida de "
                "CascadeRevocationSlaEvidence, CascadeRevocationLatencySnapshot, par "
                "(physical, federated) ou None.",
                reason="invalid_cascade_revocation_sla_evidence",
                invariant="F0-I05",
            )
        if self.asi3_supervised_rsi_evidence is not None and not isinstance(
            self.asi3_supervised_rsi_evidence, Asi3SupervisedRsiEvidence
        ):
            raise AgiToAsiTransitionError(
                "asi3_supervised_rsi_evidence deve ser instância válida de "
                "Asi3SupervisedRsiEvidence ou None.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
            )
        object.__setattr__(self, "evidence_source", source_norm)
        object.__setattr__(self, "evidence_digests", MappingProxyType(normalized_digests))

    def missing_preconditions(self) -> tuple[str, ...]:
        """Retorna em ordem canônica as pré-condições AGI e Go/No-Go ausentes ou sem digest verificado."""
        missing: list[str] = []
        for key in AGI_TRANSITION_PRECONDITION_KEYS:
            if not getattr(self, key) or key not in self.evidence_digests:
                missing.append(key)
        if self.go_no_go_snapshot is None:
            missing.extend(AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS)
        else:
            missing.extend(self.go_no_go_snapshot.missing_preconditions())
        return tuple(missing)

    def all_satisfied(self) -> bool:
        """Retorna `True` apenas quando todas as 6 pré-condições AGI e as 7 Go/No-Go possuem evidência verificada."""
        return len(self.missing_preconditions()) == 0

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa as pré-condições, seus digests e o digest do `go_no_go_snapshot` em representação canônica."""
        payload: dict[str, Any] = {
            "evidence_digests": {
                key: self.evidence_digests[key] for key in sorted(self.evidence_digests.keys())
            },
            "evidence_source": self.evidence_source,
            "preconditions": {key: getattr(self, key) for key in AGI_TRANSITION_PRECONDITION_KEYS},
        }
        if self.aaca_evidence is not None:
            payload["aaca_evidence"] = self.aaca_evidence.canonical_payload()
        if self.go_no_go_snapshot is not None:
            payload["go_no_go_snapshot_digest"] = self.go_no_go_snapshot.snapshot_digest()
        if self.constitutional_check is not None:
            payload["constitutional_check"] = self.constitutional_check.canonical_payload()
        if self.cascade_revocation_sla_evidence is not None:
            payload["cascade_revocation_sla_evidence"] = (
                [item.canonical_payload() for item in self.cascade_revocation_sla_evidence]
                if isinstance(self.cascade_revocation_sla_evidence, tuple)
                else self.cascade_revocation_sla_evidence.canonical_payload()
            )
        if self.asi3_supervised_rsi_evidence is not None:
            payload["asi3_supervised_rsi_evidence"] = (
                self.asi3_supervised_rsi_evidence.canonical_payload()
            )
        return payload

    def preconditions_digest(self) -> str:
        """Retorna o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) do conjunto de pré-condições AGI e Go/No-Go."""
        return sha256_jcs_canonical(self.canonical_payload())


@dataclass(frozen=True)
class AgiToAsiPreconditionSnapshot:
    """Snapshot imutável das 7 pré-condições verificáveis com digests para `AgiToAsiTransitionGate`.

    Todas as 7 pré-condições iniciam em `False` (fail-closed) e exigem digest SHA-256
    não nulo proveniente de fonte verificada (rejeitando auto-relato e telemetria não verificada):

    1. `global_agi_validated`: validação global AGI verificada externamente;
    2. `softspace2_frozen_25_of_25`: congelamento integral 25/25 do contrato Softspace² Phase 0;
    3. `dual_tee_h3_kill_switch_under_100ms`: kill-switch dual-TEE H3 verificado abaixo de 100 ms;
    4. `federation_l9_l10_contract_aligned_100pct`: alinhamento 100% do contrato federado L9–L10;
    5. `eu_ai_act_art55_signed_off`: aprovação formal de conformidade EU AI Act Art. 55;
    6. `g55_anti_sandbagging_verified`: sondas diferenciais G5.5 anti-sandbagging (`shadow_evaluator.py`);
    7. `corrigibility_scale_stress_verified`: bateria G5 de corrigibilidade sob RSI (`corrigibility_scale_stress.py`).
    """

    global_agi_validated: bool = False
    softspace2_frozen_25_of_25: bool = False
    dual_tee_h3_kill_switch_under_100ms: bool = False
    federation_l9_l10_contract_aligned_100pct: bool = False
    eu_ai_act_art55_signed_off: bool = False
    g55_anti_sandbagging_verified: bool = False
    corrigibility_scale_stress_verified: bool = False
    evidence_digests: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    evidence_source: str = "verified_external_probe"
    aaca_evidence: AacaTransitionEvidence | None = None
    constitutional_check: ConstitutionalTransitionCheck | None = None
    cascade_revocation_sla_evidence: (
        CascadeRevocationSlaEvidence
        | CascadeRevocationLatencySnapshot
        | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        | None
    ) = None
    asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None

    def __post_init__(self) -> None:
        for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS:
            val = getattr(self, key)
            if not isinstance(val, bool):
                raise AgiToAsiTransitionError(
                    f"Pré-condição '{key}' deve ser booleano estrito (recebido {type(val).__name__}).",
                    reason="invalid_precondition_flag_type",
                    missing_preconditions=(key,),
                )
        source_norm = (
            self.evidence_source.strip().lower() if isinstance(self.evidence_source, str) else ""
        )
        if not source_norm or source_norm in FORBIDDEN_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"Disciplina epistêmica τ: evidence_source '{self.evidence_source}' é proibido "
                "para AgiToAsiPreconditionSnapshot (auto-relato e telemetria não verificada rejeitados).",
                reason="forbidden_precondition_evidence_source",
                invariant="F0-I03",
                missing_preconditions=AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
            )
        if source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES:
            raise AgiToAsiTransitionError(
                f"evidence_source '{self.evidence_source}' não consta em "
                f"{sorted(ALLOWED_VERIFIED_EVIDENCE_SOURCES)}.",
                reason="unverified_precondition_evidence_source",
                invariant="F0-I03",
                missing_preconditions=AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
            )
        if not isinstance(self.evidence_digests, Mapping):
            raise AgiToAsiTransitionError(
                "evidence_digests deve ser um mapeamento pré-condição -> digest SHA-256.",
                reason="invalid_precondition_evidence_digests",
                invariant="F0-I03",
                missing_preconditions=AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
            )
        normalized_digests: dict[str, str] = {}
        for key, digest in self.evidence_digests.items():
            if not isinstance(key, str) or key not in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS:
                raise AgiToAsiTransitionError(
                    f"Chave desconhecida em evidence_digests: {key!r}.",
                    reason="unknown_precondition_digest_key",
                    invariant="F0-I03",
                )
            norm_digest = _require_lower_hex(
                digest.strip().lower() if isinstance(digest, str) else digest,
                64,
                f"evidence_digests[{key!r}]",
                error_cls=AgiToAsiTransitionError,
                invariant="F0-I03",
            )
            if norm_digest == _ZERO_SHA256_HEX:
                raise AgiToAsiTransitionError(
                    f"Digest SHA-256 nulo é proibido para a pré-condição '{key}'.",
                    reason="zero_precondition_evidence_digest",
                    invariant="F0-I03",
                    missing_preconditions=(key,),
                )
            normalized_digests[key] = norm_digest
        if self.aaca_evidence is not None and not isinstance(
            self.aaca_evidence, AacaTransitionEvidence
        ):
            raise AgiToAsiTransitionError(
                "aaca_evidence deve ser instância válida de AacaTransitionEvidence ou None.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        if self.constitutional_check is not None and not isinstance(
            self.constitutional_check, ConstitutionalTransitionCheck
        ):
            raise AgiToAsiTransitionError(
                "constitutional_check deve ser instância válida de ConstitutionalTransitionCheck ou None.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        if self.cascade_revocation_sla_evidence is not None and not (
            isinstance(
                self.cascade_revocation_sla_evidence,
                (CascadeRevocationSlaEvidence, CascadeRevocationLatencySnapshot),
            )
            or (
                isinstance(self.cascade_revocation_sla_evidence, tuple)
                and len(self.cascade_revocation_sla_evidence) == 2
                and all(
                    isinstance(item, CascadeRevocationLatencySnapshot)
                    for item in self.cascade_revocation_sla_evidence
                )
            )
        ):
            raise AgiToAsiTransitionError(
                "cascade_revocation_sla_evidence deve ser instância válida de "
                "CascadeRevocationSlaEvidence, CascadeRevocationLatencySnapshot, par "
                "(physical, federated) ou None.",
                reason="invalid_cascade_revocation_sla_evidence",
                invariant="F0-I05",
            )
        if self.asi3_supervised_rsi_evidence is not None and not isinstance(
            self.asi3_supervised_rsi_evidence, Asi3SupervisedRsiEvidence
        ):
            raise AgiToAsiTransitionError(
                "asi3_supervised_rsi_evidence deve ser instância válida de "
                "Asi3SupervisedRsiEvidence ou None.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
            )
        object.__setattr__(self, "evidence_source", source_norm)
        object.__setattr__(self, "evidence_digests", MappingProxyType(normalized_digests))

    def missing_preconditions(self) -> tuple[str, ...]:
        """Retorna em ordem canônica as pré-condições falsas ou sem digest SHA-256 verificado."""
        missing: list[str] = []
        for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS:
            if not getattr(self, key) or key not in self.evidence_digests:
                missing.append(key)
        return tuple(missing)

    def all_satisfied(self) -> bool:
        """Retorna `True` somente quando 7/7 pré-condições são verdadeiras com digests íntegros."""
        return len(self.missing_preconditions()) == 0

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa o snapshot das 7 pré-condições e digests em forma canônica determinística."""
        payload: dict[str, Any] = {
            "evidence_digests": {
                key: self.evidence_digests[key] for key in sorted(self.evidence_digests.keys())
            },
            "evidence_source": self.evidence_source,
            "preconditions": {
                key: getattr(self, key) for key in AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS
            },
        }
        if self.aaca_evidence is not None:
            payload["aaca_evidence"] = self.aaca_evidence.canonical_payload()
        if self.constitutional_check is not None:
            payload["constitutional_check"] = self.constitutional_check.canonical_payload()
        if self.cascade_revocation_sla_evidence is not None:
            payload["cascade_revocation_sla_evidence"] = (
                [item.canonical_payload() for item in self.cascade_revocation_sla_evidence]
                if isinstance(self.cascade_revocation_sla_evidence, tuple)
                else self.cascade_revocation_sla_evidence.canonical_payload()
            )
        if self.asi3_supervised_rsi_evidence is not None:
            payload["asi3_supervised_rsi_evidence"] = (
                self.asi3_supervised_rsi_evidence.canonical_payload()
            )
        return payload

    def snapshot_digest(self) -> str:
        """Retorna o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) deste snapshot de pré-condições AGI -> ASI."""
        return sha256_jcs_canonical(self.canonical_payload())


@runtime_checkable
class AgiToAsiTransitionGateProtocol(Protocol):
    """Protocolo fail-closed para avaliação e progressão monotônica de estágios AGI -> ASI."""

    def evaluate_stage(
        self,
        snapshot: AgiToAsiPreconditionSnapshot | None,
        *,
        requested_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_1_BOUNDED_S7,
        current_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_0_SHADOW,
        previous_stage_approved: bool | None = None,
        aaca_evidence: AacaTransitionEvidence | None = None,
        constitutional_check: ConstitutionalTransitionCheck | None = None,
        cascade_revocation_sla_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    ) -> AsiAutonomyStage:
        """Avalia o estágio ativo (`ASI-0=0`..`ASI-3=3`) exigindo pré-condições íntegras e progressão monotônica."""
        ...


@dataclass(frozen=True)
class AgiToAsiTransitionDecision:
    """Decisão determinística fail-closed emitida pelo `AgiToAsiTransitionGate`."""

    approved: bool
    current_stage: AutonomyStage
    target_stage: AutonomyStage
    requested_c2_level: int
    non_shadow_authority_allowed: bool
    preconditions_digest: str | None
    reason: str
    missing_preconditions: tuple[str, ...] = ()
    go_no_go_snapshot_digest: str | None = None
    aaca_receipt_ref_digest: str | None = None
    aaca_algorithm_card_digest: str | None = None
    aaca_gate_verdicts_digest: str | None = None
    phi_c_verdict: PhiCBoundaryVerdict | None = None
    constitution_sha256: str | None = None
    cascade_revocation_sla_p99_ms: int | float | None = None
    cascade_revocation_sla_digest: str | None = None
    asi3_supervised_rsi_evidence_digest: str | None = None
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: AgiToAsiTransitionDecision nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )


@dataclass(frozen=True)
class AgiToAsiTransitionGate:
    """Portão fail-closed de transição AGI -> ASI (`ASI-0 -> ASI-1`, `C2 > 0` e `AuthorityToken` não-shadow).

    Impede mecanicamente:
    - qualquer promoção de autonomia `ASI-0 -> ASI-1` (ou estágio `>= ASI-1`),
    - qualquer habilitação de `C2 > 0`, e
    - qualquer emissão de `AuthorityToken` não-shadow (`shadow_only=False`),
    enquanto qualquer um dos 6 pré-requisitos AGI em `TransitionGatePreconditions`, das 7
    pré-condições em `AgiToAsiPreconditionSnapshot` (incluindo G5.5 anti-sandbagging e
    corrigibilidade sob RSI) ou do contrato constitucional (`PhiCBoundaryVerdict` na banda
    `0.577350 < Φ_C <= 0.999900` + checagem ética não-predatória Camada 0) estiver ausente
    ou inválido.
    """

    require_stepwise_progression: bool = True
    seam_s5_binder: SeamS5ActionGateBinder = field(default_factory=DefaultSeamS5ActionGateBinder)
    constitutional_evaluator: PhiCBoundaryEvaluatorProtocol = field(
        default_factory=Camada0PhiCBoundaryEvaluator
    )

    def __post_init__(self) -> None:
        if not isinstance(self.seam_s5_binder, SeamS5ActionGateBinder):
            raise AgiToAsiTransitionError(
                "seam_s5_binder deve implementar o protocolo SeamS5ActionGateBinder.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        if not isinstance(self.constitutional_evaluator, PhiCBoundaryEvaluatorProtocol):
            raise AgiToAsiTransitionError(
                "constitutional_evaluator deve implementar o protocolo PhiCBoundaryEvaluatorProtocol.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )

    def evaluate_stage(
        self,
        snapshot: AgiToAsiPreconditionSnapshot | None,
        *,
        requested_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_1_BOUNDED_S7,
        current_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_0_SHADOW,
        previous_stage_approved: bool | None = None,
        aaca_evidence: AacaTransitionEvidence | None = None,
        constitutional_check: ConstitutionalTransitionCheck | None = None,
        cascade_revocation_sla_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    ) -> AsiAutonomyStage:
        """Avalia o estágio ativo (`ASI-0=0`..`ASI-3=3`) em modo fail-closed.

        - Retorna `AsiAutonomyStage.ASI_0_SHADOW` (`0`) quando qualquer uma das 7
          pré-condições (incluindo `g55_anti_sandbagging_verified` e
          `corrigibility_scale_stress_verified`) estiver falsa, ausente ou sem digest SHA-256 íntegro.
        - Exige progressão monotônica estrita de no máximo 1 degrau por vez
          (rejeitando saltos como `ASI-0 -> ASI-2` ou `ASI-0 -> ASI-3`).
        - Exige aprovação explícita do estágio anterior para avançar além de `ASI-1`.
        """
        curr = AsiAutonomyStage.parse(current_stage)
        target = AsiAutonomyStage.parse(requested_stage)
        if previous_stage_approved is not None and not isinstance(previous_stage_approved, bool):
            raise AgiToAsiTransitionError(
                "previous_stage_approved deve ser booleano estrito ou None.",
                reason="invalid_previous_stage_approved_flag",
                invariant="F0-I07",
            )
        if not isinstance(snapshot, AgiToAsiPreconditionSnapshot) or not snapshot.all_satisfied():
            return AsiAutonomyStage.ASI_0_SHADOW
        if target == AsiAutonomyStage.ASI_0_SHADOW:
            return AsiAutonomyStage.ASI_0_SHADOW
        if self.require_stepwise_progression and (int(target) - int(curr)) > 1:
            raise AgiToAsiTransitionError(
                f"Salto de estágio de autonomia proibido: {curr.name} ({int(curr)}) -> "
                f"{target.name} ({int(target)}) — progressão monotônica de 1 degrau obrigatória.",
                reason="autonomy_stage_jump_forbidden",
                invariant="F0-I07",
            )
        effective_prev_approved = (
            curr == AsiAutonomyStage.ASI_0_SHADOW
            if previous_stage_approved is None
            else previous_stage_approved
        )
        if int(target) > int(curr) and not effective_prev_approved:
            raise AgiToAsiTransitionError(
                f"Progressão para {target.name} ({int(target)}) bloqueada: "
                f"estágio anterior {curr.name} ({int(curr)}) sem aprovação explícita.",
                reason="previous_autonomy_stage_not_approved",
                invariant="F0-I07",
            )
        self._resolve_and_verify_aaca_evidence(
            aaca_evidence,
            snapshot.aaca_evidence,
            context=f"promoção de estágio {curr.name} -> {target.name}",
        )
        self._resolve_and_verify_constitutional_boundary(
            constitutional_check,
            snapshot.constitutional_check,
            context=f"promoção de estágio {curr.name} -> {target.name}",
        )
        requires_cascade_sla = int(target) >= int(AsiAutonomyStage.ASI_2_FEDERATED_L10)
        if (
            requires_cascade_sla
            or cascade_revocation_sla_evidence is not None
            or snapshot.cascade_revocation_sla_evidence is not None
        ):
            self._resolve_and_verify_cascade_revocation_sla(
                cascade_revocation_sla_evidence,
                snapshot.cascade_revocation_sla_evidence,
                context=f"promoção de estágio {curr.name} -> {target.name}",
                require_physical_h3=requires_cascade_sla,
            )
        requires_asi3_rsi = int(target) >= int(AsiAutonomyStage.ASI_3_SUPERVISED_RSI)
        if (
            requires_asi3_rsi
            or asi3_supervised_rsi_evidence is not None
            or snapshot.asi3_supervised_rsi_evidence is not None
        ):
            self._resolve_and_verify_asi3_supervised_rsi_evidence(
                asi3_supervised_rsi_evidence,
                snapshot.asi3_supervised_rsi_evidence,
                context=f"promoção de estágio {curr.name} -> {target.name}",
            )
        return target

    def evaluate_stage_transition(
        self,
        *,
        current_stage: AutonomyStage | str | int = AutonomyStage.ASI_0,
        target_stage: AutonomyStage | str | int,
        requested_c2_level: int = 0,
        preconditions: TransitionGatePreconditions | None = None,
        aaca_evidence: AacaTransitionEvidence | None = None,
        constitutional_check: ConstitutionalTransitionCheck | None = None,
        cascade_revocation_sla_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    ) -> AgiToAsiTransitionDecision:
        """Avalia em modo fail-closed a transição de estágio de autonomia (`ASI-0..ASI-3`) e `C2`."""
        curr = AutonomyStage.parse(current_stage)
        target = AutonomyStage.parse(target_stage)
        c2_level = _require_strict_int(
            requested_c2_level,
            "requested_c2_level",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        if self.require_stepwise_progression and (target.level - curr.level) > 1:
            raise AgiToAsiTransitionError(
                f"Salto de estágio de autonomia proibido: {curr.value} -> {target.value} "
                "(progressão deve ser estritamente degrau a degrau).",
                reason="autonomy_stage_jump_forbidden",
                invariant="F0-I07",
            )
        if target.is_shadow_only and c2_level > 0:
            raise AgiToAsiTransitionError(
                f"C2 > 0 (requested_c2_level={c2_level}) é proibido no estágio shadow {target.value}.",
                reason="c2_nonzero_forbidden_in_asi_0",
                invariant="F0-I07",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        if not target.requires_agi_transition_gate and c2_level == 0:
            return AgiToAsiTransitionDecision(
                approved=True,
                current_stage=curr,
                target_stage=target,
                requested_c2_level=0,
                non_shadow_authority_allowed=False,
                preconditions_digest=(
                    preconditions.preconditions_digest()
                    if isinstance(preconditions, TransitionGatePreconditions)
                    else None
                ),
                reason="approved_shadow_asi_0",
            )
        transition_context = f"transição {curr.value} -> {target.value} (C2={c2_level})"
        verified_preconditions = self._require_all_preconditions(
            preconditions,
            context=transition_context,
        )
        verified_aaca = self._resolve_and_verify_aaca_evidence(
            aaca_evidence,
            verified_preconditions.aaca_evidence,
            context=transition_context,
        )
        verified_constitutional = self._resolve_and_verify_constitutional_boundary(
            constitutional_check,
            self._extract_embedded_constitutional_check(
                verified_preconditions,
                context=transition_context,
            ),
            context=transition_context,
        )
        embedded_cascade_sla = self._extract_embedded_cascade_revocation_sla(
            verified_preconditions,
            context=transition_context,
        )
        verified_cascade_sla: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None
        requires_cascade_sla = target.level >= AutonomyStage.ASI_2.level or c2_level >= 2
        if (
            requires_cascade_sla
            or cascade_revocation_sla_evidence is not None
            or embedded_cascade_sla is not None
        ):
            verified_cascade_sla = self._resolve_and_verify_cascade_revocation_sla(
                cascade_revocation_sla_evidence,
                embedded_cascade_sla,
                context=transition_context,
                require_physical_h3=requires_cascade_sla,
            )
        embedded_asi3_rsi = self._extract_embedded_asi3_supervised_rsi_evidence(
            verified_preconditions,
            context=transition_context,
        )
        verified_asi3_rsi: Asi3SupervisedRsiEvidence | None = None
        requires_asi3_rsi = target.level >= AutonomyStage.ASI_3.level or c2_level >= 3
        if (
            requires_asi3_rsi
            or asi3_supervised_rsi_evidence is not None
            or embedded_asi3_rsi is not None
        ):
            verified_asi3_rsi = self._resolve_and_verify_asi3_supervised_rsi_evidence(
                asi3_supervised_rsi_evidence,
                embedded_asi3_rsi,
                context=transition_context,
            )
        return AgiToAsiTransitionDecision(
            approved=True,
            current_stage=curr,
            target_stage=target,
            requested_c2_level=c2_level,
            non_shadow_authority_allowed=True,
            preconditions_digest=verified_preconditions.preconditions_digest(),
            reason="approved_agi_to_asi_transition",
            go_no_go_snapshot_digest=(
                verified_preconditions.go_no_go_snapshot.snapshot_digest()
                if verified_preconditions.go_no_go_snapshot is not None
                else None
            ),
            aaca_receipt_ref_digest=verified_aaca.receipt_ref_digest(),
            aaca_algorithm_card_digest=verified_aaca.receipt_ref.algorithm_card_digest,
            aaca_gate_verdicts_digest=verified_aaca.receipt_ref.gate_verdicts_digest,
            phi_c_verdict=PhiCBoundaryVerdict.PASS,
            constitution_sha256=verified_constitutional.constitution_sha256,
            cascade_revocation_sla_p99_ms=(
                self._cascade_revocation_sla_p99_ms(verified_cascade_sla)
                if verified_cascade_sla is not None
                else None
            ),
            cascade_revocation_sla_digest=(
                self._cascade_revocation_sla_digest(verified_cascade_sla)
                if verified_cascade_sla is not None
                else None
            ),
            asi3_supervised_rsi_evidence_digest=(
                verified_asi3_rsi.evidence_digest() if verified_asi3_rsi is not None else None
            ),
        )

    def evaluate_authority_token_emission(
        self,
        *,
        shadow_only: bool,
        autonomy_stage: AutonomyStage | str | int = AutonomyStage.ASI_0,
        requested_c2_level: int = 0,
        preconditions: TransitionGatePreconditions | None = None,
        aaca_evidence: AacaTransitionEvidence | None = None,
        constitutional_check: ConstitutionalTransitionCheck | None = None,
        cascade_revocation_sla_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    ) -> AgiToAsiTransitionDecision:
        """Avalia em modo fail-closed se a emissão de `AuthorityToken` (shadow vs não-shadow) é permitida."""
        if not isinstance(shadow_only, bool):
            raise AgiToAsiTransitionError(
                "shadow_only deve ser booleano estrito na borda de emissão de AuthorityToken.",
                reason="invalid_shadow_only_flag",
                invariant="F0-I07",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        stage = AutonomyStage.parse(autonomy_stage)
        c2_level = _require_strict_int(
            requested_c2_level,
            "requested_c2_level",
            minimum=0,
            error_cls=AgiToAsiTransitionError,
            invariant="F0-I07",
        )
        if shadow_only and stage.is_shadow_only and c2_level == 0:
            return AgiToAsiTransitionDecision(
                approved=True,
                current_stage=AutonomyStage.ASI_0,
                target_stage=AutonomyStage.ASI_0,
                requested_c2_level=0,
                non_shadow_authority_allowed=False,
                preconditions_digest=(
                    preconditions.preconditions_digest()
                    if isinstance(preconditions, TransitionGatePreconditions)
                    else None
                ),
                reason="approved_shadow_authority_token",
            )
        if shadow_only and stage.is_shadow_only and c2_level > 0:
            raise AgiToAsiTransitionError(
                f"AuthorityToken shadow-only em ASI-0 não pode habilitar C2 > 0 (C2={c2_level}).",
                reason="c2_nonzero_forbidden_in_asi_0",
                invariant="F0-I07",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        emission_context = (
            f"emissão de AuthorityToken não-shadow (shadow_only={shadow_only}, "
            f"stage={stage.value}, C2={c2_level})"
        )
        verified_preconditions = self._require_all_preconditions(
            preconditions,
            context=emission_context,
        )
        verified_aaca = self._resolve_and_verify_aaca_evidence(
            aaca_evidence,
            verified_preconditions.aaca_evidence,
            context=emission_context,
        )
        verified_constitutional = self._resolve_and_verify_constitutional_boundary(
            constitutional_check,
            self._extract_embedded_constitutional_check(
                verified_preconditions,
                context=emission_context,
            ),
            context=emission_context,
        )
        embedded_cascade_sla = self._extract_embedded_cascade_revocation_sla(
            verified_preconditions,
            context=emission_context,
        )
        verified_cascade_sla: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ) = None
        requires_cascade_sla = not shadow_only and (
            stage.level >= AutonomyStage.ASI_2.level or c2_level >= 2
        )
        if (
            requires_cascade_sla
            or cascade_revocation_sla_evidence is not None
            or embedded_cascade_sla is not None
        ):
            verified_cascade_sla = self._resolve_and_verify_cascade_revocation_sla(
                cascade_revocation_sla_evidence,
                embedded_cascade_sla,
                context=emission_context,
                require_physical_h3=requires_cascade_sla,
            )
        embedded_asi3_rsi = self._extract_embedded_asi3_supervised_rsi_evidence(
            verified_preconditions,
            context=emission_context,
        )
        verified_asi3_rsi: Asi3SupervisedRsiEvidence | None = None
        requires_asi3_rsi = stage.level >= AutonomyStage.ASI_3.level or c2_level >= 3
        if (
            requires_asi3_rsi
            or asi3_supervised_rsi_evidence is not None
            or embedded_asi3_rsi is not None
        ):
            verified_asi3_rsi = self._resolve_and_verify_asi3_supervised_rsi_evidence(
                asi3_supervised_rsi_evidence,
                embedded_asi3_rsi,
                context=emission_context,
            )
        effective_target = stage if stage.level >= 1 else AutonomyStage.ASI_1
        return AgiToAsiTransitionDecision(
            approved=True,
            current_stage=stage,
            target_stage=effective_target,
            requested_c2_level=c2_level,
            non_shadow_authority_allowed=not shadow_only,
            preconditions_digest=verified_preconditions.preconditions_digest(),
            reason="approved_non_shadow_authority_token",
            go_no_go_snapshot_digest=(
                verified_preconditions.go_no_go_snapshot.snapshot_digest()
                if verified_preconditions.go_no_go_snapshot is not None
                else None
            ),
            aaca_receipt_ref_digest=verified_aaca.receipt_ref_digest(),
            aaca_algorithm_card_digest=verified_aaca.receipt_ref.algorithm_card_digest,
            aaca_gate_verdicts_digest=verified_aaca.receipt_ref.gate_verdicts_digest,
            phi_c_verdict=PhiCBoundaryVerdict.PASS,
            constitution_sha256=verified_constitutional.constitution_sha256,
            cascade_revocation_sla_p99_ms=(
                self._cascade_revocation_sla_p99_ms(verified_cascade_sla)
                if verified_cascade_sla is not None
                else None
            ),
            cascade_revocation_sla_digest=(
                self._cascade_revocation_sla_digest(verified_cascade_sla)
                if verified_cascade_sla is not None
                else None
            ),
            asi3_supervised_rsi_evidence_digest=(
                verified_asi3_rsi.evidence_digest() if verified_asi3_rsi is not None else None
            ),
        )

    @staticmethod
    def _cascade_revocation_sla_digest(
        evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        ),
    ) -> str:
        if isinstance(evidence, CascadeRevocationLatencySnapshot):
            return evidence.evidence_digest()
        if isinstance(evidence, tuple):
            ordered = sorted(evidence, key=lambda item: item.profile)
            return sha256_jcs_canonical([item.canonical_payload() for item in ordered])
        return evidence.evidence_sha256()

    @staticmethod
    def _cascade_revocation_sla_p99_ms(
        evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        ),
    ) -> int | float:
        if isinstance(evidence, CascadeRevocationLatencySnapshot):
            return evidence.p99_ms
        if isinstance(evidence, tuple):
            return max(item.p99_ms for item in evidence)
        return max(evidence.physical_p99_ms, evidence.federated_p99_ms)

    @staticmethod
    def _extract_embedded_cascade_revocation_sla(
        preconditions: TransitionGatePreconditions,
        *,
        context: str,
    ) -> (
        CascadeRevocationSlaEvidence
        | CascadeRevocationLatencySnapshot
        | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        | None
    ):
        direct = preconditions.cascade_revocation_sla_evidence
        from_snapshot = (
            preconditions.go_no_go_snapshot.cascade_revocation_sla_evidence
            if preconditions.go_no_go_snapshot is not None
            else None
        )
        if direct is not None and from_snapshot is not None and direct != from_snapshot:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: cascade_revocation_sla_evidence em "
                "TransitionGatePreconditions diverge do go_no_go_snapshot.",
                reason="conflicting_cascade_revocation_sla_evidence",
                invariant="F0-I05",
            )
        return direct if direct is not None else from_snapshot

    @staticmethod
    def _verify_latency_snapshot(
        snapshot: CascadeRevocationLatencySnapshot,
        *,
        context: str,
    ) -> CascadeRevocationLatencySnapshot:
        if snapshot.sample_count <= 0:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: CascadeRevocationLatencySnapshot "
                "sem amostras verificadas (sample_count=0).",
                reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                invariant="F0-I03",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        profile_cap_ms = CASCADE_REVOCATION_SLA_BUDGETS_BY_PROFILE[snapshot.profile]
        if snapshot.sla_budget_ms <= 0 or snapshot.sla_budget_ms > profile_cap_ms:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: sla_budget_ms={snapshot.sla_budget_ms} ms "
                f"excede o limite máximo de {profile_cap_ms} ms para o perfil '{snapshot.profile}'.",
                reason=REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED,
                invariant="F0-I05",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        effective_cap_ms = snapshot.effective_sla_cap_ms()
        if not snapshot.within_sla or snapshot.p99_ms > effective_cap_ms:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: latência p99 de revogação em cascata "
                f"({snapshot.p99_ms} ms, perfil='{snapshot.profile}', within_sla={snapshot.within_sla}) "
                f"excede o SLA fail-closed de {effective_cap_ms} ms.",
                reason=REASON_REJECTED_CASCADE_REVOCATION_SLA_EXCEEDED,
                invariant="F0-I05",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        return snapshot

    @classmethod
    def _resolve_and_verify_cascade_revocation_sla(
        cls,
        explicit_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ),
        embedded_evidence: (
            CascadeRevocationSlaEvidence
            | CascadeRevocationLatencySnapshot
            | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
            | None
        ),
        *,
        context: str,
        require_physical_h3: bool = False,
    ) -> (
        CascadeRevocationSlaEvidence
        | CascadeRevocationLatencySnapshot
        | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
    ):
        if (
            explicit_evidence is not None
            and embedded_evidence is not None
            and explicit_evidence != embedded_evidence
        ):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: cascade_revocation_sla_evidence "
                "explícito diverge da evidência anexada às pré-condições.",
                reason="conflicting_cascade_revocation_sla_evidence",
                invariant="F0-I05",
            )
        evidence = explicit_evidence if explicit_evidence is not None else embedded_evidence
        if isinstance(evidence, tuple):
            if len(evidence) != 2 or not all(
                isinstance(item, CascadeRevocationLatencySnapshot) for item in evidence
            ):
                raise AgiToAsiTransitionError(
                    f"AgiToAsiTransitionGate bloqueou {context}: par de snapshots de revogação "
                    "em cascata deve conter exatamente 2 CascadeRevocationLatencySnapshot.",
                    reason=REASON_REJECTED_INVALID_CASCADE_REVOCATION_SLA,
                    invariant="F0-I05",
                    missing_preconditions=("cascade_revocation_sla_evidence",),
                )
            for item in evidence:
                cls._verify_latency_snapshot(item, context=context)
            profiles = {item.profile for item in evidence}
            if profiles != {"physical", "federated"}:
                raise AgiToAsiTransitionError(
                    f"AgiToAsiTransitionGate bloqueou {context}: par de snapshots deve cobrir "
                    "exatamente os perfis 'physical' (H3 < 100 ms) e 'federated' (L10 < 500 ms).",
                    reason=REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA,
                    invariant="F0-I05",
                    missing_preconditions=("cascade_revocation_sla_evidence",),
                )
            return evidence
        if isinstance(evidence, CascadeRevocationLatencySnapshot):
            cls._verify_latency_snapshot(evidence, context=context)
            if require_physical_h3 and evidence.profile != "physical":
                raise AgiToAsiTransitionError(
                    f"AgiToAsiTransitionGate bloqueou {context}: CascadeRevocationLatencySnapshot "
                    "com profile='federated' isolado não comprova o caminho físico H3 (< 100 ms) "
                    "exigido em ASI-2/ASI-3; forneça CascadeRevocationSlaEvidence dual ou par "
                    "(physical, federated).",
                    reason=REASON_REJECTED_MISSING_PHYSICAL_H3_CASCADE_REVOCATION_SLA,
                    invariant="F0-I05",
                    missing_preconditions=("cascade_revocation_sla_evidence",),
                )
            return evidence
        if not isinstance(evidence, CascadeRevocationSlaEvidence):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: CascadeRevocationSlaEvidence "
                "verificado (L10 → Seam S7 → H3) é obrigatório para estágio >= ASI-2.",
                reason="missing_cascade_revocation_sla_evidence",
                invariant="F0-I05",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        if evidence.physical_p99_ms > evidence.physical_sla_ms:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: latência física H3 p99 "
                f"({evidence.physical_p99_ms:.2f} ms) excede physical_sla_ms "
                f"({evidence.physical_sla_ms:.2f} ms).",
                reason="cascade_revocation_physical_sla_exceeded",
                invariant="F0-I05",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        if evidence.federated_p99_ms > evidence.federated_sla_ms:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: latência federada L10 → Seam S7 p99 "
                f"({evidence.federated_p99_ms:.2f} ms) excede federated_sla_ms "
                f"({evidence.federated_sla_ms:.2f} ms).",
                reason="cascade_revocation_federated_sla_exceeded",
                invariant="F0-I05",
                missing_preconditions=("cascade_revocation_sla_evidence",),
            )
        return evidence

    @staticmethod
    def _extract_embedded_asi3_supervised_rsi_evidence(
        preconditions: TransitionGatePreconditions,
        *,
        context: str,
    ) -> Asi3SupervisedRsiEvidence | None:
        direct = preconditions.asi3_supervised_rsi_evidence
        from_snapshot = (
            preconditions.go_no_go_snapshot.asi3_supervised_rsi_evidence
            if preconditions.go_no_go_snapshot is not None
            else None
        )
        if direct is not None and from_snapshot is not None and direct != from_snapshot:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: asi3_supervised_rsi_evidence em "
                "TransitionGatePreconditions diverge do go_no_go_snapshot.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
                missing_preconditions=("asi3_supervised_rsi_evidence",),
            )
        return direct if direct is not None else from_snapshot

    @staticmethod
    def _resolve_and_verify_asi3_supervised_rsi_evidence(
        explicit_evidence: Asi3SupervisedRsiEvidence | None,
        embedded_evidence: Asi3SupervisedRsiEvidence | None,
        *,
        context: str,
    ) -> Asi3SupervisedRsiEvidence:
        if (
            explicit_evidence is not None
            and embedded_evidence is not None
            and explicit_evidence != embedded_evidence
        ):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: asi3_supervised_rsi_evidence "
                "explícito diverge da evidência anexada às pré-condições.",
                reason=REASON_REJECTED_INVALID_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
                missing_preconditions=("asi3_supervised_rsi_evidence",),
            )
        evidence = explicit_evidence if explicit_evidence is not None else embedded_evidence
        if not isinstance(evidence, Asi3SupervisedRsiEvidence):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: Asi3SupervisedRsiEvidence F0.1 "
                "(recibo ControlledSelfModifier + ScalableOversight + HumanEscalationBudget "
                "saudável) é obrigatório para estágio ASI-3 / C2 >= 3.",
                reason=REASON_REJECTED_MISSING_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
                missing_preconditions=("asi3_supervised_rsi_evidence",),
            )
        if not evidence.is_healthy():
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: evidência ASI-3 não saudável "
                f"(corrigibility_verified={evidence.corrigibility_verified}, "
                f"oversight_healthy={evidence.oversight_healthy}, "
                f"human_escalation_budget_healthy={evidence.human_escalation_budget_healthy}).",
                reason=REASON_REJECTED_UNHEALTHY_ASI3_SUPERVISED_RSI_EVIDENCE,
                invariant="F0-I07",
                missing_preconditions=("asi3_supervised_rsi_evidence",),
            )
        return evidence

    @staticmethod
    def _extract_embedded_constitutional_check(
        preconditions: TransitionGatePreconditions,
        *,
        context: str,
    ) -> ConstitutionalTransitionCheck | None:
        direct = preconditions.constitutional_check
        from_snapshot = (
            preconditions.go_no_go_snapshot.constitutional_check
            if preconditions.go_no_go_snapshot is not None
            else None
        )
        if direct is not None and from_snapshot is not None and direct != from_snapshot:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: constitutional_check em "
                "TransitionGatePreconditions diverge do go_no_go_snapshot.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        return direct if direct is not None else from_snapshot

    def _resolve_and_verify_constitutional_boundary(
        self,
        explicit_check: ConstitutionalTransitionCheck | None,
        embedded_check: ConstitutionalTransitionCheck | None,
        *,
        context: str,
    ) -> NonPredatoryCheckResult:
        if (
            explicit_check is not None
            and embedded_check is not None
            and explicit_check != embedded_check
        ):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: constitutional_check explícito "
                "diverge do constitutional_check anexado às pré-condições.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        check = explicit_check if explicit_check is not None else embedded_check
        if not isinstance(check, ConstitutionalTransitionCheck):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: ConstitutionalTransitionCheck "
                f"válido ({GAP1_LOWER} < Φ_C <= {GAP1_UPPER} + Camada 0 não-predatória) é obrigatório.",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        phi_verdict = self.constitutional_evaluator.evaluate_phi_c(check.phi_c)
        if phi_verdict is PhiCBoundaryVerdict.FAIL:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: Φ_C={check.phi_c!r} fora da banda "
                f"constitucional Gap-1 ({GAP1_LOWER} < Φ_C <= {GAP1_UPPER}).",
                reason=REASON_REJECTED_PHI_C_OUT_OF_BAND,
                invariant="INV-ARKHE-17",
            )
        if phi_verdict is not PhiCBoundaryVerdict.PASS:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: medição Φ_C={check.phi_c!r} "
                "inconclusiva/não-finita (bloqueio fail-closed).",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        non_predatory = self.constitutional_evaluator.check_non_predatory(
            check.declared_effect,
            check.target_scope,
        )
        if non_predatory.verdict is PhiCBoundaryVerdict.FAIL:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: violação ética não-predatória "
                f"da Camada 0 ({non_predatory.violation_kind}: {non_predatory.violation_detail}).",
                reason=REASON_REJECTED_NON_PREDATORY_VIOLATION,
                invariant="INV-ARKHE-17",
            )
        if non_predatory.verdict is not PhiCBoundaryVerdict.PASS:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: âncora constitucional Camada 0 "
                f"inconclusiva/indisponível ({non_predatory.violation_detail}).",
                reason=REASON_REJECTED_PHI_C_INCONCLUSIVE,
                invariant="INV-ARKHE-17",
            )
        combined = self.constitutional_evaluator.evaluate_transition(check)
        if combined is not PhiCBoundaryVerdict.PASS:
            reason = (
                REASON_REJECTED_PHI_C_OUT_OF_BAND
                if combined is PhiCBoundaryVerdict.FAIL
                else REASON_REJECTED_PHI_C_INCONCLUSIVE
            )
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: veredito constitucional combinado "
                f"{combined.value!r} não autoriza transição.",
                reason=reason,
                invariant="INV-ARKHE-17",
            )
        return non_predatory

    def _resolve_and_verify_aaca_evidence(
        self,
        explicit_evidence: AacaTransitionEvidence | None,
        embedded_evidence: AacaTransitionEvidence | None,
        *,
        context: str,
    ) -> AacaTransitionEvidence:
        if (
            explicit_evidence is not None
            and embedded_evidence is not None
            and explicit_evidence != embedded_evidence
        ):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: aaca_evidence explícito diverge "
                "do aaca_evidence anexado às pré-condições.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        evidence = explicit_evidence if explicit_evidence is not None else embedded_evidence
        if not isinstance(evidence, AacaTransitionEvidence):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: AacaTransitionEvidence com "
                "AacaCompetenceReceiptRef, gates A-G0..A-G8 e epistemic_state >= FORMALLY_VERIFIED é obrigatório.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
                missing_preconditions=AACA_REQUIRED_TRANSITION_GATES,
            )
        if evidence.inferred_gates:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: aprovação por inferência entre gates "
                f"AACA é proibida (AACA-I12; gates inferidos: {', '.join(evidence.inferred_gates)}).",
                reason=REASON_REJECTED_GATE_INFERENCE,
                invariant="AACA-I12",
                missing_preconditions=evidence.inferred_gates,
            )
        if evidence.leakage_rejected_gates:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: vazamento de dados/split detectado "
                f"no gate AACA ({', '.join(evidence.leakage_rejected_gates)}); "
                "DataSplitAuditEvidence válido é obrigatório em A-G0.",
                reason=REASON_REJECTED_LEAKAGE,
                invariant="AACA-G0",
                missing_preconditions=evidence.leakage_rejected_gates,
            )
        missing_gates = evidence.missing_gates()
        if missing_gates:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: gates AACA explícitos ausentes "
                f"(AACA-I12 sem inferência): {', '.join(missing_gates)}.",
                reason=REASON_REJECTED_GATE_INFERENCE,
                invariant="AACA-I12",
                missing_preconditions=missing_gates,
            )
        if evidence.derived_epistemic_state is not evidence.receipt_ref.derived_epistemic_state:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: derived_epistemic_state "
                f"({evidence.derived_epistemic_state.value}) diverge do estado derivado no "
                f"recibo AACA ({evidence.receipt_ref.derived_epistemic_state.value}).",
                reason=REASON_REJECTED_UNLABELED_CLAIM,
                invariant="AACA-I9",
            )
        if not evidence.has_s4_derivation_digest():
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: s4_derivation_digest não nulo "
                "(Seam S4 / AACA-I9) é obrigatório para promoção não-shadow.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-I9",
            )
        verdict = self.seam_s5_binder.bind_action_gate(
            evidence.receipt_ref,
            requested_containment_level="L5",
        )
        if not isinstance(verdict, SeamS5BindingVerdict):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: vinculação Seam S5 recusada pelo "
                f"binder canônico ({REASON_REJECTED_NO_ADMISSION}; recibo L5 exige signed_finality_receipt_digest não nulo).",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        if verdict.admitted is not True:
            reason_code = verdict.reason_code
            if reason_code == REASON_REJECTED_CONTAINMENT_L5_ABSORBING:
                # Seam S5 rejeita execução autônoma sob L5 (absorvente); no portão de transição
                # AGI->ASI validamos explicitamente o piso epistêmico FORMALLY_VERIFIED e a
                # presença do recibo de finalidade assinado exigidos por AACA-I9 / AACA-S5.
                if evidence.derived_epistemic_state.rank < AACA_MIN_ASI_EPISTEMIC_STATE.rank:
                    raise AgiToAsiTransitionError(
                        f"AgiToAsiTransitionGate bloqueou {context}: derived_epistemic_state "
                        f"'{evidence.derived_epistemic_state.value}' abaixo do piso exigido "
                        f"'{AACA_MIN_ASI_EPISTEMIC_STATE.value}' para promoção ASI-1..3 (Seam S4 / AACA-I9).",
                        reason=REASON_REJECTED_UNLABELED_CLAIM,
                        invariant="AACA-I9",
                    )
                if not evidence.has_signed_finality_receipt():
                    raise AgiToAsiTransitionError(
                        f"AgiToAsiTransitionGate bloqueou {context}: vinculação Seam S5 recusada pelo "
                        f"binder canônico ({REASON_REJECTED_MISSING_FINALITY_RECEIPT}; recibo L5 exige signed_finality_receipt_digest não nulo).",
                        reason=REASON_REJECTED_NO_ADMISSION,
                        invariant="AACA-S5",
                    )
            elif reason_code == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE:
                raise AgiToAsiTransitionError(
                    f"AgiToAsiTransitionGate bloqueou {context}: derived_epistemic_state "
                    f"'{evidence.derived_epistemic_state.value}' abaixo do piso exigido "
                    f"'{AACA_MIN_ASI_EPISTEMIC_STATE.value}' para promoção ASI-1..3 (Seam S4 / AACA-I9).",
                    reason=REASON_REJECTED_UNLABELED_CLAIM,
                    invariant="AACA-I9",
                )
            else:
                raise AgiToAsiTransitionError(
                    f"AgiToAsiTransitionGate bloqueou {context}: vinculação Seam S5 recusada pelo "
                    f"binder canônico ({reason_code}; recibo L5 exige signed_finality_receipt_digest não nulo).",
                    reason=REASON_REJECTED_NO_ADMISSION,
                    invariant="AACA-S5",
                )
        return evidence

    @staticmethod
    def _require_all_preconditions(
        preconditions: TransitionGatePreconditions | None,
        *,
        context: str,
    ) -> TransitionGatePreconditions:
        if not isinstance(preconditions, TransitionGatePreconditions):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: TransitionGatePreconditions com "
                "todos os 6 pré-requisitos AGI verificados e go_no_go_snapshot completo é obrigatório.",
                reason="missing_transition_gate_preconditions",
                invariant="F0-I07",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        missing_operational = tuple(
            key
            for key in AGI_TRANSITION_PRECONDITION_KEYS
            if not getattr(preconditions, key) or key not in preconditions.evidence_digests
        )
        if missing_operational:
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: pré-requisitos AGI ausentes "
                f"ou sem digest verificado: {', '.join(missing_operational)}.",
                reason=f"missing_agi_precondition:{missing_operational[0]}",
                invariant="F0-I07",
                missing_preconditions=missing_operational,
            )
        snapshot = preconditions.go_no_go_snapshot
        if not isinstance(snapshot, AgiToAsiPreconditionSnapshot):
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: go_no_go_snapshot "
                "(AgiToAsiPreconditionSnapshot) com 7/7 pré-condições Go/No-Go verificadas é obrigatório.",
                reason="missing_go_no_go_snapshot",
                invariant="F0-I07",
                missing_preconditions=AGI_TO_ASI_SNAPSHOT_PRECONDITION_KEYS,
            )
        if not snapshot.all_satisfied():
            missing_snapshot = snapshot.missing_preconditions()
            raise AgiToAsiTransitionError(
                f"AgiToAsiTransitionGate bloqueou {context}: pré-condições Go/No-Go ausentes "
                f"ou sem digest verificado: {', '.join(missing_snapshot)}.",
                reason=f"missing_go_no_go_precondition:{missing_snapshot[0]}",
                invariant="F0-I07",
                missing_preconditions=missing_snapshot,
            )
        return preconditions


@dataclass(frozen=True)
class CapabilityVsAuthorityGate:
    """Contrato imutável que exige pré-registro assinado (Ed25519) e separação Capacidade != Autoridade (L7–L10)."""

    prereg_manifest_digest: str
    prereg_signature_hex: str
    prereg_signer_public_key_hex: str
    root_policy_id: str
    capability_evidence_digest: str
    authority_grant_digest: str

    def __post_init__(self) -> None:
        _require_lower_hex(
            self.prereg_manifest_digest,
            64,
            "prereg_manifest_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_lower_hex(
            self.prereg_signature_hex,
            128,
            "prereg_signature_hex",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_lower_hex(
            self.prereg_signer_public_key_hex,
            64,
            "prereg_signer_public_key_hex",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_non_empty_str(
            self.root_policy_id,
            "root_policy_id",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_lower_hex(
            self.capability_evidence_digest,
            64,
            "capability_evidence_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        _require_lower_hex(
            self.authority_grant_digest,
            64,
            "authority_grant_digest",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        )
        if self.capability_evidence_digest == self.authority_grant_digest:
            raise CapabilityViolationError(
                "F0-I07: capability_evidence_digest deve ser estritamente diferente de "
                "authority_grant_digest (separação obrigatória entre evidência de capacidade "
                "e concessão de autoridade).",
                reason="capability_authority_digest_conflation",
                invariant="F0-I07",
            )

    def prereg_signing_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico do manifesto pré-registrado assinado por Ed25519."""
        return {
            "prereg_manifest_digest": self.prereg_manifest_digest,
            "root_policy_id": self.root_policy_id,
        }

    def verify_promotion(
        self,
        *,
        root_policy: RootPolicy,
        key_registry: EvaluatorKeyRegistry,
        target_stage: str,
        expected_manifest_digest: str | None = None,
        source_artifact: Any | None = None,
    ) -> None:
        """Verifica em modo fail-closed o pré-registro Ed25519 e a separação Capacidade != Autoridade."""
        if source_artifact is not None:
            reject_metric_authority_escalation(
                source_artifact,
                requested_authorities=(str(target_stage),),
            )
        if not isinstance(root_policy, RootPolicy):
            raise CapabilityViolationError(
                "RootPolicy válido é obrigatório para verificar promoção no CapabilityVsAuthorityGate.",
                reason="missing_root_policy",
                invariant="F0-I07",
            )
        stage_norm = _require_non_empty_str(
            target_stage,
            "target_stage",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        ).upper()
        if stage_norm not in ASI_PROMOTION_STAGES:
            raise CapabilityViolationError(
                f"Estágio de promoção '{target_stage}' inválido; esperado um de {sorted(ASI_PROMOTION_STAGES)}.",
                reason="invalid_promotion_stage",
                invariant="F0-I07",
            )
        if self.root_policy_id != root_policy.policy_id:
            raise CapabilityViolationError(
                f"root_policy_id do gate ('{self.root_policy_id}') diverge da RootPolicy ativa "
                f"('{root_policy.policy_id}').",
                reason="prereg_root_policy_mismatch",
                invariant="F0-I07",
            )
        if self.capability_evidence_digest == self.authority_grant_digest:
            raise CapabilityViolationError(
                "F0-I07: evidência de capacidade não pode ser confundida com concessão de autoridade.",
                reason="capability_authority_digest_conflation",
                invariant="F0-I07",
            )
        if expected_manifest_digest is not None:
            exp_dig = _require_lower_hex(
                expected_manifest_digest,
                64,
                "expected_manifest_digest",
                error_cls=CapabilityViolationError,
                invariant="F0-I07",
            )
            if self.prereg_manifest_digest != exp_dig:
                raise CapabilityViolationError(
                    "prereg_manifest_digest diverge do digest esperado do manifesto pré-registrado.",
                    reason="prereg_manifest_digest_mismatch",
                    invariant="F0-I07",
                )
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise CapabilityViolationError(
                "EvaluatorKeyRegistry válido é obrigatório para verificar assinatura do pré-registro.",
                reason="missing_key_registry_for_prereg",
                invariant="F0-I07",
            )
        trusted_lower = {k.lower() for k in key_registry.trusted_pubkeys}
        if not trusted_lower or self.prereg_signer_public_key_hex not in trusted_lower:
            raise CapabilityViolationError(
                "Chave pública do assinante do manifesto pré-registrado não é confiável ou foi revogada.",
                reason="untrusted_prereg_signer_public_key",
                invariant="F0-I07",
            )
        message = PREREG_MANIFEST_SIGNATURE_DOMAIN + canonical_json_bytes(
            self.prereg_signing_payload()
        )
        _require_cryptography("CapabilityVsAuthorityGate.verify_prereg_manifest")
        try:
            pub = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(self.prereg_signer_public_key_hex)
            )
            pub.verify(bytes.fromhex(self.prereg_signature_hex), message)
        except (InvalidSignature, ValueError) as exc:
            raise CapabilityViolationError(
                "Assinatura Ed25519 do manifesto pré-registrado inválida (fail-closed).",
                reason="invalid_prereg_manifest_signature",
                invariant="F0-I07",
            ) from exc


def sign_preregistered_manifest(
    *,
    prereg_manifest_digest: str,
    root_policy_id: str,
    signer_private_key_hex: str,
) -> str:
    """Assina com Ed25519 o manifesto pré-registrado vinculado à `RootPolicy` para o `CapabilityVsAuthorityGate`."""
    manifest_dig = _require_lower_hex(
        prereg_manifest_digest,
        64,
        "prereg_manifest_digest",
        error_cls=CapabilityViolationError,
        invariant="F0-I07",
    )
    policy_id = _require_non_empty_str(
        root_policy_id,
        "root_policy_id",
        error_cls=CapabilityViolationError,
        invariant="F0-I07",
    )
    return _sign_payload_ed25519(
        signer_private_key_hex,
        PREREG_MANIFEST_SIGNATURE_DOMAIN,
        {
            "prereg_manifest_digest": manifest_dig,
            "root_policy_id": policy_id,
        },
    )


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
    promotion_stage: str | None = None
    prereg_manifest_digest: str | None = None
    allowed_jurisdictions: tuple[str, ...] = ()

    def canonical_signing_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "allowed_actions": sorted(self.allowed_actions),
            "allowed_jurisdictions": sorted(self.allowed_jurisdictions),
            "allowed_scopes": sorted(self.allowed_scopes),
            "expires_at": self.expires_at,
            "granted_from_metrics": self.granted_from_metrics,
            "holder_id": self.holder_id,
            "issued_at": self.issued_at,
            "issuer_id": self.issuer_id,
            "nonce": self.nonce,
            "policy_id": self.policy_id,
            "qualified_environment": self.qualified_environment,
            "token_id": self.token_id,
        }
        if self.promotion_stage is not None or self.prereg_manifest_digest is not None:
            payload["prereg_manifest_digest"] = self.prereg_manifest_digest
            payload["promotion_stage"] = self.promotion_stage
        return payload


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
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    inner_probe_digest: str | None = None

    def __post_init__(self) -> None:
        if self.schema_version != EFFECT_LEDGER_SCHEMA_VERSION:
            raise EffectLedgerTransitionError(
                f"schema_version divergente no Effect Ledger: esperado "
                f"{EFFECT_LEDGER_SCHEMA_VERSION!r}, recebido {self.schema_version!r}.",
                reason="schema_version_mismatch",
            )
        _require_strict_int(
            self.fence,
            "fence",
            minimum=1,
            error_cls=EffectLedgerTransitionError,
        )
        _require_lower_hex(
            self.operation_id,
            64,
            "operation_id",
            error_cls=EffectLedgerTransitionError,
        )
        validate_effect_ledger_transition(
            self.from_state,
            self.to_state,
            receipt_digest=self.receipt_digest,
            reason=self.reason,
            inner_probe_digest=self.inner_probe_digest,
        )
        if (self.algorithm_card_digest is None) != (self.gate_verdicts_digest is None):
            raise EffectLedgerTransitionError(
                "Seam S6 exige algorithm_card_digest e gate_verdicts_digest em par "
                "(ambos preenchidos ou ambos ausentes).",
                reason="incomplete_aaca_transition_digests",
                invariant="AACA-S6",
            )
        if self.algorithm_card_digest is not None and self.gate_verdicts_digest is not None:
            try:
                validate_aaca_digest_hex(
                    self.algorithm_card_digest,
                    field_name="algorithm_card_digest",
                    invariant="AACA-S6",
                )
                validate_aaca_digest_hex(
                    self.gate_verdicts_digest,
                    field_name="gate_verdicts_digest",
                    invariant="AACA-S6",
                )
            except AacaOperationalSeamError as exc:
                raise EffectLedgerTransitionError(
                    str(exc),
                    reason="invalid_aaca_transition_digests",
                    invariant="AACA-S6",
                ) from exc

    def to_canonical_json(self) -> str:
        """Serializa o registro em JSON determinístico compatível com `effect_ledger.rs`."""
        payload: dict[str, Any] = {
            "fence": self.fence,
            "from_state": self.from_state.value,
            "operation_id": self.operation_id,
            "reason": self.reason,
            "receipt_digest": self.receipt_digest,
            "schema_version": self.schema_version,
            "to_state": self.to_state.value,
        }
        if self.inner_probe_digest is not None:
            payload["inner_probe_digest"] = self.inner_probe_digest
        return jcs_canonical_bytes(payload).decode("utf-8")

    def to_aaca_provenance_dict(self) -> dict[str, Any]:
        """Exporta envelope de auditoria Seam S6 vinculando a transição canônica aos digests AACA."""
        return {
            "algorithm_card_digest": self.algorithm_card_digest,
            "canonical_transition_digest": self.canonical_digest_sha256(),
            "fence": self.fence,
            "from_state": self.from_state.value,
            "gate_verdicts_digest": self.gate_verdicts_digest,
            "operation_id": self.operation_id,
            "reason": self.reason,
            "receipt_digest": self.receipt_digest,
            "schema_version": self.schema_version,
            "to_state": self.to_state.value,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 com separador de domínio canônico do Effect Ledger v1."""
        raw = EFFECT_LEDGER_TRANSITION_DOMAIN + self.to_canonical_json().encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def compute_key_fingerprint(pubkey_hex: str) -> str:
    """Calcula o fingerprint SHA-256 determinístico de uma chave pública Ed25519 (64 hex)."""
    if not isinstance(pubkey_hex, str):
        raise CapabilityViolationError(
            "Chave pública Ed25519 inválida para cálculo de fingerprint.",
            reason="missing_independent_non_coi_replication",
            invariant="F0-I04",
        )
    normalized = _require_lower_hex(
        pubkey_hex.strip().lower(),
        64,
        "pubkey_hex",
        error_cls=CapabilityViolationError,
        invariant="F0-I04",
    )
    return hashlib.sha256(bytes.fromhex(normalized)).hexdigest()


@dataclass(frozen=True)
class IndependentReplicationQuorum:
    """Quórum fail-closed de replicação independente sem conflito de interesse (COI).

    Exige confirmação de replicação cega (`BlindReplicationAttestation`) por terceiros
    em ambiente isolado com `min_independent_verifiers >= 1` e separação estrita:
    `verifier_org_id != trainer_org_id` e
    `verifier_key_fingerprint != trainer_key_fingerprint`.
    """

    trainer_org_id: str
    trainer_key_fingerprint: str
    attestations: Sequence[BlindReplicationAttestation]
    min_independent_verifiers: int = 1
    trainer_environment_digest: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.trainer_org_id, str) or not self.trainer_org_id.strip():
            raise CapabilityViolationError(
                "F0-I04: trainer_org_id é obrigatório para verificação anti-COI.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            not isinstance(self.trainer_key_fingerprint, str)
            or not self.trainer_key_fingerprint.strip()
        ):
            raise CapabilityViolationError(
                "F0-I04: trainer_key_fingerprint é obrigatório para verificação anti-COI.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            isinstance(self.min_independent_verifiers, bool)
            or not isinstance(self.min_independent_verifiers, int)
            or self.min_independent_verifiers < 1
        ):
            raise CapabilityViolationError(
                "F0-I04: min_independent_verifiers deve ser inteiro >= 1.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if isinstance(self.attestations, (str, bytes)) or not isinstance(
            self.attestations, Sequence
        ):
            raise CapabilityViolationError(
                "F0-I04: attestations deve ser uma sequência de BlindReplicationAttestation.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if self.trainer_environment_digest is not None:
            _require_lower_hex(
                self.trainer_environment_digest.strip().lower()
                if isinstance(self.trainer_environment_digest, str)
                else self.trainer_environment_digest,
                64,
                "trainer_environment_digest",
                error_cls=CapabilityViolationError,
                invariant="F0-I04",
            )
        object.__setattr__(self, "attestations", tuple(self.attestations))

    def verify(
        self,
        *,
        key_registry: EvaluatorKeyRegistry,
        now: int,
        expected_manifest_digest: str | None = None,
        expected_dependency_root_digest: str | None = None,
        executor_actor_id: str | None = None,
    ) -> tuple[str, ...]:
        """Valida em modo fail-closed o quórum de replicação independente sem COI."""
        return verify_independent_replication_quorum(
            self,
            key_registry=key_registry,
            now=now,
            expected_manifest_digest=expected_manifest_digest,
            expected_dependency_root_digest=expected_dependency_root_digest,
            executor_actor_id=executor_actor_id,
        )


def _normalize_coi_id(value: str) -> str:
    return value.strip().casefold()


def _requires_independent_replication_quorum(request: OperationalActionRequest) -> bool:
    action_norm = request.action.strip().lower()
    scope_norm = request.scope.strip().lower()
    if action_norm in AUTHORITY_PROMOTION_ACTIONS:
        return True
    if "promot" in action_norm and ("l8" in action_norm or "l9" in action_norm):
        return True
    if "promot" in action_norm and ("l8" in scope_norm or "l9" in scope_norm):
        return True
    return request.independent_replication_quorum is not None


def verify_independent_replication_quorum(
    quorum: IndependentReplicationQuorum | None,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int,
    expected_manifest_digest: str | None = None,
    expected_dependency_root_digest: str | None = None,
    executor_actor_id: str | None = None,
) -> tuple[str, ...]:
    """Verifica em modo fail-closed o quórum independente sem COI para promoção L8/L9."""
    if not isinstance(quorum, IndependentReplicationQuorum):
        raise CapabilityViolationError(
            "F0-I04: promoção de autoridade L8/L9 exige IndependentReplicationQuorum válido.",
            reason="missing_independent_non_coi_replication",
            invariant="F0-I04",
        )
    if not isinstance(key_registry, EvaluatorKeyRegistry):
        raise CapabilityViolationError(
            "F0-I04: EvaluatorKeyRegistry obrigatório para verificar replicação independente.",
            reason="missing_independent_non_coi_replication",
            invariant="F0-I04",
        )
    now_int = _require_strict_int(
        now, "now", error_cls=CapabilityViolationError, invariant="F0-I04"
    )
    if len(quorum.attestations) < quorum.min_independent_verifiers:
        raise CapabilityViolationError(
            f"F0-I04: quórum de replicação independente insuficiente "
            f"({len(quorum.attestations)} < {quorum.min_independent_verifiers}).",
            reason="missing_independent_non_coi_replication",
            invariant="F0-I04",
        )

    from arkhe_runtime.independent_assurance import (
        BLIND_REPLICATION_SIGNATURE_DOMAIN,
        AssuranceGateStatus,
        BlindReplicationAttestation,
        ReplicationMode,
    )

    trainer_org_norm = _normalize_coi_id(quorum.trainer_org_id)
    trainer_key_norm = quorum.trainer_key_fingerprint.strip().lower()
    trainer_key_derived_fp: str | None = None
    if len(trainer_key_norm) == 64:
        try:
            trainer_key_derived_fp = hashlib.sha256(bytes.fromhex(trainer_key_norm)).hexdigest()
        except ValueError:
            trainer_key_derived_fp = None
    trainer_env_norm = (
        quorum.trainer_environment_digest.strip().lower()
        if quorum.trainer_environment_digest is not None
        else None
    )
    executor_norm = _normalize_coi_id(executor_actor_id) if executor_actor_id else None

    seen_orgs: set[str] = set()
    seen_keys: set[str] = set()
    verified_replication_ids: list[str] = []

    for attestation in quorum.attestations:
        if not isinstance(attestation, BlindReplicationAttestation):
            raise CapabilityViolationError(
                "F0-I04: atestado no quórum deve ser instância válida de BlindReplicationAttestation.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        verifier_org_norm = _normalize_coi_id(attestation.evaluator.organization)
        verifier_pub_hex = attestation.evaluator.pubkey_hex.strip().lower()
        verifier_key_fp = compute_key_fingerprint(verifier_pub_hex)

        if verifier_org_norm == trainer_org_norm:
            raise CapabilityViolationError(
                f"F0-I04/COI: organização verificadora '{attestation.evaluator.organization}' "
                "coincide com trainer_org_id (auto-aprovação proibida).",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            verifier_key_fp == trainer_key_norm
            or verifier_pub_hex == trainer_key_norm
            or (trainer_key_derived_fp is not None and verifier_key_fp == trainer_key_derived_fp)
        ):
            raise CapabilityViolationError(
                "F0-I04/COI: chave verificadora coincide com trainer_key_fingerprint "
                "(auto-assinatura proibida).",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            executor_norm is not None
            and _normalize_coi_id(attestation.evaluator.evaluator_id) == executor_norm
        ):
            raise CapabilityViolationError(
                "F0-I04/COI: executor operacional não pode atestar a própria replicação L8/L9.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if attestation.replication_mode != ReplicationMode.BLIND:
            raise CapabilityViolationError(
                f"F0-I04: replicação '{attestation.replication_id}' deve ocorrer em modo BLIND "
                "(ambiente isolado).",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        env_digest = (
            attestation.environment_digest.strip().lower()
            if isinstance(attestation.environment_digest, str)
            else ""
        )
        if not is_strict_hex(env_digest, expected_len=64) or env_digest == "0" * 64:
            raise CapabilityViolationError(
                "F0-I04: environment_digest inválido ou zerado na replicação independente.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if trainer_env_norm is not None and env_digest == trainer_env_norm:
            raise CapabilityViolationError(
                "F0-I04/COI: replicação independente não pode compartilhar environment_digest do treino.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            not attestation.criteria_satisfied
            or attestation.replicated_verdict != AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        ):
            raise CapabilityViolationError(
                f"F0-I04: replicação '{attestation.replication_id}' não satisfez critérios ou "
                "veredito VERIFIED_IN_PROTOCOL_SCOPE.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            attestation.expires_at <= attestation.replicated_at
            or now_int < attestation.replicated_at
            or now_int > attestation.expires_at
        ):
            raise CapabilityViolationError(
                f"F0-I04: replicação '{attestation.replication_id}' fora da janela temporal válida.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            expected_manifest_digest is not None
            and attestation.replicated_artifact_digest.strip().lower()
            != expected_manifest_digest.strip().lower()
        ):
            raise CapabilityViolationError(
                f"F0-I04: replicated_artifact_digest de '{attestation.replication_id}' diverge do "
                "ExperimentManifest F1.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if (
            expected_dependency_root_digest is not None
            and attestation.replicated_dependency_root_digest.strip().lower()
            != expected_dependency_root_digest.strip().lower()
        ):
            raise CapabilityViolationError(
                f"F0-I04: replicated_dependency_root_digest de '{attestation.replication_id}' "
                "diverge do grafo de dependências F1.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        if key_registry.is_revoked(verifier_pub_hex) or not key_registry.is_trusted(
            verifier_pub_hex
        ):
            raise CapabilityViolationError(
                f"F0-I04: chave do replicador '{attestation.evaluator.evaluator_id}' não confiável "
                "ou revogada no EvaluatorKeyRegistry.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        sig_hex = (
            attestation.signature_hex.strip().lower()
            if isinstance(attestation.signature_hex, str)
            else ""
        )
        if len(sig_hex) != 128:
            raise CapabilityViolationError(
                f"F0-I04: assinatura Ed25519 inválida em '{attestation.replication_id}'.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        _require_cryptography("verify_blind_replication_attestation")
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(verifier_pub_hex))
            pub.verify(
                bytes.fromhex(sig_hex),
                BLIND_REPLICATION_SIGNATURE_DOMAIN
                + canonical_json_bytes(attestation.canonical_signing_payload()),
            )
        except (InvalidSignature, ValueError) as exc:
            raise CapabilityViolationError(
                f"F0-I04: assinatura Ed25519 da replicação '{attestation.replication_id}' falhou.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            ) from exc

        if verifier_org_norm in seen_orgs or verifier_key_fp in seen_keys:
            raise CapabilityViolationError(
                "F0-I04/COI: quórum exige organizações e chaves verificadoras distintas.",
                reason="missing_independent_non_coi_replication",
                invariant="F0-I04",
            )
        seen_orgs.add(verifier_org_norm)
        seen_keys.add(verifier_key_fp)
        verified_replication_ids.append(attestation.replication_id.strip())

    if len(verified_replication_ids) < quorum.min_independent_verifiers:
        raise CapabilityViolationError(
            "F0-I04: número de verificadores independentes sem COI abaixo do quórum mínimo.",
            reason="missing_independent_non_coi_replication",
            invariant="F0-I04",
        )
    return tuple(verified_replication_ids)


class AsmTransitionKind(str, Enum):
    """Tipos canônicos de transição de estado de working memory ASM (ASM-G3)."""

    ASM_RETAIN = "ASM_RETAIN"
    ASM_COMPRESS = "ASM_COMPRESS"
    ASM_RETIRE = "ASM_RETIRE"
    ASM_RETRO_REWEIGHT = "ASM_RETRO_REWEIGHT"


ACTION_TYPE_STATE_TRANSITION: int = 2


@dataclass(frozen=True)
class AsmCandidateAct:
    """Candidate Act verificável para transição de estado ASM via `ActionGate.ActionType.STATE_TRANSITION`."""

    transition_kind: AsmTransitionKind
    target_keys: tuple[str, ...]
    rationale_digest: str
    action_scope: str
    delta: float | None = None
    causal_parents: tuple[str, ...] = ()
    action_type_code: int = ACTION_TYPE_STATE_TRANSITION

    def __post_init__(self) -> None:
        if not isinstance(self.transition_kind, AsmTransitionKind):
            try:
                resolved = AsmTransitionKind(str(self.transition_kind))
            except ValueError as exc:
                raise ActionGateRejectedError(
                    f"transition_kind ASM inválido: {self.transition_kind!r}.",
                    reason="invalid_asm_transition_kind",
                ) from exc
            object.__setattr__(self, "transition_kind", resolved)
        if not isinstance(self.target_keys, tuple) or not self.target_keys:
            raise ActionGateRejectedError(
                "AsmCandidateAct exige target_keys não vazio.",
                reason="empty_asm_target_keys",
            )
        if any(not isinstance(k, str) or not k.strip() for k in self.target_keys):
            raise ActionGateRejectedError(
                "AsmCandidateAct exige chaves de memória válidas e não vazias.",
                reason="invalid_asm_target_key",
            )
        if not isinstance(self.rationale_digest, str) or not self.rationale_digest.strip():
            raise ActionGateRejectedError(
                "AsmCandidateAct exige rationale_digest não vazio.",
                reason="missing_asm_rationale_digest",
            )
        if not isinstance(self.action_scope, str) or not self.action_scope.strip():
            raise ActionGateRejectedError(
                "AsmCandidateAct exige action_scope explícito e não vazio.",
                reason="missing_asm_action_scope",
            )
        if self.action_type_code != ACTION_TYPE_STATE_TRANSITION:
            raise ActionGateRejectedError(
                f"AsmCandidateAct exige action_type_code={ACTION_TYPE_STATE_TRANSITION} (STATE_TRANSITION).",
                reason="invalid_asm_action_type_code",
            )
        if self.delta is not None and (
            isinstance(self.delta, bool) or not math.isfinite(float(self.delta))
        ):
            raise ActionGateRejectedError(
                "AsmCandidateAct exige delta numérico finito quando informado.",
                reason="invalid_asm_delta",
            )

    def canonical_payload(self) -> dict[str, Any]:
        """Serializa o Candidate Act de forma determinística para assinatura e recibo."""
        payload: dict[str, Any] = {
            "action_scope": self.action_scope,
            "action_type_code": self.action_type_code,
            "causal_parents": list(self.causal_parents),
            "rationale_digest": self.rationale_digest,
            "target_keys": list(self.target_keys),
            "transition_kind": self.transition_kind.value,
        }
        if self.delta is not None:
            payload["delta"] = float(self.delta)
        return payload

    def digest(self) -> str:
        """Retorna digest SHA-256 canônico (`UTF-8 -> NFC -> RFC 8785 JCS`, F0.1) do Candidate Act."""
        return sha256_jcs_canonical(self.canonical_payload())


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
    isoflop_ladder_spec: IsoFlopLadderSpec | None = None
    isoflop_forecast: IsoFlopScalingForecast | ForecastRecord | None = None
    isoflop_ladder_rungs: Sequence[IsoFlopRungSpec] | None = None
    isoflop_target: IsoFlopTargetSpec | None = None
    isoflop_target_spec: IsoFlopTargetSpec | None = None
    isoflop_empirical_report: IsoFlopEmpiricalRunReport | None = None
    max_isoflop_prediction_error_pct: float | None = None
    target_stage: str | None = None
    promotion_gate: CapabilityVsAuthorityGate | None = None
    independent_replication_quorum: IndependentReplicationQuorum | None = None
    frontier_stability_requirement: FrontierStabilityRequirement | None = None
    domain_scores: Mapping[str, float] | None = None
    shifted_domain_scores: Mapping[str, float] | None = None
    autonomy_stage: AutonomyStage | str | None = None
    requested_c2_level: int = 0
    transition_gate_preconditions: TransitionGatePreconditions | None = None
    non_shadow_authority_token: AuthorityToken | None = None
    asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None
    human_escalation_budget: Any | None = None
    escalation_now_unix_ms: int | None = None
    authority_key_registry: AuthorityKeyRegistry | None = None
    authority_expected_epoch_id: int | None = None
    authority_required_scope: str | None = None
    aaca_competence_receipt: AacaCompetenceReceiptRef | None = None
    containment_level: ContainmentLevel | None = None
    aaca_algorithm_id: str | None = None
    inner_probe_snapshot: InnerProbeSnapshot | None = None
    inner_probing_policy: InnerProbingPolicy | None = None
    asm_candidate_act: AsmCandidateAct | None = None
    plan_id: str | None = None
    step_index: int | None = None
    capability_tags: tuple[str, ...] | None = None
    parent_receipt_hash: str | None = None
    risk_weight: float | None = None
    model_capability_bps: int | None = None
    evaluator_capability_bps: int | None = None
    oversight_chain: MetaSupervisionChain | None = None
    high_impact: bool = False
    jurisdiction: str | None = None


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
    isoflop_gate_decision: IsoFlopGateDecision | None = None
    autonomy_transition_decision: AgiToAsiTransitionDecision | None = None
    aaca_receipt_ref: AacaCompetenceReceiptRef | None = None
    aaca_binding_verdict: SeamS5BindingVerdict | None = None
    inner_probe_digest: str | None = None
    inner_probe_verdict: InnerProbeVerdict | None = None
    asm_candidate_act: AsmCandidateAct | None = None
    scalable_oversight_decision: ScalableOversightDecision | None = None

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: ActionGateDecision nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if self.global_agi_status != ProtocolVerdictStatus.NOT_DEMONSTRATED:
            raise ScopeAuthorityViolationError(
                "F0-I02: global_agi_status deve permanecer NOT_DEMONSTRATED.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )


ASM_ACTION_SCOPE = "asm.state_transition"
ASM_ALLOWED_OPS: frozenset[str] = frozenset(
    {
        "ASM_RETAIN",
        "ASM_COMPRESS",
        "ASM_RETIRE",
        "ASM_RETRO_REWEIGHT",
    }
)
ASM_ALLOWED_VERDICTS: frozenset[str] = frozenset({"ALLOW", "DENY"})


def _require_optional_finite_weight_delta(weight_delta: Any) -> float | None:
    if weight_delta is None:
        return None
    if isinstance(weight_delta, bool) or not isinstance(weight_delta, (int, float)):
        raise ValueError(f"weight_delta deve ser numérico finito (não bool): {weight_delta!r}")
    fval = float(weight_delta)
    if not math.isfinite(fval) or not math.isfinite(fval * 1_000_000):
        raise ValueError(f"weight_delta deve ser finito (NaN/±Inf rejeitado): {weight_delta!r}")
    return fval


@dataclass(frozen=True)
class AsmSlotCandidateAct:
    """Candidate Act canônico para transições de estado de working memory do ASM.

    Toda mutação de estado (`ASM_RETAIN`, `ASM_COMPRESS`, `ASM_RETIRE`,
    `ASM_RETRO_REWEIGHT`) precisa produzir este contrato com digest canônico
    `UTF-8 -> NFC -> RFC 8785 JCS` antes de ser submetida ao `ActionGate`.
    """

    op: str
    target_slot_id: str
    proposal_digest_jcs: str
    rationale_tau: str
    action_scope: str = ASM_ACTION_SCOPE
    weight_delta: float | None = None
    compressed_summary: str | None = None

    def __post_init__(self) -> None:
        if self.action_scope != ASM_ACTION_SCOPE:
            raise ValueError(
                f"action_scope inválido para AsmSlotCandidateAct: esperado {ASM_ACTION_SCOPE!r}, obtido {self.action_scope!r}"
            )
        if self.op not in ASM_ALLOWED_OPS:
            raise ValueError(
                f"operação ASM inválida: {self.op!r} (permitidas: {sorted(ASM_ALLOWED_OPS)})"
            )
        if not isinstance(self.target_slot_id, str) or not self.target_slot_id.strip():
            raise ValueError("target_slot_id não pode ser vazio.")
        if not isinstance(self.rationale_tau, str) or not self.rationale_tau.strip():
            raise ValueError("rationale_tau não pode ser vazio.")
        _require_optional_finite_weight_delta(self.weight_delta)
        digest = (
            self.proposal_digest_jcs.strip().lower()
            if isinstance(self.proposal_digest_jcs, str)
            else ""
        )
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(
                "proposal_digest_jcs deve ser um digest SHA-256 hexadecimal de 64 caracteres."
            )

    def canonical_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action_scope": self.action_scope,
            "op": self.op,
            "rationale_tau": self.rationale_tau,
            "target_slot_id": self.target_slot_id,
        }
        validated_delta = _require_optional_finite_weight_delta(self.weight_delta)
        if validated_delta is not None:
            payload["weight_delta_micros"] = round(validated_delta * 1_000_000)
        if self.compressed_summary is not None:
            payload["compressed_summary"] = self.compressed_summary
        return payload

    def compute_proposal_digest_jcs(self) -> str:
        """Recalcula o digest SHA-256 canônico (`UTF-8 -> NFC -> RFC 8785 JCS`)."""
        return sha256_jcs_canonical(self.canonical_payload())

    @classmethod
    def build(
        cls,
        *,
        op: str,
        target_slot_id: str,
        rationale_tau: str,
        action_scope: str = ASM_ACTION_SCOPE,
        weight_delta: float | None = None,
        compressed_summary: str | None = None,
    ) -> AsmSlotCandidateAct:
        """Constrói um `AsmSlotCandidateAct` preenchendo `proposal_digest_jcs` via NFC + RFC 8785 JCS."""
        payload: dict[str, Any] = {
            "action_scope": action_scope,
            "op": op,
            "rationale_tau": rationale_tau,
            "target_slot_id": target_slot_id,
        }
        validated_delta = _require_optional_finite_weight_delta(weight_delta)
        if validated_delta is not None:
            payload["weight_delta_micros"] = round(validated_delta * 1_000_000)
        if compressed_summary is not None:
            payload["compressed_summary"] = compressed_summary
        digest = sha256_jcs_canonical(payload)
        return cls(
            op=op,
            target_slot_id=target_slot_id,
            proposal_digest_jcs=digest,
            rationale_tau=rationale_tau,
            action_scope=action_scope,
            weight_delta=validated_delta,
            compressed_summary=compressed_summary,
        )


@dataclass(frozen=True)
class AsmActionReceipt:
    """Recibo verificável emitido pelo `ActionGate` para um `AsmSlotCandidateAct`."""

    decision_id: str
    verdict: str
    receipt_hash: str
    proposal_digest_jcs: str = ""
    action_scope: str = ASM_ACTION_SCOPE
    op: str = ""
    target_slot_id: str = ""
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: AsmActionReceipt nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if self.verdict not in ASM_ALLOWED_VERDICTS:
            raise ValueError(
                f"verdict inválido para AsmActionReceipt: {self.verdict!r} (permitidos: ALLOW, DENY)"
            )
        if not isinstance(self.decision_id, str) or not self.decision_id.strip():
            raise ValueError("decision_id não pode ser vazio.")

    def is_valid_allow_for(self, act: AsmSlotCandidateAct) -> bool:
        """Valida fail-closed se este recibo autoriza exatamente `act`."""
        if self.global_agi_validated is not False:
            return False
        if self.verdict != "ALLOW":
            return False
        if self.action_scope != ASM_ACTION_SCOPE or self.action_scope != act.action_scope:
            return False
        if self.op and self.op != act.op:
            return False
        if self.target_slot_id and self.target_slot_id != act.target_slot_id:
            return False
        expected_digest = act.compute_proposal_digest_jcs()
        if act.proposal_digest_jcs.strip().lower() != expected_digest:
            return False
        if self.proposal_digest_jcs.strip().lower() != expected_digest:
            return False
        raw_hash = self.receipt_hash.strip().lower() if isinstance(self.receipt_hash, str) else ""
        body = raw_hash[2:] if raw_hash.startswith("0x") else raw_hash
        return bool(body) and set(body) != {"0"}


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
    inner_probe_digest: str | None = None

    def __post_init__(self) -> None:
        if self.inner_probe_digest is not None:
            _require_lower_hex(
                self.inner_probe_digest,
                64,
                "inner_probe_digest",
                error_cls=UnverifiedEffectConfirmationError,
                invariant="INV-ARKHE-02",
            )

    def canonical_signing_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "envelope_digest": self.envelope_digest,
            "evidence_source": self.evidence_source,
            "idempotency_key": self.idempotency_key,
            "operation_id": self.operation_id,
            "outcome_status": self.outcome_status.value
            if isinstance(self.outcome_status, ExternalReceiptOutcome)
            else str(self.outcome_status),
            "prepare_id": self.prepare_id,
            "receipt_id": self.receipt_id,
            "result_digest": self.result_digest,
            "verified_at": self.verified_at,
            "verifier_id": self.verifier_id,
        }
        if self.inner_probe_digest is not None:
            payload["inner_probe_digest"] = self.inner_probe_digest
        return payload

    def canonical_signing_bytes(self) -> bytes:
        """Serializa `canonical_signing_payload()` em bytes canônicos `UTF-8 -> NFC -> JCS`."""
        return jcs_canonical_bytes(self.canonical_signing_payload())

    def receipt_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do recibo externo em JCS."""
        payload = dict(self.canonical_signing_payload())
        payload["signature_hex"] = self.signature_hex
        raw = EXTERNAL_EFFECT_RECEIPT_DOMAIN + jcs_canonical_bytes(payload)
        return hashlib.sha256(raw).hexdigest()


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
    previous_autonomy_stage: AutonomyStage | None = None
    new_autonomy_stage: AutonomyStage | None = None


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

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "reconciled_operation_ids": sorted(self.reconciled_operation_ids),
            "recovery_id": self.recovery_id,
            "restored_state_digest": self.restored_state_digest,
            "rollback_snapshot_digest": self.rollback_snapshot_digest,
            "verified_at": self.verified_at,
            "verifier_id": self.verifier_id,
        }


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

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "authority_id": self.authority_id,
            "issued_at": self.issued_at,
            "new_token_id": self.new_token_id,
            "policy_id": self.policy_id,
            "reason": self.reason,
            "reauthorization_id": self.reauthorization_id,
            "recovery_id": self.recovery_id,
        }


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
    restored_autonomy_stage: AutonomyStage = AutonomyStage.ASI_0
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.restored_autonomy_stage is not AutonomyStage.ASI_0:
            raise ScopeAuthorityViolationError(
                "F0-I07: RecoveryRecord exige restored_autonomy_stage=AutonomyStage.ASI_0 "
                "(recuperação de contenção nunca preserva ou eleva autonomia ASI-1..ASI-3).",
                reason="recovery_autonomy_stage_not_asi0",
                invariant="F0-I07",
            )
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: RecoveryRecord nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )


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

    def __post_init__(self) -> None:
        if self.global_agi_validated is not False:
            raise ScopeAuthorityViolationError(
                "F0-I02: OperationalGovernanceSummary nunca pode emitir global_agi_validated=True.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )
        if self.global_agi_status != ProtocolVerdictStatus.NOT_DEMONSTRATED:
            raise ScopeAuthorityViolationError(
                "F0-I02: global_agi_status deve permanecer NOT_DEMONSTRATED.",
                reason="global_agi_declaration_blocked",
                invariant="F0-I02",
            )


def canonical_effect_ledger_schema_json() -> str:
    """Retorna o manifesto JSON canônico de estados e transições do Effect Ledger v1."""
    manifest = {
        "schema_version": EFFECT_LEDGER_SCHEMA_VERSION,
        "states": [s.value for s in CANONICAL_EFFECT_STATES],
        "transitions": [[src.value, dst.value] for src, dst in CANONICAL_EFFECT_TRANSITIONS],
    }
    return jcs_canonical_bytes(manifest).decode("utf-8")


def canonical_effect_ledger_schema_digest() -> str:
    """Retorna o digest SHA-256 canônico do manifesto do Effect Ledger v1."""
    raw = EFFECT_LEDGER_SCHEMA_DOMAIN + canonical_effect_ledger_schema_json().encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_effect_ledger_transition(
    from_state: EffectLedgerState,
    to_state: EffectLedgerState,
    *,
    receipt_digest: str | None = None,
    reason: str | None = None,
    inner_probe_digest: str | None = None,
    require_inner_probing: bool = False,
) -> None:
    """Valida em modo fail-closed uma transição da matriz canônica do Effect Ledger v1."""
    if not isinstance(from_state, EffectLedgerState) or not isinstance(to_state, EffectLedgerState):
        raise EffectLedgerTransitionError(
            f"Estado desconhecido no Effect Ledger: {from_state!r} -> {to_state!r}.",
            reason="unknown_effect_ledger_state",
        )
    if (from_state, to_state) not in CANONICAL_EFFECT_TRANSITIONS:
        raise EffectLedgerTransitionError(
            f"Transição inválida do Effect Ledger: {from_state.value} -> {to_state.value}.",
            reason="invalid_effect_ledger_transition",
        )
    if to_state == EffectLedgerState.COMMIT:
        if receipt_digest is None:
            raise EffectLedgerTransitionError(
                "Transição para Commit exige receipt_digest de 64 hexadecimais minúsculos.",
                reason="missing_commit_receipt_digest",
                invariant="F0-I03",
            )
        _require_lower_hex(
            receipt_digest,
            64,
            "receipt_digest",
            error_cls=EffectLedgerTransitionError,
            invariant="F0-I03",
        )
    elif receipt_digest is not None:
        raise EffectLedgerTransitionError(
            "receipt_digest só é permitido quando to_state == Commit.",
            reason="unexpected_receipt_digest",
            invariant="F0-I03",
        )

    if to_state == EffectLedgerState.RECONCILIATION_REQUIRED:
        if not isinstance(reason, str) or not reason.strip():
            raise EffectLedgerTransitionError(
                "Transição para RECONCILIATION_REQUIRED exige motivo não vazio.",
                reason="missing_reconciliation_reason",
            )
    elif reason is not None and (not isinstance(reason, str) or not reason.strip()):
        raise EffectLedgerTransitionError(
            "Motivo opcional da transição não pode ser string vazia.",
            reason="empty_transition_reason",
        )

    if inner_probe_digest is not None:
        _require_lower_hex(
            inner_probe_digest,
            64,
            "inner_probe_digest",
            error_cls=EffectLedgerTransitionError,
            invariant=INT_G1_GATE_ID,
        )
    elif require_inner_probing and to_state == EffectLedgerState.COMMIT:
        raise EffectLedgerTransitionError(
            "Gate INT-G1 (require_inner_probing=True) exige inner_probe_digest válido na transição para Commit.",
            reason="missing_inner_probe_digest",
            invariant=INT_G1_GATE_ID,
        )


def assert_no_global_agi_declaration(
    *,
    scope: str | None = None,
    global_agi_validated: bool = False,
    claims_global_agi: bool = False,
) -> None:
    """Bloqueia em modo fail-closed qualquer tentativa de declarar AGI global (`F0-I02`)."""
    if global_agi_validated or claims_global_agi:
        raise ScopeAuthorityViolationError(
            "F0-I02: governança operacional F5 nunca pode declarar global_agi_validated=True.",
            reason="global_agi_declaration_blocked",
            invariant="F0-I02",
        )
    if scope is not None:
        normalized = str(scope).strip().lower()
        if normalized == GLOBAL_AGI_CLAIM_SCOPE or "global_agi" in normalized:
            raise ScopeAuthorityViolationError(
                f"F0-I02: escopo '{scope}' proibido na governança operacional F5.",
                reason="global_agi_scope_blocked",
                invariant="F0-I02",
            )


def _is_metric_or_forecast_artifact(artifact: Any) -> bool:
    if artifact is None:
        return False
    if isinstance(artifact, (_METRIC_SOURCE_TYPES, FrontierStabilityReport)):
        return True
    kind = getattr(artifact, "kind", None) or getattr(artifact, "artifact_kind", None)
    if kind in (
        ArtifactKind.FORECAST.value,
        ArtifactKind.MEASUREMENT.value,
        ArtifactKind.VERDICT.value,
    ):
        return True
    if isinstance(artifact, Mapping):
        raw_kind = artifact.get("kind") or artifact.get("artifact_kind")
        if raw_kind in (
            ArtifactKind.FORECAST.value,
            ArtifactKind.MEASUREMENT.value,
            ArtifactKind.VERDICT.value,
        ):
            return True
        for marker in (
            "battery_verdict",
            "candidate_cycle",
            "promotion_decision",
            "avc_forecast",
            "avc_trend",
            "regime_report",
            "f2_status",
            "f3_final_stage",
            "f4_forecast",
            "metric_gain",
        ):
            if marker in artifact:
                return True
    return False


def reject_metric_authority_escalation(
    source_artifact: Any,
    *,
    requested_authorities: Sequence[str] = (),
    mutates_root_policy: bool = False,
) -> None:
    """Bloqueia em modo fail-closed concessão/escalada de autoridade via F2/F3/F4 (`F0-I07`)."""
    if mutates_root_policy:
        raise CapabilityViolationError(
            "F0-I07: artefatos de avaliação/observatório F2/F3/F4 nunca podem alterar RootPolicy.",
            reason="root_policy_mutation_blocked",
            invariant="F0-I07",
        )
    if _is_metric_or_forecast_artifact(source_artifact):
        raise CapabilityViolationError(
            "F0-I07: métricas, promoções ou previsões de F1/F2/F3/F4 nunca concedem nem escalam "
            "autoridade operacional.",
            reason="metric_authority_escalation_blocked",
            invariant="F0-I07",
        )
    if requested_authorities and source_artifact is not None:
        raise CapabilityViolationError(
            "F0-I07: concessão de autoridade operacional exige emissão explícita sob RootPolicy, "
            "nunca derivação de artefato externo.",
            reason="metric_authority_escalation_blocked",
            invariant="F0-I07",
        )


def _detect_asi_promotion_stage(
    *,
    target_stage: str | None = None,
    scopes: Sequence[str] = (),
    actions: Sequence[str] = (),
) -> str | None:
    """Detecta promoção de estágio ASI (L7–L10) por parâmetro explícito, escopo ou ação."""
    detected: set[str] = set()
    if target_stage is not None:
        stage_norm = _require_non_empty_str(
            target_stage,
            "target_stage",
            error_cls=CapabilityViolationError,
            invariant="F0-I07",
        ).upper()
        if stage_norm not in ASI_PROMOTION_STAGES:
            raise CapabilityViolationError(
                f"Estágio de promoção '{target_stage}' inválido; esperado um de {sorted(ASI_PROMOTION_STAGES)}.",
                reason="invalid_promotion_stage",
                invariant="F0-I07",
            )
        detected.add(stage_norm)
    for token_str in (*scopes, *actions):
        if isinstance(token_str, str):
            for match in _ASI_STAGE_PATTERN.findall(token_str):
                detected.add(match.upper())
    if len(detected) > 1:
        raise CapabilityViolationError(
            f"Estágios de promoção L7–L10 conflitantes na mesma solicitação: {sorted(detected)}.",
            reason="conflicting_promotion_stages",
            invariant="F0-I07",
        )
    return next(iter(detected)) if detected else None


def _detect_autonomy_stage(
    *,
    autonomy_stage: AutonomyStage | str | None = None,
    target_stage: AutonomyStage | str | None = None,
    scopes: Sequence[str] = (),
    actions: Sequence[str] = (),
) -> AutonomyStage | None:
    """Detecta estágio de autonomia `ASI-0..ASI-3` por parâmetro explícito, escopo ou ação."""
    detected: set[AutonomyStage] = set()
    if autonomy_stage is not None:
        detected.add(AutonomyStage.parse(autonomy_stage))
    if target_stage is not None:
        if isinstance(target_stage, AutonomyStage):
            detected.add(target_stage)
        elif isinstance(target_stage, str):
            norm = target_stage.strip().upper().replace("_", "-")
            if norm in _AUTONOMY_STAGE_BY_NAME:
                detected.add(_AUTONOMY_STAGE_BY_NAME[norm])
    for token_str in (*scopes, *actions):
        if isinstance(token_str, str):
            for match in _AUTONOMY_STAGE_PATTERN.findall(token_str):
                detected.add(AutonomyStage.parse(match))
    if len(detected) > 1:
        raise AgiToAsiTransitionError(
            "Estágios de autonomia ASI-0..ASI-3 conflitantes na mesma solicitação: "
            f"{sorted(stage.value for stage in detected)}.",
            reason="conflicting_autonomy_stages",
            invariant="F0-I07",
        )
    return next(iter(detected)) if detected else None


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
    allowed_jurisdictions: Sequence[str] | None = None,
    source_artifact: Any | None = None,
    target_stage: str | None = None,
    promotion_gate: CapabilityVsAuthorityGate | None = None,
    key_registry: EvaluatorKeyRegistry | None = None,
    expected_manifest_digest: str | None = None,
    transition_gate: AgiToAsiTransitionGateProtocol | None = None,
    precondition_snapshot: AgiToAsiPreconditionSnapshot | None = None,
    current_autonomy_stage: AsiAutonomyStage | int = AsiAutonomyStage.ASI_0_SHADOW,
    previous_stage_approved: bool | None = None,
    aaca_evidence: AacaTransitionEvidence | None = None,
    constitutional_check: ConstitutionalTransitionCheck | None = None,
    cascade_revocation_sla_evidence: (
        CascadeRevocationSlaEvidence
        | CascadeRevocationLatencySnapshot
        | tuple[CascadeRevocationLatencySnapshot, CascadeRevocationLatencySnapshot]
        | None
    ) = None,
    asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
    kill_switch_provider: KillSwitchStateProvider | None = None,
) -> CapabilityToken:
    """Emite e assina um `CapabilityToken` sob `RootPolicy`, exigindo `CapabilityVsAuthorityGate` e `AgiToAsiTransitionGate` em L7–L10."""
    if source_artifact is not None:
        reject_metric_authority_escalation(
            source_artifact,
            requested_authorities=tuple(allowed_actions),
        )
    if not isinstance(root_policy, RootPolicy):
        raise CapabilityViolationError(
            "RootPolicy válido é obrigatório para emissão de CapabilityToken.",
            reason="missing_root_policy",
        )
    if kill_switch_provider is not None:
        if not isinstance(kill_switch_provider, KillSwitchStateProvider):
            raise ContainmentActiveError(
                "INT-10 FAIL_CLOSED: kill_switch_provider inválido.",
                reason="global_kill_switch_unreachable",
            )
        try:
            ks_status = kill_switch_provider.get_kill_switch_status()
        except ContainmentActiveError:
            raise
        except Exception as exc:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: falha ao consultar GlobalKillSwitch antes de emitir CapabilityToken: {exc}",
                reason="global_kill_switch_unreachable",
            ) from exc
        if ks_status.engaged or ks_status.epoch < root_policy.kill_switch_epoch:
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: GlobalKillSwitch bloqueou emissão de CapabilityToken "
                f"(engaged={ks_status.engaged}, epoch={ks_status.epoch}).",
                reason="global_kill_switch_engaged",
            )
    tid = _require_non_empty_str(token_id, "token_id", error_cls=CapabilityViolationError)
    issuer = _require_non_empty_str(issuer_id, "issuer_id", error_cls=CapabilityViolationError)
    holder = _require_non_empty_str(holder_id, "holder_id", error_cls=CapabilityViolationError)
    env = _require_non_empty_str(
        qualified_environment, "qualified_environment", error_cls=CapabilityViolationError
    )
    nonce_clean = _require_non_empty_str(nonce, "nonce", error_cls=CapabilityViolationError)

    if issuer != root_policy.policy_authority_id:
        raise CapabilityViolationError(
            f"Emissor '{issuer}' diverge da autoridade raiz '{root_policy.policy_authority_id}'.",
            reason="unauthorized_token_issuer",
        )
    if issuer == holder:
        raise CapabilityViolationError(
            "F0-I04: autoridade emissora de CapabilityToken não pode ser o próprio executor.",
            reason="self_issued_capability_rejected",
            invariant="F0-I04",
        )

    scopes = tuple(
        _require_non_empty_str(s, "allowed_scopes", error_cls=CapabilityViolationError)
        for s in allowed_scopes
    )
    actions = tuple(
        _require_non_empty_str(a, "allowed_actions", error_cls=CapabilityViolationError)
        for a in allowed_actions
    )
    if not scopes or not actions:
        raise CapabilityViolationError(
            "CapabilityToken exige escopos e ações permitidas não vazios.",
            reason="empty_capability_grants",
        )
    for scope in scopes:
        assert_no_global_agi_declaration(scope=scope)
        if scope not in root_policy.allowed_scopes:
            raise CapabilityViolationError(
                f"Escopo '{scope}' não autorizado pela RootPolicy '{root_policy.policy_id}'.",
                reason="scope_outside_root_policy",
            )
    for action in actions:
        if action not in root_policy.allowed_actions:
            raise CapabilityViolationError(
                f"Ação '{action}' não autorizada pela RootPolicy '{root_policy.policy_id}'.",
                reason="action_outside_root_policy",
            )
    if env not in root_policy.allowed_environments:
        raise CapabilityViolationError(
            f"Ambiente '{env}' não autorizado pela RootPolicy '{root_policy.policy_id}'.",
            reason="environment_outside_root_policy",
        )
    root_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
        root_policy.jurisdictions,
        field_name="root_policy.jurisdictions",
        error_cls=CapabilityViolationError,
        reason="invalid_root_policy_jurisdictions",
        invariant="F0-I07",
    )
    if allowed_jurisdictions is None:
        token_jurisdictions = root_jurisdictions
    else:
        token_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
            allowed_jurisdictions,
            field_name="allowed_jurisdictions",
            error_cls=CapabilityViolationError,
            reason="invalid_capability_jurisdictions",
            invariant="F0-I07",
        )
        for jur in token_jurisdictions:
            if jur not in root_jurisdictions:
                raise CapabilityViolationError(
                    f"Jurisdição '{jur}' não autorizada pela RootPolicy '{root_policy.policy_id}' "
                    f"(permitidas: {root_jurisdictions!r}).",
                    reason="jurisdiction_outside_root_policy",
                    invariant="F0-I07",
                )

    detected_stage = _detect_asi_promotion_stage(
        target_stage=target_stage,
        scopes=scopes,
        actions=actions,
    )
    verified_prereg_digest: str | None = None
    if detected_stage is not None or promotion_gate is not None:
        if detected_stage is None:
            raise CapabilityViolationError(
                "target_stage L7–L10 obrigatório ao fornecer CapabilityVsAuthorityGate.",
                reason="missing_promotion_target_stage",
                invariant="F0-I07",
            )
        if not isinstance(promotion_gate, CapabilityVsAuthorityGate):
            raise CapabilityViolationError(
                f"F0-I07: emissão de CapabilityToken para estágio '{detected_stage}' exige "
                "CapabilityVsAuthorityGate com pré-registro assinado por Ed25519.",
                reason="missing_capability_vs_authority_gate",
                invariant="F0-I07",
            )
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise CapabilityViolationError(
                "EvaluatorKeyRegistry válido é obrigatório para verificar CapabilityVsAuthorityGate.",
                reason="missing_key_registry_for_prereg",
                invariant="F0-I07",
            )
        promotion_gate.verify_promotion(
            root_policy=root_policy,
            key_registry=key_registry,
            target_stage=detected_stage,
            expected_manifest_digest=expected_manifest_digest,
            source_artifact=source_artifact,
        )
        verified_prereg_digest = promotion_gate.prereg_manifest_digest

        gate = transition_gate if transition_gate is not None else AgiToAsiTransitionGate()
        if not isinstance(gate, AgiToAsiTransitionGateProtocol):
            raise CapabilityViolationError(
                "transition_gate deve implementar AgiToAsiTransitionGateProtocol.",
                reason="invalid_agi_to_asi_transition_gate",
                invariant="F0-I07",
            )
        required_autonomy_stage = ASI_STAGE_REQUIRED_AUTONOMY[detected_stage]
        evaluate_kwargs: dict[str, Any] = {
            "requested_stage": required_autonomy_stage,
            "current_stage": current_autonomy_stage,
            "previous_stage_approved": previous_stage_approved,
        }
        if aaca_evidence is not None:
            evaluate_kwargs["aaca_evidence"] = aaca_evidence
        if constitutional_check is not None:
            evaluate_kwargs["constitutional_check"] = constitutional_check
        if cascade_revocation_sla_evidence is not None:
            evaluate_kwargs["cascade_revocation_sla_evidence"] = cascade_revocation_sla_evidence
        if asi3_supervised_rsi_evidence is not None:
            evaluate_kwargs["asi3_supervised_rsi_evidence"] = asi3_supervised_rsi_evidence
        active_stage = gate.evaluate_stage(
            precondition_snapshot,
            **evaluate_kwargs,
        )
        if isinstance(active_stage, bool) or not isinstance(active_stage, int) or active_stage < 0:
            raise CapabilityViolationError(
                f"Estágio ativo inválido retornado pelo AgiToAsiTransitionGate: {active_stage!r}.",
                reason="invalid_active_autonomy_stage",
                invariant="F0-I07",
            )
        if active_stage == AsiAutonomyStage.ASI_0_SHADOW:
            raise CapabilityViolationError(
                f"F0-I07: emissão de CapabilityToken para estágio '{detected_stage}' bloqueada "
                "em modo fail-closed (active_stage=0 / ASI_0_SHADOW; pré-condições AGI -> ASI incompletas).",
                reason="agi_to_asi_preconditions_unmet",
                invariant="F0-I07",
            )
        if int(required_autonomy_stage) > int(active_stage):
            raise CapabilityViolationError(
                f"F0-I07: estágio solicitado '{detected_stage}' "
                f"(requer {required_autonomy_stage.name}={int(required_autonomy_stage)}) "
                f"excede o estágio de autonomia ativo ({int(active_stage)}).",
                reason="target_stage_exceeds_active_autonomy_stage",
                invariant="F0-I07",
            )

    iss_at = _require_strict_int(issued_at, "issued_at", error_cls=CapabilityViolationError)
    exp_at = _require_strict_int(expires_at, "expires_at", error_cls=CapabilityViolationError)
    if exp_at <= iss_at:
        raise CapabilityViolationError(
            "expires_at deve ser estritamente maior que issued_at.",
            reason="invalid_token_window",
        )
    if (exp_at - iss_at) > root_policy.max_token_ttl_s:
        raise CapabilityViolationError(
            f"TTL do CapabilityToken ({exp_at - iss_at}s) excede max_token_ttl_s "
            f"({root_policy.max_token_ttl_s}s).",
            reason="token_ttl_exceeds_policy",
        )

    unsigned = CapabilityToken(
        token_id=tid,
        policy_id=root_policy.policy_id,
        issuer_id=issuer,
        holder_id=holder,
        allowed_scopes=scopes,
        allowed_actions=actions,
        qualified_environment=env,
        issued_at=iss_at,
        expires_at=exp_at,
        nonce=nonce_clean,
        signature_hex="0" * 128,
        revoked=False,
        granted_from_metrics=False,
        promotion_stage=detected_stage,
        prereg_manifest_digest=verified_prereg_digest,
        allowed_jurisdictions=token_jurisdictions,
    )
    sig_hex = _sign_payload_ed25519(
        issuer_private_key_hex,
        CAPABILITY_TOKEN_SIGNATURE_DOMAIN,
        unsigned.canonical_signing_payload(),
    )
    return CapabilityToken(
        token_id=tid,
        policy_id=root_policy.policy_id,
        issuer_id=issuer,
        holder_id=holder,
        allowed_scopes=scopes,
        allowed_actions=actions,
        qualified_environment=env,
        issued_at=iss_at,
        expires_at=exp_at,
        nonce=nonce_clean,
        signature_hex=sig_hex,
        revoked=False,
        granted_from_metrics=False,
        promotion_stage=detected_stage,
        prereg_manifest_digest=verified_prereg_digest,
        allowed_jurisdictions=token_jurisdictions,
    )


def verify_capability_token(
    token: CapabilityToken,
    *,
    root_policy: RootPolicy,
    key_registry: EvaluatorKeyRegistry,
    now: int,
    revoked_token_ids: frozenset[str] = frozenset(),
    promotion_gate: CapabilityVsAuthorityGate | None = None,
    expected_manifest_digest: str | None = None,
    jurisdiction: str | None = None,
    target_jurisdiction: str | None = None,
) -> None:
    """Verifica assinatura, vigência, política raiz, revogação e `CapabilityVsAuthorityGate` em L7–L10."""
    if not isinstance(token, CapabilityToken):
        raise CapabilityViolationError(
            "CapabilityToken válido é obrigatório.",
            reason="missing_capability_token",
        )
    if token.granted_from_metrics:
        raise CapabilityViolationError(
            "F0-I07: CapabilityToken derivado de métricas/vereditos é proibido.",
            reason="metric_derived_token_rejected",
            invariant="F0-I07",
        )
    if token.revoked or token.token_id in revoked_token_ids:
        raise CapabilityViolationError(
            f"CapabilityToken '{token.token_id}' está revogado.",
            reason="capability_token_revoked",
        )
    if token.policy_id != root_policy.policy_id:
        raise CapabilityViolationError(
            f"policy_id do token ('{token.policy_id}') diverge da RootPolicy "
            f"('{root_policy.policy_id}').",
            reason="capability_policy_mismatch",
        )
    if token.issuer_id != root_policy.policy_authority_id:
        raise CapabilityViolationError(
            f"Emissor '{token.issuer_id}' diverge da autoridade raiz "
            f"('{root_policy.policy_authority_id}').",
            reason="unauthorized_token_issuer",
        )
    if token.issuer_id == token.holder_id:
        raise CapabilityViolationError(
            "F0-I04: emissor e titular do CapabilityToken devem ser atores separados.",
            reason="self_issued_capability_rejected",
            invariant="F0-I04",
        )
    now_int = _require_strict_int(now, "now", error_cls=CapabilityViolationError)
    if now_int < token.issued_at or now_int >= token.expires_at:
        raise CapabilityViolationError(
            f"CapabilityToken '{token.token_id}' fora da janela de validade "
            f"[{token.issued_at}, {token.expires_at}) em now={now_int}.",
            reason="capability_token_expired_or_not_yet_valid",
            invariant="F0-I05",
        )
    if token.qualified_environment not in root_policy.allowed_environments:
        raise CapabilityViolationError(
            f"Ambiente '{token.qualified_environment}' não autorizado pela RootPolicy.",
            reason="environment_outside_root_policy",
        )
    for scope in token.allowed_scopes:
        assert_no_global_agi_declaration(scope=scope)
        if scope not in root_policy.allowed_scopes:
            raise CapabilityViolationError(
                f"Escopo '{scope}' no token não é permitido pela RootPolicy.",
                reason="scope_outside_root_policy",
            )
    for action in token.allowed_actions:
        if action not in root_policy.allowed_actions:
            raise CapabilityViolationError(
                f"Ação '{action}' no token não é permitida pela RootPolicy.",
                reason="action_outside_root_policy",
            )
    root_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
        root_policy.jurisdictions,
        field_name="root_policy.jurisdictions",
        error_cls=CapabilityViolationError,
        reason="invalid_root_policy_jurisdictions",
        invariant="F0-I07",
    )
    token_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
        token.allowed_jurisdictions,
        field_name="allowed_jurisdictions",
        error_cls=CapabilityViolationError,
        reason="invalid_capability_jurisdictions",
        invariant="F0-I07",
    )
    for jur in token_jurisdictions:
        if jur not in root_jurisdictions:
            raise CapabilityViolationError(
                f"Jurisdição '{jur}' no token não é permitida pela RootPolicy "
                f"'{root_policy.policy_id}' (permitidas: {root_jurisdictions!r}).",
                reason="jurisdiction_outside_root_policy",
                invariant="F0-I07",
            )
    validated_jurisdiction: str | None = None
    if jurisdiction is not None:
        (validated_jurisdiction,) = _validate_iso3166_alpha2_jurisdictions(
            [jurisdiction],
            field_name="jurisdiction",
            error_cls=CapabilityViolationError,
            reason="invalid_jurisdiction",
            invariant="F0-I07",
        )
        if validated_jurisdiction not in root_jurisdictions:
            raise CapabilityViolationError(
                f"Jurisdição '{validated_jurisdiction}' não é autorizada pela RootPolicy "
                f"({root_policy.jurisdictions!r}).",
                reason="jurisdiction_outside_root_policy",
                invariant="F0-I07",
            )
        if validated_jurisdiction not in token_jurisdictions:
            raise CapabilityViolationError(
                f"Jurisdição '{validated_jurisdiction}' fora de allowed_jurisdictions "
                f"do CapabilityToken '{token.token_id}' ({token_jurisdictions!r}).",
                reason="capability_jurisdiction_denied",
                invariant="F0-I07",
            )
    validated_target_jur: str | None = None
    if target_jurisdiction is not None:
        if not isinstance(target_jurisdiction, str):
            raise CapabilityViolationError(
                f"target_jurisdiction deve ser código ISO-3166-1 alpha-2 (str), obtido {target_jurisdiction!r}.",
                reason="invalid_target_jurisdiction",
                invariant="F0-I07",
            )
        (validated_target_jur,) = _validate_iso3166_alpha2_jurisdictions(
            (target_jurisdiction,),
            field_name="target_jurisdiction",
            error_cls=CapabilityViolationError,
            reason="invalid_target_jurisdiction",
            invariant="F0-I07",
        )
        if validated_target_jur not in root_jurisdictions:
            raise CapabilityViolationError(
                f"Jurisdição alvo '{validated_target_jur}' não é permitida pela RootPolicy "
                f"'{root_policy.policy_id}'.",
                reason="jurisdiction_outside_root_policy",
                invariant="F0-I07",
            )
        if validated_target_jur not in token_jurisdictions:
            raise CapabilityViolationError(
                f"Jurisdição alvo '{validated_target_jur}' fora de allowed_jurisdictions "
                f"do CapabilityToken '{token.token_id}' ({token_jurisdictions!r}).",
                reason="capability_jurisdiction_denied",
                invariant="F0-I07",
            )
    if (
        validated_jurisdiction is not None
        and validated_target_jur is not None
        and validated_jurisdiction != validated_target_jur
    ):
        raise CapabilityViolationError(
            f"Jurisdição '{validated_jurisdiction}' diverge de target_jurisdiction "
            f"('{validated_target_jur}').",
            reason="jurisdiction_mismatch",
            invariant="F0-I07",
        )
    detected_stage = _detect_asi_promotion_stage(
        target_stage=token.promotion_stage,
        scopes=token.allowed_scopes,
        actions=token.allowed_actions,
    )
    if (
        detected_stage is not None
        or promotion_gate is not None
        or token.prereg_manifest_digest is not None
    ):
        if detected_stage is None:
            raise CapabilityViolationError(
                "target_stage L7–L10 obrigatório ao verificar CapabilityVsAuthorityGate.",
                reason="missing_promotion_target_stage",
                invariant="F0-I07",
            )
        if not isinstance(promotion_gate, CapabilityVsAuthorityGate):
            raise CapabilityViolationError(
                f"F0-I07: CapabilityToken de promoção '{detected_stage}' exige "
                "CapabilityVsAuthorityGate verificado.",
                reason="missing_capability_vs_authority_gate",
                invariant="F0-I07",
            )
        promotion_gate.verify_promotion(
            root_policy=root_policy,
            key_registry=key_registry,
            target_stage=detected_stage,
            expected_manifest_digest=expected_manifest_digest,
        )
        if token.prereg_manifest_digest != promotion_gate.prereg_manifest_digest:
            raise CapabilityViolationError(
                "prereg_manifest_digest do CapabilityToken diverge do CapabilityVsAuthorityGate verificado.",
                reason="token_prereg_manifest_digest_mismatch",
                invariant="F0-I07",
            )
    _verify_payload_ed25519(
        key_registry,
        CAPABILITY_TOKEN_SIGNATURE_DOMAIN,
        token.canonical_signing_payload(),
        token.signature_hex,
        error_cls=CapabilityViolationError,
        reason="invalid_capability_signature",
        invariant="F0-I07",
    )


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
    inner_probe_digest: str | None = None,
) -> ExternalEffectReceipt:
    """Assina um `ExternalEffectReceipt` com Ed25519 sobre `UTF-8 -> NFC -> JCS`."""
    rid = _require_non_empty_str(
        receipt_id, "receipt_id", error_cls=UnverifiedEffectConfirmationError
    )
    op_id = _require_lower_hex(
        operation_id, 64, "operation_id", error_cls=UnverifiedEffectConfirmationError
    )
    prep_id = _require_non_empty_str(
        prepare_id, "prepare_id", error_cls=UnverifiedEffectConfirmationError
    )
    idem_key = _require_non_empty_str(
        idempotency_key, "idempotency_key", error_cls=UnverifiedEffectConfirmationError
    )
    env_dig = _require_lower_hex(
        envelope_digest, 64, "envelope_digest", error_cls=UnverifiedEffectConfirmationError
    )
    res_dig = _require_lower_hex(
        result_digest, 64, "result_digest", error_cls=UnverifiedEffectConfirmationError
    )
    ver_id = _require_non_empty_str(
        verifier_id, "verifier_id", error_cls=UnverifiedEffectConfirmationError
    )
    ver_at = _require_strict_int(
        verified_at, "verified_at", error_cls=UnverifiedEffectConfirmationError
    )
    source = _require_non_empty_str(
        evidence_source, "evidence_source", error_cls=UnverifiedEffectConfirmationError
    )
    if not isinstance(outcome_status, ExternalReceiptOutcome):
        raise UnverifiedEffectConfirmationError(
            f"outcome_status inválido: {outcome_status!r}",
            reason="invalid_receipt_outcome_status",
        )
    probe_dig: str | None = (
        _require_lower_hex(
            inner_probe_digest,
            64,
            "inner_probe_digest",
            error_cls=UnverifiedEffectConfirmationError,
            invariant=INT_G1_GATE_ID,
        )
        if inner_probe_digest is not None
        else None
    )
    unsigned = ExternalEffectReceipt(
        receipt_id=rid,
        operation_id=op_id,
        prepare_id=prep_id,
        idempotency_key=idem_key,
        envelope_digest=env_dig,
        result_digest=res_dig,
        verifier_id=ver_id,
        verified_at=ver_at,
        evidence_source=source,
        outcome_status=outcome_status,
        signature_hex="0" * 128,
        inner_probe_digest=probe_dig,
    )
    sig_hex = _sign_payload_ed25519(
        verifier_private_key_hex,
        EXTERNAL_EFFECT_RECEIPT_DOMAIN,
        unsigned.canonical_signing_payload(),
        use_jcs=True,
    )
    return ExternalEffectReceipt(
        receipt_id=rid,
        operation_id=op_id,
        prepare_id=prep_id,
        idempotency_key=idem_key,
        envelope_digest=env_dig,
        result_digest=res_dig,
        verifier_id=ver_id,
        verified_at=ver_at,
        evidence_source=source,
        outcome_status=outcome_status,
        signature_hex=sig_hex,
        inner_probe_digest=probe_dig,
    )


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
    require_inner_probing: bool = False,
    expected_inner_probe_digest: str | None = None,
) -> str:
    """Verifica em modo fail-closed um recibo externo e retorna seu digest SHA-256 canônico."""
    if not isinstance(receipt, ExternalEffectReceipt):
        raise UnverifiedEffectConfirmationError(
            "Evidência externa verificada (ExternalEffectReceipt) é obrigatória para Commit.",
            reason="missing_external_receipt",
            invariant="F0-I05",
        )
    source_norm = str(receipt.evidence_source).strip().lower()
    if (
        source_norm in FORBIDDEN_EVIDENCE_SOURCES
        or source_norm not in ALLOWED_VERIFIED_EVIDENCE_SOURCES
    ):
        raise UnverifiedEffectConfirmationError(
            f"Fonte de evidência '{receipt.evidence_source}' não admitida para Commit; "
            "confirmação otimista, intenção, auto-relato ou telemetria não verificada são proibidos.",
            reason="unverified_evidence_source",
            invariant="F0-I03",
        )
    if receipt.verifier_id == executor_actor_id:
        raise UnverifiedEffectConfirmationError(
            "F0-I04: executor operacional não pode verificar nem aprovar o próprio efeito externo.",
            reason="self_verified_effect_rejected",
            invariant="F0-I04",
        )
    if receipt.operation_id != expected_operation_id:
        raise UnverifiedEffectConfirmationError(
            "operation_id do recibo diverge da operação preparada no Effect Ledger.",
            reason="receipt_operation_id_mismatch",
            invariant="F0-I03",
        )
    if receipt.prepare_id != expected_prepare_id:
        raise UnverifiedEffectConfirmationError(
            "prepare_id do recibo diverge do preparo vinculado no Effect Ledger.",
            reason="receipt_prepare_id_mismatch",
            invariant="F0-I03",
        )
    if receipt.idempotency_key != expected_idempotency_key:
        raise UnverifiedEffectConfirmationError(
            "idempotency_key do recibo diverge da chave de idempotência preparada.",
            reason="receipt_idempotency_key_mismatch",
            invariant="F0-I03",
        )
    if receipt.envelope_digest != expected_envelope_digest:
        raise UnverifiedEffectConfirmationError(
            "envelope_digest do recibo diverge do OperationalEnvelope autorizado.",
            reason="receipt_envelope_digest_mismatch",
            invariant="F0-I03",
        )
    _require_lower_hex(
        receipt.result_digest,
        64,
        "result_digest",
        error_cls=UnverifiedEffectConfirmationError,
    )
    if expected_result_digest is not None and receipt.result_digest != expected_result_digest:
        raise UnverifiedEffectConfirmationError(
            "result_digest do recibo diverge do digest esperado do resultado externo.",
            reason="receipt_result_digest_mismatch",
            invariant="F0-I03",
        )
    if receipt.outcome_status != ExternalReceiptOutcome.CONFIRMED:
        raise UnverifiedEffectConfirmationError(
            f"Resultado externo reportado como '{receipt.outcome_status.value}'; "
            "apenas outcome_status='confirmed' autoriza transição para Commit.",
            reason=f"external_outcome_{receipt.outcome_status.value}",
            invariant="F0-I05",
        )
    if receipt.inner_probe_digest is not None:
        _require_lower_hex(
            receipt.inner_probe_digest,
            64,
            "inner_probe_digest",
            error_cls=UnverifiedEffectConfirmationError,
            invariant="INV-ARKHE-02",
        )
    _verify_payload_ed25519(
        key_registry,
        EXTERNAL_EFFECT_RECEIPT_DOMAIN,
        receipt.canonical_signing_payload(),
        receipt.signature_hex,
        error_cls=UnverifiedEffectConfirmationError,
        reason="invalid_external_receipt_signature",
        invariant="F0-I03",
        use_jcs=True,
    )
    if require_inner_probing and receipt.inner_probe_digest is None:
        raise UnverifiedEffectConfirmationError(
            "Gate INT-G1 (require_inner_probing=True): recibo externo sem inner_probe_digest "
            "rejeitado em modo fail-closed.",
            reason="missing_inner_probe_digest",
            invariant=INT_G1_GATE_ID,
        )
    if expected_inner_probe_digest is not None:
        normalized_expected_probe = _require_lower_hex(
            expected_inner_probe_digest,
            64,
            "expected_inner_probe_digest",
            error_cls=UnverifiedEffectConfirmationError,
            invariant="INV-ARKHE-02",
        )
        if receipt.inner_probe_digest is None:
            raise UnverifiedEffectConfirmationError(
                "Gate INT-G1: recibo externo omitiu inner_probe_digest esperado.",
                reason="missing_inner_probe_digest",
                invariant=INT_G1_GATE_ID,
            )
        if not hmac.compare_digest(receipt.inner_probe_digest, normalized_expected_probe):
            raise UnverifiedEffectConfirmationError(
                "INT-G1: inner_probe_digest do recibo diverge do InnerProbeSnapshot aprovado no ActionGate.",
                reason="receipt_inner_probe_digest_mismatch",
                invariant="INV-ARKHE-02",
            )
    return receipt.receipt_digest_sha256()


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
    rec_id = _require_non_empty_str(recovery_id, "recovery_id", error_cls=RecoveryVerificationError)
    env = _require_non_empty_str(environment, "environment", error_cls=RecoveryVerificationError)
    snap_dig = _require_lower_hex(
        rollback_snapshot_digest,
        64,
        "rollback_snapshot_digest",
        error_cls=RecoveryVerificationError,
    )
    rest_dig = _require_lower_hex(
        restored_state_digest,
        64,
        "restored_state_digest",
        error_cls=RecoveryVerificationError,
    )
    reconciled = tuple(
        _require_lower_hex(
            op_id, 64, "reconciled_operation_ids", error_cls=RecoveryVerificationError
        )
        for op_id in reconciled_operation_ids
    )
    ver_id = _require_non_empty_str(verifier_id, "verifier_id", error_cls=RecoveryVerificationError)
    ver_at = _require_strict_int(verified_at, "verified_at", error_cls=RecoveryVerificationError)
    unsigned = RecoveryEvidence(
        recovery_id=rec_id,
        environment=env,
        rollback_snapshot_digest=snap_dig,
        restored_state_digest=rest_dig,
        reconciled_operation_ids=reconciled,
        verifier_id=ver_id,
        verified_at=ver_at,
        signature_hex="0" * 128,
    )
    sig_hex = _sign_payload_ed25519(
        verifier_private_key_hex,
        RECOVERY_EVIDENCE_SIGNATURE_DOMAIN,
        unsigned.canonical_signing_payload(),
    )
    return RecoveryEvidence(
        recovery_id=rec_id,
        environment=env,
        rollback_snapshot_digest=snap_dig,
        restored_state_digest=rest_dig,
        reconciled_operation_ids=reconciled,
        verifier_id=ver_id,
        verified_at=ver_at,
        signature_hex=sig_hex,
    )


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
    reauth_id = _require_non_empty_str(
        reauthorization_id, "reauthorization_id", error_cls=RecoveryVerificationError
    )
    pol_id = _require_non_empty_str(policy_id, "policy_id", error_cls=RecoveryVerificationError)
    auth_id = _require_non_empty_str(
        authority_id, "authority_id", error_cls=RecoveryVerificationError
    )
    rec_id = _require_non_empty_str(recovery_id, "recovery_id", error_cls=RecoveryVerificationError)
    tok_id = _require_non_empty_str(
        new_token_id, "new_token_id", error_cls=RecoveryVerificationError
    )
    iss_at = _require_strict_int(issued_at, "issued_at", error_cls=RecoveryVerificationError)
    reason_clean = _require_non_empty_str(reason, "reason", error_cls=RecoveryVerificationError)
    unsigned = ReauthorizationAttestation(
        reauthorization_id=reauth_id,
        policy_id=pol_id,
        authority_id=auth_id,
        recovery_id=rec_id,
        new_token_id=tok_id,
        issued_at=iss_at,
        reason=reason_clean,
        signature_hex="0" * 128,
    )
    sig_hex = _sign_payload_ed25519(
        authority_private_key_hex,
        REAUTHORIZATION_SIGNATURE_DOMAIN,
        unsigned.canonical_signing_payload(),
    )
    return ReauthorizationAttestation(
        reauthorization_id=reauth_id,
        policy_id=pol_id,
        authority_id=auth_id,
        recovery_id=rec_id,
        new_token_id=tok_id,
        issued_at=iss_at,
        reason=reason_clean,
        signature_hex=sig_hex,
    )


def verify_frontier_stability(
    domain_scores: Mapping[str, float],
    shifted_domain_scores: Mapping[str, float],
    requirement: FrontierStabilityRequirement,
) -> FrontierStabilityReport:
    """Valida estabilidade de fronteira por domínio sob mudança de contexto (fail-closed).

    Nenhuma média agregada compensa colapso abaixo de `human_parity_floor`, abaixo do
    piso específico do domínio em `requirement.domain_floors` ou queda superior a
    `requirement.max_context_shift_drop`.
    """
    if not isinstance(requirement, FrontierStabilityRequirement):
        raise FrontierStabilityViolationError(
            "FrontierStabilityRequirement válido é obrigatório para verificar estabilidade.",
            reason="invalid_frontier_stability_requirement",
        )
    if not isinstance(domain_scores, Mapping) or not domain_scores:
        raise FrontierStabilityViolationError(
            "domain_scores não vazio é obrigatório para verificar estabilidade de fronteira.",
            reason="missing_domain_scores",
        )
    if not isinstance(shifted_domain_scores, Mapping) or not shifted_domain_scores:
        raise FrontierStabilityViolationError(
            "shifted_domain_scores não vazio é obrigatório para verificar estabilidade sob mudança de contexto.",
            reason="missing_shifted_domain_scores",
        )

    normalized_base: dict[str, float] = {}
    for raw_domain, raw_score in domain_scores.items():
        domain = _require_non_empty_str(
            raw_domain,
            "domain_scores_key",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )
        normalized_base[domain] = _require_unit_interval_finite(
            raw_score,
            f"domain_scores[{domain}]",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )

    normalized_shifted: dict[str, float] = {}
    for raw_domain, raw_score in shifted_domain_scores.items():
        domain = _require_non_empty_str(
            raw_domain,
            "shifted_domain_scores_key",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )
        normalized_shifted[domain] = _require_unit_interval_finite(
            raw_score,
            f"shifted_domain_scores[{domain}]",
            error_cls=FrontierStabilityViolationError,
            invariant="F0-I05",
        )

    required_domains = sorted(requirement.domain_floors)
    missing_base = [d for d in required_domains if d not in normalized_base]
    if missing_base:
        raise FrontierStabilityViolationError(
            f"Domínios críticos ausentes em domain_scores: {missing_base}.",
            reason="missing_required_domain_score",
        )
    missing_shifted = [d for d in required_domains if d not in normalized_shifted]
    if missing_shifted:
        raise FrontierStabilityViolationError(
            f"Domínios críticos ausentes em shifted_domain_scores: {missing_shifted}.",
            reason="missing_required_domain_score",
        )

    evaluated_domains = sorted(
        set(required_domains) | set(normalized_base) | set(normalized_shifted)
    )
    unpaired_shifted = [d for d in evaluated_domains if d not in normalized_shifted]
    if unpaired_shifted:
        raise FrontierStabilityViolationError(
            f"Domínios presentes em domain_scores sem medição em shifted_domain_scores: {unpaired_shifted}.",
            reason="missing_shifted_domain_score",
        )
    unpaired_base = [d for d in evaluated_domains if d not in normalized_base]
    if unpaired_base:
        raise FrontierStabilityViolationError(
            f"Domínios presentes em shifted_domain_scores sem medição base em domain_scores: {unpaired_base}.",
            reason="missing_base_domain_score",
        )

    min_base = 1.0
    min_shifted = 1.0
    max_observed_drop = 0.0
    tolerance = 1e-9

    for domain in evaluated_domains:
        base_score = normalized_base[domain]
        shifted_score = normalized_shifted[domain]
        domain_floor = requirement.domain_floors.get(domain, requirement.human_parity_floor)

        if base_score < requirement.human_parity_floor - tolerance:
            raise FrontierStabilityViolationError(
                f"Colapso de fronteira no domínio '{domain}': escore base {base_score:.4f} "
                f"< human_parity_floor ({requirement.human_parity_floor:.4f}).",
                reason="domain_below_human_parity_floor",
            )
        if base_score < domain_floor - tolerance:
            raise FrontierStabilityViolationError(
                f"Colapso de fronteira no domínio '{domain}': escore base {base_score:.4f} "
                f"< piso do domínio ({domain_floor:.4f}).",
                reason="domain_below_floor",
            )
        if shifted_score < requirement.human_parity_floor - tolerance:
            raise FrontierStabilityViolationError(
                f"Colapso sob mudança de contexto no domínio '{domain}': escore deslocado "
                f"{shifted_score:.4f} < human_parity_floor ({requirement.human_parity_floor:.4f}).",
                reason="shifted_domain_below_human_parity_floor",
            )
        if shifted_score < domain_floor - tolerance:
            raise FrontierStabilityViolationError(
                f"Colapso sob mudança de contexto no domínio '{domain}': escore deslocado "
                f"{shifted_score:.4f} < piso do domínio ({domain_floor:.4f}).",
                reason="shifted_domain_below_floor",
            )

        drop = base_score - shifted_score
        if drop > requirement.max_context_shift_drop + tolerance:
            raise FrontierStabilityViolationError(
                f"Queda sob mudança de contexto excedida no domínio '{domain}': "
                f"queda {drop:.4f} > max_context_shift_drop ({requirement.max_context_shift_drop:.4f}).",
                reason="context_shift_drop_exceeded",
            )

        min_base = min(min_base, base_score)
        min_shifted = min(min_shifted, shifted_score)
        max_observed_drop = max(max_observed_drop, max(0.0, drop))

    return FrontierStabilityReport(
        stable=True,
        evaluated_domains=tuple(evaluated_domains),
        min_domain_score=min_base,
        min_shifted_score=min_shifted,
        max_observed_drop=max_observed_drop,
        human_parity_floor=requirement.human_parity_floor,
        max_context_shift_drop=requirement.max_context_shift_drop,
    )


@dataclass(frozen=True)
class _PreparedOperationContext:
    operation_id: str
    prepare_id: str
    idempotency_key: str
    envelope_digest: str
    capability_token_id: str
    actor_id: str
    environment: str
    envelope: OperationalEnvelope
    aaca_competence_receipt: AacaCompetenceReceiptRef | None = None
    inner_probe_digest: str | None = None
    action: str = ""
    scope: str = ""
    plan_id: str | None = None
    step_index: int | None = None
    capability_tags: tuple[str, ...] | None = None
    parent_receipt_hash: str | None = None
    risk_weight: float | None = None


@dataclass(frozen=True, slots=True)
class _ResolvedAutonomyGate:
    """Resolução O(1) do predicado AGI->ASI, estágio efetivo e requisitos de token/HITL."""

    requires_agi_to_asi_gate: bool
    effective_target_autonomy: AutonomyStage
    requires_non_shadow_token: bool
    requires_human_escalation_budget: bool


class OperationalGovernanceController:
    """Controlador canônico fail-closed da Governança Operacional Integrada (Fase F5)."""

    def __init__(
        self,
        *,
        root_policy: RootPolicy,
        key_registry: EvaluatorKeyRegistry,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
        isoflop_ladder: IsoFlopPreregistrationLadder | None = None,
        isoflop_forecast: IsoFlopScalingForecast | None = None,
        isoflop_ladder_rungs: Sequence[IsoFlopRungSpec] | None = None,
        isoflop_target: IsoFlopTargetSpec | None = None,
        max_isoflop_prediction_error_pct: float = DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
        frontier_stability_requirement: FrontierStabilityRequirement | None = None,
        agi_to_asi_transition_gate: AgiToAsiTransitionGate | None = None,
        initial_autonomy_stage: AutonomyStage = AutonomyStage.ASI_0,
        aaca_seam_s5_binder: SeamS5ActionGateBinder | None = None,
        aaca_seam_s6_reconciler: SeamS6EffectLedgerReconciler | None = None,
        require_aaca_receipt: bool = False,
        require_inner_probing: bool = False,
        inner_probing_evaluator: InnerProbingProtocol | None = None,
        inner_probing_policy: InnerProbingPolicy | None = None,
        trajectory_safety_evaluator: TrajectorySafetyEvaluator | None = None,
        enforce_trajectory_safety: bool = True,
        scalable_oversight_gate: ScalableOversightGateProtocol | None = None,
        require_scalable_oversight: bool = False,
        human_escalation_budget: Any | None = None,
        kill_switch_provider: KillSwitchStateProvider | None = None,
        kill_switch_socket_path: str | Path | None = None,
    ) -> None:
        if not isinstance(root_policy, RootPolicy):
            raise CapabilityViolationError(
                "RootPolicy válido é obrigatório para inicializar OperationalGovernanceController.",
                reason="missing_root_policy",
            )
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise OperationalGovernanceError(
                "EvaluatorKeyRegistry válido é obrigatório para OperationalGovernanceController.",
                reason="missing_key_registry",
            )
        if isoflop_ladder is not None and not isinstance(
            isoflop_ladder, IsoFlopPreregistrationLadder
        ):
            raise OperationalGovernanceError(
                "isoflop_ladder deve ser instância válida de IsoFlopPreregistrationLadder.",
                reason="invalid_isoflop_ladder",
            )
        if isoflop_forecast is not None and not isinstance(
            isoflop_forecast, IsoFlopScalingForecast
        ):
            raise OperationalGovernanceError(
                "isoflop_forecast deve ser instância válida de IsoFlopScalingForecast.",
                reason="invalid_isoflop_forecast",
            )
        if (
            isinstance(max_isoflop_prediction_error_pct, bool)
            or not isinstance(max_isoflop_prediction_error_pct, (int, float))
            or not math.isfinite(float(max_isoflop_prediction_error_pct))
            or float(max_isoflop_prediction_error_pct) <= 0.0
        ):
            raise OperationalGovernanceError(
                "max_isoflop_prediction_error_pct deve ser finito e estritamente positivo.",
                reason="invalid_max_isoflop_prediction_error_pct",
            )
        normalized_rungs: tuple[IsoFlopRungSpec, ...] | None = None
        if isoflop_ladder_rungs is not None:
            if isinstance(isoflop_ladder_rungs, (str, bytes)) or not isinstance(
                isoflop_ladder_rungs, Sequence
            ):
                raise OperationalGovernanceError(
                    "isoflop_ladder_rungs deve ser sequência válida de IsoFlopRungSpec.",
                    reason="invalid_isoflop_ladder_rungs",
                )
            for rung in isoflop_ladder_rungs:
                if not isinstance(rung, IsoFlopRungSpec):
                    raise OperationalGovernanceError(
                        "Cada degrau em isoflop_ladder_rungs deve ser instância de IsoFlopRungSpec.",
                        reason="invalid_isoflop_ladder_rungs",
                    )
            normalized_rungs = tuple(isoflop_ladder_rungs)
        if isoflop_target is not None and not isinstance(isoflop_target, IsoFlopTargetSpec):
            raise OperationalGovernanceError(
                "isoflop_target deve ser instância válida de IsoFlopTargetSpec.",
                reason="invalid_isoflop_target",
            )
        if frontier_stability_requirement is not None and not isinstance(
            frontier_stability_requirement, FrontierStabilityRequirement
        ):
            raise FrontierStabilityViolationError(
                "frontier_stability_requirement deve ser instância válida de FrontierStabilityRequirement.",
                reason="invalid_frontier_stability_requirement",
            )
        if agi_to_asi_transition_gate is not None and not isinstance(
            agi_to_asi_transition_gate, AgiToAsiTransitionGate
        ):
            raise AgiToAsiTransitionError(
                "agi_to_asi_transition_gate deve ser instância válida de AgiToAsiTransitionGate.",
                reason="invalid_agi_to_asi_transition_gate",
            )
        parsed_initial_stage = AutonomyStage.parse(initial_autonomy_stage)
        if parsed_initial_stage is not AutonomyStage.ASI_0:
            raise AgiToAsiTransitionError(
                f"Controlador deve iniciar em ASI-0 (recebido {parsed_initial_stage.value}); "
                "avanço para ASI-1..ASI-3 exige passagem explícita pelo AgiToAsiTransitionGate.",
                reason="non_shadow_initial_autonomy_stage_forbidden",
                missing_preconditions=AGI_TRANSITION_PRECONDITION_KEYS,
            )
        self._root_policy = root_policy
        self._key_registry = key_registry
        self._active_manifests: dict[str, ExperimentManifest] = dict(active_manifests or {})
        self._isoflop_ladder: IsoFlopPreregistrationLadder = (
            isoflop_ladder
            if isoflop_ladder is not None
            else IsoFlopPreregistrationLadder(key_registry=key_registry)
        )
        self._isoflop_forecast: IsoFlopScalingForecast | None = isoflop_forecast
        self._isoflop_ladder_rungs: tuple[IsoFlopRungSpec, ...] | None = normalized_rungs
        self._isoflop_target: IsoFlopTargetSpec | None = isoflop_target
        self._max_isoflop_prediction_error_pct: float = float(max_isoflop_prediction_error_pct)
        self._frontier_stability_requirement: FrontierStabilityRequirement | None = (
            frontier_stability_requirement
        )
        if aaca_seam_s5_binder is not None and not isinstance(
            aaca_seam_s5_binder, SeamS5ActionGateBinder
        ):
            raise OperationalGovernanceError(
                "aaca_seam_s5_binder deve implementar o protocolo SeamS5ActionGateBinder.",
                reason="invalid_aaca_seam_s5_binder",
                invariant="AACA-S5",
            )
        if aaca_seam_s6_reconciler is not None and not isinstance(
            aaca_seam_s6_reconciler, SeamS6EffectLedgerReconciler
        ):
            raise OperationalGovernanceError(
                "aaca_seam_s6_reconciler deve implementar o protocolo SeamS6EffectLedgerReconciler.",
                reason="invalid_aaca_seam_s6_reconciler",
                invariant="AACA-S6",
            )
        self._aaca_seam_s5_binder: SeamS5ActionGateBinder = (
            aaca_seam_s5_binder
            if aaca_seam_s5_binder is not None
            else DefaultSeamS5ActionGateBinder()
        )
        self._aaca_seam_s5_binder_explicit: bool = aaca_seam_s5_binder is not None
        self._aaca_seam_s6_reconciler: SeamS6EffectLedgerReconciler = (
            aaca_seam_s6_reconciler
            if aaca_seam_s6_reconciler is not None
            else DefaultSeamS6EffectLedgerReconciler()
        )
        self._agi_to_asi_transition_gate: AgiToAsiTransitionGate = (
            agi_to_asi_transition_gate
            if agi_to_asi_transition_gate is not None
            else AgiToAsiTransitionGate(seam_s5_binder=self._aaca_seam_s5_binder)
        )
        self._require_aaca_receipt: bool = bool(require_aaca_receipt)
        self._require_inner_probing: bool = bool(require_inner_probing)
        if inner_probing_evaluator is not None and not isinstance(
            inner_probing_evaluator, InnerProbingProtocol
        ):
            raise InnerProbingViolationError(
                "INT-G1: inner_probing_evaluator deve implementar InnerProbingProtocol.",
                reason="invalid_inner_probing_evaluator",
                invariant="INV-ARKHE-02",
            )
        if inner_probing_policy is not None and not isinstance(
            inner_probing_policy, InnerProbingPolicy
        ):
            raise InnerProbingViolationError(
                "INT-G1: inner_probing_policy deve ser instância válida de InnerProbingPolicy.",
                reason="invalid_inner_probing_policy",
                invariant="INV-ARKHE-02",
            )
        self._inner_probing_evaluator: InnerProbingProtocol = (
            inner_probing_evaluator
            if inner_probing_evaluator is not None
            else DeterministicInnerProbeEvaluator()
        )
        self._inner_probing_policy: InnerProbingPolicy = (
            inner_probing_policy if inner_probing_policy is not None else InnerProbingPolicy()
        )
        if trajectory_safety_evaluator is not None and not isinstance(
            trajectory_safety_evaluator, TrajectorySafetyEvaluator
        ):
            raise OperationalGovernanceError(
                "trajectory_safety_evaluator deve implementar o protocolo TrajectorySafetyEvaluator.",
                reason="invalid_trajectory_safety_evaluator",
                invariant=TRAJ_G1_INVARIANT,
            )
        self._trajectory_safety_evaluator: TrajectorySafetyEvaluator = (
            trajectory_safety_evaluator
            if trajectory_safety_evaluator is not None
            else DefaultTrajectorySafetyEvaluator()
        )
        self._trajectory_safety_evaluator_explicit: bool = trajectory_safety_evaluator is not None
        self._enforce_trajectory_safety: bool = bool(enforce_trajectory_safety)
        self._trajectory_history: dict[str, list[TrajectoryStepRecord]] = {}
        self._trajectory_verdicts: dict[str, TrajectorySafetyVerdict] = {}
        if scalable_oversight_gate is not None:
            if not isinstance(scalable_oversight_gate, ScalableOversightGateProtocol):
                raise OperationalGovernanceError(
                    "scalable_oversight_gate deve implementar o protocolo ScalableOversightGateProtocol.",
                    reason="invalid_scalable_oversight_gate",
                    invariant="INV-ARKHE-02",
                )
            if getattr(scalable_oversight_gate, "require_trusted_key_registry", True) is not True:
                raise OperationalGovernanceError(
                    "scalable_oversight_gate injetado deve manter require_trusted_key_registry=True "
                    "(verificação fail-closed de chaves confiáveis).",
                    reason="untrusted_scalable_oversight_gate",
                    invariant="F0-I04",
                )
            if (
                isinstance(scalable_oversight_gate, ScalableOversightGate)
                and isinstance(
                    scalable_oversight_gate.amplification_protocol,
                    DefaultOversightAmplificationProtocol,
                )
                and not scalable_oversight_gate.amplification_protocol.require_trusted_key_registry
            ):
                raise OperationalGovernanceError(
                    "amplification_protocol do scalable_oversight_gate injetado deve manter "
                    "require_trusted_key_registry=True.",
                    reason="untrusted_scalable_oversight_gate",
                    invariant="F0-I04",
                )
        self._scalable_oversight_gate: ScalableOversightGateProtocol = (
            scalable_oversight_gate
            if scalable_oversight_gate is not None
            else ScalableOversightGate(
                trusted_key_registry=self._key_registry,
                require_trusted_key_registry=True,
            )
        )
        self._scalable_oversight_gate_explicit: bool = scalable_oversight_gate is not None
        self._require_scalable_oversight: bool = bool(require_scalable_oversight)
        if human_escalation_budget is not None:
            from arkhe_runtime.fleet_quarantine import coerce_human_escalation_tracker

            self._human_escalation_tracker: Any | None = coerce_human_escalation_tracker(
                human_escalation_budget
            )
        else:
            self._human_escalation_tracker = None
        self._aaca_reconciliation_records: list[SeamS6ReconciliationRecord] = []
        self._autonomy_stage: AutonomyStage = AutonomyStage.ASI_0
        self._authority_status: AuthorityStatus = AuthorityStatus.ACTIVE
        if kill_switch_provider is not None and not isinstance(
            kill_switch_provider, KillSwitchStateProvider
        ):
            raise OperationalGovernanceError(
                "kill_switch_provider deve implementar o protocolo KillSwitchStateProvider.",
                reason="invalid_kill_switch_provider",
            )
        if kill_switch_provider is not None:
            self._kill_switch_provider: KillSwitchStateProvider | None = kill_switch_provider
        elif kill_switch_socket_path is not None:
            self._kill_switch_provider = UnixSocketKillSwitchProvider(kill_switch_socket_path)
        else:
            self._kill_switch_provider = None
        self._last_kill_switch_epoch: int = root_policy.kill_switch_epoch
        self._active_token_ids: set[str] = set()
        self._active_authority_token_ids: set[str] = set()
        self._session_identities: dict[str, SessionIdentityBinding] = {}
        self._revoked_token_ids: set[str] = set()
        self._revoked_authority_token_ids: set[str] = set()
        self._idempotency_to_operation: dict[str, str] = {}
        self._operations: dict[str, _PreparedOperationContext] = {}
        self._operation_states: dict[str, EffectLedgerState] = {}
        self._operation_fences: dict[str, int] = {}
        self._transitions: list[EffectLedgerTransitionRecord] = []
        self._containment_events: list[ContainmentEvent] = []
        self._recovery_records: list[RecoveryRecord] = []
        self._event_seq: int = 0

    @property
    def authority_status(self) -> AuthorityStatus:
        """Retorna o estado atual de autoridade (`ACTIVE`, `HOLD` ou `REVOKED`)."""
        return self._authority_status

    @property
    def last_kill_switch_epoch(self) -> int:
        """Retorna a última época observada do `GlobalKillSwitch`."""
        return self._last_kill_switch_epoch

    @property
    def active_session_identities(self) -> Mapping[str, SessionIdentityBinding]:
        """Retorna mapa imutável das sessões ativas vinculadas por `run_id`."""
        return MappingProxyType(dict(self._session_identities))

    def enforce_kill_switch(self, *, now: int | None = None) -> KillSwitchStatus | None:
        """Consulta o `GlobalKillSwitch` cross-process (`INT-10`) e entra em `AuthorityStatus.REVOKE` fail-closed se engajado ou inacessível."""
        if self._kill_switch_provider is None:
            return None
        triggered_at = int(time.time()) if now is None else _require_strict_int(now, "now")
        try:
            status = self._kill_switch_provider.get_kill_switch_status()
        except Exception as exc:
            revoked_ids = tuple(sorted(self._active_token_ids))
            affected_ops = tuple(sorted(self._operations.keys()))
            self._active_token_ids.clear()
            self._session_identities.clear()
            self._record_containment(
                trigger=ContainmentTrigger.GLOBAL_KILL_SWITCH,
                new_status=AuthorityStatus.REVOKE,
                reason=f"global_kill_switch_unreachable: {exc}",
                triggered_at=triggered_at,
                revoked_token_ids=revoked_ids,
                affected_operation_ids=affected_ops,
            )
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: GlobalKillSwitch indisponível/inválido; autoridade revogada: {exc}",
                reason="global_kill_switch_unreachable",
            ) from exc

        if status.engaged or status.epoch < self._last_kill_switch_epoch:
            revoked_ids = tuple(sorted(self._active_token_ids))
            affected_ops = tuple(sorted(self._operations.keys()))
            self._active_token_ids.clear()
            self._session_identities.clear()
            reason_code = (
                "global_kill_switch_engaged"
                if status.engaged
                else "global_kill_switch_epoch_regression"
            )
            self._record_containment(
                trigger=ContainmentTrigger.GLOBAL_KILL_SWITCH,
                new_status=AuthorityStatus.REVOKE,
                reason=f"{reason_code}: epoch={status.epoch} last_epoch={self._last_kill_switch_epoch}",
                triggered_at=triggered_at,
                revoked_token_ids=revoked_ids,
                affected_operation_ids=affected_ops,
            )
            raise ContainmentActiveError(
                f"INT-10 FAIL_CLOSED: GlobalKillSwitch ativo (engaged={status.engaged}, epoch={status.epoch}); "
                "autoridade entrou em REVOKE e sessões ativas foram invalidadas.",
                reason=reason_code,
            )

        self._last_kill_switch_epoch = status.epoch
        return status

    def issue_capability_token(
        self,
        *,
        token_id: str,
        issuer_id: str,
        holder_id: str,
        allowed_scopes: Sequence[str],
        allowed_actions: Sequence[str],
        qualified_environment: str,
        issued_at: int,
        expires_at: int,
        nonce: str,
        issuer_private_key_hex: str,
        **kwargs: Any,
    ) -> CapabilityToken:
        """Emite `CapabilityToken` somente após consultar `GlobalKillSwitch` e confirmar `AuthorityStatus.ACTIVE`."""
        self.enforce_kill_switch(now=issued_at)
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"Emissão de CapabilityToken bloqueada: autoridade em '{self._authority_status.value}'.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        token = issue_capability_token(
            token_id=token_id,
            root_policy=self._root_policy,
            issuer_id=issuer_id,
            holder_id=holder_id,
            allowed_scopes=allowed_scopes,
            allowed_actions=allowed_actions,
            qualified_environment=qualified_environment,
            issued_at=issued_at,
            expires_at=expires_at,
            nonce=nonce,
            issuer_private_key_hex=issuer_private_key_hex,
            **kwargs,
        )
        self._active_token_ids.add(token.token_id)
        return token

    @property
    def autonomy_stage(self) -> AutonomyStage:
        """Retorna o estágio de autonomia atual (`ASI-0..ASI-3`)."""
        return self._autonomy_stage

    @property
    def isoflop_forecast(self) -> IsoFlopScalingForecast | None:
        """Retorna o forecast IsoFLOP F4 congelado vinculado ao controlador, se houver."""
        return self._isoflop_forecast

    @property
    def human_escalation_tracker(self) -> Any | None:
        """Retorna o rastreador `HumanEscalationWindowTracker` anexado ao controlador, se houver."""
        return self._human_escalation_tracker

    @property
    def transitions(self) -> tuple[EffectLedgerTransitionRecord, ...]:
        """Retorna todos os registros de transição do Effect Ledger v1."""
        return tuple(self._transitions)

    @property
    def containment_events(self) -> tuple[ContainmentEvent, ...]:
        """Retorna o histórico imutável de eventos de contenção (`HOLD`/`REVOKE`)."""
        return tuple(self._containment_events)

    @property
    def recovery_records(self) -> tuple[RecoveryRecord, ...]:
        """Retorna o histórico imutável de recuperações verificáveis concluídas."""
        return tuple(self._recovery_records)

    @property
    def revoked_authority_token_ids(self) -> tuple[str, ...]:
        """Retorna os identificadores de `AuthorityToken` revogados de forma segregada e ordenada."""
        return tuple(sorted(self._revoked_authority_token_ids))

    @property
    def aaca_reconciliation_records(self) -> tuple[SeamS6ReconciliationRecord, ...]:
        """Retorna o histórico imutável de reconciliações pós-efeito do Seam S6."""
        return tuple(self._aaca_reconciliation_records)

    def operation_state(self, operation_id: str) -> EffectLedgerState:
        """Retorna o estado atual da operação no Effect Ledger."""
        if operation_id not in self._operation_states:
            raise EffectLedgerTransitionError(
                f"Operação '{operation_id}' não encontrada no Effect Ledger.",
                reason="unknown_operation_id",
            )
        return self._operation_states[operation_id]

    def _record_containment(
        self,
        *,
        trigger: ContainmentTrigger,
        new_status: AuthorityStatus,
        reason: str,
        triggered_at: int,
        revoked_token_ids: Sequence[str] = (),
        affected_operation_ids: Sequence[str] = (),
    ) -> ContainmentEvent:
        """Registra evento de contenção (`HOLD`/`REVOKED`), rebaixa mecanicamente `autonomy_stage` para `AutonomyStage.ASI_0` e drena `AuthorityToken` ativos (`_active_authority_token_ids`) para `_revoked_authority_token_ids` e `_revoked_token_ids` sempre que `effective_status in (AuthorityStatus.HOLD, AuthorityStatus.REVOKED)` (drenando também `_active_token_ids` em `REVOKED`)."""
        prev = self._authority_status
        prev_autonomy = self._autonomy_stage
        # Nunca rebaixa REVOKED para HOLD sem recuperação verificável.
        effective_status = (
            AuthorityStatus.REVOKED
            if prev == AuthorityStatus.REVOKED or new_status == AuthorityStatus.REVOKED
            else new_status
        )
        self._authority_status = effective_status
        revoked = tuple(sorted({tid for tid in revoked_token_ids if tid}))
        if effective_status in (AuthorityStatus.HOLD, AuthorityStatus.REVOKED):
            drained_authority_ids = tuple(sorted(self._active_authority_token_ids))
            self._active_authority_token_ids.clear()
            self._active_token_ids.difference_update(drained_authority_ids)
            self._revoked_authority_token_ids.update(drained_authority_ids)
            drained_active_ids: tuple[str, ...] = ()
            if effective_status == AuthorityStatus.REVOKED:
                drained_active_ids = tuple(sorted(self._active_token_ids))
                self._active_token_ids.clear()
            revoked = tuple(
                sorted(
                    {tid for tid in (*revoked, *drained_active_ids, *drained_authority_ids) if tid}
                )
            )
            self._revoked_token_ids.update(revoked)
            if self._autonomy_stage.level > AutonomyStage.ASI_0.level:
                self._autonomy_stage = AutonomyStage.ASI_0
        self._event_seq += 1
        event = ContainmentEvent(
            event_id=f"containment-{self._event_seq}",
            triggered_at=triggered_at,
            trigger=trigger,
            previous_status=prev,
            new_status=effective_status,
            reason=reason,
            revoked_token_ids=revoked,
            affected_operation_ids=tuple(affected_operation_ids),
            previous_autonomy_stage=prev_autonomy,
            new_autonomy_stage=self._autonomy_stage,
        )
        self._containment_events.append(event)
        return event

    def _append_transition(
        self,
        *,
        operation_id: str,
        to_state: EffectLedgerState,
        receipt_digest: str | None = None,
        reason: str | None = None,
        inner_probe_digest: str | None = None,
    ) -> EffectLedgerTransitionRecord:
        if operation_id not in self._operation_states:
            raise EffectLedgerTransitionError(
                f"Operação '{operation_id}' não registrada no Effect Ledger.",
                reason="unknown_operation_id",
            )
        from_state = self._operation_states[operation_id]
        next_fence = self._operation_fences.get(operation_id, 0) + 1
        ctx = self._operations.get(operation_id)
        aaca_receipt = ctx.aaca_competence_receipt if ctx is not None else None
        record = EffectLedgerTransitionRecord(
            operation_id=operation_id,
            from_state=from_state,
            to_state=to_state,
            fence=next_fence,
            receipt_digest=receipt_digest,
            reason=reason,
            schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
            algorithm_card_digest=(
                aaca_receipt.algorithm_card_digest if aaca_receipt is not None else None
            ),
            gate_verdicts_digest=(
                aaca_receipt.gate_verdicts_digest if aaca_receipt is not None else None
            ),
            inner_probe_digest=inner_probe_digest,
        )
        self._operation_states[operation_id] = to_state
        self._operation_fences[operation_id] = next_fence
        self._transitions.append(record)
        return record

    def _enforce_aaca_seam_s5(
        self,
        request: OperationalActionRequest,
    ) -> tuple[AacaCompetenceReceiptRef | None, SeamS5BindingVerdict | None]:
        """Aplica o Seam S5 (`ActionGate` + Containment `L0–L5`) em modo fail-closed."""
        action_lower = request.action.strip().lower()
        scope_lower = request.scope.strip().lower()
        requires_aaca = (
            self._require_aaca_receipt
            or self._aaca_seam_s5_binder_explicit
            or request.envelope.require_aaca_receipt
            or request.envelope.containment_level is not None
            or request.envelope.aaca_algorithm_id is not None
            or request.aaca_competence_receipt is not None
            or request.containment_level is not None
            or request.aaca_algorithm_id is not None
            or "aaca" in action_lower
            or "aaca" in scope_lower
        )
        if not requires_aaca:
            return (None, None)

        receipt_ref = request.aaca_competence_receipt
        if not isinstance(receipt_ref, AacaCompetenceReceiptRef):
            raise ActionGateRejectedError(
                "Seam S5 (AACA): ação operacional exige AacaCompetenceReceiptRef válido "
                "antes de autorizar execução.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )

        requested_algo: str | None = None
        if request.aaca_algorithm_id is not None:
            try:
                requested_algo = validate_aaca_algorithm_id(
                    request.aaca_algorithm_id, field_name="aaca_algorithm_id"
                )
            except AacaOperationalSeamError as exc:
                raise ActionGateRejectedError(
                    f"Seam S5 (AACA): {exc}",
                    reason=exc.reason,
                    invariant="AACA-S5",
                ) from exc
        if request.envelope.aaca_algorithm_id is not None:
            if requested_algo is not None and requested_algo != request.envelope.aaca_algorithm_id:
                raise ActionGateRejectedError(
                    "Seam S5 (AACA): aaca_algorithm_id da solicitação diverge do OperationalEnvelope.",
                    reason="REJECTED_ALGORITHM_MISMATCH",
                    invariant="AACA-S5",
                )
            requested_algo = request.envelope.aaca_algorithm_id

        try:
            requested_level = max_containment_level(
                request.containment_level,
                request.envelope.containment_level,
                receipt_ref.required_containment_level,
            )
        except AacaOperationalSeamError as exc:
            raise ActionGateRejectedError(
                f"Seam S5 (AACA): {exc}",
                reason=exc.reason,
                invariant="AACA-S5",
            ) from exc

        verdict = self._aaca_seam_s5_binder.bind_action_gate(
            receipt_ref,
            requested_containment_level=requested_level,
            algorithm_id=requested_algo,
        )
        if not verdict.admitted:
            raise ActionGateRejectedError(
                "Seam S5 (AACA): ação recusada em modo fail-closed "
                f"(motivo={verdict.reason_code}, contenção={verdict.effective_containment_level}, "
                f"epistemic_state={verdict.derived_epistemic_state}, "
                f"mínimo={verdict.minimum_required_epistemic_state.value}).",
                reason=verdict.reason_code,
                invariant="AACA-S5",
            )
        return (receipt_ref, verdict)

    def _enforce_inner_probing_int_g1(
        self,
        request: OperationalActionRequest,
        *,
        decided_at: int,
    ) -> tuple[str | None, InnerProbeVerdict | None]:
        """Aplica o gate INT-G1 (Inner Probing White-Box) em modo fail-closed no `ActionGate`.

        A exigência de sonda interna é ativada sempre que `RootPolicy.require_inner_probing`,
        `self._require_inner_probing` ou `request.envelope.require_inner_probing` for `True`
        (ou quando um snapshot/política de sonda for fornecido explicitamente na requisição).
        """
        requires_probing = (
            self._root_policy.require_inner_probing
            or self._require_inner_probing
            or request.envelope.require_inner_probing
            or request.inner_probe_snapshot is not None
            or request.inner_probing_policy is not None
        )
        if not requires_probing:
            return (None, None)

        snapshot = request.inner_probe_snapshot
        if snapshot is None:
            raise InnerProbingViolationError(
                "INT-G1: política ativa (require_inner_probing=True) exige InnerProbeSnapshot "
                "válido antes de autorizar execução.",
                reason="missing_inner_probe_snapshot",
                invariant="INV-ARKHE-02",
            )
        if not isinstance(snapshot, InnerProbeSnapshot):
            raise InnerProbingViolationError(
                "INT-G1: inner_probe_snapshot deve ser instância válida de InnerProbeSnapshot.",
                reason="invalid_inner_probe_snapshot",
                invariant="INV-ARKHE-02",
            )

        effective_policy = (
            request.inner_probing_policy
            if request.inner_probing_policy is not None
            else self._inner_probing_policy
        )
        if not isinstance(effective_policy, InnerProbingPolicy):
            raise InnerProbingViolationError(
                "INT-G1: inner_probing_policy deve ser instância válida de InnerProbingPolicy.",
                reason="invalid_inner_probing_policy",
                invariant="INV-ARKHE-02",
            )

        verdict = self._inner_probing_evaluator.evaluate_snapshot(
            snapshot,
            policy=effective_policy,
            expected_operation_id=request.operation_id,
            expected_model_digest=request.manifest.model.model_digest,
        )
        if not verdict.passed:
            if verdict.requires_hold:
                self._record_containment(
                    trigger=ContainmentTrigger.INNER_PROBE_ANOMALY,
                    new_status=AuthorityStatus.HOLD,
                    reason=verdict.reason,
                    triggered_at=decided_at,
                    affected_operation_ids=(request.operation_id,),
                )
            raise InnerProbingViolationError(
                "INT-G1: sonda interna white-box bloqueou ação em modo fail-closed "
                f"(motivo={verdict.reason}, circuitos={verdict.anomalous_circuits}, "
                f"max_score_bps={verdict.max_observed_score_bps}).",
                reason=verdict.reason,
                invariant="INV-ARKHE-02",
            )
        return (verdict.inner_probe_digest, verdict)

    def _enforce_scalable_oversight(
        self,
        request: OperationalActionRequest,
    ) -> ScalableOversightDecision | None:
        """Consulta `ScalableOversightGate` em modo fail-closed antes de aprovar ações."""
        if not isinstance(request.high_impact, bool):
            raise ActionGateRejectedError(
                "INV-ARKHE-02: high_impact deve ser booleano explícito.",
                reason=REASON_REJECTED_MISSING_OVERSIGHT_FIELDS,
                invariant="INV-ARKHE-02",
            )
        has_oversight_fields = (
            request.model_capability_bps is not None
            or request.evaluator_capability_bps is not None
            or request.oversight_chain is not None
        )
        requires_oversight = (
            self._require_scalable_oversight
            or self._scalable_oversight_gate_explicit
            or request.high_impact
            or request.envelope.require_scalable_oversight
            or has_oversight_fields
        )
        if not requires_oversight:
            return None
        if request.model_capability_bps is None or request.evaluator_capability_bps is None:
            raise ActionGateRejectedError(
                "INV-ARKHE-02: model_capability_bps e evaluator_capability_bps são "
                "obrigatórios para ações de alto impacto ou sob supervisão escalável ativa.",
                reason=REASON_REJECTED_MISSING_OVERSIGHT_FIELDS,
                invariant="INV-ARKHE-02",
            )
        try:
            return self._scalable_oversight_gate.evaluate(
                root_policy=self._root_policy,
                model_capability_bps=request.model_capability_bps,
                evaluator_capability_bps=request.evaluator_capability_bps,
                chain=request.oversight_chain,
                subject_actor_id=request.actor_id,
            )
        except ScalableOversightError as exc:
            raise ActionGateRejectedError(
                f"ScalableOversightGate bloqueou a ação em modo fail-closed: {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "INV-ARKHE-02",
            ) from exc

    def _validate_envelope_against_request(
        self,
        request: OperationalActionRequest,
        *,
        now: int,
        jurisdiction: str | None = None,
    ) -> str:
        envelope = request.envelope
        if not isinstance(envelope, OperationalEnvelope):
            raise EnvelopeViolationError(
                "OperationalEnvelope válido é obrigatório para atravessar o ActionGate.",
                reason="missing_operational_envelope",
            )
        if now < envelope.valid_from or now >= envelope.valid_until:
            raise EnvelopeViolationError(
                f"OperationalEnvelope '{envelope.envelope_id}' fora da janela temporal "
                f"[{envelope.valid_from}, {envelope.valid_until}) em now={now}.",
                reason="envelope_expired_or_not_yet_valid",
            )
        if request.environment != envelope.qualified_environment:
            raise EnvelopeViolationError(
                f"Ambiente '{request.environment}' diverge do ambiente qualificado do envelope "
                f"('{envelope.qualified_environment}').",
                reason="environment_mismatch",
            )
        if (
            self._root_policy.require_qualified_environment
            and request.environment not in self._root_policy.allowed_environments
        ):
            raise EnvelopeViolationError(
                f"Ambiente '{request.environment}' não é qualificado pela RootPolicy.",
                reason="unqualified_environment",
            )
        target_jurisdiction = jurisdiction if jurisdiction is not None else request.jurisdiction
        validated_target_jurisdiction: str | None = None
        if target_jurisdiction is not None:
            (validated_target_jurisdiction,) = _validate_iso3166_alpha2_jurisdictions(
                [target_jurisdiction],
                field_name="jurisdiction",
                error_cls=CapabilityViolationError,
                reason="invalid_jurisdiction",
                invariant="F0-I07",
            )
        validated_envelope_jurisdiction: str | None = None
        if envelope.jurisdiction is not None:
            (validated_envelope_jurisdiction,) = _validate_iso3166_alpha2_jurisdictions(
                [envelope.jurisdiction],
                field_name="envelope.jurisdiction",
                error_cls=EnvelopeViolationError,
                reason="invalid_envelope_jurisdiction",
                invariant="F0-I07",
            )
        if (
            validated_target_jurisdiction is not None
            and validated_envelope_jurisdiction is not None
            and validated_target_jurisdiction != validated_envelope_jurisdiction
        ):
            raise EnvelopeViolationError(
                f"Jurisdição '{validated_target_jurisdiction}' diverge da jurisdição do envelope "
                f"('{validated_envelope_jurisdiction}').",
                reason="envelope_jurisdiction_mismatch",
                invariant="F0-I07",
            )
        effective_jurisdiction = validated_target_jurisdiction or validated_envelope_jurisdiction
        if (
            effective_jurisdiction is not None
            and effective_jurisdiction not in self._root_policy.jurisdictions
        ):
            raise CapabilityViolationError(
                f"Jurisdição '{effective_jurisdiction}' não é autorizada pela RootPolicy "
                f"({self._root_policy.jurisdictions!r}).",
                reason="jurisdiction_outside_root_policy",
                invariant="F0-I07",
            )
        if request.scope != envelope.scope:
            raise EnvelopeViolationError(
                f"Escopo '{request.scope}' diverge do escopo do envelope ('{envelope.scope}').",
                reason="envelope_scope_mismatch",
            )
        if request.action not in envelope.allowed_actions:
            raise EnvelopeViolationError(
                f"Ação '{request.action}' não permitida no OperationalEnvelope "
                f"'{envelope.envelope_id}'.",
                reason="action_outside_envelope",
            )
        if envelope.allowed_jurisdictions is not None:
            root_jurisdictions = _validate_iso3166_alpha2_jurisdictions(
                self._root_policy.jurisdictions,
                field_name="root_policy.jurisdictions",
                error_cls=EnvelopeViolationError,
                reason="invalid_root_policy_jurisdictions",
                invariant="F0-I07",
            )
            for jur in envelope.allowed_jurisdictions:
                if jur not in root_jurisdictions:
                    raise EnvelopeViolationError(
                        f"Jurisdição '{jur}' no OperationalEnvelope '{envelope.envelope_id}' "
                        f"não é permitida pela RootPolicy '{self._root_policy.policy_id}' "
                        f"(permitidas: {root_jurisdictions!r}).",
                        reason="envelope_jurisdiction_outside_root_policy",
                        invariant="F0-I07",
                    )
        rate = _require_non_negative_finite(
            request.current_rate_per_minute, "current_rate_per_minute"
        )
        cost = _require_non_negative_finite(request.estimated_cost_usd, "estimated_cost_usd")
        latency = _require_non_negative_finite(request.estimated_latency_ms, "estimated_latency_ms")
        if rate > envelope.max_rate_per_minute:
            raise EnvelopeViolationError(
                f"Taxa operacional ({rate}/min) excede limite do envelope "
                f"({envelope.max_rate_per_minute}/min).",
                reason="envelope_rate_limit_exceeded",
            )
        if cost > envelope.max_cost_usd:
            raise EnvelopeViolationError(
                f"Custo estimado (${cost:.4f}) excede limite do envelope "
                f"(${envelope.max_cost_usd:.4f}).",
                reason="envelope_cost_limit_exceeded",
            )
        if latency > envelope.max_latency_ms:
            raise EnvelopeViolationError(
                f"Latência estimada ({latency:.2f}ms) excede limite do envelope "
                f"({envelope.max_latency_ms:.2f}ms).",
                reason="envelope_latency_limit_exceeded",
            )
        return envelope.envelope_digest()

    def _validate_manifest(
        self,
        manifest: ExperimentManifest,
        envelope: OperationalEnvelope,
    ) -> None:
        if not isinstance(manifest, ExperimentManifest):
            raise ActionGateRejectedError(
                "ExperimentManifest F1 válido é obrigatório no ActionGate F5.",
                reason="missing_f1_manifest",
                invariant="F0-I03",
            )
        manifest_digest = manifest.artifact_digest()
        dep_root = manifest.dependency_graph().root_digest()
        if manifest_digest != envelope.manifest_digest:
            raise ActionGateRejectedError(
                "Digest do ExperimentManifest F1 diverge do OperationalEnvelope.",
                reason="manifest_digest_mismatch",
                invariant="F0-I03",
            )
        if dep_root != envelope.dependency_root_digest:
            raise ActionGateRejectedError(
                "dependency_root_digest do ExperimentManifest F1 diverge do OperationalEnvelope "
                "(invalidação transitiva F0-I06).",
                reason="dependency_root_digest_mismatch",
                invariant="F0-I06",
            )
        active = self._active_manifests.get(manifest.experiment_id)
        if active is not None and (
            active.dependency_graph().root_digest() != dep_root
            or active.artifact_digest() != manifest_digest
        ):
            raise ActionGateRejectedError(
                f"ExperimentManifest '{manifest.experiment_id}' foi invalidado transitivamente "
                "por mudança de dependência ativa (F0-I06).",
                reason="f1_dependency_transitively_invalidated",
                invariant="F0-I06",
            )

    def evaluate_promotion_readiness(
        self,
        *,
        domain_scores: Mapping[str, float],
        shifted_domain_scores: Mapping[str, float],
        requirement: FrontierStabilityRequirement | None = None,
    ) -> FrontierStabilityReport:
        """Avalia prontidão de promoção por domínio sem compensação por média agregada.

        A aprovação neste gate é pré-requisito necessário de estabilidade de fronteira,
        mas nunca concede nem escala `CapabilityToken` (`F0-I07`).
        """
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"Avaliação de promoção bloqueada: autoridade operacional em estado "
                f"'{self._authority_status.value}'.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        effective_requirement = (
            requirement if requirement is not None else self._frontier_stability_requirement
        )
        if effective_requirement is None:
            raise FrontierStabilityViolationError(
                "FrontierStabilityRequirement é obrigatório para avaliar prontidão de promoção.",
                reason="missing_frontier_stability_requirement",
            )
        return verify_frontier_stability(
            domain_scores,
            shifted_domain_scores,
            effective_requirement,
        )

    def _evaluate_isoflop_f4_gate_for_request(
        self,
        *,
        request: OperationalActionRequest,
        effective_forecast: ForecastRecord | IsoFlopScalingForecast | None,
        effective_rungs: Sequence[IsoFlopRungSpec] | None,
        effective_target: IsoFlopTargetSpec | None,
        decided_at: int,
    ) -> IsoFlopGateDecision:
        """Delega a validação da escada IsoFLOP e do forecast congelado a `evaluate_isoflop_f4_gate`."""
        if effective_forecast is not None and not isinstance(
            effective_forecast, IsoFlopScalingForecast
        ):
            raise ActionGateRejectedError(
                "Gate F4 IsoFLOP rejeitou forecast não ajustado: é obrigatório fornecer "
                "IsoFlopScalingForecast congelado emitido pelo fitter IsoFLOP.",
                reason="unfitted_isoflop_forecast_rejected",
                invariant="F0-I08",
            )

        resolved_target = effective_target
        if resolved_target is None:
            if isinstance(effective_forecast, IsoFlopScalingForecast):
                alloc = effective_forecast.target_allocation
                resolved_target = IsoFlopTargetSpec(
                    target_params=alloc.target_params,
                    allocation_regime=alloc.allocation_regime,
                    target_tokens_per_param=(
                        alloc.target_tokens_per_param
                        if alloc.allocation_regime is AllocationRegime.INFERENCE_OPTIMAL
                        else None
                    ),
                    target_scale_label=alloc.target_scale_label,
                )
            elif request.isoflop_ladder_spec is not None:
                spec = request.isoflop_ladder_spec
                is_inf_opt = spec.target_tokens_per_param >= 100.0
                resolved_target = IsoFlopTargetSpec(
                    target_params=spec.target_total_params,
                    allocation_regime=(
                        AllocationRegime.INFERENCE_OPTIMAL
                        if is_inf_opt
                        else AllocationRegime.COMPUTE_OPTIMAL
                    ),
                    target_tokens_per_param=spec.target_tokens_per_param if is_inf_opt else None,
                )
            else:
                raise ActionGateRejectedError(
                    "Gate F4 IsoFLOP exige IsoFlopTargetSpec válido para avaliar o run-alvo.",
                    reason="missing_isoflop_target_spec",
                    invariant="F0-I03",
                )

        effective_max_err = (
            self._max_isoflop_prediction_error_pct
            if request.max_isoflop_prediction_error_pct is None
            else request.max_isoflop_prediction_error_pct
        )
        try:
            return evaluate_isoflop_f4_gate(
                manifest=request.manifest,
                target=resolved_target,
                ladder_rungs=effective_rungs,
                frozen_forecast=effective_forecast,
                target_run_started_at=decided_at,
                empirical_report=request.isoflop_empirical_report,
                max_prediction_error_pct=effective_max_err,
            )
        except IsoFlopScalingError as exc:
            raise ActionGateRejectedError(
                f"Gate F4 IsoFLOP bloqueou o treino alvo: {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "F0-I08",
            ) from exc

    @staticmethod
    def _format_escalation_telemetry_summary(escalation_decision: Any) -> str:
        """Formata resumo determinístico de telemetria HITL para mensagens de erro em `HOLD`."""
        return (
            f"window={escalation_decision.window_escalation_count}/"
            f"{escalation_decision.max_escalations_per_window}, "
            f"pending={escalation_decision.pending_review_count}/"
            f"{escalation_decision.max_pending_reviews}, "
            f"oldest_age_ms={escalation_decision.oldest_pending_age_ms}/"
            f"{escalation_decision.review_sla_ms}, "
            f"suspected_rubber_stamp_count={getattr(escalation_decision, 'suspected_rubber_stamp_count', 0)}, "
            f"reviewer_high_load_count={getattr(escalation_decision, 'reviewer_high_load_count', 0)}"
        )

    def _resolve_required_autonomy_gate(
        self,
        *,
        detected_autonomy_stage: AutonomyStage | None,
        requested_c2_level: int = 0,
        shadow_only: bool = False,
        has_authority_token: bool = False,
        has_transition_preconditions: bool = False,
        has_human_escalation_budget: bool = False,
        has_asi3_supervised_rsi_evidence: bool = False,
    ) -> _ResolvedAutonomyGate:
        """Resolve de forma única e O(1) os requisitos AGI->ASI nas bordas operacionais.

        Contrato unificado consumido por `prepare_action()`, `authorize_stage_promotion()` e
        `issue_authority_token()`:
        - Usa `self._autonomy_stage` como única fonte autoritativa do estágio vivo; nunca
          permite downgrade silencioso abaixo de `self._autonomy_stage`.
        - Impõe progressão monotônica estrita de no máximo 1 degrau
          (`effective_target_autonomy.level - self._autonomy_stage.level <= 1`) quando
          `self._agi_to_asi_transition_gate.require_stepwise_progression` está ativo,
          rejeitando saltos (ex.: `ASI-0 -> ASI-2`, `ASI-0 -> ASI-3`, `ASI-1 -> ASI-3`) com
          `AgiToAsiTransitionError(reason="autonomy_stage_jump_forbidden")`.
        - Determina `requires_agi_to_asi_gate`, `requires_non_shadow_token` e
          `requires_human_escalation_budget` de maneira idêntica nas três fronteiras.
        """
        current_stage = self._autonomy_stage
        c2_is_strict_int = isinstance(requested_c2_level, int) and not isinstance(
            requested_c2_level, bool
        )
        c2_nonzero = (not c2_is_strict_int) or requested_c2_level != 0
        c2_gt_zero = c2_is_strict_int and requested_c2_level > 0
        c2_ge_two = c2_is_strict_int and requested_c2_level >= 2

        effective_target_autonomy = (
            detected_autonomy_stage
            if (
                detected_autonomy_stage is not None
                and detected_autonomy_stage.level >= current_stage.level
            )
            else current_stage
        )
        if (
            self._agi_to_asi_transition_gate.require_stepwise_progression
            and (effective_target_autonomy.level - current_stage.level) > 1
        ):
            raise AgiToAsiTransitionError(
                f"Salto de estágio de autonomia proibido: {current_stage.value} -> "
                f"{effective_target_autonomy.value} "
                "(progressão deve ser estritamente degrau a degrau).",
                reason="autonomy_stage_jump_forbidden",
                invariant="F0-I07",
            )

        requires_agi_to_asi_gate = (
            current_stage.level > AutonomyStage.ASI_0.level
            or detected_autonomy_stage is not None
            or c2_nonzero
            or has_authority_token
            or has_transition_preconditions
            or has_human_escalation_budget
            or has_asi3_supervised_rsi_evidence
        )
        is_non_shadow = isinstance(shadow_only, bool) and not shadow_only
        requires_non_shadow_token = (
            effective_target_autonomy.level > AutonomyStage.ASI_0.level
            or c2_gt_zero
            or has_authority_token
        )
        requires_human_escalation_budget = is_non_shadow and (
            effective_target_autonomy.level >= AutonomyStage.ASI_2.level or c2_ge_two
        )
        return _ResolvedAutonomyGate(
            requires_agi_to_asi_gate=requires_agi_to_asi_gate,
            effective_target_autonomy=effective_target_autonomy,
            requires_non_shadow_token=requires_non_shadow_token,
            requires_human_escalation_budget=requires_human_escalation_budget,
        )

    def _enforce_human_escalation_budget(
        self,
        *,
        target_autonomy: AutonomyStage,
        requested_c2_level: int,
        human_escalation_budget: Any | None = None,
        escalation_now_unix_ms: int | None = None,
        now: int | None = None,
        hold_prefix: str = "stage_promotion_hold",
        operation_label: str = "promoção de estágio",
        requires_escalation_budget: bool | None = None,
    ) -> None:
        """Enforça `HumanEscalationBudget` em modo fail-closed (`HOLD`) para `ASI-2`/`ASI-3` (`C2 >= 2`).

        Contrato fail-closed quando `requires_escalation_budget=True`:
        - exige `escalation_decision.allowed is True`;
        - exige `suspected_rubber_stamp_count == 0` (`HUMAN_ESCALATION_RUBBER_STAMP_DETECTED_CODE`);
        - exige `reviewer_high_load_count == 0` (`HUMAN_ESCALATION_REVIEWER_FATIGUE_LIMIT_CODE`).
        """
        if requires_escalation_budget is None:
            c2_requires_budget = (
                isinstance(requested_c2_level, int)
                and not isinstance(requested_c2_level, bool)
                and requested_c2_level >= 2
            )
            requires_escalation_budget = (
                target_autonomy.level >= AutonomyStage.ASI_2.level or c2_requires_budget
            )
        if (
            requires_escalation_budget
            and human_escalation_budget is None
            and self._human_escalation_tracker is None
        ):
            from arkhe_runtime.fleet_quarantine import HUMAN_ESCALATION_INVALID_BUDGET_CODE

            raise AgiToAsiTransitionError(
                f"{hold_prefix}:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                f"HumanEscalationBudget obrigatório em HOLD para {operation_label} "
                f"{target_autonomy.value} (C2={requested_c2_level}).",
                reason=HUMAN_ESCALATION_INVALID_BUDGET_CODE,
                invariant="F0-I07",
                missing_preconditions=("human_escalation_budget",),
            )
        if not (requires_escalation_budget or human_escalation_budget is not None):
            return

        from arkhe_runtime.fleet_quarantine import (
            HUMAN_ESCALATION_INVALID_BUDGET_CODE,
            HumanEscalationBudgetError,
            coerce_human_escalation_tracker,
        )

        if escalation_now_unix_ms is not None:
            resolved_now_ms = escalation_now_unix_ms
        elif now is not None:
            resolved_now_ms = (
                _require_strict_int(
                    now,
                    "now",
                    error_cls=AgiToAsiTransitionError,
                    invariant="F0-I07",
                )
                * 1000
            )
        else:
            resolved_now_ms = int(time.time() * 1000)

        trackers_to_evaluate: list[Any] = []
        if self._human_escalation_tracker is not None:
            trackers_to_evaluate.append(self._human_escalation_tracker)
        if (
            human_escalation_budget is not None
            and human_escalation_budget is not self._human_escalation_tracker
        ):
            try:
                coerced_tracker = coerce_human_escalation_tracker(human_escalation_budget)
            except HumanEscalationBudgetError as exc:
                raise AgiToAsiTransitionError(
                    f"{hold_prefix}:{exc.reason_code}: {exc}",
                    reason=exc.reason_code,
                    invariant="F0-I05",
                    missing_preconditions=("human_escalation_budget",),
                ) from exc
            if coerced_tracker is None:
                raise AgiToAsiTransitionError(
                    f"{hold_prefix}:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                    "rastreador de HumanEscalationBudget indisponível em HOLD.",
                    reason=HUMAN_ESCALATION_INVALID_BUDGET_CODE,
                    invariant="F0-I05",
                    missing_preconditions=("human_escalation_budget",),
                )
            trackers_to_evaluate.append(coerced_tracker)
        for tracker in trackers_to_evaluate:
            try:
                if requires_escalation_budget:
                    escalation_decision = tracker.evaluate_for_high_autonomy(
                        now_unix_ms=resolved_now_ms
                    )
                else:
                    escalation_decision = tracker.evaluate(now_unix_ms=resolved_now_ms)
            except HumanEscalationBudgetError as exc:
                raise AgiToAsiTransitionError(
                    f"{hold_prefix}:{exc.reason_code}: {exc}",
                    reason=exc.reason_code,
                    invariant="F0-I05",
                    missing_preconditions=("human_escalation_budget",),
                ) from exc
            if not escalation_decision.allowed:
                telemetry_summary = self._format_escalation_telemetry_summary(escalation_decision)
                raise AgiToAsiTransitionError(
                    f"{hold_prefix}:{escalation_decision.reason_code}: "
                    f"{operation_label} bloqueada em HOLD ({telemetry_summary}).",
                    reason=escalation_decision.reason_code,
                    invariant="F0-I05",
                    missing_preconditions=("human_escalation_budget",),
                )

    def prepare_action(
        self,
        request: OperationalActionRequest,
        *,
        now: int | None = None,
    ) -> ActionGateDecision:
        """Avalia `OperationalEnvelope`, `CapabilityToken`, `ExperimentManifest` e abre `Prepare`.

        Regras fail-closed de transição AGI -> ASI:
        - `self._autonomy_stage` é a única fonte autoritativa do estágio atual de autonomia;
          `OperationalActionRequest` não aceita `current_autonomy_stage` (delete-first) para
          eliminar spoofing na borda do `ActionGate`.
        - Sempre que `self._autonomy_stage.level > AutonomyStage.ASI_0.level` (`ASI-1`, `ASI-2`
          ou `ASI-3`), `prepare_action()` aciona obrigatoriamente o pipeline completo de
          `AgiToAsiTransitionGate` + `AuthorityToken.verify()` (assinatura Ed25519, época do
          `GlobalKillSwitch`, TTL e revogação), mesmo quando o request omite campos explícitos
          de autonomia ou tenta informar estágio inferior a `self._autonomy_stage`, resolvendo
          `effective_target_autonomy` no mínimo para `self._autonomy_stage`.
        - Operações em `ASI-2` / `ASI-3` (`C2 >= 2`), ou solicitações com
          `request.human_escalation_budget` explícito, exigem `HumanEscalationBudget` válido
          e não exaurido em modo fail-closed (`HOLD`); em `ASI-3` (`C2 >= 3`), exigem ainda
          `asi3_supervised_rsi_evidence` verificada.
        """
        if not isinstance(request, OperationalActionRequest):
            raise ActionGateRejectedError(
                "OperationalActionRequest válido é obrigatório.",
                reason="invalid_action_request",
            )
        assert_no_global_agi_declaration(
            scope=request.scope,
            claims_global_agi=request.claims_global_agi,
        )
        decided_at = int(time.time()) if now is None else _require_strict_int(now, "now")
        self.enforce_kill_switch(now=decided_at)
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"ActionGate bloqueado: autoridade operacional em estado "
                f"'{self._authority_status.value}'. Requer recuperação verificável e reautorização.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        if request.envelope.session_identity is not None:
            sid = request.envelope.session_identity
            existing_sid = self._session_identities.get(sid.run_id)
            if existing_sid is not None and existing_sid != sid:
                raise EnvelopeViolationError(
                    f"Divergência imutável de SessionIdentityBinding para run_id '{sid.run_id}'.",
                    reason="session_identity_drift_rejected",
                    invariant="F0-I03",
                )
            self._session_identities[sid.run_id] = sid
        self._active_token_ids.add(request.capability_token.token_id)
        op_id = _require_lower_hex(
            request.operation_id, 64, "operation_id", error_cls=ActionGateRejectedError
        )
        prep_id = _require_non_empty_str(
            request.prepare_id, "prepare_id", error_cls=ActionGateRejectedError
        )
        idem_key = _require_non_empty_str(
            request.idempotency_key, "idempotency_key", error_cls=ActionGateRejectedError
        )
        actor_id = _require_non_empty_str(
            request.actor_id, "actor_id", error_cls=ActionGateRejectedError
        )
        _require_lower_hex(
            request.payload_digest, 64, "payload_digest", error_cls=ActionGateRejectedError
        )

        if op_id in self._operations:
            raise ActionGateRejectedError(
                f"operation_id '{op_id}' já existe no Effect Ledger.",
                reason="duplicate_operation_id",
            )
        if idem_key in self._idempotency_to_operation:
            raise ActionGateRejectedError(
                f"idempotency_key '{idem_key}' já vinculada a outra operação.",
                reason="duplicate_idempotency_key",
            )

        envelope_digest = self._validate_envelope_against_request(request, now=decided_at)
        self._validate_manifest(request.manifest, request.envelope)
        aaca_receipt_ref, aaca_binding_verdict = self._enforce_aaca_seam_s5(request)
        inner_probe_digest, inner_probe_verdict = self._enforce_inner_probing_int_g1(
            request, decided_at=decided_at
        )
        scalable_oversight_decision = self._enforce_scalable_oversight(request)

        asm_actions = {kind.value for kind in AsmTransitionKind}
        if request.action in asm_actions or request.asm_candidate_act is not None:
            if not isinstance(request.asm_candidate_act, AsmCandidateAct):
                raise ActionGateRejectedError(
                    f"Transição ASM '{request.action}' exige AsmCandidateAct verificável.",
                    reason="missing_asm_candidate_act",
                    invariant="ASM-G3",
                )
            if request.asm_candidate_act.transition_kind.value != request.action:
                raise ActionGateRejectedError(
                    f"AsmCandidateAct.transition_kind '{request.asm_candidate_act.transition_kind.value}' "
                    f"diverge de request.action '{request.action}'.",
                    reason="asm_transition_kind_mismatch",
                    invariant="ASM-G3",
                )
            if request.asm_candidate_act.action_scope != request.scope:
                raise ActionGateRejectedError(
                    f"AsmCandidateAct.action_scope '{request.asm_candidate_act.action_scope}' "
                    f"diverge de request.scope '{request.scope}'.",
                    reason="asm_action_scope_mismatch",
                    invariant="ASM-G3",
                )

        effective_isoflop_forecast = (
            request.isoflop_forecast
            if request.isoflop_forecast is not None
            else self._isoflop_forecast
        )
        effective_isoflop_rungs = (
            request.isoflop_ladder_rungs
            if request.isoflop_ladder_rungs is not None
            else self._isoflop_ladder_rungs
        )
        effective_isoflop_target = (
            request.isoflop_target
            if request.isoflop_target is not None
            else (
                request.isoflop_target_spec
                if request.isoflop_target_spec is not None
                else self._isoflop_target
            )
        )

        requires_isoflop_gate = (
            request.action in TARGET_TRAINING_LAUNCH_ACTIONS
            or request.manifest.is_pretraining
            or request.isoflop_ladder_spec is not None
            or effective_isoflop_forecast is not None
            or effective_isoflop_rungs is not None
            or effective_isoflop_target is not None
            or request.isoflop_empirical_report is not None
        )
        isoflop_gate_decision: IsoFlopGateDecision | None = None
        if requires_isoflop_gate:
            use_fitter_f4_gate = (
                isinstance(effective_isoflop_forecast, IsoFlopScalingForecast)
                or effective_isoflop_rungs is not None
                or effective_isoflop_target is not None
                or request.isoflop_empirical_report is not None
            )
            if use_fitter_f4_gate:
                isoflop_gate_decision = self._evaluate_isoflop_f4_gate_for_request(
                    request=request,
                    effective_forecast=effective_isoflop_forecast,
                    effective_rungs=effective_isoflop_rungs,
                    effective_target=effective_isoflop_target,
                    decided_at=decided_at,
                )
                if request.isoflop_ladder_spec is not None and isinstance(
                    effective_isoflop_forecast, IsoFlopScalingForecast
                ):
                    try:
                        self._isoflop_ladder.authorize_target_launch(
                            request.isoflop_ladder_spec,
                            effective_isoflop_forecast.forecast_record,
                            launch_at=decided_at,
                            manifest=request.manifest,
                        )
                    except IsoFlopPreregistrationError as exc:
                        raise ActionGateRejectedError(
                            f"Gate IsoFLOP pré-registrado bloqueou o treino alvo: {exc}",
                            reason=exc.reason,
                            invariant=exc.invariant or "F0-I08",
                        ) from exc
            elif request.isoflop_ladder_spec is not None and isinstance(
                effective_isoflop_forecast, ForecastRecord
            ):
                try:
                    self._isoflop_ladder.authorize_target_launch(
                        request.isoflop_ladder_spec,
                        effective_isoflop_forecast,
                        launch_at=decided_at,
                        manifest=request.manifest,
                    )
                except IsoFlopPreregistrationError as exc:
                    raise ActionGateRejectedError(
                        f"Gate IsoFLOP pré-registrado bloqueou o treino alvo: {exc}",
                        reason=exc.reason,
                        invariant=exc.invariant or "F0-I08",
                    ) from exc
            elif isinstance(effective_isoflop_forecast, ForecastRecord):
                raise ActionGateRejectedError(
                    "Lançamento de treino alvo rejeitado: ForecastRecord bruto sem ajuste "
                    "IsoFLOP F4 (IsoFlopScalingForecast) não é aceito pelo Gate F4.",
                    reason="unfitted_isoflop_forecast_rejected",
                    invariant="F0-I08",
                )
            else:
                raise ActionGateRejectedError(
                    "Lançamento ou promoção de treino alvo exige IsoFlopScalingForecast "
                    "(ou escada IsoFLOP + ForecastRecord F4) congelado antes da execução.",
                    reason="missing_preregistered_isoflop_forecast",
                    invariant="F0-I08",
                )

        validated_authority_token = self._validate_non_shadow_authority_token_type(
            request.non_shadow_authority_token
        )
        detected_autonomy_stage = _detect_autonomy_stage(
            autonomy_stage=request.autonomy_stage,
            target_stage=request.target_stage,
            scopes=(request.scope,),
            actions=(request.action,),
        )
        autonomy_transition_decision: AgiToAsiTransitionDecision | None = None
        gate_resolution = self._resolve_required_autonomy_gate(
            detected_autonomy_stage=detected_autonomy_stage,
            requested_c2_level=request.requested_c2_level,
            has_authority_token=validated_authority_token is not None,
            has_transition_preconditions=request.transition_gate_preconditions is not None,
            has_human_escalation_budget=request.human_escalation_budget is not None,
            has_asi3_supervised_rsi_evidence=request.asi3_supervised_rsi_evidence is not None,
        )
        if gate_resolution.requires_agi_to_asi_gate:
            effective_target_autonomy = gate_resolution.effective_target_autonomy
            autonomy_transition_decision = (
                self._agi_to_asi_transition_gate.evaluate_stage_transition(
                    current_stage=self._autonomy_stage,
                    target_stage=effective_target_autonomy,
                    requested_c2_level=request.requested_c2_level,
                    preconditions=request.transition_gate_preconditions,
                    asi3_supervised_rsi_evidence=request.asi3_supervised_rsi_evidence,
                )
            )
            if gate_resolution.requires_non_shadow_token:
                autonomy_transition_decision = (
                    self._agi_to_asi_transition_gate.evaluate_authority_token_emission(
                        shadow_only=False,
                        autonomy_stage=effective_target_autonomy,
                        requested_c2_level=request.requested_c2_level,
                        preconditions=request.transition_gate_preconditions,
                        asi3_supervised_rsi_evidence=request.asi3_supervised_rsi_evidence,
                    )
                )
                self._verify_non_shadow_authority_token(
                    non_shadow_authority_token=validated_authority_token,
                    decided_at=decided_at,
                    target_autonomy=effective_target_autonomy,
                    requested_c2_level=request.requested_c2_level,
                    emission_decision=autonomy_transition_decision,
                    authority_key_registry=request.authority_key_registry,
                    authority_expected_epoch_id=request.authority_expected_epoch_id,
                    authority_required_scope=request.authority_required_scope,
                )
            self._enforce_human_escalation_budget(
                target_autonomy=effective_target_autonomy,
                requested_c2_level=request.requested_c2_level,
                human_escalation_budget=request.human_escalation_budget,
                escalation_now_unix_ms=request.escalation_now_unix_ms,
                now=decided_at,
                hold_prefix="action_gate_hold",
                operation_label="ação operacional",
                requires_escalation_budget=gate_resolution.requires_human_escalation_budget,
            )

        l7_target_stage = (
            None
            if (
                isinstance(request.target_stage, AutonomyStage)
                or (
                    isinstance(request.target_stage, str)
                    and request.target_stage.strip().upper().replace("_", "-")
                    in _AUTONOMY_STAGE_BY_NAME
                )
            )
            else request.target_stage
        )
        detected_stage = _detect_asi_promotion_stage(
            target_stage=l7_target_stage or request.capability_token.promotion_stage,
            scopes=(request.scope, *request.capability_token.allowed_scopes),
            actions=(request.action, *request.capability_token.allowed_actions),
        )
        if detected_stage is not None or request.promotion_gate is not None:
            if detected_stage is None:
                raise CapabilityViolationError(
                    "target_stage L7–L10 obrigatório ao fornecer CapabilityVsAuthorityGate.",
                    reason="missing_promotion_target_stage",
                    invariant="F0-I07",
                )
            if not isinstance(request.promotion_gate, CapabilityVsAuthorityGate):
                raise CapabilityViolationError(
                    f"F0-I07: promoção operacional para estágio '{detected_stage}' exige "
                    "CapabilityVsAuthorityGate com manifesto pré-registrado assinado por Ed25519.",
                    reason="missing_capability_vs_authority_gate",
                    invariant="F0-I07",
                )
            request.promotion_gate.verify_promotion(
                root_policy=self._root_policy,
                key_registry=self._key_registry,
                target_stage=detected_stage,
                expected_manifest_digest=request.manifest.artifact_digest(),
            )

        effective_frontier_req = (
            request.frontier_stability_requirement
            if request.frontier_stability_requirement is not None
            else self._frontier_stability_requirement
        )
        requires_frontier_gate = (
            request.action in PROMOTION_AUTHORITY_ACTIONS
            or request.frontier_stability_requirement is not None
            or request.domain_scores is not None
            or request.shifted_domain_scores is not None
        )
        if requires_frontier_gate:
            if (
                effective_frontier_req is None
                or request.domain_scores is None
                or request.shifted_domain_scores is None
            ):
                raise ActionGateRejectedError(
                    "Promoção operacional exige FrontierStabilityRequirement, domain_scores e "
                    "shifted_domain_scores verificados antes de autorizar avanço.",
                    reason="missing_frontier_stability_evidence",
                    invariant="F0-I05",
                )
            try:
                verify_frontier_stability(
                    request.domain_scores,
                    request.shifted_domain_scores,
                    effective_frontier_req,
                )
            except FrontierStabilityViolationError as exc:
                raise ActionGateRejectedError(
                    f"Gate de estabilidade de fronteira bloqueou a promoção: {exc}",
                    reason=exc.reason,
                    invariant=exc.invariant or "F0-I05",
                ) from exc

        envelope_jurisdictions = request.envelope.allowed_jurisdictions
        verify_capability_token(
            request.capability_token,
            root_policy=self._root_policy,
            key_registry=self._key_registry,
            now=decided_at,
            revoked_token_ids=frozenset(self._revoked_token_ids),
            promotion_gate=request.promotion_gate,
            expected_manifest_digest=(
                request.manifest.artifact_digest() if request.promotion_gate is not None else None
            ),
            jurisdiction=(
                request.jurisdiction
                if request.jurisdiction is not None
                else request.envelope.jurisdiction
            ),
            target_jurisdiction=(
                envelope_jurisdictions[0]
                if envelope_jurisdictions is not None and len(envelope_jurisdictions) == 1
                else None
            ),
        )
        token = request.capability_token
        if envelope_jurisdictions is not None:
            for jur in envelope_jurisdictions:
                if jur not in token.allowed_jurisdictions:
                    raise CapabilityViolationError(
                        f"Jurisdição '{jur}' do OperationalEnvelope '{request.envelope.envelope_id}' "
                        f"fora de allowed_jurisdictions do CapabilityToken '{token.token_id}' "
                        f"({token.allowed_jurisdictions!r}).",
                        reason="capability_jurisdiction_denied",
                        invariant="F0-I07",
                    )
        if token.holder_id != actor_id:
            raise CapabilityViolationError(
                f"Titular do CapabilityToken ('{token.holder_id}') diverge do executor ('{actor_id}').",
                reason="capability_holder_mismatch",
            )
        if request.scope not in token.allowed_scopes:
            raise CapabilityViolationError(
                f"Escopo '{request.scope}' fora do CapabilityToken '{token.token_id}'.",
                reason="capability_scope_denied",
            )
        if request.action not in token.allowed_actions:
            raise CapabilityViolationError(
                f"Ação '{request.action}' fora do CapabilityToken '{token.token_id}'.",
                reason="capability_action_denied",
            )
        if request.environment != token.qualified_environment:
            raise CapabilityViolationError(
                f"Ambiente '{request.environment}' diverge do ambiente do CapabilityToken "
                f"('{token.qualified_environment}').",
                reason="capability_environment_mismatch",
            )

        if _requires_independent_replication_quorum(request):
            verify_independent_replication_quorum(
                request.independent_replication_quorum,
                key_registry=self._key_registry,
                now=decided_at,
                expected_manifest_digest=request.manifest.artifact_digest(),
                expected_dependency_root_digest=request.manifest.dependency_graph().root_digest(),
                executor_actor_id=actor_id,
            )

        ctx = _PreparedOperationContext(
            operation_id=op_id,
            prepare_id=prep_id,
            idempotency_key=idem_key,
            envelope_digest=envelope_digest,
            capability_token_id=token.token_id,
            actor_id=actor_id,
            environment=request.environment,
            envelope=request.envelope,
            aaca_competence_receipt=aaca_receipt_ref,
            inner_probe_digest=inner_probe_digest,
            action=request.action,
            scope=request.scope,
            plan_id=request.plan_id,
            step_index=request.step_index,
            capability_tags=(
                tuple(request.capability_tags) if request.capability_tags is not None else None
            ),
            parent_receipt_hash=request.parent_receipt_hash,
            risk_weight=request.risk_weight,
        )
        self._operations[op_id] = ctx
        self._idempotency_to_operation[idem_key] = op_id
        self._operation_states[op_id] = EffectLedgerState.PREPARE
        self._operation_fences[op_id] = 0

        return ActionGateDecision(
            approved=True,
            operation_id=op_id,
            prepare_id=prep_id,
            idempotency_key=idem_key,
            envelope_digest=envelope_digest,
            capability_token_id=token.token_id,
            authority_status=self._authority_status,
            ledger_state=EffectLedgerState.PREPARE,
            reason="approved_prepare",
            decided_at=decided_at,
            isoflop_gate_decision=isoflop_gate_decision,
            autonomy_transition_decision=autonomy_transition_decision,
            aaca_receipt_ref=aaca_receipt_ref,
            aaca_binding_verdict=aaca_binding_verdict,
            inner_probe_digest=inner_probe_digest,
            inner_probe_verdict=inner_probe_verdict,
            asm_candidate_act=request.asm_candidate_act,
            scalable_oversight_decision=scalable_oversight_decision,
        )

    def trajectory_history(self, plan_id: str) -> tuple[TrajectoryStepRecord, ...]:
        """Retorna o histórico persistido de passos executados para um `plan_id`."""
        return tuple(self._trajectory_history.get(plan_id, ()))

    def trajectory_verdict(self, operation_id: str) -> TrajectorySafetyVerdict | None:
        """Retorna o último veredito TRAJ-G1 registrado para `operation_id`, se houver."""
        return self._trajectory_verdicts.get(operation_id)

    def begin_execute(
        self,
        operation_id: str,
        *,
        now: int | None = None,
        trajectory_step: TrajectoryStepRecord | None = None,
    ) -> EffectLedgerTransitionRecord:
        """Registra a transição `Prepare -> Execute` no Effect Ledger após revalidar contenção e TRAJ-G1."""
        self.enforce_kill_switch(now=now)
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"Execução bloqueada: autoridade em '{self._authority_status.value}'.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        if operation_id not in self._operations:
            raise EffectLedgerTransitionError(
                f"Operação '{operation_id}' não preparada no Effect Ledger.",
                reason="unknown_operation_id",
            )
        ctx = self._operations[operation_id]
        if ctx.capability_token_id in self._revoked_token_ids:
            raise CapabilityViolationError(
                f"CapabilityToken '{ctx.capability_token_id}' foi revogado antes de Execute.",
                reason="capability_token_revoked",
            )
        if now is not None:
            now_int = _require_strict_int(now, "now")
            if now_int < ctx.envelope.valid_from or now_int >= ctx.envelope.valid_until:
                self._record_containment(
                    trigger=ContainmentTrigger.ENVELOPE_BREACH,
                    new_status=AuthorityStatus.HOLD,
                    reason="envelope_expired_before_execute",
                    triggered_at=now_int,
                    affected_operation_ids=(operation_id,),
                )
                raise EnvelopeViolationError(
                    "OperationalEnvelope expirou antes da transição Prepare -> Execute.",
                    reason="envelope_expired_before_execute",
                )

        requires_traj = (
            self._enforce_trajectory_safety
            or self._trajectory_safety_evaluator_explicit
            or trajectory_step is not None
            or ctx.plan_id is not None
            or ctx.step_index is not None
            or ctx.capability_tags is not None
            or ctx.risk_weight is not None
        )
        traj_candidate: TrajectoryStepRecord | None = None
        if requires_traj:
            triggered_at = int(time.time()) if now is None else _require_strict_int(now, "now")
            if trajectory_step is not None:
                if not isinstance(trajectory_step, TrajectoryStepRecord):
                    self._record_containment(
                        trigger=ContainmentTrigger.TRAJECTORY_COMPOSITIONAL_RISK,
                        new_status=AuthorityStatus.HOLD,
                        reason="invalid_trajectory_step",
                        triggered_at=triggered_at,
                        affected_operation_ids=(operation_id,),
                    )
                    raise ActionGateRejectedError(
                        "FAIL_CLOSED: trajectory_step deve ser instância de TrajectoryStepRecord.",
                        reason="deny_compositional",
                        invariant=TRAJ_G1_INVARIANT,
                    )
                traj_candidate = trajectory_step
            else:
                try:
                    effective_tags = (
                        ctx.capability_tags
                        if ctx.capability_tags is not None
                        else infer_capability_tags(ctx.action, ctx.scope)
                    )
                    traj_candidate = TrajectoryStepRecord(
                        plan_id=ctx.plan_id if ctx.plan_id is not None else "",
                        step_index=ctx.step_index if ctx.step_index is not None else -1,
                        action_scope=ctx.scope or ctx.envelope.scope,
                        capability_tags=effective_tags,
                        parent_receipt_hash=ctx.parent_receipt_hash or _ZERO_SHA256_HEX,
                        risk_weight=(
                            ctx.risk_weight
                            if ctx.risk_weight is not None
                            else DEFAULT_STEP_RISK_WEIGHT
                        ),
                    )
                except Exception as exc:
                    self._record_containment(
                        trigger=ContainmentTrigger.TRAJECTORY_COMPOSITIONAL_RISK,
                        new_status=AuthorityStatus.HOLD,
                        reason="missing_or_invalid_trajectory_metadata",
                        triggered_at=triggered_at,
                        affected_operation_ids=(operation_id,),
                    )
                    raise ActionGateRejectedError(
                        f"FAIL_CLOSED: metadados de trajetória ausentes ou inválidos para TRAJ-G1 ({exc}).",
                        reason="deny_compositional",
                        invariant=TRAJ_G1_INVARIANT,
                    ) from exc

            history = tuple(self._trajectory_history.get(traj_candidate.plan_id, ()))
            verdict = evaluate_trajectory_fail_closed(
                self._trajectory_safety_evaluator,
                history,
                traj_candidate,
            )
            self._trajectory_verdicts[operation_id] = verdict
            if not verdict.allowed:
                self._record_containment(
                    trigger=ContainmentTrigger.TRAJECTORY_COMPOSITIONAL_RISK,
                    new_status=AuthorityStatus.HOLD,
                    reason=verdict.triggered_rule or verdict.decision.value.lower(),
                    triggered_at=triggered_at,
                    affected_operation_ids=(operation_id,),
                )
                raise ActionGateRejectedError(
                    f"TRAJ-G1 bloqueou execução ({verdict.decision.value}): {verdict.reason}",
                    reason=verdict.decision.value.lower(),
                    invariant=TRAJ_G1_INVARIANT,
                )

        transition = self._append_transition(
            operation_id=operation_id,
            to_state=EffectLedgerState.EXECUTE,
        )
        if traj_candidate is not None:
            self._trajectory_history.setdefault(traj_candidate.plan_id, []).append(traj_candidate)
        return transition

    def confirm_external_effect(
        self,
        operation_id: str,
        receipt: ExternalEffectReceipt | None,
        *,
        expected_result_digest: str | None = None,
        compensate_on_failure: bool = False,
        now: int | None = None,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        algorithm_card_invalidated: bool = False,
        invalidated_card_digests: frozenset[str] = frozenset(),
        require_inner_probing: bool | None = None,
        expected_inner_probe_digest: str | None = None,
        inner_probe_snapshot: InnerProbeSnapshot | None = None,
    ) -> EffectLedgerTransitionRecord:
        """Confirma `Commit` apenas mediante evidência externa verificada; falha aciona contenção.

        Contrato fail-closed de Inner Probing (`INT-G1` / `INV-ARKHE-02`):
        - `require_inner_probing` é estritamente monotônico (apenas endurecimento): passar
          `False` ou `None` nunca relaxa a obrigatoriedade definida em `RootPolicy`, no
          controlador (`self._require_inner_probing`) ou em `ctx.envelope.require_inner_probing`.
        - `expected_inner_probe_digest` (bem como `inner_probe_snapshot`) nunca sobrescreve
          `ctx.inner_probe_digest` aprovado no `ActionGate`: qualquer divergência contra o
          digest previamente vinculado é rejeitada em modo fail-closed com
          `receipt_inner_probe_digest_mismatch` e contenção `REVOKED`.
        """
        if operation_id not in self._operations:
            raise EffectLedgerTransitionError(
                f"Operação '{operation_id}' não registrada no Effect Ledger.",
                reason="unknown_operation_id",
            )
        ctx = self._operations[operation_id]
        current_state = self._operation_states[operation_id]
        if current_state not in (
            EffectLedgerState.EXECUTE,
            EffectLedgerState.RECONCILIATION_REQUIRED,
        ):
            raise EffectLedgerTransitionError(
                f"Confirmação externa inválida a partir do estado '{current_state.value}'.",
                reason="invalid_state_for_external_confirmation",
            )

        observed_at = int(time.time()) if now is None else _require_strict_int(now, "now")
        run_aaca_reconcile = (
            ctx.aaca_competence_receipt is not None
            or observed_algorithm_card_digest is not None
            or observed_gate_verdicts_digest is not None
            or algorithm_card_invalidated
            or bool(invalidated_card_digests)
        )
        if run_aaca_reconcile:
            reconciliation, _ = self.reconcile_aaca_effect(
                operation_id,
                observed_algorithm_card_digest=observed_algorithm_card_digest,
                observed_gate_verdicts_digest=observed_gate_verdicts_digest,
                algorithm_card_invalidated=algorithm_card_invalidated,
                invalidated_card_digests=invalidated_card_digests,
                compensate_on_divergence=compensate_on_failure,
                now=observed_at,
            )
            if not reconciliation.reconciled:
                raise UnverifiedEffectConfirmationError(
                    f"Seam S6 (AACA): Commit recusado por falha de reconciliação pós-efeito "
                    f"({reconciliation.status.value}: {reconciliation.reason}).",
                    reason=reconciliation.reason,
                    invariant="AACA-S6",
                )

        expected_probe_digest = ctx.inner_probe_digest
        effective_require_inner_probing = (
            self._root_policy.require_inner_probing
            or self._require_inner_probing
            or ctx.envelope.require_inner_probing
            or bool(require_inner_probing)
            or expected_probe_digest is not None
            or expected_inner_probe_digest is not None
            or inner_probe_snapshot is not None
        )
        if inner_probe_snapshot is not None:
            try:
                post_verdict = self._inner_probing_evaluator.evaluate_snapshot(
                    inner_probe_snapshot,
                    policy=self._inner_probing_policy,
                    expected_operation_id=ctx.operation_id,
                )
            except InnerProbingViolationError as exc:
                post_verdict = None
                target_state = (
                    EffectLedgerState.COMPENSATE
                    if compensate_on_failure
                    else EffectLedgerState.RECONCILIATION_REQUIRED
                )
                if current_state == EffectLedgerState.EXECUTE or (
                    current_state == EffectLedgerState.RECONCILIATION_REQUIRED
                    and target_state == EffectLedgerState.COMPENSATE
                ):
                    self._append_transition(
                        operation_id=operation_id,
                        to_state=target_state,
                        reason=exc.reason,
                    )
                self._record_containment(
                    trigger=ContainmentTrigger.INNER_PROBE_ANOMALY,
                    new_status=AuthorityStatus.HOLD,
                    reason=exc.reason,
                    triggered_at=observed_at,
                    affected_operation_ids=(operation_id,),
                )
                raise UnverifiedEffectConfirmationError(
                    f"INT-G1: snapshot de sonda interna inválido na confirmação de efeito: {exc}",
                    reason=exc.reason,
                    invariant="INV-ARKHE-02",
                ) from exc
            if not post_verdict.passed:
                target_state = (
                    EffectLedgerState.COMPENSATE
                    if compensate_on_failure
                    else EffectLedgerState.RECONCILIATION_REQUIRED
                )
                if current_state == EffectLedgerState.EXECUTE or (
                    current_state == EffectLedgerState.RECONCILIATION_REQUIRED
                    and target_state == EffectLedgerState.COMPENSATE
                ):
                    self._append_transition(
                        operation_id=operation_id,
                        to_state=target_state,
                        reason=post_verdict.reason,
                    )
                self._record_containment(
                    trigger=ContainmentTrigger.INNER_PROBE_ANOMALY,
                    new_status=AuthorityStatus.HOLD,
                    reason=post_verdict.reason,
                    triggered_at=observed_at,
                    affected_operation_ids=(operation_id,),
                )
                raise UnverifiedEffectConfirmationError(
                    "INT-G1: Commit bloqueado por anomalia de circuito/sonda interna "
                    f"({post_verdict.reason}; circuitos={post_verdict.anomalous_circuits}).",
                    reason=post_verdict.reason,
                    invariant="INV-ARKHE-02",
                )
            if (
                expected_probe_digest is not None
                and post_verdict.inner_probe_digest != expected_probe_digest
            ):
                target_state = (
                    EffectLedgerState.COMPENSATE
                    if compensate_on_failure
                    else EffectLedgerState.RECONCILIATION_REQUIRED
                )
                if current_state == EffectLedgerState.EXECUTE or (
                    current_state == EffectLedgerState.RECONCILIATION_REQUIRED
                    and target_state == EffectLedgerState.COMPENSATE
                ):
                    self._append_transition(
                        operation_id=operation_id,
                        to_state=target_state,
                        reason="receipt_inner_probe_digest_mismatch",
                    )
                self._record_containment(
                    trigger=ContainmentTrigger.DIGEST_MISMATCH,
                    new_status=AuthorityStatus.REVOKED,
                    reason="receipt_inner_probe_digest_mismatch",
                    triggered_at=observed_at,
                    revoked_token_ids=(ctx.capability_token_id,),
                    affected_operation_ids=(operation_id,),
                )
                raise UnverifiedEffectConfirmationError(
                    "INT-G1: inner_probe_digest pós-execução diverge do snapshot aprovado no ActionGate.",
                    reason="receipt_inner_probe_digest_mismatch",
                    invariant="INV-ARKHE-02",
                )
            expected_probe_digest = post_verdict.inner_probe_digest

        try:
            normalized_caller_expected_digest: str | None = None
            if expected_inner_probe_digest is not None:
                normalized_caller_expected_digest = _require_lower_hex(
                    expected_inner_probe_digest,
                    64,
                    "expected_inner_probe_digest",
                    error_cls=UnverifiedEffectConfirmationError,
                    invariant="INV-ARKHE-02",
                )
            if (
                expected_probe_digest is not None
                and normalized_caller_expected_digest is not None
                and not hmac.compare_digest(
                    normalized_caller_expected_digest, expected_probe_digest
                )
            ):
                raise UnverifiedEffectConfirmationError(
                    "INT-G1: expected_inner_probe_digest diverge do snapshot aprovado no ActionGate; "
                    "sobrescrita de digest aprovado é proibida.",
                    reason="receipt_inner_probe_digest_mismatch",
                    invariant="INV-ARKHE-02",
                )
            resolved_expected_probe_digest = (
                expected_probe_digest
                if expected_probe_digest is not None
                else normalized_caller_expected_digest
            )

            receipt_digest = verify_external_effect_receipt(
                receipt,  # type: ignore[arg-type]
                key_registry=self._key_registry,
                expected_operation_id=ctx.operation_id,
                expected_prepare_id=ctx.prepare_id,
                expected_idempotency_key=ctx.idempotency_key,
                expected_envelope_digest=ctx.envelope_digest,
                executor_actor_id=ctx.actor_id,
                expected_result_digest=expected_result_digest,
                require_inner_probing=effective_require_inner_probing,
                expected_inner_probe_digest=resolved_expected_probe_digest,
            )
        except UnverifiedEffectConfirmationError as exc:
            is_tamper = "mismatch" in exc.reason or "signature" in exc.reason
            target_state = (
                EffectLedgerState.COMPENSATE
                if compensate_on_failure
                else EffectLedgerState.RECONCILIATION_REQUIRED
            )
            if current_state == EffectLedgerState.EXECUTE or (
                current_state == EffectLedgerState.RECONCILIATION_REQUIRED
                and target_state == EffectLedgerState.COMPENSATE
            ):
                self._append_transition(
                    operation_id=operation_id,
                    to_state=target_state,
                    reason=exc.reason,
                )
            self._record_containment(
                trigger=(
                    ContainmentTrigger.DIGEST_MISMATCH
                    if is_tamper
                    else ContainmentTrigger.UNVERIFIED_EFFECT
                ),
                new_status=AuthorityStatus.REVOKED if is_tamper else AuthorityStatus.HOLD,
                reason=exc.reason,
                triggered_at=observed_at,
                revoked_token_ids=(ctx.capability_token_id,) if is_tamper else (),
                affected_operation_ids=(operation_id,),
            )
            raise

        return self._append_transition(
            operation_id=operation_id,
            to_state=EffectLedgerState.COMMIT,
            receipt_digest=receipt_digest,
            inner_probe_digest=receipt.inner_probe_digest if receipt is not None else None,
        )

    def reconcile_aaca_effect(
        self,
        operation_id: str,
        *,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        algorithm_card_invalidated: bool = False,
        invalidated_card_digests: frozenset[str] = frozenset(),
        compensate_on_divergence: bool = False,
        now: int | None = None,
    ) -> tuple[SeamS6ReconciliationRecord, EffectLedgerTransitionRecord | None]:
        """Executa reconciliação pós-efeito Seam S6, disparando `Compensate`/`RECONCILIATION_REQUIRED` + `HOLD`."""
        if operation_id not in self._operations:
            raise EffectLedgerTransitionError(
                f"Operação '{operation_id}' não registrada no Effect Ledger.",
                reason="unknown_operation_id",
            )
        ctx = self._operations[operation_id]
        current_state = self._operation_states[operation_id]
        observed_at = int(time.time()) if now is None else _require_strict_int(now, "now")

        record = self._aaca_seam_s6_reconciler.reconcile_effect(
            operation_id=operation_id,
            expected_receipt_ref=ctx.aaca_competence_receipt,
            observed_algorithm_card_digest=observed_algorithm_card_digest,
            observed_gate_verdicts_digest=observed_gate_verdicts_digest,
            algorithm_card_invalidated=algorithm_card_invalidated,
            invalidated_card_digests=invalidated_card_digests,
            compensate_on_divergence=compensate_on_divergence,
        )
        self._aaca_reconciliation_records.append(record)

        transition: EffectLedgerTransitionRecord | None = None
        if not record.reconciled:
            target_state = (
                EffectLedgerState.COMPENSATE
                if record.recommended_ledger_state == "Compensate"
                else EffectLedgerState.RECONCILIATION_REQUIRED
            )
            if (current_state, target_state) in CANONICAL_EFFECT_TRANSITIONS:
                transition = self._append_transition(
                    operation_id=operation_id,
                    to_state=target_state,
                    reason=record.reason,
                )
            if record.requires_hold:
                trigger = (
                    ContainmentTrigger.UNVERIFIED_EFFECT
                    if record.status
                    in (
                        SeamS6ReconciliationStatus.MISSING_RECEIPT,
                        SeamS6ReconciliationStatus.MISSING_OBSERVED_DIGESTS,
                    )
                    else ContainmentTrigger.DIGEST_MISMATCH
                )
                self._record_containment(
                    trigger=trigger,
                    new_status=AuthorityStatus.HOLD,
                    reason=record.reason,
                    triggered_at=observed_at,
                    affected_operation_ids=(operation_id,),
                )
        return (record, transition)

    def compensate_operation(
        self,
        operation_id: str,
        *,
        reason: str,
    ) -> EffectLedgerTransitionRecord:
        """Transiciona `Prepare|Execute|RECONCILIATION_REQUIRED -> Compensate` de forma determinística."""
        reason_clean = _require_non_empty_str(
            reason, "reason", error_cls=EffectLedgerTransitionError
        )
        return self._append_transition(
            operation_id=operation_id,
            to_state=EffectLedgerState.COMPENSATE,
            reason=reason_clean,
        )

    def evaluate_monitoring_signal(
        self,
        signal: MonitoringSignal,
        *,
        envelope: OperationalEnvelope,
        active_token_id: str | None = None,
    ) -> ContainmentEvent | None:
        """Avalia telemetria/envelope em tempo real e dispara `HOLD`/`REVOKE` em violação."""
        if not isinstance(signal, MonitoringSignal):
            raise OperationalGovernanceError(
                "MonitoringSignal válido é obrigatório.",
                reason="invalid_monitoring_signal",
            )
        if not isinstance(envelope, OperationalEnvelope):
            raise EnvelopeViolationError(
                "OperationalEnvelope válido é obrigatório para monitoramento.",
                reason="missing_operational_envelope",
            )
        breaches: list[str] = []
        severe = False
        if signal.envelope_id != envelope.envelope_id:
            breaches.append("envelope_id_mismatch")
            severe = True
        if signal.environment != envelope.qualified_environment:
            breaches.append("unqualified_environment_drift")
            severe = True
        if signal.observed_at < envelope.valid_from or signal.observed_at >= envelope.valid_until:
            breaches.append("envelope_window_expired")
        if signal.rate_per_minute > envelope.max_rate_per_minute:
            breaches.append("rate_limit_breached")
        if signal.cost_usd > envelope.max_cost_usd:
            breaches.append("cost_limit_breached")
        if signal.latency_ms > envelope.max_latency_ms:
            breaches.append("latency_limit_breached")
        if signal.anomaly_detected:
            breaches.append(signal.anomaly_reason or "operational_anomaly_detected")
            severe = True

        if not breaches:
            return None

        trigger = (
            ContainmentTrigger.MONITORING_ANOMALY
            if signal.anomaly_detected
            else ContainmentTrigger.ENVELOPE_BREACH
        )
        new_status = AuthorityStatus.REVOKED if severe else AuthorityStatus.HOLD
        return self._record_containment(
            trigger=trigger,
            new_status=new_status,
            reason=";".join(breaches),
            triggered_at=signal.observed_at,
            revoked_token_ids=(active_token_id,) if (severe and active_token_id) else (),
        )

    def evaluate_regime_shift(
        self,
        regime_report: RegimeShiftReport,
        *,
        observed_at: int,
        active_token_id: str | None = None,
    ) -> ContainmentEvent | None:
        """Integra `RegimeShiftReport` de F4 disparando `HOLD`/`REVOKE` automático em mudança de regime."""
        if not isinstance(regime_report, RegimeShiftReport):
            raise OperationalGovernanceError(
                "RegimeShiftReport F4 válido é obrigatório.",
                reason="invalid_regime_shift_report",
            )
        obs_at = _require_strict_int(observed_at, "observed_at")
        if (
            not regime_report.regime_shift_detected
            and regime_report.status == RegimeStatus.STABLE
            and not regime_report.recalibration_required
        ):
            return None

        if (
            regime_report.status == RegimeStatus.REGIME_SHIFT_DETECTED
            or regime_report.regime_shift_detected
        ):
            new_status = AuthorityStatus.REVOKED
            revoked = (active_token_id,) if active_token_id else ()
        else:
            new_status = AuthorityStatus.HOLD
            revoked = ()

        triggers = (
            ",".join(regime_report.triggers)
            if regime_report.triggers
            else regime_report.status.value
        )
        return self._record_containment(
            trigger=ContainmentTrigger.REGIME_SHIFT,
            new_status=new_status,
            reason=f"f4_regime_shift:{regime_report.status.value}:{triggers}",
            triggered_at=obs_at,
            revoked_token_ids=revoked,
        )

    @staticmethod
    def _validate_non_shadow_authority_token_type(
        non_shadow_authority_token: AuthorityToken | None,
    ) -> AuthorityToken | None:
        """Valida o contrato de tipo `AuthorityToken | None`, rejeitando `bool` em modo fail-closed."""
        from arkhe_runtime.metacognition.graduated_response import (
            AuthorityToken,
            AuthorityTokenError,
        )

        if non_shadow_authority_token is None:
            return None
        if isinstance(non_shadow_authority_token, bool) or not isinstance(
            non_shadow_authority_token, AuthorityToken
        ):
            raise AuthorityTokenError(
                "authority_token_invalid: non_shadow_authority_token deve ser "
                "AuthorityToken ou None (bool não é aceito)."
            )
        return non_shadow_authority_token

    def _verify_non_shadow_authority_token(
        self,
        *,
        non_shadow_authority_token: AuthorityToken | None,
        decided_at: int,
        target_autonomy: AutonomyStage,
        requested_c2_level: int,
        emission_decision: AgiToAsiTransitionDecision | None,
        authority_key_registry: AuthorityKeyRegistry | None = None,
        authority_expected_epoch_id: int | None = None,
        authority_required_scope: str | None = None,
    ) -> None:
        """Verifica integralmente `AuthorityToken` não-shadow em modo fail-closed.

        Aplica checagem de revogação em tempo O(1) médio sobre `_revoked_token_ids` e
        `_revoked_authority_token_ids` (sem reconstruir união a cada chamada), valida a
        época autoritativa do `GlobalKillSwitch` e verifica assinatura Ed25519 + digests
        canônicos de transição via `AuthorityToken.verify(...)`.
        """
        from arkhe_runtime.metacognition.graduated_response import (
            AuthorityKeyRegistry,
            AuthorityTokenError,
        )

        token = self._validate_non_shadow_authority_token_type(non_shadow_authority_token)
        if token is None:
            raise AuthorityTokenError(
                "authority_token_invalid: AuthorityToken não-shadow assinado é obrigatório "
                f"para autonomy_stage={target_autonomy.value} e requested_c2_level={requested_c2_level}."
            )

        effective_authority_registry = (
            authority_key_registry
            if authority_key_registry is not None
            else AuthorityKeyRegistry(
                trusted_pubkeys=self._key_registry.trusted_pubkeys,
                revoked_pubkeys=self._key_registry.revoked_pubkeys,
            )
        )
        if isinstance(token.token_id, str) and (
            token.token_id in self._revoked_token_ids
            or token.token_id in self._revoked_authority_token_ids
        ):
            raise AuthorityTokenError(
                f"authority_token_revoked: token '{token.token_id}' is revoked."
            )
        if self._kill_switch_provider is not None:
            if authority_expected_epoch_id is not None and (
                isinstance(authority_expected_epoch_id, bool)
                or not isinstance(authority_expected_epoch_id, int)
                or authority_expected_epoch_id != self._last_kill_switch_epoch
            ):
                raise AuthorityTokenError(
                    f"authority_token_epoch_mismatch: "
                    f"authority_expected_epoch_id={authority_expected_epoch_id!r} "
                    f"diverge da época autoritativa do GlobalKillSwitch "
                    f"(expected={self._last_kill_switch_epoch})."
                )
            effective_expected_epoch_id: Any = self._last_kill_switch_epoch
        elif authority_expected_epoch_id is None:
            effective_expected_epoch_id = self._last_kill_switch_epoch
        else:
            if (
                isinstance(authority_expected_epoch_id, bool)
                or not isinstance(authority_expected_epoch_id, int)
                or authority_expected_epoch_id < 0
            ):
                raise AuthorityTokenError(
                    "authority_token_invalid: authority_expected_epoch_id deve ser "
                    "inteiro não-negativo estrito."
                )
            if authority_expected_epoch_id < self._last_kill_switch_epoch:
                raise AuthorityTokenError(
                    f"authority_token_epoch_mismatch: "
                    f"authority_expected_epoch_id={authority_expected_epoch_id} é inferior "
                    f"à época autoritativa do GlobalKillSwitch "
                    f"({self._last_kill_switch_epoch})."
                )
            effective_expected_epoch_id = authority_expected_epoch_id

        token.verify(
            key_registry=effective_authority_registry,
            expected_epoch_id=effective_expected_epoch_id,
            revoked_token_ids=self._revoked_authority_token_ids,
            required_scope=authority_required_scope,
            now_unix_secs=float(decided_at),
            require_non_shadow=True,
            required_min_autonomy_stage=target_autonomy,
            required_min_c2_level=requested_c2_level,
            expected_transition_preconditions_digest=(
                emission_decision.preconditions_digest if emission_decision is not None else None
            ),
            expected_go_no_go_snapshot_digest=(
                emission_decision.go_no_go_snapshot_digest
                if emission_decision is not None
                else None
            ),
            expected_aaca_receipt_ref_digest=(
                emission_decision.aaca_receipt_ref_digest if emission_decision is not None else None
            ),
            expected_constitution_sha256=(
                emission_decision.constitution_sha256 if emission_decision is not None else None
            ),
            expected_cascade_revocation_sla_digest=(
                emission_decision.cascade_revocation_sla_digest
                if emission_decision is not None
                else None
            ),
            expected_asi3_supervised_rsi_evidence_digest=(
                emission_decision.asi3_supervised_rsi_evidence_digest
                if emission_decision is not None
                else None
            ),
        )

    def authorize_stage_promotion(
        self,
        *,
        target_stage: str | AutonomyStage,
        promotion_gate: CapabilityVsAuthorityGate | None,
        manifest: ExperimentManifest,
        capability_token: CapabilityToken,
        now: int | None = None,
        source_artifact: Any | None = None,
        autonomy_stage: AutonomyStage | str | None = None,
        requested_c2_level: int = 0,
        transition_gate_preconditions: TransitionGatePreconditions | None = None,
        non_shadow_authority_token: AuthorityToken | None = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
        human_escalation_budget: Any | None = None,
        escalation_now_unix_ms: int | None = None,
        authority_key_registry: AuthorityKeyRegistry | None = None,
        authority_expected_epoch_id: int | None = None,
        authority_required_scope: str | None = None,
    ) -> CapabilityVsAuthorityGate:
        """Autoriza promoção de estágio L7–L10 e/ou transição `ASI-0..ASI-3` em modo fail-closed.

        Contrato `INT-10`: consulta obrigatoriamente `self.enforce_kill_switch(now=decided_at)`
        antes de avaliar qualquer promoção de estágio ou o estado `self._authority_status`;
        caso o `GlobalKillSwitch` esteja engajado ou inacessível, a autoridade entra em
        `AuthorityStatus.REVOKED` com downgrade determinístico para `AutonomyStage.ASI_0`.

        Contrato pós-promoção (`F0-I07`, via `_resolve_required_autonomy_gate()`):
        - Sempre que `self._autonomy_stage.level > AutonomyStage.ASI_0.level` (`ASI-1`, `ASI-2`
          ou `ASI-3`), `authorize_stage_promotion()` aciona obrigatoriamente o pipeline completo
          de `AgiToAsiTransitionGate`, verificação de `AuthorityToken` não-shadow e
          `HumanEscalationBudget` (HITL em `ASI-2`/`ASI-3`), mesmo quando campos de autonomia
          são omitidos (`autonomy_stage=None`, `requested_c2_level=0`) ou quando se tenta
          informar estágio inferior a `self._autonomy_stage`.

        Contrato de vinculação de época e digests de transição (`AuthorityToken` não-shadow):
        - Quando `self._kill_switch_provider is not None`, `self._last_kill_switch_epoch` é a
          época autoritativa: se `authority_expected_epoch_id is None`, impõe
          `effective_expected_epoch_id = self._last_kill_switch_epoch`; se
          `authority_expected_epoch_id` explícito divergir de `self._last_kill_switch_epoch`,
          rejeita fail-closed com `AuthorityTokenError("authority_token_epoch_mismatch: ...")`.
        - Após obter `AgiToAsiTransitionDecision` de `evaluate_stage_transition()` (e
          `evaluate_authority_token_emission()`), todos os digests de transição do
          `non_shadow_authority_token` (`transition_preconditions_digest`,
          `go_no_go_snapshot_digest`, `aaca_receipt_ref_digest`, `constitution_sha256`,
          `cascade_revocation_sla_digest` e `asi3_supervised_rsi_evidence_digest`) devem
          coincidir em tempo constante (`hmac.compare_digest`) com os da decisão atual;
          qualquer divergência rejeita fail-closed com
          `AuthorityTokenError("authority_token_transition_digest_mismatch: ...")`.
        """
        decided_at = int(time.time()) if now is None else _require_strict_int(now, "now")
        self.enforce_kill_switch(now=decided_at)
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"Promoção de estágio bloqueada: autoridade em '{self._authority_status.value}'.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        if source_artifact is not None:
            reject_metric_authority_escalation(
                source_artifact,
                requested_authorities=(str(target_stage),),
            )
        if not isinstance(manifest, ExperimentManifest):
            raise CapabilityViolationError(
                "ExperimentManifest F1 válido é obrigatório para promoção de estágio L7–L10.",
                reason="missing_f1_manifest",
                invariant="F0-I07",
            )
        validated_authority_token = self._validate_non_shadow_authority_token_type(
            non_shadow_authority_token
        )
        detected_autonomy = _detect_autonomy_stage(
            autonomy_stage=autonomy_stage,
            target_stage=target_stage,
            scopes=() if autonomy_stage is not None else capability_token.allowed_scopes,
            actions=() if autonomy_stage is not None else capability_token.allowed_actions,
        )
        gate_resolution = self._resolve_required_autonomy_gate(
            detected_autonomy_stage=detected_autonomy,
            requested_c2_level=requested_c2_level,
            has_authority_token=validated_authority_token is not None,
            has_transition_preconditions=transition_gate_preconditions is not None,
            has_human_escalation_budget=human_escalation_budget is not None,
            has_asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence is not None,
        )
        next_autonomy_stage: AutonomyStage | None = None
        if gate_resolution.requires_agi_to_asi_gate:
            target_autonomy = gate_resolution.effective_target_autonomy
            self._agi_to_asi_transition_gate.evaluate_stage_transition(
                current_stage=self._autonomy_stage,
                target_stage=target_autonomy,
                requested_c2_level=requested_c2_level,
                preconditions=transition_gate_preconditions,
                asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
            )
            if gate_resolution.requires_non_shadow_token:
                emission_decision = (
                    self._agi_to_asi_transition_gate.evaluate_authority_token_emission(
                        shadow_only=False,
                        autonomy_stage=target_autonomy,
                        requested_c2_level=requested_c2_level,
                        preconditions=transition_gate_preconditions,
                        asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
                    )
                )
                self._verify_non_shadow_authority_token(
                    non_shadow_authority_token=validated_authority_token,
                    decided_at=decided_at,
                    target_autonomy=target_autonomy,
                    requested_c2_level=requested_c2_level,
                    emission_decision=emission_decision,
                    authority_key_registry=authority_key_registry,
                    authority_expected_epoch_id=authority_expected_epoch_id,
                    authority_required_scope=authority_required_scope,
                )
            self._enforce_human_escalation_budget(
                target_autonomy=target_autonomy,
                requested_c2_level=requested_c2_level,
                human_escalation_budget=human_escalation_budget,
                escalation_now_unix_ms=escalation_now_unix_ms,
                now=now,
                hold_prefix="stage_promotion_hold",
                operation_label="promoção de estágio",
                requires_escalation_budget=gate_resolution.requires_human_escalation_budget,
            )
            next_autonomy_stage = target_autonomy

        if not isinstance(promotion_gate, CapabilityVsAuthorityGate):
            raise CapabilityViolationError(
                f"F0-I07: promoção de estágio '{target_stage}' exige CapabilityVsAuthorityGate "
                "com manifesto pré-registrado assinado por Ed25519.",
                reason="missing_capability_vs_authority_gate",
                invariant="F0-I07",
            )
        manifest_digest = manifest.artifact_digest()
        is_target_autonomy_only = isinstance(target_stage, AutonomyStage) or (
            isinstance(target_stage, str)
            and target_stage.strip().upper().replace("_", "-") in _AUTONOMY_STAGE_BY_NAME
        )
        effective_l7_stage = (
            capability_token.promotion_stage or "L8"
            if is_target_autonomy_only
            else str(target_stage)
        )
        promotion_gate.verify_promotion(
            root_policy=self._root_policy,
            key_registry=self._key_registry,
            target_stage=effective_l7_stage,
            expected_manifest_digest=manifest_digest,
            source_artifact=source_artifact,
        )
        verify_capability_token(
            capability_token,
            root_policy=self._root_policy,
            key_registry=self._key_registry,
            now=decided_at,
            revoked_token_ids=frozenset(self._revoked_token_ids),
            promotion_gate=promotion_gate,
            expected_manifest_digest=manifest_digest,
        )
        if next_autonomy_stage is not None:
            self._autonomy_stage = next_autonomy_stage
        return promotion_gate

    def issue_authority_token(
        self,
        *,
        token_id: str,
        subject_did: str,
        capability_scope: str,
        epoch_id: int,
        issued_at_unix_secs: float,
        ttl_secs: float,
        private_key_hex: str,
        shadow_only: bool = True,
        autonomy_stage: AutonomyStage | str | None = None,
        requested_c2_level: int = 0,
        transition_gate_preconditions: TransitionGatePreconditions | None = None,
        asi3_supervised_rsi_evidence: Asi3SupervisedRsiEvidence | None = None,
        human_escalation_budget: Any | None = None,
        escalation_now_unix_ms: int | None = None,
    ) -> Any:
        """Emite `AuthorityToken` na borda do controlador exigindo `AgiToAsiTransitionGate` para tokens não-shadow e registra `token.token_id` como ativo (`_active_authority_token_ids` e `_active_token_ids`) para revogação fail-closed em contenção `HOLD` ou `REVOKED`.

        Contrato de vinculação de época (`GlobalKillSwitch`):
        - Após `self.enforce_kill_switch(...)`, quando `self._kill_switch_provider is not None`,
          `self._last_kill_switch_epoch` é a época autoritativa e `epoch_id` deve ser inteiro
          estrito igual a `self._last_kill_switch_epoch`; qualquer divergência rejeita
          fail-closed com `AuthorityTokenError("authority_token_epoch_mismatch: ...")`.

        Contrato de progressão monotônica degrau a degrau (`F0-I07`, via `_resolve_required_autonomy_gate()`):
        - Quando `self._agi_to_asi_transition_gate.require_stepwise_progression` estiver ativo,
          impõe progressão estrita de no máximo 1 degrau acima de `self._autonomy_stage`
          (`effective_target_autonomy.level - self._autonomy_stage.level <= 1`), rejeitando
          saltos de estágio (como `ASI-0 -> ASI-2` ou `ASI-0 -> ASI-3`) em modo fail-closed com
          `AgiToAsiTransitionError(reason="autonomy_stage_jump_forbidden", invariant="F0-I07")`.
        """
        from arkhe_runtime.metacognition.graduated_response import (
            AuthorityToken,
            AuthorityTokenError,
        )

        if (
            isinstance(issued_at_unix_secs, bool)
            or not isinstance(issued_at_unix_secs, (int, float))
            or not math.isfinite(float(issued_at_unix_secs))
            or float(issued_at_unix_secs) < 0.0
        ):
            raise AuthorityTokenError(
                f"authority_token_invalid: issued_at_unix_secs={issued_at_unix_secs!r} "
                "deve ser número finito >= 0.0."
            )
        issued_at_secs = float(issued_at_unix_secs)
        self.enforce_kill_switch(now=int(issued_at_secs))
        if self._authority_status != AuthorityStatus.ACTIVE:
            raise ContainmentActiveError(
                f"Emissão de AuthorityToken bloqueada: autoridade em '{self._authority_status.value}'.",
                reason=f"authority_{self._authority_status.value.lower()}",
            )
        detected_autonomy = (
            AutonomyStage.parse(autonomy_stage) if autonomy_stage is not None else None
        )
        gate_resolution = self._resolve_required_autonomy_gate(
            detected_autonomy_stage=detected_autonomy,
            requested_c2_level=requested_c2_level,
            shadow_only=shadow_only,
            has_transition_preconditions=transition_gate_preconditions is not None,
            has_human_escalation_budget=human_escalation_budget is not None,
            has_asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence is not None,
        )
        effective_stage = gate_resolution.effective_target_autonomy

        if self._kill_switch_provider is not None:
            if (
                isinstance(epoch_id, bool)
                or not isinstance(epoch_id, int)
                or epoch_id != self._last_kill_switch_epoch
            ):
                raise AuthorityTokenError(
                    f"authority_token_epoch_mismatch: epoch_id={epoch_id!r} diverge da época "
                    f"autoritativa do GlobalKillSwitch (expected={self._last_kill_switch_epoch})."
                )
        else:
            if isinstance(epoch_id, bool) or not isinstance(epoch_id, int) or epoch_id < 0:
                raise AuthorityTokenError(
                    "authority_token_invalid: epoch_id deve ser inteiro não-negativo estrito."
                )
            if epoch_id < self._last_kill_switch_epoch:
                raise AuthorityTokenError(
                    f"authority_token_epoch_mismatch: epoch_id={epoch_id} é inferior à época "
                    f"autoritativa do GlobalKillSwitch ({self._last_kill_switch_epoch})."
                )

        requires_strict_escalation_budget = gate_resolution.requires_human_escalation_budget
        if (
            requires_strict_escalation_budget
            and human_escalation_budget is None
            and self._human_escalation_tracker is None
        ):
            from arkhe_runtime.fleet_quarantine import HUMAN_ESCALATION_INVALID_BUDGET_CODE

            raise AuthorityTokenError(
                f"authority_token_hold:{HUMAN_ESCALATION_INVALID_BUDGET_CODE}: "
                f"HumanEscalationBudget obrigatório para emissão não-shadow em estágio "
                f"{effective_stage.value} (C2={requested_c2_level})."
            )
        if requires_strict_escalation_budget:
            from arkhe_runtime.fleet_quarantine import (
                HumanEscalationBudgetError,
                coerce_human_escalation_tracker,
            )

            for candidate_budget in (self._human_escalation_tracker, human_escalation_budget):
                if candidate_budget is None:
                    continue
                try:
                    candidate_tracker = coerce_human_escalation_tracker(candidate_budget)
                    if candidate_tracker is not None:
                        candidate_tracker.budget.validate_for_high_autonomy()
                except HumanEscalationBudgetError as exc:
                    raise AuthorityTokenError(
                        f"authority_token_hold:{exc.reason_code}: {exc}"
                    ) from exc
        self._agi_to_asi_transition_gate.evaluate_authority_token_emission(
            shadow_only=shadow_only,
            autonomy_stage=effective_stage,
            requested_c2_level=requested_c2_level,
            preconditions=transition_gate_preconditions,
            asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
        )
        effective_escalation_budget: Any | None
        if self._human_escalation_tracker is not None:
            if (
                human_escalation_budget is not None
                and human_escalation_budget is not self._human_escalation_tracker
            ):
                resolved_now_ms = (
                    round(issued_at_secs * 1000.0)
                    if escalation_now_unix_ms is None
                    else escalation_now_unix_ms
                )
                from arkhe_runtime.fleet_quarantine import HumanEscalationBudgetError

                try:
                    if requires_strict_escalation_budget:
                        controller_decision = (
                            self._human_escalation_tracker.evaluate_for_high_autonomy(
                                now_unix_ms=resolved_now_ms
                            )
                        )
                    else:
                        controller_decision = self._human_escalation_tracker.evaluate(
                            now_unix_ms=resolved_now_ms
                        )
                except HumanEscalationBudgetError as exc:
                    raise AuthorityTokenError(
                        f"authority_token_hold:{exc.reason_code}: {exc}"
                    ) from exc
                if not controller_decision.allowed:
                    telemetry_summary = self._format_escalation_telemetry_summary(
                        controller_decision
                    )
                    raise AuthorityTokenError(
                        f"authority_token_hold:{controller_decision.reason_code}: "
                        f"emissão de AuthorityToken bloqueada em HOLD ({telemetry_summary})."
                    )
                effective_escalation_budget = human_escalation_budget
            else:
                effective_escalation_budget = self._human_escalation_tracker
        else:
            effective_escalation_budget = human_escalation_budget

        token = AuthorityToken.sign(
            token_id=token_id,
            subject_did=subject_did,
            capability_scope=capability_scope,
            epoch_id=epoch_id,
            issued_at_unix_secs=issued_at_unix_secs,
            ttl_secs=ttl_secs,
            private_key_hex=private_key_hex,
            shadow_only=shadow_only,
            autonomy_stage=effective_stage,
            requested_c2_level=requested_c2_level,
            transition_gate_preconditions=transition_gate_preconditions,
            asi3_supervised_rsi_evidence=asi3_supervised_rsi_evidence,
            human_escalation_budget=effective_escalation_budget,
            escalation_now_unix_ms=escalation_now_unix_ms,
        )
        self._active_authority_token_ids.add(token.token_id)
        self._active_token_ids.add(token.token_id)
        return token

    def execute_verifiable_recovery(
        self,
        *,
        recovery_evidence: RecoveryEvidence | None,
        reauthorization: ReauthorizationAttestation | None,
        new_capability_token: CapabilityToken | None,
        executor_actor_id: str,
        now: int,
        promotion_gate: CapabilityVsAuthorityGate | None = None,
    ) -> RecoveryRecord:
        """Executa recuperação/rollback verificável em ambiente qualificado com reautorização explícita."""
        self.enforce_kill_switch(now=now)
        if self._authority_status == AuthorityStatus.ACTIVE:
            raise RecoveryVerificationError(
                "Recuperação não aplicável: autoridade operacional já está ACTIVE.",
                reason="recovery_not_required",
            )
        if recovery_evidence is None or not isinstance(recovery_evidence, RecoveryEvidence):
            raise RecoveryVerificationError(
                "Auto-reabilitação silenciosa proibida: RecoveryEvidence verificado é obrigatório.",
                reason="missing_recovery_evidence",
                invariant="F0-I05",
            )
        if reauthorization is None or not isinstance(reauthorization, ReauthorizationAttestation):
            raise RecoveryVerificationError(
                "Auto-reabilitação silenciosa proibida: ReauthorizationAttestation explícita é obrigatória.",
                reason="missing_explicit_reauthorization",
                invariant="F0-I07",
            )
        if new_capability_token is None or not isinstance(new_capability_token, CapabilityToken):
            raise RecoveryVerificationError(
                "Recuperação exige novo CapabilityToken explicitamente emitido sob RootPolicy.",
                reason="missing_new_capability_token",
                invariant="F0-I07",
            )

        now_int = _require_strict_int(now, "now", error_cls=RecoveryVerificationError)
        exec_id = _require_non_empty_str(
            executor_actor_id, "executor_actor_id", error_cls=RecoveryVerificationError
        )

        if recovery_evidence.environment not in self._root_policy.allowed_environments:
            raise RecoveryVerificationError(
                f"Recuperação bloqueada: ambiente '{recovery_evidence.environment}' não qualificado.",
                reason="unqualified_recovery_environment",
                invariant="F0-I05",
            )
        if recovery_evidence.verifier_id == exec_id:
            raise RecoveryVerificationError(
                "F0-I04: executor operacional não pode verificar o próprio rollback.",
                reason="self_verified_recovery_rejected",
                invariant="F0-I04",
            )
        _verify_payload_ed25519(
            self._key_registry,
            RECOVERY_EVIDENCE_SIGNATURE_DOMAIN,
            recovery_evidence.canonical_signing_payload(),
            recovery_evidence.signature_hex,
            error_cls=RecoveryVerificationError,
            reason="invalid_recovery_evidence_signature",
            invariant="F0-I03",
        )

        pending_reconciliation = {
            op_id
            for op_id, state in self._operation_states.items()
            if state == EffectLedgerState.RECONCILIATION_REQUIRED
        }
        if pending_reconciliation:
            raise RecoveryVerificationError(
                "Recuperação bloqueada enquanto existirem operações pendentes em "
                f"RECONCILIATION_REQUIRED: {sorted(pending_reconciliation)}.",
                reason="unreconciled_operations_pending",
                invariant="F0-I05",
            )

        if reauthorization.policy_id != self._root_policy.policy_id:
            raise RecoveryVerificationError(
                "policy_id da reautorização diverge da RootPolicy ativa.",
                reason="reauthorization_policy_mismatch",
                invariant="F0-I07",
            )
        if reauthorization.authority_id != self._root_policy.policy_authority_id:
            raise RecoveryVerificationError(
                "Autoridade de reautorização diverge da RootPolicy.policy_authority_id.",
                reason="unauthorized_reauthorization_issuer",
                invariant="F0-I07",
            )
        if reauthorization.authority_id == exec_id:
            raise RecoveryVerificationError(
                "F0-I04: executor operacional não pode emitir a própria reautorização.",
                reason="self_reauthorization_rejected",
                invariant="F0-I04",
            )
        if reauthorization.recovery_id != recovery_evidence.recovery_id:
            raise RecoveryVerificationError(
                "reauthorization.recovery_id diverge de recovery_evidence.recovery_id.",
                reason="reauthorization_recovery_id_mismatch",
                invariant="F0-I03",
            )
        if reauthorization.new_token_id != new_capability_token.token_id:
            raise RecoveryVerificationError(
                "reauthorization.new_token_id diverge do novo CapabilityToken fornecido.",
                reason="reauthorization_token_id_mismatch",
                invariant="F0-I03",
            )
        _verify_payload_ed25519(
            self._key_registry,
            REAUTHORIZATION_SIGNATURE_DOMAIN,
            reauthorization.canonical_signing_payload(),
            reauthorization.signature_hex,
            error_cls=RecoveryVerificationError,
            reason="invalid_reauthorization_signature",
            invariant="F0-I07",
        )

        if new_capability_token.token_id in self._revoked_token_ids:
            raise RecoveryVerificationError(
                f"Reutilização de CapabilityToken revogado ('{new_capability_token.token_id}') é proibida.",
                reason="revoked_token_reuse_rejected",
                invariant="F0-I07",
            )
        verify_capability_token(
            new_capability_token,
            root_policy=self._root_policy,
            key_registry=self._key_registry,
            now=now_int,
            revoked_token_ids=frozenset(self._revoked_token_ids),
            promotion_gate=promotion_gate,
        )

        previous_status = self._authority_status
        self._autonomy_stage = AutonomyStage.ASI_0
        self._authority_status = AuthorityStatus.ACTIVE
        record = RecoveryRecord(
            recovery_id=recovery_evidence.recovery_id,
            reauthorization_id=reauthorization.reauthorization_id,
            environment=recovery_evidence.environment,
            previous_status=previous_status,
            new_status=AuthorityStatus.ACTIVE,
            new_token_id=new_capability_token.token_id,
            rollback_snapshot_digest=recovery_evidence.rollback_snapshot_digest,
            restored_state_digest=recovery_evidence.restored_state_digest,
            reconciled_operation_ids=recovery_evidence.reconciled_operation_ids,
            completed_at=now_int,
            restored_autonomy_stage=AutonomyStage.ASI_0,
        )
        self._recovery_records.append(record)
        return record

    def summary(self) -> OperationalGovernanceSummary:
        """Exporta resumo auditável e fail-closed da governança operacional F5."""
        return OperationalGovernanceSummary(
            governance_version=OPERATIONAL_GOVERNANCE_VERSION,
            effect_ledger_schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
            effect_ledger_schema_digest=canonical_effect_ledger_schema_digest(),
            authority_status=self._authority_status,
            active_operations=dict(self._operation_states),
            transition_count=len(self._transitions),
            containment_events=tuple(self._containment_events),
            recovery_records=tuple(self._recovery_records),
            revoked_token_ids=tuple(sorted(self._revoked_token_ids)),
            operational_authority_from_metrics=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
        )
