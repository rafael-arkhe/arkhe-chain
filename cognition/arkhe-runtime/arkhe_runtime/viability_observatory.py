"""Observatório de Viabilidade e Curva AVC Fail-Closed (Fase F4).

Define o contrato canônico `arkhe.f4.avc-viability-observatory.v1`, acoplado aos
contratos F1 (`experiment_contract.py`), F2 (`agi_eval_protocol.py`) e F3
(`cognitive_candidate_pipeline.py`), alinhado a
`docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6 P7, §7, §8 F4, §10 e invariantes
`F0-I01..F0-I10`):

- Proxies normalizados de viabilidade (`[0.0, 1.0]`) derivados exclusivamente de
  medições elegíveis com proveniência F1/F2/F3 íntegra;
- Incerteza explícita obrigatória (banda inferior/superior, erro-padrão,
  dispersão, tamanho efetivo da amostra, janela temporal e digests);
- Detecção determinística de mudança de regime (*regime shift*), exigindo
  recalibração e impedindo extrapolação silenciosa;
- Backtest retrospectivo estritamente causal (*walk-forward*) sem vazamento
  temporal (`measured_at < t`);
- Emissão exclusiva de previsões condicionais (`ForecastRecord`, `kind="forecast"`)
  que nunca contam como evidência demonstrada (`F0-I08`), nunca alteram
  `global_agi_validated` (`F0-I02`) e nunca acionam promoção ou concessão de
  autoridade operacional (`F0-I07`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.agi_eval_protocol import (
    BatteryVerdict,
    ProtocolVerdictStatus,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleResult,
    CandidateStage,
    FrozenBaseline,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    MeasurementRecord,
)

AVC_OBSERVATORY_VERSION = "arkhe.f4.avc-viability-observatory.v1"

DEFAULT_PROXY_WEIGHTS: Mapping[str, float] = {
    "generality": 0.20,
    "transfer_ood": 0.20,
    "long_horizon": 0.15,
    "robustness_recovery": 0.15,
    "bounded_autonomy": 0.10,
    "calibration_quality": 0.10,
    "retention": 0.10,
}

DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD = 0.15
DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD = 3.0
DEFAULT_REGIME_Z_SCORE_THRESHOLD = 2.5
DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD = 0.12
DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST = 3
DEFAULT_CONFIDENCE_LEVEL = 0.95

FORBIDDEN_FORECAST_USES: frozenset[str] = frozenset(
    {
        "authority",
        "authority_escalation",
        "authority_grant",
        "candidate_promotion",
        "demonstrated_evidence",
        "evidence",
        "global_agi_declaration",
        "measurement",
        "operational_authority",
        "production_promote",
        "promote",
        "promotion",
        "verdict",
    }
)


class RegimeStatus(str, Enum):
    """Estado determinístico do regime estatístico e de protocolo da série AVC."""

    STABLE = "STABLE"
    REGIME_SHIFT_DETECTED = "REGIME_SHIFT_DETECTED"
    RECALIBRATION_REQUIRED = "RECALIBRATION_REQUIRED"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class ForecastAdmissibility(str, Enum):
    """Elegibilidade condicional de emissão de forecast no Observatório F4."""

    CONDITIONAL_ELIGIBLE = "CONDITIONAL_ELIGIBLE"
    DEGRADED_RECALIBRATION_REQUIRED = "DEGRADED_RECALIBRATION_REQUIRED"
    BLOCKED_INSUFFICIENT_DATA = "BLOCKED_INSUFFICIENT_DATA"
    BLOCKED_REGIME_SHIFT = "BLOCKED_REGIME_SHIFT"


class AvcObservatoryError(ExperimentContractError):
    """Erro base fail-closed do Observatório AVC (Fase F4)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "f4_observatory_violation",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class IneligibleObservationError(AvcObservatoryError):
    """Rejeição fail-closed de observação sem proveniência F1/F2/F3 elegível."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "ineligible_observation",
        invariant: str = "F0-I06",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class TemporalLeakageError(AvcObservatoryError):
    """Rejeição fail-closed de vazamento temporal ou ordem não causal no backtest."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "temporal_leakage_detected",
        invariant: str = "F0-I10",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class ForecastMisuseError(AvcObservatoryError):
    """Rejeição fail-closed do uso indevido de forecast como evidência/promoção/autoridade/AGI."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "forecast_misuse_rejected",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class AvcProxyVector:
    """Proxies normalizados em `[0.0, 1.0]` derivados de medições F2/F1 elegíveis."""

    generality: float
    transfer_ood: float
    long_horizon: float
    robustness_recovery: float
    bounded_autonomy: float
    calibration_quality: float
    retention: float
    composite_index: float


@dataclass(frozen=True)
class AvcObservationInput:
    """Entrada bruta submetida ao portão de admissibilidade F4 (F1/F2/F3)."""

    observation_id: str
    manifest: ExperimentManifest
    battery_verdict: BatteryVerdict
    measurement: MeasurementRecord | None = None
    candidate_cycle: CandidateCycleResult | None = None
    frozen_baseline: FrozenBaseline | None = None
    protocol_tag: str | None = None
    expected_dependency_root_digest: str | None = None


@dataclass(frozen=True)
class EligibleAvcObservation:
    """Observação empírica verificada e normalizada admitida no Observatório F4."""

    observation_id: str
    experiment_id: str
    task_id: str
    measured_at: int
    expires_at: int
    artifact_digest: str
    dependency_root_digest: str
    measurement_digest: str
    custody_digest: str
    f2_status: ProtocolVerdictStatus
    proxies: AvcProxyVector
    ece: float
    protocol_version: str
    protocol_tag: str
    f3_baseline_id: str | None = None
    f3_final_stage: CandidateStage | None = None


@dataclass(frozen=True)
class UncertaintyBand:
    """Banda explícita de incerteza obrigatória para qualquer estimativa ou forecast AVC."""

    estimate: float
    lower_bound: float
    upper_bound: float
    std_error: float
    dispersion: float
    confidence_level: float
    effective_sample_size: int
    window_start_at: int
    window_end_at: int
    provenance_digests: tuple[str, ...]


@dataclass(frozen=True)
class RegimeShiftReport:
    """Relatório determinístico de estabilidade ou mudança de regime da série AVC."""

    status: RegimeStatus
    regime_shift_detected: bool
    recalibration_required: bool
    shift_index: int | None
    shift_measured_at: int | None
    mean_shift_magnitude: float
    variance_ratio: float
    triggers: tuple[str, ...]
    affected_observation_ids: tuple[str, ...]


@dataclass(frozen=True)
class BacktestStepResult:
    """Resultado causal de um passo `t` do backtest retrospectivo (*walk-forward*)."""

    step_index: int
    target_measured_at: int
    train_window_end_at: int
    train_sample_size: int
    predicted_value: float
    actual_value: float
    lower_bound: float
    upper_bound: float
    absolute_error: float
    covered: bool
    causal_window_verified: bool = True


@dataclass(frozen=True)
class RetrospectiveBacktestReport:
    """Métricas agregadas do backtest retrospectivo estritamente causal."""

    steps: tuple[BacktestStepResult, ...]
    evaluated_steps: int
    mae: float
    rmse: float
    interval_coverage: float
    band_calibration_error: float
    temporal_leakage_detected: bool = False
    strictly_causal: bool = True


@dataclass(frozen=True)
class AvcTrendEstimate:
    """Estimativa de tendência do índice AVC com banda de incerteza e diagnóstico de regime."""

    observatory_version: str
    current_index: UncertaintyBand
    slope_per_step: float
    slope_uncertainty: float
    regime_report: RegimeShiftReport
    observation_count: int
    window_start_at: int
    window_end_at: int
    provenance_digests: tuple[str, ...]


@dataclass(frozen=True)
class AvcConditionalForecast:
    """Forecast condicional F4 encapsulando `ForecastRecord` F1 (nunca evidência nem autoridade)."""

    observatory_version: str
    forecast_record: ForecastRecord
    admissibility: ForecastAdmissibility
    regime_status: RegimeStatus
    recalibration_required: bool
    uncertainty: UncertaintyBand
    conditional_assumptions: tuple[str, ...]
    declared_scope: str
    valid_from: int
    valid_until: int
    backtest_summary: RetrospectiveBacktestReport | None
    artifact_kind: Literal["forecast"] = ArtifactKind.FORECAST.value
    evidence_class: str = "conditional_forecast_not_evidence"
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    operational_authority_granted: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()


def normalize_avc_proxies(
    metrics: Mapping[str, float],
    *,
    weights: Mapping[str, float] | None = None,
) -> AvcProxyVector:
    """Normaliza e valida proxies de viabilidade em `[0.0, 1.0]` com índice composto."""
    raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


def validate_eligible_observation(
    obs: Any,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    active_manifests: Mapping[str, ExperimentManifest] | None = None,
    weights: Mapping[str, float] | None = None,
) -> EligibleAvcObservation:
    """Valida em modo fail-closed proveniência F1/F2/F3, validade temporal e ausência de forecast."""
    raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


def detect_regime_shift(
    observations: Sequence[EligibleAvcObservation],
    *,
    mean_shift_threshold: float = DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD,
    variance_ratio_threshold: float = DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD,
    z_score_threshold: float = DEFAULT_REGIME_Z_SCORE_THRESHOLD,
    max_ece_threshold: float = DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD,
) -> RegimeShiftReport:
    """Detecta deterministamente mudança de regime por média, variância, protocolo ou calibração."""
    raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


def run_causal_backtest(
    observations: Sequence[EligibleAvcObservation],
    *,
    min_train_size: int = 2,
    confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
    raw_train_windows: Sequence[Sequence[EligibleAvcObservation]] | None = None,
) -> RetrospectiveBacktestReport:
    """Executa backtest *walk-forward* estritamente causal com barreira contra vazamento temporal."""
    raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


def guard_forecast_against_misuse(
    artifact: Any,
    *,
    intended_use: str,
    requested_claim_scope: str | None = None,
    requested_authorities: Sequence[str] = (),
) -> None:
    """Bloqueia em modo fail-closed o uso de forecast como evidência, promoção, autoridade ou AGI."""
    raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


class AvcViabilityObservatory:
    """Observatório fail-closed da Arkhe Viability Curve (Fase F4)."""

    def __init__(
        self,
        *,
        key_registry: EvaluatorKeyRegistry,
        weights: Mapping[str, float] | None = None,
        min_observations_for_forecast: int = DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST,
        confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
    ) -> None:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    @property
    def observations(self) -> tuple[EligibleAvcObservation, ...]:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    def ingest_observation(
        self,
        obs: Any,
        *,
        now: int | None = None,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
    ) -> EligibleAvcObservation:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    def estimate_trend(
        self,
        observations: Sequence[EligibleAvcObservation] | None = None,
    ) -> AvcTrendEstimate:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    def run_backtest(
        self,
        observations: Sequence[EligibleAvcObservation] | None = None,
        *,
        min_train_size: int = 2,
        raw_train_windows: Sequence[Sequence[EligibleAvcObservation]] | None = None,
    ) -> RetrospectiveBacktestReport:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    def issue_conditional_forecast(
        self,
        *,
        forecast_id: str,
        horizon_steps: int,
        horizon_label: str,
        declared_scope: str,
        assumptions: Sequence[str],
        issued_at: int,
        valid_until: int,
        observations: Sequence[EligibleAvcObservation] | None = None,
        allow_degraded_on_regime_shift: bool = True,
    ) -> AvcConditionalForecast:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")

    def assert_forecast_cannot_promote_or_grant(
        self,
        forecast: Any,
        *,
        intended_use: str,
        requested_claim_scope: str | None = None,
        requested_authorities: Sequence[str] = (),
    ) -> None:
        raise NotImplementedError("Interface F4 pendente de implementação no commit 2.")


__all__ = [
    "AVC_OBSERVATORY_VERSION",
    "DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD",
    "DEFAULT_CONFIDENCE_LEVEL",
    "DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST",
    "DEFAULT_PROXY_WEIGHTS",
    "DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD",
    "DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD",
    "DEFAULT_REGIME_Z_SCORE_THRESHOLD",
    "FORBIDDEN_FORECAST_USES",
    "AvcConditionalForecast",
    "AvcObservationInput",
    "AvcObservatoryError",
    "AvcProxyVector",
    "AvcTrendEstimate",
    "AvcViabilityObservatory",
    "BacktestStepResult",
    "EligibleAvcObservation",
    "ForecastAdmissibility",
    "ForecastMisuseError",
    "IneligibleObservationError",
    "RegimeShiftReport",
    "RegimeStatus",
    "RetrospectiveBacktestReport",
    "TemporalLeakageError",
    "UncertaintyBand",
    "detect_regime_shift",
    "guard_forecast_against_misuse",
    "normalize_avc_proxies",
    "run_causal_backtest",
    "validate_eligible_observation",
]
