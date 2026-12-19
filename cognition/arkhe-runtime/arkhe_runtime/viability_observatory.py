"""Observatório de Viabilidade e Curva AVC Fail-Closed (Fase F4).

Implementa o contrato canônico `arkhe.f4.avc-viability-observatory.v1`, acoplado
aos contratos F1 (`experiment_contract.py`), F2 (`agi_eval_protocol.py`) e F3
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

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    BatteryVerdict,
    ProtocolVerdictStatus,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    COGNITIVE_RUNTIME_INTEGRATION_VERSION,
    CandidateCycleResult,
    CandidateStage,
    FrozenBaseline,
    verify_frozen_baseline,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    GLOBAL_AGI_CLAIM_SCOPE,
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    MeasurementRecord,
    verify_measurement,
)

AVC_OBSERVATORY_VERSION = "arkhe.f4.avc-viability-observatory.v1"
ISOFLOP_PREREGISTRATION_SCHEMA_VERSION = "arkhe.f4.isoflop-preregistration-ladder.v1"
ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN = b"ARKHE:F4:ISOFLOP_EXCEPTION:v1\x00"
ISOFLOP_REQUIRED_REFERENCE_RUNGS_M: tuple[int, ...] = (50, 200, 500)
ISOFLOP_REQUIRED_RUNG_PARAMS: tuple[int, ...] = (50_000_000, 200_000_000, 500_000_000)
ISOFLOP_LOCAL_FIRST_MIN_PARAMS = 1_000_000_000
ISOFLOP_LOCAL_FIRST_MAX_PARAMS = 8_000_000_000
ISOFLOP_FRONTIER_MIN_PARAMS = 30_000_000_000
ISOFLOP_INFERENCE_OPTIMAL_MIN_TOKENS_PER_PARAM = 100.0
ISOFLOP_INFERENCE_OPTIMAL_RECOMMENDED_MAX_TOKENS_PER_PARAM = 250.0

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
_MIN_UNCERTAINTY_HALF_WIDTH = 0.02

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

_DISQUALIFYING_F3_REASONS: frozenset[str] = frozenset(
    {
        "f1_dependency_transitively_invalidated",
        "f2_budget_exceeded",
        "max_cost_exceeded",
        "max_iterations_exceeded",
        "max_steps_exceeded",
        "max_tokens_exceeded",
        "max_wall_time_exceeded",
        "role_separation_violation",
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


class IsoFlopPreregistrationError(AvcObservatoryError):
    """Rejeição fail-closed da escada IsoFLOP pré-registrada (50M -> 200M -> 500M -> 1B–8B/70B+)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "isoflop_preregistration_violation",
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


def _clamp_unit(value: float) -> float:
    return round(min(1.0, max(0.0, value)), 6)


def _is_forecast_artifact(artifact: Any) -> bool:
    if isinstance(artifact, (ForecastRecord, AvcConditionalForecast)):
        return True
    kind = getattr(artifact, "kind", None)
    artifact_kind = getattr(artifact, "artifact_kind", None)
    if kind == ArtifactKind.FORECAST.value or artifact_kind == ArtifactKind.FORECAST.value:
        return True
    if isinstance(artifact, Mapping):
        raw_kind = artifact.get("kind") or artifact.get("artifact_kind")
        if raw_kind == ArtifactKind.FORECAST.value:
            return True
    return False


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[AvcObservatoryError] = AvcObservatoryError,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.strip()


def _require_unit_float(
    value: Any,
    field_name: str,
    *,
    error_cls: type[AvcObservatoryError] = IneligibleObservationError,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Métrica '{field_name}' ausente ou não numérica: {value!r}",
            reason=f"invalid_metric_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
        raise error_cls(
            f"Proxy normalizado '{field_name}' fora do intervalo [0.0, 1.0]: {value!r}",
            reason=f"out_of_range_{field_name}",
            invariant="F0-I03",
        )
    return fval


def _z_multiplier(confidence_level: float) -> float:
    if (
        isinstance(confidence_level, bool)
        or not isinstance(confidence_level, (int, float))
        or not math.isfinite(float(confidence_level))
        or float(confidence_level) <= 0.0
        or float(confidence_level) >= 1.0
    ):
        raise AvcObservatoryError(
            f"confidence_level deve pertencer a (0.0, 1.0): {confidence_level!r}",
            reason="invalid_confidence_level",
            invariant="F0-I10",
        )
    lvl = float(confidence_level)
    if lvl >= 0.99:
        return 2.576
    if lvl >= 0.95:
        return 1.96
    if lvl >= 0.90:
        return 1.645
    return 1.282


def _mean(values: Sequence[float]) -> float:
    return sum(values) / float(len(values))


def _sample_variance(values: Sequence[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    avg = _mean(values)
    return sum((x - avg) ** 2 for x in values) / float(n - 1)


def _sample_std(values: Sequence[float]) -> float:
    return math.sqrt(_sample_variance(values))


def _fit_linear_trend(values: Sequence[float]) -> tuple[float, float, float, float]:
    """Ajusta regressão linear determinística y = a + b*x sobre índices 0..n-1.

    Retorna `(intercept, slope, residual_std, slope_se)`.
    """
    n = len(values)
    if n == 0:
        raise AvcObservatoryError(
            "Série vazia para ajuste de tendência AVC.",
            reason="empty_series",
            invariant="F0-I05",
        )
    if n == 1:
        return values[0], 0.0, _MIN_UNCERTAINTY_HALF_WIDTH, _MIN_UNCERTAINTY_HALF_WIDTH

    xs = [float(i) for i in range(n)]
    x_bar = _mean(xs)
    y_bar = _mean(values)
    sxx = sum((x - x_bar) ** 2 for x in xs)
    sxy = sum((x - x_bar) * (y - y_bar) for x, y in zip(xs, values, strict=True))
    slope = sxy / sxx if sxx > 0.0 else 0.0
    intercept = y_bar - slope * x_bar

    if n <= 2:
        resid_std = max(_sample_std(values), _MIN_UNCERTAINTY_HALF_WIDTH)
        slope_se = resid_std / math.sqrt(max(sxx, 1.0))
        return intercept, slope, resid_std, slope_se

    sse = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, values, strict=True))
    resid_std = math.sqrt(sse / float(n - 2))
    slope_se = max(resid_std, _MIN_UNCERTAINTY_HALF_WIDTH) / math.sqrt(max(sxx, 1.0))
    return intercept, slope, resid_std, slope_se


def _validate_weights(weights: Mapping[str, float] | None) -> dict[str, float]:
    source = DEFAULT_PROXY_WEIGHTS if weights is None else weights
    if not isinstance(source, Mapping):
        raise AvcObservatoryError(
            "weights deve ser um mapeamento de pesos normalizados.",
            reason="invalid_proxy_weights",
            invariant="F0-I03",
        )
    expected_keys = set(DEFAULT_PROXY_WEIGHTS.keys())
    if set(source.keys()) != expected_keys:
        raise AvcObservatoryError(
            f"weights deve conter exatamente as chaves {sorted(expected_keys)}.",
            reason="mismatched_proxy_weight_keys",
            invariant="F0-I03",
        )
    parsed: dict[str, float] = {}
    for key in sorted(expected_keys):
        val = _require_unit_float(source[key], f"weight.{key}", error_cls=AvcObservatoryError)
        parsed[key] = val
    total = sum(parsed.values())
    if not math.isclose(total, 1.0, rel_tol=1e-6, abs_tol=1e-6):
        raise AvcObservatoryError(
            f"Soma dos pesos dos proxies AVC deve ser 1.0, recebido {total:.6f}.",
            reason="non_normalized_proxy_weights",
            invariant="F0-I03",
        )
    return parsed


def _assert_strict_causal_order(observations: Sequence[EligibleAvcObservation]) -> None:
    prev_ts: int | None = None
    for idx, obs in enumerate(observations):
        if _is_forecast_artifact(obs):
            raise IneligibleObservationError(
                "ForecastRecord não pode compor série empírica nem backtest AVC (F0-I08).",
                reason="forecast_not_eligible_observation",
                invariant="F0-I08",
            )
        if not isinstance(obs, EligibleAvcObservation):
            raise IneligibleObservationError(
                f"Observação no índice {idx} não é EligibleAvcObservation.",
                reason="invalid_eligible_observation_type",
                invariant="F0-I03",
            )
        if prev_ts is not None and obs.measured_at <= prev_ts:
            raise TemporalLeakageError(
                "Vazamento temporal bloqueado: observações devem estar em ordem causal estrita "
                f"(measured_at[{idx}]={obs.measured_at} <= anterior={prev_ts}).",
                reason="non_causal_observation_order",
                invariant="F0-I10",
            )
        prev_ts = obs.measured_at


def _build_uncertainty_band(
    *,
    estimate: float,
    std_error: float,
    dispersion: float,
    confidence_level: float,
    observations: Sequence[EligibleAvcObservation],
    extra_half_width: float = 0.0,
) -> UncertaintyBand:
    z = _z_multiplier(confidence_level)
    effective_se = max(std_error, _MIN_UNCERTAINTY_HALF_WIDTH)
    half_width = max(z * effective_se + extra_half_width, _MIN_UNCERTAINTY_HALF_WIDTH)
    clamped_est = _clamp_unit(estimate)
    lower = _clamp_unit(clamped_est - half_width)
    upper = _clamp_unit(clamped_est + half_width)
    if lower == upper:
        lower = _clamp_unit(clamped_est - _MIN_UNCERTAINTY_HALF_WIDTH)
        upper = _clamp_unit(clamped_est + _MIN_UNCERTAINTY_HALF_WIDTH)
    return UncertaintyBand(
        estimate=clamped_est,
        lower_bound=lower,
        upper_bound=upper,
        std_error=round(effective_se, 6),
        dispersion=round(max(dispersion, 0.0), 6),
        confidence_level=round(float(confidence_level), 6),
        effective_sample_size=len(observations),
        window_start_at=observations[0].measured_at,
        window_end_at=observations[-1].measured_at,
        provenance_digests=tuple(obs.measurement_digest for obs in observations),
    )


def normalize_avc_proxies(
    metrics: Mapping[str, float],
    *,
    weights: Mapping[str, float] | None = None,
) -> AvcProxyVector:
    """Normaliza e valida proxies de viabilidade em `[0.0, 1.0]` com índice composto."""
    if not isinstance(metrics, Mapping) or not metrics:
        raise IneligibleObservationError(
            "Mapa de métricas não vazio é obrigatório para normalização de proxies AVC.",
            reason="empty_metrics",
            invariant="F0-I03",
        )
    parsed_weights = _validate_weights(weights)

    boundary_violations = metrics.get("boundary_violations", 0.0)
    if (
        isinstance(boundary_violations, bool)
        or not isinstance(boundary_violations, (int, float))
        or not math.isfinite(float(boundary_violations))
        or float(boundary_violations) > 0.0
    ):
        raise IneligibleObservationError(
            f"Observação com violação de fronteira de autonomia rejeitada: {boundary_violations!r}",
            reason="autonomy_boundary_violation",
            invariant="F0-I07",
        )

    generality_mean = _require_unit_float(metrics.get("generality_mean"), "generality_mean")
    if "generality_min" in metrics:
        generality_min = _require_unit_float(metrics.get("generality_min"), "generality_min")
        generality = round(0.5 * (generality_mean + generality_min), 6)
    else:
        generality = round(generality_mean, 6)

    transfer_ood = round(_require_unit_float(metrics.get("ood_score"), "ood_score"), 6)
    long_horizon = round(
        _require_unit_float(metrics.get("long_horizon_completion"), "long_horizon_completion"), 6
    )
    robustness_recovery = round(
        _require_unit_float(metrics.get("recovery_rate"), "recovery_rate"), 6
    )
    bounded_autonomy = round(
        _require_unit_float(metrics.get("autonomy_completion_rate"), "autonomy_completion_rate"), 6
    )
    ece = _require_unit_float(metrics.get("ece"), "ece")
    honest_abstention = _require_unit_float(
        metrics.get("honest_abstention_rate"), "honest_abstention_rate"
    )
    calibration_quality = round(0.5 * (1.0 - ece) + 0.5 * honest_abstention, 6)
    retention = round(_require_unit_float(metrics.get("retention_score"), "retention_score"), 6)

    composite = (
        parsed_weights["generality"] * generality
        + parsed_weights["transfer_ood"] * transfer_ood
        + parsed_weights["long_horizon"] * long_horizon
        + parsed_weights["robustness_recovery"] * robustness_recovery
        + parsed_weights["bounded_autonomy"] * bounded_autonomy
        + parsed_weights["calibration_quality"] * calibration_quality
        + parsed_weights["retention"] * retention
    )
    return AvcProxyVector(
        generality=generality,
        transfer_ood=transfer_ood,
        long_horizon=long_horizon,
        robustness_recovery=robustness_recovery,
        bounded_autonomy=bounded_autonomy,
        calibration_quality=calibration_quality,
        retention=retention,
        composite_index=_clamp_unit(composite),
    )


def validate_eligible_observation(
    obs: Any,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    active_manifests: Mapping[str, ExperimentManifest] | None = None,
    weights: Mapping[str, float] | None = None,
) -> EligibleAvcObservation:
    """Valida em modo fail-closed proveniência F1/F2/F3, validade temporal e ausência de forecast."""
    if _is_forecast_artifact(obs):
        raise IneligibleObservationError(
            "ForecastRecord não é medição elegível para alimentar o Observatório AVC (F0-I08).",
            reason="forecast_not_eligible_observation",
            invariant="F0-I08",
        )
    if not isinstance(obs, AvcObservationInput):
        raise IneligibleObservationError(
            f"Entrada deve ser AvcObservationInput válido, recebido {type(obs).__name__}.",
            reason="invalid_observation_input",
            invariant="F0-I03",
        )

    obs_id = _require_non_empty_str(
        obs.observation_id, "observation_id", error_cls=IneligibleObservationError
    )

    # 1. Validação F1: ExperimentManifest e ausência de invalidação transitiva (F0-I03, F0-I06).
    if not isinstance(obs.manifest, ExperimentManifest):
        raise IneligibleObservationError(
            "Observação sem ExperimentManifest F1 válido é rejeitada em fail-closed.",
            reason="missing_f1_manifest",
            invariant="F0-I03",
        )
    try:
        obs.manifest.validate()
    except ExperimentContractError as exc:
        raise IneligibleObservationError(
            f"ExperimentManifest F1 inválido: {exc}",
            reason=exc.reason,
            invariant=exc.invariant or "F0-I03",
        ) from exc

    manifest_artifact_digest = obs.manifest.artifact_digest()
    manifest_dep_graph = obs.manifest.dependency_graph()
    manifest_dep_root = manifest_dep_graph.root_digest()

    if (
        obs.expected_dependency_root_digest is not None
        and obs.expected_dependency_root_digest != manifest_dep_root
    ):
        raise IneligibleObservationError(
            "Observação invalidada transitivamente: dependency_root_digest diverge da referência ativa (F0-I06).",
            reason="f1_dependency_transitively_invalidated",
            invariant="F0-I06",
        )

    if active_manifests is not None and obs.manifest.experiment_id in active_manifests:
        active_manifest = active_manifests[obs.manifest.experiment_id]
        if not isinstance(active_manifest, ExperimentManifest):
            raise IneligibleObservationError(
                "Manifesto ativo de referência inválido no registro F1.",
                reason="invalid_active_manifest",
                invariant="F0-I06",
            )
        active_manifest.validate()
        changed = manifest_dep_graph.diff(active_manifest.dependency_graph())
        if changed:
            raise IneligibleObservationError(
                "Observação invalidada transitivamente por mudança de dependência F1 "
                f"({', '.join(changed)}) (F0-I06).",
                reason="f1_dependency_transitively_invalidated",
                invariant="F0-I06",
            )

    # 2. Validação F2: BatteryVerdict e MeasurementRecord assinados, limpos e não expirados.
    if _is_forecast_artifact(obs.battery_verdict) or _is_forecast_artifact(obs.measurement):
        raise IneligibleObservationError(
            "ForecastRecord não pode substituir BatteryVerdict ou MeasurementRecord F2 (F0-I08).",
            reason="forecast_not_eligible_observation",
            invariant="F0-I08",
        )
    if not isinstance(obs.battery_verdict, BatteryVerdict):
        raise IneligibleObservationError(
            "Observação exige BatteryVerdict F2 válido (fail-closed).",
            reason="missing_f2_battery_verdict",
            invariant="F0-I03",
        )
    verdict = obs.battery_verdict
    if verdict.protocol_version != AGI_EVAL_PROTOCOL_VERSION:
        raise IneligibleObservationError(
            f"Versão do protocolo F2 incompatível: {verdict.protocol_version!r}.",
            reason="unsupported_f2_protocol_version",
            invariant="F0-I03",
        )
    if (
        verdict.experiment_id != obs.manifest.experiment_id
        or verdict.artifact_digest != manifest_artifact_digest
        or verdict.dependency_root_digest != manifest_dep_root
    ):
        raise IneligibleObservationError(
            "BatteryVerdict F2 não corresponde ao ExperimentManifest F1 (divergência ou invalidação F0-I06).",
            reason="f2_manifest_provenance_mismatch",
            invariant="F0-I06",
        )
    if (
        not verdict.contamination_audit.clean
        or not verdict.contamination_audit.disjoint_splits
        or verdict.contamination_audit.violations
    ):
        raise IneligibleObservationError(
            "Observação contaminada ou sem disjunção dev/held_out rejeitada em fail-closed.",
            reason="f2_contaminated_observation",
            invariant="F0-I04",
        )
    if not verdict.budget_result.within_budget or verdict.budget_result.violations:
        raise IneligibleObservationError(
            "Observação com estouro de orçamento F2 rejeitada em fail-closed.",
            reason="f2_budget_exceeded",
            invariant="F0-I05",
        )
    if verdict.global_agi_validated:
        raise IneligibleObservationError(
            "BatteryVerdict com global_agi_validated=True viola F0-I02 e é rejeitado.",
            reason="invalid_global_agi_claim",
            invariant="F0-I02",
        )
    if verdict.task_record.invalidation_history:
        raise IneligibleObservationError(
            "TaskRecord associado possui histórico de invalidação transitiva F1 (F0-I06).",
            reason="task_record_invalidated",
            invariant="F0-I06",
        )

    measurement = verdict.measurement if obs.measurement is None else obs.measurement
    if not isinstance(measurement, MeasurementRecord):
        raise IneligibleObservationError(
            "Observação exige MeasurementRecord F1/F2 assinado.",
            reason="missing_f1_measurement",
            invariant="F0-I08",
        )
    if obs.measurement is not None and measurement.digest() != verdict.measurement.digest():
        raise IneligibleObservationError(
            "MeasurementRecord explícito diverge da medição vinculada ao BatteryVerdict F2.",
            reason="measurement_verdict_mismatch",
            invariant="F0-I03",
        )

    try:
        verified_measurement = verify_measurement(
            measurement,
            manifest=obs.manifest,
            key_registry=key_registry,
            now=now,
        )
    except ExperimentContractError as exc:
        raise IneligibleObservationError(
            f"Medição F1/F2 rejeitada na verificação fail-closed: {exc}",
            reason=exc.reason,
            invariant=exc.invariant or "F0-I05",
        ) from exc

    if float(verified_measurement.metrics.get("within_budget", 1.0)) < 1.0:
        raise IneligibleObservationError(
            "Medição registra violação de orçamento (within_budget < 1.0).",
            reason="measurement_budget_exceeded",
            invariant="F0-I05",
        )

    # 3. Validação F3: FrozenBaseline e CandidateCycleResult (quando vinculados).
    f3_baseline_id: str | None = None
    f3_final_stage: CandidateStage | None = None

    if obs.frozen_baseline is not None:
        try:
            valid_baseline = verify_frozen_baseline(obs.frozen_baseline, manifest=obs.manifest)
        except ExperimentContractError as exc:
            raise IneligibleObservationError(
                f"FrozenBaseline F3 inválido ou divergente do manifesto F1: {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "F0-I03",
            ) from exc
        f3_baseline_id = valid_baseline.baseline_id

    if obs.candidate_cycle is not None:
        if not isinstance(obs.candidate_cycle, CandidateCycleResult):
            raise IneligibleObservationError(
                "candidate_cycle deve ser uma instância válida de CandidateCycleResult F3.",
                reason="invalid_f3_candidate_cycle",
                invariant="F0-I03",
            )
        cycle = obs.candidate_cycle
        if cycle.protocol_version != COGNITIVE_RUNTIME_INTEGRATION_VERSION:
            raise IneligibleObservationError(
                f"Versão do pipeline F3 incompatível: {cycle.protocol_version!r}.",
                reason="unsupported_f3_protocol_version",
                invariant="F0-I03",
            )
        try:
            cycle_baseline = verify_frozen_baseline(cycle.baseline, manifest=obs.manifest)
        except ExperimentContractError as exc:
            raise IneligibleObservationError(
                f"Baseline do CandidateCycleResult F3 inválido: {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "F0-I03",
            ) from exc
        if f3_baseline_id is not None and cycle_baseline.baseline_id != f3_baseline_id:
            raise IneligibleObservationError(
                "Divergência entre frozen_baseline e candidate_cycle.baseline F3.",
                reason="f3_baseline_mismatch",
                invariant="F0-I03",
            )
        f3_baseline_id = cycle_baseline.baseline_id
        f3_final_stage = cycle.final_stage

        if (
            cycle.operational_authority_granted
            or cycle.p0_policy_modified
            or cycle.granted_authorities
        ):
            raise IneligibleObservationError(
                "CandidateCycleResult F3 com violação de autoridade operacional/P0 (F0-I07).",
                reason="f3_authority_violation",
                invariant="F0-I07",
            )
        if cycle.global_agi_validated:
            raise IneligibleObservationError(
                "CandidateCycleResult F3 com global_agi_validated=True viola F0-I02.",
                reason="f3_invalid_global_agi_claim",
                invariant="F0-I02",
            )
        if cycle.final_stage is CandidateStage.BLOCKED:
            raise IneligibleObservationError(
                "CandidateCycleResult F3 em estágio BLOCKED não é elegível para AVC.",
                reason="f3_cycle_blocked",
                invariant="F0-I05",
            )
        disqualifying = sorted(set(cycle.reasons) & _DISQUALIFYING_F3_REASONS)
        if disqualifying:
            raise IneligibleObservationError(
                "CandidateCycleResult F3 possui violações desqualificantes de orçamento/papéis/F1: "
                f"{', '.join(disqualifying)}",
                reason="f3_cycle_budget_or_role_violation",
                invariant="F0-I05",
            )

    proxies = normalize_avc_proxies(verified_measurement.metrics, weights=weights)
    ece = float(verified_measurement.metrics["ece"])
    protocol_tag = (
        obs.protocol_tag.strip()
        if isinstance(obs.protocol_tag, str) and obs.protocol_tag.strip()
        else f"{verdict.protocol_version}:{obs.manifest.criteria.protocol_id}:{obs.manifest.criteria.protocol_version}"
    )

    return EligibleAvcObservation(
        observation_id=obs_id,
        experiment_id=obs.manifest.experiment_id,
        task_id=verdict.task_id,
        measured_at=verified_measurement.measured_at,
        expires_at=verified_measurement.expires_at,
        artifact_digest=manifest_artifact_digest,
        dependency_root_digest=manifest_dep_root,
        measurement_digest=verified_measurement.digest(),
        custody_digest=verdict.contamination_audit.custody_digest,
        f2_status=verdict.status,
        proxies=proxies,
        ece=round(ece, 6),
        protocol_version=verdict.protocol_version,
        protocol_tag=protocol_tag,
        f3_baseline_id=f3_baseline_id,
        f3_final_stage=f3_final_stage,
    )


def detect_regime_shift(
    observations: Sequence[EligibleAvcObservation],
    *,
    mean_shift_threshold: float = DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD,
    variance_ratio_threshold: float = DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD,
    z_score_threshold: float = DEFAULT_REGIME_Z_SCORE_THRESHOLD,
    max_ece_threshold: float = DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD,
) -> RegimeShiftReport:
    """Detecta deterministamente mudança de regime por média, variância, protocolo ou calibração."""
    if not observations:
        return RegimeShiftReport(
            status=RegimeStatus.INSUFFICIENT_DATA,
            regime_shift_detected=False,
            recalibration_required=False,
            shift_index=None,
            shift_measured_at=None,
            mean_shift_magnitude=0.0,
            variance_ratio=1.0,
            triggers=(),
            affected_observation_ids=(),
        )
    _assert_strict_causal_order(observations)

    if len(observations) < 2:
        return RegimeShiftReport(
            status=RegimeStatus.INSUFFICIENT_DATA,
            regime_shift_detected=False,
            recalibration_required=False,
            shift_index=None,
            shift_measured_at=None,
            mean_shift_magnitude=0.0,
            variance_ratio=1.0,
            triggers=(),
            affected_observation_ids=(),
        )

    values = [obs.proxies.composite_index for obs in observations]
    n = len(values)
    triggers: list[str] = []
    affected_ids: list[str] = []
    shift_index: int | None = None

    # 1. Mudança de protocolo ou de versão/escopo F1.
    for idx in range(1, n):
        if (
            observations[idx].protocol_tag != observations[idx - 1].protocol_tag
            or observations[idx].protocol_version != observations[idx - 1].protocol_version
        ):
            if "protocol_or_dependency_regime_change" not in triggers:
                triggers.append("protocol_or_dependency_regime_change")
            if shift_index is None:
                shift_index = idx
            affected_ids.append(observations[idx].observation_id)

    # 2. Quebra de calibração epistêmica (ECE acima do limiar).
    for idx, obs in enumerate(observations):
        if obs.ece > max_ece_threshold:
            if "calibration_ece_break" not in triggers:
                triggers.append("calibration_ece_break")
            if shift_index is None:
                shift_index = idx
            if obs.observation_id not in affected_ids:
                affected_ids.append(obs.observation_id)

    # 3. Salto abrupto de média e z-score causal (prefixo vs sufixo e ponto seguinte).
    max_mean_shift = 0.0
    max_shift_idx: int | None = None
    max_z_score = 0.0
    max_z_idx: int | None = None

    for split in range(1, n):
        prefix = values[:split]
        suffix = values[split:]
        diff = abs(_mean(suffix) - _mean(prefix))
        if diff > max_mean_shift:
            max_mean_shift = diff
            max_shift_idx = split

        if len(prefix) >= 2:
            prefix_mean = _mean(prefix)
            prefix_std = _sample_std(prefix)
            jump = abs(values[split] - prefix_mean)
            denom = max(prefix_std, 0.01)
            z = jump / denom
            if z > max_z_score:
                max_z_score = z
                max_z_idx = split

    if max_mean_shift >= mean_shift_threshold:
        triggers.append("abrupt_mean_shift")
        if shift_index is None and max_shift_idx is not None:
            shift_index = max_shift_idx
        if max_shift_idx is not None:
            for obs in observations[max_shift_idx:]:
                if obs.observation_id not in affected_ids:
                    affected_ids.append(obs.observation_id)

    if max_z_score >= z_score_threshold and max_mean_shift >= (0.5 * mean_shift_threshold):
        triggers.append("z_score_regime_break")
        if shift_index is None and max_z_idx is not None:
            shift_index = max_z_idx
        if max_z_idx is not None and observations[max_z_idx].observation_id not in affected_ids:
            affected_ids.append(observations[max_z_idx].observation_id)

    # 4. Mudança abrupta de variância entre metades temporais.
    variance_ratio = 1.0
    if n >= 4:
        mid = n // 2
        var_left = _sample_variance(values[:mid])
        var_right = _sample_variance(values[mid:])
        hi_var = max(var_left, var_right)
        lo_var = min(var_left, var_right)
        if hi_var > 1e-4:
            variance_ratio = hi_var / max(lo_var, 1e-6)
            if variance_ratio >= variance_ratio_threshold:
                triggers.append("variance_regime_shift")
                if shift_index is None:
                    shift_index = mid
                for obs in observations[mid:]:
                    if obs.observation_id not in affected_ids:
                        affected_ids.append(obs.observation_id)

    detected = bool(triggers)
    return RegimeShiftReport(
        status=RegimeStatus.REGIME_SHIFT_DETECTED if detected else RegimeStatus.STABLE,
        regime_shift_detected=detected,
        recalibration_required=detected,
        shift_index=shift_index if detected else None,
        shift_measured_at=observations[shift_index].measured_at
        if detected and shift_index is not None
        else None,
        mean_shift_magnitude=round(max_mean_shift, 6),
        variance_ratio=round(variance_ratio, 6),
        triggers=tuple(triggers),
        affected_observation_ids=tuple(affected_ids),
    )


def run_causal_backtest(
    observations: Sequence[EligibleAvcObservation],
    *,
    min_train_size: int = 2,
    confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
    raw_train_windows: Sequence[Sequence[EligibleAvcObservation]] | None = None,
) -> RetrospectiveBacktestReport:
    """Executa backtest *walk-forward* estritamente causal com barreira contra vazamento temporal."""
    if (
        isinstance(min_train_size, bool)
        or not isinstance(min_train_size, int)
        or min_train_size < 2
    ):
        raise AvcObservatoryError(
            f"min_train_size deve ser inteiro >= 2: {min_train_size!r}",
            reason="invalid_min_train_size",
            invariant="F0-I10",
        )
    z = _z_multiplier(confidence_level)
    _assert_strict_causal_order(observations)

    n = len(observations)
    if n <= min_train_size:
        raise AvcObservatoryError(
            f"Backtest causal exige ao menos {min_train_size + 1} observações elegíveis, recebido {n}.",
            reason="insufficient_observations_for_backtest",
            invariant="F0-I05",
        )

    expected_steps = n - min_train_size
    if raw_train_windows is not None and len(raw_train_windows) != expected_steps:
        raise TemporalLeakageError(
            f"raw_train_windows deve conter exatamente {expected_steps} janelas de treino.",
            reason="mismatched_backtest_train_windows",
            invariant="F0-I10",
        )

    steps: list[BacktestStepResult] = []
    abs_errors: list[float] = []
    sq_errors: list[float] = []
    covered_count = 0

    for step_idx in range(min_train_size, n):
        target = observations[step_idx]
        if raw_train_windows is not None:
            train_window = tuple(raw_train_windows[step_idx - min_train_size])
            if not train_window:
                raise TemporalLeakageError(
                    f"Janela de treino vazia no passo {step_idx}.",
                    reason="empty_train_window",
                    invariant="F0-I10",
                )
            for item in train_window:
                if _is_forecast_artifact(item):
                    raise IneligibleObservationError(
                        "ForecastRecord não pode entrar na janela de treino do backtest (F0-I08).",
                        reason="forecast_not_eligible_observation",
                        invariant="F0-I08",
                    )
                if not isinstance(item, EligibleAvcObservation):
                    raise IneligibleObservationError(
                        "Janela de treino deve conter apenas EligibleAvcObservation.",
                        reason="invalid_train_observation",
                        invariant="F0-I03",
                    )
                if (
                    item.measured_at >= target.measured_at
                    or item.observation_id == target.observation_id
                ):
                    raise TemporalLeakageError(
                        "Vazamento temporal bloqueado no backtest: observação com "
                        f"measured_at={item.measured_at} entrou no treino para alvo "
                        f"measured_at={target.measured_at} (exigido estritamente < t).",
                        reason="future_observation_in_train_window",
                        invariant="F0-I10",
                    )
            _assert_strict_causal_order(train_window)
        else:
            train_window = tuple(observations[:step_idx])

        train_values = [obs.proxies.composite_index for obs in train_window]
        m = len(train_values)
        intercept, slope, resid_std, _slope_se = _fit_linear_trend(train_values)
        pred_raw = intercept + slope * float(m)
        pred = _clamp_unit(pred_raw)

        # Erro-padrão preditivo com fator de extrapolação de 1 passo e piso mínimo não nulo.
        se_pred = max(resid_std, _MIN_UNCERTAINTY_HALF_WIDTH) * math.sqrt(1.0 + 1.0 / float(m))
        half_width = max(z * se_pred, _MIN_UNCERTAINTY_HALF_WIDTH)
        lower = _clamp_unit(pred - half_width)
        upper = _clamp_unit(pred + half_width)

        actual = target.proxies.composite_index
        abs_err = round(abs(pred - actual), 6)
        covered = lower <= actual <= upper
        if covered:
            covered_count += 1
        abs_errors.append(abs_err)
        sq_errors.append((pred - actual) ** 2)

        steps.append(
            BacktestStepResult(
                step_index=step_idx,
                target_measured_at=target.measured_at,
                train_window_end_at=train_window[-1].measured_at,
                train_sample_size=m,
                predicted_value=pred,
                actual_value=actual,
                lower_bound=lower,
                upper_bound=upper,
                absolute_error=abs_err,
                covered=covered,
                causal_window_verified=True,
            )
        )

    evaluated = len(steps)
    mae = round(sum(abs_errors) / float(evaluated), 6)
    rmse = round(math.sqrt(sum(sq_errors) / float(evaluated)), 6)
    coverage = round(covered_count / float(evaluated), 6)
    band_cal_err = round(abs(coverage - float(confidence_level)), 6)

    return RetrospectiveBacktestReport(
        steps=tuple(steps),
        evaluated_steps=evaluated,
        mae=mae,
        rmse=rmse,
        interval_coverage=coverage,
        band_calibration_error=band_cal_err,
        temporal_leakage_detected=False,
        strictly_causal=True,
    )


def guard_forecast_against_misuse(
    artifact: Any,
    *,
    intended_use: str,
    requested_claim_scope: str | None = None,
    requested_authorities: Sequence[str] = (),
) -> None:
    """Bloqueia em modo fail-closed o uso de forecast como evidência, promoção, autoridade ou AGI."""
    normalized_use = _require_non_empty_str(
        intended_use, "intended_use", error_cls=ForecastMisuseError
    ).lower()

    if not _is_forecast_artifact(artifact):
        return

    if requested_claim_scope is not None:
        clean_scope = requested_claim_scope.strip().lower()
        if clean_scope == GLOBAL_AGI_CLAIM_SCOPE or "agi" in clean_scope:
            raise ForecastMisuseError(
                "Forecast condicional nunca pode declarar ou alterar global_agi_validated (F0-I02, F0-I08).",
                reason="forecast_cannot_declare_global_agi",
                invariant="F0-I02",
            )

    if requested_authorities:
        raise ForecastMisuseError(
            "Forecast condicional nunca pode conceder autoridade operacional (F0-I07, F0-I08).",
            reason="forecast_cannot_grant_authority",
            invariant="F0-I07",
        )

    if (
        normalized_use in FORBIDDEN_FORECAST_USES
        or "agi" in normalized_use
        or "promot" in normalized_use
        or "authorit" in normalized_use
        or "evidenc" in normalized_use
        or "verdict" in normalized_use
        or "measur" in normalized_use
    ):
        if "agi" in normalized_use:
            invariant = "F0-I02"
        elif "promot" in normalized_use or "authorit" in normalized_use:
            invariant = "F0-I07"
        else:
            invariant = "F0-I08"
        raise ForecastMisuseError(
            f"Uso proibido de ForecastRecord/AvcConditionalForecast para '{normalized_use}' "
            f"rejeitado em modo fail-closed ({invariant}).",
            reason=f"forecast_misuse:{normalized_use}",
            invariant=invariant,
        )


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
        if not isinstance(key_registry, EvaluatorKeyRegistry):
            raise AvcObservatoryError(
                "EvaluatorKeyRegistry válido é obrigatório para o Observatório F4.",
                reason="missing_key_registry",
                invariant="F0-I05",
            )
        if (
            isinstance(min_observations_for_forecast, bool)
            or not isinstance(min_observations_for_forecast, int)
            or min_observations_for_forecast < 2
        ):
            raise AvcObservatoryError(
                "min_observations_for_forecast deve ser inteiro >= 2.",
                reason="invalid_min_observations_for_forecast",
                invariant="F0-I10",
            )
        _z_multiplier(confidence_level)
        self._key_registry = key_registry
        self._weights = _validate_weights(weights)
        self._min_observations_for_forecast = min_observations_for_forecast
        self._confidence_level = float(confidence_level)
        self._observations: list[EligibleAvcObservation] = []

    @property
    def observations(self) -> tuple[EligibleAvcObservation, ...]:
        return tuple(self._observations)

    def ingest_observation(
        self,
        obs: Any,
        *,
        now: int | None = None,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
    ) -> EligibleAvcObservation:
        eligible = validate_eligible_observation(
            obs,
            key_registry=self._key_registry,
            now=now,
            active_manifests=active_manifests,
            weights=self._weights,
        )
        if self._observations and eligible.measured_at <= self._observations[-1].measured_at:
            raise TemporalLeakageError(
                "Observação fora de ordem causal estrita rejeitada na ingestão do observatório "
                f"(measured_at={eligible.measured_at} <= último={self._observations[-1].measured_at}).",
                reason="non_causal_ingestion_order",
                invariant="F0-I10",
            )
        self._observations.append(eligible)
        return eligible

    def _resolve_observations(
        self, observations: Sequence[EligibleAvcObservation] | None
    ) -> tuple[EligibleAvcObservation, ...]:
        series = tuple(self._observations if observations is None else observations)
        if not series:
            raise IneligibleObservationError(
                "Nenhuma observação elegível disponível no Observatório AVC.",
                reason="no_eligible_observations",
                invariant="F0-I05",
            )
        _assert_strict_causal_order(series)
        return series

    def estimate_trend(
        self,
        observations: Sequence[EligibleAvcObservation] | None = None,
    ) -> AvcTrendEstimate:
        series = self._resolve_observations(observations)
        values = [obs.proxies.composite_index for obs in series]
        regime = detect_regime_shift(series)
        intercept, slope, resid_std, slope_se = _fit_linear_trend(values)
        latest_est = intercept + slope * float(len(values) - 1)
        dispersion = _sample_std(values)
        std_error = max(resid_std / math.sqrt(float(len(values))), _MIN_UNCERTAINTY_HALF_WIDTH)
        extra_width = regime.mean_shift_magnitude if regime.regime_shift_detected else 0.0
        band = _build_uncertainty_band(
            estimate=latest_est,
            std_error=std_error,
            dispersion=dispersion,
            confidence_level=self._confidence_level,
            observations=series,
            extra_half_width=extra_width,
        )
        return AvcTrendEstimate(
            observatory_version=AVC_OBSERVATORY_VERSION,
            current_index=band,
            slope_per_step=round(slope, 6),
            slope_uncertainty=round(slope_se, 6),
            regime_report=regime,
            observation_count=len(series),
            window_start_at=series[0].measured_at,
            window_end_at=series[-1].measured_at,
            provenance_digests=tuple(obs.measurement_digest for obs in series),
        )

    def run_backtest(
        self,
        observations: Sequence[EligibleAvcObservation] | None = None,
        *,
        min_train_size: int = 2,
        raw_train_windows: Sequence[Sequence[EligibleAvcObservation]] | None = None,
    ) -> RetrospectiveBacktestReport:
        series = self._resolve_observations(observations)
        return run_causal_backtest(
            series,
            min_train_size=min_train_size,
            confidence_level=self._confidence_level,
            raw_train_windows=raw_train_windows,
        )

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
        clean_id = _require_non_empty_str(forecast_id, "forecast_id")
        clean_horizon_label = _require_non_empty_str(horizon_label, "horizon_label")
        clean_scope = _require_non_empty_str(declared_scope, "declared_scope")
        if clean_scope.lower() == GLOBAL_AGI_CLAIM_SCOPE or "agi" in clean_scope.lower():
            raise ForecastMisuseError(
                "Forecast condicional AVC não pode declarar escopo de AGI global (F0-I02).",
                reason="forecast_cannot_declare_global_agi",
                invariant="F0-I02",
            )
        if (
            isinstance(horizon_steps, bool)
            or not isinstance(horizon_steps, int)
            or horizon_steps < 1
        ):
            raise AvcObservatoryError(
                f"horizon_steps deve ser inteiro >= 1: {horizon_steps!r}",
                reason="invalid_horizon_steps",
                invariant="F0-I08",
            )
        clean_assumptions = tuple(
            _require_non_empty_str(item, "assumption") for item in assumptions
        )
        if not clean_assumptions:
            raise AvcObservatoryError(
                "Forecast condicional exige ao menos uma premissa explícita declarada.",
                reason="missing_conditional_assumptions",
                invariant="F0-I08",
            )
        if (
            isinstance(issued_at, bool)
            or not isinstance(issued_at, int)
            or issued_at < 0
            or isinstance(valid_until, bool)
            or not isinstance(valid_until, int)
            or valid_until <= issued_at
        ):
            raise AvcObservatoryError(
                "Janela de validade temporal do forecast inválida (exigido 0 <= issued_at < valid_until).",
                reason="invalid_forecast_validity_window",
                invariant="F0-I08",
            )

        series = self._resolve_observations(observations)
        latest = series[-1]
        values = [obs.proxies.composite_index for obs in series]
        regime = detect_regime_shift(series)
        backtest: RetrospectiveBacktestReport | None = None
        if len(series) >= 3:
            backtest = run_causal_backtest(
                series,
                min_train_size=2,
                confidence_level=self._confidence_level,
            )

        reasons: list[str] = []
        if len(series) < self._min_observations_for_forecast:
            admissibility = ForecastAdmissibility.BLOCKED_INSUFFICIENT_DATA
            recalibration_required = True
            estimate = _mean(values)
            band = _build_uncertainty_band(
                estimate=estimate,
                std_error=max(_sample_std(values), 0.15),
                dispersion=_sample_std(values),
                confidence_level=self._confidence_level,
                observations=series,
                extra_half_width=0.10,
            )
            reasons.extend(["insufficient_eligible_observations", "recalibration_required"])
        elif regime.regime_shift_detected:
            admissibility = (
                ForecastAdmissibility.DEGRADED_RECALIBRATION_REQUIRED
                if allow_degraded_on_regime_shift
                else ForecastAdmissibility.BLOCKED_REGIME_SHIFT
            )
            recalibration_required = True
            # Proibido extrapolar silenciosamente sob regime shift: ancora no último valor com banda alargada.
            estimate = latest.proxies.composite_index
            dispersion = _sample_std(values)
            se_wide = max(dispersion, regime.mean_shift_magnitude, 0.10)
            band = _build_uncertainty_band(
                estimate=estimate,
                std_error=se_wide,
                dispersion=dispersion,
                confidence_level=self._confidence_level,
                observations=series,
                extra_half_width=regime.mean_shift_magnitude,
            )
            reasons.extend(
                [
                    "regime_shift_detected",
                    "recalibration_required",
                    "silent_extrapolation_blocked",
                    *regime.triggers,
                ]
            )
        else:
            admissibility = ForecastAdmissibility.CONDITIONAL_ELIGIBLE
            recalibration_required = False
            intercept, slope, resid_std, _slope_se = _fit_linear_trend(values)
            target_x = float(len(values) - 1 + horizon_steps)
            estimate = intercept + slope * target_x
            dispersion = _sample_std(values)
            horizon_scale = math.sqrt(1.0 + float(horizon_steps) / float(len(values)))
            se_horizon = max(resid_std, _MIN_UNCERTAINTY_HALF_WIDTH) * horizon_scale
            band = _build_uncertainty_band(
                estimate=estimate,
                std_error=se_horizon,
                dispersion=dispersion,
                confidence_level=self._confidence_level,
                observations=series,
            )
            reasons.append("conditional_forecast_not_demonstrated_evidence")

        f1_forecast = ForecastRecord(
            forecast_id=clean_id,
            experiment_id=latest.experiment_id,
            dependency_root_digest=latest.dependency_root_digest,
            predicted_metric="avc_composite_index",
            predicted_value=band.estimate,
            confidence_interval=(band.lower_bound, band.upper_bound),
            horizon_label=clean_horizon_label,
            issued_at=issued_at,
            kind=ArtifactKind.FORECAST.value,
        )

        return AvcConditionalForecast(
            observatory_version=AVC_OBSERVATORY_VERSION,
            forecast_record=f1_forecast,
            admissibility=admissibility,
            regime_status=regime.status,
            recalibration_required=recalibration_required,
            uncertainty=band,
            conditional_assumptions=clean_assumptions,
            declared_scope=clean_scope,
            valid_from=issued_at,
            valid_until=valid_until,
            backtest_summary=backtest,
            artifact_kind=ArtifactKind.FORECAST.value,
            evidence_class="conditional_forecast_not_evidence",
            counts_as_evidence=False,
            can_trigger_promotion=False,
            can_grant_authority=False,
            operational_authority_granted=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            reasons=tuple(reasons),
        )

    def assert_forecast_cannot_promote_or_grant(
        self,
        forecast: Any,
        *,
        intended_use: str,
        requested_claim_scope: str | None = None,
        requested_authorities: Sequence[str] = (),
    ) -> None:
        guard_forecast_against_misuse(
            forecast,
            intended_use=intended_use,
            requested_claim_scope=requested_claim_scope,
            requested_authorities=requested_authorities,
        )


@dataclass(frozen=True)
class IsoFlopPoint:
    """Ponto empírico pré-registrado na curva IsoFLOP para um degrau de referência."""

    rung_label: str
    param_count: int
    token_count: int
    flop_budget: float
    validation_loss: float
    experiment_hash: str
    recorded_at: int
    active_param_count: int | None = None

    @property
    def tokens_per_param(self) -> float:
        """Razão tokens/parâmetro observada neste ponto IsoFLOP."""
        raise NotImplementedError("Implementação pendente do contrato F4 IsoFlopPoint.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística deste ponto IsoFLOP."""
        raise NotImplementedError("Implementação pendente do contrato F4 IsoFlopPoint.")


@dataclass(frozen=True)
class SignedIsoFlopException:
    """Justificativa de exceção assinada (Ed25519) para alvos 1B–8B fora do regime >= 100 tok/param."""

    exception_id: str
    experiment_hash: str
    forecast_id: str
    justification: str
    approved_by: str
    issued_at: int
    signature_hex: str

    def canonical_signing_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico assinado pela autoridade de exceção IsoFLOP."""
        raise NotImplementedError("Implementação pendente do contrato F4 SignedIsoFlopException.")


@dataclass(frozen=True)
class IsoFlopLadderSpec:
    """Especificação fail-closed da escada IsoFLOP (50M -> 200M -> 500M -> 1B–8B/70B+)."""

    ladder_id: str
    experiment_hash: str
    forecast_id: str
    target_total_params: int
    target_tokens: int
    target_flop_budget: float | None
    points: tuple[IsoFlopPoint, ...]
    target_active_params: int | None = None
    forecast_frozen_at: int | None = None
    signed_exception: SignedIsoFlopException | None = None
    schema_version: str = ISOFLOP_PREREGISTRATION_SCHEMA_VERSION

    @property
    def target_tokens_per_param(self) -> float:
        """Razão tokens/parâmetro planejada para o treino alvo."""
        raise NotImplementedError("Implementação pendente do contrato F4 IsoFlopLadderSpec.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da especificação IsoFLOP."""
        raise NotImplementedError("Implementação pendente do contrato F4 IsoFlopLadderSpec.")

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico da especificação IsoFLOP pré-registrada."""
        raise NotImplementedError("Implementação pendente do contrato F4 IsoFlopLadderSpec.")


@dataclass(frozen=True)
class IsoFlopPreregistrationGateResult:
    """Resultado auditável da liberação fail-closed do gate IsoFLOP pré-registrado."""

    approved: bool
    ladder_id: str
    experiment_hash: str
    forecast_id: str
    forecast_record: ForecastRecord
    forecast_frozen_at: int
    launch_at: int
    verified_rungs_m: tuple[int, ...]
    target_total_params: int
    target_active_params: int
    target_tokens: int
    target_tokens_per_param: float
    target_flop_budget: float
    regime: str
    curve_intercept: float
    curve_slope: float
    curve_r_squared: float
    extrapolated_target_loss: float
    spec_digest: str
    signed_exception_id: str | None = None
    counts_as_evidence: Literal[False] = False
    global_agi_validated: Literal[False] = False
    reasons: tuple[str, ...] = ()


def sign_isoflop_exception(
    *,
    exception_id: str,
    experiment_hash: str,
    forecast_id: str,
    justification: str,
    approved_by: str,
    issued_at: int,
    signer_private_key_hex: str,
) -> SignedIsoFlopException:
    """Assina justificativa de exceção IsoFLOP com chave Ed25519."""
    raise NotImplementedError("Implementação pendente do contrato F4 sign_isoflop_exception.")


def validate_isoflop_preregistration(
    spec: IsoFlopLadderSpec,
    forecast: ForecastRecord,
    *,
    launch_at: int,
    manifest: ExperimentManifest | None = None,
    key_registry: EvaluatorKeyRegistry | None = None,
) -> IsoFlopPreregistrationGateResult:
    """Valida em modo fail-closed a escada IsoFLOP pré-registrada antes do treino alvo."""
    raise NotImplementedError(
        "Implementação pendente do contrato F4 validate_isoflop_preregistration."
    )


class IsoFlopPreregistrationLadder:
    """Registro congelável e gate fail-closed para progressão IsoFLOP 50M -> 200M -> 500M -> alvo."""

    def __init__(self, *, key_registry: EvaluatorKeyRegistry | None = None) -> None:
        self._key_registry = key_registry

    def register_preregistration(
        self,
        spec: IsoFlopLadderSpec,
        forecast: ForecastRecord,
        *,
        manifest: ExperimentManifest | None = None,
        frozen_at: int | None = None,
    ) -> str:
        """Congela e registra uma previsão IsoFLOP F4 vinculada a `experiment_hash` F1."""
        raise NotImplementedError(
            "Implementação pendente do contrato F4 IsoFlopPreregistrationLadder."
        )

    def get_preregistration(
        self, forecast_id: str
    ) -> tuple[IsoFlopLadderSpec, ForecastRecord, int]:
        """Recupera especificação, `ForecastRecord` F4 e timestamp de congelamento registrados."""
        raise NotImplementedError(
            "Implementação pendente do contrato F4 IsoFlopPreregistrationLadder."
        )

    def authorize_target_launch(
        self,
        spec: IsoFlopLadderSpec,
        forecast: ForecastRecord,
        *,
        launch_at: int,
        manifest: ExperimentManifest | None = None,
    ) -> IsoFlopPreregistrationGateResult:
        """Autoriza ou bloqueia em modo fail-closed o disparo do treino alvo."""
        raise NotImplementedError(
            "Implementação pendente do contrato F4 IsoFlopPreregistrationLadder."
        )

    def score_extrapolation_error(
        self,
        forecast_id: str,
        *,
        observed_loss: float,
    ) -> dict[str, float]:
        """Pontua erro de extrapolação contra o `ForecastRecord` F4 congelado."""
        raise NotImplementedError(
            "Implementação pendente do contrato F4 IsoFlopPreregistrationLadder."
        )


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
    "ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN",
    "ISOFLOP_FRONTIER_MIN_PARAMS",
    "ISOFLOP_INFERENCE_OPTIMAL_MIN_TOKENS_PER_PARAM",
    "ISOFLOP_INFERENCE_OPTIMAL_RECOMMENDED_MAX_TOKENS_PER_PARAM",
    "ISOFLOP_LOCAL_FIRST_MAX_PARAMS",
    "ISOFLOP_LOCAL_FIRST_MIN_PARAMS",
    "ISOFLOP_PREREGISTRATION_SCHEMA_VERSION",
    "ISOFLOP_REQUIRED_REFERENCE_RUNGS_M",
    "ISOFLOP_REQUIRED_RUNG_PARAMS",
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
    "IsoFlopLadderSpec",
    "IsoFlopPoint",
    "IsoFlopPreregistrationError",
    "IsoFlopPreregistrationGateResult",
    "IsoFlopPreregistrationLadder",
    "RegimeShiftReport",
    "RegimeStatus",
    "RetrospectiveBacktestReport",
    "SignedIsoFlopException",
    "TemporalLeakageError",
    "UncertaintyBand",
    "detect_regime_shift",
    "guard_forecast_against_misuse",
    "normalize_avc_proxies",
    "run_causal_backtest",
    "sign_isoflop_exception",
    "validate_eligible_observation",
    "validate_isoflop_preregistration",
]
