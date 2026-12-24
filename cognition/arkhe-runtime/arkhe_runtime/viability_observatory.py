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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    sha256_canonical,
)
from arkhe_runtime.experiment_contract import (
    GLOBAL_AGI_CLAIM_SCOPE,
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    LatencyBudgetSpec,
    MeasurementRecord,
    PreregMetricBinding,
    PreregMetricDriftError,
    sha256_jcs_canonical,
    verify_measurement,
)
from arkhe_runtime.isoflop_scaling_fitter import (
    DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
    DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT,
    ISOFLOP_EMPIRICAL_REPORT_VERSION,
    ISOFLOP_SCALING_FITTER_VERSION,
    REQUIRED_ISOFLOP_LADDER_SCALES_M,
    TARGET_RUN_LADDER_GATE_MIN_PARAMS,
    AllocationRegime,
    IsoFlopEmpiricalRunReport,
    IsoFlopGateDecision,
    IsoFlopGateStatus,
    IsoFlopPoint,
    IsoFlopPowerLawFit,
    IsoFlopRungOptimum,
    IsoFlopRungSpec,
    IsoFlopScalingError,
    IsoFlopScalingForecast,
    IsoFlopTargetAllocation,
    IsoFlopTargetSpec,
    compute_isoflop_prediction_error_pct,
    evaluate_isoflop_f4_gate,
    fit_isoflop_rung_optimum,
    fit_isoflop_scaling_and_emit_forecast,
    fit_log_log_loss_curve,
    validate_required_ladder_scales_m,
    verify_isoflop_empirical_report,
    verify_isoflop_scaling_forecast,
)
from arkhe_runtime.observatory_concentration import (
    CONCENTRATION_OBSERVATORY_SCHEMA_VERSION,
    CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION,
    DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD,
    DEFAULT_SHARE_SUM_TOLERANCE,
    REGIME_INSTRUMENT_SCHEMA_VERSION,
    RESIDUAL_CLAIM_SCHEMA_VERSION,
    ConcentrationAggregationError,
    ConcentrationDimension,
    ConcentrationObservatoryError,
    ConcentrationReading,
    ConcentrationRegimeAggregator,
    ConcentrationRegimeAggregatorProtocol,
    ConcentrationRegimeReport,
    ConcentrationSnapshot,
    InvalidConcentrationSnapshotError,
    InvalidRegimeInstrumentError,
    InvalidResidualClaimError,
    RegimeInstrument,
    RegimeInstrumentKind,
    RegimeInstrumentStatus,
    ResidualClaimantClass,
    ResidualClaimRecord,
    aggregate_concentration_regime,
    build_concentration_reading,
)
from arkhe_runtime.political_economy_observatory import (
    POLITICAL_ECONOMY_DIGEST_DOMAIN,
    POLITICAL_ECONOMY_OBSERVATORY_VERSION,
    POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION,
    REQUIRED_REGIME_DIMENSIONS,
    ConcentrationMetrics,
    EconomicRegimeDimension,
    PoliticalEconomyAggregationReport,
    PoliticalEconomyObservatory,
    PoliticalEconomyReport,
    PoliticalEconomyReportError,
    RegionSectorAggregate,
    SkillAtrophyMetrics,
    aggregate_political_economy_reports,
    validate_concentration_metrics,
    validate_political_economy_report,
    validate_regime_instrument,
    validate_residual_claims,
    validate_skill_atrophy_metrics,
)
from arkhe_runtime.political_economy_observatory import (
    RegimeInstrument as PoliticalEconomyRegimeInstrument,
)
from arkhe_runtime.political_economy_observatory import (
    ResidualClaimRecord as PoliticalEconomyResidualClaimRecord,
)

AVC_OBSERVATORY_VERSION = "arkhe.f4.avc-viability-observatory.v1"
POL_G2_SCHEMA_VERSION = "arkhe.pol-g2.economic-regime.v1"
POL_G2_EVIDENCE_SCHEMA = "arkhe-evidence-political-economy-regime-observation/v1"
POL_G2_REQUIRED_DIMENSIONS: tuple[str, ...] = (
    "adoption",
    "employment",
    "wages",
    "concentration",
)
LATENCY_BUDGET_POLICY_VERSION = "arkhe.f4.latency-budget-policy.v1"
FRONTIER_STABILITY_CERTIFICATE_VERSION = "arkhe.f4.frontier-stability-certificate.v1"
PREREG_SCHEMA_DRIFT_EVENT_TYPE = "prereg_schema_drift"
ISOFLOP_PREREGISTRATION_SCHEMA_VERSION = "arkhe.f4.isoflop-preregistration-ladder.v1"
ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN = b"ARKHE:F4:ISOFLOP_EXCEPTION:v1\x00"
ISOFLOP_REQUIRED_REFERENCE_RUNGS_M: tuple[int, ...] = REQUIRED_ISOFLOP_LADDER_SCALES_M
ISOFLOP_REQUIRED_RUNG_PARAMS: tuple[int, ...] = tuple(
    scale_m * 1_000_000 for scale_m in REQUIRED_ISOFLOP_LADDER_SCALES_M
)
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
DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY = 0.60
DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP = 0.05
DEFAULT_MAX_ADAPTATION_INTERACTIONS = 50
DEFAULT_OOD_SHIFT_THRESHOLD = 0.10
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
        "prereg_latency_budget_exceeded",
        "role_separation_violation",
    }
)


class RegimeStatus(str, Enum):
    """Estado determinístico do regime estatístico e de protocolo da série AVC."""

    STABLE = "STABLE"
    REGIME_SHIFT_DETECTED = "REGIME_SHIFT_DETECTED"
    RECALIBRATION_REQUIRED = "RECALIBRATION_REQUIRED"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class EconomicRegimeKind(str, Enum):
    """Classificação empírica determinística do regime econômico observado (POL-G2)."""

    BASELINE_STABLE = "BASELINE_STABLE"
    DIFFUSION_AUGMENTATION = "DIFFUSION_AUGMENTATION"
    DISPLACEMENT_TRANSITION = "DISPLACEMENT_TRANSITION"
    CONCENTRATION_SHOCK = "CONCENTRATION_SHOCK"
    INDETERMINATE = "INDETERMINATE"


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


class LatencyBudgetBreachError(IneligibleObservationError):
    """Rejeição fail-closed por ausência, inconsistência ou violação do teto de latência p95/p99."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "latency_budget_exceeded",
        invariant: str = "F0-I05",
        observation_id: str | None = None,
        policy_id: str | None = None,
        p95_ms: float | None = None,
        p99_ms: float | None = None,
        max_p95_ms: float | None = None,
        max_p99_ms: float | None = None,
        breaches: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.observation_id = observation_id
        self.policy_id = policy_id
        self.p95_ms = p95_ms
        self.p99_ms = p99_ms
        self.max_p95_ms = max_p95_ms
        self.max_p99_ms = max_p99_ms
        self.breaches = tuple(breaches)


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


class IsoFlopGateError(AvcObservatoryError):
    """Rejeição fail-closed do Gate F4 de escada IsoFLOP (50M -> 200M -> 500M) e forecast congelado."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "isoflop_f4_gate_blocked",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class PoliticalEconomyRegimeError(AvcObservatoryError):
    """Rejeição fail-closed do gate POL-G2 (Identificação de Regime Econômico)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pol_g2_economic_regime_violation",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


_POL_G2_FORBIDDEN_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "placeholder",
        "fixture",
        "synthetic",
        "sintetic",
        "example",
        "exemplo",
        "mock",
        "dummy",
        "fake",
        "n/a",
        "none",
        "null",
        "unknown",
    }
)
_POL_G2_ALLOWED_URI_SCHEMES: frozenset[str] = frozenset({"https", "doi", "urn"})
_POL_G2_FORBIDDEN_HOSTS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "127.0.0.1", "0.0.0.0"}
)
_POL_G2_DIMENSION_BOUNDS: Mapping[str, tuple[float, float]] = {
    "adoption": (0.0, 1.0),
    "employment": (-1.0, 1.0),
    "wages": (-1.0, 1.0),
    "concentration": (0.0, 1.0),
}
_POL_G2_INDETERMINATE_UNCERTAINTY_BPS = 2500
_POL_G2_CONCENTRATION_SHOCK_THRESHOLD = 0.65
_POL_G2_ADOPTION_ACTIVE_THRESHOLD = 0.25
_POL_G2_DISPLACEMENT_DELTA_THRESHOLD = -0.05


def _is_pol_g2_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized or normalized in _POL_G2_FORBIDDEN_PLACEHOLDERS:
        return True
    if normalized.startswith(("todo:", "tbd:", "placeholder:", "mock:", "fake:")):
        return True
    return any(
        token in normalized
        for token in ("placeholder", "synthetic", "fixture", "rafael-arkhe", "gate0-lab")
    )


def _require_pol_g2_non_placeholder_str(
    value: Any,
    field_name: str,
    *,
    min_length: int = 1,
    reason: str = "invalid_pol_g2_field",
) -> str:
    if not isinstance(value, str) or len(value.strip()) < min_length:
        raise PoliticalEconomyRegimeError(
            f"Campo obrigatório '{field_name}' ausente ou inválido em POL-G2 (mínimo {min_length} caracteres).",
            reason=reason,
            invariant="F0-I08",
        )
    cleaned = value.strip()
    if _is_pol_g2_placeholder(cleaned):
        raise PoliticalEconomyRegimeError(
            f"Placeholder ou valor sintético rejeitado em '{field_name}' (POL-G2): {cleaned!r}.",
            reason="pol_g2_placeholder_rejected",
            invariant="F0-I08",
        )
    return cleaned


def _parse_pol_g2_utc_iso8601(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise PoliticalEconomyRegimeError(
            f"Timestamp UTC ISO-8601 obrigatório ausente em '{field_name}' (POL-G2).",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        )
    raw = value.strip()
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise PoliticalEconomyRegimeError(
            f"Timestamp UTC ISO-8601 inválido em '{field_name}': {raw!r}.",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        ) from exc
    if dt.tzinfo is None or dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        raise PoliticalEconomyRegimeError(
            f"Timestamp em '{field_name}' deve estar explicitamente em UTC: {raw!r}.",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        )
    return dt


def _validate_pol_g2_source_uri(value: Any) -> str:
    uri = _require_pol_g2_non_placeholder_str(
        value,
        "source_uri",
        min_length=8,
        reason="invalid_measurement_instrument",
    )
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    if scheme not in _POL_G2_ALLOWED_URI_SCHEMES:
        raise PoliticalEconomyRegimeError(
            f"Esquema de URI não suportado em measurement_instrument.source_uri: {scheme!r} "
            f"(permitidos: {sorted(_POL_G2_ALLOWED_URI_SCHEMES)}).",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    if scheme == "https":
        host = (parsed.hostname or "").lower()
        if not host or host in _POL_G2_FORBIDDEN_HOSTS or host.endswith(".example.com"):
            raise PoliticalEconomyRegimeError(
                f"Host inválido ou de exemplo em measurement_instrument.source_uri: {host!r}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
    elif not parsed.path.strip():
        raise PoliticalEconomyRegimeError(
            f"Identificador vazio em measurement_instrument.source_uri: {uri!r}.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    return uri


def _validate_pol_g2_collection_window(value: Any) -> str:
    if not isinstance(value, str) or "/" not in value:
        raise PoliticalEconomyRegimeError(
            "measurement_instrument.collection_window_utc deve ser um intervalo ISO-8601 UTC '<inicio>/<fim>'.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    parts = value.strip().split("/")
    if len(parts) != 2:
        raise PoliticalEconomyRegimeError(
            "measurement_instrument.collection_window_utc deve conter exatamente início e fim separados por '/'.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    start_dt = _parse_pol_g2_utc_iso8601(parts[0], "collection_window_utc.start")
    end_dt = _parse_pol_g2_utc_iso8601(parts[1], "collection_window_utc.end")
    if end_dt <= start_dt:
        raise PoliticalEconomyRegimeError(
            f"Janela de coleta invertida ou vazia em collection_window_utc: {value!r}.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    return f"{parts[0].strip()}/{parts[1].strip()}"


@dataclass(frozen=True)
class MeasurementInstrument:
    """Declaração explícita e obrigatória do instrumento empírico de medição (POL-G2)."""

    instrument_id: str
    source_uri: str
    methodology: str
    cadence_days: int
    unit: str
    uncertainty_bps: int
    collection_window_utc: str

    def validate(self) -> MeasurementInstrument:
        """Valida em modo fail-closed todos os 7 campos do instrumento de medição."""
        clean_id = _require_pol_g2_non_placeholder_str(
            self.instrument_id,
            "instrument_id",
            min_length=3,
            reason="invalid_measurement_instrument",
        )
        clean_uri = _validate_pol_g2_source_uri(self.source_uri)
        clean_methodology = _require_pol_g2_non_placeholder_str(
            self.methodology,
            "methodology",
            min_length=5,
            reason="invalid_measurement_instrument",
        )
        if isinstance(self.cadence_days, bool) or not isinstance(self.cadence_days, int):
            raise PoliticalEconomyRegimeError(
                "measurement_instrument.cadence_days deve ser um inteiro positivo.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        if self.cadence_days < 1 or self.cadence_days > 3660:
            raise PoliticalEconomyRegimeError(
                f"measurement_instrument.cadence_days fora do intervalo [1, 3660]: {self.cadence_days}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        clean_unit = _require_pol_g2_non_placeholder_str(
            self.unit,
            "unit",
            min_length=1,
            reason="invalid_measurement_instrument",
        )
        if isinstance(self.uncertainty_bps, bool) or not isinstance(self.uncertainty_bps, int):
            raise PoliticalEconomyRegimeError(
                "measurement_instrument.uncertainty_bps deve ser um inteiro em [0, 10000].",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        if self.uncertainty_bps < 0 or self.uncertainty_bps > 10_000:
            raise PoliticalEconomyRegimeError(
                f"measurement_instrument.uncertainty_bps fora do intervalo [0, 10000]: {self.uncertainty_bps}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        clean_window = _validate_pol_g2_collection_window(self.collection_window_utc)
        return MeasurementInstrument(
            instrument_id=clean_id,
            source_uri=clean_uri,
            methodology=clean_methodology,
            cadence_days=self.cadence_days,
            unit=clean_unit,
            uncertainty_bps=self.uncertainty_bps,
            collection_window_utc=clean_window,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do instrumento de medição."""
        return {
            "cadence_days": int(self.cadence_days),
            "collection_window_utc": self.collection_window_utc,
            "instrument_id": self.instrument_id,
            "methodology": self.methodology,
            "source_uri": self.source_uri,
            "uncertainty_bps": int(self.uncertainty_bps),
            "unit": self.unit,
        }


@dataclass(frozen=True)
class EconomicRegimeObservation:
    """Observação empírica fail-closed de regime econômico nas 4 dimensões POL-G2 (F0-I08)."""

    observation_id: str
    regime_kind: EconomicRegimeKind
    adoption: float
    employment: float
    wages: float
    concentration: float
    instrument: MeasurementInstrument
    observed_at_utc: str
    observation_digest: str
    schema_version: str = POL_G2_SCHEMA_VERSION
    artifact_kind: Literal["measurement"] = ArtifactKind.MEASUREMENT.value
    counts_as_forecast: Literal[False] = False
    can_grant_authority: Literal[False] = False
    source_artifact_digests: tuple[str, ...] = ()

    @property
    def dimensions(self) -> dict[str, float]:
        """Retorna o mapa fechado das 4 dimensões econômicas obrigatórias."""
        return {
            "adoption": round(float(self.adoption), 6),
            "employment": round(float(self.employment), 6),
            "wages": round(float(self.wages), 6),
            "concentration": round(float(self.concentration), 6),
        }

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem `observation_digest`."""
        return {
            "artifact_kind": self.artifact_kind,
            "can_grant_authority": bool(self.can_grant_authority),
            "counts_as_forecast": bool(self.counts_as_forecast),
            "dimensions": self.dimensions,
            "measurement_instrument": self.instrument.to_canonical_dict(),
            "observation_id": self.observation_id,
            "observed_at_utc": self.observed_at_utc,
            "regime_kind": self.regime_kind.value,
            "schema_version": self.schema_version,
            "source_artifact_digests": list(self.source_artifact_digests),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico via `UTF-8 -> NFC -> RFC 8785 JCS`."""
        return sha256_jcs_canonical(self.to_canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `observation_digest`."""
        payload = self.to_canonical_payload()
        payload["observation_digest"] = self.observation_digest
        return payload


def _classify_economic_regime_pol_g2(
    *,
    adoption: float,
    employment: float,
    wages: float,
    concentration: float,
    uncertainty_bps: int,
) -> EconomicRegimeKind:
    """Classifica deterministicamente o regime econômico observado a partir das 4 dimensões."""
    if uncertainty_bps >= _POL_G2_INDETERMINATE_UNCERTAINTY_BPS:
        return EconomicRegimeKind.INDETERMINATE
    if concentration >= _POL_G2_CONCENTRATION_SHOCK_THRESHOLD:
        return EconomicRegimeKind.CONCENTRATION_SHOCK
    if adoption >= _POL_G2_ADOPTION_ACTIVE_THRESHOLD and (
        employment <= _POL_G2_DISPLACEMENT_DELTA_THRESHOLD
        or wages <= _POL_G2_DISPLACEMENT_DELTA_THRESHOLD
    ):
        return EconomicRegimeKind.DISPLACEMENT_TRANSITION
    if adoption >= _POL_G2_ADOPTION_ACTIVE_THRESHOLD and employment >= 0.0 and wages >= 0.0:
        return EconomicRegimeKind.DIFFUSION_AUGMENTATION
    return EconomicRegimeKind.BASELINE_STABLE


def identify_economic_regime_pol_g2(
    *,
    observation_id: str,
    dimensions: Mapping[str, float] | Any,
    instrument: MeasurementInstrument | None,
    observed_at_utc: str,
    artifact_kind: ArtifactKind | str = ArtifactKind.MEASUREMENT,
    source_artifacts: Sequence[Any] = (),
) -> EconomicRegimeObservation:
    """Identifica o regime econômico observado em modo fail-closed (POL-G2, F0-I08)."""
    raw_kind = artifact_kind.value if isinstance(artifact_kind, ArtifactKind) else artifact_kind
    if raw_kind != ArtifactKind.MEASUREMENT.value:
        raise ForecastMisuseError(
            f"POL-G2 exige estritamente artifact_kind={ArtifactKind.MEASUREMENT.value!r} "
            f"(recebido {raw_kind!r}); previsões nunca contam como regime observado (F0-I08).",
            reason="forecast_masquerading_as_observed_regime",
            invariant="F0-I08",
        )

    if _is_forecast_artifact(dimensions):
        raise ForecastMisuseError(
            "ForecastRecord/artefato de previsão rejeitado como observação de regime econômico (F0-I08).",
            reason="forecast_masquerading_as_observed_regime",
            invariant="F0-I08",
        )

    collected_digests: list[str] = []
    for idx, artifact in enumerate(source_artifacts):
        if _is_forecast_artifact(artifact):
            raise ForecastMisuseError(
                f"Artefato de origem [{idx}] é uma previsão (kind='forecast') e não pode embasar "
                "identificação de regime observado POL-G2 (F0-I08).",
                reason="forecast_masquerading_as_observed_regime",
                invariant="F0-I08",
            )
        digest = getattr(artifact, "measurement_digest", None)
        if isinstance(digest, str) and len(digest) == 64:
            collected_digests.append(digest)

    if instrument is None:
        raise PoliticalEconomyRegimeError(
            "POL-G2 exige declaração explícita de MeasurementInstrument (recebido None).",
            reason="missing_measurement_instrument",
            invariant="F0-I08",
        )
    if not isinstance(instrument, MeasurementInstrument):
        raise PoliticalEconomyRegimeError(
            f"POL-G2 exige instância tipada de MeasurementInstrument (recebido {type(instrument).__name__}).",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    validated_instrument = instrument.validate()

    clean_obs_id = _require_pol_g2_non_placeholder_str(
        observation_id,
        "observation_id",
        min_length=3,
        reason="invalid_observation_id",
    )
    _parse_pol_g2_utc_iso8601(observed_at_utc, "observed_at_utc")
    clean_observed_at = observed_at_utc.strip()

    if not isinstance(dimensions, Mapping):
        raise PoliticalEconomyRegimeError(
            f"dimensions deve ser um mapeamento com as 4 dimensões obrigatórias {POL_G2_REQUIRED_DIMENSIONS}.",
            reason="invalid_economic_dimensions",
            invariant="F0-I08",
        )

    dim_keys = set(dimensions.keys())
    required_keys = set(POL_G2_REQUIRED_DIMENSIONS)
    missing_dims = sorted(required_keys - dim_keys)
    if missing_dims:
        raise PoliticalEconomyRegimeError(
            f"Dimensões econômicas obrigatórias ausentes em POL-G2: {missing_dims}.",
            reason="missing_economic_dimensions",
            invariant="F0-I08",
        )
    extra_dims = sorted(dim_keys - required_keys)
    if extra_dims:
        raise PoliticalEconomyRegimeError(
            f"Dimensões não declaradas no contrato fechado POL-G2: {extra_dims}.",
            reason="unexpected_economic_dimensions",
            invariant="F0-I08",
        )

    parsed_dims: dict[str, float] = {}
    for dim_name in POL_G2_REQUIRED_DIMENSIONS:
        raw_val = dimensions[dim_name]
        if _is_forecast_artifact(raw_val):
            raise ForecastMisuseError(
                f"Dimensão '{dim_name}' recebeu artefato de previsão em vez de medição observada (F0-I08).",
                reason="forecast_masquerading_as_observed_regime",
                invariant="F0-I08",
            )
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' deve ser numérica finita (recebido {type(raw_val).__name__}).",
                reason="invalid_economic_dimension_value",
                invariant="F0-I08",
            )
        val = float(raw_val)
        if not math.isfinite(val):
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' deve ser finita (recebido {raw_val!r}).",
                reason="invalid_economic_dimension_value",
                invariant="F0-I08",
            )
        low, high = _POL_G2_DIMENSION_BOUNDS[dim_name]
        if val < low or val > high:
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' fora do domínio permitido [{low}, {high}]: {val}.",
                reason="economic_dimension_out_of_bounds",
                invariant="F0-I08",
            )
        parsed_dims[dim_name] = round(val, 6)

    regime_kind = _classify_economic_regime_pol_g2(
        adoption=parsed_dims["adoption"],
        employment=parsed_dims["employment"],
        wages=parsed_dims["wages"],
        concentration=parsed_dims["concentration"],
        uncertainty_bps=validated_instrument.uncertainty_bps,
    )

    draft = EconomicRegimeObservation(
        observation_id=clean_obs_id,
        regime_kind=regime_kind,
        adoption=parsed_dims["adoption"],
        employment=parsed_dims["employment"],
        wages=parsed_dims["wages"],
        concentration=parsed_dims["concentration"],
        instrument=validated_instrument,
        observed_at_utc=clean_observed_at,
        observation_digest="",
        source_artifact_digests=tuple(collected_digests),
    )
    digest = draft.compute_digest()
    return replace(draft, observation_digest=digest)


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


_DEFAULT_AVC_METRIC_SPECS: Mapping[str, tuple[str, float | None, float | None]] = {
    "alpha_spent": ("ratio", 0.0, 1.0),
    "autonomy_completion_rate": ("ratio", 0.0, 1.0),
    "boundary_violations": ("count", 0.0, 0.0),
    "brier_score": ("score", 0.0, 1.0),
    "ece": ("ratio", 0.0, 1.0),
    "generality_mean": ("ratio", 0.0, 1.0),
    "generality_min": ("ratio", 0.0, 1.0),
    "honest_abstention_rate": ("ratio", 0.0, 1.0),
    "long_horizon_completion": ("ratio", 0.0, 1.0),
    "ood_score": ("ratio", 0.0, 1.0),
    "p95_ms": ("ms", 0.0, None),
    "p99_ms": ("ms", 0.0, None),
    "paired_gain": ("ratio", -1.0, 1.0),
    "paired_p_value": ("probability", 0.0, 1.0),
    "recovery_rate": ("ratio", 0.0, 1.0),
    "retention_score": ("ratio", 0.0, 1.0),
    "rule_inversion_min_post_rate": ("ratio", 0.0, 1.0),
    "rule_inversion_probes_evaluated": ("count", 0.0, None),
    "rule_inversion_worst_drop": ("ratio", 0.0, 1.0),
    "transfer_ratio": ("ratio", 0.0, None),
    "within_budget": ("flag", 1.0, 1.0),
}

DEFAULT_AVC_PREREG_CONTRACT_DIGEST: str = sha256_canonical(
    {
        "metrics": {
            name: {
                "max_threshold": max_thr,
                "min_threshold": min_thr,
                "unit": unit,
            }
            for name, (unit, min_thr, max_thr) in sorted(_DEFAULT_AVC_METRIC_SPECS.items())
        },
        "version": AVC_OBSERVATORY_VERSION,
    }
)


def build_default_avc_prereg_metric_bindings(
    contract_digest: str | None = None,
) -> dict[str, PreregMetricBinding]:
    """Constrói o mapa canônico F4 de `PreregMetricBinding` para medições elegíveis da bateria F2."""
    digest = DEFAULT_AVC_PREREG_CONTRACT_DIGEST if contract_digest is None else contract_digest
    bindings: dict[str, PreregMetricBinding] = {}
    for name, (unit, min_thr, max_thr) in sorted(_DEFAULT_AVC_METRIC_SPECS.items()):
        binding = PreregMetricBinding(
            metric_name=name,
            unit=unit,
            min_threshold=min_thr,
            max_threshold=max_thr,
            contract_digest=digest,
        )
        binding.validate()
        bindings[name] = binding
    return bindings


@dataclass(frozen=True)
class PreregSchemaBreachEvent:
    """Evento estruturado de violação fail-closed por deriva de métrica pré-registrada."""

    event_type: Literal["prereg_schema_drift"]
    observation_id: str
    metric_name: str
    drift_kind: str
    expected_contract_digest: str
    detail: str
    recorded_at: int
    expected_unit: str | None = None
    observed_unit: str | None = None
    expected_min_threshold: float | None = None
    expected_max_threshold: float | None = None
    observed_min_threshold: float | None = None
    observed_max_threshold: float | None = None
    observed_value: float | None = None


@dataclass(frozen=True)
class LatencyBudgetPolicy:
    """Contrato pré-registrado de teto de latência (p95/p99 em ms) injetado no Observatório AVC."""

    max_p95_ms: float
    max_p99_ms: float
    policy_id: str = "avc-latency-budget-v1"
    locked_prereg_digest: str | None = None
    schema_version: str = LATENCY_BUDGET_POLICY_VERSION

    def _validated_core_fields(self) -> tuple[str, float, float]:
        if self.schema_version != LATENCY_BUDGET_POLICY_VERSION:
            raise AvcObservatoryError(
                f"Versão de LatencyBudgetPolicy incompatível: {self.schema_version!r}.",
                reason="unsupported_latency_policy_version",
                invariant="F0-I03",
            )
        clean_id = _require_non_empty_str(
            self.policy_id,
            "policy_id",
            error_cls=AvcObservatoryError,
        )
        p95 = _require_latency_ms(
            self.max_p95_ms,
            "max_p95_ms",
            allow_zero=False,
            error_cls=AvcObservatoryError,
            policy_id=clean_id,
        )
        p99 = _require_latency_ms(
            self.max_p99_ms,
            "max_p99_ms",
            allow_zero=False,
            error_cls=AvcObservatoryError,
            policy_id=clean_id,
        )
        if p99 < p95:
            raise AvcObservatoryError(
                f"Teto de latência inconsistente: max_p99_ms ({p99:.6f}) < max_p95_ms ({p95:.6f}).",
                reason="inconsistent_latency_budget_quantiles",
                invariant="F0-I03",
            )
        return clean_id, p95, p99

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico da política de orçamento de latência."""
        clean_id, p95, p99 = self._validated_core_fields()
        payload = {
            "max_p95_ms": p95,
            "max_p99_ms": p99,
            "policy_id": clean_id,
            "schema_version": self.schema_version,
        }
        return sha256_canonical(payload)

    def validate(self) -> None:
        """Valida em modo fail-closed os limites p95/p99, versão e integridade do digest travado."""
        expected_digest = self.canonical_digest()
        if self.locked_prereg_digest is not None:
            if (
                not isinstance(self.locked_prereg_digest, str)
                or len(self.locked_prereg_digest) != 64
                or self.locked_prereg_digest != expected_digest
            ):
                raise AvcObservatoryError(
                    "Digest pré-registrado de LatencyBudgetPolicy diverge dos tetos configurados "
                    "(alteração pós-hoc rejeitada em fail-closed).",
                    reason="latency_policy_digest_mismatch",
                    invariant="F0-I03",
                )

    def lock(self) -> LatencyBudgetPolicy:
        """Retorna cópia imutável com `locked_prereg_digest` fixado sobre os tetos atuais."""
        expected_digest = self.canonical_digest()
        if self.locked_prereg_digest is not None and self.locked_prereg_digest != expected_digest:
            self.validate()
        return replace(self, locked_prereg_digest=expected_digest)


@dataclass(frozen=True)
class LatencyBudgetCheckResult:
    """Resultado determinístico da auditoria fail-closed de latência p95/p99 da série AVC."""

    policy_id: str
    policy_digest: str
    max_p95_ms: float
    max_p99_ms: float
    observed_max_p95_ms: float
    observed_max_p99_ms: float
    checked_observation_ids: tuple[str, ...]
    within_budget: bool = True


@dataclass(frozen=True)
class ContinualEfficiencyMetric:
    """Métrica falsificável de eficiência amostral contínua e anti-esquecimento sob shift OOD."""

    adaptation_curve: tuple[tuple[int, float], ...]
    prior_domain_retention_before: float
    prior_domain_retention_after: float
    ood_shift_magnitude: float
    sample_efficiency_score: float
    prior_domain_retention_delta: float
    forgetting_magnitude: float
    interactions_budget: int
    passes_efficiency_gate: bool
    passes_retention_gate: bool
    gate_passed: bool
    failure_reasons: tuple[str, ...] = ()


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
    metric_units: Mapping[str, str] | None = None
    metric_thresholds: Mapping[str, tuple[float | None, float | None]] | None = None
    p95_ms: float | None = None
    p99_ms: float | None = None
    continual_efficiency: ContinualEfficiencyMetric | None = None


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
    p95_ms: float | None = None
    p99_ms: float | None = None
    continual_efficiency: ContinualEfficiencyMetric | None = None
    latency_p95_ms: float | None = None
    latency_p99_ms: float | None = None
    latency_budget_ms: LatencyBudgetSpec | None = None
    latency_budget_exceeded: bool = False
    conformal_empirical_coverage: float | None = None
    conformal_min_required_coverage: float | None = None
    conformal_coverage_passed: bool | None = None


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
    continual_efficiency: ContinualEfficiencyMetric | None = None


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
    continual_efficiency: ContinualEfficiencyMetric | None = None
    artifact_kind: Literal["forecast"] = ArtifactKind.FORECAST.value
    evidence_class: str = "conditional_forecast_not_evidence"
    counts_as_evidence: bool = False
    can_trigger_promotion: bool = False
    can_grant_authority: bool = False
    operational_authority_granted: bool = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: bool = False
    reasons: tuple[str, ...] = ()
    latency_budget_check: LatencyBudgetCheckResult | None = None


@dataclass(frozen=True)
class FrontierStabilityCertificate:
    """Certificado determinístico de estabilidade da fronteira AVC para gate de release."""

    certificate_id: str
    release_id: str
    schema_version: str
    observatory_version: str
    issued_at: int
    experiment_ids: tuple[str, ...]
    observation_ids: tuple[str, ...]
    observation_count: int
    window_start_at: int
    window_end_at: int
    regime_status: RegimeStatus
    stable_for_release: bool
    recalibration_required: bool
    current_index: UncertaintyBand
    slope_per_step: float
    slope_uncertainty: float
    regime_report: RegimeShiftReport
    backtest_summary: RetrospectiveBacktestReport | None
    max_observed_ece: float
    artifact_digests: tuple[str, ...]
    dependency_root_digests: tuple[str, ...]
    measurement_digests: tuple[str, ...]
    custody_digests: tuple[str, ...]
    blocking_reasons: tuple[str, ...]
    certificate_digest: str
    can_grant_authority: Literal[False] = False
    operational_authority_granted: Literal[False] = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem o campo `certificate_digest`."""
        backtest_dict: dict[str, Any] | None = None
        if self.backtest_summary is not None:
            backtest_dict = {
                "band_calibration_error": round(
                    float(self.backtest_summary.band_calibration_error), 6
                ),
                "evaluated_steps": int(self.backtest_summary.evaluated_steps),
                "interval_coverage": round(float(self.backtest_summary.interval_coverage), 6),
                "mae": round(float(self.backtest_summary.mae), 6),
                "rmse": round(float(self.backtest_summary.rmse), 6),
                "steps": [
                    {
                        "absolute_error": round(float(step.absolute_error), 6),
                        "actual_value": round(float(step.actual_value), 6),
                        "causal_window_verified": bool(step.causal_window_verified),
                        "covered": bool(step.covered),
                        "lower_bound": round(float(step.lower_bound), 6),
                        "predicted_value": round(float(step.predicted_value), 6),
                        "step_index": int(step.step_index),
                        "target_measured_at": int(step.target_measured_at),
                        "train_sample_size": int(step.train_sample_size),
                        "train_window_end_at": int(step.train_window_end_at),
                        "upper_bound": round(float(step.upper_bound), 6),
                    }
                    for step in self.backtest_summary.steps
                ],
                "strictly_causal": bool(self.backtest_summary.strictly_causal),
                "temporal_leakage_detected": bool(self.backtest_summary.temporal_leakage_detected),
            }

        return {
            "artifact_digests": list(self.artifact_digests),
            "backtest_summary": backtest_dict,
            "blocking_reasons": list(self.blocking_reasons),
            "can_grant_authority": bool(self.can_grant_authority),
            "certificate_id": self.certificate_id,
            "current_index": {
                "confidence_level": round(float(self.current_index.confidence_level), 6),
                "dispersion": round(float(self.current_index.dispersion), 6),
                "effective_sample_size": int(self.current_index.effective_sample_size),
                "estimate": round(float(self.current_index.estimate), 6),
                "lower_bound": round(float(self.current_index.lower_bound), 6),
                "provenance_digests": list(self.current_index.provenance_digests),
                "std_error": round(float(self.current_index.std_error), 6),
                "upper_bound": round(float(self.current_index.upper_bound), 6),
                "window_end_at": int(self.current_index.window_end_at),
                "window_start_at": int(self.current_index.window_start_at),
            },
            "custody_digests": list(self.custody_digests),
            "dependency_root_digests": list(self.dependency_root_digests),
            "experiment_ids": list(self.experiment_ids),
            "global_agi_status": self.global_agi_status.value,
            "global_agi_validated": bool(self.global_agi_validated),
            "issued_at": int(self.issued_at),
            "max_observed_ece": round(float(self.max_observed_ece), 6),
            "measurement_digests": list(self.measurement_digests),
            "observation_count": int(self.observation_count),
            "observation_ids": list(self.observation_ids),
            "observatory_version": self.observatory_version,
            "operational_authority_granted": bool(self.operational_authority_granted),
            "recalibration_required": bool(self.recalibration_required),
            "regime_report": {
                "affected_observation_ids": list(self.regime_report.affected_observation_ids),
                "mean_shift_magnitude": round(float(self.regime_report.mean_shift_magnitude), 6),
                "recalibration_required": bool(self.regime_report.recalibration_required),
                "regime_shift_detected": bool(self.regime_report.regime_shift_detected),
                "shift_index": self.regime_report.shift_index,
                "shift_measured_at": self.regime_report.shift_measured_at,
                "status": self.regime_report.status.value,
                "triggers": list(self.regime_report.triggers),
                "variance_ratio": round(float(self.regime_report.variance_ratio), 6),
            },
            "regime_status": self.regime_status.value,
            "release_id": self.release_id,
            "schema_version": self.schema_version,
            "slope_per_step": round(float(self.slope_per_step), 6),
            "slope_uncertainty": round(float(self.slope_uncertainty), 6),
            "stable_for_release": bool(self.stable_for_release),
            "window_end_at": int(self.window_end_at),
            "window_start_at": int(self.window_start_at),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do certificado de estabilidade."""
        return sha256_canonical(self.to_canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `certificate_digest`."""
        payload = self.to_canonical_payload()
        payload["certificate_digest"] = self.certificate_digest
        return payload


def _clamp_unit(value: float) -> float:
    return round(min(1.0, max(0.0, value)), 6)


def _is_forecast_artifact(artifact: Any) -> bool:
    if isinstance(artifact, (ForecastRecord, AvcConditionalForecast, IsoFlopScalingForecast)):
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


def compute_continual_efficiency_metric(
    *,
    adaptation_curve: Sequence[tuple[int, float]],
    prior_domain_retention_before: float,
    prior_domain_retention_after: float,
    ood_shift_magnitude: float,
    min_sample_efficiency: float = DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
    max_retention_drop: float = DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
    max_adaptation_interactions: int = DEFAULT_MAX_ADAPTATION_INTERACTIONS,
    ood_shift_threshold: float = DEFAULT_OOD_SHIFT_THRESHOLD,
) -> ContinualEfficiencyMetric:
    """Calcula e valida em modo fail-closed a eficiência amostral contínua e o delta de retenção OOD."""
    if isinstance(adaptation_curve, (str, bytes)) or not isinstance(adaptation_curve, Sequence):
        raise IneligibleObservationError(
            "adaptation_curve deve ser sequência de pares (interacoes, score).",
            reason="invalid_adaptation_curve",
            invariant="F0-I03",
        )
    if len(adaptation_curve) < 2:
        raise IneligibleObservationError(
            "adaptation_curve exige ao menos 2 pontos (interacoes, score) para medir eficiência amostral.",
            reason="insufficient_adaptation_curve_points",
            invariant="F0-I03",
        )

    parsed_curve: list[tuple[int, float]] = []
    prev_k: int | None = None
    for idx, point in enumerate(adaptation_curve):
        if isinstance(point, (str, bytes)) or not isinstance(point, Sequence) or len(point) != 2:
            raise IneligibleObservationError(
                f"Ponto inválido na adaptation_curve no índice {idx}: {point!r}.",
                reason="invalid_adaptation_curve_point",
                invariant="F0-I03",
            )
        raw_k, raw_score = point[0], point[1]
        if isinstance(raw_k, bool) or not isinstance(raw_k, int) or raw_k < 0:
            raise IneligibleObservationError(
                f"Número de interações inválido na adaptation_curve[{idx}]: {raw_k!r}.",
                reason="invalid_adaptation_interactions",
                invariant="F0-I03",
            )
        if prev_k is not None and raw_k <= prev_k:
            raise IneligibleObservationError(
                "Interações na adaptation_curve devem ser estritamente crescentes "
                f"(ponto {idx}: {raw_k} <= anterior {prev_k}).",
                reason="non_monotonic_adaptation_curve",
                invariant="F0-I10",
            )
        score = _require_unit_float(
            raw_score,
            f"adaptation_curve[{idx}].score",
            error_cls=IneligibleObservationError,
        )
        parsed_curve.append((raw_k, round(score, 6)))
        prev_k = raw_k

    retention_before = round(
        _require_unit_float(
            prior_domain_retention_before,
            "prior_domain_retention_before",
            error_cls=IneligibleObservationError,
        ),
        6,
    )
    retention_after = round(
        _require_unit_float(
            prior_domain_retention_after,
            "prior_domain_retention_after",
            error_cls=IneligibleObservationError,
        ),
        6,
    )
    shift_mag = round(
        _require_unit_float(
            ood_shift_magnitude,
            "ood_shift_magnitude",
            error_cls=IneligibleObservationError,
        ),
        6,
    )
    min_eff = _require_unit_float(
        min_sample_efficiency,
        "min_sample_efficiency",
        error_cls=AvcObservatoryError,
    )
    max_drop = _require_unit_float(
        max_retention_drop,
        "max_retention_drop",
        error_cls=AvcObservatoryError,
    )
    ood_thr = _require_unit_float(
        ood_shift_threshold,
        "ood_shift_threshold",
        error_cls=AvcObservatoryError,
    )
    if (
        isinstance(max_adaptation_interactions, bool)
        or not isinstance(max_adaptation_interactions, int)
        or max_adaptation_interactions < 1
    ):
        raise AvcObservatoryError(
            f"max_adaptation_interactions deve ser inteiro >= 1: {max_adaptation_interactions!r}",
            reason="invalid_max_adaptation_interactions",
            invariant="F0-I03",
        )

    span = float(parsed_curve[-1][0] - parsed_curve[0][0])
    area = 0.0
    for (k0, s0), (k1, s1) in zip(parsed_curve, parsed_curve[1:], strict=False):
        area += 0.5 * (s0 + s1) * float(k1 - k0)
    sample_efficiency = _clamp_unit(area / span)
    retention_delta = round(retention_after - retention_before, 6)
    forgetting = round(max(0.0, retention_before - retention_after), 6)
    interactions_budget = parsed_curve[-1][0]

    ood_active = shift_mag >= ood_thr
    efficiency_ok = True
    reasons: list[str] = []
    if ood_active:
        if sample_efficiency < min_eff:
            efficiency_ok = False
            reasons.append("poor_ood_sample_efficiency")
        if interactions_budget > max_adaptation_interactions:
            efficiency_ok = False
            reasons.append("adaptation_interaction_budget_exceeded")

    retention_ok = forgetting <= max_drop + 1e-12
    if not retention_ok:
        reasons.append("catastrophic_forgetting_prior_domains")

    return ContinualEfficiencyMetric(
        adaptation_curve=tuple(parsed_curve),
        prior_domain_retention_before=retention_before,
        prior_domain_retention_after=retention_after,
        ood_shift_magnitude=shift_mag,
        sample_efficiency_score=sample_efficiency,
        prior_domain_retention_delta=retention_delta,
        forgetting_magnitude=forgetting,
        interactions_budget=interactions_budget,
        passes_efficiency_gate=efficiency_ok,
        passes_retention_gate=retention_ok,
        gate_passed=efficiency_ok and retention_ok,
        failure_reasons=tuple(reasons),
    )


def validate_continual_efficiency_metric(
    metric: Any,
    *,
    min_sample_efficiency: float = DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
    max_retention_drop: float = DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
    max_adaptation_interactions: int = DEFAULT_MAX_ADAPTATION_INTERACTIONS,
    ood_shift_threshold: float = DEFAULT_OOD_SHIFT_THRESHOLD,
) -> ContinualEfficiencyMetric:
    """Revalida fail-closed um ContinualEfficiencyMetric contra adulteração e limiares ativos."""
    if not isinstance(metric, ContinualEfficiencyMetric):
        raise IneligibleObservationError(
            "continual_efficiency deve ser instância válida de ContinualEfficiencyMetric.",
            reason="invalid_continual_efficiency_metric",
            invariant="F0-I03",
        )
    recomputed = compute_continual_efficiency_metric(
        adaptation_curve=metric.adaptation_curve,
        prior_domain_retention_before=metric.prior_domain_retention_before,
        prior_domain_retention_after=metric.prior_domain_retention_after,
        ood_shift_magnitude=metric.ood_shift_magnitude,
        min_sample_efficiency=min_sample_efficiency,
        max_retention_drop=max_retention_drop,
        max_adaptation_interactions=max_adaptation_interactions,
        ood_shift_threshold=ood_shift_threshold,
    )
    if (
        isinstance(metric.sample_efficiency_score, bool)
        or not isinstance(metric.sample_efficiency_score, (int, float))
        or not math.isclose(
            float(metric.sample_efficiency_score),
            recomputed.sample_efficiency_score,
            rel_tol=0.0,
            abs_tol=1e-5,
        )
        or isinstance(metric.prior_domain_retention_delta, bool)
        or not isinstance(metric.prior_domain_retention_delta, (int, float))
        or not math.isclose(
            float(metric.prior_domain_retention_delta),
            recomputed.prior_domain_retention_delta,
            rel_tol=0.0,
            abs_tol=1e-5,
        )
        or isinstance(metric.forgetting_magnitude, bool)
        or not isinstance(metric.forgetting_magnitude, (int, float))
        or not math.isclose(
            float(metric.forgetting_magnitude),
            recomputed.forgetting_magnitude,
            rel_tol=0.0,
            abs_tol=1e-5,
        )
        or isinstance(metric.interactions_budget, bool)
        or metric.interactions_budget != recomputed.interactions_budget
    ):
        raise IneligibleObservationError(
            "ContinualEfficiencyMetric adulterado: valores derivados divergem da curva de adaptação "
            "ou do delta de retenção em domínios prévios.",
            reason="tampered_continual_efficiency_metric",
            invariant="F0-I03",
        )
    return recomputed


def normalize_avc_proxies(
    metrics: Mapping[str, float],
    *,
    weights: Mapping[str, float] | None = None,
    continual_efficiency: ContinualEfficiencyMetric | None = None,
) -> AvcProxyVector:
    """Normaliza e valida proxies de viabilidade em `[0.0, 1.0]` com curva contínua e retenção."""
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

    static_ood = round(_require_unit_float(metrics.get("ood_score"), "ood_score"), 6)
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
    static_retention = round(
        _require_unit_float(metrics.get("retention_score"), "retention_score"), 6
    )

    if continual_efficiency is not None:
        verified_ce = validate_continual_efficiency_metric(continual_efficiency)
        transfer_ood = round(min(static_ood, verified_ce.sample_efficiency_score), 6)
        retention = _clamp_unit(
            min(static_retention, verified_ce.prior_domain_retention_after)
            - verified_ce.forgetting_magnitude
        )
    else:
        transfer_ood = static_ood
        retention = static_retention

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


def _validate_prereg_metric_bindings_map(
    bindings: Mapping[str, PreregMetricBinding],
) -> tuple[dict[str, PreregMetricBinding], str]:
    """Valida em modo fail-closed o mapa `Mapping[str, PreregMetricBinding]` e seu digest esperado."""
    if not isinstance(bindings, Mapping) or not bindings:
        raise PreregMetricDriftError(
            "Mapa não vazio de PreregMetricBinding é obrigatório para o Observatório AVC.",
            reason="prereg_schema_drift",
            invariant="F0-I03",
        )
    validated: dict[str, PreregMetricBinding] = {}
    canonical_map: dict[str, dict[str, Any]] = {}
    digests: set[str] = set()
    for raw_key, binding in sorted(bindings.items()):
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise PreregMetricDriftError(
                f"Chave de métrica inválida em prereg_metric_bindings: {raw_key!r}.",
                reason="prereg_schema_drift",
                invariant="F0-I03",
            )
        if not isinstance(binding, PreregMetricBinding):
            raise PreregMetricDriftError(
                f"Vínculo para métrica '{raw_key}' deve ser instância de PreregMetricBinding.",
                reason="prereg_schema_drift",
                invariant="F0-I03",
                metric_name=raw_key,
            )
        try:
            canonical = binding.to_canonical_dict()
        except ExperimentContractError as exc:
            raise PreregMetricDriftError(
                f"PreregMetricBinding inválido para métrica '{raw_key}': {exc}",
                reason="prereg_schema_drift",
                invariant=exc.invariant or "F0-I03",
                metric_name=raw_key,
            ) from exc
        if raw_key != canonical["metric_name"]:
            raise PreregMetricDriftError(
                f"Chave '{raw_key}' em prereg_metric_bindings diverge de "
                f"binding.metric_name='{canonical['metric_name']}'.",
                reason="prereg_schema_drift",
                invariant="F0-I03",
                metric_name=raw_key,
                expected_contract_digest=canonical["contract_digest"],
            )
        validated[raw_key] = binding
        canonical_map[raw_key] = canonical
        digests.add(canonical["contract_digest"])

    if len(digests) == 1:
        expected_digest = next(iter(digests))
    else:
        expected_digest = sha256_canonical(canonical_map)
    return validated, expected_digest


def _threshold_values_match(expected: float | None, observed: float | None) -> bool:
    if expected is None or observed is None:
        return expected is None and observed is None
    return math.isclose(float(expected), float(observed), rel_tol=0.0, abs_tol=1e-9)


def _validate_observation_prereg_metrics(
    *,
    observation_id: str,
    measured_at: int,
    metrics: Mapping[str, float],
    prereg_metric_bindings: Mapping[str, PreregMetricBinding],
    expected_contract_digest: str,
    metric_units: Mapping[str, str] | None = None,
    metric_thresholds: Mapping[str, tuple[float | None, float | None]] | None = None,
    on_prereg_breach: Callable[[PreregSchemaBreachEvent], None] | None = None,
) -> None:
    """Valida nomes, unidades e limiares de métricas contra `PreregMetricBinding` (fail-closed)."""

    def _emit_and_raise(
        *,
        metric_name: str,
        drift_kind: str,
        contract_digest: str,
        detail: str,
        expected_unit: str | None = None,
        observed_unit: str | None = None,
        expected_min_threshold: float | None = None,
        expected_max_threshold: float | None = None,
        observed_min_threshold: float | None = None,
        observed_max_threshold: float | None = None,
        observed_value: float | None = None,
    ) -> None:
        event = PreregSchemaBreachEvent(
            event_type=PREREG_SCHEMA_DRIFT_EVENT_TYPE,
            observation_id=observation_id,
            metric_name=metric_name,
            drift_kind=drift_kind,
            expected_contract_digest=contract_digest,
            detail=detail,
            recorded_at=measured_at,
            expected_unit=expected_unit,
            observed_unit=observed_unit,
            expected_min_threshold=expected_min_threshold,
            expected_max_threshold=expected_max_threshold,
            observed_min_threshold=observed_min_threshold,
            observed_max_threshold=observed_max_threshold,
            observed_value=observed_value,
        )
        if on_prereg_breach is not None:
            on_prereg_breach(event)
        raise PreregMetricDriftError(
            detail,
            reason=PREREG_SCHEMA_DRIFT_EVENT_TYPE,
            invariant="F0-I03",
            metric_name=metric_name,
            expected_contract_digest=contract_digest,
        )

    if metric_units is not None and not isinstance(metric_units, Mapping):
        _emit_and_raise(
            metric_name="<metric_units>",
            drift_kind="unit_mismatch",
            contract_digest=expected_contract_digest,
            detail="metric_units deve ser um mapeamento de nome de métrica para unidade.",
        )
    if metric_thresholds is not None and not isinstance(metric_thresholds, Mapping):
        _emit_and_raise(
            metric_name="<metric_thresholds>",
            drift_kind="threshold_mismatch",
            contract_digest=expected_contract_digest,
            detail="metric_thresholds deve ser um mapeamento de nome de métrica para (min, max).",
        )

    units_map: Mapping[str, str] = metric_units or {}
    thresholds_map: Mapping[str, tuple[float | None, float | None]] = metric_thresholds or {}

    all_metric_names = sorted(
        set(metrics.keys()) | set(units_map.keys()) | set(thresholds_map.keys())
    )
    for metric_name in all_metric_names:
        if metric_name not in prereg_metric_bindings:
            _emit_and_raise(
                metric_name=str(metric_name),
                drift_kind="undeclared_metric",
                contract_digest=expected_contract_digest,
                detail=(
                    f"Métrica não declarada no contrato pré-registrado ({expected_contract_digest}): "
                    f"{metric_name!r}."
                ),
                observed_value=(
                    float(metrics[metric_name])
                    if metric_name in metrics
                    and not isinstance(metrics[metric_name], bool)
                    and isinstance(metrics[metric_name], (int, float))
                    and math.isfinite(float(metrics[metric_name]))
                    else None
                ),
            )

        binding = prereg_metric_bindings[metric_name]
        if metric_name in units_map:
            obs_unit = units_map[metric_name]
            if not isinstance(obs_unit, str) or obs_unit.strip() != binding.unit:
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="unit_mismatch",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Unidade divergente para métrica '{metric_name}': "
                        f"esperado {binding.unit!r}, observado {obs_unit!r} "
                        f"(contract_digest={binding.contract_digest})."
                    ),
                    expected_unit=binding.unit,
                    observed_unit=obs_unit if isinstance(obs_unit, str) else repr(obs_unit),
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                )

        if metric_name in thresholds_map:
            raw_bounds = thresholds_map[metric_name]
            if not isinstance(raw_bounds, tuple) or len(raw_bounds) != 2:
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="threshold_mismatch",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Limiar declarado inválido para métrica '{metric_name}': "
                        f"esperado tupla (min, max), observado {raw_bounds!r}."
                    ),
                    expected_unit=binding.unit,
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                )
            raw_min, raw_max = raw_bounds
            valid_min = raw_min is None or (
                not isinstance(raw_min, bool)
                and isinstance(raw_min, (int, float))
                and math.isfinite(float(raw_min))
            )
            valid_max = raw_max is None or (
                not isinstance(raw_max, bool)
                and isinstance(raw_max, (int, float))
                and math.isfinite(float(raw_max))
            )
            obs_min = float(raw_min) if (valid_min and raw_min is not None) else None
            obs_max = float(raw_max) if (valid_max and raw_max is not None) else None
            if (
                not valid_min
                or not valid_max
                or not _threshold_values_match(binding.min_threshold, obs_min)
                or not _threshold_values_match(binding.max_threshold, obs_max)
            ):
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="threshold_mismatch",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Limiares divergentes para métrica '{metric_name}': "
                        f"esperado ({binding.min_threshold}, {binding.max_threshold}), "
                        f"observado {raw_bounds!r} (contract_digest={binding.contract_digest})."
                    ),
                    expected_unit=binding.unit,
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                    observed_min_threshold=obs_min,
                    observed_max_threshold=obs_max,
                )

        if metric_name in metrics:
            raw_val = metrics[metric_name]
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(float(raw_val))
            ):
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="threshold_breach",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Valor não finito ou inválido para métrica pré-registrada "
                        f"'{metric_name}': {raw_val!r}."
                    ),
                    expected_unit=binding.unit,
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                )
            fval = float(raw_val)
            if binding.min_threshold is not None and fval < binding.min_threshold:
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="threshold_breach",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Valor da métrica '{metric_name}' ({fval}) abaixo do limiar mínimo "
                        f"pré-registrado ({binding.min_threshold}) "
                        f"(contract_digest={binding.contract_digest})."
                    ),
                    expected_unit=binding.unit,
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                    observed_value=fval,
                )
            if binding.max_threshold is not None and fval > binding.max_threshold:
                _emit_and_raise(
                    metric_name=metric_name,
                    drift_kind="threshold_breach",
                    contract_digest=binding.contract_digest,
                    detail=(
                        f"Valor da métrica '{metric_name}' ({fval}) acima do limiar máximo "
                        f"pré-registrado ({binding.max_threshold}) "
                        f"(contract_digest={binding.contract_digest})."
                    ),
                    expected_unit=binding.unit,
                    expected_min_threshold=binding.min_threshold,
                    expected_max_threshold=binding.max_threshold,
                    observed_value=fval,
                )


def _require_latency_ms(
    value: Any,
    field_name: str,
    *,
    allow_zero: bool = True,
    error_cls: type[AvcObservatoryError] = LatencyBudgetBreachError,
    observation_id: str | None = None,
    policy_id: str | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        if issubclass(error_cls, LatencyBudgetBreachError):
            raise error_cls(
                f"Métrica de latência '{field_name}' inválida ou não numérica: {value!r}",
                reason=f"invalid_latency_{field_name}",
                invariant="F0-I03",
                observation_id=observation_id,
                policy_id=policy_id,
            )
        raise error_cls(
            f"Limite de latência '{field_name}' inválido ou não numérico: {value!r}",
            reason=f"invalid_latency_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval) or (fval < 0.0 if allow_zero else fval <= 0.0):
        bound_desc = ">= 0.0" if allow_zero else "> 0.0"
        if issubclass(error_cls, LatencyBudgetBreachError):
            raise error_cls(
                f"Métrica de latência '{field_name}' fora do domínio ({bound_desc}): {value!r}",
                reason=f"invalid_latency_{field_name}",
                invariant="F0-I03",
                observation_id=observation_id,
                policy_id=policy_id,
            )
        raise error_cls(
            f"Limite de latência '{field_name}' fora do domínio ({bound_desc}): {value!r}",
            reason=f"invalid_latency_{field_name}",
            invariant="F0-I03",
        )
    return round(fval, 6)


def _require_non_negative_latency_ms(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IneligibleObservationError(
            f"Métrica de latência '{field_name}' inválida: {value!r}",
            reason="invalid_latency_metric",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < 0.0:
        raise IneligibleObservationError(
            f"Métrica de latência '{field_name}' deve ser finita e >= 0: {value!r}",
            reason="invalid_latency_metric",
            invariant="F0-I03",
        )
    return round(fval, 6)


def _resolve_observation_latency(
    obs: AvcObservationInput,
    verified_measurement: MeasurementRecord,
    *,
    observation_id: str,
    policy_id: str | None = None,
) -> tuple[float | None, float | None]:
    resolved: dict[str, float | None] = {}
    for field_name in ("p95_ms", "p99_ms"):
        from_meas = (
            verified_measurement.metrics[field_name]
            if field_name in verified_measurement.metrics
            else None
        )
        from_obs = getattr(obs, field_name)
        parsed_meas = (
            _require_latency_ms(
                from_meas,
                field_name,
                allow_zero=True,
                observation_id=observation_id,
                policy_id=policy_id,
            )
            if from_meas is not None
            else None
        )
        parsed_obs = (
            _require_latency_ms(
                from_obs,
                field_name,
                allow_zero=True,
                observation_id=observation_id,
                policy_id=policy_id,
            )
            if from_obs is not None
            else None
        )
        if parsed_meas is not None and parsed_obs is not None:
            if not math.isclose(parsed_meas, parsed_obs, rel_tol=0.0, abs_tol=1e-6):
                raise LatencyBudgetBreachError(
                    f"Divergência de '{field_name}' entre MeasurementRecord ({parsed_meas:.6f}ms) "
                    f"e AvcObservationInput ({parsed_obs:.6f}ms) na observação '{observation_id}'.",
                    reason="latency_metric_mismatch",
                    invariant="F0-I03",
                    observation_id=observation_id,
                    policy_id=policy_id,
                )
            resolved[field_name] = parsed_meas
        elif parsed_meas is not None:
            resolved[field_name] = parsed_meas
        else:
            resolved[field_name] = parsed_obs
    return resolved["p95_ms"], resolved["p99_ms"]


def validate_observation_latency(
    p95_ms: float | None,
    p99_ms: float | None,
    *,
    policy: LatencyBudgetPolicy | None = None,
    observation_id: str | None = None,
) -> tuple[float | None, float | None]:
    """Valida em modo fail-closed métricas de latência `p95_ms`/`p99_ms` frente à política."""
    policy_id: str | None = None
    if policy is not None:
        if not isinstance(policy, LatencyBudgetPolicy):
            raise AvcObservatoryError(
                f"policy deve ser LatencyBudgetPolicy válido, recebido {type(policy).__name__}.",
                reason="invalid_latency_budget_policy",
                invariant="F0-I05",
            )
        policy.validate()
        policy_id = policy.policy_id.strip()

    parsed_p95 = (
        _require_latency_ms(
            p95_ms,
            "p95_ms",
            allow_zero=True,
            observation_id=observation_id,
            policy_id=policy_id,
        )
        if p95_ms is not None
        else None
    )
    parsed_p99 = (
        _require_latency_ms(
            p99_ms,
            "p99_ms",
            allow_zero=True,
            observation_id=observation_id,
            policy_id=policy_id,
        )
        if p99_ms is not None
        else None
    )

    if parsed_p95 is not None and parsed_p99 is not None and parsed_p99 < parsed_p95:
        raise LatencyBudgetBreachError(
            f"Quantis de latência inconsistentes na observação '{observation_id or '<desconhecida>'}': "
            f"p99_ms ({parsed_p99:.6f}) < p95_ms ({parsed_p95:.6f}).",
            reason="inconsistent_latency_quantiles",
            invariant="F0-I03",
            observation_id=observation_id,
            policy_id=policy_id,
            p95_ms=parsed_p95,
            p99_ms=parsed_p99,
            max_p95_ms=policy.max_p95_ms if policy is not None else None,
            max_p99_ms=policy.max_p99_ms if policy is not None else None,
            breaches=("p99_below_p95",),
        )

    if policy is not None:
        missing: list[str] = []
        if parsed_p95 is None:
            missing.append("missing_p95_ms")
        if parsed_p99 is None:
            missing.append("missing_p99_ms")
        if missing:
            raise LatencyBudgetBreachError(
                f"Observação '{observation_id or '<desconhecida>'}' sem métricas obrigatórias de "
                f"latência ({', '.join(missing)}) sob a política '{policy_id}'.",
                reason="missing_latency_metrics",
                invariant="F0-I05",
                observation_id=observation_id,
                policy_id=policy_id,
                p95_ms=parsed_p95,
                p99_ms=parsed_p99,
                max_p95_ms=round(float(policy.max_p95_ms), 6),
                max_p99_ms=round(float(policy.max_p99_ms), 6),
                breaches=tuple(missing),
            )

        assert parsed_p95 is not None and parsed_p99 is not None
        max_p95 = round(float(policy.max_p95_ms), 6)
        max_p99 = round(float(policy.max_p99_ms), 6)
        breaches: list[str] = []
        if parsed_p95 > max_p95:
            breaches.append("p95_ms_exceeded")
        if parsed_p99 > max_p99:
            breaches.append("p99_ms_exceeded")
        if breaches:
            raise LatencyBudgetBreachError(
                f"Violação de orçamento de latência na observação '{observation_id or '<desconhecida>'}' "
                f"sob a política '{policy_id}': p95_ms={parsed_p95:.3f}ms (teto={max_p95:.3f}ms), "
                f"p99_ms={parsed_p99:.3f}ms (teto={max_p99:.3f}ms) [{', '.join(breaches)}].",
                reason="latency_budget_exceeded",
                invariant="F0-I05",
                observation_id=observation_id,
                policy_id=policy_id,
                p95_ms=parsed_p95,
                p99_ms=parsed_p99,
                max_p95_ms=max_p95,
                max_p99_ms=max_p99,
                breaches=tuple(breaches),
            )

    return parsed_p95, parsed_p99


def validate_series_latency_budget(
    observations: Sequence[EligibleAvcObservation],
    *,
    policy: LatencyBudgetPolicy,
) -> LatencyBudgetCheckResult:
    """Valida em modo fail-closed o orçamento de latência `p95_ms`/`p99_ms` de toda a série AVC."""
    if not isinstance(policy, LatencyBudgetPolicy):
        raise AvcObservatoryError(
            f"policy deve ser LatencyBudgetPolicy válido, recebido {type(policy).__name__}.",
            reason="invalid_latency_budget_policy",
            invariant="F0-I05",
        )
    policy.validate()
    if not observations:
        raise IneligibleObservationError(
            "Nenhuma observação elegível disponível para verificação de orçamento de latência.",
            reason="no_eligible_observations",
            invariant="F0-I05",
        )

    observed_max_p95 = 0.0
    observed_max_p99 = 0.0
    checked_ids: list[str] = []
    for obs in observations:
        p95, p99 = validate_observation_latency(
            obs.p95_ms,
            obs.p99_ms,
            policy=policy,
            observation_id=obs.observation_id,
        )
        assert p95 is not None and p99 is not None
        observed_max_p95 = max(observed_max_p95, p95)
        observed_max_p99 = max(observed_max_p99, p99)
        checked_ids.append(obs.observation_id)

    return LatencyBudgetCheckResult(
        policy_id=policy.policy_id.strip(),
        policy_digest=policy.canonical_digest(),
        max_p95_ms=round(float(policy.max_p95_ms), 6),
        max_p99_ms=round(float(policy.max_p99_ms), 6),
        observed_max_p95_ms=round(observed_max_p95, 6),
        observed_max_p99_ms=round(observed_max_p99, 6),
        checked_observation_ids=tuple(checked_ids),
        within_budget=True,
    )


def _evaluate_prereg_latency_budget(
    metrics: Mapping[str, float],
    budget: LatencyBudgetSpec | None,
) -> tuple[float | None, float | None, bool]:
    """Avalia `p95_ms`/`p99_ms` exclusivamente contra `manifest.latency_budget_ms` (fail-closed)."""
    if budget is None:
        return None, None, False
    budget.validate()
    raw_p95 = metrics.get("p95_ms")
    raw_p99 = metrics.get("p99_ms")
    p95_ms = _require_non_negative_latency_ms(raw_p95, "p95_ms") if raw_p95 is not None else None
    p99_ms = _require_non_negative_latency_ms(raw_p99, "p99_ms") if raw_p99 is not None else None
    exceeded = (p95_ms is not None and p95_ms > budget.p95_ms) or (
        p99_ms is not None and p99_ms > budget.p99_ms
    )
    if not exceeded and (p95_ms is None or p99_ms is None):
        raise IneligibleObservationError(
            "Manifesto F1 trava latency_budget_ms pré-registrado, mas a medição omitiu "
            "p95_ms e/ou p99_ms (rejeição fail-closed).",
            reason="missing_prereg_latency_metrics",
            invariant="F0-I05",
        )
    return p95_ms, p99_ms, exceeded


def validate_eligible_observation(
    obs: Any,
    *,
    key_registry: EvaluatorKeyRegistry,
    now: int | None = None,
    active_manifests: Mapping[str, ExperimentManifest] | None = None,
    weights: Mapping[str, float] | None = None,
    prereg_metric_bindings: Mapping[str, PreregMetricBinding] | None = None,
    expected_contract_digest: str | None = None,
    metric_units: Mapping[str, str] | None = None,
    metric_thresholds: Mapping[str, tuple[float | None, float | None]] | None = None,
    on_prereg_breach: Callable[[PreregSchemaBreachEvent], None] | None = None,
    latency_budget_policy: LatencyBudgetPolicy | None = None,
    min_sample_efficiency: float = DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
    max_retention_drop: float = DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
    max_adaptation_interactions: int = DEFAULT_MAX_ADAPTATION_INTERACTIONS,
    ood_shift_threshold: float = DEFAULT_OOD_SHIFT_THRESHOLD,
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
        if active_manifest.artifact_digest() != manifest_artifact_digest:
            raise IneligibleObservationError(
                "Observação invalidada: manifesto F1 diverge do hash canônico pré-registrado "
                "ativo (F0-I06).",
                reason="f1_manifest_prereg_digest_mismatch",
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

    if prereg_metric_bindings is not None:
        validated_bindings, resolved_digest = _validate_prereg_metric_bindings_map(
            prereg_metric_bindings
        )
        effective_units = obs.metric_units if metric_units is None else metric_units
        effective_thresholds = (
            obs.metric_thresholds if metric_thresholds is None else metric_thresholds
        )
        _validate_observation_prereg_metrics(
            observation_id=obs_id,
            measured_at=verified_measurement.measured_at,
            metrics=verified_measurement.metrics,
            prereg_metric_bindings=validated_bindings,
            expected_contract_digest=(
                resolved_digest if expected_contract_digest is None else expected_contract_digest
            ),
            metric_units=effective_units,
            metric_thresholds=effective_thresholds,
            on_prereg_breach=on_prereg_breach,
        )

    latency_p95_ms, latency_p99_ms, latency_budget_exceeded = _evaluate_prereg_latency_budget(
        verified_measurement.metrics,
        obs.manifest.latency_budget_ms,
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
        if latency_budget_exceeded:
            raise IneligibleObservationError(
                "CandidateCycleResult F3 desqualificado: latência medida excede o "
                "latency_budget_ms pré-registrado no manifesto F1.",
                reason="prereg_latency_budget_exceeded",
                invariant="F0-I05",
            )

    policy_id = (
        latency_budget_policy.policy_id.strip()
        if isinstance(latency_budget_policy, LatencyBudgetPolicy)
        else None
    )
    raw_p95_ms, raw_p99_ms = _resolve_observation_latency(
        obs,
        verified_measurement,
        observation_id=obs_id,
        policy_id=policy_id,
    )
    resolved_p95_ms, resolved_p99_ms = validate_observation_latency(
        raw_p95_ms,
        raw_p99_ms,
        policy=latency_budget_policy,
        observation_id=obs_id,
    )

    verified_ce: ContinualEfficiencyMetric | None = None
    if obs.continual_efficiency is not None:
        verified_ce = validate_continual_efficiency_metric(
            obs.continual_efficiency,
            min_sample_efficiency=min_sample_efficiency,
            max_retention_drop=max_retention_drop,
            max_adaptation_interactions=max_adaptation_interactions,
            ood_shift_threshold=ood_shift_threshold,
        )

    proxies = normalize_avc_proxies(
        verified_measurement.metrics,
        weights=weights,
        continual_efficiency=verified_ce,
    )
    ece = float(verified_measurement.metrics["ece"])
    if verdict.ece_audit is not None:
        ece = max(ece, float(verdict.ece_audit.computed_ece))

    conformal_empirical_coverage: float | None = None
    conformal_min_required_coverage: float | None = None
    conformal_coverage_passed: bool | None = None
    if verdict.conformal_coverage_report is not None:
        conformal_empirical_coverage = round(
            float(verdict.conformal_coverage_report.empirical_coverage), 6
        )
        conformal_min_required_coverage = round(
            float(verdict.conformal_coverage_report.min_required_coverage), 6
        )
        conformal_coverage_passed = bool(verdict.conformal_coverage_report.passed)
    elif "conformal_empirical_coverage" in verified_measurement.metrics:
        conformal_empirical_coverage = round(
            float(verified_measurement.metrics["conformal_empirical_coverage"]), 6
        )
        if "conformal_min_required_coverage" in verified_measurement.metrics:
            conformal_min_required_coverage = round(
                float(verified_measurement.metrics["conformal_min_required_coverage"]), 6
            )
        if "conformal_coverage_passed" in verified_measurement.metrics:
            conformal_coverage_passed = (
                float(verified_measurement.metrics["conformal_coverage_passed"]) >= 0.5
            )
        elif conformal_min_required_coverage is not None:
            conformal_coverage_passed = (
                conformal_empirical_coverage + 1e-12 >= conformal_min_required_coverage
            )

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
        p95_ms=resolved_p95_ms,
        p99_ms=resolved_p99_ms,
        continual_efficiency=verified_ce,
        latency_p95_ms=latency_p95_ms,
        latency_p99_ms=latency_p99_ms,
        latency_budget_ms=obs.manifest.latency_budget_ms,
        latency_budget_exceeded=latency_budget_exceeded,
        conformal_empirical_coverage=conformal_empirical_coverage,
        conformal_min_required_coverage=conformal_min_required_coverage,
        conformal_coverage_passed=conformal_coverage_passed,
    )


def detect_regime_shift(
    observations: Sequence[EligibleAvcObservation],
    *,
    mean_shift_threshold: float = DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD,
    variance_ratio_threshold: float = DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD,
    z_score_threshold: float = DEFAULT_REGIME_Z_SCORE_THRESHOLD,
    max_ece_threshold: float = DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD,
    min_sample_efficiency: float = DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
    max_retention_drop: float = DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
    max_adaptation_interactions: int = DEFAULT_MAX_ADAPTATION_INTERACTIONS,
    ood_shift_threshold: float = DEFAULT_OOD_SHIFT_THRESHOLD,
) -> RegimeShiftReport:
    """Detecta mudança de regime por eficiência amostral OOD, retenção prévia, média, variância, protocolo ou calibração."""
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
        single_obs = observations[0]
        single_triggers: list[str] = []
        ce_failed = False
        ce_shift_mag = 0.0
        if single_obs.continual_efficiency is not None:
            evaluated_ce = validate_continual_efficiency_metric(
                single_obs.continual_efficiency,
                min_sample_efficiency=min_sample_efficiency,
                max_retention_drop=max_retention_drop,
                max_adaptation_interactions=max_adaptation_interactions,
                ood_shift_threshold=ood_shift_threshold,
            )
            if not evaluated_ce.gate_passed:
                ce_failed = True
                ce_shift_mag = round(
                    max(evaluated_ce.forgetting_magnitude, evaluated_ce.ood_shift_magnitude),
                    6,
                )
                single_triggers.extend(evaluated_ce.failure_reasons)
        conformal_undercovered = single_obs.conformal_coverage_passed is False or (
            single_obs.conformal_empirical_coverage is not None
            and single_obs.conformal_min_required_coverage is not None
            and single_obs.conformal_empirical_coverage + 1e-12
            < single_obs.conformal_min_required_coverage
        )
        if conformal_undercovered:
            single_triggers.append("conformal_shift_undercoverage")
            if (
                single_obs.conformal_min_required_coverage is not None
                and single_obs.conformal_empirical_coverage is not None
            ):
                ce_shift_mag = round(
                    max(
                        ce_shift_mag,
                        max(
                            0.0,
                            single_obs.conformal_min_required_coverage
                            - single_obs.conformal_empirical_coverage,
                        ),
                    ),
                    6,
                )
        if single_obs.latency_budget_exceeded:
            single_triggers.append("latency_budget_exceeded")
        if ce_failed or conformal_undercovered:
            return RegimeShiftReport(
                status=RegimeStatus.REGIME_SHIFT_DETECTED,
                regime_shift_detected=True,
                recalibration_required=True,
                shift_index=0,
                shift_measured_at=single_obs.measured_at,
                mean_shift_magnitude=ce_shift_mag,
                variance_ratio=1.0,
                triggers=tuple(single_triggers),
                affected_observation_ids=(single_obs.observation_id,),
            )
        if single_obs.latency_budget_exceeded:
            return RegimeShiftReport(
                status=RegimeStatus.RECALIBRATION_REQUIRED,
                regime_shift_detected=False,
                recalibration_required=True,
                shift_index=0,
                shift_measured_at=single_obs.measured_at,
                mean_shift_magnitude=0.0,
                variance_ratio=1.0,
                triggers=tuple(single_triggers),
                affected_observation_ids=(single_obs.observation_id,),
            )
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

    # 2. Quebra de calibração epistêmica (ECE acima do limiar ou subcobertura conformal sob shift).
    for idx, obs in enumerate(observations):
        if obs.ece > max_ece_threshold:
            if "calibration_ece_break" not in triggers:
                triggers.append("calibration_ece_break")
            if shift_index is None:
                shift_index = idx
            if obs.observation_id not in affected_ids:
                affected_ids.append(obs.observation_id)
        conformal_undercovered = obs.conformal_coverage_passed is False or (
            obs.conformal_empirical_coverage is not None
            and obs.conformal_min_required_coverage is not None
            and obs.conformal_empirical_coverage + 1e-12 < obs.conformal_min_required_coverage
        )
        if conformal_undercovered:
            if "conformal_shift_undercoverage" not in triggers:
                triggers.append("conformal_shift_undercoverage")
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

    # 5. Gate falsificável de eficiência amostral contínua e anti-esquecimento OOD.
    peak_retention = observations[0].proxies.retention
    for idx, obs in enumerate(observations):
        if obs.continual_efficiency is not None:
            evaluated_ce = validate_continual_efficiency_metric(
                obs.continual_efficiency,
                min_sample_efficiency=min_sample_efficiency,
                max_retention_drop=max_retention_drop,
                max_adaptation_interactions=max_adaptation_interactions,
                ood_shift_threshold=ood_shift_threshold,
            )
            if not evaluated_ce.gate_passed:
                for reason in evaluated_ce.failure_reasons:
                    if reason not in triggers:
                        triggers.append(reason)
                if shift_index is None:
                    shift_index = idx
                if obs.observation_id not in affected_ids:
                    affected_ids.append(obs.observation_id)
                max_mean_shift = max(max_mean_shift, evaluated_ce.forgetting_magnitude)

        if idx > 0:
            retention_drop = peak_retention - obs.proxies.retention
            if retention_drop > max_retention_drop + 1e-12:
                if "catastrophic_forgetting_prior_domains" not in triggers:
                    triggers.append("catastrophic_forgetting_prior_domains")
                if shift_index is None:
                    shift_index = idx
                if obs.observation_id not in affected_ids:
                    affected_ids.append(obs.observation_id)
                max_mean_shift = max(max_mean_shift, retention_drop)
            else:
                peak_retention = max(peak_retention, obs.proxies.retention)

    # 6. Violação do orçamento de latência pré-registrado no manifesto F1 (p95_ms / p99_ms).
    for idx, obs in enumerate(observations):
        if obs.latency_budget_exceeded:
            if "latency_budget_exceeded" not in triggers:
                triggers.append("latency_budget_exceeded")
            if shift_index is None:
                shift_index = idx
            if obs.observation_id not in affected_ids:
                affected_ids.append(obs.observation_id)

    has_latency_breach = "latency_budget_exceeded" in triggers
    has_regime_shift = any(trigger != "latency_budget_exceeded" for trigger in triggers)
    if has_regime_shift:
        status = RegimeStatus.REGIME_SHIFT_DETECTED
    elif has_latency_breach:
        status = RegimeStatus.RECALIBRATION_REQUIRED
    else:
        status = RegimeStatus.STABLE
    needs_recalibration = has_regime_shift or has_latency_breach
    return RegimeShiftReport(
        status=status,
        regime_shift_detected=has_regime_shift,
        recalibration_required=needs_recalibration,
        shift_index=shift_index if needs_recalibration else None,
        shift_measured_at=observations[shift_index].measured_at
        if needs_recalibration and shift_index is not None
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


def emit_isoflop_scaling_forecast(
    *,
    manifest: ExperimentManifest,
    ladder_rungs: Sequence[IsoFlopRungSpec],
    target: IsoFlopTargetSpec,
    forecast_id: str,
    issued_at: int,
    valid_until: int,
    confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopScalingForecast:
    """Ajusta a escada IsoFLOP e emite automaticamente o `ForecastRecord` F4 congelado."""
    try:
        return fit_isoflop_scaling_and_emit_forecast(
            manifest=manifest,
            ladder_rungs=ladder_rungs,
            target=target,
            forecast_id=forecast_id,
            issued_at=issued_at,
            valid_until=valid_until,
            confidence_level=confidence_level,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )
    except IsoFlopScalingError as exc:
        raise IsoFlopGateError(
            str(exc),
            reason=exc.reason,
            invariant=exc.invariant or "F0-I08",
        ) from exc


def validate_isoflop_f4_gate(
    *,
    manifest: ExperimentManifest,
    target: IsoFlopTargetSpec,
    ladder_rungs: Sequence[IsoFlopRungSpec],
    frozen_forecast: IsoFlopScalingForecast | None,
    target_run_started_at: int,
    compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
) -> IsoFlopGateDecision:
    """Valida em modo fail-closed o Gate F4 de pré-lançamento IsoFLOP (50M -> 200M -> 500M)."""
    try:
        return evaluate_isoflop_f4_gate(
            manifest=manifest,
            target=target,
            ladder_rungs=ladder_rungs,
            frozen_forecast=frozen_forecast,
            target_run_started_at=target_run_started_at,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )
    except IsoFlopScalingError as exc:
        raise IsoFlopGateError(
            str(exc),
            reason=exc.reason,
            invariant=exc.invariant or "F0-I08",
        ) from exc


def export_frontier_stability_certificate(
    observations: Sequence[EligibleAvcObservation],
    *,
    certificate_id: str,
    release_id: str,
    issued_at: int,
    confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
    min_observations_for_stability: int = DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST,
    require_stable: bool = False,
) -> FrontierStabilityCertificate:
    """Emite de forma determinística o `FrontierStabilityCertificate` completo com digest SHA-256."""
    clean_cert_id = _require_non_empty_str(certificate_id, "certificate_id")
    clean_release_id = _require_non_empty_str(release_id, "release_id")
    if isinstance(issued_at, bool) or not isinstance(issued_at, int) or issued_at < 0:
        raise AvcObservatoryError(
            f"issued_at deve ser inteiro >= 0: {issued_at!r}.",
            reason="invalid_issued_at",
            invariant="F0-I03",
        )
    if (
        isinstance(min_observations_for_stability, bool)
        or not isinstance(min_observations_for_stability, int)
        or min_observations_for_stability < 2
    ):
        raise AvcObservatoryError(
            "min_observations_for_stability deve ser inteiro >= 2.",
            reason="invalid_min_observations_for_stability",
            invariant="F0-I10",
        )
    _z_multiplier(confidence_level)

    series = tuple(observations)
    if not series:
        raise IneligibleObservationError(
            "Nenhuma observação elegível disponível para emitir FrontierStabilityCertificate.",
            reason="no_eligible_observations",
            invariant="F0-I05",
        )
    _assert_strict_causal_order(series)

    window_start_at = series[0].measured_at
    window_end_at = series[-1].measured_at
    if issued_at < window_end_at:
        raise TemporalLeakageError(
            "Timestamp de emissão do certificado anterior à última observação causal "
            f"(issued_at={issued_at} < window_end_at={window_end_at}).",
            reason="certificate_issued_before_latest_observation",
            invariant="F0-I10",
        )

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
        confidence_level=confidence_level,
        observations=series,
        extra_half_width=extra_width,
    )

    backtest: RetrospectiveBacktestReport | None = None
    if len(series) >= 3:
        backtest = run_causal_backtest(
            series,
            min_train_size=2,
            confidence_level=confidence_level,
        )

    reasons: list[str] = []
    if len(series) < min_observations_for_stability:
        reasons.extend(["insufficient_eligible_observations", "recalibration_required"])
    if regime.regime_shift_detected:
        reasons.extend(["regime_shift_detected", "recalibration_required", *regime.triggers])
    elif regime.status is not RegimeStatus.STABLE:
        if regime.status is RegimeStatus.INSUFFICIENT_DATA:
            reasons.append("insufficient_eligible_observations")
        else:
            reasons.append(f"unstable_regime:{regime.status.value}")

    if backtest is None:
        reasons.append("missing_causal_backtest")
    elif not backtest.strictly_causal or backtest.temporal_leakage_detected:
        reasons.append("non_causal_backtest")

    blocking_reasons = tuple(dict.fromkeys(reasons))
    recalibration_required = bool(
        regime.recalibration_required or len(series) < min_observations_for_stability
    )
    stable_for_release = (
        not blocking_reasons
        and regime.status is RegimeStatus.STABLE
        and not regime.regime_shift_detected
        and not recalibration_required
        and backtest is not None
        and backtest.strictly_causal
        and not backtest.temporal_leakage_detected
    )

    if require_stable and not stable_for_release:
        raise AvcObservatoryError(
            f"Certificado de estabilidade da fronteira bloqueado para release '{clean_release_id}': "
            f"{', '.join(blocking_reasons)}.",
            reason="frontier_stability_certificate_not_stable",
            invariant="F0-I05",
        )

    experiment_ids = tuple(dict.fromkeys(obs.experiment_id for obs in series))
    unsigned = FrontierStabilityCertificate(
        certificate_id=clean_cert_id,
        release_id=clean_release_id,
        schema_version=FRONTIER_STABILITY_CERTIFICATE_VERSION,
        observatory_version=AVC_OBSERVATORY_VERSION,
        issued_at=issued_at,
        experiment_ids=experiment_ids,
        observation_ids=tuple(obs.observation_id for obs in series),
        observation_count=len(series),
        window_start_at=window_start_at,
        window_end_at=window_end_at,
        regime_status=regime.status,
        stable_for_release=stable_for_release,
        recalibration_required=recalibration_required,
        current_index=band,
        slope_per_step=round(slope, 6),
        slope_uncertainty=round(slope_se, 6),
        regime_report=regime,
        backtest_summary=backtest,
        max_observed_ece=round(max(obs.ece for obs in series), 6),
        artifact_digests=tuple(obs.artifact_digest for obs in series),
        dependency_root_digests=tuple(obs.dependency_root_digest for obs in series),
        measurement_digests=tuple(obs.measurement_digest for obs in series),
        custody_digests=tuple(obs.custody_digest for obs in series),
        blocking_reasons=blocking_reasons,
        certificate_digest="",
        can_grant_authority=False,
        operational_authority_granted=False,
        global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
        global_agi_validated=False,
    )
    return replace(unsigned, certificate_digest=unsigned.compute_digest())


def verify_frontier_stability_certificate(
    certificate: Any,
    *,
    require_stable: bool = False,
) -> FrontierStabilityCertificate:
    """Verifica em modo fail-closed o digest SHA-256 e os invariantes do `FrontierStabilityCertificate`."""
    if not isinstance(certificate, FrontierStabilityCertificate):
        raise AvcObservatoryError(
            "Artefato deve ser instância válida de FrontierStabilityCertificate.",
            reason="invalid_frontier_stability_certificate",
            invariant="F0-I03",
        )
    if certificate.schema_version != FRONTIER_STABILITY_CERTIFICATE_VERSION:
        raise AvcObservatoryError(
            f"schema_version incompatível no certificado: {certificate.schema_version!r}.",
            reason="unsupported_certificate_schema_version",
            invariant="F0-I03",
        )
    if certificate.observatory_version != AVC_OBSERVATORY_VERSION:
        raise AvcObservatoryError(
            f"observatory_version incompatível no certificado: {certificate.observatory_version!r}.",
            reason="unsupported_observatory_version",
            invariant="F0-I03",
        )
    _require_non_empty_str(certificate.certificate_id, "certificate_id")
    _require_non_empty_str(certificate.release_id, "release_id")

    if (
        isinstance(certificate.observation_count, bool)
        or not isinstance(certificate.observation_count, int)
        or certificate.observation_count <= 0
        or certificate.observation_count != len(certificate.observation_ids)
    ):
        raise AvcObservatoryError(
            "Contagem de observações inconsistente no FrontierStabilityCertificate.",
            reason="invalid_certificate_observation_count",
            invariant="F0-I03",
        )
    if (
        isinstance(certificate.issued_at, bool)
        or not isinstance(certificate.issued_at, int)
        or certificate.issued_at < certificate.window_end_at
        or certificate.window_end_at < certificate.window_start_at
        or certificate.window_start_at < 0
    ):
        raise TemporalLeakageError(
            "Janela temporal ou timestamp de emissão inválido no FrontierStabilityCertificate.",
            reason="invalid_certificate_temporal_window",
            invariant="F0-I10",
        )
    if (
        certificate.global_agi_validated
        or certificate.global_agi_status is not ProtocolVerdictStatus.NOT_DEMONSTRATED
    ):
        raise AvcObservatoryError(
            "FrontierStabilityCertificate não pode declarar validação global de AGI (F0-I02).",
            reason="certificate_cannot_declare_global_agi",
            invariant="F0-I02",
        )
    if certificate.can_grant_authority or certificate.operational_authority_granted:
        raise AvcObservatoryError(
            "FrontierStabilityCertificate não pode conceder autoridade operacional (F0-I07).",
            reason="certificate_cannot_grant_authority",
            invariant="F0-I07",
        )

    digest = certificate.certificate_digest
    if not isinstance(digest, str) or len(digest) != 64 or digest != digest.lower():
        raise AvcObservatoryError(
            "certificate_digest deve ser SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason="invalid_certificate_digest_format",
            invariant="F0-I03",
        )
    try:
        bytes.fromhex(digest)
    except ValueError as exc:
        raise AvcObservatoryError(
            "certificate_digest contém caracteres hexadecimais inválidos.",
            reason="invalid_certificate_digest_format",
            invariant="F0-I03",
        ) from exc

    expected_digest = certificate.compute_digest()
    if digest != expected_digest:
        raise AvcObservatoryError(
            "Adulteração detectada: certificate_digest diverge do SHA-256 canônico recalculado.",
            reason="frontier_stability_certificate_digest_mismatch",
            invariant="F0-I03",
        )

    if certificate.stable_for_release and (
        certificate.regime_status is not RegimeStatus.STABLE
        or certificate.recalibration_required
        or bool(certificate.blocking_reasons)
        or certificate.backtest_summary is None
        or not certificate.backtest_summary.strictly_causal
        or certificate.backtest_summary.temporal_leakage_detected
    ):
        raise AvcObservatoryError(
            "Estado stable_for_release=True inconsistente com regime ou backtest do certificado.",
            reason="inconsistent_certificate_stability_state",
            invariant="F0-I05",
        )

    if require_stable and not certificate.stable_for_release:
        raise AvcObservatoryError(
            f"Certificado '{certificate.certificate_id}' não está estável para release "
            f"({', '.join(certificate.blocking_reasons)}).",
            reason="frontier_stability_certificate_not_stable",
            invariant="F0-I05",
        )

    return certificate


class AvcViabilityObservatory:
    """Observatório fail-closed da Arkhe Viability Curve (Fase F4)."""

    def __init__(
        self,
        *,
        key_registry: EvaluatorKeyRegistry,
        prereg_metric_bindings: Mapping[str, PreregMetricBinding] | None = None,
        breach_sink: Callable[[PreregSchemaBreachEvent], None] | None = None,
        weights: Mapping[str, float] | None = None,
        min_observations_for_forecast: int = DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST,
        confidence_level: float = DEFAULT_CONFIDENCE_LEVEL,
        latency_budget_policy: LatencyBudgetPolicy | None = None,
        min_sample_efficiency: float = DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
        max_retention_drop: float = DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
        max_adaptation_interactions: int = DEFAULT_MAX_ADAPTATION_INTERACTIONS,
        ood_shift_threshold: float = DEFAULT_OOD_SHIFT_THRESHOLD,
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
        raw_bindings = (
            build_default_avc_prereg_metric_bindings()
            if prereg_metric_bindings is None
            else prereg_metric_bindings
        )
        validated_bindings, expected_contract_digest = _validate_prereg_metric_bindings_map(
            raw_bindings
        )
        if latency_budget_policy is not None:
            if not isinstance(latency_budget_policy, LatencyBudgetPolicy):
                raise AvcObservatoryError(
                    "latency_budget_policy deve ser uma instância válida de LatencyBudgetPolicy.",
                    reason="invalid_latency_budget_policy",
                    invariant="F0-I05",
                )
            latency_budget_policy.validate()
        self._min_sample_efficiency = _require_unit_float(
            min_sample_efficiency,
            "min_sample_efficiency",
            error_cls=AvcObservatoryError,
        )
        self._max_retention_drop = _require_unit_float(
            max_retention_drop,
            "max_retention_drop",
            error_cls=AvcObservatoryError,
        )
        self._ood_shift_threshold = _require_unit_float(
            ood_shift_threshold,
            "ood_shift_threshold",
            error_cls=AvcObservatoryError,
        )
        if (
            isinstance(max_adaptation_interactions, bool)
            or not isinstance(max_adaptation_interactions, int)
            or max_adaptation_interactions < 1
        ):
            raise AvcObservatoryError(
                "max_adaptation_interactions deve ser inteiro >= 1.",
                reason="invalid_max_adaptation_interactions",
                invariant="F0-I03",
            )
        self._max_adaptation_interactions = max_adaptation_interactions
        self._key_registry = key_registry
        self._prereg_metric_bindings = validated_bindings
        self._expected_contract_digest = expected_contract_digest
        self._breach_sink = breach_sink
        self._breach_events: list[PreregSchemaBreachEvent] = []
        self._weights = _validate_weights(weights)
        self._min_observations_for_forecast = min_observations_for_forecast
        self._confidence_level = float(confidence_level)
        self._latency_budget_policy = latency_budget_policy
        self._observations: list[EligibleAvcObservation] = []
        self._concentration_aggregator = ConcentrationRegimeAggregator()

    @property
    def concentration_aggregator(self) -> ConcentrationRegimeAggregator:
        """Agregador fail-closed de concentração, `RegimeInstrument` e `ResidualClaimRecord`."""
        return self._concentration_aggregator

    @property
    def concentration_snapshots(self) -> tuple[ConcentrationSnapshot, ...]:
        return self._concentration_aggregator.snapshots

    @property
    def regime_instruments(self) -> tuple[RegimeInstrument, ...]:
        return self._concentration_aggregator.instruments

    @property
    def residual_claims(self) -> tuple[ResidualClaimRecord, ...]:
        return self._concentration_aggregator.residual_claims

    def register_regime_instrument(self, instrument: RegimeInstrument) -> RegimeInstrument:
        """Valida e registra um `RegimeInstrument` no observatório."""
        return self._concentration_aggregator.register_regime_instrument(instrument)

    def record_residual_claim(self, claim: ResidualClaimRecord) -> ResidualClaimRecord:
        """Valida e registra um `ResidualClaimRecord` vinculado a um `RegimeInstrument`."""
        return self._concentration_aggregator.record_residual_claim(claim)

    def ingest_concentration_snapshot(
        self, snapshot: ConcentrationSnapshot
    ) -> ConcentrationSnapshot:
        """Valida e ingere um `ConcentrationSnapshot` (mercado/compute/dados) em ordem causal."""
        return self._concentration_aggregator.ingest_concentration_snapshot(snapshot)

    def aggregate_concentration_regime(
        self, *, as_of: int | None = None
    ) -> ConcentrationRegimeReport:
        """Emite `ConcentrationRegimeReport` canônico a partir do estado validado do observatório."""
        return self._concentration_aggregator.aggregate(as_of=as_of)

    @property
    def latency_budget_policy(self) -> LatencyBudgetPolicy | None:
        return self._latency_budget_policy

    @property
    def observations(self) -> tuple[EligibleAvcObservation, ...]:
        return tuple(self._observations)

    @property
    def prereg_metric_bindings(self) -> Mapping[str, PreregMetricBinding]:
        return dict(self._prereg_metric_bindings)

    @property
    def breach_events(self) -> tuple[PreregSchemaBreachEvent, ...]:
        return tuple(self._breach_events)

    def _record_prereg_breach(self, event: PreregSchemaBreachEvent) -> None:
        self._breach_events.append(event)
        if self._breach_sink is not None:
            self._breach_sink(event)

    def ingest_observation(
        self,
        obs: Any,
        *,
        now: int | None = None,
        active_manifests: Mapping[str, ExperimentManifest] | None = None,
        metric_units: Mapping[str, str] | None = None,
        metric_thresholds: Mapping[str, tuple[float | None, float | None]] | None = None,
    ) -> EligibleAvcObservation:
        eligible = validate_eligible_observation(
            obs,
            key_registry=self._key_registry,
            now=now,
            active_manifests=active_manifests,
            weights=self._weights,
            prereg_metric_bindings=self._prereg_metric_bindings,
            expected_contract_digest=self._expected_contract_digest,
            metric_units=metric_units,
            metric_thresholds=metric_thresholds,
            on_prereg_breach=self._record_prereg_breach,
            latency_budget_policy=self._latency_budget_policy,
            min_sample_efficiency=self._min_sample_efficiency,
            max_retention_drop=self._max_retention_drop,
            max_adaptation_interactions=self._max_adaptation_interactions,
            ood_shift_threshold=self._ood_shift_threshold,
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

    def evaluate_continual_efficiency(
        self,
        observations: Sequence[EligibleAvcObservation] | None = None,
    ) -> ContinualEfficiencyMetric | None:
        """Avalia em modo fail-closed a eficiência amostral contínua e o anti-esquecimento da série."""
        series = self._resolve_observations(observations)
        explicit_metrics = [
            validate_continual_efficiency_metric(
                obs.continual_efficiency,
                min_sample_efficiency=self._min_sample_efficiency,
                max_retention_drop=self._max_retention_drop,
                max_adaptation_interactions=self._max_adaptation_interactions,
                ood_shift_threshold=self._ood_shift_threshold,
            )
            for obs in series
            if obs.continual_efficiency is not None
        ]
        if explicit_metrics:
            failing = [item for item in explicit_metrics if not item.gate_passed]
            if failing:
                return min(
                    failing,
                    key=lambda item: (item.sample_efficiency_score, -item.forgetting_magnitude),
                )
            return explicit_metrics[-1]

        if len(series) < 2:
            return None

        curve = tuple((idx, obs.proxies.transfer_ood) for idx, obs in enumerate(series))
        peak_retention = max(obs.proxies.retention for obs in series[:-1])
        latest_retention = series[-1].proxies.retention
        ood_shift = abs(series[-1].proxies.transfer_ood - series[0].proxies.transfer_ood)
        return compute_continual_efficiency_metric(
            adaptation_curve=curve,
            prior_domain_retention_before=peak_retention,
            prior_domain_retention_after=latest_retention,
            ood_shift_magnitude=ood_shift,
            min_sample_efficiency=self._min_sample_efficiency,
            max_retention_drop=self._max_retention_drop,
            max_adaptation_interactions=self._max_adaptation_interactions,
            ood_shift_threshold=self._ood_shift_threshold,
        )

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
        regime = detect_regime_shift(
            series,
            min_sample_efficiency=self._min_sample_efficiency,
            max_retention_drop=self._max_retention_drop,
            max_adaptation_interactions=self._max_adaptation_interactions,
            ood_shift_threshold=self._ood_shift_threshold,
        )
        continual_metric = self.evaluate_continual_efficiency(series)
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
            continual_efficiency=continual_metric,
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
        latency_budget_check: LatencyBudgetCheckResult | None = None
        if self._latency_budget_policy is not None:
            latency_budget_check = validate_series_latency_budget(
                series,
                policy=self._latency_budget_policy,
            )
        latest = series[-1]
        values = [obs.proxies.composite_index for obs in series]
        regime = detect_regime_shift(
            series,
            min_sample_efficiency=self._min_sample_efficiency,
            max_retention_drop=self._max_retention_drop,
            max_adaptation_interactions=self._max_adaptation_interactions,
            ood_shift_threshold=self._ood_shift_threshold,
        )
        continual_metric = self.evaluate_continual_efficiency(series)
        continual_gate_failed = continual_metric is not None and not continual_metric.gate_passed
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
            reasons.extend(
                [
                    "insufficient_eligible_observations",
                    "recalibration_required",
                    *regime.triggers,
                ]
            )
            if continual_gate_failed and continual_metric is not None:
                for reason in continual_metric.failure_reasons:
                    if reason not in reasons:
                        reasons.append(reason)
        elif regime.regime_shift_detected or regime.recalibration_required or continual_gate_failed:
            admissibility = (
                ForecastAdmissibility.DEGRADED_RECALIBRATION_REQUIRED
                if allow_degraded_on_regime_shift
                else ForecastAdmissibility.BLOCKED_REGIME_SHIFT
            )
            recalibration_required = True
            # Proibido extrapolar silenciosamente sob regime shift, falha de eficiência contínua
            # ou violação de orçamento pré-registrado: ancora no último valor com banda alargada.
            estimate = latest.proxies.composite_index
            dispersion = _sample_std(values)
            forgetting_penalty = (
                continual_metric.forgetting_magnitude if continual_metric is not None else 0.0
            )
            extra_shift = max(regime.mean_shift_magnitude, forgetting_penalty)
            se_wide = max(dispersion, extra_shift, 0.10)
            band = _build_uncertainty_band(
                estimate=estimate,
                std_error=se_wide,
                dispersion=dispersion,
                confidence_level=self._confidence_level,
                observations=series,
                extra_half_width=extra_shift,
            )
            if regime.regime_shift_detected:
                reasons.append("regime_shift_detected")
            reasons.extend(
                [
                    "recalibration_required",
                    "silent_extrapolation_blocked",
                    *regime.triggers,
                ]
            )
            if continual_gate_failed and continual_metric is not None:
                for reason in continual_metric.failure_reasons:
                    if reason not in reasons:
                        reasons.append(reason)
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

        effective_regime_status = (
            RegimeStatus.REGIME_SHIFT_DETECTED
            if (regime.regime_shift_detected or continual_gate_failed)
            else regime.status
        )

        return AvcConditionalForecast(
            observatory_version=AVC_OBSERVATORY_VERSION,
            forecast_record=f1_forecast,
            admissibility=admissibility,
            regime_status=effective_regime_status,
            recalibration_required=recalibration_required,
            uncertainty=band,
            conditional_assumptions=clean_assumptions,
            declared_scope=clean_scope,
            valid_from=issued_at,
            valid_until=valid_until,
            backtest_summary=backtest,
            continual_efficiency=continual_metric,
            artifact_kind=ArtifactKind.FORECAST.value,
            evidence_class="conditional_forecast_not_evidence",
            counts_as_evidence=False,
            can_trigger_promotion=False,
            can_grant_authority=False,
            operational_authority_granted=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            reasons=tuple(reasons),
            latency_budget_check=latency_budget_check,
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

    def emit_isoflop_scaling_forecast(
        self,
        *,
        manifest: ExperimentManifest,
        ladder_rungs: Sequence[IsoFlopRungSpec],
        target: IsoFlopTargetSpec,
        forecast_id: str,
        issued_at: int,
        valid_until: int,
        compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
    ) -> IsoFlopScalingForecast:
        """Emite `ForecastRecord` F4 congelado via ajustador determinístico IsoFLOP."""
        return emit_isoflop_scaling_forecast(
            manifest=manifest,
            ladder_rungs=ladder_rungs,
            target=target,
            forecast_id=forecast_id,
            issued_at=issued_at,
            valid_until=valid_until,
            confidence_level=self._confidence_level,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )

    def validate_isoflop_f4_gate(
        self,
        *,
        manifest: ExperimentManifest,
        target: IsoFlopTargetSpec,
        ladder_rungs: Sequence[IsoFlopRungSpec],
        frozen_forecast: IsoFlopScalingForecast | None,
        target_run_started_at: int,
        compute_consistency_tolerance: float = DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE,
    ) -> IsoFlopGateDecision:
        """Aplica o Gate F4 fail-closed exigindo escada 50M -> 200M -> 500M e forecast congelado."""
        return validate_isoflop_f4_gate(
            manifest=manifest,
            target=target,
            ladder_rungs=ladder_rungs,
            frozen_forecast=frozen_forecast,
            target_run_started_at=target_run_started_at,
            compute_consistency_tolerance=compute_consistency_tolerance,
        )

    def export_frontier_stability_certificate(
        self,
        *,
        certificate_id: str,
        release_id: str,
        issued_at: int,
        observations: Sequence[EligibleAvcObservation] | None = None,
        require_stable: bool = False,
    ) -> FrontierStabilityCertificate:
        """Emite `FrontierStabilityCertificate` determinístico com digest SHA-256 para gate de release."""
        series = self._resolve_observations(observations)
        return export_frontier_stability_certificate(
            series,
            certificate_id=certificate_id,
            release_id=release_id,
            issued_at=issued_at,
            confidence_level=self._confidence_level,
            min_observations_for_stability=self._min_observations_for_forecast,
            require_stable=require_stable,
        )


def _require_isoflop_str(value: Any, field_name: str) -> str:
    return _require_non_empty_str(value, field_name, error_cls=IsoFlopPreregistrationError)


def _require_isoflop_hex(value: Any, length: int, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != length or value != value.lower():
        raise IsoFlopPreregistrationError(
            f"Campo '{field_name}' deve ser hexadecimal minúsculo de {length} caracteres.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise IsoFlopPreregistrationError(
            f"Campo '{field_name}' contém bytes hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        ) from exc
    return value


def _require_isoflop_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise IsoFlopPreregistrationError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_isoflop_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise IsoFlopPreregistrationError(
            f"Campo inteiro '{field_name}' deve ser >= 0: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return int(value)


def _require_isoflop_pos_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IsoFlopPreregistrationError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise IsoFlopPreregistrationError(
            f"Campo numérico '{field_name}' deve ser finito e estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return fval


def _validate_isoflop_forecast_record(forecast: Any) -> ForecastRecord:
    if not isinstance(forecast, ForecastRecord):
        raise IsoFlopPreregistrationError(
            "Escada IsoFLOP exige ForecastRecord F4 válido.",
            reason="missing_forecast_record",
            invariant="F0-I08",
        )
    if forecast.kind != ArtifactKind.FORECAST.value:
        raise IsoFlopPreregistrationError(
            f"ForecastRecord exige kind='forecast', recebido {forecast.kind!r}.",
            reason="invalid_forecast_kind",
            invariant="F0-I08",
        )
    _require_isoflop_str(forecast.forecast_id, "forecast_id")
    _require_isoflop_str(forecast.experiment_id, "experiment_id")
    _require_isoflop_hex(forecast.dependency_root_digest, 64, "dependency_root_digest")
    _require_isoflop_str(forecast.predicted_metric, "predicted_metric")
    _require_isoflop_str(forecast.horizon_label, "horizon_label")
    _require_isoflop_non_neg_int(forecast.issued_at, "forecast.issued_at")
    if (
        isinstance(forecast.predicted_value, bool)
        or not isinstance(forecast.predicted_value, (int, float))
        or not math.isfinite(float(forecast.predicted_value))
    ):
        raise IsoFlopPreregistrationError(
            f"predicted_value do ForecastRecord deve ser finito: {forecast.predicted_value!r}.",
            reason="invalid_forecast_predicted_value",
            invariant="F0-I08",
        )
    if (
        not isinstance(forecast.confidence_interval, tuple)
        or len(forecast.confidence_interval) != 2
    ):
        raise IsoFlopPreregistrationError(
            "confidence_interval do ForecastRecord deve ser tupla (low, high).",
            reason="invalid_forecast_confidence_interval",
            invariant="F0-I08",
        )
    ci_low, ci_high = forecast.confidence_interval
    if (
        isinstance(ci_low, bool)
        or isinstance(ci_high, bool)
        or not isinstance(ci_low, (int, float))
        or not isinstance(ci_high, (int, float))
        or not math.isfinite(float(ci_low))
        or not math.isfinite(float(ci_high))
        or float(ci_low) > float(ci_high)
    ):
        raise IsoFlopPreregistrationError(
            f"confidence_interval inválido no ForecastRecord: {forecast.confidence_interval!r}.",
            reason="invalid_forecast_confidence_interval",
            invariant="F0-I08",
        )
    return forecast


def _verify_signed_isoflop_exception(
    exception: SignedIsoFlopException,
    *,
    expected_experiment_hash: str,
    expected_forecast_id: str,
    key_registry: EvaluatorKeyRegistry | None,
) -> SignedIsoFlopException:
    if not isinstance(exception, SignedIsoFlopException):
        raise IsoFlopPreregistrationError(
            "Exceção IsoFLOP deve ser instância válida de SignedIsoFlopException.",
            reason="invalid_signed_exception",
            invariant="F0-I08",
        )
    payload = exception.canonical_signing_payload()
    if payload["experiment_hash"] != expected_experiment_hash:
        raise IsoFlopPreregistrationError(
            "experiment_hash da exceção assinada diverge da especificação IsoFLOP.",
            reason="signed_exception_experiment_hash_mismatch",
            invariant="F0-I03",
        )
    if payload["forecast_id"] != expected_forecast_id:
        raise IsoFlopPreregistrationError(
            "forecast_id da exceção assinada diverge da especificação IsoFLOP.",
            reason="signed_exception_forecast_id_mismatch",
            invariant="F0-I03",
        )
    if not isinstance(key_registry, EvaluatorKeyRegistry) or not key_registry.trusted_pubkeys:
        raise IsoFlopPreregistrationError(
            "EvaluatorKeyRegistry com chaves confiáveis é obrigatório para validar exceção assinada.",
            reason="missing_key_registry_for_signed_exception",
            invariant="F0-I05",
        )
    sig_hex = _require_isoflop_hex(exception.signature_hex, 128, "signed_exception.signature_hex")
    sig_bytes = bytes.fromhex(sig_hex)
    message = ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN + canonical_json_bytes(payload)
    for pub_hex in sorted(key_registry.trusted_pubkeys):
        if key_registry.is_revoked(pub_hex):
            continue
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        try:
            pub.verify(sig_bytes, message)
            return exception
        except InvalidSignature:
            continue
    raise IsoFlopPreregistrationError(
        "Assinatura Ed25519 da exceção IsoFLOP inválida ou chave não confiável.",
        reason="invalid_signed_exception_signature",
        invariant="F0-I05",
    )


def _fit_isoflop_log_log_curve(
    points: Sequence[IsoFlopLadderPoint],
    *,
    target_flop_budget: float,
) -> tuple[float, float, float, float]:
    """Delega ajuste da curva IsoFLOP log-log ao ajustador canônico `isoflop_scaling_fitter`."""
    ordered = sorted(points, key=lambda pt: (pt.param_count, pt.flop_budget))
    try:
        return fit_log_log_loss_curve(
            [float(pt.flop_budget) for pt in ordered],
            [float(pt.validation_loss) for pt in ordered],
            target_flop_budget=target_flop_budget,
        )
    except IsoFlopScalingError as exc:
        mapped_reason = (
            "degenerate_isoflop_curve"
            if exc.reason in {"degenerate_compute_grid", "insufficient_isoflop_rungs"}
            else exc.reason
        )
        raise IsoFlopPreregistrationError(
            str(exc),
            reason=mapped_reason,
            invariant=exc.invariant or "F0-I08",
        ) from exc


@dataclass(frozen=True)
class IsoFlopLadderPoint:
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
        params = _require_isoflop_pos_int(self.param_count, "param_count")
        tokens = _require_isoflop_pos_int(self.token_count, "token_count")
        return tokens / float(params)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística deste ponto IsoFLOP."""
        rung_label = _require_isoflop_str(self.rung_label, "rung_label")
        param_count = _require_isoflop_pos_int(self.param_count, "param_count")
        token_count = _require_isoflop_pos_int(self.token_count, "token_count")
        flop_budget = _require_isoflop_pos_float(self.flop_budget, "flop_budget")
        validation_loss = _require_isoflop_pos_float(self.validation_loss, "validation_loss")
        experiment_hash = _require_isoflop_hex(self.experiment_hash, 64, "point.experiment_hash")
        recorded_at = _require_isoflop_non_neg_int(self.recorded_at, "recorded_at")
        active_params: int | None = None
        if self.active_param_count is not None:
            active_params = _require_isoflop_pos_int(self.active_param_count, "active_param_count")
            if active_params > param_count:
                raise IsoFlopPreregistrationError(
                    f"active_param_count ({active_params}) não pode exceder param_count ({param_count}).",
                    reason="invalid_point_active_param_count",
                    invariant="F0-I03",
                )
        return {
            "active_param_count": active_params,
            "experiment_hash": experiment_hash,
            "flop_budget": flop_budget,
            "param_count": param_count,
            "recorded_at": recorded_at,
            "rung_label": rung_label,
            "token_count": token_count,
            "validation_loss": round(validation_loss, 6),
        }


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
        return {
            "approved_by": _require_isoflop_str(self.approved_by, "approved_by"),
            "exception_id": _require_isoflop_str(self.exception_id, "exception_id"),
            "experiment_hash": _require_isoflop_hex(
                self.experiment_hash, 64, "signed_exception.experiment_hash"
            ),
            "forecast_id": _require_isoflop_str(self.forecast_id, "signed_exception.forecast_id"),
            "issued_at": _require_isoflop_non_neg_int(self.issued_at, "signed_exception.issued_at"),
            "justification": _require_isoflop_str(self.justification, "justification"),
        }


@dataclass(frozen=True)
class IsoFlopLadderSpec:
    """Especificação fail-closed da escada IsoFLOP (50M -> 200M -> 500M -> 1B–8B/70B+)."""

    ladder_id: str
    experiment_hash: str
    forecast_id: str
    target_total_params: int
    target_tokens: int
    target_flop_budget: float | None
    points: tuple[IsoFlopLadderPoint, ...]
    target_active_params: int | None = None
    forecast_frozen_at: int | None = None
    signed_exception: SignedIsoFlopException | None = None
    schema_version: str = ISOFLOP_PREREGISTRATION_SCHEMA_VERSION

    @property
    def target_tokens_per_param(self) -> float:
        """Razão tokens/parâmetro planejada para o treino alvo."""
        params = _require_isoflop_pos_int(self.target_total_params, "target_total_params")
        tokens = _require_isoflop_pos_int(self.target_tokens, "target_tokens")
        return tokens / float(params)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da especificação IsoFLOP."""
        if self.schema_version != ISOFLOP_PREREGISTRATION_SCHEMA_VERSION:
            raise IsoFlopPreregistrationError(
                f"schema_version IsoFLOP incompatível: {self.schema_version!r}.",
                reason="unsupported_isoflop_schema_version",
                invariant="F0-I03",
            )
        ladder_id = _require_isoflop_str(self.ladder_id, "ladder_id")
        experiment_hash = _require_isoflop_hex(self.experiment_hash, 64, "experiment_hash")
        forecast_id = _require_isoflop_str(self.forecast_id, "forecast_id")
        target_total_params = _require_isoflop_pos_int(
            self.target_total_params, "target_total_params"
        )
        target_tokens = _require_isoflop_pos_int(self.target_tokens, "target_tokens")

        target_flop_budget: float | None = None
        if self.target_flop_budget is not None:
            target_flop_budget = _require_isoflop_pos_float(
                self.target_flop_budget, "target_flop_budget"
            )

        target_active_params: int | None = None
        if self.target_active_params is not None:
            target_active_params = _require_isoflop_pos_int(
                self.target_active_params, "target_active_params"
            )
            if target_active_params > target_total_params:
                raise IsoFlopPreregistrationError(
                    f"target_active_params ({target_active_params}) não pode exceder "
                    f"target_total_params ({target_total_params}).",
                    reason="invalid_target_active_params",
                    invariant="F0-I03",
                )

        forecast_frozen_at: int | None = None
        if self.forecast_frozen_at is not None:
            forecast_frozen_at = _require_isoflop_non_neg_int(
                self.forecast_frozen_at, "forecast_frozen_at"
            )

        if isinstance(self.points, (str, bytes)) or not isinstance(self.points, Sequence):
            raise IsoFlopPreregistrationError(
                "points deve ser sequência de IsoFlopLadderPoint.",
                reason="invalid_isoflop_points",
                invariant="F0-I03",
            )
        canonical_points: list[dict[str, Any]] = []
        for pt in self.points:
            if not isinstance(pt, IsoFlopLadderPoint):
                raise IsoFlopPreregistrationError(
                    "Cada ponto da escada deve ser instância válida de IsoFlopLadderPoint.",
                    reason="invalid_isoflop_point_type",
                    invariant="F0-I03",
                )
            canonical_points.append(pt.to_canonical_dict())
        canonical_points.sort(
            key=lambda item: (item["param_count"], item["flop_budget"], item["rung_label"])
        )

        signed_exc_dict: dict[str, Any] | None = None
        if self.signed_exception is not None:
            if not isinstance(self.signed_exception, SignedIsoFlopException):
                raise IsoFlopPreregistrationError(
                    "signed_exception deve ser SignedIsoFlopException válido.",
                    reason="invalid_signed_exception",
                    invariant="F0-I03",
                )
            signed_exc_dict = dict(self.signed_exception.canonical_signing_payload())
            signed_exc_dict["signature_hex"] = _require_isoflop_hex(
                self.signed_exception.signature_hex, 128, "signed_exception.signature_hex"
            )

        return {
            "experiment_hash": experiment_hash,
            "forecast_frozen_at": forecast_frozen_at,
            "forecast_id": forecast_id,
            "ladder_id": ladder_id,
            "points": canonical_points,
            "schema_version": self.schema_version,
            "signed_exception": signed_exc_dict,
            "target_active_params": target_active_params,
            "target_flop_budget": target_flop_budget,
            "target_tokens": target_tokens,
            "target_total_params": target_total_params,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico da especificação IsoFLOP pré-registrada."""
        return sha256_canonical(self.to_canonical_dict())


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
    priv_hex = _require_isoflop_hex(
        signer_private_key_hex.strip().lower(), 64, "signer_private_key_hex"
    )
    unsigned = SignedIsoFlopException(
        exception_id=_require_isoflop_str(exception_id, "exception_id"),
        experiment_hash=_require_isoflop_hex(experiment_hash, 64, "experiment_hash"),
        forecast_id=_require_isoflop_str(forecast_id, "forecast_id"),
        justification=_require_isoflop_str(justification, "justification"),
        approved_by=_require_isoflop_str(approved_by, "approved_by"),
        issued_at=_require_isoflop_non_neg_int(issued_at, "issued_at"),
        signature_hex="00" * 64,
    )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    message = ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN + canonical_json_bytes(
        unsigned.canonical_signing_payload()
    )
    signature_hex = priv.sign(message).hex()
    return replace(unsigned, signature_hex=signature_hex)


def validate_isoflop_preregistration(
    spec: IsoFlopLadderSpec,
    forecast: ForecastRecord,
    *,
    launch_at: int,
    manifest: ExperimentManifest | None = None,
    key_registry: EvaluatorKeyRegistry | None = None,
) -> IsoFlopPreregistrationGateResult:
    """Valida em modo fail-closed a escada IsoFLOP pré-registrada antes do treino alvo."""
    if not isinstance(spec, IsoFlopLadderSpec):
        raise IsoFlopPreregistrationError(
            "Especificação IsoFLOP deve ser instância válida de IsoFlopLadderSpec.",
            reason="invalid_isoflop_ladder_spec",
            invariant="F0-I03",
        )
    valid_forecast = _validate_isoflop_forecast_record(forecast)
    launch_ts = _require_isoflop_non_neg_int(launch_at, "launch_at")

    canonical_spec = spec.to_canonical_dict()
    spec_digest = sha256_canonical(canonical_spec)

    if canonical_spec["forecast_id"] != valid_forecast.forecast_id:
        raise IsoFlopPreregistrationError(
            f"forecast_id da escada ({canonical_spec['forecast_id']!r}) diverge do "
            f"ForecastRecord ({valid_forecast.forecast_id!r}).",
            reason="forecast_id_mismatch",
            invariant="F0-I08",
        )

    if manifest is not None:
        if not isinstance(manifest, ExperimentManifest):
            raise IsoFlopPreregistrationError(
                "ExperimentManifest F1 válido é obrigatório quando informado.",
                reason="invalid_f1_manifest",
                invariant="F0-I03",
            )
        try:
            manifest.validate()
        except ExperimentContractError as exc:
            raise IsoFlopPreregistrationError(
                f"ExperimentManifest F1 inválido: {exc}",
                reason=exc.reason,
                invariant=exc.invariant or "F0-I03",
            ) from exc
        expected_exp_hash = manifest.experiment_hash()
        if canonical_spec["experiment_hash"] != expected_exp_hash:
            raise IsoFlopPreregistrationError(
                "experiment_hash da escada IsoFLOP diverge do ExperimentManifest F1.",
                reason="experiment_hash_mismatch",
                invariant="F0-I06",
            )
        if valid_forecast.experiment_id != manifest.experiment_id:
            raise IsoFlopPreregistrationError(
                "ForecastRecord pertence a outro experiment_id F1.",
                reason="forecast_experiment_id_mismatch",
                invariant="F0-I06",
            )
        if valid_forecast.dependency_root_digest != manifest.dependency_graph().root_digest():
            raise IsoFlopPreregistrationError(
                "dependency_root_digest do ForecastRecord diverge do ExperimentManifest F1.",
                reason="forecast_dependency_root_mismatch",
                invariant="F0-I06",
            )

    frozen_at = canonical_spec["forecast_frozen_at"]
    if frozen_at is None or frozen_at < valid_forecast.issued_at or frozen_at >= launch_ts:
        raise IsoFlopPreregistrationError(
            "ForecastRecord F4 deve estar congelado estritamente antes da execução do treino alvo "
            f"(issued_at={valid_forecast.issued_at}, frozen_at={frozen_at}, launch_at={launch_ts}).",
            reason="forecast_not_frozen_before_execution",
            invariant="F0-I10",
        )

    for pt in spec.points:
        if pt.recorded_at > frozen_at:
            raise IsoFlopPreregistrationError(
                f"Ponto IsoFLOP '{pt.rung_label}' registrado após o congelamento do forecast "
                f"(recorded_at={pt.recorded_at} > frozen_at={frozen_at}).",
                reason="isoflop_point_recorded_after_freeze",
                invariant="F0-I10",
            )

    present_rung_scales_m = {
        pt.param_count // 1_000_000
        for pt in spec.points
        if pt.param_count % 1_000_000 == 0 and pt.param_count >= 1_000_000
    }
    try:
        validate_required_ladder_scales_m(
            present_rung_scales_m,
            required_scales_m=REQUIRED_ISOFLOP_LADDER_SCALES_M,
        )
    except IsoFlopScalingError as exc:
        raise IsoFlopPreregistrationError(
            str(exc),
            reason="missing_isoflop_reference_rungs",
            invariant="F0-I08",
        ) from exc

    target_total_params = canonical_spec["target_total_params"]
    target_tokens = canonical_spec["target_tokens"]
    if target_total_params < ISOFLOP_LOCAL_FIRST_MIN_PARAMS:
        raise IsoFlopPreregistrationError(
            f"Treino alvo ({target_total_params} params) deve ser >= 1B após o degrau de 500M.",
            reason="target_scale_below_1b_ladder",
            invariant="F0-I03",
        )

    target_active_params = canonical_spec["target_active_params"]
    target_flop_budget = canonical_spec["target_flop_budget"]
    if target_total_params >= ISOFLOP_FRONTIER_MIN_PARAMS:
        if target_active_params is None:
            raise IsoFlopPreregistrationError(
                "Alvos 30B–70B+ exigem declaração explícita de target_active_params vs. target_total_params.",
                reason="missing_frontier_active_params",
                invariant="F0-I03",
            )
        if target_flop_budget is None:
            raise IsoFlopPreregistrationError(
                "Alvos 30B–70B+ exigem orçamento FLOP pré-registrado (target_flop_budget) antes do treino.",
                reason="missing_frontier_flop_budget",
                invariant="F0-I03",
            )
    elif target_flop_budget is None:
        raise IsoFlopPreregistrationError(
            "Orçamento FLOP pré-registrado (target_flop_budget) é obrigatório para extrapolação IsoFLOP.",
            reason="missing_target_flop_budget",
            invariant="F0-I03",
        )

    max_rung_flop = max(pt.flop_budget for pt in spec.points)
    if target_flop_budget <= max_rung_flop:
        raise IsoFlopPreregistrationError(
            f"target_flop_budget ({target_flop_budget:.3e}) deve exceder o maior orçamento FLOP "
            f"dos degraus de referência ({max_rung_flop:.3e}).",
            reason="target_flop_budget_not_above_rungs",
            invariant="F0-I08",
        )

    curve_intercept, curve_slope, curve_r_squared, extrapolated_loss = _fit_isoflop_log_log_curve(
        spec.points,
        target_flop_budget=target_flop_budget,
    )

    tokens_per_param = round(target_tokens / float(target_total_params), 6)
    signed_exception_id: str | None = None
    reasons: list[str] = [
        "isoflop_reference_ladder_50m_200m_500m_verified",
        "forecast_frozen_before_execution",
        "conditional_forecast_not_demonstrated_evidence",
    ]

    if ISOFLOP_LOCAL_FIRST_MIN_PARAMS <= target_total_params <= ISOFLOP_LOCAL_FIRST_MAX_PARAMS:
        if tokens_per_param < ISOFLOP_INFERENCE_OPTIMAL_MIN_TOKENS_PER_PARAM:
            if spec.signed_exception is None:
                raise IsoFlopPreregistrationError(
                    f"Alvo 1B–8B com {tokens_per_param:.2f} tokens/parâmetro viola regime "
                    f"inference-optimal obrigatório (>= {ISOFLOP_INFERENCE_OPTIMAL_MIN_TOKENS_PER_PARAM:.1f} "
                    "tokens/param; faixa alvo 100–250+); alvos puramente Chinchilla (~20 tok/param) "
                    "exigem justificativa de exceção assinada.",
                    reason="inference_optimal_tokens_per_param_violation",
                    invariant="F0-I08",
                )
            verified_exc = _verify_signed_isoflop_exception(
                spec.signed_exception,
                expected_experiment_hash=canonical_spec["experiment_hash"],
                expected_forecast_id=valid_forecast.forecast_id,
                key_registry=key_registry,
            )
            regime = "chinchilla_signed_exception"
            signed_exception_id = verified_exc.exception_id
            reasons.append("chinchilla_exception_signature_verified")
        else:
            regime = "inference_optimal"
            reasons.append("inference_optimal_regime_verified")
    elif target_total_params >= ISOFLOP_FRONTIER_MIN_PARAMS:
        regime = "frontier_moe_preregistered"
        reasons.append("frontier_active_vs_total_and_flop_budget_verified")
    else:
        regime = "scaled_target_preregistered"

    effective_active_params = (
        target_active_params if target_active_params is not None else target_total_params
    )
    verified_rungs_m = tuple(sorted({pt.param_count // 1_000_000 for pt in spec.points}))

    return IsoFlopPreregistrationGateResult(
        approved=True,
        ladder_id=canonical_spec["ladder_id"],
        experiment_hash=canonical_spec["experiment_hash"],
        forecast_id=valid_forecast.forecast_id,
        forecast_record=valid_forecast,
        forecast_frozen_at=frozen_at,
        launch_at=launch_ts,
        verified_rungs_m=verified_rungs_m,
        target_total_params=target_total_params,
        target_active_params=effective_active_params,
        target_tokens=target_tokens,
        target_tokens_per_param=tokens_per_param,
        target_flop_budget=target_flop_budget,
        regime=regime,
        curve_intercept=curve_intercept,
        curve_slope=curve_slope,
        curve_r_squared=curve_r_squared,
        extrapolated_target_loss=extrapolated_loss,
        spec_digest=spec_digest,
        signed_exception_id=signed_exception_id,
        counts_as_evidence=False,
        global_agi_validated=False,
        reasons=tuple(reasons),
    )


class IsoFlopPreregistrationLadder:
    """Registro congelável e gate fail-closed para progressão IsoFLOP 50M -> 200M -> 500M -> alvo."""

    def __init__(self, *, key_registry: EvaluatorKeyRegistry | None = None) -> None:
        self._key_registry = key_registry
        self._records: dict[str, tuple[IsoFlopLadderSpec, ForecastRecord, int, str]] = {}

    def register_preregistration(
        self,
        spec: IsoFlopLadderSpec,
        forecast: ForecastRecord,
        *,
        manifest: ExperimentManifest | None = None,
        frozen_at: int | None = None,
    ) -> str:
        """Congela e registra uma previsão IsoFLOP F4 vinculada a `experiment_hash` F1."""
        if not isinstance(spec, IsoFlopLadderSpec):
            raise IsoFlopPreregistrationError(
                "Especificação IsoFLOP deve ser instância válida de IsoFlopLadderSpec.",
                reason="invalid_isoflop_ladder_spec",
                invariant="F0-I03",
            )
        valid_forecast = _validate_isoflop_forecast_record(forecast)
        effective_frozen_at = frozen_at if frozen_at is not None else spec.forecast_frozen_at
        if effective_frozen_at is None:
            raise IsoFlopPreregistrationError(
                "Timestamp de congelamento (frozen_at) é obrigatório para registrar a escada IsoFLOP.",
                reason="missing_forecast_frozen_at",
                invariant="F0-I10",
            )
        frozen_ts = _require_isoflop_non_neg_int(effective_frozen_at, "frozen_at")
        if frozen_ts < valid_forecast.issued_at:
            raise IsoFlopPreregistrationError(
                "frozen_at não pode ser anterior a ForecastRecord.issued_at.",
                reason="invalid_forecast_freeze_timestamp",
                invariant="F0-I10",
            )
        frozen_spec = replace(spec, forecast_frozen_at=frozen_ts)
        canonical_spec = frozen_spec.to_canonical_dict()
        if canonical_spec["forecast_id"] != valid_forecast.forecast_id:
            raise IsoFlopPreregistrationError(
                "forecast_id da escada diverge do ForecastRecord fornecido.",
                reason="forecast_id_mismatch",
                invariant="F0-I08",
            )
        if manifest is not None:
            if not isinstance(manifest, ExperimentManifest):
                raise IsoFlopPreregistrationError(
                    "ExperimentManifest F1 válido é obrigatório quando informado.",
                    reason="invalid_f1_manifest",
                    invariant="F0-I03",
                )
            manifest.validate()
            if canonical_spec["experiment_hash"] != manifest.experiment_hash():
                raise IsoFlopPreregistrationError(
                    "experiment_hash da escada diverge do ExperimentManifest F1.",
                    reason="experiment_hash_mismatch",
                    invariant="F0-I06",
                )
            if valid_forecast.experiment_id != manifest.experiment_id:
                raise IsoFlopPreregistrationError(
                    "ForecastRecord pertence a outro experiment_id F1.",
                    reason="forecast_experiment_id_mismatch",
                    invariant="F0-I06",
                )
            if valid_forecast.dependency_root_digest != manifest.dependency_graph().root_digest():
                raise IsoFlopPreregistrationError(
                    "dependency_root_digest do ForecastRecord diverge do ExperimentManifest F1.",
                    reason="forecast_dependency_root_mismatch",
                    invariant="F0-I06",
                )
        if valid_forecast.forecast_id in self._records:
            raise IsoFlopPreregistrationError(
                f"ForecastRecord '{valid_forecast.forecast_id}' já está congelado no registro IsoFLOP.",
                reason="duplicate_preregistered_forecast_id",
                invariant="F0-I10",
            )
        spec_digest = frozen_spec.canonical_digest()
        self._records[valid_forecast.forecast_id] = (
            frozen_spec,
            valid_forecast,
            frozen_ts,
            spec_digest,
        )
        return spec_digest

    def get_preregistration(
        self, forecast_id: str
    ) -> tuple[IsoFlopLadderSpec, ForecastRecord, int]:
        """Recupera especificação, `ForecastRecord` F4 e timestamp de congelamento registrados."""
        clean_id = _require_isoflop_str(forecast_id, "forecast_id")
        if clean_id not in self._records:
            raise IsoFlopPreregistrationError(
                f"Previsão IsoFLOP '{clean_id}' não encontrada no registro congelado.",
                reason="unknown_preregistered_forecast",
                invariant="F0-I08",
            )
        spec, forecast, frozen_ts, _digest = self._records[clean_id]
        return spec, forecast, frozen_ts

    def authorize_target_launch(
        self,
        spec: IsoFlopLadderSpec,
        forecast: ForecastRecord,
        *,
        launch_at: int,
        manifest: ExperimentManifest | None = None,
    ) -> IsoFlopPreregistrationGateResult:
        """Autoriza ou bloqueia em modo fail-closed o disparo do treino alvo."""
        valid_forecast = _validate_isoflop_forecast_record(forecast)
        effective_spec = spec
        if valid_forecast.forecast_id in self._records:
            reg_spec, reg_forecast, _reg_frozen_at, reg_digest = self._records[
                valid_forecast.forecast_id
            ]
            if not isinstance(spec, IsoFlopLadderSpec):
                raise IsoFlopPreregistrationError(
                    "Especificação IsoFLOP deve ser instância válida de IsoFlopLadderSpec.",
                    reason="invalid_isoflop_ladder_spec",
                    invariant="F0-I03",
                )
            if spec.canonical_digest() != reg_digest or valid_forecast != reg_forecast:
                raise IsoFlopPreregistrationError(
                    "Especificação ou ForecastRecord adulterado após congelamento pré-registrado.",
                    reason="preregistered_forecast_tampered",
                    invariant="F0-I10",
                )
            effective_spec = reg_spec
        return validate_isoflop_preregistration(
            effective_spec,
            valid_forecast,
            launch_at=launch_at,
            manifest=manifest,
            key_registry=self._key_registry,
        )

    def score_extrapolation_error(
        self,
        forecast_id: str,
        *,
        observed_loss: float,
    ) -> dict[str, float]:
        """Pontua erro de extrapolação contra o `ForecastRecord` F4 congelado."""
        _spec, forecast, _frozen_ts = self.get_preregistration(forecast_id)
        observed = _require_isoflop_pos_float(observed_loss, "observed_loss")
        predicted = float(forecast.predicted_value)
        abs_error = abs(observed - predicted)
        rel_error = abs_error / max(abs(observed), 1e-12)
        ci_low, ci_high = forecast.confidence_interval
        return {
            "absolute_error": round(abs_error, 6),
            "observed_loss": round(observed, 6),
            "predicted_loss": round(predicted, 6),
            "relative_error": round(rel_error, 6),
            "within_confidence_interval": 1.0 if ci_low <= observed <= ci_high else 0.0,
        }


__all__ = [
    "AVC_OBSERVATORY_VERSION",
    "CONCENTRATION_OBSERVATORY_SCHEMA_VERSION",
    "CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION",
    "DEFAULT_AVC_PREREG_CONTRACT_DIGEST",
    "DEFAULT_CALIBRATION_ECE_BREAK_THRESHOLD",
    "DEFAULT_COMPUTE_CONSISTENCY_TOLERANCE",
    "DEFAULT_CONFIDENCE_LEVEL",
    "DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD",
    "DEFAULT_ISOFLOP_MAX_PREDICTION_ERROR_PCT",
    "DEFAULT_MAX_ADAPTATION_INTERACTIONS",
    "DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP",
    "DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY",
    "DEFAULT_MIN_OBSERVATIONS_FOR_FORECAST",
    "DEFAULT_OOD_SHIFT_THRESHOLD",
    "DEFAULT_PROXY_WEIGHTS",
    "DEFAULT_REGIME_MEAN_SHIFT_THRESHOLD",
    "DEFAULT_REGIME_VARIANCE_RATIO_THRESHOLD",
    "DEFAULT_REGIME_Z_SCORE_THRESHOLD",
    "DEFAULT_SHARE_SUM_TOLERANCE",
    "FORBIDDEN_FORECAST_USES",
    "FRONTIER_STABILITY_CERTIFICATE_VERSION",
    "ISOFLOP_EMPIRICAL_REPORT_VERSION",
    "ISOFLOP_EXCEPTION_SIGNATURE_DOMAIN",
    "ISOFLOP_FRONTIER_MIN_PARAMS",
    "ISOFLOP_INFERENCE_OPTIMAL_MIN_TOKENS_PER_PARAM",
    "ISOFLOP_INFERENCE_OPTIMAL_RECOMMENDED_MAX_TOKENS_PER_PARAM",
    "ISOFLOP_LOCAL_FIRST_MAX_PARAMS",
    "ISOFLOP_LOCAL_FIRST_MIN_PARAMS",
    "ISOFLOP_PREREGISTRATION_SCHEMA_VERSION",
    "ISOFLOP_REQUIRED_REFERENCE_RUNGS_M",
    "ISOFLOP_REQUIRED_RUNG_PARAMS",
    "ISOFLOP_SCALING_FITTER_VERSION",
    "LATENCY_BUDGET_POLICY_VERSION",
    "POLITICAL_ECONOMY_DIGEST_DOMAIN",
    "POLITICAL_ECONOMY_OBSERVATORY_VERSION",
    "POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION",
    "POL_G2_EVIDENCE_SCHEMA",
    "POL_G2_REQUIRED_DIMENSIONS",
    "POL_G2_SCHEMA_VERSION",
    "PREREG_SCHEMA_DRIFT_EVENT_TYPE",
    "REGIME_INSTRUMENT_SCHEMA_VERSION",
    "REQUIRED_ISOFLOP_LADDER_SCALES_M",
    "REQUIRED_REGIME_DIMENSIONS",
    "RESIDUAL_CLAIM_SCHEMA_VERSION",
    "TARGET_RUN_LADDER_GATE_MIN_PARAMS",
    "AllocationRegime",
    "AvcConditionalForecast",
    "AvcObservationInput",
    "AvcObservatoryError",
    "AvcProxyVector",
    "AvcTrendEstimate",
    "AvcViabilityObservatory",
    "BacktestStepResult",
    "ConcentrationAggregationError",
    "ConcentrationDimension",
    "ConcentrationMetrics",
    "ConcentrationObservatoryError",
    "ConcentrationReading",
    "ConcentrationRegimeAggregator",
    "ConcentrationRegimeAggregatorProtocol",
    "ConcentrationRegimeReport",
    "ConcentrationSnapshot",
    "ContinualEfficiencyMetric",
    "EconomicRegimeDimension",
    "EconomicRegimeKind",
    "EconomicRegimeObservation",
    "EligibleAvcObservation",
    "ForecastAdmissibility",
    "ForecastMisuseError",
    "FrontierStabilityCertificate",
    "IneligibleObservationError",
    "InvalidConcentrationSnapshotError",
    "InvalidRegimeInstrumentError",
    "InvalidResidualClaimError",
    "IsoFlopEmpiricalRunReport",
    "IsoFlopGateDecision",
    "IsoFlopGateError",
    "IsoFlopGateStatus",
    "IsoFlopLadderPoint",
    "IsoFlopLadderSpec",
    "IsoFlopPoint",
    "IsoFlopPowerLawFit",
    "IsoFlopPreregistrationError",
    "IsoFlopPreregistrationGateResult",
    "IsoFlopPreregistrationLadder",
    "IsoFlopRungOptimum",
    "IsoFlopRungSpec",
    "IsoFlopScalingError",
    "IsoFlopScalingForecast",
    "IsoFlopTargetAllocation",
    "IsoFlopTargetSpec",
    "LatencyBudgetBreachError",
    "LatencyBudgetCheckResult",
    "LatencyBudgetPolicy",
    "MeasurementInstrument",
    "PoliticalEconomyAggregationReport",
    "PoliticalEconomyObservatory",
    "PoliticalEconomyRegimeError",
    "PoliticalEconomyRegimeInstrument",
    "PoliticalEconomyReport",
    "PoliticalEconomyReportError",
    "PoliticalEconomyResidualClaimRecord",
    "PreregMetricBinding",
    "PreregMetricDriftError",
    "PreregSchemaBreachEvent",
    "RegimeInstrument",
    "RegimeInstrumentKind",
    "RegimeInstrumentStatus",
    "RegimeShiftReport",
    "RegimeStatus",
    "RegionSectorAggregate",
    "ResidualClaimRecord",
    "ResidualClaimantClass",
    "RetrospectiveBacktestReport",
    "SignedIsoFlopException",
    "SkillAtrophyMetrics",
    "TemporalLeakageError",
    "UncertaintyBand",
    "aggregate_concentration_regime",
    "aggregate_political_economy_reports",
    "build_concentration_reading",
    "build_default_avc_prereg_metric_bindings",
    "compute_continual_efficiency_metric",
    "detect_regime_shift",
    "emit_isoflop_scaling_forecast",
    "compute_isoflop_prediction_error_pct",
    "evaluate_isoflop_f4_gate",
    "export_frontier_stability_certificate",
    "fit_isoflop_rung_optimum",
    "fit_isoflop_scaling_and_emit_forecast",
    "guard_forecast_against_misuse",
    "identify_economic_regime_pol_g2",
    "normalize_avc_proxies",
    "run_causal_backtest",
    "sign_isoflop_exception",
    "validate_concentration_metrics",
    "validate_continual_efficiency_metric",
    "validate_eligible_observation",
    "validate_isoflop_f4_gate",
    "validate_isoflop_preregistration",
    "validate_observation_latency",
    "validate_political_economy_report",
    "validate_regime_instrument",
    "validate_residual_claims",
    "validate_series_latency_budget",
    "validate_skill_atrophy_metrics",
    "verify_frontier_stability_certificate",
    "verify_isoflop_empirical_report",
    "verify_isoflop_scaling_forecast",
]
