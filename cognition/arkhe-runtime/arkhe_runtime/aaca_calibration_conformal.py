"""Contratos e interfaces determinísticas de ECE e Conformal Prediction sob Shift (AACA).

Define os tipos imutáveis, especificações e o protocolo `CalibrationShiftEvaluator`
alinhados aos invariantes `AACA-I4` (auditoria determinística de ECE), `AACA-I11`
(garantia de cobertura conformal sob covariate/label/OOD shift) e Seam `S3`
(`REJECTED_COVERAGE_EROSION`).

Reutiliza `DriftEnvelope` de `arkhe_runtime.mlops_tracking` sem duplicar infraestrutura
MLOps/Serving.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import AacaEpistemicState, AlgorithmFamily
from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.mlops_tracking import DriftEnvelope, MlopsTrackingError

__all_epistemic__ = (AacaEpistemicState,)

AACA_CALIBRATION_CONFORMAL_VERSION = "arkhe.aaca.calibration-conformal.v1"

DEFAULT_ECE_NUM_BINS: int = 10
DEFAULT_ECE_MAX_THRESHOLD: float = 0.10
DEFAULT_ECE_SELF_REPORT_TOLERANCE: float = 0.01
DEFAULT_CONFORMAL_ALPHA: float = 0.10
DEFAULT_CONFORMAL_COVERAGE_MARGIN: float = 0.02
DEFAULT_MIN_CALIBRATION_SAMPLES: int = 5
DEFAULT_MIN_EVAL_SAMPLES: int = 5
DEFAULT_MAX_LIKELIHOOD_WEIGHT_RATIO: float = 100.0

ECE_SELF_REPORT_DIVERGENCE_REASON = "calibration_ece_self_report_divergence"
ECE_THRESHOLD_EXCEEDED_REASON = "calibration_ece_exceeded"
CONFORMAL_UNDERCOVERAGE_REASON = "conformal_shift_undercoverage"
CONFORMAL_MISSING_BASELINE_REASON = "conformal_missing_comparable_baseline"
CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON = "conformal_invalid_likelihood_weights"
CONFORMAL_SHIFT_DRIFT_BREACH_REASON = "conformal_drift_envelope_breach"


class BinningStrategy(str, Enum):
    """Estratégia determinística de particionamento de confiança para cálculo de ECE."""

    UNIFORM = "uniform"
    QUANTILE = "quantile"


class ConformalMethod(str, Enum):
    """Método de predição conformal para certificação de cobertura empírica."""

    SPLIT = "split"
    WEIGHTED = "weighted"


class ShiftKind(str, Enum):
    """Tipo de mudança de distribuição auditado pela predição conformal."""

    NONE = "none"
    COVARIATE_SHIFT = "covariate_shift"
    LABEL_SHIFT = "label_shift"
    OOD_SHIFT = "ood_shift"


class NonconformityMode(str, Enum):
    """Modo de escore de não-conformidade suportado pelo motor conformal canônico (F1..F7)."""

    PROBABILITY_RESIDUAL = "probability_residual"
    STANDARDIZED_RESIDUAL = "standardized_residual"
    LATENT_OOD_SCORE = "latent_ood_score"
    NEURAL_SOFTMAX_MARGIN = "neural_softmax_margin"
    RL_POLICY_SAFETY_MARGIN = "rl_policy_safety_margin"


_DEFAULT_NONCONFORMITY_MODE_BY_FAMILY: dict[AlgorithmFamily, NonconformityMode] = {
    AlgorithmFamily.F1: NonconformityMode.PROBABILITY_RESIDUAL,
    AlgorithmFamily.F2: NonconformityMode.PROBABILITY_RESIDUAL,
    AlgorithmFamily.F3: NonconformityMode.PROBABILITY_RESIDUAL,
    AlgorithmFamily.F4: NonconformityMode.PROBABILITY_RESIDUAL,
    AlgorithmFamily.F5: NonconformityMode.LATENT_OOD_SCORE,
    AlgorithmFamily.F6: NonconformityMode.NEURAL_SOFTMAX_MARGIN,
    AlgorithmFamily.F7: NonconformityMode.RL_POLICY_SAFETY_MARGIN,
}


class CalibrationAuditStatus(str, Enum):
    """Status fail-closed dos relatórios determinísticos de ECE e cobertura conformal."""

    PASS = "PASS"
    REJECTED_UNCALIBRATED_ECE = "REJECTED_UNCALIBRATED_ECE"
    REJECTED_SELF_REPORT_DIVERGENCE = "REJECTED_SELF_REPORT_DIVERGENCE"
    REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"
    REJECTED_MISSING_BASELINE = "REJECTED_MISSING_BASELINE"
    REJECTED_INVALID_INPUT = "REJECTED_INVALID_INPUT"


class CalibrationConformalError(ValueError):
    """Erro fail-closed na validação de contratos de calibração ECE e conformal sob shift."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_calibration_conformal_input",
        invariant: str = "AACA-I4",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


@dataclass(frozen=True)
class EceBinSummary:
    """Resumo auditável de um bin determinístico de calibração ECE."""

    bin_index: int
    lower_bound: float
    upper_bound: float
    count: int
    mean_confidence: float
    empirical_accuracy: float
    abs_gap: float


@dataclass(frozen=True)
class EceBinningSpec:
    """Especificação explícita de binning e tolerância para auditoria de ECE."""

    num_bins: int = DEFAULT_ECE_NUM_BINS
    strategy: BinningStrategy = BinningStrategy.UNIFORM
    max_ece: float = DEFAULT_ECE_MAX_THRESHOLD
    self_report_tolerance: float = DEFAULT_ECE_SELF_REPORT_TOLERANCE
    min_samples: int = DEFAULT_MIN_CALIBRATION_SAMPLES
    family: AlgorithmFamily | None = None
    nonconformity_mode: NonconformityMode | None = None


@dataclass(frozen=True)
class EceReport:
    """Relatório canônico determinístico da auditoria de ECE com verificação de auto-relato."""

    schema_version: str
    status: CalibrationAuditStatus
    passed: bool
    computed_ece: float
    reported_ece: float | None
    self_report_divergence: float | None
    self_report_rejected: bool
    max_ece: float
    self_report_tolerance: float
    brier_score: float
    sample_count: int
    non_empty_bins: int
    binning_strategy: BinningStrategy
    bins: tuple[EceBinSummary, ...]
    reasons: tuple[str, ...]
    audit_digest: str
    family: AlgorithmFamily | None = None
    shifted_ece: float | None = None
    nonconformity_mode: NonconformityMode | None = None

    @property
    def ece(self) -> float:
        return self.computed_ece

    @property
    def max_ece_threshold(self) -> float:
        return self.max_ece

    @property
    def max_allowed_ece(self) -> float:
        return self.max_ece

    @property
    def num_bins(self) -> int:
        return len(self.bins)

    @property
    def sample_size(self) -> int:
        return self.sample_count

    @property
    def calibrated(self) -> bool:
        return self.passed

    @property
    def bin_gaps(self) -> tuple[float, ...]:
        return tuple(item.abs_gap for item in self.bins)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "audit_digest": self.audit_digest,
            "binning_strategy": self.binning_strategy.value,
            "brier_score": round(self.brier_score, 6),
            "computed_ece": round(self.computed_ece, 6),
            "ece": round(self.computed_ece, 6),
            "family": self.family.value if self.family is not None else None,
            "max_ece": round(self.max_ece, 6),
            "non_empty_bins": self.non_empty_bins,
            "nonconformity_mode": (
                self.nonconformity_mode.value if self.nonconformity_mode is not None else None
            ),
            "num_bins": len(self.bins),
            "passed": self.passed,
            "reasons": list(self.reasons),
            "reported_ece": self.reported_ece,
            "sample_count": self.sample_count,
            "schema_version": self.schema_version,
            "self_report_divergence": self.self_report_divergence,
            "self_report_rejected": self.self_report_rejected,
            "shifted_ece": round(self.shifted_ece, 6) if self.shifted_ece is not None else None,
            "status": self.status.value,
        }


# Alias explícito de compatibilidade apontando para o contrato único `EceReport`.
EceAuditResult = EceReport


@dataclass(frozen=True)
class ConformalShiftSpec:
    """Especificação fail-closed para predição conformal sob covariate/label/OOD shift."""

    alpha: float = DEFAULT_CONFORMAL_ALPHA
    coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN
    method: ConformalMethod = ConformalMethod.WEIGHTED
    shift_kind: ShiftKind = ShiftKind.COVARIATE_SHIFT
    split_name: str = "held_out"
    min_calibration_samples: int = DEFAULT_MIN_CALIBRATION_SAMPLES
    min_eval_samples: int = DEFAULT_MIN_EVAL_SAMPLES
    max_weight_ratio: float = DEFAULT_MAX_LIKELIHOOD_WEIGHT_RATIO
    require_comparable_baseline: bool = True
    drift_envelope: DriftEnvelope | None = None
    family: AlgorithmFamily | None = None
    nonconformity_mode: NonconformityMode | None = None


@dataclass(frozen=True)
class ConformalCoverageReport:
    """Relatório determinístico de cobertura conformal sob shift (split ou weighted)."""

    schema_version: str
    status: CalibrationAuditStatus
    passed: bool
    method: ConformalMethod
    shift_kind: ShiftKind
    split_name: str
    alpha: float
    target_coverage: float
    coverage_margin: float
    min_required_coverage: float
    quantile_threshold: float
    empirical_coverage: float
    baseline_coverage: float | None
    coverage_gap: float
    effective_sample_size: float
    calibration_count: int
    eval_count: int
    reasons: tuple[str, ...]
    report_digest: str
    family: AlgorithmFamily | None = None
    nonconformity_mode: NonconformityMode = NonconformityMode.PROBABILITY_RESIDUAL

    @property
    def empirical_coverage_id(self) -> float:
        return (
            self.baseline_coverage
            if self.baseline_coverage is not None
            else self.empirical_coverage
        )

    @property
    def empirical_coverage_shift(self) -> float:
        return self.empirical_coverage

    @property
    def max_coverage_erosion(self) -> float:
        return self.coverage_margin

    @property
    def coverage_preserved(self) -> bool:
        return self.passed

    @property
    def tolerance(self) -> float:
        return self.coverage_margin

    @property
    def quantile_hat(self) -> float:
        return self.quantile_threshold

    @property
    def calibration_n(self) -> int:
        return self.calibration_count

    @property
    def test_n(self) -> int:
        return self.eval_count

    @property
    def under_shift(self) -> bool:
        return self.shift_kind is not ShiftKind.NONE

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "alpha": round(self.alpha, 6),
            "baseline_coverage": self.baseline_coverage,
            "calibration_count": self.calibration_count,
            "coverage_gap": round(self.coverage_gap, 6),
            "coverage_margin": round(self.coverage_margin, 6),
            "effective_sample_size": round(self.effective_sample_size, 6),
            "empirical_coverage": round(self.empirical_coverage, 6),
            "eval_count": self.eval_count,
            "family": self.family.value if self.family is not None else None,
            "method": self.method.value,
            "min_required_coverage": round(self.min_required_coverage, 6),
            "nonconformity_mode": self.nonconformity_mode.value,
            "passed": self.passed,
            "quantile_threshold": round(self.quantile_threshold, 6),
            "reasons": list(self.reasons),
            "report_digest": self.report_digest,
            "schema_version": self.schema_version,
            "shift_kind": self.shift_kind.value,
            "split_name": self.split_name,
            "status": self.status.value,
            "target_coverage": round(self.target_coverage, 6),
        }


@dataclass(frozen=True)
class CalibrationShiftEvidence:
    """Evidências brutas de calibração ECE e escores conformais para auditoria F1..F7."""

    confidences: tuple[float, ...]
    outcomes: tuple[bool, ...]
    abstained: tuple[bool, ...] | None = None
    ece_spec: EceBinningSpec = field(default_factory=EceBinningSpec)
    calibration_nonconformity_scores: tuple[float, ...] = ()
    eval_nonconformity_scores: tuple[float, ...] = ()
    calibration_likelihood_weights: tuple[float, ...] | None = None
    eval_likelihood_weights: tuple[float, ...] | None = None
    baseline_nonconformity_scores: tuple[float, ...] | None = None
    conformal_spec: ConformalShiftSpec = field(default_factory=ConformalShiftSpec)
    observed_drift_psi: float | None = None
    family: AlgorithmFamily | None = None
    nonconformity_mode: NonconformityMode | None = None


@runtime_checkable
class CalibrationShiftEvaluator(Protocol):
    """Protocolo canônico para auditoria determinística de ECE e conformal sob shift."""

    def audit_ece(
        self,
        confidences: Sequence[float],
        outcomes: Sequence[bool],
        *,
        abstained: Sequence[bool] | None = None,
        reported_ece: float | None = None,
        spec: EceBinningSpec | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
    ) -> EceReport:
        """Calcula ECE determinístico e rejeita auto-relato divergente acima da tolerância."""
        ...

    def evaluate_ece(
        self,
        confidences: Sequence[float],
        outcomes: Sequence[bool],
        *,
        abstained: Sequence[bool] | None = None,
        reported_ece: float | None = None,
        spec: EceBinningSpec | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
        shifted_confidences: Sequence[float] | None = None,
        shifted_outcomes: Sequence[bool] | None = None,
    ) -> EceReport:
        """Avalia ECE determinístico com metadados de família F1..F7 e modo de não-conformidade."""
        ...

    def evaluate_conformal_shift(
        self,
        calibration_scores: Sequence[float],
        eval_scores: Sequence[float],
        *,
        spec: ConformalShiftSpec | None = None,
        calibration_weights: Sequence[float] | None = None,
        eval_weights: Sequence[float] | None = None,
        baseline_scores: Sequence[float] | None = None,
        observed_drift_psi: float | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
    ) -> ConformalCoverageReport:
        """Avalia garantia de cobertura conformal (`1 - alpha`) sob shift em modo fail-closed."""
        ...


def _require_pos_int(value: Any, field_name: str, *, min_value: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise CalibrationConformalError(
            f"Campo inteiro '{field_name}' inválido (mínimo {min_value}): {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strictly_positive: bool = False,
    invariant: str = "AACA-I4",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CalibrationConformalError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise CalibrationConformalError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"non_finite_{field_name}",
            invariant=invariant,
        )
    if strictly_positive and fval <= 0.0:
        raise CalibrationConformalError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"non_positive_{field_name}",
            invariant=invariant,
        )
    if min_value is not None and fval < min_value:
        raise CalibrationConformalError(
            f"Campo numérico '{field_name}' ({fval}) abaixo do mínimo ({min_value}).",
            reason=f"out_of_range_{field_name}",
            invariant=invariant,
        )
    if max_value is not None and fval > max_value:
        raise CalibrationConformalError(
            f"Campo numérico '{field_name}' ({fval}) acima do máximo ({max_value}).",
            reason=f"out_of_range_{field_name}",
            invariant=invariant,
        )
    return fval


def _resolve_family(
    explicit: AlgorithmFamily | None,
    spec_family: AlgorithmFamily | None,
    *,
    invariant: str,
) -> AlgorithmFamily | None:
    for candidate in (explicit, spec_family):
        if candidate is not None and not isinstance(candidate, AlgorithmFamily):
            raise CalibrationConformalError(
                f"Família algorítmica inválida (esperado AlgorithmFamily F1..F7): {candidate!r}.",
                reason="invalid_algorithm_family",
                invariant=invariant,
            )
    if explicit is not None and spec_family is not None and explicit is not spec_family:
        raise CalibrationConformalError(
            f"Conflito de família algorítmica: argumento={explicit.value}, spec={spec_family.value}.",
            reason="conflicting_algorithm_family",
            invariant=invariant,
        )
    return explicit if explicit is not None else spec_family


def _resolve_nonconformity_mode(
    explicit: NonconformityMode | None,
    spec_mode: NonconformityMode | None,
    *,
    family: AlgorithmFamily | None,
    default_if_unset: NonconformityMode | None,
    invariant: str,
) -> NonconformityMode | None:
    for candidate in (explicit, spec_mode):
        if candidate is not None and not isinstance(candidate, NonconformityMode):
            raise CalibrationConformalError(
                f"Modo de não-conformidade inválido: {candidate!r}.",
                reason="invalid_nonconformity_mode",
                invariant=invariant,
            )
    if explicit is not None and spec_mode is not None and explicit is not spec_mode:
        raise CalibrationConformalError(
            f"Conflito de modo de não-conformidade: argumento={explicit.value}, spec={spec_mode.value}.",
            reason="conflicting_nonconformity_mode",
            invariant=invariant,
        )
    resolved = explicit if explicit is not None else spec_mode
    if resolved is not None:
        return resolved
    if family is not None:
        return _DEFAULT_NONCONFORMITY_MODE_BY_FAMILY[family]
    return default_if_unset


def _validate_ece_spec(spec: EceBinningSpec | None) -> EceBinningSpec:
    active = EceBinningSpec() if spec is None else spec
    if not isinstance(active, EceBinningSpec):
        raise CalibrationConformalError(
            "spec deve ser instância válida de EceBinningSpec.",
            reason="invalid_ece_spec",
            invariant="AACA-I4",
        )
    _require_pos_int(active.num_bins, "num_bins", min_value=1)
    if not isinstance(active.strategy, BinningStrategy):
        raise CalibrationConformalError(
            f"Estratégia de binning inválida: {active.strategy!r}.",
            reason="invalid_binning_strategy",
            invariant="AACA-I4",
        )
    _require_finite_float(active.max_ece, "max_ece", min_value=0.0, max_value=1.0)
    _require_finite_float(
        active.self_report_tolerance,
        "self_report_tolerance",
        min_value=0.0,
        max_value=1.0,
    )
    _require_pos_int(active.min_samples, "min_samples", min_value=1)
    _resolve_family(None, active.family, invariant="AACA-I4")
    _resolve_nonconformity_mode(
        None,
        active.nonconformity_mode,
        family=active.family,
        default_if_unset=None,
        invariant="AACA-I4",
    )
    return active


def _validate_conformal_spec(spec: ConformalShiftSpec | None) -> ConformalShiftSpec:
    active = ConformalShiftSpec() if spec is None else spec
    if not isinstance(active, ConformalShiftSpec):
        raise CalibrationConformalError(
            "spec deve ser instância válida de ConformalShiftSpec.",
            reason="invalid_conformal_spec",
            invariant="AACA-I11",
        )
    alpha = _require_finite_float(
        active.alpha,
        "alpha",
        min_value=0.0,
        max_value=1.0,
        strictly_positive=True,
        invariant="AACA-I11",
    )
    if alpha >= 1.0:
        raise CalibrationConformalError(
            f"alpha deve ser estritamente menor que 1.0, recebido {alpha}.",
            reason="invalid_alpha",
            invariant="AACA-I11",
        )
    margin = _require_finite_float(
        active.coverage_margin,
        "coverage_margin",
        min_value=0.0,
        max_value=1.0 - alpha,
        invariant="AACA-I11",
    )
    if margin >= 1.0 - alpha:
        raise CalibrationConformalError(
            f"coverage_margin ({margin}) não pode anular target_coverage ({1.0 - alpha}).",
            reason="invalid_coverage_margin",
            invariant="AACA-I11",
        )
    if not isinstance(active.method, ConformalMethod):
        raise CalibrationConformalError(
            f"Método conformal inválido: {active.method!r}.",
            reason="invalid_conformal_method",
            invariant="AACA-I11",
        )
    if not isinstance(active.shift_kind, ShiftKind):
        raise CalibrationConformalError(
            f"Tipo de shift inválido: {active.shift_kind!r}.",
            reason="invalid_shift_kind",
            invariant="AACA-I11",
        )
    if not isinstance(active.split_name, str) or not active.split_name.strip():
        raise CalibrationConformalError(
            "split_name deve ser string não vazia.",
            reason="invalid_split_name",
            invariant="AACA-I11",
        )
    _require_pos_int(active.min_calibration_samples, "min_calibration_samples", min_value=1)
    _require_pos_int(active.min_eval_samples, "min_eval_samples", min_value=1)
    _require_finite_float(
        active.max_weight_ratio,
        "max_weight_ratio",
        min_value=1.0,
        invariant="AACA-I11",
    )
    if not isinstance(active.require_comparable_baseline, bool):
        raise CalibrationConformalError(
            "require_comparable_baseline deve ser booleano.",
            reason="invalid_require_comparable_baseline",
            invariant="AACA-I11",
        )
    if active.drift_envelope is not None:
        if not isinstance(active.drift_envelope, DriftEnvelope):
            raise CalibrationConformalError(
                "drift_envelope deve ser instância válida de DriftEnvelope.",
                reason="invalid_drift_envelope",
                invariant="AACA-I11",
            )
        try:
            active.drift_envelope.to_canonical_dict()
        except MlopsTrackingError as exc:
            raise CalibrationConformalError(
                f"DriftEnvelope inválido no contrato conformal: {exc}",
                reason="invalid_drift_envelope",
                invariant="AACA-I11",
            ) from exc
    _resolve_family(None, active.family, invariant="AACA-I11")
    _resolve_nonconformity_mode(
        None,
        active.nonconformity_mode,
        family=active.family,
        default_if_unset=NonconformityMode.PROBABILITY_RESIDUAL,
        invariant="AACA-I11",
    )
    return active


def _partition_ece_bins(
    answered: Sequence[tuple[float, float]],
    *,
    num_bins: int,
    strategy: BinningStrategy,
) -> tuple[tuple[EceBinSummary, ...], float]:
    n = len(answered)
    summaries: list[EceBinSummary] = []
    ece = 0.0

    if strategy is BinningStrategy.UNIFORM:
        for idx in range(num_bins):
            low = idx / num_bins
            high = (idx + 1) / num_bins
            if idx == num_bins - 1:
                bucket = [(c, y) for c, y in answered if low <= c <= high]
            else:
                bucket = [(c, y) for c, y in answered if low <= c < high]
            count = len(bucket)
            if count > 0:
                mean_conf = sum(c for c, _ in bucket) / count
                emp_acc = sum(y for _, y in bucket) / count
                abs_gap = abs(emp_acc - mean_conf)
                ece += (count / n) * abs_gap
            else:
                mean_conf = 0.0
                emp_acc = 0.0
                abs_gap = 0.0
            summaries.append(
                EceBinSummary(
                    bin_index=idx,
                    lower_bound=round(low, 6),
                    upper_bound=round(high, 6),
                    count=count,
                    mean_confidence=round(mean_conf, 6),
                    empirical_accuracy=round(emp_acc, 6),
                    abs_gap=round(abs_gap, 6),
                )
            )
    else:
        ordered = sorted(
            ((c, y, pos) for pos, (c, y) in enumerate(answered)),
            key=lambda item: (item[0], item[2]),
        )
        effective_bins = min(num_bins, n)
        base_size, remainder = divmod(n, effective_bins)
        cursor = 0
        for idx in range(effective_bins):
            size = base_size + (1 if idx < remainder else 0)
            slice_items = ordered[cursor : cursor + size]
            cursor += size
            count = len(slice_items)
            low = slice_items[0][0]
            high = slice_items[-1][0]
            mean_conf = sum(item[0] for item in slice_items) / count
            emp_acc = sum(item[1] for item in slice_items) / count
            abs_gap = abs(emp_acc - mean_conf)
            ece += (count / n) * abs_gap
            summaries.append(
                EceBinSummary(
                    bin_index=idx,
                    lower_bound=round(low, 6),
                    upper_bound=round(high, 6),
                    count=count,
                    mean_confidence=round(mean_conf, 6),
                    empirical_accuracy=round(emp_acc, 6),
                    abs_gap=round(abs_gap, 6),
                )
            )

    return tuple(summaries), ece


def evaluate_ece(
    confidences: Sequence[float],
    outcomes: Sequence[bool],
    *,
    abstained: Sequence[bool] | None = None,
    reported_ece: float | None = None,
    spec: EceBinningSpec | None = None,
    family: AlgorithmFamily | None = None,
    nonconformity_mode: NonconformityMode | None = None,
    shifted_confidences: Sequence[float] | None = None,
    shifted_outcomes: Sequence[bool] | None = None,
    max_shifted_ece: float | None = None,
) -> EceReport:
    """Calcula `EceReport` determinístico (F1..F7), auditando auto-relato e shift opcional."""
    active_spec = _validate_ece_spec(spec)
    resolved_family = _resolve_family(family, active_spec.family, invariant="AACA-I4")
    resolved_mode = _resolve_nonconformity_mode(
        nonconformity_mode,
        active_spec.nonconformity_mode,
        family=resolved_family,
        default_if_unset=None,
        invariant="AACA-I4",
    )
    if (shifted_confidences is None) != (shifted_outcomes is None):
        raise CalibrationConformalError(
            "shifted_confidences e shifted_outcomes devem ser fornecidos em conjunto.",
            reason="invalid_shifted_ece_inputs",
            invariant="AACA-I4",
        )
    if not confidences or len(confidences) != len(outcomes):
        raise CalibrationConformalError(
            "confidences e outcomes devem ser sequências não vazias de mesmo comprimento.",
            reason="invalid_ece_inputs",
            invariant="AACA-I4",
        )
    if abstained is None:
        abstained_flags = [False] * len(confidences)
    else:
        if len(abstained) != len(confidences):
            raise CalibrationConformalError(
                "abstained deve ter o mesmo comprimento de confidences.",
                reason="invalid_abstention_length",
                invariant="AACA-I4",
            )
        abstained_flags = [bool(flag) for flag in abstained]

    validated_reported: float | None = None
    if reported_ece is not None:
        validated_reported = round(
            _require_finite_float(reported_ece, "reported_ece", min_value=0.0, max_value=1.0),
            6,
        )

    answered: list[tuple[float, float]] = []
    for conf, out, is_abstained in zip(confidences, outcomes, abstained_flags, strict=True):
        c = _require_finite_float(conf, "confidence", min_value=0.0, max_value=1.0)
        if not isinstance(out, bool):
            raise CalibrationConformalError(
                f"Resultado de calibração deve ser booleano estrito, recebido {out!r}.",
                reason="invalid_calibration_outcome",
                invariant="AACA-I4",
            )
        if not is_abstained:
            answered.append((c, 1.0 if out else 0.0))

    if len(answered) < active_spec.min_samples:
        raise CalibrationConformalError(
            f"Amostra respondida insuficiente para auditoria ECE: {len(answered)} < "
            f"{active_spec.min_samples}.",
            reason="insufficient_ece_samples",
            invariant="AACA-I4",
        )

    n_ans = len(answered)
    brier = sum((c - y) ** 2 for c, y in answered) / n_ans
    bins_summary, raw_ece = _partition_ece_bins(
        answered,
        num_bins=active_spec.num_bins,
        strategy=active_spec.strategy,
    )
    computed_ece = round(raw_ece, 6)
    brier_rounded = round(brier, 6)
    non_empty = sum(1 for b in bins_summary if b.count > 0)

    shifted_ece: float | None = None
    if shifted_confidences is not None and shifted_outcomes is not None:
        if not shifted_confidences or len(shifted_confidences) != len(shifted_outcomes):
            raise CalibrationConformalError(
                "shifted_confidences e shifted_outcomes devem ser não vazios e alinhados.",
                reason="invalid_shifted_ece_inputs",
                invariant="AACA-I4",
            )
        shifted_answered: list[tuple[float, float]] = []
        for conf, out in zip(shifted_confidences, shifted_outcomes, strict=True):
            c = _require_finite_float(conf, "shifted_confidence", min_value=0.0, max_value=1.0)
            if not isinstance(out, bool):
                raise CalibrationConformalError(
                    f"Resultado sob shift deve ser booleano estrito, recebido {out!r}.",
                    reason="invalid_calibration_outcome",
                    invariant="AACA-I4",
                )
            shifted_answered.append((c, 1.0 if out else 0.0))
        if len(shifted_answered) < active_spec.min_samples:
            raise CalibrationConformalError(
                f"Amostra sob shift insuficiente para auditoria ECE: {len(shifted_answered)} < "
                f"{active_spec.min_samples}.",
                reason="insufficient_shifted_ece_samples",
                invariant="AACA-I4",
            )
        _, raw_shifted_ece = _partition_ece_bins(
            shifted_answered,
            num_bins=active_spec.num_bins,
            strategy=active_spec.strategy,
        )
        shifted_ece = round(raw_shifted_ece, 6)

    effective_shifted_limit = (
        _require_finite_float(max_shifted_ece, "max_shifted_ece", min_value=0.0, max_value=1.0)
        if max_shifted_ece is not None
        else active_spec.max_ece
    )

    reasons: list[str] = []
    self_report_divergence: float | None = None
    self_report_rejected = False
    status = CalibrationAuditStatus.PASS

    if validated_reported is not None:
        self_report_divergence = round(abs(computed_ece - validated_reported), 6)
        if self_report_divergence > active_spec.self_report_tolerance + 1e-12:
            self_report_rejected = True
            reasons.append(ECE_SELF_REPORT_DIVERGENCE_REASON)
            status = CalibrationAuditStatus.REJECTED_SELF_REPORT_DIVERGENCE

    if computed_ece > active_spec.max_ece + 1e-12 or (
        shifted_ece is not None and shifted_ece > effective_shifted_limit + 1e-12
    ):
        reasons.append(ECE_THRESHOLD_EXCEEDED_REASON)
        if status is CalibrationAuditStatus.PASS:
            status = CalibrationAuditStatus.REJECTED_UNCALIBRATED_ECE

    passed = status is CalibrationAuditStatus.PASS
    digest_payload: dict[str, Any] = {
        "binning_strategy": active_spec.strategy.value,
        "brier_score": brier_rounded,
        "computed_ece": computed_ece,
        "max_ece": round(active_spec.max_ece, 6),
        "non_empty_bins": non_empty,
        "passed": passed,
        "reasons": reasons,
        "reported_ece": validated_reported,
        "sample_count": n_ans,
        "schema_version": AACA_CALIBRATION_CONFORMAL_VERSION,
        "self_report_divergence": self_report_divergence,
        "self_report_rejected": self_report_rejected,
        "status": status.value,
    }
    if resolved_family is not None:
        digest_payload["family"] = resolved_family.value
    if resolved_mode is not None:
        digest_payload["nonconformity_mode"] = resolved_mode.value
    if shifted_ece is not None:
        digest_payload["shifted_ece"] = shifted_ece
    audit_digest = sha256_canonical(digest_payload)
    return EceReport(
        schema_version=AACA_CALIBRATION_CONFORMAL_VERSION,
        status=status,
        passed=passed,
        computed_ece=computed_ece,
        reported_ece=validated_reported,
        self_report_divergence=self_report_divergence,
        self_report_rejected=self_report_rejected,
        max_ece=round(active_spec.max_ece, 6),
        self_report_tolerance=round(active_spec.self_report_tolerance, 6),
        brier_score=brier_rounded,
        sample_count=n_ans,
        non_empty_bins=non_empty,
        binning_strategy=active_spec.strategy,
        bins=bins_summary,
        reasons=tuple(reasons),
        audit_digest=audit_digest,
        family=resolved_family,
        shifted_ece=shifted_ece,
        nonconformity_mode=resolved_mode,
    )


def audit_ece(
    confidences: Sequence[float],
    outcomes: Sequence[bool],
    *,
    abstained: Sequence[bool] | None = None,
    reported_ece: float | None = None,
    spec: EceBinningSpec | None = None,
    family: AlgorithmFamily | None = None,
    nonconformity_mode: NonconformityMode | None = None,
) -> EceReport:
    """Calcula ECE determinístico e audita divergência frente a `CalibrationMetric.ece`."""
    return evaluate_ece(
        confidences,
        outcomes,
        abstained=abstained,
        reported_ece=reported_ece,
        spec=spec,
        family=family,
        nonconformity_mode=nonconformity_mode,
    )


def _split_conformal_quantile(sorted_cal_scores: Sequence[float], alpha: float) -> float:
    n = len(sorted_cal_scores)
    rank = min(n, max(1, math.ceil((n + 1) * (1.0 - alpha))))
    return sorted_cal_scores[rank - 1]


def _weighted_conformal_quantile(
    sorted_pairs: Sequence[tuple[float, float]],
    total_cal_weight: float,
    test_weight: float,
    alpha: float,
) -> float | None:
    total_mass = total_cal_weight + test_weight
    target_mass = (1.0 - alpha) * total_mass
    cumulative = 0.0
    for score, weight in sorted_pairs:
        cumulative += weight
        if cumulative >= target_mass - 1e-12:
            return score
    return None


def _validate_scores(
    scores: Sequence[float],
    field_name: str,
    *,
    min_count: int,
) -> tuple[float, ...]:
    if isinstance(scores, (str, bytes)) or not isinstance(scores, Sequence):
        raise CalibrationConformalError(
            f"Campo '{field_name}' deve ser sequência numérica válida.",
            reason=f"invalid_{field_name}",
            invariant="AACA-I11",
        )
    if len(scores) < min_count:
        raise CalibrationConformalError(
            f"Amostra insuficiente em '{field_name}': {len(scores)} < {min_count}.",
            reason=f"insufficient_{field_name}",
            invariant="AACA-I11",
        )
    return tuple(
        _require_finite_float(val, f"{field_name}[{idx}]", min_value=0.0, invariant="AACA-I11")
        for idx, val in enumerate(scores)
    )


def _validate_weights(
    weights: Sequence[float],
    field_name: str,
    *,
    expected_len: int,
) -> tuple[float, ...]:
    if isinstance(weights, (str, bytes)) or not isinstance(weights, Sequence):
        raise CalibrationConformalError(
            f"Pesos '{field_name}' devem ser sequência numérica válida.",
            reason=CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON,
            invariant="AACA-I11",
        )
    if len(weights) != expected_len:
        raise CalibrationConformalError(
            f"Comprimento de '{field_name}' ({len(weights)}) difere do esperado ({expected_len}).",
            reason=CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON,
            invariant="AACA-I11",
        )
    return tuple(
        _require_finite_float(
            val,
            f"{field_name}[{idx}]",
            strictly_positive=True,
            invariant="AACA-I11",
        )
        for idx, val in enumerate(weights)
    )


def evaluate_conformal_shift(
    calibration_scores: Sequence[float],
    eval_scores: Sequence[float],
    *,
    spec: ConformalShiftSpec | None = None,
    calibration_weights: Sequence[float] | None = None,
    eval_weights: Sequence[float] | None = None,
    baseline_scores: Sequence[float] | None = None,
    observed_drift_psi: float | None = None,
    family: AlgorithmFamily | None = None,
    nonconformity_mode: NonconformityMode | None = None,
) -> ConformalCoverageReport:
    """Executa split conformal ou weighted conformal (Tibshirani et al.) em modo fail-closed (F1..F7)."""
    active_spec = _validate_conformal_spec(spec)
    resolved_family = _resolve_family(family, active_spec.family, invariant="AACA-I11")
    resolved_mode = _resolve_nonconformity_mode(
        nonconformity_mode,
        active_spec.nonconformity_mode,
        family=resolved_family,
        default_if_unset=NonconformityMode.PROBABILITY_RESIDUAL,
        invariant="AACA-I11",
    )
    if not isinstance(resolved_mode, NonconformityMode):
        raise CalibrationConformalError(
            "nonconformity_mode não pode ser None ou inválido em evaluate_conformal_shift.",
            reason="invalid_nonconformity_mode",
            invariant="AACA-I11",
        )
    cal = _validate_scores(
        calibration_scores,
        "calibration_scores",
        min_count=active_spec.min_calibration_samples,
    )
    ev = _validate_scores(
        eval_scores,
        "eval_scores",
        min_count=active_spec.min_eval_samples,
    )

    target_coverage = round(1.0 - active_spec.alpha, 6)
    min_required_coverage = round(
        max(0.0, 1.0 - active_spec.alpha - active_spec.coverage_margin), 6
    )
    sorted_cal = sorted(cal)
    split_q = _split_conformal_quantile(sorted_cal, active_spec.alpha)

    reasons: list[str] = []
    status = CalibrationAuditStatus.PASS

    baseline_coverage: float | None = None
    if baseline_scores is None:
        if active_spec.require_comparable_baseline:
            reasons.append(CONFORMAL_MISSING_BASELINE_REASON)
            status = CalibrationAuditStatus.REJECTED_MISSING_BASELINE
    else:
        if (
            isinstance(baseline_scores, (str, bytes))
            or not isinstance(baseline_scores, Sequence)
            or len(baseline_scores) < active_spec.min_eval_samples
        ):
            reasons.append(CONFORMAL_MISSING_BASELINE_REASON)
            status = CalibrationAuditStatus.REJECTED_MISSING_BASELINE
        else:
            validated_base = tuple(
                _require_finite_float(
                    val, f"baseline_scores[{idx}]", min_value=0.0, invariant="AACA-I11"
                )
                for idx, val in enumerate(baseline_scores)
            )
            base_covered = sum(1 for s in validated_base if s <= split_q + 1e-12)
            baseline_coverage = round(base_covered / len(validated_base), 6)

    if active_spec.method is ConformalMethod.SPLIT:
        q_hat = split_q
        covered = sum(1 for s in ev if s <= q_hat + 1e-12)
        empirical_coverage = round(covered / len(ev), 6)
        ess = float(len(cal))
    else:
        if calibration_weights is None:
            reasons.append(CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON)
            if status is CalibrationAuditStatus.PASS:
                status = CalibrationAuditStatus.REJECTED_INVALID_INPUT
            q_hat = split_q
            empirical_coverage = 0.0
            ess = 0.0
        else:
            cal_w = _validate_weights(
                calibration_weights,
                "calibration_weights",
                expected_len=len(cal),
            )
            ev_w = (
                _validate_weights(eval_weights, "eval_weights", expected_len=len(ev))
                if eval_weights is not None
                else tuple(1.0 for _ in ev)
            )
            all_w = (*cal_w, *ev_w)
            weight_ratio = max(all_w) / min(all_w)
            sum_w = sum(cal_w)
            sum_w_sq = sum(w * w for w in cal_w)
            ess = (sum_w * sum_w) / sum_w_sq

            sorted_pairs = sorted(
                (
                    (score, weight, idx)
                    for idx, (score, weight) in enumerate(zip(cal, cal_w, strict=True))
                ),
                key=lambda item: (item[0], item[2]),
            )
            ordered_sw = [(item[0], item[1]) for item in sorted_pairs]

            rep_weight = sum(ev_w) / len(ev_w)
            rep_q = _weighted_conformal_quantile(ordered_sw, sum_w, rep_weight, active_spec.alpha)
            q_hat = sorted_cal[-1] if rep_q is None else rep_q

            if (
                weight_ratio > active_spec.max_weight_ratio + 1e-12
                or ess + 1e-12 < active_spec.min_calibration_samples
            ):
                reasons.append(CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON)
                if status is CalibrationAuditStatus.PASS:
                    status = CalibrationAuditStatus.REJECTED_INVALID_INPUT
                empirical_coverage = 0.0
            else:
                covered = 0
                unbounded_points = 0
                for score, weight in zip(ev, ev_w, strict=True):
                    point_q = _weighted_conformal_quantile(
                        ordered_sw, sum_w, weight, active_spec.alpha
                    )
                    if point_q is None:
                        unbounded_points += 1
                    elif score <= point_q + 1e-12:
                        covered += 1
                if unbounded_points > 0:
                    reasons.append(CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON)
                    if status is CalibrationAuditStatus.PASS:
                        status = CalibrationAuditStatus.REJECTED_INVALID_INPUT
                empirical_coverage = round(covered / len(ev), 6)

    if observed_drift_psi is not None:
        psi = _require_finite_float(
            observed_drift_psi,
            "observed_drift_psi",
            min_value=0.0,
            invariant="AACA-I11",
        )
        if (
            active_spec.drift_envelope is not None
            and psi > active_spec.drift_envelope.max_embedding_drift_psi + 1e-12
        ):
            reasons.append(CONFORMAL_SHIFT_DRIFT_BREACH_REASON)
            if status is CalibrationAuditStatus.PASS:
                status = CalibrationAuditStatus.REJECTED_COVERAGE_EROSION

    if empirical_coverage + 1e-12 < min_required_coverage:
        if CONFORMAL_UNDERCOVERAGE_REASON not in reasons:
            reasons.append(CONFORMAL_UNDERCOVERAGE_REASON)
        if status is CalibrationAuditStatus.PASS:
            status = CalibrationAuditStatus.REJECTED_COVERAGE_EROSION

    coverage_gap = round(target_coverage - empirical_coverage, 6)
    passed = status is CalibrationAuditStatus.PASS
    report_payload: dict[str, Any] = {
        "alpha": round(active_spec.alpha, 6),
        "baseline_coverage": baseline_coverage,
        "calibration_count": len(cal),
        "coverage_gap": coverage_gap,
        "coverage_margin": round(active_spec.coverage_margin, 6),
        "effective_sample_size": round(ess, 6),
        "empirical_coverage": empirical_coverage,
        "eval_count": len(ev),
        "method": active_spec.method.value,
        "min_required_coverage": min_required_coverage,
        "passed": passed,
        "quantile_threshold": round(q_hat, 6),
        "reasons": reasons,
        "schema_version": AACA_CALIBRATION_CONFORMAL_VERSION,
        "shift_kind": active_spec.shift_kind.value,
        "split_name": active_spec.split_name.strip(),
        "status": status.value,
        "target_coverage": target_coverage,
    }
    if resolved_family is not None:
        report_payload["family"] = resolved_family.value
    if resolved_mode is not NonconformityMode.PROBABILITY_RESIDUAL:
        report_payload["nonconformity_mode"] = resolved_mode.value
    report_digest = sha256_canonical(report_payload)
    return ConformalCoverageReport(
        schema_version=AACA_CALIBRATION_CONFORMAL_VERSION,
        status=status,
        passed=passed,
        method=active_spec.method,
        shift_kind=active_spec.shift_kind,
        split_name=active_spec.split_name.strip(),
        alpha=round(active_spec.alpha, 6),
        target_coverage=target_coverage,
        coverage_margin=round(active_spec.coverage_margin, 6),
        min_required_coverage=min_required_coverage,
        quantile_threshold=round(q_hat, 6),
        empirical_coverage=empirical_coverage,
        baseline_coverage=baseline_coverage,
        coverage_gap=coverage_gap,
        effective_sample_size=round(ess, 6),
        calibration_count=len(cal),
        eval_count=len(ev),
        reasons=tuple(reasons),
        report_digest=report_digest,
        family=resolved_family,
        nonconformity_mode=resolved_mode,
    )


class DeterministicCalibrationShiftEvaluator:
    """Implementação determinística canônica do protocolo `CalibrationShiftEvaluator`."""

    def audit_ece(
        self,
        confidences: Sequence[float],
        outcomes: Sequence[bool],
        *,
        abstained: Sequence[bool] | None = None,
        reported_ece: float | None = None,
        spec: EceBinningSpec | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
    ) -> EceReport:
        """Executa auditoria determinística de ECE com rejeição de auto-relato divergente."""
        return audit_ece(
            confidences,
            outcomes,
            abstained=abstained,
            reported_ece=reported_ece,
            spec=spec,
            family=family,
            nonconformity_mode=nonconformity_mode,
        )

    def evaluate_ece(
        self,
        confidences: Sequence[float],
        outcomes: Sequence[bool],
        *,
        abstained: Sequence[bool] | None = None,
        reported_ece: float | None = None,
        spec: EceBinningSpec | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
        shifted_confidences: Sequence[float] | None = None,
        shifted_outcomes: Sequence[bool] | None = None,
        max_shifted_ece: float | None = None,
    ) -> EceReport:
        """Executa avaliação determinística de ECE (F1..F7) com suporte opcional a shift."""
        return evaluate_ece(
            confidences,
            outcomes,
            abstained=abstained,
            reported_ece=reported_ece,
            spec=spec,
            family=family,
            nonconformity_mode=nonconformity_mode,
            shifted_confidences=shifted_confidences,
            shifted_outcomes=shifted_outcomes,
            max_shifted_ece=max_shifted_ece,
        )

    def evaluate_conformal_shift(
        self,
        calibration_scores: Sequence[float],
        eval_scores: Sequence[float],
        *,
        spec: ConformalShiftSpec | None = None,
        calibration_weights: Sequence[float] | None = None,
        eval_weights: Sequence[float] | None = None,
        baseline_scores: Sequence[float] | None = None,
        observed_drift_psi: float | None = None,
        family: AlgorithmFamily | None = None,
        nonconformity_mode: NonconformityMode | None = None,
    ) -> ConformalCoverageReport:
        """Executa avaliação determinística de cobertura conformal sob shift."""
        return evaluate_conformal_shift(
            calibration_scores,
            eval_scores,
            spec=spec,
            calibration_weights=calibration_weights,
            eval_weights=eval_weights,
            baseline_scores=baseline_scores,
            observed_drift_psi=observed_drift_psi,
            family=family,
            nonconformity_mode=nonconformity_mode,
        )


__all__ = [
    "AACA_CALIBRATION_CONFORMAL_VERSION",
    "CONFORMAL_INVALID_SHIFT_WEIGHTS_REASON",
    "CONFORMAL_MISSING_BASELINE_REASON",
    "CONFORMAL_SHIFT_DRIFT_BREACH_REASON",
    "CONFORMAL_UNDERCOVERAGE_REASON",
    "DEFAULT_CONFORMAL_ALPHA",
    "DEFAULT_CONFORMAL_COVERAGE_MARGIN",
    "DEFAULT_ECE_MAX_THRESHOLD",
    "DEFAULT_ECE_NUM_BINS",
    "DEFAULT_ECE_SELF_REPORT_TOLERANCE",
    "DEFAULT_MAX_LIKELIHOOD_WEIGHT_RATIO",
    "DEFAULT_MIN_CALIBRATION_SAMPLES",
    "DEFAULT_MIN_EVAL_SAMPLES",
    "ECE_SELF_REPORT_DIVERGENCE_REASON",
    "ECE_THRESHOLD_EXCEEDED_REASON",
    "AlgorithmFamily",
    "BinningStrategy",
    "CalibrationAuditStatus",
    "CalibrationConformalError",
    "CalibrationShiftEvaluator",
    "CalibrationShiftEvidence",
    "ConformalCoverageReport",
    "ConformalMethod",
    "ConformalShiftSpec",
    "DeterministicCalibrationShiftEvaluator",
    "EceAuditResult",
    "EceBinSummary",
    "EceBinningSpec",
    "EceReport",
    "NonconformityMode",
    "ShiftKind",
    "audit_ece",
    "evaluate_conformal_shift",
    "evaluate_ece",
]
