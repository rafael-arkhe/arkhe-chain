"""Contratos e interfaces determinísticas de ECE e Conformal Prediction sob Shift (AACA).

Define os tipos imutáveis, especificações e o protocolo `CalibrationShiftEvaluator`
alinhados aos invariantes `AACA-I4` (auditoria determinística de ECE), `AACA-I11`
(garantia de cobertura conformal sob covariate/label/OOD shift) e Seam `S3`
(`REJECTED_COVERAGE_EROSION`).

Reutiliza `DriftEnvelope` de `arkhe_runtime.mlops_tracking` sem duplicar infraestrutura
MLOps/Serving.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol, runtime_checkable

from arkhe_runtime.mlops_tracking import DriftEnvelope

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


@dataclass(frozen=True)
class EceAuditResult:
    """Resultado determinístico da auditoria de ECE com verificação de auto-relato."""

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


@dataclass(frozen=True)
class CalibrationShiftEvidence:
    """Evidências brutas de calibração ECE e escores conformais para auditoria F2/F4."""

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
    ) -> EceAuditResult:
        """Calcula ECE determinístico e rejeita auto-relato divergente acima da tolerância."""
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
    ) -> ConformalCoverageReport:
        """Avalia garantia de cobertura conformal (`1 - alpha`) sob shift em modo fail-closed."""
        ...
