"""Contrato de interface para calibração de cópula gaussiana e nested-CV/bootstrap PRESTO.

Define dataclasses imutáveis com validação fail-closed, protocolos runtime-checkable
e pontos de entrada para:
  - Calibração de cópula gaussiana com correlações intra-fase, overrides de domínio,
    marginais Gamma vs. Binomial Negativa e ablação de priors sintéticos;
  - Validação estatística via nested-CV sobre `scikit-learn`/`scipy` com auditoria
    fail-closed de vazamento (`ELTContractError` / `REASON_REJECTED_LEAKAGE`);
  - Moving-block bootstrap (MBB) e paired-difference bootstrap determinísticos.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

import numpy as np

from .elt_contract import (
    REASON_REJECTED_LEAKAGE,
    ELTContractError,
    canonical_jcs_bytes,
    validate_column_identifier,
)

PRESTO_HARNESS_SCHEMA_VERSION = "arkhe.rf.presto.copula_nested_cv.v1"
REASON_REJECTED_CALIBRATION = "REJECTED_CALIBRATION"

MarginalFamily = Literal["gamma", "negative_binomial"]
AblationMode = Literal["independent_marginals", "no_domain_override", "uniform_uncalibrated"]
NestedCVSplitStrategy = Literal["kfold", "stratified", "group", "temporal"]
NestedCVScoring = Literal["neg_mse", "r2", "accuracy"]
BootstrapStatistic = Literal["mean", "median", "rmse"]
PairedBootstrapVerdict = Literal[
    "SIGNIFICANT_IMPROVEMENT",
    "SIGNIFICANT_DEGRADATION",
    "NO_SIGNIFICANT_DIFFERENCE",
]
HarnessVerdictStatus = Literal["PASS", "REJECTED_LEAKAGE", "REJECTED_CALIBRATION"]


def _require_finite_float(value: Any, *, field_name: str) -> float:
    """Valida que `value` é numérico finito (não booleano) em modo fail-closed."""
    if isinstance(value, bool) or not isinstance(value, (int, float, np.floating, np.integer)):
        raise ELTContractError(f"`{field_name}` deve ser numérico finito; recebido: {value!r}.")
    num = float(value)
    if not math.isfinite(num):
        raise ELTContractError(f"`{field_name}` deve ser finito (NaN/±Inf proibidos); recebido: {value!r}.")
    return num


def _require_positive_int(value: Any, *, field_name: str, minimum: int = 1) -> int:
    """Valida que `value` é inteiro >= `minimum` (não booleano) em modo fail-closed."""
    if isinstance(value, bool) or not isinstance(value, (int, np.integer)):
        raise ELTContractError(f"`{field_name}` deve ser inteiro >= {minimum}; recebido: {value!r}.")
    num = int(value)
    if num < minimum:
        raise ELTContractError(f"`{field_name}` deve ser >= {minimum}; recebido: {num}.")
    return num


@dataclass(frozen=True)
class MarginalSpec:
    """Especificação de marginal paramétrica Gamma ou Binomial Negativa para métrica SDLC."""

    name: str
    phase: str
    family: MarginalFamily
    param_a: float
    param_b: float

    def __post_init__(self) -> None:
        validate_column_identifier(self.name, field_name="MarginalSpec.name")
        validate_column_identifier(self.phase, field_name="MarginalSpec.phase")
        if self.family not in ("gamma", "negative_binomial"):
            raise ELTContractError(
                f"Família marginal não suportada em MarginalSpec: {self.family!r}. "
                "Use 'gamma' ou 'negative_binomial'."
            )
        param_a = _require_finite_float(self.param_a, field_name=f"MarginalSpec({self.name}).param_a")
        param_b = _require_finite_float(self.param_b, field_name=f"MarginalSpec({self.name}).param_b")
        if self.family == "gamma":
            if param_a <= 0.0 or param_b <= 0.0:
                raise ELTContractError(
                    f"Marginal Gamma `{self.name}` exige shape>0 e scale>0; "
                    f"recebido shape={param_a}, scale={param_b}."
                )
        else:
            if param_a <= 0.0 or not (0.0 < param_b < 1.0):
                raise ELTContractError(
                    f"Marginal Binomial Negativa `{self.name}` exige n>0 e 0<p<1; "
                    f"recebido n={param_a}, p={param_b}."
                )
        object.__setattr__(self, "param_a", param_a)
        object.__setattr__(self, "param_b", param_b)

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação marginal em dicionário determinístico."""
        return {
            "name": self.name,
            "phase": self.phase,
            "family": self.family,
            "param_a": float(self.param_a),
            "param_b": float(self.param_b),
        }


@dataclass(frozen=True)
class DomainOverrideSpec:
    """Overrides determinísticos de domínio para correlações intra-fase e marginais."""

    domain_name: str
    intra_phase_corr_overrides: Mapping[str, float] = field(default_factory=dict)
    marginal_overrides: Mapping[str, MarginalSpec] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.domain_name, str) or not self.domain_name.strip():
            raise ELTContractError("`domain_name` em DomainOverrideSpec deve ser string não vazia.")
        validated_corrs: dict[str, float] = {}
        for phase, rho in self.intra_phase_corr_overrides.items():
            validate_column_identifier(phase, field_name="DomainOverrideSpec.intra_phase_corr_overrides")
            rho_val = _require_finite_float(rho, field_name=f"intra_phase_corr_overrides[{phase}]")
            if not (-0.999 <= rho_val <= 0.999):
                raise ELTContractError(
                    f"Correlação intra-fase de override fora de [-0.999, 0.999] para fase `{phase}`: {rho_val}."
                )
            validated_corrs[phase] = rho_val
        validated_marginals: dict[str, MarginalSpec] = {}
        for metric_name, spec in self.marginal_overrides.items():
            validate_column_identifier(metric_name, field_name="DomainOverrideSpec.marginal_overrides")
            if not isinstance(spec, MarginalSpec):
                raise ELTContractError(
                    f"Override marginal para `{metric_name}` deve ser MarginalSpec; recebido: {spec!r}."
                )
            if spec.name != metric_name:
                raise ELTContractError(
                    f"Chave de override marginal `{metric_name}` diverge de `spec.name` (`{spec.name}`)."
                )
            validated_marginals[metric_name] = spec
        object.__setattr__(self, "intra_phase_corr_overrides", validated_corrs)
        object.__setattr__(self, "marginal_overrides", validated_marginals)

    def to_dict(self) -> dict[str, Any]:
        """Serializa os overrides de domínio em dicionário determinístico."""
        return {
            "domain_name": self.domain_name,
            "intra_phase_corr_overrides": {
                phase: float(rho) for phase, rho in sorted(self.intra_phase_corr_overrides.items())
            },
            "marginal_overrides": {
                name: spec.to_dict() for name, spec in sorted(self.marginal_overrides.items())
            },
        }


@dataclass(frozen=True)
class GaussianCopulaSpec:
    """Especificação de cópula gaussiana multi-fase PRESTO com tolerâncias de calibração."""

    marginals: tuple[MarginalSpec, ...]
    intra_phase_correlations: Mapping[str, float]
    inter_phase_correlation: float = 0.15
    domain_override: DomainOverrideSpec | None = None
    max_abs_corr_error: float = 0.08
    max_ks_stat: float = 0.08

    def __post_init__(self) -> None:
        marginals_tuple = tuple(self.marginals)
        if len(marginals_tuple) < 2:
            raise ELTContractError("`GaussianCopulaSpec.marginals` exige ao menos 2 métricas.")
        seen_names: set[str] = set()
        phases: set[str] = set()
        for marginal in marginals_tuple:
            if not isinstance(marginal, MarginalSpec):
                raise ELTContractError(
                    f"`marginals` deve conter apenas MarginalSpec; recebido: {marginal!r}."
                )
            if marginal.name in seen_names:
                raise ELTContractError(f"Métrica duplicada em GaussianCopulaSpec: `{marginal.name}`.")
            seen_names.add(marginal.name)
            phases.add(marginal.phase)
        object.__setattr__(self, "marginals", marginals_tuple)

        validated_intra: dict[str, float] = {}
        for phase, rho in self.intra_phase_correlations.items():
            validate_column_identifier(phase, field_name="GaussianCopulaSpec.intra_phase_correlations")
            rho_val = _require_finite_float(rho, field_name=f"intra_phase_correlations[{phase}]")
            if not (-0.999 <= rho_val <= 0.999):
                raise ELTContractError(
                    f"Correlação intra-fase fora de [-0.999, 0.999] para fase `{phase}`: {rho_val}."
                )
            validated_intra[phase] = rho_val
        missing_phases = sorted(phases - set(validated_intra.keys()))
        if missing_phases:
            raise ELTContractError(
                f"Fases presentes em `marginals` sem correlação intra-fase declarada: {missing_phases!r}."
            )
        object.__setattr__(self, "intra_phase_correlations", validated_intra)

        inter = _require_finite_float(
            self.inter_phase_correlation, field_name="GaussianCopulaSpec.inter_phase_correlation"
        )
        if not (-0.95 <= inter <= 0.95):
            raise ELTContractError(
                f"`inter_phase_correlation` fora do intervalo seguro [-0.95, 0.95]: {inter}."
            )
        object.__setattr__(self, "inter_phase_correlation", inter)

        if self.domain_override is not None and not isinstance(self.domain_override, DomainOverrideSpec):
            raise ELTContractError(
                f"`domain_override` deve ser DomainOverrideSpec ou None; recebido: {self.domain_override!r}."
            )

        max_corr_err = _require_finite_float(self.max_abs_corr_error, field_name="max_abs_corr_error")
        max_ks = _require_finite_float(self.max_ks_stat, field_name="max_ks_stat")
        if not (0.0 < max_corr_err <= 1.0) or not (0.0 < max_ks <= 1.0):
            raise ELTContractError(
                "`max_abs_corr_error` e `max_ks_stat` devem estar em (0, 1]; "
                f"recebido max_abs_corr_error={max_corr_err}, max_ks_stat={max_ks}."
            )
        object.__setattr__(self, "max_abs_corr_error", max_corr_err)
        object.__setattr__(self, "max_ks_stat", max_ks)

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação de cópula em dicionário determinístico."""
        return {
            "marginals": [m.to_dict() for m in self.marginals],
            "intra_phase_correlations": {
                phase: float(rho) for phase, rho in sorted(self.intra_phase_correlations.items())
            },
            "inter_phase_correlation": float(self.inter_phase_correlation),
            "domain_override": self.domain_override.to_dict() if self.domain_override is not None else None,
            "max_abs_corr_error": float(self.max_abs_corr_error),
            "max_ks_stat": float(self.max_ks_stat),
        }


@dataclass(frozen=True)
class MarginalFitComparison:
    """Resultado da comparação empírica entre ajuste Gamma e Binomial Negativa."""

    metric_name: str
    expected_family: MarginalFamily
    preferred_family: MarginalFamily
    is_integer_valued: bool
    dispersion_ratio: float
    gamma_ks_stat: float
    nbinom_ks_stat: float
    gamma_aic: float
    nbinom_aic: float

    def to_dict(self) -> dict[str, Any]:
        """Serializa a comparação marginal em dicionário determinístico."""
        return {
            "metric_name": self.metric_name,
            "expected_family": self.expected_family,
            "preferred_family": self.preferred_family,
            "is_integer_valued": bool(self.is_integer_valued),
            "dispersion_ratio": float(self.dispersion_ratio),
            "gamma_ks_stat": float(self.gamma_ks_stat),
            "nbinom_ks_stat": float(self.nbinom_ks_stat),
            "gamma_aic": float(self.gamma_aic),
            "nbinom_aic": float(self.nbinom_aic),
        }


@dataclass(frozen=True)
class CopulaCalibrationReport:
    """Relatório determinístico de calibração da cópula gaussiana PRESTO."""

    schema_version: str
    domain_name: str
    n_samples: int
    seed: int
    metric_names: tuple[str, ...]
    target_correlation_matrix: tuple[tuple[float, ...], ...]
    empirical_correlation_matrix: tuple[tuple[float, ...], ...]
    intra_phase_max_abs_error: float
    global_max_abs_error: float
    marginal_comparisons: tuple[MarginalFitComparison, ...]
    passed: bool
    reason_code: str | None = None
    report_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de calibração em dicionário determinístico."""
        return {
            "schema_version": self.schema_version,
            "domain_name": self.domain_name,
            "n_samples": int(self.n_samples),
            "seed": int(self.seed),
            "metric_names": list(self.metric_names),
            "target_correlation_matrix": [list(row) for row in self.target_correlation_matrix],
            "empirical_correlation_matrix": [list(row) for row in self.empirical_correlation_matrix],
            "intra_phase_max_abs_error": float(self.intra_phase_max_abs_error),
            "global_max_abs_error": float(self.global_max_abs_error),
            "marginal_comparisons": [c.to_dict() for c in self.marginal_comparisons],
            "passed": bool(self.passed),
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True)
class PriorAblationReport:
    """Relatório de ablação de priors sintéticos (calibrado vs. ablado)."""

    ablation_mode: AblationMode
    seeds: tuple[int, ...]
    calibrated_corr_frobenius_error: float
    ablated_corr_frobenius_error: float
    corr_error_delta: float
    calibrated_mean_ks: float
    ablated_mean_ks: float
    ks_delta: float
    separation_detected: bool

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de ablação de priors em dicionário determinístico."""
        return {
            "ablation_mode": self.ablation_mode,
            "seeds": [int(s) for s in self.seeds],
            "calibrated_corr_frobenius_error": float(self.calibrated_corr_frobenius_error),
            "ablated_corr_frobenius_error": float(self.ablated_corr_frobenius_error),
            "corr_error_delta": float(self.corr_error_delta),
            "calibrated_mean_ks": float(self.calibrated_mean_ks),
            "ablated_mean_ks": float(self.ablated_mean_ks),
            "ks_delta": float(self.ks_delta),
            "separation_detected": bool(self.separation_detected),
        }


@dataclass(frozen=True)
class NestedCVSpec:
    """Especificação fail-closed de nested cross-validation sem vazamento."""

    outer_splits: int = 4
    inner_splits: int = 3
    split_strategy: NestedCVSplitStrategy = "group"
    embargo_gap: float = 0.0
    scoring: NestedCVScoring = "neg_mse"
    seed: int = 42

    def __post_init__(self) -> None:
        outer = _require_positive_int(self.outer_splits, field_name="NestedCVSpec.outer_splits", minimum=2)
        inner = _require_positive_int(self.inner_splits, field_name="NestedCVSpec.inner_splits", minimum=2)
        if self.split_strategy not in ("kfold", "stratified", "group", "temporal"):
            raise ELTContractError(
                f"`split_strategy` não suportada em NestedCVSpec: {self.split_strategy!r}."
            )
        embargo = _require_finite_float(self.embargo_gap, field_name="NestedCVSpec.embargo_gap")
        if embargo < 0.0:
            raise ELTContractError(f"`embargo_gap` deve ser >= 0.0; recebido: {embargo}.")
        if self.scoring not in ("neg_mse", "r2", "accuracy"):
            raise ELTContractError(f"`scoring` não suportado em NestedCVSpec: {self.scoring!r}.")
        seed = _require_positive_int(self.seed, field_name="NestedCVSpec.seed", minimum=0)
        object.__setattr__(self, "outer_splits", outer)
        object.__setattr__(self, "inner_splits", inner)
        object.__setattr__(self, "embargo_gap", embargo)
        object.__setattr__(self, "seed", seed)

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação de nested-CV em dicionário determinístico."""
        return {
            "outer_splits": int(self.outer_splits),
            "inner_splits": int(self.inner_splits),
            "split_strategy": self.split_strategy,
            "embargo_gap": float(self.embargo_gap),
            "scoring": self.scoring,
            "seed": int(self.seed),
        }


@dataclass(frozen=True)
class NestedCVFoldResult:
    """Resultado auditável de um fold externo do nested-CV."""

    fold_index: int
    train_size: int
    test_size: int
    best_params: dict[str, Any]
    inner_best_score: float
    outer_score: float

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do fold externo em dicionário determinístico."""
        return {
            "fold_index": int(self.fold_index),
            "train_size": int(self.train_size),
            "test_size": int(self.test_size),
            "best_params": {str(k): v for k, v in sorted(self.best_params.items())},
            "inner_best_score": float(self.inner_best_score),
            "outer_score": float(self.outer_score),
        }


@dataclass(frozen=True)
class NestedCVReport:
    """Relatório completo de nested-CV com escores out-of-fold e auditoria de vazamento."""

    spec: NestedCVSpec
    fold_results: tuple[NestedCVFoldResult, ...]
    mean_outer_score: float
    std_outer_score: float
    oof_scores: tuple[float, ...]
    oof_indices: tuple[int, ...]
    leakage_checked: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de nested-CV em dicionário determinístico."""
        return {
            "spec": self.spec.to_dict(),
            "fold_results": [f.to_dict() for f in self.fold_results],
            "mean_outer_score": float(self.mean_outer_score),
            "std_outer_score": float(self.std_outer_score),
            "oof_scores": [float(s) for s in self.oof_scores],
            "oof_indices": [int(i) for i in self.oof_indices],
            "leakage_checked": bool(self.leakage_checked),
        }


@dataclass(frozen=True)
class MovingBlockBootstrapResult:
    """Resultado determinístico do moving-block bootstrap (MBB) para séries autocorrelacionadas."""

    statistic: BootstrapStatistic
    point_estimate: float
    bootstrap_mean: float
    bootstrap_se: float
    ci_low: float
    ci_high: float
    alpha: float
    block_size: int
    n_resamples: int
    seed: int

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do moving-block bootstrap em dicionário determinístico."""
        return {
            "statistic": self.statistic,
            "point_estimate": float(self.point_estimate),
            "bootstrap_mean": float(self.bootstrap_mean),
            "bootstrap_se": float(self.bootstrap_se),
            "ci_low": float(self.ci_low),
            "ci_high": float(self.ci_high),
            "alpha": float(self.alpha),
            "block_size": int(self.block_size),
            "n_resamples": int(self.n_resamples),
            "seed": int(self.seed),
        }


@dataclass(frozen=True)
class PairedDifferenceBootstrapResult:
    """Resultado do paired-difference bootstrap comparando candidato vs. baseline."""

    mean_difference: float
    ci_low: float
    ci_high: float
    p_value_two_sided: float
    p_value_one_sided: float
    cohens_dz: float
    alpha: float
    block_size: int
    n_resamples: int
    seed: int
    verdict: PairedBootstrapVerdict

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do paired-difference bootstrap em dicionário determinístico."""
        return {
            "mean_difference": float(self.mean_difference),
            "ci_low": float(self.ci_low),
            "ci_high": float(self.ci_high),
            "p_value_two_sided": float(self.p_value_two_sided),
            "p_value_one_sided": float(self.p_value_one_sided),
            "cohens_dz": float(self.cohens_dz),
            "alpha": float(self.alpha),
            "block_size": int(self.block_size),
            "n_resamples": int(self.n_resamples),
            "seed": int(self.seed),
            "verdict": self.verdict,
        }


@dataclass(frozen=True)
class PrestoValidationVerdict:
    """Veredito consolidado e verificável por SHA-256 do harness PRESTO."""

    schema_version: str
    verdict: HarnessVerdictStatus
    reason_code: str | None
    copula_report: CopulaCalibrationReport
    ablation_report: PriorAblationReport
    nested_cv_report: NestedCVReport
    mbb_result: MovingBlockBootstrapResult
    paired_bootstrap_result: PairedDifferenceBootstrapResult
    report_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito consolidado em dicionário determinístico."""
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "copula_report": self.copula_report.to_dict(),
            "ablation_report": self.ablation_report.to_dict(),
            "nested_cv_report": self.nested_cv_report.to_dict(),
            "mbb_result": self.mbb_result.to_dict(),
            "paired_bootstrap_result": self.paired_bootstrap_result.to_dict(),
        }

    def compute_canonical_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`) do veredito."""
        return hashlib.sha256(canonical_jcs_bytes(self.to_dict())).hexdigest()


@runtime_checkable
class PrestoCopulaCalibrator(Protocol):
    """Protocolo para calibração de cópula gaussiana e ablação de priors PRESTO."""

    def build_target_correlation_matrix(self, spec: GaussianCopulaSpec) -> np.ndarray:
        """Monta e valida a matriz de correlação positiva-definida alvo."""
        ...

    def sample(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int,
        seed: int = 0,
    ) -> dict[str, np.ndarray]:
        """Gera amostras sintéticas correlacionadas via cópula gaussiana."""
        ...

    def calibrate(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int = 2000,
        seed: int = 0,
        fail_closed: bool = True,
    ) -> CopulaCalibrationReport:
        """Executa calibração intra-fase e comparação Gamma vs. Binomial Negativa."""
        ...

    def run_prior_ablation(
        self,
        spec: GaussianCopulaSpec,
        *,
        ablation_mode: AblationMode = "independent_marginals",
        n_samples: int = 1500,
        seeds: Sequence[int] = (0, 1, 2),
    ) -> PriorAblationReport:
        """Compara priors sintéticos calibrados contra priors ablados em múltiplas seeds."""
        ...


@runtime_checkable
class NestedCVValidator(Protocol):
    """Protocolo para execução de nested-CV sem vazamento sobre `scikit-learn`."""

    def run_nested_cv(
        self,
        X: np.ndarray,
        y: np.ndarray,
        *,
        estimator_factory: Callable[[], Any],
        param_grid: Sequence[Mapping[str, Any]],
        spec: NestedCVSpec,
        groups: np.ndarray | Sequence[Any] | None = None,
        timestamps: np.ndarray | Sequence[Any] | None = None,
    ) -> NestedCVReport:
        """Executa nested-CV com seleção interna por fold e auditoria fail-closed de vazamento."""
        ...


def _validate_1d_finite(
    values: np.ndarray | Sequence[Any], *, field_name: str, min_len: int = 1
) -> np.ndarray:
    """Valida vetor numérico 1D finito em modo fail-closed."""
    arr = np.asarray(values, dtype=float)
    if arr.ndim != 1 or len(arr) < min_len:
        raise ELTContractError(
            f"`{field_name}` deve ser 1D com tamanho >= {min_len}; recebido shape={arr.shape}."
        )
    if not np.all(np.isfinite(arr)):
        raise ELTContractError(f"`{field_name}` contém valor(es) não finitos (NaN/±Inf).")
    return arr


def _validate_group_vector(groups: np.ndarray | Sequence[Any], expected_len: int) -> np.ndarray:
    """Valida vetor de grupos 1D sem nulos/NaN/Inf em modo fail-closed."""
    arr = np.asarray(groups)
    if arr.ndim != 1 or len(arr) != expected_len:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `groups` deve ser 1D com tamanho {expected_len}; "
            f"recebido shape={arr.shape}."
        )
    if arr.dtype == object and any(item is None for item in arr.tolist()):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `groups` contém valor(es) None.")
    if np.issubdtype(arr.dtype, np.floating) and not np.all(np.isfinite(arr)):
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: `groups` contém valor(es) NaN/Inf.")
    return arr


def audit_split_leakage(
    train_idx: np.ndarray | Sequence[int],
    test_idx: np.ndarray | Sequence[int],
    *,
    groups: np.ndarray | Sequence[Any] | None = None,
    timestamps: np.ndarray | Sequence[Any] | None = None,
    embargo_gap: float = 0.0,
    context: str = "split",
) -> None:
    """Audita partição treino/teste em modo fail-closed contra vazamento de índices, grupos ou tempo."""
    train_arr = np.asarray(train_idx, dtype=int)
    test_arr = np.asarray(test_idx, dtype=int)
    if train_arr.ndim != 1 or test_arr.ndim != 1 or len(train_arr) == 0 or len(test_arr) == 0:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: partição degenerada em `{context}` "
            f"(train={train_arr.shape}, test={test_arr.shape})."
        )
    embargo = _require_finite_float(embargo_gap, field_name="embargo_gap")
    if embargo < 0.0:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: `embargo_gap` negativo em `{context}`: {embargo}."
        )

    train_set = set(train_arr.tolist())
    test_set = set(test_arr.tolist())
    idx_overlap = train_set & test_set
    if idx_overlap:
        raise ELTContractError(
            f"{REASON_REJECTED_LEAKAGE}: sobreposição de índices entre treino e teste em `{context}`: "
            f"{sorted(idx_overlap)[:8]!r}."
        )

    max_index = max(int(np.max(train_arr)), int(np.max(test_arr)))
    min_index = min(int(np.min(train_arr)), int(np.min(test_arr)))
    if min_index < 0:
        raise ELTContractError(f"{REASON_REJECTED_LEAKAGE}: índice negativo detectado em `{context}`.")

    if groups is not None:
        grp = _validate_group_vector(groups, len(groups))
        if max_index >= len(grp):
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: índice {max_index} excede tamanho de `groups` ({len(grp)})."
            )
        grp_overlap = set(grp[train_arr].tolist()) & set(grp[test_arr].tolist())
        if grp_overlap:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: sobreposição de grupos entre treino e teste em `{context}`: "
                f"{sorted(grp_overlap, key=str)[:8]!r}."
            )

    if timestamps is not None:
        ts = _validate_1d_finite(timestamps, field_name="timestamps", min_len=2)
        if max_index >= len(ts):
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: índice {max_index} excede tamanho de `timestamps` ({len(ts)})."
            )
        max_train_ts = float(np.max(ts[train_arr]))
        min_test_ts = float(np.min(ts[test_arr]))
        if max_train_ts + embargo > min_test_ts:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: violação temporal/embargo em `{context}` "
                f"(max_train_ts={max_train_ts}, embargo_gap={embargo}, min_test_ts={min_test_ts})."
            )


def _discrete_nbinom_ks_stat(counts: np.ndarray, nb_n: float, nb_p: float) -> float:
    """Calcula a distância KS discreta exata sup_x |F_emp(x) - F_nb(x)| sobre o suporte único."""
    from scipy import stats

    unique_vals, freqs = np.unique(counts, return_counts=True)
    n_obs = float(len(counts))
    cum_hi = np.cumsum(freqs, dtype=float) / n_obs
    cum_lo = np.concatenate(([0.0], cum_hi[:-1]))
    cdf_hi = stats.nbinom.cdf(unique_vals, nb_n, nb_p)
    cdf_lo = stats.nbinom.cdf(unique_vals - 1, nb_n, nb_p)
    return float(np.max(np.maximum(np.abs(cum_hi - cdf_hi), np.abs(cum_lo - cdf_lo))))


def compare_gamma_vs_negative_binomial(
    samples: np.ndarray | Sequence[float],
    *,
    metric_name: str,
    expected_family: MarginalFamily,
) -> MarginalFitComparison:
    """Compara ajuste empírico Gamma vs. Binomial Negativa usando `scipy.stats`."""
    from scipy import stats

    validate_column_identifier(metric_name, field_name="metric_name")
    arr = _validate_1d_finite(samples, field_name=f"samples[{metric_name}]", min_len=20)
    if float(np.min(arr)) < 0.0:
        raise ELTContractError(
            f"Amostras para `{metric_name}` devem ser não negativas; mínimo recebido={float(np.min(arr))}."
        )

    is_integer_valued = bool(np.all(np.isclose(arr, np.rint(arr), atol=1e-9)))
    mean_val = float(np.mean(arr))
    var_val = float(np.var(arr, ddof=1))
    dispersion_ratio = float(var_val / max(mean_val, 1e-12))

    # Ajuste Gamma contínuo (floc=0 preserva suporte estritamente positivo).
    pos = np.where(arr > 0.0, arr, 1e-9)
    shape_hat, _loc_hat, scale_hat = stats.gamma.fit(pos, floc=0.0)
    gamma_ks = float(stats.kstest(pos, "gamma", args=(shape_hat, 0.0, scale_hat)).statistic)
    gamma_ll = float(np.sum(stats.gamma.logpdf(pos, a=shape_hat, loc=0.0, scale=scale_hat)))
    gamma_aic = float(4.0 - 2.0 * gamma_ll) if math.isfinite(gamma_ll) else 1e18

    # Ajuste Binomial Negativa discreta (método dos momentos com guarda para equidispersão).
    counts = np.maximum(np.rint(arr), 0.0).astype(int)
    if var_val > mean_val + 1e-9 and mean_val > 0.0:
        nb_n = max((mean_val * mean_val) / (var_val - mean_val), 1e-4)
        nb_p = float(np.clip(nb_n / (nb_n + mean_val), 1e-6, 1.0 - 1e-6))
    else:
        nb_n = max(mean_val * 100.0, 1.0)
        nb_p = float(np.clip(nb_n / (nb_n + max(mean_val, 1e-6)), 1e-6, 1.0 - 1e-6))

    nbinom_ks = _discrete_nbinom_ks_stat(counts, nb_n, nb_p)
    nb_ll = float(np.sum(stats.nbinom.logpmf(counts, nb_n, nb_p)))
    nbinom_aic = float(4.0 - 2.0 * nb_ll) if math.isfinite(nb_ll) else 1e18

    if not is_integer_valued:
        preferred_family: MarginalFamily = "gamma"
    elif dispersion_ratio > 1.05 and nbinom_ks <= gamma_ks + 0.05:
        preferred_family = "negative_binomial"
    else:
        preferred_family = "negative_binomial" if nbinom_ks <= gamma_ks else "gamma"

    return MarginalFitComparison(
        metric_name=metric_name,
        expected_family=expected_family,
        preferred_family=preferred_family,
        is_integer_valued=is_integer_valued,
        dispersion_ratio=dispersion_ratio,
        gamma_ks_stat=gamma_ks,
        nbinom_ks_stat=nbinom_ks,
        gamma_aic=gamma_aic,
        nbinom_aic=nbinom_aic,
    )


def _resolve_copula_spec(
    spec: GaussianCopulaSpec,
) -> tuple[tuple[MarginalSpec, ...], dict[str, float], str]:
    """Aplica overrides de domínio em modo fail-closed e retorna marginais e correlações efetivas."""
    effective_intra = dict(spec.intra_phase_correlations)
    known_phases = {m.phase for m in spec.marginals}
    marginal_by_name = {m.name: m for m in spec.marginals}
    domain_name = "default"

    if spec.domain_override is not None:
        domain_name = spec.domain_override.domain_name
        for phase, rho in spec.domain_override.intra_phase_corr_overrides.items():
            if phase not in known_phases:
                raise ELTContractError(
                    f"Fase desconhecida em DomainOverrideSpec (`{domain_name}`): `{phase}`."
                )
            effective_intra[phase] = float(rho)
        for metric_name, override_marginal in spec.domain_override.marginal_overrides.items():
            if metric_name not in marginal_by_name:
                raise ELTContractError(
                    f"Métrica desconhecida em DomainOverrideSpec (`{domain_name}`): `{metric_name}`."
                )
            if override_marginal.phase != marginal_by_name[metric_name].phase:
                raise ELTContractError(
                    f"Fase divergente no override da métrica `{metric_name}`: "
                    f"esperado `{marginal_by_name[metric_name].phase}`, obtido `{override_marginal.phase}`."
                )
            marginal_by_name[metric_name] = override_marginal

    effective_marginals = tuple(marginal_by_name[m.name] for m in spec.marginals)
    return effective_marginals, effective_intra, domain_name


def _empirical_gaussian_copula_corr(samples_matrix: np.ndarray) -> np.ndarray:
    """Estima matriz de correlação latente gaussiana a partir da correlação de Spearman (`2*sin(pi*rho_s/6)`)."""
    from scipy import stats

    corr_res = stats.spearmanr(samples_matrix, axis=0)
    spearman_mat = np.asarray(corr_res.statistic, dtype=float)
    if spearman_mat.ndim == 0:
        spearman_mat = np.array([[1.0, float(spearman_mat)], [float(spearman_mat), 1.0]], dtype=float)
    latent = 2.0 * np.sin((math.pi / 6.0) * np.clip(spearman_mat, -1.0, 1.0))
    np.fill_diagonal(latent, 1.0)
    return latent


class GaussianCopulaCalibrator:
    """Calibrador de cópula gaussiana PRESTO com overrides de domínio e ablação de priors."""

    def build_target_correlation_matrix(self, spec: GaussianCopulaSpec) -> np.ndarray:
        """Monta e valida a matriz de correlação positiva-definida alvo."""
        from scipy import linalg

        effective_marginals, effective_intra, _ = _resolve_copula_spec(spec)
        dim = len(effective_marginals)
        matrix = np.eye(dim, dtype=float)
        for i in range(dim):
            for j in range(i + 1, dim):
                if effective_marginals[i].phase == effective_marginals[j].phase:
                    rho = float(effective_intra[effective_marginals[i].phase])
                else:
                    rho = float(spec.inter_phase_correlation)
                matrix[i, j] = rho
                matrix[j, i] = rho

        if not np.all(np.isfinite(matrix)):
            raise ELTContractError("Matriz de correlação alvo contém valores não finitos.")
        try:
            linalg.cholesky(matrix, lower=True)
        except linalg.LinAlgError as exc:
            raise ELTContractError(
                "Matriz de correlação alvo não é positiva-definida (falha na fatoração de Cholesky)."
            ) from exc
        return matrix

    def sample(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int,
        seed: int = 0,
    ) -> dict[str, np.ndarray]:
        """Gera amostras sintéticas correlacionadas via cópula gaussiana."""
        from scipy import linalg, stats

        n_obs = _require_positive_int(n_samples, field_name="n_samples", minimum=20)
        seed_val = _require_positive_int(seed, field_name="seed", minimum=0)
        effective_marginals, _, _ = _resolve_copula_spec(spec)
        corr = self.build_target_correlation_matrix(spec)
        chol = linalg.cholesky(corr, lower=True)

        rng = np.random.default_rng(seed_val)
        z = rng.standard_normal(size=(n_obs, len(effective_marginals))) @ chol.T
        u = np.clip(stats.norm.cdf(z), 1e-12, 1.0 - 1e-12)

        output: dict[str, np.ndarray] = {}
        for idx, marginal in enumerate(effective_marginals):
            if marginal.family == "gamma":
                values = stats.gamma.ppf(u[:, idx], a=marginal.param_a, scale=marginal.param_b)
            else:
                values = stats.nbinom.ppf(u[:, idx], n=marginal.param_a, p=marginal.param_b)
            output[marginal.name] = np.asarray(values, dtype=float)
        return output

    def calibrate(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int = 2000,
        seed: int = 0,
        fail_closed: bool = True,
    ) -> CopulaCalibrationReport:
        """Executa calibração intra-fase e comparação Gamma vs. Binomial Negativa."""
        effective_marginals, _, domain_name = _resolve_copula_spec(spec)
        target_corr = self.build_target_correlation_matrix(spec)
        samples_map = self.sample(spec, n_samples=n_samples, seed=seed)

        metric_names = tuple(m.name for m in effective_marginals)
        matrix = np.column_stack([samples_map[name] for name in metric_names])
        empirical_corr = _empirical_gaussian_copula_corr(matrix)

        dim = len(effective_marginals)
        intra_errors: list[float] = []
        global_errors: list[float] = []
        for i in range(dim):
            for j in range(i + 1, dim):
                err = abs(float(empirical_corr[i, j]) - float(target_corr[i, j]))
                global_errors.append(err)
                if effective_marginals[i].phase == effective_marginals[j].phase:
                    intra_errors.append(err)

        intra_max_err = max(intra_errors) if intra_errors else 0.0
        global_max_err = max(global_errors) if global_errors else 0.0

        comparisons = tuple(
            compare_gamma_vs_negative_binomial(
                samples_map[m.name], metric_name=m.name, expected_family=m.family
            )
            for m in effective_marginals
        )

        marginal_ok = all(
            cmp.preferred_family == cmp.expected_family
            and (
                cmp.gamma_ks_stat <= spec.max_ks_stat
                if cmp.expected_family == "gamma"
                else cmp.nbinom_ks_stat <= spec.max_ks_stat
            )
            for cmp in comparisons
        )
        passed = bool(intra_max_err <= spec.max_abs_corr_error and marginal_ok)
        reason_code = None if passed else REASON_REJECTED_CALIBRATION

        draft_report = CopulaCalibrationReport(
            schema_version=PRESTO_HARNESS_SCHEMA_VERSION,
            domain_name=domain_name,
            n_samples=int(n_samples),
            seed=int(seed),
            metric_names=metric_names,
            target_correlation_matrix=tuple(
                tuple(round(float(val), 10) for val in row) for row in target_corr
            ),
            empirical_correlation_matrix=tuple(
                tuple(round(float(val), 10) for val in row) for row in empirical_corr
            ),
            intra_phase_max_abs_error=float(intra_max_err),
            global_max_abs_error=float(global_max_err),
            marginal_comparisons=comparisons,
            passed=passed,
            reason_code=reason_code,
            report_sha256="",
        )
        digest = hashlib.sha256(canonical_jcs_bytes(draft_report.to_dict())).hexdigest()
        report = CopulaCalibrationReport(
            schema_version=draft_report.schema_version,
            domain_name=draft_report.domain_name,
            n_samples=draft_report.n_samples,
            seed=draft_report.seed,
            metric_names=draft_report.metric_names,
            target_correlation_matrix=draft_report.target_correlation_matrix,
            empirical_correlation_matrix=draft_report.empirical_correlation_matrix,
            intra_phase_max_abs_error=draft_report.intra_phase_max_abs_error,
            global_max_abs_error=draft_report.global_max_abs_error,
            marginal_comparisons=draft_report.marginal_comparisons,
            passed=draft_report.passed,
            reason_code=draft_report.reason_code,
            report_sha256=digest,
        )
        if not passed and fail_closed:
            raise ELTContractError(
                f"{REASON_REJECTED_CALIBRATION}: calibração de cópula falhou "
                f"(intra_phase_max_abs_error={intra_max_err:.4f} > {spec.max_abs_corr_error:.4f}, "
                f"marginal_ok={marginal_ok})."
            )
        return report

    def run_prior_ablation(
        self,
        spec: GaussianCopulaSpec,
        *,
        ablation_mode: AblationMode = "independent_marginals",
        n_samples: int = 1500,
        seeds: Sequence[int] = (0, 1, 2),
    ) -> PriorAblationReport:
        """Compara priors sintéticos calibrados contra priors ablados em múltiplas seeds."""
        from scipy import stats

        if ablation_mode not in ("independent_marginals", "no_domain_override", "uniform_uncalibrated"):
            raise ELTContractError(f"`ablation_mode` não suportado: {ablation_mode!r}.")
        seed_tuple = tuple(_require_positive_int(s, field_name="seeds", minimum=0) for s in seeds)
        if not seed_tuple:
            raise ELTContractError("`seeds` em run_prior_ablation não pode ser vazio.")

        effective_marginals, _, _ = _resolve_copula_spec(spec)
        target_corr = self.build_target_correlation_matrix(spec)
        metric_names = tuple(m.name for m in effective_marginals)

        cal_frob_errors: list[float] = []
        abl_frob_errors: list[float] = []
        cal_ks_scores: list[float] = []
        abl_ks_scores: list[float] = []

        for seed_val in seed_tuple:
            cal_samples = self.sample(spec, n_samples=n_samples, seed=seed_val)
            cal_mat = np.column_stack([cal_samples[name] for name in metric_names])
            cal_emp_corr = _empirical_gaussian_copula_corr(cal_mat)
            cal_frob_errors.append(float(np.linalg.norm(cal_emp_corr - target_corr, ord="fro")))

            if ablation_mode == "independent_marginals":
                indep_spec = GaussianCopulaSpec(
                    marginals=effective_marginals,
                    intra_phase_correlations={m.phase: 0.0 for m in effective_marginals},
                    inter_phase_correlation=0.0,
                    domain_override=None,
                    max_abs_corr_error=spec.max_abs_corr_error,
                    max_ks_stat=spec.max_ks_stat,
                )
                abl_samples = self.sample(indep_spec, n_samples=n_samples, seed=seed_val)
            elif ablation_mode == "no_domain_override":
                base_spec = GaussianCopulaSpec(
                    marginals=spec.marginals,
                    intra_phase_correlations=spec.intra_phase_correlations,
                    inter_phase_correlation=spec.inter_phase_correlation,
                    domain_override=None,
                    max_abs_corr_error=spec.max_abs_corr_error,
                    max_ks_stat=spec.max_ks_stat,
                )
                abl_samples = self.sample(base_spec, n_samples=n_samples, seed=seed_val)
            else:
                rng = np.random.default_rng(seed_val)
                abl_samples = {name: rng.uniform(0.0, 10.0, size=n_samples) for name in metric_names}

            abl_mat = np.column_stack([abl_samples[name] for name in metric_names])
            abl_emp_corr = _empirical_gaussian_copula_corr(abl_mat)
            abl_frob_errors.append(float(np.linalg.norm(abl_emp_corr - target_corr, ord="fro")))

            seed_cal_ks: list[float] = []
            seed_abl_ks: list[float] = []
            for m in effective_marginals:
                if m.family == "gamma":
                    ks_cal = float(
                        stats.kstest(cal_samples[m.name], "gamma", args=(m.param_a, 0.0, m.param_b)).statistic
                    )
                    ks_abl = float(
                        stats.kstest(abl_samples[m.name], "gamma", args=(m.param_a, 0.0, m.param_b)).statistic
                    )
                else:
                    ks_cal = _discrete_nbinom_ks_stat(
                        np.maximum(np.rint(cal_samples[m.name]), 0.0).astype(int), m.param_a, m.param_b
                    )
                    ks_abl = _discrete_nbinom_ks_stat(
                        np.maximum(np.rint(abl_samples[m.name]), 0.0).astype(int), m.param_a, m.param_b
                    )

                seed_cal_ks.append(ks_cal)
                seed_abl_ks.append(ks_abl)

            cal_ks_scores.append(float(np.mean(seed_cal_ks)))
            abl_ks_scores.append(float(np.mean(seed_abl_ks)))

        mean_cal_frob = float(np.mean(cal_frob_errors))
        mean_abl_frob = float(np.mean(abl_frob_errors))
        corr_delta = mean_abl_frob - mean_cal_frob
        mean_cal_ks = float(np.mean(cal_ks_scores))
        mean_abl_ks = float(np.mean(abl_ks_scores))
        ks_delta = mean_abl_ks - mean_cal_ks
        separation_detected = bool(corr_delta > 0.05 or ks_delta > 0.05)

        return PriorAblationReport(
            ablation_mode=ablation_mode,
            seeds=seed_tuple,
            calibrated_corr_frobenius_error=mean_cal_frob,
            ablated_corr_frobenius_error=mean_abl_frob,
            corr_error_delta=corr_delta,
            calibrated_mean_ks=mean_cal_ks,
            ablated_mean_ks=mean_abl_ks,
            ks_delta=ks_delta,
            separation_detected=separation_detected,
        )


def _import_sklearn_components() -> dict[str, Any]:
    """Importa componentes `scikit-learn` de forma preguiçosa e fail-closed."""
    try:
        from sklearn.base import clone
        from sklearn.exceptions import NotFittedError
        from sklearn.metrics import accuracy_score, mean_squared_error, r2_score
        from sklearn.model_selection import GroupKFold, KFold, StratifiedKFold, TimeSeriesSplit
        from sklearn.utils.validation import check_is_fitted
    except ImportError as exc:
        raise ELTContractError(
            "Dependência `scikit-learn` ausente; instale o extra `arkhe-rf[analytics]` para executar nested-CV."
        ) from exc

    return {
        "clone": clone,
        "NotFittedError": NotFittedError,
        "accuracy_score": accuracy_score,
        "mean_squared_error": mean_squared_error,
        "r2_score": r2_score,
        "GroupKFold": GroupKFold,
        "KFold": KFold,
        "StratifiedKFold": StratifiedKFold,
        "TimeSeriesSplit": TimeSeriesSplit,
        "check_is_fitted": check_is_fitted,
    }


def _score_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scoring: NestedCVScoring,
    sk: Mapping[str, Any],
) -> tuple[float, np.ndarray]:
    """Calcula escore agregado e vetor de escores por amostra para nested-CV."""
    if scoring == "neg_mse":
        mse = float(sk["mean_squared_error"](y_true, y_pred))
        per_sample = -np.square(np.asarray(y_true, dtype=float) - np.asarray(y_pred, dtype=float))
        return -mse, per_sample
    if scoring == "r2":
        score = float(sk["r2_score"](y_true, y_pred))
        per_sample = -np.square(np.asarray(y_true, dtype=float) - np.asarray(y_pred, dtype=float))
        return score, per_sample
    acc = float(sk["accuracy_score"](y_true, y_pred))
    per_sample = (np.asarray(y_true) == np.asarray(y_pred)).astype(float)
    return acc, per_sample


def _build_cv_splits(
    X: np.ndarray,
    y: np.ndarray,
    *,
    n_splits: int,
    strategy: NestedCVSplitStrategy,
    seed: int,
    groups: np.ndarray | None,
    timestamps: np.ndarray | None,
    embargo_gap: float,
    sk: Mapping[str, Any],
) -> list[tuple[np.ndarray, np.ndarray]]:
    """Constrói partições CV respeitando estratégia de grupo/temporal/estratificada em modo fail-closed."""
    if strategy == "group":
        if groups is None:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: estratégia `group` exige vetor `groups` não nulo."
            )
        unique_groups = np.unique(groups)
        if len(unique_groups) < n_splits:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: número de grupos distintos ({len(unique_groups)}) "
                f"é menor que `n_splits` ({n_splits})."
            )
        splitter = sk["GroupKFold"](n_splits=n_splits)
        return [
            (np.asarray(tr, dtype=int), np.asarray(te, dtype=int))
            for tr, te in splitter.split(X, y, groups=groups)
        ]

    if strategy == "temporal":
        if timestamps is None:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: estratégia `temporal` exige vetor `timestamps` não nulo."
            )
        order = np.argsort(timestamps, kind="mergesort")
        splitter = sk["TimeSeriesSplit"](n_splits=n_splits)
        splits: list[tuple[np.ndarray, np.ndarray]] = []
        for tr_pos, te_pos in splitter.split(order):
            tr_idx = np.asarray(order[tr_pos], dtype=int)
            te_idx = np.asarray(order[te_pos], dtype=int)
            if embargo_gap > 0.0:
                min_test_ts = float(np.min(timestamps[te_idx]))
                keep_mask = timestamps[tr_idx] + embargo_gap <= min_test_ts
                tr_idx = tr_idx[keep_mask]
            if len(tr_idx) == 0 or len(te_idx) == 0:
                raise ELTContractError(
                    f"{REASON_REJECTED_LEAKAGE}: embargo_gap={embargo_gap} esvaziou fold temporal."
                )
            splits.append((tr_idx, te_idx))
        return splits

    if strategy == "stratified":
        splitter = sk["StratifiedKFold"](n_splits=n_splits, shuffle=True, random_state=seed)
        return [(np.asarray(tr, dtype=int), np.asarray(te, dtype=int)) for tr, te in splitter.split(X, y)]

    splitter = sk["KFold"](n_splits=n_splits, shuffle=True, random_state=seed)
    return [(np.asarray(tr, dtype=int), np.asarray(te, dtype=int)) for tr, te in splitter.split(X, y)]


class SklearnNestedCVHarness:
    """Harness de nested-CV sem vazamento sobre `scikit-learn` com guarda `REASON_REJECTED_LEAKAGE`."""

    def run_nested_cv(
        self,
        X: np.ndarray,
        y: np.ndarray,
        *,
        estimator_factory: Callable[[], Any],
        param_grid: Sequence[Mapping[str, Any]],
        spec: NestedCVSpec,
        groups: np.ndarray | Sequence[Any] | None = None,
        timestamps: np.ndarray | Sequence[Any] | None = None,
    ) -> NestedCVReport:
        """Executa nested-CV com seleção interna por fold e auditoria fail-closed de vazamento."""
        sk = _import_sklearn_components()

        X_arr = np.asarray(X, dtype=float)
        y_arr = np.asarray(y)
        if X_arr.ndim != 2 or y_arr.ndim != 1 or len(X_arr) != len(y_arr) or len(y_arr) < 4:
            raise ELTContractError(
                f"Dimensões inválidas para nested-CV: X.shape={X_arr.shape}, y.shape={y_arr.shape}."
            )
        if not np.all(np.isfinite(X_arr)):
            raise ELTContractError("`X` contém valores não finitos (NaN/±Inf).")
        if np.issubdtype(y_arr.dtype, np.floating) and not np.all(np.isfinite(y_arr)):
            raise ELTContractError("`y` contém valores não finitos (NaN/±Inf).")
        if not param_grid:
            raise ELTContractError("`param_grid` em run_nested_cv não pode ser vazio.")

        # Rejeita estimador pré-ajustado antes de iniciar qualquer partição (prevenção de vazamento).
        probe_est = estimator_factory()
        try:
            sk["check_is_fitted"](probe_est)
        except sk["NotFittedError"]:
            pass
        else:
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: estimador pré-ajustado detectado em `estimator_factory`; "
                "forneça um estimador não ajustado para garantir nested-CV sem vazamento."
            )

        grp_arr = _validate_group_vector(groups, len(y_arr)) if groups is not None else None
        ts_arr = (
            _validate_1d_finite(timestamps, field_name="timestamps", min_len=len(y_arr))
            if timestamps is not None
            else None
        )
        if ts_arr is not None and len(ts_arr) != len(y_arr):
            raise ELTContractError(
                f"{REASON_REJECTED_LEAKAGE}: `timestamps` ({len(ts_arr)}) diverge de `y` ({len(y_arr)})."
            )

        outer_splits = _build_cv_splits(
            X_arr,
            y_arr,
            n_splits=spec.outer_splits,
            strategy=spec.split_strategy,
            seed=spec.seed,
            groups=grp_arr,
            timestamps=ts_arr,
            embargo_gap=spec.embargo_gap,
            sk=sk,
        )

        fold_results: list[NestedCVFoldResult] = []
        oof_scores_list: list[float] = []
        oof_indices_list: list[int] = []

        for fold_idx, (train_idx, test_idx) in enumerate(outer_splits):
            audit_split_leakage(
                train_idx,
                test_idx,
                groups=grp_arr,
                timestamps=ts_arr,
                embargo_gap=spec.embargo_gap,
                context=f"outer_fold_{fold_idx}",
            )

            X_tr, y_tr = X_arr[train_idx], y_arr[train_idx]
            grp_tr = grp_arr[train_idx] if grp_arr is not None else None
            ts_tr = ts_arr[train_idx] if ts_arr is not None else None

            inner_splits = _build_cv_splits(
                X_tr,
                y_tr,
                n_splits=spec.inner_splits,
                strategy=spec.split_strategy,
                seed=spec.seed + fold_idx + 1,
                groups=grp_tr,
                timestamps=ts_tr,
                embargo_gap=spec.embargo_gap,
                sk=sk,
            )

            best_params: dict[str, Any] = dict(param_grid[0])
            best_inner_score = -math.inf

            for candidate_params in param_grid:
                inner_fold_scores: list[float] = []
                for inner_idx, (in_tr, in_val) in enumerate(inner_splits):
                    audit_split_leakage(
                        in_tr,
                        in_val,
                        groups=grp_tr,
                        timestamps=ts_tr,
                        embargo_gap=spec.embargo_gap,
                        context=f"outer_{fold_idx}_inner_{inner_idx}",
                    )
                    est = sk["clone"](probe_est)
                    est.set_params(**dict(candidate_params))
                    est.fit(X_tr[in_tr], y_tr[in_tr])
                    preds = est.predict(X_tr[in_val])
                    fold_score, _ = _score_predictions(y_tr[in_val], preds, spec.scoring, sk)
                    inner_fold_scores.append(fold_score)

                mean_inner = float(np.mean(inner_fold_scores))
                if mean_inner > best_inner_score:
                    best_inner_score = mean_inner
                    best_params = dict(candidate_params)

            final_est = sk["clone"](probe_est)
            final_est.set_params(**best_params)
            final_est.fit(X_tr, y_tr)
            outer_preds = final_est.predict(X_arr[test_idx])
            outer_score, sample_scores = _score_predictions(y_arr[test_idx], outer_preds, spec.scoring, sk)

            fold_results.append(
                NestedCVFoldResult(
                    fold_index=fold_idx,
                    train_size=int(len(train_idx)),
                    test_size=int(len(test_idx)),
                    best_params=best_params,
                    inner_best_score=float(best_inner_score),
                    outer_score=float(outer_score),
                )
            )
            oof_scores_list.extend(float(s) for s in sample_scores.tolist())
            oof_indices_list.extend(int(i) for i in test_idx.tolist())

        outer_score_values = [f.outer_score for f in fold_results]
        return NestedCVReport(
            spec=spec,
            fold_results=tuple(fold_results),
            mean_outer_score=float(np.mean(outer_score_values)),
            std_outer_score=float(np.std(outer_score_values, ddof=0)),
            oof_scores=tuple(oof_scores_list),
            oof_indices=tuple(oof_indices_list),
            leakage_checked=True,
        )


def _compute_bootstrap_stat(arr: np.ndarray, statistic: BootstrapStatistic) -> float:
    """Calcula a estatística escalar solicitada para um vetor 1D."""
    if statistic == "mean":
        return float(np.mean(arr))
    if statistic == "median":
        return float(np.median(arr))
    if statistic == "rmse":
        return float(np.sqrt(np.mean(np.square(arr))))
    raise ELTContractError(f"Estatística bootstrap não suportada: {statistic!r}.")


def _moving_block_resample(
    arr: np.ndarray,
    *,
    block_size: int,
    n_resamples: int,
    rng: np.random.Generator,
) -> np.ndarray:
    """Gera matriz `(n_resamples, len(arr))` via moving-block bootstrap sobre blocos contíguos."""
    n = len(arr)
    if block_size == 1:
        idx = rng.integers(0, n, size=(n_resamples, n))
        return arr[idx]

    n_blocks_avail = n - block_size + 1
    blocks_needed = int(math.ceil(n / block_size))
    starts = rng.integers(0, n_blocks_avail, size=(n_resamples, blocks_needed))
    offsets = np.arange(block_size, dtype=int)
    idx = (starts[:, :, None] + offsets[None, None, :]).reshape(n_resamples, blocks_needed * block_size)[
        :, :n
    ]
    return arr[idx]


def moving_block_bootstrap(
    series: np.ndarray | Sequence[float],
    *,
    block_size: int,
    n_resamples: int = 500,
    alpha: float = 0.05,
    statistic: BootstrapStatistic = "mean",
    seed: int = 0,
) -> MovingBlockBootstrapResult:
    """Executa moving-block bootstrap (MBB) determinístico sobre série temporal/autocorrelacionada."""
    arr = _validate_1d_finite(series, field_name="series", min_len=4)
    blk = _require_positive_int(block_size, field_name="block_size", minimum=1)
    if blk > len(arr):
        raise ELTContractError(f"`block_size` ({blk}) não pode exceder o comprimento da série ({len(arr)}).")
    resamples = _require_positive_int(n_resamples, field_name="n_resamples", minimum=10)
    alpha_val = _require_finite_float(alpha, field_name="alpha")
    if not (0.0 < alpha_val < 1.0):
        raise ELTContractError(f"`alpha` deve estar em (0, 1); recebido: {alpha_val}.")
    seed_val = _require_positive_int(seed, field_name="seed", minimum=0)

    point_estimate = _compute_bootstrap_stat(arr, statistic)
    rng = np.random.default_rng(seed_val)
    drawn = _moving_block_resample(arr, block_size=blk, n_resamples=resamples, rng=rng)

    if statistic == "mean":
        boot_stats = np.mean(drawn, axis=1)
    elif statistic == "median":
        boot_stats = np.median(drawn, axis=1)
    elif statistic == "rmse":
        boot_stats = np.sqrt(np.mean(np.square(drawn), axis=1))
    else:
        raise ELTContractError(f"Estatística bootstrap não suportada: {statistic!r}.")

    ci_low, ci_high = np.quantile(boot_stats, [alpha_val / 2.0, 1.0 - alpha_val / 2.0])
    return MovingBlockBootstrapResult(
        statistic=statistic,
        point_estimate=float(point_estimate),
        bootstrap_mean=float(np.mean(boot_stats)),
        bootstrap_se=float(np.std(boot_stats, ddof=1)),
        ci_low=float(ci_low),
        ci_high=float(ci_high),
        alpha=float(alpha_val),
        block_size=blk,
        n_resamples=resamples,
        seed=seed_val,
    )


def paired_difference_bootstrap(
    candidate_scores: np.ndarray | Sequence[float],
    baseline_scores: np.ndarray | Sequence[float],
    *,
    n_resamples: int = 1000,
    alpha: float = 0.05,
    block_size: int = 1,
    seed: int = 0,
) -> PairedDifferenceBootstrapResult:
    """Executa paired-difference bootstrap determinístico entre escores pareados."""
    cand = _validate_1d_finite(candidate_scores, field_name="candidate_scores", min_len=4)
    base = _validate_1d_finite(baseline_scores, field_name="baseline_scores", min_len=4)
    if len(cand) != len(base):
        raise ELTContractError(
            f"`candidate_scores` ({len(cand)}) e `baseline_scores` ({len(base)}) devem ter o mesmo tamanho."
        )
    blk = _require_positive_int(block_size, field_name="block_size", minimum=1)
    if blk > len(cand):
        raise ELTContractError(f"`block_size` ({blk}) não pode exceder o número de pares ({len(cand)}).")
    resamples = _require_positive_int(n_resamples, field_name="n_resamples", minimum=10)
    alpha_val = _require_finite_float(alpha, field_name="alpha")
    if not (0.0 < alpha_val < 1.0):
        raise ELTContractError(f"`alpha` deve estar em (0, 1); recebido: {alpha_val}.")
    seed_val = _require_positive_int(seed, field_name="seed", minimum=0)

    diffs = cand - base
    mean_diff = float(np.mean(diffs))
    std_diff = float(np.std(diffs, ddof=1))
    cohens_dz = float(mean_diff / std_diff) if std_diff > 1e-12 else 0.0

    rng = np.random.default_rng(seed_val)
    drawn = _moving_block_resample(diffs, block_size=blk, n_resamples=resamples, rng=rng)
    boot_means = np.mean(drawn, axis=1)

    ci_low, ci_high = np.quantile(boot_means, [alpha_val / 2.0, 1.0 - alpha_val / 2.0])
    centered = boot_means - mean_diff
    p_two_sided = float((np.sum(np.abs(centered) >= abs(mean_diff)) + 1) / (resamples + 1))
    if mean_diff >= 0.0:
        p_one_sided = float((np.sum(boot_means <= 0.0) + 1) / (resamples + 1))
    else:
        p_one_sided = float((np.sum(boot_means >= 0.0) + 1) / (resamples + 1))

    if float(ci_low) > 0.0:
        verdict: PairedBootstrapVerdict = "SIGNIFICANT_IMPROVEMENT"
    elif float(ci_high) < 0.0:
        verdict = "SIGNIFICANT_DEGRADATION"
    else:
        verdict = "NO_SIGNIFICANT_DIFFERENCE"

    return PairedDifferenceBootstrapResult(
        mean_difference=mean_diff,
        ci_low=float(ci_low),
        ci_high=float(ci_high),
        p_value_two_sided=p_two_sided,
        p_value_one_sided=p_one_sided,
        cohens_dz=cohens_dz,
        alpha=float(alpha_val),
        block_size=blk,
        n_resamples=resamples,
        seed=seed_val,
        verdict=verdict,
    )


def run_presto_validation_harness(
    copula_spec: GaussianCopulaSpec,
    X: np.ndarray,
    y: np.ndarray,
    *,
    estimator_factory: Callable[[], Any],
    param_grid: Sequence[Mapping[str, Any]],
    nested_cv_spec: NestedCVSpec,
    baseline_oof_scores: Sequence[float] | np.ndarray,
    groups: np.ndarray | Sequence[Any] | None = None,
    timestamps: np.ndarray | Sequence[Any] | None = None,
    copula_samples: int = 2000,
    ablation_mode: AblationMode = "independent_marginals",
    mbb_block_size: int = 4,
    bootstrap_resamples: int = 500,
    seed: int = 42,
    fail_closed: bool = True,
) -> PrestoValidationVerdict:
    """Executa o harness completo PRESTO (cópula + ablação + nested-CV + MBB + paired bootstrap)."""
    calibrator = GaussianCopulaCalibrator()
    copula_report = calibrator.calibrate(
        copula_spec,
        n_samples=copula_samples,
        seed=seed,
        fail_closed=fail_closed,
    )
    ablation_report = calibrator.run_prior_ablation(
        copula_spec,
        ablation_mode=ablation_mode,
        n_samples=copula_samples,
        seeds=(seed, seed + 1, seed + 2),
    )

    cv_harness = SklearnNestedCVHarness()
    nested_cv_report = cv_harness.run_nested_cv(
        X,
        y,
        estimator_factory=estimator_factory,
        param_grid=param_grid,
        spec=nested_cv_spec,
        groups=groups,
        timestamps=timestamps,
    )

    oof_scores = np.asarray(nested_cv_report.oof_scores, dtype=float)
    oof_indices = np.asarray(nested_cv_report.oof_indices, dtype=int)
    base_all = _validate_1d_finite(
        baseline_oof_scores, field_name="baseline_oof_scores", min_len=len(oof_scores)
    )
    if len(base_all) == len(oof_scores):
        aligned_baseline = base_all
    elif int(np.max(oof_indices)) < len(base_all):
        aligned_baseline = base_all[oof_indices]
    else:
        raise ELTContractError(
            f"`baseline_oof_scores` ({len(base_all)}) incompatível com índices OOF ({len(oof_scores)})."
        )

    effective_block = min(mbb_block_size, len(oof_scores))
    mbb_result = moving_block_bootstrap(
        oof_scores,
        block_size=effective_block,
        n_resamples=bootstrap_resamples,
        alpha=0.05,
        statistic="mean",
        seed=seed,
    )
    paired_result = paired_difference_bootstrap(
        oof_scores,
        aligned_baseline,
        n_resamples=bootstrap_resamples,
        alpha=0.05,
        block_size=effective_block,
        seed=seed,
    )

    status: HarnessVerdictStatus = "PASS" if copula_report.passed else "REJECTED_CALIBRATION"
    reason_code = None if copula_report.passed else REASON_REJECTED_CALIBRATION

    draft = PrestoValidationVerdict(
        schema_version=PRESTO_HARNESS_SCHEMA_VERSION,
        verdict=status,
        reason_code=reason_code,
        copula_report=copula_report,
        ablation_report=ablation_report,
        nested_cv_report=nested_cv_report,
        mbb_result=mbb_result,
        paired_bootstrap_result=paired_result,
        report_sha256="",
    )
    return PrestoValidationVerdict(
        schema_version=draft.schema_version,
        verdict=draft.verdict,
        reason_code=draft.reason_code,
        copula_report=draft.copula_report,
        ablation_report=draft.ablation_report,
        nested_cv_report=draft.nested_cv_report,
        mbb_result=draft.mbb_result,
        paired_bootstrap_result=draft.paired_bootstrap_result,
        report_sha256=draft.compute_canonical_sha256(),
    )


__all__ = [
    "AblationMode",
    "BootstrapStatistic",
    "CopulaCalibrationReport",
    "DomainOverrideSpec",
    "ELTContractError",
    "GaussianCopulaCalibrator",
    "GaussianCopulaSpec",
    "HarnessVerdictStatus",
    "MarginalFamily",
    "MarginalFitComparison",
    "MarginalSpec",
    "MovingBlockBootstrapResult",
    "NestedCVFoldResult",
    "NestedCVReport",
    "NestedCVScoring",
    "NestedCVSpec",
    "NestedCVSplitStrategy",
    "NestedCVValidator",
    "PRESTO_HARNESS_SCHEMA_VERSION",
    "PairedBootstrapVerdict",
    "PairedDifferenceBootstrapResult",
    "PrestoCopulaCalibrator",
    "PrestoValidationVerdict",
    "PriorAblationReport",
    "REASON_REJECTED_CALIBRATION",
    "REASON_REJECTED_LEAKAGE",
    "SklearnNestedCVHarness",
    "audit_split_leakage",
    "compare_gamma_vs_negative_binomial",
    "moving_block_bootstrap",
    "paired_difference_bootstrap",
    "run_presto_validation_harness",
]
