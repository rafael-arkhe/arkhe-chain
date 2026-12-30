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
    raise NotImplementedError("Implementação pendente no Commit 2.")


def compare_gamma_vs_negative_binomial(
    samples: np.ndarray | Sequence[float],
    *,
    metric_name: str,
    expected_family: MarginalFamily,
) -> MarginalFitComparison:
    """Compara ajuste empírico Gamma vs. Binomial Negativa usando `scipy.stats`."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


class GaussianCopulaCalibrator:
    """Calibrador de cópula gaussiana PRESTO com overrides de domínio e ablação de priors."""

    def build_target_correlation_matrix(self, spec: GaussianCopulaSpec) -> np.ndarray:
        """Monta e valida a matriz de correlação positiva-definida alvo."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def sample(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int,
        seed: int = 0,
    ) -> dict[str, np.ndarray]:
        """Gera amostras sintéticas correlacionadas via cópula gaussiana."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def calibrate(
        self,
        spec: GaussianCopulaSpec,
        *,
        n_samples: int = 2000,
        seed: int = 0,
        fail_closed: bool = True,
    ) -> CopulaCalibrationReport:
        """Executa calibração intra-fase e comparação Gamma vs. Binomial Negativa."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def run_prior_ablation(
        self,
        spec: GaussianCopulaSpec,
        *,
        ablation_mode: AblationMode = "independent_marginals",
        n_samples: int = 1500,
        seeds: Sequence[int] = (0, 1, 2),
    ) -> PriorAblationReport:
        """Compara priors sintéticos calibrados contra priors ablados em múltiplas seeds."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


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
        raise NotImplementedError("Implementação pendente no Commit 2.")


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
    raise NotImplementedError("Implementação pendente no Commit 2.")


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
    raise NotImplementedError("Implementação pendente no Commit 2.")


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
    raise NotImplementedError("Implementação pendente no Commit 2.")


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
