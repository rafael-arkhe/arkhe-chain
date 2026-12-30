"""Harness estatístico determinístico (stdlib-only) de validação PRESTO.

Fornece contratos e rotinas fail-closed para:
- Auditoria de calibração de cópula gaussiana (correlação intra-fase, aplicação
  de *overrides* de domínio e aderência marginal Gamma vs. binomial negativa);
- Ablação de correlação com o alvo para expor recuperação de priors sintéticos;
- Comparação nested-CV vs. hiperparâmetros fixos com registro explícito de
  falhas de multicolinearidade em CV interno (`inner_cv_multicollinearity_failures`,
  como em `dd-agent`) e detecção de reversão;
- Bootstrap determinístico (`moving_block_bootstrap` e `paired_difference_bootstrap`)
  com limites empíricos documentados (`Perfherder AR R²=0,17–0,92`;
  `SQuaD R²=0,23–0,50`).

Módulo autocontido utilizando exclusivamente a biblioteca padrão do Python 3.11+.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal

PERFHERDER_AR_R2_BOUNDS: tuple[float, float] = (0.17, 0.92)
SQUAD_R2_BOUNDS: tuple[float, float] = (0.23, 0.50)

BENCHMARK_R2_REFERENCE_BOUNDS: Mapping[str, tuple[float, float]] = MappingProxyType(
    {
        "perfherder_ar": PERFHERDER_AR_R2_BOUNDS,
        "squad": SQUAD_R2_BOUNDS,
    }
)


class PrestoReasonCode(str, Enum):
    """Códigos tipados de veredito fail-closed do harness estatístico PRESTO."""

    OK = "OK"
    DROPPED_INTRAPHASE_CORRELATION = "DROPPED_INTRAPHASE_CORRELATION"
    UNAPPLIED_DOMAIN_OVERRIDE = "UNAPPLIED_DOMAIN_OVERRIDE"
    GAMMA_NEGBIN_MARGINAL_MISMATCH = "GAMMA_NEGBIN_MARGINAL_MISMATCH"
    SYNTHETIC_PRIOR_RECOVERY_EXPOSED = "SYNTHETIC_PRIOR_RECOVERY_EXPOSED"
    INNER_CV_MULTICOLLINEARITY_FAILURE = "INNER_CV_MULTICOLLINEARITY_FAILURE"
    NESTED_CV_REVERSAL_DETECTED = "NESTED_CV_REVERSAL_DETECTED"
    OUT_OF_BENCHMARK_R2_BOUNDS = "OUT_OF_BENCHMARK_R2_BOUNDS"
    NON_FINITE_INPUT = "NON_FINITE_INPUT"
    INSUFFICIENT_SAMPLES = "INSUFFICIENT_SAMPLES"


class PrestoValidationError(ValueError):
    """Erro base fail-closed para violações de contrato estatístico PRESTO."""

    def __init__(self, message: str, *, reason_code: PrestoReasonCode) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class CopulaCalibrationAuditError(PrestoValidationError):
    """Erro fail-closed emitido quando a auditoria de cópula gaussiana falha."""

    def __init__(self, report: CopulaCalibrationAuditReport) -> None:
        reasons_str = ", ".join(reason.value for reason in report.failure_reasons)
        super().__init__(
            f"FAIL_CLOSED: auditoria de calibração de cópula gaussiana rejeitada ({reasons_str}).",
            reason_code=report.failure_reasons[0]
            if report.failure_reasons
            else PrestoReasonCode.NON_FINITE_INPUT,
        )
        self.report = report
        self.reasons = report.failure_reasons


class InnerCvMulticollinearityError(PrestoValidationError):
    """Erro fail-closed emitido quando todos os candidatos colapsam por multicolinearidade."""

    def __init__(
        self,
        message: str,
        *,
        failures: tuple[InnerCvMulticollinearityFailure, ...],
    ) -> None:
        super().__init__(
            message,
            reason_code=PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE,
        )
        self.failures = failures


@dataclass(frozen=True)
class CopulaCalibrationAuditReport:
    """Relatório tipado de auditoria de calibração de cópula gaussiana."""

    passed: bool
    failure_reasons: tuple[PrestoReasonCode, ...]
    intraphase_correlation_errors: Mapping[tuple[str, str], float]
    dropped_intraphase_pairs: tuple[tuple[str, str], ...]
    unapplied_overrides: tuple[str, ...]
    marginal_family_expected: Literal["gamma", "negative_binomial"]
    marginal_family_detected: str
    gamma_negbin_mismatch_features: tuple[str, ...]
    marginal_diagnostics: Mapping[str, Mapping[str, float | str | bool]]
    diagnostics: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SyntheticPriorAblationResult:
    """Resultado da ablação de correlação com o alvo para expor recuperação de prior sintético."""

    seed: int
    baseline_r2: float
    ablated_r2: float
    r2_drop: float
    max_abs_target_corr_before: float
    max_abs_target_corr_after: float
    synthetic_prior_recovery_exposed: bool
    reason_code: PrestoReasonCode
    benchmark_name: str | None = None
    within_benchmark_bounds: bool | None = None


@dataclass(frozen=True)
class BootstrapIntervalResult:
    """Intervalo de confiança determinístico produzido por bootstrap em blocos ou pareado."""

    method: Literal["moving_block", "paired_difference"]
    seed: int
    n_samples: int
    n_resamples: int
    block_size: int | None
    confidence_level: float
    point_estimate: float
    ci_lower: float
    ci_upper: float
    standard_error: float
    statistically_significant: bool


@dataclass(frozen=True)
class InnerCvMulticollinearityFailure:
    """Registro explícito de falha de multicolinearidade em dobra interna de nested-CV."""

    dataset_name: str
    outer_fold: int
    inner_fold: int
    candidate_param: float
    condition_number: float
    min_pivot: float
    reason_code: PrestoReasonCode
    detail: str


@dataclass(frozen=True)
class NestedCvComparisonReport:
    """Relatório de comparação nested-CV vs. hiperparâmetros fixos com bootstrap."""

    dataset_name: str
    seed: int
    outer_folds: int
    inner_folds: int
    fixed_param: float
    fixed_fold_scores: tuple[float, ...]
    nested_fold_scores: tuple[float, ...]
    fixed_mean_r2: float
    nested_mean_r2: float
    selected_params_per_outer_fold: tuple[float | None, ...]
    reversal_detected: bool
    inner_cv_multicollinearity_failures: tuple[InnerCvMulticollinearityFailure, ...]
    paired_bootstrap_ci: BootstrapIntervalResult
    moving_block_bootstrap_ci: BootstrapIntervalResult
    benchmark_bounds: tuple[float, float] | None
    within_benchmark_bounds: bool | None
    reason_codes: tuple[PrestoReasonCode, ...]


def audit_gaussian_copula_calibration(
    samples: Mapping[str, Sequence[float]],
    expected_intraphase_correlations: Mapping[tuple[str, str], float],
    domain_overrides: Mapping[str, Mapping[str, float]],
    expected_marginal_family: Literal["gamma", "negative_binomial"],
    *,
    marginal_features: Sequence[str] | None = None,
    correlation_tolerance: float = 0.15,
    dropped_correlation_threshold: float = 0.10,
    override_rel_tolerance: float = 0.15,
    fail_closed: bool = True,
) -> CopulaCalibrationAuditReport:
    """Audita correlação intra-fase, overrides de domínio e família marginal Gamma vs. NegBin."""
    raise NotImplementedError("Contrato fail-first: implementação pendente no Commit 2.")


def run_target_correlation_ablation(
    features: Mapping[str, Sequence[float]],
    target: Sequence[float],
    *,
    seed: int = 42,
    n_folds: int = 5,
    ridge_lambda: float = 1e-2,
    prior_recovery_drop_threshold: float = 0.25,
    benchmark_name: str | None = None,
) -> SyntheticPriorAblationResult:
    """Executa ablação de correlação com o alvo para expor recuperação de priors sintéticos."""
    raise NotImplementedError("Contrato fail-first: implementação pendente no Commit 2.")


def moving_block_bootstrap(
    series: Sequence[float],
    *,
    block_size: int,
    n_resamples: int = 1000,
    confidence_level: float = 0.95,
    seed: int = 42,
    statistic: Callable[[Sequence[float]], float] | None = None,
) -> BootstrapIntervalResult:
    """Calcula intervalo de confiança determinístico via moving-block bootstrap."""
    raise NotImplementedError("Contrato fail-first: implementação pendente no Commit 2.")


def paired_difference_bootstrap(
    series_a: Sequence[float],
    series_b: Sequence[float],
    *,
    n_resamples: int = 1000,
    confidence_level: float = 0.95,
    seed: int = 42,
    block_size: int | None = None,
) -> BootstrapIntervalResult:
    """Calcula intervalo de confiança determinístico da diferença pareada (series_a - series_b)."""
    raise NotImplementedError("Contrato fail-first: implementação pendente no Commit 2.")


def compare_nested_cv_vs_fixed(
    features: Mapping[str, Sequence[float]],
    target: Sequence[float],
    *,
    dataset_name: str,
    fixed_param: float,
    candidate_params: Sequence[float],
    outer_folds: int = 5,
    inner_folds: int = 3,
    seed: int = 42,
    bootstrap_resamples: int = 500,
    bootstrap_block_size: int = 2,
    confidence_level: float = 0.95,
    condition_number_limit: float = 1e8,
    min_pivot_threshold: float = 1e-10,
    benchmark_name: str | None = None,
) -> NestedCvComparisonReport:
    """Compara nested-CV vs. hiperparâmetro fixo registrando multicolinearidade e bootstrap."""
    raise NotImplementedError("Contrato fail-first: implementação pendente no Commit 2.")


__all__ = [
    "BENCHMARK_R2_REFERENCE_BOUNDS",
    "PERFHERDER_AR_R2_BOUNDS",
    "SQUAD_R2_BOUNDS",
    "BootstrapIntervalResult",
    "CopulaCalibrationAuditError",
    "CopulaCalibrationAuditReport",
    "InnerCvMulticollinearityError",
    "InnerCvMulticollinearityFailure",
    "NestedCvComparisonReport",
    "PrestoReasonCode",
    "PrestoValidationError",
    "SyntheticPriorAblationResult",
    "audit_gaussian_copula_calibration",
    "compare_nested_cv_vs_fixed",
    "moving_block_bootstrap",
    "paired_difference_bootstrap",
    "run_target_correlation_ablation",
]
