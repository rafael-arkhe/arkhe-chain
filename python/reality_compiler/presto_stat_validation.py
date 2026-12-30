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

import math
import random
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


# ---------------------------------------------------------------------------
# Utilitários estatísticos e numéricos (stdlib-only, fail-closed, zero assert)
# ---------------------------------------------------------------------------


def _validate_finite_float(value: float, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PrestoValidationError(
            f"FAIL_CLOSED: valor inválido para '{name}' (esperado número finito).",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise PrestoValidationError(
            f"FAIL_CLOSED: valor não-finito detectado em '{name}': {value!r}.",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )
    return fval


def _validate_finite_sequence(
    values: Sequence[float],
    *,
    name: str,
    min_length: int = 2,
) -> tuple[float, ...]:
    if len(values) < min_length:
        raise PrestoValidationError(
            f"FAIL_CLOSED: sequência '{name}' requer ao menos {min_length} amostras (recebido {len(values)}).",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    cleaned: list[float] = []
    for idx, item in enumerate(values):
        cleaned.append(_validate_finite_float(item, name=f"{name}[{idx}]"))
    return tuple(cleaned)


def _mean(values: Sequence[float]) -> float:
    return sum(values) / float(len(values))


def _sample_variance(values: Sequence[float], mean_val: float | None = None) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mu = _mean(values) if mean_val is None else mean_val
    return sum((v - mu) ** 2 for v in values) / float(n - 1)


def _skewness(values: Sequence[float], mean_val: float, std_val: float) -> float:
    if std_val <= 0.0:
        return 0.0
    n = float(len(values))
    return sum(((v - mean_val) / std_val) ** 3 for v in values) / n


def _pearson_correlation(xs: Sequence[float], ys: Sequence[float]) -> float:
    mx = _mean(xs)
    my = _mean(ys)
    sxy = 0.0
    sxx = 0.0
    syy = 0.0
    for x, y in zip(xs, ys, strict=True):
        dx = x - mx
        dy = y - my
        sxy += dx * dy
        sxx += dx * dx
        syy += dy * dy
    if sxx <= 0.0 or syy <= 0.0:
        return 0.0
    return max(-1.0, min(1.0, sxy / math.sqrt(sxx * syy)))


def _percentile(sorted_values: Sequence[float], q: float) -> float:
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    pos = q * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_values[lo]
    weight = pos - lo
    return sorted_values[lo] * (1.0 - weight) + sorted_values[hi] * weight


def _r2_score(y_true: Sequence[float], y_pred: Sequence[float]) -> float:
    mu = _mean(y_true)
    ss_tot = sum((yt - mu) ** 2 for yt in y_true)
    ss_res = sum((yt - yp) ** 2 for yt, yp in zip(y_true, y_pred, strict=True))
    if ss_tot <= 0.0:
        return 0.0
    return 1.0 - (ss_res / ss_tot)


def _resolve_benchmark_bounds(benchmark_name: str | None) -> tuple[float, float] | None:
    if benchmark_name is None:
        return None
    key = benchmark_name.strip().lower()
    if key not in BENCHMARK_R2_REFERENCE_BOUNDS:
        valid = ", ".join(sorted(BENCHMARK_R2_REFERENCE_BOUNDS))
        raise PrestoValidationError(
            f"FAIL_CLOSED: benchmark desconhecido '{benchmark_name}' (suportados: {valid}).",
            reason_code=PrestoReasonCode.OUT_OF_BENCHMARK_R2_BOUNDS,
        )
    return BENCHMARK_R2_REFERENCE_BOUNDS[key]


def _diagnose_marginal_family(
    values: Sequence[float],
) -> tuple[str, dict[str, float | str | bool]]:
    """Classifica aderência marginal entre Gamma contínua positiva e binomial negativa."""
    n = len(values)
    min_val = min(values)
    max_val = max(values)
    mean_val = _mean(values)
    var_val = _sample_variance(values, mean_val)
    std_val = math.sqrt(var_val)
    skew_val = _skewness(values, mean_val, std_val)
    integer_fraction = sum(1 for v in values if abs(v - round(v)) <= 1e-9) / float(n)
    zero_fraction = sum(1 for v in values if abs(v) <= 1e-12) / float(n)
    dispersion_ratio = (var_val / mean_val) if mean_val > 0.0 else math.inf

    if min_val < 0.0:
        detected = "non_positive_support"
    elif integer_fraction >= 0.95:
        if dispersion_ratio > 1.05:
            detected = "negative_binomial"
        else:
            detected = "underdispersed_count"
    elif min_val > 0.0 and var_val > 0.0 and skew_val > -0.25:
        detected = "gamma"
    else:
        detected = "continuous_non_gamma"

    diag: dict[str, float | str | bool] = {
        "detected_family": detected,
        "min": min_val,
        "max": max_val,
        "mean": mean_val,
        "variance": var_val,
        "std": std_val,
        "skewness": skew_val,
        "integer_fraction": integer_fraction,
        "zero_fraction": zero_fraction,
        "dispersion_ratio": dispersion_ratio,
        "is_overdispersed": bool(dispersion_ratio > 1.05),
    }
    return detected, diag


def _make_contiguous_folds(n: int, k: int) -> list[list[int]]:
    base = n // k
    rem = n % k
    folds: list[list[int]] = []
    cursor = 0
    for fold_idx in range(k):
        size = base + (1 if fold_idx < rem else 0)
        folds.append(list(range(cursor, cursor + size)))
        cursor += size
    return folds


def _solve_linear_system_checked(
    matrix: list[list[float]],
    rhs: list[float],
    *,
    condition_number_limit: float,
    min_pivot_threshold: float,
) -> tuple[list[float], float, float]:
    """Resolve Ax = b via eliminação de Gauss com pivoteamento parcial sem fallback silencioso.

    Retorna `(solução, condition_number_estimado, min_pivot)`.
    Lança `ValueError` com metadados codificados se houver singularidade ou mau condicionamento.
    """
    dim = len(rhs)
    aug = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    min_pivot = math.inf
    max_pivot = 0.0

    for col in range(dim):
        pivot_row = col
        pivot_abs = abs(aug[col][col])
        for row in range(col + 1, dim):
            cand_abs = abs(aug[row][col])
            if cand_abs > pivot_abs:
                pivot_abs = cand_abs
                pivot_row = row

        if not math.isfinite(pivot_abs) or pivot_abs < min_pivot_threshold:
            raise _SingularSystemSignal(
                condition_number=math.inf,
                min_pivot=pivot_abs if math.isfinite(pivot_abs) else 0.0,
                detail=(
                    f"pivô degenerado na coluna {col} (|pivô|={pivot_abs:.3e} < "
                    f"limiar {min_pivot_threshold:.3e})"
                ),
            )

        if pivot_abs < min_pivot:
            min_pivot = pivot_abs
        if pivot_abs > max_pivot:
            max_pivot = pivot_abs

        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        pivot_val = aug[col][col]
        for row in range(col + 1, dim):
            factor = aug[row][col] / pivot_val
            if factor == 0.0:
                continue
            aug[row][col] = 0.0
            for j in range(col + 1, dim + 1):
                aug[row][j] -= factor * aug[col][j]

    cond_est = (max_pivot / min_pivot) if min_pivot > 0.0 else math.inf
    if not math.isfinite(cond_est) or cond_est > condition_number_limit:
        raise _SingularSystemSignal(
            condition_number=cond_est,
            min_pivot=min_pivot,
            detail=(
                f"matriz normal mal condicionada (cond≈{cond_est:.3e} > "
                f"limite {condition_number_limit:.3e}, min_pivot={min_pivot:.3e})"
            ),
        )

    solution = [0.0] * dim
    for i in range(dim - 1, -1, -1):
        acc = aug[i][dim]
        for j in range(i + 1, dim):
            acc -= aug[i][j] * solution[j]
        val = acc / aug[i][i]
        if not math.isfinite(val):
            raise _SingularSystemSignal(
                condition_number=math.inf,
                min_pivot=min_pivot,
                detail=f"coeficiente não-finito na retrosubstituição (índice {i})",
            )
        solution[i] = val

    return solution, cond_est, min_pivot


class _SingularSystemSignal(Exception):
    """Sinal interno para propagação explícita de falha de multicolinearidade."""

    def __init__(self, *, condition_number: float, min_pivot: float, detail: str) -> None:
        super().__init__(detail)
        self.condition_number = condition_number
        self.min_pivot = min_pivot
        self.detail = detail


def _fit_ridge(
    x_rows: Sequence[Sequence[float]],
    y_vals: Sequence[float],
    *,
    ridge_lambda: float,
    condition_number_limit: float,
    min_pivot_threshold: float,
) -> list[float]:
    """Ajusta regressão linear com intercepto não-penalizado e regularização L2 `ridge_lambda`."""
    n_features = len(x_rows[0])
    dim = n_features + 1
    gram = [[0.0] * dim for _ in range(dim)]
    rhs = [0.0] * dim

    for row, y in zip(x_rows, y_vals, strict=True):
        ext = [1.0, *row]
        for i in range(dim):
            ei = ext[i]
            rhs[i] += ei * y
            gram_i = gram[i]
            for j in range(i, dim):
                gram_i[j] += ei * ext[j]

    for i in range(dim):
        for j in range(i + 1, dim):
            gram[j][i] = gram[i][j]

    for i in range(1, dim):
        gram[i][i] += ridge_lambda

    coeffs, _, _ = _solve_linear_system_checked(
        gram,
        rhs,
        condition_number_limit=condition_number_limit,
        min_pivot_threshold=min_pivot_threshold,
    )
    return coeffs


def _predict_linear(x_rows: Sequence[Sequence[float]], coeffs: Sequence[float]) -> list[float]:
    intercept = coeffs[0]
    weights = coeffs[1:]
    return [intercept + sum(w * x for w, x in zip(weights, row, strict=True)) for row in x_rows]


def _extract_feature_matrix(
    features: Mapping[str, Sequence[float]],
    target: Sequence[float],
    *,
    min_length: int,
) -> tuple[tuple[str, ...], list[tuple[float, ...]], tuple[float, ...]]:
    if not features:
        raise PrestoValidationError(
            "FAIL_CLOSED: matriz de features vazia.",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    y_clean = _validate_finite_sequence(target, name="target", min_length=min_length)
    n = len(y_clean)
    names = tuple(features.keys())
    cols: list[tuple[float, ...]] = []
    for name in names:
        col = _validate_finite_sequence(features[name], name=name, min_length=min_length)
        if len(col) != n:
            raise PrestoValidationError(
                f"FAIL_CLOSED: feature '{name}' tem tamanho {len(col)}, esperado {n}.",
                reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
            )
        cols.append(col)
    rows = [tuple(col[i] for col in cols) for i in range(n)]
    return names, rows, y_clean


# ---------------------------------------------------------------------------
# API Pública do Harness Estatístico PRESTO
# ---------------------------------------------------------------------------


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
    if expected_marginal_family not in ("gamma", "negative_binomial"):
        raise PrestoValidationError(
            f"FAIL_CLOSED: família marginal não suportada: {expected_marginal_family!r}.",
            reason_code=PrestoReasonCode.GAMMA_NEGBIN_MARGINAL_MISMATCH,
        )
    if not samples:
        raise PrestoValidationError(
            "FAIL_CLOSED: amostra da cópula vazia.",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )

    cleaned: dict[str, tuple[float, ...]] = {}
    expected_len: int | None = None
    for feat_name, seq in samples.items():
        col = _validate_finite_sequence(seq, name=feat_name, min_length=10)
        if expected_len is None:
            expected_len = len(col)
        elif len(col) != expected_len:
            raise PrestoValidationError(
                f"FAIL_CLOSED: feature '{feat_name}' tem {len(col)} linhas, esperado {expected_len}.",
                reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
            )
        cleaned[feat_name] = col

    failure_reasons: list[PrestoReasonCode] = []

    # 1. Verificação de preservação de correlação intra-fase
    corr_errors: dict[tuple[str, str], float] = {}
    observed_corrs: dict[tuple[str, str], float] = {}
    dropped_pairs: list[tuple[str, str]] = []
    for pair, expected_rho in expected_intraphase_correlations.items():
        f_a, f_b = pair
        exp_rho = _validate_finite_float(expected_rho, name=f"expected_corr[{f_a},{f_b}]")
        if f_a not in cleaned or f_b not in cleaned:
            raise PrestoValidationError(
                f"FAIL_CLOSED: par intra-fase {pair!r} ausente nas amostras.",
                reason_code=PrestoReasonCode.DROPPED_INTRAPHASE_CORRELATION,
            )
        obs_rho = _pearson_correlation(cleaned[f_a], cleaned[f_b])
        err = abs(obs_rho - exp_rho)
        observed_corrs[pair] = obs_rho
        corr_errors[pair] = err
        is_dropped = abs(exp_rho) >= 0.30 and abs(obs_rho) < dropped_correlation_threshold
        if is_dropped or err > correlation_tolerance:
            dropped_pairs.append(pair)

    if dropped_pairs:
        failure_reasons.append(PrestoReasonCode.DROPPED_INTRAPHASE_CORRELATION)

    # 2. Verificação de aplicação de overrides de domínio
    unapplied: list[str] = []
    override_details: dict[str, dict[str, float]] = {}
    for feat_name, spec in domain_overrides.items():
        if feat_name not in cleaned:
            unapplied.append(feat_name)
            continue
        col = cleaned[feat_name]
        mu = _mean(col)
        var = _sample_variance(col, mu)
        std = math.sqrt(var)
        obs_min = min(col)
        obs_max = max(col)
        rel_tol = _validate_finite_float(
            spec.get("tolerance", override_rel_tolerance),
            name=f"override[{feat_name}].tolerance",
        )
        feat_failed = False
        feat_detail: dict[str, float] = {}
        for metric_key, raw_target in spec.items():
            if metric_key == "tolerance":
                continue
            target_val = _validate_finite_float(
                raw_target,
                name=f"override[{feat_name}].{metric_key}",
            )
            if metric_key == "mean":
                feat_detail["observed_mean"] = mu
                feat_detail["expected_mean"] = target_val
                if abs(mu - target_val) > max(abs(target_val) * rel_tol, 1e-9):
                    feat_failed = True
            elif metric_key == "std":
                feat_detail["observed_std"] = std
                feat_detail["expected_std"] = target_val
                if abs(std - target_val) > max(abs(target_val) * rel_tol, 1e-9):
                    feat_failed = True
            elif metric_key == "variance":
                feat_detail["observed_variance"] = var
                feat_detail["expected_variance"] = target_val
                if abs(var - target_val) > max(abs(target_val) * rel_tol, 1e-9):
                    feat_failed = True
            elif metric_key == "min":
                feat_detail["observed_min"] = obs_min
                feat_detail["expected_min"] = target_val
                if obs_min < target_val - max(abs(target_val) * rel_tol, 1e-9):
                    feat_failed = True
            elif metric_key == "max":
                feat_detail["observed_max"] = obs_max
                feat_detail["expected_max"] = target_val
                if obs_max > target_val + max(abs(target_val) * rel_tol, 1e-9):
                    feat_failed = True
            else:
                feat_failed = True
        override_details[feat_name] = feat_detail
        if feat_failed:
            unapplied.append(feat_name)

    if unapplied:
        failure_reasons.append(PrestoReasonCode.UNAPPLIED_DOMAIN_OVERRIDE)

    # 3. Verificação de aderência marginal Gamma vs. binomial negativa
    target_marginal_feats = (
        tuple(marginal_features) if marginal_features is not None else tuple(cleaned.keys())
    )
    marginal_diag: dict[str, Mapping[str, float | str | bool]] = {}
    mismatch_feats: list[str] = []
    detected_families: list[str] = []

    for feat_name in target_marginal_feats:
        if feat_name not in cleaned:
            raise PrestoValidationError(
                f"FAIL_CLOSED: feature marginal '{feat_name}' ausente nas amostras.",
                reason_code=PrestoReasonCode.GAMMA_NEGBIN_MARGINAL_MISMATCH,
            )
        detected, diag = _diagnose_marginal_family(cleaned[feat_name])
        marginal_diag[feat_name] = MappingProxyType(diag)
        detected_families.append(detected)
        if detected != expected_marginal_family:
            mismatch_feats.append(feat_name)

    if mismatch_feats:
        failure_reasons.append(PrestoReasonCode.GAMMA_NEGBIN_MARGINAL_MISMATCH)

    unique_detected = tuple(dict.fromkeys(detected_families))
    if len(unique_detected) == 1:
        summary_detected = unique_detected[0]
    elif mismatch_feats:
        first_mismatch_diag = marginal_diag[mismatch_feats[0]]
        summary_detected = str(first_mismatch_diag["detected_family"])
    else:
        summary_detected = "mixed"

    dedup_reasons = tuple(dict.fromkeys(failure_reasons))
    report = CopulaCalibrationAuditReport(
        passed=len(dedup_reasons) == 0,
        failure_reasons=dedup_reasons,
        intraphase_correlation_errors=MappingProxyType(corr_errors),
        dropped_intraphase_pairs=tuple(dropped_pairs),
        unapplied_overrides=tuple(unapplied),
        marginal_family_expected=expected_marginal_family,
        marginal_family_detected=summary_detected,
        gamma_negbin_mismatch_features=tuple(mismatch_feats),
        marginal_diagnostics=MappingProxyType(marginal_diag),
        diagnostics=MappingProxyType(
            {
                "n_samples": expected_len,
                "observed_correlations": MappingProxyType(observed_corrs),
                "override_details": MappingProxyType(override_details),
            }
        ),
    )

    if fail_closed and not report.passed:
        raise CopulaCalibrationAuditError(report)
    return report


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
    if n_folds < 2:
        raise PrestoValidationError(
            f"FAIL_CLOSED: n_folds deve ser >= 2 (recebido {n_folds}).",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    lam = _validate_finite_float(ridge_lambda, name="ridge_lambda")
    if lam < 0.0:
        raise PrestoValidationError(
            "FAIL_CLOSED: ridge_lambda deve ser >= 0.",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )
    bounds = _resolve_benchmark_bounds(benchmark_name)

    names, x_rows, y_clean = _extract_feature_matrix(
        features,
        target,
        min_length=max(10, n_folds * 2),
    )
    n = len(y_clean)
    cols = [tuple(x_rows[i][j] for i in range(n)) for j in range(len(names))]

    max_corr_before = max(abs(_pearson_correlation(col, y_clean)) for col in cols)

    # Permutação determinística do alvo preserva distribuição marginal e quebra correlação com X
    rng = random.Random(seed)
    y_ablated_list = list(y_clean)
    rng.shuffle(y_ablated_list)
    y_ablated = tuple(y_ablated_list)
    max_corr_after = max(abs(_pearson_correlation(col, y_ablated)) for col in cols)

    folds = _make_contiguous_folds(n, n_folds)

    def _eval_cv_r2(y_vec: Sequence[float]) -> float:
        fold_scores: list[float] = []
        for fold_idx in range(n_folds):
            val_idx = set(folds[fold_idx])
            train_x = [x_rows[i] for i in range(n) if i not in val_idx]
            train_y = [y_vec[i] for i in range(n) if i not in val_idx]
            val_x = [x_rows[i] for i in folds[fold_idx]]
            val_y = [y_vec[i] for i in folds[fold_idx]]
            coeffs = _fit_ridge(
                train_x,
                train_y,
                ridge_lambda=lam,
                condition_number_limit=1e12,
                min_pivot_threshold=1e-12,
            )
            preds = _predict_linear(val_x, coeffs)
            fold_scores.append(_r2_score(val_y, preds))
        return _mean(fold_scores)

    baseline_r2 = _eval_cv_r2(y_clean)
    ablated_r2 = _eval_cv_r2(y_ablated)
    r2_drop = baseline_r2 - ablated_r2

    exposed = (
        r2_drop >= prior_recovery_drop_threshold and max_corr_before >= 0.35 and ablated_r2 <= 0.10
    )
    within_bounds: bool | None = None
    if bounds is not None:
        within_bounds = bounds[0] <= baseline_r2 <= bounds[1]

    reason_code = (
        PrestoReasonCode.SYNTHETIC_PRIOR_RECOVERY_EXPOSED if exposed else PrestoReasonCode.OK
    )
    return SyntheticPriorAblationResult(
        seed=seed,
        baseline_r2=baseline_r2,
        ablated_r2=ablated_r2,
        r2_drop=r2_drop,
        max_abs_target_corr_before=max_corr_before,
        max_abs_target_corr_after=max_corr_after,
        synthetic_prior_recovery_exposed=exposed,
        reason_code=reason_code,
        benchmark_name=benchmark_name,
        within_benchmark_bounds=within_bounds,
    )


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
    data = _validate_finite_sequence(series, name="series", min_length=2)
    n = len(data)
    if block_size < 1 or block_size > n:
        raise PrestoValidationError(
            f"FAIL_CLOSED: block_size ({block_size}) fora do intervalo [1, {n}].",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    if n_resamples < 10:
        raise PrestoValidationError(
            f"FAIL_CLOSED: n_resamples deve ser >= 10 (recebido {n_resamples}).",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    conf = _validate_finite_float(confidence_level, name="confidence_level")
    if not (0.0 < conf < 1.0):
        raise PrestoValidationError(
            f"FAIL_CLOSED: confidence_level deve estar em (0, 1) (recebido {conf}).",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )

    stat_fn = _mean if statistic is None else statistic
    point_est = _validate_finite_float(stat_fn(data), name="point_estimate")

    max_start = n - block_size
    n_blocks = (n + block_size - 1) // block_size
    rng = random.Random(seed)
    boot_stats: list[float] = []

    for _ in range(n_resamples):
        sample: list[float] = []
        for _ in range(n_blocks):
            start = rng.randint(0, max_start)
            sample.extend(data[start : start + block_size])
        del sample[n:]
        boot_stats.append(_validate_finite_float(stat_fn(sample), name="bootstrap_stat"))

    boot_stats.sort()
    alpha = 1.0 - conf
    ci_lower = _percentile(boot_stats, alpha / 2.0)
    ci_upper = _percentile(boot_stats, 1.0 - alpha / 2.0)
    se = math.sqrt(_sample_variance(boot_stats))
    significant = ci_lower > 0.0 or ci_upper < 0.0

    return BootstrapIntervalResult(
        method="moving_block",
        seed=seed,
        n_samples=n,
        n_resamples=n_resamples,
        block_size=block_size,
        confidence_level=conf,
        point_estimate=point_est,
        ci_lower=ci_lower,
        ci_upper=ci_upper,
        standard_error=se,
        statistically_significant=significant,
    )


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
    clean_a = _validate_finite_sequence(series_a, name="series_a", min_length=2)
    clean_b = _validate_finite_sequence(series_b, name="series_b", min_length=2)
    if len(clean_a) != len(clean_b):
        raise PrestoValidationError(
            f"FAIL_CLOSED: séries pareadas com tamanhos distintos ({len(clean_a)} vs {len(clean_b)}).",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    if n_resamples < 10:
        raise PrestoValidationError(
            f"FAIL_CLOSED: n_resamples deve ser >= 10 (recebido {n_resamples}).",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    conf = _validate_finite_float(confidence_level, name="confidence_level")
    if not (0.0 < conf < 1.0):
        raise PrestoValidationError(
            f"FAIL_CLOSED: confidence_level deve estar em (0, 1) (recebido {conf}).",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )

    diffs = [a - b for a, b in zip(clean_a, clean_b, strict=True)]
    n = len(diffs)
    point_est = _mean(diffs)
    rng = random.Random(seed)
    boot_stats: list[float] = []

    if block_size is not None:
        if block_size < 1 or block_size > n:
            raise PrestoValidationError(
                f"FAIL_CLOSED: block_size ({block_size}) fora do intervalo [1, {n}].",
                reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
            )
        max_start = n - block_size
        n_blocks = (n + block_size - 1) // block_size
        for _ in range(n_resamples):
            sample: list[float] = []
            for _ in range(n_blocks):
                start = rng.randint(0, max_start)
                sample.extend(diffs[start : start + block_size])
            del sample[n:]
            boot_stats.append(_mean(sample))
    else:
        for _ in range(n_resamples):
            acc = 0.0
            for _ in range(n):
                acc += diffs[rng.randrange(n)]
            boot_stats.append(acc / float(n))

    boot_stats.sort()
    alpha = 1.0 - conf
    ci_lower = _percentile(boot_stats, alpha / 2.0)
    ci_upper = _percentile(boot_stats, 1.0 - alpha / 2.0)
    se = math.sqrt(_sample_variance(boot_stats))
    significant = ci_lower > 0.0 or ci_upper < 0.0

    return BootstrapIntervalResult(
        method="paired_difference",
        seed=seed,
        n_samples=n,
        n_resamples=n_resamples,
        block_size=block_size,
        confidence_level=conf,
        point_estimate=point_est,
        ci_lower=ci_lower,
        ci_upper=ci_upper,
        standard_error=se,
        statistically_significant=significant,
    )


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
    if outer_folds < 2 or inner_folds < 2:
        raise PrestoValidationError(
            "FAIL_CLOSED: outer_folds e inner_folds devem ser >= 2.",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    if not candidate_params:
        raise PrestoValidationError(
            "FAIL_CLOSED: candidate_params não pode ser vazio.",
            reason_code=PrestoReasonCode.INSUFFICIENT_SAMPLES,
        )
    fixed_lam = _validate_finite_float(fixed_param, name="fixed_param")
    candidates = tuple(
        _validate_finite_float(p, name=f"candidate_params[{i}]")
        for i, p in enumerate(candidate_params)
    )
    if fixed_lam < 0.0 or any(c < 0.0 for c in candidates):
        raise PrestoValidationError(
            "FAIL_CLOSED: parâmetros de regularização devem ser >= 0.",
            reason_code=PrestoReasonCode.NON_FINITE_INPUT,
        )
    bounds = _resolve_benchmark_bounds(benchmark_name)

    min_samples = max(outer_folds * 3, outer_folds * inner_folds)
    _, x_rows, y_clean = _extract_feature_matrix(features, target, min_length=min_samples)
    n = len(y_clean)
    outer_splits = _make_contiguous_folds(n, outer_folds)

    fixed_scores: list[float] = []
    nested_scores: list[float] = []
    selected_params: list[float | None] = []
    inner_failures: list[InnerCvMulticollinearityFailure] = []

    for outer_idx, outer_val_indices in enumerate(outer_splits):
        val_set = set(outer_val_indices)
        outer_train_indices = [i for i in range(n) if i not in val_set]
        outer_train_x = [x_rows[i] for i in outer_train_indices]
        outer_train_y = [y_clean[i] for i in outer_train_indices]
        outer_val_x = [x_rows[i] for i in outer_val_indices]
        outer_val_y = [y_clean[i] for i in outer_val_indices]

        # 1. Modelo com hiperparâmetro fixo
        try:
            fixed_coeffs = _fit_ridge(
                outer_train_x,
                outer_train_y,
                ridge_lambda=fixed_lam,
                condition_number_limit=condition_number_limit,
                min_pivot_threshold=min_pivot_threshold,
            )
        except _SingularSystemSignal as exc:
            failure = InnerCvMulticollinearityFailure(
                dataset_name=dataset_name,
                outer_fold=outer_idx,
                inner_fold=-1,
                candidate_param=fixed_lam,
                condition_number=exc.condition_number,
                min_pivot=exc.min_pivot,
                reason_code=PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE,
                detail=f"fixed_param falhou no fold externo {outer_idx}: {exc.detail}",
            )
            inner_failures.append(failure)
            raise InnerCvMulticollinearityError(
                f"FAIL_CLOSED: fixed_param={fixed_lam} falhou por multicolinearidade em '{dataset_name}'.",
                failures=tuple(inner_failures),
            ) from None

        fixed_pred = _predict_linear(outer_val_x, fixed_coeffs)
        fixed_scores.append(_r2_score(outer_val_y, fixed_pred))

        # 2. CV interno (nested-CV) sem fallback silencioso
        inner_splits = _make_contiguous_folds(len(outer_train_indices), inner_folds)
        best_param: float | None = None
        best_inner_score = -math.inf

        for cand in candidates:
            cand_inner_scores: list[float] = []
            cand_failed = False
            for inner_idx, inner_val_rel in enumerate(inner_splits):
                inner_val_set = set(inner_val_rel)
                in_train_x = [
                    outer_train_x[k] for k in range(len(outer_train_x)) if k not in inner_val_set
                ]
                in_train_y = [
                    outer_train_y[k] for k in range(len(outer_train_y)) if k not in inner_val_set
                ]
                in_val_x = [outer_train_x[k] for k in inner_val_rel]
                in_val_y = [outer_train_y[k] for k in inner_val_rel]

                try:
                    in_coeffs = _fit_ridge(
                        in_train_x,
                        in_train_y,
                        ridge_lambda=cand,
                        condition_number_limit=condition_number_limit,
                        min_pivot_threshold=min_pivot_threshold,
                    )
                except _SingularSystemSignal as exc:
                    inner_failures.append(
                        InnerCvMulticollinearityFailure(
                            dataset_name=dataset_name,
                            outer_fold=outer_idx,
                            inner_fold=inner_idx,
                            candidate_param=cand,
                            condition_number=exc.condition_number,
                            min_pivot=exc.min_pivot,
                            reason_code=PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE,
                            detail=exc.detail,
                        )
                    )
                    cand_failed = True
                    continue

                in_pred = _predict_linear(in_val_x, in_coeffs)
                cand_inner_scores.append(_r2_score(in_val_y, in_pred))

            if not cand_failed and cand_inner_scores:
                mean_inner = _mean(cand_inner_scores)
                if mean_inner > best_inner_score:
                    best_inner_score = mean_inner
                    best_param = cand

        if best_param is None:
            raise InnerCvMulticollinearityError(
                f"FAIL_CLOSED: todos os candidatos colapsaram por multicolinearidade no fold externo "
                f"{outer_idx} do dataset '{dataset_name}'.",
                failures=tuple(inner_failures),
            )

        selected_params.append(best_param)
        try:
            nested_coeffs = _fit_ridge(
                outer_train_x,
                outer_train_y,
                ridge_lambda=best_param,
                condition_number_limit=condition_number_limit,
                min_pivot_threshold=min_pivot_threshold,
            )
        except _SingularSystemSignal as exc:
            inner_failures.append(
                InnerCvMulticollinearityFailure(
                    dataset_name=dataset_name,
                    outer_fold=outer_idx,
                    inner_fold=-1,
                    candidate_param=best_param,
                    condition_number=exc.condition_number,
                    min_pivot=exc.min_pivot,
                    reason_code=PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE,
                    detail=f"reajuste externo falhou: {exc.detail}",
                )
            )
            raise InnerCvMulticollinearityError(
                f"FAIL_CLOSED: reajuste externo falhou por multicolinearidade em '{dataset_name}'.",
                failures=tuple(inner_failures),
            ) from None

        nested_pred = _predict_linear(outer_val_x, nested_coeffs)
        nested_scores.append(_r2_score(outer_val_y, nested_pred))

    fixed_mean = _mean(fixed_scores)
    nested_mean = _mean(nested_scores)
    reversal_detected = nested_mean < fixed_mean

    paired_ci = paired_difference_bootstrap(
        nested_scores,
        fixed_scores,
        n_resamples=bootstrap_resamples,
        confidence_level=confidence_level,
        seed=seed,
    )
    eff_block_size = min(bootstrap_block_size, len(nested_scores))
    moving_block_ci = moving_block_bootstrap(
        nested_scores,
        block_size=eff_block_size,
        n_resamples=bootstrap_resamples,
        confidence_level=confidence_level,
        seed=seed,
    )

    within_bounds: bool | None = None
    reason_codes: list[PrestoReasonCode] = []
    if inner_failures:
        reason_codes.append(PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE)
    if reversal_detected:
        reason_codes.append(PrestoReasonCode.NESTED_CV_REVERSAL_DETECTED)
    if bounds is not None:
        within_bounds = bounds[0] <= nested_mean <= bounds[1]
        if not within_bounds:
            reason_codes.append(PrestoReasonCode.OUT_OF_BENCHMARK_R2_BOUNDS)
    if not reason_codes:
        reason_codes.append(PrestoReasonCode.OK)

    return NestedCvComparisonReport(
        dataset_name=dataset_name,
        seed=seed,
        outer_folds=outer_folds,
        inner_folds=inner_folds,
        fixed_param=fixed_lam,
        fixed_fold_scores=tuple(fixed_scores),
        nested_fold_scores=tuple(nested_scores),
        fixed_mean_r2=fixed_mean,
        nested_mean_r2=nested_mean,
        selected_params_per_outer_fold=tuple(selected_params),
        reversal_detected=reversal_detected,
        inner_cv_multicollinearity_failures=tuple(inner_failures),
        paired_bootstrap_ci=paired_ci,
        moving_block_bootstrap_ci=moving_block_ci,
        benchmark_bounds=bounds,
        within_benchmark_bounds=within_bounds,
        reason_codes=tuple(reason_codes),
    )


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
