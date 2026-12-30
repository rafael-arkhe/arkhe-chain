"""Testes consumidores fail-closed do harness estatístico PRESTO (stdlib-only)."""

from __future__ import annotations

import ast
import math
import random
import time
from pathlib import Path

import pytest
from reality_compiler.presto_stat_validation import (
    BENCHMARK_R2_REFERENCE_BOUNDS,
    PERFHERDER_AR_R2_BOUNDS,
    SQUAD_R2_BOUNDS,
    BootstrapIntervalResult,
    CopulaCalibrationAuditError,
    CopulaCalibrationAuditReport,
    InnerCvMulticollinearityError,
    NestedCvComparisonReport,
    PrestoReasonCode,
    PrestoValidationError,
    SyntheticPriorAblationResult,
    audit_gaussian_copula_calibration,
    compare_nested_cv_vs_fixed,
    moving_block_bootstrap,
    paired_difference_bootstrap,
    run_target_correlation_ablation,
)


def _sample_poisson(rng: random.Random, lam: float) -> int:
    """Amostragem exata de Poisson por algoritmo de Knuth ou aproximação normal para lam alto."""
    if lam <= 0.0:
        return 0
    if lam < 30.0:
        limit = math.exp(-lam)
        k = 0
        prod = 1.0
        while True:
            k += 1
            prod *= rng.random()
            if prod <= limit:
                return k - 1
    return max(0, round(rng.gauss(lam, math.sqrt(lam))))


def _sample_negative_binomial(rng: random.Random, mean: float, dispersion_k: float) -> int:
    """Amostragem Gamma-Poisson (binomial negativa superdispersa com var = mean + mean^2/k)."""
    rate_scale = mean / dispersion_k
    lam = rng.gammavariate(dispersion_k, rate_scale)
    return _sample_poisson(rng, lam)


def _make_correlated_gamma_samples(
    *,
    n: int = 400,
    seed: int = 101,
    rho: float = 0.78,
    shape: float = 3.0,
    scale: float = 4.0,
) -> dict[str, list[float]]:
    """Gera par intra-fase correlacionado com marginais Gamma contínuas via rank/escala."""
    rng = random.Random(seed)
    base_shared = [rng.gammavariate(shape * rho, scale) for _ in range(n)]
    rem_shape = max(0.25, shape * (1.0 - rho))
    phase_a = [s + rng.gammavariate(rem_shape, scale) for s in base_shared]
    phase_b = [s + rng.gammavariate(rem_shape, scale) for s in base_shared]
    return {"phase_latency_ms": phase_a, "phase_cpu_ms": phase_b}


def _make_dd_agent_collinear_dataset(
    *,
    n: int = 100,
    seed: int = 2026,
) -> tuple[dict[str, list[float]], list[float]]:
    """Fixture determinística inspirada no caso `dd-agent` com multicolinearidade exata.

    As features `f_collinear_1` e `f_collinear_2` são combinações lineares exatas de
    `f_signal` + `f_aux`, causando falha de multicolinearidade em CV interno quando
    candidatos sem regularização (`0.0`, `1e-13`) são avaliados, e induzindo reversão
    de nested-CV quando candidatos mal regularizados sobrevivem e superajustam ruído.
    """
    rng = random.Random(seed)
    f_signal: list[float] = []
    f_aux: list[float] = []
    f_collinear_1: list[float] = []
    f_collinear_2: list[float] = []
    f_noise_a: list[float] = []
    f_noise_b: list[float] = []
    target: list[float] = []

    for idx in range(n):
        sig = rng.gauss(0.0, 1.0)
        aux = rng.gauss(0.0, 1.0)
        # Colinearidade exata (posto deficiente) para disparar falha explícita no CV interno
        col1 = 2.0 * sig - 0.5 * aux
        col2 = -1.0 * sig + 0.25 * aux
        # Ruído autocorrelacionado que favorece sobreajuste com regularização fraca
        noise_a = rng.gauss(0.0, 1.5)
        noise_b = rng.gauss(0.0, 1.5)
        # Pequeno deslocamento de regime nos blocos externos penaliza hiperparâmetros extremos
        regime = 0.25 * math.sin(idx / 6.0)
        y = 1.6 * sig + 0.9 * aux + regime + rng.gauss(0.0, 0.85)
        f_signal.append(sig)
        f_aux.append(aux)
        f_collinear_1.append(col1)
        f_collinear_2.append(col2)
        f_noise_a.append(noise_a)
        f_noise_b.append(noise_b)
        target.append(y)

    return (
        {
            "f_signal": f_signal,
            "f_aux": f_aux,
            "f_collinear_1": f_collinear_1,
            "f_collinear_2": f_collinear_2,
            "f_noise_a": f_noise_a,
            "f_noise_b": f_noise_b,
        },
        target,
    )


def test_copula_audit_detects_dropped_intraphase_corr_unapplied_overrides_and_gamma_negbin_mismatch() -> (
    None
):
    """Auditoria de cópula gaussiana detecta fail-closed os 3 bugs silenciosos canônicos."""
    # 1. Caso calibrado (saudável): correlação intra-fase preservada, override aplicado, Gamma real
    healthy = _make_correlated_gamma_samples(n=450, seed=101, rho=0.78, shape=3.0, scale=4.0)
    healthy_report = audit_gaussian_copula_calibration(
        samples=healthy,
        expected_intraphase_correlations={("phase_latency_ms", "phase_cpu_ms"): 0.78},
        domain_overrides={
            "phase_latency_ms": {"mean": 12.0},
            "phase_cpu_ms": {"mean": 12.0},
        },
        expected_marginal_family="gamma",
        correlation_tolerance=0.15,
        override_rel_tolerance=0.18,
        fail_closed=True,
    )
    assert isinstance(healthy_report, CopulaCalibrationAuditReport)
    assert healthy_report.passed is True
    assert healthy_report.failure_reasons == ()
    assert healthy_report.dropped_intraphase_pairs == ()
    assert healthy_report.unapplied_overrides == ()
    assert healthy_report.gamma_negbin_mismatch_features == ()
    assert healthy_report.marginal_family_detected == "gamma"

    # 2. Bug silencioso combinado:
    #    (a) correlação intra-fase zerada (variáveis independentes),
    #    (b) override de domínio ignorado (média esperada 50.0 vs. observada ~10.0),
    #    (c) família marginal trocada (contagens binomial negativa em vez de Gamma contínua).
    rng = random.Random(777)
    buggy_samples = {
        "phase_latency_ms": [float(_sample_negative_binomial(rng, 10.0, 2.0)) for _ in range(450)],
        "phase_cpu_ms": [float(_sample_negative_binomial(rng, 10.0, 2.0)) for _ in range(450)],
    }

    with pytest.raises(CopulaCalibrationAuditError) as exc_info:
        audit_gaussian_copula_calibration(
            samples=buggy_samples,
            expected_intraphase_correlations={("phase_latency_ms", "phase_cpu_ms"): 0.78},
            domain_overrides={"phase_latency_ms": {"mean": 50.0}},
            expected_marginal_family="gamma",
            fail_closed=True,
        )

    err = exc_info.value
    report = err.report
    assert report.passed is False
    assert PrestoReasonCode.DROPPED_INTRAPHASE_CORRELATION in report.failure_reasons
    assert PrestoReasonCode.UNAPPLIED_DOMAIN_OVERRIDE in report.failure_reasons
    assert PrestoReasonCode.GAMMA_NEGBIN_MARGINAL_MISMATCH in report.failure_reasons
    assert ("phase_latency_ms", "phase_cpu_ms") in report.dropped_intraphase_pairs
    assert "phase_latency_ms" in report.unapplied_overrides
    assert "phase_latency_ms" in report.gamma_negbin_mismatch_features
    assert report.marginal_family_detected == "negative_binomial"

    # 3. Troca inversa: esperava binomial negativa, mas gerador emitiu Gamma contínua
    reverse_report = audit_gaussian_copula_calibration(
        samples=healthy,
        expected_intraphase_correlations={("phase_latency_ms", "phase_cpu_ms"): 0.78},
        domain_overrides={"phase_latency_ms": {"mean": 12.0}},
        expected_marginal_family="negative_binomial",
        fail_closed=False,
    )
    assert reverse_report.passed is False
    assert PrestoReasonCode.GAMMA_NEGBIN_MARGINAL_MISMATCH in reverse_report.failure_reasons
    assert reverse_report.marginal_family_detected == "gamma"


def test_target_correlation_ablation_exposes_synthetic_prior_recovery() -> None:
    """Ablação de correlação com o alvo expõe queda abrupta de R² de prior sintético."""
    rng = random.Random(31415)
    n = 240
    # Cenário sintético onde o alvo é fortemente correlacionado ao prior sintético
    z_prior = [rng.gauss(0.0, 1.0) for _ in range(n)]
    x1 = [0.85 * z + rng.gauss(0.0, 0.35) for z in z_prior]
    x2 = [0.65 * z + rng.gauss(0.0, 0.50) for z in z_prior]
    y_perfherder = [1.4 * z + rng.gauss(0.0, 0.65) for z in z_prior]

    result = run_target_correlation_ablation(
        features={"x1": x1, "x2": x2},
        target=y_perfherder,
        seed=42,
        benchmark_name="perfherder_ar",
    )
    assert isinstance(result, SyntheticPriorAblationResult)
    assert result.baseline_r2 >= PERFHERDER_AR_R2_BOUNDS[0]
    assert result.baseline_r2 <= PERFHERDER_AR_R2_BOUNDS[1]
    assert result.within_benchmark_bounds is True
    assert result.max_abs_target_corr_before > 0.60
    assert result.max_abs_target_corr_after < 0.25
    assert result.r2_drop >= 0.40
    assert result.ablated_r2 <= 0.10
    assert result.synthetic_prior_recovery_exposed is True
    assert result.reason_code is PrestoReasonCode.SYNTHETIC_PRIOR_RECOVERY_EXPOSED

    # Determinismo sob mesma seed
    result_repeat = run_target_correlation_ablation(
        features={"x1": x1, "x2": x2},
        target=y_perfherder,
        seed=42,
        benchmark_name="perfherder_ar",
    )
    assert result_repeat == result


def test_nested_cv_vs_fixed_records_multicollinearity_reversal_and_bootstrap_ci() -> None:
    """Nested-CV vs. fixos registra falhas de multicolinearidade (`dd-agent`), reversão e ICs determinísticos."""
    assert PERFHERDER_AR_R2_BOUNDS == (0.17, 0.92)
    assert SQUAD_R2_BOUNDS == (0.23, 0.50)
    assert BENCHMARK_R2_REFERENCE_BOUNDS["perfherder_ar"] == (0.17, 0.92)
    assert BENCHMARK_R2_REFERENCE_BOUNDS["squad"] == (0.23, 0.50)

    features, target = _make_dd_agent_collinear_dataset(n=100, seed=2026)

    start = time.monotonic()
    report = compare_nested_cv_vs_fixed(
        features=features,
        target=target,
        dataset_name="dd-agent",
        fixed_param=1.0,
        candidate_params=(0.0, 1e-13, 250.0, 1000.0),
        outer_folds=5,
        inner_folds=3,
        seed=42,
        bootstrap_resamples=400,
        bootstrap_block_size=2,
        benchmark_name="squad",
    )
    elapsed = time.monotonic() - start

    assert elapsed < 5.0
    assert isinstance(report, NestedCvComparisonReport)
    assert report.dataset_name == "dd-agent"
    # Falhas de multicolinearidade em CV interno são registradas explicitamente (sem fallback silencioso)
    assert len(report.inner_cv_multicollinearity_failures) > 0
    assert all(
        failure.dataset_name == "dd-agent"
        and failure.reason_code is PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE
        for failure in report.inner_cv_multicollinearity_failures
    )
    # Reversão detectada: nested-CV com candidatos extremos/colineares perde para fixed_param=1.0
    assert report.reversal_detected is True
    assert report.nested_mean_r2 < report.fixed_mean_r2
    assert PrestoReasonCode.INNER_CV_MULTICOLLINEARITY_FAILURE in report.reason_codes
    assert PrestoReasonCode.NESTED_CV_REVERSAL_DETECTED in report.reason_codes

    # ICs determinísticos de bootstrap pareado e moving-block
    assert isinstance(report.paired_bootstrap_ci, BootstrapIntervalResult)
    assert report.paired_bootstrap_ci.method == "paired_difference"
    assert report.paired_bootstrap_ci.ci_lower <= report.paired_bootstrap_ci.point_estimate
    assert report.paired_bootstrap_ci.point_estimate <= report.paired_bootstrap_ci.ci_upper
    assert report.paired_bootstrap_ci.ci_upper < 0.0
    assert report.paired_bootstrap_ci.statistically_significant is True

    assert isinstance(report.moving_block_bootstrap_ci, BootstrapIntervalResult)
    assert report.moving_block_bootstrap_ci.method == "moving_block"
    assert report.moving_block_bootstrap_ci.block_size == 2
    assert (
        report.moving_block_bootstrap_ci.ci_lower
        <= report.moving_block_bootstrap_ci.point_estimate
        <= report.moving_block_bootstrap_ci.ci_upper
    )

    # Reprodutibilidade bit-a-bit sob seed fixa
    report_repeat = compare_nested_cv_vs_fixed(
        features=features,
        target=target,
        dataset_name="dd-agent",
        fixed_param=1.0,
        candidate_params=(0.0, 1e-13, 250.0, 1000.0),
        outer_folds=5,
        inner_folds=3,
        seed=42,
        bootstrap_resamples=400,
        bootstrap_block_size=2,
        benchmark_name="squad",
    )
    assert report_repeat == report

    # Se todos os candidatos forem colineares/singulares, falha fechado (sem fallback silencioso)
    with pytest.raises(InnerCvMulticollinearityError) as total_collapse:
        compare_nested_cv_vs_fixed(
            features=features,
            target=target,
            dataset_name="dd-agent",
            fixed_param=1.0,
            candidate_params=(0.0,),
            outer_folds=3,
            inner_folds=2,
            seed=42,
            bootstrap_resamples=100,
            bootstrap_block_size=2,
        )
    assert len(total_collapse.value.failures) > 0


def test_bootstrap_determinism_fail_closed_and_zero_prod_asserts() -> None:
    """Bootstrap determinístico rejeita NaN/inf e o módulo de produção não contém `assert`."""
    series_a = [0.42, 0.48, 0.51, 0.46, 0.55, 0.49, 0.53, 0.47]
    series_b = [0.31, 0.35, 0.33, 0.30, 0.38, 0.34, 0.36, 0.32]

    mb_1 = moving_block_bootstrap(series_a, block_size=2, n_resamples=500, seed=99)
    mb_2 = moving_block_bootstrap(series_a, block_size=2, n_resamples=500, seed=99)
    assert mb_1 == mb_2
    assert mb_1.method == "moving_block"
    assert mb_1.ci_lower <= mb_1.point_estimate <= mb_1.ci_upper

    pd_1 = paired_difference_bootstrap(series_a, series_b, n_resamples=500, seed=99)
    pd_2 = paired_difference_bootstrap(series_a, series_b, n_resamples=500, seed=99)
    assert pd_1 == pd_2
    assert pd_1.method == "paired_difference"
    assert pd_1.ci_lower > 0.0
    assert pd_1.statistically_significant is True

    with pytest.raises(PrestoValidationError) as nan_err:
        moving_block_bootstrap([0.1, float("nan"), 0.3, 0.4], block_size=2, n_resamples=50, seed=1)
    assert nan_err.value.reason_code is PrestoReasonCode.NON_FINITE_INPUT

    with pytest.raises(PrestoValidationError) as inf_err:
        paired_difference_bootstrap([0.1, 0.2], [0.1, float("inf")], n_resamples=50, seed=1)
    assert inf_err.value.reason_code is PrestoReasonCode.NON_FINITE_INPUT

    # Zero `assert` em código de produção (seguro sob `python -O`)
    module_path = Path(__file__).resolve().parent.parent / "presto_stat_validation.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []
