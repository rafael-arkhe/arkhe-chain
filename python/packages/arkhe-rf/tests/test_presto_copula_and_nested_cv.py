"""Testes consumidores e negativos fail-closed do harness PRESTO de cópula gaussiana e nested-CV/bootstrap."""

from __future__ import annotations

import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression, Ridge
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from arkhe_rf.elt_contract import REASON_REJECTED_LEAKAGE, ELTContractError
from arkhe_rf.presto_copula_nested_cv import (
    PRESTO_HARNESS_SCHEMA_VERSION,
    REASON_REJECTED_CALIBRATION,
    DomainOverrideSpec,
    GaussianCopulaCalibrator,
    GaussianCopulaSpec,
    MarginalSpec,
    NestedCVSpec,
    NestedCVValidator,
    PrestoCopulaCalibrator,
    SklearnNestedCVHarness,
    audit_split_leakage,
    compare_gamma_vs_negative_binomial,
    moving_block_bootstrap,
    paired_difference_bootstrap,
    run_presto_validation_harness,
)


def _build_presto_default_spec(
    *,
    domain_override: DomainOverrideSpec | None = None,
    max_abs_corr_error: float = 0.08,
) -> GaussianCopulaSpec:
    """Constrói especificação multi-fase PRESTO combinando marginais Gamma e Binomial Negativa."""
    return GaussianCopulaSpec(
        marginals=(
            MarginalSpec(name="design_lead_hours", phase="design", family="gamma", param_a=3.5, param_b=4.0),
            MarginalSpec(
                name="design_review_hours", phase="design", family="gamma", param_a=2.8, param_b=3.0
            ),
            MarginalSpec(name="coding_cycle_hours", phase="build", family="gamma", param_a=4.0, param_b=6.0),
            MarginalSpec(
                name="coding_rework_count",
                phase="build",
                family="negative_binomial",
                param_a=3.0,
                param_b=0.35,
            ),
            MarginalSpec(
                name="qa_defect_count",
                phase="verify",
                family="negative_binomial",
                param_a=2.5,
                param_b=0.30,
            ),
            MarginalSpec(
                name="qa_escape_count",
                phase="verify",
                family="negative_binomial",
                param_a=2.0,
                param_b=0.40,
            ),
        ),
        intra_phase_correlations={
            "design": 0.72,
            "build": 0.65,
            "verify": 0.68,
        },
        inter_phase_correlation=0.18,
        domain_override=domain_override,
        max_abs_corr_error=max_abs_corr_error,
        max_ks_stat=0.08,
    )


def test_protocols_and_contract_validation_fail_closed() -> None:
    """Valida conformidade com protocolos e rejeição fail-closed de contratos inválidos."""
    calibrator = GaussianCopulaCalibrator()
    validator = SklearnNestedCVHarness()
    assert isinstance(calibrator, PrestoCopulaCalibrator)
    assert isinstance(validator, NestedCVValidator)

    with pytest.raises(ELTContractError, match="Gamma"):
        MarginalSpec(name="lead_time", phase="build", family="gamma", param_a=-1.0, param_b=2.0)

    with pytest.raises(ELTContractError, match="Binomial Negativa"):
        MarginalSpec(name="defects", phase="verify", family="negative_binomial", param_a=2.0, param_b=1.2)

    with pytest.raises(ELTContractError, match="sem correlação intra-fase"):
        GaussianCopulaSpec(
            marginals=(
                MarginalSpec(name="m1", phase="design", family="gamma", param_a=2.0, param_b=1.0),
                MarginalSpec(name="m2", phase="build", family="gamma", param_a=2.0, param_b=1.0),
            ),
            intra_phase_correlations={"design": 0.5},
        )

    with pytest.raises(ELTContractError, match="embargo_gap"):
        NestedCVSpec(outer_splits=3, inner_splits=2, split_strategy="temporal", embargo_gap=-1.0)


def test_gaussian_copula_calibration_intra_phase_correlations() -> None:
    """Valida fidelidade das correlações intra-fase na calibração da cópula gaussiana."""
    spec = _build_presto_default_spec(max_abs_corr_error=0.08)
    calibrator = GaussianCopulaCalibrator()

    report = calibrator.calibrate(spec, n_samples=4000, seed=17, fail_closed=True)

    assert report.schema_version == PRESTO_HARNESS_SCHEMA_VERSION
    assert report.passed is True
    assert report.reason_code is None
    assert report.domain_name == "default"
    assert report.intra_phase_max_abs_error <= 0.08
    assert len(report.report_sha256) == 64

    # Reexecução com mesma seed deve preservar exatamente o digest SHA-256 canônico.
    report_repeat = calibrator.calibrate(spec, n_samples=4000, seed=17, fail_closed=True)
    assert report_repeat.report_sha256 == report.report_sha256


def test_gaussian_copula_rejects_non_positive_definite_matrix() -> None:
    """Rejeita matriz de correlação não positiva-definida em modo fail-closed."""
    bad_spec = GaussianCopulaSpec(
        marginals=(
            MarginalSpec(name="a1", phase="p1", family="gamma", param_a=2.0, param_b=1.0),
            MarginalSpec(name="a2", phase="p1", family="gamma", param_a=2.0, param_b=1.0),
            MarginalSpec(name="b1", phase="p2", family="gamma", param_a=2.0, param_b=1.0),
            MarginalSpec(name="b2", phase="p2", family="gamma", param_a=2.0, param_b=1.0),
        ),
        intra_phase_correlations={"p1": -0.9, "p2": -0.9},
        inter_phase_correlation=0.9,
    )
    calibrator = GaussianCopulaCalibrator()

    with pytest.raises(ELTContractError, match="positiva-definida|Cholesky"):
        calibrator.build_target_correlation_matrix(bad_spec)


def test_gaussian_copula_domain_overrides_shift_correlations_and_marginals() -> None:
    """Valida que overrides de domínio alteram correlações intra-fase e marginais de forma auditável."""
    calibrator = GaussianCopulaCalibrator()
    base_spec = _build_presto_default_spec()
    override = DomainOverrideSpec(
        domain_name="fintech_regulated",
        intra_phase_corr_overrides={"verify": 0.88},
        marginal_overrides={
            "qa_defect_count": MarginalSpec(
                name="qa_defect_count",
                phase="verify",
                family="negative_binomial",
                param_a=1.5,
                param_b=0.15,
            )
        },
    )
    override_spec = _build_presto_default_spec(domain_override=override)

    base_matrix = calibrator.build_target_correlation_matrix(base_spec)
    override_matrix = calibrator.build_target_correlation_matrix(override_spec)
    # Índices 4 e 5 correspondem à fase `verify`.
    assert base_matrix[4, 5] == pytest.approx(0.68, abs=1e-12)
    assert override_matrix[4, 5] == pytest.approx(0.88, abs=1e-12)

    base_samples = calibrator.sample(base_spec, n_samples=3000, seed=21)
    override_samples = calibrator.sample(override_spec, n_samples=3000, seed=21)
    # Média teórica NB: n*(1-p)/p => base: 2.5*0.7/0.3 = 5.83 vs override: 1.5*0.85/0.15 = 8.5.
    assert float(np.mean(override_samples["qa_defect_count"])) > float(
        np.mean(base_samples["qa_defect_count"])
    )

    # Override referenciando fase desconhecida deve falhar fechado.
    unknown_phase_override = DomainOverrideSpec(
        domain_name="invalid_domain",
        intra_phase_corr_overrides={"nonexistent_phase": 0.5},
    )
    with pytest.raises(ELTContractError, match="desconhecida"):
        calibrator.build_target_correlation_matrix(
            _build_presto_default_spec(domain_override=unknown_phase_override)
        )


def test_gamma_vs_negative_binomial_marginal_discrimination() -> None:
    """Valida discriminação estatística entre Gamma contínua e Binomial Negativa superdispersa."""
    rng = np.random.default_rng(123)
    gamma_samples = rng.gamma(shape=3.5, scale=4.5, size=2500)
    nbinom_samples = rng.negative_binomial(n=2.5, p=0.30, size=2500).astype(float)

    gamma_cmp = compare_gamma_vs_negative_binomial(
        gamma_samples, metric_name="cycle_time_h", expected_family="gamma"
    )
    assert gamma_cmp.preferred_family == "gamma"
    assert gamma_cmp.is_integer_valued is False
    assert gamma_cmp.gamma_ks_stat < 0.05

    nbinom_cmp = compare_gamma_vs_negative_binomial(
        nbinom_samples, metric_name="defect_count", expected_family="negative_binomial"
    )
    assert nbinom_cmp.preferred_family == "negative_binomial"
    assert nbinom_cmp.is_integer_valued is True
    assert nbinom_cmp.dispersion_ratio > 1.2
    assert nbinom_cmp.nbinom_ks_stat < 0.05


def test_synthetic_prior_ablation_detects_degradation() -> None:
    """Valida que a ablação de priors sintéticos degrada mensuravelmente a calibração."""
    calibrator = GaussianCopulaCalibrator()
    spec = _build_presto_default_spec()

    ablation_indep = calibrator.run_prior_ablation(
        spec,
        ablation_mode="independent_marginals",
        n_samples=2500,
        seeds=(1, 2, 3),
    )
    assert ablation_indep.separation_detected is True
    assert ablation_indep.ablated_corr_frobenius_error > ablation_indep.calibrated_corr_frobenius_error
    assert ablation_indep.corr_error_delta > 0.5

    override = DomainOverrideSpec(
        domain_name="embedded_rf",
        intra_phase_corr_overrides={"design": 0.90, "build": 0.88, "verify": 0.90},
    )
    spec_with_override = _build_presto_default_spec(domain_override=override)
    ablation_override = calibrator.run_prior_ablation(
        spec_with_override,
        ablation_mode="no_domain_override",
        n_samples=2500,
        seeds=(4, 5, 6),
    )
    assert ablation_override.separation_detected is True
    assert ablation_override.corr_error_delta > 0.1


def test_nested_cv_group_and_temporal_leakage_free_with_sklearn() -> None:
    """Valida nested-CV sem vazamento em estratégias `group`, `temporal` e `stratified` sobre scikit-learn."""
    rng = np.random.default_rng(7)
    n_samples = 120
    X = rng.normal(size=(n_samples, 5))
    coef = np.array([2.5, -1.5, 0.8, 0.0, 1.2])
    y = X @ coef + rng.normal(scale=0.5, size=n_samples)
    groups = np.repeat(np.arange(12), 10)
    timestamps = np.arange(n_samples, dtype=float)

    harness = SklearnNestedCVHarness()

    def ridge_factory() -> Pipeline:
        return Pipeline([("scaler", StandardScaler()), ("model", Ridge())])

    param_grid = [{"model__alpha": 0.1}, {"model__alpha": 1.0}, {"model__alpha": 10.0}]

    group_report = harness.run_nested_cv(
        X,
        y,
        estimator_factory=ridge_factory,
        param_grid=param_grid,
        spec=NestedCVSpec(outer_splits=4, inner_splits=3, split_strategy="group", scoring="neg_mse", seed=7),
        groups=groups,
    )
    assert group_report.leakage_checked is True
    assert len(group_report.fold_results) == 4
    assert len(group_report.oof_scores) == n_samples
    assert group_report.mean_outer_score > -1.0

    temporal_report = harness.run_nested_cv(
        X,
        y,
        estimator_factory=ridge_factory,
        param_grid=param_grid,
        spec=NestedCVSpec(
            outer_splits=4,
            inner_splits=3,
            split_strategy="temporal",
            embargo_gap=1.0,
            scoring="neg_mse",
            seed=7,
        ),
        timestamps=timestamps,
    )
    assert temporal_report.leakage_checked is True
    assert len(temporal_report.fold_results) == 4
    assert temporal_report.mean_outer_score > -1.5

    # Classificação estratificada via LogisticRegression
    y_cls = (X @ coef > 0.0).astype(int)

    def logreg_factory() -> Pipeline:
        return Pipeline([("scaler", StandardScaler()), ("model", LogisticRegression(max_iter=200))])

    cls_report = harness.run_nested_cv(
        X,
        y_cls,
        estimator_factory=logreg_factory,
        param_grid=[{"model__C": 0.1}, {"model__C": 1.0}, {"model__C": 5.0}],
        spec=NestedCVSpec(
            outer_splits=4, inner_splits=3, split_strategy="stratified", scoring="accuracy", seed=7
        ),
    )
    assert cls_report.leakage_checked is True
    assert cls_report.mean_outer_score > 0.80


def test_leakage_audit_and_prefitted_estimator_rejected_fail_closed() -> None:
    """Garante bloqueio fail-closed com `ELTContractError` e `REASON_REJECTED_LEAKAGE` em vazamentos."""
    # 1. Sobreposição de índices treino/teste
    with pytest.raises(ELTContractError, match=REASON_REJECTED_LEAKAGE):
        audit_split_leakage([0, 1, 2, 3], [3, 4, 5])

    # 2. Sobreposição de grupos entre treino e teste
    groups = ["g1", "g1", "g2", "g2", "g3", "g1"]
    with pytest.raises(ELTContractError, match=REASON_REJECTED_LEAKAGE):
        audit_split_leakage([0, 1, 2], [3, 4, 5], groups=groups)

    # 3. Violação temporal / embargo
    timestamps = [1.0, 2.0, 3.0, 3.5, 5.0, 6.0]
    with pytest.raises(ELTContractError, match=REASON_REJECTED_LEAKAGE):
        audit_split_leakage([0, 1, 2], [3, 4, 5], timestamps=timestamps, embargo_gap=1.0)

    # 4. Estimador pré-ajustado passado para nested-CV (vazamento de pré-processamento)
    rng = np.random.default_rng(11)
    X = rng.normal(size=(40, 3))
    y = X[:, 0] * 2.0 + rng.normal(scale=0.1, size=40)
    prefitted = Pipeline([("scaler", StandardScaler()), ("model", Ridge())]).fit(X, y)

    harness = SklearnNestedCVHarness()
    with pytest.raises(ELTContractError, match=REASON_REJECTED_LEAKAGE):
        harness.run_nested_cv(
            X,
            y,
            estimator_factory=lambda: prefitted,
            param_grid=[{"model__alpha": 1.0}],
            spec=NestedCVSpec(
                outer_splits=3, inner_splits=2, split_strategy="kfold", scoring="neg_mse", seed=11
            ),
        )


def test_moving_block_and_paired_difference_bootstrap() -> None:
    """Valida moving-block bootstrap determinístico e paired-difference bootstrap com separação."""
    rng = np.random.default_rng(99)
    # Série AR(1) autocorrelacionada
    n = 100
    ar_series = np.zeros(n, dtype=float)
    for idx in range(1, n):
        ar_series[idx] = 0.7 * ar_series[idx - 1] + rng.normal(loc=0.2, scale=0.5)

    mbb = moving_block_bootstrap(
        ar_series, block_size=5, n_resamples=600, alpha=0.05, statistic="mean", seed=42
    )
    mbb_repeat = moving_block_bootstrap(
        ar_series, block_size=5, n_resamples=600, alpha=0.05, statistic="mean", seed=42
    )
    assert mbb == mbb_repeat
    assert mbb.ci_low < mbb.point_estimate < mbb.ci_high
    assert mbb.bootstrap_se > 0.0

    # Paired-difference bootstrap: melhoria significativa
    baseline = rng.normal(loc=-2.0, scale=0.3, size=80)
    candidate_better = baseline + rng.normal(loc=0.6, scale=0.15, size=80)
    paired_sig = paired_difference_bootstrap(
        candidate_better, baseline, n_resamples=800, alpha=0.05, block_size=4, seed=42
    )
    assert paired_sig.verdict == "SIGNIFICANT_IMPROVEMENT"
    assert paired_sig.ci_low > 0.0
    assert paired_sig.p_value_one_sided < 0.05

    # Paired-difference bootstrap: diferença nula
    candidate_same = baseline + rng.normal(loc=0.0, scale=0.02, size=80)
    paired_null = paired_difference_bootstrap(
        candidate_same, baseline, n_resamples=800, alpha=0.05, block_size=1, seed=42
    )
    assert paired_null.verdict == "NO_SIGNIFICANT_DIFFERENCE"
    assert paired_null.ci_low <= 0.0 <= paired_null.ci_high


def test_end_to_end_presto_validation_harness_verdict_and_fail_closed() -> None:
    """Valida execução ponta a ponta do harness PRESTO emitindo veredito determinístico e fail-closed."""
    rng = np.random.default_rng(2026)
    spec = _build_presto_default_spec()
    n_samples = 96
    X = rng.normal(size=(n_samples, 4))
    y = X @ np.array([1.8, -1.2, 0.7, 0.4]) + rng.normal(scale=0.3, size=n_samples)
    groups = np.repeat(np.arange(12), 8)
    baseline_oof = np.full(n_samples, -3.5, dtype=float)

    verdict = run_presto_validation_harness(
        spec,
        X,
        y,
        estimator_factory=lambda: Pipeline([("scaler", StandardScaler()), ("model", Ridge())]),
        param_grid=[{"model__alpha": 0.1}, {"model__alpha": 1.0}, {"model__alpha": 5.0}],
        nested_cv_spec=NestedCVSpec(
            outer_splits=4, inner_splits=3, split_strategy="group", scoring="neg_mse", seed=42
        ),
        baseline_oof_scores=baseline_oof,
        groups=groups,
        copula_samples=3000,
        mbb_block_size=4,
        bootstrap_resamples=400,
        seed=42,
        fail_closed=True,
    )

    assert verdict.schema_version == PRESTO_HARNESS_SCHEMA_VERSION
    assert verdict.verdict == "PASS"
    assert verdict.reason_code is None
    assert verdict.copula_report.passed is True
    assert verdict.ablation_report.separation_detected is True
    assert verdict.nested_cv_report.leakage_checked is True
    assert verdict.paired_bootstrap_result.verdict == "SIGNIFICANT_IMPROVEMENT"
    assert verdict.report_sha256 == verdict.compute_canonical_sha256()

    # Tolerância impossivelmente rígida na calibração deve disparar erro fail-closed com REASON_REJECTED_CALIBRATION.
    strict_spec = _build_presto_default_spec(max_abs_corr_error=1e-6)
    with pytest.raises(ELTContractError, match=REASON_REJECTED_CALIBRATION):
        run_presto_validation_harness(
            strict_spec,
            X,
            y,
            estimator_factory=lambda: Pipeline([("scaler", StandardScaler()), ("model", Ridge())]),
            param_grid=[{"model__alpha": 1.0}],
            nested_cv_spec=NestedCVSpec(
                outer_splits=4, inner_splits=3, split_strategy="group", scoring="neg_mse", seed=42
            ),
            baseline_oof_scores=baseline_oof,
            groups=groups,
            copula_samples=500,
            mbb_block_size=4,
            bootstrap_resamples=100,
            seed=42,
            fail_closed=True,
        )
