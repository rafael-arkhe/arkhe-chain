"""Testes consumidores e negativos dos portões AACA `A-G5`, `A-G6` e `A-G7` (`A8`–`A16`).

Garante os guardrails mecânicos obrigatórios:
- `test_ag5_tree_shift_calibration` (`A8, A9, A11, A12`, `AACA-I11`);
- `test_ag6_svm_nystrom_decision_preservation` (`A10` SVM: KKT, Nyström e adversarial);
- `test_ag7_kmeans_high_dim_restarts_and_hmm_identifiability` (`A13–A16`, `AACA-I10`);
além de testes negativos fail-closed para invariantes transversais (`AACA-I1..I3`,
`AACA-I8..I12`).
"""

from __future__ import annotations

import unicodedata
from pathlib import Path

import numpy as np
import pytest
from arkhe_runtime.aaca_calibration_conformal import (
    ConformalMethod,
    ConformalShiftSpec,
    EceBinningSpec,
    NonconformityMode,
    ShiftKind,
    evaluate_conformal_shift,
    evaluate_ece,
)
from arkhe_runtime.aaca_gates_ag5_ag7 import (
    AacaAlgorithmId,
    AacaFamilyId,
    AacaGateId,
    AacaGateStatus,
    AdversarialMechanismTest,
    Ag5TreeEvidence,
    Ag6SvmEvidence,
    Ag7UnsupervisedEvidence,
    AlgorithmCardV1,
    EpistemicState,
    GateAG5Protocol,
    GateAG5TreeEnsembles,
    GateAG6MarginSvm,
    GateAG6Protocol,
    GateAG7Protocol,
    GateAG7UnsupervisedLatent,
    IdentifiabilityTestSpec,
    ImpossibilityBound,
    ImpossibilityBoundKind,
    UnsupervisedPipelineDescriptor,
    _build_verdict,
    _canonical_digest,
    evaluate_hmm_identifiability_near_iid,
    evaluate_nystrom_decision_preservation,
    evaluate_svm_adversarial_robustness,
    filter_identifiable_unsupervised_pipelines,
    measure_forest_ood_separation,
    measure_pca_outlier_influence,
    measure_tree_split_stability,
    run_kmeans_high_dim_restarts_hartigan,
    verify_gmm_covariance_regularization,
    verify_svm_kkt_conditions,
)
from arkhe_runtime.experiment_contract import ExperimentContractError, sha256_jcs_canonical


def _make_card(
    algorithm_id: AacaAlgorithmId,
    family_id: AacaFamilyId,
    gate_id: AacaGateId,
    *,
    mechanism_removed: str = "conformal_shift_guard",
    observed_n: int = 500,
    required_n: int = 100,
    claimed_epistemic_state: EpistemicState | None = None,
    formal_proof_ref: str | None = None,
    inferred_from_gate: str | None = None,
) -> AlgorithmCardV1:
    return AlgorithmCardV1(
        algorithm_id=algorithm_id.value,
        family=family_id,
        admission_gate=gate_id,
        problem_class="tabular_structured_and_latent_estimation",
        inductive_bias="regularizacao_explicita_e_fronteira_controlada",
        invariant_derivation=(
            f"Invariante operacional verificado para {algorithm_id.value}: "
            "derivado via análise de estabilidade, margem e cobertura sob shift."
        ),
        failure_modes=("shift_distribuicao", "colapso_identificabilidade"),
        adversarial_test=AdversarialMechanismTest(
            test_name=f"adv_{algorithm_id.value.lower()}",
            mechanism_removed=mechanism_removed,
            expected_failure="degradacao_detectada_fail_closed",
        ),
        impossibility_bound=ImpossibilityBound(
            kind=ImpossibilityBoundKind.PAC,
            statement="n >= O((d + log(1/delta)) / eps^2)",
            sample_complexity_condition="n >= min_samples_n",
            min_samples_n=required_n,
            observed_samples_n=observed_n,
        ),
        claimed_epistemic_state=claimed_epistemic_state,
        formal_proof_ref=formal_proof_ref,
        inferred_from_gate=inferred_from_gate,
    )


def test_ag5_tree_shift_calibration() -> None:
    """Teste consumidor obrigatório A-G5: A8 split, A9 OOD, A11 ruído e A12 calibração sob shift."""
    gate = GateAG5TreeEnsembles()
    assert isinstance(gate, GateAG5Protocol)

    # 1. A8 (Decision Tree): estabilidade de split sob bootstrap
    rng = np.random.default_rng(42)
    x_stable = rng.normal(0.0, 1.0, size=(120, 4))
    x_stable[:, 0] = np.concatenate([rng.normal(-3.0, 0.3, 60), rng.normal(3.0, 0.3, 60)])
    y_stable = np.concatenate([np.zeros(60), np.ones(60)])
    agr, cv = measure_tree_split_stability(x_stable, y_stable, n_bootstraps=12, seed=7)
    assert agr >= 0.90
    assert cv <= 0.15

    card_a8 = _make_card(
        AacaAlgorithmId.A8_DECISION_TREE,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        mechanism_removed="bootstrap_split_stability_check",
    )
    verdict_a8 = gate.evaluate(
        card_a8,
        Ag5TreeEvidence(split_feature_agreement=agr, split_threshold_cv=cv),
    )
    assert verdict_a8.approved is True
    assert verdict_a8.status is AacaGateStatus.APPROVED
    assert verdict_a8.epistemic_state is EpistemicState.EMPIRICALLY_VALIDATED
    assert len(verdict_a8.evidence_digest) == 64

    # 2. A9 (Random Forest): separação OOD
    ood_gap, in_mean, ood_mean = measure_forest_ood_separation(
        in_domain_scores=[0.08, 0.10, 0.12, 0.09, 0.11],
        ood_scores=[0.65, 0.72, 0.68, 0.75, 0.70],
    )
    assert ood_gap > 0.50
    card_a9 = _make_card(
        AacaAlgorithmId.A9_RANDOM_FOREST,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        mechanism_removed="forest_ood_uncertainty_guard",
    )
    verdict_a9 = gate.evaluate(
        card_a9,
        Ag5TreeEvidence(
            ood_separation_gap=ood_gap,
            ood_in_domain_mean_score=in_mean,
            ood_shifted_mean_score=ood_mean,
        ),
    )
    assert verdict_a9.approved is True

    # 3. A11 (AdaBoost): robustez a ruído de rótulo
    card_a11 = _make_card(
        AacaAlgorithmId.A11_ADABOOST,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        mechanism_removed="boosting_weight_clipping_under_label_noise",
    )
    verdict_a11_ok = gate.evaluate(
        card_a11,
        Ag5TreeEvidence(
            label_noise_rate=0.10,
            clean_accuracy=0.92,
            noisy_accuracy=0.84,
            max_sample_weight_ratio=12.0,
        ),
    )
    assert verdict_a11_ok.approved is True

    verdict_a11_fail = gate.evaluate(
        card_a11,
        Ag5TreeEvidence(
            label_noise_rate=0.10,
            clean_accuracy=0.92,
            noisy_accuracy=0.61,
            max_sample_weight_ratio=140.0,
        ),
    )
    assert verdict_a11_fail.approved is False
    assert verdict_a11_fail.status is AacaGateStatus.REJECTED_LABEL_NOISE_COLLAPSE

    # 4. A12 (XGBoost, AACA-I11): calibração ECE + cobertura conformal sob shift via motor canônico
    cal_probs = rng.uniform(0.05, 0.95, size=200)
    cal_y = (rng.uniform(0.0, 1.0, size=200) < cal_probs).astype(int)
    shift_probs_good = rng.uniform(0.05, 0.95, size=200)
    shift_y_good = (rng.uniform(0.0, 1.0, size=200) < shift_probs_good).astype(int)

    good_ece = evaluate_ece(
        confidences=[float(p) for p in shift_probs_good],
        outcomes=[bool(y) for y in shift_y_good],
        spec=EceBinningSpec(num_bins=10, max_ece=0.12),
        family=AacaFamilyId.F3_TREES_ENSEMBLES,
    )
    good_conformal = evaluate_conformal_shift(
        calibration_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        eval_scores=[abs(float(p) - float(y)) for p, y in zip(shift_probs_good, shift_y_good)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        family=AacaFamilyId.F3_TREES_ENSEMBLES,
        nonconformity_mode=NonconformityMode.PROBABILITY_RESIDUAL,
    )
    card_a12 = _make_card(
        AacaAlgorithmId.A12_XGBOOST,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        mechanism_removed="xgboost_conformal_shift_calibration",
    )
    verdict_a12_ok = gate.evaluate(
        card_a12,
        Ag5TreeEvidence(ece_report=good_ece, conformal_report=good_conformal),
    )
    assert verdict_a12_ok.approved is True
    assert "AACA-I11" in verdict_a12_ok.invariants_checked

    # Erosão severa de calibração/cobertura sob shift -> REJECTED_COVERAGE_EROSION
    shift_probs_bad = np.full(200, 0.95)
    shift_y_bad = np.zeros(200, dtype=int)
    bad_ece = evaluate_ece(
        confidences=[float(p) for p in shift_probs_bad],
        outcomes=[bool(y) for y in shift_y_bad],
        spec=EceBinningSpec(num_bins=10, max_ece=0.12),
        family=AacaFamilyId.F3_TREES_ENSEMBLES,
    )
    bad_conformal = evaluate_conformal_shift(
        calibration_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        eval_scores=[abs(float(p) - float(y)) for p, y in zip(shift_probs_bad, shift_y_bad)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        family=AacaFamilyId.F3_TREES_ENSEMBLES,
        nonconformity_mode=NonconformityMode.PROBABILITY_RESIDUAL,
    )
    verdict_a12_fail = gate.evaluate(
        card_a12,
        Ag5TreeEvidence(ece_report=bad_ece, conformal_report=bad_conformal),
    )
    assert verdict_a12_fail.approved is False
    assert verdict_a12_fail.status is AacaGateStatus.REJECTED_COVERAGE_EROSION
    assert verdict_a12_fail.epistemic_state is EpistemicState.NOT_DEMONSTRATED


def test_ag6_svm_nystrom_decision_preservation() -> None:
    """Teste consumidor obrigatório A-G6 (A10 SVM): KKT, Nyström e robustez adversarial."""
    gate = GateAG6MarginSvm()
    assert isinstance(gate, GateAG6Protocol)

    card_a10 = _make_card(
        AacaAlgorithmId.A10_SVM,
        AacaFamilyId.F4_MARGIN,
        AacaGateId.AG6,
        mechanism_removed="nystrom_landmark_rank_and_kkt_guard",
    )

    # 1. KKT válido: 0 <= alpha <= C, sum(alpha_i y_i) == 0, folga complementar exata
    alphas_ok = np.array([0.0, 0.5, 0.5, 0.0, 1.0, 1.0])
    y_kkt = np.array([1.0, 1.0, -1.0, -1.0, 1.0, -1.0])
    f_kkt = np.array([1.8, 1.0, -1.0, -2.1, 0.6, -0.7])
    kkt_viol, dual_ok, sum_ay = verify_svm_kkt_conditions(alphas_ok, y_kkt, f_kkt, c_reg=1.0)
    assert dual_ok is True
    assert kkt_viol <= 1e-9
    assert abs(sum_ay) <= 1e-9

    # 2. Preservação de decisão sob aproximação de kernel Nyström (m=40 landmarks em n=80)
    rng = np.random.default_rng(123)
    x_pos = rng.normal(loc=2.0, scale=0.6, size=(40, 4))
    x_neg = rng.normal(loc=-2.0, scale=0.6, size=(40, 4))
    x_train = np.vstack([x_pos, x_neg])
    y_train = np.concatenate([np.ones(40), -np.ones(40)])

    x_test = np.vstack(
        [
            rng.normal(loc=2.0, scale=0.6, size=(30, 4)),
            rng.normal(loc=-2.0, scale=0.6, size=(30, 4)),
        ]
    )
    y_test = np.concatenate([np.ones(30), -np.ones(30)])

    agreement_ok, spec_err_ok = evaluate_nystrom_decision_preservation(
        x_train,
        y_train,
        x_test,
        gamma=0.25,
        n_landmarks=40,
        c_reg=2.0,
        seed=11,
    )
    assert agreement_ok >= 0.95
    assert spec_err_ok <= 0.15

    # 3. Robustez adversarial L_inf sob perturbação controlada
    weights = np.array([0.5, 0.5, 0.5, 0.5])
    adv_acc, min_margin = evaluate_svm_adversarial_robustness(
        weights,
        bias=0.0,
        x_test=x_test,
        y_test=y_test,
        epsilon=0.15,
    )
    assert adv_acc >= 0.95

    verdict_ok = gate.evaluate(
        card_a10,
        Ag6SvmEvidence(
            kkt_max_violation=kkt_viol,
            kkt_dual_feasibility_ok=dual_ok,
            kkt_sum_alpha_y=sum_ay,
            nystrom_n_landmarks=40,
            nystrom_decision_agreement=agreement_ok,
            nystrom_spectral_error=spec_err_ok,
            adversarial_epsilon=0.15,
            adversarial_accuracy=adv_acc,
            adversarial_min_margin=min_margin,
        ),
    )
    assert verdict_ok.approved is True
    assert verdict_ok.status is AacaGateStatus.APPROVED

    # Negativo 1: degradação de Nyström (1 landmark) -> REJECTED_NYSTROM_DECISION_DRIFT
    agreement_bad, spec_err_bad = evaluate_nystrom_decision_preservation(
        x_train,
        y_train,
        x_test,
        gamma=0.25,
        n_landmarks=1,
        c_reg=2.0,
        seed=11,
    )
    assert spec_err_bad > 0.15
    verdict_bad_nystrom = gate.evaluate(
        card_a10,
        Ag6SvmEvidence(
            kkt_max_violation=kkt_viol,
            kkt_dual_feasibility_ok=dual_ok,
            kkt_sum_alpha_y=sum_ay,
            nystrom_n_landmarks=1,
            nystrom_decision_agreement=agreement_bad,
            nystrom_spectral_error=spec_err_bad,
            adversarial_epsilon=0.15,
            adversarial_accuracy=adv_acc,
            adversarial_min_margin=min_margin,
        ),
    )
    assert verdict_bad_nystrom.approved is False
    assert verdict_bad_nystrom.status is AacaGateStatus.REJECTED_NYSTROM_DECISION_DRIFT

    # Negativo 2: violação KKT (sum(alpha_i y_i) != 0) -> REJECTED_KKT_VIOLATION
    kkt_viol_bad, dual_ok_bad, sum_ay_bad = verify_svm_kkt_conditions(
        np.array([0.8, 0.8, 0.1, 0.0]),
        np.array([1.0, 1.0, -1.0, -1.0]),
        np.array([1.0, 1.0, -1.0, -1.5]),
        c_reg=1.0,
    )
    assert dual_ok_bad is False
    verdict_bad_kkt = gate.evaluate(
        card_a10,
        Ag6SvmEvidence(
            kkt_max_violation=kkt_viol_bad,
            kkt_dual_feasibility_ok=dual_ok_bad,
            kkt_sum_alpha_y=sum_ay_bad,
            nystrom_n_landmarks=40,
            nystrom_decision_agreement=agreement_ok,
            nystrom_spectral_error=spec_err_ok,
            adversarial_epsilon=0.15,
            adversarial_accuracy=adv_acc,
            adversarial_min_margin=min_margin,
        ),
    )
    assert verdict_bad_kkt.approved is False
    assert verdict_bad_kkt.status is AacaGateStatus.REJECTED_KKT_VIOLATION

    # Negativo 3: fragilidade adversarial (epsilon grande colapsa margem) -> REJECTED_ADVERSARIAL_FRAGILITY
    adv_acc_bad, min_margin_bad = evaluate_svm_adversarial_robustness(
        weights,
        bias=0.0,
        x_test=x_test,
        y_test=y_test,
        epsilon=5.0,
    )
    assert adv_acc_bad < 0.80
    verdict_bad_adv = gate.evaluate(
        card_a10,
        Ag6SvmEvidence(
            kkt_max_violation=kkt_viol,
            kkt_dual_feasibility_ok=dual_ok,
            kkt_sum_alpha_y=sum_ay,
            nystrom_n_landmarks=40,
            nystrom_decision_agreement=agreement_ok,
            nystrom_spectral_error=spec_err_ok,
            adversarial_epsilon=5.0,
            adversarial_accuracy=adv_acc_bad,
            adversarial_min_margin=min_margin_bad,
        ),
    )
    assert verdict_bad_adv.approved is False
    assert verdict_bad_adv.status is AacaGateStatus.REJECTED_ADVERSARIAL_FRAGILITY


def test_ag7_kmeans_high_dim_restarts_and_hmm_identifiability() -> None:
    """Teste consumidor obrigatório A-G7 (A13–A16, AACA-I10): K-Means alta dim, GMM, PCA e HMM."""
    gate = GateAG7UnsupervisedLatent()
    assert isinstance(gate, GateAG7Protocol)

    # 0. Guardrail delete-first (AACA-I10): remover pipelines não supervisionados sem identifiability_test
    admitted_pipes, removed_pipes = filter_identifiable_unsupervised_pipelines(
        [
            UnsupervisedPipelineDescriptor(
                pipeline_id="legacy-kmeans-no-ident",
                algorithm_id=AacaAlgorithmId.A13_KMEANS,
                identifiability_test=None,
            ),
            UnsupervisedPipelineDescriptor(
                pipeline_id="verified-hmm-ident",
                algorithm_id=AacaAlgorithmId.A16_HMM,
                identifiability_test=IdentifiabilityTestSpec(
                    method="hmm_frobenius_iid_boundary_and_emission_separation",
                    statistic=0.65,
                    threshold=0.05,
                    passed=True,
                    near_iid_distance=0.65,
                ),
            ),
        ]
    )
    assert [p.pipeline_id for p in admitted_pipes] == ["verified-hmm-ident"]
    assert [p.pipeline_id for p in removed_pipes] == ["legacy-kmeans-no-ident"]

    # 1. A13 (K-Means em alta dimensão d=24): múltiplos restarts + Hartigan <= 1 restart Lloyd
    rng = np.random.default_rng(77)
    centers_true = np.vstack(
        [
            np.full(24, -4.0),
            np.full(24, 0.0),
            np.full(24, 4.0),
            np.concatenate([np.full(12, 4.0), np.full(12, -4.0)]),
        ]
    )
    x_hd = np.vstack([rng.normal(c, 0.9, size=(25, 24)) for c in centers_true])
    km_res = run_kmeans_high_dim_restarts_hartigan(x_hd, k=4, n_restarts=8, max_iter=25, seed=5)
    assert km_res["dimension"] == 24
    assert km_res["hartigan_applied"] is True
    assert float(km_res["hartigan_inertia"]) <= float(km_res["single_restart_inertia"])

    card_a13 = _make_card(
        AacaAlgorithmId.A13_KMEANS,
        AacaFamilyId.F5_UNSUPERVISED_LATENT,
        AacaGateId.AG7,
        mechanism_removed="kmeans_multi_restart_and_hartigan_swap",
    )
    ident_kmeans = IdentifiabilityTestSpec(
        method="cluster_separation_ratio_permutation_stability",
        statistic=0.92,
        threshold=0.70,
        passed=True,
    )
    verdict_a13_ok = gate.evaluate(
        card_a13,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_kmeans,
            kmeans_dimension=int(km_res["dimension"]),
            kmeans_n_restarts=int(km_res["n_restarts"]),
            kmeans_hartigan_applied=bool(km_res["hartigan_applied"]),
            kmeans_single_restart_inertia=float(km_res["single_restart_inertia"]),
            kmeans_hartigan_inertia=float(km_res["hartigan_inertia"]),
        ),
    )
    assert verdict_a13_ok.approved is True
    assert "AACA-I10" in verdict_a13_ok.invariants_checked

    # Negativo A13: sem identifiability_test -> REJECTED_MISSING_IDENTIFIABILITY_TEST
    verdict_a13_no_ident = gate.evaluate(
        card_a13,
        Ag7UnsupervisedEvidence(
            identifiability_test=None,
            kmeans_dimension=24,
            kmeans_n_restarts=8,
            kmeans_hartigan_applied=True,
            kmeans_single_restart_inertia=float(km_res["single_restart_inertia"]),
            kmeans_hartigan_inertia=float(km_res["hartigan_inertia"]),
        ),
    )
    assert verdict_a13_no_ident.approved is False
    assert verdict_a13_no_ident.status is AacaGateStatus.REJECTED_MISSING_IDENTIFIABILITY_TEST

    # Negativo A13: 1 restart sem Hartigan -> REJECTED_KMEANS_LOCAL_MINIMUM
    verdict_a13_local = gate.evaluate(
        card_a13,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_kmeans,
            kmeans_dimension=24,
            kmeans_n_restarts=1,
            kmeans_hartigan_applied=False,
            kmeans_single_restart_inertia=float(km_res["single_restart_inertia"]),
            kmeans_hartigan_inertia=float(km_res["single_restart_inertia"]),
        ),
    )
    assert verdict_a13_local.approved is False
    assert verdict_a13_local.status is AacaGateStatus.REJECTED_KMEANS_LOCAL_MINIMUM

    # 2. A14 (GMM): regularização de covariância vs covariância singular
    singular_cov = np.array([[1.0, 1.0], [1.0, 1.0]])
    min_eig_reg, cond_reg, well_reg = verify_gmm_covariance_regularization(
        [singular_cov],
        reg_covar=1e-3,
    )
    assert well_reg is True
    min_eig_sing, cond_sing, well_sing = verify_gmm_covariance_regularization(
        [singular_cov],
        reg_covar=0.0,
    )
    assert well_sing is False

    card_a14 = _make_card(
        AacaAlgorithmId.A14_GMM,
        AacaFamilyId.F5_UNSUPERVISED_LATENT,
        AacaGateId.AG7,
        mechanism_removed="gmm_covariance_diagonal_regularization",
    )
    ident_gmm = IdentifiabilityTestSpec(
        method="gmm_component_separation_and_rank_test",
        statistic=0.88,
        threshold=0.50,
        passed=True,
    )
    verdict_a14_ok = gate.evaluate(
        card_a14,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_gmm,
            gmm_reg_covar=1e-3,
            gmm_min_eigenvalue=min_eig_reg,
            gmm_max_condition_number=cond_reg,
        ),
    )
    assert verdict_a14_ok.approved is True

    verdict_a14_fail = gate.evaluate(
        card_a14,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_gmm,
            gmm_reg_covar=0.0,
            gmm_min_eigenvalue=min_eig_sing,
            gmm_max_condition_number=cond_sing,
        ),
    )
    assert verdict_a14_fail.approved is False
    assert verdict_a14_fail.status is AacaGateStatus.REJECTED_GMM_COVARIANCE_SINGULAR

    # 3. A15 (PCA): diagnóstico de influência de outliers (deriva angular sin(theta))
    base_pc = rng.normal(0.0, 1.0, size=(80, 2))
    x_clean = np.hstack([base_pc * np.array([5.0, 3.0]), rng.normal(0.0, 0.2, size=(80, 3))])
    x_mild = x_clean.copy()
    x_mild[0] += np.array([0.1, 0.1, 0.05, 0.05, 0.05])
    x_corrupt = x_clean.copy()
    x_corrupt[0] = np.array([0.0, 0.0, 250.0, 250.0, 250.0])

    drift_ok = measure_pca_outlier_influence(x_clean, x_mild, n_components=2)
    drift_bad = measure_pca_outlier_influence(x_clean, x_corrupt, n_components=2)
    assert drift_ok < 0.05
    assert drift_bad > 0.50

    card_a15 = _make_card(
        AacaAlgorithmId.A15_PCA,
        AacaFamilyId.F5_UNSUPERVISED_LATENT,
        AacaGateId.AG7,
        mechanism_removed="pca_outlier_leverage_influence_diagnostic",
    )
    ident_pca = IdentifiabilityTestSpec(
        method="pca_eigengap_subspace_identifiability",
        statistic=4.2,
        threshold=1.0,
        passed=True,
    )
    assert (
        gate.evaluate(
            card_a15,
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_pca,
                pca_outlier_diagnostic_applied=True,
                pca_subspace_angle_sin=drift_ok,
            ),
        ).approved
        is True
    )
    verdict_a15_fail = gate.evaluate(
        card_a15,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_pca,
            pca_outlier_diagnostic_applied=True,
            pca_subspace_angle_sin=drift_bad,
        ),
    )
    assert verdict_a15_fail.approved is False
    assert verdict_a15_fail.status is AacaGateStatus.REJECTED_PCA_OUTLIER_INFLUENCE

    # 4. A16 (HMM): teste de identificabilidade perto da fronteira i.i.d.
    card_a16 = _make_card(
        AacaAlgorithmId.A16_HMM,
        AacaFamilyId.F5_UNSUPERVISED_LATENT,
        AacaGateId.AG7,
        mechanism_removed="hmm_near_iid_boundary_identifiability_test",
    )
    trans_ident = np.array([[0.85, 0.15], [0.20, 0.80]])
    emissions_ident = np.array([[-2.0], [2.0]])
    hmm_ident_ok = evaluate_hmm_identifiability_near_iid(trans_ident, emissions_ident)
    assert hmm_ident_ok.passed is True
    assert hmm_ident_ok.near_iid_distance is not None
    assert hmm_ident_ok.near_iid_distance > 0.50

    verdict_a16_ok = gate.evaluate(
        card_a16,
        Ag7UnsupervisedEvidence(
            identifiability_test=hmm_ident_ok,
            hmm_iid_boundary_distance=hmm_ident_ok.near_iid_distance,
            hmm_min_emission_separation=4.0,
        ),
    )
    assert verdict_a16_ok.approved is True

    # Perto da fronteira i.i.d. (linhas quase idênticas -> posto ~1) -> REJECTED_HMM_NON_IDENTIFIABLE
    trans_near_iid = np.array([[0.505, 0.495], [0.500, 0.500]])
    hmm_ident_bad = evaluate_hmm_identifiability_near_iid(trans_near_iid, emissions_ident)
    assert hmm_ident_bad.passed is False
    verdict_a16_fail = gate.evaluate(
        card_a16,
        Ag7UnsupervisedEvidence(
            identifiability_test=hmm_ident_bad,
            hmm_iid_boundary_distance=hmm_ident_bad.near_iid_distance,
            hmm_min_emission_separation=4.0,
        ),
    )
    assert verdict_a16_fail.approved is False
    assert verdict_a16_fail.status is AacaGateStatus.REJECTED_HMM_NON_IDENTIFIABLE


def test_aaca_transversal_invariants_fail_closed() -> None:
    """Invariantes transversais AACA-I2, AACA-I3, AACA-I9 e AACA-I12 falham fechado."""
    gate_ag5 = GateAG5TreeEnsembles()

    # AACA-I12: bloqueio de aprovação por inferência a partir de outro gate
    card_inferred = _make_card(
        AacaAlgorithmId.A8_DECISION_TREE,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        inferred_from_gate="A-G2",
    )
    v_inf = gate_ag5.evaluate(
        card_inferred,
        Ag5TreeEvidence(split_feature_agreement=0.98, split_threshold_cv=0.02),
    )
    assert v_inf.approved is False
    assert v_inf.status is AacaGateStatus.REJECTED_GATE_INFERENCE

    # AACA-I9: FORMALLY_VERIFIED sem formal_proof_ref -> REJECTED_UNLABELED_CLAIM
    card_unlabeled = _make_card(
        AacaAlgorithmId.A8_DECISION_TREE,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        claimed_epistemic_state=EpistemicState.FORMALLY_VERIFIED,
        formal_proof_ref=None,
    )
    v_unlabeled = gate_ag5.evaluate(
        card_unlabeled,
        Ag5TreeEvidence(split_feature_agreement=0.98, split_threshold_cv=0.02),
    )
    assert v_unlabeled.approved is False
    assert v_unlabeled.status is AacaGateStatus.REJECTED_UNLABELED_CLAIM

    # AACA-I3: n observado menor que n exigido pelo impossibility_bound
    card_small_n = _make_card(
        AacaAlgorithmId.A8_DECISION_TREE,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        required_n=1000,
        observed_n=120,
    )
    v_small = gate_ag5.evaluate(
        card_small_n,
        Ag5TreeEvidence(split_feature_agreement=0.98, split_threshold_cv=0.02),
    )
    assert v_small.approved is False
    assert v_small.status is AacaGateStatus.REJECTED_INSUFFICIENT_SAMPLES


def test_ag5_ag7_canonical_digest_rejects_untyped_objects_fail_closed() -> None:
    """Garante que `_canonical_digest` delega para `sha256_jcs_canonical` fail-closed (sem `default=str`).

    Falha imediatamente se `default=str` for reintroduzido em `_canonical_digest`,
    se um placeholder não tipado for serializado silenciosamente, se NFC != NFD
    divergir ou se `mechanism_removed` ausente (`AACA-I2`) não falhar fechado.
    """

    class _UntypedPlaceholder:
        def __str__(self) -> str:
            return "placeholder-forjado"

    # 1. Objetos não tipados e placeholders devem falhar fechado em `_canonical_digest`
    for invalid_value in (
        object(),
        _UntypedPlaceholder(),
        Path("/tmp/untyped-artifact"),
        {"nao_tipado"},
        b"bytes-nao-json",
    ):
        with pytest.raises(ExperimentContractError) as exc_info:
            _canonical_digest({"metrics": {"valor": invalid_value}})
        assert exc_info.value.reason == "unsupported_jcs_value_type"

    # 2. `_build_verdict` também deve falhar fechado quando `metrics` contiver placeholder não tipado
    with pytest.raises(ExperimentContractError) as exc_verdict:
        _build_verdict(
            gate_id=AacaGateId.AG5,
            algorithm_id=AacaAlgorithmId.A8_DECISION_TREE,
            approved=True,
            status=AacaGateStatus.APPROVED,
            epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
            invariants_checked=("AACA-I2",),
            metrics={"placeholder": _UntypedPlaceholder()},
            reasons=(),
        )
    assert exc_verdict.value.reason == "unsupported_jcs_value_type"

    # 3. Paridade canônica com `sha256_jcs_canonical` e equivalência NFC vs NFD (chaves e valores)
    nfc_payload = {
        "algoritmo": unicodedata.normalize("NFC", "calibração_árvore"),
        unicodedata.normalize("NFC", "métrica_café"): 0.95,
    }
    nfd_payload = {
        "algoritmo": unicodedata.normalize("NFD", "calibração_árvore"),
        unicodedata.normalize("NFD", "métrica_café"): 0.95,
    }
    assert _canonical_digest(nfc_payload) == sha256_jcs_canonical(nfc_payload)
    assert _canonical_digest(nfd_payload) == _canonical_digest(nfc_payload)

    # 4. Colisão de chaves após NFC e números não finitos devem falhar fechado
    with pytest.raises(ExperimentContractError) as exc_collision:
        _canonical_digest(
            {
                unicodedata.normalize("NFC", "métrica_café"): 1,
                unicodedata.normalize("NFD", "métrica_café"): 2,
            }
        )
    assert exc_collision.value.reason == "jcs_nfc_key_collision"

    with pytest.raises(ExperimentContractError) as exc_nf:
        _canonical_digest({"score": float("nan")})
    assert exc_nf.value.reason == "invalid_jcs_non_finite_number"

    # 5. AACA-I2: `mechanism_removed` vazio falha deterministicamente no portão A-G5
    gate_ag5 = GateAG5TreeEnsembles()
    card_no_mechanism = _make_card(
        AacaAlgorithmId.A8_DECISION_TREE,
        AacaFamilyId.F3_TREES_ENSEMBLES,
        AacaGateId.AG5,
        mechanism_removed="   ",
    )
    verdict_no_mech = gate_ag5.evaluate(
        card_no_mechanism,
        Ag5TreeEvidence(split_feature_agreement=0.98, split_threshold_cv=0.02),
    )
    assert verdict_no_mech.approved is False
    assert verdict_no_mech.status is AacaGateStatus.REJECTED_UNTESTED_MECHANISM
    assert verdict_no_mech.epistemic_state is EpistemicState.NOT_DEMONSTRATED


def test_ag7_f5_unsupervised_ece_and_conformal_shift_fail_closed() -> None:
    """Família F5 (A13–A16): validação canônica de ECE + conformal latente/OOD sob shift em A-G7."""
    gate = GateAG7UnsupervisedLatent(require_calibration_conformal=True)
    ident_ok = IdentifiabilityTestSpec(
        method="latent_ood_identifiability_check",
        statistic=0.91,
        threshold=0.60,
        passed=True,
        near_iid_distance=0.65,
    )
    ece_ok = evaluate_ece(
        confidences=[0.80] * 40,
        outcomes=[True] * 32 + [False] * 8,
        spec=EceBinningSpec(num_bins=10, max_ece=0.10),
        family=AacaFamilyId.F5_UNSUPERVISED_LATENT,
    )
    conformal_ok = evaluate_conformal_shift(
        calibration_scores=[0.10 + 0.01 * (i % 15) for i in range(40)],
        eval_scores=[0.11 + 0.01 * (i % 15) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.10 + 0.01 * (i % 15) for i in range(40)],
        family=AacaFamilyId.F5_UNSUPERVISED_LATENT,
        nonconformity_mode=NonconformityMode.LATENT_OOD_SCORE,
    )
    assert conformal_ok.passed is True
    assert conformal_ok.family is AacaFamilyId.F5_UNSUPERVISED_LATENT
    assert conformal_ok.nonconformity_mode is NonconformityMode.LATENT_OOD_SCORE

    conformal_eroded = evaluate_conformal_shift(
        calibration_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.85 + 0.02 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
        family=AacaFamilyId.F5_UNSUPERVISED_LATENT,
        nonconformity_mode=NonconformityMode.LATENT_OOD_SCORE,
    )
    assert conformal_eroded.passed is False

    f5_cases: list[tuple[AacaAlgorithmId, Ag7UnsupervisedEvidence, Ag7UnsupervisedEvidence]] = [
        (
            AacaAlgorithmId.A13_KMEANS,
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                kmeans_dimension=24,
                kmeans_n_restarts=8,
                kmeans_hartigan_applied=True,
                kmeans_single_restart_inertia=120.0,
                kmeans_hartigan_inertia=105.0,
                ece_report=ece_ok,
                conformal_report=conformal_ok,
            ),
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                kmeans_dimension=24,
                kmeans_n_restarts=8,
                kmeans_hartigan_applied=True,
                kmeans_single_restart_inertia=120.0,
                kmeans_hartigan_inertia=105.0,
                ece_report=ece_ok,
                conformal_report=conformal_eroded,
            ),
        ),
        (
            AacaAlgorithmId.A14_GMM,
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                gmm_reg_covar=1e-3,
                gmm_min_eigenvalue=1e-3,
                gmm_max_condition_number=500.0,
                ece_report=ece_ok,
                conformal_report=conformal_ok,
            ),
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                gmm_reg_covar=1e-3,
                gmm_min_eigenvalue=1e-3,
                gmm_max_condition_number=500.0,
                ece_report=ece_ok,
                conformal_report=conformal_eroded,
            ),
        ),
        (
            AacaAlgorithmId.A15_PCA,
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                pca_outlier_diagnostic_applied=True,
                pca_subspace_angle_sin=0.04,
                ece_report=ece_ok,
                conformal_report=conformal_ok,
            ),
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                pca_outlier_diagnostic_applied=True,
                pca_subspace_angle_sin=0.04,
                ece_report=ece_ok,
                conformal_report=conformal_eroded,
            ),
        ),
        (
            AacaAlgorithmId.A16_HMM,
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                hmm_iid_boundary_distance=0.65,
                hmm_min_emission_separation=3.0,
                ece_report=ece_ok,
                conformal_report=conformal_ok,
            ),
            Ag7UnsupervisedEvidence(
                identifiability_test=ident_ok,
                hmm_iid_boundary_distance=0.65,
                hmm_min_emission_separation=3.0,
                ece_report=ece_ok,
                conformal_report=conformal_eroded,
            ),
        ),
    ]

    for alg_id, ok_ev, eroded_ev in f5_cases:
        card = _make_card(
            alg_id,
            AacaFamilyId.F5_UNSUPERVISED_LATENT,
            AacaGateId.AG7,
            mechanism_removed="f5_latent_ood_conformal_shift_guard",
        )
        v_ok = gate.evaluate(card, ok_ev)
        assert v_ok.approved is True
        assert v_ok.status is AacaGateStatus.APPROVED
        assert v_ok.epistemic_state is EpistemicState.EMPIRICALLY_VALIDATED
        assert "AACA-I11" in v_ok.invariants_checked

        v_eroded = gate.evaluate(card, eroded_ev)
        assert v_eroded.approved is False
        assert v_eroded.status is AacaGateStatus.REJECTED_COVERAGE_EROSION
        assert v_eroded.epistemic_state is EpistemicState.NOT_DEMONSTRATED
        assert "AACA-I11" in v_eroded.invariants_checked

    # Sem evidência de calibração/conformal quando exigida -> fail-closed REJECTED_COVERAGE_EROSION
    card_a13 = _make_card(
        AacaAlgorithmId.A13_KMEANS,
        AacaFamilyId.F5_UNSUPERVISED_LATENT,
        AacaGateId.AG7,
    )
    v_missing = gate.evaluate(
        card_a13,
        Ag7UnsupervisedEvidence(
            identifiability_test=ident_ok,
            kmeans_dimension=24,
            kmeans_n_restarts=8,
            kmeans_hartigan_applied=True,
            kmeans_single_restart_inertia=120.0,
            kmeans_hartigan_inertia=105.0,
        ),
    )
    assert v_missing.approved is False
    assert v_missing.status is AacaGateStatus.REJECTED_COVERAGE_EROSION
