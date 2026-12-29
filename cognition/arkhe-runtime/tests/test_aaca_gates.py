"""Testes consumidores e adversariais dos gates AACA `A-G1`, `A-G3` e `A-G4`.

Cobre os contratos de `AlgorithmCard` v1, derivação de `epistemic_state` (AACA-I9 / S4),
proibição de inferência entre gates (AACA-I12) e os testes consumidores obrigatórios:
- `test_ag1_linear_invariants_and_leverage` (`A1, A2, A6, A7`);
- `test_ag3_knn_dim_and_heb_nb_ece` (`A4, A5`);
- `test_ag4_d_separation_and_gp_conformal` (`A17, A18`).
"""

from __future__ import annotations

import math
import random

import pytest
from arkhe_runtime.ag1_ag3_ag4_gates import (
    AacaGateStatus,
    AdversarialTestSpec,
    Ag1LinearGate,
    Ag1LinearGateProtocol,
    Ag3InstanceProbabilisticGate,
    Ag3InstanceProbabilisticGateProtocol,
    Ag4StructureUncertaintyGate,
    Ag4StructureUncertaintyGateProtocol,
    AlgorithmCard,
    AlgorithmFamily,
    AlgorithmId,
    BayesianNetworkQueryInput,
    CollinearityRankInput,
    EpistemicState,
    EvidenceArtifact,
    GateId,
    GpConformalInput,
    HebNbCalibrationInput,
    ImpossibilityBoundSpec,
    ImpossibilityBoundType,
    InvariantSpec,
    KnnDimensionalityInput,
    LassoSupportInput,
    LinearLeverageInput,
    RidgeScaleInput,
    _compute_decision_proof_hash,
    is_d_separated,
)


def _make_card(
    *,
    algorithm_id: AlgorithmId,
    family: AlgorithmFamily,
    gate: GateId,
    statement: str,
    derivation: str,
    mechanism_removed: str,
    expected_failure: str,
    bound_type: ImpossibilityBoundType = ImpossibilityBoundType.PAC,
    min_required_n: int = 10,
    observed_n: int = 100,
    claimed_epistemic_state: EpistemicState | None = None,
    formal_proof: str | None = None,
) -> AlgorithmCard:
    return AlgorithmCard(
        algorithm_id=algorithm_id,
        family=family,
        invariant=InvariantSpec(
            statement=statement,
            derivation=derivation,
            invariant_type="structural_statistical",
        ),
        failure_modes=("distribuicao_adversarial", "violacao_de_hipotese"),
        adversarial_test=AdversarialTestSpec(
            name=f"adv_{algorithm_id.value.lower()}",
            mechanism_removed=mechanism_removed,
            expected_failure=expected_failure,
        ),
        impossibility_bound=ImpossibilityBoundSpec(
            bound_type=bound_type,
            expression="n >= n_min(d, eps, delta)",
            min_required_n=min_required_n,
            observed_n=observed_n,
        ),
        problem_class="supervised_and_causal_estimation",
        inductive_bias="explicit_parametric_or_structural_regularity",
        gate=gate,
        evidence=EvidenceArtifact(
            artifact_hash="a" * 64,
            empirical_passed=False,
            formal_proof=formal_proof,
        ),
        claimed_epistemic_state=claimed_epistemic_state,
    )


def test_ag1_linear_invariants_and_leverage() -> None:
    """Gate A-G1: valida A1 leverage/ortogonalidade, A2 posto/p>n, A6 Ridge e A7 Lasso."""
    gate = Ag1LinearGate()
    assert isinstance(gate, Ag1LinearGateProtocol)

    # --- A1: Ortogonalidade X^T r = 0 e guarda de alavancagem (leverage h_ii) ---
    rng = random.Random(101)
    x_healthy = [[1.0, rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0)] for _ in range(40)]
    y_healthy = [2.0 + 1.5 * row[1] - 0.8 * row[2] + rng.gauss(0.0, 0.05) for row in x_healthy]
    card_a1 = _make_card(
        algorithm_id=AlgorithmId.A1,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="X^T (y - X beta_hat) = 0 e max(h_ii) <= limiar",
        derivation="Condição de primeira ordem do gradiente de ||y - X beta||_2^2 = 0 e traço(H) = p.",
        mechanism_removed="enforce_leverage_guard",
        expected_failure="REJECTED_HIGH_LEVERAGE",
        observed_n=len(x_healthy),
    )

    ok_a1 = gate.evaluate_a1_leverage(
        card_a1, LinearLeverageInput(design_matrix=x_healthy, targets=y_healthy)
    )
    assert ok_a1.admitted is True
    assert ok_a1.status is AacaGateStatus.ADMITTED
    assert ok_a1.epistemic_state is EpistemicState.EMPIRICALLY_VALIDATED
    assert ok_a1.diagnostics["max_orthogonality_residual"] < 1e-8
    assert abs(ok_a1.diagnostics["leverage_sum"] - 3.0) < 1e-8
    assert len(ok_a1.proof_hash) == 64

    # Adversarial A1: ponto extremo de alta alavancagem
    x_outlier = list(x_healthy) + [[1.0, 40.0, -40.0]]
    y_outlier = list(y_healthy) + [120.0]
    rej_a1 = gate.evaluate_a1_leverage(
        card_a1, LinearLeverageInput(design_matrix=x_outlier, targets=y_outlier)
    )
    assert rej_a1.admitted is False
    assert rej_a1.status is AacaGateStatus.REJECTED_HIGH_LEVERAGE
    assert 40 in rej_a1.diagnostics["high_leverage_indices"]
    assert rej_a1.diagnostics["max_leverage"] > 0.9

    # --- A2: Posto numérico, colinearidade e regime subdeterminado (p > n) ---
    card_a2 = _make_card(
        algorithm_id=AlgorithmId.A2,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="rank(X) = p <= n e cond(X) <= max_condition_number",
        derivation="Unicidade de beta_hat = (X^T X)^{-1} X^T y exige núcleo trivial ker(X) = {0}.",
        mechanism_removed="qr_column_pivoted_rank_check",
        expected_failure="REJECTED_UNDERDETERMINED_P_GT_N / REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY",
        bound_type=ImpossibilityBoundType.IDENTIFICATION,
        min_required_n=3,
        observed_n=40,
    )
    ok_a2 = gate.evaluate_a2_rank_collinearity(
        card_a2, CollinearityRankInput(design_matrix=x_healthy)
    )
    assert ok_a2.admitted is True
    assert ok_a2.diagnostics["numerical_rank"] == 3

    # Adversarial A2 (p > n): 4 amostras, 6 features
    x_p_gt_n = [[rng.gauss(0.0, 1.0) for _ in range(6)] for _ in range(4)]
    rej_a2_pgtn = gate.evaluate_a2_rank_collinearity(
        card_a2, CollinearityRankInput(design_matrix=x_p_gt_n)
    )
    assert rej_a2_pgtn.admitted is False
    assert rej_a2_pgtn.status is AacaGateStatus.REJECTED_UNDERDETERMINED_P_GT_N

    # Adversarial A2 (colinearidade): coluna 3 = 2*col1 - col2
    x_collinear = [[row[0], row[1], 2.0 * row[0] - row[1]] for row in x_healthy]
    rej_a2_col = gate.evaluate_a2_rank_collinearity(
        card_a2, CollinearityRankInput(design_matrix=x_collinear)
    )
    assert rej_a2_col.admitted is False
    assert rej_a2_col.status is AacaGateStatus.REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY

    # --- A6: Padronização de escala em regressão Ridge ---
    x_ridge = [[rng.gauss(0.0, 1.0), rng.gauss(0.0, 1.0), rng.gauss(0.0, 1.0)] for _ in range(50)]
    y_ridge = [1.2 + 2.5 * r[0] - 1.7 * r[1] + 0.9 * r[2] + rng.gauss(0.0, 0.1) for r in x_ridge]
    card_a6 = _make_card(
        algorithm_id=AlgorithmId.A6,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="y_hat_ridge(X) == y_hat_ridge(X D) sob padronização z-score",
        derivation="Penalidade L2 em coeficientes brutos escala com 1/s_j^2; padronização restaura invariância.",
        mechanism_removed="standardize=False",
        expected_failure="REJECTED_RIDGE_SCALE_SENSITIVITY",
        observed_n=len(x_ridge),
    )

    ok_a6 = gate.evaluate_a6_ridge_scale(
        card_a6,
        RidgeScaleInput(
            design_matrix=x_ridge,
            targets=y_ridge,
            alpha=5.0,
            standardize=True,
            perturbation_scales=(1.0, 1000.0, 0.001),
        ),
    )
    assert ok_a6.admitted is True
    assert ok_a6.diagnostics["max_prediction_drift"] < 1e-9

    # Adversarial A6: remoção da padronização quebra invariância sob reescalonamento
    rej_a6 = gate.evaluate_a6_ridge_scale(
        card_a6,
        RidgeScaleInput(
            design_matrix=x_ridge,
            targets=y_ridge,
            alpha=5.0,
            standardize=False,
            perturbation_scales=(1.0, 1000.0, 0.001),
        ),
    )
    assert rej_a6.admitted is False
    assert rej_a6.status is AacaGateStatus.REJECTED_RIDGE_SCALE_SENSITIVITY
    assert rej_a6.diagnostics["max_prediction_drift"] > 0.1

    # --- A7: Estabilidade de suporte em regressão Lasso ---
    card_a7 = _make_card(
        algorithm_id=AlgorithmId.A7,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="Jaccard médio de suporte Lasso sob reamostragem >= min_support_stability",
        derivation="Condição irrepresentável garante recuperação consistente de suporte; colinearidade induz troca arbitrária.",
        mechanism_removed="orthogonal_design_stability_check",
        expected_failure="REJECTED_LASSO_SUPPORT_INSTABILITY",
        observed_n=60,
    )

    # Caso estável: preditores independentes com sinal forte em j=0,1 e 3 variáveis de ruído
    rng_a7 = random.Random(202)
    x_stable = [[rng_a7.gauss(0.0, 1.0) for _ in range(5)] for _ in range(60)]
    y_stable = [4.0 * r[0] - 3.0 * r[1] + rng_a7.gauss(0.0, 0.15) for r in x_stable]
    ok_a7 = gate.evaluate_a7_lasso_support(
        card_a7,
        LassoSupportInput(
            design_matrix=x_stable,
            targets=y_stable,
            alpha=0.6,
            n_resamples=12,
            min_support_stability=0.80,
            seed=7,
        ),
    )
    assert ok_a7.admitted is True
    assert ok_a7.diagnostics["mean_jaccard_stability"] >= 0.80

    # Caso adversarial A7: 6 clones quase idênticos de um único sinal + ruído moderado
    # Viola a condição irrepresentável e faz o suporte oscilar entre subamostras
    x_unstable: list[list[float]] = []
    y_unstable: list[float] = []
    for _ in range(45):
        base = rng_a7.gauss(0.0, 1.0)
        row = [base + rng_a7.gauss(0.0, 0.08) for _ in range(6)]
        x_unstable.append(row)
        y_unstable.append(1.0 * base + rng_a7.gauss(0.0, 0.6))

    rej_a7 = gate.evaluate_a7_lasso_support(
        card_a7,
        LassoSupportInput(
            design_matrix=x_unstable,
            targets=y_unstable,
            alpha=0.55,
            n_resamples=14,
            subsample_fraction=0.65,
            min_support_stability=0.85,
            seed=13,
        ),
    )
    assert rej_a7.admitted is False
    assert rej_a7.status is AacaGateStatus.REJECTED_LASSO_SUPPORT_INSTABILITY
    assert rej_a7.diagnostics["mean_jaccard_stability"] < 0.85


def test_ag3_knn_dim_and_heb_nb_ece() -> None:
    """Gate A-G3: valida A4 dimensionalidade KNN (n^{-1/d}) e A5 HEB-NB + ECE."""
    gate = Ag3InstanceProbabilisticGate()
    assert isinstance(gate, Ag3InstanceProbabilisticGateProtocol)

    # --- A4: Maldição da dimensionalidade KNN (n^{-1/d}) ---
    rng = random.Random(303)
    card_a4 = _make_card(
        algorithm_id=AlgorithmId.A4,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G3,
        statement="n^{-1/d} <= max_dimensionality_rate e razão d_min/d_max < limiar",
        derivation="Cobertura de hipercubo unitário com resolução eps exige n >= (1/eps)^d amostras.",
        mechanism_removed="knn_dimensionality_bound_check",
        expected_failure="REJECTED_KNN_CURSE_OF_DIMENSIONALITY",
        bound_type=ImpossibilityBoundType.PAC,
        min_required_n=20,
        observed_n=120,
    )

    low_dim = [[rng.uniform(0.0, 1.0), rng.uniform(0.0, 1.0)] for _ in range(120)]
    ok_a4 = gate.evaluate_a4_knn_dimensionality(
        card_a4,
        KnnDimensionalityInput(
            samples=low_dim,
            target_resolution=0.35,
            max_dimensionality_rate=0.45,
            max_distance_concentration=0.85,
        ),
    )
    assert ok_a4.admitted is True
    assert ok_a4.diagnostics["dimensionality_rate_n_neg_inv_d"] < 0.15

    # Adversarial A4: alta dimensão (d=25) com apenas n=40 amostras
    high_dim = [[rng.uniform(0.0, 1.0) for _ in range(25)] for _ in range(40)]
    rej_a4 = gate.evaluate_a4_knn_dimensionality(
        card_a4,
        KnnDimensionalityInput(
            samples=high_dim,
            target_resolution=0.35,
            max_dimensionality_rate=0.45,
            max_distance_concentration=0.85,
        ),
    )
    assert rej_a4.admitted is False
    assert rej_a4.status is AacaGateStatus.REJECTED_KNN_CURSE_OF_DIMENSIONALITY
    assert rej_a4.diagnostics["dimensionality_rate_n_neg_inv_d"] > 0.80

    # --- A5: Calibração ECE + ponderação por MI (HEB-NB) para features duplicadas ---
    rng_nb = random.Random(404)

    def _sample_duplicated_dataset(n: int) -> tuple[list[list[float]], list[int]]:
        xs: list[list[float]] = []
        ys: list[int] = []
        for _ in range(n):
            z = rng_nb.gauss(0.0, 1.0)
            p_y1 = 1.0 / (1.0 + math.exp(-0.9 * z))
            y = 1 if rng_nb.random() < p_y1 else 0
            # Feature z duplicada 6 vezes -> Naive Bayes padrão superconta log-odds 6x
            xs.append([z, z, z, z, z, z])
            ys.append(y)
        return xs, ys

    train_x, train_y = _sample_duplicated_dataset(400)
    eval_x, eval_y = _sample_duplicated_dataset(400)

    card_a5 = _make_card(
        algorithm_id=AlgorithmId.A5,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G3,
        statement="ECE(HEB-NB) <= max_ece sob duplicação de features via ponderação por MI",
        derivation="Duplicar uma feature m vezes multiplica o log-odds por m; peso w_j = 1/R_j restaura calibração.",
        mechanism_removed="use_mi_weighting=False",
        expected_failure="REJECTED_CALIBRATION_ECE_EXCEEDED",
        observed_n=len(train_x),
    )

    # Adversarial A5: Naive Bayes padrão sem ponderação MI sofre superconfiança severa
    rej_a5 = gate.evaluate_a5_heb_nb_ece(
        card_a5,
        HebNbCalibrationInput(
            train_features=train_x,
            train_labels=train_y,
            eval_features=eval_x,
            eval_labels=eval_y,
            use_mi_weighting=False,
            num_feature_bins=5,
            num_ece_bins=10,
            max_ece=0.08,
        ),
    )
    assert rej_a5.admitted is False
    assert rej_a5.status is AacaGateStatus.REJECTED_CALIBRATION_ECE_EXCEEDED
    assert rej_a5.ece_report is not None
    assert rej_a5.ece_report.ece > 0.12

    # HEB-NB com ponderação por MI reduz drasticamente o ECE e aprova o gate
    ok_a5 = gate.evaluate_a5_heb_nb_ece(
        card_a5,
        HebNbCalibrationInput(
            train_features=train_x,
            train_labels=train_y,
            eval_features=eval_x,
            eval_labels=eval_y,
            use_mi_weighting=True,
            num_feature_bins=5,
            num_ece_bins=10,
            max_ece=0.08,
        ),
    )
    assert ok_a5.admitted is True
    assert ok_a5.status is AacaGateStatus.ADMITTED
    assert ok_a5.epistemic_state is EpistemicState.CALIBRATED_AND_CONFORMAL
    assert ok_a5.ece_report is not None
    assert ok_a5.ece_report.ece <= 0.08
    assert ok_a5.ece_report.ece < rej_a5.ece_report.ece * 0.5


def test_ag4_d_separation_and_gp_conformal() -> None:
    """Gate A-G4: valida A17 d-separação contra confundidor oculto e A18 GP conformal."""
    gate = Ag4StructureUncertaintyGate()
    assert isinstance(gate, Ag4StructureUncertaintyGateProtocol)

    # --- A17: d-separação contra confundidor oculto e viés de colisor ---
    card_a17 = _make_card(
        algorithm_id=AlgorithmId.A17,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G4,
        statement="X _||_ Y | Z em G_{\\underline{X}} sem condicionar em latentes ou colisores",
        derivation="Critério backdoor de Pearl via d-separação exata (Bayes-Ball) garante identificabilidade causal.",
        mechanism_removed="d_separation_backdoor_check",
        expected_failure="REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR",
        bound_type=ImpossibilityBoundType.IDENTIFICATION,
        min_required_n=1,
        observed_n=10,
    )

    # Confundidor observado Z bloqueado quando condicionado
    ok_a17 = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("Z", "X", "Y"),
            edges=(("Z", "X"), ("Z", "Y"), ("X", "Y")),
            treatment="X",
            outcome="Y",
            conditioning_set=("Z",),
        ),
    )
    assert ok_a17.admitted is True
    assert ok_a17.diagnostics["backdoor_blocked"] is True

    # Adversarial A17 (confundidor oculto U): sem condicionar em U, caminho backdoor aberto
    rej_hidden = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("U", "X", "Y"),
            edges=(("U", "X"), ("U", "Y"), ("X", "Y")),
            treatment="X",
            outcome="Y",
            conditioning_set=(),
            latent_nodes=("U",),
        ),
    )
    assert rej_hidden.admitted is False
    assert rej_hidden.status is AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR

    # Tentativa de condicionar na variável latente U também falha fechado
    rej_latent_cond = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("U", "X", "Y"),
            edges=(("U", "X"), ("U", "Y"), ("X", "Y")),
            treatment="X",
            outcome="Y",
            conditioning_set=("U",),
            latent_nodes=("U",),
        ),
    )
    assert rej_latent_cond.admitted is False
    assert rej_latent_cond.status is AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR

    # Estrutura M-bias (colisor M): vazio bloqueia, condicionar em M abre backdoor!
    m_nodes = ("U1", "U2", "M", "X", "Y")
    m_edges = (("U1", "X"), ("U1", "M"), ("U2", "M"), ("U2", "Y"), ("X", "Y"))
    assert is_d_separated(m_nodes, m_edges[:-1], "X", "Y", ()) is True
    assert is_d_separated(m_nodes, m_edges[:-1], "X", "Y", ("M",)) is False

    ok_collider = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=m_nodes,
            edges=m_edges,
            treatment="X",
            outcome="Y",
            conditioning_set=(),
            latent_nodes=("U1", "U2"),
        ),
    )
    assert ok_collider.admitted is True

    rej_collider = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=m_nodes,
            edges=m_edges,
            treatment="X",
            outcome="Y",
            conditioning_set=("M",),
            latent_nodes=("U1", "U2"),
        ),
    )
    assert rej_collider.admitted is False
    assert rej_collider.status is AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR

    # Grafo cíclico rejeitado fail-closed
    rej_cycle = gate.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("X", "Y"),
            edges=(("X", "Y"), ("Y", "X")),
            treatment="X",
            outcome="Y",
        ),
    )
    assert rej_cycle.admitted is False
    assert rej_cycle.status is AacaGateStatus.REJECTED_CYCLIC_GRAPH

    # --- A18: Cobertura conformal em GP não estacionário ---
    rng_gp = random.Random(505)

    def _non_stationary_y(x_val: float) -> float:
        # Função com frequência crescente e ruído heterocedástico (não estacionário)
        local_sigma = 0.05 + 0.35 * abs(x_val)
        return math.sin(1.5 * x_val) + rng_gp.gauss(0.0, local_sigma)

    train_x = [[rng_gp.uniform(-2.0, 2.0)] for _ in range(30)]
    train_y = [_non_stationary_y(r[0]) for r in train_x]
    cal_x = [[rng_gp.uniform(-2.0, 2.0)] for _ in range(80)]
    cal_y = [_non_stationary_y(r[0]) for r in cal_x]
    test_x = [[rng_gp.uniform(-2.0, 2.0)] for _ in range(120)]
    test_y = [_non_stationary_y(r[0]) for r in test_x]

    card_a18 = _make_card(
        algorithm_id=AlgorithmId.A18,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G4,
        statement="Cobertura empírica conformal >= (1 - alpha) - tol em GP não estacionário",
        derivation="Split Conformal normalizado garante P(Y in C(X)) >= 1 - alpha sem assumir estacionariedade do kernel.",
        mechanism_removed="use_conformal=False",
        expected_failure="REJECTED_COVERAGE_EROSION",
        observed_n=len(cal_x),
    )

    # Adversarial A18: GP estacionário bruto sem conformal sofre erosão de cobertura
    rej_a18 = gate.evaluate_a18_gp_conformal(
        card_a18,
        GpConformalInput(
            train_x=train_x,
            train_y=train_y,
            cal_x=cal_x,
            cal_y=cal_y,
            test_x=test_x,
            test_y=test_y,
            length_scale=0.8,
            signal_variance=1.0,
            noise_variance=0.02,
            alpha=0.10,
            coverage_tolerance=0.05,
            use_conformal=False,
        ),
    )
    assert rej_a18.admitted is False
    assert rej_a18.status is AacaGateStatus.REJECTED_COVERAGE_EROSION
    assert rej_a18.conformal_coverage is not None
    assert rej_a18.conformal_coverage.empirical_coverage < 0.80

    # Com Split Conformal ativado, cobertura empírica é restaurada acima de 1 - alpha - tol
    ok_a18 = gate.evaluate_a18_gp_conformal(
        card_a18,
        GpConformalInput(
            train_x=train_x,
            train_y=train_y,
            cal_x=cal_x,
            cal_y=cal_y,
            test_x=test_x,
            test_y=test_y,
            length_scale=0.8,
            signal_variance=1.0,
            noise_variance=0.02,
            alpha=0.10,
            coverage_tolerance=0.05,
            use_conformal=True,
        ),
    )
    assert ok_a18.admitted is True
    assert ok_a18.status is AacaGateStatus.ADMITTED
    assert ok_a18.epistemic_state is EpistemicState.CALIBRATED_AND_CONFORMAL
    assert ok_a18.conformal_coverage is not None
    assert ok_a18.conformal_coverage.empirical_coverage >= 0.85
    assert (
        ok_a18.conformal_coverage.empirical_coverage > rej_a18.conformal_coverage.empirical_coverage
    )


def test_aaca_card_invariants_and_gate_inference_rejection() -> None:
    """Valida invariantes transversais AACA-I1, I2/S1, I3, I8, I9/S4 e I12 (fail-closed)."""
    gate_g1 = Ag1LinearGate()
    gate_g3 = Ag3InstanceProbabilisticGate()

    # 1. Ausência de AlgorithmCard falha fechado
    no_card = gate_g1.evaluate_a2_rank_collinearity(
        None,  # type: ignore[arg-type]
        CollinearityRankInput(design_matrix=[[1.0, 0.0], [0.0, 1.0]]),
    )
    assert no_card.admitted is False
    assert no_card.status is AacaGateStatus.REJECTED_MISSING_ALGORITHM_CARD

    # 2. AACA-I12: cartão de A-G1 não pode aprovar A-G3 por inferência
    g1_card = _make_card(
        algorithm_id=AlgorithmId.A4,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G1,
        statement="inv",
        derivation="deriv",
        mechanism_removed="mech",
        expected_failure="fail",
    )
    cross_gate = gate_g3.evaluate_a4_knn_dimensionality(
        g1_card, KnnDimensionalityInput(samples=[[0.1, 0.2], [0.8, 0.9]])
    )
    assert cross_gate.admitted is False
    assert cross_gate.status is AacaGateStatus.REJECTED_GATE_INFERENCE

    # 3. AACA-I1: derivação vazia é rejeitada
    no_deriv = _make_card(
        algorithm_id=AlgorithmId.A2,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="rank(X) = p",
        derivation="   ",
        mechanism_removed="qr_rank",
        expected_failure="REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY",
    )
    res_no_deriv = gate_g1.evaluate_a2_rank_collinearity(
        no_deriv, CollinearityRankInput(design_matrix=[[1.0, 0.0], [0.0, 1.0]])
    )
    assert res_no_deriv.status is AacaGateStatus.REJECTED_MISSING_DERIVATION

    # 4. AACA-I2 / S1: mechanism_removed vazio é rejeitado
    no_mech = _make_card(
        algorithm_id=AlgorithmId.A2,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="rank(X) = p",
        derivation="ker(X) = {0}",
        mechanism_removed="",
        expected_failure="REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY",
    )
    res_no_mech = gate_g1.evaluate_a2_rank_collinearity(
        no_mech, CollinearityRankInput(design_matrix=[[1.0, 0.0], [0.0, 1.0]])
    )
    assert res_no_mech.status is AacaGateStatus.REJECTED_UNTESTED_MECHANISM

    # 5. AACA-I3: n observado menor que o limite mínimo teórico é rejeitado
    low_n = _make_card(
        algorithm_id=AlgorithmId.A2,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="rank(X) = p",
        derivation="ker(X) = {0}",
        mechanism_removed="qr_rank",
        expected_failure="REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY",
        min_required_n=50,
        observed_n=10,
    )
    res_low_n = gate_g1.evaluate_a2_rank_collinearity(
        low_n, CollinearityRankInput(design_matrix=[[1.0, 0.0], [0.0, 1.0]])
    )
    assert res_low_n.status is AacaGateStatus.REJECTED_IMPOSSIBILITY_BOUND

    # 6. AACA-I9 / S4: reivindicar FORMALLY_VERIFIED sem formal_proof -> REJECTED_UNLABELED_CLAIM
    unlabeled_claim = _make_card(
        algorithm_id=AlgorithmId.A2,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G1,
        statement="rank(X) = p",
        derivation="ker(X) = {0}",
        mechanism_removed="qr_rank",
        expected_failure="REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY",
        claimed_epistemic_state=EpistemicState.FORMALLY_VERIFIED,
        formal_proof=None,
    )
    res_claim = gate_g1.evaluate_a2_rank_collinearity(
        unlabeled_claim, CollinearityRankInput(design_matrix=[[1.0, 0.0], [0.0, 1.0]])
    )
    assert res_claim.admitted is False
    assert res_claim.status is AacaGateStatus.REJECTED_UNLABELED_CLAIM
    assert res_claim.epistemic_state is EpistemicState.UNVERIFIED


def test_ag1_ag3_ag4_proof_hash_enforces_f01_b27_and_rejects_non_json_objects() -> None:
    """Teste consumidor negativo (F0.1 B27): proof_hash exige NFC -> JCS -> SHA-256 sem default=str."""
    import hashlib
    import json
    import unicodedata

    from arkhe_runtime.ag1_ag3_ag4_gates import (
        _AACA_PROOF_DOMAIN,
        AACA_CANONICALIZATION_PROFILE,
        AACA_SCHEMA_VERSION,
    )
    from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes

    assert AACA_CANONICALIZATION_PROFILE == "AACA-F0.1-B27-NFC-JCS-SHA256"

    note_nfc = unicodedata.normalize("NFC", "calibração-A17")
    note_nfd = unicodedata.normalize("NFD", "calibração-A17")
    assert note_nfc != note_nfd

    card_hash = "b" * 64
    diag_nfc = {"nota": note_nfc, "zero": -0.0}
    diag_nfd = {"nota": note_nfd, "zero": 0.0}

    hash_nfc = _compute_decision_proof_hash(
        gate_id=GateId.A_G4,
        algorithm_id=AlgorithmId.A17,
        admitted=True,
        status=AacaGateStatus.ADMITTED,
        epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
        card_artifact_hash=card_hash,
        diagnostics=diag_nfc,
    )
    hash_nfd = _compute_decision_proof_hash(
        gate_id=GateId.A_G4,
        algorithm_id=AlgorithmId.A17,
        admitted=True,
        status=AacaGateStatus.ADMITTED,
        epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
        card_artifact_hash=card_hash,
        diagnostics=diag_nfd,
    )

    expected_payload = {
        "schema_version": AACA_SCHEMA_VERSION,
        "gate_id": GateId.A_G4.value,
        "algorithm_id": AlgorithmId.A17.value,
        "admitted": True,
        "status": AacaGateStatus.ADMITTED.value,
        "epistemic_state": EpistemicState.EMPIRICALLY_VALIDATED.value,
        "card_artifact_hash": card_hash,
        "diagnostics": diag_nfc,
    }
    expected_jcs_hash = hashlib.sha256(
        _AACA_PROOF_DOMAIN.encode("utf-8") + jcs_canonical_bytes(expected_payload)
    ).hexdigest()
    legacy_hash = hashlib.sha256(
        _AACA_PROOF_DOMAIN.encode("utf-8")
        + json.dumps(
            expected_payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            default=str,
        ).encode("utf-8")
    ).hexdigest()

    assert hash_nfc == expected_jcs_hash
    assert hash_nfd == expected_jcs_hash
    assert hash_nfc != legacy_hash

    # Caminho consumidor real via Ag4StructureUncertaintyGate: NFC == NFD em nomes de nós
    gate_g4 = Ag4StructureUncertaintyGate()
    card_a17 = _make_card(
        algorithm_id=AlgorithmId.A17,
        family=AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
        gate=GateId.A_G4,
        statement="d-separacao bloqueia todos os caminhos backdoor",
        derivation="Criterio backdoor de Pearl em grafo mutilado.",
        mechanism_removed="d_separation_backdoor_check",
        expected_failure="REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR",
    )
    treat_nfc = unicodedata.normalize("NFC", "ação")
    treat_nfd = unicodedata.normalize("NFD", "ação")
    dec_nfc = gate_g4.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("Z", treat_nfc, "Y"),
            edges=(("Z", treat_nfc), ("Z", "Y"), (treat_nfc, "Y")),
            treatment=treat_nfc,
            outcome="Y",
            conditioning_set=("Z",),
        ),
    )
    dec_nfd = gate_g4.evaluate_a17_d_separation(
        card_a17,
        BayesianNetworkQueryInput(
            nodes=("Z", treat_nfd, "Y"),
            edges=(("Z", treat_nfd), ("Z", "Y"), (treat_nfd, "Y")),
            treatment=treat_nfd,
            outcome="Y",
            conditioning_set=("Z",),
        ),
    )
    assert dec_nfc.admitted is True
    assert dec_nfd.admitted is True
    assert dec_nfc.proof_hash == dec_nfd.proof_hash

    # Fail-closed: rejeita objetos não-JSON (sem fallback default=str), NaN/Infinity e colisão NFC
    for invalid_value in (object(), {1, 2}, float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError):
            _compute_decision_proof_hash(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                card_artifact_hash=card_hash,
                diagnostics={"invalido": invalid_value},
            )

    key_nfc = unicodedata.normalize("NFC", "ação")
    key_nfd = unicodedata.normalize("NFD", "ação")
    with pytest.raises(ExperimentContractError):
        _compute_decision_proof_hash(
            gate_id=GateId.A_G1,
            algorithm_id=AlgorithmId.A1,
            admitted=False,
            status=AacaGateStatus.REJECTED_INVALID_INPUT,
            epistemic_state=EpistemicState.UNVERIFIED,
            card_artifact_hash=card_hash,
            diagnostics={key_nfc: 1, key_nfd: 2},
        )


def test_ag1_ag3_ag4_proof_hash_rejects_non_json_objects() -> None:
    """Fail-closed: _compute_decision_proof_hash rejeita objetos não-JSON nativos sem coerção via default=str."""
    from arkhe_runtime.experiment_contract import ExperimentContractError

    class _OpaqueDiagnostic:
        def __str__(self) -> str:
            return "coerced-opaque-value"

    valid_hash = _compute_decision_proof_hash(
        gate_id=GateId.A_G1,
        algorithm_id=AlgorithmId.A1,
        admitted=True,
        status=AacaGateStatus.ADMITTED,
        epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
        card_artifact_hash="a" * 64,
        diagnostics={"max_leverage": 0.25, "indices": [0, 1]},
    )
    assert len(valid_hash) == 64

    for non_json_value in (object(), {"x", "y"}, _OpaqueDiagnostic()):
        with pytest.raises(ExperimentContractError):
            _compute_decision_proof_hash(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=True,
                status=AacaGateStatus.ADMITTED,
                epistemic_state=EpistemicState.EMPIRICALLY_VALIDATED,
                card_artifact_hash="a" * 64,
                diagnostics={"opaque": non_json_value},
            )


@pytest.mark.parametrize(
    ("bad_hex64", "bad_hex128"),
    [
        ("a" * 30 + "  " + "b" * 32, "a" * 62 + "  " + "b" * 64),
        ("a" * 30 + "\t\t" + "b" * 32, "a" * 62 + "\t\t" + "b" * 64),
        ("a" * 30 + "\n\n" + "b" * 32, "a" * 62 + "\n\n" + "b" * 64),
        ("0x" + "a" * 62, "0x" + "a" * 126),
        ("A" * 64, "A" * 128),
        ("g" * 64, "g" * 128),
    ],
    ids=[
        "internal_spaces",
        "internal_tabs",
        "internal_newlines",
        "0x_prefix",
        "uppercase_hex",
        "non_hex_chars",
    ],
)
def test_aaca_gates_reject_whitespace_hex_digests(bad_hex64: str, bad_hex128: str) -> None:
    """Fail-closed F0.1: aaca_gates rejeita whitespace ASCII, prefixo 0x, maiúsculas e não-hex em 64/128 chars."""
    from arkhe_runtime.aaca_algorithm_card import AacaGateId
    from arkhe_runtime.aaca_gates import (
        AacaGateError,
        AacaGateVerdict,
        FormalProofArtifact,
        SignedGateEvidence,
        _is_valid_hex,
    )

    assert len(bad_hex64) == 64
    assert len(bad_hex128) == 128

    # Validação direta de 64 e 128 caracteres
    assert _is_valid_hex(bad_hex64, 64) is False
    assert _is_valid_hex(bad_hex64, 64, disallow_all_zero=True) is False
    assert _is_valid_hex(bad_hex128, 128) is False

    valid_hex64 = "a" * 64
    valid_hex128 = "b" * 128

    # Consumidor SignedGateEvidence: rejeita digest/pubkey (64) e assinatura (128)
    bad_evidence_digest = SignedGateEvidence(
        evidence_id="ev-ws-01",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=valid_hex64,
        artifact_digest=bad_hex64,
        metrics={"ece": 0.01},
        evaluated_at=1_760_000_000,
        evaluator_id="eval-1",
        executor_id="exec-1",
        evaluator_pubkey_hex=valid_hex64,
        signature_hex=valid_hex128,
    )
    with pytest.raises(AacaGateError) as exc_ev_digest:
        bad_evidence_digest.signing_payload()
    assert exc_ev_digest.value.reason == "invalid_artifact_digest"

    bad_evidence_sig = SignedGateEvidence(
        evidence_id="ev-ws-02",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=valid_hex64,
        artifact_digest=valid_hex64,
        metrics={"ece": 0.01},
        evaluated_at=1_760_000_000,
        evaluator_id="eval-1",
        executor_id="exec-1",
        evaluator_pubkey_hex=valid_hex64,
        signature_hex=bad_hex128,
    )
    with pytest.raises(AacaGateError) as exc_ev_sig:
        bad_evidence_sig.canonical_digest()
    assert exc_ev_sig.value.reason == "invalid_signature_hex"

    # Consumidor FormalProofArtifact: rejeita artifact_hash (64) e signature_hex (128)
    bad_proof_hash = FormalProofArtifact(
        proof_id="proof-ws-01",
        property_id="INV-AACA-I9",
        assumptions=("bounded_domain",),
        artifact_hash=bad_hex64,
        verifier_tool="lean4",
        dependency_root_digest=valid_hex64,
        contains_sorry=False,
        verified_at=1_760_000_000,
        verifier_pubkey_hex=valid_hex64,
        signature_hex=valid_hex128,
    )
    with pytest.raises(AacaGateError) as exc_proof_hash:
        bad_proof_hash.signing_payload()
    assert exc_proof_hash.value.reason == "invalid_artifact_hash"

    bad_proof_sig = FormalProofArtifact(
        proof_id="proof-ws-02",
        property_id="INV-AACA-I9",
        assumptions=("bounded_domain",),
        artifact_hash=valid_hex64,
        verifier_tool="lean4",
        dependency_root_digest=valid_hex64,
        contains_sorry=False,
        verified_at=1_760_000_000,
        verifier_pubkey_hex=valid_hex64,
        signature_hex=bad_hex128,
    )
    with pytest.raises(AacaGateError) as exc_proof_sig:
        bad_proof_sig.canonical_digest()
    assert exc_proof_sig.value.reason == "invalid_signature_hex"
