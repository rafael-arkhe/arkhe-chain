"""Testes consumidores e fail-closed da AACA — Fase F0 e Fase F1 (Walking Skeleton A3)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest
from arkhe_runtime.aaca import (
    A3LogisticRegression,
    A3LogisticRegressionProtocol,
    AacaContractError,
    AacaGateEvaluator,
    AacaGateEvaluatorProtocol,
    AdversarialTestSpec,
    AlgorithmCardV1,
    AlgorithmFamily,
    AlgorithmId,
    ConformalCoverageReport,
    EceReport,
    EpistemicState,
    EvidenceBundle,
    FormalProofArtifact,
    GateId,
    ImpossibilityBound,
    ImpossibilityBoundKind,
    InvariantSpec,
    InvariantType,
    ReconciliationRecord,
    RejectionCode,
    _canonical_json_bytes,
    admit_algorithm_to_runtime,
    build_a3_algorithm_card,
    derive_epistemic_state,
    load_a3_lean_convexity_proof,
    reconcile_runtime_failure,
    validate_algorithm_card,
    verify_signed_finality_receipt,
)
from arkhe_runtime.aaca_calibration_conformal import (
    ConformalMethod,
    ConformalShiftSpec,
    EceBinningSpec,
    NonconformityMode,
    ShiftKind,
    evaluate_conformal_shift,
    evaluate_ece,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
)
from arkhe_runtime.operational_governance import (
    OPERATIONAL_GOVERNANCE_VERSION,
    EffectLedgerState,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    issue_capability_token,
)

NOW = 1_760_000_000


def _hex64(char: str) -> str:
    return char * 64


def _make_separable_dataset() -> tuple[np.ndarray, np.ndarray]:
    """Gera dataset linearmente separável determinístico para testar A-G2 (separação perfeita)."""
    rng = np.random.default_rng(42)
    n_half = 40
    x_neg = rng.normal(loc=[-3.0, -3.0], scale=0.35, size=(n_half, 2))
    x_pos = rng.normal(loc=[3.0, 3.0], scale=0.35, size=(n_half, 2))
    x = np.vstack([x_neg, x_pos])
    y = np.concatenate([np.zeros(n_half, dtype=np.int64), np.ones(n_half, dtype=np.int64)])
    return x, y


def _make_calibrated_datasets() -> tuple[
    tuple[np.ndarray, np.ndarray],
    tuple[np.ndarray, np.ndarray],
    tuple[np.ndarray, np.ndarray],
    tuple[np.ndarray, np.ndarray],
]:
    """Gera splits determinísticos treino/calibração/teste-ID/teste-shift sob modelo logístico."""
    rng = np.random.default_rng(2026)
    true_w = np.array([1.2, -0.9], dtype=np.float64)
    true_b = 0.1

    def _sample(n: int, shift: float = 0.0) -> tuple[np.ndarray, np.ndarray]:
        x = rng.normal(loc=shift, scale=1.0, size=(n, 2))
        logits = x @ true_w + true_b
        probs = 1.0 / (1.0 + np.exp(-logits))
        y = (rng.uniform(0.0, 1.0, size=n) < probs).astype(np.int64)
        return x, y

    return _sample(240, 0.0), _sample(120, 0.0), _sample(120, 0.0), _sample(120, 0.25)


def _make_runtime_governance_fixture() -> dict[str, object]:
    authority_priv, authority_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, verifier_pub])
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-aaca-v1",
        policy_authority_id="p0-aaca-authority",
        allowed_scopes=("bounded_algorithm_admission",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("admit_algorithm_a3",),
        max_token_ttl_s=3600,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-aaca-a3-f1",
        model=ModelIdentity(model_id="aaca-a3-logistic", model_digest=_hex64("a"), version="1.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("action_gate", "effect_ledger"),
            parameters={"algorithm": "A3"},
        ),
        dataset=DatasetIdentity(
            dataset_id="aaca-a3-walking-skeleton-v1",
            dataset_digest=_hex64("e"),
            split="train_cal_test_shift",
            seeds=(42, 2026),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("1"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_hex64("2"),
            limits=OperationalLimits(
                max_budget_usd=2.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="aaca-runtime-executor",
            role="executor",
            version="1.0",
            credential_id="cred-aaca-exec",
            process_id="proc-aaca-exec",
        ),
        evaluator=ActorIdentity(
            actor_id="aaca-independent-verifier",
            role="evaluator",
            version="1.0",
            credential_id="cred-aaca-verif",
            process_id="proc-aaca-verif",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("a_g2_passed", "lean4_convexity_verified", "conformal_shift_ok"),
            refutation_conditions=("separation_unhandled", "coverage_erosion", "unlabeled_claim"),
            declared_scope="bounded_algorithm_admission",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 100,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-aaca-a3-v1",
        scope="bounded_algorithm_admission",
        qualified_environment="sandbox-qualified",
        allowed_actions=("admit_algorithm_a3",),
        max_rate_per_minute=10.0,
        max_cost_usd=1.5,
        max_latency_ms=250.0,
        valid_from=NOW - 60,
        valid_until=NOW + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-aaca-a3-001",
        root_policy=root_policy,
        issuer_id="p0-aaca-authority",
        holder_id="aaca-runtime-executor",
        allowed_scopes=("bounded_algorithm_admission",),
        allowed_actions=("admit_algorithm_a3",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 30,
        expires_at=NOW + 900,
        nonce="nonce-aaca-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )
    return {
        "registry": registry,
        "manifest": manifest,
        "envelope": envelope,
        "token": token,
        "controller": controller,
        "verifier_priv": verifier_priv,
    }


def _make_action_request(
    fx: dict[str, object],
    *,
    op_char: str = "3",
    idem_key: str = "aaca-a3-idem-001",
) -> OperationalActionRequest:
    return OperationalActionRequest(
        operation_id=_hex64(op_char),
        prepare_id=f"prep-{idem_key}",
        idempotency_key=idem_key,
        action="admit_algorithm_a3",
        scope="bounded_algorithm_admission",
        environment="sandbox-qualified",
        actor_id="aaca-runtime-executor",
        requested_at=NOW,
        estimated_cost_usd=0.25,
        estimated_latency_ms=40.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("7"),
        manifest=fx["manifest"],  # type: ignore[arg-type]
        capability_token=fx["token"],  # type: ignore[arg-type]
        envelope=fx["envelope"],  # type: ignore[arg-type]
        claims_global_agi=False,
    )


def test_a3_logistic_regression_walking_skeleton_e2e() -> None:
    """Teste consumidor E2E do Walking Skeleton A3 ponta a ponta (Planos A→B→C→D→E)."""
    solver = A3LogisticRegression(auto_l2_lambda=1.0)
    evaluator = AacaGateEvaluator()
    assert isinstance(solver, A3LogisticRegressionProtocol)
    assert isinstance(evaluator, AacaGateEvaluatorProtocol)

    # 1) Separação perfeita controlada em A-G2 (mecanismo ativo -> L2 automático + convergência).
    x_sep, y_sep = _make_separable_dataset()
    sep_result = solver.fit(x_sep, y_sep, detect_separation=True, l2_lambda=0.0)
    assert sep_result.converged is True
    assert sep_result.separation_diagnostic.separable_detected is True
    assert sep_result.separation_diagnostic.l2_regularization_applied is True
    assert sep_result.separation_diagnostic.l2_lambda == pytest.approx(1.0)
    assert sep_result.score_residual_inf < 1e-6

    # 2) Calibração ECE + cobertura split-conformal 1-alpha sob shift (Plano B / S3).
    (x_tr, y_tr), (x_cal, y_cal), (x_id, y_id), (x_sh, y_sh) = _make_calibrated_datasets()
    cal_result = solver.fit(x_tr, y_tr, detect_separation=True, l2_lambda=0.5)
    assert cal_result.converged is True
    assert cal_result.score_residual_inf < 1e-6

    p_cal = solver.predict_proba(x_cal, cal_result)
    p_id = solver.predict_proba(x_id, cal_result)
    p_sh = solver.predict_proba(x_sh, cal_result)

    ece_report = evaluate_ece(
        confidences=[float(p) for p in p_id],
        outcomes=[bool(y) for y in y_id.tolist()],
        spec=EceBinningSpec(num_bins=10, max_ece=0.15),
        family=AlgorithmFamily.F1_LINEAR,
    )
    assert isinstance(ece_report, EceReport)
    assert ece_report.passed is True

    conformal_report = evaluate_conformal_shift(
        calibration_scores=[abs(float(p) - float(y)) for p, y in zip(p_cal, y_cal.tolist())],
        eval_scores=[abs(float(p) - float(y)) for p, y in zip(p_sh, y_sh.tolist())],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.10,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[abs(float(p) - float(y)) for p, y in zip(p_id, y_id.tolist())],
        family=AlgorithmFamily.F1_LINEAR,
        nonconformity_mode=NonconformityMode.PROBABILITY_RESIDUAL,
    )
    assert isinstance(conformal_report, ConformalCoverageReport)
    assert conformal_report.passed is True
    assert conformal_report.target_coverage == pytest.approx(0.90)
    assert conformal_report.empirical_coverage_shift >= 0.80

    # 3) Prova de convexidade em Lean 4 vinculada por SHA-256 (Plano C / S2).
    formal_proof = load_a3_lean_convexity_proof()
    assert formal_proof.verified_no_sorry is True
    assert "logisticLoss_strictConvexOn" in formal_proof.theorem_names
    assert len(formal_proof.artifact_hash) == 64

    # 4) AlgorithmCardV1 + derivação de epistemic_state + avaliação do Gate A-G2 (Planos A & D).
    evidence = EvidenceBundle(
        ece_report=ece_report,
        conformal_report=conformal_report,
        formal_proof=formal_proof,
        adversarial_test_passed=True,
        separation_diagnostic=sep_result.separation_diagnostic,
        score_equation_residual=sep_result.score_residual_inf,
        observed_sample_size=len(x_tr),
    )
    card = build_a3_algorithm_card(evidence, feature_dim=x_tr.shape[1])
    assert card.epistemic_state is EpistemicState.FORMALLY_VERIFIED

    decision = evaluator.evaluate_gate(card, target_gate=GateId.A_G2, now=NOW)
    assert decision.approved is True
    assert decision.rejection_code is None
    assert decision.epistemic_state is EpistemicState.FORMALLY_VERIFIED

    # 5) Admissão via ActionGate + Effect Ledger -> signed_finality_receipt (Plano E / S5).
    fx = _make_runtime_governance_fixture()
    controller: OperationalGovernanceController = fx["controller"]  # type: ignore[assignment]
    registry: EvaluatorKeyRegistry = fx["registry"]  # type: ignore[assignment]
    verifier_priv: str = fx["verifier_priv"]  # type: ignore[assignment]

    action_req = _make_action_request(fx, op_char="3", idem_key="aaca-a3-idem-001")
    action_decision, commit_transition, finality_receipt = admit_algorithm_to_runtime(
        card=card,
        gate_decision=decision,
        controller=controller,
        action_request=action_req,
        verifier_id="aaca-independent-verifier",
        verifier_private_key_hex=verifier_priv,
        now=NOW,
    )
    assert action_decision.approved is True
    assert commit_transition.to_state is EffectLedgerState.COMMIT
    assert finality_receipt.effect_ledger_state == EffectLedgerState.COMMIT.value
    assert finality_receipt.epistemic_state is EpistemicState.FORMALLY_VERIFIED
    verified_digest = verify_signed_finality_receipt(finality_receipt, key_registry=registry)
    assert verified_digest == finality_receipt.receipt_digest_sha256()

    # 6) Falha em runtime -> ReconciliationRecord + bloqueio de re-admissão sem re-auditoria (S6).
    recon = reconcile_runtime_failure(
        finality_receipt=finality_receipt,
        controller=controller,
        failure_reason="post_deploy_shift_ece_breach",
        now=NOW + 10,
    )
    assert isinstance(recon, ReconciliationRecord)
    assert recon.reaudit_required is True
    assert recon.reconciled is False
    assert recon.rejection_code is RejectionCode.REJECTED_UNRECONCILED_FAILURE

    second_req = _make_action_request(fx, op_char="4", idem_key="aaca-a3-idem-002")
    with pytest.raises(AacaContractError) as exc_info:
        admit_algorithm_to_runtime(
            card=card,
            gate_decision=decision,
            controller=controller,
            action_request=second_req,
            verifier_id="aaca-independent-verifier",
            verifier_private_key_hex=verifier_priv,
            pending_reconciliations=(recon,),
            now=NOW + 20,
        )
    assert exc_info.value.rejection_code is RejectionCode.REJECTED_UNRECONCILED_FAILURE


def test_epistemic_state_rejects_unlabeled_formal_claim() -> None:
    """Seam S4 / AACA-I9: FORMALLY_VERIFIED sem formal_proof retorna REJECTED_UNLABELED_CLAIM."""
    evidence_without_proof = EvidenceBundle(
        ece_report=evaluate_ece(
            confidences=[0.8] * 100,
            outcomes=[True] * 80 + [False] * 20,
            spec=EceBinningSpec(num_bins=10, max_ece=0.15),
            family=AlgorithmFamily.F1_LINEAR,
        ),
        conformal_report=evaluate_conformal_shift(
            calibration_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
            eval_scores=[0.11 + 0.01 * (i % 10) for i in range(40)],
            spec=ConformalShiftSpec(
                method=ConformalMethod.SPLIT,
                alpha=0.10,
                coverage_margin=0.10,
            ),
            baseline_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
            family=AlgorithmFamily.F1_LINEAR,
        ),
        formal_proof=None,
        adversarial_test_passed=True,
        observed_sample_size=100,
    )

    with pytest.raises(AacaContractError) as exc_info:
        derive_epistemic_state(
            evidence_without_proof,
            claimed_state=EpistemicState.FORMALLY_VERIFIED,
        )
    assert exc_info.value.rejection_code is RejectionCode.REJECTED_UNLABELED_CLAIM

    # Também rejeita via AacaGateEvaluator quando o AlgorithmCardV1 afirma FORMALLY_VERIFIED sem prova.
    card_unlabeled = AlgorithmCardV1(
        algorithm_id=AlgorithmId.A3,
        family=AlgorithmFamily.F1_LINEAR,
        gate=GateId.A_G2,
        invariant=InvariantSpec(
            statement="Xᵀ(y - p) = 0",
            derivation="Derivada primeira da log-verossimilhança negativa.",
            invariant_type=InvariantType.OPTIMIZATION,
        ),
        failure_modes=("perfect_linear_separation",),
        adversarial_test=AdversarialTestSpec(
            name="test_a3_separable_dataset_fails_without_detection",
            mechanism_removed="perfect_separation_detection_and_l2_regularization",
            expected_failure="MLE diverge em dados separáveis.",
        ),
        impossibility_bound=ImpossibilityBound(
            kind=ImpossibilityBoundKind.VC,
            expression="d_VC = d + 1",
            vc_dimension=3,
            min_samples_required=15,
        ),
        problem_class="classificacao_binaria_linear",
        inductive_bias="log_odds_linear",
        evidence=evidence_without_proof,
        epistemic_state=EpistemicState.FORMALLY_VERIFIED,
    )
    decision = AacaGateEvaluator().evaluate_gate(card_unlabeled, target_gate=GateId.A_G2, now=NOW)
    assert decision.approved is False
    assert decision.rejection_code is RejectionCode.REJECTED_UNLABELED_CLAIM


def test_a3_separable_dataset_fails_without_detection() -> None:
    """Teste adversarial S1/AACA-I2: remover detecção de separação perfeita falha em dados separáveis."""
    x_sep, y_sep = _make_separable_dataset()
    solver = A3LogisticRegression(auto_l2_lambda=1.0)

    # Com mecanismo removido (`detect_separation=False`, `l2_lambda=0.0`): ajuste falha/diverge.
    unprotected = solver.fit(x_sep, y_sep, detect_separation=False, l2_lambda=0.0)
    assert unprotected.converged is False
    assert unprotected.separation_diagnostic.l2_regularization_applied is False

    # O gate A-G2 bloqueia fail-closed com REJECTED_SEPARATION_UNHANDLED.
    formal_proof = load_a3_lean_convexity_proof()
    evidence = EvidenceBundle(
        ece_report=evaluate_ece(
            confidences=[0.8] * len(x_sep),
            outcomes=[True] * int(0.8 * len(x_sep))
            + [False] * (len(x_sep) - int(0.8 * len(x_sep))),
            spec=EceBinningSpec(num_bins=10, max_ece=0.15),
            family=AlgorithmFamily.F1_LINEAR,
        ),
        conformal_report=evaluate_conformal_shift(
            calibration_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
            eval_scores=[0.11 + 0.01 * (i % 10) for i in range(40)],
            spec=ConformalShiftSpec(
                method=ConformalMethod.SPLIT,
                alpha=0.10,
                coverage_margin=0.10,
            ),
            baseline_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
            family=AlgorithmFamily.F1_LINEAR,
        ),
        formal_proof=formal_proof,
        adversarial_test_passed=True,
        separation_diagnostic=unprotected.separation_diagnostic,
        score_equation_residual=unprotected.score_residual_inf,
        observed_sample_size=len(x_sep),
    )
    card = build_a3_algorithm_card(evidence, feature_dim=x_sep.shape[1])
    decision = AacaGateEvaluator().evaluate_gate(card, target_gate=GateId.A_G2, now=NOW)
    assert decision.approved is False
    assert decision.rejection_code is RejectionCode.REJECTED_SEPARATION_UNHANDLED


def test_gate_evaluator_rejects_cross_gate_inference_aaca_i12() -> None:
    """AACA-I12: aprovação por inferência a partir de outro gate retorna REJECTED_GATE_INFERENCE."""
    formal_proof = load_a3_lean_convexity_proof()
    card = build_a3_algorithm_card(
        EvidenceBundle(
            formal_proof=formal_proof,
            adversarial_test_passed=True,
            observed_sample_size=60,
        ),
        feature_dim=2,
    )
    evaluator = AacaGateEvaluator()

    inferred_decision = evaluator.evaluate_gate(
        card,
        target_gate=GateId.A_G2,
        inferred_from_gate=GateId.A_G1,
        now=NOW,
    )
    assert inferred_decision.approved is False
    assert inferred_decision.rejection_code is RejectionCode.REJECTED_GATE_INFERENCE
    assert inferred_decision.inferred_from_gate is GateId.A_G1

    mismatched_gate = evaluator.evaluate_gate(card, target_gate=GateId.A_G1, now=NOW)
    assert mismatched_gate.approved is False
    assert mismatched_gate.rejection_code is RejectionCode.REJECTED_GATE_INFERENCE


def test_card_rejects_missing_mechanism_removed_and_unscoped_proof() -> None:
    """Seams S1 e S2: rejeita ausência de mechanism_removed e prova formal sem escopo/hash."""
    formal_proof = load_a3_lean_convexity_proof()
    valid_card = build_a3_algorithm_card(
        EvidenceBundle(formal_proof=formal_proof, observed_sample_size=50),
        feature_dim=2,
    )
    validate_algorithm_card(valid_card)

    # S1: mechanism_removed vazio -> REJECTED_UNTESTED_MECHANISM.
    bad_s1_card = replace(
        valid_card,
        adversarial_test=AdversarialTestSpec(
            name="sem_mecanismo",
            mechanism_removed="   ",
            expected_failure="alguma falha",
        ),
    )
    with pytest.raises(AacaContractError) as exc_s1:
        validate_algorithm_card(bad_s1_card)
    assert exc_s1.value.rejection_code is RejectionCode.REJECTED_UNTESTED_MECHANISM

    # S2: formal_proof sem hash SHA-256 válido -> REJECTED_UNSCOPED_PROOF.
    bad_proof = FormalProofArtifact(
        property_id="AACA-A3",
        assumptions=("real_valued",),
        artifact_hash="not-a-sha256",
        lean_module="AacaA3LogisticConvexity",
        theorem_names=("logisticLoss_strictConvexOn",),
        verified_no_sorry=True,
    )
    with pytest.raises(AacaContractError) as exc_s2:
        derive_epistemic_state(EvidenceBundle(formal_proof=bad_proof))
    assert exc_s2.value.rejection_code is RejectionCode.REJECTED_UNSCOPED_PROOF


def test_runtime_admission_rejects_unapproved_gate_decision_s5() -> None:
    """Seam S5: nenhum algoritmo entra em runtime sem GateDecision aprovado."""
    formal_proof = load_a3_lean_convexity_proof()
    card = build_a3_algorithm_card(
        EvidenceBundle(formal_proof=formal_proof, observed_sample_size=50),
        feature_dim=2,
    )
    rejected_decision = AacaGateEvaluator().evaluate_gate(
        card,
        target_gate=GateId.A_G2,
        now=NOW,
    )
    assert rejected_decision.approved is False

    fx = _make_runtime_governance_fixture()
    controller: OperationalGovernanceController = fx["controller"]  # type: ignore[assignment]
    verifier_priv: str = fx["verifier_priv"]  # type: ignore[assignment]
    req = _make_action_request(fx, op_char="5", idem_key="aaca-a3-unapproved")

    with pytest.raises(AacaContractError) as exc_info:
        admit_algorithm_to_runtime(
            card=card,
            gate_decision=rejected_decision,
            controller=controller,
            action_request=req,
            verifier_id="aaca-independent-verifier",
            verifier_private_key_hex=verifier_priv,
            now=NOW,
        )
    assert exc_info.value.rejection_code is RejectionCode.REJECTED_NO_ADMISSION


def test_conformal_coverage_erosion_and_impossibility_bound_fail_closed() -> None:
    """Seams S3 / AACA-I3 / AACA-I8 / AACA-I11: erosão conformal, VC insuficiente e NFL vazio falham fechado."""
    formal_proof = load_a3_lean_convexity_proof()
    eroded_conformal = evaluate_conformal_shift(
        calibration_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
        eval_scores=[0.75 + 0.01 * (i % 10) for i in range(40)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.10,
        ),
        baseline_scores=[0.10 + 0.01 * (i % 10) for i in range(40)],
        family=AlgorithmFamily.F1_LINEAR,
    )
    assert eroded_conformal.passed is False
    eroded_card = build_a3_algorithm_card(
        EvidenceBundle(
            ece_report=evaluate_ece(
                confidences=[0.8] * 80,
                outcomes=[True] * 64 + [False] * 16,
                spec=EceBinningSpec(num_bins=10, max_ece=0.15),
                family=AlgorithmFamily.F1_LINEAR,
            ),
            conformal_report=eroded_conformal,
            formal_proof=formal_proof,
            adversarial_test_passed=True,
            observed_sample_size=80,
        ),
        feature_dim=2,
    )
    eroded_decision = AacaGateEvaluator().evaluate_gate(
        eroded_card,
        target_gate=GateId.A_G2,
        now=NOW,
    )
    assert eroded_decision.approved is False
    assert eroded_decision.rejection_code is RejectionCode.REJECTED_COVERAGE_EROSION

    # AACA-I3: n observado abaixo do limite VC (d_VC * 5 = 15).
    undersampled_card = build_a3_algorithm_card(
        EvidenceBundle(formal_proof=formal_proof, observed_sample_size=4),
        feature_dim=2,
    )
    with pytest.raises(AacaContractError) as exc_vc:
        validate_algorithm_card(undersampled_card)
    assert exc_vc.value.rejection_code is RejectionCode.REJECTED_IMPOSSIBILITY_BOUND

    # AACA-I8: problem_class ou inductive_bias vazio falha fechado.
    missing_nfl_card = replace(eroded_card, inductive_bias="   ")
    with pytest.raises(AacaContractError) as exc_nfl:
        validate_algorithm_card(missing_nfl_card)
    assert exc_nfl.value.rejection_code is RejectionCode.REJECTED_INVALID_CARD


def test_load_a3_lean_convexity_proof_rejects_admit_and_nested_comment_bypass(
    tmp_path: Path,
) -> None:
    """Seam S2: rejeita `admit` e comentários aninhados/linha mascarando `sorry`."""
    repo_root = Path(__file__).resolve().parents[3]
    canonical_lean = (
        repo_root / "formal" / "lean-llm-agi" / "AacaA3LogisticConvexity.lean"
    ).read_text(encoding="utf-8")

    lean_rel = Path("formal") / "lean-llm-agi" / "AacaA3LogisticConvexity.lean"
    target_lean = tmp_path / lean_rel
    target_lean.parent.mkdir(parents=True, exist_ok=True)

    # 1) `admit` em corpo de prova deve falhar fechado com REJECTED_UNSCOPED_PROOF.
    admit_source = canonical_lean.replace(
        "exact inv_pos.mpr (one_add_exp_neg_pos z)",
        "admit",
        1,
    )
    assert "admit" in admit_source
    target_lean.write_text(admit_source, encoding="utf-8")
    with pytest.raises(AacaContractError) as exc_admit:
        load_a3_lean_convexity_proof(repo_root=tmp_path)
    assert exc_admit.value.rejection_code is RejectionCode.REJECTED_UNSCOPED_PROOF

    # 2) Comentário de linha `-- /-` antes de `sorry` fechado por `/- -/` não pode mascarar `sorry`.
    line_comment_bypass = canonical_lean.replace(
        "exact inv_pos.mpr (one_add_exp_neg_pos z)",
        "-- /-\n  sorry\n  /- -/",
        1,
    )
    target_lean.write_text(line_comment_bypass, encoding="utf-8")
    with pytest.raises(AacaContractError) as exc_line_bypass:
        load_a3_lean_convexity_proof(repo_root=tmp_path)
    assert exc_line_bypass.value.rejection_code is RejectionCode.REJECTED_UNSCOPED_PROOF

    # 3) Comentário de bloco aninhado seguido de `sorry` fora do bloco também deve ser rejeitado.
    nested_bypass = canonical_lean.replace(
        "exact inv_pos.mpr (one_add_exp_neg_pos z)",
        "/- outer /- inner -/ -/ sorry",
        1,
    )
    target_lean.write_text(nested_bypass, encoding="utf-8")
    with pytest.raises(AacaContractError) as exc_nested_bypass:
        load_a3_lean_convexity_proof(repo_root=tmp_path)
    assert exc_nested_bypass.value.rejection_code is RejectionCode.REJECTED_UNSCOPED_PROOF

    # 4) Comentário de bloco aninhado legítimo mencionando `sorry` apenas dentro do comentário passa.
    valid_nested = (
        "/- outer /- inner mention of sorry and admit -/ still inside comment -/\n" + canonical_lean
    )
    target_lean.write_text(valid_nested, encoding="utf-8")
    proof = load_a3_lean_convexity_proof(repo_root=tmp_path)
    assert proof.verified_no_sorry is True


def test_boundary_modules_forbid_bare_json_loads_and_dumps_f01() -> None:
    """Regressão AST F0.1 / python -O: proíbe assert, json.loads sem travas F0.1 e json.dumps sem allow_nan=False."""
    import ast

    runtime_pkg = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    boundary_modules = (
        runtime_pkg / "http_egress.py",
        runtime_pkg / "bridge_worker.py",
        *sorted(runtime_pkg.glob("aaca_*.py")),
        runtime_pkg / "ag8_neural_rl_gate.py",
        runtime_pkg / "aema_p30_primitives.py",
        runtime_pkg / "local_testing_authority.py",
        runtime_pkg / "trajectory_risk_audit.py",
        runtime_pkg / "wormgraph_client.py",
        *sorted((runtime_pkg / "ledger_v0616").glob("*.py")),
    )
    required_modules = {
        runtime_pkg / "aaca_f02_verifier.py",
        runtime_pkg / "aaca_formal_bridge.py",
        runtime_pkg / "aaca_est001_adversarial_runner.py",
        runtime_pkg / "aaca_calibration_conformal.py",
        runtime_pkg / "ag8_neural_rl_gate.py",
        runtime_pkg / "aema_p30_primitives.py",
        runtime_pkg / "local_testing_authority.py",
        runtime_pkg / "trajectory_risk_audit.py",
        runtime_pkg / "wormgraph_client.py",
    }
    assert required_modules.issubset(set(boundary_modules)), (
        f"Módulos obrigatórios ausentes da guarda AST F0.1: {required_modules - set(boundary_modules)}"
    )

    violations: list[str] = []
    for module_path in boundary_modules:
        assert module_path.is_file(), f"Módulo de fronteira F0.1 ausente: {module_path}"
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

        json_aliases: set[str] = set()
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if alias.name in {"loads", "load"}:
                        loads_aliases.add(bound)
                    elif alias.name in {"dumps", "dump"}:
                        dumps_aliases.add(bound)

        rel_path = module_path.relative_to(runtime_pkg.parent)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(
                    f"{rel_path}:{node.lineno}: ast.Assert proibido em produção (removido por python -O); "
                    "use validação explícita fail-closed (ValueError/IntegrityError)"
                )
                continue
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_loads = (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in json_aliases
                and func.attr in {"loads", "load"}
            ) or (isinstance(func, ast.Name) and func.id in loads_aliases)
            if is_loads:
                has_parse_constant = any(
                    kw.arg == "parse_constant"
                    and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    for kw in node.keywords
                )
                has_object_pairs_hook = any(
                    kw.arg == "object_pairs_hook"
                    and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    for kw in node.keywords
                )
                if not (has_parse_constant and has_object_pairs_hook):
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.loads/load sem travas F0.1 "
                        "(parse_constant + object_pairs_hook); use strict_json_loads"
                    )
                continue

            is_dumps = (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in json_aliases
                and func.attr in {"dumps", "dump"}
            ) or (isinstance(func, ast.Name) and func.id in dumps_aliases)
            if is_dumps:
                allow_nan_false = any(
                    kw.arg == "allow_nan"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                )
                if not allow_nan_false:
                    violations.append(
                        f"{rel_path}:{node.lineno}: json.dumps/dump sem allow_nan=False; use jcs_canonical_bytes ou allow_nan=False"
                    )

    assert not violations, "Violações da disciplina F0.1 em módulos de fronteira:\n" + "\n".join(
        violations
    )


def test_aaca_digests_enforce_f01_b27_nfc_jcs_and_reject_nan() -> None:
    """Teste consumidor negativo (F0.1 B27): digests AACA exigem NFC -> JCS -> SHA-256 e rejeitam NaN."""
    import hashlib
    import json
    import unicodedata

    from arkhe_runtime.aaca import (
        AACA_CANONICALIZATION_PROFILE,
        AACA_FINALITY_RECEIPT_DOMAIN,
        AACA_GATE_DECISION_DOMAIN,
        AACA_RECONCILIATION_DOMAIN,
        GateDecision,
        SignedFinalityReceipt,
    )
    from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes

    assert AACA_CANONICALIZATION_PROFILE == "AACA-F0.1-B27-NFC-JCS-SHA256"

    reason_nfc = unicodedata.normalize("NFC", "decisão-canônica-A3")
    reason_nfd = unicodedata.normalize("NFD", "decisão-canônica-A3")
    assert reason_nfc != reason_nfd

    # 1. GateDecision: paridade NFC == NFD, igualdade exata com jcs_canonical_bytes e divergência do legado ASCII
    decision_nfc = GateDecision(
        approved=True,
        gate=GateId.A_G2,
        algorithm_id=AlgorithmId.A3,
        epistemic_state=EpistemicState.FORMALLY_VERIFIED,
        card_digest=_hex64("a"),
        reason=reason_nfc,
        decided_at=NOW,
    )
    decision_nfd = replace(decision_nfc, reason=reason_nfd)

    expected_decision_digest = hashlib.sha256(
        AACA_GATE_DECISION_DOMAIN + jcs_canonical_bytes(decision_nfc.to_canonical_dict())
    ).hexdigest()
    legacy_decision_digest = hashlib.sha256(
        AACA_GATE_DECISION_DOMAIN
        + json.dumps(
            decision_nfc.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()

    assert decision_nfc.decision_digest_sha256() == expected_decision_digest
    assert decision_nfd.decision_digest_sha256() == expected_decision_digest
    assert decision_nfc.decision_digest_sha256() != legacy_decision_digest

    # 2. SignedFinalityReceipt: paridade NFC == NFD e JCS estrito
    verifier_nfc = unicodedata.normalize("NFC", "verificador-atenção-v1")
    verifier_nfd = unicodedata.normalize("NFD", "verificador-atenção-v1")
    receipt_nfc = SignedFinalityReceipt(
        receipt_id="rcpt-aaca-001",
        algorithm_id=AlgorithmId.A3,
        gate=GateId.A_G2,
        card_digest=_hex64("a"),
        gate_decision_digest=expected_decision_digest,
        epistemic_state=EpistemicState.FORMALLY_VERIFIED,
        operation_id="op-001",
        prepare_id="prep-001",
        idempotency_key="idem-001",
        envelope_digest=_hex64("b"),
        effect_ledger_state="COMMITTED",
        effect_ledger_receipt_digest=_hex64("c"),
        verifier_id=verifier_nfc,
        signed_at=NOW,
        signature_hex=_hex64("d") + _hex64("e"),
    )
    receipt_nfd = replace(receipt_nfc, verifier_id=verifier_nfd)
    receipt_payload = dict(receipt_nfc.canonical_signing_payload())
    receipt_payload["signature_hex"] = receipt_nfc.signature_hex
    expected_receipt_digest = hashlib.sha256(
        AACA_FINALITY_RECEIPT_DOMAIN + jcs_canonical_bytes(receipt_payload)
    ).hexdigest()

    assert receipt_nfc.receipt_digest_sha256() == expected_receipt_digest
    assert receipt_nfd.receipt_digest_sha256() == expected_receipt_digest

    # 3. ReconciliationRecord: paridade NFC == NFD e JCS estrito
    failure_nfc = unicodedata.normalize("NFC", "falha-calibração-produção")
    failure_nfd = unicodedata.normalize("NFD", "falha-calibração-produção")
    record_nfc = ReconciliationRecord(
        reconciliation_id="rec-aaca-001",
        algorithm_id=AlgorithmId.A3,
        gate=GateId.A_G2,
        operation_id="op-001",
        effect_ledger_state="FAILED",
        finality_receipt_digest=expected_receipt_digest,
        failure_reason=failure_nfc,
        recorded_at=NOW,
    )
    record_nfd = replace(record_nfc, failure_reason=failure_nfd)
    expected_record_digest = hashlib.sha256(
        AACA_RECONCILIATION_DOMAIN + jcs_canonical_bytes(record_nfc.to_canonical_dict())
    ).hexdigest()

    assert record_nfc.record_digest_sha256() == expected_record_digest
    assert record_nfd.record_digest_sha256() == expected_record_digest

    # 4. Fail-closed: rejeita NaN, Infinity, -Infinity, objetos não-JSON e colisão de chaves pós-NFC
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExperimentContractError):
            _canonical_json_bytes({"metric": non_finite})

    with pytest.raises(ExperimentContractError):
        _canonical_json_bytes({"opaque": object()})

    key_nfc = unicodedata.normalize("NFC", "ação")
    key_nfd = unicodedata.normalize("NFD", "ação")
    with pytest.raises(ExperimentContractError):
        _canonical_json_bytes({key_nfc: 1, key_nfd: 2})


def test_aaca_canonical_bytes_rejects_nan_and_infinity() -> None:
    """Fail-closed: _canonical_json_bytes rejeita NaN, +Infinity e -Infinity em formato JCS UTF-8 NFC."""
    assert _canonical_json_bytes({"b": "café", "a": 1.5}) == '{"a":1.5,"b":"café"}'.encode()

    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _canonical_json_bytes({"metric": bad_value})
        with pytest.raises(ValueError):
            _canonical_json_bytes({"nested": {"values": [0.5, bad_value]}})
