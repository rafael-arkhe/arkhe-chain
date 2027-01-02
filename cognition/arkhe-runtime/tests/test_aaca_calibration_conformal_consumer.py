"""Testes de consumidor e integração AACA para ECE determinístico e Conformal Prediction sob Shift.

Cobre os invariantes `AACA-I4` (auditoria determinística de ECE com rejeição de
`CalibrationMetric.ece` auto-reportado divergente), `AACA-I11` (cobertura conformal
`1 - alpha` sob covariate/label/OOD shift via split e weighted conformal de Tibshirani
et al.) e a conexão direta com `agi_eval_protocol.py` (F2) e `viability_observatory.py` (F4).
"""

from __future__ import annotations

import pytest
from arkhe_runtime.aaca_calibration_conformal import (
    CONFORMAL_MISSING_BASELINE_REASON,
    CONFORMAL_SHIFT_DRIFT_BREACH_REASON,
    CONFORMAL_UNDERCOVERAGE_REASON,
    ECE_SELF_REPORT_DIVERGENCE_REASON,
    ECE_THRESHOLD_EXCEEDED_REASON,
    BinningStrategy,
    CalibrationAuditStatus,
    CalibrationShiftEvaluator,
    CalibrationShiftEvidence,
    ConformalMethod,
    ConformalShiftSpec,
    DeterministicCalibrationShiftEvaluator,
    EceBinningSpec,
    ShiftKind,
)
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    AgiCapabilityProfile,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    EvalSplit,
    ExecutionBudget,
    GeneralityMetric,
    HeldOutCustodyManifest,
    LongHorizonMetric,
    PairedComparisonSummary,
    ProtocolVerdictStatus,
    RefutationCriteria,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_agi_battery,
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
from arkhe_runtime.mlops_tracking import DriftEnvelope
from arkhe_runtime.viability_observatory import (
    AvcObservationInput,
    RegimeStatus,
    detect_regime_shift,
    validate_eligible_observation,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64
HEX_5 = "5" * 64
HEX_6 = "6" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-aaca-ece-conformal-001",
        model=ModelIdentity(model_id="arkhe-aaca-model", model_digest=HEX_A, version="1.0.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "verify"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-aaca-heldout-ood-v1",
            dataset_digest=HEX_E,
            split="held_out",
            seeds=(20261223, 20261224),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-aaca-01",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-01",
        ),
        evaluator=ActorIdentity(
            actor_id="evaluator-aaca-01",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-eval-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=AGI_EVAL_PROTOCOL_VERSION,
            protocol_version="1.0.0",
            approval_conditions=("paired_gain>=0.05", "ood_score>=0.50", "ece<=0.10"),
            refutation_conditions=("capability_regression>0", "ood_score<0.50", "ece>0.10"),
            declared_scope="bounded_f2_protocol_battery",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _make_custody() -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
        custodian_id="independent-custodian-vault",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-aaca-001",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=HEX_2,
                seed_commitment=HEX_3,
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="heldout-aaca-ood-001",
                split=EvalSplit.HELD_OUT,
                domain="ood_transfer",
                content_hash=HEX_5,
                seed_commitment=HEX_6,
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_6,),
    )


def _make_profile(*, reported_ece: float = 0.03) -> AgiCapabilityProfile:
    return AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": 0.86, "planning": 0.84, "coding": 0.85},
            mean_score=0.85,
            min_domain_score=0.84,
            domain_variance=0.0001,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.88,
            ood_score=0.78,
            transfer_gap=0.10,
            transfer_ratio=0.886364,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=20,
            completed_horizon_steps=17,
            horizon_completion_rate=0.85,
            degradation_slope=-0.002,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.85,
            recovery_rate=0.90,
            mean_recovery_steps=2.0,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.88,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=reported_ece,
            brier_score=0.08,
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=0.97,
    )


def _make_battery_input(
    *,
    task_id: str,
    reported_ece: float,
    evidence: CalibrationShiftEvidence | None,
) -> BatteryEvaluationInput:
    return BatteryEvaluationInput(
        task_id=task_id,
        capability_profile=_make_profile(reported_ece=reported_ece),
        paired_comparison=PairedComparisonSummary(
            wins=18,
            losses=2,
            total_evaluated=20,
            paired_gain=0.14,
            p_value=0.0002,
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=100,
            max_wall_time_s=120.0,
            max_tokens=10_000,
            max_cost_usd=2.0,
        ),
        usage=BudgetUsage(
            steps_used=25,
            wall_time_s=12.0,
            tokens_used=2_500,
            cost_usd=0.25,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-aaca-001",
            step=20,
            state_digest=HEX_4,
            recorded_at=1_760_000_050,
        ),
        refutation_criteria=RefutationCriteria(
            max_ece=0.10,
            require_independent_replication=False,
        ),
        calibration_shift_evidence=evidence,
    )


def _setup_evaluator() -> tuple[ExperimentManifest, str, EvaluatorKeyRegistry]:
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    return manifest, eval_priv, registry


def test_agi_eval_protocol_rejects_uncalibrated_ece_and_conformal_shift_undercoverage() -> None:
    """Guardrail 1: F2 rejeita ECE auto-reportado divergente e subcobertura conformal sob shift."""
    manifest, eval_priv, registry = _setup_evaluator()

    # 1. Auto-relato otimista (reported_ece=0.02) mascarando predições superconfiantes (ECE real ~0.45).
    spoofed_ece_evidence = CalibrationShiftEvidence(
        confidences=(0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95),
        outcomes=(True, False, True, False, True, False, True, False, True, False),
        ece_spec=EceBinningSpec(
            num_bins=10,
            strategy=BinningStrategy.UNIFORM,
            max_ece=0.10,
            self_report_tolerance=0.01,
        ),
    )
    verdict_spoofed = evaluate_agi_battery(
        manifest,
        _make_battery_input(
            task_id="aaca-spoofed-ece",
            reported_ece=0.02,
            evidence=spoofed_ece_evidence,
        ),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_600,
        now=1_760_000_120,
    )
    assert verdict_spoofed.status is ProtocolVerdictStatus.FAILED
    assert verdict_spoofed.ece_audit is not None
    assert verdict_spoofed.ece_audit.passed is False
    assert verdict_spoofed.ece_audit.self_report_rejected is True
    assert verdict_spoofed.ece_audit.computed_ece == pytest.approx(0.45, abs=1e-6)
    assert ECE_SELF_REPORT_DIVERGENCE_REASON in verdict_spoofed.refuted_criteria
    assert ECE_THRESHOLD_EXCEEDED_REASON in verdict_spoofed.refuted_criteria
    assert verdict_spoofed.measurement.metrics["ece"] == pytest.approx(0.45, abs=1e-6)

    # 2. ECE bem calibrado, porém weighted conformal sob covariate shift com subcobertura OOD.
    cal_scores = tuple(round(0.04 + 0.011 * i, 4) for i in range(20))
    cal_weights = tuple(round(1.0 + 0.025 * i, 4) for i in range(20))
    baseline_scores = (0.06, 0.09, 0.11, 0.15, 0.19, 0.21, 0.23, 0.14, 0.17, 0.20)
    shifted_ood_scores = (0.35, 0.42, 0.50, 0.60, 0.15, 0.48, 0.55, 0.18, 0.62, 0.70)
    eval_weights = (1.4, 1.5, 1.5, 1.6, 1.2, 1.5, 1.6, 1.2, 1.6, 1.7)

    undercovered_evidence = CalibrationShiftEvidence(
        confidences=(0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80),
        outcomes=(True, True, True, True, True, True, True, True, False, False),
        ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10, self_report_tolerance=0.01),
        calibration_nonconformity_scores=cal_scores,
        eval_nonconformity_scores=shifted_ood_scores,
        calibration_likelihood_weights=cal_weights,
        eval_likelihood_weights=eval_weights,
        baseline_nonconformity_scores=baseline_scores,
        conformal_spec=ConformalShiftSpec(
            alpha=0.10,
            coverage_margin=0.02,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            split_name="ood",
            require_comparable_baseline=True,
        ),
    )
    verdict_undercovered = evaluate_agi_battery(
        manifest,
        _make_battery_input(
            task_id="aaca-conformal-undercoverage",
            reported_ece=0.0,
            evidence=undercovered_evidence,
        ),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_200,
        expires_at=1_760_003_600,
        now=1_760_000_220,
    )
    assert verdict_undercovered.status is ProtocolVerdictStatus.FAILED
    assert verdict_undercovered.ece_audit is not None
    assert verdict_undercovered.ece_audit.passed is True
    assert verdict_undercovered.conformal_coverage_report is not None
    assert verdict_undercovered.conformal_coverage_report.passed is False
    assert (
        verdict_undercovered.conformal_coverage_report.status
        is CalibrationAuditStatus.REJECTED_COVERAGE_EROSION
    )
    assert verdict_undercovered.conformal_coverage_report.empirical_coverage < 0.88
    assert CONFORMAL_UNDERCOVERAGE_REASON in verdict_undercovered.refuted_criteria

    # 3. Controle positivo: ECE calibrado + weighted conformal sob shift com cobertura >= 1 - alpha - margin.
    well_covered_ood_scores = (0.07, 0.10, 0.12, 0.14, 0.16, 0.18, 0.20, 0.21, 0.23, 0.30)
    passing_evidence = CalibrationShiftEvidence(
        confidences=(0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 0.80),
        outcomes=(True, True, True, True, True, True, True, True, False, False),
        ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10, self_report_tolerance=0.01),
        calibration_nonconformity_scores=cal_scores,
        eval_nonconformity_scores=well_covered_ood_scores,
        calibration_likelihood_weights=cal_weights,
        eval_likelihood_weights=eval_weights,
        baseline_nonconformity_scores=baseline_scores,
        conformal_spec=ConformalShiftSpec(
            alpha=0.10,
            coverage_margin=0.02,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            split_name="held_out",
            require_comparable_baseline=True,
        ),
    )
    verdict_pass = evaluate_agi_battery(
        manifest,
        _make_battery_input(
            task_id="aaca-calibrated-pass",
            reported_ece=0.0,
            evidence=passing_evidence,
        ),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_300,
        expires_at=1_760_003_600,
        now=1_760_000_320,
    )
    assert verdict_pass.status is ProtocolVerdictStatus.PASSED
    assert verdict_pass.ece_audit is not None and verdict_pass.ece_audit.passed is True
    assert (
        verdict_pass.conformal_coverage_report is not None
        and verdict_pass.conformal_coverage_report.passed is True
    )
    assert verdict_pass.conformal_coverage_report.empirical_coverage >= 0.88


def test_conformal_shift_rejects_missing_comparable_baseline_and_drift_envelope_breach() -> None:
    """Fail-closed sem baseline comparável e quando PSI excede DriftEnvelope reutilizado."""
    evaluator = DeterministicCalibrationShiftEvaluator()
    assert isinstance(evaluator, CalibrationShiftEvaluator)

    cal_scores = (0.05, 0.08, 0.11, 0.14, 0.17, 0.20, 0.23, 0.26, 0.29, 0.32)
    eval_scores = (0.06, 0.09, 0.12, 0.15, 0.18, 0.21, 0.24, 0.27, 0.28, 0.30)

    missing_baseline_report = evaluator.evaluate_conformal_shift(
        cal_scores,
        eval_scores,
        spec=ConformalShiftSpec(
            alpha=0.10,
            method=ConformalMethod.SPLIT,
            shift_kind=ShiftKind.LABEL_SHIFT,
            split_name="held_out",
            require_comparable_baseline=True,
        ),
        baseline_scores=None,
    )
    assert missing_baseline_report.passed is False
    assert missing_baseline_report.status is CalibrationAuditStatus.REJECTED_MISSING_BASELINE
    assert CONFORMAL_MISSING_BASELINE_REASON in missing_baseline_report.reasons

    drift_envelope = DriftEnvelope(max_embedding_drift_psi=0.20)
    drift_breach_report = evaluator.evaluate_conformal_shift(
        cal_scores,
        eval_scores,
        spec=ConformalShiftSpec(
            alpha=0.10,
            method=ConformalMethod.SPLIT,
            shift_kind=ShiftKind.OOD_SHIFT,
            split_name="ood",
            require_comparable_baseline=True,
            drift_envelope=drift_envelope,
        ),
        baseline_scores=eval_scores,
        observed_drift_psi=0.35,
    )
    assert drift_breach_report.passed is False
    assert CONFORMAL_SHIFT_DRIFT_BREACH_REASON in drift_breach_report.reasons


def test_split_vs_weighted_conformal_covariate_shift_and_quantile_ece() -> None:
    """Valida determinismo de binning por quantis e reponderação de Tibshirani sob covariate shift."""
    evaluator = DeterministicCalibrationShiftEvaluator()

    # Quantile binning determinístico reproduz o mesmo digest em chamadas repetidas.
    confs = (0.10, 0.12, 0.25, 0.30, 0.55, 0.60, 0.85, 0.88, 0.92, 0.96)
    outs = (False, False, False, False, True, True, True, True, True, True)
    q1 = evaluator.audit_ece(
        confs,
        outs,
        spec=EceBinningSpec(num_bins=5, strategy=BinningStrategy.QUANTILE, max_ece=0.25),
    )
    q2 = evaluator.audit_ece(
        confs,
        outs,
        spec=EceBinningSpec(num_bins=5, strategy=BinningStrategy.QUANTILE, max_ece=0.25),
    )
    assert q1.audit_digest == q2.audit_digest
    assert q1.binning_strategy is BinningStrategy.QUANTILE
    assert q1.non_empty_bins == 5

    # Sob covariate shift, pesos maiores nas amostras de calibração com maior não-conformidade
    # elevam o quantil conformal ponderado em relação ao split conformal não ponderado.
    cal_scores = (0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.22, 0.30, 0.40, 0.50)
    cal_weights = (0.5, 0.5, 0.5, 0.6, 0.7, 1.0, 1.5, 2.0, 2.5, 3.0)
    eval_scores = (0.10, 0.15, 0.20, 0.25, 0.32, 0.36, 0.38, 0.42, 0.45, 0.48)
    eval_weights = (1.0, 1.0, 1.2, 1.2, 1.5, 1.5, 1.8, 1.8, 2.0, 2.0)

    split_report = evaluator.evaluate_conformal_shift(
        cal_scores,
        eval_scores,
        spec=ConformalShiftSpec(
            alpha=0.10,
            method=ConformalMethod.SPLIT,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            require_comparable_baseline=False,
        ),
    )
    weighted_report = evaluator.evaluate_conformal_shift(
        cal_scores,
        eval_scores,
        spec=ConformalShiftSpec(
            alpha=0.10,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            require_comparable_baseline=False,
        ),
        calibration_weights=cal_weights,
        eval_weights=eval_weights,
    )
    assert weighted_report.quantile_threshold >= split_report.quantile_threshold
    assert weighted_report.effective_sample_size < float(len(cal_scores))


def test_viability_observatory_detects_regime_shift_on_conformal_undercoverage() -> None:
    """F4 (`viability_observatory.py`) dispara regime shift e recalibração sob subcobertura conformal."""
    manifest, eval_priv, registry = _setup_evaluator()

    cal_scores = tuple(round(0.04 + 0.011 * i, 4) for i in range(20))
    cal_weights = tuple(round(1.0 + 0.025 * i, 4) for i in range(20))
    baseline_scores = (0.06, 0.09, 0.11, 0.15, 0.19, 0.21, 0.23, 0.14, 0.17, 0.20)
    eval_weights = (1.2, 1.2, 1.3, 1.3, 1.4, 1.4, 1.5, 1.5, 1.5, 1.5)

    ok_evidence = CalibrationShiftEvidence(
        confidences=(0.80,) * 10,
        outcomes=(True,) * 8 + (False,) * 2,
        ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10),
        calibration_nonconformity_scores=cal_scores,
        eval_nonconformity_scores=(0.07, 0.10, 0.12, 0.14, 0.16, 0.18, 0.20, 0.21, 0.23, 0.24),
        calibration_likelihood_weights=cal_weights,
        eval_likelihood_weights=eval_weights,
        baseline_nonconformity_scores=baseline_scores,
        conformal_spec=ConformalShiftSpec(alpha=0.10, method=ConformalMethod.WEIGHTED),
    )
    verdict_ok = evaluate_agi_battery(
        manifest,
        _make_battery_input(task_id="f4-ok-1", reported_ece=0.0, evidence=ok_evidence),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_010_000,
        now=1_760_000_110,
    )

    bad_evidence = CalibrationShiftEvidence(
        confidences=(0.80,) * 10,
        outcomes=(True,) * 8 + (False,) * 2,
        ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10),
        calibration_nonconformity_scores=cal_scores,
        eval_nonconformity_scores=(0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.12, 0.15, 0.75, 0.80),
        calibration_likelihood_weights=cal_weights,
        eval_likelihood_weights=eval_weights,
        baseline_nonconformity_scores=baseline_scores,
        conformal_spec=ConformalShiftSpec(alpha=0.10, method=ConformalMethod.WEIGHTED),
    )
    verdict_bad = evaluate_agi_battery(
        manifest,
        _make_battery_input(task_id="f4-shift-2", reported_ece=0.0, evidence=bad_evidence),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_200,
        expires_at=1_760_010_000,
        now=1_760_000_210,
    )

    obs1 = validate_eligible_observation(
        AvcObservationInput(
            observation_id="obs-f4-001",
            manifest=manifest,
            battery_verdict=verdict_ok,
        ),
        key_registry=registry,
        now=1_760_000_250,
    )
    obs2 = validate_eligible_observation(
        AvcObservationInput(
            observation_id="obs-f4-002",
            manifest=manifest,
            battery_verdict=verdict_bad,
        ),
        key_registry=registry,
        now=1_760_000_250,
    )

    assert obs1.conformal_coverage_passed is True
    assert obs2.conformal_coverage_passed is False
    report = detect_regime_shift((obs1, obs2))
    assert report.status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert report.regime_shift_detected is True
    assert report.recalibration_required is True
    assert "conformal_shift_undercoverage" in report.triggers
    assert "obs-f4-002" in report.affected_observation_ids


def test_canonical_ece_and_conformal_shift_covers_all_seven_aaca_families_f1_to_f7() -> None:
    """Garante cobertura 7/7 (F1..F7) com modos de não-conformidade canônicos no motor S3."""
    from arkhe_runtime.aaca_algorithm_card import AlgorithmFamily
    from arkhe_runtime.aaca_calibration_conformal import (
        ConformalCoverageReport,
        EceReport,
        NonconformityMode,
        evaluate_conformal_shift,
        evaluate_ece,
    )

    expected_modes: dict[AlgorithmFamily, NonconformityMode] = {
        AlgorithmFamily.F1_LINEAR: NonconformityMode.PROBABILITY_RESIDUAL,
        AlgorithmFamily.F2_INSTANCE_PROBABILISTIC: NonconformityMode.PROBABILITY_RESIDUAL,
        AlgorithmFamily.F3_TREES_ENSEMBLES: NonconformityMode.PROBABILITY_RESIDUAL,
        AlgorithmFamily.F4_MARGIN: NonconformityMode.PROBABILITY_RESIDUAL,
        AlgorithmFamily.F5_UNSUPERVISED_LATENT: NonconformityMode.LATENT_OOD_SCORE,
        AlgorithmFamily.F6_NEURAL: NonconformityMode.NEURAL_SOFTMAX_MARGIN,
        AlgorithmFamily.F7: NonconformityMode.RL_POLICY_SAFETY_MARGIN,
    }
    assert len(expected_modes) == 7

    for family, expected_mode in expected_modes.items():
        ece = evaluate_ece(
            confidences=(0.80,) * 20,
            outcomes=(True,) * 16 + (False,) * 4,
            spec=EceBinningSpec(num_bins=10, max_ece=0.10),
            family=family,
        )
        assert isinstance(ece, EceReport)
        assert ece.passed is True
        assert ece.family is family

        conf = evaluate_conformal_shift(
            calibration_scores=tuple(0.10 + 0.01 * (i % 10) for i in range(30)),
            eval_scores=tuple(0.11 + 0.01 * (i % 10) for i in range(30)),
            spec=ConformalShiftSpec(
                method=ConformalMethod.SPLIT,
                alpha=0.10,
                coverage_margin=0.05,
            ),
            baseline_scores=tuple(0.10 + 0.01 * (i % 10) for i in range(30)),
            family=family,
        )
        assert isinstance(conf, ConformalCoverageReport)
        assert conf.passed is True
        assert conf.family is family
        assert conf.nonconformity_mode is expected_mode


def test_evaluate_conformal_shift_rejects_none_mode_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão fail-closed sob python -O: `resolved_mode=None` ou inválido levanta ValueError."""
    from arkhe_runtime import aaca_calibration_conformal as cal_mod

    monkeypatch.setattr(cal_mod, "_resolve_nonconformity_mode", lambda *args, **kwargs: None)
    with pytest.raises(ValueError):
        cal_mod.evaluate_conformal_shift(
            calibration_scores=(0.10, 0.12, 0.14, 0.16, 0.18),
            eval_scores=(0.11, 0.13, 0.15, 0.17, 0.19),
            spec=ConformalShiftSpec(
                method=ConformalMethod.SPLIT,
                alpha=0.10,
                require_comparable_baseline=False,
            ),
        )


def test_evaluate_conformal_shift_rejects_none_resolved_mode_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sob `python3 -O`, `evaluate_conformal_shift` deve levantar `ValueError` se `resolved_mode` for None."""
    from arkhe_runtime import aaca_calibration_conformal

    monkeypatch.setattr(
        aaca_calibration_conformal,
        "_resolve_nonconformity_mode",
        lambda *args, **kwargs: None,
    )
    with pytest.raises(ValueError):
        aaca_calibration_conformal.evaluate_conformal_shift(
            calibration_scores=tuple(0.10 + 0.01 * (i % 10) for i in range(30)),
            eval_scores=tuple(0.11 + 0.01 * (i % 10) for i in range(30)),
            spec=ConformalShiftSpec(
                method=ConformalMethod.SPLIT,
                alpha=0.10,
                coverage_margin=0.05,
            ),
            baseline_scores=tuple(0.10 + 0.01 * (i % 10) for i in range(30)),
        )
