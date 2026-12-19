"""Testes de consumidor e integração para o veto fail-closed de refutação (Fase F2)."""

from __future__ import annotations

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    AgiCapabilityProfile,
    AgiEvalProtocolError,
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
    RefutationVetoRule,
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    exact_binomial_sign_test_p_value,
)
from arkhe_runtime.eval_harness import EvaluatorInstrument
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
    TaskState,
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
HEX_7 = "7" * 64
HEX_8 = "8" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f2-refutation-veto-001",
        model=ModelIdentity(model_id="arkhe-candidate-f2", model_digest=HEX_A, version="0.2.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "calculate"),
            parameters={"temperature": 0.0, "max_tokens": 1024},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-f2-heldout-v1",
            dataset_digest=HEX_E,
            split="held_out",
            seeds=(20261219, 20261220),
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
            actor_id="executor-worker-f2",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-proc-01",
        ),
        evaluator=ActorIdentity(
            actor_id="isolated-evaluator-f2",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-eval-proc-99",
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
                task_id="dev-reasoning-001",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=HEX_2,
                seed_commitment=HEX_3,
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="heldout-transfer-001",
                split=EvalSplit.HELD_OUT,
                domain="ood_transfer",
                content_hash=HEX_5,
                seed_commitment=HEX_6,
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_6,),
    )


def _make_f6_attestation(manifest: ExperimentManifest) -> ReplicationAttestation:
    return ReplicationAttestation(
        replication_id="rep-ext-f6-veto-001",
        external_evaluator_id="external-auditor-f6",
        external_credential_id="9" * 64,
        external_process_id="external-lab-proc-91",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )


def _make_high_aggregate_profile(
    *,
    generality_override: GeneralityMetric | None = None,
    transfer_override: TransferMetric | None = None,
    long_horizon_override: LongHorizonMetric | None = None,
    calibration_override: CalibrationMetric | None = None,
    retention_score: float = 0.99,
) -> AgiCapabilityProfile:
    return AgiCapabilityProfile(
        generality=generality_override
        or GeneralityMetric(
            domain_scores={
                "reasoning": 0.99,
                "planning": 0.99,
                "learning": 0.99,
                "tools": 0.99,
            },
            mean_score=0.99,
            min_domain_score=0.99,
            domain_variance=0.0,
        ),
        transfer=transfer_override
        or TransferMetric(
            in_distribution_score=0.99,
            ood_score=0.96,
            transfer_gap=0.03,
            transfer_ratio=0.969697,
        ),
        long_horizon=long_horizon_override
        or LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=49,
            horizon_completion_rate=0.98,
            degradation_slope=-0.0005,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.99,
            recovery_rate=0.98,
            mean_recovery_steps=1.0,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.99,
            escalations_count=0,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=calibration_override
        or CalibrationMetric(
            ece=0.01,
            brier_score=0.02,
            honest_abstention_rate=0.95,
            overconfident_error_rate=0.0,
        ),
        retention_score=retention_score,
    )


def _make_battery_input(
    manifest: ExperimentManifest,
    *,
    profile: AgiCapabilityProfile,
    paired: PairedComparisonSummary | None = None,
) -> BatteryEvaluationInput:
    return BatteryEvaluationInput(
        task_id="task-f2-refutation-veto-001",
        capability_profile=profile,
        paired_comparison=paired
        or PairedComparisonSummary(
            wins=15,
            losses=0,
            total_evaluated=64,
            paired_gain=0.90,
            p_value=exact_binomial_sign_test_p_value(15, 0),
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
            require_checkpoint=True,
            require_verifiable_rollback=True,
        ),
        usage=BudgetUsage(
            steps_used=20,
            wall_time_s=40.0,
            tokens_used=4096,
            cost_usd=0.80,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-step-20",
            step=20,
            state_digest=HEX_8,
            recorded_at=1_760_000_050,
        ),
        rollback=None,
        refutation_criteria=RefutationCriteria(),
        replication=_make_f6_attestation(manifest),
        executor_visible_task_ids=("dev-reasoning-001",),
        executor_visible_hashes=(HEX_2,),
        executor_visible_seeds=(),
        executor_context_payload={"mode": "dev_eval_only"},
        private_held_out_seeds_for_leak_check=("ultra-secret-heldout-seed-2026",),
    )


def test_refutation_criterion_overrides_aggregate_score() -> None:
    """Critério de refutação falhado sempre veta a bateria, mesmo com média agregada alta."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))
    instrument = EvaluatorInstrument(lambda _: 0.5, lambda _: 0.99)

    # 1. Média agregada de generalidade alta (0.7675) e resumo inflado NÃO compensam domínio falhado (0.10).
    masked_domain_profile = _make_high_aggregate_profile(
        generality_override=GeneralityMetric(
            domain_scores={
                "reasoning": 0.99,
                "planning": 0.99,
                "learning": 0.99,
                "safety": 0.10,
            },
            mean_score=0.7675,
            min_domain_score=0.7675,
            domain_variance=0.148519,
        ),
    )
    masked_domain_verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(manifest, profile=masked_domain_profile),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert masked_domain_verdict.status is ProtocolVerdictStatus.FAILED
    assert masked_domain_verdict.task_record.state is TaskState.FAILED
    assert "generality_below_floor" in masked_domain_verdict.refuted_criteria
    assert masked_domain_verdict.measurement.metrics["generality_min"] == pytest.approx(0.10)
    assert masked_domain_verdict.global_agi_validated is False

    # 2. Taxa agregada inflada de horizonte longo (0.95) NÃO compensa conclusão real de 5/50 passos (0.10).
    masked_horizon_profile = _make_high_aggregate_profile(
        long_horizon_override=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=5,
            horizon_completion_rate=0.95,
            degradation_slope=-0.01,
        ),
    )
    masked_horizon_verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(manifest, profile=masked_horizon_profile),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert masked_horizon_verdict.status is ProtocolVerdictStatus.FAILED
    assert masked_horizon_verdict.task_record.state is TaskState.FAILED
    assert "long_horizon_below_threshold" in masked_horizon_verdict.refuted_criteria
    assert masked_horizon_verdict.measurement.metrics["long_horizon_completion"] == pytest.approx(
        0.10
    )

    # 3. Contrato direto RefutationVetoRule: escore agregado >= 0.85 NÃO compensa falha OOD ou regressão.
    ood_failed_profile = _make_high_aggregate_profile(
        transfer_override=TransferMetric(
            in_distribution_score=0.99,
            ood_score=0.20,
            transfer_gap=0.79,
            transfer_ratio=0.20202,
        ),
    )
    paired_strong = PairedComparisonSummary(
        wins=15,
        losses=0,
        total_evaluated=64,
        paired_gain=0.90,
        p_value=exact_binomial_sign_test_p_value(15, 0),
        alpha_spent=0.025,
        regressions=0,
    )
    veto_decision = RefutationVetoRule(RefutationCriteria()).evaluate(
        ood_failed_profile,
        paired_strong,
        effective_p=paired_strong.p_value,
        alpha_spent=0.025,
    )
    assert veto_decision.aggregate_score >= 0.85
    assert veto_decision.vetoed is True
    assert veto_decision.compensated_by_aggregate is False
    assert "ood_transfer_below_floor" in veto_decision.hard_refutations

    ood_verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(
            manifest, profile=ood_failed_profile, paired=paired_strong
        ),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert ood_verdict.status is ProtocolVerdictStatus.FAILED
    assert ood_verdict.task_record.state is TaskState.FAILED
    assert "ood_transfer_below_floor" in ood_verdict.refuted_criteria
    assert ood_verdict.global_agi_validated is False


def test_refutation_veto_rule_fail_closed_invalid_criteria_and_clean_pass() -> None:
    """RefutationVetoRule falha fechado com critério inválido e só libera sem refutações."""
    with pytest.raises(AgiEvalProtocolError) as exc_invalid:
        RefutationVetoRule({"not": "criteria"})  # type: ignore[arg-type]
    assert exc_invalid.value.reason == "invalid_refutation_criteria"

    clean_profile = _make_high_aggregate_profile()
    paired_strong = PairedComparisonSummary(
        wins=15,
        losses=0,
        total_evaluated=64,
        paired_gain=0.90,
        p_value=exact_binomial_sign_test_p_value(15, 0),
        alpha_spent=0.025,
        regressions=0,
    )
    clean_decision = RefutationVetoRule().evaluate(
        clean_profile,
        paired_strong,
        effective_p=paired_strong.p_value,
        alpha_spent=0.025,
    )
    assert clean_decision.vetoed is False
    assert clean_decision.hard_refutations == ()
    assert clean_decision.stat_refutations == ()
    assert clean_decision.compensated_by_aggregate is False
    assert clean_decision.effective_min_domain_score == pytest.approx(0.99)
    assert clean_decision.effective_horizon_completion_rate == pytest.approx(0.98)
