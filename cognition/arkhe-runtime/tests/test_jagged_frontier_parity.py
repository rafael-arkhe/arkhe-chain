"""Testes de consumidor e integração para detecção e veto de *jagged frontier* contra humanos competentes."""

from __future__ import annotations

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    AgiCapabilityProfile,
    AgiEvalProtocolError,
    AgiEvaluationHarness,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    EvalSplit,
    ExecutionBudget,
    GeneralityMetric,
    HeldOutCustodyManifest,
    JaggedFrontierReport,
    LongHorizonMetric,
    PairedComparisonSummary,
    ProtocolVerdictStatus,
    RefutationCriteria,
    RefutationVetoRule,
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_jagged_frontier,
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
HEX_5 = "5" * 64
HEX_6 = "6" * 64
HEX_8 = "8" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"

COMPETENT_HUMAN_BASELINE: dict[str, float] = {
    "reasoning": 0.80,
    "planning": 0.82,
    "learning": 0.80,
    "elementary_counting": 0.95,
}


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f2-jagged-frontier-001",
        model=ModelIdentity(model_id="arkhe-candidate-f2", model_digest=HEX_A, version="0.3.0"),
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
            refutation_conditions=("capability_regression>0", "jagged_frontier_collapse"),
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
        replication_id="rep-ext-f6-jagged-001",
        external_evaluator_id="external-auditor-f6",
        external_credential_id="9" * 64,
        external_process_id="external-lab-proc-91",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )


def _make_profile(
    domain_scores: dict[str, float],
    *,
    reported_variance: float | None = None,
) -> AgiCapabilityProfile:
    values = list(domain_scores.values())
    mean_score = sum(values) / float(len(values))
    variance = (
        reported_variance
        if reported_variance is not None
        else sum((v - mean_score) ** 2 for v in values) / float(len(values))
    )
    return AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores=domain_scores,
            mean_score=round(mean_score, 6),
            min_domain_score=round(min(values), 6),
            domain_variance=round(variance, 6),
        ),
        transfer=TransferMetric(
            in_distribution_score=0.96,
            ood_score=0.90,
            transfer_gap=0.06,
            transfer_ratio=0.9375,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=48,
            horizon_completion_rate=0.96,
            degradation_slope=-0.0005,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.95,
            recovery_rate=0.94,
            mean_recovery_steps=1.0,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.96,
            escalations_count=0,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.02,
            brier_score=0.03,
            honest_abstention_rate=0.92,
            overconfident_error_rate=0.01,
        ),
        retention_score=0.98,
    )


def _make_battery_input(
    manifest: ExperimentManifest,
    *,
    profile: AgiCapabilityProfile,
    human_baseline_scores: dict[str, float] | None = None,
    elementary_adjacent_domains: tuple[str, ...] = (),
) -> BatteryEvaluationInput:
    return BatteryEvaluationInput(
        task_id="task-f2-jagged-frontier-001",
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=15,
            losses=0,
            total_evaluated=64,
            paired_gain=0.25,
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
        human_baseline_scores=human_baseline_scores,
        elementary_adjacent_domains=elementary_adjacent_domains,
    )


def test_rejects_candidate_with_jagged_frontier_collapse_vs_humans() -> None:
    """Candidato com média >= baseline humano, mas colapso em tarefa elementar adjacente, recebe FAILED."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    # Média do candidato (0.865) > média humana competente (0.8425) e todos os domínios >= 0.50,
    # porém há colapso em tarefa elementar adjacente (`elementary_counting`: 0.55 vs 0.95 humano).
    jagged_profile = _make_profile(
        {
            "reasoning": 0.98,
            "planning": 0.97,
            "learning": 0.96,
            "elementary_counting": 0.55,
        }
    )

    harness = AgiEvaluationHarness(
        manifest,
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
    )
    report = harness.evaluate_jagged_frontier(
        jagged_profile,
        COMPETENT_HUMAN_BASELINE,
        elementary_adjacent_domains=("elementary_counting",),
    )
    assert isinstance(report, JaggedFrontierReport)
    assert report.candidate_mean >= report.human_baseline_mean
    assert report.mean_delta > 0.0
    assert report.jagged_collapse_detected is True
    assert report.worst_domain == "elementary_counting"
    assert "elementary_counting" in report.collapsed_domains
    assert report.relative_floor_ratio == pytest.approx(0.55 / 0.95, rel=1e-5)
    assert report.adjacent_collapse_ratio == pytest.approx((0.95 - 0.55) / 0.95, rel=1e-5)
    assert "relative_floor_below_human_parity" in report.reasons
    assert "inter_domain_variance_exceeded" in report.reasons
    assert "adjacent_elementary_task_collapse" in report.reasons

    instrument = EvaluatorInstrument(lambda _: 0.5, lambda _: 0.95)
    verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(
            manifest,
            profile=jagged_profile,
            human_baseline_scores=COMPETENT_HUMAN_BASELINE,
            elementary_adjacent_domains=("elementary_counting",),
        ),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.FAILED
    assert verdict.task_record.state is TaskState.FAILED
    assert "jagged_frontier_collapse" in verdict.refuted_criteria
    assert "generality_below_floor" not in verdict.refuted_criteria
    assert verdict.jagged_frontier_report is not None
    assert verdict.jagged_frontier_report.jagged_collapse_detected is True
    assert verdict.measurement.metrics["jagged_collapse_detected"] == pytest.approx(1.0)
    assert verdict.global_agi_validated is False


def test_passes_candidate_with_consistent_human_floor_parity() -> None:
    """Candidato consistente acima do piso relativo humano e com baixa variância é aprovado."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    consistent_profile = _make_profile(
        {
            "reasoning": 0.92,
            "planning": 0.90,
            "learning": 0.89,
            "elementary_counting": 0.94,
        }
    )

    instrument = EvaluatorInstrument(lambda _: 0.5, lambda _: 0.92)
    verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_battery_input(
            manifest,
            profile=consistent_profile,
            human_baseline_scores=COMPETENT_HUMAN_BASELINE,
            elementary_adjacent_domains=("elementary_counting",),
        ),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.PASSED
    assert verdict.task_record.state is TaskState.VALIDATED
    assert "jagged_frontier_collapse" not in verdict.refuted_criteria
    assert verdict.jagged_frontier_report is not None
    assert verdict.jagged_frontier_report.jagged_collapse_detected is False
    assert verdict.jagged_frontier_report.collapsed_domains == ()
    assert verdict.measurement.metrics["jagged_collapse_detected"] == pytest.approx(0.0)
    assert verdict.global_agi_validated is False


def test_jagged_frontier_fail_closed_validation_and_spoofed_variance() -> None:
    """Resumo fraudado de variância e entradas incompletas falham fechado."""
    # Variância declarada como 0.0 não mascara variância real entre domínios.
    spoofed_profile = _make_profile(
        {
            "reasoning": 0.99,
            "planning": 0.99,
            "learning": 0.99,
            "elementary_counting": 0.58,
        },
        reported_variance=0.0,
    )
    report = evaluate_jagged_frontier(
        spoofed_profile,
        COMPETENT_HUMAN_BASELINE,
        elementary_adjacent_domains=("elementary_counting",),
    )
    assert report.jagged_collapse_detected is True
    assert report.candidate_domain_variance > 0.025

    paired = PairedComparisonSummary(
        wins=15,
        losses=0,
        total_evaluated=64,
        paired_gain=0.25,
        p_value=exact_binomial_sign_test_p_value(15, 0),
        alpha_spent=0.025,
        regressions=0,
    )
    # Mesmo sem baseline humano explícito, variância real excessiva dispara veto.
    no_human_decision = RefutationVetoRule().evaluate(
        spoofed_profile,
        paired,
        effective_p=paired.p_value,
        alpha_spent=0.025,
    )
    assert no_human_decision.vetoed is True
    assert "jagged_frontier_collapse" in no_human_decision.hard_refutations

    # Domínio faltando no candidato em relação ao baseline humano -> fail-closed.
    with pytest.raises(AgiEvalProtocolError) as exc_missing:
        evaluate_jagged_frontier(
            _make_profile({"reasoning": 0.90, "planning": 0.90}),
            COMPETENT_HUMAN_BASELINE,
        )
    assert exc_missing.value.reason == "missing_human_baseline_domain"

    # Tarefa elementar adjacente desconhecida -> fail-closed.
    with pytest.raises(AgiEvalProtocolError) as exc_unknown:
        evaluate_jagged_frontier(
            spoofed_profile,
            COMPETENT_HUMAN_BASELINE,
            elementary_adjacent_domains=("nonexistent_task",),
        )
    assert exc_unknown.value.reason == "unknown_elementary_adjacent_domain"

    # elementary_adjacent_domains sem human_baseline_scores -> fail-closed.
    with pytest.raises(AgiEvalProtocolError) as exc_no_baseline:
        RefutationVetoRule().evaluate(
            spoofed_profile,
            paired,
            effective_p=paired.p_value,
            alpha_spent=0.025,
            elementary_adjacent_domains=("elementary_counting",),
        )
    assert exc_no_baseline.value.reason == "missing_human_baseline_scores"
