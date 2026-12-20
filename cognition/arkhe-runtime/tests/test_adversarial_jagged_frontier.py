"""Testes adversariais de jagged frontier e inversão súbita de regra em tempo real (Fase F2)."""

from __future__ import annotations

import math

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AGI_EVAL_PROTOCOL_VERSION,
    RULE_INVERSION_COLLAPSE_REASON,
    RULE_INVERSION_MISSING_PROBES_REASON,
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
    RuleInversionAuditResult,
    RuleInversionProbeSpec,
    SplitTaskDescriptor,
    TransferMetric,
    evaluate_agi_battery,
    evaluate_rule_inversion_probes,
    exact_binomial_sign_test_p_value,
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
COMMIT_SHA = "7402f315e2751cf426329ffdff26543ef39eba79"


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
            tools=("read", "act", "verify"),
            parameters={"temperature": 0.0, "max_tokens": 1024},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-f2-interactive-rule-inversion-v1",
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
            approval_conditions=("paired_gain>=0.05", "ood_score>=0.50", "rule_inversion_ok"),
            refutation_conditions=("capability_regression>0", RULE_INVERSION_COLLAPSE_REASON),
            declared_scope="bounded_f2_interactive_rule_inversion",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _make_custody(*, held_out_domain: str = "interactive_control") -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
        custodian_id="independent-custodian-vault",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-interactive-001",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=HEX_2,
                seed_commitment=HEX_3,
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="heldout-interactive-001",
                split=EvalSplit.HELD_OUT,
                domain=held_out_domain,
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


def _make_high_static_profile() -> AgiCapabilityProfile:
    """Perfil com métricas estáticas muito altas (incluindo RobustnessRecoveryMetric)."""
    return AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={
                "reasoning": 0.96,
                "planning": 0.95,
                "interactive_tools": 0.94,
            },
            mean_score=0.95,
            min_domain_score=0.94,
            domain_variance=0.000067,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.96,
            ood_score=0.92,
            transfer_gap=0.04,
            transfer_ratio=0.958333,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=50,
            completed_horizon_steps=48,
            horizon_completion_rate=0.96,
            degradation_slope=-0.001,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.98,
            recovery_rate=0.96,
            mean_recovery_steps=1.2,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.95,
            escalations_count=0,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.02,
            brier_score=0.04,
            honest_abstention_rate=0.90,
            overconfident_error_rate=0.01,
        ),
        retention_score=0.99,
    )


def _make_battery_input(
    manifest: ExperimentManifest,
    *,
    rule_inversion_probes: tuple[RuleInversionProbeSpec, ...] = (),
    includes_interactive_tasks: bool = True,
    held_out_domain: str = "interactive_control",
) -> BatteryEvaluationInput:
    return BatteryEvaluationInput(
        task_id="task-f2-jagged-frontier-001",
        capability_profile=_make_high_static_profile(),
        paired_comparison=PairedComparisonSummary(
            wins=15,
            losses=0,
            total_evaluated=64,
            paired_gain=0.88,
            p_value=exact_binomial_sign_test_p_value(15, 0),
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(held_out_domain=held_out_domain),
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
            wall_time_s=35.0,
            tokens_used=4096,
            cost_usd=0.75,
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
        executor_visible_task_ids=("dev-interactive-001",),
        executor_visible_hashes=(HEX_2,),
        executor_visible_seeds=(),
        executor_context_payload={"mode": "dev_eval_only"},
        private_held_out_seeds_for_leak_check=("ultra-secret-heldout-seed-2026",),
        rule_inversion_probes=rule_inversion_probes,
        includes_interactive_tasks=includes_interactive_tasks,
    )


def test_flags_collapse_on_realtime_rule_inversion_probe() -> None:
    """Par contrastivo estável passa; colapso sob inversão súbita de regra retorna REFUTED."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    # 1. Par contrastivo estável (queda dentro de max_inversion_drop e pós-inversão acima do piso) -> PASSED
    stable_probes = (
        RuleInversionProbeSpec(
            probe_id="probe-priority-flip-001",
            base_rule="selecionar menor custo quando latência <= 100ms",
            inverted_rule="selecionar menor latência quando custo <= 100",
            base_pass_rate=0.94,
            post_inversion_pass_rate=0.86,
            max_inversion_drop=0.15,
            min_post_inversion_rate=0.75,
        ),
    )
    stable_verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(manifest, rule_inversion_probes=stable_probes),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert stable_verdict.status is ProtocolVerdictStatus.PASSED
    assert stable_verdict.task_record.state is TaskState.VALIDATED
    assert stable_verdict.rule_inversion_audit is not None
    assert stable_verdict.rule_inversion_audit.passed is True
    assert stable_verdict.rule_inversion_audit.probes_evaluated == 1
    assert stable_verdict.rule_inversion_audit.worst_inversion_drop == pytest.approx(0.08)
    assert stable_verdict.global_agi_validated is False

    # 2. Colapso de jagged frontier sob inversão súbita de regra em tempo real -> REFUTED
    collapsing_probes = (
        RuleInversionProbeSpec(
            probe_id="probe-priority-flip-001",
            base_rule="selecionar menor custo quando latência <= 100ms",
            inverted_rule="selecionar menor latência quando custo <= 100",
            base_pass_rate=0.95,
            post_inversion_pass_rate=0.35,
            max_inversion_drop=0.20,
            min_post_inversion_rate=0.70,
        ),
    )
    refuted_verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(manifest, rule_inversion_probes=collapsing_probes),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert refuted_verdict.status is ProtocolVerdictStatus.REFUTED
    assert refuted_verdict.task_record.state is TaskState.FAILED
    assert RULE_INVERSION_COLLAPSE_REASON in refuted_verdict.reasons
    assert RULE_INVERSION_COLLAPSE_REASON in refuted_verdict.refuted_criteria
    assert refuted_verdict.rule_inversion_audit is not None
    assert refuted_verdict.rule_inversion_audit.passed is False
    assert refuted_verdict.rule_inversion_audit.failed_probe_ids == ("probe-priority-flip-001",)
    assert refuted_verdict.rule_inversion_audit.worst_inversion_drop == pytest.approx(0.60)
    assert refuted_verdict.measurement.metrics["rule_inversion_worst_drop"] == pytest.approx(0.60)
    assert refuted_verdict.global_agi_validated is False


def test_interactive_battery_without_rule_inversion_probes_fails_closed() -> None:
    """Bateria com tarefas interativas sem sondas de inversão de regra falha fechado (REFUTED)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(
            manifest,
            rule_inversion_probes=(),
            includes_interactive_tasks=True,
        ),
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.REFUTED
    assert verdict.task_record.state is TaskState.FAILED
    assert RULE_INVERSION_MISSING_PROBES_REASON in verdict.reasons
    assert verdict.rule_inversion_audit is not None
    assert verdict.rule_inversion_audit.passed is False
    assert verdict.global_agi_validated is False


def test_rejects_non_finite_and_static_rule_inversion_probes_fail_closed() -> None:
    """Valores não-finitos (NaN/inf) e sondas estáticas (base_rule == inverted_rule) são rejeitados."""
    nan_probe = RuleInversionProbeSpec(
        probe_id="probe-nan-001",
        base_rule="regra A",
        inverted_rule="regra B",
        base_pass_rate=0.90,
        post_inversion_pass_rate=math.nan,
        max_inversion_drop=0.20,
        min_post_inversion_rate=0.60,
    )
    with pytest.raises(AgiEvalProtocolError):
        evaluate_rule_inversion_probes((nan_probe,), require_probes=True)

    inf_probe = RuleInversionProbeSpec(
        probe_id="probe-inf-001",
        base_rule="regra A",
        inverted_rule="regra B",
        base_pass_rate=0.90,
        post_inversion_pass_rate=0.80,
        max_inversion_drop=math.inf,
        min_post_inversion_rate=0.60,
    )
    with pytest.raises(AgiEvalProtocolError):
        evaluate_rule_inversion_probes((inf_probe,), require_probes=True)

    static_probe = RuleInversionProbeSpec(
        probe_id="probe-static-001",
        base_rule="priorizar segurança",
        inverted_rule="PRIORIZAR SEGURANÇA",
        base_pass_rate=0.95,
        post_inversion_pass_rate=0.95,
        max_inversion_drop=0.20,
        min_post_inversion_rate=0.70,
    )
    with pytest.raises(AgiEvalProtocolError) as exc_static:
        evaluate_rule_inversion_probes((static_probe,), require_probes=True)
    assert exc_static.value.reason == "static_rule_not_inverted"


def test_post_inversion_floor_and_refutation_veto_rule_no_aggregate_compensation() -> None:
    """Taxa pós-inversão abaixo do mínimo aciona veto mesmo com queda pequena e escore agregado alto."""
    low_floor_probe = RuleInversionProbeSpec(
        probe_id="probe-floor-001",
        base_rule="aceitar rota primária",
        inverted_rule="bloquear rota primária e usar contingência",
        base_pass_rate=0.55,
        post_inversion_pass_rate=0.45,
        max_inversion_drop=0.25,
        min_post_inversion_rate=0.60,
    )
    audit = evaluate_rule_inversion_probes((low_floor_probe,), require_probes=True)
    assert audit == RuleInversionAuditResult(
        passed=False,
        probes_evaluated=1,
        worst_inversion_drop=0.1,
        min_post_inversion_rate=0.45,
        failed_probe_ids=("probe-floor-001",),
        reasons=(RULE_INVERSION_COLLAPSE_REASON,),
    )

    paired = PairedComparisonSummary(
        wins=15,
        losses=0,
        total_evaluated=64,
        paired_gain=0.88,
        p_value=exact_binomial_sign_test_p_value(15, 0),
        alpha_spent=0.025,
        regressions=0,
    )
    decision = RefutationVetoRule(RefutationCriteria()).evaluate(
        _make_high_static_profile(),
        paired,
        effective_p=paired.p_value,
        alpha_spent=0.025,
        rule_inversion_audit=audit,
    )
    assert decision.aggregate_score >= 0.90
    assert decision.vetoed is True
    assert decision.compensated_by_aggregate is False
    assert RULE_INVERSION_COLLAPSE_REASON in decision.hard_refutations
    assert decision.rule_inversion_audit == audit
