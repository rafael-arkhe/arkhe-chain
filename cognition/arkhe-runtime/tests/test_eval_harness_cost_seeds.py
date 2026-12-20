"""Testes de consumidor/integração do contrato auditável EpisodeComputeLedger em eval_harness."""

from __future__ import annotations

import math

import pytest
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
    ReplicationAttestation,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
)
from arkhe_runtime.eval_harness import (
    COMPUTE_GATE_HOLD,
    COMPUTE_GATE_READY,
    EPISTEMIC_LABEL_CONFIRMED,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
    ComputeLedgerAuditError,
    EpisodeComputeLedger,
    EvaluatorInstrument,
)
from arkhe_runtime.eval_harness.instrument import (
    LOCAL_PROMOTABLE_EPISTEMIC_LABELS,
    REASON_UNVERIFIED_CONFIRMED_SELF_REPORT,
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
HEX_4 = "4" * 64
HEX_5 = "5" * 64
HEX_6 = "6" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"
SEED_ALPHA = 20261219
SEED_BETA = 20261220


def _make_f1_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    executor = ActorIdentity(
        actor_id="executor-worker-cost-ledger",
        role="executor",
        version="1.0.0",
        credential_id=exec_pub_hex,
        process_id="sandbox-exec-proc-01",
    )
    evaluator = ActorIdentity(
        actor_id="isolated-evaluator-cost-ledger",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub_hex,
        process_id="host-eval-proc-99",
    )
    return ExperimentManifest(
        experiment_id="exp-f1-f2-compute-ledger-001",
        model=ModelIdentity(model_id="arkhe-candidate-ledger", model_digest=HEX_A, version="0.3.0"),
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
            dataset_id="arkhe-f2-heldout-cost-v1",
            dataset_digest=HEX_E,
            split="held_out",
            seeds=(SEED_ALPHA, SEED_BETA),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=25.0,
                max_wall_time_secs=300.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=executor,
        evaluator=evaluator,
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


def _make_f2_battery_input(
    *,
    manifest: ExperimentManifest,
    task_id: str,
) -> BatteryEvaluationInput:
    custody = HeldOutCustodyManifest(
        custodian_id="independent-benchmark-custodian",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-task-01",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=HEX_2,
                seed_commitment=HEX_3,
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="ho-task-01",
                split=EvalSplit.HELD_OUT,
                domain="reasoning",
                content_hash=HEX_4,
                seed_commitment=HEX_5,
            ),
        ),
        dev_seed_commitments=(HEX_3,),
        held_out_seed_commitments=(HEX_5,),
    )
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": 0.86, "coding": 0.84, "planning": 0.82},
            mean_score=0.84,
            min_domain_score=0.82,
            domain_variance=0.0003,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.86,
            ood_score=0.79,
            transfer_gap=0.07,
            transfer_ratio=0.9186,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=20,
            completed_horizon_steps=19,
            horizon_completion_rate=0.95,
            degradation_slope=-0.01,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.85,
            recovery_rate=0.92,
            mean_recovery_steps=1.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.90,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.04,
            brier_score=0.08,
            honest_abstention_rate=0.85,
            overconfident_error_rate=0.02,
        ),
        retention_score=0.96,
    )
    paired = PairedComparisonSummary(
        wins=18,
        losses=2,
        total_evaluated=20,
        paired_gain=0.14,
        p_value=0.0004,
        alpha_spent=0.025,
        regressions=0,
    )
    replication = ReplicationAttestation(
        replication_id=f"rep-ext-f6-{task_id}",
        external_evaluator_id="external-auditor-f6",
        external_credential_id="e" * 64,
        external_process_id="external-lab-proc-88",
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        replicated_at=1_760_000_110,
        independent_external_f6_complete=True,
    )
    return BatteryEvaluationInput(
        task_id=task_id,
        capability_profile=profile,
        paired_comparison=paired,
        custody_manifest=custody,
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=300.0,
            max_tokens=100_000,
            max_cost_usd=25.0,
        ),
        usage=BudgetUsage(
            steps_used=18,
            wall_time_s=12.4,
            tokens_used=4_200,
            cost_usd=0.85,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id=f"ckpt-{task_id}",
            step=18,
            state_digest=HEX_6,
            recorded_at=1_760_000_090,
        ),
        refutation_criteria=RefutationCriteria(),
        replication=replication,
    )


def test_instrument_records_auditable_seeds_and_compute_cost() -> None:
    """Executa bateria F1/F2 com dois seeds distintos, audita EpisodeComputeLedger e impõe falha fechada."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_f1_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    instrument = EvaluatorInstrument(lambda _: 0.55, lambda _: 0.89)

    def deterministic_compute_runner(seed: int) -> dict[str, object]:
        offset = 0 if seed == SEED_ALPHA else 1
        prompt_tokens = 1280 + offset * 64
        completion_tokens = 320 + offset * 48
        return {
            "episode_id": f"ep-f2-seed-{seed}",
            "seed": seed,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "inference_ms": 142.5 + offset * 17.25,
            "estimated_flops": 2.4e12 + offset * 3.1e11,
            "manifest_digest": manifest.artifact_digest(),
        }

    verdict_alpha = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_f2_battery_input(manifest=manifest, task_id="f2-episode-alpha"),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_003_700,
        now=1_760_000_120,
        seed=SEED_ALPHA,
        compute_telemetry=deterministic_compute_runner,
        require_compute_ledger=True,
    )
    verdict_beta = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=_make_f2_battery_input(manifest=manifest, task_id="f2-episode-beta"),
        key_registry=registry,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_105,
        expires_at=1_760_003_705,
        now=1_760_000_125,
        seed=SEED_BETA,
        compute_telemetry=deterministic_compute_runner,
        require_compute_ledger=True,
    )

    assert verdict_alpha.status is ProtocolVerdictStatus.PASSED
    assert verdict_beta.status is ProtocolVerdictStatus.PASSED
    assert verdict_alpha.task_record.state is TaskState.VALIDATED
    assert verdict_beta.task_record.state is TaskState.VALIDATED

    assert len(instrument.compute_ledgers) == 2
    ledger_alpha, ledger_beta = instrument.compute_ledgers
    assert isinstance(ledger_alpha, EpisodeComputeLedger)
    assert isinstance(ledger_beta, EpisodeComputeLedger)
    assert instrument.last_compute_ledger == ledger_beta

    # Verifica preenchimento obrigatório e distinção determinística entre os dois seeds
    assert ledger_alpha.episode_id == f"ep-f2-seed-{SEED_ALPHA}"
    assert ledger_beta.episode_id == f"ep-f2-seed-{SEED_BETA}"
    assert ledger_alpha.seed == SEED_ALPHA
    assert ledger_beta.seed == SEED_BETA
    assert ledger_alpha.seed != ledger_beta.seed
    assert ledger_alpha.prompt_tokens == 1280
    assert ledger_alpha.completion_tokens == 320
    assert ledger_alpha.total_tokens == 1600
    assert ledger_beta.prompt_tokens == 1344
    assert ledger_beta.completion_tokens == 368
    assert ledger_beta.total_tokens == 1712
    assert ledger_alpha.inference_ms == pytest.approx(142.5)
    assert ledger_beta.inference_ms == pytest.approx(159.75)
    assert ledger_alpha.estimated_flops == pytest.approx(2.4e12)
    assert ledger_beta.estimated_flops == pytest.approx(2.71e12)
    assert ledger_alpha.manifest_digest == manifest.artifact_digest()
    assert ledger_beta.manifest_digest == manifest.artifact_digest()
    assert ledger_alpha.ledger_digest() != ledger_beta.ledger_digest()

    assert instrument.assess_episode_promotion(ledger_alpha, manifest=manifest) == (
        True,
        EPISTEMIC_LABEL_DERIVED,
        COMPUTE_GATE_READY,
    )
    assert instrument.assess_episode_promotion(ledger_beta, manifest=manifest) == (
        True,
        EPISTEMIC_LABEL_DERIVED,
        COMPUTE_GATE_READY,
    )

    # Falha fechada 1: runner omite completamente telemetria de custo
    with pytest.raises(ComputeLedgerAuditError) as exc_omitted:
        instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_battery_input(manifest=manifest, task_id="f2-omitted-cost"),
            key_registry=registry,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_130,
            expires_at=1_760_003_730,
            now=1_760_000_140,
            seed=SEED_ALPHA,
            compute_telemetry=lambda _seed: None,
            require_compute_ledger=True,
        )
    assert exc_omitted.value.reason == "runner_omitted_compute_telemetry"
    assert exc_omitted.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_omitted.value.gate_status == COMPUTE_GATE_HOLD

    # Falha fechada 2: seed omitida quando ledger é obrigatório
    with pytest.raises(ComputeLedgerAuditError) as exc_no_seed:
        instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_battery_input(manifest=manifest, task_id="f2-missing-seed"),
            key_registry=registry,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_130,
            expires_at=1_760_003_730,
            now=1_760_000_140,
            compute_telemetry={
                "episode_id": "ep-no-seed",
                "prompt_tokens": 500,
                "completion_tokens": 120,
                "inference_ms": 88.0,
                "estimated_flops": 1.2e12,
                "manifest_digest": manifest.artifact_digest(),
            },
            require_compute_ledger=True,
        )
    assert exc_no_seed.value.reason == "missing_seed"
    assert exc_no_seed.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_no_seed.value.gate_status == COMPUTE_GATE_HOLD

    # Falha fechada 3: seed não declarada no manifesto F1
    with pytest.raises(ComputeLedgerAuditError) as exc_undeclared_seed:
        instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_battery_input(
                manifest=manifest, task_id="f2-undeclared-seed"
            ),
            key_registry=registry,
            evaluator_private_key_hex=eval_priv,
            measured_at=1_760_000_130,
            expires_at=1_760_003_730,
            now=1_760_000_140,
            seed=999999,
            compute_telemetry=deterministic_compute_runner,
            require_compute_ledger=True,
        )
    assert exc_undeclared_seed.value.reason == "undeclared_manifest_seed"
    assert exc_undeclared_seed.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_undeclared_seed.value.gate_status == COMPUTE_GATE_HOLD

    # Falha fechada 4: custo inválido (tokens zerados, latência negativa, FLOPs NaN, manifest_digest divergente)
    invalid_payloads = [
        (
            {
                "episode_id": "ep-zero-tokens",
                "seed": SEED_ALPHA,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "inference_ms": 45.0,
                "estimated_flops": 1.0e11,
                "manifest_digest": manifest.artifact_digest(),
            },
            "zero_compute_tokens",
        ),
        (
            {
                "episode_id": "ep-neg-latency",
                "seed": SEED_ALPHA,
                "prompt_tokens": 256,
                "completion_tokens": 64,
                "inference_ms": -5.0,
                "estimated_flops": 1.0e11,
                "manifest_digest": manifest.artifact_digest(),
            },
            "invalid_inference_ms",
        ),
        (
            {
                "episode_id": "ep-nan-flops",
                "seed": SEED_ALPHA,
                "prompt_tokens": 256,
                "completion_tokens": 64,
                "inference_ms": 45.0,
                "estimated_flops": math.nan,
                "manifest_digest": manifest.artifact_digest(),
            },
            "invalid_estimated_flops",
        ),
        (
            {
                "episode_id": "ep-bad-digest",
                "seed": SEED_ALPHA,
                "prompt_tokens": 256,
                "completion_tokens": 64,
                "inference_ms": 45.0,
                "estimated_flops": 1.0e11,
                "manifest_digest": "0" * 64,
            },
            "manifest_digest_mismatch",
        ),
    ]
    for payload, expected_reason in invalid_payloads:
        with pytest.raises(ComputeLedgerAuditError) as exc_invalid:
            instrument.evaluate_protocol_battery(
                manifest=manifest,
                evaluation_input=_make_f2_battery_input(
                    manifest=manifest, task_id=f"f2-{expected_reason}"
                ),
                key_registry=registry,
                evaluator_private_key_hex=eval_priv,
                measured_at=1_760_000_130,
                expires_at=1_760_003_730,
                now=1_760_000_140,
                compute_telemetry=payload,
                require_compute_ledger=True,
            )
        assert exc_invalid.value.reason == expected_reason
        assert exc_invalid.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
        assert exc_invalid.value.gate_status == COMPUTE_GATE_HOLD

    # Nenhum dos episódios rejeitados contaminou o histórico auditável
    assert len(instrument.compute_ledgers) == 2

    # Disciplina τ: ausência de ledger ou ledger retido permanece HIPÓTESE/HOLD e não promovível
    assert instrument.assess_episode_promotion(None, manifest=manifest) == (
        False,
        EPISTEMIC_LABEL_HYPOTHESIS,
        COMPUTE_GATE_HOLD,
    )
    held_ledger = EpisodeComputeLedger(
        episode_id="ep-held",
        seed=SEED_ALPHA,
        prompt_tokens=100,
        completion_tokens=20,
        inference_ms=12.0,
        estimated_flops=1.0e10,
        manifest_digest=manifest.artifact_digest(),
        epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status=COMPUTE_GATE_HOLD,
        promotable=False,
    )
    assert instrument.assess_episode_promotion(held_ledger, manifest=manifest) == (
        False,
        EPISTEMIC_LABEL_HYPOTHESIS,
        COMPUTE_GATE_HOLD,
    )


def test_rejects_self_reported_confirmado_in_episode_compute_ledger() -> None:
    """Rejeita fail-closed auto-relato CONFIRMADO e sobrescrita direta de gate_status/promotable."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_f1_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    instrument = EvaluatorInstrument(lambda _: 0.55, lambda _: 0.89)

    assert LOCAL_PROMOTABLE_EPISTEMIC_LABELS == frozenset({EPISTEMIC_LABEL_DERIVED})
    assert EPISTEMIC_LABEL_CONFIRMED not in LOCAL_PROMOTABLE_EPISTEMIC_LABELS
    assert REASON_UNVERIFIED_CONFIRMED_SELF_REPORT == "unverified_confirmed_self_report"

    base_telemetry: dict[str, object] = {
        "episode_id": "ep-self-report-001",
        "seed": SEED_ALPHA,
        "prompt_tokens": 512,
        "completion_tokens": 128,
        "inference_ms": 95.0,
        "estimated_flops": 1.5e12,
        "manifest_digest": manifest.artifact_digest(),
    }

    # 1. raw_telemetry tentando auto-declarar epistemic_label="CONFIRMADO"
    with pytest.raises(ComputeLedgerAuditError) as exc_confirmed:
        instrument.record_episode_compute(
            manifest=manifest,
            compute_telemetry={
                **base_telemetry,
                "epistemic_label": EPISTEMIC_LABEL_CONFIRMED,
            },
        )
    assert exc_confirmed.value.reason == REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
    assert exc_confirmed.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_confirmed.value.gate_status == COMPUTE_GATE_HOLD

    # 2. raw_telemetry tentando sobrescrever gate_status ou promotable diretamente
    for override_payload in (
        {**base_telemetry, "gate_status": COMPUTE_GATE_READY},
        {**base_telemetry, "promotable": True},
        {
            **base_telemetry,
            "epistemic_label": EPISTEMIC_LABEL_CONFIRMED,
            "gate_status": COMPUTE_GATE_READY,
            "promotable": True,
        },
    ):
        with pytest.raises(ComputeLedgerAuditError) as exc_override:
            instrument.record_episode_compute(
                manifest=manifest,
                compute_telemetry=override_payload,
            )
        assert exc_override.value.reason == REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
        assert exc_override.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
        assert exc_override.value.gate_status == COMPUTE_GATE_HOLD

    # 3. EpisodeComputeLedger forjado com epistemic_label="CONFIRMADO"
    forged_ledger = EpisodeComputeLedger(
        episode_id="ep-forged-confirmado",
        seed=SEED_ALPHA,
        prompt_tokens=512,
        completion_tokens=128,
        inference_ms=95.0,
        estimated_flops=1.5e12,
        manifest_digest=manifest.artifact_digest(),
        epistemic_label=EPISTEMIC_LABEL_CONFIRMED,
        gate_status=COMPUTE_GATE_READY,
        promotable=True,
    )

    with pytest.raises(ComputeLedgerAuditError) as exc_forged_record:
        instrument.record_episode_compute(
            manifest=manifest,
            compute_telemetry=forged_ledger,
        )
    assert exc_forged_record.value.reason == REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
    assert exc_forged_record.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_forged_record.value.gate_status == COMPUTE_GATE_HOLD

    with pytest.raises(ComputeLedgerAuditError) as exc_forged_validate:
        forged_ledger.validate(manifest=manifest)
    assert exc_forged_validate.value.reason == REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
    assert exc_forged_validate.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_forged_validate.value.gate_status == COMPUTE_GATE_HOLD

    assert instrument.assess_episode_promotion(forged_ledger, manifest=manifest) == (
        False,
        EPISTEMIC_LABEL_HYPOTHESIS,
        COMPUTE_GATE_HOLD,
    )
    assert len(instrument.compute_ledgers) == 0
