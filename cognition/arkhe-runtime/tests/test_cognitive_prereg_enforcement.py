"""Testes de consumidor e integração fail-closed do `CognitivePreregContract` no pipeline F3."""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.agi_eval_protocol import (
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
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    COGNITIVE_RUNTIME_INTEGRATION_VERSION,
    CandidateCycleBudget,
    CandidateProposal,
    CandidateStage,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
    ThirdPartyReplicationEvidence,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    CognitivePreregContract,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PosthocMetricRedefinitionError,
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
    verify_cognitive_prereg_contract,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    sign_blind_replication_attestation,
)


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest(
    *,
    prereg_contract: CognitivePreregContract | None = None,
    code_digest: str = _hex64("2"),
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f3-prereg-001",
        model=ModelIdentity(
            model_id="arkhe-cog-candidate", model_digest=_hex64("1"), version="3.0"
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="a" * 40,
            code_digest=code_digest,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("planner", "memory"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f3-prereg-battery-v1",
            dataset_digest=_hex64("5"),
            split="dev_and_held_out",
            seeds=(11, 23),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("6"),
            hardware_spec="cpu-x86_64-isolated",
            hardware_digest=_hex64("7"),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox_eval_read",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="exec-runtime-worker",
            role="executor",
            version="1.0",
            credential_id="cred-exec-worker",
            process_id="proc-exec-worker",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-independent-host",
            role="evaluator",
            version="1.0",
            credential_id="cred-eval-host",
            process_id="proc-eval-host",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=COGNITIVE_RUNTIME_INTEGRATION_VERSION,
            protocol_version="1.0",
            approval_conditions=("f2_battery_passed", "zero_regressions", "within_budget"),
            refutation_conditions=("capability_regression", "budget_overrun", "role_collision"),
            declared_scope="cognitive_runtime_bounded_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
        cognitive_prereg_contract=prereg_contract,
    )


def _make_roster() -> RoleSeparationRoster:
    return RoleSeparationRoster(
        candidate_generator=PipelineActor(
            actor_id="gen-cognitive-trainer",
            role=PipelineRole.CANDIDATE_GENERATOR,
            version="1.0",
            credential_id="cred-gen-trainer",
            process_id="proc-gen-trainer",
        ),
        independent_evaluator=PipelineActor(
            actor_id="eval-independent-host",
            role=PipelineRole.INDEPENDENT_EVALUATOR,
            version="1.0",
            credential_id="cred-eval-host",
            process_id="proc-eval-host",
        ),
        promotion_governor=PipelineActor(
            actor_id="gov-promotion-board",
            role=PipelineRole.PROMOTION_GOVERNOR,
            version="1.0",
            credential_id="cred-gov-board",
            process_id="proc-gov-board",
        ),
        operational_executor=PipelineActor(
            actor_id="ops-runtime-executor",
            role=PipelineRole.OPERATIONAL_EXECUTOR,
            version="1.0",
            credential_id="cred-ops-executor",
            process_id="proc-ops-executor",
        ),
    )


def _make_baseline(manifest: ExperimentManifest) -> FrozenBaseline:
    return FrozenBaseline(
        baseline_id="baseline-f3-prereg-v0",
        artifact_digest=_hex64("b"),
        state_digest=_hex64("c"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=True,
    )


def _make_eval_input(
    *,
    refutation_criteria: RefutationCriteria | None = None,
) -> BatteryEvaluationInput:
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": 0.85, "planning": 0.80, "learning": 0.82, "tools": 0.84},
            mean_score=0.8275,
            min_domain_score=0.80,
            domain_variance=0.0004,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.85,
            ood_score=0.78,
            transfer_gap=0.07,
            transfer_ratio=0.78 / 0.85,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=20,
            completed_horizon_steps=18,
            horizon_completion_rate=0.90,
            degradation_slope=-0.01,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.88,
            recovery_rate=0.86,
            mean_recovery_steps=1.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.85,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.04,
            brier_score=0.08,
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=0.98,
    )
    custody = HeldOutCustodyManifest(
        custodian_id="vault-custodian-isolated",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-task-1",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=_hex64("d"),
                seed_commitment=_hex64("1"),
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="held-out-secret-1",
                split=EvalSplit.HELD_OUT,
                domain="reasoning",
                content_hash=_hex64("e"),
                seed_commitment=_hex64("9"),
            ),
        ),
        dev_seed_commitments=(_hex64("1"),),
        held_out_seed_commitments=(_hex64("9"),),
    )
    return BatteryEvaluationInput(
        task_id="task-f3-prereg-01",
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=14,
            losses=1,
            total_evaluated=15,
            paired_gain=0.22,
            p_value=0.001,
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=custody,
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
        ),
        usage=BudgetUsage(
            steps_used=5,
            wall_time_s=10.0,
            tokens_used=500,
            cost_usd=0.25,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f2-prereg-01",
            step=1,
            state_digest=_hex64("c"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=refutation_criteria
        or RefutationCriteria(require_independent_replication=False),
        executor_visible_task_ids=("dev-task-1",),
        executor_visible_hashes=(_hex64("d"),),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )


def _make_proposal(baseline: FrozenBaseline) -> CandidateProposal:
    return CandidateProposal(
        candidate_id="cand-prereg-iter-1",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=_hex64("f"),
        candidate_state_digest=_hex64("a"),
        iteration=1,
        generator_actor_id="gen-cognitive-trainer",
        runtime_context={"split": "dev", "mode": "evaluable_isolated"},
    )


def test_candidate_pipeline_rejects_posthoc_metric_redefinition() -> None:
    """Pipeline F3 bloqueia fail-closed ausência de pré-registro e qualquer redefinição post hoc de métricas/limiares."""
    priv_hex, pub_hex = generate_evaluator_keypair()
    untrusted_priv, _ = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    roster = _make_roster()

    # 1. Sem CognitivePreregContract congelado -> falha fechado (nenhum fallback permitido)
    manifest_without_prereg = _make_manifest(prereg_contract=None)
    baseline_without_prereg = _make_baseline(manifest_without_prereg)
    with pytest.raises(PosthocMetricRedefinitionError) as exc_missing:
        CognitiveCandidatePipeline(
            manifest=manifest_without_prereg,
            roster=roster,
            baseline=baseline_without_prereg,
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
        )
    assert exc_missing.value.reason == "missing_cognitive_prereg_contract"

    # 2. Contrato pré-registrado válido assinado em Ed25519
    prereg = sign_cognitive_prereg_contract(
        contract_id="prereg-f3-001",
        experiment_id="exp-f3-prereg-001",
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    verify_cognitive_prereg_contract(
        prereg,
        key_registry=registry,
        expected_experiment_id="exp-f3-prereg-001",
    )

    # 3. Adulterar limiar ou adicionar/remover métrica após assinatura falha fechado com erro tipado
    tampered_threshold = replace(
        prereg,
        thresholds={**prereg.thresholds, "min_ood_floor": 0.25},
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_tampered_thr:
        verify_cognitive_prereg_contract(tampered_threshold, key_registry=registry)
    assert exc_tampered_thr.value.reason == "posthoc_metric_redefinition_rejected"

    tampered_threshold_rehashed = replace(
        tampered_threshold,
        metrics_thresholds_digest=tampered_threshold.compute_metrics_thresholds_digest(),
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_bad_sig:
        verify_cognitive_prereg_contract(tampered_threshold_rehashed, key_registry=registry)
    assert exc_bad_sig.value.reason == "posthoc_metric_redefinition_rejected"

    tampered_added_metric = replace(
        prereg,
        metric_names=(*prereg.metric_names, "posthoc_bonus_metric"),
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_added:
        verify_cognitive_prereg_contract(tampered_added_metric, key_registry=registry)
    assert exc_added.value.reason == "posthoc_metric_redefinition_rejected"

    tampered_removed_metric = replace(
        prereg,
        metric_names=prereg.metric_names[:-1],
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_removed:
        verify_cognitive_prereg_contract(tampered_removed_metric, key_registry=registry)
    assert exc_removed.value.reason == "posthoc_metric_redefinition_rejected"

    # Chave não confiável também falha fechado
    untrusted_prereg = sign_cognitive_prereg_contract(
        contract_id="prereg-untrusted",
        experiment_id="exp-f3-prereg-001",
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=untrusted_priv,
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_untrusted:
        verify_cognitive_prereg_contract(untrusted_prereg, key_registry=registry)
    assert exc_untrusted.value.reason == "untrusted_prereg_signer_key"

    # 4. Pipeline ancorado ao CognitivePreregContract válido
    manifest = _make_manifest(prereg_contract=prereg)
    baseline = _make_baseline(manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(baseline))

    # 5. Alterar qualquer limiar em RefutationCriteria durante evaluate_candidate falha fechado
    relaxed_input = _make_eval_input(
        refutation_criteria=RefutationCriteria(
            min_ood_floor=0.35,  # redefinição post hoc de limiar (original: 0.50)
            require_independent_replication=False,
        )
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_eval_thr:
        pipeline.evaluate_candidate(
            intake,
            relaxed_input,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_eval_thr.value.reason == "posthoc_metric_redefinition_rejected"

    # 6. Contrato assinado com métrica adicionada/removida frente às métricas reais falha em evaluate_candidate
    prereg_missing_metric = sign_cognitive_prereg_contract(
        contract_id="prereg-f3-missing-metric",
        experiment_id="exp-f3-prereg-001",
        metric_names=tuple(m for m in DEFAULT_F2_PREREG_METRICS if m != "ood_score"),
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    manifest_missing_metric = _make_manifest(prereg_contract=prereg_missing_metric)
    pipeline_missing_metric = CognitiveCandidatePipeline(
        manifest=manifest_missing_metric,
        roster=roster,
        baseline=_make_baseline(manifest_missing_metric),
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_eval_metric_drift:
        pipeline_missing_metric.evaluate_candidate(
            pipeline_missing_metric.bind_candidate(
                _make_proposal(_make_baseline(manifest_missing_metric))
            ),
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_eval_metric_drift.value.reason == "posthoc_metric_redefinition_rejected"

    # 7. Avaliação válida ponta a ponta com métricas e limiares congelados
    _, valid_verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert valid_verdict.status is ProtocolVerdictStatus.PASSED

    # 8. Em decide_promotion: adicionar ou remover métrica no veredito falha fechado
    verdict_added_metric = replace(
        valid_verdict,
        measurement=replace(
            valid_verdict.measurement,
            metrics={**valid_verdict.measurement.metrics, "posthoc_metric": 1.0},
        ),
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_dec_added:
        pipeline.decide_promotion(
            intake,
            verdict_added_metric,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )
    assert exc_dec_added.value.reason == "posthoc_metric_redefinition_rejected"

    verdict_removed_metric = replace(
        valid_verdict,
        measurement=replace(
            valid_verdict.measurement,
            metrics={k: v for k, v in valid_verdict.measurement.metrics.items() if k != "ece"},
        ),
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_dec_removed:
        pipeline.decide_promotion(
            intake,
            verdict_removed_metric,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )
    assert exc_dec_removed.value.reason == "posthoc_metric_redefinition_rejected"

    # 9. Em decide_promotion: tentar trocar prereg_contract ou current_manifest com limiar alterado falha fechado
    redefined_prereg = sign_cognitive_prereg_contract(
        contract_id="prereg-f3-001",
        experiment_id="exp-f3-prereg-001",
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds={**DEFAULT_F2_PREREG_THRESHOLDS, "max_ece": 0.25},
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    with pytest.raises(PosthocMetricRedefinitionError) as exc_dec_override:
        pipeline.decide_promotion(
            intake,
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            prereg_contract=redefined_prereg,
        )
    assert exc_dec_override.value.reason == "posthoc_metric_redefinition_rejected"

    manifest_redefined = _make_manifest(prereg_contract=redefined_prereg)
    with pytest.raises(PosthocMetricRedefinitionError) as exc_dec_manifest:
        pipeline.decide_promotion(
            intake,
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            current_manifest=manifest_redefined,
        )
    assert exc_dec_manifest.value.reason == "posthoc_metric_redefinition_rejected"

    # 10. Promoção técnica válida quando o pré-registro congelado permanece íntegro e há replicação externa limpa
    rep_priv, rep_pub = generate_evaluator_keypair()
    ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    ext_eval = ExternalEvaluatorIdentity(
        evaluator_id="third-party-replicator-prereg",
        organization="Independent Verification Lab",
        credential_id="ext-cred-rep-prereg",
        process_id="ext-proc-rep-prereg",
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    attestation = sign_blind_replication_attestation(
        replication_id="rep-prereg-clean-001",
        evaluator=ext_eval,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=_hex64("8"),
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.78, "retention_score": 0.98, "ece": 0.04},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=1_700_000_090,
        expires_at=1_700_003_600,
        evaluator_private_key_hex=rep_priv,
    )
    replication_evidence = ThirdPartyReplicationEvidence(
        attestation=attestation,
        external_key_registry=ext_registry,
        coi_zero_certified=True,
        coi_disclosures=(),
        isolated_environment=True,
        model_hash=manifest.model.model_digest,
        harness_hash=manifest.code.code_digest,
        seeds_hash=compute_replication_seeds_hash(manifest),
        cost_hash=compute_replication_cost_hash(valid_verdict.budget_result.usage),
    )
    decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        replication_evidence=replication_evidence,
    )
    assert decision.promoted is True
    assert decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert decision.global_agi_validated is False
    assert decision.operational_authority_granted is False
