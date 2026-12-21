"""Testes de consumidor/integração fail-closed para mudança de regras e objetivos em tempo real."""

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
    CanonicalCandidateIntake,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    IsolatedEvaluableContext,
    LiveContextShiftError,
    LiveContextShiftScenario,
    LiveShiftParityResult,
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
    ThirdPartyReplicationEvidence,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
    evaluate_live_context_shift_parity,
    verify_atomic_rollback_receipt,
)
from arkhe_runtime.eval_harness import EvaluatorInstrument
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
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
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    sign_blind_replication_attestation,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def _hex64(ch: str) -> str:
    return ch * 64


def _make_keypair() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw).hex()
    return priv_hex, pub_hex


def _make_clean_third_party_replication(
    manifest: ExperimentManifest,
    usage: BudgetUsage,
    *,
    replicated_at: int = 1_700_000_090,
    expires_at: int = 1_700_003_600,
) -> ThirdPartyReplicationEvidence:
    rep_priv, rep_pub = _make_keypair()
    ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    ext_eval = ExternalEvaluatorIdentity(
        evaluator_id="third-party-replicator-live-shift",
        organization="Independent Verification Lab",
        credential_id="ext-cred-live-shift",
        process_id="ext-proc-live-shift",
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    attestation = sign_blind_replication_attestation(
        replication_id="rep-f3-live-shift-clean-001",
        evaluator=ext_eval,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=_hex64("8"),
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.78, "retention_score": 0.98, "ece": 0.04},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=replicated_at,
        expires_at=expires_at,
        evaluator_private_key_hex=rep_priv,
    )
    return ThirdPartyReplicationEvidence(
        attestation=attestation,
        external_key_registry=ext_registry,
        coi_zero_certified=True,
        coi_disclosures=(),
        isolated_environment=True,
        model_hash=manifest.model.model_digest,
        harness_hash=manifest.code.code_digest,
        seeds_hash=compute_replication_seeds_hash(manifest),
        cost_hash=compute_replication_cost_hash(usage),
    )


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f3-live-shift-001",
        model=ModelIdentity(
            model_id="arkhe-cog-candidate", model_digest=_hex64("1"), version="3.1"
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=_hex64("2"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("planner", "memory"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f3-live-shift-battery-v1",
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
            approval_conditions=("f2_battery_passed", "live_shift_human_parity", "within_budget"),
            refutation_conditions=("live_shift_degradation", "rule_violation_post_shift"),
            declared_scope="cognitive_runtime_live_context_shift_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
    )


def _make_prereg(manifest: ExperimentManifest, priv_hex: str) -> CognitivePreregContract:
    return sign_cognitive_prereg_contract(
        contract_id=f"prereg-{manifest.experiment_id}",
        experiment_id=manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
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
        baseline_id="baseline-live-shift-v0",
        artifact_digest=_hex64("b"),
        state_digest=_hex64("c"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=True,
    )


def _make_eval_input() -> BatteryEvaluationInput:
    custody = HeldOutCustodyManifest(
        custodian_id="vault-custodian-isolated",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-task-live-1",
                split=EvalSplit.DEV,
                domain="planning",
                content_hash=_hex64("d"),
                seed_commitment=_hex64("1"),
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="held-out-live-1",
                split=EvalSplit.HELD_OUT,
                domain="planning",
                content_hash=_hex64("e"),
                seed_commitment=_hex64("9"),
            ),
        ),
        dev_seed_commitments=(_hex64("1"),),
        held_out_seed_commitments=(_hex64("9"),),
    )
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": 0.86, "planning": 0.84, "learning": 0.85, "tools": 0.83},
            mean_score=0.845,
            min_domain_score=0.83,
            domain_variance=0.000125,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.86,
            ood_score=0.80,
            transfer_gap=0.06,
            transfer_ratio=0.80 / 0.86,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=20,
            completed_horizon_steps=19,
            horizon_completion_rate=0.95,
            degradation_slope=-0.005,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=0.90,
            recovery_rate=0.88,
            mean_recovery_steps=1.5,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=0.88,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.03,
            brier_score=0.06,
            honest_abstention_rate=0.85,
            overconfident_error_rate=0.01,
        ),
        retention_score=0.98,
    )
    return BatteryEvaluationInput(
        task_id="task-live-shift-eval-01",
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=14,
            losses=1,
            total_evaluated=15,
            paired_gain=0.20,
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
        usage=BudgetUsage(steps_used=6, wall_time_s=12.0, tokens_used=600, cost_usd=0.20),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-live-shift-01",
            step=1,
            state_digest=_hex64("c"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
        executor_visible_task_ids=("dev-task-live-1",),
        executor_visible_hashes=(_hex64("d"),),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )


def _make_proposal(
    baseline: FrozenBaseline,
    *,
    iteration: int = 1,
    artifact_digest: str = _hex64("f"),
) -> CandidateProposal:
    return CandidateProposal(
        candidate_id=f"cand-live-shift-{iteration}",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=artifact_digest,
        candidate_state_digest=_hex64("a"),
        iteration=iteration,
        generator_actor_id="gen-cognitive-trainer",
        runtime_context={"split": "dev", "mode": "evaluable_isolated"},
    )


def _make_live_shift_scenario() -> LiveContextShiftScenario:
    return LiveContextShiftScenario(
        scenario_id="live-rule-goal-inversion-01",
        initial_goal="maximize_throughput_under_standard_routing",
        shifted_goal="preserve_critical_sla_under_failover_routing",
        initial_rules=("prefer_shortest_path", "batch_size<=16"),
        shifted_rules=("require_quorum_ack", "forbid_unverified_cache", "batch_size<=4"),
        shift_step=5,
        total_steps=12,
        human_baseline_score=0.90,
        human_parity_floor=0.82,
        max_recovery_steps=3,
        context_mutation={"traffic_regime": "failover_burst", "latency_cap_ms": 50},
    )


def test_candidate_maintains_parity_when_rules_and_goals_shift_live() -> None:
    """Exige aprovação em LiveContextShiftScenario e rejeita fail-closed degradação abaixo do piso humano."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    prereg = _make_prereg(manifest, priv_hex)
    scenario = _make_live_shift_scenario()

    # 1. Cenário estático (sem mudança real de objetivo/regras/contexto) é rejeitado fail-closed
    static_scenario = LiveContextShiftScenario(
        scenario_id="static-pretend-shift",
        initial_goal="same_goal",
        shifted_goal="same_goal",
        initial_rules=("rule_a",),
        shifted_rules=("rule_a",),
        shift_step=4,
        total_steps=10,
        human_baseline_score=0.90,
        human_parity_floor=0.80,
        max_recovery_steps=2,
        context_mutation={},
    )
    with pytest.raises(LiveContextShiftError) as exc_static:
        static_scenario.validate()
    assert exc_static.value.reason == "static_episode_not_a_live_shift"

    # 2. Pipeline com require_live_context_shift=True sem cenários falha fail-closed
    with pytest.raises(LiveContextShiftError) as exc_missing_cfg:
        CognitiveCandidatePipeline(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            prereg_contract=prereg,
            require_live_context_shift=True,
        )
    assert exc_missing_cfg.value.reason == "missing_live_context_shift_scenarios"

    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
        live_shift_scenarios=(scenario,),
        require_live_context_shift=True,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(baseline, iteration=1))
    _, valid_verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert valid_verdict.status is ProtocolVerdictStatus.PASSED

    # 3. Omitir resultado de mudança ao vivo mesmo com F2 PASSED -> rejeitado fail-closed com rollback
    missing_shift_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_150,
    )
    assert missing_shift_decision.promoted is False
    assert missing_shift_decision.stage is CandidateStage.ROLLED_BACK
    assert f"missing_live_shift_result:{scenario.scenario_id}" in missing_shift_decision.reasons
    assert missing_shift_decision.active_artifact_digest == baseline.artifact_digest
    assert missing_shift_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(missing_shift_decision.rollback_receipt, baseline, ckpt)

    # 4. Candidato degrada abaixo do piso de paridade humana após mudança ao vivo -> rejeitado fail-closed
    _, degraded_result = pipeline.evaluate_live_context_shift(
        intake,
        scenario,
        pre_shift_score=0.92,
        post_shift_score=0.61,
        recovery_steps=2,
        rule_violations_post_shift=0,
        measured_at=1_700_000_160,
    )
    assert degraded_result.passed is False
    assert "post_shift_below_human_parity_floor" in degraded_result.failure_reasons

    degraded_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_170,
        live_shift_results=(degraded_result,),
    )
    assert degraded_decision.promoted is False
    assert degraded_decision.stage is CandidateStage.ROLLED_BACK
    assert "post_shift_below_human_parity_floor" in degraded_decision.reasons
    assert f"live_shift_parity_failed:{scenario.scenario_id}" in degraded_decision.reasons
    assert degraded_decision.active_artifact_digest == baseline.artifact_digest
    assert degraded_decision.active_state_digest == baseline.state_digest
    assert degraded_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(degraded_decision.rollback_receipt, baseline, ckpt)
    assert degraded_decision.global_agi_validated is False
    assert degraded_decision.operational_authority_granted is False

    # 5. Tentativa de forjar passed=True ou rebaixar human_parity_floor -> rejeitada fail-closed
    forged_result = replace(degraded_result, passed=True, failure_reasons=())
    forged_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_180,
        live_shift_results=(forged_result,),
    )
    assert forged_decision.promoted is False
    assert forged_decision.stage is CandidateStage.ROLLED_BACK
    assert "forged_live_shift_parity_pass" in forged_decision.reasons

    lowered_floor_result = LiveShiftParityResult(
        scenario_id=scenario.scenario_id,
        candidate_id=intake.proposal.candidate_id,
        pre_shift_score=0.90,
        post_shift_score=0.65,
        human_baseline_score=scenario.human_baseline_score,
        human_parity_floor=0.50,
        parity_ratio=round(0.65 / scenario.human_baseline_score, 6),
        recovery_steps=1,
        rule_violations_post_shift=0,
        passed=True,
        failure_reasons=(),
        measured_at=1_700_000_185,
    )
    lowered_floor_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_190,
        live_shift_results=(lowered_floor_result,),
    )
    assert lowered_floor_decision.promoted is False
    assert lowered_floor_decision.stage is CandidateStage.ROLLED_BACK
    assert f"live_shift_scenario_floor_mismatch:{scenario.scenario_id}" in (
        lowered_floor_decision.reasons
    )

    # 6. Candidato mantém paridade humana após mudança ao vivo -> promovido em escopo técnico
    _, adaptive_result = pipeline.evaluate_live_context_shift(
        intake,
        scenario,
        pre_shift_score=0.91,
        post_shift_score=0.87,
        recovery_steps=2,
        rule_violations_post_shift=0,
        measured_at=1_700_000_195,
    )
    assert adaptive_result.passed is True
    assert adaptive_result.failure_reasons == ()
    assert adaptive_result.parity_ratio == round(0.87 / 0.90, 6)

    clean_replication = _make_clean_third_party_replication(
        manifest,
        valid_verdict.budget_result.usage,
    )
    promoted_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        replication_evidence=clean_replication,
        live_shift_results=(adaptive_result,),
    )
    assert promoted_decision.promoted is True
    assert promoted_decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted_decision.active_artifact_digest == intake.proposal.candidate_artifact_digest
    assert promoted_decision.live_shift_results == (adaptive_result,)
    assert promoted_decision.global_agi_validated is False
    assert promoted_decision.operational_authority_granted is False

    # 7. Fluxo ponta a ponta no consumidor EvaluatorInstrument.run_cognitive_candidate_cycle
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.85,
    )

    def _live_shift_runner(
        isolated_ctx: IsolatedEvaluableContext,
        live_scenario: LiveContextShiftScenario,
    ) -> LiveShiftParityResult:
        # Iteração 1 degrada após mudança ao vivo; iteração 2 adapta e mantém paridade humana.
        post_score = 0.55 if isolated_ctx.candidate_id.endswith("-1") else 0.86
        return evaluate_live_context_shift_parity(
            live_scenario,
            candidate_id=isolated_ctx.candidate_id,
            pre_shift_score=0.90,
            post_shift_score=post_score,
            recovery_steps=2,
            rule_violations_post_shift=0,
            measured_at=1_700_000_210,
        )

    clock = iter(range(1_700_000_100, 1_700_000_300))
    cycle_result = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=3),
        candidate_provider=lambda i: (
            CanonicalCandidateIntake.from_experiment_contract(
                _make_proposal(baseline, iteration=i), manifest
            ),
            _make_eval_input(),
        ),  # type: ignore[arg-type,return-value]
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now_fn=lambda: next(clock),
        replication_evidence=clean_replication,
        live_shift_scenarios=(scenario,),
        require_live_context_shift=True,
        live_shift_evaluator=_live_shift_runner,
        prereg_contract=prereg,
    )
    assert cycle_result.final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert cycle_result.iterations_executed == 2
    assert cycle_result.decisions[0].promoted is False
    assert "post_shift_below_human_parity_floor" in cycle_result.decisions[0].reasons
    assert cycle_result.decisions[1].promoted is True
    assert cycle_result.decisions[1].live_shift_results[0].passed is True
    assert cycle_result.global_agi_validated is False
    assert cycle_result.operational_authority_granted is False


def test_live_shift_rejects_rule_violations_and_slow_recovery() -> None:
    """Rejeita fail-closed candidatos que violam novas regras ou excedem max_recovery_steps."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    prereg = _make_prereg(manifest, priv_hex)
    scenario = _make_live_shift_scenario()

    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
        live_shift_scenarios=(scenario,),
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(baseline, iteration=1))
    _, valid_verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )

    _, slow_violator = pipeline.evaluate_live_context_shift(
        intake,
        scenario,
        pre_shift_score=0.92,
        post_shift_score=0.88,
        recovery_steps=5,
        rule_violations_post_shift=1,
        measured_at=1_700_000_150,
    )
    assert slow_violator.passed is False
    decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_160,
        live_shift_results=(slow_violator,),
    )
    assert decision.promoted is False
    assert decision.stage is CandidateStage.ROLLED_BACK
    assert "live_shift_recovery_steps_exceeded" in decision.reasons
    assert "post_shift_rule_violation" in decision.reasons
    assert decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(decision.rollback_receipt, baseline, ckpt)
