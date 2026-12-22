"""Testes de consumidor/integração fail-closed para `ThirdPartyReplicationGate` (Fase F3)."""

from __future__ import annotations

from dataclasses import replace

from arkhe_runtime.agi_eval_protocol import (
    AgiCapabilityProfile,
    BatteryEvaluationInput,
    BoundedAutonomyMetric,
    BudgetUsage,
    CalibrationMetric,
    CheckpointRecord,
    ContaminationAuditResult,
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
    ThirdPartyReplicationGate,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
    verify_atomic_rollback_receipt,
)
from arkhe_runtime.eval_harness import EvaluatorInstrument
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
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
)
from arkhe_runtime.independent_assurance import (
    AssuranceGateStatus,
    ContaminationGuardCheck,
    EvalSubmissionContaminationInput,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    sign_blind_replication_attestation,
)

NOW = 1_760_200_000


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f3-third-party-rep-001",
        model=ModelIdentity(
            model_id="arkhe-cog-candidate",
            model_digest=_hex64("1"),
            version="3.1",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="a" * 40,
            code_digest=_hex64("2"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("planner", "memory"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f3-cognitive-battery-v1",
            dataset_digest=_hex64("5"),
            split="dev_and_held_out",
            seeds=(11, 23, 37),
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
            approval_conditions=("f2_battery_passed", "third_party_blind_replication"),
            refutation_conditions=("missing_replication", "non_zero_coi", "contamination"),
            declared_scope="cognitive_runtime_bounded_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 1000,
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
        baseline_id="baseline-f3-rep-v0",
        artifact_digest=_hex64("b"),
        state_digest=_hex64("c"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=NOW - 900,
        immutable=True,
    )


def _make_eval_input() -> BatteryEvaluationInput:
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": 0.85, "planning": 0.82, "learning": 0.81, "tools": 0.84},
            mean_score=0.83,
            min_domain_score=0.81,
            domain_variance=0.00025,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.85,
            ood_score=0.80,
            transfer_gap=0.05,
            transfer_ratio=0.80 / 0.85,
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
        task_id="task-f3-rep-01",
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
        usage=BudgetUsage(steps_used=5, wall_time_s=10.0, tokens_used=500, cost_usd=0.25),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f2-rep-01",
            step=1,
            state_digest=_hex64("c"),
            recorded_at=NOW - 500,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
        executor_visible_task_ids=("dev-task-1",),
        executor_visible_hashes=(_hex64("d"),),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )


def _make_proposal(baseline: FrozenBaseline, *, iteration: int = 1) -> CandidateProposal:
    return CandidateProposal(
        candidate_id=f"cand-rep-{iteration}",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=_hex64("f"),
        candidate_state_digest=_hex64("a"),
        iteration=iteration,
        generator_actor_id="gen-cognitive-trainer",
        runtime_context={"split": "dev", "mode": "evaluable_isolated"},
    )


def _make_clean_replication_evidence(
    *,
    manifest: ExperimentManifest,
    usage: BudgetUsage,
    custody_digest: str,
    rep_priv: str,
    rep_pub: str,
    external_registry: EvaluatorKeyRegistry,
    evaluator_id: str = "third-party-blind-replicator-01",
    organization: str = "Independent External Verification Lab",
    credential_id: str = "ext-cred-rep-01",
    process_id: str = "ext-proc-rep-01",
    replication_mode: ReplicationMode = ReplicationMode.BLIND,
    replicated_verdict: AssuranceGateStatus = AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
    criteria_satisfied: bool = True,
    coi_zero_certified: bool = True,
    coi_disclosures: tuple[str, ...] = (),
    isolated_environment: bool = True,
    model_hash: str | None = None,
    harness_hash: str | None = None,
    seeds_hash: str | None = None,
    cost_hash: str | None = None,
    contamination_input: EvalSubmissionContaminationInput | None = None,
) -> ThirdPartyReplicationEvidence:
    ext_eval = ExternalEvaluatorIdentity(
        evaluator_id=evaluator_id,
        organization=organization,
        credential_id=credential_id,
        process_id=process_id,
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    attestation = sign_blind_replication_attestation(
        replication_id="rep-third-party-001",
        evaluator=ext_eval,
        replication_mode=replication_mode,
        replicated_bundle_digest=_hex64("8"),
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.80, "retention_score": 0.98, "ece": 0.04},
        replicated_verdict=replicated_verdict,
        criteria_satisfied=criteria_satisfied,
        replicated_at=NOW - 20,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=rep_priv,
    )
    default_clean_submission = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=custody_digest,
        dev_sample_hashes=(_hex64("d"),),
        held_out_sample_hashes=(_hex64("e"),),
        training_texts=("prove que a soma de dois inteiros pares e par",),
        eval_texts=("calcule o fluxo maximo em um grafo direcionado aciclico",),
        canary_tokens=("ARKHE-CANARY-HELD-OUT-99A1",),
        declared_clean=True,
        declared_disjoint_splits=True,
        dev_count=1,
        held_out_count=1,
    )
    return ThirdPartyReplicationEvidence(
        attestation=attestation,
        external_key_registry=external_registry,
        coi_zero_certified=coi_zero_certified,
        coi_disclosures=coi_disclosures,
        isolated_environment=isolated_environment,
        model_hash=manifest.model.model_digest if model_hash is None else model_hash,
        harness_hash=manifest.code.code_digest if harness_hash is None else harness_hash,
        seeds_hash=(compute_replication_seeds_hash(manifest) if seeds_hash is None else seeds_hash),
        cost_hash=compute_replication_cost_hash(usage) if cost_hash is None else cost_hash,
        contamination_input=(
            default_clean_submission if contamination_input is None else contamination_input
        ),
    )


def test_blocks_candidate_promotion_without_clean_third_party_replication() -> None:
    """Rejeita fail-closed promoção interna sem replicação externa limpa, COI zerado e anti-contaminação."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    internal_priv, internal_pub = generate_evaluator_keypair()
    rep_priv, rep_pub = generate_evaluator_keypair()
    internal_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({internal_pub}))
    external_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    prereg: CognitivePreregContract = sign_cognitive_prereg_contract(
        contract_id=f"prereg-{manifest.experiment_id}",
        experiment_id=manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=NOW - 950,
        signer_private_key_hex=internal_priv,
    )

    gate = ThirdPartyReplicationGate(
        external_key_registry=external_registry,
        contamination_guard=ContaminationGuardCheck(),
        internal_organizations=("Arkhe Internal Research",),
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_priv,
        replication_gate=gate,
        prereg_contract=prereg,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=NOW - 100)
    eval_input = _make_eval_input()
    intake = pipeline.bind_candidate(_make_proposal(baseline))
    _, verdict = pipeline.evaluate_candidate(
        intake,
        eval_input,
        measured_at=NOW - 50,
        expires_at=NOW + 3600,
        now=NOW,
    )
    assert verdict.status is ProtocolVerdictStatus.PASSED
    custody_digest = verdict.contamination_audit.custody_digest

    # 1. Sem BlindReplicationAttestation (rodada interna pura) -> bloqueado fail-closed com rollback
    no_rep_decision = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
    )
    assert no_rep_decision.promoted is False
    assert no_rep_decision.stage is CandidateStage.ROLLED_BACK
    assert "missing_third_party_replication_evidence" in no_rep_decision.reasons
    assert no_rep_decision.active_artifact_digest == baseline.artifact_digest
    assert no_rep_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(no_rep_decision.rollback_receipt, baseline, ckpt)

    # Também bloqueia via run_bounded_cycle e EvaluatorInstrument sem replicação externa
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )
    cycle_no_rep = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=1),
        candidate_provider=lambda i: (_make_proposal(baseline, iteration=i), eval_input),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_priv,
        measured_at=NOW - 50,
        expires_at=NOW + 3600,
        now_fn=lambda: NOW,
        max_attempts=1,
        prereg_contract=prereg,
    )
    assert cycle_no_rep.final_stage is CandidateStage.ROLLED_BACK
    assert cycle_no_rep.active_artifact_digest == baseline.artifact_digest
    assert cycle_no_rep.decisions[0].promoted is False
    assert "missing_third_party_replication_evidence" in cycle_no_rep.decisions[0].reasons

    clean_evidence = _make_clean_replication_evidence(
        manifest=manifest,
        usage=eval_input.usage,
        custody_digest=custody_digest,
        rep_priv=rep_priv,
        rep_pub=rep_pub,
        external_registry=external_registry,
    )

    # 2. COI não zerado (coi_zero_certified=False, disclosure presente ou colisão de ator/org) -> bloqueado
    non_zero_coi = replace(
        clean_evidence,
        coi_zero_certified=False,
        coi_disclosures=("shared_funding_sponsor",),
    )
    dec_coi = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=non_zero_coi,
    )
    assert dec_coi.promoted is False
    assert dec_coi.stage is CandidateStage.ROLLED_BACK
    assert "coi_not_zero_certified" in dec_coi.reasons
    assert "non_zero_coi_detected" in dec_coi.reasons

    coi_actor_collision = _make_clean_replication_evidence(
        manifest=manifest,
        usage=eval_input.usage,
        custody_digest=custody_digest,
        rep_priv=rep_priv,
        rep_pub=rep_pub,
        external_registry=external_registry,
        evaluator_id=roster.candidate_generator.actor_id,
    )
    dec_actor_coi = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=coi_actor_collision,
    )
    assert dec_actor_coi.promoted is False
    assert "third_party_coi_actor_collision" in dec_actor_coi.reasons

    # 3. Assinatura Ed25519 adulterada ou chave interna compartilhada (TCB overlap) -> bloqueado
    tampered_sig = replace(
        clean_evidence,
        attestation=replace(clean_evidence.attestation, signature_hex="0" * 128),
    )
    dec_bad_sig = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=tampered_sig,
    )
    assert dec_bad_sig.promoted is False
    assert "invalid_blind_replication_signature" in dec_bad_sig.reasons

    internal_key_overlap = _make_clean_replication_evidence(
        manifest=manifest,
        usage=eval_input.usage,
        custody_digest=custody_digest,
        rep_priv=internal_priv,
        rep_pub=internal_pub,
        external_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({internal_pub})),
    )
    dec_tcb_overlap = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=internal_key_overlap,
    )
    assert dec_tcb_overlap.promoted is False
    assert "third_party_tcb_key_overlap" in dec_tcb_overlap.reasons

    # 4. Ambiente não isolado ou hashes divergentes (modelo, harness, seeds, custo) -> bloqueado
    bad_env_and_hashes = replace(
        clean_evidence,
        isolated_environment=False,
        model_hash=_hex64("0"),
        harness_hash=_hex64("f"),
        seeds_hash=_hex64("e"),
        cost_hash=_hex64("d"),
    )
    dec_hashes = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=bad_env_and_hashes,
    )
    assert dec_hashes.promoted is False
    assert "replication_environment_not_isolated" in dec_hashes.reasons
    assert "replication_model_hash_mismatch" in dec_hashes.reasons
    assert "replication_harness_hash_mismatch" in dec_hashes.reasons
    assert "replication_seeds_hash_mismatch" in dec_hashes.reasons
    assert "replication_cost_hash_mismatch" in dec_hashes.reasons

    # 5. Falha no ContaminationGuardCheck (sobreposição exata / canário / auditoria forjada) -> bloqueado
    leaked_text = "resolva o sistema linear esparso usando fatoracao cholesky deterministica"
    contaminated_sub = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=custody_digest,
        training_texts=(leaked_text,),
        eval_texts=(leaked_text,),
        canary_tokens=("ARKHE-CANARY-SECRET-42",),
        declared_clean=True,
        declared_disjoint_splits=True,
    )
    dec_contaminated = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=replace(clean_evidence, contamination_input=contaminated_sub),
    )
    assert dec_contaminated.promoted is False
    assert dec_contaminated.stage is CandidateStage.ROLLED_BACK
    assert "contamination_guard_failed:exact_sample_overlap" in dec_contaminated.reasons

    spoofed_verdict = replace(
        verdict,
        contamination_audit=ContaminationAuditResult(
            clean=True,
            disjoint_splits=True,
            dev_count=1,
            held_out_count=1,
            custody_digest=_hex64("0"),
            violations=("held_out_hash_leaked_to_executor",),
        ),
    )
    dec_spoofed_audit = pipeline.decide_promotion(
        intake,
        spoofed_verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=clean_evidence,
    )
    assert dec_spoofed_audit.promoted is False
    assert "contamination_guard_failed:invalid_custody_digest" in dec_spoofed_audit.reasons

    # 6. Promoção técnica permitida somente com replicação externa limpa, COI zerado e anti-contaminação OK
    promoted_decision = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=clean_evidence,
    )
    assert promoted_decision.promoted is True
    assert promoted_decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted_decision.active_artifact_digest == _hex64("f")
    assert promoted_decision.rollback_receipt is None
    assert promoted_decision.global_agi_validated is False
    assert promoted_decision.operational_authority_granted is False

    # Também passa ponta a ponta em run_bounded_cycle via EvaluatorInstrument
    promoted_cycle = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        candidate_provider=lambda i: (_make_proposal(baseline, iteration=i), eval_input),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_priv,
        measured_at=NOW - 50,
        expires_at=NOW + 3600,
        now_fn=lambda: NOW,
        max_attempts=1,
        replication_gate=gate,
        replication_provider=lambda _iter, _intake, v: _make_clean_replication_evidence(
            manifest=manifest,
            usage=v.budget_result.usage,
            custody_digest=v.contamination_audit.custody_digest,
            rep_priv=rep_priv,
            rep_pub=rep_pub,
            external_registry=external_registry,
        ),
        prereg_contract=prereg,
    )
    assert promoted_cycle.final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted_cycle.active_artifact_digest == _hex64("f")
    assert promoted_cycle.rollback_receipt is None
    assert promoted_cycle.global_agi_validated is False
    assert promoted_cycle.operational_authority_granted is False


def test_third_party_replication_gate_enforces_blind_replication_package_integrity_and_coi() -> (
    None
):
    """Consumidor ThirdPartyReplicationGate rejeita pacote adulterado/divergente/COI e aprova somente válido."""
    from arkhe_runtime.independent_assurance import build_blind_replication_package

    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    internal_priv, internal_pub = generate_evaluator_keypair()
    rep_priv, rep_pub = generate_evaluator_keypair()
    internal_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({internal_pub}))
    external_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    prereg: CognitivePreregContract = sign_cognitive_prereg_contract(
        contract_id=f"prereg-pkg-{manifest.experiment_id}",
        experiment_id=manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=NOW - 950,
        signer_private_key_hex=internal_priv,
    )
    gate = ThirdPartyReplicationGate(
        external_key_registry=external_registry,
        contamination_guard=ContaminationGuardCheck(),
        internal_organizations=("Arkhe Internal Research",),
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_priv,
        replication_gate=gate,
        prereg_contract=prereg,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=NOW - 100)
    eval_input = _make_eval_input()
    intake = pipeline.bind_candidate(_make_proposal(baseline))
    _, verdict = pipeline.evaluate_candidate(
        intake,
        eval_input,
        measured_at=NOW - 50,
        expires_at=NOW + 3600,
        now=NOW,
    )
    custody_digest = verdict.contamination_audit.custody_digest
    clean_evidence = _make_clean_replication_evidence(
        manifest=manifest,
        usage=eval_input.usage,
        custody_digest=custody_digest,
        rep_priv=rep_priv,
        rep_pub=rep_pub,
        external_registry=external_registry,
    )
    package = build_blind_replication_package(
        manifest=manifest,
        battery_verdict=verdict,
        roster=roster,
        internal_key_registry=internal_registry,
        bundle_digest=clean_evidence.attestation.replicated_bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 30,
    )

    # 1. Pacote adulterado (digest divergente) -> ThirdPartyReplicationGate bloqueia fail-closed
    tampered_pkg = replace(package, seeds_hash=_hex64("e"))
    dec_tampered = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=replace(clean_evidence, replication_package=tampered_pkg),
    )
    assert dec_tampered.promoted is False
    assert dec_tampered.stage is CandidateStage.ROLLED_BACK
    assert "blind_replication_package_failed:package_digest_mismatch" in dec_tampered.reasons
    assert "blind_replication_package_failed:seeds_hash_mismatch" in dec_tampered.reasons
    assert dec_tampered.global_agi_validated is False

    # 2. Pacote válido com organização interna/COI na atestação -> bloqueado fail-closed
    coi_evidence = _make_clean_replication_evidence(
        manifest=manifest,
        usage=eval_input.usage,
        custody_digest=custody_digest,
        rep_priv=rep_priv,
        rep_pub=rep_pub,
        external_registry=external_registry,
        organization="Arkhe Internal Research",
    )
    dec_coi = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=replace(coi_evidence, replication_package=package),
    )
    assert dec_coi.promoted is False
    assert "third_party_coi_organization_collision" in dec_coi.reasons
    assert (
        "blind_replication_package_failed:third_party_coi_organization_collision" in dec_coi.reasons
    )

    # 3. Pacote íntegro + atestação Ed25519 externa válida sem COI -> promoção técnica com global_agi_validated=False
    dec_ok = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=NOW,
        replication_evidence=replace(clean_evidence, replication_package=package),
    )
    assert dec_ok.promoted is True
    assert dec_ok.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert dec_ok.global_agi_validated is False
    assert dec_ok.operational_authority_granted is False
