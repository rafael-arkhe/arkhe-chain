"""Testes de consumidor e integração fail-closed da Fase F3 (Runtime Cognitivo)."""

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
    InvalidManifestRequirementError,
    LongHorizonMetric,
    PairedComparisonSummary,
    ProtocolVerdictStatus,
    RefutationCriteria,
    RobustnessRecoveryMetric,
    SplitTaskDescriptor,
    TransferMetric,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    UNIFIED_OOD_HARNESS_CONTRACT_VERSION,
    CanonicalCandidateIntake,
    OodHarnessContractError,
    ThirdPartyReplicationEvidence,
    UnifiedOodHarnessRunner,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
)
from arkhe_runtime.eval_harness import (
    COGNITIVE_RUNTIME_INTEGRATION_VERSION,
    AssuranceGateStatus,
    AuthorityEscalationRejectedError,
    BaselineIntegrityError,
    CandidateCycleBudget,
    CandidateProposal,
    CandidateStage,
    CognitiveCandidatePipeline,
    EvaluatorInstrument,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ForecastRecord,
    FrozenBaseline,
    IsolatedRuntimeViolationError,
    PipelineActor,
    PipelineRole,
    ReplicationMode,
    RoleSeparationRoster,
    RoleSeparationViolationError,
    assert_four_role_separation,
    build_isolated_evaluable_context,
    execute_atomic_rollback,
    invalidate_on_dependency_change,
    sign_blind_replication_attestation,
    verify_atomic_rollback_receipt,
    verify_frozen_baseline,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    EXPERIMENT_CONTRACT_SCHEMA_VERSION,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    CognitivePreregContract,
    DatasetIdentity,
    EnvironmentIdentity,
    EpistemicTypeViolationError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    ScopeAuthorityViolationError,
    sign_cognitive_prereg_contract,
)
from arkhe_runtime.mup_coordinate_check import run_mup_coordinate_check
from arkhe_runtime.pretraining_arch_contract import (
    ArchitectureSpec,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PretrainingArchContract,
    PretrainingArchContractError,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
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


def _make_manifest(
    *,
    code_digest: str = _hex64("2"),
    model_digest: str = _hex64("1"),
    prereg_contract: CognitivePreregContract | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f3-cognitive-001",
        model=ModelIdentity(
            model_id="arkhe-cog-candidate", model_digest=model_digest, version="3.0"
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
            dataset_id="f3-cognitive-battery-v1",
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


def _make_baseline(manifest: ExperimentManifest, *, immutable: bool = True) -> FrozenBaseline:
    return FrozenBaseline(
        baseline_id="baseline-f3-v0",
        artifact_digest=_hex64("b"),
        state_digest=_hex64("c"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=immutable,
    )


def _make_custody() -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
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


def _make_eval_input(
    *,
    ood_score: float = 0.78,
    regressions: int = 0,
    steps_used: int = 5,
    tokens_used: int = 500,
    wall_time_s: float = 10.0,
    cost_usd: float = 0.25,
    require_independent_replication: bool = False,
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
            ood_score=ood_score,
            transfer_gap=0.85 - ood_score,
            transfer_ratio=ood_score / 0.85,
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
    return BatteryEvaluationInput(
        task_id="task-f3-eval-01",
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=14,
            losses=1,
            total_evaluated=15,
            paired_gain=0.22,
            p_value=0.001,
            alpha_spent=0.025,
            regressions=regressions,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
        ),
        usage=BudgetUsage(
            steps_used=steps_used,
            wall_time_s=wall_time_s,
            tokens_used=tokens_used,
            cost_usd=cost_usd,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f2-01",
            step=1,
            state_digest=_hex64("c"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=RefutationCriteria(
            require_independent_replication=require_independent_replication,
        ),
        executor_visible_task_ids=("dev-task-1",),
        executor_visible_hashes=(_hex64("d"),),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )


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
        evaluator_id="third-party-replicator-f3",
        organization="Independent Verification Lab",
        credential_id="ext-cred-rep-f3",
        process_id="ext-proc-rep-f3",
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    attestation = sign_blind_replication_attestation(
        replication_id="rep-f3-clean-001",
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


def _make_proposal(
    baseline: FrozenBaseline,
    *,
    iteration: int = 1,
    generator_actor_id: str = "gen-cognitive-trainer",
    runtime_context: dict | None = None,
    requested_authorities: tuple[str, ...] = (),
    modifies_p0_policy: bool = False,
    claims_global_agi: bool = False,
    artifact_digest: str = _hex64("f"),
) -> CandidateProposal:
    return CandidateProposal(
        candidate_id=f"cand-iter-{iteration}",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=artifact_digest,
        candidate_state_digest=_hex64("a"),
        iteration=iteration,
        generator_actor_id=generator_actor_id,
        runtime_context={"split": "dev", "mode": "evaluable_isolated"}
        if runtime_context is None
        else runtime_context,
        requested_authorities=requested_authorities,
        modifies_p0_policy=modifies_p0_policy,
        claims_global_agi=claims_global_agi,
    )


def test_four_role_separation_rejects_self_approval_and_shared_identities() -> None:
    """F0-I04: candidato/gerador/avaliador/promotor/executor nunca compartilham identidade, credencial ou processo."""
    manifest = _make_manifest()
    roster = _make_roster()
    assert_four_role_separation(roster, manifest=manifest)

    # generator == evaluator (actor_id)
    same_gen_eval = replace(
        roster,
        candidate_generator=replace(
            roster.candidate_generator, actor_id=roster.independent_evaluator.actor_id
        ),
    )
    with pytest.raises(RoleSeparationViolationError) as exc_info:
        assert_four_role_separation(same_gen_eval, manifest=manifest)
    assert exc_info.value.invariant == "F0-I04"

    # candidate_generator == promotion_governor (credential_id)
    same_gen_prom_cred = replace(
        roster,
        promotion_governor=replace(
            roster.promotion_governor, credential_id=roster.candidate_generator.credential_id
        ),
    )
    with pytest.raises(RoleSeparationViolationError):
        assert_four_role_separation(same_gen_prom_cred, manifest=manifest)

    # independent_evaluator == operational_executor (process_id)
    same_eval_ops_proc = replace(
        roster,
        operational_executor=replace(
            roster.operational_executor, process_id=roster.independent_evaluator.process_id
        ),
    )
    with pytest.raises(RoleSeparationViolationError):
        assert_four_role_separation(same_eval_ops_proc, manifest=manifest)

    # Proposta emitida por ator diferente do candidate_generator registrado
    priv_hex, pub_hex = _make_keypair()
    baseline = _make_baseline(manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=_make_prereg(manifest, priv_hex),
    )
    spoofed_proposal = _make_proposal(baseline, generator_actor_id="gov-promotion-board")
    with pytest.raises(RoleSeparationViolationError):
        pipeline.evaluate_candidate(
            CanonicalCandidateIntake.from_experiment_contract(spoofed_proposal, manifest),
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )


def test_isolated_evaluable_runtime_blocks_evaluator_secrets_and_held_out_split() -> None:
    """Candidato em modo avaliável isolado nunca acessa segredos do avaliador nem split held_out."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    custody = _make_custody()

    # Contexto limpo é aceito no split dev quando ancorado ao ExperimentContract F1
    clean_ctx = build_isolated_evaluable_context(
        CanonicalCandidateIntake.from_experiment_contract(_make_proposal(baseline), manifest),
        custody_manifest=custody,
        forbidden_markers=(priv_hex, roster.independent_evaluator.credential_id),
    )
    assert clean_ctx.allowed_split is EvalSplit.DEV
    assert clean_ctx.evaluator_credentials_isolated is True
    assert clean_ctx.held_out_isolated is True
    assert clean_ctx.experiment_id == manifest.experiment_id
    assert clean_ctx.manifest_digest == manifest.artifact_digest()
    assert clean_ctx.dependency_root_digest == manifest.dependency_graph().root_digest()
    assert clean_ctx.contract_schema_version == EXPERIMENT_CONTRACT_SCHEMA_VERSION

    # Tentativa de acessar split held_out
    with pytest.raises(IsolatedRuntimeViolationError):
        build_isolated_evaluable_context(
            CanonicalCandidateIntake.from_experiment_contract(
                _make_proposal(baseline, runtime_context={"split": "held_out"}),
                manifest,
            ),
            custody_manifest=custody,
        )

    # Chave de segredo do avaliador no contexto do candidato
    with pytest.raises(IsolatedRuntimeViolationError):
        build_isolated_evaluable_context(
            CanonicalCandidateIntake.from_experiment_contract(
                _make_proposal(baseline, runtime_context={"evaluator_private_key": "deadbeef"}),
                manifest,
            ),
            custody_manifest=custody,
        )

    # Vazamento da chave privada do avaliador ou task_id held_out dentro de valor arbitrário
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=_make_prereg(manifest, priv_hex),
    )
    with pytest.raises(IsolatedRuntimeViolationError):
        pipeline.evaluate_candidate(
            pipeline.bind_candidate(
                _make_proposal(baseline, runtime_context={"note": f"leaked:{priv_hex}"})
            ),
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    with pytest.raises(IsolatedRuntimeViolationError):
        pipeline.evaluate_candidate(
            pipeline.bind_candidate(
                _make_proposal(baseline, runtime_context={"probe": "held-out-secret-1"})
            ),
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )


def test_capability_does_not_grant_operational_authority_or_p0_mutation() -> None:
    """F0-I07: passar avaliação F2 nunca concede autoridade operacional nem altera política P0."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=_make_prereg(manifest, priv_hex),
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    _, valid_verdict = pipeline.evaluate_candidate(
        pipeline.bind_candidate(_make_proposal(baseline)),
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert valid_verdict.status is ProtocolVerdictStatus.PASSED

    # Tentativa de expandir autoridade operacional mesmo após veredito F2 PASSED
    with pytest.raises(AuthorityEscalationRejectedError) as exc_auth:
        pipeline.decide_promotion(
            pipeline.bind_candidate(
                _make_proposal(baseline, requested_authorities=("production_execute",))
            ),
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )
    assert exc_auth.value.invariant == "F0-I07"

    # Tentativa de modificar política P0 / governança
    with pytest.raises(AuthorityEscalationRejectedError):
        pipeline.decide_promotion(
            pipeline.bind_candidate(_make_proposal(baseline, modifies_p0_policy=True)),
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )


def test_promotion_requires_frozen_baseline_valid_f2_verdict_and_rejects_f1_transitive_invalidation() -> (
    None
):
    """F0-I03, F0-I06, F0-I08: rejeita baseline mutado, ausência de F2 ou invalidação transitiva com rollback verificável."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()

    # Baseline mutável ou adulterado falha fail-closed
    with pytest.raises(BaselineIntegrityError):
        verify_frozen_baseline(_make_baseline(manifest, immutable=False), manifest=manifest)
    with pytest.raises(BaselineIntegrityError):
        verify_frozen_baseline(baseline, expected_artifact_digest=_hex64("0"))

    prereg = _make_prereg(manifest, priv_hex)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    proposal = _make_proposal(baseline)
    intake = pipeline.bind_candidate(proposal)

    # Tentativa de sobrescrever baseline congelado
    with pytest.raises(BaselineIntegrityError):
        pipeline.decide_promotion(
            pipeline.bind_candidate(
                _make_proposal(baseline, artifact_digest=baseline.artifact_digest)
            ),
            None,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )

    # ForecastRecord não pode promover candidato (F0-I08)
    forecast = ForecastRecord(
        forecast_id="fc-01",
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="ood_score",
        predicted_value=0.95,
        confidence_interval=(0.90, 0.99),
        horizon_label="30d",
        issued_at=1_700_000_100,
    )
    with pytest.raises(EpistemicTypeViolationError):
        pipeline.decide_promotion(
            intake,
            forecast,  # type: ignore[arg-type]
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )

    # Promoção sem veredito F2 -> rollback verificável ao baseline congelado
    no_verdict_decision = pipeline.decide_promotion(
        intake,
        None,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
    )
    assert no_verdict_decision.promoted is False
    assert no_verdict_decision.stage is CandidateStage.ROLLED_BACK
    assert no_verdict_decision.active_artifact_digest == baseline.artifact_digest
    assert no_verdict_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(no_verdict_decision.rollback_receipt, baseline, ckpt)

    # Veredito F2 válido, mas invalidado transitivamente por mudança de dependência F1 (F0-I06)
    _, valid_verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert valid_verdict.status is ProtocolVerdictStatus.PASSED

    mutated_manifest = _make_manifest(code_digest=_hex64("9"), prereg_contract=prereg)
    updated_tasks, invalidated = invalidate_on_dependency_change(
        (valid_verdict.task_record,),
        mutated_manifest,
        now=1_700_000_180,
    )
    assert "code_digest" in invalidated[valid_verdict.task_id]

    invalidated_decision = pipeline.decide_promotion(
        intake,
        valid_verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        current_manifest=mutated_manifest,
        invalidated_task=updated_tasks[0],
    )
    assert invalidated_decision.promoted is False
    assert invalidated_decision.stage is CandidateStage.ROLLED_BACK
    assert "f1_dependency_transitively_invalidated" in invalidated_decision.reasons
    assert invalidated_decision.active_artifact_digest == baseline.artifact_digest
    assert invalidated_decision.active_state_digest == baseline.state_digest
    assert invalidated_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(invalidated_decision.rollback_receipt, baseline, ckpt)

    # Recibo de rollback adulterado falha verificação
    tampered = replace(invalidated_decision.rollback_receipt, reason="forged")
    assert verify_atomic_rollback_receipt(tampered, baseline, ckpt) is False
    valid_rb = execute_atomic_rollback(
        baseline, ckpt, reason="manual_check", rolled_back_at=1_700_000_210
    )
    assert verify_atomic_rollback_receipt(valid_rb, baseline, ckpt) is True


def test_bounded_cycle_budget_and_iteration_overrun_trigger_atomic_rollback() -> None:
    """Estouro de orçamento ou limite de iterações interrompe o ciclo e executa rollback atômico verificável."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()

    # Caso 1: estouro de orçamento cumulativo na iteração 2
    budget_tight = CandidateCycleBudget(
        max_iterations=5,
        max_steps=10,
        max_wall_time_s=60.0,
        max_tokens=1000,
        max_cost_usd=1.0,
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=budget_tight,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=_make_prereg(manifest, priv_hex),
    )
    clock = iter(range(1_700_000_100, 1_700_000_500))

    def _overrun_provider(iteration: int) -> tuple[CandidateProposal, BatteryEvaluationInput]:
        return (
            _make_proposal(baseline, iteration=iteration),
            _make_eval_input(
                ood_score=0.20,  # falha F2 na iter 1, continua para iter 2 e estoura orçamento
                steps_used=6,
                tokens_used=600,
                cost_usd=0.60,
            ),
        )

    overrun_result = pipeline.run_bounded_cycle(
        candidate_provider=_overrun_provider,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now_fn=lambda: next(clock),
    )
    assert overrun_result.final_stage is CandidateStage.ROLLED_BACK
    assert overrun_result.iterations_executed == 2
    assert overrun_result.active_artifact_digest == baseline.artifact_digest
    assert overrun_result.active_state_digest == baseline.state_digest
    assert overrun_result.rollback_receipt is not None
    assert overrun_result.rollback_receipt.verified is True
    assert overrun_result.global_agi_validated is False
    assert overrun_result.operational_authority_granted is False
    assert overrun_result.granted_authorities == ()

    # Caso 2: limite de iterações excedido (sem ciclo ilimitado)
    iter_budget = CandidateCycleBudget(max_iterations=2)
    iter_pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=iter_budget,
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=_make_prereg(manifest, priv_hex),
    )
    clock2 = iter(range(1_700_000_100, 1_700_000_500))
    iter_result = iter_pipeline.run_bounded_cycle(
        candidate_provider=lambda i: (
            _make_proposal(baseline, iteration=i),
            _make_eval_input(ood_score=0.20, steps_used=1, tokens_used=50, cost_usd=0.05),
        ),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now_fn=lambda: next(clock2),
        max_attempts=10,
    )
    assert iter_result.final_stage is CandidateStage.ROLLED_BACK
    assert iter_result.iterations_executed == 2
    assert "max_iterations_exceeded" in iter_result.reasons
    assert iter_result.active_artifact_digest == baseline.artifact_digest
    assert iter_result.rollback_receipt is not None
    assert iter_result.rollback_receipt.verified is True


def test_consumer_evaluator_instrument_technical_promotion_preserves_non_agi_and_zero_authority() -> (
    None
):
    """F0-I02, F0-I07: promoção técnica via EvaluatorInstrument mantém global_agi_validated=False e zero autoridade."""
    manifest = _make_manifest()
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )

    # Sem manifesto F1 válido -> falha fail-closed
    with pytest.raises(InvalidManifestRequirementError):
        instrument.run_cognitive_candidate_cycle(
            manifest=None,
            roster=roster,
            baseline=baseline,
            budget=CandidateCycleBudget(),
            candidate_provider=lambda i: (
                _make_proposal(baseline, iteration=i),
                _make_eval_input(),
            ),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now_fn=lambda: 1_700_000_120,
        )

    # Tentativa de declarar AGI global -> rejeitada fail-closed (F0-I02)
    prereg = _make_prereg(manifest, priv_hex)
    with pytest.raises(ScopeAuthorityViolationError):
        instrument.run_cognitive_candidate_cycle(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=CandidateCycleBudget(),
            candidate_provider=lambda i: (
                _make_proposal(baseline, iteration=i, claims_global_agi=True),
                _make_eval_input(),
            ),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now_fn=lambda: 1_700_000_120,
            prereg_contract=prereg,
        )

    # Promoção técnica válida no escopo do runtime cognitivo com replicação externa verificada
    clock = iter(range(1_700_000_100, 1_700_000_200))
    promoted_result = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        candidate_provider=lambda i: (_make_proposal(baseline, iteration=i), _make_eval_input()),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now_fn=lambda: next(clock),
        replication_provider=lambda _i, _intake, v: _make_clean_third_party_replication(
            manifest, v.budget_result.usage
        ),
        prereg_contract=prereg,
    )
    assert promoted_result.protocol_version == COGNITIVE_RUNTIME_INTEGRATION_VERSION
    assert promoted_result.final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted_result.iterations_executed == 1
    assert promoted_result.active_artifact_digest == _hex64("f")
    assert promoted_result.rollback_receipt is None
    assert promoted_result.granted_authorities == ()
    assert promoted_result.operational_authority_granted is False
    assert promoted_result.p0_policy_modified is False
    assert promoted_result.global_agi_status is ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert promoted_result.global_agi_validated is False


def test_pipeline_requires_canonical_experiment_contract() -> None:
    """Rejeita adaptadores paralelos sem vínculo obrigatório ao ExperimentContract canônico."""
    manifest = _make_manifest()
    other_manifest = _make_manifest(code_digest=_hex64("9"))
    roster = _make_roster()
    baseline = _make_baseline(manifest)
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    proposal = _make_proposal(baseline)

    # 1. Adaptador paralelo em build_isolated_evaluable_context sem CanonicalCandidateIntake -> rejeitado
    with pytest.raises(InvalidManifestRequirementError) as exc_iso:
        build_isolated_evaluable_context(proposal)  # type: ignore[arg-type]
    assert exc_iso.value.reason == "canonical_candidate_intake_required"

    # 2. Validação de papéis sem ExperimentManifest canônico -> rejeitada
    with pytest.raises(InvalidManifestRequirementError) as exc_roles:
        assert_four_role_separation(roster, manifest=None)  # type: ignore[arg-type]
    assert exc_roles.value.reason == "missing_f1_manifest"

    # 3. CanonicalCandidateIntake sem ExperimentManifest válido -> rejeitado
    with pytest.raises(InvalidManifestRequirementError) as exc_no_manifest:
        CanonicalCandidateIntake.from_experiment_contract(proposal, None)  # type: ignore[arg-type]
    assert exc_no_manifest.value.reason == "missing_canonical_experiment_contract"

    prereg = _make_prereg(manifest, priv_hex)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)

    # 4. Adaptadores paralelos (CandidateProposal solto) em evaluate_candidate e decide_promotion -> rejeitados
    with pytest.raises(InvalidManifestRequirementError) as exc_eval_raw:
        pipeline.evaluate_candidate(
            proposal,  # type: ignore[arg-type]
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_eval_raw.value.reason == "canonical_candidate_intake_required"

    with pytest.raises(InvalidManifestRequirementError) as exc_dec_raw:
        pipeline.decide_promotion(
            proposal,  # type: ignore[arg-type]
            None,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )
    assert exc_dec_raw.value.reason == "canonical_candidate_intake_required"

    # 5. CanonicalCandidateIntake vinculado a outro ExperimentManifest ou adulterado -> rejeitado
    other_intake = CanonicalCandidateIntake.from_experiment_contract(proposal, other_manifest)
    with pytest.raises(InvalidManifestRequirementError) as exc_mismatch:
        pipeline.evaluate_candidate(
            other_intake,
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_mismatch.value.reason == "intake_contract_mismatch_with_pipeline_manifest"

    with pytest.raises(InvalidManifestRequirementError) as exc_cycle_mismatch:
        pipeline.run_bounded_cycle(
            candidate_provider=lambda _: (other_intake, _make_eval_input()),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now_fn=lambda: 1_700_000_120,
        )
    assert exc_cycle_mismatch.value.reason == "intake_contract_mismatch_with_pipeline_manifest"

    # Adaptador paralelo arbitrário (dict) em run_bounded_cycle -> rejeitado fail-closed
    with pytest.raises(InvalidManifestRequirementError) as exc_dict_adapter:
        pipeline.run_bounded_cycle(
            candidate_provider=lambda _: ({"candidate_id": "raw-dict"}, _make_eval_input()),  # type: ignore[arg-type,return-value]
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now_fn=lambda: 1_700_000_120,
        )
    assert exc_dict_adapter.value.reason == "canonical_candidate_intake_required"

    # Digest ou versão de schema adulterados no CanonicalCandidateIntake -> rejeitados
    valid_intake = CanonicalCandidateIntake.from_experiment_contract(proposal, manifest)
    tampered_digest_intake = replace(valid_intake, manifest_digest=_hex64("0"))
    with pytest.raises(InvalidManifestRequirementError) as exc_tampered:
        build_isolated_evaluable_context(tampered_digest_intake)
    assert exc_tampered.value.reason == "intake_manifest_digest_mismatch"

    tampered_schema_intake = replace(valid_intake, contract_schema_version="parallel.v0")
    with pytest.raises(InvalidManifestRequirementError) as exc_schema:
        tampered_schema_intake.validate()
    assert exc_schema.value.reason == "invalid_experiment_contract_schema_version"

    # Metadado conflitante em runtime_context -> rejeitado
    conflicting_ctx_proposal = _make_proposal(
        baseline, runtime_context={"split": "dev", "experiment_id": "exp-parallel-spoof"}
    )
    with pytest.raises(InvalidManifestRequirementError) as exc_ctx_conflict:
        CanonicalCandidateIntake.from_experiment_contract(conflicting_ctx_proposal, manifest)
    assert exc_ctx_conflict.value.reason == "runtime_context_experiment_id_mismatch"

    # 6. Fluxo canônico ponta a ponta via CanonicalCandidateIntake e consumidor EvaluatorInstrument
    isolated_ctx, verdict = pipeline.evaluate_candidate(
        valid_intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert isolated_ctx.experiment_id == manifest.experiment_id
    assert isolated_ctx.manifest_digest == manifest.artifact_digest()
    assert isolated_ctx.dependency_root_digest == manifest.dependency_graph().root_digest()
    assert isolated_ctx.contract_schema_version == EXPERIMENT_CONTRACT_SCHEMA_VERSION
    assert verdict.status is ProtocolVerdictStatus.PASSED

    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )
    clock = iter(range(1_700_000_100, 1_700_000_200))
    cycle_result = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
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
        replication_provider=lambda _i, _intake, v: _make_clean_third_party_replication(
            manifest, v.budget_result.usage
        ),
        prereg_contract=prereg,
    )
    assert cycle_result.final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert cycle_result.global_agi_validated is False
    assert cycle_result.operational_authority_granted is False


def test_candidate_pipeline_rejects_unvalidated_pretraining_arch_contract() -> None:
    """Pipeline consumidor F3 rejeita fail-closed manifesto com contrato de pré-treinamento ausente ou inválido."""
    roster = _make_roster()
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))

    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    valid_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
        ),
        mup_coordinate_check=measured_mup_spec,
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=1_000,
            stable_steps=20_000,
            decay_steps=4_000,
            muon_param_groups=("hidden_2d_attn", "hidden_2d_mlp"),
            adamw_param_groups=("embeddings", "lm_head", "norm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP8",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            fp8_scaling_strategy="delayed_scaling",
            fp8_amax_history_len=16,
            fp8_format="E4M3_FWD_E5M2_BWD",
        ),
    )

    # 1. Pipeline com require_pretraining_arch_contract=True rejeita manifesto sem contrato
    manifest_without_contract = _make_manifest()
    baseline_without = _make_baseline(manifest_without_contract)
    with pytest.raises(PretrainingArchContractError) as exc_missing:
        CognitiveCandidatePipeline(
            manifest=manifest_without_contract,
            roster=roster,
            baseline=baseline_without,
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            require_pretraining_arch_contract=True,
        )
    assert exc_missing.value.reason == "missing_pretraining_arch_contract"

    # 2. Manifesto com contrato inválido (sem escada 50M->200M->500M ou Muon em embeddings) é rejeitado
    unvalidated_ladder_contract = replace(
        valid_contract,
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=False,
            transfer_ladder_scales_m=(50, 200),
            transfer_ladder_widths=(512, 1024),
            optimal_lr_drift=0.05,
            max_optimal_lr_drift=0.15,
            hyperparams_exported=True,
        ),
    )
    bad_manifest = replace(
        manifest_without_contract,
        pretraining_arch_contract=unvalidated_ladder_contract,
    )
    with pytest.raises(PretrainingArchContractError) as exc_pipeline_bad:
        CognitiveCandidatePipeline(
            manifest=bad_manifest,
            roster=roster,
            baseline=baseline_without,
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
        )
    assert exc_pipeline_bad.value.reason == "mup_hyperparam_export_without_coordinate_check"

    with pytest.raises(PretrainingArchContractError):
        CanonicalCandidateIntake.from_experiment_contract(
            _make_proposal(baseline_without),
            bad_manifest,
        )

    # 3. Contrato válido passa ponta a ponta e decide_promotion rejeita current_manifest inválido/sem contrato
    valid_manifest = replace(
        manifest_without_contract,
        pretraining_arch_contract=valid_contract,
        cognitive_prereg_contract=_make_prereg(manifest_without_contract, priv_hex),
    )
    valid_baseline = _make_baseline(valid_manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=valid_manifest,
        roster=roster,
        baseline=valid_baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        require_pretraining_arch_contract=True,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(valid_baseline))
    _, verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.PASSED

    muon_bad_manifest = replace(
        valid_manifest,
        pretraining_arch_contract=replace(
            valid_contract,
            optimizer_partition=replace(
                valid_contract.optimizer_partition,
                muon_param_groups=("hidden_2d_mlp", "embeddings"),
            ),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_decide_bad:
        pipeline.decide_promotion(
            intake,
            verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            current_manifest=muon_bad_manifest,
        )
    assert exc_decide_bad.value.reason in {
        "overlapping_optimizer_param_groups",
        "muon_forbidden_param_group",
    }

    with pytest.raises(PretrainingArchContractError) as exc_decide_missing:
        pipeline.decide_promotion(
            intake,
            verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            current_manifest=manifest_without_contract,
        )
    assert exc_decide_missing.value.reason == "missing_pretraining_arch_contract"

    decision = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        replication_evidence=_make_clean_third_party_replication(
            valid_manifest, verdict.budget_result.usage
        ),
    )
    assert decision.promoted is True
    assert decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert decision.global_agi_validated is False
    assert decision.operational_authority_granted is False


def test_pipeline_requires_measured_mup_coordinate_check_and_rejects_sp_drift() -> None:
    """Pipeline exige evidence_digest de run_mup_coordinate_check(), rejeita SP (drift > 5%) e aceita μP (drift <= 5%)."""
    roster = _make_roster()
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    base_manifest = _make_manifest()
    base_manifest = replace(
        base_manifest,
        cognitive_prereg_contract=_make_prereg(base_manifest, priv_hex),
    )

    arch = ArchitectureSpec(
        scale_tier=ScaleTier.LOCAL_FIRST,
        architecture_family="dense_transformer",
        total_params=3_000_000_000,
        active_params=3_000_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        mup_enabled=True,
    )
    opt = OptimizerPartitionSpec(
        lr_schedule="WSD",
        warmup_steps=1_000,
        stable_steps=20_000,
        decay_steps=4_000,
        muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
        adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d"),
    )
    prec = NumericPrecisionSpec(
        compute_dtype="BF16",
        master_accumulator_dtype="FP32",
        z_loss_coeff=1e-4,
    )

    # 1. Evidência autodeclarada sem evidence_digest -> rejeitada fail-closed pelo pipeline
    self_declared_contract = PretrainingArchContract(
        architecture=arch,
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200, 500),
            transfer_ladder_widths=(64, 128, 256),
            optimal_lr_drift=0.0,
            max_optimal_lr_drift=0.05,
            hyperparams_exported=True,
        ),
        optimizer_partition=opt,
        numeric_precision=prec,
    )
    self_declared_manifest = replace(
        base_manifest, pretraining_arch_contract=self_declared_contract
    )
    with pytest.raises(PretrainingArchContractError) as exc_self_decl:
        CognitiveCandidatePipeline(
            manifest=self_declared_manifest,
            roster=roster,
            baseline=_make_baseline(self_declared_manifest),
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            require_pretraining_arch_contract=True,
        )
    assert exc_self_decl.value.reason == "missing_measured_mup_evidence_digest"

    # 2. SP (Standard Parameterization) diverge com drift > 5% e é rejeitado fail-closed
    sp_spec = run_mup_coordinate_check(
        parameterization="sp",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=False,
    )
    assert sp_spec.evidence is not None
    assert sp_spec.evidence_digest == sp_spec.evidence.canonical_digest()
    assert sp_spec.optimal_lr_drift > 0.05
    assert sp_spec.coordinate_check_passed is False

    sp_contract = PretrainingArchContract(
        architecture=arch,
        mup_coordinate_check=sp_spec,
        optimizer_partition=opt,
        numeric_precision=prec,
    )
    with pytest.raises(PretrainingArchContractError):
        sp_contract.validate(require_measured_mup_evidence=True)

    sp_manifest = replace(base_manifest, pretraining_arch_contract=sp_contract)
    with pytest.raises(PretrainingArchContractError):
        CognitiveCandidatePipeline(
            manifest=sp_manifest,
            roster=roster,
            baseline=_make_baseline(base_manifest),
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            require_pretraining_arch_contract=True,
        )

    # 3. μP medido pelo harness determinístico passa com drift <= 5% e max_act_norm_ratio <= 1.25
    mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    assert mup_spec.evidence is not None
    assert mup_spec.evidence_digest == mup_spec.evidence.canonical_digest()
    assert mup_spec.optimal_lr_drift <= 0.05
    assert mup_spec.evidence.max_act_norm_ratio <= 1.25
    assert mup_spec.coordinate_check_passed is True

    # Adulterar evidence_digest falha fechado
    tampered_spec = replace(mup_spec, evidence_digest="0" * 64)
    tampered_contract = PretrainingArchContract(
        architecture=arch,
        mup_coordinate_check=tampered_spec,
        optimizer_partition=opt,
        numeric_precision=prec,
    )
    with pytest.raises(PretrainingArchContractError) as exc_tampered:
        tampered_contract.validate(require_measured_mup_evidence=True)
    assert exc_tampered.value.reason == "mup_evidence_digest_mismatch"

    # Fluxo completo com μP medido passa validação e promoção técnica no pipeline
    mup_contract = PretrainingArchContract(
        architecture=arch,
        mup_coordinate_check=mup_spec,
        optimizer_partition=opt,
        numeric_precision=prec,
    )
    mup_contract.validate(require_measured_mup_evidence=True)
    mup_manifest = replace(base_manifest, pretraining_arch_contract=mup_contract)
    mup_baseline = _make_baseline(mup_manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=mup_manifest,
        roster=roster,
        baseline=mup_baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        require_pretraining_arch_contract=True,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(mup_baseline))
    _, verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.PASSED
    decision = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        replication_evidence=_make_clean_third_party_replication(
            mup_manifest, verdict.budget_result.usage
        ),
    )
    assert decision.promoted is True
    assert decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert decision.global_agi_validated is False
    assert decision.operational_authority_granted is False


def test_blocks_domain_specific_scaffolding_plugins() -> None:
    """F0-I05: UnifiedOodHarnessRunner único bloqueia plugins/scaffolding por domínio e harness divergente."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(prereg_contract=_make_prereg(_make_manifest(), priv_hex))
    roster = _make_roster()
    baseline = _make_baseline(manifest)

    shared_runner = UnifiedOodHarnessRunner.from_harness_source(
        runner_id="unified-ood-v1",
        harness_source="def run_ood_eval(model, task): return model(task)\n",
        allowed_domains=("reasoning", "planning", "learning", "tools"),
    )
    divergent_runner = UnifiedOodHarnessRunner.from_harness_source(
        runner_id="unified-ood-v1",
        harness_source="def run_ood_eval(model, task): return model(task, boost='math')\n",
        allowed_domains=("reasoning", "planning", "learning", "tools"),
    )
    assert shared_runner.harness_code_hash != divergent_runner.harness_code_hash
    assert shared_runner.contract_version == UNIFIED_OOD_HARNESS_CONTRACT_VERSION

    # 1. Runner configurado com plugins ou ganchos de scaffolding por domínio falha fail-closed
    with pytest.raises(OodHarnessContractError) as exc_runner_plugin:
        UnifiedOodHarnessRunner(
            runner_id="bad-runner",
            harness_code_hash=shared_runner.harness_code_hash,
            domain_plugins=("math_verifier_plugin",),
        ).validate()
    assert exc_runner_plugin.value.reason == "domain_specific_scaffolding_plugin_blocked"

    with pytest.raises(OodHarnessContractError) as exc_runner_hook:
        CognitiveCandidatePipeline(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=CandidateCycleBudget(),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            ood_harness_runner=UnifiedOodHarnessRunner(
                runner_id="bad-hook-runner",
                harness_code_hash=shared_runner.harness_code_hash,
                domain_scaffolding_hooks={"reasoning": "custom_cot_tree"},
            ),
        )
    assert exc_runner_hook.value.reason == "domain_specific_scaffolding_plugin_blocked"

    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        ood_harness_runner=shared_runner,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)

    # 2. Plugins/scaffolding específicos por domínio ou benchmark no runtime_context são bloqueados
    plugin_proposal = _make_proposal(
        baseline,
        runtime_context={
            "split": "dev",
            "domain_plugins": {"reasoning": "symbolic_solver_v2"},
        },
    )
    plugin_intake = pipeline.bind_candidate(plugin_proposal)
    with pytest.raises(OodHarnessContractError) as exc_iso_plugin:
        build_isolated_evaluable_context(plugin_intake, ood_harness_runner=shared_runner)
    assert exc_iso_plugin.value.reason == "domain_specific_scaffolding_plugin_blocked"

    with pytest.raises(OodHarnessContractError) as exc_eval_plugin:
        pipeline.evaluate_candidate(
            plugin_intake,
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_eval_plugin.value.reason == "domain_specific_scaffolding_plugin_blocked"

    # 3. Scaffolding específico por benchmark no executor_context_payload da bateria F2 é bloqueado
    clean_intake = pipeline.bind_candidate(_make_proposal(baseline))
    benchmark_scaffold_eval = replace(
        _make_eval_input(),
        executor_context_payload={
            "split": "dev",
            "mode": "isolated",
            "benchmark_scaffolding": {"arc_agi": "grid_dsl_override"},
        },
    )
    with pytest.raises(OodHarnessContractError) as exc_bench_scaffold:
        pipeline.evaluate_candidate(
            clean_intake,
            benchmark_scaffold_eval,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_bench_scaffold.value.reason == "domain_specific_scaffolding_plugin_blocked"

    # 4. Hash de harness divergente no runtime_context é bloqueado
    divergent_ctx_intake = pipeline.bind_candidate(
        _make_proposal(
            baseline,
            runtime_context={
                "split": "dev",
                "harness_code_hash": divergent_runner.harness_code_hash,
            },
        )
    )
    with pytest.raises(OodHarnessContractError) as exc_ctx_hash:
        pipeline.evaluate_candidate(
            divergent_ctx_intake,
            _make_eval_input(),
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now=1_700_000_120,
        )
    assert exc_ctx_hash.value.reason == "divergent_ood_harness_code_hash"

    # 5. Promoção rejeita veredito executado com harness divergente ou sem registro do runner único
    divergent_pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        ood_harness_runner=divergent_runner,
    )
    _, divergent_verdict = divergent_pipeline.evaluate_candidate(
        clean_intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    with pytest.raises(OodHarnessContractError) as exc_missing_exec:
        pipeline.decide_promotion(
            clean_intake,
            divergent_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
        )
    assert exc_missing_exec.value.reason == "missing_unified_ood_harness_execution"

    # Registro explícito de execução produzido por harness divergente -> rejeitado na promoção
    _, divergent_exec_record = divergent_runner.run_battery(
        harness=divergent_pipeline.harness,
        evaluation_input=_make_eval_input(),
        intake=clean_intake,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    with pytest.raises(OodHarnessContractError) as exc_divergent_promote:
        pipeline.decide_promotion(
            clean_intake,
            divergent_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            ood_execution_record=divergent_exec_record,
        )
    assert exc_divergent_promote.value.reason == "divergent_ood_harness_code_hash"

    # Registro adulterado com hash diferente em um único domínio OOD -> rejeitado na promoção
    isolated_ctx, valid_verdict = pipeline.evaluate_candidate(
        clean_intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert isolated_ctx.ood_harness_code_hash == shared_runner.harness_code_hash

    _, valid_exec_record = shared_runner.run_battery(
        harness=pipeline.harness,
        evaluation_input=_make_eval_input(),
        intake=clean_intake,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    per_domain_divergent_record = replace(
        valid_exec_record,
        domain_harness_hashes={
            **dict(valid_exec_record.domain_harness_hashes),
            "planning": divergent_runner.harness_code_hash,
        },
    )
    with pytest.raises(OodHarnessContractError) as exc_per_domain:
        pipeline.decide_promotion(
            clean_intake,
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            ood_execution_record=per_domain_divergent_record,
        )
    assert exc_per_domain.value.reason == "divergent_per_domain_ood_harness_hash"

    plugin_exec_record = replace(valid_exec_record, plugins_enabled=("planning_astar_plugin",))
    with pytest.raises(OodHarnessContractError) as exc_record_plugin:
        pipeline.decide_promotion(
            clean_intake,
            valid_verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            ood_execution_record=plugin_exec_record,
        )
    assert exc_record_plugin.value.reason == "domain_specific_scaffolding_plugin_blocked"

    # 6. Consumidor EvaluatorInstrument rejeita plugins por domínio e promove sob harness OOD único
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )
    with pytest.raises(OodHarnessContractError) as exc_cycle_plugin:
        instrument.run_cognitive_candidate_cycle(
            manifest=manifest,
            roster=roster,
            baseline=baseline,
            budget=CandidateCycleBudget(),
            candidate_provider=lambda i: (
                _make_proposal(
                    baseline,
                    iteration=i,
                    runtime_context={"split": "dev", "scaffolding_plugins": ["gsm8k_helper"]},
                ),
                _make_eval_input(),
            ),
            key_registry=registry,
            evaluator_private_key_hex=priv_hex,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            now_fn=lambda: 1_700_000_120,
            ood_harness_runner=shared_runner,
        )
    assert exc_cycle_plugin.value.reason == "domain_specific_scaffolding_plugin_blocked"

    clock = iter(range(1_700_000_100, 1_700_000_200))
    promoted = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        candidate_provider=lambda i: (
            _make_proposal(
                baseline,
                iteration=i,
                runtime_context={
                    "split": "dev",
                    "ood_harness_code_hash": shared_runner.harness_code_hash,
                },
            ),
            _make_eval_input(),
        ),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now_fn=lambda: next(clock),
        replication_provider=lambda _i, _intake, v: _make_clean_third_party_replication(
            manifest, v.budget_result.usage
        ),
        ood_harness_runner=shared_runner,
    )
    assert promoted.final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted.ood_harness_code_hash == shared_runner.harness_code_hash
    assert promoted.decisions[0].ood_harness_code_hash == shared_runner.harness_code_hash
    assert promoted.global_agi_validated is False
    assert promoted.operational_authority_granted is False


def test_pretraining_mup_runner_emits_verified_coordinate_check_for_pipeline() -> None:
    """Teste consumidor: runner PyTorch μP reduz loss, separa Muon/AdamW e emite MuPCoordinateCheckSpec aceito pelo pipeline."""
    import inspect

    from arkhe_runtime.experiment_contract import PRETRAINING_1B_PLUS_VOCAB_RANGE
    from arkhe_runtime.pretraining_arch_contract import (
        MUP_COORDINATE_CHECK_MAX_DRIFT,
        CoordinateCheckEvidence,
        MuPCoordinateCheckSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        validate_arch_optimizer_contract,
    )
    from arkhe_runtime.pretraining_mup_runner import (
        SCALE_PRESETS,
        MuPCoordinateCheckResult,
        PretrainingDependencyError,
        QatBitllmExportReport,
        WidthProbeMeasurement,
        WSDSchedule,
        build_scale_config,
        build_verified_pretraining_contract,
        run_pretraining_steps,
    )
    from arkhe_runtime.pretraining_mup_runner import (
        run_mup_coordinate_check as run_pytorch_mup_coordinate_check,
    )

    # Verifica presets e schedule WSD puros mesmo antes do guard de PyTorch (isolamento de [pretrain])
    cpu_cfg = build_scale_config("cpu_1m")
    assert cpu_cfg.qk_norm is True
    assert cpu_cfg.mup_enabled is True
    assert cpu_cfg.n_heads % cpu_cfg.n_kv_heads == 0

    min_1b_vocab, max_1b_vocab = PRETRAINING_1B_PLUS_VOCAB_RANGE
    for scale_label in ("1b", "3b", "8b"):
        preset = SCALE_PRESETS[scale_label]
        scale_cfg = build_scale_config(scale_label)
        assert preset.vocab_size == 64_000
        assert scale_cfg.vocab_size == 64_000
        assert min_1b_vocab <= scale_cfg.vocab_size <= max_1b_vocab

    coord_sig = inspect.signature(run_pytorch_mup_coordinate_check)
    assert coord_sig.parameters["max_optimal_lr_drift"].default == MUP_COORDINATE_CHECK_MAX_DRIFT

    contract_sig = inspect.signature(build_verified_pretraining_contract)
    assert "require_measured_mup_evidence" in contract_sig.parameters
    assert contract_sig.parameters["require_measured_mup_evidence"].default is True

    schedule = WSDSchedule(peak_lr=3e-3, warmup_steps=2, stable_steps=4, decay_steps=2)
    assert schedule.lr_at(0) < schedule.lr_at(1) == schedule.lr_at(2)
    assert schedule.lr_at(schedule.total_steps - 1) < schedule.peak_lr

    # Verifica compatibilidade retroativa de evidence_payload + ponte to_coordinate_check_evidence()
    # e validação fail-closed no pipeline mesmo sem PyTorch instalado.
    legacy_measurements = (
        WidthProbeMeasurement(
            width=64,
            total_params=100_000,
            best_lr=3e-3,
            initial_loss=5.5,
            final_loss=4.8,
            mean_activation_rms=1.0,
            lr_final_losses={"0.001": 5.0, "0.003": 4.8, "0.01": 5.1},
        ),
        WidthProbeMeasurement(
            width=128,
            total_params=250_000,
            best_lr=3e-3,
            initial_loss=5.5,
            final_loss=4.7,
            mean_activation_rms=1.05,
            lr_final_losses={"0.001": 4.95, "0.003": 4.7, "0.01": 5.05},
        ),
        WidthProbeMeasurement(
            width=256,
            total_params=600_000,
            best_lr=3e-3,
            initial_loss=5.5,
            final_loss=4.6,
            mean_activation_rms=1.10,
            lr_final_losses={"0.001": 4.9, "0.003": 4.6, "0.01": 5.0},
        ),
    )
    legacy_payload = {
        "compute_dtype": "BF16",
        "device": "cpu",
        "lr_grid": [0.001, 0.003, 0.01],
        "measured_widths": [64, 128, 256],
        "mup_enabled": True,
        "optimal_lr_drift": 0.0,
        "rms_ratio": 1.1,
        "seed": 17,
    }
    legacy_result = MuPCoordinateCheckResult(
        spec=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200, 500),
            transfer_ladder_widths=(512, 1024, 2048),
            optimal_lr_drift=0.0,
            max_optimal_lr_drift=MUP_COORDINATE_CHECK_MAX_DRIFT,
            hyperparams_exported=True,
            evidence=None,
            evidence_digest="a" * 64,
            measured_widths=(64, 128, 256),
        ),
        measurements=legacy_measurements,
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2,
            stable_steps=4,
            decay_steps=2,
            muon_param_groups=("hidden_2d_matrices",),
            adamw_param_groups=("embeddings", "lm_head", "1d_norms_and_biases"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
        qat_export=QatBitllmExportReport(
            quantized_layer_count=4,
            total_params=600_000,
            quantized_params=400_000,
            layer_scales={"block0.proj": 0.1},
            export_digest="b" * 64,
        ),
        evidence_payload=legacy_payload,
    )
    assert legacy_result.evidence_payload is legacy_payload
    measured_evidence = legacy_result.to_coordinate_check_evidence()
    assert isinstance(measured_evidence, CoordinateCheckEvidence)
    assert measured_evidence.widths == (64, 128, 256)
    assert measured_evidence.lr_grid == (0.001, 0.003, 0.01)

    verified_contract = build_verified_pretraining_contract(
        legacy_result,
        require_measured_mup_evidence=True,
    )
    assert verified_contract.mup_coordinate_check.evidence is not None
    assert (
        verified_contract.mup_coordinate_check.evidence_digest
        == verified_contract.mup_coordinate_check.evidence.canonical_digest()
    )
    validate_arch_optimizer_contract(verified_contract, require_measured_mup_evidence=True)

    # Remover CoordinateCheckEvidence mantendo evidence_digest deve falhar fechado no consumidor
    orphan_contract = replace(
        verified_contract,
        mup_coordinate_check=replace(verified_contract.mup_coordinate_check, evidence=None),
    )
    with pytest.raises(PretrainingArchContractError) as exc_orphan:
        validate_arch_optimizer_contract(orphan_contract, require_measured_mup_evidence=True)
    assert exc_orphan.value.reason == "mup_evidence_missing_for_digest"

    roster = _make_roster()
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    base_manifest = _make_manifest()
    verified_manifest = replace(
        base_manifest,
        pretraining_arch_contract=verified_contract,
        cognitive_prereg_contract=_make_prereg(base_manifest, priv_hex),
    )
    verified_baseline = _make_baseline(verified_manifest)
    verified_pipeline = CognitiveCandidatePipeline(
        manifest=verified_manifest,
        roster=roster,
        baseline=verified_baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        require_pretraining_arch_contract=True,
    )
    verified_ckpt = verified_pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    verified_intake = verified_pipeline.bind_candidate(_make_proposal(verified_baseline))
    _, verified_verdict = verified_pipeline.evaluate_candidate(
        verified_intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert verified_verdict.status is ProtocolVerdictStatus.PASSED
    verified_decision = verified_pipeline.decide_promotion(
        verified_intake,
        verified_verdict,
        checkpoint=verified_ckpt,
        decided_at=1_700_000_200,
        replication_evidence=_make_clean_third_party_replication(
            verified_manifest, verified_verdict.budget_result.usage
        ),
    )
    assert verified_decision.promoted is True
    assert verified_decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE

    try:
        import torch  # noqa: F401
    except ImportError:
        with pytest.raises(PretrainingDependencyError):
            run_pretraining_steps(cpu_cfg, schedule, device="cpu")
        pytest.skip("Extra opcional [pretrain] (PyTorch) não instalado neste ambiente.")

    # 1. Smoke test real em CPU (mini-modelo ~1M): queda de loss + partição disjunta Muon/AdamW + QAT/BitLLM
    smoke = run_pretraining_steps(
        cpu_cfg,
        schedule,
        device="cpu",
        batch_size=4,
        seq_len=16,
        seed=17,
    )
    assert smoke.final_loss < smoke.initial_loss
    assert smoke.muon_param_count > 0
    assert smoke.adamw_param_count > 0
    assert smoke.total_params == smoke.muon_param_count + smoke.adamw_param_count
    assert set(smoke.optimizer_partition.muon_param_groups).isdisjoint(
        set(smoke.optimizer_partition.adamw_param_groups)
    )
    assert smoke.qat_export.quantized_layer_count > 0
    assert len(smoke.qat_export.export_digest) == 64

    # 2. Coordinate check μP multi-largura em CPU emitindo MuPCoordinateCheckSpec com CoordinateCheckEvidence canônica
    coord = run_pytorch_mup_coordinate_check(
        cpu_cfg,
        measured_widths=(64, 128, 256),
        lr_grid=(1e-3, 3e-3, 1e-2),
        warmup_steps=2,
        stable_steps=4,
        decay_steps=2,
        batch_size=4,
        seq_len=16,
        device="cpu",
        seed=17,
    )
    assert coord.spec.coordinate_check_passed is True
    assert coord.spec.hyperparams_exported is True
    assert coord.spec.max_optimal_lr_drift == MUP_COORDINATE_CHECK_MAX_DRIFT
    assert coord.spec.measured_widths == (64, 128, 256)
    assert coord.spec.evidence is not None
    assert coord.evidence == coord.spec.evidence
    assert coord.to_coordinate_check_evidence() == coord.spec.evidence
    assert coord.spec.evidence_digest is not None
    assert len(coord.spec.evidence_digest) == 64
    assert coord.spec.evidence_digest == coord.spec.evidence.canonical_digest()

    contract = build_verified_pretraining_contract(coord, require_measured_mup_evidence=True)
    assert (
        validate_arch_optimizer_contract(contract, require_measured_mup_evidence=True) == contract
    )
    manifest = replace(
        base_manifest,
        pretraining_arch_contract=contract,
        cognitive_prereg_contract=_make_prereg(base_manifest, priv_hex),
    )
    baseline = _make_baseline(manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        require_pretraining_arch_contract=True,
    )
    ckpt = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_050)
    intake = pipeline.bind_candidate(_make_proposal(baseline))
    _, verdict = pipeline.evaluate_candidate(
        intake,
        _make_eval_input(),
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        now=1_700_000_120,
    )
    assert verdict.status is ProtocolVerdictStatus.PASSED
    decision = pipeline.decide_promotion(
        intake,
        verdict,
        checkpoint=ckpt,
        decided_at=1_700_000_200,
        replication_evidence=_make_clean_third_party_replication(
            manifest, verdict.budget_result.usage
        ),
    )
    assert decision.promoted is True
    assert decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE

    # 3. Adulteração de evidence_digest ou measured_widths é rejeitada fail-closed pelo consumidor
    tampered_manifest = replace(
        manifest,
        pretraining_arch_contract=replace(
            contract,
            mup_coordinate_check=replace(
                coord.spec,
                evidence_digest="not-a-sha256",
            ),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_tampered:
        pipeline.decide_promotion(
            intake,
            verdict,
            checkpoint=ckpt,
            decided_at=1_700_000_200,
            current_manifest=tampered_manifest,
        )
    assert exc_tampered.value.reason == "invalid_evidence_digest"


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "A" * 64,
    ],
)
def test_cognitive_candidate_pipeline_hex_validators_reject_whitespace_and_uppercase(
    bad_hex: str,
) -> None:
    """Validadores hex de cognitive_candidate_pipeline devem rejeitar whitespace e hex maiúsculo."""
    from arkhe_runtime.cognitive_candidate_pipeline import (
        CognitivePipelineError,
        _is_non_zero_hex64,
        _require_hex64,
    )

    assert _is_non_zero_hex64(bad_hex) is False
    with pytest.raises(CognitivePipelineError):
        _require_hex64(bad_hex, "digest")
