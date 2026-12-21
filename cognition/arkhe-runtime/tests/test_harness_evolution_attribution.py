"""Testes de consumidor fail-closed para atribuição de evolução de harness (`INV`/`DOM`).

Valida que `CognitiveCandidatePipeline` e `HarnessAttributionSummary` bloqueiam
mutações de harness classificadas como `CONFOUNDED`, sem contraste pareado, sem
atribuição tipada, auto-replicadas ou trafegadas em campos livres não validados.
"""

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
    build_isolated_evaluable_context,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
)
from arkhe_runtime.eval_harness import (
    AssuranceGateStatus,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    sign_blind_replication_attestation,
)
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
    HarnessAttributionError,
    HarnessAttributionLabel,
    HarnessAttributionSummary,
    HarnessEditScope,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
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


def _make_manifest(prereg_contract: CognitivePreregContract | None = None) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-harness-attr-001",
        model=ModelIdentity(
            model_id="arkhe-cog-candidate", model_digest=_hex64("1"), version="3.0"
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
            dataset_id="f3-harness-attribution-battery-v1",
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
            actor_id="gen-cognitive-optimizer",
            role=PipelineRole.CANDIDATE_GENERATOR,
            version="1.0",
            credential_id="cred-gen-01",
            process_id="pid-gen-01",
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
            credential_id="cred-gov-01",
            process_id="pid-gov-01",
        ),
        operational_executor=PipelineActor(
            actor_id="exec-runtime-worker",
            role=PipelineRole.OPERATIONAL_EXECUTOR,
            version="1.0",
            credential_id="cred-exec-worker",
            process_id="proc-exec-worker",
        ),
    )


def _make_baseline(manifest: ExperimentManifest) -> FrozenBaseline:
    return FrozenBaseline(
        baseline_id="baseline-harness-v0",
        artifact_digest=_hex64("a"),
        state_digest=_hex64("b"),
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
    return BatteryEvaluationInput(
        task_id="task-harness-attr-001",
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
            checkpoint_id="ckpt-f2-01",
            step=1,
            state_digest=_hex64("c"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
        executor_visible_task_ids=("dev-task-1",),
        executor_visible_hashes=(_hex64("d"),),
        executor_visible_seeds=(),
        executor_context_payload={"split": "dev", "mode": "isolated"},
    )


def _make_replication_evidence(
    manifest: ExperimentManifest,
    usage: BudgetUsage,
    *,
    replicator_id: str = "ext-replicator-lab-01",
) -> ThirdPartyReplicationEvidence:
    rep_priv, rep_pub = _make_keypair()
    ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    ext_eval = ExternalEvaluatorIdentity(
        evaluator_id=replicator_id,
        organization="Independent Verification Lab",
        credential_id="ext-cred-harness-01",
        process_id="ext-proc-harness-01",
        pubkey_hex=rep_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    attestation = sign_blind_replication_attestation(
        replication_id="rep-harness-clean-001",
        evaluator=ext_eval,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=_hex64("8"),
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.78, "retention_score": 0.98, "ece": 0.04},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=1_700_000_050,
        expires_at=1_700_010_000,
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


def _build_pipeline() -> tuple[
    CognitiveCandidatePipeline,
    ExperimentManifest,
    FrozenBaseline,
    BatteryEvaluationInput,
    ThirdPartyReplicationEvidence,
]:
    eval_priv, eval_pub = _make_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys={eval_pub})
    base_manifest = _make_manifest()
    prereg = sign_cognitive_prereg_contract(
        contract_id=f"prereg-{base_manifest.experiment_id}",
        experiment_id=base_manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=eval_priv,
    )
    manifest = replace(base_manifest, cognitive_prereg_contract=prereg)
    baseline = _make_baseline(manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=_make_roster(),
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=key_registry,
        evaluator_private_key_hex=eval_priv,
        require_harness_attribution=True,
    )
    eval_input = _make_eval_input()
    replication = _make_replication_evidence(manifest, eval_input.usage)
    return pipeline, manifest, baseline, eval_input, replication


def test_candidate_pipeline_blocks_confounded_and_unattributed_harness_edits() -> None:
    """Guardrail 1: bloqueia promoção fail-closed para mutações CONFOUNDED, sem atribuição ou sem contraste."""
    pipeline, _manifest, baseline, eval_input, replication = _build_pipeline()
    checkpoint = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_020)

    # 1. Mutação de harness sem atribuição (`harness_attribution=None`) deve sofrer rollback atômico.
    unattributed_proposal = CandidateProposal(
        candidate_id="cand-harness-unattributed",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=_hex64("4"),
        candidate_state_digest=_hex64("5"),
        iteration=1,
        generator_actor_id="gen-cognitive-optimizer",
        runtime_context={"split": "dev"},
        harness_mutated=True,
        harness_attribution=None,
    )
    intake_unattributed = pipeline.bind_candidate(unattributed_proposal)
    _, verdict_unattributed = pipeline.evaluate_candidate(
        intake_unattributed,
        eval_input,
        measured_at=1_700_000_030,
        expires_at=1_700_010_000,
        now=1_700_000_040,
    )
    decision_unattributed = pipeline.decide_promotion(
        intake_unattributed,
        verdict_unattributed,
        checkpoint=checkpoint,
        decided_at=1_700_000_060,
        replication_evidence=replication,
    )
    assert decision_unattributed.promoted is False
    assert decision_unattributed.stage is CandidateStage.ROLLED_BACK
    assert "unattributed_harness_edit" in decision_unattributed.reasons
    assert decision_unattributed.active_artifact_digest == baseline.artifact_digest
    assert decision_unattributed.global_agi_validated is False

    # 2. Mutação de harness classificada como CONFOUNDED deve ser bloqueada na promoção.
    confounded_summary = HarnessAttributionSummary(
        edit_scope=HarnessEditScope.INV,
        attribution_label=HarnessAttributionLabel.CONFOUNDED,
        paired_contrast_digest=_hex64("7"),
        independent_replicator_id="ext-replicator-lab-01",
    )
    confounded_proposal = replace(
        unattributed_proposal,
        candidate_id="cand-harness-confounded",
        harness_attribution=confounded_summary,
    )
    intake_confounded = pipeline.bind_candidate(confounded_proposal)
    _, verdict_confounded = pipeline.evaluate_candidate(
        intake_confounded,
        eval_input,
        measured_at=1_700_000_030,
        expires_at=1_700_010_000,
        now=1_700_000_040,
    )
    decision_confounded = pipeline.decide_promotion(
        intake_confounded,
        verdict_confounded,
        checkpoint=checkpoint,
        decided_at=1_700_000_060,
        replication_evidence=replication,
    )
    assert decision_confounded.promoted is False
    assert decision_confounded.stage is CandidateStage.ROLLED_BACK
    assert "confounded_harness_edit_blocked" in decision_confounded.reasons
    assert decision_confounded.active_state_digest == baseline.state_digest
    assert decision_confounded.global_agi_validated is False

    # 3. Contraste pareado nulo (`00..00`) ou auto-replicação pelo gerador devem ser bloqueados.
    zero_contrast = HarnessAttributionSummary(
        edit_scope=HarnessEditScope.DOM,
        attribution_label=HarnessAttributionLabel.HELPED,
        paired_contrast_digest="0" * 64,
        independent_replicator_id="ext-replicator-lab-01",
    )
    decision_zero = pipeline.decide_promotion(
        intake_unattributed,
        verdict_unattributed,
        checkpoint=checkpoint,
        decided_at=1_700_000_060,
        replication_evidence=replication,
        harness_attribution=zero_contrast,
    )
    assert decision_zero.promoted is False
    assert "missing_or_invalid_paired_contrast_digest" in decision_zero.reasons

    self_replicated = HarnessAttributionSummary(
        edit_scope=HarnessEditScope.DOM,
        attribution_label=HarnessAttributionLabel.HELPED,
        paired_contrast_digest=_hex64("7"),
        independent_replicator_id="gen-cognitive-optimizer",
    )
    decision_self = pipeline.decide_promotion(
        intake_unattributed,
        verdict_unattributed,
        checkpoint=checkpoint,
        decided_at=1_700_000_060,
        replication_evidence=replication,
        harness_attribution=self_replicated,
    )
    assert decision_self.promoted is False
    assert "self_harness_replication_blocked" in decision_self.reasons

    # 4. Campos livres não validados de metadados de harness em runtime_context são rejeitados.
    free_metadata_proposal = replace(
        unattributed_proposal,
        candidate_id="cand-harness-free-meta",
        runtime_context={"split": "dev", "harness_metadata": {"edit": "unvalidated"}},
    )
    intake_free_meta = pipeline.bind_candidate(free_metadata_proposal)
    with pytest.raises(HarnessAttributionError) as exc_info:
        build_isolated_evaluable_context(intake_free_meta)
    assert exc_info.value.reason == "unvalidated_harness_metadata_blocked"

    # 5. Atribuição tipada válida (`DOM` + `helped` + contraste pareado + replicador independente) promove.
    valid_summary = HarnessAttributionSummary(
        edit_scope=HarnessEditScope.DOM,
        attribution_label=HarnessAttributionLabel.HELPED,
        paired_contrast_digest=_hex64("7"),
        independent_replicator_id="ext-replicator-lab-01",
    )
    valid_proposal = replace(
        unattributed_proposal,
        candidate_id="cand-harness-valid-dom",
        harness_attribution=valid_summary,
    )
    intake_valid = pipeline.bind_candidate(valid_proposal)
    _, verdict_valid = pipeline.evaluate_candidate(
        intake_valid,
        eval_input,
        measured_at=1_700_000_030,
        expires_at=1_700_010_000,
        now=1_700_000_040,
    )
    decision_valid = pipeline.decide_promotion(
        intake_valid,
        verdict_valid,
        checkpoint=checkpoint,
        decided_at=1_700_000_060,
        replication_evidence=replication,
    )
    assert decision_valid.promoted is True
    assert decision_valid.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert decision_valid.harness_attribution == valid_summary
    assert decision_valid.active_artifact_digest == valid_proposal.candidate_artifact_digest
    assert decision_valid.global_agi_validated is False
