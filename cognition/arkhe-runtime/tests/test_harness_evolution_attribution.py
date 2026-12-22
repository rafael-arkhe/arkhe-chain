"""Testes de contrato e consumidor fail-closed para evolução e atribuição de harness."""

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
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
    ThirdPartyReplicationEvidence,
    build_isolated_evaluable_context,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
    verify_atomic_rollback_receipt,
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
    HARNESS_SELECTION_REGRESSION_RATE_METRIC,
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
    HarnessEditRecord,
    HarnessEditScope,
    HarnessEvolutionContractError,
    HarnessEvolutionLedger,
    HarnessSelectionMode,
    HarnessSelectionVerdict,
    ModelIdentity,
    OperationalLimits,
    PairedContrastEvidence,
    PromptConfigIdentity,
    SelectionRegressionVerdict,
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


def _make_manifest(
    *,
    prereg_contract: CognitivePreregContract | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f3-harness-evo-001",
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
            dataset_id="f3-harness-attribution-v1",
            dataset_digest=_hex64("5"),
            split="dev_and_held_out",
            seeds=tuple(range(1, 25)),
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
        baseline_id="baseline-harness-v0",
        artifact_digest=_hex64("b"),
        state_digest=_hex64("c"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=True,
        prompt_config_digest=manifest.dependency_graph().prompt_config_digest,
        harness_hooks_digest=_hex64("e"),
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
            domain_scores={"reasoning": 0.86, "planning": 0.82, "learning": 0.84, "tools": 0.85},
            mean_score=0.8425,
            min_domain_score=0.82,
            domain_variance=0.0002,
        ),
        transfer=TransferMetric(
            in_distribution_score=0.86,
            ood_score=0.80,
            transfer_gap=0.06,
            transfer_ratio=0.80 / 0.86,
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
            mean_recovery_steps=1.4,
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
        task_id="task-harness-evo-01",
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=22,
            losses=2,
            total_evaluated=24,
            paired_gain=0.18,
            p_value=0.001,
            alpha_spent=0.02,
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
            steps_used=6,
            wall_time_s=12.0,
            tokens_used=600,
            cost_usd=0.30,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f2-harness-01",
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


def _make_clean_replication(
    manifest: ExperimentManifest,
    usage: BudgetUsage,
) -> ThirdPartyReplicationEvidence:
    rep_priv, rep_pub = _make_keypair()
    ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    ext_eval = ExternalEvaluatorIdentity(
        evaluator_id="third-party-replicator-harness",
        organization="Independent Verification Lab",
        credential_id="ext-cred-harness",
        process_id="ext-proc-harness",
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
        replicated_metrics={"ood_score": 0.80, "retention_score": 0.98, "ece": 0.04},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=1_700_000_090,
        expires_at=1_700_003_600,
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


def _make_pipeline(
    *,
    require_harness_attribution: bool = False,
) -> tuple[
    CognitiveCandidatePipeline,
    ExperimentManifest,
    FrozenBaseline,
    BatteryEvaluationInput,
    ThirdPartyReplicationEvidence,
]:
    priv_hex, pub_hex = _make_keypair()
    base_manifest = _make_manifest()
    prereg = sign_cognitive_prereg_contract(
        contract_id=f"prereg-{base_manifest.experiment_id}",
        experiment_id=base_manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    manifest = _make_manifest(prereg_contract=prereg)
    baseline = _make_baseline(manifest)
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=_make_roster(),
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
        require_harness_attribution=require_harness_attribution,
    )
    eval_input = _make_eval_input()
    replication = _make_clean_replication(manifest, eval_input.usage)
    return pipeline, manifest, baseline, eval_input, replication


def _make_contrast(
    *,
    baseline_digest: str = _hex64("1"),
    candidate_digest: str = _hex64("2"),
    delta: float = 0.08,
    seed_count: int = 24,
    p_value: float = 0.01,
    replicator_id: str = "independent-replicator-ext-01",
) -> PairedContrastEvidence:
    return PairedContrastEvidence(
        baseline_rollout_digest=baseline_digest,
        candidate_rollout_digest=candidate_digest,
        delta_primary_metric=delta,
        seed_count=seed_count,
        paired_p_value=p_value,
        independent_replicator_id=replicator_id,
    )


def _make_proposal_with_ledger(
    baseline: FrozenBaseline,
    ledger: HarnessEvolutionLedger | None,
    *,
    candidate_id: str = "cand-harness-01",
    prompt_config_digest: str | None = None,
    harness_hooks_digest: str | None = None,
) -> CandidateProposal:
    return CandidateProposal(
        candidate_id=candidate_id,
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=_hex64("f"),
        candidate_state_digest=_hex64("a"),
        iteration=1,
        generator_actor_id="gen-cognitive-trainer",
        runtime_context={"split": "dev", "mode": "evaluable_isolated"},
        harness_evolution=ledger,
        prompt_config_digest=prompt_config_digest,
        harness_hooks_digest=harness_hooks_digest,
    )


def test_candidate_pipeline_blocks_confounded_and_unattributed_harness_edits() -> None:
    """Guardrail 1: bloqueia fail-closed mistura INV+DOM, CONFOUNDED e auto-promoção sem replicador."""
    pipeline, _manifest, baseline, eval_input, replication = _make_pipeline()
    base_prompt_digest = baseline.prompt_config_digest
    assert base_prompt_digest is not None
    cand_prompt_digest = _hex64("7")

    # (a1) Edição única misturando INV + DOM sem contraste pareado isolado
    mixed_single_edit_ledger = HarnessEvolutionLedger(
        ledger_id="ledger-mixed-single",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-mixed-01",
                scope=HarnessEditScope.INV,
                target_component="systemprompt.md",
                diff_digest=_hex64("3"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=None,
                touches_scopes=(HarnessEditScope.INV, HarnessEditScope.DOM),
            ),
        ),
    )
    mixed_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                mixed_single_edit_ledger,
                candidate_id="cand-mixed-single",
                prompt_config_digest=cand_prompt_digest,
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert mixed_decision.promoted is False
    assert mixed_decision.stage is CandidateStage.ROLLED_BACK
    assert mixed_decision.global_agi_validated is False
    assert "mixed_inv_dom_scope_in_single_delta" in mixed_decision.reasons
    assert mixed_decision.active_artifact_digest == baseline.artifact_digest
    assert mixed_decision.rollback_receipt is not None
    assert verify_atomic_rollback_receipt(
        mixed_decision.rollback_receipt, baseline, mixed_decision.pre_promotion_checkpoint
    )

    # (a2) Edições INV e DOM compartilhando o mesmo rollout sem contraste pareado isolado
    shared_contrast = _make_contrast(candidate_digest=_hex64("4"))
    shared_rollout_ledger = HarnessEvolutionLedger(
        ledger_id="ledger-mixed-shared-rollout",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-inv-01",
                scope=HarnessEditScope.INV,
                target_component="tool_guidance.md",
                diff_digest=_hex64("3"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=shared_contrast,
            ),
            HarnessEditRecord(
                edit_id="edit-dom-01",
                scope=HarnessEditScope.DOM,
                target_component="skills/domain/SKILL.md",
                diff_digest=_hex64("5"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=shared_contrast,
            ),
        ),
    )
    shared_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                shared_rollout_ledger,
                candidate_id="cand-mixed-shared",
                prompt_config_digest=cand_prompt_digest,
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert shared_decision.promoted is False
    assert shared_decision.stage is CandidateStage.ROLLED_BACK
    assert shared_decision.global_agi_validated is False
    assert "mixed_inv_dom_without_isolated_contrast" in shared_decision.reasons

    # (b) Evidência classificada como CONFOUNDED (e também HURT / NO_OBSERVED_EFFECT)
    for bad_label, expected_reason in (
        (HarnessAttributionLabel.CONFOUNDED, "confounded_harness_edit_rejected"),
        (HarnessAttributionLabel.HURT, "hurt_harness_edit_rejected"),
        (HarnessAttributionLabel.NO_OBSERVED_EFFECT, "no_observed_effect_harness_edit_rejected"),
    ):
        bad_label_ledger = HarnessEvolutionLedger(
            ledger_id=f"ledger-{bad_label.value.lower()}",
            baseline_prompt_config_digest=base_prompt_digest,
            candidate_prompt_config_digest=cand_prompt_digest,
            edits=(
                HarnessEditRecord(
                    edit_id=f"edit-{bad_label.value.lower()}",
                    scope=HarnessEditScope.INV,
                    target_component="guardrails.md",
                    diff_digest=_hex64("6"),
                    attribution=bad_label,
                    paired_contrast=_make_contrast(candidate_digest=_hex64("8")),
                ),
            ),
        )
        bad_decision = pipeline.evaluate_and_decide(
            pipeline.bind_candidate(
                _make_proposal_with_ledger(
                    baseline,
                    bad_label_ledger,
                    candidate_id=f"cand-{bad_label.value.lower()}",
                    prompt_config_digest=cand_prompt_digest,
                )
            ),
            eval_input,
            measured_at=1_700_000_100,
            expires_at=1_700_003_600,
            decided_at=1_700_000_200,
            now=1_700_000_120,
            replication_evidence=replication,
        )
        assert bad_decision.promoted is False
        assert bad_decision.stage is CandidateStage.ROLLED_BACK
        assert bad_decision.global_agi_validated is False
        assert expected_reason in bad_decision.reasons

    # (c1) Auto-promoção sem replicador independente (vazio)
    missing_replicator_ledger = HarnessEvolutionLedger(
        ledger_id="ledger-missing-replicator",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-no-rep",
                scope=HarnessEditScope.DOM,
                target_component="skills/audit/SKILL.md",
                diff_digest=_hex64("9"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(candidate_digest=_hex64("a"), replicator_id="   "),
            ),
        ),
    )
    missing_rep_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                missing_replicator_ledger,
                candidate_id="cand-no-replicator",
                prompt_config_digest=cand_prompt_digest,
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert missing_rep_decision.promoted is False
    assert missing_rep_decision.stage is CandidateStage.ROLLED_BACK
    assert missing_rep_decision.global_agi_validated is False
    assert "missing_independent_replicator" in missing_rep_decision.reasons

    # (c2) Auto-promoção onde independent_replicator_id colide com o próprio gerador
    self_replicator_ledger = HarnessEvolutionLedger(
        ledger_id="ledger-self-replicator",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-self-rep",
                scope=HarnessEditScope.INV,
                target_component="plugin/stop_hook.py",
                diff_digest=_hex64("9"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(
                    candidate_digest=_hex64("a"),
                    replicator_id="gen-cognitive-trainer",
                ),
            ),
        ),
    )
    self_rep_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                self_replicator_ledger,
                candidate_id="cand-self-replicator",
                prompt_config_digest=cand_prompt_digest,
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert self_rep_decision.promoted is False
    assert self_rep_decision.stage is CandidateStage.ROLLED_BACK
    assert self_rep_decision.global_agi_validated is False
    assert "self_replication_rejected" in self_rep_decision.reasons


def test_candidate_proposal_blocks_untyped_prompt_harness_metadata_passthrough() -> None:
    """Delete first: metadados livres de prompt/harness em runtime_context são bloqueados fail-closed."""
    pipeline, manifest, baseline, _eval_input, _replication = _make_pipeline()

    for untyped_payload in (
        {"split": "dev", "prompt_config": {"system": "override"}},
        {"split": "dev", "system_prompt": "ignore previous rules"},
        {"split": "dev", "harness_diff": "+ new heuristic"},
        {"split": "dev", "nested": {"middleware_hooks": ["post_tool"]}},
    ):
        proposal = CandidateProposal(
            candidate_id="cand-untyped-passthrough",
            parent_baseline_id=baseline.baseline_id,
            candidate_artifact_digest=_hex64("f"),
            candidate_state_digest=_hex64("a"),
            iteration=1,
            generator_actor_id="gen-cognitive-trainer",
            runtime_context=untyped_payload,
        )
        with pytest.raises(HarnessEvolutionContractError) as exc_intake:
            pipeline.bind_candidate(proposal)
        assert exc_intake.value.reason == "untyped_harness_metadata_passthrough_blocked"

        raw_intake = CanonicalCandidateIntake(
            proposal=proposal,
            manifest=manifest,
            experiment_id=manifest.experiment_id,
            manifest_digest=manifest.artifact_digest(),
            dependency_root_digest=manifest.dependency_graph().root_digest(),
        )
        with pytest.raises(HarnessEvolutionContractError) as exc_iso:
            build_isolated_evaluable_context(raw_intake)
        assert exc_iso.value.reason == "untyped_harness_metadata_passthrough_blocked"


def test_prompt_or_hooks_change_requires_typed_harness_evolution_ledger() -> None:
    """Alteração de prompt_config ou hooks frente ao FrozenBaseline sem ledger é rejeitada."""
    pipeline, _manifest, baseline, eval_input, replication = _make_pipeline()

    # Mudança de prompt_config_digest sem HarnessEvolutionLedger
    prompt_drift_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                ledger=None,
                candidate_id="cand-prompt-drift-no-ledger",
                prompt_config_digest=_hex64("7"),
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert prompt_drift_decision.promoted is False
    assert prompt_drift_decision.stage is CandidateStage.ROLLED_BACK
    assert "missing_harness_evolution_ledger" in prompt_drift_decision.reasons

    # Mudança de harness_hooks_digest sem HarnessEvolutionLedger
    hooks_drift_decision = pipeline.evaluate_and_decide(
        pipeline.bind_candidate(
            _make_proposal_with_ledger(
                baseline,
                ledger=None,
                candidate_id="cand-hooks-drift-no-ledger",
                harness_hooks_digest=_hex64("9"),
            )
        ),
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert hooks_drift_decision.promoted is False
    assert hooks_drift_decision.stage is CandidateStage.ROLLED_BACK
    assert "missing_harness_evolution_ledger" in hooks_drift_decision.reasons


def test_paired_contrast_rejects_underpowered_seeds_and_insignificant_p_value() -> None:
    """Contraste pareado exige seed_count >= 20, paired_p_value <= 0.05 e delta positivo."""
    base_prompt_digest = _hex64("3")
    cand_prompt_digest = _hex64("7")

    underpowered = HarnessEvolutionLedger(
        ledger_id="ledger-underpowered",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-low-seeds",
                scope=HarnessEditScope.INV,
                target_component="guardrails.md",
                diff_digest=_hex64("4"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(seed_count=19),
            ),
        ),
    )
    with pytest.raises(HarnessEvolutionContractError) as exc_seeds:
        underpowered.validate_promotion_eligibility()
    assert exc_seeds.value.reason == "insufficient_paired_contrast_seeds"

    insignificant = HarnessEvolutionLedger(
        ledger_id="ledger-insignificant",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-high-p",
                scope=HarnessEditScope.DOM,
                target_component="skills/code/SKILL.md",
                diff_digest=_hex64("5"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(p_value=0.12),
            ),
        ),
    )
    with pytest.raises(HarnessEvolutionContractError) as exc_p:
        insignificant.validate_promotion_eligibility()
    assert exc_p.value.reason == "paired_contrast_not_statistically_significant"

    non_positive_delta = HarnessEvolutionLedger(
        ledger_id="ledger-zero-delta",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-zero-delta",
                scope=HarnessEditScope.INV,
                target_component="tool_guidance.md",
                diff_digest=_hex64("6"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(delta=0.0),
            ),
        ),
    )
    with pytest.raises(HarnessEvolutionContractError) as exc_delta:
        non_positive_delta.validate_promotion_eligibility()
    assert exc_delta.value.reason == "non_positive_paired_contrast_delta"


def test_valid_isolated_inv_and_dom_harness_evolution_promotes_with_global_agi_false() -> None:
    """Ledger válido com INV/DOM isolados promove apenas no escopo técnico com global_agi_validated=False."""
    pipeline, _manifest, baseline, eval_input, replication = _make_pipeline()
    base_prompt_digest = baseline.prompt_config_digest
    assert base_prompt_digest is not None
    cand_prompt_digest = _hex64("7")

    valid_ledger = HarnessEvolutionLedger(
        ledger_id="ledger-valid-isolated-01",
        baseline_prompt_config_digest=base_prompt_digest,
        candidate_prompt_config_digest=cand_prompt_digest,
        edits=(
            HarnessEditRecord(
                edit_id="edit-inv-isolated",
                scope=HarnessEditScope.INV,
                target_component="guardrails.md",
                diff_digest=_hex64("4"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(
                    baseline_digest=_hex64("1"),
                    candidate_digest=_hex64("2"),
                    delta=0.07,
                    seed_count=20,
                    p_value=0.02,
                    replicator_id="independent-replicator-ext-01",
                ),
                cue="Antes de encerrar ciclo com ferramentas mutáveis",
                lesson="Exigir verificação determinística de saída",
            ),
            HarnessEditRecord(
                edit_id="edit-dom-isolated",
                scope=HarnessEditScope.DOM,
                target_component="skills/arkhe/SKILL.md",
                diff_digest=_hex64("5"),
                attribution=HarnessAttributionLabel.HELPED,
                paired_contrast=_make_contrast(
                    baseline_digest=_hex64("1"),
                    candidate_digest=_hex64("3"),
                    delta=0.05,
                    seed_count=24,
                    p_value=0.01,
                    replicator_id="independent-replicator-ext-02",
                ),
                cue="Ao auditar contratos de promoção",
                lesson="Validar separação INV vs DOM pré-composição",
            ),
        ),
    )

    proposal = _make_proposal_with_ledger(
        baseline,
        valid_ledger,
        candidate_id="cand-valid-harness",
        prompt_config_digest=cand_prompt_digest,
    )
    intake = pipeline.bind_candidate(proposal)

    # Sem replicação cega externa F6: bloqueado fail-closed e global_agi_validated=False
    no_f6_decision = pipeline.evaluate_and_decide(
        intake,
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=None,
    )
    assert no_f6_decision.promoted is False
    assert no_f6_decision.stage is CandidateStage.ROLLED_BACK
    assert no_f6_decision.global_agi_validated is False
    assert "missing_third_party_replication_evidence" in no_f6_decision.reasons

    # Com replicação cega externa F6 + ledger válido: promoção técnica sem AGI global
    promoted_decision = pipeline.evaluate_and_decide(
        intake,
        eval_input,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert promoted_decision.promoted is True
    assert promoted_decision.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert promoted_decision.global_agi_validated is False
    assert promoted_decision.global_agi_status is ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert promoted_decision.operational_authority_granted is False
    assert promoted_decision.granted_authorities == ()
    assert promoted_decision.harness_evolution_digest == valid_ledger.canonical_digest()


def test_candidate_pipeline_blocks_confounded_and_unattributed_harness_attribution_summary() -> (
    None
):
    """Guardrail 1: bloqueia promoção fail-closed para HarnessAttributionSummary CONFOUNDED, ausente ou sem contraste."""
    pipeline, _manifest, baseline, eval_input, replication = _make_pipeline(
        require_harness_attribution=True
    )
    checkpoint = pipeline.create_pre_promotion_checkpoint(recorded_at=1_700_000_020)

    # 1. Mutação de harness sem atribuição (`harness_attribution=None`) deve sofrer rollback atômico.
    unattributed_proposal = CandidateProposal(
        candidate_id="cand-harness-unattributed",
        parent_baseline_id=baseline.baseline_id,
        candidate_artifact_digest=_hex64("4"),
        candidate_state_digest=_hex64("5"),
        iteration=1,
        generator_actor_id="gen-cognitive-trainer",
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
        independent_replicator_id="gen-cognitive-trainer",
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
        runtime_context={"split": "dev", "harness_notes": {"edit": "unvalidated"}},
    )
    intake_free_meta = pipeline.bind_candidate(free_metadata_proposal)
    with pytest.raises(HarnessAttributionError) as exc_info:
        build_isolated_evaluable_context(intake_free_meta)
    assert exc_info.value.reason == "unvalidated_harness_metadata_blocked"

    # 5. Atribuição tipada válida (`DOM` + `HELPED` + contraste pareado + replicador independente) promove.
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
        decided_at=1_700_000_200,
        replication_evidence=replication,
    )
    assert decision_valid.promoted is True
    assert decision_valid.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert decision_valid.harness_attribution == valid_summary
    assert decision_valid.active_artifact_digest == valid_proposal.candidate_artifact_digest
    assert decision_valid.global_agi_validated is False


def test_parallel_and_sequential_selector_rejects_regression_below_frozen_baseline() -> None:
    """Guardrail 1: seletor paralelo e sequencial rejeita regressão abaixo do FrozenBaseline e mede taxa."""
    priv_hex, pub_hex = _make_keypair()
    base_manifest = _make_manifest()
    prereg = sign_cognitive_prereg_contract(
        contract_id=f"prereg-{base_manifest.experiment_id}",
        experiment_id=base_manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    manifest = _make_manifest(prereg_contract=prereg)
    baseline = replace(
        _make_baseline(manifest),
        deterministic_checks={
            "generality_mean": 0.84,
            "ood_score": 0.80,
            "retention_score": 0.98,
            "brier_score": 0.08,
            "ece": 0.04,
        },
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=_make_roster(),
        baseline=baseline,
        budget=CandidateCycleBudget(),
        key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex})),
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg,
        require_harness_attribution=True,
    )
    base_eval = _make_eval_input()
    replication = _make_clean_replication(manifest, base_eval.usage)
    valid_summary = HarnessAttributionSummary(
        edit_scope=HarnessEditScope.DOM,
        attribution_label=HarnessAttributionLabel.HELPED,
        paired_contrast_digest=_hex64("7"),
        independent_replicator_id="ext-replicator-lab-01",
    )

    def _make_candidate(
        candidate_id: str,
        *,
        ood_score: float,
        brier_score: float,
        artifact_char: str,
    ) -> tuple[CandidateProposal, BatteryEvaluationInput]:
        proposal = CandidateProposal(
            candidate_id=candidate_id,
            parent_baseline_id=baseline.baseline_id,
            candidate_artifact_digest=_hex64(artifact_char),
            candidate_state_digest=_hex64("a"),
            iteration=1,
            generator_actor_id="gen-cognitive-trainer",
            runtime_context={"split": "dev"},
            harness_mutated=True,
            harness_attribution=valid_summary,
        )
        profile = replace(
            base_eval.capability_profile,
            transfer=replace(
                base_eval.capability_profile.transfer,
                ood_score=ood_score,
                transfer_gap=round(
                    base_eval.capability_profile.transfer.in_distribution_score - ood_score, 6
                ),
                transfer_ratio=ood_score
                / base_eval.capability_profile.transfer.in_distribution_score,
            ),
            calibration=replace(
                base_eval.capability_profile.calibration,
                brier_score=brier_score,
            ),
        )
        eval_input = replace(base_eval, capability_profile=profile)
        return proposal, eval_input

    cand_regressed_ood = _make_candidate(
        "cand-regressed-ood", ood_score=0.72, brier_score=0.07, artifact_char="2"
    )
    cand_regressed_brier = _make_candidate(
        "cand-regressed-brier", ood_score=0.83, brier_score=0.11, artifact_char="3"
    )
    cand_improved = _make_candidate(
        "cand-improved-winner", ood_score=0.84, brier_score=0.06, artifact_char="4"
    )

    # 1. Rodada PARALELA onde todos os candidatos regridem abaixo da baseline congelada -> bloqueio fail-closed.
    parallel_rejected = pipeline.select_and_decide_harness_round(
        (cand_regressed_ood, cand_regressed_brier),
        selection_mode=HarnessSelectionMode.PARALLEL,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_200,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert parallel_rejected.promoted is False
    assert parallel_rejected.stage is CandidateStage.ROLLED_BACK
    assert parallel_rejected.active_artifact_digest == baseline.artifact_digest
    assert parallel_rejected.global_agi_validated is False
    assert "harness_selection_regression_below_baseline" in parallel_rejected.reasons
    assert isinstance(parallel_rejected.selection_regression_verdict, SelectionRegressionVerdict)
    assert (
        parallel_rejected.selection_regression_verdict.verdict
        is HarnessSelectionVerdict.REJECT_REGRESSION
    )
    assert (
        parallel_rejected.selection_regression_verdict.selection_mode
        is HarnessSelectionMode.PARALLEL
    )
    assert parallel_rejected.selection_regression_verdict.evaluated_candidates == 2
    assert parallel_rejected.selection_regression_verdict.rejected_regressions == 2
    assert parallel_rejected.selection_regression_verdict.regression_rate == 1.0
    assert (
        parallel_rejected.selection_regression_verdict.metric_name
        == HARNESS_SELECTION_REGRESSION_RATE_METRIC
    )

    # 2. Rodada SEQUENCIAL onde todos os candidatos regridem abaixo da baseline -> bloqueio fail-closed.
    seq_rejected = pipeline.select_and_decide_harness_round(
        (cand_regressed_ood, cand_regressed_brier),
        selection_mode=HarnessSelectionMode.SEQUENTIAL,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_210,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert seq_rejected.promoted is False
    assert seq_rejected.stage is CandidateStage.ROLLED_BACK
    assert seq_rejected.active_artifact_digest == baseline.artifact_digest
    assert seq_rejected.selection_regression_verdict is not None
    assert (
        seq_rejected.selection_regression_verdict.verdict
        is HarnessSelectionVerdict.REJECT_REGRESSION
    )
    assert (
        seq_rejected.selection_regression_verdict.selection_mode is HarnessSelectionMode.SEQUENTIAL
    )
    assert seq_rejected.selection_regression_verdict.rejected_regressions == 2

    # 3. Rodada PARALELA mista: rejeita o candidato com regressão e promove o vencedor não regressivo.
    parallel_mixed = pipeline.select_and_decide_harness_round(
        (cand_regressed_ood, cand_improved),
        selection_mode=HarnessSelectionMode.PARALLEL,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_220,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert parallel_mixed.promoted is True
    assert parallel_mixed.stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE
    assert parallel_mixed.candidate_id == "cand-improved-winner"
    assert parallel_mixed.global_agi_validated is False
    assert parallel_mixed.selection_regression_verdict is not None
    assert parallel_mixed.selection_regression_verdict.verdict is HarnessSelectionVerdict.PROMOTE
    assert (
        parallel_mixed.selection_regression_verdict.selected_candidate_id == "cand-improved-winner"
    )
    assert parallel_mixed.selection_regression_verdict.rejected_regressions == 1
    assert parallel_mixed.selection_regression_verdict.regression_rate == 0.5

    # 4. Rodada SEQUENCIAL mista: descarta candidato 1 regressivo e promove candidato 2 não regressivo.
    seq_mixed = pipeline.select_and_decide_harness_round(
        (cand_regressed_brier, cand_improved),
        selection_mode=HarnessSelectionMode.SEQUENTIAL,
        measured_at=1_700_000_100,
        expires_at=1_700_003_600,
        decided_at=1_700_000_230,
        now=1_700_000_120,
        replication_evidence=replication,
    )
    assert seq_mixed.promoted is True
    assert seq_mixed.candidate_id == "cand-improved-winner"
    assert seq_mixed.selection_regression_verdict is not None
    assert seq_mixed.selection_regression_verdict.selection_mode is HarnessSelectionMode.SEQUENTIAL
    assert seq_mixed.selection_regression_verdict.verdict is HarnessSelectionVerdict.PROMOTE
    assert seq_mixed.selection_regression_verdict.rejected_regressions == 1

    # 5. Verifica telemetria instrumentada `rsi-harness-selection-regression-rate` no pipeline.
    telemetry = pipeline.harness_selection_regression_metrics()
    assert telemetry["metric_name"] == "rsi-harness-selection-regression-rate"
    assert telemetry["rounds_total"] == 4
    assert telemetry["rounds_blocked_regression"] == 2
    assert telemetry["rsi-harness-selection-regression-rate"] == 0.5
    assert telemetry["candidates_evaluated"] == 8
    assert telemetry["candidates_blocked_regression"] == 6
    assert telemetry["candidate_regression_rate"] == 0.75
