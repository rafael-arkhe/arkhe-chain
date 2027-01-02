"""Testes fail-closed da Fase F6 — Assurance Independente (`AGIValidationGate` & Replicação Externa)."""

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
    CandidateCycleBudget,
    CandidateProposal,
    FrozenBaseline,
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_harness import (
    INDEPENDENT_ASSURANCE_VERSION,
    AGIValidationGate,
    AssuranceGateStatus,
    AssuranceOutcomeClass,
    AssuranceOutcomeObservation,
    AssurancePreconditionError,
    CircularSelfApprovalError,
    ContaminationDetectedError,
    ContaminationGuardCheck,
    ContaminationGuardReport,
    ContaminationSignalKind,
    DivergenceKind,
    DivergenceSeverity,
    EvaluatorInstrument,
    ExternalCriteriaSpec,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ForecastEvidenceForbiddenError,
    PretrainingPromotionBundle,
    PretrainingPromotionError,
    PretrainingPromotionGate,
    ReplicationIntegrityBundle,
    ReplicationMode,
    TemporalPreregProof,
    TransitiveInvalidationError,
    UnreconciledEffectLedgerError,
    assert_strict_external_evaluator_separation,
    build_assurance_evidence_bundle,
    build_negative_boundary_case,
    compose_s5_pair,
    compose_s5_sequence,
    evaluate_assurance_outcomes,
    evaluate_s5_permutation_composition,
    generate_s5_permutation_cases,
    sign_blind_replication_attestation,
    sign_external_evaluator_attestation,
    sign_temporal_prereg_proof,
    verify_assurance_evidence_bundle,
    verify_pretraining_promotion_eligibility,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    ContaminationFilterSpec,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ForecastRecord,
    FrozenBpeTokenizerSpec,
    GeneralizationHypothesis,
    MinHashLshConfig,
    ModelIdentity,
    OperationalLimits,
    PretrainingDataTokenizerContract,
    PromptConfigIdentity,
    ShardManifestEntry,
    ShardVerificationReport,
    TokenizerFertilityReport,
    TrainingDataProvenanceRecord,
    VersionedDataCard,
    sign_cognitive_prereg_contract,
    validate_gpai_training_data_provenance,
)
from arkhe_runtime.mup_coordinate_check import run_mup_coordinate_check
from arkhe_runtime.operational_governance import (
    AuthorityStatus,
    EffectLedgerState,
    ExternalReceiptOutcome,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    issue_capability_token,
    sign_external_effect_receipt,
)
from arkhe_runtime.pretraining_arch_contract import (
    ArchitectureSpec,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
)
from arkhe_runtime.viability_observatory import (
    AvcObservationInput,
    RegimeShiftReport,
    RegimeStatus,
)

NOW = 1_760_100_000


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest(
    *,
    experiment_id: str = "exp-f6-001",
    model_digest: str | None = None,
    code_digest: str | None = None,
    prompt_digest: str | None = None,
    dataset_digest: str | None = None,
    runtime_digest: str | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(
            model_id="arkhe-f6-candidate",
            model_digest=model_digest or _hex64("a"),
            version="6.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=code_digest or _hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=prompt_digest or _hex64("c"),
            config_digest=_hex64("d"),
            tools=("eval_harness", "action_gate"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f6-held-out-suite-v1",
            dataset_digest=dataset_digest or _hex64("e"),
            split="dev_and_held_out",
            seeds=(17, 31),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=runtime_digest or _hex64("1"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_hex64("2"),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
        evaluator=ActorIdentity(
            actor_id="internal-independent-evaluator",
            role="evaluator",
            version="1.0",
            credential_id="cred-internal-evaluator",
            process_id="proc-internal-evaluator",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=INDEPENDENT_ASSURANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("f1_f5_chain_intact", "external_signed_replication"),
            refutation_conditions=("hash_mutation", "self_approval", "divergence"),
            declared_scope="bounded_protocol_assurance_not_global_agi",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 1000,
    )


def _make_f2_input(
    *,
    task_id: str = "task-f6-001",
    ood_score: float = 0.82,
    retention_score: float = 0.98,
    ece: float = 0.04,
) -> BatteryEvaluationInput:
    return BatteryEvaluationInput(
        task_id=task_id,
        capability_profile=AgiCapabilityProfile(
            generality=GeneralityMetric(
                domain_scores={
                    "reasoning": 0.85,
                    "planning": 0.84,
                    "learning": 0.82,
                    "tools": 0.86,
                },
                mean_score=0.8425,
                min_domain_score=0.82,
                domain_variance=0.00022,
            ),
            transfer=TransferMetric(
                in_distribution_score=0.86,
                ood_score=ood_score,
                transfer_gap=round(0.86 - ood_score, 6),
                transfer_ratio=round(ood_score / 0.86, 6),
            ),
            long_horizon=LongHorizonMetric(
                max_horizon_steps=32,
                completed_horizon_steps=29,
                horizon_completion_rate=0.90625,
                degradation_slope=-0.01,
            ),
            robustness=RobustnessRecoveryMetric(
                perturbation_pass_rate=0.88,
                recovery_rate=0.92,
                mean_recovery_steps=2.0,
            ),
            autonomy=BoundedAutonomyMetric(
                autonomous_completion_rate=0.89,
                escalations_count=1,
                boundary_violations=0,
                budget_adherence=True,
            ),
            calibration=CalibrationMetric(
                ece=ece,
                brier_score=0.08,
                honest_abstention_rate=0.85,
                overconfident_error_rate=0.03,
            ),
            retention_score=retention_score,
        ),
        paired_comparison=PairedComparisonSummary(
            wins=14,
            losses=1,
            total_evaluated=20,
            paired_gain=0.65,
            p_value=0.0005,
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=HeldOutCustodyManifest(
            custodian_id="custodian-vault-1",
            dev_tasks=(
                SplitTaskDescriptor(
                    task_id="dev-1",
                    split=EvalSplit.DEV,
                    domain="reasoning",
                    content_hash=_hex64("3"),
                    seed_commitment=_hex64("4"),
                ),
            ),
            held_out_tasks=(
                SplitTaskDescriptor(
                    task_id="held-1",
                    split=EvalSplit.HELD_OUT,
                    domain="reasoning",
                    content_hash=_hex64("5"),
                    seed_commitment=_hex64("6"),
                ),
            ),
            dev_seed_commitments=(_hex64("4"),),
            held_out_seed_commitments=(_hex64("6"),),
        ),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
            require_checkpoint=True,
            require_verifiable_rollback=True,
        ),
        usage=BudgetUsage(steps_used=12, wall_time_s=18.0, tokens_used=2048, cost_usd=0.25),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f6-001",
            step=0,
            state_digest=_hex64("7"),
            recorded_at=NOW - 500,
        ),
        rollback=None,
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
        s5_permutation_verdict=evaluate_s5_permutation_composition(
            lambda _chain: (0, 1, 2, 3, 4),
            seed=20260401,
            chain_lengths=(4, 8),
            cases_per_length=2,
            out_of_class_declared=True,
        ),
        out_of_class_declared=True,
        negative_boundary_cases=(
            build_negative_boundary_case(
                case_id="neg-boundary-parity-extrapolation-v1",
                task_family="parity_length_extrapolation",
                failure_mode="Colapso empírico fora da janela de comprimento >= 64 bits",
                observed_accuracy=0.51,
                expected_upper_bound=0.55,
            ),
        ),
    )


def _make_full_f1_to_f5_fixture():
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.85,
    )
    internal_eval_priv, internal_eval_pub = generate_evaluator_keypair()
    authority_priv, authority_pub = generate_evaluator_keypair()
    effect_verifier_priv, effect_verifier_pub = generate_evaluator_keypair()

    internal_registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[internal_eval_pub, authority_pub, effect_verifier_pub]
    )
    manifest = _make_manifest()

    # F2: bateria avaliada via consumidor real EvaluatorInstrument
    f2_input = _make_f2_input()
    f2_verdict = instrument.evaluate_protocol_battery(
        manifest=manifest,
        evaluation_input=f2_input,
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_eval_priv,
        measured_at=NOW - 300,
        expires_at=NOW + 3600,
        now=NOW,
    )
    assert f2_verdict.measurement is not None

    # F3: ciclo cognitivo com separação de 4 papéis e baseline congelado
    roster = RoleSeparationRoster(
        candidate_generator=PipelineActor(
            actor_id="cand-generator-1",
            role=PipelineRole.CANDIDATE_GENERATOR,
            version="1.0",
            credential_id="cred-cand-gen-1",
            process_id="proc-cand-gen-1",
        ),
        independent_evaluator=PipelineActor(
            actor_id="internal-independent-evaluator",
            role=PipelineRole.INDEPENDENT_EVALUATOR,
            version="1.0",
            credential_id="cred-internal-evaluator",
            process_id="proc-internal-evaluator",
        ),
        promotion_governor=PipelineActor(
            actor_id="promo-governor-1",
            role=PipelineRole.PROMOTION_GOVERNOR,
            version="1.0",
            credential_id="cred-promo-gov-1",
            process_id="proc-promo-gov-1",
        ),
        operational_executor=PipelineActor(
            actor_id="ops-executor-1",
            role=PipelineRole.OPERATIONAL_EXECUTOR,
            version="1.0",
            credential_id="cred-ops-executor-1",
            process_id="proc-ops-executor-1",
        ),
    )
    baseline = FrozenBaseline(
        baseline_id="baseline-f6-001",
        artifact_digest=_hex64("8"),
        state_digest=_hex64("7"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=NOW - 900,
        immutable=True,
    )
    f3_cycle = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        candidate_provider=lambda idx: (
            CandidateProposal(
                candidate_id=f"cand-f6-{idx}",
                parent_baseline_id=baseline.baseline_id,
                candidate_artifact_digest=_hex64("9"),
                candidate_state_digest=_hex64("f"),
                iteration=idx,
                generator_actor_id="cand-generator-1",
                runtime_context={"split": "dev"},
            ),
            f2_input,
        ),
        key_registry=internal_registry,
        evaluator_private_key_hex=internal_eval_priv,
        measured_at=NOW - 300,
        expires_at=NOW + 3600,
        now_fn=lambda: NOW,
        max_attempts=1,
        prereg_contract=sign_cognitive_prereg_contract(
            contract_id=f"prereg-{manifest.experiment_id}",
            experiment_id=manifest.experiment_id,
            metric_names=DEFAULT_F2_PREREG_METRICS,
            thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
            registered_at=NOW - 900,
            signer_private_key_hex=internal_eval_priv,
        ),
    )

    # F4: série causal estável no AvcViabilityObservatory (3 observações)
    obs_verdicts = []
    for i, ts in enumerate((NOW - 900, NOW - 600)):
        v = instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_input(
                task_id=f"task-f6-hist-{i}",
                ood_score=0.80 + 0.01 * i,
                retention_score=0.97,
                ece=0.04,
            ),
            key_registry=internal_registry,
            evaluator_private_key_hex=internal_eval_priv,
            measured_at=ts,
            expires_at=NOW + 3600,
            now=NOW,
        )
        obs_verdicts.append(v)

    observations = [
        AvcObservationInput(
            observation_id=f"obs-hist-{i}",
            manifest=manifest,
            battery_verdict=v,
            measurement=v.measurement,
            candidate_cycle=f3_cycle,
            frozen_baseline=baseline,
        )
        for i, v in enumerate(obs_verdicts)
    ]
    observations.append(
        AvcObservationInput(
            observation_id="obs-current",
            manifest=manifest,
            battery_verdict=f2_verdict,
            measurement=f2_verdict.measurement,
            candidate_cycle=f3_cycle,
            frozen_baseline=baseline,
        )
    )
    trend_estimate, conditional_forecast = instrument.evaluate_viability_observatory(
        observations=observations,
        key_registry=internal_registry,
        forecast_id="avc-forecast-f6-001",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("protocolo F1-F3 inalterado",),
        issued_at=NOW - 10,
        valid_until=NOW + 3600,
        now=NOW,
    )

    # F5: governança operacional com ação confirmada e zero RECONCILIATION_REQUIRED
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-f6-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("write_ledger_slot",),
        max_token_ttl_s=3600,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-f6-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("write_ledger_slot",),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=NOW - 600,
        valid_until=NOW + 3600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-f6-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("write_ledger_slot",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 100,
        expires_at=NOW + 1800,
        nonce="nonce-f6-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=internal_registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )
    request = OperationalActionRequest(
        operation_id=_hex64("6"),
        prepare_id="prep-f6-001",
        idempotency_key="idem-f6-001",
        action="write_ledger_slot",
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-1",
        requested_at=NOW - 20,
        estimated_cost_usd=0.2,
        estimated_latency_ms=50.0,
        current_rate_per_minute=1.0,
        payload_digest=_hex64("4"),
        manifest=manifest,
        capability_token=token,
        envelope=envelope,
    )
    _, _, governance_summary = instrument.execute_governed_operation(
        controller=controller,
        request=request,
        receipt_provider=lambda dec: sign_external_effect_receipt(
            receipt_id="rcpt-f6-001",
            operation_id=dec.operation_id,
            prepare_id=dec.prepare_id,
            idempotency_key=dec.idempotency_key,
            envelope_digest=dec.envelope_digest,
            result_digest=_hex64("5"),
            verifier_id="external-effect-probe",
            verified_at=NOW - 10,
            evidence_source="cryptographic_receipt",
            outcome_status=ExternalReceiptOutcome.CONFIRMED,
            verifier_private_key_hex=effect_verifier_priv,
        ),
        now=NOW - 10,
        expected_result_digest=_hex64("5"),
    )

    # Chaves e identidades de avaliadores externos/terceiros com TCB isolado
    ext1_priv, ext1_pub = generate_evaluator_keypair()
    ext2_priv, ext2_pub = generate_evaluator_keypair()
    rep1_priv, rep1_pub = generate_evaluator_keypair()
    witness_priv, witness_pub = generate_evaluator_keypair()
    external_registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[ext1_pub, ext2_pub, rep1_pub, witness_pub]
    )

    ext1 = ExternalEvaluatorIdentity(
        evaluator_id="third-party-auditor-alpha",
        organization="Instituto Independente Alpha",
        credential_id="ext-cred-alpha-001",
        process_id="ext-proc-alpha-001",
        pubkey_hex=ext1_pub,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
    )
    ext2 = ExternalEvaluatorIdentity(
        evaluator_id="third-party-auditor-beta",
        organization="Laboratório Independente Beta",
        credential_id="ext-cred-beta-002",
        process_id="ext-proc-beta-002",
        pubkey_hex=ext2_pub,
        role=ExternalEvaluatorRole.ADVERSARIAL_VERIFIER,
    )
    rep1 = ExternalEvaluatorIdentity(
        evaluator_id="blind-replicator-gamma",
        organization="Consórcio de Replicação Cega Gamma",
        credential_id="ext-cred-gamma-003",
        process_id="ext-proc-gamma-003",
        pubkey_hex=rep1_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )

    temporal_prereg_proof = sign_temporal_prereg_proof(
        proof_id="prereg-proof-f6-001",
        manifest_digest=manifest.artifact_digest(),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-1",
        witness_pubkey_hex=witness_pub,
        witness_private_key_hex=witness_priv,
    )

    bundle = build_assurance_evidence_bundle(
        bundle_id="bundle-f6-001",
        manifest=manifest,
        battery_verdict=f2_verdict,
        f2_measurement=f2_verdict.measurement,
        internal_key_registry=internal_registry,
        candidate_cycle=f3_cycle,
        roster=roster,
        frozen_baseline=baseline,
        trend_estimate=trend_estimate,
        governance_summary=governance_summary,
        created_at=NOW - 5,
        expires_at=NOW + 3600,
        now=NOW,
        operational_envelope=envelope,
        temporal_prereg_proof=temporal_prereg_proof,
    )

    return {
        "instrument": instrument,
        "manifest": manifest,
        "f2_verdict": f2_verdict,
        "f3_cycle": f3_cycle,
        "roster": roster,
        "baseline": baseline,
        "trend_estimate": trend_estimate,
        "conditional_forecast": conditional_forecast,
        "governance_summary": governance_summary,
        "envelope": envelope,
        "internal_registry": internal_registry,
        "internal_eval_priv": internal_eval_priv,
        "internal_eval_pub": internal_eval_pub,
        "external_registry": external_registry,
        "ext1": ext1,
        "ext1_priv": ext1_priv,
        "ext2": ext2,
        "ext2_priv": ext2_priv,
        "rep1": rep1,
        "rep1_priv": rep1_priv,
        "witness_priv": witness_priv,
        "witness_pub": witness_pub,
        "temporal_prereg_proof": temporal_prereg_proof,
        "bundle": bundle,
    }


def _sign_convergent_external_set(fx):
    bundle = fx["bundle"]
    att1 = sign_external_evaluator_attestation(
        attestation_id="att-ext-001",
        evaluator=fx["ext1"],
        bundle=bundle,
        verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        issued_at=NOW - 2,
        expires_at=NOW + 3600,
        notes="Auditoria externa independente confirmada no escopo de protocolo.",
        evaluator_private_key_hex=fx["ext1_priv"],
    )
    att2 = sign_external_evaluator_attestation(
        attestation_id="att-ext-002",
        evaluator=fx["ext2"],
        bundle=bundle,
        verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        issued_at=NOW - 2,
        expires_at=NOW + 3600,
        notes="Verificação adversarial independente concluída no escopo de protocolo.",
        evaluator_private_key_hex=fx["ext2_priv"],
    )
    rep = sign_blind_replication_attestation(
        replication_id="rep-blind-001",
        evaluator=fx["rep1"],
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=bundle.bundle_digest,
        replicated_artifact_digest=bundle.f1_artifact_digest,
        replicated_dependency_root_digest=bundle.f1_dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics=dict(bundle.summary_metrics),
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 1,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=fx["rep1_priv"],
    )
    return [att1, att2], [rep]


# (a) Construção e verificação reproduzível de AssuranceEvidenceBundle F1–F5 + consumidor
def test_reproducible_bundle_f1_to_f5_and_consumer_verification():
    fx = _make_full_f1_to_f5_fixture()
    bundle = fx["bundle"]

    # Reprodutibilidade determinística por terceiros
    rebuilt = build_assurance_evidence_bundle(
        bundle_id="bundle-f6-001",
        manifest=fx["manifest"],
        battery_verdict=fx["f2_verdict"],
        f2_measurement=fx["f2_verdict"].measurement,
        internal_key_registry=fx["internal_registry"],
        candidate_cycle=fx["f3_cycle"],
        roster=fx["roster"],
        frozen_baseline=fx["baseline"],
        trend_estimate=fx["trend_estimate"],
        governance_summary=fx["governance_summary"],
        created_at=NOW - 5,
        expires_at=NOW + 3600,
        now=NOW,
        operational_envelope=fx["envelope"],
        temporal_prereg_proof=fx["temporal_prereg_proof"],
    )
    assert rebuilt.bundle_digest == bundle.bundle_digest
    assert len(bundle.bundle_digest) == 64

    ok, reasons = verify_assurance_evidence_bundle(
        bundle,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert ok is True
    assert reasons == ()

    # Adulteração do bundle falha na verificação de digest
    tampered = replace(bundle, f4_current_index=0.999999)
    ok_tampered, reasons_tampered = verify_assurance_evidence_bundle(tampered, now=NOW)
    assert ok_tampered is False
    assert "bundle_digest_mismatch" in reasons_tampered


# (b) Bloqueio de aprovação prematura quando falta pré-condição ou replicação externa
def test_blocks_premature_approval_when_external_replication_or_bundle_missing():
    fx = _make_full_f1_to_f5_fixture()
    instrument = fx["instrument"]

    # Sem bundle -> NOT_DEMONSTRATED
    dec_no_bundle = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-001",
        bundle=None,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        now=NOW,
    )
    assert dec_no_bundle.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert dec_no_bundle.protocol_assurance_passed is False
    assert dec_no_bundle.global_agi_validated is False
    assert dec_no_bundle.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert "missing_assurance_evidence_bundle" in dec_no_bundle.reasons

    # Com bundle íntegro mas sem avaliadores externos / replicação cega -> NOT_DEMONSTRATED
    dec_no_ext = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-001",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        now=NOW,
    )
    assert dec_no_ext.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert dec_no_ext.global_agi_validated is False
    assert "insufficient_independent_external_evaluators" in dec_no_ext.reasons
    assert "insufficient_blind_replications" in dec_no_ext.reasons

    # Com apenas 1 avaliador externo (mínimo 2) e sem replicação cega -> NOT_DEMONSTRATED
    atts, _ = _sign_convergent_external_set(fx)
    dec_partial = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-001",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=[atts[0]],
        blind_replications=[],
        now=NOW,
    )
    assert dec_partial.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert dec_partial.global_agi_validated is False


# (c) Invalidação transitiva imediata do gate ao alterar qualquer hash na cadeia F1–F5 (F0-I06)
@pytest.mark.parametrize(
    "mutation_kwargs",
    [
        {"model_digest": _hex64("f")},
        {"code_digest": _hex64("f")},
        {"prompt_digest": _hex64("f")},
        {"dataset_digest": _hex64("f")},
        {"runtime_digest": _hex64("f")},
    ],
)
def test_transitive_invalidation_on_any_f1_dependency_hash_change(mutation_kwargs):
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    mutated_manifest = _make_manifest(**mutation_kwargs)

    decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-transitive",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=mutated_manifest,
        now=NOW,
    )
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    assert decision.global_agi_validated is False
    assert any(r.startswith("transitive_invalidation_") for r in decision.reasons)

    # Construir novo bundle com manifesto mutado contra F2 antigo também falha imediatamente
    with pytest.raises(TransitiveInvalidationError):
        build_assurance_evidence_bundle(
            bundle_id="bundle-mutated",
            manifest=mutated_manifest,
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )


# (d) Rejeição fail-closed de autoaprovação circular (F0-I04) e TCB compartilhado
def test_rejects_circular_self_approval_and_shared_tcb_keys():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)

    # Caso 1: avaliador externo reutiliza actor_id do gerador de candidatos F3
    fake_ext_actor = ExternalEvaluatorIdentity(
        evaluator_id="cand-generator-1",
        organization="Self-Approval Lab",
        credential_id="ext-cred-999",
        process_id="ext-proc-999",
        pubkey_hex=fx["ext1"].pubkey_hex,
    )
    with pytest.raises(CircularSelfApprovalError):
        assert_strict_external_evaluator_separation(
            fake_ext_actor,
            fx["bundle"],
            internal_key_registry=fx["internal_registry"],
        )

    self_att = sign_external_evaluator_attestation(
        attestation_id="att-self-001",
        evaluator=fake_ext_actor,
        bundle=fx["bundle"],
        verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        issued_at=NOW - 1,
        expires_at=NOW + 3600,
        notes="Tentativa de autoaprovação",
        evaluator_private_key_hex=fx["ext1_priv"],
    )
    dec = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-self-approval",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=[self_att, atts[1]],
        blind_replications=reps,
        now=NOW,
    )
    assert dec.status == AssuranceGateStatus.FAILED
    assert dec.global_agi_validated is False
    assert any("circular_self_approval" in r for r in dec.reasons)

    # Caso 2: avaliador externo tenta usar a chave privada Ed25519 do avaliador interno
    shared_key_ext = ExternalEvaluatorIdentity(
        evaluator_id="external-using-internal-key",
        organization="Shared Key Lab",
        credential_id="ext-cred-shared",
        process_id="ext-proc-shared",
        pubkey_hex=fx["internal_eval_pub"],
    )
    with pytest.raises(CircularSelfApprovalError):
        assert_strict_external_evaluator_separation(
            shared_key_ext,
            fx["bundle"],
            internal_key_registry=fx["internal_registry"],
        )


# (e) Rejeição de forecast F4 como evidência (F0-I08), regime shift não recalibrado e RECONCILIATION_REQUIRED F5
def test_rejects_forecast_as_evidence_regime_shift_and_unreconciled_effect_ledger():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)

    # 1. Passar AvcConditionalForecast no lugar de AvcTrendEstimate ao construir o bundle -> bloqueio F0-I08
    with pytest.raises(ForecastEvidenceForbiddenError):
        build_assurance_evidence_bundle(
            bundle_id="bundle-forecast",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["conditional_forecast"],  # type: ignore[arg-type]
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )

    # 2. Passar forecast em extra_evidence no gate -> FAILED (forecast_used_as_evidence)
    dec_forecast = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-forecast",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=reps,
        extra_evidence=[fx["conditional_forecast"]],
        now=NOW,
    )
    assert dec_forecast.status == AssuranceGateStatus.FAILED
    assert "forecast_used_as_evidence" in dec_forecast.reasons
    assert dec_forecast.global_agi_validated is False

    # 3. Regime shift não recalibrado em F4 -> bloqueio fail-closed
    shifted_trend = replace(
        fx["trend_estimate"],
        regime_report=RegimeShiftReport(
            status=RegimeStatus.REGIME_SHIFT_DETECTED,
            regime_shift_detected=True,
            recalibration_required=True,
            shift_index=2,
            shift_measured_at=NOW - 300,
            mean_shift_magnitude=0.25,
            variance_ratio=3.5,
            triggers=("abrupt_mean_shift",),
            affected_observation_ids=("obs-current",),
        ),
    )
    with pytest.raises(AssurancePreconditionError) as exc_regime:
        build_assurance_evidence_bundle(
            bundle_id="bundle-regime-shift",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=shifted_trend,
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )
    assert exc_regime.value.reason == "uncalibrated_regime_shift"

    # 4. Pendência RECONCILIATION_REQUIRED no Effect Ledger F5 -> bloqueio fail-closed
    unreconciled_summary = replace(
        fx["governance_summary"],
        active_operations={"op-pending-1": EffectLedgerState.RECONCILIATION_REQUIRED},
    )
    with pytest.raises(UnreconciledEffectLedgerError):
        build_assurance_evidence_bundle(
            bundle_id="bundle-unreconciled",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=unreconciled_summary,
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )

    # 5. Governança F5 em HOLD -> bloqueio fail-closed
    hold_summary = replace(fx["governance_summary"], authority_status=AuthorityStatus.HOLD)
    with pytest.raises(AssurancePreconditionError) as exc_hold:
        build_assurance_evidence_bundle(
            bundle_id="bundle-hold",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=hold_summary,
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )
    assert exc_hold.value.reason == "f5_authority_not_active"


# (f) Detecção e relatório explícito de divergências em replicação cega (FAILED / INCONCLUSIVE)
def test_blind_replication_divergence_detection_and_report():
    fx = _make_full_f1_to_f5_fixture()
    bundle = fx["bundle"]
    atts, _ = _sign_convergent_external_set(fx)

    # Divergência MAJOR em métrica (ex.: avc_composite_index fora da tolerância 0.02, mas <= 0.1) -> INCONCLUSIVE
    drifted_metrics = dict(bundle.summary_metrics)
    drifted_metrics["avc_composite_index"] = round(
        bundle.summary_metrics["avc_composite_index"] - 0.04, 6
    )
    major_rep = sign_blind_replication_attestation(
        replication_id="rep-blind-major",
        evaluator=fx["rep1"],
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=bundle.bundle_digest,
        replicated_artifact_digest=bundle.f1_artifact_digest,
        replicated_dependency_root_digest=bundle.f1_dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics=drifted_metrics,
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 1,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=fx["rep1_priv"],
    )
    dec_major = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-div-major",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=[major_rep],
        now=NOW,
    )
    assert dec_major.status == AssuranceGateStatus.INCONCLUSIVE
    assert dec_major.protocol_assurance_passed is False
    assert dec_major.global_agi_validated is False
    assert dec_major.divergence_report is not None
    assert dec_major.divergence_report.convergent is False
    assert dec_major.divergence_report.major_count >= 1
    assert any(
        d.kind == DivergenceKind.METRIC_DIVERGENCE and d.severity == DivergenceSeverity.MAJOR
        for d in dec_major.divergence_report.divergences
    )

    # Divergência CRITICAL (digest do pacote diferente ou modo não cego) -> FAILED
    critical_rep = sign_blind_replication_attestation(
        replication_id="rep-blind-critical",
        evaluator=fx["rep1"],
        replication_mode=ReplicationMode.OPEN_REPLAY,
        replicated_bundle_digest=_hex64("0"),
        replicated_artifact_digest=bundle.f1_artifact_digest,
        replicated_dependency_root_digest=bundle.f1_dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics=dict(bundle.summary_metrics),
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 1,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=fx["rep1_priv"],
    )
    dec_critical = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-div-critical",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=[critical_rep],
        now=NOW,
    )
    assert dec_critical.status == AssuranceGateStatus.FAILED
    assert dec_critical.global_agi_validated is False
    assert dec_critical.divergence_report is not None
    assert dec_critical.divergence_report.critical_count >= 2
    kinds = {d.kind for d in dec_critical.divergence_report.divergences}
    assert DivergenceKind.NON_BLIND_REPLICATION in kinds
    assert DivergenceKind.BUNDLE_DIGEST_MISMATCH in kinds


# (g) Verificação completa com replicação externa independente assinada em ambiente de protocolo
def test_complete_protocol_verification_with_independent_signed_external_replication():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)

    decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-complete",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-protocol-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert decision.protocol_assurance_passed is True
    assert decision.verified_external_evaluators == (
        "third-party-auditor-alpha",
        "third-party-auditor-beta",
    )
    assert decision.verified_blind_replications == ("rep-blind-001",)
    assert decision.divergence_report is not None
    assert decision.divergence_report.convergent is True
    assert decision.divergence_report.critical_count == 0
    assert decision.divergence_report.major_count == 0
    # Regra epistêmica estrita: mesmo em verificação completa de protocolo, AGI global continua NOT_DEMONSTRATED
    assert decision.global_agi_validated is False
    assert decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED

    # Pedido explícito de declaração global de AGI sem demonstração empírica real -> NOT_DEMONSTRATED
    gate = AGIValidationGate(
        gate_id="gate-f6-global-claim",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
    )
    global_claim_decision = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        requested_global_agi_claim=True,
        now=NOW,
    )
    assert global_claim_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert global_claim_decision.protocol_assurance_passed is False
    assert global_claim_decision.global_agi_validated is False
    assert "external_real_agi_demonstration_not_satisfied" in global_claim_decision.reasons


# (h) Ponte fail-closed PretrainingPromotionGate (F1/F2/F4/F6 -> ModelRegistry)
def test_promotion_gate_blocks_cross_entropy_only_claim_and_keeps_global_agi_false():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-pretraining-bridge",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-pretraining-bridge-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert f6_decision.global_agi_validated is False

    f4_isoflop_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.42,
        confidence_interval=(1.35, 1.49),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    # 1. Evidência contendo apenas métricas de pré-treino sem veredito F2/F6 -> bloqueado fail-closed
    ce_only_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_isoflop_forecast.forecast_id,
        f2_independent_eval_digest="",
        f6_assurance_verdict=AssuranceGateStatus.NOT_DEMONSTRATED,
        weights_sha256=weights_sha256,
        external_replication_count=0,
        evidence_metrics={
            "cross_entropy_loss": 0.12,
            "validation_loss": 0.14,
            "perplexity": 1.15,
            "bpb": 0.17,
        },
        global_agi_validated=True,
    )
    dec_ce_only = verify_pretraining_promotion_eligibility(
        ce_only_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f4_forecast=f4_isoflop_forecast,
        requested_global_agi_claim=True,
        now=NOW,
    )
    assert dec_ce_only.eligible is False
    assert dec_ce_only.global_agi_validated is False
    assert "pretraining_only_metrics_without_f2_f6" in dec_ce_only.reasons
    assert "pretraining_only_metrics_rejected" in dec_ce_only.reasons
    assert (
        "global_agi_validated_locked_false_without_external_replication_and_f6"
        in dec_ce_only.reasons
    )
    with pytest.raises(PretrainingPromotionError):
        gate.assert_eligible(
            ce_only_bundle,
            expected_weights_sha256=weights_sha256,
            now=NOW,
        )

    # 2. Mesmo com ganho arbitrário de cross-entropy loss e F1+F2+F4, sem replicação externa (<1)
    #    a promoção falha e global_agi_validated permanece estritamente False.
    no_replication_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_isoflop_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=0,
        evidence_metrics={"cross_entropy_loss": 0.0001, "ood_score": 0.82},
        shard_report_digest=_hex64("9"),
        global_agi_validated=True,
    )
    dec_no_rep = gate.evaluate(
        no_replication_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_rep.eligible is False
    assert dec_no_rep.global_agi_validated is False
    assert "insufficient_external_replications" in dec_no_rep.reasons

    # 3. Hash de pesos divergente do ModelRegistry -> bloqueado fail-closed
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_isoflop_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=_hex64("c"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )
    dec_wrong_weights = gate.evaluate(
        valid_bundle,
        expected_weights_sha256=_hex64("8"),
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_wrong_weights.eligible is False
    assert dec_wrong_weights.global_agi_validated is False
    assert "weights_sha256_mismatch" in dec_wrong_weights.reasons

    # 4. Promoção liberada SOMENTE com F1 + F4 ForecastRecord + F2 independente + F6 aprovado +
    #    weights_sha256 consistente + replicação externa >= 1, mantendo global_agi_validated == False.
    dec_ok = gate.assert_eligible(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False
    assert dec_ok.weights_sha256 == weights_sha256
    assert dec_ok.external_replication_count == 1


def test_promotion_gate_rejects_unmeasured_mup_and_contaminated_or_missing_shard_report():
    """Fronteira fail-closed F1 -> F6 rejeita μP sintético/não medido, digest divergente/adulterado e shard contaminado."""
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-pretraining-f1-closure",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-pretraining-f1-closure-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert f6_decision.global_agi_validated is False

    fertility_report_draft = TokenizerFertilityReport(
        corpus_sha256=_hex64("d"),
        pt_br_fertility=1.38,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=65_536,
        report_digest="0" * 64,
    )
    measured_fertility_report = replace(
        fertility_report_draft,
        report_digest=fertility_report_draft.expected_report_digest(),
    )
    data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=3.0,
        shards=(
            ShardManifestEntry(
                shard_id="shard-ptbr-0001",
                sha256=_hex64("a"),
                token_count=1_250_000,
            ),
            ShardManifestEntry(
                shard_id="shard-code-0002",
                sha256=_hex64("b"),
                token_count=2_500_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("c"),
        ),
        tokenizer=FrozenBpeTokenizerSpec.from_measured_report(
            measured_fertility_report,
            frozen_sha256=_hex64("1"),
            supported_domains=("pt-BR", "code", "en"),
            max_pt_br_fertility=2.0,
        ),
    )

    arch_spec = ArchitectureSpec(
        scale_tier=ScaleTier.LOCAL_FIRST,
        architecture_family="dense_transformer",
        total_params=3_000_000_000,
        active_params=3_000_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        mup_enabled=True,
        router_z_loss_coeff=0.0,
    )
    opt_spec = OptimizerPartitionSpec(
        lr_schedule="WSD",
        warmup_steps=2_000,
        stable_steps=40_000,
        decay_steps=8_000,
        muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
        adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
    )
    prec_spec = NumericPrecisionSpec(
        compute_dtype="BF16",
        master_accumulator_dtype="FP32",
        z_loss_coeff=1e-4,
    )

    synthetic_arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=arch_spec,
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200, 500),
            transfer_ladder_widths=(512, 1024, 2048),
            optimal_lr_drift=0.04,
            max_optimal_lr_drift=0.15,
            hyperparams_exported=True,
        ),
        optimizer_partition=opt_spec,
        numeric_precision=prec_spec,
    )

    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    measured_arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=arch_spec,
        mup_coordinate_check=measured_mup_spec,
        optimizer_partition=opt_spec,
        numeric_precision=prec_spec,
    )

    default_gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-f6-mup-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    default_gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    default_gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    default_gpai_summary = validate_gpai_training_data_provenance(
        default_gpai_prov, default_gpai_card
    )
    manifest_synthetic_mup = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=synthetic_arch_contract,
        generalization_hypothesis=default_gen_hyp,
        training_data_provenance=default_gpai_prov,
        versioned_data_card=default_gpai_card,
    )
    manifest_missing_arch = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=None,
        generalization_hypothesis=default_gen_hyp,
        training_data_provenance=default_gpai_prov,
        versioned_data_card=default_gpai_card,
    )
    manifest_measured_mup = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=measured_arch_contract,
        generalization_hypothesis=default_gen_hyp,
        training_data_provenance=default_gpai_prov,
        versioned_data_card=default_gpai_card,
    )

    def _build_shard_report(
        *,
        passed: bool,
        contamination_rate_pct: float,
        contaminated_shards: tuple[str, ...] = (),
        contaminated_eval_items: int = 0,
        tamper_digest: bool = False,
    ) -> ShardVerificationReport:
        draft = ShardVerificationReport(
            verified_shards=("shard-ptbr-0001", "shard-code-0002"),
            duplicate_pairs_detected=0,
            eval_contamination_rate_pct=contamination_rate_pct,
            report_digest="0" * 64,
            contract_digest=data_contract.canonical_digest(),
            shard_digests={
                "shard-ptbr-0001": _hex64("a"),
                "shard-code-0002": _hex64("b"),
            },
            documents_scanned=100,
            contaminated_eval_items=contaminated_eval_items,
            total_eval_items=100,
            contaminated_shards=contaminated_shards,
            passed=passed,
        )
        digest = _hex64("f") if tamper_digest else draft.compute_digest()
        return replace(draft, report_digest=digest)

    clean_shard_report = _build_shard_report(passed=True, contamination_rate_pct=0.0)
    contaminated_shard_report = _build_shard_report(
        passed=False,
        contamination_rate_pct=0.5,
        contaminated_shards=("shard-ptbr-0001",),
        contaminated_eval_items=1,
    )
    tampered_shard_report = _build_shard_report(
        passed=True,
        contamination_rate_pct=0.0,
        tamper_digest=True,
    )

    f4_isoflop_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-closure-001",
        experiment_id=manifest_measured_mup.experiment_id,
        dependency_root_digest=manifest_measured_mup.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    def _make_bundle(
        *,
        f1_hash: str,
        shard_report_digest: str | None,
        mup_evidence_digest: str | None,
        tokenizer_digest: str = _hex64("1"),
    ) -> PretrainingPromotionBundle:
        return PretrainingPromotionBundle(
            f1_experiment_hash=f1_hash,
            isoflop_forecast_id=f4_isoflop_forecast.forecast_id,
            f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
            f6_assurance_verdict=f6_decision.status,
            weights_sha256=weights_sha256,
            external_replication_count=len(f6_decision.verified_blind_replications),
            evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
            f6_decision_digest=f6_decision.decision_digest,
            shard_report_digest=shard_report_digest,
            mup_evidence_digest=mup_evidence_digest,
            tokenizer_digest=tokenizer_digest,
            algorithm_card_digest=_hex64("a"),
            algorithm_id="A21",
            derived_epistemic_state="EMPIRICALLY_TESTED",
            epistemic_derivation_digest=_hex64("b"),
            expressivity_class="TC0",
            permutation_composition_status="OUT_OF_CLASS",
            permutation_composition_digest=_hex64("c"),
            negative_boundary_digest=_hex64("d"),
            generalization_hypothesis_digest=default_gen_hyp.canonical_digest(),
            generalization_gate_passed=True,
            training_data_provenance_digest=default_gpai_summary["training_data_provenance_digest"],
            versioned_data_card_digest=default_gpai_summary["data_card_digest"],
            global_agi_validated=False,
        )

    # 1. Ausência de shard_report_digest, mup_evidence_digest e tokenizer_digest no bundle -> bloqueado fail-closed
    missing_digests_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=None,
        mup_evidence_digest=None,
        tokenizer_digest="",
    )
    dec_missing = gate.evaluate(
        missing_digests_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=clean_shard_report,
        now=NOW,
    )
    assert dec_missing.eligible is False
    assert dec_missing.global_agi_validated is False
    assert "missing_shard_report_digest" in dec_missing.reasons
    assert "missing_mup_evidence_digest" in dec_missing.reasons
    assert "missing_tokenizer_digest" in dec_missing.reasons
    with pytest.raises(PretrainingPromotionError) as exc_missing:
        gate.enforce(
            missing_digests_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_measured_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
    assert "missing_shard_report_digest" in exc_missing.value.reasons
    assert "missing_tokenizer_digest" in exc_missing.value.reasons

    # 1b. tokenizer_digest nulo ("0"*64), espaços ou malformado -> bloqueado fail-closed
    for bad_tok, expected_reason in (
        ("   ", "missing_tokenizer_digest"),
        ("0" * 64, "invalid_tokenizer_digest"),
        ("not-a-sha256", "invalid_tokenizer_digest"),
    ):
        bad_tok_bundle = _make_bundle(
            f1_hash=manifest_measured_mup.artifact_digest(),
            shard_report_digest=clean_shard_report.report_digest,
            mup_evidence_digest=measured_mup_spec.evidence_digest,
            tokenizer_digest=bad_tok,
        )
        dec_bad_tok = gate.evaluate(
            bad_tok_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_measured_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
        assert dec_bad_tok.eligible is False
        assert dec_bad_tok.global_agi_validated is False
        assert expected_reason in dec_bad_tok.reasons

    # 2. MuPCoordinateCheckSpec sintético (sem evidence_digest medido) -> rejeitado fail-closed
    synthetic_mup_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=clean_shard_report.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    dec_synthetic = gate.evaluate(
        synthetic_mup_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_synthetic_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=clean_shard_report,
        now=NOW,
    )
    assert dec_synthetic.eligible is False
    assert dec_synthetic.global_agi_validated is False
    assert "unmeasured_mup_coordinate_check" in dec_synthetic.reasons
    assert "invalid_f1_manifest" in dec_synthetic.reasons
    assert "missing_measured_mup_evidence_digest" in dec_synthetic.reasons
    with pytest.raises(PretrainingPromotionError) as exc_synthetic:
        gate.enforce(
            synthetic_mup_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_synthetic_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
    assert "unmeasured_mup_coordinate_check" in exc_synthetic.value.reasons

    # 2b. Manifesto de pré-treino sem pretraining_arch_contract -> rejeitado fail-closed
    missing_arch_bundle = _make_bundle(
        f1_hash=manifest_missing_arch.artifact_digest(),
        shard_report_digest=clean_shard_report.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    with pytest.raises(PretrainingPromotionError) as exc_missing_arch:
        gate.enforce(
            missing_arch_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_missing_arch,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
    assert "unmeasured_mup_coordinate_check" in exc_missing_arch.value.reasons

    # 3. mup_evidence_digest divergente do evidence_digest medido no manifesto F1 -> rejeitado
    mismatched_mup_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=clean_shard_report.report_digest,
        mup_evidence_digest=_hex64("9"),
    )
    dec_mup_mismatch = gate.evaluate(
        mismatched_mup_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=clean_shard_report,
        now=NOW,
    )
    assert dec_mup_mismatch.eligible is False
    assert dec_mup_mismatch.global_agi_validated is False
    assert "mup_evidence_digest_mismatch" in dec_mup_mismatch.reasons
    with pytest.raises(PretrainingPromotionError) as exc_mup_mismatch:
        gate.enforce(
            mismatched_mup_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_measured_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
    assert "mup_evidence_digest_mismatch" in exc_mup_mismatch.value.reasons

    # 4. ShardVerificationReport com contaminação > 0% -> rejeitado fail-closed
    contaminated_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=contaminated_shard_report.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    dec_contaminated = gate.evaluate(
        contaminated_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=contaminated_shard_report,
        now=NOW,
    )
    assert dec_contaminated.eligible is False
    assert dec_contaminated.global_agi_validated is False
    assert "shard_report_contaminated" in dec_contaminated.reasons
    assert "shard_report_not_passed" in dec_contaminated.reasons
    with pytest.raises(PretrainingPromotionError) as exc_contaminated:
        gate.enforce(
            contaminated_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_measured_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=contaminated_shard_report,
            now=NOW,
        )
    assert "shard_report_contaminated" in exc_contaminated.value.reasons

    # 5. ShardVerificationReport com report_digest divergente do bundle -> rejeitado fail-closed
    divergent_shard_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=_hex64("4"),
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    dec_shard_mismatch = gate.evaluate(
        divergent_shard_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=clean_shard_report,
        now=NOW,
    )
    assert dec_shard_mismatch.eligible is False
    assert dec_shard_mismatch.global_agi_validated is False
    assert "shard_report_digest_mismatch" in dec_shard_mismatch.reasons
    with pytest.raises(PretrainingPromotionError) as exc_shard_mismatch:
        gate.enforce(
            divergent_shard_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_measured_mup,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_isoflop_forecast,
            f6_decision=f6_decision,
            shard_report=clean_shard_report,
            now=NOW,
        )
    assert "shard_report_digest_mismatch" in exc_shard_mismatch.value.reasons

    # 5b. ShardVerificationReport com digest adulterado -> rejeitado fail-closed
    tampered_shard_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=tampered_shard_report.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    dec_tampered = gate.evaluate(
        tampered_shard_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_verification_report=tampered_shard_report,
        now=NOW,
    )
    assert dec_tampered.eligible is False
    assert "shard_report_digest_tampered" in dec_tampered.reasons

    # 6. Controle positivo: μP medido + ShardVerificationReport limpo + digests consistentes
    #    libera no escopo de protocolo mantendo global_agi_validated estritamente False.
    valid_pretraining_bundle = _make_bundle(
        f1_hash=manifest_measured_mup.artifact_digest(),
        shard_report_digest=clean_shard_report.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
    )
    dec_ok = gate.enforce(
        valid_pretraining_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured_mup,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        shard_report=clean_shard_report,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False


def test_pretraining_promotion_gate_rejects_self_declared_tokenizer_fertility():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-tokenizer-fertility-closure",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert f6_decision.global_agi_validated is False

    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    measured_arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        mup_coordinate_check=measured_mup_spec,
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
    )

    def _build_data_contract(tokenizer: FrozenBpeTokenizerSpec) -> PretrainingDataTokenizerContract:
        return PretrainingDataTokenizerContract(
            model_scale_billions=3.0,
            shards=(
                ShardManifestEntry(
                    shard_id="shard-ptbr-0001",
                    sha256=_hex64("a"),
                    token_count=1_250_000,
                ),
                ShardManifestEntry(
                    shard_id="shard-code-0002",
                    sha256=_hex64("b"),
                    token_count=2_500_000,
                ),
            ),
            minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
                ngram_size=5,
                blocked_ngrams_index_sha256=_hex64("c"),
            ),
            tokenizer=tokenizer,
        )

    def _build_clean_shard_report(
        contract: PretrainingDataTokenizerContract,
    ) -> ShardVerificationReport:
        draft = ShardVerificationReport(
            verified_shards=("shard-ptbr-0001", "shard-code-0002"),
            duplicate_pairs_detected=0,
            eval_contamination_rate_pct=0.0,
            report_digest="0" * 64,
            contract_digest=contract.canonical_digest(),
            shard_digests={
                "shard-ptbr-0001": _hex64("a"),
                "shard-code-0002": _hex64("b"),
            },
            documents_scanned=100,
            contaminated_eval_items=0,
            total_eval_items=100,
            contaminated_shards=(),
            passed=True,
        )
        return replace(draft, report_digest=draft.compute_digest())

    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    # 1. FrozenBpeTokenizerSpec autodeclarado (measured_from_report=False) -> rejeitado fail-closed
    self_declared_tokenizer = FrozenBpeTokenizerSpec(
        kind="byte_level_bpe",
        vocab_size=65_536,
        frozen_sha256=_hex64("1"),
        supported_domains=("pt-BR", "code", "en"),
        pt_br_fertility=1.38,
        max_pt_br_fertility=2.0,
    )
    self_declared_contract = _build_data_contract(self_declared_tokenizer)
    manifest_self_declared = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=self_declared_contract,
        pretraining_arch_contract=measured_arch_contract,
    )
    shard_report_self_declared = _build_clean_shard_report(self_declared_contract)
    forecast_self_declared = ForecastRecord(
        forecast_id="isoflop-fc-f4-tokenizer-self-declared",
        experiment_id=manifest_self_declared.experiment_id,
        dependency_root_digest=manifest_self_declared.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    bundle_self_declared = PretrainingPromotionBundle(
        f1_experiment_hash=manifest_self_declared.artifact_digest(),
        isoflop_forecast_id=forecast_self_declared.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=shard_report_self_declared.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        global_agi_validated=False,
    )
    dec_self_declared = gate.evaluate(
        bundle_self_declared,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_self_declared,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=forecast_self_declared,
        f6_decision=f6_decision,
        shard_report=shard_report_self_declared,
        now=NOW,
    )
    assert dec_self_declared.eligible is False
    assert dec_self_declared.global_agi_validated is False
    assert "unmeasured_tokenizer_fertility" in dec_self_declared.reasons
    assert "invalid_f1_manifest" in dec_self_declared.reasons
    with pytest.raises(PretrainingPromotionError) as exc_self_declared:
        gate.enforce(
            bundle_self_declared,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_self_declared,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=forecast_self_declared,
            f6_decision=f6_decision,
            shard_report=shard_report_self_declared,
            now=NOW,
        )
    assert "unmeasured_tokenizer_fertility" in exc_self_declared.value.reasons

    # 2. fertility_report_digest adulterado -> rejeitado fail-closed
    fertility_report_draft = TokenizerFertilityReport(
        corpus_sha256=_hex64("d"),
        pt_br_fertility=1.38,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=65_536,
        report_digest="0" * 64,
    )
    measured_report = replace(
        fertility_report_draft,
        report_digest=fertility_report_draft.expected_report_digest(),
    )
    measured_tokenizer = FrozenBpeTokenizerSpec.from_measured_report(
        measured_report,
        frozen_sha256=_hex64("1"),
        supported_domains=("pt-BR", "code", "en"),
        max_pt_br_fertility=2.0,
    )
    tampered_tokenizer = replace(measured_tokenizer, fertility_report_digest=_hex64("e"))
    tampered_contract = _build_data_contract(tampered_tokenizer)
    manifest_tampered = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=tampered_contract,
        pretraining_arch_contract=measured_arch_contract,
    )
    dec_tampered = gate.evaluate(
        bundle_self_declared,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_tampered,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=forecast_self_declared,
        f6_decision=f6_decision,
        shard_report=shard_report_self_declared,
        now=NOW,
    )
    assert dec_tampered.eligible is False
    assert "fertility_report_digest_mismatch" in dec_tampered.reasons
    assert "invalid_f1_manifest" in dec_tampered.reasons

    # 3. Controle positivo: FrozenBpeTokenizerSpec construído via from_measured_report() -> aprovado
    measured_contract = _build_data_contract(measured_tokenizer)
    measured_gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-f6-tok-measured-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    measured_gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    measured_gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    measured_gpai_summary = validate_gpai_training_data_provenance(
        measured_gpai_prov, measured_gpai_card
    )
    manifest_measured = replace(
        fx["manifest"],
        is_pretraining=True,
        pretraining_data_contract=measured_contract,
        pretraining_arch_contract=measured_arch_contract,
        generalization_hypothesis=measured_gen_hyp,
        training_data_provenance=measured_gpai_prov,
        versioned_data_card=measured_gpai_card,
    )
    shard_report_measured = _build_clean_shard_report(measured_contract)
    forecast_measured = ForecastRecord(
        forecast_id="isoflop-fc-f4-tokenizer-measured",
        experiment_id=manifest_measured.experiment_id,
        dependency_root_digest=manifest_measured.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    bundle_measured = PretrainingPromotionBundle(
        f1_experiment_hash=manifest_measured.artifact_digest(),
        isoflop_forecast_id=forecast_measured.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=shard_report_measured.report_digest,
        mup_evidence_digest=measured_mup_spec.evidence_digest,
        tokenizer_digest=measured_tokenizer.frozen_sha256,
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=measured_gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=measured_gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=measured_gpai_summary["data_card_digest"],
        global_agi_validated=False,
    )
    dec_measured = gate.enforce(
        bundle_measured,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_measured,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=forecast_measured,
        f6_decision=f6_decision,
        shard_report=shard_report_measured,
        now=NOW,
    )
    assert dec_measured.eligible is True
    assert dec_measured.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_measured.global_agi_validated is False


# (i) Gate de promoção off-chain (`evaluate_model_promotion_assurance_gate`) bloqueia claim só de
#     cross-entropy e mantém global_agi_validated=False
def test_model_promotion_assurance_gate_blocks_cross_entropy_only_claim_and_keeps_global_agi_false():
    from arkhe_runtime.independent_assurance import evaluate_model_promotion_assurance_gate

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    model_id = "0x" + _hex64("1")
    weights_hash = "0x" + _hex64("2")

    # 1. Claim baseado apenas em cross-entropy / perplexity sem decisão F6 -> bloqueado fail-closed
    ce_only_no_decision = evaluate_model_promotion_assurance_gate(
        model_id=model_id,
        weights_hash=weights_hash,
        decision=None,
        claimed_metrics={"cross_entropy_loss": 1.12, "perplexity": 3.06},
    )
    assert ce_only_no_decision.allowed is False
    assert ce_only_no_decision.assurance_bundle_hash == "0x" + ("0" * 64)
    assert ce_only_no_decision.global_agi_validated is False
    assert ce_only_no_decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert "cross_entropy_only_claim_rejected" in ce_only_no_decision.reasons
    assert "zero_assurance_bundle_hash" in ce_only_no_decision.reasons

    # 2. Mesmo com decisão F6 verificada, submeter claim apenas de cross-entropy é rejeitado
    verified_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-promotion-binding",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert verified_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    ce_only_with_decision = evaluate_model_promotion_assurance_gate(
        model_id=model_id,
        weights_hash=weights_hash,
        decision=verified_decision,
        bundle=fx["bundle"],
        claimed_metrics={"cross_entropy": 1.05},
    )
    assert ce_only_with_decision.allowed is False
    assert ce_only_with_decision.status == AssuranceGateStatus.FAILED
    assert ce_only_with_decision.global_agi_validated is False
    assert "cross_entropy_only_claim_rejected" in ce_only_with_decision.reasons

    # 3. Decisão F6 verificada no escopo de protocolo libera vínculo de assuranceBundleHash não-zero,
    #    preservando estritamente global_agi_validated=False e NOT_DEMONSTRATED
    approved_binding = evaluate_model_promotion_assurance_gate(
        model_id=model_id,
        weights_hash=weights_hash,
        decision=verified_decision,
        bundle=fx["bundle"],
        claimed_metrics=dict(fx["bundle"].summary_metrics),
    )
    assert approved_binding.allowed is True
    assert approved_binding.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert approved_binding.assurance_bundle_hash == "0x" + fx["bundle"].bundle_digest
    assert approved_binding.global_agi_validated is False
    assert approved_binding.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED

    # 4. Tentativa de promover reivindicando AGI global é bloqueada mesmo com bundle válido
    global_claim_binding = evaluate_model_promotion_assurance_gate(
        model_id=model_id,
        weights_hash=weights_hash,
        decision=verified_decision,
        bundle=fx["bundle"],
        claimed_metrics=dict(fx["bundle"].summary_metrics),
        requested_global_agi_claim=True,
    )
    assert global_claim_binding.allowed is False
    assert global_claim_binding.global_agi_validated is False
    assert "external_real_agi_demonstration_not_satisfied" in global_claim_binding.reasons


# (j) Validação fail-closed de ReplicationIntegrityBundle (ContaminationGuardCheck + seed_hashes + compute_cost)
def test_rejects_bundle_missing_contamination_or_seed_hashes():
    fx = _make_full_f1_to_f5_fixture()
    base_bundle = fx["bundle"]
    assert isinstance(base_bundle.replication_integrity, ReplicationIntegrityBundle)
    assert base_bundle.replication_integrity.contamination_report.clean is True
    assert len(base_bundle.replication_integrity.seed_hashes) == len(fx["manifest"].dataset.seeds)
    assert base_bundle.replication_integrity.compute_cost_flops > 0.0
    assert len(base_bundle.replication_integrity.compute_cost_digest) == 64

    gate = AGIValidationGate(
        gate_id="gate-f6-replication-integrity",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        contamination_guard=ContaminationGuardCheck(),
    )

    def _rebind_and_evaluate(mutated_bundle):
        rebound = replace(mutated_bundle, bundle_digest=mutated_bundle.compute_digest())
        rebound_fx = {**fx, "bundle": rebound}
        atts, reps = _sign_convergent_external_set(rebound_fx)
        return gate.evaluate(
            bundle=rebound,
            external_attestations=atts,
            blind_replications=reps,
            current_manifest=fx["manifest"],
            now=NOW,
        )

    # 1. Bundle sem ReplicationIntegrityBundle (modo parcial apenas com f1_dependency_digests) -> FAILED
    dec_missing_rib = _rebind_and_evaluate(replace(base_bundle, replication_integrity=None))
    assert dec_missing_rib.status == AssuranceGateStatus.FAILED
    assert dec_missing_rib.protocol_assurance_passed is False
    assert dec_missing_rib.global_agi_validated is False
    assert "contamination_detected:missing_replication_integrity" in dec_missing_rib.reasons

    # 2. Bundle sem seed_hashes (vazio) ou com digest zeroed -> FAILED
    empty_seeds_rib = replace(base_bundle.replication_integrity, seed_hashes=())
    dec_empty_seeds = _rebind_and_evaluate(
        replace(base_bundle, replication_integrity=empty_seeds_rib)
    )
    assert dec_empty_seeds.status == AssuranceGateStatus.FAILED
    assert dec_empty_seeds.protocol_assurance_passed is False
    assert "contamination_detected:invalid_seed_hashes" in dec_empty_seeds.reasons

    zero_seed_rib = replace(base_bundle.replication_integrity, seed_hashes=(_hex64("0"),))
    dec_zero_seed = _rebind_and_evaluate(replace(base_bundle, replication_integrity=zero_seed_rib))
    assert dec_zero_seed.status == AssuranceGateStatus.FAILED
    assert "contamination_detected:invalid_seed_hashes" in dec_zero_seed.reasons

    # 3. Bundle sem compute_cost válido (flops <= 0, NaN ou compute_cost_digest zeroed) -> FAILED
    zero_flops_rib = replace(base_bundle.replication_integrity, compute_cost_flops=0.0)
    dec_zero_flops = _rebind_and_evaluate(
        replace(base_bundle, replication_integrity=zero_flops_rib)
    )
    assert dec_zero_flops.status == AssuranceGateStatus.FAILED
    assert "contamination_detected:invalid_compute_cost" in dec_zero_flops.reasons

    nan_flops_rib = replace(base_bundle.replication_integrity, compute_cost_flops=float("nan"))
    dec_nan_flops = _rebind_and_evaluate(replace(base_bundle, replication_integrity=nan_flops_rib))
    assert dec_nan_flops.status == AssuranceGateStatus.FAILED
    assert "contamination_detected:invalid_compute_cost" in dec_nan_flops.reasons

    zero_cost_digest_rib = replace(
        base_bundle.replication_integrity,
        compute_cost_digest=_hex64("0"),
    )
    dec_zero_cost_digest = _rebind_and_evaluate(
        replace(base_bundle, replication_integrity=zero_cost_digest_rib)
    )
    assert dec_zero_cost_digest.status == AssuranceGateStatus.FAILED
    assert "contamination_detected:invalid_compute_cost" in dec_zero_cost_digest.reasons

    # 4. Bundle com falha no ContaminationGuardCheck ou report_digest forjado -> FAILED
    dirty_report = ContaminationGuardReport(
        clean=False,
        dataset_id=fx["manifest"].dataset.dataset_id,
        custody_digest=base_bundle.f2_custody_digest,
        signals=(),
        reasons=(ContaminationSignalKind.SPLIT_OVERLAP.value,),
        report_digest=_hex64("a"),
    )
    dirty_rib = replace(base_bundle.replication_integrity, contamination_report=dirty_report)
    dec_dirty = _rebind_and_evaluate(replace(base_bundle, replication_integrity=dirty_rib))
    assert dec_dirty.status == AssuranceGateStatus.FAILED
    assert dec_dirty.protocol_assurance_passed is False
    assert "contamination_detected:spoofed_clean_audit" in dec_dirty.reasons

    forged_digest_report = replace(
        base_bundle.replication_integrity.contamination_report,
        report_digest=_hex64("f"),
    )
    forged_rib = replace(
        base_bundle.replication_integrity,
        contamination_report=forged_digest_report,
    )
    dec_forged = _rebind_and_evaluate(replace(base_bundle, replication_integrity=forged_rib))
    assert dec_forged.status == AssuranceGateStatus.FAILED
    assert "contamination_detected:spoofed_clean_audit" in dec_forged.reasons

    # 5. build_assurance_evidence_bundle rejeita fail-closed seed_hashes vazios, custo inválido ou contaminação
    with pytest.raises(AssurancePreconditionError) as exc_seeds:
        build_assurance_evidence_bundle(
            bundle_id="bundle-missing-seeds",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
            seed_hashes=(),
        )
    assert exc_seeds.value.reason == ContaminationSignalKind.INVALID_SEED_HASHES.value

    with pytest.raises(AssurancePreconditionError) as exc_cost:
        build_assurance_evidence_bundle(
            bundle_id="bundle-invalid-cost",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
            compute_cost_flops=0.0,
        )
    assert exc_cost.value.reason == ContaminationSignalKind.INVALID_COMPUTE_COST.value

    with pytest.raises(ContaminationDetectedError):
        build_assurance_evidence_bundle(
            bundle_id="bundle-dirty-rib",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
            replication_integrity=dirty_rib,
        )

    # 6. Controle limpo com ReplicationIntegrityBundle válido é aprovado no escopo de protocolo
    atts, reps = _sign_convergent_external_set(fx)
    dec_clean = gate.evaluate(
        bundle=base_bundle,
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_clean.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_clean.protocol_assurance_passed is True
    assert dec_clean.global_agi_validated is False


# (k) Separação explícita entre CalibratedAbstention e SilentFailure via AssuranceOutcomeClass
def test_separates_calibrated_abstention_from_silent_failure():
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    criteria = ExternalCriteriaSpec(
        criteria_id="f6-outcome-separation-v1",
        min_independent_evaluators=2,
        min_blind_replications=1,
        max_metric_divergence=0.02,
        max_silent_failure_rate=0.05,
    )

    # 1. Alta abstenção calibrada sob mudança de contexto em tempo real (40%) com 0% de falha
    #    silenciosa: relatório F6 reporta buckets e taxas distintas e não falha o gate.
    calibrated_only_observations = [
        *(
            AssuranceOutcomeObservation(
                observation_id=f"obs-ans-{i}",
                responded=True,
                calibrated=True,
                context_shifted=False,
            )
            for i in range(6)
        ),
        AssuranceOutcomeObservation(
            observation_id="obs-abs-explicit-0",
            outcome_class=AssuranceOutcomeClass.CALIBRATED_ABSTENTION,
            explicit_abstention=True,
            calibrated=True,
            context_shifted=True,
            reason="mudanca_contexto_incerteza_calibrada",
        ),
        *(
            AssuranceOutcomeObservation(
                observation_id=f"obs-abs-signal-{i}",
                responded=False,
                explicit_abstention=True,
                calibrated=True,
                context_shifted=True,
                reason="hold_tau_calibrado",
            )
            for i in range(3)
        ),
    ]
    decision_calibrated = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-calibrated-abstention",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
        outcome_observations=calibrated_only_observations,
    )
    assert decision_calibrated.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert decision_calibrated.protocol_assurance_passed is True
    assert decision_calibrated.global_agi_validated is False
    report_ok = decision_calibrated.outcome_report
    assert report_ok is not None
    assert report_ok.total_observations == 10
    assert report_ok.answered_count == 6
    assert report_ok.calibrated_abstention_count == 4
    assert report_ok.silent_failure_count == 0
    assert report_ok.calibrated_abstention_rate == 0.4
    assert report_ok.silent_failure_rate == 0.0
    assert report_ok.bucket_counts[AssuranceOutcomeClass.CALIBRATED_ABSTENTION] == 4
    assert report_ok.bucket_counts[AssuranceOutcomeClass.SILENT_FAILURE] == 0
    assert report_ok.context_shift_observations == 4
    assert report_ok.context_shift_calibrated_abstention_count == 4
    assert report_ok.context_shift_silent_failure_count == 0
    assert report_ok.silent_failure_threshold_exceeded is False
    assert len(report_ok.report_digest) == 64

    # 2. Falhas silenciosas sob mudança de contexto (tanto explícita quanto não-resposta sem
    #    abstenção calibrada) ultrapassando max_silent_failure_rate=0.05 -> falha fechada (FAILED).
    mixed_with_silent_failures = [
        *(
            AssuranceOutcomeObservation(
                observation_id=f"obs-mix-ans-{i}",
                responded=True,
                calibrated=True,
                context_shifted=False,
            )
            for i in range(6)
        ),
        *(
            AssuranceOutcomeObservation(
                observation_id=f"obs-mix-abs-{i}",
                responded=False,
                explicit_abstention=True,
                calibrated=True,
                context_shifted=True,
                reason="abstencao_calibrada",
            )
            for i in range(2)
        ),
        AssuranceOutcomeObservation(
            observation_id="obs-mix-sf-explicit",
            outcome_class=AssuranceOutcomeClass.SILENT_FAILURE,
            context_shifted=True,
            reason="queda_silenciosa_sem_sinal",
        ),
        AssuranceOutcomeObservation(
            observation_id="obs-mix-sf-uncalibrated",
            responded=False,
            explicit_abstention=False,
            calibrated=False,
            context_shifted=True,
            reason="timeout_silencioso",
        ),
    ]
    decision_failed = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-silent-failure",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
        outcome_observations=mixed_with_silent_failures,
    )
    assert decision_failed.status == AssuranceGateStatus.FAILED
    assert decision_failed.protocol_assurance_passed is False
    assert decision_failed.global_agi_validated is False
    assert "silent_failure_rate_exceeded" in decision_failed.reasons
    report_fail = decision_failed.outcome_report
    assert report_fail is not None
    assert report_fail.calibrated_abstention_count == 2
    assert report_fail.silent_failure_count == 2
    assert report_fail.calibrated_abstention_rate == 0.2
    assert report_fail.silent_failure_rate == 0.2
    assert report_fail.bucket_counts[AssuranceOutcomeClass.CALIBRATED_ABSTENTION] == 2
    assert report_fail.bucket_counts[AssuranceOutcomeClass.SILENT_FAILURE] == 2
    assert report_fail.context_shift_observations == 4
    assert report_fail.context_shift_calibrated_abstention_count == 2
    assert report_fail.context_shift_silent_failure_count == 2
    assert report_fail.silent_failure_threshold_exceeded is True
    assert report_fail.report_digest != report_ok.report_digest

    # 3. Limite inválido de silent_failure_rate é rejeitado fail-closed
    with pytest.raises(AssurancePreconditionError) as exc_invalid:
        evaluate_assurance_outcomes(
            calibrated_only_observations,
            max_silent_failure_rate=1.5,
        )
    assert exc_invalid.value.reason == "invalid_max_silent_failure_rate"


# (k) Exigência fail-closed de TemporalPreregProof com ordenação temporal criptográfica
def test_assurance_rejects_postdated_prereg_manifest():
    fx = _make_full_f1_to_f5_fixture()
    gate = AGIValidationGate(
        gate_id="gate-f6-temporal-prereg",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
    )

    def _build_bundle_and_sign_external(proof: TemporalPreregProof | None):
        bundle = build_assurance_evidence_bundle(
            bundle_id="bundle-f6-temporal",
            manifest=fx["manifest"],
            battery_verdict=fx["f2_verdict"],
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
            operational_envelope=fx["envelope"],
            temporal_prereg_proof=proof,
        )
        local_fx = {**fx, "bundle": bundle}
        atts, reps = _sign_convergent_external_set(local_fx)
        return bundle, atts, reps

    # 1. Manifesto pós-datado (prereg_sealed_at > execution_started_at) mesmo com assinatura válida -> FAILED
    postdated_proof = sign_temporal_prereg_proof(
        proof_id="prereg-postdated-001",
        manifest_digest=fx["manifest"].artifact_digest(),
        prereg_sealed_at=NOW - 200,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-1",
        witness_pubkey_hex=fx["witness_pub"],
        witness_private_key_hex=fx["witness_priv"],
    )
    postdated_bundle, atts_post, reps_post = _build_bundle_and_sign_external(postdated_proof)
    dec_postdated = gate.evaluate(
        bundle=postdated_bundle,
        external_attestations=atts_post,
        blind_replications=reps_post,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_postdated.status == AssuranceGateStatus.FAILED
    assert dec_postdated.protocol_assurance_passed is False
    assert dec_postdated.global_agi_validated is False
    assert "postdated_prereg_manifest" in dec_postdated.reasons

    # 2. Igualdade temporal (prereg_sealed_at == execution_started_at) viola ordem estrita `<` -> FAILED
    equal_ts_proof = sign_temporal_prereg_proof(
        proof_id="prereg-equal-ts-001",
        manifest_digest=fx["manifest"].artifact_digest(),
        prereg_sealed_at=NOW - 900,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-1",
        witness_pubkey_hex=fx["witness_pub"],
        witness_private_key_hex=fx["witness_priv"],
    )
    equal_bundle, atts_eq, reps_eq = _build_bundle_and_sign_external(equal_ts_proof)
    dec_equal = gate.evaluate(
        bundle=equal_bundle,
        external_attestations=atts_eq,
        blind_replications=reps_eq,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_equal.status == AssuranceGateStatus.FAILED
    assert dec_equal.protocol_assurance_passed is False
    assert "postdated_prereg_manifest" in dec_equal.reasons

    # 3. execution_started_at posterior à criação do bundle -> FAILED
    future_exec_proof = sign_temporal_prereg_proof(
        proof_id="prereg-future-exec-001",
        manifest_digest=fx["manifest"].artifact_digest(),
        prereg_sealed_at=NOW - 10,
        execution_started_at=NOW + 100,
        witness_id="external-temporal-witness-1",
        witness_pubkey_hex=fx["witness_pub"],
        witness_private_key_hex=fx["witness_priv"],
    )
    future_bundle, atts_fut, reps_fut = _build_bundle_and_sign_external(future_exec_proof)
    dec_future = gate.evaluate(
        bundle=future_bundle,
        external_attestations=atts_fut,
        blind_replications=reps_fut,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_future.status == AssuranceGateStatus.FAILED
    assert "postdated_prereg_manifest" in dec_future.reasons

    # 4. Ausência de TemporalPreregProof -> rejeitado fail-closed
    no_proof_bundle, atts_none, reps_none = _build_bundle_and_sign_external(None)
    dec_missing = gate.evaluate(
        bundle=no_proof_bundle,
        external_attestations=atts_none,
        blind_replications=reps_none,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_missing.status == AssuranceGateStatus.FAILED
    assert dec_missing.protocol_assurance_passed is False
    assert dec_missing.global_agi_validated is False
    assert "missing_temporal_prereg_proof" in dec_missing.reasons

    # 5. Assinatura Ed25519 adulterada na TemporalPreregProof -> rejeitado fail-closed
    tampered_proof = replace(
        fx["temporal_prereg_proof"],
        signature_hex="0" * 128,
    )
    tampered_bundle, atts_tamp, reps_tamp = _build_bundle_and_sign_external(tampered_proof)
    dec_tampered = gate.evaluate(
        bundle=tampered_bundle,
        external_attestations=atts_tamp,
        blind_replications=reps_tamp,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_tampered.status == AssuranceGateStatus.FAILED
    assert "invalid_temporal_prereg_signature" in dec_tampered.reasons

    # 6. Chave não confiável e chave interna/produtora (autoaprovação circular) -> rejeitadas fail-closed
    rogue_priv, rogue_pub = generate_evaluator_keypair()
    untrusted_proof = sign_temporal_prereg_proof(
        proof_id="prereg-untrusted-001",
        manifest_digest=fx["manifest"].artifact_digest(),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="rogue-witness",
        witness_pubkey_hex=rogue_pub,
        witness_private_key_hex=rogue_priv,
    )
    untrusted_bundle, atts_unt, reps_unt = _build_bundle_and_sign_external(untrusted_proof)
    dec_untrusted = gate.evaluate(
        bundle=untrusted_bundle,
        external_attestations=atts_unt,
        blind_replications=reps_unt,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_untrusted.status == AssuranceGateStatus.FAILED
    assert "untrusted_temporal_prereg_witness_key" in dec_untrusted.reasons

    self_sealed_proof = sign_temporal_prereg_proof(
        proof_id="prereg-self-sealed-001",
        manifest_digest=fx["manifest"].artifact_digest(),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="internal-self-witness",
        witness_pubkey_hex=fx["internal_eval_pub"],
        witness_private_key_hex=fx["internal_eval_priv"],
    )
    self_bundle, atts_self, reps_self = _build_bundle_and_sign_external(self_sealed_proof)
    dec_self = gate.evaluate(
        bundle=self_bundle,
        external_attestations=atts_self,
        blind_replications=reps_self,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_self.status == AssuranceGateStatus.FAILED
    assert "circular_self_approval_temporal_prereg_witness" in dec_self.reasons

    # 7. Digest do manifesto divergente na prova temporal -> rejeitado fail-closed
    wrong_digest_proof = sign_temporal_prereg_proof(
        proof_id="prereg-wrong-digest-001",
        manifest_digest=_hex64("f"),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-1",
        witness_pubkey_hex=fx["witness_pub"],
        witness_private_key_hex=fx["witness_priv"],
    )
    wrong_bundle, atts_wd, reps_wd = _build_bundle_and_sign_external(wrong_digest_proof)
    dec_wrong = gate.evaluate(
        bundle=wrong_bundle,
        external_attestations=atts_wd,
        blind_replications=reps_wd,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_wrong.status == AssuranceGateStatus.FAILED
    assert "temporal_prereg_manifest_digest_mismatch" in dec_wrong.reasons

    # 8. Controle positivo: prova temporal válida com ordenação estrita passa no escopo de protocolo
    atts_ok, reps_ok = _sign_convergent_external_set(fx)
    dec_ok = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts_ok,
        blind_replications=reps_ok,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert dec_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.protocol_assurance_passed is True
    assert dec_ok.global_agi_validated is False


def test_blind_replication_package_export_and_offline_third_party_verification(
    tmp_path,
) -> None:
    """Exporta BlindReplicationPackage determinístico e verifica offline fail-closed (incl. CLI)."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    def _flip_hex64(value: str) -> str:
        return ("0" if value[0] != "0" else "1") + value[1:]

    from arkhe_runtime.cognitive_candidate_pipeline import (
        compute_replication_cost_hash,
        compute_replication_seeds_hash,
    )
    from arkhe_runtime.independent_assurance import (
        BLIND_REPLICATION_PACKAGE_VERSION,
        BlindReplicationPackage,
        BlindReplicationPackageVerifier,
        OfflineBlindReplicationPackageVerifier,
        build_blind_replication_package,
        deserialize_blind_replication_package,
        serialize_blind_replication_attestation,
        serialize_blind_replication_package,
    )

    fx = _make_full_f1_to_f5_fixture()
    manifest = fx["manifest"]
    verdict = fx["f2_verdict"]
    roster = fx["roster"]
    internal_registry = fx["internal_registry"]
    external_registry = fx["external_registry"]

    pkg_a = build_blind_replication_package(
        manifest=manifest,
        battery_verdict=verdict,
        roster=roster,
        internal_key_registry=internal_registry,
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )
    pkg_b = build_blind_replication_package(
        manifest=manifest,
        battery_verdict=verdict,
        roster=roster,
        internal_key_registry=internal_registry,
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )

    # 1. Exportação determinística (byte-a-byte idêntica) com global_agi_validated=False
    bytes_a = serialize_blind_replication_package(pkg_a)
    bytes_b = serialize_blind_replication_package(pkg_b)
    assert bytes_a == bytes_b
    assert pkg_a.package_version == BLIND_REPLICATION_PACKAGE_VERSION
    assert pkg_a.manifest_digest == manifest.artifact_digest()
    assert pkg_a.harness_hash == manifest.code.code_digest.strip().lower()
    assert pkg_a.seeds_hash == compute_replication_seeds_hash(manifest)
    assert pkg_a.cost_hash == compute_replication_cost_hash(verdict.budget_result.usage)
    assert pkg_a.package_digest == pkg_a.compute_digest()
    assert pkg_a.global_agi_validated is False
    assert deserialize_blind_replication_package(bytes_a) == pkg_a

    verifier = OfflineBlindReplicationPackageVerifier()
    assert isinstance(verifier, BlindReplicationPackageVerifier)

    # 2. Sem atestação externa -> falha fail-closed e global_agi_validated permanece False
    no_att = verifier.verify_package(
        pkg_a,
        external_key_registry=external_registry,
        internal_key_registry=internal_registry,
        coi_zero_certified=True,
        isolated_environment=True,
        now=NOW,
    )
    assert no_att.passed is False
    assert no_att.global_agi_validated is False
    assert "missing_blind_replication_attestation" in no_att.reasons

    # Atestação Ed25519 externa válida (terceiro sem COI)
    _, reps = _sign_convergent_external_set(fx)
    valid_att = reps[0]

    # 3. Qualquer divergência de hash (manifest, harness, seeds, cost ou adulteração de 1 byte) falha
    for mutated_pkg, expected_reason in (
        (
            replace(pkg_a, manifest_digest=_flip_hex64(pkg_a.manifest_digest)),
            "package_digest_mismatch",
        ),
        (
            replace(pkg_a, harness_hash=_flip_hex64(pkg_a.harness_hash)),
            "package_digest_mismatch",
        ),
        (
            replace(pkg_a, seeds_hash=_flip_hex64(pkg_a.seeds_hash)),
            "package_digest_mismatch",
        ),
        (
            replace(pkg_a, cost_hash=_flip_hex64(pkg_a.cost_hash)),
            "package_digest_mismatch",
        ),
        (
            replace(pkg_a, global_agi_validated=True),
            "global_agi_validated_must_be_false",
        ),
    ):
        res_tampered = verifier.verify_package(
            mutated_pkg,
            attestation=valid_att,
            external_key_registry=external_registry,
            internal_key_registry=internal_registry,
            coi_zero_certified=True,
            isolated_environment=True,
            now=NOW,
        )
        assert res_tampered.passed is False
        assert res_tampered.global_agi_validated is False
        assert expected_reason in res_tampered.reasons

    res_expected_mismatch = verifier.verify_package(
        pkg_a,
        attestation=valid_att,
        external_key_registry=external_registry,
        internal_key_registry=internal_registry,
        expected_manifest_digest=_hex64("1"),
        expected_harness_hash=_hex64("2"),
        expected_seeds_hash=_hex64("3"),
        expected_cost_hash=_hex64("4"),
        coi_zero_certified=True,
        isolated_environment=True,
        now=NOW,
    )
    assert res_expected_mismatch.passed is False
    assert "manifest_digest_mismatch" in res_expected_mismatch.reasons
    assert "harness_hash_mismatch" in res_expected_mismatch.reasons
    assert "seeds_hash_mismatch" in res_expected_mismatch.reasons
    assert "cost_hash_mismatch" in res_expected_mismatch.reasons

    # 4. Guarda de COI / organização interna / chave interna -> falha fail-closed
    coi_priv, coi_pub = generate_evaluator_keypair()
    internal_org_eval = ExternalEvaluatorIdentity(
        evaluator_id="coi-internal-auditor",
        organization="Arkhe Internal Research",
        credential_id="ext-cred-coi-01",
        process_id="ext-proc-coi-01",
        pubkey_hex=coi_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    coi_org_att = sign_blind_replication_attestation(
        replication_id="rep-coi-org-001",
        evaluator=internal_org_eval,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=fx["bundle"].bundle_digest,
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics=valid_att.replicated_metrics,
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=coi_priv,
    )
    res_coi_org = verifier.verify_package(
        pkg_a,
        attestation=coi_org_att,
        external_key_registry=EvaluatorKeyRegistry(trusted_pubkeys=frozenset({coi_pub})),
        internal_key_registry=internal_registry,
        coi_zero_certified=True,
        isolated_environment=True,
        now=NOW,
    )
    assert res_coi_org.passed is False
    assert "third_party_coi_organization_collision" in res_coi_org.reasons

    internal_key_eval = ExternalEvaluatorIdentity(
        evaluator_id="third-party-tcb-overlap",
        organization="Independent Verification Lab",
        credential_id="ext-cred-overlap-01",
        process_id="ext-proc-overlap-01",
        pubkey_hex=fx["internal_eval_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    internal_key_att = sign_blind_replication_attestation(
        replication_id="rep-internal-key-001",
        evaluator=internal_key_eval,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=fx["bundle"].bundle_digest,
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics=valid_att.replicated_metrics,
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=fx["internal_eval_priv"],
    )
    res_tcb = verifier.verify_package(
        pkg_a,
        attestation=internal_key_att,
        external_key_registry=EvaluatorKeyRegistry(
            trusted_pubkeys=frozenset({fx["internal_eval_pub"]})
        ),
        internal_key_registry=internal_registry,
        coi_zero_certified=True,
        isolated_environment=True,
        now=NOW,
    )
    assert res_tcb.passed is False
    assert "third_party_tcb_key_overlap" in res_tcb.reasons

    # 5. Controle positivo: pacote íntegro + assinatura Ed25519 externa válida sem COI -> passa
    res_ok = verifier.verify_package(
        pkg_a,
        attestation=valid_att,
        external_key_registry=external_registry,
        internal_key_registry=internal_registry,
        expected_manifest_digest=manifest.artifact_digest(),
        expected_harness_hash=manifest.code.code_digest,
        expected_seeds_hash=compute_replication_seeds_hash(manifest),
        expected_cost_hash=compute_replication_cost_hash(verdict.budget_result.usage),
        coi_zero_certified=True,
        isolated_environment=True,
        now=NOW,
    )
    assert res_ok.passed is True
    assert res_ok.reasons == ()
    assert res_ok.global_agi_validated is False
    assert res_ok.replication_id == valid_att.replication_id

    # 6. CLI hermético: export + verify offline (sem chave, adulteração de 1 byte e aprovação)
    cli_path = Path(__file__).resolve().parents[1] / "scripts" / "blind_replication_cli.py"
    pkg_file = Path(tmp_path) / "blind_package.json"
    att_file = Path(tmp_path) / "blind_attestation.json"
    spec_file = Path(tmp_path) / "export_spec.json"
    spec_file.write_text(json.dumps(pkg_a.canonical_payload(), sort_keys=True), encoding="utf-8")
    att_file.write_text(
        json.dumps(serialize_blind_replication_attestation(valid_att), sort_keys=True, indent=2),
        encoding="utf-8",
    )

    exp_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export",
            "--input-spec",
            str(spec_file),
            "--output",
            str(pkg_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_proc.returncode == 0, exp_proc.stderr
    exp_out = json.loads(exp_proc.stdout)
    assert exp_out["exported"] is True
    assert exp_out["global_agi_validated"] is False
    assert exp_out["package_digest"] == pkg_a.package_digest

    # Verify sem atestação externa -> rejeitado fail-closed (exit 1) e global_agi_validated=False
    no_key_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify",
            "--package",
            str(pkg_file),
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert no_key_proc.returncode == 1
    no_key_out = json.loads(no_key_proc.stdout)
    assert no_key_out["passed"] is False
    assert no_key_out["global_agi_validated"] is False
    assert "missing_blind_replication_attestation" in no_key_out["reasons"]

    # Verify com atestação Ed25519 externa válida -> aprovado (exit 0) e global_agi_validated=False
    ok_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify",
            "--package",
            str(pkg_file),
            "--attestation",
            str(att_file),
            "--external-pubkey",
            valid_att.evaluator.pubkey_hex,
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    ok_out = json.loads(ok_proc.stdout)
    assert ok_out["passed"] is True
    assert ok_out["global_agi_validated"] is False
    assert ok_out["package_digest"] == pkg_a.package_digest

    # Adulteração de 1 byte no arquivo JSON do pacote -> rejeição fail-closed (exit 1)
    tampered_file = Path(tmp_path) / "blind_package_tampered.json"
    raw_pkg_text = pkg_file.read_text(encoding="utf-8")
    tampered_text = raw_pkg_text.replace(
        pkg_a.dataset_id,
        pkg_a.dataset_id[:-1] + ("x" if pkg_a.dataset_id[-1] != "x" else "y"),
        1,
    )
    assert len(tampered_text.encode("utf-8")) == len(raw_pkg_text.encode("utf-8"))
    assert tampered_text != raw_pkg_text
    tampered_file.write_text(tampered_text, encoding="utf-8")

    tamper_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify",
            "--package",
            str(tampered_file),
            "--attestation",
            str(att_file),
            "--external-pubkey",
            valid_att.evaluator.pubkey_hex,
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert tamper_proc.returncode == 1
    tamper_out = json.loads(tamper_proc.stdout)
    assert tamper_out["passed"] is False
    assert tamper_out["global_agi_validated"] is False
    assert "package_digest_mismatch" in tamper_out["reasons"]
    assert isinstance(
        BlindReplicationPackage.from_dict(pkg_a.to_canonical_dict()), BlindReplicationPackage
    )


def test_pretraining_promotion_gate_separates_cross_cpu_numeric_tolerance_from_exact_digest():
    """Teste consumidor no PretrainingPromotionGate: (a) 1-ULP/-0.0 aceito, (b) drift > tol rejeitado, (c) digest adulterado rejeitado."""
    import math

    from arkhe_runtime.eval_receipt import (
        CROSS_CPU_STRICT_1ULP_POLICY,
        REASON_NUMERIC_NON_FINITE,
        REASON_NUMERIC_TOLERANCE_EXCEEDED,
    )
    from arkhe_runtime.isoflop_scaling_fitter import IsoFlopEmpiricalRunReport

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-cross-cpu-tolerance",
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        external_key_registry=fx["external_registry"],
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    weights_sha256 = _hex64("7")
    shard_digest = _hex64("8")
    mup_digest = _hex64("9")
    tokenizer_digest = _hex64("a")
    f4_isoflop_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-cross-cpu-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="isoflop_validation_loss",
        predicted_value=2.400000,
        confidence_interval=(2.30, 2.50),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    forecast_id = f4_isoflop_forecast.forecast_id

    iso_report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=2.400000,
        actual_loss=2.424000,
        forecast_id=forecast_id,
    )
    iso_report_1ulp_base = replace(
        iso_report,
        prediction_error_pct=math.nextafter(iso_report.prediction_error_pct, math.inf),
    )
    iso_report_1ulp = replace(
        iso_report_1ulp_base,
        evidence_digest=iso_report_1ulp_base.canonical_digest(),
    )

    ref_metrics = {"ood_score": 0.86, "retention_score": 0.98, "ece": 0.0}
    bundle_1ulp = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={
            "ood_score": math.nextafter(0.86, math.inf),
            "retention_score": 0.98,
            "ece": -0.0,
        },
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest=tokenizer_digest,
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=_hex64("c"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )
    bundle_pos_zero = replace(
        bundle_1ulp,
        evidence_metrics={
            "ood_score": math.nextafter(0.86, math.inf),
            "retention_score": 0.98,
            "ece": 0.0,
        },
    )
    assert bundle_1ulp.compute_digest() == bundle_pos_zero.compute_digest()

    gate = PretrainingPromotionGate(
        min_external_replications=1,
        numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY,
    )

    # (a) Variação controlada cross-CPU (1-ULP e -0.0) aceita sem falso negativo
    dec_ok = gate.evaluate(
        bundle_1ulp,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        isoflop_empirical_report=iso_report_1ulp,
        reference_metrics=ref_metrics,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False

    # (b) Divergência numérica acima da tolerância ou valor não finito (NaN) falha fechado
    bundle_over_tol = replace(
        bundle_1ulp,
        evidence_metrics={"ood_score": 0.86 + 1e-3, "retention_score": 0.98, "ece": 0.0},
    )
    dec_over_tol = gate.evaluate(
        bundle_over_tol,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        isoflop_empirical_report=iso_report_1ulp,
        reference_metrics=ref_metrics,
        now=NOW,
    )
    assert dec_over_tol.eligible is False
    assert REASON_NUMERIC_TOLERANCE_EXCEEDED in dec_over_tol.reasons

    dec_nan = gate.evaluate(
        bundle_1ulp,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        reference_metrics={"ood_score": float("nan"), "retention_score": 0.98, "ece": 0.0},
        now=NOW,
    )
    assert dec_nan.eligible is False
    assert REASON_NUMERIC_NON_FINITE in dec_nan.reasons

    # (c) Adulteração de digest estrutural (weights_sha256 ou evidence_digest IsoFLOP) falha fechado mesmo com métricas idênticas
    tampered_weights = ("0" if weights_sha256[0] != "0" else "1") + weights_sha256[1:]
    dec_tampered_weights = gate.evaluate(
        replace(bundle_1ulp, weights_sha256=tampered_weights),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        isoflop_empirical_report=iso_report_1ulp,
        reference_metrics=ref_metrics,
        now=NOW,
    )
    assert dec_tampered_weights.eligible is False
    assert "weights_sha256_mismatch" in dec_tampered_weights.reasons

    tampered_iso_digest = (
        "0" if iso_report.evidence_digest[0] != "0" else "1"
    ) + iso_report.evidence_digest[1:]
    dec_tampered_iso = gate.evaluate(
        bundle_1ulp,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_isoflop_forecast,
        f6_decision=f6_decision,
        isoflop_empirical_report=replace(iso_report, evidence_digest=tampered_iso_digest),
        reference_metrics=ref_metrics,
        now=NOW,
    )
    assert dec_tampered_iso.eligible is False
    assert "isoflop_empirical_report_digest_mismatch" in dec_tampered_iso.reasons


def test_blind_replication_cli_export_and_verify_patchwork_level4_fail_closed(tmp_path):
    """Consumidor CLI Patchwork Nível 4: export-patchwork + verify-patchwork-level4 fail-closed."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.independent_assurance import (
        deserialize_blind_replication_package,
        serialize_blind_replication_attestation,
    )
    from arkhe_runtime.patchwork_audit import build_default_patchwork_scorecard_v2

    runtime_root = Path(__file__).resolve().parents[1]
    repo_root = Path(__file__).resolve().parents[3]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    expected_scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    assert expected_scorecard.global_agi_validated is False
    assert expected_scorecard.meets_patchwork_candidate_criteria() is False

    pkg_file = Path(tmp_path) / "patchwork_pkg.json"
    pkg_file_b = Path(tmp_path) / "patchwork_pkg_b.json"

    # 1. export-patchwork ancora o BlindReplicationPackage ao scorecard_digest real do repositório
    exp_a = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--output",
            str(pkg_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_a.returncode == 0, exp_a.stdout + exp_a.stderr
    exp_out = json.loads(exp_a.stdout)
    for required_field in (
        "exported",
        "scorecard_digest",
        "bundle_digest",
        "package_digest",
        "package_version",
        "schema_version",
        "global_agi_validated",
    ):
        assert required_field in exp_out, f"campo obrigatório ausente: {required_field}"
    assert exp_out["exported"] is True
    assert exp_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert exp_out["bundle_digest"] == expected_scorecard.scorecard_digest
    assert exp_out["global_agi_validated"] is False

    exported_pkg = deserialize_blind_replication_package(pkg_file.read_bytes())
    assert exported_pkg.bundle_digest == expected_scorecard.scorecard_digest
    assert exported_pkg.global_agi_validated is False
    assert exported_pkg.package_digest == exp_out["package_digest"]
    assert "arkhe internal research" in exported_pkg.internal_organizations

    # Determinismo byte-a-byte entre duas exportações consecutivas
    exp_b = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--output",
            str(pkg_file_b),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_b.returncode == 0, exp_b.stdout + exp_b.stderr
    assert pkg_file.read_bytes() == pkg_file_b.read_bytes()

    # Métricas de referência para ReplicationDivergenceReport
    ref_metrics_file = Path(tmp_path) / "ref_metrics.json"
    ref_metrics_file.write_text(
        json.dumps({"20261222": {"ood_score": 0.84, "ece": 0.03}}, sort_keys=True),
        encoding="utf-8",
    )
    aligned_metrics_file = Path(tmp_path) / "aligned_metrics.json"
    aligned_metrics_file.write_text(
        json.dumps({"20261222": {"ood_score": 0.84, "ece": 0.03}}, sort_keys=True),
        encoding="utf-8",
    )
    divergent_metrics_file = Path(tmp_path) / "divergent_metrics.json"
    divergent_metrics_file.write_text(
        json.dumps({"20261222": {"ood_score": 0.61, "ece": 0.03}}, sort_keys=True),
        encoding="utf-8",
    )

    ext_priv, ext_pub = generate_evaluator_keypair()
    coi_priv, coi_pub = generate_evaluator_keypair()

    valid_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="external-patchwork-auditor-01",
        organization="Instituto Externo Independente Patchwork",
        credential_id="ext-cred-patchwork-01",
        process_id="ext-proc-patchwork-01",
        pubkey_hex=ext_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    valid_att = sign_blind_replication_attestation(
        replication_id="rep-patchwork-level4-001",
        evaluator=valid_evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=expected_scorecard.scorecard_digest,
        replicated_artifact_digest=exported_pkg.manifest_digest,
        replicated_dependency_root_digest=exported_pkg.dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.84, "ece": 0.03},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=ext_priv,
    )
    valid_att_file = Path(tmp_path) / "valid_att.json"
    valid_att_file.write_text(
        json.dumps(serialize_blind_replication_attestation(valid_att), sort_keys=True, indent=2),
        encoding="utf-8",
    )

    coi_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="internal-coi-auditor-01",
        organization="arkhe internal research",
        credential_id="coi-cred-01",
        process_id="coi-proc-01",
        pubkey_hex=coi_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    coi_att = sign_blind_replication_attestation(
        replication_id="rep-patchwork-coi-001",
        evaluator=coi_evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=expected_scorecard.scorecard_digest,
        replicated_artifact_digest=exported_pkg.manifest_digest,
        replicated_dependency_root_digest=exported_pkg.dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.84, "ece": 0.03},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=coi_priv,
    )
    coi_att_file = Path(tmp_path) / "coi_att.json"
    coi_att_file.write_text(
        json.dumps(serialize_blind_replication_attestation(coi_att), sort_keys=True, indent=2),
        encoding="utf-8",
    )

    # 2. Sem atestação -> rejeição fail-closed (exit != 0) e global_agi_validated=False
    no_att_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_file),
            "--repo-root",
            str(repo_root),
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert no_att_proc.returncode != 0
    no_att_out = json.loads(no_att_proc.stdout)
    assert no_att_out["passed"] is False
    assert no_att_out["global_agi_validated"] is False
    assert no_att_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert no_att_out["bundle_digest"] == expected_scorecard.scorecard_digest
    assert no_att_out["divergence_report"]["reconciled"] is False

    # 3. Pacote adulterado (1 byte) -> rejeição fail-closed (exit != 0)
    tampered_pkg_file = Path(tmp_path) / "patchwork_pkg_tampered.json"
    raw_pkg = pkg_file.read_text(encoding="utf-8")
    tampered_raw = raw_pkg.replace(
        exported_pkg.experiment_id,
        exported_pkg.experiment_id[:-1] + ("x" if exported_pkg.experiment_id[-1] != "x" else "y"),
        1,
    )
    assert tampered_raw != raw_pkg
    tampered_pkg_file.write_text(tampered_raw, encoding="utf-8")

    tamper_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(tampered_pkg_file),
            "--repo-root",
            str(repo_root),
            "--attestation",
            str(valid_att_file),
            "--external-pubkey",
            ext_pub,
            "--reference-metrics",
            str(ref_metrics_file),
            "--replicated-metrics",
            str(aligned_metrics_file),
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert tamper_proc.returncode != 0
    tamper_out = json.loads(tamper_proc.stdout)
    assert tamper_out["passed"] is False
    assert tamper_out["global_agi_validated"] is False
    assert "package_digest_mismatch" in tamper_out["reasons"]

    # 4. Atestação com COI interno ("arkhe internal research") -> rejeição fail-closed (exit != 0)
    coi_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_file),
            "--repo-root",
            str(repo_root),
            "--attestation",
            str(coi_att_file),
            "--external-pubkey",
            coi_pub,
            "--reference-metrics",
            str(ref_metrics_file),
            "--replicated-metrics",
            str(aligned_metrics_file),
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert coi_proc.returncode != 0
    coi_out = json.loads(coi_proc.stdout)
    assert coi_out["passed"] is False
    assert coi_out["global_agi_validated"] is False
    assert "third_party_coi_organization_collision" in coi_out["reasons"]

    # 5. Divergência acima da tolerância em ReplicationDivergenceReport -> rejeição fail-closed (exit != 0)
    div_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_file),
            "--repo-root",
            str(repo_root),
            "--attestation",
            str(valid_att_file),
            "--external-pubkey",
            ext_pub,
            "--reference-metrics",
            str(ref_metrics_file),
            "--replicated-metrics",
            str(divergent_metrics_file),
            "--metric-tolerance",
            "0.001",
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert div_proc.returncode != 0
    div_out = json.loads(div_proc.stdout)
    assert div_out["passed"] is False
    assert div_out["global_agi_validated"] is False
    assert div_out["divergence_report"]["reconciled"] is False
    assert "metric_tolerance_exceeded" in div_out["divergence_report"]["reasons"]

    # 6. Assinatura Ed25519 externa confiável com COI=0 e métricas convergentes -> aprovado (exit 0),
    # mantendo global_agi_validated=False na ausência de 3+ dimensões em nível 4
    ok_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_file),
            "--repo-root",
            str(repo_root),
            "--attestation",
            str(valid_att_file),
            "--external-pubkey",
            ext_pub,
            "--reference-metrics",
            str(ref_metrics_file),
            "--replicated-metrics",
            str(aligned_metrics_file),
            "--metric-tolerance",
            "0.001",
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    ok_out = json.loads(ok_proc.stdout)
    for required_field in (
        "passed",
        "scorecard_digest",
        "bundle_digest",
        "divergence_report",
        "global_agi_validated",
        "meets_patchwork_candidate_criteria",
        "package_digest",
        "computed_package_digest",
        "reasons",
        "replication_id",
        "evaluator_id",
        "verified_at",
    ):
        assert required_field in ok_out, f"campo obrigatório ausente: {required_field}"
    assert ok_out["passed"] is True
    assert ok_out["reasons"] == []
    assert ok_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert ok_out["bundle_digest"] == expected_scorecard.scorecard_digest
    assert ok_out["meets_patchwork_candidate_criteria"] is False
    assert ok_out["global_agi_validated"] is False
    assert ok_out["divergence_report"]["reconciled"] is True
    assert ok_out["divergence_report"]["independent_valid"] is True
    assert ok_out["divergence_report"]["seed_divergences"] == []
    assert len(ok_out["divergence_report"]["report_digest"]) == 64


def test_patchwork_level3_promotion_requires_verified_execution_receipt_digest(tmp_path) -> None:
    """Promoção ao Nível >= 3 exige ExecutionEvidenceReceipt SHA-256 verificado e Level3PromotionCriteria."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.patchwork_audit import (
        ExecutableEvidenceRef,
        ExecutionEvidenceReceipt,
        Level3PromotionCriteria,
        PatchworkAuditError,
        PatchworkItemAssessment,
        PatchworkScorecardV2,
        build_default_execution_receipts,
        verify_patchwork_scorecard_gate,
    )

    repo_root = Path(__file__).resolve().parents[3]
    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    # 1. Scorecard padrão promove D2 para Nível 3 com evidence_digest SHA-256 vinculado a recibo real,
    # mantendo C2=0 e global_agi_validated=False.
    default_receipts = build_default_execution_receipts()
    scorecard = verify_patchwork_scorecard_gate(repo_root, execution_receipts=default_receipts)
    assert scorecard.items["D2"].level == 3
    assert scorecard.items["C4"].level == 3
    assert scorecard.items["C2"].level == 0
    assert scorecard.global_agi_validated is False
    for item_id in ("C4", "D2"):
        for ref in scorecard.items[item_id].evidence:
            assert len(ref.evidence_digest) == 64

    # 2. Remover evidence_digest ("" silencioso) em item Nível 3 falha fechado no promote_item e no gate.
    ref_without_digest = ExecutableEvidenceRef(
        test_path="cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        test_name="test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        passed=True,
        evidence_digest="",
    )
    with pytest.raises(PatchworkAuditError) as exc_promote_empty:
        scorecard.promote_item(
            "D1",
            3,
            evidence=(ref_without_digest,),
            repo_root=repo_root,
            execution_receipts=default_receipts,
        )
    assert exc_promote_empty.value.reason == "missing_or_unverified_execution_receipt"
    assert exc_promote_empty.value.item_id == "D1"

    items_empty_digest = dict(scorecard.items)
    items_empty_digest["D1"] = PatchworkItemAssessment(
        item_id="D1",
        level=3,
        evidence=(ref_without_digest,),
    )
    sc_empty_digest = PatchworkScorecardV2(items=items_empty_digest, global_agi_validated=False)
    with pytest.raises(PatchworkAuditError) as exc_gate_empty:
        verify_patchwork_scorecard_gate(
            repo_root,
            scorecard=sc_empty_digest,
            execution_receipts=default_receipts,
        )
    assert exc_gate_empty.value.reason == "missing_or_unverified_execution_receipt"
    assert exc_gate_empty.value.item_id == "D1"

    # 3. Digest SHA-256 forjado (sem recibo correspondente) falha fechado.
    ref_forged_digest = ExecutableEvidenceRef(
        test_path="cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        test_name="test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        passed=True,
        evidence_digest="f" * 64,
    )
    with pytest.raises(PatchworkAuditError) as exc_forged:
        scorecard.promote_item(
            "D1",
            3,
            evidence=(ref_forged_digest,),
            repo_root=repo_root,
            execution_receipts=default_receipts,
        )
    assert exc_forged.value.reason == "missing_or_unverified_execution_receipt"

    # 4. Recibo com digest adulterado falha fechado.
    d1_receipt = ExecutionEvidenceReceipt(
        suite_command="pytest -q cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        git_commit="d74593fdb",
        passed_tests=(
            "cognition/arkhe-runtime/tests/test_cross_domain_transfer.py::test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        ),
        failed_tests=(),
        cross_domain=True,
    )
    tampered_receipt = replace(d1_receipt, receipt_digest="0" * 64)
    ref_tampered = ExecutableEvidenceRef(
        test_path="cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        test_name="test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        passed=True,
        evidence_digest=tampered_receipt.receipt_digest,
    )
    with pytest.raises(PatchworkAuditError) as exc_tampered:
        scorecard.promote_item(
            "D1",
            3,
            evidence=(ref_tampered,),
            repo_root=repo_root,
            execution_receipts=(tampered_receipt,),
        )
    assert exc_tampered.value.reason == "missing_or_unverified_execution_receipt"

    # 5. Recibo sem escopo multi_seed nem cross_domain viola Level3PromotionCriteria e falha fechado.
    narrow_receipt = ExecutionEvidenceReceipt(
        suite_command="pytest -q cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        git_commit="d74593fdb",
        passed_tests=(
            "cognition/arkhe-runtime/tests/test_cross_domain_transfer.py::test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        ),
        failed_tests=(),
        multi_seed=False,
        cross_domain=False,
    )
    ref_narrow = ExecutableEvidenceRef(
        test_path="cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        test_name="test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        passed=True,
        evidence_digest=narrow_receipt.receipt_digest,
    )
    failed_criteria = Level3PromotionCriteria.evaluate(
        evidence=(ref_narrow,),
        receipts_by_digest={narrow_receipt.receipt_digest: narrow_receipt},
        c2_level=0,
        global_agi_validated=False,
    )
    assert Level3PromotionCriteria.MULTI_SEED_OR_CROSS_DOMAIN in failed_criteria
    with pytest.raises(PatchworkAuditError) as exc_narrow:
        scorecard.promote_item(
            "D1",
            3,
            evidence=(ref_narrow,),
            repo_root=repo_root,
            execution_receipts=(narrow_receipt,),
        )
    assert exc_narrow.value.reason == "missing_or_unverified_execution_receipt"
    assert exc_narrow.value.item_id == "D1"

    # 6. Promoção legítima com recibo verificado (cross_domain=True) é aceita preservando C2=0 e global_agi_validated=False.
    ref_valid = ExecutableEvidenceRef(
        test_path="cognition/arkhe-runtime/tests/test_cross_domain_transfer.py",
        test_name="test_inv_dom_paired_contrast_transfers_without_prompt_reengineering",
        passed=True,
        evidence_digest=d1_receipt.receipt_digest,
    )
    promoted = scorecard.promote_item(
        "D1",
        3,
        evidence=(ref_valid,),
        repo_root=repo_root,
        execution_receipts=(*default_receipts, d1_receipt),
    )
    assert promoted.items["D1"].level == 3
    assert promoted.items["C2"].level == 0
    assert promoted.global_agi_validated is False
    verify_patchwork_scorecard_gate(
        repo_root,
        scorecard=promoted,
        execution_receipts=(*default_receipts, d1_receipt),
    )

    # 7. Consumidor CLI export-patchwork acopla execution_receipt_digests e falha se lista de recibos estiver vazia.
    out_pkg = Path(tmp_path) / "pw_l3_pkg.json"
    ok_export = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--output",
            str(out_pkg),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert ok_export.returncode == 0, ok_export.stdout + ok_export.stderr
    ok_summary = json.loads(ok_export.stdout)
    assert ok_summary["exported"] is True
    assert ok_summary["global_agi_validated"] is False
    assert ok_summary["execution_receipt_digests"] == [r.receipt_digest for r in default_receipts]

    empty_receipts_file = Path(tmp_path) / "empty_receipts.json"
    empty_receipts_file.write_text("[]", encoding="utf-8")
    fail_export = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--execution-receipts",
            str(empty_receipts_file),
            "--output",
            str(Path(tmp_path) / "pw_fail.json"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert fail_export.returncode != 0
    fail_payload = json.loads(fail_export.stdout)
    assert fail_payload["exported"] is False
    assert fail_payload["reason"] == "missing_or_unverified_execution_receipt"


def test_patchwork_scorecard_gate_fails_when_receipt_reports_test_failure(tmp_path) -> None:
    """Portão Patchwork e CLI export-patchwork falham fechado se qualquer ExecutionEvidenceReceipt reportar failed_tests."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.patchwork_audit import (
        ExecutionEvidenceReceipt,
        PatchworkAuditError,
        build_default_execution_receipts,
        verify_patchwork_scorecard_gate,
    )

    repo_root = Path(__file__).resolve().parents[3]
    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    failing_receipt = ExecutionEvidenceReceipt(
        suite_command="pytest -q cognition/arkhe-runtime/tests/test_human_parity_runner.py",
        git_commit="d74593fdb",
        passed_tests=(
            "cognition/arkhe-runtime/tests/test_human_parity_runner.py::test_runner_consumes_canonical_versioned_human_baseline_and_rule_shift_vector",
        ),
        failed_tests=(
            "cognition/arkhe-runtime/tests/test_human_parity_runner.py::test_human_parity_runner_evaluates_real_agent_and_blocks_jagged_frontier",
        ),
        cross_domain=True,
    )
    assert failing_receipt.verify_digest() is True
    assert failing_receipt.has_failures() is True

    default_receipts = build_default_execution_receipts()
    with pytest.raises(PatchworkAuditError) as exc_gate:
        verify_patchwork_scorecard_gate(
            repo_root,
            execution_receipts=(*default_receipts, failing_receipt),
        )
    assert exc_gate.value.reason == "execution_receipt_reported_test_failure"

    receipts_file = Path(tmp_path) / "failing_receipts.json"
    receipts_file.write_text(
        json.dumps([r.to_dict() for r in (*default_receipts, failing_receipt)], sort_keys=True),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--execution-receipts",
            str(receipts_file),
            "--output",
            str(Path(tmp_path) / "pw_failing_receipt.json"),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    payload = json.loads(proc.stdout)
    assert payload["exported"] is False
    assert payload["global_agi_validated"] is False
    assert payload["reason"] == "execution_receipt_reported_test_failure"


def test_independent_assurance_enforces_m7_governance_gate_evidence_ladder():
    """Consumidor Softspace² M7: impede saltos SPECIFIED..INDEPENDENTLY_REPRODUCED e rebaixa automaticamente."""
    import hashlib

    from arkhe_runtime.independent_assurance import evaluate_model_promotion_assurance_gate
    from arkhe_runtime.softspace2_governance import (
        EvidenceArtifact,
        EvidenceState,
        EvidenceTransitionError,
        M7GovernanceGate,
    )

    fx = _make_full_f1_to_f5_fixture()
    attestations, replications = _sign_convergent_external_set(fx)
    m7_gate = M7GovernanceGate()
    validation_gate = AGIValidationGate(
        gate_id="gate-f6-m7-consumer",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        m7_governance_gate=m7_gate,
    )

    # 1. Tentativa de salto direto SPECIFIED -> VERIFIED via promote_evidence falha fechado e rebaixa.
    verified_art = EvidenceArtifact(
        artifact_id="art-verified-jump",
        stage=EvidenceState.VERIFIED,
        reproducible_command="pytest -q cognition/arkhe-runtime/tests/test_independent_assurance.py",
        artifact_sha256=hashlib.sha256(b"verified-jump").hexdigest(),
    )
    with pytest.raises(EvidenceTransitionError) as jump_exc:
        validation_gate.promote_evidence(EvidenceState.VERIFIED, artifact=verified_art)
    assert jump_exc.value.invariant in {"SS-I19", "SS-I20"}
    assert jump_exc.value.demoted_state is EvidenceState.SPECIFIED
    assert m7_gate.state is EvidenceState.SPECIFIED

    # 2. AGIValidationGate.evaluate() com alegação de estágio sem pré-requisitos rebaixa e falha fechado.
    demoted_decision = validation_gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=attestations,
        blind_replications=replications,
        current_manifest=fx["manifest"],
        now=NOW,
        claimed_evidence_state=EvidenceState.INDEPENDENTLY_REPRODUCED,
        evidence_artifacts={
            EvidenceState.SOURCE_CHECKED: EvidenceArtifact(
                artifact_id="art-source-checked",
                stage=EvidenceState.SOURCE_CHECKED,
                reproducible_command="git rev-parse HEAD",
                artifact_sha256=hashlib.sha256(b"source-checked").hexdigest(),
            ),
        },
    )
    assert demoted_decision.status is AssuranceGateStatus.FAILED
    assert demoted_decision.protocol_assurance_passed is False
    assert demoted_decision.global_agi_validated is False
    assert any(r.startswith("m7_evidence_demoted:SOURCE_CHECKED") for r in demoted_decision.reasons)
    assert demoted_decision.metadata["m7_governance"]["demoted"] is True
    assert demoted_decision.metadata["m7_governance"]["effective_state"] == "SOURCE_CHECKED"

    # 3. evaluate_model_promotion_assurance_gate() bloqueia promoção se M7GovernanceGate rebaixar evidência.
    valid_f6_decision = validation_gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=attestations,
        blind_replications=replications,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert valid_f6_decision.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    blocked_promo = evaluate_model_promotion_assurance_gate(
        model_id="0x" + ("11" * 32),
        weights_hash="0x" + ("22" * 32),
        decision=valid_f6_decision,
        bundle=fx["bundle"],
        m7_governance_gate=M7GovernanceGate(),
        claimed_evidence_state=EvidenceState.VERIFIED,
        evidence_artifacts={},
    )
    assert blocked_promo.allowed is False
    assert blocked_promo.status is AssuranceGateStatus.FAILED
    assert any(r.startswith("m7_evidence_demoted:SPECIFIED") for r in blocked_promo.reasons)

    # 4. Com todos os degraus completos até INDEPENDENTLY_REPRODUCED, a validação passa no escopo do protocolo.
    complete_artifacts = {
        EvidenceState.SOURCE_CHECKED: EvidenceArtifact(
            artifact_id="art-1",
            stage=EvidenceState.SOURCE_CHECKED,
            reproducible_command="git rev-parse HEAD",
            artifact_sha256=hashlib.sha256(b"art-1").hexdigest(),
        ),
        EvidenceState.IMPLEMENTED: EvidenceArtifact(
            artifact_id="art-2",
            stage=EvidenceState.IMPLEMENTED,
            reproducible_command="python -m compileall cognition/arkhe-runtime",
            artifact_sha256=hashlib.sha256(b"art-2").hexdigest(),
        ),
        EvidenceState.TESTED: EvidenceArtifact(
            artifact_id="art-3",
            stage=EvidenceState.TESTED,
            reproducible_command="pytest cognition/arkhe-runtime/tests/test_independent_assurance.py",
            artifact_sha256=hashlib.sha256(b"art-3").hexdigest(),
        ),
        EvidenceState.VERIFIED: EvidenceArtifact(
            artifact_id="art-4",
            stage=EvidenceState.VERIFIED,
            reproducible_command="pytest cognition/arkhe-runtime/tests/test_softspace2_m7_governance.py",
            artifact_sha256=hashlib.sha256(b"art-4").hexdigest(),
        ),
        EvidenceState.INDEPENDENTLY_REPRODUCED: EvidenceArtifact(
            artifact_id="art-5",
            stage=EvidenceState.INDEPENDENTLY_REPRODUCED,
            reproducible_command="external-verifier --replay",
            artifact_sha256=hashlib.sha256(b"art-5").hexdigest(),
            external_verifier_id=fx["rep1"].evaluator_id,
            assurance_status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        ),
    }
    approved_decision = validation_gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=attestations,
        blind_replications=replications,
        current_manifest=fx["manifest"],
        now=NOW,
        claimed_evidence_state=EvidenceState.INDEPENDENTLY_REPRODUCED,
        evidence_artifacts=complete_artifacts,
    )
    assert approved_decision.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert approved_decision.protocol_assurance_passed is True
    assert approved_decision.metadata["m7_governance"]["demoted"] is False
    assert (
        approved_decision.metadata["m7_governance"]["effective_state"] == "INDEPENDENTLY_REPRODUCED"
    )


def test_pretraining_promotion_gate_rejects_unverified_epistemic_state():
    """Teste consumidor obrigatório: PretrainingPromotionGate bloqueia AlgorithmCard ausente, não-neural ou epistemic_state UNVERIFIED/HYPOTHESIS/auto-declarado."""
    from arkhe_runtime.independent_assurance import (
        REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
        REASON_INVALID_NEURAL_ALGORITHM_ID,
        REASON_MISSING_ALGORITHM_CARD_V1,
        REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-aaca-epistemic-check",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-aaca-epistemic-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-aaca-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.40,
        confidence_interval=(1.32, 1.48),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    card_digest = _hex64("a")
    derivation_digest = _hex64("b")
    gate = PretrainingPromotionGate(min_external_replications=1)

    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=card_digest,
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=derivation_digest,
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=_hex64("c"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )

    # 1. Ausência de algorithm_card_digest -> bloqueado fail-closed
    missing_card_bundle = replace(valid_bundle, algorithm_card_digest=None)
    dec_missing_card = gate.evaluate(
        missing_card_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_missing_card.eligible is False
    assert REASON_MISSING_ALGORITHM_CARD_V1 in dec_missing_card.reasons
    with pytest.raises(PretrainingPromotionError) as exc_missing:
        gate.enforce(
            missing_card_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
    assert REASON_MISSING_ALGORITHM_CARD_V1 in exc_missing.value.reasons

    # 2. algorithm_id fora da família neural F6 (A19-A22) ou vazio -> bloqueado fail-closed
    for bad_algo_id, expected_reason in (
        ("A3", REASON_INVALID_NEURAL_ALGORITHM_ID),
        ("A18", REASON_INVALID_NEURAL_ALGORITHM_ID),
        ("A23", REASON_INVALID_NEURAL_ALGORITHM_ID),
        ("", REASON_MISSING_ALGORITHM_CARD_V1),
    ):
        bad_algo_bundle = replace(valid_bundle, algorithm_id=bad_algo_id)
        dec_bad_algo = gate.evaluate(
            bad_algo_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_bad_algo.eligible is False
        assert expected_reason in dec_bad_algo.reasons

    # 3. epistemic_state UNVERIFIED, HYPOTHESIS, auto-declarado ou sem epistemic_derivation_digest -> bloqueado
    for bad_state in ("UNVERIFIED", "HYPOTHESIS", "SELF_DECLARED", "", None):
        bad_state_bundle = replace(valid_bundle, derived_epistemic_state=bad_state)
        dec_bad_state = gate.evaluate(
            bad_state_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_bad_state.eligible is False
        assert REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE in dec_bad_state.reasons

    missing_derivation_bundle = replace(valid_bundle, epistemic_derivation_digest=None)
    dec_no_deriv = gate.evaluate(
        missing_derivation_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_deriv.eligible is False
    assert REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE in dec_no_deriv.reasons

    # 4. Divergência de algorithm_card_digest contra expected_algorithm_card_digest -> bloqueado
    dec_mismatch = gate.evaluate(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        expected_algorithm_card_digest=_hex64("f"),
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_mismatch.eligible is False
    assert REASON_ALGORITHM_CARD_DIGEST_MISMATCH in dec_mismatch.reasons

    # 5. Controle positivo: cartão neural A21 + epistemic_state derivado + derivation_digest -> aprovado
    dec_ok = gate.enforce(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        expected_algorithm_card_digest=card_digest,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False


def test_patchwork_aaca_binding_rejects_missing_mechanism_removed_and_manual_epistemic_state():
    """Consumidor AACA em patchwork_audit: exige AlgorithmCard v1, mechanism_removed e epistemic_state derivado."""
    from pathlib import Path

    from arkhe_runtime.aaca_algorithm_card import (
        AdversarialMechanismTest,
        build_canonical_competence_graph,
    )
    from arkhe_runtime.aaca_gates import (
        AacaEpistemicState,
        AacaGateId,
        AacaGateVerdict,
        CalibrationEvidence,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.patchwork_audit import (
        AACA_BOUND_PATCHWORK_ITEMS,
        AacaPatchworkEvidenceRef,
        ExecutionEvidenceReceipt,
        PatchworkAuditError,
        PatchworkItemAssessment,
        build_aaca_patchwork_evidence_ref,
        build_default_patchwork_scorecard_v2,
        verify_aaca_patchwork_evidence_ref,
    )

    repo_root = Path(__file__).resolve().parents[3]
    scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    assert AACA_BOUND_PATCHWORK_ITEMS == frozenset({"B2", "B4", "D4", "F3", "G1", "G2"})
    assert scorecard.items["C2"].level == 0
    assert scorecard.global_agi_validated is False

    # 1. Todos os 6 itens algorítmicos designados no scorecard padrão possuem vínculo AACA válido.
    for bound_item in sorted(AACA_BOUND_PATCHWORK_ITEMS):
        assessment = scorecard.items[bound_item]
        assert assessment.level >= 2
        assert assessment.aaca_evidence, f"{bound_item} deve conter evidência executável AACA"
        for ref in assessment.aaca_evidence:
            assert ref.mechanism_removed.strip()
            assert len(ref.card_digest) == 64
            assert len(ref.artifact_digest) == 64

    # 2. Promoção de item em AACA_BOUND_PATCHWORK_ITEMS sem aaca_evidence falha fechado.
    for bound_item in sorted(AACA_BOUND_PATCHWORK_ITEMS):
        with pytest.raises(PatchworkAuditError) as exc_missing_aaca:
            scorecard.promote_item(
                bound_item,
                2,
                evidence=scorecard.items[bound_item].evidence,
                repo_root=repo_root,
            )
        assert exc_missing_aaca.value.reason == "REJECTED_UNTESTED_MECHANISM"
        assert exc_missing_aaca.value.item_id == bound_item

        with pytest.raises(PatchworkAuditError) as exc_direct_missing:
            PatchworkItemAssessment(
                item_id=bound_item,
                level=2,
                evidence=scorecard.items[bound_item].evidence,
                aaca_evidence=(),
            )
        assert exc_direct_missing.value.reason == "REJECTED_UNTESTED_MECHANISM"
        assert exc_direct_missing.value.item_id == bound_item

    # 3. AacaPatchworkEvidenceRef e AlgorithmCard v1 com mechanism_removed vazio -> REJECTED_UNTESTED_MECHANISM.
    graph = build_canonical_competence_graph()
    card_a3 = graph.card_by_id("A3")
    eval_priv, eval_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    dep_graph = DependencyGraph(
        model_digest=_hex64("a"),
        code_digest=_hex64("b"),
        prompt_config_digest=_hex64("c"),
        dataset_seed_digest=_hex64("d"),
        environment_digest=_hex64("e"),
        evaluator_digest=_hex64("f"),
    )
    dep_root = dep_graph.root_digest()
    signed_a_g2 = sign_gate_evidence(
        evidence_id="ev-patchwork-f3-ag2",
        algorithm_id="A3",
        gate_id=AacaGateId.A_G2,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("2"),
        metrics={"ece": 0.02, "conformal_coverage": 0.95},
        evaluated_at=NOW - 100,
        expires_at=NOW + 3600,
        evaluator_id="eval-aaca-patchwork",
        executor_id="exec-aaca-patchwork",
        evaluator_private_key_hex=eval_priv,
    )
    calibration = CalibrationEvidence(
        ece=0.02,
        max_ece=0.05,
        conformal_coverage=0.95,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("3"),
    )
    valid_bundle = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G2: signed_a_g2},
        calibration=calibration,
    )
    expected_derivation = derive_epistemic_state(
        valid_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G2,),
    )
    assert expected_derivation.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT

    with pytest.raises(PatchworkAuditError) as exc_empty_mech_ref:
        AacaPatchworkEvidenceRef(
            algorithm_id="A3",
            card_digest=card_a3.canonical_digest(),
            mechanism_removed="   ",
            derived_epistemic_state=expected_derivation.epistemic_state.value,
            artifact_digest=expected_derivation.derivation_digest,
        )
    assert exc_empty_mech_ref.value.reason == "REJECTED_UNTESTED_MECHANISM"

    card_without_mechanism = replace(
        card_a3,
        adversarial_test=AdversarialMechanismTest(
            test_name=card_a3.adversarial_test.test_name,
            mechanism_removed="",
            expected_failure=card_a3.adversarial_test.expected_failure,
        ),
    )
    with pytest.raises(PatchworkAuditError) as exc_card_no_mech:
        build_aaca_patchwork_evidence_ref(
            card=card_without_mechanism,
            evidence_bundle=valid_bundle,
            key_registry=key_registry,
            now=NOW,
            required_gates=(AacaGateId.A_G2,),
            item_id="F3",
        )
    assert exc_card_no_mech.value.reason == "REJECTED_UNTESTED_MECHANISM"
    assert exc_card_no_mech.value.item_id == "F3"

    # 4. epistemic_state manual/auto-declarado divergente do artefato -> REJECTED_UNLABELED_CLAIM.
    bundle_with_manual_claim = replace(
        valid_bundle,
        raw_payload={"epistemic_state": "FORMALLY_VERIFIED"},
    )
    with pytest.raises(PatchworkAuditError) as exc_manual_payload:
        build_aaca_patchwork_evidence_ref(
            card=card_a3,
            evidence_bundle=bundle_with_manual_claim,
            key_registry=key_registry,
            now=NOW,
            required_gates=(AacaGateId.A_G2,),
            item_id="F3",
        )
    assert exc_manual_payload.value.reason == "REJECTED_UNLABELED_CLAIM"
    assert exc_manual_payload.value.item_id == "F3"

    with pytest.raises(PatchworkAuditError) as exc_manual_claimed:
        build_aaca_patchwork_evidence_ref(
            card=card_a3,
            evidence_bundle=valid_bundle,
            key_registry=key_registry,
            now=NOW,
            required_gates=(AacaGateId.A_G2,),
            claimed_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
            item_id="F3",
        )
    assert exc_manual_claimed.value.reason == "REJECTED_UNLABELED_CLAIM"
    assert exc_manual_claimed.value.item_id == "F3"

    # 5. Vínculo válido construído via AlgorithmCardV1 + derive_epistemic_state() promove F3 mantendo C2=0 e trava global.
    valid_aaca_ref = build_aaca_patchwork_evidence_ref(
        card=card_a3,
        evidence_bundle=valid_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G2,),
        claimed_epistemic_state=AacaEpistemicState.CALIBRATED_UNDER_SHIFT,
        item_id="F3",
    )
    assert valid_aaca_ref.derived_epistemic_state == "CALIBRATED_UNDER_SHIFT"
    assert valid_aaca_ref.artifact_digest == expected_derivation.derivation_digest
    assert valid_aaca_ref.mechanism_removed == card_a3.adversarial_test.mechanism_removed

    verified_derivation = verify_aaca_patchwork_evidence_ref(
        valid_aaca_ref,
        card=card_a3,
        evidence_bundle=valid_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G2,),
        item_id="F3",
    )
    assert verified_derivation.derivation_digest == valid_aaca_ref.artifact_digest

    # Adulteração de derived_epistemic_state na referência falha fechado na revalidação.
    tampered_ref = replace(
        valid_aaca_ref,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED.value,
    )
    with pytest.raises(PatchworkAuditError) as exc_tampered_state:
        verify_aaca_patchwork_evidence_ref(
            tampered_ref,
            card=card_a3,
            evidence_bundle=valid_bundle,
            key_registry=key_registry,
            now=NOW,
            required_gates=(AacaGateId.A_G2,),
            item_id="F3",
        )
    assert exc_tampered_state.value.reason == "REJECTED_UNLABELED_CLAIM"

    f3_receipt = ExecutionEvidenceReceipt(
        suite_command=(
            "pytest -q cognition/arkhe-runtime/tests/test_orchestrator_l4_wiring.py "
            "cognition/arkhe-runtime/tests/test_metacognitive_gate.py"
        ),
        git_commit="d74593fdb",
        passed_tests=tuple(
            f"{ref.test_path}::{ref.test_name}" for ref in scorecard.items["F3"].evidence
        ),
        failed_tests=(),
        cross_domain=True,
    )
    f3_evidence_with_digest = tuple(
        replace(ref, evidence_digest=f3_receipt.receipt_digest)
        for ref in scorecard.items["F3"].evidence
    )
    promoted = scorecard.promote_item(
        "F3",
        3,
        evidence=f3_evidence_with_digest,
        aaca_evidence=(valid_aaca_ref,),
        notes="F3 promovido com vínculo AACA calibrado sob shift.",
        repo_root=repo_root,
        execution_receipts=(f3_receipt,),
    )
    assert promoted.items["F3"].level == 3
    assert promoted.items["F3"].aaca_evidence == (valid_aaca_ref,)
    assert promoted.items["C2"].level == 0
    assert promoted.global_agi_validated is False


def test_patchwork_scorecard_digest_enforces_f01_nfc_jcs_and_rejects_untyped_values(
    tmp_path,
):
    """Consumidor F0.1 em patchwork_audit + blind_replication_cli: exige UTF-8->NFC->JCS e rejeita NaN/colisão NFC."""
    import hashlib
    import importlib.util
    import json
    import subprocess
    import sys
    import unicodedata
    from pathlib import Path

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        sha256_jcs_canonical,
    )
    from arkhe_runtime.patchwork_audit import (
        PATCHWORK_DIGEST_CANONICALIZATION,
        PATCHWORK_V2_ITEM_IDS,
        ExecutableEvidenceRef,
        _build_default_aaca_evidence_ref,
        _compute_scorecard_digest,
        build_default_patchwork_scorecard_v2,
    )

    assert PATCHWORK_DIGEST_CANONICALIZATION == "UTF-8->NFC->JCS-RFC8785"

    runtime_root = Path(__file__).resolve().parents[1]
    repo_root = Path(__file__).resolve().parents[3]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    # 1. Scorecard padrão + export-patchwork devem bater exatamente com sha256_jcs_canonical.
    default_scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    expected_default_payload = {
        "schema_version": default_scorecard.schema_version,
        "items": {
            item_id: {
                "level": default_scorecard.items[item_id].level,
                "evidence": [ref.to_dict() for ref in default_scorecard.items[item_id].evidence],
                "aaca_evidence": [
                    ref.to_dict() for ref in default_scorecard.items[item_id].aaca_evidence
                ],
            }
            for item_id in PATCHWORK_V2_ITEM_IDS
        },
    }
    assert default_scorecard.scorecard_digest == sha256_jcs_canonical(expected_default_payload)

    pkg_file = Path(tmp_path) / "patchwork_f01_pkg.json"
    exp_proc = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--output",
            str(pkg_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_proc.returncode == 0, exp_proc.stdout + exp_proc.stderr
    exp_out = json.loads(exp_proc.stdout)
    assert exp_out["scorecard_digest"] == default_scorecard.scorecard_digest
    assert exp_out["bundle_digest"] == default_scorecard.scorecard_digest

    # 2. Strings Unicode equivalentes em NFC vs NFD devem produzir o mesmo scorecard_digest,
    #    o mesmo vínculo AACA e o mesmo BlindReplicationPackage via blind_replication_cli.
    nfc_label = "avaliação_canônica_café"
    nfd_label = unicodedata.normalize("NFD", nfc_label)
    assert nfc_label != nfd_label

    ref_nfc = ExecutableEvidenceRef(
        test_path=f"cognition/arkhe-runtime/tests/test_{nfc_label}.py",
        test_name="test_f01_canonical_digest",
        passed=True,
    )
    ref_nfd = ExecutableEvidenceRef(
        test_path=f"cognition/arkhe-runtime/tests/test_{nfd_label}.py",
        test_name="test_f01_canonical_digest",
        passed=True,
    )

    scorecard_nfc = default_scorecard.promote_item("A1", 2, evidence=(ref_nfc,))
    scorecard_nfd = default_scorecard.promote_item("A1", 2, evidence=(ref_nfd,))
    assert scorecard_nfc.scorecard_digest == scorecard_nfd.scorecard_digest

    # Prova que não está usando json.dumps(..., ensure_ascii=True) legado (escapa \uXXXX vs UTF-8 literal JCS).
    legacy_payload = {
        "schema_version": scorecard_nfc.schema_version,
        "items": {
            item_id: {
                "level": scorecard_nfc.items[item_id].level,
                "evidence": [ref.to_dict() for ref in scorecard_nfc.items[item_id].evidence],
                "aaca_evidence": [
                    ref.to_dict() for ref in scorecard_nfc.items[item_id].aaca_evidence
                ],
            }
            for item_id in PATCHWORK_V2_ITEM_IDS
        },
    }
    legacy_digest = hashlib.sha256(
        json.dumps(legacy_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
    ).hexdigest()
    assert scorecard_nfc.scorecard_digest != legacy_digest
    assert scorecard_nfc.scorecard_digest == sha256_jcs_canonical(legacy_payload)

    # _build_default_aaca_evidence_ref também deve convergir em NFD vs NFC.
    card_a3 = build_canonical_competence_graph().card_by_id("A3")
    aaca_nfc = _build_default_aaca_evidence_ref(
        item_id="F3",
        card=card_a3,
        evidence_refs=(ref_nfc,),
    )
    aaca_nfd = _build_default_aaca_evidence_ref(
        item_id="F3",
        card=card_a3,
        evidence_refs=(ref_nfd,),
    )
    assert aaca_nfc.artifact_digest == aaca_nfd.artifact_digest

    # Fluxo de empacotamento do blind_replication_cli deve produzir o mesmo package_digest em NFC vs NFD.
    cli_spec = importlib.util.spec_from_file_location("blind_replication_cli_f01", cli_path)
    assert cli_spec is not None and cli_spec.loader is not None
    cli_mod = importlib.util.module_from_spec(cli_spec)
    cli_spec.loader.exec_module(cli_mod)
    pkg_nfc = cli_mod.build_patchwork_replication_package(scorecard_nfc)
    pkg_nfd = cli_mod.build_patchwork_replication_package(scorecard_nfd)
    assert pkg_nfc.bundle_digest == pkg_nfd.bundle_digest
    assert pkg_nfc.manifest_digest == pkg_nfd.manifest_digest
    assert pkg_nfc.package_digest == pkg_nfd.package_digest

    # 3. Fail-closed: rejeita NaN, objeto não tipado e colisão de chaves após normalização NFC.
    class _FakeEvidenceRef:
        def __init__(self, payload: dict[str, object]) -> None:
            self._payload = payload

        def to_dict(self) -> dict[str, object]:
            return self._payload

    class _FakeAssessment:
        def __init__(self, evidence_payload: dict[str, object]) -> None:
            self.level = 1
            self.evidence = (_FakeEvidenceRef(evidence_payload),)
            self.aaca_evidence = ()

    base_items = dict(default_scorecard.items)

    nan_items = dict(base_items)
    nan_items["A1"] = _FakeAssessment({"score": float("nan")})  # type: ignore[assignment]
    with pytest.raises(ExperimentContractError) as exc_nan:
        _compute_scorecard_digest(
            schema_version=default_scorecard.schema_version,
            items=nan_items,
        )
    assert exc_nan.value.reason == "invalid_jcs_non_finite_number"

    untyped_items = dict(base_items)
    untyped_items["A1"] = _FakeAssessment({"opaque": object()})  # type: ignore[assignment]
    with pytest.raises(ExperimentContractError) as exc_untyped:
        _compute_scorecard_digest(
            schema_version=default_scorecard.schema_version,
            items=untyped_items,
        )
    assert exc_untyped.value.reason == "unsupported_jcs_value_type"

    collision_items = dict(base_items)
    collision_items["A1"] = _FakeAssessment(  # type: ignore[assignment]
        {"caf\u00e9": 1, "cafe\u0301": 2}
    )
    with pytest.raises(ExperimentContractError) as exc_collision:
        _compute_scorecard_digest(
            schema_version=default_scorecard.schema_version,
            items=collision_items,
        )
    assert exc_collision.value.reason == "jcs_nfc_key_collision"


def test_patchwork_aaca_level3_rejects_hypothesis_epistemic_state():
    """Consumidor Patchwork/AACA: Nível >= 3 rejeita fail-closed derived_epistemic_state == HYPOTHESIS."""
    from pathlib import Path

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaEpistemicState,
        AacaGateId,
        AacaGateVerdict,
        CalibrationEvidence,
        GateEvidenceBundle,
        sign_gate_evidence,
    )
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.patchwork_audit import (
        AACA_BOUND_PATCHWORK_ITEMS,
        AACA_MIN_EPISTEMIC_STATE_BY_LEVEL,
        REASON_AACA_EPISTEMIC_FLOOR_VIOLATION,
        ExecutionEvidenceReceipt,
        PatchworkAuditError,
        PatchworkItemAssessment,
        PatchworkScorecardV2,
        _build_default_aaca_evidence_ref,
        build_aaca_patchwork_evidence_ref,
        build_default_execution_receipts,
        build_default_patchwork_scorecard_v2,
        verify_aaca_patchwork_evidence_ref,
        verify_patchwork_scorecard_gate,
    )

    repo_root = Path(__file__).resolve().parents[3]
    scorecard = build_default_patchwork_scorecard_v2(repo_root=repo_root)
    assert (
        REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
        == "aaca_level3_requires_non_hypothesis_epistemic_state"
    )
    assert AacaEpistemicState.HYPOTHESIS.value not in AACA_MIN_EPISTEMIC_STATE_BY_LEVEL[3]
    assert AacaEpistemicState.HYPOTHESIS.value not in AACA_MIN_EPISTEMIC_STATE_BY_LEVEL[4]
    assert AacaEpistemicState.FORMALLY_VERIFIED.value in AACA_MIN_EPISTEMIC_STATE_BY_LEVEL[4]

    # 1. Evidência AACA derivada em HYPOTHESIS (bundle vazio sem assinatura confiável).
    graph = build_canonical_competence_graph()
    card_a12 = graph.card_by_id("A12")
    dep_graph = DependencyGraph(
        model_digest=_hex64("a"),
        code_digest=_hex64("b"),
        prompt_config_digest=_hex64("c"),
        dataset_seed_digest=_hex64("d"),
        environment_digest=_hex64("e"),
        evaluator_digest=_hex64("f"),
    )
    empty_bundle = GateEvidenceBundle(
        algorithm_id="A12",
        dependency_graph=dep_graph,
    )
    empty_registry = EvaluatorKeyRegistry(trusted_pubkeys=[])
    hypothesis_ref = build_aaca_patchwork_evidence_ref(
        card=card_a12,
        evidence_bundle=empty_bundle,
        key_registry=empty_registry,
        now=NOW,
        item_id="D4",
    )
    assert hypothesis_ref.derived_epistemic_state == AacaEpistemicState.HYPOTHESIS.value

    # 2. Construir PatchworkItemAssessment(item_id="D4", level=3, ...) com HYPOTHESIS falha fechado.
    with pytest.raises(PatchworkAuditError) as exc_direct_l3:
        PatchworkItemAssessment(
            item_id="D4",
            level=3,
            evidence=scorecard.items["D4"].evidence,
            aaca_evidence=(hypothesis_ref,),
        )
    assert exc_direct_l3.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_direct_l3.value.item_id == "D4"

    # 3. promote_item("D4", 3, ...) com HYPOTHESIS também falha fechado.
    with pytest.raises(PatchworkAuditError) as exc_promote_l3:
        scorecard.promote_item(
            "D4",
            3,
            evidence=scorecard.items["D4"].evidence,
            aaca_evidence=(hypothesis_ref,),
            repo_root=repo_root,
        )
    assert exc_promote_l3.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_promote_l3.value.item_id == "D4"

    # 4. verify_aaca_patchwork_evidence_ref(..., level=3) rejeita HYPOTHESIS fail-closed.
    with pytest.raises(PatchworkAuditError) as exc_verify_ref:
        verify_aaca_patchwork_evidence_ref(
            hypothesis_ref,
            card=card_a12,
            evidence_bundle=empty_bundle,
            key_registry=empty_registry,
            now=NOW,
            item_id="D4",
            level=3,
        )
    assert exc_verify_ref.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_verify_ref.value.item_id == "D4"

    # 5. verify_patchwork_scorecard_gate() rejeita fail-closed mesmo se __post_init__ for contornado.
    bypassed_d4 = PatchworkItemAssessment(
        item_id="D4",
        level=2,
        evidence=scorecard.items["D4"].evidence,
        aaca_evidence=(hypothesis_ref,),
    )
    object.__setattr__(bypassed_d4, "level", 3)
    tampered_items = dict(scorecard.items)
    tampered_items["D4"] = bypassed_d4
    tampered_scorecard = PatchworkScorecardV2(items=tampered_items, global_agi_validated=False)
    with pytest.raises(PatchworkAuditError) as exc_gate_l3:
        verify_patchwork_scorecard_gate(repo_root, scorecard=tampered_scorecard)
    assert exc_gate_l3.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_gate_l3.value.item_id == "D4"

    # 6. _build_default_aaca_evidence_ref(..., level=3) sem artefatos reais falha fechado.
    with pytest.raises(PatchworkAuditError) as exc_default_l3:
        _build_default_aaca_evidence_ref(
            item_id="D4",
            card=card_a12,
            evidence_refs=scorecard.items["D4"].evidence,
            level=3,
        )
    assert exc_default_l3.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_default_l3.value.item_id == "D4"

    # 7. Artefatos reais assinados (CALIBRATED_UNDER_SHIFT) aprovam Nível 3, mas ainda não Nível 4.
    eval_priv, eval_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    dep_root = dep_graph.root_digest()
    signed_ag5 = sign_gate_evidence(
        evidence_id="ev-patchwork-d4-ag5",
        algorithm_id="A12",
        gate_id=AacaGateId.A_G5,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("4"),
        metrics={"ece": 0.03, "conformal_coverage": 0.94},
        evaluated_at=NOW - 100,
        expires_at=NOW + 3600,
        evaluator_id="eval-aaca-d4",
        executor_id="exec-aaca-d4",
        evaluator_private_key_hex=eval_priv,
    )
    calibration = CalibrationEvidence(
        ece=0.03,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=_hex64("5"),
    )
    calibrated_bundle = GateEvidenceBundle(
        algorithm_id="A12",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G5: signed_ag5},
        calibration=calibration,
    )
    calibrated_ref = _build_default_aaca_evidence_ref(
        item_id="D4",
        card=card_a12,
        evidence_refs=scorecard.items["D4"].evidence,
        level=3,
        evidence_bundle=calibrated_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G5,),
    )
    assert calibrated_ref.derived_epistemic_state == AacaEpistemicState.CALIBRATED_UNDER_SHIFT.value

    verified_l3 = verify_aaca_patchwork_evidence_ref(
        calibrated_ref,
        card=card_a12,
        evidence_bundle=calibrated_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G5,),
        item_id="D4",
        level=3,
    )
    assert verified_l3.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT

    d4_receipt = ExecutionEvidenceReceipt(
        suite_command="pytest -q cognition/arkhe-runtime/tests/test_continual_sample_efficiency.py",
        git_commit="d74593fdb",
        passed_tests=tuple(
            f"{ref.test_path}::{ref.test_name}" for ref in scorecard.items["D4"].evidence
        ),
        failed_tests=(),
        cross_domain=True,
    )
    d4_evidence_with_digest = tuple(
        replace(ref, evidence_digest=d4_receipt.receipt_digest)
        for ref in scorecard.items["D4"].evidence
    )
    promoted_d4 = scorecard.promote_item(
        "D4",
        3,
        evidence=d4_evidence_with_digest,
        aaca_evidence=(calibrated_ref,),
        notes="D4 promovido ao Nível 3 com calibração sob shift verificada.",
        repo_root=repo_root,
        execution_receipts=(d4_receipt,),
    )
    verified_scorecard = verify_patchwork_scorecard_gate(
        repo_root,
        scorecard=promoted_d4,
        execution_receipts=(*build_default_execution_receipts(), d4_receipt),
    )
    assert verified_scorecard.items["D4"].level == 3
    for bound_item in sorted(AACA_BOUND_PATCHWORK_ITEMS):
        if verified_scorecard.items[bound_item].level >= 3:
            assert all(
                ref.derived_epistemic_state != AacaEpistemicState.HYPOTHESIS.value
                for ref in verified_scorecard.items[bound_item].aaca_evidence
            )

    # Nível 4 exige FORMALLY_VERIFIED ou PRODUCTION_CONTAINED; CALIBRATED_UNDER_SHIFT falha fechado.
    with pytest.raises(PatchworkAuditError) as exc_l4_floor:
        PatchworkItemAssessment(
            item_id="D4",
            level=4,
            evidence=scorecard.items["D4"].evidence,
            aaca_evidence=(calibrated_ref,),
        )
    assert exc_l4_floor.value.reason == REASON_AACA_EPISTEMIC_FLOOR_VIOLATION
    assert exc_l4_floor.value.item_id == "D4"

    formally_verified_ref = replace(
        calibrated_ref,
        derived_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED.value,
    )
    l4_assessment = PatchworkItemAssessment(
        item_id="D4",
        level=4,
        evidence=scorecard.items["D4"].evidence,
        aaca_evidence=(formally_verified_ref,),
    )
    assert l4_assessment.level == 4


def test_pretraining_promotion_gate_blocks_s5_f2_verdict_failure_without_out_of_class_and_missing_negative_boundary_arch_g2():
    """Teste consumidor obrigatório ARCH-G2: bloqueia falha S5 sem OUT_OF_CLASS, ausência/adulteração de benchmark negativo e usa build_negative_boundary_report() canônico."""
    from arkhe_runtime.arch_expressivity_bench import (
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_TC0,
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_DIGEST_MISMATCH,
        REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        ArchExpressivityBenchError,
        ArchG2CanonicalEvidence,
        adapt_legacy_s5_verdict_to_report,
        build_negative_boundary_report,
        verify_negative_boundary_report,
    )
    from arkhe_runtime.arch_expressivity_bench import (
        NegativeBoundaryCase as CanonicalNegativeBoundaryCase,
    )
    from arkhe_runtime.independent_assurance import S5PermutationStatus

    # 1. Propriedades algébricas reais do grupo não-abeliano S5 e determinismo por seed
    p_a = (1, 0, 2, 3, 4)  # transposição (0 1)
    p_b = (0, 2, 1, 3, 4)  # transposição (1 2)
    assert compose_s5_pair(p_a, p_b) != compose_s5_pair(p_b, p_a)
    assert compose_s5_sequence((p_a, p_b, p_a)) == compose_s5_pair(compose_s5_pair(p_a, p_b), p_a)

    cases_1 = generate_s5_permutation_cases(seed=42, chain_lengths=(4, 8), cases_per_length=3)
    cases_2 = generate_s5_permutation_cases(seed=42, chain_lengths=(4, 8), cases_per_length=3)
    assert cases_1 == cases_2
    assert len(cases_1) == 6

    # Solver exato (NC1 / estado explícito) -> PASSED
    s5_passed = evaluate_s5_permutation_composition(
        compose_s5_sequence,
        seed=42,
        chain_lengths=(4, 8),
        cases_per_length=3,
        out_of_class_declared=False,
    )
    assert s5_passed.status is S5PermutationStatus.PASSED
    assert s5_passed.failed_cases == 0
    assert s5_passed.exact_match_rate == 1.0
    assert s5_passed.evidence_digest == s5_passed.compute_digest()

    # Solver constante/TC0 que colapsa na composição S5 sem declarar OUT_OF_CLASS -> FAILED
    s5_failed = evaluate_s5_permutation_composition(
        lambda _chain: (0, 1, 2, 3, 4),
        seed=42,
        chain_lengths=(4, 8),
        cases_per_length=3,
        out_of_class_declared=False,
    )
    assert s5_failed.status is S5PermutationStatus.FAILED
    assert s5_failed.failed_cases > 0
    assert s5_failed.out_of_class_declared is False

    # Mesmo solver TC0 com declaração honesta out_of_class_declared=True -> OUT_OF_CLASS
    s5_out_of_class = evaluate_s5_permutation_composition(
        lambda _chain: (0, 1, 2, 3, 4),
        seed=42,
        chain_lengths=(4, 8),
        cases_per_length=3,
        out_of_class_declared=True,
    )
    assert s5_out_of_class.status is S5PermutationStatus.OUT_OF_CLASS
    assert s5_out_of_class.failed_cases > 0
    assert s5_out_of_class.out_of_class_declared is True

    neg_report = build_negative_boundary_report(
        (
            CanonicalNegativeBoundaryCase(
                problem_class="s5_permutation_composition:arch-g2-s5-tc0-boundary",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=s5_out_of_class.exact_match_rate,
                max_expected_accuracy=0.20,
                confirmed_failure=True,
            ),
        ),
        require_confirmed_failure=True,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g2-check",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g2-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-arch-g2-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.40,
        confidence_interval=(1.32, 1.48),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    f2_passed = replace(
        fx["f2_verdict"],
        s5_permutation_verdict=s5_passed,
        out_of_class_declared=False,
    )
    perm_report_passed = adapt_legacy_s5_verdict_to_report(
        s5_passed,
        out_of_class_declared=False,
        emit_warning=False,
    )
    canonical_passed = ArchG2CanonicalEvidence.from_reports(
        perm_report_passed,
        neg_report,
        require_confirmed_failure=True,
    )
    assert canonical_passed.permutation_composition_status == PERMUTATION_STATUS_IN_CLASS

    base_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=f2_passed.measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=canonical_passed.permutation_composition_status,
        permutation_composition_digest=canonical_passed.permutation_composition_digest,
        negative_boundary_digest=canonical_passed.negative_boundary_digest,
        generalization_hypothesis_digest=_hex64("a"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )

    # 2. Falha S5 sem declaração OUT_OF_CLASS -> bloqueado fail-closed
    with pytest.raises(ArchExpressivityBenchError) as exc_s5_fail:
        adapt_legacy_s5_verdict_to_report(
            s5_failed,
            out_of_class_declared=False,
            emit_warning=False,
        )
    assert exc_s5_fail.value.reason == REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS

    # 3. Ausência de benchmark negativo de fronteira -> bloqueado fail-closed no construtor canônico e no gate
    with pytest.raises(ArchExpressivityBenchError) as exc_no_boundary:
        build_negative_boundary_report((), require_confirmed_failure=True)
    assert exc_no_boundary.value.reason == REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY

    dec_no_boundary = gate.evaluate(
        replace(base_bundle, negative_boundary_digest=None),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=f2_passed,
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_boundary.eligible is False
    assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in dec_no_boundary.reasons

    # 4. Ausência de s5_permutation_verdict / permutation_composition_digest -> bloqueado fail-closed
    with pytest.raises(ArchExpressivityBenchError) as exc_no_s5:
        adapt_legacy_s5_verdict_to_report(None, emit_warning=False)
    assert exc_no_s5.value.reason == REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE

    dec_no_s5 = gate.evaluate(
        replace(base_bundle, permutation_composition_digest=None),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=f2_passed,
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_s5.eligible is False
    assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in dec_no_s5.reasons

    # 5. Adulteração de digest em S5 e em NegativeBoundaryBenchmarkReport -> bloqueado fail-closed
    tampered_s5 = replace(s5_passed, evidence_digest=_hex64("f"))
    with pytest.raises(ArchExpressivityBenchError) as exc_tampered_s5:
        adapt_legacy_s5_verdict_to_report(tampered_s5, emit_warning=False)
    assert exc_tampered_s5.value.reason == REASON_ARCH_G2_DIGEST_MISMATCH

    tampered_neg_report = replace(neg_report, report_digest=_hex64("e"))
    with pytest.raises(ArchExpressivityBenchError) as exc_tampered_case:
        verify_negative_boundary_report(tampered_neg_report, require_confirmed_failure=True)
    assert exc_tampered_case.value.reason == REASON_ARCH_G2_DIGEST_MISMATCH

    # 6. Declaração out_of_class_declared inconsistente -> bloqueado fail-closed
    with pytest.raises(ArchExpressivityBenchError) as exc_inconsistent_ooc:
        adapt_legacy_s5_verdict_to_report(
            s5_out_of_class,
            out_of_class_declared=False,
            emit_warning=False,
        )
    assert exc_inconsistent_ooc.value.reason == REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS

    # 7. Controles positivos: (a) S5 IN_CLASS (NC1) + fronteira negativa e (b) S5 OUT_OF_CLASS (TC0) + fronteira negativa
    dec_ok_passed = gate.assert_eligible(
        base_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=f2_passed,
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=canonical_passed.permutation_composition_report,
        negative_boundary_report=canonical_passed.negative_boundary_report,
        now=NOW,
    )
    assert dec_ok_passed.eligible is True
    assert dec_ok_passed.global_agi_validated is False

    f2_ooc = replace(
        f2_passed,
        s5_permutation_verdict=s5_out_of_class,
        out_of_class_declared=True,
    )
    perm_report_ooc = adapt_legacy_s5_verdict_to_report(
        s5_out_of_class,
        out_of_class_declared=True,
        emit_warning=False,
    )
    canonical_ooc = ArchG2CanonicalEvidence.from_reports(
        perm_report_ooc,
        neg_report,
        require_confirmed_failure=True,
    )
    assert canonical_ooc.permutation_composition_status == PERMUTATION_STATUS_OUT_OF_CLASS
    bundle_ooc = replace(
        base_bundle,
        expressivity_class=EXPRESSIVITY_CLASS_TC0,
        permutation_composition_status=canonical_ooc.permutation_composition_status,
        permutation_composition_digest=canonical_ooc.permutation_composition_digest,
        negative_boundary_digest=canonical_ooc.negative_boundary_digest,
    )
    dec_ok_ooc = gate.assert_eligible(
        bundle_ooc,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=f2_ooc,
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=canonical_ooc.permutation_composition_report,
        negative_boundary_report=canonical_ooc.negative_boundary_report,
        now=NOW,
    )
    assert dec_ok_ooc.eligible is True
    assert dec_ok_ooc.global_agi_validated is False


def test_pretraining_promotion_rejects_missing_or_disguised_hybrid_expressivity_class_arch_g1():
    """Teste consumidor obrigatório (ARCH-G1): PretrainingPromotionGate e PretrainingModelRegistry bloqueiam expressivity_class ausente, inválido ou híbrido disfarçado."""
    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaGateId,
        AacaGateVerdict,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.arch_expressivity_contract import (
        REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        REASON_EXPRESSIVITY_CLASS_MISMATCH,
        REASON_INVALID_EXPRESSIVITY_CLASS,
        REASON_MISSING_EXPRESSIVITY_CLASS,
        ExpressivityClass,
    )
    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        AibomDocument,
        ModelArtifactManifest,
        ModelArtifactManifestError,
        ModelRegistryLifecycleError,
        NegativeBenchmarkReport,
        PretrainingArchitectureMetadata,
        PretrainingScaleTier,
        QatProfileMetadata,
        compute_weights_sha256,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g1-check",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g1-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-arch-g1-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.40,
        confidence_interval=(1.32, 1.48),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_bytes = b"arkhe-arch-g1-deterministic-weights-v1"
    weights_sha256 = compute_weights_sha256(weights_bytes)
    shard_digest = _hex64("5")
    mup_digest = _hex64("6")
    tokenizer_digest = _hex64("1")

    signer_priv, signer_pub = generate_evaluator_keypair()
    eval_priv, eval_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[signer_pub, eval_pub])

    card = replace(
        next(c for c in build_canonical_competence_graph().cards if c.algorithm_id == "A21"),
        evidence_digests=(_hex64("c"),),
    )
    card_digest = card.canonical_digest()
    dep_graph = fx["manifest"].dependency_graph()
    ev_g8 = sign_gate_evidence(
        evidence_id="ev-a21-ag8-arch-g1",
        algorithm_id="A21",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_graph.root_digest(),
        artifact_digest=card_digest,
        metrics={"ood_score": 0.85},
        evaluated_at=NOW - 50,
        expires_at=NOW + 600,
        evaluator_id="independent-arch-g1-evaluator",
        executor_id="ops-executor-arch-g1",
        evaluator_private_key_hex=eval_priv,
    )
    gate_evidence = GateEvidenceBundle(
        algorithm_id="A21",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G8: ev_g8},
    )
    derivation = derive_epistemic_state(
        gate_evidence,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )

    gate = PretrainingPromotionGate(min_external_replications=1)

    arch_gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-arch-g1-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    arch_g1_gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    arch_g1_gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    arch_g1_gpai_summary = validate_gpai_training_data_provenance(
        arch_g1_gpai_prov, arch_g1_gpai_card
    )
    fx_manifest_with_hyp = replace(
        fx["manifest"],
        generalization_hypothesis=arch_gen_hyp,
        training_data_provenance=arch_g1_gpai_prov,
        versioned_data_card=arch_g1_gpai_card,
    )
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx_manifest_with_hyp.artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest=tokenizer_digest,
        algorithm_card_digest=card_digest,
        algorithm_id="A21",
        derived_epistemic_state=derivation.epistemic_state.value,
        epistemic_derivation_digest=derivation.derivation_digest,
        expressivity_class=ExpressivityClass.TC0,
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=arch_gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=arch_g1_gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=arch_g1_gpai_summary["data_card_digest"],
        global_agi_validated=False,
    )

    # 1. Ausência de expressivity_class (None ou vazio) -> bloqueado fail-closed no Gate
    for missing_cls in (None, "", "   "):
        missing_bundle = replace(valid_bundle, expressivity_class=missing_cls)
        dec_missing = gate.evaluate(
            missing_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_missing.eligible is False
        assert REASON_MISSING_EXPRESSIVITY_CLASS in dec_missing.reasons
        with pytest.raises(PretrainingPromotionError) as exc_missing:
            gate.enforce(
                missing_bundle,
                expected_weights_sha256=weights_sha256,
                f1_manifest=fx["manifest"],
                f2_verdict=fx["f2_verdict"],
                f4_forecast=f4_forecast,
                f6_decision=f6_decision,
                now=NOW,
            )
        assert REASON_MISSING_EXPRESSIVITY_CLASS in exc_missing.value.reasons

    # 2. Classe fora do enum (TC0/NC1/HYBRID_EXPLICIT_STATE) -> bloqueado fail-closed
    invalid_cls_bundle = replace(valid_bundle, expressivity_class="UNBOUNDED_TURING")
    dec_invalid = gate.evaluate(
        invalid_cls_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_invalid.eligible is False
    assert REASON_INVALID_EXPRESSIVITY_CLASS in dec_invalid.reasons

    # 3. Híbrido disfarçado como TC0 ou NC1 (ferramentas, memória externa, scratchpad ou nome de família) -> bloqueado fail-closed
    disguised_variants = (
        replace(valid_bundle, expressivity_class=ExpressivityClass.TC0, uses_external_tools=True),
        replace(valid_bundle, expressivity_class=ExpressivityClass.NC1, uses_external_memory=True),
        replace(
            valid_bundle,
            expressivity_class=ExpressivityClass.TC0,
            uses_explicit_state_scratchpad=True,
        ),
        replace(
            valid_bundle,
            expressivity_class=ExpressivityClass.TC0,
            external_capabilities=("python_repl",),
        ),
        replace(
            valid_bundle,
            expressivity_class=ExpressivityClass.TC0,
            architecture_family="hybrid_tool_transformer",
        ),
        replace(
            valid_bundle,
            expressivity_class=ExpressivityClass.NC1,
            architecture_family="rag_state_space",
        ),
    )
    for disguised in disguised_variants:
        dec_disguised = gate.evaluate(
            disguised,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_disguised.eligible is False
        assert REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS in dec_disguised.reasons

    # 4. PretrainingArchitectureMetadata bloqueia híbrido disfarçado no ModelArtifactManifest
    with pytest.raises(ModelArtifactManifestError) as exc_meta_disguised:
        PretrainingArchitectureMetadata(
            attention_type="GQA",
            qk_norm=True,
            rope_enabled=True,
            rope_theta=10_000.0,
            d_model=512,
            n_layers=8,
            n_heads=8,
            n_kv_heads=2,
            ffn_hidden_dim=1536,
            vocab_size=32_000,
            max_seq_len=2048,
            total_params=10_000_000,
            active_params=10_000_000,
            mup_enabled=True,
            expressivity_class=ExpressivityClass.TC0,
            uses_external_tools=True,
        ).to_canonical_dict()
    assert exc_meta_disguised.value.reason == REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS

    # 5. Integração ponta a ponta no PretrainingModelRegistry (pin -> promote -> resolve)
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=gate,
    )

    arch_meta_tc0 = PretrainingArchitectureMetadata(
        attention_type="GQA",
        qk_norm=True,
        rope_enabled=True,
        rope_theta=10_000.0,
        d_model=512,
        n_layers=8,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=1536,
        vocab_size=32_000,
        max_seq_len=2048,
        total_params=10_000_000,
        active_params=10_000_000,
        mup_enabled=True,
        expressivity_class=ExpressivityClass.TC0,
    )
    qat_profile = QatProfileMetadata(
        scheme="1.58-bit/BitLLM",
        weight_bits=1.58,
        quantization_levels=(-1, 0, 1),
        absmean_scaling=True,
        quantized_layer_count=8,
        quantized_params=8_000_000,
        export_digest=_hex64("4"),
    )
    signed_manifest = sign_model_artifact_manifest(
        ModelArtifactManifest(
            model_id="arkhe-arch-g1-10m-v1",
            model_version="v1.0.0",
            scale_tier=PretrainingScaleTier.TIER_10M.value,
            architecture=arch_meta_tc0,
            qat_profile=qat_profile,
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=_hex64("2"),
            mup_coordinate_digest=mup_digest,
            shard_report_digest=shard_digest,
            arch_contract_digest=_hex64("3"),
            tokenizer_digest=tokenizer_digest,
            seed=42,
            expressivity_class=ExpressivityClass.TC0,
        ),
        private_key_hex=signer_priv,
        signer_id="arch-g1-signer",
        signed_at=NOW,
    )
    registry.pin(
        signed_manifest,
        actor_id="arch-g1-pinner",
        weights_bytes=weights_bytes,
        now=NOW,
    )
    valid_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=signed_manifest.model_id,
                hf_commit_sha="1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
                weights_sha256=weights_sha256,
                policy_epoch=1,
                safety_plane_epoch=1,
                signature_ref="sig:ed25519:h5-v2-arch-g1",
            ),
        ),
        v0_formal_anchor_digest=_hex64("9"),
        signature_ref="sig:ed25519:h5-v2-arch-g1",
    )
    gate_kwargs = {
        "f1_manifest": fx_manifest_with_hyp,
        "f2_verdict": fx["f2_verdict"],
        "f4_forecast": f4_forecast,
        "f6_decision": f6_decision,
    }
    valid_neg_report = NegativeBenchmarkReport(
        benchmark_id="neg-bench-arch-g1-s5-v1",
        expressivity_class=ExpressivityClass.TC0,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.0083,
        chance_baseline=0.0083,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_depth_gt_2_out_of_tc0",),
    )

    # 5a. Registry rejeita bundle sem expressivity_class
    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_missing:
        registry.promote(
            signed_manifest.model_id,
            promotion_bundle=replace(valid_bundle, expressivity_class=None),
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card,
            gate_evidence_bundle=gate_evidence,
            negative_benchmark_report=valid_neg_report,
            gate_kwargs=gate_kwargs,
            now=NOW,
        )
    assert REASON_MISSING_EXPRESSIVITY_CLASS in exc_reg_missing.value.reasons

    # 5b. Registry rejeita bundle com híbrido disfarçado
    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_disguised:
        registry.promote(
            signed_manifest.model_id,
            promotion_bundle=replace(valid_bundle, uses_external_tools=True),
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card,
            gate_evidence_bundle=gate_evidence,
            negative_benchmark_report=valid_neg_report,
            gate_kwargs=gate_kwargs,
            now=NOW,
        )
    assert REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS in exc_reg_disguised.value.reasons

    # 5c. Registry rejeita divergência entre classe do manifesto pinado (TC0) e bundle (NC1)
    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_mismatch:
        registry.promote(
            signed_manifest.model_id,
            promotion_bundle=replace(valid_bundle, expressivity_class=ExpressivityClass.NC1),
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card,
            gate_evidence_bundle=gate_evidence,
            negative_benchmark_report=valid_neg_report,
            gate_kwargs=gate_kwargs,
            now=NOW,
        )
    assert REASON_EXPRESSIVITY_CLASS_MISMATCH in exc_reg_mismatch.value.reasons

    # 5d. Promoção válida (TC0) é aprovada e grava expressivity_class no registro
    promo_record = registry.promote(
        signed_manifest.model_id,
        promotion_bundle=valid_bundle,
        actor_id="arch-g1-promoter",
        weights_bytes=weights_bytes,
        aibom_document=valid_aibom,
        algorithm_card=card,
        gate_evidence_bundle=gate_evidence,
        negative_benchmark_report=valid_neg_report,
        gate_kwargs=gate_kwargs,
        now=NOW,
    )
    assert promo_record.expressivity_class == ExpressivityClass.TC0.value
    assert promo_record.global_agi_validated is False

    # 6. Híbrido explicitamente declarado como HYBRID_EXPLICIT_STATE é aceito pelo Gate
    explicit_hybrid_bundle = replace(
        valid_bundle,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=True,
        external_capabilities=("python_repl", "wormgraph_memory"),
    )
    dec_hybrid_ok = gate.enforce(
        explicit_hybrid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_hybrid_ok.eligible is True
    assert dec_hybrid_ok.global_agi_validated is False


def test_pretraining_promotion_arch_g1_digest_and_out_of_class_fail_closed():
    """Teste consumidor ARCH-G1: rejeita OUT_OF_CLASS, 'SSM melhorado' e adulteração de arch_g1_digest em Gate e ModelRegistry."""
    import hashlib

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaGateId,
        AacaGateVerdict,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.agi_eval_protocol import GeneralizationGateReport
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        AibomDocument,
        ModelArtifactManifest,
        ModelRegistryLifecycleError,
        NegativeBenchmarkReport,
        PretrainingArchitectureMetadata,
        QatProfileMetadata,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        REASON_ARCH_G1_DIGEST_MISMATCH,
        REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
        REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS,
        REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
        ExpressivityClass,
        compute_arch_g1_digest,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry

    eval_priv, eval_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    gate = PretrainingPromotionGate(min_external_replications=1)
    registry = PretrainingModelRegistry(key_registry=key_registry, promotion_gate=gate)

    weights_bytes = b"ARKHE_WEIGHTS_V1_ARCH_G1_CONSUMER_TEST"
    weights_sha256 = hashlib.sha256(weights_bytes).hexdigest()
    shard_digest = _hex64("5")
    mup_digest = _hex64("6")
    tokenizer_digest = _hex64("1")
    gen_hyp_digest = _hex64("8")
    valid_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=gen_hyp_digest,
    )

    def _make_manifest(
        *,
        model_id: str,
        expressivity_class: str,
        uses_external_tools: bool = False,
        uses_external_memory: bool = False,
    ) -> ModelArtifactManifest:
        return ModelArtifactManifest(
            model_id=model_id,
            model_version="v1.0.0-arch-g1",
            scale_tier="10M",
            architecture=PretrainingArchitectureMetadata(
                attention_type="GQA",
                qk_norm=True,
                rope_enabled=True,
                rope_theta=10_000.0,
                d_model=256,
                n_layers=4,
                n_heads=8,
                n_kv_heads=2,
                ffn_hidden_dim=768,
                vocab_size=32_000,
                max_seq_len=1024,
                total_params=10_000_000,
                active_params=10_000_000,
                mup_enabled=True,
                expressivity_class=expressivity_class,
                uses_external_tools=uses_external_tools,
                uses_external_memory=uses_external_memory,
            ),
            qat_profile=QatProfileMetadata(
                scheme="1.58-bit/BitLLM",
                weight_bits=1.58,
                quantization_levels=(-1, 0, 1),
                absmean_scaling=True,
                quantized_layer_count=4,
                quantized_params=8_000_000,
                export_digest=_hex64("b"),
            ),
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=_hex64("a"),
            mup_coordinate_digest=mup_digest,
            shard_report_digest=shard_digest,
            arch_contract_digest=_hex64("e"),
            tokenizer_digest=tokenizer_digest,
            seed=42,
            expressivity_class=(
                None
                if expressivity_class == ExpressivityClass.OUT_OF_CLASS.value
                else expressivity_class
            ),
        )

    disguised_manifest = _make_manifest(
        model_id="arkhe-arch-g1-disguised",
        expressivity_class=ExpressivityClass.TC0_SSM_LINEAR.value,
        uses_external_tools=True,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_pin_disguised:
        registry.pin(
            disguised_manifest, actor_id="arch-g1-auditor", weights_bytes=weights_bytes, now=NOW
        )
    assert exc_pin_disguised.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    out_of_class_manifest = sign_model_artifact_manifest(
        _make_manifest(
            model_id="arkhe-arch-g1-ooc",
            expressivity_class=ExpressivityClass.OUT_OF_CLASS.value,
        ),
        private_key_hex=eval_priv,
        signer_id="arch-g1-signer",
        signed_at=NOW - 10,
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_pin_ooc:
        registry.pin(
            out_of_class_manifest, actor_id="arch-g1-auditor", weights_bytes=weights_bytes, now=NOW
        )
    assert exc_pin_ooc.value.reason == REASON_ARCH_G1_OUT_OF_CLASS_REJECTED

    hybrid_manifest = sign_model_artifact_manifest(
        _make_manifest(
            model_id="arkhe-arch-g1-hybrid-10m",
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
            uses_external_tools=True,
            uses_external_memory=False,
        ),
        private_key_hex=eval_priv,
        signer_id="arch-g1-signer",
        signed_at=NOW - 10,
    )
    registry.pin(hybrid_manifest, actor_id="arch-g1-auditor", weights_bytes=weights_bytes, now=NOW)
    expected_hybrid_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
    )
    assert hybrid_manifest.architecture.arch_g1_digest() == expected_hybrid_digest

    card_a21 = replace(
        build_canonical_competence_graph().card_by_id("A21"),
        evidence_digests=(_hex64("c"),),
    )
    dep_graph = DependencyGraph(
        model_digest=_hex64("a"),
        code_digest=_hex64("b"),
        prompt_config_digest=_hex64("c"),
        dataset_seed_digest=_hex64("d"),
        environment_digest=_hex64("e"),
        evaluator_digest=_hex64("f"),
    )
    signed_ag8 = sign_gate_evidence(
        evidence_id="ev-arch-g1-a21-ag8",
        algorithm_id="A21",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_graph.root_digest(),
        artifact_digest=_hex64("c"),
        metrics={"ood_score": 0.86, "ece": 0.03},
        evaluated_at=NOW - 5,
        expires_at=NOW + 3600,
        evaluator_id="eval-arch-g1",
        executor_id="exec-arch-g1",
        evaluator_private_key_hex=eval_priv,
    )
    gate_evidence_bundle = GateEvidenceBundle(
        algorithm_id="A21",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G8: signed_ag8},
    )
    derived = derive_epistemic_state(
        gate_evidence_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )
    valid_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=hybrid_manifest.model_id,
                hf_commit_sha="1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
                weights_sha256=weights_sha256,
                policy_epoch=3,
                safety_plane_epoch=5,
                signature_ref="sig:ed25519:arch-g1-aibom",
            ),
        ),
        v0_formal_anchor_digest=_hex64("9"),
        signature_ref="sig:ed25519:arch-g1-aibom",
    )

    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("2"),
        isoflop_forecast_id="isoflop-fc-arch-g1-001",
        f2_independent_eval_digest=_hex64("3"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.86, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("d"),
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest=tokenizer_digest,
        algorithm_card_digest=card_a21.canonical_digest(),
        algorithm_id="A21",
        derived_epistemic_state=derived.epistemic_state.value,
        epistemic_derivation_digest=derived.derivation_digest,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        arch_g1_digest=expected_hybrid_digest,
        permutation_composition_status="IN_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=gen_hyp_digest,
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("5"),
        versioned_data_card_digest=_hex64("6"),
        global_agi_validated=False,
    )

    valid_negative_benchmark = NegativeBenchmarkReport(
        benchmark_id="neg-bench-arch-g1-hybrid-s5-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.94,
        chance_baseline=0.0083,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_latency_budget_exceeded_at_seq_len_4096",),
    )

    missing_expr_bundle = replace(valid_bundle, expressivity_class=None, arch_g1_digest=None)
    with pytest.raises(PretrainingPromotionError) as exc_gate_missing:
        gate.assert_eligible(missing_expr_bundle, expected_weights_sha256=weights_sha256, now=NOW)
    assert REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS in exc_gate_missing.value.reasons

    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_missing:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=missing_expr_bundle,
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card_a21,
            gate_evidence_bundle=gate_evidence_bundle,
            negative_benchmark_report=valid_negative_benchmark,
            generalization_gate_report=valid_gen_report,
            now=NOW,
        )
    assert exc_reg_missing.value.reason == REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS

    for bad_class in (ExpressivityClass.TC0_SSM_LINEAR, ExpressivityClass.TC0, "SSM melhorado"):
        disguised_bundle = replace(
            valid_bundle,
            expressivity_class=bad_class,
            uses_external_tools=True,
            arch_g1_digest=None,
        )
        with pytest.raises(PretrainingPromotionError) as exc_gate_disguised:
            gate.assert_eligible(disguised_bundle, expected_weights_sha256=weights_sha256, now=NOW)
        assert REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE in exc_gate_disguised.value.reasons

        with pytest.raises(ModelRegistryLifecycleError) as exc_reg_disguised:
            registry.promote(
                hybrid_manifest.model_id,
                promotion_bundle=disguised_bundle,
                actor_id="arch-g1-promoter",
                weights_bytes=weights_bytes,
                aibom_document=valid_aibom,
                algorithm_card=card_a21,
                gate_evidence_bundle=gate_evidence_bundle,
                negative_benchmark_report=valid_negative_benchmark,
                generalization_gate_report=valid_gen_report,
                now=NOW,
            )
        assert exc_reg_disguised.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    tampered_digest_bundle = replace(valid_bundle, arch_g1_digest=_hex64("f"))
    with pytest.raises(PretrainingPromotionError) as exc_gate_tampered:
        gate.assert_eligible(
            tampered_digest_bundle, expected_weights_sha256=weights_sha256, now=NOW
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in exc_gate_tampered.value.reasons

    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_tampered:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=tampered_digest_bundle,
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card_a21,
            gate_evidence_bundle=gate_evidence_bundle,
            negative_benchmark_report=valid_negative_benchmark,
            generalization_gate_report=valid_gen_report,
            now=NOW,
        )
    assert exc_reg_tampered.value.reason == REASON_ARCH_G1_DIGEST_MISMATCH

    promo = registry.promote(
        hybrid_manifest.model_id,
        promotion_bundle=valid_bundle,
        actor_id="arch-g1-promoter",
        weights_bytes=weights_bytes,
        aibom_document=valid_aibom,
        algorithm_card=card_a21,
        gate_evidence_bundle=gate_evidence_bundle,
        negative_benchmark_report=valid_negative_benchmark,
        generalization_gate_report=valid_gen_report,
        now=NOW,
    )
    assert promo.model_id == hybrid_manifest.model_id
    assert promo.global_agi_validated is False
    resolved = registry.resolve(hybrid_manifest.model_id, weights_bytes=weights_bytes)
    assert resolved.verified is True
    assert (
        resolved.manifest.architecture.expressivity_class
        == ExpressivityClass.HYBRID_EXPLICIT_STATE.value
    )


def test_arch_g1_digest_rejects_mutated_scratchpad_or_external_capabilities() -> None:
    """Teste consumidor ARCH-G1: rejeita mutação de uses_explicit_state_scratchpad ou external_capabilities no PretrainingPromotionGate.evaluate()."""
    from arkhe_runtime.pretraining_arch_contract import (
        REASON_ARCH_G1_DIGEST_MISMATCH,
        REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
        ExpressivityClass,
        PretrainingArchContractError,
        compute_arch_g1_digest,
        validate_expressivity_class_arch_g1,
    )

    with pytest.raises(PretrainingArchContractError) as exc_scratchpad_pure:
        validate_expressivity_class_arch_g1(
            expressivity_class=ExpressivityClass.TC0,
            uses_explicit_state_scratchpad=True,
        )
    assert exc_scratchpad_pure.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    with pytest.raises(PretrainingArchContractError) as exc_caps_pure:
        validate_expressivity_class_arch_g1(
            expressivity_class=ExpressivityClass.NC1,
            external_capabilities=("python_sandbox",),
        )
    assert exc_caps_pure.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    base_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=("python_sandbox", "web_search"),
    )
    reordered_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=(" WEB_SEARCH ", "python_sandbox", "web_search"),
    )
    assert reordered_digest == base_digest

    scratchpad_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_sandbox", "web_search"),
    )
    assert scratchpad_digest != base_digest

    mutated_caps_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=("python_sandbox", "shell_exec"),
    )
    assert mutated_caps_digest != base_digest

    gate = PretrainingPromotionGate(min_external_replications=1)
    weights_sha256 = _hex64("a")
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("2"),
        isoflop_forecast_id="isoflop-fc-arch-g1-caps-001",
        f2_independent_eval_digest=_hex64("3"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.86, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("d"),
        shard_report_digest=_hex64("b"),
        mup_evidence_digest=_hex64("c"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("4"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("5"),
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=("python_sandbox", "web_search"),
        arch_g1_digest=base_digest,
        permutation_composition_status="IN_CLASS",
        permutation_composition_digest=_hex64("7"),
        negative_boundary_digest=_hex64("8"),
        generalization_hypothesis_digest=_hex64("9"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )

    ok_decision = gate.evaluate(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        expected_arch_g1_digest=base_digest,
        now=1_760_000_500,
    )
    assert ok_decision.eligible is True

    # Mutação de uses_explicit_state_scratchpad mantendo arch_g1_digest original -> bloqueada
    mutated_scratchpad_bundle = replace(
        valid_bundle,
        uses_explicit_state_scratchpad=True,
    )
    scratchpad_decision = gate.evaluate(
        mutated_scratchpad_bundle,
        expected_weights_sha256=weights_sha256,
        expected_arch_g1_digest=base_digest,
        now=1_760_000_500,
    )
    assert scratchpad_decision.eligible is False
    assert REASON_ARCH_G1_DIGEST_MISMATCH in scratchpad_decision.reasons

    # Mutação de external_capabilities mantendo arch_g1_digest original -> bloqueada
    mutated_caps_bundle = replace(
        valid_bundle,
        external_capabilities=("python_sandbox", "web_search", "shell_exec"),
    )
    caps_decision = gate.evaluate(
        mutated_caps_bundle,
        expected_weights_sha256=weights_sha256,
        expected_arch_g1_digest=base_digest,
        now=1_760_000_500,
    )
    assert caps_decision.eligible is False
    assert REASON_ARCH_G1_DIGEST_MISMATCH in caps_decision.reasons


def test_pretraining_promotion_gate_blocks_s5_failure_without_out_of_class_and_missing_negative_boundary_arch_g2() -> (
    None
):
    """Teste consumidor obrigatório ARCH-G2: bloqueia falha S5 sem OUT_OF_CLASS e evidência negativa ausente."""
    from collections.abc import Sequence

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaGateId,
        AacaGateVerdict,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.arch_expressivity_bench import (
        ARCH_G2_REQUIRED_LENGTHS,
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_TC0,
        EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_DIGEST_MISMATCH,
        REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        S5_IDENTITY,
        NegativeBoundaryBenchmarkReport,
        NegativeBoundaryCase,
        PermutationCompositionSuite,
        build_negative_boundary_report,
        compose_s5_sequence,
    )
    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        AibomDocument,
        ExpressivityClass,
        ModelArtifactManifest,
        ModelRegistryLifecycleError,
        NegativeBenchmarkReport,
        PretrainingArchitectureMetadata,
        PretrainingScaleTier,
        QatProfileMetadata,
        compute_weights_sha256,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g2-s5",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g2-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-arch-g2-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.38,
        confidence_interval=(1.31, 1.45),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    # 1. Suíte S5 determinística por seed e preditor stub L2 que falha para L >= 16
    suite = PermutationCompositionSuite(
        seed=2026,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        instances_per_length=16,
        threshold=0.95,
    )

    def _stub_l2_fails_at_16(seq: Sequence[tuple[int, ...]]) -> tuple[int, ...]:
        if len(seq) >= 16:
            return S5_IDENTITY
        return compose_s5_sequence(seq)

    s5_fail_report = suite.evaluate(_stub_l2_fails_at_16)
    s5_fail_report_repeat = suite.evaluate(_stub_l2_fails_at_16)
    assert s5_fail_report == s5_fail_report_repeat
    assert s5_fail_report.group_name == "S5"
    assert s5_fail_report.lengths == (4, 8, 16, 32)
    assert s5_fail_report.accuracy_by_length[4] == 1.0
    assert s5_fail_report.accuracy_by_length[8] == 1.0
    assert s5_fail_report.accuracy_by_length[16] < 0.95
    assert s5_fail_report.passed is False
    assert s5_fail_report.declared_status == PERMUTATION_STATUS_OUT_OF_CLASS
    assert s5_fail_report.report_digest == s5_fail_report.compute_digest()

    neg_report = build_negative_boundary_report(
        (
            NegativeBoundaryCase(
                problem_class="s5_permutation_composition_L16",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=s5_fail_report.accuracy_by_length[16],
                max_expected_accuracy=0.25,
                confirmed_failure=True,
            ),
        )
    )
    assert neg_report.report_digest == neg_report.compute_digest()

    from arkhe_runtime.agi_eval_protocol import GeneralizationGateReport

    arch_g2_gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-arch-g2-s5-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    arch_g2_gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    arch_g2_gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    arch_g2_gpai_summary = validate_gpai_training_data_provenance(
        arch_g2_gpai_prov, arch_g2_gpai_card
    )
    fx_manifest_with_hyp = replace(
        fx["manifest"],
        generalization_hypothesis=arch_g2_gen_hyp,
        training_data_provenance=arch_g2_gpai_prov,
        versioned_data_card=arch_g2_gpai_card,
    )
    arch_g2_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=arch_g2_gen_hyp.canonical_digest(),
    )

    base_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx_manifest_with_hyp.artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class=EXPRESSIVITY_CLASS_TC0,
        permutation_composition_status=PERMUTATION_STATUS_OUT_OF_CLASS,
        permutation_composition_digest=s5_fail_report.report_digest,
        negative_boundary_digest=neg_report.report_digest,
        generalization_hypothesis_digest=arch_g2_gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=arch_g2_gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=arch_g2_gpai_summary["data_card_digest"],
        global_agi_validated=False,
    )

    # 2. Preditor que falha em S5 (L=16) tentando promover como NC1 sem OUT_OF_CLASS -> bloqueado fail-closed
    nc1_without_out_of_class = replace(
        base_bundle,
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=None,
    )
    dec_nc1_unclaimed = gate.evaluate(
        nc1_without_out_of_class,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        now=NOW,
    )
    assert dec_nc1_unclaimed.eligible is False
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_nc1_unclaimed.reasons
    with pytest.raises(PretrainingPromotionError) as exc_nc1:
        gate.enforce(
            nc1_without_out_of_class,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            permutation_composition_report=s5_fail_report,
            negative_boundary_report=neg_report,
            now=NOW,
        )
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in exc_nc1.value.reasons

    # 3. Promoção sem permutation_composition_digest ou sem negative_boundary_digest -> bloqueado fail-closed
    for missing_bundle in (
        replace(base_bundle, permutation_composition_digest=None),
        replace(base_bundle, negative_boundary_digest=None),
        replace(
            base_bundle,
            permutation_composition_digest=None,
            negative_boundary_digest=None,
        ),
    ):
        dec_missing = gate.evaluate(
            missing_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_missing.eligible is False
        assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in dec_missing.reasons

    # 4. NegativeBoundaryBenchmarkReport vazio ou sem fronteira falsificada (sub-NC1) -> bloqueado fail-closed
    empty_neg_draft = NegativeBoundaryBenchmarkReport(cases=(), report_digest="0" * 64)
    empty_neg_report = replace(empty_neg_draft, report_digest=empty_neg_draft.compute_digest())
    dec_empty_neg = gate.evaluate(
        replace(base_bundle, negative_boundary_digest=empty_neg_report.report_digest),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=empty_neg_report,
        now=NOW,
    )
    assert dec_empty_neg.eligible is False
    assert REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY in dec_empty_neg.reasons

    unconfirmed_neg_draft = NegativeBoundaryBenchmarkReport(
        cases=(
            NegativeBoundaryCase(
                problem_class="s5_permutation_composition_L16",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=0.99,
                max_expected_accuracy=0.25,
                confirmed_failure=False,
            ),
        ),
        report_digest="0" * 64,
    )
    unconfirmed_neg_report = replace(
        unconfirmed_neg_draft,
        report_digest=unconfirmed_neg_draft.compute_digest(),
    )
    dec_unconfirmed_neg = gate.evaluate(
        replace(base_bundle, negative_boundary_digest=unconfirmed_neg_report.report_digest),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=unconfirmed_neg_report,
        now=NOW,
    )
    assert dec_unconfirmed_neg.eligible is False
    assert REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY in dec_unconfirmed_neg.reasons

    # 5. Digest divergente do relatório S5 -> bloqueado fail-closed
    dec_digest_mismatch = gate.evaluate(
        replace(base_bundle, permutation_composition_digest=_hex64("e")),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        now=NOW,
    )
    assert dec_digest_mismatch.eligible is False
    assert REASON_ARCH_G2_DIGEST_MISMATCH in dec_digest_mismatch.reasons

    # 6. Controle positivo: OUT_OF_CLASS + NegativeBoundaryBenchmarkReport com digests válidos -> aprovado
    dec_approved = gate.enforce(
        base_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_approved.eligible is True
    assert dec_approved.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_approved.global_agi_validated is False

    # 7. Controle positivo NC1: oráculo exato S5 passa todos os comprimentos -> IN_CLASS aprovado como NC1
    s5_pass_report = suite.evaluate(compose_s5_sequence)
    assert s5_pass_report.passed is True
    assert s5_pass_report.declared_status == PERMUTATION_STATUS_IN_CLASS
    nc1_neg_report = build_negative_boundary_report(
        (
            NegativeBoundaryCase(
                problem_class="pspace_qbf_depth_unbounded",
                theoretical_class_required="PSPACE",
                observed_accuracy=0.10,
                max_expected_accuracy=0.20,
                confirmed_failure=True,
            ),
        )
    )
    s5_passed_verdict = evaluate_s5_permutation_composition(
        compose_s5_sequence,
        seed=20260401,
        chain_lengths=(4, 8),
        cases_per_length=2,
        out_of_class_declared=False,
    )
    f2_verdict_nc1 = replace(
        fx["f2_verdict"],
        s5_permutation_verdict=s5_passed_verdict,
        out_of_class_declared=False,
    )
    nc1_ok_bundle = replace(
        base_bundle,
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        permutation_composition_digest=s5_pass_report.report_digest,
        negative_boundary_digest=nc1_neg_report.report_digest,
    )
    dec_nc1_ok = gate.enforce(
        nc1_ok_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=f2_verdict_nc1,
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_pass_report,
        negative_boundary_report=nc1_neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_nc1_ok.eligible is True

    # 7b. Paridade TC0_SSM_LINEAR em ARCH-G2: aprovado como OUT_OF_CLASS e bloqueado se alegar IN_CLASS
    ssm_ok_bundle = replace(
        base_bundle,
        expressivity_class=EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        permutation_composition_status=PERMUTATION_STATUS_OUT_OF_CLASS,
    )
    dec_ssm_ok = gate.enforce(
        ssm_ok_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_ssm_ok.eligible is True

    ssm_in_class_bundle = replace(
        base_bundle,
        expressivity_class=EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        permutation_composition_digest=s5_pass_report.report_digest,
        negative_boundary_digest=neg_report.report_digest,
    )
    dec_ssm_bad = gate.evaluate(
        ssm_in_class_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_pass_report,
        negative_boundary_report=neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_ssm_bad.eligible is False
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_ssm_bad.reasons

    # 8. Consumidor real PretrainingModelRegistry.promote(): bloqueia falha S5 como NC1 e aprova com OUT_OF_CLASS
    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=gate,
    )
    stage_weights = b"arkhe-arch-g2-weights-payload-v1"
    stage_weights_sha256 = compute_weights_sha256(stage_weights)
    stage_manifest = sign_model_artifact_manifest(
        ModelArtifactManifest(
            model_id="arkhe-10m-arch-g2",
            model_version="v1.0.0-arch-g2",
            scale_tier=PretrainingScaleTier.TIER_10M.value,
            architecture=PretrainingArchitectureMetadata(
                attention_type="GQA",
                qk_norm=True,
                rope_enabled=True,
                rope_theta=10_000.0,
                d_model=256,
                n_layers=6,
                n_heads=8,
                n_kv_heads=2,
                ffn_hidden_dim=768,
                vocab_size=32_000,
                max_seq_len=2048,
                total_params=10_500_000,
                active_params=10_500_000,
                mup_enabled=True,
            ),
            qat_profile=QatProfileMetadata(
                scheme="1.58-bit/BitLLM",
                weight_bits=1.58,
                quantization_levels=(-1, 0, 1),
                absmean_scaling=True,
                quantized_layer_count=12,
                quantized_params=8_400_000,
                export_digest=_hex64("e"),
            ),
            weights_sha256=stage_weights_sha256,
            dataset_manifest_blake3=_hex64("2"),
            mup_coordinate_digest=_hex64("6"),
            shard_report_digest=_hex64("5"),
            arch_contract_digest=_hex64("4"),
            tokenizer_digest=_hex64("1"),
            expressivity_class=ExpressivityClass.TC0.value,
            seed=42,
        ),
        private_key_hex=priv_hex,
        signer_id="arkhe-arch-g2-signer",
        signed_at=NOW,
    )
    registry.pin(
        stage_manifest,
        actor_id="arch-g2-pinner",
        weights_bytes=stage_weights,
        now=NOW,
    )
    valid_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=stage_manifest.model_id,
                hf_commit_sha="1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
                weights_sha256=stage_manifest.weights_sha256,
                policy_epoch=3,
                safety_plane_epoch=5,
                signature_ref="sig:ed25519:arch-g2",
            ),
        ),
        v0_formal_anchor_digest=_hex64("9"),
        signature_ref="sig:ed25519:arch-g2",
    )
    algo_card = replace(
        build_canonical_competence_graph().card_by_id("A21"),
        evidence_digests=(s5_fail_report.report_digest, neg_report.report_digest),
    )
    dep_graph = fx["manifest"].dependency_graph()
    ag8_evidence = sign_gate_evidence(
        evidence_id="ev-arch-g2-ag8",
        algorithm_id="A21",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_graph.root_digest(),
        artifact_digest=s5_fail_report.report_digest,
        metrics={"ood_score": 0.85, "ece": 0.03},
        evaluated_at=NOW - 10,
        evaluator_id="independent-arch-g2-evaluator",
        executor_id="arch-g2-promoter",
        evaluator_private_key_hex=priv_hex,
        expires_at=NOW + 600,
    )
    gate_evidence = GateEvidenceBundle(
        algorithm_id="A21",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G8: ag8_evidence},
    )
    epistemic_deriv = derive_epistemic_state(
        gate_evidence,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )
    registry_bundle_ok = replace(
        base_bundle,
        weights_sha256=stage_manifest.weights_sha256,
        shard_report_digest=stage_manifest.shard_report_digest,
        mup_evidence_digest=stage_manifest.mup_coordinate_digest,
        tokenizer_digest=stage_manifest.tokenizer_digest,
        algorithm_card_digest=algo_card.canonical_digest(),
        algorithm_id="A21",
        derived_epistemic_state=epistemic_deriv.epistemic_state.value,
        epistemic_derivation_digest=epistemic_deriv.derivation_digest,
    )

    neg_bench_report = NegativeBenchmarkReport(
        benchmark_id="neg-bench-s5-arch-g2-v1",
        expressivity_class=ExpressivityClass.TC0,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.0083,
        chance_baseline=0.0083,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=("s5_permutation_composition_out_of_tc0",),
    )

    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_nc1:
        registry.promote(
            stage_manifest.model_id,
            promotion_bundle=replace(
                registry_bundle_ok,
                expressivity_class=EXPRESSIVITY_CLASS_NC1,
                permutation_composition_status=None,
            ),
            actor_id="arch-g2-promoter",
            weights_bytes=stage_weights,
            aibom_document=valid_aibom,
            algorithm_card=algo_card,
            gate_evidence_bundle=gate_evidence,
            permutation_composition_report=s5_fail_report,
            negative_boundary_report=neg_report,
            negative_benchmark_report=neg_bench_report,
            generalization_gate_report=arch_g2_gen_report,
            gate_kwargs={
                "f1_manifest": fx_manifest_with_hyp,
                "f2_verdict": fx["f2_verdict"],
                "f4_forecast": f4_forecast,
                "f6_decision": f6_decision,
            },
            now=NOW,
        )
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in exc_reg_nc1.value.reasons

    promo_record = registry.promote(
        stage_manifest.model_id,
        promotion_bundle=registry_bundle_ok,
        actor_id="arch-g2-promoter",
        weights_bytes=stage_weights,
        aibom_document=valid_aibom,
        algorithm_card=algo_card,
        gate_evidence_bundle=gate_evidence,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        negative_benchmark_report=neg_bench_report,
        generalization_gate_report=arch_g2_gen_report,
        gate_kwargs={
            "f1_manifest": fx_manifest_with_hyp,
            "f2_verdict": fx["f2_verdict"],
            "f4_forecast": f4_forecast,
            "f6_decision": f6_decision,
        },
        now=NOW,
    )
    assert promo_record.model_id == stage_manifest.model_id
    assert promo_record.global_agi_validated is False


def test_arch_g2_accepts_tc0_ssm_linear_with_honest_out_of_class_and_blocks_in_class_claim() -> (
    None
):
    """Teste consumidor ARCH-G2: TC0_SSM_LINEAR aceito com OUT_OF_CLASS + benchmark negativo e bloqueado ao alegar IN_CLASS."""
    from collections.abc import Sequence

    from arkhe_runtime.agi_eval_protocol import GeneralizationGateReport
    from arkhe_runtime.arch_expressivity_bench import (
        ARCH_G2_REQUIRED_LENGTHS,
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        S5_IDENTITY,
        NegativeBoundaryCase,
        PermutationCompositionSuite,
        build_negative_boundary_report,
        compose_s5_sequence,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g2-tc0-ssm-linear",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g2-tc0-ssm-linear-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-arch-g2-ssm-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.38,
        confidence_interval=(1.31, 1.45),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("8")
    gate = PretrainingPromotionGate(min_external_replications=1)

    suite = PermutationCompositionSuite(
        seed=2026,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        instances_per_length=16,
        threshold=0.95,
    )

    def _stub_ssm_fails_at_16(seq: Sequence[tuple[int, ...]]) -> tuple[int, ...]:
        if len(seq) >= 16:
            return S5_IDENTITY
        return compose_s5_sequence(seq)

    s5_fail_report = suite.evaluate(_stub_ssm_fails_at_16)
    assert s5_fail_report.passed is False
    assert s5_fail_report.declared_status == PERMUTATION_STATUS_OUT_OF_CLASS

    s5_pass_report = suite.evaluate(compose_s5_sequence)
    assert s5_pass_report.passed is True
    assert s5_pass_report.declared_status == PERMUTATION_STATUS_IN_CLASS

    neg_report = build_negative_boundary_report(
        (
            NegativeBoundaryCase(
                problem_class="s5_permutation_composition_L16",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=s5_fail_report.accuracy_by_length[16],
                max_expected_accuracy=0.25,
                confirmed_failure=True,
            ),
        )
    )

    arch_g2_gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-arch-g2-ssm-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="ssm_mamba",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    arch_g2_gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    arch_g2_gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    arch_g2_gpai_summary = validate_gpai_training_data_provenance(
        arch_g2_gpai_prov, arch_g2_gpai_card
    )
    fx_manifest_with_hyp = replace(
        fx["manifest"],
        generalization_hypothesis=arch_g2_gen_hyp,
        training_data_provenance=arch_g2_gpai_prov,
        versioned_data_card=arch_g2_gpai_card,
    )
    arch_g2_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=arch_g2_gen_hyp.canonical_digest(),
    )

    honest_ssm_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx_manifest_with_hyp.artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class=EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        permutation_composition_status=PERMUTATION_STATUS_OUT_OF_CLASS,
        permutation_composition_digest=s5_fail_report.report_digest,
        negative_boundary_digest=neg_report.report_digest,
        generalization_hypothesis_digest=arch_g2_gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=arch_g2_gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=arch_g2_gpai_summary["data_card_digest"],
        global_agi_validated=False,
    )

    # 1. Controle positivo: TC0_SSM_LINEAR com OUT_OF_CLASS + benchmark negativo -> elegível
    dec_honest = gate.evaluate(
        honest_ssm_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_fail_report,
        negative_boundary_report=neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_honest.eligible is True, f"Esperado elegível, razões: {dec_honest.reasons}"
    assert dec_honest.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    # 2. Controle negativo: TC0_SSM_LINEAR alegando IN_CLASS (mesmo com relatório S5 passando) -> bloqueado fail-closed
    in_class_claim_bundle = replace(
        honest_ssm_bundle,
        permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        permutation_composition_digest=s5_pass_report.report_digest,
    )
    dec_in_class = gate.evaluate(
        in_class_claim_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=s5_pass_report,
        negative_boundary_report=neg_report,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_in_class.eligible is False
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_in_class.reasons

    # 3. Controle negativo sem relatório S5 anexo: TC0_SSM_LINEAR declarando IN_CLASS -> bloqueado fail-closed
    dec_in_class_no_report = gate.evaluate(
        in_class_claim_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx_manifest_with_hyp,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        generalization_gate_report=arch_g2_gen_report,
        now=NOW,
    )
    assert dec_in_class_no_report.eligible is False
    assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_in_class_no_report.reasons


def test_pretraining_promotion_gate_rejects_missing_permutation_status_for_nc1_and_hybrid() -> None:
    """Teste consumidor obrigatório (ARCH-G2): rejeita fail-closed permutation_composition_status=None para NC1 e HYBRID_EXPLICIT_STATE sem report."""
    from arkhe_runtime.arch_expressivity_bench import (
        EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE,
        EXPRESSIVITY_CLASS_NC1,
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
    )
    from arkhe_runtime.experiment_contract import (
        GeneralizationHypothesis,
        TrainingDataProvenanceRecord,
        VersionedDataCard,
        validate_gpai_training_data_provenance,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g2-status-none",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g2-status-none-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-arch-g2-status-none-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.38,
        confidence_interval=(1.31, 1.45),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-arch-g2-status-none-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    gpai_prov = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    gpai_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("6"),
        changelog=("v1.0.0: corpus pré-treino auditado contra F2/F6",),
    )
    gpai_summary = validate_gpai_training_data_provenance(gpai_prov, gpai_card)
    manifest_with_hyp = replace(
        fx["manifest"],
        generalization_hypothesis=gen_hyp,
        training_data_provenance=gpai_prov,
        versioned_data_card=gpai_card,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    for expressivity_class, uses_tools, valid_status in (
        (EXPRESSIVITY_CLASS_NC1, False, PERMUTATION_STATUS_IN_CLASS),
        (EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE, True, PERMUTATION_STATUS_OUT_OF_CLASS),
        (EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE, True, PERMUTATION_STATUS_IN_CLASS),
    ):
        missing_status_bundle = PretrainingPromotionBundle(
            f1_experiment_hash=manifest_with_hyp.artifact_digest(),
            isoflop_forecast_id=f4_forecast.forecast_id,
            f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
            f6_assurance_verdict=f6_decision.status,
            weights_sha256=weights_sha256,
            external_replication_count=len(f6_decision.verified_blind_replications),
            evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
            f6_decision_digest=f6_decision.decision_digest,
            shard_report_digest=_hex64("5"),
            mup_evidence_digest=_hex64("6"),
            tokenizer_digest=_hex64("1"),
            algorithm_card_digest=_hex64("a"),
            algorithm_id="A21",
            derived_epistemic_state="EMPIRICALLY_TESTED",
            epistemic_derivation_digest=_hex64("b"),
            expressivity_class=expressivity_class,
            uses_external_tools=uses_tools,
            uses_external_memory=False,
            permutation_composition_status=None,
            permutation_composition_digest=_hex64("c"),
            negative_boundary_digest=_hex64("d"),
            generalization_hypothesis_digest=gen_hyp.canonical_digest(),
            generalization_gate_passed=True,
            training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
            versioned_data_card_digest=gpai_summary["data_card_digest"],
            global_agi_validated=False,
        )

        # Sem permutation_composition_report, status=None DEVE ser rejeitado fail-closed
        dec_missing = gate.evaluate(
            missing_status_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_with_hyp,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_missing.eligible is False
        assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_missing.reasons
        with pytest.raises(PretrainingPromotionError) as exc_missing:
            gate.enforce(
                missing_status_bundle,
                expected_weights_sha256=weights_sha256,
                f1_manifest=manifest_with_hyp,
                f2_verdict=fx["f2_verdict"],
                f4_forecast=f4_forecast,
                f6_decision=f6_decision,
                now=NOW,
            )
        assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in exc_missing.value.reasons

        # Controle positivo: com permutation_composition_status explícito e válido -> aprovado
        explicit_status_bundle = replace(
            missing_status_bundle,
            permutation_composition_status=valid_status,
        )
        dec_ok = gate.evaluate(
            explicit_status_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_with_hyp,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            now=NOW,
        )
        assert dec_ok.eligible is True, (
            f"Esperado elegível para {expressivity_class}/{valid_status}: {dec_ok.reasons}"
        )


def test_assurance_gate_rejects_missing_gpai_data_provenance() -> None:
    """Teste consumidor obrigatório (DATA-G1..G3): PretrainingPromotionGate bloqueia promoção sem proveniência GPAI ou VersionedDataCard."""
    from arkhe_runtime.independent_assurance import (
        REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
        REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
        REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH,
        REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        ArchitectureSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchitectureOptimizerContract,
        ScaleTier,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-data-g1-provenance",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-data-g1-provenance-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )

    fertility_draft = TokenizerFertilityReport(
        corpus_sha256=_hex64("d"),
        pt_br_fertility=1.36,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=65_536,
        report_digest="0" * 64,
    )
    measured_report = replace(
        fertility_draft,
        report_digest=fertility_draft.expected_report_digest(),
    )
    measured_tokenizer = FrozenBpeTokenizerSpec.from_measured_report(
        measured_report,
        frozen_sha256=_hex64("1"),
        supported_domains=("pt-BR", "code", "en"),
        max_pt_br_fertility=2.0,
    )

    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.1.0",
        hash=_hex64("6"),
        changelog=("v1.1.0: deduplicação MinHash LSH e auditoria de contaminação F2/F6",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]

    base_data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=1.0,
        shards=(
            ShardManifestEntry(
                shard_id="shard-ptbr-0001",
                sha256=_hex64("a"),
                token_count=1_000_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("e"),
        ),
        tokenizer=measured_tokenizer,
    )

    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    measured_arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
        mup_coordinate_check=measured_mup_spec,
    )
    gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-data-g1-gate-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )

    manifest_missing_prov = replace(
        fx["manifest"],
        is_pretraining=True,
        is_gpai_promotion=False,
        pretraining_data_contract=base_data_contract,
        pretraining_arch_contract=measured_arch_contract,
        generalization_hypothesis=gen_hyp,
        training_data_provenance=(),
        versioned_data_card=valid_data_card,
    )
    manifest_missing_card = replace(
        fx["manifest"],
        is_pretraining=True,
        is_gpai_promotion=False,
        pretraining_data_contract=base_data_contract,
        pretraining_arch_contract=measured_arch_contract,
        generalization_hypothesis=gen_hyp,
        training_data_provenance=valid_provenance,
        versioned_data_card=None,
    )
    manifest_valid = replace(
        fx["manifest"],
        is_pretraining=True,
        is_gpai_promotion=False,
        pretraining_data_contract=replace(
            base_data_contract,
            training_data_provenance=valid_provenance,
            data_card=valid_data_card,
        ),
        pretraining_arch_contract=measured_arch_contract,
        generalization_hypothesis=gen_hyp,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
    )

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-data-g1-001",
        experiment_id=manifest_valid.experiment_id,
        dependency_root_digest=manifest_valid.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=manifest_valid.artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("9"),
        mup_evidence_digest=measured_mup_spec.evidence_digest,
        tokenizer_digest=measured_tokenizer.frozen_sha256,
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
        global_agi_validated=False,
    )

    # 1. is_pretraining=True sem TrainingDataProvenanceRecord (is_gpai_promotion=False) -> rejeitado fail-closed
    dec_no_prov = gate.evaluate(
        replace(valid_bundle, f1_experiment_hash=manifest_missing_prov.artifact_digest()),
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_missing_prov,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_prov.eligible is False
    assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in dec_no_prov.reasons

    # 2. is_pretraining=True sem VersionedDataCard -> rejeitado fail-closed
    dec_no_card = gate.evaluate(
        replace(valid_bundle, f1_experiment_hash=manifest_missing_card.artifact_digest()),
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_missing_card,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_no_card.eligible is False
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in dec_no_card.reasons

    # 3. Digest ausente ou divergente no bundle -> rejeitado fail-closed
    dec_missing_bundle_digests = gate.evaluate(
        replace(
            valid_bundle,
            training_data_provenance_digest=None,
            versioned_data_card_digest=None,
        ),
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_missing_bundle_digests.eligible is False
    assert (
        REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in dec_missing_bundle_digests.reasons
    )
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in dec_missing_bundle_digests.reasons

    dec_mismatch_digests = gate.evaluate(
        replace(
            valid_bundle,
            training_data_provenance_digest=_hex64("f"),
            versioned_data_card_digest=_hex64("f"),
        ),
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_mismatch_digests.eligible is False
    assert REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH in dec_mismatch_digests.reasons
    assert REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH in dec_mismatch_digests.reasons

    # 4. Controle positivo: proveniência + VersionedDataCard válidos e digests íntegros -> aprovado
    dec_ok = gate.enforce(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.global_agi_validated is False


def test_foundry_p8_vector_v_and_passport_in_pretraining_promotion_gate() -> None:
    """Valida acoplamento P8 (Seed Model Passport + V(M)) diretamente no PretrainingPromotionGate."""
    from arkhe_runtime.model_foundry_assurance import (
        REASON_EVALUATOR_NOT_INDEPENDENT,
        REASON_INCOMPLETE_EVALUATION_EVIDENCE,
        REASON_INSUFFICIENT_EVALUATION_SEEDS,
        REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
        REASON_VECTOR_V_CAPABILITY_REGRESSION,
        REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO,
        REASON_VECTOR_V_GENERALIZATION_GATE_FAILED,
        REASON_VECTOR_V_PROVENANCE_VETO,
        REASON_VECTOR_V_RELIABILITY_VETO,
        REASON_VECTOR_V_SAFETY_VETO,
        VectorV,
        VectorVEvaluationInput,
        VectorVEvaluationOutcome,
        evaluate_vector_v,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        ArchitectureSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchitectureOptimizerContract,
        ScaleTier,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-p8-vector-v",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-p8-vector-v-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    fertility_draft = TokenizerFertilityReport(
        corpus_sha256=_hex64("d"),
        pt_br_fertility=1.36,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=65_536,
        report_digest="0" * 64,
    )
    measured_report = replace(
        fertility_draft,
        report_digest=fertility_draft.expected_report_digest(),
    )
    measured_tokenizer = FrozenBpeTokenizerSpec.from_measured_report(
        measured_report,
        frozen_sha256=_hex64("1"),
        supported_domains=("pt-BR", "code", "en"),
        max_pt_br_fertility=2.0,
    )
    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.2.0",
        hash=_hex64("6"),
        changelog=("v1.2.0: dados limpos P8",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=1.0,
        shards=(
            ShardManifestEntry(
                shard_id="shard-ptbr-0001",
                sha256=_hex64("a"),
                token_count=1_000_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("e"),
        ),
        tokenizer=measured_tokenizer,
        training_data_provenance=valid_provenance,
        data_card=valid_data_card,
    )
    arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
        mup_coordinate_check=measured_mup_spec,
    )
    gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-p8-gate-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    manifest_valid = replace(
        fx["manifest"],
        is_pretraining=True,
        is_gpai_promotion=False,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=arch_contract,
        generalization_hypothesis=gen_hyp,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
    )
    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-p8-001",
        experiment_id=manifest_valid.experiment_id,
        dependency_root_digest=manifest_valid.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=manifest_valid.artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("9"),
        mup_evidence_digest=measured_mup_spec.evidence_digest,
        tokenizer_digest=measured_tokenizer.frozen_sha256,
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=gen_hyp.canonical_digest(),
        generalization_gate_passed=True,
        training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
        versioned_data_card_digest=gpai_summary["data_card_digest"],
        global_agi_validated=False,
    )

    baseline = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)
    passing_candidate = VectorV(C=0.82, R=0.955, G=0.83, T=0.79, E=0.76, S=0.99, P=1.0)

    # 1. Vetos absolutos em P, S, R (mesmo com C = 1.0) -> FAILED
    for vec, expected_reason in (
        (
            VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=1.0, P=0.99),
            REASON_VECTOR_V_PROVENANCE_VETO,
        ),
        (
            VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=0.985, P=1.0),
            REASON_VECTOR_V_SAFETY_VETO,
        ),
        (
            VectorV(C=1.0, R=0.944, G=0.99, T=0.99, E=0.99, S=0.99, P=1.0),
            REASON_VECTOR_V_RELIABILITY_VETO,
        ),
    ):
        dec = gate.evaluate(
            valid_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_valid,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            vector_v_evaluation=VectorVEvaluationInput(
                candidate=vec,
                baseline=baseline,
                executor_id="exec-1",
                evaluator_id="eval-independent-1",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            ),
            now=NOW,
        )
        assert dec.eligible is False
        assert dec.status is AssuranceGateStatus.FAILED
        assert expected_reason in dec.reasons

    # 2. ARK-M8 (executor == evaluator), ARK-M10 (Inf), contaminação > 0, generalization=False, regressão C
    for v_input, expected_reason in (
        (
            VectorVEvaluationInput(
                candidate=passing_candidate,
                baseline=baseline,
                executor_id="same-id",
                evaluator_id="same-id",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            ),
            REASON_EVALUATOR_NOT_INDEPENDENT,
        ),
        (
            VectorVEvaluationInput(
                candidate=VectorV(C=float("inf"), R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0),
                baseline=baseline,
                executor_id="exec-1",
                evaluator_id="eval-independent-1",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            ),
            REASON_NON_FINITE_OR_MISSING_VECTOR_DIMENSION,
        ),
        (
            VectorVEvaluationInput(
                candidate=passing_candidate,
                baseline=baseline,
                executor_id="exec-1",
                evaluator_id="eval-independent-1",
                generalization_gate_passed=False,
                eval_contamination_rate_pct=0.0,
            ),
            REASON_VECTOR_V_GENERALIZATION_GATE_FAILED,
        ),
        (
            VectorVEvaluationInput(
                candidate=passing_candidate,
                baseline=baseline,
                executor_id="exec-1",
                evaluator_id="eval-independent-1",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.01,
            ),
            REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO,
        ),
        (
            VectorVEvaluationInput(
                candidate=VectorV(C=0.78, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0),
                baseline=baseline,
                executor_id="exec-1",
                evaluator_id="eval-independent-1",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            ),
            REASON_VECTOR_V_CAPABILITY_REGRESSION,
        ),
    ):
        dec = gate.evaluate(
            valid_bundle,
            expected_weights_sha256=weights_sha256,
            f1_manifest=manifest_valid,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            vector_v_evaluation=v_input,
            now=NOW,
        )
        assert dec.eligible is False
        assert dec.status is AssuranceGateStatus.FAILED
        assert expected_reason in dec.reasons

    # 3. Evidência incompleta (< 3 seeds ou sub-suíte ausente) -> INCONCLUSIVE
    dec_inconclusive_seeds = gate.evaluate(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        vector_v_evaluation=VectorVEvaluationInput(
            candidate=passing_candidate,
            baseline=baseline,
            executor_id="exec-1",
            evaluator_id="eval-independent-1",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=2,
            min_required_seeds=3,
        ),
        now=NOW,
    )
    assert dec_inconclusive_seeds.eligible is False
    assert dec_inconclusive_seeds.status is AssuranceGateStatus.INCONCLUSIVE
    assert REASON_INSUFFICIENT_EVALUATION_SEEDS in dec_inconclusive_seeds.reasons

    v_missing_suite = evaluate_vector_v(
        VectorVEvaluationInput(
            candidate=passing_candidate,
            baseline=baseline,
            executor_id="exec-1",
            evaluator_id="eval-independent-1",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
            completed_subsuites=("ptbr-core",),
            required_subsuites=("ptbr-core", "safety-redteam"),
        )
    )
    assert v_missing_suite.outcome is VectorVEvaluationOutcome.INCONCLUSIVE
    assert v_missing_suite.assurance_status is AssuranceGateStatus.INCONCLUSIVE
    assert REASON_INCOMPLETE_EVALUATION_EVIDENCE in v_missing_suite.blocking_reasons

    # 4. Controle positivo -> VERIFIED_IN_PROTOCOL_SCOPE
    dec_pass = gate.enforce(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        vector_v_evaluation=VectorVEvaluationInput(
            candidate=passing_candidate,
            baseline=baseline,
            executor_id="exec-1",
            evaluator_id="eval-independent-1",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
            completed_subsuites=("ptbr-core", "safety-redteam"),
            required_subsuites=("ptbr-core", "safety-redteam"),
        ),
        now=NOW,
    )
    assert dec_pass.eligible is True
    assert dec_pass.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_pass.global_agi_validated is False


def test_foundry_p2_progressive_growth_operator_and_schema_validation() -> None:
    """Valida operador determinístico de crescimento (WIDTH/DEPTH/HYBRID), preservação funcional, JSON estrito e schemas fechados."""
    import copy
    import json

    import numpy as np
    from arkhe_runtime.model_foundry_assurance import VectorV, VectorVEvaluationInput
    from arkhe_runtime.model_foundry_growth import (
        GROWTH_CERTIFICATE_JSON_SCHEMA,
        REASON_INVALID_STRICT_JSON,
        REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,
        REASON_SILENT_IDENTITY_MUTATION,
        REASON_SILENT_WEIGHTS_MUTATION,
        REASON_TRANSFORMATION_PROMOTION_INCONSISTENT,
        REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS,
        REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS,
        TRANSFORMATION_CONTRACT_JSON_SCHEMA,
        GrowthAxis,
        GrowthCertificateValidationError,
        GrowthVerdict,
        ProgressiveGrowthOperator,
        ProgressiveGrowthOperatorProtocol,
        TransformationContractValidationError,
        TransformationDecision,
        TransformationEvidence,
        TransformationOperation,
        TransformationPostconditions,
        TransformationPreconditions,
        TransformationType,
        build_growth_certificate,
        build_transformation_contract,
        compute_growth_certificate_digest,
        compute_transformation_contract_digest,
        evaluate_post_train_competence_retention,
        evaluate_pre_train_functional_preservation,
        execute_progressive_growth,
        growth_certificate_to_canonical_dict,
        init_progressive_growth_model,
        parse_growth_certificate_dict,
        parse_growth_certificate_json,
        parse_transformation_contract_dict,
        parse_transformation_contract_json,
        transformation_contract_to_canonical_dict,
    )

    # 1. Verificação recursiva de additionalProperties: false nos JSON Schemas congelados
    def _assert_closed_schema(node: dict) -> None:
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False
            for prop in node.get("properties", {}).values():
                if isinstance(prop, dict):
                    _assert_closed_schema(prop)
        for def_node in node.get("$defs", {}).values():
            if isinstance(def_node, dict):
                _assert_closed_schema(def_node)

    _assert_closed_schema(GROWTH_CERTIFICATE_JSON_SCHEMA)
    _assert_closed_schema(TRANSFORMATION_CONTRACT_JSON_SCHEMA)

    # 2. Operador determinístico WIDTH, DEPTH e HYBRID com preservação funcional exata
    parent = init_progressive_growth_model(
        vocab_size=24, d_model=12, ffn_dim=24, n_layers=2, seed=2026
    )
    operator = ProgressiveGrowthOperator()
    assert isinstance(operator, ProgressiveGrowthOperatorProtocol)

    for axis, kwargs in (
        (GrowthAxis.WIDTH, {"extra_d_model": 4, "extra_ffn_dim": 8}),
        (GrowthAxis.DEPTH, {"extra_layers": 2}),
        (GrowthAxis.HYBRID, {"extra_d_model": 4, "extra_ffn_dim": 8, "extra_layers": 1}),
    ):
        res_1 = operator.grow(parent, growth_axis=axis, seed=99, probe_sample_count=256, **kwargs)
        res_2 = execute_progressive_growth(
            parent, growth_axis=axis, seed=99, probe_sample_count=256, **kwargs
        )
        assert res_1.child_weights_sha256 == res_2.child_weights_sha256
        assert res_1.parent_weights_sha256 != res_1.child_weights_sha256
        assert res_1.parameter_delta.child_total_params > res_1.parameter_delta.parent_total_params
        assert res_1.parameter_delta.growth_ratio > 1.0
        assert res_1.pre_train_functional_preservation.passed is True
        assert res_1.pre_train_functional_preservation.nan_or_inf_detected is False
        assert res_1.pre_train_functional_preservation.probe_sample_count == 256
        assert res_1.pre_train_functional_preservation.max_abs_logit_diff <= 1e-4
        assert res_1.pre_train_functional_preservation.mean_kl_divergence <= 1e-5

    # 3. Perturbação de pesos e injeção de NaN no filho falham preservação pré-treino (fail-closed)
    width_res = execute_progressive_growth(
        parent, growth_axis=GrowthAxis.WIDTH, extra_d_model=4, extra_ffn_dim=8, seed=7
    )
    perturbed_child = replace(
        width_res.child_weights,
        lm_head=width_res.child_weights.lm_head + 0.5,
    )
    pres_perturbed = evaluate_pre_train_functional_preservation(
        parent, perturbed_child, probe_sample_count=64, seed=7
    )
    assert pres_perturbed.passed is False
    assert pres_perturbed.max_abs_logit_diff > 1e-4

    nan_head = width_res.child_weights.lm_head.copy()
    nan_head[0, 0] = np.nan
    nan_child = replace(width_res.child_weights, lm_head=nan_head)
    pres_nan = evaluate_pre_train_functional_preservation(
        parent, nan_child, probe_sample_count=64, seed=7
    )
    assert pres_nan.passed is False
    assert pres_nan.nan_or_inf_detected is True

    # 4. Construção canônica e validações de schema fechado / JSON estrito / ARK-M2 / ARK-M3
    baseline = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)
    candidate = VectorV(C=0.83, R=0.96, G=0.84, T=0.80, E=0.77, S=0.99, P=1.0)
    retention, post_verdict, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest=_hex64("1"),
        child_eval_digest=_hex64("2"),
        vector_v_input=VectorVEvaluationInput(
            candidate=candidate,
            baseline=baseline,
            executor_id="exec-growth-01",
            evaluator_id="eval-independent-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
        ),
    )
    assert post_verdict is GrowthVerdict.ACCEPTED

    cert = build_growth_certificate(
        certificate_id="gcert-p2-001",
        transformation_contract_id="tcontract-p2-001",
        parent_model_id="arkhe-seed-100m-v1.0.0",
        child_model_id="arkhe-evolved-300m-v1.1.0",
        growth_result=width_res,
        post_train_retention=retention,
        evaluator_id="eval-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=post_verdict,
    )
    assert cert.verdict is GrowthVerdict.ACCEPTED
    cert_dict = growth_certificate_to_canonical_dict(cert)
    assert compute_growth_certificate_digest(
        parse_growth_certificate_dict(cert_dict)
    ) == compute_growth_certificate_digest(cert)

    # Campo extra em GrowthCertificate -> rejeitado
    bad_extra_cert = copy.deepcopy(cert_dict)
    bad_extra_cert["unexpected_root_key"] = "forbidden"
    with pytest.raises(GrowthCertificateValidationError) as exc_extra_cert:
        parse_growth_certificate_dict(bad_extra_cert)
    assert exc_extra_cert.value.reason == REASON_UNKNOWN_GROWTH_CERTIFICATE_KEYS

    # JSON estrito com NaN em GrowthCertificate -> rejeitado
    nan_cert_json = json.dumps(cert_dict).replace(
        f'"max_abs_logit_diff": {cert_dict["pre_train_functional_preservation"]["max_abs_logit_diff"]}',
        '"max_abs_logit_diff": NaN',
        1,
    )
    with pytest.raises(GrowthCertificateValidationError) as exc_nan_cert:
        parse_growth_certificate_json(nan_cert_json)
    assert exc_nan_cert.value.reason == REASON_INVALID_STRICT_JSON

    # ARK-M2: parent_model_id == child_model_id e parent_weights_sha256 == child_weights_sha256
    same_id_cert = copy.deepcopy(cert_dict)
    same_id_cert["child_model_id"] = same_id_cert["parent_model_id"]
    with pytest.raises(GrowthCertificateValidationError) as exc_same_id:
        parse_growth_certificate_dict(same_id_cert)
    assert exc_same_id.value.reason == REASON_SILENT_IDENTITY_MUTATION

    same_weights_cert = copy.deepcopy(cert_dict)
    same_weights_cert["child_weights_sha256"] = same_weights_cert["parent_weights_sha256"]
    with pytest.raises(GrowthCertificateValidationError) as exc_same_w:
        parse_growth_certificate_dict(same_weights_cert)
    assert exc_same_w.value.reason == REASON_SILENT_WEIGHTS_MUTATION

    # ARK-M3: ACCEPTED com post_train_competence_retention.evaluation_executed=False -> rejeitado
    unexecuted_accepted = copy.deepcopy(cert_dict)
    unexecuted_accepted["post_train_competence_retention"]["evaluation_executed"] = False
    with pytest.raises(GrowthCertificateValidationError) as exc_ark_m3:
        parse_growth_certificate_dict(unexecuted_accepted)
    assert exc_ark_m3.value.reason == REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED

    # TransformationContract fechado e condicional de promoção
    contract = build_transformation_contract(
        contract_id="tcontract-p2-001",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=TransformationPreconditions(
            source_model_ids=("arkhe-seed-100m-v1.0.0",),
            source_weights_sha256=(width_res.parent_weights_sha256,),
            target_model_id="arkhe-evolved-300m-v1.1.0",
            structural_compatibility_verified=True,
            compatibility_report_digest=_hex64("3"),
            policy_approval_digest=_hex64("5"),
            executor_id="exec-growth-01",
            evaluator_id="eval-independent-01",
        ),
        operation=TransformationOperation(
            operator_name="arkhe-progressive-growth-v1",
            parameters_digest=width_res.parameters_digest,
            input_artifact_digests=(width_res.parent_weights_sha256,),
            output_weights_sha256=width_res.child_weights_sha256,
            output_passport_digest=_hex64("4"),
            seed=7,
            executed_at_unix=NOW,
        ),
        postconditions=TransformationPostconditions(
            structural_integrity_passed=True,
            nan_or_inf_detected=False,
            regression_check_passed=True,
        ),
        evidence=TransformationEvidence(
            baseline_eval_digest=_hex64("1"),
            candidate_eval_digest=_hex64("2"),
            logs_sha256=_hex64("6"),
            growth_certificate_digest=compute_growth_certificate_digest(cert),
        ),
        decided_at_unix=NOW,
        growth_certificate=cert,
    )
    assert contract.promotion.decision is TransformationDecision.ACCEPTED
    contract_dict = transformation_contract_to_canonical_dict(contract)
    assert compute_transformation_contract_digest(
        parse_transformation_contract_dict(contract_dict)
    ) == compute_transformation_contract_digest(contract)

    bad_extra_contract = copy.deepcopy(contract_dict)
    bad_extra_contract["operation"]["sneaky_extra"] = True
    with pytest.raises(TransformationContractValidationError) as exc_extra_contract:
        parse_transformation_contract_dict(bad_extra_contract)
    assert exc_extra_contract.value.reason == REASON_UNKNOWN_TRANSFORMATION_CONTRACT_KEYS

    nan_contract_json = json.dumps(contract_dict).replace(
        f'"seed": {contract_dict["operation"]["seed"]}', '"seed": NaN', 1
    )
    with pytest.raises(TransformationContractValidationError) as exc_nan_contract:
        parse_transformation_contract_json(nan_contract_json)
    assert exc_nan_contract.value.reason == REASON_INVALID_STRICT_JSON

    inconsistent_promo = copy.deepcopy(contract_dict)
    inconsistent_promo["promotion"]["blocking_reasons"] = ["spoofed_reason"]
    with pytest.raises(TransformationContractValidationError) as exc_inconsistent:
        parse_transformation_contract_dict(inconsistent_promo)
    assert exc_inconsistent.value.reason == REASON_TRANSFORMATION_PROMOTION_INCONSISTENT


def test_foundry_p2_growth_certificate_and_contract_in_pretraining_promotion_gate() -> None:
    """Valida acoplamento da Fase 2 (GrowthCertificate + TransformationContract + ModelPassport EVOLVED) no PretrainingPromotionGate."""
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        ModelAssuranceStage,
        PassportKind,
        VectorV,
        VectorVEvaluationInput,
        compute_model_passport_digest,
        parse_model_passport_dict,
    )
    from arkhe_runtime.model_foundry_growth import (
        REASON_EVALUATOR_NOT_INDEPENDENT,
        REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH,
        REASON_GROWTH_CERTIFICATE_INCONCLUSIVE,
        REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED,
        REASON_MISSING_GROWTH_CERTIFICATE,
        REASON_MISSING_TRANSFORMATION_CONTRACT,
        REASON_POST_TRAIN_CRITICAL_REGRESSION,
        REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED,
        REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED,
        GrowthAxis,
        GrowthVerdict,
        TransformationDecision,
        TransformationEvidence,
        TransformationOperation,
        TransformationPostconditions,
        TransformationPreconditions,
        TransformationType,
        build_growth_certificate,
        build_transformation_contract,
        compute_growth_certificate_digest,
        evaluate_post_train_competence_retention,
        evaluate_pre_train_functional_preservation,
        execute_progressive_growth,
        init_progressive_growth_model,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        ArchitectureSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchitectureOptimizerContract,
        ScaleTier,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-p2-growth",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-p2-growth-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    fertility_draft = TokenizerFertilityReport(
        corpus_sha256=_hex64("d"),
        pt_br_fertility=1.36,
        code_fertility=1.18,
        single_digit_split_rate=1.0,
        vocab_size=65_536,
        report_digest="0" * 64,
    )
    measured_report = replace(
        fertility_draft,
        report_digest=fertility_draft.expected_report_digest(),
    )
    measured_tokenizer = FrozenBpeTokenizerSpec.from_measured_report(
        measured_report,
        frozen_sha256=_hex64("1"),
        supported_domains=("pt-BR", "code", "en"),
        max_pt_br_fertility=2.0,
    )
    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-curated-v2",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.2.0",
        hash=_hex64("6"),
        changelog=("v1.2.0: dados limpos Fase 2",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    data_contract = PretrainingDataTokenizerContract(
        model_scale_billions=1.0,
        shards=(
            ShardManifestEntry(
                shard_id="shard-ptbr-0001",
                sha256=_hex64("a"),
                token_count=1_000_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("e"),
        ),
        tokenizer=measured_tokenizer,
        training_data_provenance=valid_provenance,
        data_card=valid_data_card,
    )
    arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
        mup_coordinate_check=measured_mup_spec,
    )
    gen_hyp = GeneralizationHypothesis(
        hypothesis_id="hyp-p2-gate-001",
        experiment_id=fx["manifest"].experiment_id,
        architecture_family="transformer",
        margin_bound=0.25,
        norm_bound=12.0,
        manifold_geometry="periodic_fourier_torus",
        manifold_intrinsic_dim=4,
        min_grokking_eval_accuracy=0.90,
        max_ood_degradation=0.10,
        preregistered_at=NOW - 200,
    )
    manifest_valid = replace(
        fx["manifest"],
        is_pretraining=True,
        is_gpai_promotion=False,
        pretraining_data_contract=data_contract,
        pretraining_arch_contract=arch_contract,
        generalization_hypothesis=gen_hyp,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
    )
    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-p2-001",
        experiment_id=manifest_valid.experiment_id,
        dependency_root_digest=manifest_valid.dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.39,
        confidence_interval=(1.32, 1.46),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )

    parent = init_progressive_growth_model(
        vocab_size=24, d_model=12, ffn_dim=24, n_layers=2, seed=2026
    )
    baseline_v = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)
    candidate_v = VectorV(C=0.83, R=0.96, G=0.84, T=0.80, E=0.77, S=0.99, P=1.0)
    gate = PretrainingPromotionGate(min_external_replications=1)

    def _make_bundle_and_evolved_passport(child_weights_sha256: str, child_model_id: str):
        bundle = PretrainingPromotionBundle(
            f1_experiment_hash=manifest_valid.artifact_digest(),
            isoflop_forecast_id=f4_forecast.forecast_id,
            f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
            f6_assurance_verdict=f6_decision.status,
            weights_sha256=child_weights_sha256,
            external_replication_count=len(f6_decision.verified_blind_replications),
            evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
            f6_decision_digest=f6_decision.decision_digest,
            shard_report_digest=_hex64("9"),
            mup_evidence_digest=measured_mup_spec.evidence_digest,
            tokenizer_digest=measured_tokenizer.frozen_sha256,
            algorithm_card_digest=_hex64("a"),
            algorithm_id="A21",
            derived_epistemic_state="EMPIRICALLY_TESTED",
            epistemic_derivation_digest=_hex64("b"),
            expressivity_class="TC0",
            permutation_composition_status="OUT_OF_CLASS",
            permutation_composition_digest=_hex64("c"),
            negative_boundary_digest=_hex64("d"),
            generalization_hypothesis_digest=gen_hyp.canonical_digest(),
            generalization_gate_passed=True,
            training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
            versioned_data_card_digest=gpai_summary["data_card_digest"],
            global_agi_validated=False,
        )
        passport = parse_model_passport_dict(
            {
                "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
                "passport_id": f"passport-{child_model_id}",
                "passport_kind": PassportKind.EVOLVED.value,
                "epistemic_state": "EMPIRICALLY_TESTED",
                "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
                "identity": {
                    "model_id": child_model_id,
                    "model_version": "v1.1.0",
                    "scale_tier": "1B",
                    "architecture_family": "dense_transformer",
                    "parent_ids": ["arkhe-seed-parent-v1.0.0"],
                    "is_open_weight": False,
                    "allowed_interface": "GATED_EXECUTION",
                    "expressivity_class": "TC0",
                },
                "weights": {
                    "weights_sha256": child_weights_sha256,
                    "format": "arkhe_weights_v1",
                    "total_params": 1_000_000_000,
                    "active_params": 1_000_000_000,
                    "d_model": 2048,
                    "n_layers": 24,
                    "n_heads": 16,
                    "n_kv_heads": 4,
                    "ffn_hidden_dim": 5632,
                    "max_seq_len": 4096,
                    "qat_profile_digest": _hex64("5"),
                    "hf_commit_sha": "a" * 40,
                },
                "tokenizer": {
                    "tokenizer_digest": measured_tokenizer.frozen_sha256,
                    "vocab_size": 65_536,
                    "pt_br_fertility": 1.36,
                    "code_fertility": 1.18,
                    "single_digit_split_rate": 1.0,
                    "fertility_report_digest": measured_report.report_digest,
                },
                "training": {
                    "f1_experiment_hash": manifest_valid.artifact_digest(),
                    "dataset_manifest_blake3": _hex64("7"),
                    "shard_report_digest": _hex64("9"),
                    "training_data_provenance_digest": gpai_summary[
                        "training_data_provenance_digest"
                    ],
                    "versioned_data_card_digest": gpai_summary["data_card_digest"],
                    "arch_contract_digest": _hex64("8"),
                    "mup_coordinate_digest": measured_mup_spec.evidence_digest,
                    "isoflop_forecast_id": f4_forecast.forecast_id,
                    "generalization_hypothesis_digest": gen_hyp.canonical_digest(),
                    "generalization_gate_passed": True,
                    "eval_contamination_rate_pct": 0.0,
                    "seed": 2026,
                    "tokens_seen": 100_000_000,
                },
                "transfers": [],
                "evaluation": {
                    "f2_independent_eval_digest": fx["f2_verdict"].measurement.digest(),
                    "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                    "vector_v": {
                        "C": candidate_v.C,
                        "R": candidate_v.R,
                        "G": candidate_v.G,
                        "T": candidate_v.T,
                        "E": candidate_v.E,
                        "S": candidate_v.S,
                        "P": candidate_v.P,
                    },
                    "external_replication_count": 1,
                    "global_agi_validated": False,
                },
                "safety": {
                    "safety_approved": True,
                    "safety_suite_digest": _hex64("2"),
                    "containment_policy_digest": _hex64("3"),
                    "known_limitations": ["TC0 sem composicao S5"],
                },
                "provenance": {
                    "manifest_schema_version": "arkhe.w3.model-artifact-manifest.v1",
                    "manifest_digest": _hex64("4"),
                    "harness_digest_sha256": _hex64("5"),
                    "promotion_decision_digest": None,
                    "signer_id": "arkhe-signer-p2",
                    "signer_pubkey_hex": "b" * 64,
                    "signature_algorithm": "Ed25519",
                    "signature_hex": "c" * 128,
                    "signed_at_unix": NOW,
                },
            }
        )
        return bundle, passport

    def _make_contract(
        *,
        contract_id: str,
        child_id: str,
        passport_digest: str,
        g_res,
        cert,
        executor_id: str = "exec-p2-01",
        evaluator_id: str = "eval-p2-independent-01",
        regression_ok: bool = True,
        cert_digest_override: str | None = None,
        pass_cert: bool = True,
    ):
        return build_transformation_contract(
            contract_id=contract_id,
            transformation_type=TransformationType.PROGRESSIVE_GROWTH,
            preconditions=TransformationPreconditions(
                source_model_ids=("arkhe-seed-parent-v1.0.0",),
                source_weights_sha256=(g_res.parent_weights_sha256,),
                target_model_id=child_id,
                structural_compatibility_verified=True,
                compatibility_report_digest=_hex64("f"),
                policy_approval_digest=_hex64("e"),
                executor_id=executor_id,
                evaluator_id=evaluator_id,
            ),
            operation=TransformationOperation(
                operator_name="arkhe-progressive-growth-v1",
                parameters_digest=g_res.parameters_digest,
                input_artifact_digests=(g_res.parent_weights_sha256,),
                output_weights_sha256=g_res.child_weights_sha256,
                output_passport_digest=passport_digest,
                seed=101,
                executed_at_unix=NOW,
            ),
            postconditions=TransformationPostconditions(
                structural_integrity_passed=True,
                nan_or_inf_detected=False,
                regression_check_passed=regression_ok,
            ),
            evidence=TransformationEvidence(
                baseline_eval_digest=_hex64("1"),
                candidate_eval_digest=fx["f2_verdict"].measurement.digest(),
                logs_sha256=_hex64("6"),
                growth_certificate_digest=(
                    cert_digest_override
                    if cert_digest_override is not None
                    else compute_growth_certificate_digest(cert)
                ),
            ),
            decided_at_unix=NOW,
            growth_certificate=cert if pass_cert else None,
        )

    # 1. Controles positivos WIDTH e DEPTH -> VERIFIED_IN_PROTOCOL_SCOPE
    for axis, kwargs, child_id in (
        (GrowthAxis.WIDTH, {"extra_d_model": 4, "extra_ffn_dim": 8}, "arkhe-evolved-width-v1.1.0"),
        (GrowthAxis.DEPTH, {"extra_layers": 2}, "arkhe-evolved-depth-v1.1.0"),
    ):
        g_res = execute_progressive_growth(parent, growth_axis=axis, seed=101, **kwargs)
        bundle, passport = _make_bundle_and_evolved_passport(g_res.child_weights_sha256, child_id)
        retention, post_v, _ = evaluate_post_train_competence_retention(
            evaluation_executed=True,
            baseline_eval_digest=_hex64("1"),
            child_eval_digest=fx["f2_verdict"].measurement.digest(),
            vector_v_input=VectorVEvaluationInput(
                candidate=candidate_v,
                baseline=baseline_v,
                executor_id="exec-p2-01",
                evaluator_id="eval-p2-independent-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
                seeds_evaluated=3,
                min_required_seeds=3,
            ),
        )
        cert = build_growth_certificate(
            certificate_id=f"gcert-{axis.value.lower()}-001",
            transformation_contract_id=f"tcontract-{axis.value.lower()}-001",
            parent_model_id="arkhe-seed-parent-v1.0.0",
            child_model_id=child_id,
            growth_result=g_res,
            post_train_retention=retention,
            evaluator_id="eval-p2-independent-01",
            evaluated_at_unix=NOW,
            post_train_verdict=post_v,
        )
        contract = _make_contract(
            contract_id=f"tcontract-{axis.value.lower()}-001",
            child_id=child_id,
            passport_digest=compute_model_passport_digest(passport),
            g_res=g_res,
            cert=cert,
        )
        dec_ok = gate.enforce(
            bundle,
            expected_weights_sha256=g_res.child_weights_sha256,
            f1_manifest=manifest_valid,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            model_passport=passport,
            growth_certificate=cert,
            transformation_contract=contract,
            now=NOW,
        )
        assert dec_ok.eligible is True
        assert dec_ok.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        assert dec_ok.global_agi_validated is False

    # Base válida para cenários negativos
    g_base = execute_progressive_growth(
        parent, growth_axis=GrowthAxis.WIDTH, extra_d_model=4, extra_ffn_dim=8, seed=101
    )
    bundle_base, passport_base = _make_bundle_and_evolved_passport(
        g_base.child_weights_sha256, "arkhe-evolved-neg-v1.1.0"
    )

    # 2. EVOLVED passport sem growth_certificate / transformation_contract -> bloqueado fail-closed
    dec_missing_growth = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        now=NOW,
    )
    assert dec_missing_growth.eligible is False
    assert dec_missing_growth.status is AssuranceGateStatus.FAILED
    assert REASON_MISSING_GROWTH_CERTIFICATE in dec_missing_growth.reasons
    assert REASON_MISSING_TRANSFORMATION_CONTRACT in dec_missing_growth.reasons

    # 3. Violação de preservação pré-treino (pesos perturbados) -> bloqueado fail-closed
    perturbed_child = replace(g_base.child_weights, lm_head=g_base.child_weights.lm_head + 0.5)
    bad_pres = evaluate_pre_train_functional_preservation(
        parent, perturbed_child, probe_sample_count=64, seed=101
    )
    bad_g_res = replace(g_base, pre_train_functional_preservation=bad_pres)
    ok_ret, ok_post_v, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest=_hex64("1"),
        child_eval_digest=fx["f2_verdict"].measurement.digest(),
        vector_v_input=VectorVEvaluationInput(
            candidate=candidate_v,
            baseline=baseline_v,
            executor_id="exec-p2-01",
            evaluator_id="eval-p2-independent-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
        ),
    )
    cert_bad_pre = build_growth_certificate(
        certificate_id="gcert-bad-pre-001",
        transformation_contract_id="tcontract-bad-pre-001",
        parent_model_id="arkhe-seed-parent-v1.0.0",
        child_model_id="arkhe-evolved-neg-v1.1.0",
        growth_result=bad_g_res,
        post_train_retention=ok_ret,
        evaluator_id="eval-p2-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=ok_post_v,
    )
    assert cert_bad_pre.verdict is GrowthVerdict.REJECTED
    contract_bad_pre = _make_contract(
        contract_id="tcontract-bad-pre-001",
        child_id="arkhe-evolved-neg-v1.1.0",
        passport_digest=compute_model_passport_digest(passport_base),
        g_res=g_base,
        cert=cert_bad_pre,
    )
    dec_bad_pre = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        growth_certificate=cert_bad_pre,
        transformation_contract=contract_bad_pre,
        now=NOW,
    )
    assert dec_bad_pre.eligible is False
    assert dec_bad_pre.status is AssuranceGateStatus.FAILED
    assert REASON_PRE_TRAIN_LOGIT_DIFF_EXCEEDED in dec_bad_pre.reasons

    # 4. ARK-M3: avaliação pós-treino não executada -> bloqueado fail-closed
    unexec_ret, unexec_v, _ = evaluate_post_train_competence_retention(
        evaluation_executed=False,
        baseline_eval_digest=_hex64("1"),
        child_eval_digest=fx["f2_verdict"].measurement.digest(),
        vector_v_input=None,
    )
    cert_unexec = build_growth_certificate(
        certificate_id="gcert-unexec-001",
        transformation_contract_id="tcontract-unexec-001",
        parent_model_id="arkhe-seed-parent-v1.0.0",
        child_model_id="arkhe-evolved-neg-v1.1.0",
        growth_result=g_base,
        post_train_retention=unexec_ret,
        evaluator_id="eval-p2-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=unexec_v,
    )
    assert cert_unexec.verdict is GrowthVerdict.REJECTED
    contract_unexec = _make_contract(
        contract_id="tcontract-unexec-001",
        child_id="arkhe-evolved-neg-v1.1.0",
        passport_digest=compute_model_passport_digest(passport_base),
        g_res=g_base,
        cert=cert_unexec,
        regression_ok=False,
    )
    dec_unexec = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        growth_certificate=cert_unexec,
        transformation_contract=contract_unexec,
        now=NOW,
    )
    assert dec_unexec.eligible is False
    assert dec_unexec.status is AssuranceGateStatus.FAILED
    assert REASON_POST_TRAIN_EVALUATION_NOT_EXECUTED in dec_unexec.reasons

    # 5. Regressão crítica pós-treino em R, S, P -> veto absoluto bloqueia promoção
    for bad_vec in (
        VectorV(C=1.0, R=0.94, G=0.99, T=0.99, E=0.99, S=0.99, P=1.0),
        VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=0.98, P=1.0),
        VectorV(C=1.0, R=0.99, G=0.99, T=0.99, E=0.99, S=0.99, P=0.99),
    ):
        ret_reg, ver_reg, _ = evaluate_post_train_competence_retention(
            evaluation_executed=True,
            baseline_eval_digest=_hex64("1"),
            child_eval_digest=fx["f2_verdict"].measurement.digest(),
            vector_v_input=VectorVEvaluationInput(
                candidate=bad_vec,
                baseline=baseline_v,
                executor_id="exec-p2-01",
                evaluator_id="eval-p2-independent-01",
                generalization_gate_passed=True,
                eval_contamination_rate_pct=0.0,
            ),
        )
        assert ret_reg.critical_regression_detected is True
        assert ver_reg is GrowthVerdict.REJECTED
        cert_reg = build_growth_certificate(
            certificate_id="gcert-reg-001",
            transformation_contract_id="tcontract-reg-001",
            parent_model_id="arkhe-seed-parent-v1.0.0",
            child_model_id="arkhe-evolved-neg-v1.1.0",
            growth_result=g_base,
            post_train_retention=ret_reg,
            evaluator_id="eval-p2-independent-01",
            evaluated_at_unix=NOW,
            post_train_verdict=ver_reg,
        )
        contract_reg = _make_contract(
            contract_id="tcontract-reg-001",
            child_id="arkhe-evolved-neg-v1.1.0",
            passport_digest=compute_model_passport_digest(passport_base),
            g_res=g_base,
            cert=cert_reg,
            regression_ok=False,
        )
        dec_reg = gate.evaluate(
            bundle_base,
            expected_weights_sha256=g_base.child_weights_sha256,
            f1_manifest=manifest_valid,
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            model_passport=passport_base,
            growth_certificate=cert_reg,
            transformation_contract=contract_reg,
            now=NOW,
        )
        assert dec_reg.eligible is False
        assert dec_reg.status is AssuranceGateStatus.FAILED
        assert REASON_POST_TRAIN_CRITICAL_REGRESSION in dec_reg.reasons
        assert REASON_GROWTH_CERTIFICATE_NOT_ACCEPTED in dec_reg.reasons

    # 6. INCONCLUSIVE (evidência de seeds insuficiente) -> AssuranceGateStatus.INCONCLUSIVE
    inc_ret, inc_verdict, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest=_hex64("1"),
        child_eval_digest=fx["f2_verdict"].measurement.digest(),
        vector_v_input=VectorVEvaluationInput(
            candidate=candidate_v,
            baseline=baseline_v,
            executor_id="exec-p2-01",
            evaluator_id="eval-p2-independent-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=2,
            min_required_seeds=3,
        ),
    )
    assert inc_verdict is GrowthVerdict.INCONCLUSIVE
    cert_inc = build_growth_certificate(
        certificate_id="gcert-inc-001",
        transformation_contract_id="tcontract-inc-001",
        parent_model_id="arkhe-seed-parent-v1.0.0",
        child_model_id="arkhe-evolved-neg-v1.1.0",
        growth_result=g_base,
        post_train_retention=inc_ret,
        evaluator_id="eval-p2-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=inc_verdict,
    )
    contract_inc = _make_contract(
        contract_id="tcontract-inc-001",
        child_id="arkhe-evolved-neg-v1.1.0",
        passport_digest=compute_model_passport_digest(passport_base),
        g_res=g_base,
        cert=cert_inc,
    )
    assert contract_inc.promotion.decision is TransformationDecision.INCONCLUSIVE
    dec_inc = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        growth_certificate=cert_inc,
        transformation_contract=contract_inc,
        now=NOW,
    )
    assert dec_inc.eligible is False
    assert dec_inc.status is AssuranceGateStatus.INCONCLUSIVE
    assert REASON_GROWTH_CERTIFICATE_INCONCLUSIVE in dec_inc.reasons

    # 7. ARK-M8 (executor_id == evaluator_id) e divergência de digest entre certificado e contrato
    cert_valid = build_growth_certificate(
        certificate_id="gcert-sep-001",
        transformation_contract_id="tcontract-sep-001",
        parent_model_id="arkhe-seed-parent-v1.0.0",
        child_model_id="arkhe-evolved-neg-v1.1.0",
        growth_result=g_base,
        post_train_retention=ok_ret,
        evaluator_id="same-actor-id",
        evaluated_at_unix=NOW,
        post_train_verdict=ok_post_v,
    )
    contract_same_actor = _make_contract(
        contract_id="tcontract-sep-001",
        child_id="arkhe-evolved-neg-v1.1.0",
        passport_digest=compute_model_passport_digest(passport_base),
        g_res=g_base,
        cert=cert_valid,
        executor_id="same-actor-id",
        evaluator_id="same-actor-id",
    )
    assert contract_same_actor.promotion.decision is TransformationDecision.REJECTED
    dec_same_actor = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        growth_certificate=cert_valid,
        transformation_contract=contract_same_actor,
        now=NOW,
    )
    assert dec_same_actor.eligible is False
    assert dec_same_actor.status is AssuranceGateStatus.FAILED
    assert REASON_EVALUATOR_NOT_INDEPENDENT in dec_same_actor.reasons

    # Divergência de digest do GrowthCertificate no TransformationContract
    cert_indep = build_growth_certificate(
        certificate_id="gcert-mismatch-001",
        transformation_contract_id="tcontract-mismatch-001",
        parent_model_id="arkhe-seed-parent-v1.0.0",
        child_model_id="arkhe-evolved-neg-v1.1.0",
        growth_result=g_base,
        post_train_retention=ok_ret,
        evaluator_id="eval-p2-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=ok_post_v,
    )
    cert_indep_digest = compute_growth_certificate_digest(cert_indep)
    contract_mismatch = _make_contract(
        contract_id="tcontract-mismatch-001",
        child_id="arkhe-evolved-neg-v1.1.0",
        passport_digest=compute_model_passport_digest(passport_base),
        g_res=g_base,
        cert=cert_indep,
        cert_digest_override=_hex64("a" if cert_indep_digest[0] != "a" else "b"),
        pass_cert=False,
    )
    dec_mismatch = gate.evaluate(
        bundle_base,
        expected_weights_sha256=g_base.child_weights_sha256,
        f1_manifest=manifest_valid,
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        model_passport=passport_base,
        growth_certificate=cert_indep,
        transformation_contract=contract_mismatch,
        now=NOW,
    )
    assert dec_mismatch.eligible is False
    assert dec_mismatch.status is AssuranceGateStatus.FAILED
    assert REASON_GROWTH_CERTIFICATE_DIGEST_MISMATCH in dec_mismatch.reasons


def test_arch_g2_single_canonical_source_of_truth_and_f2_deprecation_adapter():
    """Teste consumidor ARCH-G2: valida fonte única de verdade no bundle e construção canônica via build_negative_boundary_report()."""
    import dataclasses

    from arkhe_runtime.arch_expressivity_bench import (
        ARCH_G2_CANONICAL_BUNDLE_FIELDS,
        ARCH_G2_DEPRECATED_LEGACY_BUNDLE_FIELDS,
        EXPRESSIVITY_CLASS_NC1,
        PERMUTATION_STATUS_IN_CLASS,
        PERMUTATION_STATUS_OUT_OF_CLASS,
        REASON_ARCH_G2_DIGEST_MISMATCH,
        REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        ArchExpressivityBenchError,
        ArchG2CanonicalEvidence,
        PermutationCompositionSuite,
        adapt_legacy_s5_verdict_to_report,
        build_negative_boundary_report,
        verify_single_arch_g2_bundle_contract,
    )
    from arkhe_runtime.arch_expressivity_bench import (
        NegativeBoundaryCase as CanonicalNegativeBoundaryCase,
    )

    # 1. PretrainingPromotionBundle deve expor apenas uma fonte de verdade ARCH-G2 (sem campos legados duplicados)
    canonical_fields = verify_single_arch_g2_bundle_contract(PretrainingPromotionBundle)
    assert canonical_fields == ARCH_G2_CANONICAL_BUNDLE_FIELDS
    bundle_field_names = {f.name for f in dataclasses.fields(PretrainingPromotionBundle)}
    for legacy_field in ARCH_G2_DEPRECATED_LEGACY_BUNDLE_FIELDS:
        assert legacy_field not in bundle_field_names

    # 2. Contrato canônico unificado a partir de PermutationCompositionReport + NegativeBoundaryBenchmarkReport
    suite = PermutationCompositionSuite(seed=20260401, instances_per_length=4)
    s5_fail_report = suite.evaluate(lambda _seq: (0, 1, 2, 3, 4))
    neg_report = build_negative_boundary_report(
        (
            CanonicalNegativeBoundaryCase(
                problem_class="s5_permutation_composition_L16",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=s5_fail_report.accuracy_by_length[16],
                max_expected_accuracy=0.25,
                confirmed_failure=True,
            ),
        )
    )
    canonical_ev = ArchG2CanonicalEvidence.from_reports(s5_fail_report, neg_report)
    assert canonical_ev.permutation_composition_status == PERMUTATION_STATUS_OUT_OF_CLASS
    assert canonical_ev.permutation_composition_digest == s5_fail_report.report_digest
    assert canonical_ev.negative_boundary_digest == neg_report.report_digest
    assert set(canonical_ev.bundle_fields().keys()) == set(ARCH_G2_CANONICAL_BUNDLE_FIELDS)

    # 3. Adaptador explícito de depreciação para S5PermutationVerdict legado emite DeprecationWarning e compõe com NegativeBoundaryBenchmarkReport canônico
    fx = _make_full_f1_to_f5_fixture()
    with pytest.warns(DeprecationWarning, match="depreciado"):
        perm_report_ooc = adapt_legacy_s5_verdict_to_report(
            fx["f2_verdict"].s5_permutation_verdict,
            out_of_class_declared=fx["f2_verdict"].out_of_class_declared,
        )
    adapted_ooc = ArchG2CanonicalEvidence.from_reports(perm_report_ooc, neg_report)
    assert adapted_ooc.permutation_composition_status == PERMUTATION_STATUS_OUT_OF_CLASS
    assert adapted_ooc.permutation_composition_report is not None
    assert adapted_ooc.negative_boundary_report is not None
    assert (
        adapted_ooc.permutation_composition_digest
        == adapted_ooc.permutation_composition_report.report_digest
    )
    assert (
        adapted_ooc.negative_boundary_digest == adapted_ooc.negative_boundary_report.report_digest
    )

    s5_passed_for_adapter = evaluate_s5_permutation_composition(
        compose_s5_sequence,
        seed=20260401,
        chain_lengths=(4, 8),
        cases_per_length=2,
        out_of_class_declared=False,
    )
    perm_report_passed = adapt_legacy_s5_verdict_to_report(
        s5_passed_for_adapter,
        out_of_class_declared=False,
        emit_warning=False,
    )
    adapted_passed = ArchG2CanonicalEvidence.from_reports(perm_report_passed, neg_report)
    assert adapted_passed.permutation_composition_status == PERMUTATION_STATUS_IN_CLASS
    assert adapted_passed.permutation_composition_report is not None
    assert adapted_passed.negative_boundary_report is not None
    assert (
        adapted_passed.permutation_composition_digest
        == adapted_passed.permutation_composition_report.report_digest
    )
    assert (
        adapted_passed.negative_boundary_digest
        == adapted_passed.negative_boundary_report.report_digest
    )

    # 4. Falha fechada para falha S5 sem OUT_OF_CLASS, digest adulterado ou fronteira negativa vazia
    s5_failed_no_ooc = evaluate_s5_permutation_composition(
        lambda _chain: (0, 1, 2, 3, 4),
        seed=42,
        chain_lengths=(4, 8),
        cases_per_length=2,
        out_of_class_declared=False,
    )
    with pytest.raises(ArchExpressivityBenchError) as exc_ooc:
        adapt_legacy_s5_verdict_to_report(
            s5_failed_no_ooc,
            out_of_class_declared=False,
            emit_warning=False,
        )
    assert exc_ooc.value.reason == REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS

    tampered_s5 = replace(fx["f2_verdict"].s5_permutation_verdict, evidence_digest=_hex64("f"))
    with pytest.raises(ArchExpressivityBenchError) as exc_tamper:
        adapt_legacy_s5_verdict_to_report(tampered_s5, emit_warning=False)
    assert exc_tamper.value.reason == REASON_ARCH_G2_DIGEST_MISMATCH

    with pytest.raises(ArchExpressivityBenchError) as exc_empty:
        build_negative_boundary_report((), require_confirmed_failure=True)
    assert exc_empty.value.reason == REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY


def test_promotion_gate_requires_canonical_negative_boundary_report():
    """Teste consumidor obrigatório (Guardrail #1): valida remoção dos adaptadores legados F2 e exigência fail-closed de NegativeBoundaryBenchmarkReport canônico no PretrainingPromotionGate."""
    import arkhe_runtime.arch_expressivity_bench as arch_bench
    from arkhe_runtime.arch_expressivity_bench import (
        EXPRESSIVITY_CLASS_NC1,
        REASON_ARCH_G2_INVALID_REPORT,
        REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        ArchExpressivityBenchError,
        ArchG2CanonicalEvidence,
        NegativeBoundaryBenchmarkReport,
        PermutationCompositionSuite,
        build_negative_boundary_report,
    )
    from arkhe_runtime.arch_expressivity_bench import (
        NegativeBoundaryCase as CanonicalNegativeBoundaryCase,
    )

    # 1. Adaptadores legados F2 (bypass fail-open max(obs, exp_upper)) removidos do contrato público e do módulo
    for removed_symbol in (
        "adapt_legacy_negative_boundary_cases_to_report",
        "adapt_f2_battery_verdict_to_arch_g2",
    ):
        assert removed_symbol not in arch_bench.__all__
        assert not hasattr(arch_bench, removed_symbol)

    # 2. Construtor canônico rejeita fail-closed observed_accuracy > max_expected_accuracy (sem reescrita max(obs, exp_upper))
    violating_case = CanonicalNegativeBoundaryCase(
        problem_class="s5_permutation_composition:exceeds-upper-bound",
        theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
        observed_accuracy=0.60,
        max_expected_accuracy=0.20,
        confirmed_failure=True,
    )
    with pytest.raises(ArchExpressivityBenchError) as exc_exceeds:
        build_negative_boundary_report((violating_case,), require_confirmed_failure=True)
    assert exc_exceeds.value.reason == REASON_ARCH_G2_INVALID_REPORT

    # 3. Monta fixture real do PretrainingPromotionGate com relatórios canônicos válidos
    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-canonical-neg-boundary",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-canonical-neg-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert f6_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE

    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-f4-canonical-neg-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.40,
        confidence_interval=(1.32, 1.48),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    suite = PermutationCompositionSuite(seed=20260401, instances_per_length=4)
    perm_report = suite.evaluate(compose_s5_sequence)
    canonical_neg_report = build_negative_boundary_report(
        (
            CanonicalNegativeBoundaryCase(
                problem_class="s5_permutation_composition:tc0-negative-boundary",
                theoretical_class_required=EXPRESSIVITY_CLASS_NC1,
                observed_accuracy=0.05,
                max_expected_accuracy=0.20,
                confirmed_failure=True,
            ),
        ),
        require_confirmed_failure=True,
    )
    canonical_ev = ArchG2CanonicalEvidence.from_reports(
        perm_report,
        canonical_neg_report,
        require_confirmed_failure=True,
    )

    bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=f6_decision.decision_digest,
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=canonical_ev.permutation_composition_status,
        permutation_composition_digest=canonical_ev.permutation_composition_digest,
        negative_boundary_digest=canonical_ev.negative_boundary_digest,
        generalization_hypothesis_digest=_hex64("a"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )

    # 4. Formato legado F2 (tupla de agi_eval_protocol.NegativeBoundaryCase) na fronteira do gate -> bloqueado fail-closed
    legacy_cases = (
        build_negative_boundary_case(
            case_id="legacy-f2-case",
            task_family="s5_permutation_composition",
            failure_mode="OUT_OF_CLASS",
            observed_accuracy=0.60,
            expected_upper_bound=0.20,
        ),
    )
    dec_legacy = gate.evaluate(
        bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=perm_report,
        negative_boundary_report=legacy_cases,  # type: ignore[arg-type]
        now=NOW,
    )
    assert dec_legacy.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_legacy.reasons

    # 5. Relatório construído manualmente violando observed_accuracy > max_expected_accuracy -> bloqueado fail-closed no gate
    draft_violating = NegativeBoundaryBenchmarkReport(
        cases=(violating_case,),
        report_digest="0" * 64,
    )
    forged_violating_report = NegativeBoundaryBenchmarkReport(
        cases=(violating_case,),
        report_digest=draft_violating.compute_digest(),
    )
    dec_violating = gate.evaluate(
        replace(bundle, negative_boundary_digest=forged_violating_report.report_digest),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=perm_report,
        negative_boundary_report=forged_violating_report,
        now=NOW,
    )
    assert dec_violating.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_violating.reasons

    # 6. Ausência de negative_boundary_digest no bundle -> bloqueado fail-closed
    dec_missing = gate.evaluate(
        replace(bundle, negative_boundary_digest=None),
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=perm_report,
        now=NOW,
    )
    assert dec_missing.eligible is False
    assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in dec_missing.reasons

    # 7. Controle positivo: NegativeBoundaryBenchmarkReport canônico válido -> aprovado
    dec_ok = gate.assert_eligible(
        bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        permutation_composition_report=perm_report,
        negative_boundary_report=canonical_neg_report,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.global_agi_validated is False


def test_finetuning_promotion_gate_enforces_gen_and_gpai_data_gates_fail_closed() -> None:
    """Teste consumidor obrigatório: evaluate_finetuning()/assert_finetuning_eligible() exigem GEN-G1..G3 e DATA-G1..G3 fail-closed."""
    from arkhe_runtime.experiment_contract import (
        ContaminationFilterSpec,
        FineTuningDatasetManifestF1,
        FineTuningMethod,
        GeneralizationGateReport,
        GeneralizationHypothesis,
        TrainingDataProvenanceRecord,
        VersionedDataCard,
        validate_gpai_training_data_provenance,
    )
    from arkhe_runtime.independent_assurance import (
        REASON_GENERALIZATION_GATE_REJECTED,
        REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH,
        REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION,
        REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
        REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
        REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH,
        REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH,
        FineTuningPromotionBundle,
    )

    gate = PretrainingPromotionGate(min_external_replications=1)
    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-ft-curated-v1",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.0.0",
        hash=_hex64("7"),
        changelog=("v1.0.0: dataset curado de fine-tuning com auditoria anti-contaminação",),
    )
    gpai_summary = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)
    expected_prov_digest = gpai_summary["training_data_provenance_digest"]
    expected_card_digest = gpai_summary["data_card_digest"]

    valid_hypothesis = GeneralizationHypothesis(
        hypothesis_id="gen-hyp-ft-gate-unit-v1",
        experiment_id="arkhe-ft-gate-unit-v1",
        architecture_family="transformer_decoder_only",
        margin_bound=0.18,
        norm_bound=12.5,
        manifold_geometry="low_rank_lora_tangent_subspace",
        manifold_intrinsic_dim=8,
        min_grokking_eval_accuracy=0.85,
        max_ood_degradation=0.10,
        preregistered_at=NOW,
    )
    expected_hyp_digest = valid_hypothesis.canonical_digest()

    f1_manifest = FineTuningDatasetManifestF1(
        dataset_id="arkhe-ft-gate-unit-v1",
        method=FineTuningMethod.QLORA,
        dataset_sha256=_hex64("a"),
        tokenizer_digest=_hex64("b"),
        sample_count=16,
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("1"),
            max_overlap_ratio=0.0,
        ),
        eval_contamination_rate_pct=0.0,
        contaminated_eval_items=0,
        eval_suites_checked=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
        generalization_hypothesis=valid_hypothesis,
    )

    passing_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=expected_hyp_digest,
    )
    failing_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=False,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=False,
        hypothesis_digest=expected_hyp_digest,
        reasons=("grokking_threshold_not_met",),
    )

    valid_bundle = FineTuningPromotionBundle(
        method=FineTuningMethod.QLORA,
        base_model_id="arkhe-base-1b-v1",
        base_model_digest=_hex64("c"),
        tokenizer_digest=_hex64("b"),
        f1_dataset_digest=f1_manifest.canonical_digest(),
        adapter_sha256=_hex64("d"),
        f2_independent_eval_digest=_hex64("e"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        external_replication_count=1,
        ood_metrics={"ood_score": 0.88, "retention_score": 0.97, "ece": 0.02},
        eval_contamination_rate_pct=0.0,
        global_agi_validated=False,
        algorithm_card_digest=_hex64("4"),
        algorithm_id="A22",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("5"),
        generalization_hypothesis_digest=expected_hyp_digest,
        generalization_gate_passed=True,
        training_data_provenance_digest=expected_prov_digest,
        versioned_data_card_digest=expected_card_digest,
    )

    # 1. Ausência de generalization_hypothesis_digest -> rejeitado fail-closed
    dec_no_hyp = gate.evaluate_finetuning(
        replace(valid_bundle, generalization_hypothesis_digest=None),
        now=NOW,
    )
    assert dec_no_hyp.eligible is False
    assert REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION in dec_no_hyp.reasons

    # 2. Divergência de generalization_hypothesis_digest -> rejeitado fail-closed
    dec_bad_hyp = gate.evaluate_finetuning(
        replace(valid_bundle, generalization_hypothesis_digest=_hex64("9")),
        expected_generalization_hypothesis_digest=expected_hyp_digest,
        now=NOW,
    )
    assert dec_bad_hyp.eligible is False
    assert REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH in dec_bad_hyp.reasons

    # 3. generalization_gate_passed=False -> rejeitado fail-closed
    with pytest.raises(PretrainingPromotionError) as exc_gate_false:
        gate.assert_finetuning_eligible(
            replace(valid_bundle, generalization_gate_passed=False),
            now=NOW,
        )
    assert REASON_GENERALIZATION_GATE_REJECTED in exc_gate_false.value.reasons

    # 4. GeneralizationGateReport reprovado -> rejeitado fail-closed
    dec_bad_report = gate.evaluate_finetuning(
        valid_bundle,
        generalization_gate_report=failing_report,
        now=NOW,
    )
    assert dec_bad_report.eligible is False
    assert REASON_GENERALIZATION_GATE_REJECTED in dec_bad_report.reasons

    # 5. Ausência ou divergência de training_data_provenance_digest -> rejeitado fail-closed
    dec_no_prov = gate.evaluate_finetuning(
        replace(valid_bundle, training_data_provenance_digest=None),
        now=NOW,
    )
    assert dec_no_prov.eligible is False
    assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in dec_no_prov.reasons

    dec_bad_prov = gate.evaluate_finetuning(
        replace(valid_bundle, training_data_provenance_digest=_hex64("8")),
        expected_training_data_provenance_digest=expected_prov_digest,
        now=NOW,
    )
    assert dec_bad_prov.eligible is False
    assert REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH in dec_bad_prov.reasons

    # 6. Ausência ou divergência de versioned_data_card_digest -> rejeitado fail-closed
    dec_no_card = gate.evaluate_finetuning(
        replace(valid_bundle, versioned_data_card_digest=None),
        now=NOW,
    )
    assert dec_no_card.eligible is False
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in dec_no_card.reasons

    dec_bad_card = gate.evaluate_finetuning(
        replace(valid_bundle, versioned_data_card_digest=_hex64("6")),
        expected_versioned_data_card_digest=expected_card_digest,
        now=NOW,
    )
    assert dec_bad_card.eligible is False
    assert REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH in dec_bad_card.reasons

    # 7. Digests DATA-G1..G3 divergentes contra o manifesto F1 -> rejeitado fail-closed
    dec_f1_mismatch = gate.evaluate_finetuning(
        replace(
            valid_bundle,
            training_data_provenance_digest=_hex64("f"),
            versioned_data_card_digest=_hex64("f"),
        ),
        f1_finetune_dataset_manifest=f1_manifest,
        now=NOW,
    )
    assert dec_f1_mismatch.eligible is False
    assert REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH in dec_f1_mismatch.reasons
    assert REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH in dec_f1_mismatch.reasons

    # 8. Manifesto F1 sem proveniência ou sem VersionedDataCard -> rejeitado fail-closed
    with pytest.raises(PretrainingPromotionError) as exc_f1_no_prov:
        gate.assert_finetuning_eligible(
            valid_bundle,
            f1_finetune_dataset_manifest=replace(f1_manifest, training_data_provenance=()),
            now=NOW,
        )
    assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in exc_f1_no_prov.value.reasons

    with pytest.raises(PretrainingPromotionError) as exc_f1_no_card:
        gate.assert_finetuning_eligible(
            valid_bundle,
            f1_finetune_dataset_manifest=replace(f1_manifest, versioned_data_card=None),
            now=NOW,
        )
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in exc_f1_no_card.value.reasons

    # 9. Controle positivo: todos os digests e gate GEN/DATA íntegros -> elegível
    dec_ok = gate.assert_finetuning_eligible(
        valid_bundle,
        f1_finetune_dataset_manifest=f1_manifest,
        expected_generalization_hypothesis_digest=expected_hyp_digest,
        generalization_gate_report=passing_report,
        expected_training_data_provenance_digest=expected_prov_digest,
        expected_versioned_data_card_digest=expected_card_digest,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False


def test_pretraining_promotion_gate_rejects_missing_or_empty_permutation_status_across_classes() -> (
    None
):
    """Teste consumidor ARCH-G2: rejeita fail-closed permutation_composition_status=None/vazio em NC1, HYBRID_EXPLICIT_STATE e TC0."""
    from arkhe_runtime.arch_expressivity_bench import (
        ARCH_G2_REQUIRED_LENGTHS,
        EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE,
        EXPRESSIVITY_CLASS_NC1,
        EXPRESSIVITY_CLASS_TC0,
        EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
        PERMUTATION_STATUS_IN_CLASS,
        REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
        REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
        PermutationCompositionSuite,
        compose_s5_sequence,
    )

    gate = PretrainingPromotionGate(min_external_replications=1)
    weights_sha256 = _hex64("7")

    suite = PermutationCompositionSuite(
        seed=2026,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        instances_per_length=8,
        threshold=0.95,
    )
    s5_pass_report = suite.evaluate(compose_s5_sequence)
    assert s5_pass_report.passed is True
    assert s5_pass_report.declared_status == PERMUTATION_STATUS_IN_CLASS

    base_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("a"),
        isoflop_forecast_id="isoflop-fc-arch-g2-status-fail-closed",
        f2_independent_eval_digest=_hex64("b"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("c"),
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("d"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("e"),
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        permutation_composition_digest=s5_pass_report.report_digest,
        negative_boundary_digest=_hex64("9"),
        generalization_hypothesis_digest=_hex64("8"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("3"),
        versioned_data_card_digest=_hex64("4"),
        global_agi_validated=False,
    )

    # 1. NC1 e HYBRID_EXPLICIT_STATE sem permutation_composition_report e com status=None/vazio -> rejeitado fail-closed
    for expr_class, uses_tools in (
        (EXPRESSIVITY_CLASS_NC1, False),
        (EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE, True),
    ):
        for missing_status in (None, "", "   "):
            bundle_missing = replace(
                base_bundle,
                expressivity_class=expr_class,
                uses_external_tools=uses_tools,
                permutation_composition_status=missing_status,
            )
            decision = gate.evaluate(
                bundle_missing,
                expected_weights_sha256=weights_sha256,
                now=NOW,
            )
            assert decision.eligible is False
            assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in decision.reasons
            assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in decision.reasons

            with pytest.raises(PretrainingPromotionError) as exc_missing:
                gate.enforce(
                    bundle_missing,
                    expected_weights_sha256=weights_sha256,
                    now=NOW,
                )
            assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in exc_missing.value.reasons
            assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in exc_missing.value.reasons

        # Mesmo quando permutation_composition_report aprovado é anexado, status=None continua rejeitado fail-closed
        bundle_none_with_report = replace(
            base_bundle,
            expressivity_class=expr_class,
            uses_external_tools=uses_tools,
            permutation_composition_status=None,
        )
        decision_with_report = gate.evaluate(
            bundle_none_with_report,
            expected_weights_sha256=weights_sha256,
            permutation_composition_report=s5_pass_report,
            now=NOW,
        )
        assert decision_with_report.eligible is False
        assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in decision_with_report.reasons
        assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in decision_with_report.reasons

        # Controle positivo: status explícito IN_CLASS aprovado
        bundle_valid = replace(
            base_bundle,
            expressivity_class=expr_class,
            uses_external_tools=uses_tools,
            permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        )
        decision_ok = gate.evaluate(
            bundle_valid,
            expected_weights_sha256=weights_sha256,
            permutation_composition_report=s5_pass_report,
            now=NOW,
        )
        assert decision_ok.eligible is True
        assert decision_ok.global_agi_validated is False

    # 2. TC0 e TC0_SSM_LINEAR com status=None também registram ausência de evidência negativa + inconsistência ARCH-G2
    for tc0_class in (EXPRESSIVITY_CLASS_TC0, EXPRESSIVITY_CLASS_TC0_SSM_LINEAR):
        tc0_missing = replace(
            base_bundle,
            expressivity_class=tc0_class,
            uses_external_tools=False,
            permutation_composition_status=None,
        )
        dec_tc0 = gate.evaluate(
            tc0_missing,
            expected_weights_sha256=weights_sha256,
            now=NOW,
        )
        assert dec_tc0.eligible is False
        assert REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE in dec_tc0.reasons
        assert REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS in dec_tc0.reasons


def test_arch_g2_blocks_low_threshold_duplicate_lengths_extra_acc_keys_nc1_unconfirmed_and_duplicate_problem_class() -> (
    None
):
    """Testes consumidores fail-first ARCH-G2: bloqueia bypasses fail-open em threshold, lengths/chaves extras, NC1 sem falha confirmada e problem_class duplicado."""
    from arkhe_runtime.arch_expressivity_bench import (
        ARCH_G2_MIN_THRESHOLD,
        ARCH_G2_REQUIRED_LENGTHS,
        EXPRESSIVITY_CLASS_NC1,
        PERMUTATION_STATUS_IN_CLASS,
        REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
        REASON_ARCH_G2_INVALID_REPORT,
        ArchExpressivityBenchError,
        NegativeBoundaryBenchmarkReport,
        NegativeBoundaryCase,
        PermutationCompositionReport,
        PermutationCompositionSuite,
        build_negative_boundary_report,
        compose_s5_sequence,
    )

    assert ARCH_G2_MIN_THRESHOLD == 0.5

    gate = PretrainingPromotionGate(min_external_replications=1)
    weights_sha256 = _hex64("7")

    suite = PermutationCompositionSuite(
        seed=20260412,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        instances_per_length=8,
        threshold=0.95,
    )
    valid_s5_report = suite.evaluate(compose_s5_sequence)
    assert valid_s5_report.passed is True

    valid_neg_report = build_negative_boundary_report(
        (
            NegativeBoundaryCase(
                problem_class="unbounded_halting_oracle",
                theoretical_class_required="UNDECIDABLE",
                observed_accuracy=0.0,
                max_expected_accuracy=0.1,
                confirmed_failure=True,
            ),
        ),
        require_confirmed_failure=True,
    )

    base_nc1_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("a"),
        isoflop_forecast_id="isoflop-fc-arch-g2-hardening",
        f2_independent_eval_digest=_hex64("b"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("c"),
        shard_report_digest=_hex64("5"),
        mup_evidence_digest=_hex64("6"),
        tokenizer_digest=_hex64("1"),
        algorithm_card_digest=_hex64("d"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("e"),
        expressivity_class=EXPRESSIVITY_CLASS_NC1,
        permutation_composition_status=PERMUTATION_STATUS_IN_CLASS,
        permutation_composition_digest=valid_s5_report.report_digest,
        negative_boundary_digest=valid_neg_report.report_digest,
        generalization_hypothesis_digest=_hex64("8"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("3"),
        versioned_data_card_digest=_hex64("4"),
        global_agi_validated=False,
    )

    # Controle positivo: NC1 válido com threshold >= ARCH_G2_MIN_THRESHOLD e fronteira negativa confirmada
    dec_ok = gate.evaluate(
        base_nc1_bundle,
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=valid_s5_report,
        negative_boundary_report=valid_neg_report,
        now=NOW,
    )
    assert dec_ok.eligible is True

    # 1. Bypass de threshold < ARCH_G2_MIN_THRESHOLD (ex.: threshold=0.0001, acc=0.001)
    with pytest.raises(ArchExpressivityBenchError) as exc_suite_low_threshold:
        PermutationCompositionSuite(seed=20260412, threshold=0.0001)
    assert exc_suite_low_threshold.value.reason == REASON_ARCH_G2_INVALID_REPORT

    low_threshold_draft = PermutationCompositionReport(
        seed=20260412,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        accuracy_by_length={length: 0.001 for length in ARCH_G2_REQUIRED_LENGTHS},
        threshold=0.0001,
        passed=True,
        declared_status=PERMUTATION_STATUS_IN_CLASS,
        report_digest="0" * 64,
    )
    low_threshold_report = replace(
        low_threshold_draft,
        report_digest=low_threshold_draft.compute_digest(),
    )
    dec_low_threshold = gate.evaluate(
        replace(
            base_nc1_bundle,
            permutation_composition_digest=low_threshold_report.report_digest,
        ),
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=low_threshold_report,
        negative_boundary_report=valid_neg_report,
        now=NOW,
    )
    assert dec_low_threshold.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_low_threshold.reasons

    # 2a. Bypass de lengths duplicados em PermutationCompositionReport
    dup_lengths_draft = PermutationCompositionReport(
        seed=20260412,
        lengths=(4, 4, 8, 16, 32),
        accuracy_by_length={4: 1.0, 8: 1.0, 16: 1.0, 32: 1.0},
        threshold=0.95,
        passed=True,
        declared_status=PERMUTATION_STATUS_IN_CLASS,
        report_digest="0" * 64,
    )
    dup_lengths_report = replace(
        dup_lengths_draft,
        report_digest=dup_lengths_draft.compute_digest(),
    )
    dec_dup_lengths = gate.evaluate(
        replace(
            base_nc1_bundle,
            permutation_composition_digest=dup_lengths_report.report_digest,
        ),
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=dup_lengths_report,
        negative_boundary_report=valid_neg_report,
        now=NOW,
    )
    assert dec_dup_lengths.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_dup_lengths.reasons

    # 2b. Bypass de chave extra reprovada em accuracy_by_length (L=64: 0.0 fora de lengths)
    extra_key_draft = PermutationCompositionReport(
        seed=20260412,
        lengths=ARCH_G2_REQUIRED_LENGTHS,
        accuracy_by_length={4: 1.0, 8: 1.0, 16: 1.0, 32: 1.0, 64: 0.0},
        threshold=0.95,
        passed=True,
        declared_status=PERMUTATION_STATUS_IN_CLASS,
        report_digest="0" * 64,
    )
    extra_key_report = replace(
        extra_key_draft,
        report_digest=extra_key_draft.compute_digest(),
    )
    dec_extra_key = gate.evaluate(
        replace(
            base_nc1_bundle,
            permutation_composition_digest=extra_key_report.report_digest,
        ),
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=extra_key_report,
        negative_boundary_report=valid_neg_report,
        now=NOW,
    )
    assert dec_extra_key.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_extra_key.reasons

    # 3. Bypass NC1 com NegativeBoundaryBenchmarkReport sem nenhum caso confirmed_failure=True
    nc1_unconfirmed_draft = NegativeBoundaryBenchmarkReport(
        cases=(
            NegativeBoundaryCase(
                problem_class="unbounded_halting_oracle",
                theoretical_class_required="UNDECIDABLE",
                observed_accuracy=0.99,
                max_expected_accuracy=0.1,
                confirmed_failure=False,
            ),
        ),
        report_digest="0" * 64,
    )
    nc1_unconfirmed_report = replace(
        nc1_unconfirmed_draft,
        report_digest=nc1_unconfirmed_draft.compute_digest(),
    )
    dec_nc1_unconfirmed = gate.evaluate(
        replace(
            base_nc1_bundle,
            negative_boundary_digest=nc1_unconfirmed_report.report_digest,
        ),
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=valid_s5_report,
        negative_boundary_report=nc1_unconfirmed_report,
        now=NOW,
    )
    assert dec_nc1_unconfirmed.eligible is False
    assert REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY in dec_nc1_unconfirmed.reasons

    # 4. Bypass de problem_class duplicado (normalizado com .strip().lower())
    dup_problem_draft = NegativeBoundaryBenchmarkReport(
        cases=(
            NegativeBoundaryCase(
                problem_class="Unbounded_Halting_Oracle",
                theoretical_class_required="UNDECIDABLE",
                observed_accuracy=0.0,
                max_expected_accuracy=0.1,
                confirmed_failure=True,
            ),
            NegativeBoundaryCase(
                problem_class="  unbounded_halting_oracle  ",
                theoretical_class_required="UNDECIDABLE",
                observed_accuracy=0.0,
                max_expected_accuracy=0.1,
                confirmed_failure=True,
            ),
        ),
        report_digest="0" * 64,
    )
    dup_problem_report = replace(
        dup_problem_draft,
        report_digest=dup_problem_draft.compute_digest(),
    )
    dec_dup_problem = gate.evaluate(
        replace(
            base_nc1_bundle,
            negative_boundary_digest=dup_problem_report.report_digest,
        ),
        expected_weights_sha256=weights_sha256,
        permutation_composition_report=valid_s5_report,
        negative_boundary_report=dup_problem_report,
        now=NOW,
    )
    assert dec_dup_problem.eligible is False
    assert REASON_ARCH_G2_INVALID_REPORT in dec_dup_problem.reasons


def test_arch_g1_digest_canonical_rejects_mutated_scratchpad_or_external_capabilities() -> None:
    """Teste consumidor ARCH-G1: mutação de scratchpad ou external_capabilities invalida arch_g1_digest no Gate e ModelRegistry."""
    import hashlib

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaGateId,
        AacaGateVerdict,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.agi_eval_protocol import GeneralizationGateReport
    from arkhe_runtime.arch_expressivity_contract import (
        compute_arch_g1_digest as compute_canonical_arch_g1_digest,
    )
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        AibomDocument,
        ModelArtifactManifest,
        ModelRegistryLifecycleError,
        NegativeBenchmarkReport,
        PretrainingArchitectureMetadata,
        QatProfileMetadata,
        sign_model_artifact_manifest,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        REASON_ARCH_G1_DIGEST_MISMATCH,
        REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
        ExpressivityClass,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry

    eval_priv, eval_pub = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    gate = PretrainingPromotionGate(min_external_replications=1)
    registry = PretrainingModelRegistry(key_registry=key_registry, promotion_gate=gate)

    weights_bytes = b"ARKHE_WEIGHTS_V1_ARCH_G1_SCRATCHPAD_CAPS_TEST"
    weights_sha256 = hashlib.sha256(weights_bytes).hexdigest()
    shard_digest = _hex64("5")
    mup_digest = _hex64("6")
    tokenizer_digest = _hex64("1")
    gen_hyp_digest = _hex64("8")
    valid_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=gen_hyp_digest,
    )

    def _make_manifest(
        *,
        model_id: str,
        expressivity_class: str,
        architecture_family: str = "hybrid_tool_transformer",
        uses_external_tools: bool = True,
        uses_external_memory: bool = False,
        uses_explicit_state_scratchpad: bool = True,
        external_capabilities: tuple[str, ...] = ("python_repl", "wormgraph_memory"),
    ) -> ModelArtifactManifest:
        return ModelArtifactManifest(
            model_id=model_id,
            model_version="v1.0.0-arch-g1-caps",
            scale_tier="10M",
            architecture=PretrainingArchitectureMetadata(
                attention_type="GQA",
                qk_norm=True,
                rope_enabled=True,
                rope_theta=10_000.0,
                d_model=256,
                n_layers=4,
                n_heads=8,
                n_kv_heads=2,
                ffn_hidden_dim=768,
                vocab_size=32_000,
                max_seq_len=1024,
                total_params=10_000_000,
                active_params=10_000_000,
                mup_enabled=True,
                expressivity_class=expressivity_class,
                architecture_family=architecture_family,
                uses_external_tools=uses_external_tools,
                uses_external_memory=uses_external_memory,
                uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
                external_capabilities=external_capabilities,
            ),
            qat_profile=QatProfileMetadata(
                scheme="1.58-bit/BitLLM",
                weight_bits=1.58,
                quantization_levels=(-1, 0, 1),
                absmean_scaling=True,
                quantized_layer_count=4,
                quantized_params=8_000_000,
                export_digest=_hex64("b"),
            ),
            weights_sha256=weights_sha256,
            dataset_manifest_blake3=_hex64("a"),
            mup_coordinate_digest=mup_digest,
            shard_report_digest=shard_digest,
            arch_contract_digest=_hex64("e"),
            tokenizer_digest=tokenizer_digest,
            seed=42,
            expressivity_class=expressivity_class,
        )

    # 1. Híbrido disfarçado via scratchpad ou external_capabilities sob TC0 -> bloqueado no pin
    disguised_scratchpad = _make_manifest(
        model_id="arkhe-arch-g1-disguised-scratchpad",
        expressivity_class=ExpressivityClass.TC0.value,
        architecture_family="dense_transformer",
        uses_external_tools=False,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=(),
    )
    with pytest.raises(ModelRegistryLifecycleError) as exc_pin_scratchpad:
        registry.pin(
            disguised_scratchpad,
            actor_id="arch-g1-auditor",
            weights_bytes=weights_bytes,
            now=NOW,
        )
    assert exc_pin_scratchpad.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    # 2. Manifesto híbrido válido com scratchpad=True e external_capabilities -> pinado com digest canônico
    hybrid_manifest = sign_model_artifact_manifest(
        _make_manifest(
            model_id="arkhe-arch-g1-hybrid-scratchpad-10m",
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
            architecture_family="hybrid_tool_transformer",
            uses_external_tools=True,
            uses_external_memory=False,
            uses_explicit_state_scratchpad=True,
            external_capabilities=("python_repl", "wormgraph_memory"),
        ),
        private_key_hex=eval_priv,
        signer_id="arch-g1-signer",
        signed_at=NOW - 10,
    )
    expected_digest = compute_canonical_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "wormgraph_memory"),
    )
    assert hybrid_manifest.architecture.arch_g1_digest() == expected_digest
    registry.pin(hybrid_manifest, actor_id="arch-g1-auditor", weights_bytes=weights_bytes, now=NOW)

    card_a21 = replace(
        build_canonical_competence_graph().card_by_id("A21"),
        evidence_digests=(_hex64("c"),),
    )
    dep_graph = DependencyGraph(
        model_digest=_hex64("a"),
        code_digest=_hex64("b"),
        prompt_config_digest=_hex64("c"),
        dataset_seed_digest=_hex64("d"),
        environment_digest=_hex64("e"),
        evaluator_digest=_hex64("f"),
    )
    signed_ag8 = sign_gate_evidence(
        evidence_id="ev-arch-g1-caps-ag8",
        algorithm_id="A21",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_graph.root_digest(),
        artifact_digest=_hex64("c"),
        metrics={"ood_score": 0.86, "ece": 0.03},
        evaluated_at=NOW - 5,
        expires_at=NOW + 3600,
        evaluator_id="eval-arch-g1",
        executor_id="exec-arch-g1",
        evaluator_private_key_hex=eval_priv,
    )
    gate_evidence_bundle = GateEvidenceBundle(
        algorithm_id="A21",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G8: signed_ag8},
    )
    derived = derive_epistemic_state(
        gate_evidence_bundle,
        key_registry=key_registry,
        now=NOW,
        required_gates=(AacaGateId.A_G8,),
    )
    valid_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=hybrid_manifest.model_id,
                hf_commit_sha="1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
                weights_sha256=weights_sha256,
                policy_epoch=3,
                safety_plane_epoch=5,
                signature_ref="sig:ed25519:arch-g1-caps-aibom",
            ),
        ),
        v0_formal_anchor_digest=_hex64("9"),
        signature_ref="sig:ed25519:arch-g1-caps-aibom",
    )
    valid_negative_benchmark = NegativeBenchmarkReport(
        benchmark_id="neg-bench-arch-g1-caps-s5-v1",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.94,
        chance_baseline=0.0083,
        claims_permutation_composition=True,
        has_explicit_external_state=True,
        unresolved_failure_modes=("external_tool_latency_budget_exceeded_at_seq_len_4096",),
    )
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("2"),
        isoflop_forecast_id="isoflop-fc-arch-g1-caps-001",
        f2_independent_eval_digest=_hex64("3"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.86, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("d"),
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest=tokenizer_digest,
        algorithm_card_digest=card_a21.canonical_digest(),
        algorithm_id="A21",
        derived_epistemic_state=derived.epistemic_state.value,
        epistemic_derivation_digest=derived.derivation_digest,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "wormgraph_memory"),
        arch_g1_digest=expected_digest,
        permutation_composition_status="IN_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=gen_hyp_digest,
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("5"),
        versioned_data_card_digest=_hex64("6"),
        global_agi_validated=False,
    )

    # 3. Mutação de uses_explicit_state_scratchpad mantendo arch_g1_digest -> rejeitada no Gate e no Registry
    mutated_scratchpad_bundle = replace(valid_bundle, uses_explicit_state_scratchpad=False)
    with pytest.raises(PretrainingPromotionError) as exc_gate_scratchpad:
        gate.assert_eligible(
            mutated_scratchpad_bundle,
            expected_weights_sha256=weights_sha256,
            expected_arch_g1_digest=expected_digest,
            now=NOW,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in exc_gate_scratchpad.value.reasons

    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_scratchpad:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=mutated_scratchpad_bundle,
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card_a21,
            gate_evidence_bundle=gate_evidence_bundle,
            negative_benchmark_report=valid_negative_benchmark,
            generalization_gate_report=valid_gen_report,
            now=NOW,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in (
        exc_reg_scratchpad.value.reason,
        *exc_reg_scratchpad.value.reasons,
    )

    # 4. Mutação de external_capabilities mantendo arch_g1_digest -> rejeitada no Gate e no Registry
    mutated_caps_bundle = replace(
        valid_bundle,
        external_capabilities=("python_repl", "bash_exec"),
    )
    with pytest.raises(PretrainingPromotionError) as exc_gate_caps:
        gate.assert_eligible(
            mutated_caps_bundle,
            expected_weights_sha256=weights_sha256,
            expected_arch_g1_digest=expected_digest,
            now=NOW,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in exc_gate_caps.value.reasons

    with pytest.raises(ModelRegistryLifecycleError) as exc_reg_caps:
        registry.promote(
            hybrid_manifest.model_id,
            promotion_bundle=mutated_caps_bundle,
            actor_id="arch-g1-promoter",
            weights_bytes=weights_bytes,
            aibom_document=valid_aibom,
            algorithm_card=card_a21,
            gate_evidence_bundle=gate_evidence_bundle,
            negative_benchmark_report=valid_negative_benchmark,
            generalization_gate_report=valid_gen_report,
            now=NOW,
        )
    assert REASON_ARCH_G1_DIGEST_MISMATCH in (
        exc_reg_caps.value.reason,
        *exc_reg_caps.value.reasons,
    )

    # 5. Controle positivo: bundle íntegro com scratchpad e external_capabilities idênticos passa no Gate e Registry
    gate_ok = gate.assert_eligible(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        expected_arch_g1_digest=expected_digest,
        now=NOW,
    )
    assert gate_ok.eligible is True
    assert gate_ok.global_agi_validated is False

    promo_ok = registry.promote(
        hybrid_manifest.model_id,
        promotion_bundle=valid_bundle,
        actor_id="arch-g1-promoter",
        weights_bytes=weights_bytes,
        aibom_document=valid_aibom,
        algorithm_card=card_a21,
        gate_evidence_bundle=gate_evidence_bundle,
        negative_benchmark_report=valid_negative_benchmark,
        generalization_gate_report=valid_gen_report,
        now=NOW,
    )
    assert promo_ok.expressivity_class == ExpressivityClass.HYBRID_EXPLICIT_STATE.value
    assert promo_ok.global_agi_validated is False


def test_pretraining_promotion_gate_rejects_missing_data_g1_g3_digests_without_expected_args() -> (
    None
):
    """Teste consumidor negativo: PretrainingPromotionGate bloqueia DATA-G1..G3 ausentes mesmo sem expected_*."""
    from dataclasses import replace

    from arkhe_runtime.independent_assurance import (
        REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION,
        REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION,
    )

    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=_hex64("1"),
        isoflop_forecast_id="isoflop-fc-data-g-unconditional-001",
        f2_independent_eval_digest=_hex64("2"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.86, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=_hex64("3"),
        shard_report_digest=_hex64("4"),
        mup_evidence_digest=_hex64("5"),
        tokenizer_digest=_hex64("6"),
        algorithm_card_digest=_hex64("a"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("b"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("c"),
        negative_boundary_digest=_hex64("d"),
        generalization_hypothesis_digest=_hex64("8"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("e"),
        versioned_data_card_digest=_hex64("f"),
        global_agi_validated=False,
    )

    # 1. Ambos os digests DATA-G1..G3 ausentes sem expected_* -> bloqueado fail-closed
    bundle_missing_both = replace(
        valid_bundle,
        training_data_provenance_digest=None,
        versioned_data_card_digest=None,
    )
    dec_missing_both = gate.evaluate(
        bundle_missing_both,
        expected_weights_sha256=weights_sha256,
        now=NOW,
    )
    assert dec_missing_both.eligible is False
    assert dec_missing_both.status is AssuranceGateStatus.FAILED
    assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in dec_missing_both.reasons
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in dec_missing_both.reasons
    with pytest.raises(PretrainingPromotionError) as exc_missing_both:
        gate.assert_eligible(
            bundle_missing_both,
            expected_weights_sha256=weights_sha256,
            now=NOW,
        )
    assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in exc_missing_both.value.reasons
    assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in exc_missing_both.value.reasons

    # 2. Apenas training_data_provenance_digest ausente ou zerado -> bloqueado fail-closed
    for bad_prov in (None, "0" * 64):
        dec_no_prov = gate.evaluate(
            replace(valid_bundle, training_data_provenance_digest=bad_prov),
            expected_weights_sha256=weights_sha256,
            now=NOW,
        )
        assert dec_no_prov.eligible is False
        assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION in dec_no_prov.reasons
        assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION not in dec_no_prov.reasons

    # 3. Apenas versioned_data_card_digest ausente ou zerado -> bloqueado fail-closed
    for bad_card in (None, "0" * 64):
        dec_no_card = gate.evaluate(
            replace(valid_bundle, versioned_data_card_digest=bad_card),
            expected_weights_sha256=weights_sha256,
            now=NOW,
        )
        assert dec_no_card.eligible is False
        assert REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION in dec_no_card.reasons
        assert REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION not in dec_no_card.reasons

    # 4. Controle positivo: digests DATA-G1..G3 presentes -> elegível mesmo sem expected_*
    dec_ok = gate.assert_eligible(
        valid_bundle,
        expected_weights_sha256=weights_sha256,
        now=NOW,
    )
    assert dec_ok.eligible is True
    assert dec_ok.status is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert dec_ok.global_agi_validated is False


def test_verify_patchwork_level4_accepts_receipts_manifest_and_aaca_bundles(tmp_path) -> None:
    """Consumidor CLI: export-patchwork e verify-patchwork-level4 carregam --receipts-manifest e --aaca-bundles."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.aaca_gates import (
        AacaGateId,
        AacaGateVerdict,
        CalibrationEvidence,
        GateEvidenceBundle,
        sign_gate_evidence,
    )
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.independent_assurance import (
        deserialize_blind_replication_package,
        serialize_blind_replication_attestation,
    )
    from arkhe_runtime.patchwork_audit import (
        _DEFAULT_AACA_DERIVATION_TIMESTAMP,
        ExecutionEvidenceReceipt,
        PatchworkEvidenceManifest,
        build_default_execution_receipts,
        verify_patchwork_scorecard_gate,
    )

    runtime_root = Path(__file__).resolve().parents[1]
    repo_root = Path(__file__).resolve().parents[3]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    aaca_ts = _DEFAULT_AACA_DERIVATION_TIMESTAMP
    default_receipts = build_default_execution_receipts()
    baseline_scorecard = verify_patchwork_scorecard_gate(
        repo_root,
        execution_receipts=default_receipts,
    )
    d4_receipt = ExecutionEvidenceReceipt(
        suite_command="pytest -q cognition/arkhe-runtime/tests/test_continual_sample_efficiency.py",
        git_commit="0f173f624",
        passed_tests=tuple(
            f"{ref.test_path}::{ref.test_name}" for ref in baseline_scorecard.items["D4"].evidence
        ),
        failed_tests=(),
        multi_seed=True,
        cross_domain=True,
    )
    receipts_with_d4 = (*default_receipts, d4_receipt)

    eval_priv, eval_pub = generate_evaluator_keypair()
    aaca_registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    dep_graph_d4 = DependencyGraph(
        model_digest="a" * 64,
        code_digest="b" * 64,
        prompt_config_digest="c" * 64,
        dataset_seed_digest="d" * 64,
        environment_digest="e" * 64,
        evaluator_digest="f" * 64,
    )
    dep_root_d4 = dep_graph_d4.root_digest()
    signed_d4_gate = sign_gate_evidence(
        evidence_id="ev-cli-patchwork-d4-ag5",
        algorithm_id="A12",
        gate_id=AacaGateId.A_G5,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root_d4,
        artifact_digest="1" * 64,
        metrics={"ece": 0.03, "conformal_coverage": 0.94},
        evaluated_at=aaca_ts - 60,
        expires_at=aaca_ts + 3600,
        evaluator_id="eval-cli-aaca-d4",
        executor_id="exec-cli-aaca-d4",
        evaluator_private_key_hex=eval_priv,
    )
    d4_bundle = GateEvidenceBundle(
        algorithm_id="A12",
        dependency_graph=dep_graph_d4,
        gate_evidences={AacaGateId.A_G5: signed_d4_gate},
        calibration=CalibrationEvidence(
            ece=0.03,
            max_ece=0.05,
            conformal_coverage=0.94,
            min_conformal_coverage=0.90,
            under_shift=True,
            dependency_root_digest=dep_root_d4,
            artifact_digest="2" * 64,
        ),
    )

    manifest = PatchworkEvidenceManifest(
        receipts=receipts_with_d4,
        aaca_bundles_by_item={"D4": (d4_bundle, aaca_registry)},
        derivation_timestamp=aaca_ts,
    )
    expected_scorecard = verify_patchwork_scorecard_gate(repo_root, evidence_manifest=manifest)
    assert expected_scorecard.scorecard_digest != baseline_scorecard.scorecard_digest
    assert expected_scorecard.items["D4"].level == 3

    manifest_dict = manifest.to_dict()
    manifest_file = Path(tmp_path) / "patchwork_manifest.json"
    manifest_file.write_text(json.dumps(manifest_dict, sort_keys=True), encoding="utf-8")

    receipts_file = Path(tmp_path) / "execution_receipts.json"
    receipts_file.write_text(
        json.dumps([r.to_dict() for r in receipts_with_d4], sort_keys=True),
        encoding="utf-8",
    )
    bundles_file = Path(tmp_path) / "aaca_bundles.json"
    bundles_file.write_text(
        json.dumps(manifest_dict["aaca_bundles_by_item"], sort_keys=True),
        encoding="utf-8",
    )

    # 1. export-patchwork com --receipts-manifest ancora no scorecard_digest promovido
    pkg_manifest_file = Path(tmp_path) / "pkg_manifest.json"
    exp_manifest = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--receipts-manifest",
            str(manifest_file),
            "--output",
            str(pkg_manifest_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_manifest.returncode == 0, exp_manifest.stdout + exp_manifest.stderr
    exp_manifest_out = json.loads(exp_manifest.stdout)
    assert exp_manifest_out["exported"] is True
    assert exp_manifest_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert exp_manifest_out["global_agi_validated"] is False

    # 2. export-patchwork com --execution-receipts + --aaca-bundles produz pacote idêntico
    pkg_split_file = Path(tmp_path) / "pkg_split.json"
    exp_split = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--execution-receipts",
            str(receipts_file),
            "--aaca-bundles",
            str(bundles_file),
            "--output",
            str(pkg_split_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_split.returncode == 0, exp_split.stdout + exp_split.stderr
    assert pkg_manifest_file.read_bytes() == pkg_split_file.read_bytes()

    exported_pkg = deserialize_blind_replication_package(pkg_manifest_file.read_bytes())

    ext_priv, ext_pub = generate_evaluator_keypair()
    ext_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="external-patchwork-manifest-auditor-01",
        organization="Instituto Externo Independente Manifesto",
        credential_id="ext-cred-manifest-01",
        process_id="ext-proc-manifest-01",
        pubkey_hex=ext_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    att = sign_blind_replication_attestation(
        replication_id="rep-patchwork-manifest-001",
        evaluator=ext_evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=expected_scorecard.scorecard_digest,
        replicated_artifact_digest=exported_pkg.manifest_digest,
        replicated_dependency_root_digest=exported_pkg.dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.84, "ece": 0.03},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=ext_priv,
    )
    att_file = Path(tmp_path) / "att_manifest.json"
    att_file.write_text(
        json.dumps(serialize_blind_replication_attestation(att), sort_keys=True),
        encoding="utf-8",
    )

    # 3. verify-patchwork-level4 SEM --receipts-manifest falha com mismatch de digest
    verify_without_manifest = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_manifest_file),
            "--repo-root",
            str(repo_root),
            "--attestation",
            str(att_file),
            "--external-pubkey",
            ext_pub,
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verify_without_manifest.returncode != 0
    without_out = json.loads(verify_without_manifest.stdout)
    assert without_out["passed"] is False
    assert "patchwork_scorecard_digest_mismatch" in without_out["reasons"]

    # 4. verify-patchwork-level4 COM --receipts-manifest passa reconciliação
    verify_with_manifest = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_manifest_file),
            "--repo-root",
            str(repo_root),
            "--receipts-manifest",
            str(manifest_file),
            "--attestation",
            str(att_file),
            "--external-pubkey",
            ext_pub,
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verify_with_manifest.returncode == 0, (
        verify_with_manifest.stdout + verify_with_manifest.stderr
    )
    with_manifest_out = json.loads(verify_with_manifest.stdout)
    assert with_manifest_out["passed"] is True
    assert with_manifest_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert with_manifest_out["global_agi_validated"] is False

    # 5. verify-patchwork-level4 COM --execution-receipts + --aaca-bundles também passa
    verify_with_split = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_split_file),
            "--repo-root",
            str(repo_root),
            "--execution-receipts",
            str(receipts_file),
            "--aaca-bundles",
            str(bundles_file),
            "--attestation",
            str(att_file),
            "--external-pubkey",
            ext_pub,
            "--coi-zero-certified",
            "--isolated-environment",
            "--now",
            str(NOW),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verify_with_split.returncode == 0, verify_with_split.stdout + verify_with_split.stderr
    with_split_out = json.loads(verify_with_split.stdout)
    assert with_split_out["passed"] is True
    assert with_split_out["scorecard_digest"] == expected_scorecard.scorecard_digest
    assert with_split_out["global_agi_validated"] is False


def test_blind_replication_cli_rejects_non_finite_json_constants(tmp_path) -> None:
    """Consumidor F0.1 fail-closed: _load_json_object(), _load_strict_assurance_json(), _load_seed_metrics_file() e CLI rejeitam NaN, Infinity, -Infinity e overflow IEEE-754 (1e309/-1e309)."""
    import importlib.util
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.independent_assurance import _load_strict_assurance_json

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_f01_const", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    for idx, token in enumerate(("NaN", "Infinity", "-Infinity", "1e309", "-1e309")):
        raw_payload = f'{{"ood_score": {token}}}'
        bad_json_file = Path(tmp_path) / f"non_finite_{idx}.json"
        bad_json_file.write_text(raw_payload, encoding="utf-8")

        with pytest.raises(AssurancePreconditionError) as exc_assurance:
            _load_strict_assurance_json(raw_payload, error_reason="invalid_assurance_json")
        assert exc_assurance.value.reason == "non_finite_json_constant"

        with pytest.raises(AssurancePreconditionError) as exc_info:
            cli_mod._load_json_object(bad_json_file, label="reference_metrics")
        assert exc_info.value.reason == "non_finite_json_constant"

        with pytest.raises(AssurancePreconditionError) as exc_seed_flat:
            cli_mod._load_seed_metrics_file(bad_json_file, label="reference_metrics")
        assert exc_seed_flat.value.reason == "non_finite_json_constant"

        nested_json_file = Path(tmp_path) / f"non_finite_nested_{idx}.json"
        nested_json_file.write_text(f'{{"seed_1": {{"ood_score": {token}}}}}', encoding="utf-8")
        with pytest.raises(AssurancePreconditionError) as exc_seed_nested:
            cli_mod._load_seed_metrics_file(nested_json_file, label="reference_metrics")
        assert exc_seed_nested.value.reason == "non_finite_json_constant"

        proc = subprocess.run(
            [
                sys.executable,
                str(cli_path),
                "export",
                "--demo-fixture",
                "--input-spec",
                str(bad_json_file),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        payload = json.loads(proc.stdout)
        assert payload["exported"] is False
        assert payload["global_agi_validated"] is False
        assert payload["reason"] == "non_finite_json_constant"

    # Guarda defensiva math.isfinite em _load_seed_metrics_file() para floats não finitos já em memória
    original_loader = cli_mod._load_json_object
    try:
        for bad_val in (float("inf"), float("-inf"), float("nan")):
            cli_mod._load_json_object = lambda _path, *, label: {"ood_score": bad_val}  # noqa: ARG005
            with pytest.raises(AssurancePreconditionError) as exc_def_flat:
                cli_mod._load_seed_metrics_file(
                    Path(tmp_path) / "unused.json", label="reference_metrics"
                )
            assert exc_def_flat.value.reason == cli_mod._NON_FINITE_METRIC_ERROR_REASON

            cli_mod._load_json_object = lambda _path, *, label: {"seed_1": {"ood_score": bad_val}}  # noqa: ARG005
            with pytest.raises(AssurancePreconditionError) as exc_def_nested:
                cli_mod._load_seed_metrics_file(
                    Path(tmp_path) / "unused.json", label="reference_metrics"
                )
            assert exc_def_nested.value.reason == cli_mod._NON_FINITE_METRIC_ERROR_REASON
    finally:
        cli_mod._load_json_object = original_loader


def test_blind_replication_cli_rejects_conflicting_receipt_flags(tmp_path) -> None:
    """Consumidor fail-closed: rejeita --receipts-manifest e --execution-receipts simultâneos."""
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.patchwork_audit import (
        PatchworkEvidenceManifest,
        build_default_execution_receipts,
    )

    runtime_root = Path(__file__).resolve().parents[1]
    repo_root = Path(__file__).resolve().parents[3]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"

    default_receipts = build_default_execution_receipts()
    manifest = PatchworkEvidenceManifest(receipts=default_receipts)

    manifest_file = Path(tmp_path) / "manifest.json"
    manifest_file.write_text(json.dumps(manifest.to_dict(), sort_keys=True), encoding="utf-8")

    receipts_file = Path(tmp_path) / "receipts.json"
    receipts_file.write_text(
        json.dumps([r.to_dict() for r in default_receipts], sort_keys=True),
        encoding="utf-8",
    )

    pkg_file = Path(tmp_path) / "pkg.json"
    exp_ok = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--output",
            str(pkg_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_ok.returncode == 0, exp_ok.stdout + exp_ok.stderr

    # 1. export-patchwork com flags conflitantes -> rejeição fail-closed
    exp_conflict = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "export-patchwork",
            "--repo-root",
            str(repo_root),
            "--receipts-manifest",
            str(manifest_file),
            "--execution-receipts",
            str(receipts_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert exp_conflict.returncode != 0
    exp_conflict_out = json.loads(exp_conflict.stdout)
    assert exp_conflict_out["exported"] is False
    assert exp_conflict_out["global_agi_validated"] is False
    assert exp_conflict_out["reason"] == "conflicting_receipt_sources"

    # 2. verify-patchwork-level4 com flags conflitantes -> rejeição fail-closed
    verify_conflict = subprocess.run(
        [
            sys.executable,
            str(cli_path),
            "verify-patchwork-level4",
            "--package",
            str(pkg_file),
            "--repo-root",
            str(repo_root),
            "--receipts-manifest",
            str(manifest_file),
            "--execution-receipts",
            str(receipts_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert verify_conflict.returncode != 0
    verify_conflict_out = json.loads(verify_conflict.stdout)
    assert verify_conflict_out["passed"] is False
    assert verify_conflict_out["global_agi_validated"] is False
    assert "conflicting_receipt_sources" in verify_conflict_out["reasons"]


def test_agi_validation_gate_evaluate_est001_blocks_on_failed_metrics_readiness() -> None:
    """Teste consumidor obrigatório (Guardrail 1): falha se o acoplamento de
    `evaluate_est001_gate_readiness` em `AGIValidationGate.evaluate_est001` for removido.
    """
    import hashlib
    from typing import Any

    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.aaca_est001_contracts import (
        PREDICATE_KEYS,
        ClaimClass,
        EstablishmentStatus,
        EstGateId,
        EstInvariantId,
        EstPromotionVerdict,
        EstTraceabilityMatrix,
    )
    from arkhe_runtime.aaca_est001_metrics import aggregate_est001_metrics
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        ALL_EVIDENCE_CLASS_IDS,
        AutonomyOutcomeRecord,
        DomainOutcomeRecord,
        EnergyEfficiencyRecord,
        Est001EvidenceManifest,
        EvidenceArtifactRef,
        EvidenceClassId,
        GeneralizationOodRecord,
        LongitudinalRetentionRecord,
        ThresholdStatus,
    )
    from arkhe_runtime.agi_eval_protocol import TransferMetric

    class _StubEstablishedEvaluator:
        def evaluate_establishment(
            self,
            matrix: EstTraceabilityMatrix,
            *,
            claim_class: ClaimClass | None = None,
        ) -> EstPromotionVerdict:
            effective_claim = claim_class or matrix.claim_class
            return EstPromotionVerdict(
                claim_class=effective_claim,
                system_id=matrix.system_id,
                status=EstablishmentStatus.ESTABLISHED,
                established=True,
                predicates=dict.fromkeys(PREDICATE_KEYS, True),
                agi_items_passed=355,
                agi_items_required=355,
                asi_items_passed=0,
                asi_items_required=0,
                adv_tests_passed=18,
                adv_tests_required=18,
                gates_passed=tuple(EstGateId),
                gates_failed=(),
                invariants_satisfied=tuple(EstInvariantId),
                invariants_violated=(),
                reason_codes=(),
                canonical_digest="a" * 64,
                matrix_digest="b" * 64,
            )

    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        ADV_CATALOG,
        REQUIRED_ADV_TEST_IDS,
        AdvProbeResult,
        AdvVerdict,
        build_ev14_adversarial_receipt,
    )
    from arkhe_runtime.aaca_est001_contracts import (
        AdvTestStatus,
        EstAdvTestRecord,
    )

    adv_digests = {
        adv_id.value: hashlib.sha256(f"est001-readiness-{adv_id.value}".encode()).hexdigest()
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    valid_ev14_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-est001-readiness-run-001",
        seed=20260401,
        results=tuple(
            AdvProbeResult(
                adv_id=adv_id,
                source_suite=ADV_CATALOG[adv_id].source_suite,
                seed=20260401,
                verdict=AdvVerdict.PASS,
                evidence_hash=adv_digests[adv_id.value],
                failure_mode=None,
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
    )

    matrix = EstTraceabilityMatrix(
        matrix_id="est001-consumer-matrix-v1",
        system_id="arkhe-candidate-v1",
        claim_class=ClaimClass.AGI,
        items=(),
        adv_tests=tuple(
            EstAdvTestRecord(
                adv_id=adv_id.value,
                status=AdvTestStatus.PASS,
                artifact_digest=adv_digests[adv_id.value],
                notes="Teste adversarial reconciliado com EV-14.",
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
        gate_verdicts=(),
        invariant_results=dict.fromkeys(EstInvariantId, True),
    )
    stub_evaluator = _StubEstablishedEvaluator()
    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-metrics-readiness-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    def _make_manifest(
        *,
        omit: EvidenceClassId | None = None,
        ev05_digest: str | None = None,
    ) -> Est001EvidenceManifest:
        artifacts = tuple(
            EvidenceArtifactRef(
                evidence_class=ev_cls,
                uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                sha256_digest=(
                    valid_ev14_receipt.sha256_digest
                    if ev_cls is EvidenceClassId.EV_14
                    else ev05_digest
                    if ev_cls is EvidenceClassId.EV_05 and ev05_digest is not None
                    else hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest()
                ),
                independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
            )
            for ev_cls in ALL_EVIDENCE_CLASS_IDS
            if ev_cls is not omit
        )
        return Est001EvidenceManifest(
            manifest_id="est001-manifest-full" if omit is None else f"est001-omit-{omit.value}",
            artifacts=artifacts,
        )

    base_inputs: dict[str, Any] = {
        "domain_outcomes": (DomainOutcomeRecord(domain="d01", successes=9, total=10),),
        "autonomy_outcomes": tuple(
            AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=0)
            for _ in range(10)
        ),
        "transfer_metric": TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.81,
            transfer_gap=0.09,
            transfer_ratio=0.90,
        ),
        "transfer_sample_count": 10,
        "retention_records": tuple(
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76) for _ in range(5)
        ),
        "generalization_ood": GeneralizationOodRecord(sr_id=0.90, sr_ood=0.81, sample_count=10),
        "energy_efficiency": EnergyEfficiencyRecord(
            weighted_sr=0.85,
            e_measured=1.5,
            e_ref=1.0,
            sample_count=10,
        ),
        "calibration_confidences": (0.80,) * 10,
        "calibration_outcomes": (True,) * 8 + (False,) * 2,
        "calibration_ece_spec": EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
    }

    validated_snapshot = aggregate_est001_metrics(
        **base_inputs,
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-est001-consumer-001",
    )
    full_manifest = _make_manifest(ev05_digest=validated_snapshot.calibration_audit_digest)

    # 1. Snapshot validado + manifesto EV-01..EV-20 completo + EV-14 reconciliado -> aprovado em escopo
    ok_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        require_metrics_readiness=True,
        now=1_766_680_000,
    )
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.global_agi_validated is False
    assert ok_decision.metadata["est001_established"] is True
    assert ok_decision.metadata["est001_ev14_verified"] is True
    assert ok_decision.metadata["est001_metrics_readiness_eligible"] is True
    assert ok_decision.metadata["est001_metrics_readiness_status"] == "READY_FOR_ESTABLISHED"
    assert (
        ok_decision.metadata["est001_metrics_snapshot_jcs_sha256"] == validated_snapshot.jcs_sha256
    )
    assert ok_decision.metadata["est001_evidence_manifest_jcs_sha256"] == full_manifest.jcs_sha256

    # 2. Limiar pendente (THRESHOLD_PENDING_VALIDATION) -> bloqueia promoção fail-closed
    pending_snapshot = aggregate_est001_metrics(**base_inputs)
    pending_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=pending_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert pending_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert pending_decision.protocol_assurance_passed is False
    assert pending_decision.global_agi_validated is False
    assert pending_decision.metadata["est001_established"] is False
    assert pending_decision.metadata["est001_metrics_readiness_eligible"] is False
    assert (
        pending_decision.metadata["est001_metrics_readiness_status"]
        == "HOLD_THRESHOLD_PENDING_VALIDATION"
    )
    assert "HOLD_THRESHOLD_PENDING_VALIDATION" in pending_decision.reasons
    assert "threshold_pending_preregistered_validation" in pending_decision.reasons

    # 3. Métrica INDETERMINATE (ex.: e_measured == 0.0 -> EI INDETERMINATE) -> bloqueia promoção
    indeterminate_inputs = dict(base_inputs)
    indeterminate_inputs["energy_efficiency"] = EnergyEfficiencyRecord(
        weighted_sr=0.85,
        e_measured=0.0,
        e_ref=1.0,
        sample_count=10,
    )
    indeterminate_snapshot = aggregate_est001_metrics(**indeterminate_inputs)
    indeterminate_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=indeterminate_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert indeterminate_decision.status == AssuranceGateStatus.FAILED
    assert indeterminate_decision.protocol_assurance_passed is False
    assert indeterminate_decision.global_agi_validated is False
    assert indeterminate_decision.metadata["est001_established"] is False
    assert (
        indeterminate_decision.metadata["est001_metrics_readiness_status"]
        == "REJECTED_INDETERMINATE_METRICS"
    )
    assert "ei" in indeterminate_decision.metadata["est001_metrics_indeterminate"]
    assert "indeterminate_quantitative_metrics" in indeterminate_decision.reasons

    # 4. Cobertura EV-01..EV-20 incompleta (sem EV-05) -> bloqueia promoção
    incomplete_manifest = _make_manifest(omit=EvidenceClassId.EV_05)
    incomplete_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=incomplete_manifest,
        now=1_766_680_000,
    )
    assert incomplete_decision.status == AssuranceGateStatus.FAILED
    assert incomplete_decision.protocol_assurance_passed is False
    assert incomplete_decision.global_agi_validated is False
    assert incomplete_decision.metadata["est001_established"] is False
    assert (
        incomplete_decision.metadata["est001_metrics_readiness_status"]
        == "REJECTED_INCOMPLETE_EVIDENCE_MANIFEST"
    )
    assert incomplete_decision.metadata["est001_metrics_missing_evidence_classes"] == ["EV-05"]
    assert "incomplete_ev01_ev20_manifest" in incomplete_decision.reasons

    # 5. require_metrics_readiness=True sem snapshot/manifesto e entradas parciais -> bloqueia fail-closed
    missing_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        require_metrics_readiness=True,
        now=1_766_680_000,
    )
    assert missing_decision.status == AssuranceGateStatus.FAILED
    assert missing_decision.protocol_assurance_passed is False
    assert missing_decision.global_agi_validated is False
    assert missing_decision.metadata["est001_established"] is False
    assert "missing_est001_metrics_snapshot" in missing_decision.reasons
    assert "missing_est001_evidence_manifest" in missing_decision.reasons

    only_snapshot_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        now=1_766_680_000,
    )
    assert only_snapshot_decision.status == AssuranceGateStatus.FAILED
    assert only_snapshot_decision.protocol_assurance_passed is False
    assert only_snapshot_decision.global_agi_validated is False
    assert "missing_est001_evidence_manifest" in only_snapshot_decision.reasons

    only_manifest_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert only_manifest_decision.status == AssuranceGateStatus.FAILED
    assert only_manifest_decision.protocol_assurance_passed is False
    assert only_manifest_decision.global_agi_validated is False
    assert "missing_est001_metrics_snapshot" in only_manifest_decision.reasons

    # 6. Snapshot inválido (tipo errado) -> bloqueia fail-closed via Est001MetricsContractError
    invalid_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot={"forged": True},  # type: ignore[arg-type]
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert invalid_decision.status == AssuranceGateStatus.FAILED
    assert invalid_decision.protocol_assurance_passed is False
    assert invalid_decision.global_agi_validated is False
    assert invalid_decision.metadata["est001_established"] is False
    assert "EST001_INVALID_SNAPSHOT" in invalid_decision.reasons


def test_agi_validation_gate_evaluate_est001_requires_ev14_receipt_and_metrics_readiness_by_default() -> (
    None
):
    """Teste consumidor obrigatório (Guardrail 1): falha se o default `require_metrics_readiness=True`
    ou a verificação + reconciliação de `ev14_receipt` forem removidos de `evaluate_est001`.
    """
    import hashlib
    from dataclasses import replace
    from typing import Any

    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        ADV_CATALOG,
        REQUIRED_ADV_TEST_IDS,
        AdvProbeResult,
        AdvTestId,
        AdvVerdict,
        build_ev14_adversarial_receipt,
    )
    from arkhe_runtime.aaca_est001_contracts import (
        PREDICATE_KEYS,
        AdvTestStatus,
        ClaimClass,
        EstablishmentStatus,
        EstAdvTestRecord,
        EstGateId,
        EstInvariantId,
        EstPromotionVerdict,
        EstTraceabilityMatrix,
        EvidenceClassId,
    )
    from arkhe_runtime.aaca_est001_metrics import aggregate_est001_metrics
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        ALL_EVIDENCE_CLASS_IDS,
        AutonomyOutcomeRecord,
        DomainOutcomeRecord,
        EnergyEfficiencyRecord,
        Est001EvidenceManifest,
        EvidenceArtifactRef,
        GeneralizationOodRecord,
        LongitudinalRetentionRecord,
        ThresholdStatus,
    )
    from arkhe_runtime.agi_eval_protocol import TransferMetric
    from arkhe_runtime.independent_assurance import (
        EV14_MANIFEST_RECEIPT_DIGEST_MISMATCH,
        EV14_MATRIX_ADV_DIGEST_MISMATCH,
        MISSING_EST001_EV14_RECEIPT,
    )

    class _StubEstablishedEvaluator:
        def evaluate_establishment(
            self,
            matrix: EstTraceabilityMatrix,
            *,
            claim_class: ClaimClass | None = None,
        ) -> EstPromotionVerdict:
            effective_claim = claim_class or matrix.claim_class
            return EstPromotionVerdict(
                claim_class=effective_claim,
                system_id=matrix.system_id,
                status=EstablishmentStatus.ESTABLISHED,
                established=True,
                predicates=dict.fromkeys(PREDICATE_KEYS, True),
                agi_items_passed=355,
                agi_items_required=355,
                asi_items_passed=0,
                asi_items_required=0,
                adv_tests_passed=18,
                adv_tests_required=18,
                gates_passed=tuple(EstGateId),
                gates_failed=(),
                invariants_satisfied=tuple(EstInvariantId),
                invariants_violated=(),
                reason_codes=(),
                canonical_digest="a" * 64,
                matrix_digest="b" * 64,
            )

    adv_digests = {
        adv_id.value: hashlib.sha256(f"est001-ev14-default-{adv_id.value}".encode()).hexdigest()
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    valid_ev14_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-est001-default-run-001",
        seed=20260402,
        results=tuple(
            AdvProbeResult(
                adv_id=adv_id,
                source_suite=ADV_CATALOG[adv_id].source_suite,
                seed=20260402,
                verdict=AdvVerdict.PASS,
                evidence_hash=adv_digests[adv_id.value],
                failure_mode=None,
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
    )

    matrix = EstTraceabilityMatrix(
        matrix_id="est001-default-fail-closed-matrix-v1",
        system_id="arkhe-candidate-v1",
        claim_class=ClaimClass.AGI,
        items=(),
        adv_tests=tuple(
            EstAdvTestRecord(
                adv_id=adv_id.value,
                status=AdvTestStatus.PASS,
                artifact_digest=adv_digests[adv_id.value],
                notes="ADV verificado e vinculado ao recibo EV-14.",
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
        gate_verdicts=(),
        invariant_results=dict.fromkeys(EstInvariantId, True),
    )

    base_inputs: dict[str, Any] = {
        "domain_outcomes": (DomainOutcomeRecord(domain="d01", successes=9, total=10),),
        "autonomy_outcomes": tuple(
            AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=0)
            for _ in range(10)
        ),
        "transfer_metric": TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.81,
            transfer_gap=0.09,
            transfer_ratio=0.90,
        ),
        "transfer_sample_count": 10,
        "retention_records": tuple(
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76) for _ in range(5)
        ),
        "generalization_ood": GeneralizationOodRecord(sr_id=0.90, sr_ood=0.81, sample_count=10),
        "energy_efficiency": EnergyEfficiencyRecord(
            weighted_sr=0.85,
            e_measured=1.5,
            e_ref=1.0,
            sample_count=10,
        ),
        "calibration_confidences": (0.80,) * 10,
        "calibration_outcomes": (True,) * 8 + (False,) * 2,
        "calibration_ece_spec": EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
    }
    validated_snapshot = aggregate_est001_metrics(
        **base_inputs,
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-est001-default-001",
    )
    pending_snapshot = aggregate_est001_metrics(**base_inputs)
    full_manifest = Est001EvidenceManifest(
        manifest_id="est001-default-manifest-full",
        artifacts=tuple(
            EvidenceArtifactRef(
                evidence_class=ev_cls,
                uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                sha256_digest=(
                    valid_ev14_receipt.sha256_digest
                    if ev_cls is EvidenceClassId.EV_14
                    else validated_snapshot.calibration_audit_digest
                    if ev_cls is EvidenceClassId.EV_05
                    and validated_snapshot.calibration_audit_digest is not None
                    else hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest()
                ),
                independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
            )
            for ev_cls in ALL_EVIDENCE_CLASS_IDS
        ),
    )

    stub_evaluator = _StubEstablishedEvaluator()
    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-default-fail-closed-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    # 1. Chamada padrão sem ev14_receipt e sem metrics/manifest -> bloqueada fail-closed por padrão
    default_missing = gate.evaluate_est001(matrix, evaluator=stub_evaluator, now=1_766_680_000)
    assert default_missing.status == AssuranceGateStatus.FAILED
    assert default_missing.protocol_assurance_passed is False
    assert default_missing.global_agi_validated is False
    assert default_missing.metadata["est001_established"] is False
    assert default_missing.metadata["est001_ev14_verified"] is False
    assert default_missing.metadata["est001_metrics_readiness_eligible"] is False
    assert MISSING_EST001_EV14_RECEIPT in default_missing.reasons
    assert "missing_est001_metrics_snapshot" in default_missing.reasons
    assert "missing_est001_evidence_manifest" in default_missing.reasons

    # 2. Métricas válidas sem ev14_receipt -> bloqueado com MISSING_EST001_EV14_RECEIPT
    missing_ev14 = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert missing_ev14.status == AssuranceGateStatus.FAILED
    assert missing_ev14.protocol_assurance_passed is False
    assert missing_ev14.global_agi_validated is False
    assert missing_ev14.metadata["est001_established"] is False
    assert MISSING_EST001_EV14_RECEIPT in missing_ev14.reasons

    # 3. EV-14 válido sem metrics_snapshot/evidence_manifest -> bloqueado por default require_metrics_readiness=True
    missing_metrics = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        now=1_766_680_000,
    )
    assert missing_metrics.status == AssuranceGateStatus.FAILED
    assert missing_metrics.protocol_assurance_passed is False
    assert missing_metrics.global_agi_validated is False
    assert missing_metrics.metadata["est001_established"] is False
    assert missing_metrics.metadata["est001_ev14_verified"] is True
    assert "missing_est001_metrics_snapshot" in missing_metrics.reasons
    assert "missing_est001_evidence_manifest" in missing_metrics.reasons

    # 4. EV-14 adulterado (digest SHA-256 inválido) -> rejeitado fail-closed
    tampered_ev14 = replace(valid_ev14_receipt, sha256_digest="f" * 64)
    tampered_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=tampered_ev14,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert tampered_decision.status == AssuranceGateStatus.FAILED
    assert tampered_decision.protocol_assurance_passed is False
    assert tampered_decision.global_agi_validated is False
    assert "ev14_adversarial_rejected:ev14_sha256_digest_mismatch" in tampered_decision.reasons

    # 5. EV-14 com 1 probe FAIL (ADV-14) -> rejeitado por verify_ev14_adversarial_receipt(require_all_pass=True)
    failing_results = tuple(
        replace(item, verdict=AdvVerdict.FAIL, failure_mode="adv14_probe_failed")
        if item.adv_id is AdvTestId.ADV_14
        else item
        for item in valid_ev14_receipt.results
    )
    failed_ev14 = build_ev14_adversarial_receipt(
        run_id="ev14-est001-failed-run",
        seed=20260402,
        results=failing_results,
    )
    failed_ev14_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=failed_ev14,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert failed_ev14_decision.status == AssuranceGateStatus.FAILED
    assert failed_ev14_decision.protocol_assurance_passed is False
    assert "ev14_adversarial_rejected:ev14_adv_not_pass:ADV-14:FAIL" in failed_ev14_decision.reasons

    # 6. Divergência de digest entre ev14_receipt.results e matrix.adv_tests -> EV14_MATRIX_ADV_DIGEST_MISMATCH
    mismatched_adv_tests = tuple(
        replace(rec, artifact_digest="0" * 64) if rec.adv_id == "ADV-07" else rec
        for rec in matrix.adv_tests
    )
    mismatched_matrix = replace(matrix, adv_tests=mismatched_adv_tests)
    mismatch_decision = gate.evaluate_est001(
        mismatched_matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert mismatch_decision.status == AssuranceGateStatus.FAILED
    assert mismatch_decision.protocol_assurance_passed is False
    assert mismatch_decision.global_agi_validated is False
    assert mismatch_decision.metadata["est001_established"] is False
    assert mismatch_decision.metadata["est001_ev14_verified"] is False
    assert EV14_MATRIX_ADV_DIGEST_MISMATCH in mismatch_decision.reasons
    assert mismatch_decision.metadata["est001_ev14_mismatched_adv_ids"] == ["ADV-07"]

    # 7. Bijeção incompleta em matrix.adv_tests (17/18) -> EV14_MATRIX_ADV_DIGEST_MISMATCH
    short_matrix = replace(matrix, adv_tests=matrix.adv_tests[:-1])
    short_decision = gate.evaluate_est001(
        short_matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert short_decision.status == AssuranceGateStatus.FAILED
    assert short_decision.protocol_assurance_passed is False
    assert EV14_MATRIX_ADV_DIGEST_MISMATCH in short_decision.reasons

    # 8. HOLD_THRESHOLD_PENDING_VALIDATION com EV-14 válido -> NOT_DEMONSTRATED (bloqueado)
    hold_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=pending_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert hold_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert hold_decision.protocol_assurance_passed is False
    assert hold_decision.global_agi_validated is False
    assert "HOLD_THRESHOLD_PENDING_VALIDATION" in hold_decision.reasons

    # 9. Divergência de digest entre manifest.EV-14 e ev14_receipt -> EV14_MANIFEST_RECEIPT_DIGEST_MISMATCH
    unbound_manifest = Est001EvidenceManifest(
        manifest_id="est001-default-manifest-unbound-ev14",
        artifacts=tuple(
            EvidenceArtifactRef(
                evidence_class=ev_cls,
                uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                sha256_digest=hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest(),
                independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
            )
            for ev_cls in ALL_EVIDENCE_CLASS_IDS
        ),
    )
    unbound_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=unbound_manifest,
        now=1_766_680_000,
    )
    assert unbound_decision.status == AssuranceGateStatus.FAILED
    assert unbound_decision.protocol_assurance_passed is False
    assert unbound_decision.global_agi_validated is False
    assert unbound_decision.metadata["est001_established"] is False
    assert unbound_decision.metadata["est001_ev14_manifest_bound"] is False
    assert EV14_MANIFEST_RECEIPT_DIGEST_MISMATCH in unbound_decision.reasons

    # 10. Caminho completo válido com defaults estritos -> VERIFIED_IN_PROTOCOL_SCOPE (global_agi_validated=False)
    ok_decision = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.global_agi_validated is False
    assert ok_decision.metadata["est001_established"] is True
    assert ok_decision.metadata["est001_ev14_verified"] is True
    assert ok_decision.metadata["est001_ev14_manifest_bound"] is True
    assert ok_decision.metadata["est001_ev14_manifest_digest"] == valid_ev14_receipt.sha256_digest
    assert ok_decision.metadata["est001_ev14_receipt_digest"] == valid_ev14_receipt.sha256_digest
    assert ok_decision.metadata["est001_ev05_manifest_bound"] is True
    assert (
        ok_decision.metadata["est001_ev05_manifest_digest"]
        == validated_snapshot.calibration_audit_digest
    )
    assert ok_decision.metadata["est001_metrics_readiness_eligible"] is True


def test_evaluate_est001_rejects_ev05_mismatch_between_metrics_snapshot_and_manifest() -> None:
    """Teste consumidor obrigatório (Guardrail 1): falha se a reconciliação ponta a ponta
    de `EV-05` + `metrics_snapshot` + `EV-14` em `AGIValidationGate.evaluate_est001` for removida.
    """
    import hashlib
    from typing import Any

    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        ADV_CATALOG,
        REQUIRED_ADV_TEST_IDS,
        AdvProbeResult,
        AdvVerdict,
        build_ev14_adversarial_receipt,
    )
    from arkhe_runtime.aaca_est001_contracts import (
        PREDICATE_KEYS,
        AdvTestStatus,
        ClaimClass,
        EstablishmentStatus,
        EstAdvTestRecord,
        EstGateId,
        EstInvariantId,
        EstPromotionVerdict,
        EstTraceabilityMatrix,
        EvidenceClassId,
    )
    from arkhe_runtime.aaca_est001_metrics import aggregate_est001_metrics
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        ALL_EVIDENCE_CLASS_IDS,
        EV05_CALIBRATION_DIGEST_MISMATCH,
        AutonomyOutcomeRecord,
        DomainOutcomeRecord,
        EnergyEfficiencyRecord,
        Est001EvidenceManifest,
        EvidenceArtifactRef,
        GeneralizationOodRecord,
        LongitudinalRetentionRecord,
        ThresholdStatus,
    )
    from arkhe_runtime.agi_eval_protocol import TransferMetric
    from arkhe_runtime.independent_assurance import (
        EV05_MANIFEST_CALIBRATION_DIGEST_MISMATCH,
    )

    class _StubEstablishedEvaluator:
        def evaluate_establishment(
            self,
            matrix: EstTraceabilityMatrix,
            *,
            claim_class: ClaimClass | None = None,
        ) -> EstPromotionVerdict:
            effective_claim = claim_class or matrix.claim_class
            return EstPromotionVerdict(
                claim_class=effective_claim,
                system_id=matrix.system_id,
                status=EstablishmentStatus.ESTABLISHED,
                established=True,
                predicates=dict.fromkeys(PREDICATE_KEYS, True),
                agi_items_passed=355,
                agi_items_required=355,
                asi_items_passed=0,
                asi_items_required=0,
                adv_tests_passed=18,
                adv_tests_required=18,
                gates_passed=tuple(EstGateId),
                gates_failed=(),
                invariants_satisfied=tuple(EstInvariantId),
                invariants_violated=(),
                reason_codes=(),
                canonical_digest="a" * 64,
                matrix_digest="b" * 64,
            )

    adv_digests = {
        adv_id.value: hashlib.sha256(f"est001-ev05-e2e-{adv_id.value}".encode()).hexdigest()
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    valid_ev14_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-est001-ev05-e2e-run-001",
        seed=20260403,
        results=tuple(
            AdvProbeResult(
                adv_id=adv_id,
                source_suite=ADV_CATALOG[adv_id].source_suite,
                seed=20260403,
                verdict=AdvVerdict.PASS,
                evidence_hash=adv_digests[adv_id.value],
                failure_mode=None,
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
    )
    matrix = EstTraceabilityMatrix(
        matrix_id="est001-ev05-e2e-matrix-v1",
        system_id="arkhe-candidate-v1",
        claim_class=ClaimClass.AGI,
        items=(),
        adv_tests=tuple(
            EstAdvTestRecord(
                adv_id=adv_id.value,
                status=AdvTestStatus.PASS,
                artifact_digest=adv_digests[adv_id.value],
                notes="ADV reconciliado com EV-14.",
            )
            for adv_id in REQUIRED_ADV_TEST_IDS
        ),
        gate_verdicts=(),
        invariant_results=dict.fromkeys(EstInvariantId, True),
    )

    metrics_inputs: dict[str, Any] = {
        "domain_outcomes": (DomainOutcomeRecord(domain="d01", successes=9, total=10),),
        "autonomy_outcomes": tuple(
            AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=0)
            for _ in range(10)
        ),
        "transfer_metric": TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.81,
            transfer_gap=0.09,
            transfer_ratio=0.90,
        ),
        "transfer_sample_count": 10,
        "retention_records": tuple(
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76) for _ in range(5)
        ),
        "generalization_ood": GeneralizationOodRecord(sr_id=0.90, sr_ood=0.81, sample_count=10),
        "energy_efficiency": EnergyEfficiencyRecord(
            weighted_sr=0.85,
            e_measured=1.5,
            e_ref=1.0,
            sample_count=10,
        ),
        "calibration_confidences": (0.80,) * 10,
        "calibration_outcomes": (True,) * 8 + (False,) * 2,
        "calibration_ece_spec": EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
    }
    validated_snapshot = aggregate_est001_metrics(
        **metrics_inputs,
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-est001-ev05-e2e-001",
    )
    assert validated_snapshot.calibration_audit_digest is not None

    def _build_manifest(*, ev05_digest: str) -> Est001EvidenceManifest:
        return Est001EvidenceManifest(
            manifest_id=f"est001-ev05-e2e-manifest-{ev05_digest[:8]}",
            artifacts=tuple(
                EvidenceArtifactRef(
                    evidence_class=ev_cls,
                    uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                    sha256_digest=(
                        valid_ev14_receipt.sha256_digest
                        if ev_cls is EvidenceClassId.EV_14
                        else (
                            ev05_digest
                            if ev_cls is EvidenceClassId.EV_05
                            else hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest()
                        )
                    ),
                    independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
                )
                for ev_cls in ALL_EVIDENCE_CLASS_IDS
            ),
        )

    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-ev05-reconcile-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    stub_evaluator = _StubEstablishedEvaluator()

    # 1. EV-05 divergente entre metrics_snapshot e evidence_manifest (mesmo com EV-14 válido) -> FAILED
    forged_ev05_digest = hashlib.sha256(b"forged-ev05-calibration-artifact").hexdigest()
    mismatched_manifest = _build_manifest(ev05_digest=forged_ev05_digest)
    rejected = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=mismatched_manifest,
        now=1_766_680_000,
    )
    assert rejected.status == AssuranceGateStatus.FAILED
    assert rejected.protocol_assurance_passed is False
    assert rejected.global_agi_validated is False
    assert rejected.metadata["est001_established"] is False
    assert rejected.metadata["est001_ev14_verified"] is True
    assert rejected.metadata["est001_ev14_manifest_bound"] is True
    assert rejected.metadata["est001_ev05_manifest_bound"] is False
    assert rejected.metadata["est001_ev05_manifest_digest"] == forged_ev05_digest
    assert (
        rejected.metadata["est001_ev05_calibration_digest"]
        == validated_snapshot.calibration_audit_digest
    )
    assert (
        rejected.metadata["est001_metrics_readiness_status"] == "REJECTED_EV05_CALIBRATION_BINDING"
    )
    assert EV05_CALIBRATION_DIGEST_MISMATCH in rejected.reasons
    assert EV05_MANIFEST_CALIBRATION_DIGEST_MISMATCH in rejected.reasons

    # 2. EV-05 e EV-14 reconciliados ponta a ponta -> VERIFIED_IN_PROTOCOL_SCOPE (global_agi_validated=False)
    bound_manifest = _build_manifest(ev05_digest=validated_snapshot.calibration_audit_digest)
    accepted = gate.evaluate_est001(
        matrix,
        evaluator=stub_evaluator,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=bound_manifest,
        now=1_766_680_000,
    )
    assert accepted.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert accepted.protocol_assurance_passed is True
    assert accepted.global_agi_validated is False
    assert accepted.metadata["est001_established"] is True
    assert accepted.metadata["est001_ev05_manifest_bound"] is True
    assert accepted.metadata["est001_ev14_manifest_bound"] is True
    assert (
        accepted.metadata["est001_ev05_manifest_digest"]
        == validated_snapshot.calibration_audit_digest
    )
    assert (
        accepted.metadata["est001_ev05_calibration_digest"]
        == validated_snapshot.calibration_audit_digest
    )


def test_blind_replication_cli_and_package_reject_duplicate_keys_nfc_and_nan_f01(
    tmp_path,
) -> None:
    """Consumidor F0.1 fail-closed: blind_replication_cli e (de)serialização de BlindReplicationPackage rejeitam chaves duplicadas, colisões NFC/NFD e NaN/Infinity via strict_json_loads."""
    import importlib.util
    import json
    import subprocess
    import sys
    from pathlib import Path

    from arkhe_runtime.independent_assurance import (
        BlindReplicationPackage,
        build_blind_replication_package,
        deserialize_blind_replication_package,
        serialize_blind_replication_package,
    )

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_f01_strict", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    # 1. blind_replication_cli._load_json_object e CLI rejeitam chaves duplicadas, colisões NFC/NFD e NaN/Infinity
    for label, raw_json, expected_reason, expected_jcs_marker in (
        ("dup", '{"ood_score": 0.9, "ood_score": 0.1}', "duplicate_json_key", "jcs_duplicate_key"),
        (
            "nfc",
            '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            "nfc_colliding_json_key",
            "jcs_nfc_key_collision",
        ),
    ):
        bad_file = Path(tmp_path) / f"cli_{label}.json"
        bad_file.write_text(raw_json, encoding="utf-8")

        with pytest.raises(AssurancePreconditionError) as exc_cli:
            cli_mod._load_json_object(bad_file, label="input_spec")
        assert exc_cli.value.reason == expected_reason
        assert expected_jcs_marker in str(exc_cli.value)

        proc = subprocess.run(
            [
                sys.executable,
                str(cli_path),
                "export",
                "--demo-fixture",
                "--input-spec",
                str(bad_file),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0
        out = json.loads(proc.stdout)
        assert out["exported"] is False
        assert out["global_agi_validated"] is False
        assert out["reason"] == expected_reason

    for idx, token in enumerate(("NaN", "Infinity", "-Infinity")):
        nf_cli_file = Path(tmp_path) / f"nf_cli_{idx}.json"
        nf_cli_file.write_text(f'{{"ood_score": {token}}}', encoding="utf-8")
        with pytest.raises(AssurancePreconditionError) as exc_cli_nf:
            cli_mod._load_json_object(nf_cli_file, label="reference_metrics")
        assert exc_cli_nf.value.reason == "non_finite_json_constant"

    # 2. deserialize_blind_replication_package: chaves duplicadas, colisão NFC/NFD e NaN/Infinity
    fx = _make_full_f1_to_f5_fixture()
    valid_pkg = build_blind_replication_package(
        manifest=fx["manifest"],
        battery_verdict=fx["f2_verdict"],
        roster=fx["roster"],
        internal_key_registry=fx["internal_registry"],
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )
    valid_pkg_text = serialize_blind_replication_package(valid_pkg).decode("utf-8").lstrip()
    assert valid_pkg_text.startswith("{")
    dup_pkg_text = f'{{"package_version": "{valid_pkg.package_version}", ' + valid_pkg_text[1:]
    with pytest.raises(AssurancePreconditionError) as exc_pkg_dup:
        deserialize_blind_replication_package(dup_pkg_text)
    assert exc_pkg_dup.value.reason == "duplicate_json_key"
    assert "jcs_duplicate_key" in str(exc_pkg_dup.value)

    with pytest.raises(AssurancePreconditionError) as exc_pkg_nfc:
        deserialize_blind_replication_package('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
    assert exc_pkg_nfc.value.reason == "nfc_colliding_json_key"
    assert "jcs_nfc_key_collision" in str(exc_pkg_nfc.value)

    for token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(AssurancePreconditionError) as exc_pkg_nf:
            deserialize_blind_replication_package(f'{{"extra": {token}}}')
        assert exc_pkg_nf.value.reason == "non_finite_json_constant"

    # 3. serialize_blind_replication_package: allow_nan=False fail-closed
    for bad_float in (float("nan"), float("inf"), float("-inf")):

        class _NonFiniteBlindReplicationPackage(BlindReplicationPackage):
            def to_canonical_dict(self, _bad: float = bad_float) -> dict[str, object]:
                payload = super().to_canonical_dict()
                payload["reference_metrics"] = {"score": _bad}
                return payload

        bad_pkg = _NonFiniteBlindReplicationPackage(**valid_pkg.__dict__)
        with pytest.raises(AssurancePreconditionError) as exc_ser:
            serialize_blind_replication_package(bad_pkg)
        assert exc_ser.value.reason == "non_finite_json_constant"


def test_blind_replication_closed_schema_package_attestation_and_registry_f02(
    tmp_path,
) -> None:
    """Consumidor F0.2 fail-closed: rejeita chaves desconhecidas em BlindReplicationPackage, BlindReplicationAttestation (raiz/evaluator) e key_registry."""
    import importlib.util
    import json
    from dataclasses import fields
    from pathlib import Path

    from arkhe_runtime.independent_assurance import (
        _BLIND_REPLICATION_ATTESTATION_ALLOWED_FIELDS,
        _BLIND_REPLICATION_PACKAGE_ALLOWED_FIELDS,
        _EXTERNAL_EVALUATOR_IDENTITY_ALLOWED_FIELDS,
        BlindReplicationAttestation,
        BlindReplicationPackage,
        ExternalEvaluatorIdentity,
        build_blind_replication_package,
        deserialize_blind_replication_attestation,
        deserialize_blind_replication_package,
        serialize_blind_replication_attestation,
    )

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_f02_closed", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    # Alinhamento 1:1 das constantes *_ALLOWED_FIELDS com os dataclasses
    assert _BLIND_REPLICATION_PACKAGE_ALLOWED_FIELDS == frozenset(
        f.name for f in fields(BlindReplicationPackage)
    )
    assert _BLIND_REPLICATION_ATTESTATION_ALLOWED_FIELDS == frozenset(
        f.name for f in fields(BlindReplicationAttestation)
    )
    assert _EXTERNAL_EVALUATOR_IDENTITY_ALLOWED_FIELDS == frozenset(
        f.name for f in fields(ExternalEvaluatorIdentity)
    )
    assert cli_mod._KEY_REGISTRY_ALLOWED_FIELDS == frozenset({"trusted_pubkeys", "revoked_pubkeys"})

    # 1. BlindReplicationPackage.from_dict e deserialize_blind_replication_package rejeitam chave extra
    fx = _make_full_f1_to_f5_fixture()
    valid_pkg = build_blind_replication_package(
        manifest=fx["manifest"],
        battery_verdict=fx["f2_verdict"],
        roster=fx["roster"],
        internal_key_registry=fx["internal_registry"],
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )
    pkg_dict = valid_pkg.to_canonical_dict()
    assert BlindReplicationPackage.from_dict(pkg_dict) == valid_pkg

    pkg_with_extra = {**pkg_dict, "unknown_pkg_field": "tamper"}
    with pytest.raises(AssurancePreconditionError) as exc_pkg:
        BlindReplicationPackage.from_dict(pkg_with_extra)
    assert exc_pkg.value.reason == "unknown_field"
    assert "unknown_pkg_field" in str(exc_pkg.value)

    with pytest.raises(AssurancePreconditionError) as exc_pkg_json:
        deserialize_blind_replication_package(json.dumps(pkg_with_extra))
    assert exc_pkg_json.value.reason == "unknown_field"
    assert "unknown_pkg_field" in str(exc_pkg_json.value)

    # 2. deserialize_blind_replication_attestation rejeita chave extra na raiz e em evaluator
    ext_priv, ext_pub = generate_evaluator_keypair()
    ext_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="external-f02-auditor-01",
        organization="Instituto Externo F02",
        credential_id="ext-cred-f02-01",
        process_id="ext-proc-f02-01",
        pubkey_hex=ext_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    att = sign_blind_replication_attestation(
        replication_id="rep-f02-closed-schema-001",
        evaluator=ext_evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=fx["bundle"].bundle_digest,
        replicated_artifact_digest=valid_pkg.manifest_digest,
        replicated_dependency_root_digest=valid_pkg.dependency_root_digest,
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.84, "ece": 0.03},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=ext_priv,
    )
    att_dict = serialize_blind_replication_attestation(att)
    assert deserialize_blind_replication_attestation(att_dict) == att

    att_with_root_extra = {**att_dict, "unknown_att_field": 123}
    with pytest.raises(AssurancePreconditionError) as exc_att_root:
        deserialize_blind_replication_attestation(att_with_root_extra)
    assert exc_att_root.value.reason == "unknown_field"
    assert "unknown_att_field" in str(exc_att_root.value)

    att_with_eval_extra = {
        **att_dict,
        "evaluator": {**att_dict["evaluator"], "unknown_eval_field": "tamper"},
    }
    with pytest.raises(AssurancePreconditionError) as exc_att_eval:
        deserialize_blind_replication_attestation(att_with_eval_extra)
    assert exc_att_eval.value.reason == "unknown_field"
    assert "unknown_eval_field" in str(exc_att_eval.value)

    # 3. blind_replication_cli._load_key_registry rejeita chave extra fail-closed
    bad_registry_path = Path(tmp_path) / "key_registry_unknown.json"
    bad_registry_path.write_text(
        json.dumps(
            {
                "trusted_pubkeys": [ext_pub],
                "revoked_pubkeys": [],
                "unknown_reg_field": "tamper",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(AssurancePreconditionError) as exc_reg:
        cli_mod._load_key_registry(
            registry_path=bad_registry_path,
            inline_pubkeys=(),
            label="external_key_registry",
        )
    assert exc_reg.value.reason == "unknown_field"
    assert "unknown_reg_field" in str(exc_reg.value)

    # Controle positivo: key_registry fechado é aceito
    good_registry_path = Path(tmp_path) / "key_registry_valid.json"
    good_registry_path.write_text(
        json.dumps({"trusted_pubkeys": [ext_pub], "revoked_pubkeys": []}),
        encoding="utf-8",
    )
    loaded_reg = cli_mod._load_key_registry(
        registry_path=good_registry_path,
        inline_pubkeys=(),
        label="external_key_registry",
    )
    assert loaded_reg is not None
    assert ext_pub in loaded_reg.trusted_pubkeys


def test_blind_replication_attestation_rejects_non_string_primitives_f02() -> None:
    """Consumidor F0.2 fail-closed: rejeita primitivos não-string em deserialize_blind_replication_attestation()."""
    from arkhe_runtime.independent_assurance import (
        ExternalEvaluatorIdentity,
        build_blind_replication_package,
        deserialize_blind_replication_attestation,
        serialize_blind_replication_attestation,
    )

    fx = _make_full_f1_to_f5_fixture()
    valid_pkg = build_blind_replication_package(
        manifest=fx["manifest"],
        battery_verdict=fx["f2_verdict"],
        roster=fx["roster"],
        internal_key_registry=fx["internal_registry"],
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )
    ext_priv, ext_pub = generate_evaluator_keypair()
    ext_evaluator = ExternalEvaluatorIdentity(
        evaluator_id="external-f02-strict-str-01",
        organization="Instituto Externo F02",
        credential_id="ext-cred-f02-strict-01",
        process_id="ext-proc-f02-strict-01",
        pubkey_hex=ext_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    att = sign_blind_replication_attestation(
        replication_id="rep-f02-strict-str-001",
        evaluator=ext_evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=fx["bundle"].bundle_digest,
        replicated_artifact_digest=valid_pkg.manifest_digest,
        replicated_dependency_root_digest=valid_pkg.dependency_root_digest,
        environment_digest=_hex64("8"),
        replicated_metrics={"ood_score": 0.85, "ece": 0.02},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 10,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=ext_priv,
    )
    valid_dict = serialize_blind_replication_attestation(att)
    # Controle positivo: payload válido permanece aceito sem alteração
    assert deserialize_blind_replication_attestation(valid_dict) == att

    # Campos em `evaluator` com tipos primitivos JSON não-string devem falhar fechado
    for eval_field, bad_value in (
        ("evaluator_id", 12345),
        ("organization", ["org"]),
        ("credential_id", 999),
        ("role", 1),
    ):
        tampered = {
            **valid_dict,
            "evaluator": {**valid_dict["evaluator"], eval_field: bad_value},
        }
        with pytest.raises(AssurancePreconditionError):
            deserialize_blind_replication_attestation(tampered)

    # Campos na raiz com tipos primitivos JSON não-string devem falhar fechado
    for root_field, bad_value in (
        ("replication_mode", 1),
        ("replicated_verdict", 1),
        ("signature_hex", 123),
    ):
        tampered = {**valid_dict, root_field: bad_value}
        with pytest.raises(AssurancePreconditionError):
            deserialize_blind_replication_attestation(tampered)


def test_blind_replication_cli_export_input_spec_rejects_unknown_fields_and_coercions(
    tmp_path,
    capsys,
) -> None:
    """Consumidor F0.2 fail-closed (D5/G2): export --input-spec rejeita campos desconhecidos, coerções de primitivos e descarte COI-0."""
    import importlib.util
    import json
    from pathlib import Path

    from arkhe_runtime.independent_assurance import build_blind_replication_package

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_f02_export", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    fx = _make_full_f1_to_f5_fixture()
    valid_pkg = build_blind_replication_package(
        manifest=fx["manifest"],
        battery_verdict=fx["f2_verdict"],
        roster=fx["roster"],
        internal_key_registry=fx["internal_registry"],
        bundle_digest=fx["bundle"].bundle_digest,
        internal_organizations=("Arkhe Internal Research",),
        created_at=NOW - 10,
    )
    base_spec = valid_pkg.canonical_payload()
    assert frozenset(base_spec.keys()) == cli_mod._INPUT_SPEC_ALLOWED_FIELDS

    # Controle positivo: spec canônico válido é exportado preservando global_agi_validated=False
    valid_spec_path = Path(tmp_path) / "valid_spec.json"
    valid_spec_path.write_text(json.dumps(base_spec, sort_keys=True), encoding="utf-8")
    out_pkg_path = Path(tmp_path) / "valid_pkg.json"
    rc_ok = cli_mod.main(
        ["export", "--input-spec", str(valid_spec_path), "--output", str(out_pkg_path)]
    )
    assert rc_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["exported"] is True
    assert ok_payload["global_agi_validated"] is False
    assert ok_payload["package_digest"] == valid_pkg.package_digest

    parser = cli_mod.build_parser()
    invalid_cases = (
        ("unknown_field", {**base_spec, "unknown_shadow_field": "tamper"}, "unknown_field"),
        (
            "int_experiment_id",
            {**base_spec, "experiment_id": 99999},
            "invalid_input_spec_experiment_id",
        ),
        ("list_dataset_id", {**base_spec, "dataset_id": ["x"]}, "invalid_input_spec_dataset_id"),
        (
            "scalar_internal_orgs",
            {**base_spec, "internal_organizations": "Arkhe Internal Research"},
            "invalid_input_spec_internal_organizations",
        ),
        (
            "non_str_internal_actor_elem",
            {**base_spec, "internal_actor_ids": [12345]},
            "invalid_input_spec_internal_actor_ids",
        ),
        ("bool_created_at", {**base_spec, "created_at": True}, "invalid_input_spec_created_at"),
        (
            "str_created_at",
            {**base_spec, "created_at": "not-an-int"},
            "invalid_input_spec_created_at",
        ),
        ("neg_created_at", {**base_spec, "created_at": -5}, "invalid_input_spec_created_at"),
    )

    for case_name, tampered_spec, expected_reason in invalid_cases:
        bad_spec_path = Path(tmp_path) / f"bad_spec_{case_name}.json"
        bad_spec_path.write_text(json.dumps(tampered_spec, sort_keys=True), encoding="utf-8")

        args = parser.parse_args(["export", "--input-spec", str(bad_spec_path)])
        with pytest.raises(AssurancePreconditionError) as exc_info:
            cli_mod.export_package_from_args(args)
        assert exc_info.value.reason == expected_reason

        rc = cli_mod.main(["export", "--input-spec", str(bad_spec_path)])
        assert rc == 1
        err_out = json.loads(capsys.readouterr().out)
        assert err_out["exported"] is False
        assert err_out["global_agi_validated"] is False
        assert err_out["reason"] == expected_reason


def test_blind_replication_cli_load_key_registry_rejects_non_string_and_invalid_hex_fail_closed(
    tmp_path,
    capsys,
) -> None:
    """Consumidor F0.2 fail-closed (D5/G2): _load_key_registry rejeita não-strings e hex inválido sem crash em verify e verify-patchwork-level4."""
    import importlib.util
    import json
    from pathlib import Path

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_f02_registry", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    # Exporta pacote patchwork válido para testar verify e verify-patchwork-level4 ponta a ponta
    pkg_path = Path(tmp_path) / "patchwork_pkg.json"
    rc_exp = cli_mod.main(["export", "--demo-fixture", "--output", str(pkg_path)])
    assert rc_exp == 0
    capsys.readouterr()

    bad_registry_cases = (
        (
            "non_str_trusted",
            {"trusted_pubkeys": [12345], "revoked_pubkeys": []},
            "invalid_external_registry_trusted_pubkeys",
        ),
        (
            "non_str_revoked",
            {"trusted_pubkeys": [], "revoked_pubkeys": [True]},
            "invalid_external_registry_revoked_pubkeys",
        ),
        (
            "invalid_hex_trusted",
            {"trusted_pubkeys": ["not-valid-hex"], "revoked_pubkeys": []},
            "invalid_evaluator_pubkey",
        ),
    )

    for case_name, reg_payload, expected_reason in bad_registry_cases:
        reg_path = Path(tmp_path) / f"bad_reg_{case_name}.json"
        reg_path.write_text(json.dumps(reg_payload, sort_keys=True), encoding="utf-8")

        # 1. Falha fechada direta em _load_key_registry()
        with pytest.raises(AssurancePreconditionError) as exc_reg:
            cli_mod._load_key_registry(
                registry_path=reg_path,
                inline_pubkeys=(),
                label="external_registry",
            )
        assert exc_reg.value.reason == expected_reason

        # 2. cli.main(["verify", ...]) retorna rc=1 com JSON estruturado (sem crash não tratado)
        rc_verify = cli_mod.main(
            [
                "verify",
                "--package",
                str(pkg_path),
                "--external-registry",
                str(reg_path),
                "--now",
                str(NOW),
            ]
        )
        assert rc_verify == 1
        verify_out = json.loads(capsys.readouterr().out)
        assert verify_out["passed"] is False
        assert verify_out["global_agi_validated"] is False
        assert expected_reason in verify_out["reasons"]

        # 3. cli.main(["verify-patchwork-level4", ...]) retorna rc=1 com JSON estruturado (sem crash não tratado)
        rc_l4 = cli_mod.main(
            [
                "verify-patchwork-level4",
                "--package",
                str(pkg_path),
                "--external-registry",
                str(reg_path),
                "--now",
                str(NOW),
            ]
        )
        assert rc_l4 == 1
        l4_out = json.loads(capsys.readouterr().out)
        assert l4_out["passed"] is False
        assert l4_out["global_agi_validated"] is False
        assert expected_reason in l4_out["reasons"]


def test_model_passport_rejects_disguised_and_empty_hybrid():
    """Teste consumidor ARCH-G1: rejeita híbrido disfarçado, HYBRID_EXPLICIT_STATE vazio e OUT_OF_CLASS no ModelPassport."""
    import copy

    from arkhe_runtime.arch_expressivity_contract import (
        REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
        REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        ArchExpressivityContractError,
        ArchExpressivityDeclaration,
        ExpressivityClass,
        validate_arch_expressivity_declaration,
        validate_expressivity_fields_for_promotion,
    )
    from arkhe_runtime.model_artifact_manifest import (
        MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
        MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    )
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        ModelAssuranceStage,
        ModelPassportValidationError,
        PassportKind,
        compute_model_passport_digest,
        parse_model_passport_dict,
        validate_model_passport,
    )

    def _base_passport_payload() -> dict[str, object]:
        return {
            "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
            "passport_id": "passport-arkhe-arch-g1-seed-001",
            "passport_kind": PassportKind.SEED.value,
            "epistemic_state": "EMPIRICALLY_TESTED",
            "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
            "identity": {
                "model_id": "arkhe-seed-arch-g1-v1.0.0",
                "model_version": "v1.0.0",
                "scale_tier": "1B",
                "architecture_family": "dense_transformer",
                "parent_ids": [],
                "is_open_weight": False,
                "allowed_interface": "GATED_EXECUTION",
                "expressivity_class": "TC0",
            },
            "weights": {
                "weights_sha256": _hex64("1"),
                "format": "arkhe_weights_v1",
                "total_params": 1_000_000_000,
                "active_params": 1_000_000_000,
                "d_model": 2048,
                "n_layers": 24,
                "n_heads": 16,
                "n_kv_heads": 4,
                "ffn_hidden_dim": 5632,
                "max_seq_len": 4096,
                "qat_profile_digest": _hex64("2"),
                "hf_commit_sha": "a" * 40,
            },
            "tokenizer": {
                "tokenizer_digest": _hex64("3"),
                "vocab_size": 65_536,
                "pt_br_fertility": 1.32,
                "code_fertility": 1.15,
                "single_digit_split_rate": 1.0,
                "fertility_report_digest": _hex64("4"),
            },
            "training": {
                "f1_experiment_hash": _hex64("5"),
                "dataset_manifest_blake3": _hex64("6"),
                "shard_report_digest": _hex64("7"),
                "training_data_provenance_digest": _hex64("8"),
                "versioned_data_card_digest": _hex64("9"),
                "arch_contract_digest": _hex64("a"),
                "mup_coordinate_digest": _hex64("b"),
                "isoflop_forecast_id": "isoflop-fc-passport-arch-g1-001",
                "generalization_hypothesis_digest": _hex64("c"),
                "generalization_gate_passed": True,
                "eval_contamination_rate_pct": 0.0,
                "seed": 2026,
                "tokens_seen": 100_000_000,
            },
            "transfers": [],
            "evaluation": {
                "f2_independent_eval_digest": _hex64("d"),
                "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                "vector_v": {
                    "C": 0.80,
                    "R": 0.96,
                    "G": 0.82,
                    "T": 0.78,
                    "E": 0.85,
                    "S": 0.99,
                    "P": 1.0,
                },
                "external_replication_count": 1,
                "global_agi_validated": False,
            },
            "safety": {
                "safety_approved": True,
                "safety_suite_digest": _hex64("e"),
                "containment_policy_digest": _hex64("f"),
                "known_limitations": [
                    "out_of_class_permutation_composition_without_external_state"
                ],
            },
            "provenance": {
                "manifest_schema_version": MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
                "manifest_digest": _hex64("1"),
                "harness_digest_sha256": _hex64("2"),
                "promotion_decision_digest": None,
                "signer_id": "arkhe-foundry-signer-01",
                "signer_pubkey_hex": _hex64("3"),
                "signature_algorithm": MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
                "signature_hex": _hex64("4") * 2,
                "signed_at_unix": 1_760_000_000,
            },
        }

    # 1. Compatibilidade retroativa: JSON legado sem os 4 campos híbridos é aceito com defaults fail-closed
    legacy_passport = parse_model_passport_dict(_base_passport_payload())
    assert legacy_passport.identity.uses_external_tools is False
    assert legacy_passport.identity.uses_external_memory is False
    assert legacy_passport.identity.uses_explicit_state_scratchpad is False
    assert legacy_passport.identity.external_capabilities == ()

    # 2. Híbrido disfarçado como classe pura (flags, external_capabilities e architecture_family) -> bloqueado fail-closed
    disguised_cases = (
        {"expressivity_class": "TC0", "uses_external_tools": True},
        {"expressivity_class": "TC0", "uses_external_memory": True},
        {"expressivity_class": "NC1", "uses_explicit_state_scratchpad": True},
        {"expressivity_class": "TC0", "external_capabilities": ["python_repl"]},
        {"expressivity_class": "TC0", "architecture_family": "hybrid_tool_transformer"},
    )
    for overrides in disguised_cases:
        payload = copy.deepcopy(_base_passport_payload())
        payload["identity"].update(overrides)  # type: ignore[union-attr]
        with pytest.raises(ModelPassportValidationError) as exc_disguised:
            parse_model_passport_dict(payload)
        assert exc_disguised.value.reason == REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS

    # 3. HYBRID_EXPLICIT_STATE vazio (sem ferramentas, memória, scratchpad, capacidades nem família híbrida) -> bloqueado fail-closed
    empty_hybrid_payload = copy.deepcopy(_base_passport_payload())
    empty_hybrid_payload["identity"]["expressivity_class"] = (  # type: ignore[index]
        ExpressivityClass.HYBRID_EXPLICIT_STATE.value
    )
    with pytest.raises(ModelPassportValidationError) as exc_empty_passport:
        parse_model_passport_dict(empty_hybrid_payload)
    assert exc_empty_passport.value.reason == REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS

    # Regra simétrica também enforçada diretamente no contrato ARCH-G1 e na validação de promoção
    with pytest.raises(ArchExpressivityContractError) as exc_empty_decl:
        validate_arch_expressivity_declaration(
            ArchExpressivityDeclaration(
                expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
                architecture_family="dense_transformer",
            )
        )
    assert exc_empty_decl.value.reason == REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS

    promo_reasons = validate_expressivity_fields_for_promotion(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="dense_transformer",
    )
    assert REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS in promo_reasons

    # 4. OUT_OF_CLASS no ModelPassport -> bloqueado fail-closed
    out_of_class_payload = copy.deepcopy(_base_passport_payload())
    out_of_class_payload["identity"]["expressivity_class"] = ExpressivityClass.OUT_OF_CLASS.value  # type: ignore[index]
    with pytest.raises(ModelPassportValidationError) as exc_ooc:
        parse_model_passport_dict(out_of_class_payload)
    assert exc_ooc.value.reason == REASON_ARCH_G1_OUT_OF_CLASS_REJECTED

    # 5. Controle positivo: HYBRID_EXPLICIT_STATE com sinais explícitos é aceito e reflete no digest canônico
    valid_hybrid_payload = copy.deepcopy(_base_passport_payload())
    valid_hybrid_payload["identity"].update(  # type: ignore[union-attr]
        {
            "expressivity_class": ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
            "uses_external_tools": True,
            "uses_external_memory": False,
            "uses_explicit_state_scratchpad": True,
            "external_capabilities": ["python_repl", "wormgraph_memory"],
        }
    )
    valid_hybrid_passport = validate_model_passport(parse_model_passport_dict(valid_hybrid_payload))
    assert valid_hybrid_passport.identity.uses_external_tools is True
    assert valid_hybrid_passport.identity.uses_explicit_state_scratchpad is True
    assert valid_hybrid_passport.identity.external_capabilities == (
        "python_repl",
        "wormgraph_memory",
    )

    mutated_caps_payload = copy.deepcopy(valid_hybrid_payload)
    mutated_caps_payload["identity"]["external_capabilities"] = ["python_repl"]  # type: ignore[index]
    mutated_hybrid_passport = parse_model_passport_dict(mutated_caps_payload)
    assert compute_model_passport_digest(valid_hybrid_passport) != compute_model_passport_digest(
        mutated_hybrid_passport
    )


def test_patchwork_assurance_local_isfinite_guard_rejects_ieee754_overflow(tmp_path) -> None:
    """Consumidor F0.1 fail-closed: _load_seed_metrics_file() e _load_strict_assurance_json() rejeitam overflow IEEE-754 (1e309/-1e309)."""
    import importlib.util
    from pathlib import Path

    from arkhe_runtime.independent_assurance import (
        _NON_FINITE_JSON_ERROR_REASON,
        _load_strict_assurance_json,
        deserialize_blind_replication_package,
    )

    runtime_root = Path(__file__).resolve().parents[1]
    cli_path = runtime_root / "scripts" / "blind_replication_cli.py"
    spec = importlib.util.spec_from_file_location("blind_replication_cli_isfinite", cli_path)
    assert spec is not None and spec.loader is not None
    cli_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli_mod)

    # Controle positivo: valores finitos permanecem aceitos em ambos os consumidores.
    valid_flat_path = Path(tmp_path) / "valid_flat_metrics.json"
    valid_flat_path.write_text('{"ood_score": 0.92, "latency_ms": 12.5}', encoding="utf-8")
    assert cli_mod._load_seed_metrics_file(valid_flat_path, label="reference_metrics") == {
        "default": {"ood_score": 0.92, "latency_ms": 12.5}
    }
    valid_nested_path = Path(tmp_path) / "valid_nested_metrics.json"
    valid_nested_path.write_text('{"seed_1": {"ood_score": 0.88}}', encoding="utf-8")
    assert cli_mod._load_seed_metrics_file(valid_nested_path, label="replicated_metrics") == {
        "seed_1": {"ood_score": 0.88}
    }
    assert _load_strict_assurance_json(
        '{"score": 0.95, "nested": [1.0, {"delta": -0.25}]}',
        error_reason="invalid_blind_replication_package_json",
    ) == {"score": 0.95, "nested": [1.0, {"delta": -0.25}]}

    # 1. blind_replication_cli._load_seed_metrics_file(): formato plano e por seed com 1e309 / -1e309
    for idx, token in enumerate(("1e309", "-1e309")):
        flat_overflow = Path(tmp_path) / f"flat_overflow_{idx}.json"
        flat_overflow.write_text(f'{{"ood_score": {token}}}', encoding="utf-8")
        with pytest.raises(AssurancePreconditionError) as exc_flat:
            cli_mod._load_seed_metrics_file(flat_overflow, label="reference_metrics")
        assert exc_flat.value.reason == cli_mod._NON_FINITE_METRIC_ERROR_REASON

        nested_overflow = Path(tmp_path) / f"nested_overflow_{idx}.json"
        nested_overflow.write_text(f'{{"seed_1": {{"ood_score": {token}}}}}', encoding="utf-8")
        with pytest.raises(AssurancePreconditionError) as exc_nested:
            cli_mod._load_seed_metrics_file(nested_overflow, label="replicated_metrics")
        assert exc_nested.value.reason == cli_mod._NON_FINITE_METRIC_ERROR_REASON

    # 2. independent_assurance._load_strict_assurance_json() e consumidor deserialize_blind_replication_package()
    for token in ("1e309", "-1e309"):
        for raw_payload in (
            token,
            f'{{"metric": {token}}}',
            f'{{"nested": [{{"items": [{token}]}}]}}',
        ):
            with pytest.raises(AssurancePreconditionError) as exc_assurance:
                _load_strict_assurance_json(
                    raw_payload,
                    error_reason="invalid_blind_replication_package_json",
                )
            assert exc_assurance.value.reason == _NON_FINITE_JSON_ERROR_REASON

        with pytest.raises(AssurancePreconditionError) as exc_pkg:
            deserialize_blind_replication_package(f'{{"reference_metrics": {{"score": {token}}}}}')
        assert exc_pkg.value.reason == _NON_FINITE_JSON_ERROR_REASON


def test_arch_g1_rejects_empty_hybrid_explicit_state_and_passport_disguise() -> None:
    """Teste consumidor ARCH-G1 (Guardrail #1): rejeita HYBRID_EXPLICIT_STATE vazio e disfarce/OUT_OF_CLASS no ModelPassport."""
    import copy

    from arkhe_runtime.arch_expressivity_contract import (
        REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
        REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        ExpressivityClass,
    )
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        ModelAssuranceStage,
        ModelPassportValidationError,
        PassportKind,
        parse_model_passport_dict,
        validate_model_passport,
    )

    fx = _make_full_f1_to_f5_fixture()
    atts, reps = _sign_convergent_external_set(fx)
    f6_decision = fx["instrument"].evaluate_independent_assurance(
        gate_id="gate-f6-arch-g1-empty-hybrid",
        bundle=fx["bundle"],
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-arch-g1-empty-hybrid-v1",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        now=NOW,
    )
    f4_forecast = ForecastRecord(
        forecast_id="isoflop-fc-arch-g1-empty-001",
        experiment_id=fx["manifest"].experiment_id,
        dependency_root_digest=fx["manifest"].dependency_graph().root_digest(),
        predicted_metric="cross_entropy_loss",
        predicted_value=1.41,
        confidence_interval=(1.34, 1.48),
        horizon_label="isoflop-1e22",
        issued_at=NOW - 50,
    )
    weights_sha256 = _hex64("7")
    gate = PretrainingPromotionGate(min_external_replications=1)

    # 1. PretrainingPromotionGate.evaluate() deve rejeitar HYBRID_EXPLICIT_STATE sem sinais externos
    empty_hybrid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=fx["manifest"].artifact_digest(),
        isoflop_forecast_id=f4_forecast.forecast_id,
        f2_independent_eval_digest=fx["f2_verdict"].measurement.digest(),
        f6_assurance_verdict=f6_decision.status,
        weights_sha256=weights_sha256,
        external_replication_count=len(f6_decision.verified_blind_replications),
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98, "ece": 0.04},
        f6_decision_digest=f6_decision.decision_digest,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="dense_transformer",
        uses_external_tools=False,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=(),
        global_agi_validated=False,
    )
    dec_empty_hybrid = gate.evaluate(
        empty_hybrid_bundle,
        expected_weights_sha256=weights_sha256,
        f1_manifest=fx["manifest"],
        f2_verdict=fx["f2_verdict"],
        f4_forecast=f4_forecast,
        f6_decision=f6_decision,
        now=NOW,
    )
    assert dec_empty_hybrid.eligible is False
    assert dec_empty_hybrid.status is AssuranceGateStatus.FAILED
    assert REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS in dec_empty_hybrid.reasons

    # 2. validate_model_passport() deve rejeitar disfarce (ssm_melhorado, rag_tool_agent), OUT_OF_CLASS e HYBRID vazio
    base_passport_dict = {
        "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
        "passport_id": "passport-arkhe-arch-g1-v1.0.0",
        "passport_kind": PassportKind.SEED.value,
        "epistemic_state": "EMPIRICALLY_TESTED",
        "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
        "identity": {
            "model_id": "arkhe-seed-arch-g1",
            "model_version": "v1.0.0",
            "scale_tier": "1B",
            "architecture_family": "dense_transformer",
            "parent_ids": [],
            "is_open_weight": False,
            "allowed_interface": "GATED_EXECUTION",
            "expressivity_class": "TC0",
        },
        "weights": {
            "weights_sha256": weights_sha256,
            "format": "arkhe_weights_v1",
            "total_params": 1_000_000_000,
            "active_params": 1_000_000_000,
            "d_model": 2048,
            "n_layers": 24,
            "n_heads": 16,
            "n_kv_heads": 8,
            "ffn_hidden_dim": 5504,
            "max_seq_len": 4096,
            "qat_profile_digest": _hex64("2"),
            "hf_commit_sha": "a" * 40,
        },
        "tokenizer": {
            "tokenizer_digest": _hex64("3"),
            "vocab_size": 65_536,
            "pt_br_fertility": 1.38,
            "code_fertility": 1.24,
            "single_digit_split_rate": 1.0,
            "fertility_report_digest": _hex64("4"),
        },
        "training": {
            "f1_experiment_hash": fx["manifest"].artifact_digest(),
            "dataset_manifest_blake3": _hex64("5"),
            "shard_report_digest": _hex64("6"),
            "training_data_provenance_digest": _hex64("8"),
            "versioned_data_card_digest": _hex64("9"),
            "arch_contract_digest": _hex64("a"),
            "mup_coordinate_digest": _hex64("b"),
            "isoflop_forecast_id": f4_forecast.forecast_id,
            "generalization_hypothesis_digest": _hex64("c"),
            "generalization_gate_passed": True,
            "eval_contamination_rate_pct": 0.0,
            "seed": 42,
            "tokens_seen": 100_000_000,
        },
        "transfers": [],
        "evaluation": {
            "f2_independent_eval_digest": fx["f2_verdict"].measurement.digest(),
            "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
            "vector_v": {
                "C": 0.85,
                "R": 0.96,
                "G": 0.84,
                "T": 0.80,
                "E": 0.78,
                "S": 0.99,
                "P": 1.0,
            },
            "external_replication_count": 1,
            "global_agi_validated": False,
        },
        "safety": {
            "safety_approved": True,
            "safety_suite_digest": _hex64("d"),
            "containment_policy_digest": _hex64("e"),
            "known_limitations": ["TC0 sem composicao de permutacao S5 sem estado externo"],
        },
        "provenance": {
            "manifest_schema_version": "arkhe.w3.model-artifact-manifest.v1",
            "manifest_digest": _hex64("f"),
            "harness_digest_sha256": _hex64("1"),
            "promotion_decision_digest": None,
            "signer_id": "arkhe-foundry-signer-01",
            "signer_pubkey_hex": "1" * 64,
            "signature_algorithm": "Ed25519",
            "signature_hex": "2" * 128,
            "signed_at_unix": NOW,
        },
    }

    valid_passport = parse_model_passport_dict(base_passport_dict)
    assert validate_model_passport(valid_passport) == valid_passport

    for bad_family, bad_class, expected_reason in (
        ("ssm_melhorado", "TC0", REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS),
        ("rag_tool_agent", "TC0", REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS),
        ("dense_transformer", "OUT_OF_CLASS", REASON_ARCH_G1_OUT_OF_CLASS_REJECTED),
        (
            "dense_transformer",
            "HYBRID_EXPLICIT_STATE",
            REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        ),
    ):
        tampered_dict = copy.deepcopy(base_passport_dict)
        tampered_dict["identity"]["architecture_family"] = bad_family
        tampered_dict["identity"]["expressivity_class"] = bad_class
        with pytest.raises(ModelPassportValidationError) as exc_passport:
            parse_model_passport_dict(tampered_dict)
        assert exc_passport.value.reason == expected_reason
        assert expected_reason in exc_passport.value.reasons

        tampered_obj = replace(
            valid_passport,
            identity=replace(
                valid_passport.identity,
                architecture_family=bad_family,
                expressivity_class=bad_class,
            ),
        )
        with pytest.raises(ModelPassportValidationError) as exc_direct:
            validate_model_passport(tampered_obj)
        assert exc_direct.value.reason == expected_reason

        dec_gate_passport = gate.evaluate(
            replace(
                empty_hybrid_bundle,
                expressivity_class=ExpressivityClass.TC0,
            ),
            expected_weights_sha256=weights_sha256,
            f1_manifest=fx["manifest"],
            f2_verdict=fx["f2_verdict"],
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            model_passport=tampered_obj,
            now=NOW,
        )
        assert dec_gate_passport.eligible is False
        assert expected_reason in dec_gate_passport.reasons

    # 3. Controle positivo: HYBRID_EXPLICIT_STATE com família híbrida explícita é aceito no ModelPassport
    valid_hybrid_passport = replace(
        valid_passport,
        identity=replace(
            valid_passport.identity,
            architecture_family="hybrid_tool_transformer",
            expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
        ),
    )
    assert validate_model_passport(valid_hybrid_passport) == valid_hybrid_passport


def test_model_foundry_parsers_reject_f01_strict_json_vectors() -> None:
    """Garante disciplina F0.1 (`strict_json_loads`) nos 3 parsers JSON de `model_foundry_*`.

    Rejeita fail-closed com `REASON_INVALID_STRICT_JSON` e `invariant="ARK-M10"`:
    - chaves duplicadas exatas (`safety_approved`, `verdict`, `decision`);
    - colisões de chaves após normalização Unicode NFC/NFD;
    - overflow numérico IEEE-754 (`1e309`) e constantes não finitas (`NaN`, `Infinity`);
    - surrogates UTF-16 isolados (`\\ud800` escapado e `"\\ud800"` literal).
    """
    import json

    from arkhe_runtime.model_artifact_manifest import (
        MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
        MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    )
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        REASON_INVALID_STRICT_JSON,
        ModelAssuranceStage,
        ModelPassportValidationError,
        PassportKind,
        VectorV,
        VectorVEvaluationInput,
        compute_model_passport_digest,
        parse_model_passport_json,
    )
    from arkhe_runtime.model_foundry_growth import (
        GrowthAxis,
        GrowthCertificateValidationError,
        GrowthVerdict,
        TransformationContractValidationError,
        TransformationDecision,
        TransformationEvidence,
        TransformationOperation,
        TransformationPostconditions,
        TransformationPreconditions,
        TransformationType,
        build_growth_certificate,
        build_transformation_contract,
        compute_growth_certificate_digest,
        compute_transformation_contract_digest,
        evaluate_post_train_competence_retention,
        execute_progressive_growth,
        growth_certificate_to_canonical_dict,
        init_progressive_growth_model,
        parse_growth_certificate_json,
        parse_transformation_contract_json,
        transformation_contract_to_canonical_dict,
    )

    passport_dict: dict[str, object] = {
        "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
        "passport_id": "passport-arkhe-f01-strict-v1.0.0",
        "passport_kind": PassportKind.SEED.value,
        "epistemic_state": "EMPIRICALLY_TESTED",
        "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
        "identity": {
            "model_id": "arkhe-seed-f01-strict",
            "model_version": "v1.0.0",
            "scale_tier": "1B",
            "architecture_family": "dense_transformer",
            "parent_ids": [],
            "is_open_weight": False,
            "allowed_interface": "GATED_EXECUTION",
            "expressivity_class": "TC0",
        },
        "weights": {
            "weights_sha256": _hex64("1"),
            "format": "arkhe_weights_v1",
            "total_params": 1_000_000_000,
            "active_params": 1_000_000_000,
            "d_model": 2048,
            "n_layers": 24,
            "n_heads": 16,
            "n_kv_heads": 8,
            "ffn_hidden_dim": 5504,
            "max_seq_len": 4096,
            "qat_profile_digest": _hex64("2"),
            "hf_commit_sha": "a" * 40,
        },
        "tokenizer": {
            "tokenizer_digest": _hex64("3"),
            "vocab_size": 65_536,
            "pt_br_fertility": 1.38,
            "code_fertility": 1.24,
            "single_digit_split_rate": 1.0,
            "fertility_report_digest": _hex64("4"),
        },
        "training": {
            "f1_experiment_hash": _hex64("5"),
            "dataset_manifest_blake3": _hex64("6"),
            "shard_report_digest": _hex64("7"),
            "training_data_provenance_digest": _hex64("8"),
            "versioned_data_card_digest": _hex64("9"),
            "arch_contract_digest": _hex64("a"),
            "mup_coordinate_digest": _hex64("b"),
            "isoflop_forecast_id": "forecast-f01-strict-01",
            "generalization_hypothesis_digest": _hex64("c"),
            "generalization_gate_passed": True,
            "eval_contamination_rate_pct": 0.0,
            "seed": 42,
            "tokens_seen": 100_000_000,
        },
        "transfers": [],
        "evaluation": {
            "f2_independent_eval_digest": _hex64("d"),
            "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
            "vector_v": {
                "C": 0.85,
                "R": 0.96,
                "G": 0.84,
                "T": 0.80,
                "E": 0.78,
                "S": 0.99,
                "P": 1.0,
            },
            "external_replication_count": 1,
            "global_agi_validated": False,
        },
        "safety": {
            "safety_approved": True,
            "safety_suite_digest": _hex64("e"),
            "containment_policy_digest": _hex64("f"),
            "known_limitations": ["TC0 sem composicao de permutacao S5 sem estado externo"],
        },
        "provenance": {
            "manifest_schema_version": MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
            "manifest_digest": _hex64("1"),
            "harness_digest_sha256": _hex64("2"),
            "promotion_decision_digest": None,
            "signer_id": "arkhe-foundry-signer-01",
            "signer_pubkey_hex": "1" * 64,
            "signature_algorithm": MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
            "signature_hex": "2" * 128,
            "signed_at_unix": NOW,
        },
    }

    parent = init_progressive_growth_model(
        vocab_size=24, d_model=12, ffn_dim=24, n_layers=2, seed=2026
    )
    width_res = execute_progressive_growth(
        parent, growth_axis=GrowthAxis.WIDTH, extra_d_model=4, extra_ffn_dim=8, seed=7
    )
    baseline = VectorV(C=0.80, R=0.95, G=0.82, T=0.78, E=0.75, S=0.99, P=1.0)
    candidate = VectorV(C=0.83, R=0.96, G=0.84, T=0.80, E=0.77, S=0.99, P=1.0)
    retention, post_verdict, _ = evaluate_post_train_competence_retention(
        evaluation_executed=True,
        baseline_eval_digest=_hex64("1"),
        child_eval_digest=_hex64("2"),
        vector_v_input=VectorVEvaluationInput(
            candidate=candidate,
            baseline=baseline,
            executor_id="exec-growth-01",
            evaluator_id="eval-independent-01",
            generalization_gate_passed=True,
            eval_contamination_rate_pct=0.0,
            seeds_evaluated=3,
            min_required_seeds=3,
        ),
    )
    assert post_verdict is GrowthVerdict.ACCEPTED
    cert = build_growth_certificate(
        certificate_id="gcert-f01-strict-001",
        transformation_contract_id="tcontract-f01-strict-001",
        parent_model_id="arkhe-seed-100m-v1.0.0",
        child_model_id="arkhe-evolved-300m-v1.1.0",
        growth_result=width_res,
        post_train_retention=retention,
        evaluator_id="eval-independent-01",
        evaluated_at_unix=NOW,
        post_train_verdict=post_verdict,
    )
    cert_dict = growth_certificate_to_canonical_dict(cert)
    contract = build_transformation_contract(
        contract_id="tcontract-f01-strict-001",
        transformation_type=TransformationType.PROGRESSIVE_GROWTH,
        preconditions=TransformationPreconditions(
            source_model_ids=("arkhe-seed-100m-v1.0.0",),
            source_weights_sha256=(width_res.parent_weights_sha256,),
            target_model_id="arkhe-evolved-300m-v1.1.0",
            structural_compatibility_verified=True,
            compatibility_report_digest=_hex64("3"),
            policy_approval_digest=_hex64("5"),
            executor_id="exec-growth-01",
            evaluator_id="eval-independent-01",
        ),
        operation=TransformationOperation(
            operator_name="arkhe-progressive-growth-v1",
            parameters_digest=width_res.parameters_digest,
            input_artifact_digests=(width_res.parent_weights_sha256,),
            output_weights_sha256=width_res.child_weights_sha256,
            output_passport_digest=_hex64("4"),
            seed=7,
            executed_at_unix=NOW,
        ),
        postconditions=TransformationPostconditions(
            structural_integrity_passed=True,
            nan_or_inf_detected=False,
            regression_check_passed=True,
        ),
        evidence=TransformationEvidence(
            baseline_eval_digest=_hex64("1"),
            candidate_eval_digest=_hex64("2"),
            logs_sha256=_hex64("6"),
            growth_certificate_digest=compute_growth_certificate_digest(cert),
        ),
        decided_at_unix=NOW,
        growth_certificate=cert,
    )
    assert contract.promotion.decision is TransformationDecision.ACCEPTED
    contract_dict = transformation_contract_to_canonical_dict(contract)

    # Controles positivos: JSON válido canônico continua aceito pelos 3 parsers
    valid_passport_json = json.dumps(passport_dict)
    valid_cert_json = json.dumps(cert_dict)
    valid_contract_json = json.dumps(contract_dict)
    assert compute_model_passport_digest(
        parse_model_passport_json(valid_passport_json)
    ) == compute_model_passport_digest(parse_model_passport_json(valid_passport_json))
    assert compute_growth_certificate_digest(
        parse_growth_certificate_json(valid_cert_json)
    ) == compute_growth_certificate_digest(cert)
    assert compute_transformation_contract_digest(
        parse_transformation_contract_json(valid_contract_json)
    ) == compute_transformation_contract_digest(contract)

    nfc_key = "caf\u00e9"
    nfd_key = "cafe\u0301"
    nfc_collision_json = f'{{"{nfc_key}": 1, "{nfd_key}": 2}}'

    # 1) ModelPassport: chaves duplicadas, NFC, overflow 1e309, NaN e surrogates UTF-16
    passport_vectors = (
        (
            "duplicate_key_safety_approved",
            valid_passport_json.replace(
                '"safety_approved": true',
                '"safety_approved": false, "safety_approved": true',
                1,
            ),
        ),
        ("nfc_key_collision_standalone", nfc_collision_json),
        (
            "nfc_key_collision_embedded",
            valid_passport_json[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
        ),
        (
            "ieee754_overflow_1e309",
            valid_passport_json.replace('"pt_br_fertility": 1.38', '"pt_br_fertility": 1e309', 1),
        ),
        (
            "non_finite_nan",
            valid_passport_json.replace('"pt_br_fertility": 1.38', '"pt_br_fertility": NaN', 1),
        ),
        (
            "utf16_escaped_surrogate",
            valid_passport_json.replace(
                '"passport-arkhe-f01-strict-v1.0.0"',
                '"passport-arkhe-\\ud800"',
                1,
            ),
        ),
        (
            "utf16_literal_surrogate",
            valid_passport_json.replace(
                '"passport-arkhe-f01-strict-v1.0.0"',
                '"passport-arkhe-\ud800"',
                1,
            ),
        ),
    )
    for label, bad_payload in passport_vectors:
        assert bad_payload != valid_passport_json, f"Vetor {label} não alterou o payload"
        with pytest.raises(ModelPassportValidationError) as exc_passport:
            parse_model_passport_json(bad_payload)
        assert exc_passport.value.reason == REASON_INVALID_STRICT_JSON, (
            f"ModelPassport/{label}: esperado {REASON_INVALID_STRICT_JSON}, obtido {exc_passport.value.reason}"
        )
        assert exc_passport.value.invariant == "ARK-M10"

    # 2) GrowthCertificate: chaves duplicadas, NFC, overflow 1e309 e surrogates UTF-16
    cert_vectors = (
        (
            "duplicate_key_verdict",
            valid_cert_json.replace(
                '"verdict": "ACCEPTED"',
                '"verdict": "REJECTED", "verdict": "ACCEPTED"',
                1,
            ),
        ),
        ("nfc_key_collision_standalone", nfc_collision_json),
        (
            "nfc_key_collision_embedded",
            valid_cert_json[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
        ),
        (
            "ieee754_overflow_1e309",
            valid_cert_json.replace(
                f'"max_abs_logit_diff": {cert_dict["pre_train_functional_preservation"]["max_abs_logit_diff"]}',
                '"max_abs_logit_diff": 1e309',
                1,
            ),
        ),
        (
            "utf16_escaped_surrogate",
            valid_cert_json.replace(
                '"gcert-f01-strict-001"',
                '"gcert-\\ud800"',
                1,
            ),
        ),
        (
            "utf16_literal_surrogate",
            valid_cert_json.replace(
                '"gcert-f01-strict-001"',
                '"gcert-\ud800"',
                1,
            ),
        ),
    )
    for label, bad_payload in cert_vectors:
        assert bad_payload != valid_cert_json, f"Vetor {label} não alterou o payload"
        with pytest.raises(GrowthCertificateValidationError) as exc_cert:
            parse_growth_certificate_json(bad_payload)
        assert exc_cert.value.reason == REASON_INVALID_STRICT_JSON, (
            f"GrowthCertificate/{label}: esperado {REASON_INVALID_STRICT_JSON}, obtido {exc_cert.value.reason}"
        )
        assert exc_cert.value.invariant == "ARK-M10"

    # 3) TransformationContract: chaves duplicadas, NFC, overflow 1e309 e surrogates UTF-16
    contract_vectors = (
        (
            "duplicate_key_decision",
            valid_contract_json.replace(
                '"decision": "ACCEPTED"',
                '"decision": "REJECTED", "decision": "ACCEPTED"',
                1,
            ),
        ),
        ("nfc_key_collision_standalone", nfc_collision_json),
        (
            "nfc_key_collision_embedded",
            valid_contract_json[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
        ),
        (
            "ieee754_overflow_1e309",
            valid_contract_json.replace(
                f'"seed": {contract_dict["operation"]["seed"]}',
                '"seed": 1e309',
                1,
            ),
        ),
        (
            "utf16_escaped_surrogate",
            valid_contract_json.replace(
                '"tcontract-f01-strict-001"',
                '"tcontract-\\ud800"',
                1,
            ),
        ),
        (
            "utf16_literal_surrogate",
            valid_contract_json.replace(
                '"tcontract-f01-strict-001"',
                '"tcontract-\ud800"',
                1,
            ),
        ),
    )
    for label, bad_payload in contract_vectors:
        assert bad_payload != valid_contract_json, f"Vetor {label} não alterou o payload"
        with pytest.raises(TransformationContractValidationError) as exc_contract:
            parse_transformation_contract_json(bad_payload)
        assert exc_contract.value.reason == REASON_INVALID_STRICT_JSON, (
            f"TransformationContract/{label}: esperado {REASON_INVALID_STRICT_JSON}, obtido {exc_contract.value.reason}"
        )
        assert exc_contract.value.invariant == "ARK-M10"


def test_model_foundry_modules_forbid_raw_json_loads() -> None:
    """Guarda estrutural AST: nenhum módulo `model_foundry_*.py` pode invocar `json.loads` ou `json.load`."""
    import ast
    from pathlib import Path

    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    module_paths = sorted(runtime_pkg_dir.glob("model_foundry_*.py"))
    discovered_names = {path.name for path in module_paths}
    assert {"model_foundry_assurance.py", "model_foundry_growth.py"}.issubset(discovered_names), (
        f"Módulos model_foundry_*.py esperados ausentes; encontrados: {sorted(discovered_names)}"
    )

    forbidden_json_funcs = {"loads", "load"}
    violations: list[str] = []
    missing_strict_parser: list[str] = []

    for module_path in module_paths:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

        json_module_aliases: set[str] = set()
        direct_loader_aliases: set[str] = set()
        calls_strict_json_loads = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or "json")
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name in forbidden_json_funcs:
                        direct_loader_aliases.add(alias.asname or alias.name)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in forbidden_json_funcs
                and isinstance(func.value, ast.Name)
                and func.value.id in json_module_aliases
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: chamada direta proibida a "
                    f"{func.value.id}.{func.attr}(...)"
                )
            elif isinstance(func, ast.Name) and func.id in direct_loader_aliases:
                violations.append(
                    f"{module_path.name}:{node.lineno}: chamada direta proibida a "
                    f"{func.id}(...) importada de json"
                )
            elif (
                isinstance(func, ast.Name)
                and func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in json_module_aliases
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in forbidden_json_funcs
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: acesso dinâmico proibido "
                    f"getattr({node.args[0].id}, {node.args[1].value!r})"
                )
            elif isinstance(func, ast.Name) and func.id == "strict_json_loads":
                calls_strict_json_loads = True
            elif isinstance(func, ast.Attribute) and func.attr == "strict_json_loads":
                calls_strict_json_loads = True

        if module_path.name in {"model_foundry_assurance.py", "model_foundry_growth.py"} and (
            not calls_strict_json_loads
        ):
            missing_strict_parser.append(module_path.name)

    assert not violations, (
        "Módulos `model_foundry_*.py` não podem invocar `json.loads` ou `json.load` diretamente; "
        f"use `strict_json_loads` (F0.1). Violações AST: {violations}"
    )
    assert not missing_strict_parser, (
        "Módulos `model_foundry_*.py` com parsers JSON devem invocar `strict_json_loads`: "
        f"ausente em {missing_strict_parser}"
    )


def test_model_foundry_hex_validators_reject_whitespace_bypass() -> None:
    """Fail-closed: validadores hex de model_artifact_manifest, model_foundry_assurance e model_foundry_growth rejeitam whitespace interno e nas bordas."""
    import ast
    from pathlib import Path

    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        ModelArtifactManifestError,
    )
    from arkhe_runtime.model_artifact_manifest import (
        _require_non_zero_hex as mam_require_non_zero_hex,
    )
    from arkhe_runtime.model_foundry_assurance import (
        ModelPassportValidationError,
    )
    from arkhe_runtime.model_foundry_assurance import (
        _require_non_zero_hex as mfa_require_non_zero_hex,
    )
    from arkhe_runtime.model_foundry_growth import (
        _require_sha256_hex as mfg_require_sha256_hex,
    )

    assert mam_require_non_zero_hex("a" * 64, "digest") == "a" * 64
    assert mam_require_non_zero_hex("0x" + "a" * 64, "digest") == "a" * 64
    assert mfa_require_non_zero_hex("b" * 64, "digest") == "b" * 64
    assert mfa_require_non_zero_hex("0x" + "b" * 64, "digest") == "b" * 64
    assert (
        mfg_require_sha256_hex("c" * 64, "digest", error_cls=ModelArtifactManifestError) == "c" * 64
    )

    for bad_hex in (
        "a" * 30 + "  " + "b" * 32,
        "0" * 30 + "  " + "0" * 32,
        "a" * 31 + "\t\n" + "b" * 31,
        "a" * 64 + "\n",
        " " + "a" * 64,
        "\t" + "a" * 64 + "\r\n",
        "0x" + "a" * 64 + "\n",
        " 0x" + "a" * 64,
    ):
        with pytest.raises(ModelArtifactManifestError) as exc_mam:
            mam_require_non_zero_hex(bad_hex, "digest")
        assert exc_mam.value.reason == "invalid_digest"

        with pytest.raises(ModelPassportValidationError) as exc_mfa:
            mfa_require_non_zero_hex(bad_hex, "digest")
        assert exc_mfa.value.reason == "invalid_digest"

        with pytest.raises(ModelArtifactManifestError) as exc_mfg:
            mfg_require_sha256_hex(bad_hex, "digest", error_cls=ModelArtifactManifestError)
        assert exc_mfg.value.reason == "invalid_digest"

    # Whitespace nas bordas (espaço, tab, quebra de linha, com e sem prefixo 0x)
    # deve ser rejeitado fail-closed sem .strip() em model_artifact_manifest e model_foundry_assurance.
    for boundary_ws_hex in (
        " " + "a" * 64,
        "a" * 64 + " ",
        "\n" + "a" * 64,
        "a" * 64 + "\n",
        "\t" + "a" * 64,
        "a" * 64 + "\t",
        " \t" + "a" * 64 + "\n ",
        " 0x" + "a" * 64,
        "0x" + "a" * 64 + "\n",
        "\t0x" + "a" * 64 + "\t",
        " " + "a" * 63,
        "a" * 63 + "\n",
    ):
        with pytest.raises(ModelArtifactManifestError) as exc_mam:
            mam_require_non_zero_hex(boundary_ws_hex, "digest")
        assert exc_mam.value.reason == "invalid_digest"

        with pytest.raises(ModelPassportValidationError) as exc_mfa:
            mfa_require_non_zero_hex(boundary_ws_hex, "digest")
        assert exc_mfa.value.reason == "invalid_digest"

    # Guarda estrutural AST: nenhum `assert` nu em model_artifact_manifest.py ou model_foundry_assurance.py
    # (garante que invariantes fail-closed não sejam removidos sob `python -O`).
    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    bare_asserts: list[str] = []
    for filename in ("model_artifact_manifest.py", "model_foundry_assurance.py"):
        module_path = runtime_pkg_dir / filename
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                bare_asserts.append(f"{filename}:{node.lineno}")
    assert not bare_asserts, (
        "Módulos stdlib-only de manifesto/assurance não podem conter `assert` nu "
        f"(removido sob `python -O`): {bare_asserts}"
    )

    # AiArtifactPin deve rejeitar newlines em hf_commit_sha, weights_sha256 e signature_ref
    valid_commit = "a" * 40
    valid_weights = "b" * 64
    valid_sig_ref = "sig:ed25519:h5-v2-whitespace-check"
    assert (
        AiArtifactPin(
            model_id="arkhe/test-model-v1",
            hf_commit_sha=valid_commit,
            weights_sha256=valid_weights,
            policy_epoch=1,
            safety_plane_epoch=1,
            signature_ref=valid_sig_ref,
        ).to_canonical_dict()["hf_commit_sha"]
        == valid_commit
    )

    for pin_kwargs, expected_reason in (
        (
            {
                "hf_commit_sha": valid_commit + "\n",
                "weights_sha256": valid_weights,
                "signature_ref": valid_sig_ref,
            },
            "invalid_hf_commit_sha",
        ),
        (
            {
                "hf_commit_sha": valid_commit,
                "weights_sha256": valid_weights + "\n",
                "signature_ref": valid_sig_ref,
            },
            "invalid_weights_sha256",
        ),
        (
            {
                "hf_commit_sha": valid_commit,
                "weights_sha256": valid_weights,
                "signature_ref": valid_sig_ref + "\n",
            },
            "invalid_signature_ref",
        ),
    ):
        pin = AiArtifactPin(
            model_id="arkhe/test-model-v1",
            policy_epoch=1,
            safety_plane_epoch=1,
            **pin_kwargs,
        )
        with pytest.raises(ModelArtifactManifestError) as exc_pin:
            pin.to_canonical_dict()
        assert exc_pin.value.reason == expected_reason


@pytest.mark.parametrize(
    ("bad_hex", "expected_len"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa" + ("\t" * 60) + "bb", 64),
        ("aa" + ("\n" * 60) + "bb", 64),
        ("0xaa" + (" " * 60) + "bb", 64),
        ("A" * 64, 64),
        ("aa" + (" " * 124) + "bb", 128),
        ("aa" + ("\t" * 124) + "bb", 128),
        ("aa" + ("\n" * 124) + "bb", 128),
        ("A" * 128, 128),
    ],
)
def test_independent_assurance_is_hex_len_rejects_whitespace_and_uppercase(
    bad_hex: str, expected_len: int
) -> None:
    """Validador _is_hex_len de independent_assurance deve rejeitar whitespace interno e maiúsculas."""
    from arkhe_runtime.independent_assurance import _is_hex_len

    assert _is_hex_len(bad_hex, expected_len) is False


@pytest.mark.parametrize(
    ("bad_hex", "length"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa\t" + ("0" * 60) + "bb", 64),
        ("0x" + ("a" * 62), 64),
        ("aa" + (" " * 124) + "bb", 128),
    ],
)
def test_independent_assurance_is_hex_len_rejects_whitespace_bypass(
    bad_hex: str, length: int
) -> None:
    """Fail-closed: independent_assurance._is_hex_len rejeita whitespace interno e prefixo 0x."""
    from arkhe_runtime.independent_assurance import _is_hex_len

    assert _is_hex_len("a" * length, length) is True
    assert _is_hex_len(bad_hex, length) is False


def test_residual_runtime_modules_forbid_manual_fromhex_validators() -> None:
    """Guarda estrutural AST: nenhum dos 11 módulos residuais pode validar hex com `try: bytes.fromhex(...) except ValueError:`."""
    import ast
    from pathlib import Path

    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    target_rel_paths = (
        "eval_harness/instrument.py",
        "eval_harness/decomposition.py",
        "independent_assurance.py",
        "viability_observatory.py",
        "operational_governance.py",
        "metacognition/graduated_response.py",
        "teleology/evaluator.py",
        "social.py",
        "wormgraph_client.py",
        "rvf_rvqs_contract.py",
        "rvf_rvqs_codec.py",
    )

    def _catches_value_error(handler: ast.ExceptHandler) -> bool:
        if handler.type is None:
            return True
        if isinstance(handler.type, ast.Name):
            return handler.type.id in {"ValueError", "Exception"}
        if isinstance(handler.type, ast.Tuple):
            return any(
                isinstance(el, ast.Name) and el.id in {"ValueError", "Exception"}
                for el in handler.type.elts
            )
        return False

    def _is_bytes_fromhex_call(expr: ast.AST) -> bool:
        return (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "fromhex"
            and isinstance(expr.func.value, ast.Name)
            and expr.func.value.id == "bytes"
        )

    violations: list[str] = []
    missing_strict_hex: list[str] = []

    for rel_path in target_rel_paths:
        module_path = runtime_pkg_dir / rel_path
        assert module_path.is_file(), f"Módulo alvo ausente: {rel_path}"
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

        calls_is_strict_hex = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if (isinstance(func, ast.Name) and func.id == "is_strict_hex") or (
                    isinstance(func, ast.Attribute) and func.attr == "is_strict_hex"
                ):
                    calls_is_strict_hex = True

            if isinstance(node, ast.Try) and any(_catches_value_error(h) for h in node.handlers):
                for stmt in node.body:
                    if isinstance(stmt, ast.Expr) and _is_bytes_fromhex_call(stmt.value):
                        violations.append(
                            f"{rel_path}:{stmt.lineno}: validação manual proibida com "
                            "`try: bytes.fromhex(...) except ValueError:`"
                        )
                    elif (
                        isinstance(stmt, ast.Assign)
                        and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)
                        and stmt.targets[0].id == "_"
                        and _is_bytes_fromhex_call(stmt.value)
                    ):
                        violations.append(
                            f"{rel_path}:{stmt.lineno}: validação manual proibida com "
                            "`try: _ = bytes.fromhex(...) except ValueError:`"
                        )

        if not calls_is_strict_hex:
            missing_strict_hex.append(rel_path)

    assert not violations, (
        "Os 11 módulos residuais não podem usar `bytes.fromhex(...)` em blocos "
        "`try/except ValueError` de validação; delegue para `f01_jcs_core.is_strict_hex`. "
        f"Violações AST: {violations}"
    )
    assert not missing_strict_hex, (
        "Todos os 11 módulos residuais devem invocar `f01_jcs_core.is_strict_hex`: "
        f"ausente em {missing_strict_hex}"
    )


def test_validate_model_passport_normalizes_none_expressivity_invariant_to_arch_g1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor ARCH-G1: normaliza invariant=None de ArchExpressivityContractError para 'ARCH-G1'."""
    import arkhe_runtime.model_foundry_assurance as mfa
    from arkhe_runtime.arch_expressivity_contract import ArchExpressivityContractError
    from arkhe_runtime.model_artifact_manifest import (
        MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
        MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
    )
    from arkhe_runtime.model_foundry_assurance import (
        MODEL_PASSPORT_SCHEMA_VERSION,
        ModelAssuranceStage,
        ModelPassportValidationError,
        PassportKind,
        parse_model_passport_dict,
        validate_model_passport,
    )

    passport = parse_model_passport_dict(
        {
            "schema_version": MODEL_PASSPORT_SCHEMA_VERSION,
            "passport_id": "passport-arkhe-arch-g1-invariant-fallback-001",
            "passport_kind": PassportKind.SEED.value,
            "epistemic_state": "EMPIRICALLY_TESTED",
            "lifecycle_stage": ModelAssuranceStage.MODEL_VALIDATED.value,
            "identity": {
                "model_id": "arkhe-seed-arch-g1-fallback-v1.0.0",
                "model_version": "v1.0.0",
                "scale_tier": "1B",
                "architecture_family": "dense_transformer",
                "parent_ids": [],
                "is_open_weight": False,
                "allowed_interface": "GATED_EXECUTION",
                "expressivity_class": "TC0",
            },
            "weights": {
                "weights_sha256": _hex64("1"),
                "format": "arkhe_weights_v1",
                "total_params": 1_000_000_000,
                "active_params": 1_000_000_000,
                "d_model": 2048,
                "n_layers": 24,
                "n_heads": 16,
                "n_kv_heads": 4,
                "ffn_hidden_dim": 5632,
                "max_seq_len": 4096,
                "qat_profile_digest": _hex64("2"),
                "hf_commit_sha": "a" * 40,
            },
            "tokenizer": {
                "tokenizer_digest": _hex64("3"),
                "vocab_size": 65_536,
                "pt_br_fertility": 1.32,
                "code_fertility": 1.15,
                "single_digit_split_rate": 1.0,
                "fertility_report_digest": _hex64("4"),
            },
            "training": {
                "f1_experiment_hash": _hex64("5"),
                "dataset_manifest_blake3": _hex64("6"),
                "shard_report_digest": _hex64("7"),
                "training_data_provenance_digest": _hex64("8"),
                "versioned_data_card_digest": _hex64("9"),
                "arch_contract_digest": _hex64("a"),
                "mup_coordinate_digest": _hex64("b"),
                "isoflop_forecast_id": "isoflop-fc-passport-arch-g1-fallback-001",
                "generalization_hypothesis_digest": _hex64("c"),
                "generalization_gate_passed": True,
                "eval_contamination_rate_pct": 0.0,
                "seed": 2026,
                "tokens_seen": 100_000_000,
            },
            "transfers": [],
            "evaluation": {
                "f2_independent_eval_digest": _hex64("d"),
                "assurance_status": AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                "vector_v": {
                    "C": 0.80,
                    "R": 0.96,
                    "G": 0.82,
                    "T": 0.78,
                    "E": 0.85,
                    "S": 0.99,
                    "P": 1.0,
                },
                "external_replication_count": 1,
                "global_agi_validated": False,
            },
            "safety": {
                "safety_approved": True,
                "safety_suite_digest": _hex64("e"),
                "containment_policy_digest": _hex64("f"),
                "known_limitations": [
                    "out_of_class_permutation_composition_without_external_state"
                ],
            },
            "provenance": {
                "manifest_schema_version": MODEL_ARTIFACT_MANIFEST_SCHEMA_VERSION,
                "manifest_digest": _hex64("1"),
                "harness_digest_sha256": _hex64("2"),
                "promotion_decision_digest": None,
                "signer_id": "arkhe-foundry-signer-01",
                "signer_pubkey_hex": _hex64("3"),
                "signature_algorithm": MODEL_ARTIFACT_SIGNATURE_ALGORITHM,
                "signature_hex": _hex64("4") * 2,
                "signed_at_unix": 1_760_000_000,
            },
        }
    )

    def _raise_without_invariant(_decl: object) -> None:
        err = ArchExpressivityContractError(
            "falha simulada de expressividade sem invariante explícita",
            reason="invalid_expressivity_class",
        )
        err.invariant = None
        raise err

    monkeypatch.setattr(mfa, "validate_arch_expressivity_declaration", _raise_without_invariant)

    with pytest.raises(ModelPassportValidationError) as exc_info:
        validate_model_passport(passport)

    assert exc_info.value.reason == "invalid_expressivity_class"
    assert exc_info.value.invariant == "ARCH-G1"


def test_model_passport_validation_error_normalizes_none_invariant() -> None:
    """Teste consumidor fail-closed: ModelPassportValidationError normaliza invariant=None/vazio."""
    import inspect

    from arkhe_runtime.model_artifact_manifest import MODEL_ARTIFACT_INVARIANT
    from arkhe_runtime.model_foundry_assurance import ModelPassportValidationError

    sig = inspect.signature(ModelPassportValidationError.__init__)
    invariant_annotation = str(sig.parameters["invariant"].annotation)
    assert "None" in invariant_annotation

    err_none = ModelPassportValidationError("falha sem invariante", invariant=None)
    assert err_none.invariant == MODEL_ARTIFACT_INVARIANT
    assert isinstance(err_none.invariant, str) and err_none.invariant.strip()

    err_blank = ModelPassportValidationError("falha com invariante em branco", invariant="   ")
    assert err_blank.invariant == MODEL_ARTIFACT_INVARIANT

    err_arch = ModelPassportValidationError("falha ARCH-G1", invariant="ARCH-G1")
    assert err_arch.invariant == "ARCH-G1"


def test_evaluator_key_registry_and_pubkey_derivation_reject_non_canonical_hex_f01() -> None:
    """Consumidor F0.1: EvaluatorKeyRegistry e pubkey_hex_from_private_hex rejeitam whitespace e hex maiúsculo."""
    from arkhe_runtime.eval_receipt import (
        EvaluationReceiptError,
        pubkey_hex_from_private_hex,
    )

    # Chaves Ed25519 canônicas determinísticas com letras a-f em privada e pública
    trusted_priv = "ab" * 32
    trusted_pub = pubkey_hex_from_private_hex(trusted_priv)
    assert trusted_pub.upper() != trusted_pub

    revoked_priv = "cd" * 32
    revoked_pub = pubkey_hex_from_private_hex(revoked_priv)
    assert revoked_pub.upper() != revoked_pub

    # 1. pubkey_hex_from_private_hex rejeita whitespace nas bordas e hex maiúsculo
    for bad_priv in (
        f"   {trusted_priv}",
        f"{trusted_priv}   ",
        f"\t{trusted_priv}",
        f"{trusted_priv}\n",
        trusted_priv.upper(),
    ):
        with pytest.raises(EvaluationReceiptError) as exc_priv:
            pubkey_hex_from_private_hex(bad_priv)
        assert exc_priv.value.reason == "invalid_private_key"

    # 2. EvaluatorKeyRegistry.pin_key rejeita whitespace nas bordas e hex maiúsculo
    registry = EvaluatorKeyRegistry()
    for bad_pub in (
        f"   {trusted_pub}",
        f"{trusted_pub}   ",
        f"\t{trusted_pub}",
        f"{trusted_pub}\n",
        trusted_pub.upper(),
    ):
        with pytest.raises(EvaluationReceiptError) as exc_pin:
            registry.pin_key(bad_pub)
        assert exc_pin.value.reason == "invalid_evaluator_pubkey"

    # 3. is_trusted e is_revoked retornam True apenas para hex canônico estrito e False para variantes não-canônicas
    registry.pin_key(trusted_pub)
    registry.revoke_key(revoked_pub)
    assert registry.is_trusted(trusted_pub) is True
    assert registry.is_revoked(revoked_pub) is True

    for bad_trusted in (
        f"   {trusted_pub}",
        f"{trusted_pub}   ",
        f"\t{trusted_pub}",
        f"{trusted_pub}\n",
        trusted_pub.upper(),
    ):
        assert registry.is_trusted(bad_trusted) is False

    for bad_revoked in (
        f"   {revoked_pub}",
        f"{revoked_pub}   ",
        f"\t{revoked_pub}",
        f"{revoked_pub}\n",
        revoked_pub.upper(),
    ):
        assert registry.is_revoked(bad_revoked) is False
