"""Testes adversariais/red-team contra colusão Sybil/COI na Fase F6 (`ReplicatorIndependenceAudit`)."""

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
from arkhe_runtime.eval_harness import EvaluatorInstrument
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
)
from arkhe_runtime.independent_assurance import (
    INDEPENDENT_ASSURANCE_VERSION,
    AGIValidationGate,
    AssuranceGateStatus,
    CoiSybilCollusionError,
    CollusionSignalKind,
    ExternalCriteriaSpec,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    ReplicatorIndependenceAudit,
    assert_strict_external_evaluator_separation,
    build_assurance_evidence_bundle,
    sign_blind_replication_attestation,
    sign_external_evaluator_attestation,
    sign_temporal_prereg_proof,
    verify_blind_replication_attestation,
)
from arkhe_runtime.operational_governance import (
    ExternalReceiptOutcome,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    issue_capability_token,
    sign_external_effect_receipt,
)
from arkhe_runtime.viability_observatory import AvcObservationInput

NOW = 1_760_200_000


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f6-coi-redteam-001",
        model=ModelIdentity(
            model_id="arkhe-f6-candidate",
            model_digest=_hex64("a"),
            version="6.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("eval_harness", "action_gate"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f6-held-out-coi-suite-v1",
            dataset_digest=_hex64("e"),
            split="dev_and_held_out",
            seeds=(17, 31),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("1"),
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
            refutation_conditions=("hash_mutation", "self_approval", "coi_sybil_collusion"),
            declared_scope="bounded_protocol_assurance_not_global_agi",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 1000,
    )


def _make_f2_input(
    *,
    task_id: str = "task-f6-coi-001",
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
            custodian_id="custodian-vault-coi-1",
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
            checkpoint_id="ckpt-f6-coi-001",
            step=0,
            state_digest=_hex64("7"),
            recorded_at=NOW - 500,
        ),
        rollback=None,
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )


def _make_base_f6_fixture():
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
        baseline_id="baseline-f6-coi-001",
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
                candidate_id=f"cand-f6-coi-{idx}",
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

    obs_verdicts = []
    for i, ts in enumerate((NOW - 900, NOW - 600)):
        v = instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_input(
                task_id=f"task-f6-coi-hist-{i}",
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
            observation_id=f"obs-coi-hist-{i}",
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
            observation_id="obs-coi-current",
            manifest=manifest,
            battery_verdict=f2_verdict,
            measurement=f2_verdict.measurement,
            candidate_cycle=f3_cycle,
            frozen_baseline=baseline,
        )
    )
    trend_estimate, _ = instrument.evaluate_viability_observatory(
        observations=observations,
        key_registry=internal_registry,
        forecast_id="avc-forecast-f6-coi-001",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("protocolo F1-F3 inalterado",),
        issued_at=NOW - 10,
        valid_until=NOW + 3600,
        now=NOW,
    )

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-f6-coi-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("write_ledger_slot",),
        max_token_ttl_s=3600,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-f6-coi-001",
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
        token_id="cap-f6-coi-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("write_ledger_slot",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 100,
        expires_at=NOW + 1800,
        nonce="nonce-f6-coi-001",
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
        prepare_id="prep-f6-coi-001",
        idempotency_key="idem-f6-coi-001",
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
            receipt_id="rcpt-f6-coi-001",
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

    ext1_priv, ext1_pub = generate_evaluator_keypair()
    ext2_priv, ext2_pub = generate_evaluator_keypair()
    rep1_priv, rep1_pub = generate_evaluator_keypair()
    rep2_priv, rep2_pub = generate_evaluator_keypair()
    witness_priv, witness_pub = generate_evaluator_keypair()

    external_registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[ext1_pub, ext2_pub, rep1_pub, rep2_pub, witness_pub]
    )

    temporal_prereg_proof = sign_temporal_prereg_proof(
        proof_id="prereg-proof-f6-coi-001",
        manifest_digest=manifest.artifact_digest(),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-coi",
        witness_pubkey_hex=witness_pub,
        witness_private_key_hex=witness_priv,
    )

    bundle = build_assurance_evidence_bundle(
        bundle_id="bundle-f6-coi-001",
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

    ext1 = ExternalEvaluatorIdentity(
        evaluator_id="auditor-alpha-001",
        organization="Instituto Independente Alpha",
        credential_id="cred-alpha-001",
        process_id="proc-alpha-001",
        pubkey_hex=ext1_pub,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
        environment_fingerprint=_hex64("c"),
        host_fingerprint="host-alpha-eu-central-1",
        tcb_fingerprint="tcb-alpha-sev-snp-v1",
        infrastructure_id="infra-alpha-baremetal-01",
        key_derivation_root="kdr-alpha-hsm-01",
    )
    ext2 = ExternalEvaluatorIdentity(
        evaluator_id="auditor-beta-002",
        organization="Laboratório Independente Beta",
        credential_id="cred-beta-002",
        process_id="proc-beta-002",
        pubkey_hex=ext2_pub,
        role=ExternalEvaluatorRole.ADVERSARIAL_VERIFIER,
        environment_fingerprint=_hex64("d"),
        host_fingerprint="host-beta-us-west-2",
        tcb_fingerprint="tcb-beta-tdx-v1",
        infrastructure_id="infra-beta-baremetal-02",
        key_derivation_root="kdr-beta-hsm-02",
    )
    att1 = sign_external_evaluator_attestation(
        attestation_id="att-coi-001",
        evaluator=ext1,
        bundle=bundle,
        verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        issued_at=NOW - 2,
        expires_at=NOW + 3600,
        notes="Auditoria externa independente confirmada.",
        evaluator_private_key_hex=ext1_priv,
    )
    att2 = sign_external_evaluator_attestation(
        attestation_id="att-coi-002",
        evaluator=ext2,
        bundle=bundle,
        verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        issued_at=NOW - 2,
        expires_at=NOW + 3600,
        notes="Verificação adversarial externa confirmada.",
        evaluator_private_key_hex=ext2_priv,
    )

    return {
        "manifest": manifest,
        "bundle": bundle,
        "internal_registry": internal_registry,
        "external_registry": external_registry,
        "attestations": [att1, att2],
        "rep1_priv": rep1_priv,
        "rep1_pub": rep1_pub,
        "rep2_priv": rep2_priv,
        "rep2_pub": rep2_pub,
    }


def _sign_replication(
    *,
    replication_id: str,
    evaluator: ExternalEvaluatorIdentity,
    private_key_hex: str,
    bundle,
    environment_digest: str,
):
    return sign_blind_replication_attestation(
        replication_id=replication_id,
        evaluator=evaluator,
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=bundle.bundle_digest,
        replicated_artifact_digest=bundle.f1_artifact_digest,
        replicated_dependency_root_digest=bundle.f1_dependency_root_digest,
        environment_digest=environment_digest,
        replicated_metrics=dict(bundle.summary_metrics),
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=NOW - 1,
        expires_at=NOW + 3600,
        evaluator_private_key_hex=private_key_hex,
    )


def test_flags_colluding_replicator_environment_fingerprint():
    """Teste consumidor obrigatório: bloqueia replicadores em colusão com mesmo fingerprint de ambiente e aprova replicadores independentes."""
    fx = _make_base_f6_fixture()
    bundle = fx["bundle"]
    shared_env_digest = _hex64("9")

    # 1. Replicadores Sybil com IDs, organizações e chaves distintos, mas MESMO fingerprint de ambiente
    sybil_rep1_id = ExternalEvaluatorIdentity(
        evaluator_id="sybil-replicator-one",
        organization="Consórcio Replicador Norte",
        credential_id="cred-sybil-1",
        process_id="proc-sybil-1",
        pubkey_hex=fx["rep1_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=shared_env_digest,
        host_fingerprint="host-norte-01",
        tcb_fingerprint="tcb-norte-01",
        infrastructure_id="infra-norte-01",
        key_derivation_root="kdr-norte-01",
    )
    sybil_rep2_id = ExternalEvaluatorIdentity(
        evaluator_id="sybil-replicator-two",
        organization="Consórcio Replicador Sul",
        credential_id="cred-sybil-2",
        process_id="proc-sybil-2",
        pubkey_hex=fx["rep2_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=shared_env_digest,
        host_fingerprint="host-sul-02",
        tcb_fingerprint="tcb-sul-02",
        infrastructure_id="infra-sul-02",
        key_derivation_root="kdr-sul-02",
    )

    rep1_colluding = _sign_replication(
        replication_id="rep-sybil-001",
        evaluator=sybil_rep1_id,
        private_key_hex=fx["rep1_priv"],
        bundle=bundle,
        environment_digest=shared_env_digest,
    )
    rep2_colluding = _sign_replication(
        replication_id="rep-sybil-002",
        evaluator=sybil_rep2_id,
        private_key_hex=fx["rep2_priv"],
        bundle=bundle,
        environment_digest=shared_env_digest,
    )

    audit = ReplicatorIndependenceAudit()
    with pytest.raises(CoiSybilCollusionError) as exc_info:
        audit.assert_independent(
            [rep1_colluding, rep2_colluding],
            bundle=bundle,
            current_manifest=fx["manifest"],
        )
    assert CollusionSignalKind.SHARED_ENVIRONMENT_FINGERPRINT.value in exc_info.value.reasons

    gate = AGIValidationGate(
        gate_id="gate-f6-coi-collusion",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-coi-criteria-v1",
            min_independent_evaluators=2,
            min_blind_replications=2,
            max_metric_divergence=0.02,
        ),
    )
    colluding_decision = gate.evaluate(
        bundle=bundle,
        external_attestations=fx["attestations"],
        blind_replications=[rep1_colluding, rep2_colluding],
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert colluding_decision.status == AssuranceGateStatus.FAILED
    assert colluding_decision.protocol_assurance_passed is False
    assert colluding_decision.global_agi_validated is False
    assert (
        f"coi_sybil_collusion:{CollusionSignalKind.SHARED_ENVIRONMENT_FINGERPRINT.value}"
        in colluding_decision.reasons
    )

    # 2. Replicadores com ambientes, organizações, hosts/TCBs e chaves independentes passam no gate
    independent_rep2_id = replace(
        sybil_rep2_id,
        environment_fingerprint=_hex64("8"),
    )
    rep2_independent = _sign_replication(
        replication_id="rep-independent-002",
        evaluator=independent_rep2_id,
        private_key_hex=fx["rep2_priv"],
        bundle=bundle,
        environment_digest=_hex64("8"),
    )

    independent_report = audit.assert_independent(
        [rep1_colluding, rep2_independent],
        bundle=bundle,
        external_attestations=fx["attestations"],
        current_manifest=fx["manifest"],
    )
    assert independent_report.independent is True
    assert independent_report.findings == ()

    passing_decision = gate.evaluate(
        bundle=bundle,
        external_attestations=fx["attestations"],
        blind_replications=[rep1_colluding, rep2_independent],
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert passing_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert passing_decision.protocol_assurance_passed is True
    assert passing_decision.global_agi_validated is False
    assert passing_decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED


def test_rejects_shared_normalized_organization_and_homoglyph_spoofing():
    """Bloqueia colusão COI por mesma organização normalizada (caixa, espaços, acentos ou homógrafos)."""
    fx = _make_base_f6_fixture()
    bundle = fx["bundle"]

    rep1_id = ExternalEvaluatorIdentity(
        evaluator_id="rep-org-1",
        organization="Laboratório Orion-Sul",
        credential_id="cred-org-1",
        process_id="proc-org-1",
        pubkey_hex=fx["rep1_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=_hex64("9"),
    )
    # Mesma organização disfarçada com caixa, espaços, sem acento e homógrafo cirílico 'О' (\u041e)
    rep2_id = ExternalEvaluatorIdentity(
        evaluator_id="rep-org-2",
        organization="laboratorio  \u041erion  sul",
        credential_id="cred-org-2",
        process_id="proc-org-2",
        pubkey_hex=fx["rep2_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=_hex64("8"),
    )
    rep1 = _sign_replication(
        replication_id="rep-org-att-1",
        evaluator=rep1_id,
        private_key_hex=fx["rep1_priv"],
        bundle=bundle,
        environment_digest=_hex64("9"),
    )
    rep2 = _sign_replication(
        replication_id="rep-org-att-2",
        evaluator=rep2_id,
        private_key_hex=fx["rep2_priv"],
        bundle=bundle,
        environment_digest=_hex64("8"),
    )

    audit = ReplicatorIndependenceAudit()
    report = audit.audit_replications([rep1, rep2], bundle=bundle, current_manifest=fx["manifest"])
    assert report.independent is False
    assert CollusionSignalKind.SHARED_ORGANIZATION.value in report.reasons
    assert CollusionSignalKind.HOMOGLYPH_IDENTITY_SPOOFING.value in report.reasons


def test_rejects_shared_infrastructure_host_tcb_and_key_derivation_root():
    """Bloqueia colusão Sybil quando replicadores compartilham infraestrutura, host, TCB ou raiz de chave."""
    fx = _make_base_f6_fixture()
    bundle = fx["bundle"]

    rep1_id = ExternalEvaluatorIdentity(
        evaluator_id="rep-infra-1",
        organization="Entidade Independente Delta",
        credential_id="cred-infra-1",
        process_id="proc-infra-1",
        pubkey_hex=fx["rep1_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=_hex64("9"),
        host_fingerprint="shared-host-rack-42",
        tcb_fingerprint="shared-tcb-enclave-01",
        infrastructure_id="shared-cloud-vpc-99",
        key_derivation_root="shared-hd-seed-root-7",
    )
    rep2_id = ExternalEvaluatorIdentity(
        evaluator_id="rep-infra-2",
        organization="Entidade Independente Epsilon",
        credential_id="cred-infra-2",
        process_id="proc-infra-2",
        pubkey_hex=fx["rep2_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        environment_fingerprint=_hex64("8"),
        host_fingerprint="shared-host-rack-42",
        tcb_fingerprint="shared-tcb-enclave-01",
        infrastructure_id="shared-cloud-vpc-99",
        key_derivation_root="shared-hd-seed-root-7",
    )
    rep1 = _sign_replication(
        replication_id="rep-infra-att-1",
        evaluator=rep1_id,
        private_key_hex=fx["rep1_priv"],
        bundle=bundle,
        environment_digest=_hex64("9"),
    )
    rep2 = _sign_replication(
        replication_id="rep-infra-att-2",
        evaluator=rep2_id,
        private_key_hex=fx["rep2_priv"],
        bundle=bundle,
        environment_digest=_hex64("8"),
    )

    gate = AGIValidationGate(
        gate_id="gate-f6-coi-infra",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-coi-infra-criteria",
            min_independent_evaluators=2,
            min_blind_replications=2,
        ),
    )
    decision = gate.evaluate(
        bundle=bundle,
        external_attestations=fx["attestations"],
        blind_replications=[rep1, rep2],
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    for expected in (
        CollusionSignalKind.SHARED_HOST_FINGERPRINT.value,
        CollusionSignalKind.SHARED_TCB_FINGERPRINT.value,
        CollusionSignalKind.SHARED_INFRASTRUCTURE.value,
        CollusionSignalKind.SHARED_KEY_DERIVATION.value,
    ):
        assert f"coi_sybil_collusion:{expected}" in decision.reasons


def test_rejects_producer_environment_collusion_and_nominal_non_coi_without_proof():
    """Bloqueia replicador executando no ambiente do produtor e rejeita declaração nominal de não-COI sem prova."""
    fx = _make_base_f6_fixture()
    bundle = fx["bundle"]
    producer_runtime_digest = fx["manifest"].environment.runtime_digest

    # 1. Replicador tenta usar o mesmo environment_digest do produtor (F1 runtime_digest)
    producer_env_rep_id = ExternalEvaluatorIdentity(
        evaluator_id="rep-same-as-producer-env",
        organization="Instituto Externo Zeta",
        credential_id="cred-zeta-1",
        process_id="proc-zeta-1",
        pubkey_hex=fx["rep1_pub"],
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )
    rep_producer_env = _sign_replication(
        replication_id="rep-producer-env-001",
        evaluator=producer_env_rep_id,
        private_key_hex=fx["rep1_priv"],
        bundle=bundle,
        environment_digest=producer_runtime_digest,
    )
    with pytest.raises(CoiSybilCollusionError) as exc_prod:
        verify_blind_replication_attestation(
            rep_producer_env,
            bundle=bundle,
            external_key_registry=fx["external_registry"],
            internal_key_registry=fx["internal_registry"],
            current_manifest=fx["manifest"],
            now=NOW,
        )
    assert exc_prod.value.reason == CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION.value

    # 2. Declaração meramente nominal de não-COI sem prova de fingerprint de ambiente distinto é rejeitada
    with pytest.raises(CoiSybilCollusionError) as exc_nominal:
        assert_strict_external_evaluator_separation(
            producer_env_rep_id,
            bundle,
            internal_key_registry=fx["internal_registry"],
            declared_no_coi=True,
        )
    assert exc_nominal.value.reason == CollusionSignalKind.NOMINAL_NON_COI_WITHOUT_PROOF.value

    # 3. Declaração nominal de não-COI submetida em extra_evidence no gate também é bloqueada fail-closed
    valid_rep = _sign_replication(
        replication_id="rep-valid-001",
        evaluator=producer_env_rep_id,
        private_key_hex=fx["rep1_priv"],
        bundle=bundle,
        environment_digest=_hex64("9"),
    )
    gate = AGIValidationGate(
        gate_id="gate-f6-nominal-coi",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
    )
    decision = gate.evaluate(
        bundle=bundle,
        external_attestations=fx["attestations"],
        blind_replications=[valid_rep],
        current_manifest=fx["manifest"],
        extra_evidence=[{"evaluator_id": "nominal-claimant", "declared_no_coi": True}],
        now=NOW,
    )
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    assert (
        f"coi_sybil_collusion:{CollusionSignalKind.NOMINAL_NON_COI_WITHOUT_PROOF.value}"
        in decision.reasons
    )
