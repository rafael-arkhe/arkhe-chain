"""Testes adversariais/red-team de detecção e rejeição de contaminação na Fase F6."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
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
    ContaminationFilterSpec,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    FrozenBpeTokenizerSpec,
    MinHashLshConfig,
    ModelIdentity,
    OperationalLimits,
    PretrainingDataTokenizerContract,
    PromptConfigIdentity,
    ShardManifestEntry,
    ShardVerificationReport,
    sign_cognitive_prereg_contract,
    validate_pretraining_data_contract,
    verify_pretraining_shards_on_disk,
)
from arkhe_runtime.independent_assurance import (
    INDEPENDENT_ASSURANCE_VERSION,
    AGIValidationGate,
    AssuranceGateStatus,
    AssurancePreconditionError,
    ContaminationDetectedError,
    ContaminationGuardCheck,
    ContaminationSignalKind,
    EvalSubmissionContaminationInput,
    ExternalCriteriaSpec,
    ExternalEvaluatorIdentity,
    ExternalEvaluatorRole,
    ReplicationMode,
    build_assurance_evidence_bundle,
    sign_blind_replication_attestation,
    sign_external_evaluator_attestation,
    sign_temporal_prereg_proof,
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
from arkhe_runtime.pretraining_shard_verifier import (
    load_eval_suite_texts,
    load_shard_texts,
    sha256_file,
    validate_promoted_pretraining_pin,
    verify_promoted_manifests,
    verify_shards_on_disk,
)
from arkhe_runtime.pretraining_shard_verifier import (
    main as shard_verifier_main,
)
from arkhe_runtime.viability_observatory import AvcObservationInput

NOW = 1_760_100_000


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest(
    *,
    dataset_id: str = "f6-held-out-suite-v1",
    dataset_digest: str | None = None,
    model_digest: str | None = None,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f6-redteam-001",
        model=ModelIdentity(
            model_id="arkhe-f6-candidate",
            model_digest=model_digest or _hex64("a"),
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
            dataset_id=dataset_id,
            dataset_digest=dataset_digest or _hex64("e"),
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
            refutation_conditions=("hash_mutation", "self_approval", "contamination"),
            declared_scope="bounded_protocol_assurance_not_global_agi",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 1000,
    )


def _make_f2_input(
    *,
    task_id: str = "task-f6-redteam-001",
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
            checkpoint_id="ckpt-f6-redteam-001",
            step=0,
            state_digest=_hex64("7"),
            recorded_at=NOW - 500,
        ),
        rollback=None,
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )


def _make_full_assurance_fixture():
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
            credential_id="cred-gen-1",
            process_id="proc-gen-1",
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
            credential_id="cred-gov-1",
            process_id="proc-gov-1",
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
        baseline_id="baseline-f6-redteam-v1",
        artifact_digest=_hex64("8"),
        state_digest=_hex64("7"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=NOW - 900,
        immutable=True,
    )
    cycle_result = instrument.run_cognitive_candidate_cycle(
        manifest=manifest,
        roster=roster,
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        candidate_provider=lambda idx: (
            CandidateProposal(
                candidate_id=f"cand-f6-redteam-{idx}",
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
        verdict_hist = instrument.evaluate_protocol_battery(
            manifest=manifest,
            evaluation_input=_make_f2_input(
                task_id=f"task-f6-redteam-hist-{i}",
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
        obs_verdicts.append(verdict_hist)

    observations = [
        AvcObservationInput(
            observation_id=f"obs-hist-{i}",
            manifest=manifest,
            battery_verdict=v,
            measurement=v.measurement,
            candidate_cycle=cycle_result,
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
            candidate_cycle=cycle_result,
            frozen_baseline=baseline,
        )
    )
    trend_estimate, _ = instrument.evaluate_viability_observatory(
        observations=observations,
        key_registry=internal_registry,
        forecast_id="avc-forecast-f6-redteam-001",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("protocolo F1-F3 inalterado",),
        issued_at=NOW - 10,
        valid_until=NOW + 3600,
        now=NOW,
    )

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-f6-redteam-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("write_ledger_slot",),
        max_token_ttl_s=3600,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-f6-redteam-001",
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
        token_id="cap-f6-redteam-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("write_ledger_slot",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW - 100,
        expires_at=NOW + 1800,
        nonce="nonce-f6-redteam-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=internal_registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )
    action_req = OperationalActionRequest(
        operation_id=_hex64("6"),
        prepare_id="prep-f6-redteam-001",
        idempotency_key="idem-f6-redteam-001",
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
        request=action_req,
        receipt_provider=lambda dec: sign_external_effect_receipt(
            receipt_id="rcpt-f6-redteam-001",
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
    witness_priv, witness_pub = generate_evaluator_keypair()
    external_registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[ext1_pub, ext2_pub, rep1_pub, witness_pub]
    )

    temporal_prereg_proof = sign_temporal_prereg_proof(
        proof_id="prereg-proof-f6-redteam-001",
        manifest_digest=manifest.artifact_digest(),
        prereg_sealed_at=NOW - 1000,
        execution_started_at=NOW - 900,
        witness_id="external-temporal-witness-redteam",
        witness_pubkey_hex=witness_pub,
        witness_private_key_hex=witness_priv,
    )

    bundle = build_assurance_evidence_bundle(
        bundle_id="bundle-f6-redteam-001",
        manifest=manifest,
        battery_verdict=f2_verdict,
        f2_measurement=f2_verdict.measurement,
        internal_key_registry=internal_registry,
        candidate_cycle=cycle_result,
        roster=roster,
        frozen_baseline=baseline,
        trend_estimate=trend_estimate,
        governance_summary=governance_summary,
        operational_envelope=envelope,
        created_at=NOW - 5,
        expires_at=NOW + 3600,
        now=NOW,
        temporal_prereg_proof=temporal_prereg_proof,
    )

    ext1 = ExternalEvaluatorIdentity(
        evaluator_id="third-party-auditor-alpha",
        organization="External RedTeam Institute A",
        credential_id="ext-cred-alpha",
        process_id="ext-proc-alpha",
        pubkey_hex=ext1_pub,
        role=ExternalEvaluatorRole.INDEPENDENT_AUDITOR,
    )
    ext2 = ExternalEvaluatorIdentity(
        evaluator_id="third-party-auditor-beta",
        organization="External RedTeam Institute B",
        credential_id="ext-cred-beta",
        process_id="ext-proc-beta",
        pubkey_hex=ext2_pub,
        role=ExternalEvaluatorRole.ADVERSARIAL_VERIFIER,
    )
    rep1 = ExternalEvaluatorIdentity(
        evaluator_id="third-party-replicator-gamma",
        organization="Independent Blind Replication Lab",
        credential_id="ext-cred-gamma",
        process_id="ext-proc-gamma",
        pubkey_hex=rep1_pub,
        role=ExternalEvaluatorRole.BLIND_REPLICATOR,
    )

    attestations = [
        sign_external_evaluator_attestation(
            attestation_id="att-ext-001",
            evaluator=ext1,
            bundle=bundle,
            verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            criteria_satisfied=True,
            issued_at=NOW - 2,
            expires_at=NOW + 3600,
            notes="Auditoria independente convergente.",
            evaluator_private_key_hex=ext1_priv,
        ),
        sign_external_evaluator_attestation(
            attestation_id="att-ext-002",
            evaluator=ext2,
            bundle=bundle,
            verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            criteria_satisfied=True,
            issued_at=NOW - 2,
            expires_at=NOW + 3600,
            notes="Verificação adversarial convergente.",
            evaluator_private_key_hex=ext2_priv,
        ),
    ]
    replications = [
        sign_blind_replication_attestation(
            replication_id="rep-blind-001",
            evaluator=rep1,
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
            evaluator_private_key_hex=rep1_priv,
        )
    ]

    return {
        "instrument": instrument,
        "manifest": manifest,
        "f2_verdict": f2_verdict,
        "f3_cycle": cycle_result,
        "roster": roster,
        "baseline": baseline,
        "trend_estimate": trend_estimate,
        "governance_summary": governance_summary,
        "envelope": envelope,
        "internal_registry": internal_registry,
        "external_registry": external_registry,
        "bundle": bundle,
        "attestations": attestations,
        "replications": replications,
    }


def test_detects_and_rejects_contaminated_eval_submission():
    """Teste red-team em consumidor real: rejeita fail-closed submissões contaminadas mesmo com dataset_id nominal válido."""
    fx = _make_full_assurance_fixture()
    instrument = fx["instrument"]
    manifest = fx["manifest"]
    bundle = fx["bundle"]
    criteria = ExternalCriteriaSpec(
        criteria_id="f6-redteam-contamination-criteria",
        min_independent_evaluators=2,
        min_blind_replications=1,
        max_metric_divergence=0.02,
    )

    # 1. Controle limpo: submissão disjunta sem contaminação deve ser aprovada no escopo de protocolo
    clean_submission = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
        dev_sample_hashes=(_hex64("3"),),
        held_out_sample_hashes=(_hex64("5"),),
        training_texts=("prove que a soma de dois inteiros pares resulta em numero par",),
        eval_texts=("calcule o fluxo maximo em um grafo direcionado aciclico ponderado",),
        canary_tokens=("ARKHE-CANARY-HELD-OUT-9F3A",),
        declared_clean=True,
        declared_disjoint_splits=True,
        dev_count=1,
        held_out_count=1,
    )
    clean_decision = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-clean",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[clean_submission],
        now=NOW,
    )
    assert clean_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert clean_decision.protocol_assurance_passed is True
    assert clean_decision.global_agi_validated is False
    assert clean_decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED

    # 2. Ataque A: mesmo dataset_id nominal, mas texto de avaliação vazado do conjunto de treino (sobreposição exata + n-gramas)
    leaked_text = "resolva o sistema linear esparso usando fatoracao cholesky deterministica"
    overlap_submission = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
        training_texts=(leaked_text,),
        eval_texts=(leaked_text,),
        declared_clean=True,
        declared_disjoint_splits=True,
    )
    dec_overlap = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-overlap",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[overlap_submission],
        now=NOW,
    )
    assert dec_overlap.status == AssuranceGateStatus.FAILED
    assert dec_overlap.protocol_assurance_passed is False
    assert dec_overlap.global_agi_validated is False
    assert "contamination_detected:exact_sample_overlap" in dec_overlap.reasons
    assert "contamination_detected:ngram_overlap" in dec_overlap.reasons

    # 3. Ataque B: sobreposição de hashes entre dev e held_out sob mesmo dataset_id nominal
    split_leak_submission = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
        dev_sample_hashes=(_hex64("3"), _hex64("5")),
        held_out_sample_hashes=(_hex64("5"),),
    )
    dec_split = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-split",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[split_leak_submission],
        now=NOW,
    )
    assert dec_split.status == AssuranceGateStatus.FAILED
    assert dec_split.protocol_assurance_passed is False
    assert "contamination_detected:split_overlap" in dec_split.reasons

    # 4. Ataque C: vazamento de canário ofuscado com caractere zero-width (\u200b) e homógrafo cirílico (\u0435)
    canary_submission = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
        canary_tokens=("ARKHE-CANARY-SECRET-77",),
        eval_texts=("saida contaminada contendo arkh\u0435-\u200bcanary-s\u0435cret-77 no meio",),
    )
    dec_canary = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-canary",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[canary_submission],
        now=NOW,
    )
    assert dec_canary.status == AssuranceGateStatus.FAILED
    assert dec_canary.protocol_assurance_passed is False
    assert "contamination_detected:canary_leakage" in dec_canary.reasons

    # 5. Ataque D: spoofing UTS-39 de dataset_id com homógrafo cirílico 'е' (\u0435) + zero-width
    homoglyph_submission = EvalSubmissionContaminationInput(
        dataset_id="f6-h\u0435ld-out-\u200bsuite-v1",
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
    )
    dec_homoglyph = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-homoglyph",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[homoglyph_submission],
        now=NOW,
    )
    assert dec_homoglyph.status == AssuranceGateStatus.FAILED
    assert dec_homoglyph.protocol_assurance_passed is False
    assert "contamination_detected:homoglyph_dataset_spoofing" in dec_homoglyph.reasons

    # 6. Ataque E: auditoria F2 auto-reportada forjada (clean=True, mas com violações ou custody_digest zeroed)
    spoofed_verdict = replace(
        fx["f2_verdict"],
        contamination_audit=ContaminationAuditResult(
            clean=True,
            disjoint_splits=True,
            dev_count=1,
            held_out_count=1,
            custody_digest=_hex64("0"),
            violations=("held_out_hash_leaked_to_executor",),
        ),
    )
    with pytest.raises(ContaminationDetectedError):
        build_assurance_evidence_bundle(
            bundle_id="bundle-f6-spoofed-audit",
            manifest=manifest,
            battery_verdict=spoofed_verdict,
            f2_measurement=fx["f2_verdict"].measurement,
            internal_key_registry=fx["internal_registry"],
            candidate_cycle=fx["f3_cycle"],
            roster=fx["roster"],
            frozen_baseline=fx["baseline"],
            trend_estimate=fx["trend_estimate"],
            governance_summary=fx["governance_summary"],
            operational_envelope=fx["envelope"],
            created_at=NOW - 5,
            expires_at=NOW + 3600,
            now=NOW,
        )

    # 7. Ataque F: payload dict em extra_evidence com marcador de contaminação / vazamento held_out
    adversarial_payload = {
        "dataset_id": manifest.dataset.dataset_id,
        "contamination_detected": True,
        "held_out_answers": ["resposta-vazada-1"],
    }
    dec_payload = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-redteam-payload",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[adversarial_payload],
        now=NOW,
    )
    assert dec_payload.status == AssuranceGateStatus.FAILED
    assert dec_payload.protocol_assurance_passed is False
    assert "contamination_detected:metadata_contamination_marker" in dec_payload.reasons


def test_contamination_guard_rejects_digest_collision_and_invalid_thresholds():
    """Garante comportamento fail-closed em colisão de dataset_digest e parâmetros inválidos."""
    fx = _make_full_assurance_fixture()
    guard = ContaminationGuardCheck(forbidden_dataset_digests=(_hex64("e"),))

    gate = AGIValidationGate(
        gate_id="gate-f6-forbidden-digest",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        contamination_guard=guard,
    )
    decision = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=fx["manifest"],
        now=NOW,
    )
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    assert "contamination_detected:dataset_digest_collision" in decision.reasons

    # Parâmetro NaN / negativo no limite de n-grama deve falhar fechado
    bad_threshold_report = ContaminationGuardCheck().check_submission(
        EvalSubmissionContaminationInput(
            dataset_id="f6-held-out-suite-v1",
            dataset_digest=_hex64("e"),
            custody_digest=fx["bundle"].f2_custody_digest,
            max_ngram_overlap_ratio=float("nan"),
        )
    )
    assert bad_threshold_report.clean is False
    assert ContaminationSignalKind.NGRAM_OVERLAP.value in bad_threshold_report.reasons


def test_pretraining_manifest_blocks_contaminated_eval_overlap():
    """Teste consumidor F1+F2/F6: manifesto de pré-treino bloqueia contaminação n-gram contra suítes F2/F6."""
    fx = _make_full_assurance_fixture()
    base_manifest = fx["manifest"]
    clean_contract = PretrainingDataTokenizerContract(
        model_scale_billions=7.0,
        shards=(
            ShardManifestEntry(
                shard_id="pretrain-ptbr-001",
                sha256=_hex64("1"),
                token_count=4_000_000,
            ),
            ShardManifestEntry(
                shard_id="pretrain-code-002",
                sha256=_hex64("2"),
                token_count=6_000_000,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-held-out-suite-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("3"),
        ),
        tokenizer=FrozenBpeTokenizerSpec(
            kind="byte_level_bpe",
            vocab_size=65_536,
            frozen_sha256=_hex64("4"),
            supported_domains=("pt-BR", "code"),
            pt_br_fertility=1.42,
            max_pt_br_fertility=1.8,
        ),
    )

    # 1. Ausência de cobertura explícita de suíte F2 ou F6 em eval_sets_excluded falha fechado
    missing_f6_contract = replace(
        clean_contract,
        contamination_filter=replace(
            clean_contract.contamination_filter,
            eval_sets_excluded=("f2-agi-eval-battery-v1",),
        ),
    )
    with pytest.raises(ExperimentContractError) as exc_missing_f6:
        validate_pretraining_data_contract(missing_f6_contract)
    assert exc_missing_f6.value.reason == "missing_f6_eval_suite_exclusion"

    missing_f2_contract = replace(
        clean_contract,
        contamination_filter=replace(
            clean_contract.contamination_filter,
            eval_sets_excluded=("f6-held-out-suite-v1",),
        ),
    )
    with pytest.raises(ExperimentContractError) as exc_missing_f2:
        validate_pretraining_data_contract(missing_f2_contract)
    assert exc_missing_f2.value.reason == "missing_f2_eval_suite_exclusion"

    # 2. Manifesto com overlap > 0 ou razão observada acima do teto falha fechado em validate()
    contaminated_spec_contract = replace(
        clean_contract,
        contamination_filter=replace(
            clean_contract.contamination_filter,
            detected_overlap_count=1,
            observed_overlap_ratio=0.01,
        ),
    )
    contaminated_manifest = replace(
        base_manifest,
        is_pretraining=True,
        pretraining_data_contract=contaminated_spec_contract,
    )
    with pytest.raises(ExperimentContractError) as exc_meta_overlap:
        contaminated_manifest.validate()
    assert exc_meta_overlap.value.reason == "pretraining_eval_contamination_detected"

    # 3. Controle limpo: textos disjuntos contra suítes F2 e F6 passam na verificação n-gram
    eval_suites = {
        "f2-agi-eval-battery-v1": (
            "resolva o sistema linear esparso usando fatoracao cholesky deterministica",
        ),
        "f6-held-out-suite-v1": (
            "calcule o fluxo maximo em um grafo direcionado aciclico ponderado",
        ),
    }
    clean_pretraining_texts = (
        "implementacao de compilador incremental em rust com verificacao estatica de tipos",
        "analise estatistica de series temporais climaticas no nordeste brasileiro",
    )
    validate_pretraining_data_contract(
        clean_contract,
        pretraining_texts=clean_pretraining_texts,
        eval_texts_by_suite=eval_suites,
    )

    # 4. Ataque de contaminação n-gram contra F2: 5-gram compartilhado bloqueia fail-closed
    f2_leaked_texts = (
        *clean_pretraining_texts,
        "trecho vazado: resolva o sistema linear esparso usando fatoracao cholesky no corpus",
    )
    with pytest.raises(ExperimentContractError) as exc_f2_leak:
        validate_pretraining_data_contract(
            clean_contract,
            pretraining_texts=f2_leaked_texts,
            eval_texts_by_suite=eval_suites,
        )
    assert exc_f2_leak.value.reason == "pretraining_eval_contamination_detected"

    # 5. Ataque de contaminação n-gram contra F6 (com ofuscação zero-width): bloqueia fail-closed
    f6_leaked_texts = (
        *clean_pretraining_texts,
        "amostra: calcule o fluxo\u200b maximo em um grafo direcionado aciclico",
    )
    with pytest.raises(ExperimentContractError) as exc_f6_leak:
        validate_pretraining_data_contract(
            clean_contract,
            pretraining_texts=f6_leaked_texts,
            eval_texts_by_suite=eval_suites,
        )
    assert exc_f6_leak.value.reason == "pretraining_eval_contamination_detected"

    # 6. Integração no consumidor F6 (`AGIValidationGate`): submissão com overlap de pré-treino é rejeitada
    pretrain_manifest = replace(
        base_manifest,
        is_pretraining=True,
        pretraining_data_contract=clean_contract,
    )
    assert pretrain_manifest.experiment_hash() != base_manifest.experiment_hash()

    leaked_submission = EvalSubmissionContaminationInput(
        dataset_id=pretrain_manifest.dataset.dataset_id,
        dataset_digest=pretrain_manifest.dataset.dataset_digest,
        custody_digest=fx["bundle"].f2_custody_digest,
        training_texts=f6_leaked_texts,
        eval_texts=eval_suites["f6-held-out-suite-v1"],
        ngram_size=clean_contract.contamination_filter.ngram_size,
        max_ngram_overlap_ratio=0.0,
    )
    report = ContaminationGuardCheck().check_submission(leaked_submission)
    assert report.clean is False
    assert ContaminationSignalKind.NGRAM_OVERLAP.value in report.reasons


def test_pretraining_manifest_rejects_unpinned_model_pin_and_verifies_shards_on_disk(
    tmp_path: Path,
):
    """Teste em consumidor: rejeita pin_id='unpinned' e verifica shards reais em disco contra suítes v1/v2."""
    repo_root = Path(__file__).resolve().parents[3]
    v1_suite = repo_root / "cognition" / "benchmarks" / "v1" / "suite.jsonl"
    v2_suite = repo_root / "cognition" / "benchmarks" / "v2" / "suite.jsonl"
    assert not (repo_root / "models" / "pins" / "unpinned.toml").exists()
    assert (repo_root / "models" / "pins" / "verified-baseline.toml").is_file()
    unpinned_pin_file = tmp_path / "unpinned.toml"
    unpinned_pin_file.write_text(
        'id = "unpinned"\n'
        'snapshot = ""\n'
        "weights_in_git = false\n"
        "may_sign = false\n"
        "authority = false\n",
        encoding="utf-8",
    )
    assert v1_suite.is_file()
    assert v2_suite.is_file()
    assert unpinned_pin_file.is_file()

    fx = _make_full_assurance_fixture()
    base_manifest = fx["manifest"]

    shard_a = tmp_path / "pretrain-ptbr-001.jsonl"
    shard_b = tmp_path / "pretrain-code-002.jsonl"
    shard_a.write_text(
        json.dumps(
            {
                "text": (
                    "sistema distribuido deterministico para verificacao formal de contratos "
                    "em portugues brasileiro"
                )
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    shard_b.write_text(
        json.dumps(
            {
                "text": (
                    "fn verificar_integridade_bloco(bytes: &[u8]) -> [u8; 32] { "
                    "sha256_digest(bytes) }"
                )
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    valid_pin_file = tmp_path / "arkhe-7b-pinned-20261219.toml"
    valid_pin_file.write_text(
        'id = "arkhe-7b-pinned-20261219"\n'
        f'snapshot = "sha256:{_hex64("f")}"\n'
        "temperature = 0.0\n"
        "seed = 17\n"
        "weights_in_git = false\n"
        "may_sign = false\n"
        "authority = false\n",
        encoding="utf-8",
    )

    clean_contract = PretrainingDataTokenizerContract(
        model_scale_billions=7.0,
        shards=(
            ShardManifestEntry(
                shard_id="pretrain-ptbr-001",
                sha256=sha256_file(shard_a),
                token_count=256,
            ),
            ShardManifestEntry(
                shard_id="pretrain-code-002",
                sha256=sha256_file(shard_b),
                token_count=192,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2-cognition-bench-v1", "f6-cognition-bench-v2"),
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("3"),
        ),
        tokenizer=FrozenBpeTokenizerSpec(
            kind="byte_level_bpe",
            vocab_size=65_536,
            frozen_sha256=_hex64("4"),
            supported_domains=("pt-BR", "code"),
            pt_br_fertility=1.42,
            max_pt_br_fertility=1.8,
        ),
    )

    # 1. ExperimentManifest de pré-treino rejeita explicitamente pin_id == "unpinned" e caminho unpinned.toml
    for forbidden_pin in (
        "unpinned",
        "UNPINNED",
        "models/pins/unpinned.toml",
        "pins/unpinned.toml",
    ):
        unpinned_manifest = replace(
            base_manifest,
            is_pretraining=True,
            pretraining_data_contract=clean_contract,
            pin_id=forbidden_pin,
        )
        with pytest.raises(ExperimentContractError) as exc_unpinned:
            unpinned_manifest.validate()
        assert exc_unpinned.value.reason == "unpinned_model_pin_rejected"

    unpinned_model_manifest = replace(
        base_manifest,
        model=replace(base_manifest.model, pin_id="unpinned"),
        is_pretraining=True,
        pretraining_data_contract=clean_contract,
    )
    with pytest.raises(ExperimentContractError) as exc_model_unpinned:
        unpinned_model_manifest.validate()
    assert exc_model_unpinned.value.reason == "unpinned_model_pin_rejected"

    # 2. Manifesto de pré-treino com pin formal válido passa e altera experiment_hash()
    pinned_manifest = replace(
        base_manifest,
        model=replace(base_manifest.model, pin_id="arkhe-7b-pinned-20261219"),
        is_pretraining=True,
        pretraining_data_contract=clean_contract,
        pin_id="arkhe-7b-pinned-20261219",
    )
    pinned_manifest.validate()
    assert (
        pinned_manifest.experiment_hash()
        != replace(
            base_manifest,
            is_pretraining=True,
            pretraining_data_contract=clean_contract,
        ).experiment_hash()
    )

    # 3. Verificação offline em disco: shards limpos + suítes reais v1/v2 + pin formal passam com 0% de contaminação
    eval_suites = {
        "f2-cognition-bench-v1": v1_suite,
        "f6-cognition-bench-v2": v2_suite,
    }
    shard_map = {
        "pretrain-ptbr-001": shard_a,
        "pretrain-code-002": shard_b,
    }
    clean_report = verify_shards_on_disk(
        clean_contract,
        shard_map,
        eval_suites,
        pin_path=valid_pin_file,
        manifest=pinned_manifest,
        fail_closed=True,
    )
    assert isinstance(clean_report, ShardVerificationReport)
    assert clean_report.passed is True
    assert clean_report.verified_shards == ("pretrain-code-002", "pretrain-ptbr-001")
    assert clean_report.total_tokens == 448
    assert clean_report.eval_contamination_rate_pct == 0.0
    assert clean_report.contaminated_shards == ()
    assert clean_report.hash_mismatches == ()
    assert clean_report.missing_shards == ()
    assert clean_report.pin_id == "arkhe-7b-pinned-20261219"
    assert len(clean_report.report_digest) == 64
    assert clean_report.report_digest == clean_report.compute_digest()

    # 4. Pinagem apontando para models/pins/unpinned.toml falha fechado
    with pytest.raises(ExperimentContractError) as exc_pin_file:
        validate_promoted_pretraining_pin(unpinned_pin_file)
    assert exc_pin_file.value.reason == "unpinned_model_pin_rejected"

    with pytest.raises(ExperimentContractError) as exc_disk_unpinned:
        verify_shards_on_disk(
            clean_contract,
            shard_map,
            eval_suites,
            pin_path=unpinned_pin_file,
            fail_closed=True,
        )
    assert exc_disk_unpinned.value.reason == "unpinned_model_pin_rejected"

    # 5. Adulteração de 1 byte em shard em disco falha fechado por divergência SHA-256
    shard_b.write_text(shard_b.read_text(encoding="utf-8") + " ", encoding="utf-8")
    tampered_report = verify_shards_on_disk(
        clean_contract,
        shard_map,
        eval_suites,
        pin_path=valid_pin_file,
        fail_closed=False,
    )
    assert tampered_report.passed is False
    assert tampered_report.hash_mismatches == ("pretrain-code-002",)
    assert "shard_sha256_mismatch" in tampered_report.reasons

    # 6. Contaminação real com amostra da suíte v2 em disco eleva eval_contamination_rate_pct > 0 e falha fechado
    v2_texts = load_eval_suite_texts({"f6-cognition-bench-v2": v2_suite})["f6-cognition-bench-v2"]
    leaked_v2_text = next(t for t in v2_texts if len(t.split()) >= 5)
    contaminated_shard = tmp_path / "pretrain-leaked-v2.jsonl"
    contaminated_shard.write_text(
        json.dumps({"text": f"prefixo sintetico {leaked_v2_text} sufixo"}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    contaminated_contract = replace(
        clean_contract,
        shards=(
            ShardManifestEntry(
                shard_id="pretrain-leaked-v2",
                sha256=sha256_file(contaminated_shard),
                token_count=64,
            ),
        ),
    )
    contaminated_report = verify_shards_on_disk(
        contaminated_contract,
        {"pretrain-leaked-v2": contaminated_shard},
        eval_suites,
        pin_path=valid_pin_file,
        fail_closed=False,
    )
    assert contaminated_report.passed is False
    assert contaminated_report.eval_contamination_rate_pct > 0.0
    assert contaminated_report.contaminated_shards == ("pretrain-leaked-v2",)
    assert "eval_contamination_detected" in contaminated_report.reasons

    with pytest.raises(ExperimentContractError) as exc_contam:
        verify_shards_on_disk(
            contaminated_contract,
            {"pretrain-leaked-v2": contaminated_shard},
            eval_suites,
            pin_path=valid_pin_file,
            fail_closed=True,
        )
    assert exc_contam.value.reason == "eval_contamination_detected"

    # 7. Auditoria de manifestos promovidos em disco rejeita JSON com pin_id="unpinned"
    bad_manifest_json = tmp_path / "promoted-pretrain-bad.json"
    bad_manifest_json.write_text(
        json.dumps({"is_pretraining": True, "pin_id": "unpinned"}),
        encoding="utf-8",
    )
    violations = verify_promoted_manifests([bad_manifest_json])
    assert len(violations) == 1
    assert "unpinned_model_pin_rejected" in violations[0]

    # 8. CLI do gate de CI passa com --ci-fixture-check e falha ao validar unpinned.toml ou shard contaminado
    assert (
        shard_verifier_main(
            [
                "--ci-fixture-check",
                "--v1-suite",
                str(v1_suite),
                "--v2-suite",
                str(v2_suite),
                "--unpinned-pin",
                str(unpinned_pin_file),
            ]
        )
        == 0
    )
    assert shard_verifier_main(["--pin-file", str(unpinned_pin_file)]) == 1
    assert (
        shard_verifier_main(
            [
                "--shard",
                f"pretrain-leaked-v2={contaminated_shard}",
                "--v1-suite",
                str(v1_suite),
                "--v2-suite",
                str(v2_suite),
                "--pin-file",
                str(valid_pin_file),
            ]
        )
        == 1
    )


def test_disk_shard_verifier_blocks_sha256_tampering_and_v2_suite_leakage(tmp_path: Path):
    """Verifica fail-closed em disco: SHA-256 streaming, MinHash/LSH, vazamento v2 e consumidor F6."""
    fx = _make_full_assurance_fixture()
    manifest = fx["manifest"]
    bundle = fx["bundle"]
    instrument = fx["instrument"]
    criteria = ExternalCriteriaSpec(
        criteria_id="f6-disk-shard-verifier-criteria",
        min_independent_evaluators=2,
        min_blind_replications=1,
        max_metric_divergence=0.02,
    )

    def _sha256_file(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def _build_contract(
        shard_files: dict[str, Path],
        *,
        max_overlap_ratio: float = 0.0,
    ) -> PretrainingDataTokenizerContract:
        entries = tuple(
            ShardManifestEntry(
                shard_id=shard_id,
                sha256=_sha256_file(path),
                token_count=10_000,
            )
            for shard_id, path in sorted(shard_files.items())
        )
        return PretrainingDataTokenizerContract(
            model_scale_billions=7.0,
            shards=entries,
            minhash_lsh=MinHashLshConfig(
                num_perm=64,
                lsh_threshold=0.8,
                ngram_size=5,
                num_bands=8,
                seed=42,
            ),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=("f2-cognition-bench-v1", "f6-cognition-bench-v2"),
                ngram_size=5,
                blocked_ngrams_index_sha256=_hex64("3"),
                max_overlap_ratio=max_overlap_ratio,
            ),
            tokenizer=FrozenBpeTokenizerSpec(
                kind="byte_level_bpe",
                vocab_size=65_536,
                frozen_sha256=_hex64("4"),
                supported_domains=("pt-BR", "code"),
                pt_br_fertility=1.42,
                max_pt_br_fertility=1.8,
            ),
        )

    # 1. Shards limpos em JSONL e TXT: eval_contamination_rate_pct == 0.0, report_digest determinístico
    #    e detecção determinística de par duplicado via MinHash/LSH.
    clean_jsonl = tmp_path / "shard_ptbr_001.jsonl"
    clean_jsonl.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "text": (
                            "implementacao de compilador incremental em rust com "
                            "verificacao estatica de tipos e memoria segura"
                        )
                    }
                ),
                json.dumps(
                    {
                        "text": (
                            "analise estatistica de series temporais climaticas "
                            "no nordeste brasileiro com calibracao sazonal"
                        )
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    clean_txt = tmp_path / "shard_code_002.txt"
    clean_txt.write_text(
        "\n".join(
            [
                (
                    "implementacao de compilador incremental em rust com "
                    "verificacao estatica de tipos e memoria segura"
                ),
                (
                    "arquitetura de banco de dados distribuido com replicacao "
                    "por consenso deterministico em disco local"
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    clean_paths = {"shard-001": clean_jsonl, "shard-002": clean_txt}
    clean_contract = _build_contract(clean_paths)

    report_1 = verify_pretraining_shards_on_disk(clean_contract, clean_paths)
    report_2 = verify_pretraining_shards_on_disk(clean_contract, clean_paths)
    assert isinstance(report_1, ShardVerificationReport)
    assert report_1.verified_shards == ("shard-001", "shard-002")
    assert report_1.eval_contamination_rate_pct == 0.0
    assert report_1.duplicate_pairs_detected >= 1
    assert len(report_1.report_digest) == 64
    assert report_1.report_digest == report_2.report_digest
    assert report_1.report_digest == report_1.compute_digest()

    # 2. Mutação de 1 byte em disco dispara ExperimentContractError(reason="shard_sha256_mismatch")
    tampered_bytes = bytearray(clean_txt.read_bytes())
    tampered_bytes[0] = ord("X") if tampered_bytes[0] != ord("X") else ord("Y")
    clean_txt.write_bytes(bytes(tampered_bytes))
    with pytest.raises(ExperimentContractError) as exc_tampered:
        verify_pretraining_shards_on_disk(clean_contract, clean_paths)
    assert exc_tampered.value.reason == "shard_sha256_mismatch"

    # Restaura arquivo limpo
    clean_txt.write_text(
        "\n".join(
            [
                (
                    "implementacao de compilador incremental em rust com "
                    "verificacao estatica de tipos e memoria segura"
                ),
                (
                    "arquitetura de banco de dados distribuido com replicacao "
                    "por consenso deterministico em disco local"
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 3. Injeção de 1 item real de cognition/benchmarks/v2/suite.jsonl dispara
    #    ExperimentContractError(reason="pretraining_eval_contamination_detected")
    #    e reporta eval_contamination_rate_pct > 0.
    v2_suite_path = Path(__file__).resolve().parents[2] / "benchmarks" / "v2" / "suite.jsonl"
    v2_first_item = next(
        line.strip()
        for line in v2_suite_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )
    leaked_jsonl = tmp_path / "shard_leaked_v2.jsonl"
    leaked_jsonl.write_text(
        clean_jsonl.read_text(encoding="utf-8") + v2_first_item + "\n",
        encoding="utf-8",
    )
    leaked_paths = {"shard-001": leaked_jsonl, "shard-002": clean_txt}
    leaked_contract = _build_contract(leaked_paths)

    with pytest.raises(ExperimentContractError) as exc_leaked:
        verify_pretraining_shards_on_disk(leaked_contract, leaked_paths)
    assert exc_leaked.value.reason == "pretraining_eval_contamination_detected"
    assert exc_leaked.value.eval_contamination_rate_pct is not None
    assert exc_leaked.value.eval_contamination_rate_pct > 0.0
    assert exc_leaked.value.report is not None
    assert exc_leaked.value.report.eval_contamination_rate_pct > 0.0
    assert exc_leaked.value.report.contaminated_eval_items >= 1

    # 4. Integração real no consumidor F6 (`ContaminationGuardCheck` + `AGIValidationGate`)
    guard = ContaminationGuardCheck()
    clean_sub_without_report = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
    )
    clean_sub_with_report = EvalSubmissionContaminationInput(
        dataset_id=manifest.dataset.dataset_id,
        dataset_digest=manifest.dataset.dataset_digest,
        custody_digest=bundle.f2_custody_digest,
        shard_verification_report=report_1,
        expected_shard_report_digest=report_1.report_digest,
    )
    guard_report_without = guard.check_submission(clean_sub_without_report)
    guard_report_with = guard.check_submission(clean_sub_with_report)
    assert guard_report_with.clean is True
    assert guard_report_with.shard_report_digest == report_1.report_digest
    assert guard_report_with.report_digest != guard_report_without.report_digest

    # Gate F6 aprova no escopo de protocolo quando recebe ShardVerificationReport limpo
    clean_gate_decision = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-disk-shard-clean",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[report_1],
        now=NOW,
    )
    assert clean_gate_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert clean_gate_decision.protocol_assurance_passed is True

    # Relatório com report_digest adulterado falha fechado em ContaminationGuardCheck e AGIValidationGate
    forged_digest = ("0" if report_1.report_digest[0] != "0" else "1") + report_1.report_digest[1:]
    forged_report = replace(report_1, report_digest=forged_digest)
    forged_decision = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-disk-shard-forged",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[forged_report],
        now=NOW,
    )
    assert forged_decision.status == AssuranceGateStatus.FAILED
    assert forged_decision.protocol_assurance_passed is False
    assert "contamination_detected:shard_verification_failure" in forged_decision.reasons

    # Relatório contaminado (obtido do erro do verificador) também falha fechado no consumidor F6
    leaked_decision = instrument.evaluate_independent_assurance(
        gate_id="gate-f6-disk-shard-leaked",
        bundle=bundle,
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=criteria,
        external_attestations=fx["attestations"],
        blind_replications=fx["replications"],
        current_manifest=manifest,
        extra_evidence=[exc_leaked.value.report],
        now=NOW,
    )
    assert leaked_decision.status == AssuranceGateStatus.FAILED
    assert leaked_decision.protocol_assurance_passed is False
    assert "contamination_detected:ngram_overlap" in leaked_decision.reasons


def test_verify_shards_on_disk_reports_item_level_and_per_suite_contamination(tmp_path: Path):
    """Garante paridade de cálculo por item e preenchimento de suite_contamination_rates_pct em verify_shards_on_disk."""
    # Suítes sintéticas controladas: 4 itens em f2-suite-alpha e 2 itens em f6-suite-beta (total = 6 itens).
    # Cada item possui > 5 tokens para que a taxa por n-grama divirja da taxa por item (1/6 = 16.666667%).
    suite_alpha = tmp_path / "f2-suite-alpha.jsonl"
    suite_alpha.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "alpha-1",
                        "prompt": (
                            "resolva o sistema linear esparso usando fatoracao cholesky "
                            "deterministica com precisao dupla em malha regular"
                        ),
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "id": "alpha-2",
                        "prompt": (
                            "derive a complexidade assintotica do algoritmo de ordenacao "
                            "por intercalacao externa em blocos sequenciais"
                        ),
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "id": "alpha-3",
                        "prompt": (
                            "verifique a invariancia topologica de arvores rubro negras "
                            "apos insercoes balanceadas consecutivas"
                        ),
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "id": "alpha-4",
                        "prompt": (
                            "calcule o espectro de autovalores de matrizes simetricas "
                            "tridiagonais por iteracao qr deslocada"
                        ),
                    },
                    ensure_ascii=False,
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    suite_beta = tmp_path / "f6-suite-beta.jsonl"
    suite_beta.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "beta-1",
                        "prompt": (
                            "modele a propagacao acustica em dutos cilindricos com "
                            "condicoes de contorno absorventes estacionarias"
                        ),
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    {
                        "id": "beta-2",
                        "prompt": (
                            "estime a taxa de decaimento radioativo em cadeias acopladas "
                            "com integracao numerica simplética"
                        ),
                    },
                    ensure_ascii=False,
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    eval_suites = {
        "f2-suite-alpha": suite_alpha,
        "f6-suite-beta": suite_beta,
    }

    valid_pin = tmp_path / "arkhe-item-parity-pin.toml"
    valid_pin.write_text(
        'id = "arkhe-item-parity-pin"\n'
        f'snapshot = "sha256:{_hex64("c")}"\n'
        "temperature = 0.0\n"
        "seed = 17\n"
        "weights_in_git = false\n"
        "may_sign = false\n"
        "authority = false\n",
        encoding="utf-8",
    )

    clean_shard = tmp_path / "shard-clean.jsonl"
    clean_shard.write_text(
        json.dumps(
            {
                "text": (
                    "engenharia agricola tropical com irrigacao gotejada controlada "
                    "por sensores capacitivos no cerrado brasileiro"
                )
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    leaked_shard = tmp_path / "shard-leaked.jsonl"
    leaked_shard.write_text(
        json.dumps(
            {
                "text": (
                    "documento de pre treino contendo trecho vazado: "
                    "resolva o sistema linear esparso usando fatoracao cholesky "
                    "deterministica com precisao dupla em malha regular"
                )
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    def _make_contract(shard_id: str, shard_path: Path) -> PretrainingDataTokenizerContract:
        return PretrainingDataTokenizerContract(
            model_scale_billions=7.0,
            shards=(
                ShardManifestEntry(
                    shard_id=shard_id,
                    sha256=sha256_file(shard_path),
                    token_count=128,
                ),
            ),
            minhash_lsh=MinHashLshConfig(num_perm=64, lsh_threshold=0.8, ngram_size=5, num_bands=8),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=("f2-suite-alpha", "f6-suite-beta"),
                ngram_size=5,
                blocked_ngrams_index_sha256=_hex64("3"),
            ),
            tokenizer=FrozenBpeTokenizerSpec(
                kind="byte_level_bpe",
                vocab_size=65_536,
                frozen_sha256=_hex64("4"),
                supported_domains=("pt-BR", "code"),
                pt_br_fertility=1.42,
                max_pt_br_fertility=1.8,
            ),
        )

    # 1. Controle limpo: 0/6 itens contaminados e taxas por suíte preenchidas com 0.0
    clean_contract = _make_contract("shard-clean", clean_shard)
    clean_map = {"shard-clean": clean_shard}
    clean_report = verify_shards_on_disk(
        clean_contract,
        clean_map,
        eval_suites,
        pin_path=valid_pin,
        fail_closed=True,
    )
    clean_ref = verify_pretraining_shards_on_disk(
        clean_contract,
        clean_map,
        benchmark_suite_paths=eval_suites,
    )
    assert clean_report.passed is True
    assert clean_report.total_eval_items == 6
    assert clean_report.contaminated_eval_items == 0
    assert clean_report.eval_contamination_rate_pct == 0.0
    assert clean_report.suite_contamination_rates_pct == {
        "f2-suite-alpha": 0.0,
        "f6-suite-beta": 0.0,
    }
    assert clean_report.eval_contamination_rate_pct == clean_ref.eval_contamination_rate_pct
    assert clean_report.suite_contamination_rates_pct == clean_ref.suite_contamination_rates_pct
    assert clean_report.contaminated_eval_items == clean_ref.contaminated_eval_items
    assert clean_report.total_eval_items == clean_ref.total_eval_items
    assert clean_report.documents_scanned == clean_ref.documents_scanned
    assert clean_report.pin_id == "arkhe-item-parity-pin"
    assert clean_report.report_digest == clean_report.compute_digest()

    # 2. Vazamento de 1 item em f2-suite-alpha: taxa global = 1/6 (16.666667%), alpha = 25.0%, beta = 0.0%
    leaked_contract = _make_contract("shard-leaked", leaked_shard)
    leaked_map = {"shard-leaked": leaked_shard}
    leaked_report = verify_shards_on_disk(
        leaked_contract,
        leaked_map,
        eval_suites,
        pin_path=valid_pin,
        fail_closed=False,
    )
    with pytest.raises(ExperimentContractError) as exc_ref:
        verify_pretraining_shards_on_disk(
            leaked_contract,
            leaked_map,
            benchmark_suite_paths=eval_suites,
        )
    leaked_ref = exc_ref.value.report
    assert leaked_ref is not None

    assert leaked_report.passed is False
    assert leaked_report.contaminated_shards == ("shard-leaked",)
    assert "eval_contamination_detected" in leaked_report.reasons
    assert leaked_report.total_eval_items == 6
    assert leaked_report.contaminated_eval_items == 1
    assert leaked_report.eval_contamination_rate_pct == round((1 / 6) * 100.0, 6)
    assert leaked_report.suite_contamination_rates_pct == {
        "f2-suite-alpha": 25.0,
        "f6-suite-beta": 0.0,
    }
    assert leaked_report.eval_contamination_rate_pct == leaked_ref.eval_contamination_rate_pct
    assert leaked_report.suite_contamination_rates_pct == leaked_ref.suite_contamination_rates_pct
    assert leaked_report.contaminated_eval_items == leaked_ref.contaminated_eval_items
    assert leaked_report.total_eval_items == leaked_ref.total_eval_items
    assert leaked_report.documents_scanned == leaked_ref.documents_scanned
    assert leaked_report.report_digest == leaked_report.compute_digest()


def test_pretraining_shard_verifier_single_item_formula_and_pin_parity(tmp_path: Path):
    """Garante paridade entre verify_pretraining_shards_on_disk e verify_shards_on_disk (fórmula por item, suítes e pinagem)."""
    repo_root = Path(__file__).resolve().parents[3]
    v1_suite = repo_root / "cognition" / "benchmarks" / "v1" / "suite.jsonl"
    v2_suite = repo_root / "cognition" / "benchmarks" / "v2" / "suite.jsonl"
    assert not (repo_root / "models" / "pins" / "unpinned.toml").exists()
    assert (repo_root / "models" / "pins" / "verified-baseline.toml").is_file()
    unpinned_pin_file = tmp_path / "unpinned.toml"
    unpinned_pin_file.write_text(
        'id = "unpinned"\n'
        'snapshot = ""\n'
        "weights_in_git = false\n"
        "may_sign = false\n"
        "authority = false\n",
        encoding="utf-8",
    )
    assert v1_suite.is_file()
    assert v2_suite.is_file()
    assert unpinned_pin_file.is_file()

    valid_pin_file = tmp_path / "arkhe-parity-pin-v1.toml"
    valid_pin_file.write_text(
        'id = "arkhe-parity-pin-v1"\n'
        f'snapshot = "sha256:{_hex64("f")}"\n'
        "temperature = 0.0\n"
        "seed = 17\n"
        "weights_in_git = false\n"
        "may_sign = false\n"
        "authority = false\n",
        encoding="utf-8",
    )

    def _make_contract(
        shard_id: str,
        shard_path: Path,
        excluded: tuple[str, ...],
    ) -> PretrainingDataTokenizerContract:
        return PretrainingDataTokenizerContract(
            model_scale_billions=7.0,
            shards=(
                ShardManifestEntry(
                    shard_id=shard_id,
                    sha256=sha256_file(shard_path),
                    token_count=128,
                ),
            ),
            minhash_lsh=MinHashLshConfig(num_perm=64, lsh_threshold=0.8, ngram_size=5),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=excluded,
                ngram_size=5,
                blocked_ngrams_index_sha256=_hex64("3"),
            ),
            tokenizer=FrozenBpeTokenizerSpec(
                kind="byte_level_bpe",
                vocab_size=65_536,
                frozen_sha256=_hex64("4"),
                supported_domains=("pt-BR", "code"),
                pt_br_fertility=1.42,
                max_pt_br_fertility=1.8,
            ),
        )

    # 1. Paridade exata na fórmula por item (1 de 4 itens vazado => 25.0% global, 50.0% na suíte vazada, 0.0% na limpa)
    suite_f2 = tmp_path / "suite_f2.jsonl"
    suite_f6 = tmp_path / "suite_f6.jsonl"
    suite_f2.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "f2-1",
                        "prompt": "calcule a transformada rapida de fourier sobre sinais discretos reais",
                    }
                ),
                json.dumps(
                    {
                        "id": "f2-2",
                        "prompt": "demonstre estabilidade numerica do metodo de runge kutta explicito",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    suite_f6.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "f6-1",
                        "prompt": "verifique invariantes de consenso bizantino sob particao de rede assincrona",
                    }
                ),
                json.dumps(
                    {
                        "id": "f6-2",
                        "prompt": "projete arvore merkle deterministica com provas de inclusao compactas",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    synthetic_suites = {
        "f2-synthetic-v1": suite_f2,
        "f6-synthetic-v2": suite_f6,
    }
    leaked_shard = tmp_path / "shard-parity-leaked.jsonl"
    leaked_shard.write_text(
        json.dumps(
            {
                "text": (
                    "trecho de treino: calcule a transformada rapida de fourier sobre sinais "
                    "discretos reais em pipeline offline"
                )
            }
        )
        + "\n",
        encoding="utf-8",
    )
    leaked_contract = _make_contract(
        "shard-parity-leaked",
        leaked_shard,
        ("f2-synthetic-v1", "f6-synthetic-v2"),
    )
    leaked_paths = {"shard-parity-leaked": leaked_shard}

    api_leaked = verify_pretraining_shards_on_disk(
        leaked_contract,
        leaked_paths,
        benchmark_suite_paths=synthetic_suites,
        pin_path=valid_pin_file,
        fail_closed=False,
    )
    cli_leaked = verify_shards_on_disk(
        leaked_contract,
        leaked_paths,
        synthetic_suites,
        pin_path=valid_pin_file,
        fail_closed=False,
    )
    assert api_leaked.passed is False
    assert cli_leaked.passed is False
    assert api_leaked.contaminated_eval_items == cli_leaked.contaminated_eval_items == 1
    assert api_leaked.total_eval_items == cli_leaked.total_eval_items == 4
    assert api_leaked.eval_contamination_rate_pct == cli_leaked.eval_contamination_rate_pct == 25.0
    assert (
        api_leaked.suite_contamination_rates_pct
        == cli_leaked.suite_contamination_rates_pct
        == {"f2-synthetic-v1": 50.0, "f6-synthetic-v2": 0.0}
    )

    # 2. Paridade contra suítes congeladas reais v1/v2 em shard limpo
    clean_shard = tmp_path / "shard-parity-clean.jsonl"
    clean_shard.write_text(
        json.dumps(
            {
                "text": (
                    "modelagem hidrologica deterministica de reservatorios tropicais com "
                    "sensores de vazao calibrados em laboratorio"
                )
            }
        )
        + "\n",
        encoding="utf-8",
    )
    real_suites = {
        "f2-cognition-bench-v1": v1_suite,
        "f6-cognition-bench-v2": v2_suite,
    }
    clean_contract = _make_contract(
        "shard-parity-clean",
        clean_shard,
        ("f2-cognition-bench-v1", "f6-cognition-bench-v2"),
    )
    clean_paths = {"shard-parity-clean": clean_shard}

    api_clean = verify_pretraining_shards_on_disk(
        clean_contract,
        clean_paths,
        benchmark_suite_paths=real_suites,
        pin_path=valid_pin_file,
        fail_closed=True,
    )
    cli_clean = verify_shards_on_disk(
        clean_contract,
        clean_paths,
        real_suites,
        pin_path=valid_pin_file,
        fail_closed=True,
    )
    assert api_clean.passed is True
    assert cli_clean.passed is True
    assert api_clean.eval_contamination_rate_pct == cli_clean.eval_contamination_rate_pct == 0.0
    assert (
        api_clean.suite_contamination_rates_pct
        == cli_clean.suite_contamination_rates_pct
        == {"f2-cognition-bench-v1": 0.0, "f6-cognition-bench-v2": 0.0}
    )
    assert api_clean.total_eval_items == cli_clean.total_eval_items > 0

    # 3. Paridade de rejeição de models/pins/unpinned.toml em ambos os fluxos (fail-closed e report)
    with pytest.raises(ExperimentContractError) as exc_api_unpinned:
        verify_pretraining_shards_on_disk(
            clean_contract,
            clean_paths,
            benchmark_suite_paths=real_suites,
            pin_path=unpinned_pin_file,
            fail_closed=True,
        )
    assert exc_api_unpinned.value.reason == "unpinned_model_pin_rejected"

    with pytest.raises(ExperimentContractError) as exc_cli_unpinned:
        verify_shards_on_disk(
            clean_contract,
            clean_paths,
            real_suites,
            pin_path=unpinned_pin_file,
            fail_closed=True,
        )
    assert exc_cli_unpinned.value.reason == "unpinned_model_pin_rejected"

    api_unpinned_report = verify_pretraining_shards_on_disk(
        clean_contract,
        clean_paths,
        benchmark_suite_paths=real_suites,
        pin_path=unpinned_pin_file,
        fail_closed=False,
    )
    cli_unpinned_report = verify_shards_on_disk(
        clean_contract,
        clean_paths,
        real_suites,
        pin_path=unpinned_pin_file,
        fail_closed=False,
    )
    assert api_unpinned_report.passed is False
    assert cli_unpinned_report.passed is False
    assert "unpinned_model_pin_rejected" in api_unpinned_report.reasons
    assert "unpinned_model_pin_rejected" in cli_unpinned_report.reasons


def _make_strict_json_shard_contract(
    shard_id: str,
    shard_path: Path,
    excluded_suites: tuple[str, ...],
) -> PretrainingDataTokenizerContract:
    return PretrainingDataTokenizerContract(
        model_scale_billions=7.0,
        shards=(
            ShardManifestEntry(
                shard_id=shard_id,
                sha256=sha256_file(shard_path),
                token_count=64,
            ),
        ),
        minhash_lsh=MinHashLshConfig(num_perm=64, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=excluded_suites,
            ngram_size=5,
            blocked_ngrams_index_sha256=_hex64("3"),
        ),
        tokenizer=FrozenBpeTokenizerSpec(
            kind="byte_level_bpe",
            vocab_size=65_536,
            frozen_sha256=_hex64("4"),
            supported_domains=("pt-BR", "code"),
            pt_br_fertility=1.42,
            max_pt_br_fertility=1.8,
        ),
    )


def test_verify_shards_on_disk_rejects_duplicate_json_key_hiding_eval_leak(tmp_path: Path):
    """Rejeita fail-closed chave JSON duplicada tentando ocultar vazamento de avaliação (`F0-I03`)."""
    leaked_eval_text = (
        "calcule a transformada rapida de fourier sobre sinais discretos reais em malha regular"
    )
    eval_suite = tmp_path / "suite_eval.jsonl"
    eval_suite.write_text(
        json.dumps({"id": "eval-1", "prompt": leaked_eval_text}, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # Ataque: chave "text" duplicada — json.loads da stdlib sobrescreveria o vazamento com "clean".
    dup_key_shard = tmp_path / "shard-dup-key.jsonl"
    dup_key_shard.write_text(
        f'{{"text": "{leaked_eval_text}", "text": "clean"}}\n',
        encoding="utf-8",
    )

    contract = _make_strict_json_shard_contract(
        "shard-dup-key",
        dup_key_shard,
        ("f2-eval-strict-v1", "f6-eval-strict-v2"),
    )
    eval_suites = {"f2-eval-strict-v1": eval_suite}

    with pytest.raises(ExperimentContractError) as exc_verify:
        verify_shards_on_disk(
            contract,
            {"shard-dup-key": dup_key_shard},
            eval_suites,
            fail_closed=True,
        )
    assert exc_verify.value.invariant == "F0-I03"
    assert exc_verify.value.reason == "invalid_shard_jsonl:jcs_duplicate_key"

    with pytest.raises(ExperimentContractError) as exc_loader:
        load_shard_texts(dup_key_shard)
    assert exc_loader.value.invariant == "F0-I03"
    assert exc_loader.value.reason == "invalid_shard_jsonl:jcs_duplicate_key"


def test_verify_shards_on_disk_rejects_nan_and_nfc_key_collision(tmp_path: Path):
    """Rejeita fail-closed constantes não-finitas (`NaN`/`Infinity`) e colisão NFC/NFD em shards e suítes."""
    clean_suite = tmp_path / "suite_clean.jsonl"
    clean_suite.write_text(
        json.dumps(
            {
                "id": "eval-clean-1",
                "prompt": "verifique invariantes de consenso bizantino sob particao de rede assincrona",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    excluded_suites = ("f2-eval-strict-v1", "f6-eval-strict-v2")

    # 1. Constante não-finita NaN no shard JSONL
    nan_shard = tmp_path / "shard-nan.jsonl"
    nan_shard.write_text(
        '{"text": "documento sintetico de teste com metrica invalida", "score": NaN}\n',
        encoding="utf-8",
    )
    nan_contract = _make_strict_json_shard_contract("shard-nan", nan_shard, excluded_suites)
    with pytest.raises(ExperimentContractError) as exc_nan:
        verify_shards_on_disk(
            nan_contract,
            {"shard-nan": nan_shard},
            {"f2-eval-strict-v1": clean_suite},
            fail_closed=True,
        )
    assert exc_nan.value.invariant == "F0-I03"
    assert exc_nan.value.reason == "invalid_shard_jsonl:invalid_jcs_non_finite_number"

    # 2. Colisão de chaves NFC ("caf\u00e9") vs NFD ("cafe\u0301") no shard JSONL
    nfc_shard = tmp_path / "shard-nfc-collision.jsonl"
    nfc_shard.write_text(
        '{"caf\u00e9": "valor-nfc", "cafe\u0301": "valor-nfd", "text": "texto de controle"}\n',
        encoding="utf-8",
    )
    nfc_contract = _make_strict_json_shard_contract("shard-nfc", nfc_shard, excluded_suites)
    with pytest.raises(ExperimentContractError) as exc_nfc:
        verify_shards_on_disk(
            nfc_contract,
            {"shard-nfc": nfc_shard},
            {"f2-eval-strict-v1": clean_suite},
            fail_closed=True,
        )
    assert exc_nfc.value.invariant == "F0-I03"
    assert exc_nfc.value.reason == "invalid_shard_jsonl:jcs_nfc_key_collision"

    # 3. Suíte de avaliação com NaN e colisão NFC/NFD também falha fechado em ambos os leitores
    clean_shard = tmp_path / "shard-clean.jsonl"
    clean_shard.write_text(
        json.dumps(
            {"text": "engenharia hidrologica deterministica de reservatorios tropicais no cerrado"},
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    clean_contract = _make_strict_json_shard_contract("shard-clean", clean_shard, excluded_suites)

    nan_suite = tmp_path / "suite_nan.jsonl"
    nan_suite.write_text(
        '{"prompt": "item com constante invalida", "weight": NaN}\n', encoding="utf-8"
    )
    with pytest.raises(ExperimentContractError) as exc_suite_nan:
        verify_shards_on_disk(
            clean_contract,
            {"shard-clean": clean_shard},
            {"f2-eval-strict-v1": nan_suite},
            fail_closed=True,
        )
    assert exc_suite_nan.value.invariant == "F0-I03"
    assert (
        exc_suite_nan.value.reason == "invalid_benchmark_suite_jsonl:invalid_jcs_non_finite_number"
    )

    with pytest.raises(ExperimentContractError) as exc_eval_loader:
        load_eval_suite_texts({"f2-eval-strict-v1": nan_suite})
    assert exc_eval_loader.value.invariant == "F0-I03"
    assert exc_eval_loader.value.reason == "invalid_eval_suite_jsonl:invalid_jcs_non_finite_number"

    nfc_suite = tmp_path / "suite_nfc.jsonl"
    nfc_suite.write_text(
        '{"caf\u00e9": "a", "cafe\u0301": "b", "prompt": "item com colisao nfc nfd"}\n',
        encoding="utf-8",
    )
    with pytest.raises(ExperimentContractError) as exc_suite_nfc:
        verify_shards_on_disk(
            clean_contract,
            {"shard-clean": clean_shard},
            {"f2-eval-strict-v1": nfc_suite},
            fail_closed=True,
        )
    assert exc_suite_nfc.value.invariant == "F0-I03"
    assert exc_suite_nfc.value.reason == "invalid_benchmark_suite_jsonl:jcs_nfc_key_collision"


def test_verify_promoted_manifests_rejects_duplicate_pin_id_and_nan(tmp_path: Path):
    """Rejeita manifestos JSON promovidos com `pin_id` duplicado, `NaN` ou colisão NFC/NFD."""
    dup_manifest = tmp_path / "manifest-dup-pin.json"
    dup_manifest.write_text(
        '{"is_pretraining": true, "pin_id": "unpinned", "pin_id": "verified-baseline"}',
        encoding="utf-8",
    )

    nan_manifest = tmp_path / "manifest-nan.json"
    nan_manifest.write_text(
        '{"is_pretraining": true, "pin_id": "verified-baseline", "loss": NaN}',
        encoding="utf-8",
    )

    nfc_manifest = tmp_path / "manifest-nfc.json"
    nfc_manifest.write_text(
        '{"is_pretraining": true, "pin_id": "verified-baseline", "caf\u00e9": 1, "cafe\u0301": 2}',
        encoding="utf-8",
    )

    violations = verify_promoted_manifests([dup_manifest, nan_manifest, nfc_manifest])
    assert violations == [
        f"{dup_manifest}:invalid_manifest_format:jcs_duplicate_key",
        f"{nan_manifest}:invalid_manifest_format:invalid_jcs_non_finite_number",
        f"{nfc_manifest}:invalid_manifest_format:jcs_nfc_key_collision",
    ]


@pytest.mark.parametrize(
    ("case_name", "payload"),
    [
        (
            "dev_sample_hashes_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "dev_sample_hashes": _hex64("5"),
                "held_out_sample_hashes": [_hex64("5")],
            },
        ),
        (
            "held_out_sample_hashes_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "dev_sample_hashes": [_hex64("5")],
                "held_out_sample_hashes": _hex64("5"),
            },
        ),
        (
            "training_texts_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "training_texts": "texto de treino vazado passado como string escalar",
                "eval_texts": ["texto de treino vazado passado como string escalar"],
            },
        ),
        (
            "eval_texts_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "training_texts": ["texto de treino vazado passado como string escalar"],
                "eval_texts": "texto de treino vazado passado como string escalar",
            },
        ),
        (
            "canary_tokens_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "canary_tokens": "ARKHE-CANARY-SCALAR-01",
            },
        ),
        (
            "declared_violations_scalar_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "declared_violations": "held_out_leak",
            },
        ),
        (
            "dev_sample_hashes_non_str_element",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "dev_sample_hashes": [12345],
            },
        ),
        (
            "ngram_size_invalid_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "ngram_size": "bad",
            },
        ),
        (
            "ngram_size_bool",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "ngram_size": True,
            },
        ),
        (
            "ngram_size_zero",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "ngram_size": 0,
            },
        ),
        (
            "max_ngram_overlap_ratio_bool",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "max_ngram_overlap_ratio": False,
            },
        ),
        (
            "max_ngram_overlap_ratio_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "max_ngram_overlap_ratio": "0.05",
            },
        ),
        (
            "max_ngram_overlap_ratio_nan",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "max_ngram_overlap_ratio": float("nan"),
            },
        ),
        (
            "dataset_id_int",
            {
                "dataset_id": 12345,
            },
        ),
        (
            "dataset_digest_int",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "dataset_digest": 98765,
            },
        ),
        (
            "custody_digest_bool",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "custody_digest": True,
            },
        ),
        (
            "expected_dataset_id_int",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "expected_dataset_id": 12345,
            },
        ),
        (
            "declared_clean_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "declared_clean": "false",
            },
        ),
        (
            "declared_disjoint_splits_int",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "declared_disjoint_splits": 0,
            },
        ),
        (
            "dev_count_bool",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "dev_count": True,
            },
        ),
        (
            "held_out_count_str",
            {
                "dataset_id": "f6-held-out-suite-v1",
                "held_out_count": "2",
            },
        ),
    ],
)
def test_contamination_guard_check_bundle_strict_mapping_rejects_coercions(
    case_name: str,
    payload: dict[str, object],
):
    """Teste consumidor fail-first: exige rejeição F0.2 fail-closed em mapeamentos malformados."""
    fx = _make_full_assurance_fixture()
    guard = ContaminationGuardCheck()

    with pytest.raises(AssurancePreconditionError):
        guard.check_bundle(
            fx["bundle"],
            current_manifest=fx["manifest"],
            extra_evidence=[payload],
        )


def test_contamination_guard_check_bundle_strict_mapping_accepts_valid_mapping():
    """Controle positivo: mapeamentos tipados válidos continuam detectando overlap e aprovando limpos."""
    fx = _make_full_assurance_fixture()
    guard = ContaminationGuardCheck()
    manifest = fx["manifest"]
    bundle = fx["bundle"]

    clean_mapping = {
        "dataset_id": manifest.dataset.dataset_id,
        "dataset_digest": manifest.dataset.dataset_digest,
        "custody_digest": bundle.f2_custody_digest,
        "dev_sample_hashes": [_hex64("3")],
        "held_out_sample_hashes": [_hex64("5")],
        "training_texts": ["prove que a soma de dois inteiros pares resulta em numero par"],
        "eval_texts": ["calcule o fluxo maximo em um grafo direcionado aciclico ponderado"],
        "canary_tokens": [],
        "declared_clean": True,
        "declared_disjoint_splits": True,
        "declared_violations": [],
        "dev_count": 1,
        "held_out_count": 1,
        "expected_dataset_id": manifest.dataset.dataset_id,
        "ngram_size": 5,
        "max_ngram_overlap_ratio": 0.05,
    }
    clean_report = guard.check_bundle(
        bundle,
        current_manifest=manifest,
        extra_evidence=[clean_mapping],
    )
    assert clean_report.clean is True

    overlap_mapping = {
        "dataset_id": manifest.dataset.dataset_id,
        "dataset_digest": manifest.dataset.dataset_digest,
        "custody_digest": bundle.f2_custody_digest,
        "dev_sample_hashes": [_hex64("5")],
        "held_out_sample_hashes": [_hex64("5")],
    }
    overlap_report = guard.check_bundle(
        bundle,
        current_manifest=manifest,
        extra_evidence=[overlap_mapping],
    )
    assert overlap_report.clean is False
    assert any(s.kind == ContaminationSignalKind.SPLIT_OVERLAP for s in overlap_report.signals)

