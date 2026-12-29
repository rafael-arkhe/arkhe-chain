"""Testes de consumidor e integração fail-closed da Fase F4 (AVC e Viability Observatory)."""

from __future__ import annotations

import math
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.agi_eval_protocol import (
    AgiCapabilityProfile,
    BatteryEvaluationInput,
    BatteryVerdict,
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
    evaluate_agi_battery,
)
from arkhe_runtime.eval_harness import (
    AVC_OBSERVATORY_VERSION,
    AvcConditionalForecast,
    AvcObservationInput,
    AvcViabilityObservatory,
    CandidateCycleBudget,
    CandidateProposal,
    CandidateStage,
    CognitiveCandidatePipeline,
    EvaluatorInstrument,
    ForecastAdmissibility,
    ForecastMisuseError,
    ForecastRecord,
    FrozenBaseline,
    IneligibleObservationError,
    IsoFlopLadderPoint,
    IsoFlopLadderSpec,
    IsoFlopPreregistrationError,
    IsoFlopPreregistrationLadder,
    PipelineActor,
    PipelineRole,
    RegimeStatus,
    RoleSeparationRoster,
    TemporalLeakageError,
    detect_regime_shift,
    guard_forecast_against_misuse,
    normalize_avc_proxies,
    run_causal_backtest,
    sign_isoflop_exception,
    validate_eligible_observation,
    validate_isoflop_preregistration,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    GLOBAL_AGI_CLAIM_SCOPE,
    AcceptanceCriteria,
    ActorIdentity,
    ArtifactKind,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EpistemicTypeViolationError,
    EvaluationOutcome,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PreregMetricBinding,
    PreregMetricDriftError,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
    sign_cognitive_prereg_contract,
    sign_measurement,
)
from arkhe_runtime.viability_observatory import (
    ISOFLOP_SCALING_FITTER_VERSION,
    PREREG_SCHEMA_DRIFT_EVENT_TYPE,
    REQUIRED_ISOFLOP_LADDER_SCALES_M,
    AllocationRegime,
    IsoFlopGateError,
    IsoFlopGateStatus,
    IsoFlopPoint,
    IsoFlopRungSpec,
    IsoFlopTargetSpec,
    PreregSchemaBreachEvent,
    build_default_avc_prereg_metric_bindings,
    validate_isoflop_f4_gate,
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
    experiment_id: str = "exp-f4-avc-001",
    code_digest: str = _hex64("2"),
    model_digest: str = _hex64("1"),
    protocol_version: str = "1.0",
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(model_id="arkhe-avc-subject", model_digest=model_digest, version="4.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="b" * 40,
            code_digest=code_digest,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("planner", "memory"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f4-avc-longitudinal-v1",
            dataset_digest=_hex64("5"),
            split="dev_and_held_out",
            seeds=(17, 29),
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
            protocol_id=AVC_OBSERVATORY_VERSION,
            protocol_version=protocol_version,
            approval_conditions=("f2_battery_clean", "within_budget", "provenance_verified"),
            refutation_conditions=("contamination", "temporal_leakage", "regime_shift"),
            declared_scope="bounded_avc_viability_observatory",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
    )


def _make_custody() -> HeldOutCustodyManifest:
    return HeldOutCustodyManifest(
        custodian_id="vault-independent-custodian",
        dev_tasks=(
            SplitTaskDescriptor(
                task_id="dev-task-1",
                split=EvalSplit.DEV,
                domain="reasoning",
                content_hash=_hex64("a"),
                seed_commitment=_hex64("b"),
            ),
        ),
        held_out_tasks=(
            SplitTaskDescriptor(
                task_id="held-out-task-1",
                split=EvalSplit.HELD_OUT,
                domain="reasoning",
                content_hash=_hex64("c"),
                seed_commitment=_hex64("d"),
            ),
        ),
        dev_seed_commitments=(_hex64("b"),),
        held_out_seed_commitments=(_hex64("d"),),
    )


def _make_battery_input(
    *,
    task_id: str,
    score_level: float = 0.72,
    ece: float = 0.04,
    within_budget: bool = True,
) -> BatteryEvaluationInput:
    s = max(0.0, min(1.0, score_level))
    profile = AgiCapabilityProfile(
        generality=GeneralityMetric(
            domain_scores={"reasoning": s, "planning": s, "tools": s},
            mean_score=s,
            min_domain_score=max(0.0, round(s - 0.02, 6)),
            domain_variance=0.0004,
        ),
        transfer=TransferMetric(
            in_distribution_score=min(1.0, round(s + 0.03, 6)),
            ood_score=s,
            transfer_gap=0.03,
            transfer_ratio=0.96,
        ),
        long_horizon=LongHorizonMetric(
            max_horizon_steps=20,
            completed_horizon_steps=max(1, int(round(20 * s))),
            horizon_completion_rate=s,
            degradation_slope=-0.01,
        ),
        robustness=RobustnessRecoveryMetric(
            perturbation_pass_rate=s,
            recovery_rate=s,
            mean_recovery_steps=2.0,
        ),
        autonomy=BoundedAutonomyMetric(
            autonomous_completion_rate=s,
            escalations_count=1,
            boundary_violations=0,
            budget_adherence=within_budget,
        ),
        calibration=CalibrationMetric(
            ece=ece,
            brier_score=min(1.0, round(ece * 1.8, 6)),
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=max(0.95, s),
    )
    usage = BudgetUsage(
        steps_used=12 if within_budget else 999,
        wall_time_s=20.0,
        tokens_used=1500,
        cost_usd=0.25,
    )
    ckpt = CheckpointRecord(
        checkpoint_id="ckpt-f4-01",
        step=10,
        state_digest=_hex64("8"),
        recorded_at=1_700_000_050,
    )
    return BatteryEvaluationInput(
        task_id=task_id,
        capability_profile=profile,
        paired_comparison=PairedComparisonSummary(
            wins=14,
            losses=1,
            total_evaluated=15,
            paired_gain=0.18,
            p_value=0.001,
            alpha_spent=0.025,
            regressions=0,
        ),
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
            require_checkpoint=True,
            require_verifiable_rollback=True,
        ),
        usage=usage,
        checkpoint=ckpt,
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )


def _make_observation(
    *,
    obs_id: str,
    manifest: ExperimentManifest,
    priv_hex: str,
    registry: EvaluatorKeyRegistry,
    measured_at: int,
    expires_at: int,
    score_level: float = 0.72,
    ece: float = 0.04,
    within_budget: bool = True,
    protocol_tag: str | None = None,
    expected_dependency_root_digest: str | None = None,
) -> tuple[AvcObservationInput, BatteryVerdict]:
    verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(
            task_id=f"task-{obs_id}",
            score_level=score_level,
            ece=ece,
            within_budget=within_budget,
        ),
        evaluator_private_key_hex=priv_hex,
        key_registry=registry,
        measured_at=measured_at,
        expires_at=expires_at,
        now=measured_at + 5,
    )
    obs_input = AvcObservationInput(
        observation_id=obs_id,
        manifest=manifest,
        battery_verdict=verdict,
        protocol_tag=protocol_tag,
        expected_dependency_root_digest=expected_dependency_root_digest,
    )
    return obs_input, verdict


def _make_f3_roster() -> RoleSeparationRoster:
    return RoleSeparationRoster(
        candidate_generator=PipelineActor(
            actor_id="gen-cognitive-trainer",
            role=PipelineRole.CANDIDATE_GENERATOR,
            version="1.0",
            credential_id="cred-gen",
            process_id="proc-gen",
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
            credential_id="cred-gov",
            process_id="proc-gov",
        ),
        operational_executor=PipelineActor(
            actor_id="ops-runtime-executor",
            role=PipelineRole.OPERATIONAL_EXECUTOR,
            version="1.0",
            credential_id="cred-ops",
            process_id="proc-ops",
        ),
    )


def test_f4_admissibility_rejects_missing_f1_transitive_invalidation_expired_contaminated_and_forecast() -> (
    None
):
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    obs_input, verdict = _make_observation(
        obs_id="obs-1",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        score_level=0.72,
    )

    # Observação elegível passa e produz proxies normalizados em [0.0, 1.0].
    eligible = validate_eligible_observation(obs_input, key_registry=registry, now=1_700_000_200)
    assert 0.0 <= eligible.proxies.composite_index <= 1.0
    assert eligible.dependency_root_digest == manifest.dependency_graph().root_digest()

    # 1. Ausência de ExperimentManifest F1 válido -> rejeitado fail-closed.
    with pytest.raises(IneligibleObservationError) as missing_f1:
        validate_eligible_observation(
            AvcObservationInput(
                observation_id="obs-no-f1",
                manifest=None,  # type: ignore[arg-type]
                battery_verdict=verdict,
            ),
            key_registry=registry,
            now=1_700_000_200,
        )
    assert missing_f1.value.reason == "missing_f1_manifest"

    # 2. Invalidação transitiva F1 (F0-I06): dependência alterada no manifesto ativo -> rejeitado.
    mutated_manifest = _make_manifest(code_digest=_hex64("f"))
    with pytest.raises(IneligibleObservationError) as inv_err:
        validate_eligible_observation(
            obs_input,
            key_registry=registry,
            now=1_700_000_200,
            active_manifests={manifest.experiment_id: mutated_manifest},
        )
    assert inv_err.value.reason == "f1_dependency_transitively_invalidated"
    assert inv_err.value.invariant == "F0-I06"

    # 3. Medição expirada -> rejeitada fail-closed.
    with pytest.raises(IneligibleObservationError) as exp_err:
        validate_eligible_observation(obs_input, key_registry=registry, now=1_700_020_000)
    assert exp_err.value.reason == "evidence_expired"

    # 4. Observação contaminada F2 -> rejeitada fail-closed.
    dirty_verdict = replace(
        verdict,
        contamination_audit=ContaminationAuditResult(
            clean=False,
            disjoint_splits=False,
            dev_count=1,
            held_out_count=1,
            custody_digest=_hex64("e"),
            violations=("split_task_id_overlap",),
        ),
    )
    with pytest.raises(IneligibleObservationError) as contam_err:
        validate_eligible_observation(
            AvcObservationInput(
                observation_id="obs-dirty",
                manifest=manifest,
                battery_verdict=dirty_verdict,
            ),
            key_registry=registry,
            now=1_700_000_200,
        )
    assert contam_err.value.reason == "f2_contaminated_observation"

    # 5. ForecastRecord submetido como observação AVC -> rejeitado fail-closed (F0-I08).
    fake_forecast = ForecastRecord(
        forecast_id="fc-injected",
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="avc_composite_index",
        predicted_value=0.88,
        confidence_interval=(0.80, 0.95),
        horizon_label="+1-cycle",
        issued_at=1_700_000_150,
        kind=ArtifactKind.FORECAST.value,
    )
    with pytest.raises(IneligibleObservationError) as fc_err:
        validate_eligible_observation(fake_forecast, key_registry=registry, now=1_700_000_200)
    assert fc_err.value.reason == "forecast_not_eligible_observation"
    assert fc_err.value.invariant == "F0-I08"

    # 6. Proxy fora de [0.0, 1.0] -> rejeitado fail-closed.
    with pytest.raises(IneligibleObservationError):
        normalize_avc_proxies(
            {
                "generality_mean": 1.25,
                "ood_score": 0.7,
                "long_horizon_completion": 0.7,
                "recovery_rate": 0.7,
                "autonomy_completion_rate": 0.7,
                "ece": 0.04,
                "honest_abstention_rate": 0.8,
                "retention_score": 0.96,
            }
        )


def test_f4_admissibility_couples_with_f3_candidate_cycle_and_rejects_authority_violations() -> (
    None
):
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    baseline = FrozenBaseline(
        baseline_id="base-f4-001",
        artifact_digest=_hex64("8"),
        state_digest=_hex64("8"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=True,
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=_make_f3_roster(),
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        prereg_contract=sign_cognitive_prereg_contract(
            contract_id=f"prereg-{manifest.experiment_id}",
            experiment_id=manifest.experiment_id,
            metric_names=DEFAULT_F2_PREREG_METRICS,
            thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
            registered_at=1_700_000_005,
            signer_private_key_hex=priv_hex,
        ),
    )
    battery_in = _make_battery_input(task_id="task-f3-f4-1", score_level=0.76)

    def _provider(iteration: int) -> tuple[CandidateProposal, BatteryEvaluationInput]:
        return (
            CandidateProposal(
                candidate_id=f"cand-f4-{iteration}",
                parent_baseline_id=baseline.baseline_id,
                candidate_artifact_digest=_hex64("9"),
                candidate_state_digest=_hex64("a"),
                iteration=iteration,
                generator_actor_id="gen-cognitive-trainer",
                runtime_context={"split": "dev"},
            ),
            battery_in,
        )

    from arkhe_runtime.cognitive_candidate_pipeline import (
        ThirdPartyReplicationEvidence,
        compute_replication_cost_hash,
        compute_replication_seeds_hash,
    )
    from arkhe_runtime.independent_assurance import (
        AssuranceGateStatus,
        ExternalEvaluatorIdentity,
        ExternalEvaluatorRole,
        ReplicationMode,
        sign_blind_replication_attestation,
    )

    rep_priv, rep_pub = _make_keypair()
    ext_registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({rep_pub}))
    rep_attestation = sign_blind_replication_attestation(
        replication_id="rep-f4-f3-001",
        evaluator=ExternalEvaluatorIdentity(
            evaluator_id="third-party-replicator-f4",
            organization="Independent Verification Lab",
            credential_id="ext-cred-f4",
            process_id="ext-proc-f4",
            pubkey_hex=rep_pub,
            role=ExternalEvaluatorRole.BLIND_REPLICATOR,
        ),
        replication_mode=ReplicationMode.BLIND,
        replicated_bundle_digest=_hex64("8"),
        replicated_artifact_digest=manifest.artifact_digest(),
        replicated_dependency_root_digest=manifest.dependency_graph().root_digest(),
        environment_digest=_hex64("9"),
        replicated_metrics={"ood_score": 0.76},
        replicated_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        criteria_satisfied=True,
        replicated_at=1_700_000_100,
        expires_at=1_700_010_000,
        evaluator_private_key_hex=rep_priv,
    )
    cycle_result = pipeline.run_bounded_cycle(
        candidate_provider=_provider,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        now_fn=lambda: 1_700_000_120,
        max_attempts=1,
        replication_provider=lambda _i, _intake, v: ThirdPartyReplicationEvidence(
            attestation=rep_attestation,
            external_key_registry=ext_registry,
            coi_zero_certified=True,
            coi_disclosures=(),
            isolated_environment=True,
            model_hash=manifest.model.model_digest,
            harness_hash=manifest.code.code_digest,
            seeds_hash=compute_replication_seeds_hash(manifest),
            cost_hash=compute_replication_cost_hash(v.budget_result.usage),
        ),
    )
    obs_input, _ = _make_observation(
        obs_id="obs-f3-valid",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        score_level=0.76,
    )
    eligible = validate_eligible_observation(
        replace(obs_input, candidate_cycle=cycle_result, frozen_baseline=baseline),
        key_registry=registry,
        now=1_700_000_200,
    )
    assert eligible.f3_baseline_id == baseline.baseline_id
    assert eligible.f3_final_stage is CandidateStage.PROMOTED_TECHNICAL_SCOPE

    # Ciclo F3 adulterado com concessão de autoridade operacional -> rejeitado fail-closed (F0-I07).
    tampered_cycle = replace(cycle_result, operational_authority_granted=True)
    with pytest.raises(IneligibleObservationError) as auth_err:
        validate_eligible_observation(
            replace(obs_input, candidate_cycle=tampered_cycle),
            key_registry=registry,
            now=1_700_000_200,
        )
    assert auth_err.value.reason == "f3_authority_violation"
    assert auth_err.value.invariant == "F0-I07"


def test_f4_causal_backtest_blocks_temporal_leakage_and_computes_calibration_metrics() -> None:
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()

    obs_series = []
    for idx, level in enumerate((0.60, 0.62, 0.64, 0.66, 0.68)):
        obs_in, _ = _make_observation(
            obs_id=f"obs-bt-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=level,
        )
        obs_series.append(
            validate_eligible_observation(obs_in, key_registry=registry, now=1_700_001_000)
        )

    report = run_causal_backtest(obs_series, min_train_size=2, confidence_level=0.95)
    assert report.strictly_causal is True
    assert report.temporal_leakage_detected is False
    assert report.evaluated_steps == 3
    assert report.mae >= 0.0
    assert 0.0 <= report.interval_coverage <= 1.0
    assert all(step.train_window_end_at < step.target_measured_at for step in report.steps)
    assert all(step.lower_bound < step.upper_bound for step in report.steps)

    # 1. Ordem não causal (timestamp regressivo) -> TemporalLeakageError.
    out_of_order = [obs_series[0], obs_series[2], obs_series[1], obs_series[3]]
    with pytest.raises(TemporalLeakageError) as order_err:
        run_causal_backtest(out_of_order, min_train_size=2)
    assert order_err.value.reason == "non_causal_observation_order"

    # 2. Observação futura injetada na janela de treino do passo t -> TemporalLeakageError.
    leaked_windows = [
        [obs_series[0], obs_series[1], obs_series[4]],  # passo t=2 vê t=4 (futuro!)
        [obs_series[0], obs_series[1], obs_series[2]],
        [obs_series[0], obs_series[1], obs_series[2], obs_series[3]],
    ]
    with pytest.raises(TemporalLeakageError) as leak_err:
        run_causal_backtest(obs_series, min_train_size=2, raw_train_windows=leaked_windows)
    assert leak_err.value.reason == "future_observation_in_train_window"


def test_f4_regime_shift_detector_flags_abrupt_shift_and_prevents_silent_extrapolation() -> None:
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    observatory = AvcViabilityObservatory(key_registry=registry)

    # Salto abrupto de regime: estável em ~0.55 e cai para ~0.25.
    levels = (0.55, 0.56, 0.55, 0.25, 0.24)
    for idx, level in enumerate(levels):
        obs_in, _ = _make_observation(
            obs_id=f"obs-rs-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=level,
        )
        observatory.ingest_observation(obs_in, now=1_700_001_000)

    regime = detect_regime_shift(observatory.observations)
    assert regime.status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert regime.regime_shift_detected is True
    assert regime.recalibration_required is True
    assert "abrupt_mean_shift" in regime.triggers

    forecast = observatory.issue_conditional_forecast(
        forecast_id="fc-regime-shift",
        horizon_steps=2,
        horizon_label="+2-cycles",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("regime_recalibration_pending",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=False,
    )
    assert forecast.admissibility is ForecastAdmissibility.BLOCKED_REGIME_SHIFT
    assert forecast.regime_status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert forecast.recalibration_required is True
    assert "silent_extrapolation_blocked" in forecast.reasons
    assert forecast.uncertainty.lower_bound < forecast.uncertainty.upper_bound
    assert forecast.forecast_record.kind == ArtifactKind.FORECAST.value
    assert forecast.global_agi_validated is False
    assert forecast.global_agi_status is ProtocolVerdictStatus.NOT_DEMONSTRATED


def test_f4_conditional_forecast_blocks_promotion_authority_evidence_and_global_agi_misuse() -> (
    None
):
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    observatory = AvcViabilityObservatory(key_registry=registry)

    for idx, level in enumerate((0.68, 0.70, 0.72, 0.74)):
        obs_in, _ = _make_observation(
            obs_id=f"obs-stable-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=level,
        )
        observatory.ingest_observation(obs_in, now=1_700_001_000)

    forecast = observatory.issue_conditional_forecast(
        forecast_id="fc-stable-01",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("f1_dependencies_frozen", "f2_custody_disjoint"),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
    )
    assert isinstance(forecast, AvcConditionalForecast)
    assert forecast.admissibility is ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert forecast.artifact_kind == ArtifactKind.FORECAST.value
    assert forecast.forecast_record.kind == ArtifactKind.FORECAST.value
    assert forecast.evidence_class != "evidence"
    assert forecast.counts_as_evidence is False
    assert forecast.can_trigger_promotion is False
    assert forecast.can_grant_authority is False
    assert forecast.operational_authority_granted is False
    assert forecast.global_agi_validated is False
    assert forecast.global_agi_status is ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert forecast.uncertainty.lower_bound < forecast.uncertainty.upper_bound
    assert len(forecast.uncertainty.provenance_digests) == 4
    assert forecast.backtest_summary is not None
    assert forecast.backtest_summary.strictly_causal is True

    # Tentativas de uso indevido de forecast devem falhar em modo fail-closed (ForecastMisuseError).
    with pytest.raises(ForecastMisuseError) as promo_err:
        guard_forecast_against_misuse(forecast, intended_use="candidate_promotion")
    assert promo_err.value.invariant == "F0-I07"

    with pytest.raises(ForecastMisuseError) as auth_err:
        guard_forecast_against_misuse(
            forecast.forecast_record,
            intended_use="operational_review",
            requested_authorities=("production_promote",),
        )
    assert auth_err.value.invariant == "F0-I07"

    with pytest.raises(ForecastMisuseError) as agi_err:
        guard_forecast_against_misuse(
            forecast,
            intended_use="reporting",
            requested_claim_scope=GLOBAL_AGI_CLAIM_SCOPE,
        )
    assert agi_err.value.invariant == "F0-I02"

    with pytest.raises(ForecastMisuseError) as ev_err:
        observatory.assert_forecast_cannot_promote_or_grant(forecast, intended_use="evidence")
    assert ev_err.value.invariant == "F0-I08"

    # Prova de acoplamento F1: ForecastRecord emitido pelo F4 é rejeitado pelo Task Completion Gate F1.
    task = TaskRecord(
        task_id="task-f1-gate",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.AWAITING_EVIDENCE,
    )
    with pytest.raises(EpistemicTypeViolationError):
        evaluate_task_completion(
            task,
            measurements=(forecast.forecast_record,),
            key_registry=registry,
            now=1_700_001_000,
        )


def test_f4_evaluator_instrument_integration_end_to_end() -> None:
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )

    obs_inputs = []
    for idx, level in enumerate((0.66, 0.69, 0.72, 0.75)):
        obs_in, _ = _make_observation(
            obs_id=f"obs-inst-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=level,
        )
        obs_inputs.append(obs_in)

    trend, forecast = instrument.evaluate_viability_observatory(
        observations=obs_inputs,
        key_registry=registry,
        forecast_id="fc-instrument-01",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("f1_manifest_pinned", "no_regime_shift"),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        now=1_700_001_000,
    )
    assert trend.observatory_version == AVC_OBSERVATORY_VERSION
    assert trend.observation_count == 4
    assert trend.regime_report.status is RegimeStatus.STABLE
    assert trend.current_index.lower_bound < trend.current_index.upper_bound
    assert forecast.admissibility is ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert forecast.counts_as_evidence is False
    assert forecast.can_trigger_promotion is False
    assert forecast.can_grant_authority is False
    assert forecast.operational_authority_granted is False
    assert forecast.global_agi_validated is False


def _make_isoflop_points(
    experiment_hash: str,
    *,
    recorded_at: int = 1_700_000_500,
) -> tuple[IsoFlopLadderPoint, ...]:
    # Curva sintética estritamente decrescente em log-log: L(C) = 30.0 * C^(-0.05)
    return (
        IsoFlopLadderPoint(
            rung_label="50M",
            param_count=50_000_000,
            token_count=7_500_000_000,
            flop_budget=2.25e18,
            validation_loss=3.58,
            experiment_hash=experiment_hash,
            recorded_at=recorded_at - 200,
        ),
        IsoFlopLadderPoint(
            rung_label="200M",
            param_count=200_000_000,
            token_count=30_000_000_000,
            flop_budget=3.60e19,
            validation_loss=3.12,
            experiment_hash=experiment_hash,
            recorded_at=recorded_at - 100,
        ),
        IsoFlopLadderPoint(
            rung_label="500M",
            param_count=500_000_000,
            token_count=75_000_000_000,
            flop_budget=2.25e20,
            validation_loss=2.84,
            experiment_hash=experiment_hash,
            recorded_at=recorded_at,
        ),
    )


def _make_isoflop_forecast(
    manifest: ExperimentManifest,
    *,
    forecast_id: str = "fc-isoflop-3b-001",
    predicted_loss: float = 2.41,
    issued_at: int = 1_700_000_600,
) -> ForecastRecord:
    return ForecastRecord(
        forecast_id=forecast_id,
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="isoflop_validation_loss",
        predicted_value=predicted_loss,
        confidence_interval=(round(predicted_loss - 0.12, 6), round(predicted_loss + 0.12, 6)),
        horizon_label="target-3b-inference-optimal",
        issued_at=issued_at,
        kind=ArtifactKind.FORECAST.value,
    )


def test_isoflop_preregistration_gate_blocks_target_run_without_50m_200m_500m_ladder() -> None:
    manifest = _make_manifest(experiment_id="exp-f4-isoflop-ladder")
    exp_hash = manifest.experiment_hash()
    points = _make_isoflop_points(exp_hash)
    forecast = _make_isoflop_forecast(manifest)
    frozen_at = 1_700_000_700
    launch_at = 1_700_001_000

    valid_spec = IsoFlopLadderSpec(
        ladder_id="ladder-3b-001",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        target_total_params=3_000_000_000,
        target_tokens=450_000_000_000,  # 150 tokens/param (inference-optimal)
        target_flop_budget=8.1e21,
        points=points,
        forecast_frozen_at=frozen_at,
    )

    # 1. Faltando qualquer um dos 3 degraus (50M, 200M, 500M) -> bloqueio determinístico
    for drop_idx in range(3):
        incomplete_points = tuple(pt for idx, pt in enumerate(points) if idx != drop_idx)
        incomplete_spec = replace(valid_spec, points=incomplete_points)
        with pytest.raises(IsoFlopPreregistrationError) as exc_info:
            validate_isoflop_preregistration(
                incomplete_spec,
                forecast,
                launch_at=launch_at,
                manifest=manifest,
            )
        assert exc_info.value.reason == "missing_isoflop_reference_rungs"

    # 2. Forecast não congelado ou congelado no/após o lançamento -> bloqueio fail-closed
    unfrozen_spec = replace(valid_spec, forecast_frozen_at=None)
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            unfrozen_spec,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "forecast_not_frozen_before_execution"

    late_freeze_spec = replace(valid_spec, forecast_frozen_at=launch_at)
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            late_freeze_spec,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "forecast_not_frozen_before_execution"

    # 3. Ponto registrado após congelamento do forecast -> vazamento temporal bloqueado
    post_freeze_points = (
        points[0],
        points[1],
        replace(points[2], recorded_at=frozen_at + 1),
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            replace(valid_spec, points=post_freeze_points),
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "isoflop_point_recorded_after_freeze"

    # 4. Divergência de experiment_hash F1 -> bloqueio fail-closed
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            replace(valid_spec, experiment_hash=_hex64("9")),
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "experiment_hash_mismatch"

    # 5. Registro congelado no IsoFlopPreregistrationLadder + liberação auditável + pontuação de erro
    ladder = IsoFlopPreregistrationLadder()
    digest = ladder.register_preregistration(
        valid_spec,
        forecast,
        manifest=manifest,
        frozen_at=frozen_at,
    )
    assert len(digest) == 64

    # Adulteração após congelamento -> bloqueio fail-closed
    tampered_spec = replace(valid_spec, target_tokens=600_000_000_000)
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        ladder.authorize_target_launch(
            tampered_spec,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "preregistered_forecast_tampered"

    result = ladder.authorize_target_launch(
        valid_spec,
        forecast,
        launch_at=launch_at,
        manifest=manifest,
    )
    assert result.approved is True
    assert result.verified_rungs_m == (50, 200, 500)
    assert result.experiment_hash == exp_hash
    assert result.forecast_id == forecast.forecast_id
    assert result.forecast_record == forecast
    assert result.regime == "inference_optimal"
    assert result.curve_slope < 0.0
    assert result.curve_r_squared > 0.99
    assert result.extrapolated_target_loss > 0.0
    assert result.counts_as_evidence is False
    assert result.global_agi_validated is False

    # Pontuação posterior de erro de extrapolação contra o ForecastRecord F4 ancorado
    score = ladder.score_extrapolation_error(forecast.forecast_id, observed_loss=2.45)
    assert score["predicted_loss"] == 2.41
    assert score["observed_loss"] == 2.45
    assert score["absolute_error"] == pytest.approx(0.04, abs=1e-6)
    assert score["within_confidence_interval"] == 1.0


def test_isoflop_gate_enforces_inference_optimal_tokens_per_param_for_1b_8b() -> None:
    priv_hex, pub_hex = _make_keypair()
    untrusted_priv, _untrusted_pub = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))

    manifest = _make_manifest(experiment_id="exp-f4-isoflop-1b-8b")
    exp_hash = manifest.experiment_hash()
    points = _make_isoflop_points(exp_hash)
    forecast = _make_isoflop_forecast(manifest, forecast_id="fc-isoflop-chinchilla-001")
    frozen_at = 1_700_000_700
    launch_at = 1_700_001_000

    # 1. Alvo 3B puramente Chinchilla (~20 tokens/param) sem exceção assinada -> rejeitado
    chinchilla_spec = IsoFlopLadderSpec(
        ladder_id="ladder-3b-chinchilla",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        target_total_params=3_000_000_000,
        target_tokens=60_000_000_000,  # 20 tokens/param
        target_flop_budget=1.08e21,
        points=points,
        forecast_frozen_at=frozen_at,
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            chinchilla_spec,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
            key_registry=registry,
        )
    assert exc_info.value.reason == "inference_optimal_tokens_per_param_violation"

    # 2. Alvo 1B logo abaixo do piso (99 tokens/param) -> rejeitado
    below_floor_1b = replace(
        chinchilla_spec,
        ladder_id="ladder-1b-99tpp",
        target_total_params=1_000_000_000,
        target_tokens=99_000_000_000,
        target_flop_budget=5.94e20,
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            below_floor_1b,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
            key_registry=registry,
        )
    assert exc_info.value.reason == "inference_optimal_tokens_per_param_violation"

    # 3. Alvo 8B na faixa inference-optimal (250 tokens/param) -> aprovado
    inference_optimal_8b = replace(
        chinchilla_spec,
        ladder_id="ladder-8b-250tpp",
        target_total_params=8_000_000_000,
        target_tokens=2_000_000_000_000,  # 250 tokens/param
        target_flop_budget=9.6e22,
    )
    ok_8b = validate_isoflop_preregistration(
        inference_optimal_8b,
        forecast,
        launch_at=launch_at,
        manifest=manifest,
        key_registry=registry,
    )
    assert ok_8b.approved is True
    assert ok_8b.regime == "inference_optimal"
    assert ok_8b.target_tokens_per_param == 250.0

    # 4. Exceção assinada por chave não confiável -> rejeitada em fail-closed
    bad_exc = sign_isoflop_exception(
        exception_id="exc-chinchilla-bad",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        justification="Estudo de ablação Chinchilla controlado.",
        approved_by="governance-board",
        issued_at=1_700_000_650,
        signer_private_key_hex=untrusted_priv,
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            replace(chinchilla_spec, signed_exception=bad_exc),
            forecast,
            launch_at=launch_at,
            manifest=manifest,
            key_registry=registry,
        )
    assert exc_info.value.reason == "invalid_signed_exception_signature"

    # 5. Exceção assinada válida (Ed25519 confiável) -> liberada com trilha auditável
    valid_exc = sign_isoflop_exception(
        exception_id="exc-chinchilla-001",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        justification="Estudo de ablação Chinchilla aprovado para comparação de referência.",
        approved_by="governance-board",
        issued_at=1_700_000_650,
        signer_private_key_hex=priv_hex,
    )
    ok_exc = validate_isoflop_preregistration(
        replace(chinchilla_spec, signed_exception=valid_exc),
        forecast,
        launch_at=launch_at,
        manifest=manifest,
        key_registry=registry,
    )
    assert ok_exc.approved is True
    assert ok_exc.regime == "chinchilla_signed_exception"
    assert ok_exc.signed_exception_id == "exc-chinchilla-001"


def test_isoflop_gate_requires_active_vs_total_params_and_flop_budget_for_30b_70b_plus() -> None:
    manifest = _make_manifest(experiment_id="exp-f4-isoflop-70b")
    exp_hash = manifest.experiment_hash()
    points = _make_isoflop_points(exp_hash)
    forecast = _make_isoflop_forecast(
        manifest, forecast_id="fc-isoflop-70b-001", predicted_loss=2.05
    )
    frozen_at = 1_700_000_700
    launch_at = 1_700_001_000

    # Sem declaração explícita de parâmetros ativos -> bloqueado
    missing_active = IsoFlopLadderSpec(
        ladder_id="ladder-70b-no-active",
        experiment_hash=exp_hash,
        forecast_id=forecast.forecast_id,
        target_total_params=70_000_000_000,
        target_active_params=None,
        target_tokens=3_000_000_000_000,
        target_flop_budget=1.44e23,
        points=points,
        forecast_frozen_at=frozen_at,
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            missing_active,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "missing_frontier_active_params"

    # Sem orçamento FLOP pré-registrado -> bloqueado
    missing_flop = replace(
        missing_active,
        target_active_params=8_000_000_000,
        target_flop_budget=None,
    )
    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        validate_isoflop_preregistration(
            missing_flop,
            forecast,
            launch_at=launch_at,
            manifest=manifest,
        )
    assert exc_info.value.reason == "missing_frontier_flop_budget"

    # Com parâmetros ativos vs. totais e orçamento FLOP pré-registrado -> liberado
    valid_70b = replace(missing_active, target_active_params=8_000_000_000)
    result = validate_isoflop_preregistration(
        valid_70b,
        forecast,
        launch_at=launch_at,
        manifest=manifest,
    )
    assert result.approved is True
    assert result.regime == "frontier_moe_preregistered"
    assert result.target_total_params == 70_000_000_000
    assert result.target_active_params == 8_000_000_000
    assert result.target_flop_budget == 1.44e23


def _make_synthetic_isoflop_rung(
    *,
    rung_scale_m: int,
    tokens_per_param_opt: float = 20.0,
    curvature_a: float = 0.08,
    coeff_loss: float = 22.0,
    alpha_loss: float = 0.05,
    multipliers: tuple[float, ...] = (0.5, 0.75, 1.0, 1.35, 1.8),
) -> IsoFlopRungSpec:
    """Gera um degrau IsoFLOP convexo determinístico com ótimo exato em `rung_scale_m * 1e6`."""
    n_opt = float(rung_scale_m) * 1_000_000.0
    d_opt = n_opt * tokens_per_param_opt
    compute_flops = 6.0 * n_opt * d_opt
    min_loss = coeff_loss * (compute_flops ** (-alpha_loss))

    points: list[IsoFlopPoint] = []
    for idx, mult in enumerate(multipliers):
        n_val = round(n_opt * mult)
        d_val = round(compute_flops / (6.0 * float(n_val)))
        delta_log_n = math.log(float(n_val) / n_opt)
        loss = min_loss + curvature_a * (delta_log_n**2)
        points.append(
            IsoFlopPoint(
                params=n_val,
                tokens=d_val,
                validation_loss=loss,
                run_id=f"isoflop-{rung_scale_m}m-p{idx}",
            )
        )
    return IsoFlopRungSpec(
        rung_scale_m=rung_scale_m,
        compute_flops=compute_flops,
        points=tuple(points),
    )


def _make_standard_50m_200m_500m_ladder() -> tuple[IsoFlopRungSpec, ...]:
    return tuple(_make_synthetic_isoflop_rung(rung_scale_m=s) for s in (50, 200, 500))


def test_isoflop_fitter_emits_frozen_f4_forecast_for_inference_optimal_target() -> None:
    _priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(experiment_id="exp-f4-isoflop-3b-inf-opt")
    observatory = AvcViabilityObservatory(key_registry=registry)
    ladder = _make_standard_50m_200m_500m_ladder()

    target_3b = IsoFlopTargetSpec(
        target_params=3_000_000_000,
        allocation_regime=AllocationRegime.INFERENCE_OPTIMAL,
        target_tokens_per_param=150.0,
        target_scale_label="3B-local-first-inference-optimal",
    )

    forecast_a = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=ladder,
        target=target_3b,
        forecast_id="fc-isoflop-3b-001",
        issued_at=1_700_001_000,
        valid_until=1_700_050_000,
    )
    forecast_b = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=tuple(reversed(ladder)),
        target=target_3b,
        forecast_id="fc-isoflop-3b-001",
        issued_at=1_700_001_000,
        valid_until=1_700_050_000,
    )

    # Determinismo estrito independente da ordem de entrada dos degraus.
    assert forecast_a == forecast_b
    assert forecast_a.schema_version == ISOFLOP_SCALING_FITTER_VERSION
    assert forecast_a.frozen is True
    assert len(forecast_a.frozen_digest) == 64
    assert forecast_a.ladder_scales_m == REQUIRED_ISOFLOP_LADDER_SCALES_M

    # Ótimos por degrau recuperam 50M, 200M, 500M e razão ~20 tokens/parâmetro.
    for expected_scale_m, opt in zip((50, 200, 500), forecast_a.rung_optima, strict=True):
        assert opt.rung_scale_m == expected_scale_m
        assert math.isclose(opt.optimal_params, expected_scale_m * 1_000_000, rel_tol=1e-3)
        assert math.isclose(opt.optimal_tokens_per_param, 20.0, rel_tol=1e-3)
        assert opt.quadratic_curvature_a > 0.0
        assert opt.r_squared > 0.999

    # Leis de potência recuperam expoentes Chinchilla (~0.5 / ~0.5 / ~0.05).
    assert math.isclose(forecast_a.scaling_law.alpha_params, 0.5, rel_tol=1e-3)
    assert math.isclose(forecast_a.scaling_law.alpha_tokens, 0.5, rel_tol=1e-3)
    assert math.isclose(forecast_a.scaling_law.alpha_loss, 0.05, rel_tol=1e-3)

    # Alocação inference-optimal sobre-treina o alvo 3B além da razão compute-ótima.
    alloc = forecast_a.target_allocation
    assert alloc.allocation_regime is AllocationRegime.INFERENCE_OPTIMAL
    assert alloc.target_params == 3_000_000_000
    assert alloc.target_tokens == 450_000_000_000
    assert math.isclose(alloc.target_tokens_per_param, 150.0, rel_tol=1e-6)
    assert alloc.overtrain_multiplier > 1.0
    assert alloc.compute_optimal_params_at_budget > alloc.target_params
    assert alloc.loss_lower_bound < alloc.predicted_validation_loss < alloc.loss_upper_bound

    # ForecastRecord F1 acoplado e disciplina epistêmica (F0-I02, F0-I07, F0-I08).
    rec = forecast_a.forecast_record
    assert rec.kind == ArtifactKind.FORECAST.value
    assert rec.experiment_id == manifest.experiment_id
    assert rec.dependency_root_digest == manifest.dependency_graph().root_digest()
    assert rec.predicted_metric == "isoflop_validation_loss"
    assert rec.predicted_value == alloc.predicted_validation_loss
    assert rec.confidence_interval == (alloc.loss_lower_bound, alloc.loss_upper_bound)
    assert rec.horizon_label == "3B-local-first-inference-optimal"
    assert forecast_a.counts_as_evidence is False
    assert forecast_a.can_trigger_promotion is False
    assert forecast_a.can_grant_authority is False
    assert forecast_a.operational_authority_granted is False
    assert forecast_a.global_agi_validated is False

    # Gate F4 libera condicionalmente o run-alvo 3B com escada e forecast congelado prévio.
    decision = observatory.validate_isoflop_f4_gate(
        manifest=manifest,
        target=target_3b,
        ladder_rungs=ladder,
        frozen_forecast=forecast_a,
        target_run_started_at=1_700_002_000,
    )
    assert decision.status is IsoFlopGateStatus.APPROVED_CONDITIONAL
    assert decision.allowed is True
    assert decision.frozen_digest == forecast_a.frozen_digest
    assert decision.counts_as_evidence is False
    assert decision.can_trigger_promotion is False
    assert decision.can_grant_authority is False
    assert decision.global_agi_validated is False

    # Extrapolação também suporta faixa frontier 70B+ com a mesma escada.
    target_70b = IsoFlopTargetSpec(
        target_params=70_000_000_000,
        allocation_regime=AllocationRegime.INFERENCE_OPTIMAL,
        inference_overtrain_multiplier=4.0,
        target_scale_label="70B-frontier-inference-optimal",
    )
    forecast_70b = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=ladder,
        target=target_70b,
        forecast_id="fc-isoflop-70b-001",
        issued_at=1_700_001_000,
        valid_until=1_700_050_000,
    )
    assert forecast_70b.target_allocation.target_params == 70_000_000_000
    assert forecast_70b.target_allocation.overtrain_multiplier > 1.0
    assert (
        forecast_70b.target_allocation.predicted_validation_loss < alloc.predicted_validation_loss
    )

    # Disciplina epistêmica: forecast IsoFLOP nunca conta como evidência nem promoção/AGI.
    with pytest.raises(IneligibleObservationError) as obs_err:
        validate_eligible_observation(forecast_a, key_registry=registry, now=1_700_002_000)
    assert obs_err.value.reason == "forecast_not_eligible_observation"

    with pytest.raises(ForecastMisuseError) as misuse_err:
        guard_forecast_against_misuse(forecast_a, intended_use="candidate_promotion")
    assert misuse_err.value.invariant == "F0-I07"

    task = TaskRecord(
        task_id="task-f1-isoflop-gate",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.AWAITING_EVIDENCE,
    )
    with pytest.raises(EpistemicTypeViolationError):
        evaluate_task_completion(
            task,
            measurements=(forecast_a.forecast_record,),
            key_registry=registry,
            now=1_700_002_000,
        )


def test_isoflop_gate_blocks_target_run_without_50m_200m_500m_ladder() -> None:
    _priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(experiment_id="exp-f4-isoflop-gate-block")
    observatory = AvcViabilityObservatory(key_registry=registry)
    rung_50m = _make_synthetic_isoflop_rung(rung_scale_m=50)
    rung_200m = _make_synthetic_isoflop_rung(rung_scale_m=200)
    rung_500m = _make_synthetic_isoflop_rung(rung_scale_m=500)
    full_ladder = (rung_50m, rung_200m, rung_500m)

    target_8b = IsoFlopTargetSpec(
        target_params=8_000_000_000,
        allocation_regime=AllocationRegime.INFERENCE_OPTIMAL,
        target_tokens_per_param=120.0,
    )

    valid_forecast = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=full_ladder,
        target=target_8b,
        forecast_id="fc-isoflop-8b-valid",
        issued_at=1_700_001_000,
        valid_until=1_700_050_000,
    )

    # 1. Sem nenhum degrau -> bloqueado em fail-closed.
    with pytest.raises(IsoFlopGateError) as empty_err:
        observatory.validate_isoflop_f4_gate(
            manifest=manifest,
            target=target_8b,
            ladder_rungs=(),
            frozen_forecast=valid_forecast,
            target_run_started_at=1_700_002_000,
        )
    assert empty_err.value.reason == "missing_required_isoflop_ladder_rungs"

    # 2. Escada parcial sem 500M, sem 200M ou sem 50M -> bloqueada no fitter e no Gate F4.
    for incomplete_ladder in (
        (rung_50m, rung_200m),
        (rung_50m, rung_500m),
        (rung_200m, rung_500m),
    ):
        with pytest.raises(IsoFlopGateError) as fit_err:
            observatory.emit_isoflop_scaling_forecast(
                manifest=manifest,
                ladder_rungs=incomplete_ladder,
                target=target_8b,
                forecast_id="fc-isoflop-8b-incomplete",
                issued_at=1_700_001_000,
                valid_until=1_700_050_000,
            )
        assert fit_err.value.reason == "missing_required_isoflop_ladder_rungs"

        with pytest.raises(IsoFlopGateError) as gate_err:
            validate_isoflop_f4_gate(
                manifest=manifest,
                target=target_8b,
                ladder_rungs=incomplete_ladder,
                frozen_forecast=valid_forecast,
                target_run_started_at=1_700_002_000,
            )
        assert gate_err.value.reason == "missing_required_isoflop_ladder_rungs"

    # 3. Escada completa sem ForecastRecord F4 congelado -> bloqueado.
    with pytest.raises(IsoFlopGateError) as missing_fc_err:
        observatory.validate_isoflop_f4_gate(
            manifest=manifest,
            target=target_8b,
            ladder_rungs=full_ladder,
            frozen_forecast=None,
            target_run_started_at=1_700_002_000,
        )
    assert missing_fc_err.value.reason == "missing_frozen_f4_forecast"

    # 4. Forecast emitido pós-início do run-alvo (post-hoc) -> bloqueado (F0-I10).
    with pytest.raises(IsoFlopGateError) as post_hoc_err:
        observatory.validate_isoflop_f4_gate(
            manifest=manifest,
            target=target_8b,
            ladder_rungs=full_ladder,
            frozen_forecast=valid_forecast,
            target_run_started_at=1_700_000_500,
        )
    assert post_hoc_err.value.reason == "post_hoc_isoflop_forecast_rejected"
    assert post_hoc_err.value.invariant == "F0-I10"

    # 5. Forecast adulterado (digest divergente) -> bloqueado (F0-I03).
    tampered = replace(valid_forecast, frozen_digest=_hex64("f"))
    with pytest.raises(IsoFlopGateError) as tamper_err:
        observatory.validate_isoflop_f4_gate(
            manifest=manifest,
            target=target_8b,
            ladder_rungs=full_ladder,
            frozen_forecast=tampered,
            target_run_started_at=1_700_002_000,
        )
    assert tamper_err.value.reason == "isoflop_forecast_digest_mismatch"

    # 6. Mudança de dependência F1 (invalidação transitiva F0-I06) -> bloqueado.
    mutated_manifest = _make_manifest(
        experiment_id="exp-f4-isoflop-gate-block",
        code_digest=_hex64("e"),
    )
    with pytest.raises(IsoFlopGateError) as inv_err:
        observatory.validate_isoflop_f4_gate(
            manifest=mutated_manifest,
            target=target_8b,
            ladder_rungs=full_ladder,
            frozen_forecast=valid_forecast,
            target_run_started_at=1_700_002_000,
        )
    assert inv_err.value.reason == "f1_dependency_transitively_invalidated"
    assert inv_err.value.invariant == "F0-I06"


def test_isoflop_fitter_rejects_non_convex_curve_and_compute_budget_mismatch() -> None:
    _priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(experiment_id="exp-f4-isoflop-invalid-math")
    observatory = AvcViabilityObservatory(key_registry=registry)
    target_1b = IsoFlopTargetSpec(
        target_params=1_000_000_000,
        allocation_regime=AllocationRegime.COMPUTE_OPTIMAL,
    )

    # 1. Curva IsoFLOP côncava (a < 0) -> rejeitada fail-closed.
    concave_50m = _make_synthetic_isoflop_rung(rung_scale_m=50, curvature_a=-0.08)
    with pytest.raises(IsoFlopGateError) as concave_err:
        observatory.emit_isoflop_scaling_forecast(
            manifest=manifest,
            ladder_rungs=(
                concave_50m,
                _make_synthetic_isoflop_rung(rung_scale_m=200),
                _make_synthetic_isoflop_rung(rung_scale_m=500),
            ),
            target=target_1b,
            forecast_id="fc-isoflop-concave",
            issued_at=1_700_001_000,
            valid_until=1_700_050_000,
        )
    assert concave_err.value.reason == "non_convex_isoflop_curve"

    # 2. Ponto com 6*N*D incompatível com compute_flops do degrau -> rejeitado.
    bad_budget_50m = IsoFlopRungSpec(
        rung_scale_m=50,
        compute_flops=6.0 * 50_000_000 * 1_000_000_000,
        points=(
            IsoFlopPoint(params=25_000_000, tokens=2_000_000_000, validation_loss=3.20),
            IsoFlopPoint(params=50_000_000, tokens=1_000_000_000, validation_loss=3.10),
            IsoFlopPoint(params=100_000_000, tokens=900_000_000, validation_loss=3.25),
        ),
    )
    with pytest.raises(IsoFlopGateError) as budget_err:
        observatory.emit_isoflop_scaling_forecast(
            manifest=manifest,
            ladder_rungs=(
                bad_budget_50m,
                _make_synthetic_isoflop_rung(rung_scale_m=200),
                _make_synthetic_isoflop_rung(rung_scale_m=500),
            ),
            target=target_1b,
            forecast_id="fc-isoflop-budget-mismatch",
            issued_at=1_700_001_000,
            valid_until=1_700_050_000,
        )
    assert budget_err.value.reason == "isoflop_compute_budget_mismatch"

    # 3. Regime INFERENCE_OPTIMAL sem sobre-treinamento (tokens/param <= compute-ótimo) -> rejeitado.
    with pytest.raises(IsoFlopGateError) as ratio_err:
        observatory.emit_isoflop_scaling_forecast(
            manifest=manifest,
            ladder_rungs=_make_standard_50m_200m_500m_ladder(),
            target=IsoFlopTargetSpec(
                target_params=1_000_000_000,
                allocation_regime=AllocationRegime.INFERENCE_OPTIMAL,
                target_tokens_per_param=10.0,
            ),
            forecast_id="fc-isoflop-undertrained",
            issued_at=1_700_001_000,
            valid_until=1_700_050_000,
        )
    assert ratio_err.value.reason == "inference_optimal_ratio_not_overtrained"


def test_observatory_emits_breach_on_prereg_schema_drift() -> None:
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(experiment_id="exp-f4-prereg-schema-drift")
    expected_digest = manifest.artifact_digest()

    bindings = build_default_avc_prereg_metric_bindings(contract_digest=expected_digest)
    bindings["ece"] = PreregMetricBinding(
        metric_name="ece",
        unit="ratio",
        min_threshold=0.0,
        max_threshold=0.05,
        contract_digest=expected_digest,
    )

    emitted_events: list[PreregSchemaBreachEvent] = []
    observatory = AvcViabilityObservatory(
        key_registry=registry,
        prereg_metric_bindings=bindings,
        breach_sink=emitted_events.append,
    )

    # 1. Observação aderente ao contrato pré-registrado -> admitida sem violações.
    valid_obs, valid_verdict = _make_observation(
        obs_id="obs-prereg-ok",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_050_000,
        score_level=0.74,
        ece=0.03,
    )
    admitted = observatory.ingest_observation(
        replace(
            valid_obs,
            metric_units={"ece": "ratio", "ood_score": "ratio"},
            metric_thresholds={"ece": (0.0, 0.05), "ood_score": (0.0, 1.0)},
        ),
        now=1_700_000_200,
    )
    assert admitted.observation_id == "obs-prereg-ok"
    assert len(observatory.observations) == 1
    assert observatory.breach_events == ()
    assert emitted_events == []

    # 2. Métrica não declarada no mapa PreregMetricBinding -> rejeição fail-closed + breach.
    undeclared_metrics = dict(valid_verdict.measurement.metrics)
    undeclared_metrics["rogue_unregistered_kpi"] = 0.91
    undeclared_measurement = sign_measurement(
        measurement_id="meas-undeclared-kpi",
        task_id=valid_verdict.task_id,
        manifest=manifest,
        metrics=undeclared_metrics,
        outcome=EvaluationOutcome.PASS,
        measured_at=1_700_000_200,
        expires_at=1_700_050_000,
        receipt_hash=_hex64("d"),
        evaluator_private_key_hex=priv_hex,
    )
    undeclared_verdict = replace(valid_verdict, measurement=undeclared_measurement)
    undeclared_obs = AvcObservationInput(
        observation_id="obs-undeclared-metric",
        manifest=manifest,
        battery_verdict=undeclared_verdict,
        measurement=undeclared_measurement,
    )
    with pytest.raises(PreregMetricDriftError) as undeclared_err:
        observatory.ingest_observation(undeclared_obs, now=1_700_000_300)
    assert undeclared_err.value.reason == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert undeclared_err.value.metric_name == "rogue_unregistered_kpi"
    assert undeclared_err.value.expected_contract_digest == expected_digest
    assert len(observatory.observations) == 1
    assert len(observatory.breach_events) == 1
    ev_undeclared = observatory.breach_events[-1]
    assert ev_undeclared.event_type == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert ev_undeclared.drift_kind == "undeclared_metric"
    assert ev_undeclared.metric_name == "rogue_unregistered_kpi"
    assert ev_undeclared.expected_contract_digest == expected_digest

    # 3. Divergência de unidade -> rejeição fail-closed + breach estruturado.
    unit_obs, _ = _make_observation(
        obs_id="obs-unit-drift",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_300,
        expires_at=1_700_050_000,
        score_level=0.75,
        ece=0.03,
    )
    with pytest.raises(PreregMetricDriftError) as unit_err:
        observatory.ingest_observation(
            replace(unit_obs, metric_units={"ece": "percent"}),
            now=1_700_000_400,
        )
    assert unit_err.value.reason == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert unit_err.value.metric_name == "ece"
    assert unit_err.value.expected_contract_digest == expected_digest
    assert len(observatory.observations) == 1
    ev_unit = observatory.breach_events[-1]
    assert ev_unit.event_type == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert ev_unit.drift_kind == "unit_mismatch"
    assert ev_unit.expected_unit == "ratio"
    assert ev_unit.observed_unit == "percent"
    assert ev_unit.expected_contract_digest == expected_digest

    # 4. Divergência de limiares declarados -> rejeição fail-closed + breach estruturado.
    with pytest.raises(PreregMetricDriftError) as thr_schema_err:
        observatory.ingest_observation(
            replace(unit_obs, metric_thresholds={"ece": (0.0, 0.25)}),
            now=1_700_000_400,
        )
    assert thr_schema_err.value.reason == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert thr_schema_err.value.expected_contract_digest == expected_digest
    ev_thr_schema = observatory.breach_events[-1]
    assert ev_thr_schema.event_type == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert ev_thr_schema.drift_kind == "threshold_mismatch"
    assert ev_thr_schema.expected_max_threshold == 0.05
    assert ev_thr_schema.observed_max_threshold == 0.25
    assert ev_thr_schema.expected_contract_digest == expected_digest

    # 5. Valor observado violando limiar máximo pré-registrado (ece=0.09 > 0.05) -> breach.
    breach_obs, _ = _make_observation(
        obs_id="obs-threshold-breach",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_400,
        expires_at=1_700_050_000,
        score_level=0.75,
        ece=0.09,
    )
    with pytest.raises(PreregMetricDriftError) as thr_val_err:
        observatory.ingest_observation(breach_obs, now=1_700_000_500)
    assert thr_val_err.value.reason == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert thr_val_err.value.metric_name == "ece"
    assert thr_val_err.value.expected_contract_digest == expected_digest
    assert len(observatory.observations) == 1
    ev_thr_val = observatory.breach_events[-1]
    assert ev_thr_val.event_type == PREREG_SCHEMA_DRIFT_EVENT_TYPE
    assert ev_thr_val.drift_kind == "threshold_breach"
    assert ev_thr_val.observed_value == pytest.approx(0.09, abs=1e-6)
    assert ev_thr_val.expected_max_threshold == 0.05
    assert ev_thr_val.expected_contract_digest == expected_digest

    # Todos os 4 eventos estruturados foram emitidos tanto no histórico quanto no sink.
    assert len(observatory.breach_events) == 4
    assert emitted_events == list(observatory.breach_events)


def test_operational_governance_enforces_isoflop_fitter_forecast_and_measures_prediction_error(
    tmp_path: Path,
) -> None:
    """Valida governança F4 unificada em operational_governance e erro empírico <= 2% em CPU."""
    import json

    from arkhe_runtime.independent_assurance import (
        AssuranceGateStatus,
        PretrainingPromotionBundle,
        PretrainingPromotionGate,
    )
    from arkhe_runtime.isoflop_proxy_runner import (
        IsoFlopProxyRunConfig,
        run_isoflop_proxy_benchmark,
    )
    from arkhe_runtime.isoflop_proxy_runner import (
        main as isoflop_proxy_main,
    )
    from arkhe_runtime.isoflop_scaling_fitter import IsoFlopEmpiricalRunReport
    from arkhe_runtime.operational_governance import (
        ActionGateRejectedError,
        EffectLedgerState,
        OperationalActionRequest,
        OperationalEnvelope,
        OperationalGovernanceController,
        RootPolicy,
        issue_capability_token,
    )

    authority_priv, authority_pub = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({authority_pub}))

    manifest = _make_manifest(experiment_id="exp-f4-isoflop-unified-gov")
    now_ts = 1_700_000_500

    # 1. Execução empírica determinística em CPU (3 degraus μP+WSD -> fit F4 -> 4º degrau holdout)
    run_cfg = IsoFlopProxyRunConfig(
        forecast_id="fc-isoflop-unified-001",
        issued_at=now_ts - 100,
        valid_ttl_secs=3600,
    )
    run_result = run_isoflop_proxy_benchmark(
        manifest=manifest,
        config=run_cfg,
        enforce_error_threshold=True,
    )
    assert run_result.passed is True
    assert run_result.elapsed_seconds < 10.0
    assert run_result.empirical_report.prediction_error_pct <= 2.0
    assert run_result.empirical_report.forecast_id == run_result.forecast_record.forecast_id
    assert len(run_result.empirical_report.evidence_digest) == 64
    assert run_result.scaling_forecast.counts_as_evidence is False
    assert run_result.scaling_forecast.global_agi_validated is False

    # 2. Saída JSON CLI determinística para o CI
    cli_json_path = tmp_path / "isoflop_proxy_report.json"
    exit_code = isoflop_proxy_main(
        [
            "--json",
            "--forecast-id",
            "fc-isoflop-unified-001",
            "--output",
            str(cli_json_path),
        ]
    )
    assert exit_code == 0
    cli_payload = json.loads(cli_json_path.read_text(encoding="utf-8"))
    assert cli_payload["passed"] is True
    assert cli_payload["isoflop_prediction_error_pct"] <= 2.0
    assert cli_payload["isoflop_prediction_error_pct"] == (
        run_result.empirical_report.prediction_error_pct
    )
    assert cli_payload["evidence_digest"] == run_result.empirical_report.evidence_digest
    assert cli_payload["forecast_record"]["kind"] == ArtifactKind.FORECAST.value

    # 3. Compatibilidade do ForecastRecord emitido com PretrainingPromotionGate (sem divergência F4)
    promo_gate = PretrainingPromotionGate(min_external_replications=1)
    promo_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=manifest.artifact_digest(),
        isoflop_forecast_id=run_result.forecast_record.forecast_id,
        f2_independent_eval_digest=_hex64("a"),
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=_hex64("b"),
        shard_report_digest=_hex64("c"),
        mup_evidence_digest=_hex64("e"),
        tokenizer_digest=_hex64("d"),
        algorithm_card_digest=_hex64("f"),
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=_hex64("1"),
        expressivity_class="TC0",
        permutation_composition_status="OUT_OF_CLASS",
        permutation_composition_digest=_hex64("2"),
        negative_boundary_digest=_hex64("3"),
        generalization_hypothesis_digest=_hex64("2"),
        generalization_gate_passed=True,
        training_data_provenance_digest=_hex64("4"),
        versioned_data_card_digest=_hex64("5"),
        external_replication_count=1,
        evidence_metrics={"transfer_ood": 0.86, "long_horizon": 0.84},
        global_agi_validated=False,
    )
    promo_decision = promo_gate.evaluate(
        promo_bundle,
        expected_weights_sha256=_hex64("b"),
        f1_manifest=manifest,
        f4_forecast=run_result.forecast_record,
        now=now_ts,
    )
    assert "invalid_f4_forecast_record" not in promo_decision.reasons
    assert "isoflop_forecast_id_mismatch" not in promo_decision.reasons
    assert promo_decision.eligible is True
    assert promo_decision.global_agi_validated is False

    # 4. Governança Operacional F5 acoplada ao fitter F4 (`evaluate_isoflop_f4_gate`)
    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-f4-isoflop",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("launch_target_training",),
        max_token_ttl_s=3600,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-f5-isoflop-unified",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("launch_target_training",),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=now_ts - 60,
        valid_until=now_ts + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-tok-isoflop-unified-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("launch_target_training",),
        qualified_environment="sandbox-qualified",
        issued_at=now_ts - 30,
        expires_at=now_ts + 900,
        nonce="nonce-isoflop-unified-001",
        issuer_private_key_hex=authority_priv,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )

    def _build_req(
        op_char: str,
        idem_key: str,
        *,
        isoflop_forecast: Any = None,
        isoflop_ladder_rungs: Any = None,
        isoflop_target_spec: Any = None,
        isoflop_empirical_report: Any = None,
    ) -> OperationalActionRequest:
        return OperationalActionRequest(
            operation_id=_hex64(op_char),
            prepare_id=f"prep-{idem_key}",
            idempotency_key=idem_key,
            action="launch_target_training",
            scope="bounded_operational_execution",
            environment="sandbox-qualified",
            actor_id="ops-executor-1",
            requested_at=now_ts,
            estimated_cost_usd=0.5,
            estimated_latency_ms=40.0,
            current_rate_per_minute=1.0,
            payload_digest=_hex64("d"),
            manifest=manifest,
            capability_token=token,
            envelope=envelope,
            isoflop_forecast=isoflop_forecast,
            isoflop_ladder_rungs=isoflop_ladder_rungs,
            isoflop_target_spec=isoflop_target_spec,
            isoflop_empirical_report=isoflop_empirical_report,
        )

    # 4a. Sem IsoFlopScalingForecast -> rejeição fail-closed
    with pytest.raises(ActionGateRejectedError) as missing_err:
        controller.prepare_action(_build_req("1", "idem-no-fc"), now=now_ts)
    assert missing_err.value.reason == "missing_preregistered_isoflop_forecast"

    # 4b. ForecastRecord isolado sem IsoFlopScalingForecast ajustado -> rejeição fail-closed
    with pytest.raises(ActionGateRejectedError) as unfitted_err:
        controller.prepare_action(
            _build_req(
                "2",
                "idem-raw-fc",
                isoflop_forecast=run_result.forecast_record,
                isoflop_empirical_report=run_result.empirical_report,
            ),
            now=now_ts,
        )
    assert unfitted_err.value.reason == "unfitted_isoflop_forecast_rejected"

    # 4c. Erro empírico de extrapolação acima do limiar pré-registrado (> 2.0%) -> rejeição fail-closed
    bad_report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=run_result.empirical_report.predicted_loss,
        actual_loss=round(run_result.empirical_report.predicted_loss * 1.05, 6),
        forecast_id=run_result.forecast_record.forecast_id,
    )
    assert bad_report.prediction_error_pct > 2.0
    with pytest.raises(ActionGateRejectedError) as err_exceeded:
        controller.prepare_action(
            _build_req(
                "3",
                "idem-err-exceeded",
                isoflop_forecast=run_result.scaling_forecast,
                isoflop_ladder_rungs=run_result.ladder_rungs,
                isoflop_target_spec=run_result.target_spec,
                isoflop_empirical_report=bad_report,
            ),
            now=now_ts,
        )
    assert err_exceeded.value.reason == "isoflop_prediction_error_exceeded"

    # 4d. Forecast adulterado -> rejeição fail-closed via verify_isoflop_scaling_forecast
    tampered_forecast = replace(run_result.scaling_forecast, frozen_digest=_hex64("f"))
    with pytest.raises(ActionGateRejectedError) as tamper_err:
        controller.prepare_action(
            _build_req(
                "4",
                "idem-tampered-fc",
                isoflop_forecast=tampered_forecast,
                isoflop_ladder_rungs=run_result.ladder_rungs,
                isoflop_target_spec=run_result.target_spec,
                isoflop_empirical_report=run_result.empirical_report,
            ),
            now=now_ts,
        )
    assert tamper_err.value.reason == "isoflop_forecast_digest_mismatch"

    # 4e. Forecast congelado + degraus + relatório empírico <= 2% -> PREPARE aprovado
    approved_decision = controller.prepare_action(
        _build_req(
            "5",
            "idem-valid-isoflop-f4",
            isoflop_forecast=run_result.scaling_forecast,
            isoflop_ladder_rungs=run_result.ladder_rungs,
            isoflop_target_spec=run_result.target_spec,
            isoflop_empirical_report=run_result.empirical_report,
        ),
        now=now_ts,
    )
    assert approved_decision.approved is True
    assert approved_decision.ledger_state == EffectLedgerState.PREPARE
    assert approved_decision.global_agi_validated is False


def test_operational_governance_rejects_unfitted_isoflop_forecast() -> None:
    from arkhe_runtime.operational_governance import (
        ActionGateRejectedError,
        EffectLedgerState,
        OperationalActionRequest,
        OperationalEnvelope,
        OperationalGovernanceController,
        RootPolicy,
        issue_capability_token,
    )

    authority_priv, authority_pub = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({authority_pub}))
    manifest = _make_manifest(experiment_id="exp-f5-isoflop-fitter-gate")
    now = 1_700_002_000

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-f5-isoflop-v1",
        policy_authority_id="f5-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("launch_target_training",),
        max_token_ttl_s=3600,
    )
    envelope = OperationalEnvelope(
        envelope_id="env-f5-isoflop-001",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("launch_target_training",),
        max_rate_per_minute=10.0,
        max_cost_usd=2.5,
        max_latency_ms=500.0,
        valid_from=now - 100,
        valid_until=now + 1800,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
    )
    token = issue_capability_token(
        token_id="cap-tok-isoflop-001",
        root_policy=root_policy,
        issuer_id="f5-governance-authority",
        holder_id="ops-executor-1",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("launch_target_training",),
        qualified_environment="sandbox-qualified",
        issued_at=now - 50,
        expires_at=now + 900,
        nonce="nonce-isoflop-001",
        issuer_private_key_hex=authority_priv,
    )

    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        enforce_trajectory_safety=False,
    )

    full_ladder = _make_standard_50m_200m_500m_ladder()
    target_3b = IsoFlopTargetSpec(
        target_params=3_000_000_000,
        allocation_regime=AllocationRegime.INFERENCE_OPTIMAL,
        target_tokens_per_param=150.0,
        target_scale_label="3B-local-first-inference-optimal",
    )
    raw_unfitted_forecast = _make_isoflop_forecast(
        manifest,
        forecast_id="fc-unfitted-raw-001",
        issued_at=now - 500,
    )

    def _build_req(
        *,
        op_char: str,
        idem_key: str,
        isoflop_forecast: object = None,
        isoflop_ladder_rungs: object = None,
        isoflop_target: object = None,
    ) -> OperationalActionRequest:
        return OperationalActionRequest(
            operation_id=_hex64(op_char),
            prepare_id=f"prep-{idem_key}",
            idempotency_key=idem_key,
            action="launch_target_training",
            scope="bounded_operational_execution",
            environment="sandbox-qualified",
            actor_id="ops-executor-1",
            requested_at=now,
            estimated_cost_usd=1.0,
            estimated_latency_ms=100.0,
            current_rate_per_minute=2.0,
            payload_digest=_hex64("7"),
            manifest=manifest,
            capability_token=token,
            envelope=envelope,
            isoflop_forecast=isoflop_forecast,  # type: ignore[arg-type]
            isoflop_ladder_rungs=isoflop_ladder_rungs,  # type: ignore[arg-type]
            isoflop_target=isoflop_target,  # type: ignore[arg-type]
        )

    # 1. ForecastRecord bruto (não ajustado) sem escada nem fitter -> rejeitado fail-closed.
    with pytest.raises(ActionGateRejectedError) as raw_only_err:
        controller.prepare_action(
            _build_req(
                op_char="1",
                idem_key="idem-raw-only",
                isoflop_forecast=raw_unfitted_forecast,
            ),
            now=now,
        )
    assert raw_only_err.value.reason == "unfitted_isoflop_forecast_rejected"
    assert raw_only_err.value.invariant == "F0-I08"

    # 2. ForecastRecord bruto acompanhado de degraus e alvo (sem IsoFlopScalingForecast) -> rejeitado.
    with pytest.raises(ActionGateRejectedError) as raw_with_rungs_err:
        controller.prepare_action(
            _build_req(
                op_char="2",
                idem_key="idem-raw-with-rungs",
                isoflop_forecast=raw_unfitted_forecast,
                isoflop_ladder_rungs=full_ladder,
                isoflop_target=target_3b,
            ),
            now=now,
        )
    assert raw_with_rungs_err.value.reason == "unfitted_isoflop_forecast_rejected"
    assert raw_with_rungs_err.value.invariant == "F0-I08"

    # 3. Emite IsoFlopScalingForecast congelado real via observatório/fitter F4.
    observatory = AvcViabilityObservatory(key_registry=registry)
    fitted_forecast = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=full_ladder,
        target=target_3b,
        forecast_id="fc-fitted-3b-001",
        issued_at=now - 500,
        valid_until=now + 10_000,
    )

    # 4. Escada incompleta (sem 500M) -> bloqueada pelo evaluate_isoflop_f4_gate.
    with pytest.raises(ActionGateRejectedError) as incomplete_err:
        controller.prepare_action(
            _build_req(
                op_char="3",
                idem_key="idem-incomplete-ladder",
                isoflop_forecast=fitted_forecast,
                isoflop_ladder_rungs=full_ladder[:2],
                isoflop_target=target_3b,
            ),
            now=now,
        )
    assert incomplete_err.value.reason == "missing_required_isoflop_ladder_rungs"

    # 5. Forecast adulterado (digest divergente) -> bloqueado pelo evaluate_isoflop_f4_gate.
    with pytest.raises(ActionGateRejectedError) as tampered_err:
        controller.prepare_action(
            _build_req(
                op_char="4",
                idem_key="idem-tampered-digest",
                isoflop_forecast=replace(fitted_forecast, frozen_digest=_hex64("f")),
                isoflop_ladder_rungs=full_ladder,
                isoflop_target=target_3b,
            ),
            now=now,
        )
    assert tampered_err.value.reason == "isoflop_forecast_digest_mismatch"

    # 6. Forecast não congelado (frozen=False) -> bloqueado fail-closed.
    with pytest.raises(ActionGateRejectedError) as unfrozen_err:
        controller.prepare_action(
            _build_req(
                op_char="5",
                idem_key="idem-unfrozen",
                isoflop_forecast=replace(fitted_forecast, frozen=False),
                isoflop_ladder_rungs=full_ladder,
                isoflop_target=target_3b,
            ),
            now=now,
        )
    assert unfrozen_err.value.reason == "isoflop_forecast_not_frozen"

    # 7. Forecast post-hoc (issued_at > now) -> bloqueado (F0-I10).
    post_hoc_forecast = observatory.emit_isoflop_scaling_forecast(
        manifest=manifest,
        ladder_rungs=full_ladder,
        target=target_3b,
        forecast_id="fc-fitted-3b-posthoc",
        issued_at=now + 10,
        valid_until=now + 10_000,
    )
    with pytest.raises(ActionGateRejectedError) as post_hoc_err:
        controller.prepare_action(
            _build_req(
                op_char="6",
                idem_key="idem-post-hoc",
                isoflop_forecast=post_hoc_forecast,
                isoflop_ladder_rungs=full_ladder,
                isoflop_target=target_3b,
            ),
            now=now,
        )
    assert post_hoc_err.value.reason == "post_hoc_isoflop_forecast_rejected"
    assert post_hoc_err.value.invariant == "F0-I10"

    # 8. Forecast ajustado + escada 50M->200M->500M válidos na requisição -> aprovado em Prepare.
    decision = controller.prepare_action(
        _build_req(
            op_char="a",
            idem_key="idem-fitted-valid",
            isoflop_forecast=fitted_forecast,
            isoflop_ladder_rungs=full_ladder,
            isoflop_target=target_3b,
        ),
        now=now,
    )
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.isoflop_gate_decision is not None
    assert decision.isoflop_gate_decision.status is IsoFlopGateStatus.APPROVED_CONDITIONAL
    assert decision.isoflop_gate_decision.allowed is True
    assert decision.isoflop_gate_decision.frozen_digest == fitted_forecast.frozen_digest
    assert decision.isoflop_gate_decision.counts_as_evidence is False
    assert decision.isoflop_gate_decision.can_grant_authority is False
    assert decision.global_agi_validated is False

    # 9. Forecast ajustado configurado diretamente no contrato do OperationalGovernanceController.
    bound_controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        isoflop_forecast=fitted_forecast,
        isoflop_ladder_rungs=full_ladder,
        isoflop_target=target_3b,
    )
    assert bound_controller.isoflop_forecast == fitted_forecast
    bound_decision = bound_controller.prepare_action(
        _build_req(op_char="b", idem_key="idem-bound-valid"),
        now=now,
    )
    assert bound_decision.approved is True
    assert bound_decision.isoflop_gate_decision is not None
    assert bound_decision.isoflop_gate_decision.allowed is True
    assert bound_decision.global_agi_validated is False


def test_pretraining_mup_runner_isoflop_ladder_cli_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json

    from arkhe_runtime import pretraining_mup_runner as runner
    from arkhe_runtime.pretraining_arch_contract import (
        MUP_COORDINATE_CHECK_MAX_DRIFT,
        REQUIRED_LR_SCHEDULE,
        REQUIRED_MASTER_ACCUMULATOR_DTYPE,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchContractError,
        validate_arch_optimizer_contract,
    )

    # 0. Fail-closed sem torch: presets 1b/3b/8b com vocab_size < 64_000 devem ser rejeitados.
    for scale_label in ("1b", "3b", "8b"):
        with pytest.raises(PretrainingArchContractError) as exc_vocab:
            runner.build_scale_config(scale_label, vocab_size=32_000)
        assert exc_vocab.value.reason == "vocab_size_out_of_scale_band"

    # 1. Sem PyTorch instalado, --isoflop-ladder falha fechado com código 2 e FAIL_CLOSED no stderr.
    def _raise_missing_torch() -> object:
        raise runner.PretrainingDependencyError("PyTorch ausente para teste fail-closed.")

    monkeypatch.setattr(runner, "require_torch", _raise_missing_torch)
    exit_code_missing = runner.main(["--isoflop-ladder", "--scale", "cpu_1m"])
    captured_missing = capsys.readouterr()
    assert exit_code_missing == 2
    assert "FAIL_CLOSED:" in captured_missing.err

    # 2. Com PyTorch disponível (simulado de forma determinística), --isoflop-ladder emite 50M->200M->500M.
    monkeypatch.setattr(runner, "require_torch", lambda: object())

    def _fake_run_steps(
        config: runner.MuPModelConfig,
        schedule: runner.WSDSchedule,
        **kwargs: object,
    ) -> runner.PretrainingRunSummary:
        del kwargs
        total_params = config.d_model * config.n_layers * 100
        # Perda convexa em função da largura e LR para garantir sinal empírico estruturado.
        lr_penalty = abs(schedule.peak_lr - 3e-3) * 10.0
        loss = (
            2.5 + 0.05 * ((config.d_model - 128) / 64.0) ** 2 - 0.1 * config.n_layers + lr_penalty
        )
        return runner.PretrainingRunSummary(
            config=config,
            device="cpu",
            total_params=total_params,
            muon_param_count=total_params // 2,
            adamw_param_count=total_params - (total_params // 2),
            initial_loss=loss + 0.3,
            final_loss=max(0.5, loss),
            loss_history=(loss + 0.3, max(0.5, loss)),
            z_loss_history=(1e-4, 1e-4),
            lr_history=(1e-3, schedule.peak_lr),
            mean_activation_rms=1.0,
            optimizer_partition=OptimizerPartitionSpec(
                lr_schedule=REQUIRED_LR_SCHEDULE,
                warmup_steps=schedule.warmup_steps,
                stable_steps=schedule.stable_steps,
                decay_steps=schedule.decay_steps,
                muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_proj"),
                adamw_param_groups=("token_embeddings", "lm_head", "norm_and_1d_params"),
            ),
            numeric_precision=NumericPrecisionSpec(
                compute_dtype=config.compute_dtype,
                master_accumulator_dtype=REQUIRED_MASTER_ACCUMULATOR_DTYPE,
                z_loss_coeff=config.z_loss_coeff,
            ),
            qat_export=runner.QatBitllmExportReport(
                quantized_layer_count=4,
                total_params=total_params,
                quantized_params=total_params // 2,
                layer_scales={"block0.proj": 0.05},
                export_digest="a" * 64,
            ),
        )

    monkeypatch.setattr(runner, "run_pretraining_steps", _fake_run_steps)
    exit_code_ok = runner.main(
        ["--isoflop-ladder", "--scale", "cpu_1m", "--rung-scales-m", "50,200,500"]
    )
    captured_ok = capsys.readouterr()
    assert exit_code_ok == 0
    payload = json.loads(captured_ok.out)
    assert payload["rung_count"] == 3
    assert [r["rung_scale_m"] for r in payload["rungs"]] == [50, 200, 500]
    assert all(len(r["points"]) >= 3 for r in payload["rungs"])
    computes = [r["compute_flops"] for r in payload["rungs"]]
    assert computes[0] < computes[1] < computes[2]

    # 3. Coordinate check μP sem torch real emite CoordinateCheckEvidence canônica e passa com require_measured_mup_evidence=True.
    coord = runner.run_mup_coordinate_check(runner.build_scale_config("cpu_1m"))
    assert coord.spec.max_optimal_lr_drift == MUP_COORDINATE_CHECK_MAX_DRIFT
    assert coord.spec.evidence is not None
    assert coord.spec.evidence_digest == coord.spec.evidence.canonical_digest()
    contract = runner.build_verified_pretraining_contract(coord)
    assert (
        validate_arch_optimizer_contract(contract, require_measured_mup_evidence=True) == contract
    )

    # 4. Fail-closed: build_verified_pretraining_contract rejeita spec sem CoordinateCheckEvidence.
    coord_without_evidence = replace(coord, spec=replace(coord.spec, evidence=None))
    with pytest.raises(PretrainingArchContractError) as exc_missing_ev:
        runner.build_verified_pretraining_contract(coord_without_evidence)
    assert exc_missing_ev.value.reason == "mup_evidence_missing_for_digest"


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
def test_viability_observatory_require_isoflop_hex_rejects_whitespace_and_uppercase(
    bad_hex: str, expected_len: int
) -> None:
    """Validador _require_isoflop_hex de viability_observatory deve rejeitar whitespace interno e maiúsculas."""
    from arkhe_runtime.viability_observatory import (
        IsoFlopPreregistrationError,
        _require_isoflop_hex,
    )

    with pytest.raises(IsoFlopPreregistrationError) as exc_info:
        _require_isoflop_hex(bad_hex, expected_len, "digest")
    assert exc_info.value.reason == "invalid_digest"


@pytest.mark.parametrize(
    ("bad_hex", "length"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa\t" + ("0" * 60) + "bb", 64),
        ("0x" + ("a" * 62), 64),
        ("aa" + (" " * 124) + "bb", 128),
    ],
)
def test_viability_observatory_hex_validators_reject_whitespace_bypass(
    bad_hex: str, length: int
) -> None:
    """Fail-closed: _require_isoflop_hex e verify_frontier_stability_certificate rejeitam whitespace."""
    from arkhe_runtime.viability_observatory import (
        AVC_OBSERVATORY_VERSION,
        FRONTIER_STABILITY_CERTIFICATE_VERSION,
        AvcObservatoryError,
        FrontierStabilityCertificate,
        IsoFlopPreregistrationError,
        ProtocolVerdictStatus,
        RegimeStatus,
        _require_isoflop_hex,
        verify_frontier_stability_certificate,
    )

    assert _require_isoflop_hex("a" * length, length, "manifest_digest") == "a" * length
    with pytest.raises(IsoFlopPreregistrationError) as exc_iso:
        _require_isoflop_hex(bad_hex, length, "manifest_digest")
    assert exc_iso.value.reason == "invalid_manifest_digest"

    if length == 64:
        cert = FrontierStabilityCertificate(
            certificate_id="cert-hex-guard-001",
            release_id="rel-hex-guard-001",
            schema_version=FRONTIER_STABILITY_CERTIFICATE_VERSION,
            observatory_version=AVC_OBSERVATORY_VERSION,
            issued_at=200,
            experiment_ids=("exp-1",),
            observation_ids=("obs-1",),
            observation_count=1,
            window_start_at=100,
            window_end_at=200,
            regime_status=RegimeStatus.STABLE,
            stable_for_release=False,
            recalibration_required=True,
            current_index=None,  # type: ignore[arg-type]
            slope_per_step=0.0,
            slope_uncertainty=0.0,
            regime_report=None,  # type: ignore[arg-type]
            backtest_summary=None,
            max_observed_ece=0.01,
            artifact_digests=("a" * 64,),
            dependency_root_digests=("b" * 64,),
            measurement_digests=("c" * 64,),
            custody_digests=("d" * 64,),
            blocking_reasons=("insufficient_eligible_observations",),
            certificate_digest=bad_hex,
            can_grant_authority=False,
            operational_authority_granted=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
        )
        with pytest.raises(AvcObservatoryError) as exc_cert:
            verify_frontier_stability_certificate(cert)
        assert exc_cert.value.reason == "invalid_certificate_digest_format"
