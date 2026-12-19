"""Testes de consumidor e integração fail-closed da Fase F4 (AVC e Viability Observatory)."""

from __future__ import annotations

from dataclasses import replace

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
    PipelineActor,
    PipelineRole,
    RegimeStatus,
    RoleSeparationRoster,
    TemporalLeakageError,
    detect_regime_shift,
    guard_forecast_against_misuse,
    normalize_avc_proxies,
    run_causal_backtest,
    validate_eligible_observation,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    GLOBAL_AGI_CLAIM_SCOPE,
    AcceptanceCriteria,
    ActorIdentity,
    ArtifactKind,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EpistemicTypeViolationError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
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

    cycle_result = pipeline.run_bounded_cycle(
        candidate_provider=_provider,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        now_fn=lambda: 1_700_000_120,
        max_attempts=1,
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
