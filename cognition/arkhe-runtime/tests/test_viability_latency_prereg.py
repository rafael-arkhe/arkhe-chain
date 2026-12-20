"""Testes de consumidor/integração fail-closed para LatencyBudgetPolicy e LatencyBudgetSpec no Observatório AVC."""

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
    evaluate_agi_battery,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    CandidateCycleBudget,
    CandidateProposal,
    CognitiveCandidatePipeline,
    FrozenBaseline,
    PipelineActor,
    PipelineRole,
    RoleSeparationRoster,
)
from arkhe_runtime.eval_harness import (
    LATENCY_BUDGET_POLICY_VERSION,
    AvcConditionalForecast,
    AvcObservationInput,
    AvcObservatoryError,
    AvcViabilityObservatory,
    EvaluatorInstrument,
    ForecastAdmissibility,
    IneligibleObservationError,
    LatencyBudgetBreachError,
    LatencyBudgetPolicy,
    LatencyBudgetSpec,
    RegimeStatus,
    validate_eligible_observation,
    validate_series_latency_budget,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EvaluationOutcome,
    ExperimentContractError,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    sign_cognitive_prereg_contract,
    sign_measurement,
)
from arkhe_runtime.viability_observatory import AVC_OBSERVATORY_VERSION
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
    latency_budget_ms: LatencyBudgetSpec | None = None,
    experiment_id: str = "exp-f4-latency-prereg-001",
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(model_id="arkhe-avc-latency", model_digest=_hex64("1"), version="4.0"),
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
            dataset_id="f4-avc-latency-v1",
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
            protocol_version="1.0",
            approval_conditions=("f2_battery_clean", "within_budget", "prereg_latency_budget"),
            refutation_conditions=("contamination", "latency_budget_exceeded", "regime_shift"),
            declared_scope="bounded_avc_viability_observatory",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
        latency_budget_ms=latency_budget_ms,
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


def _make_battery_input(*, task_id: str, score_level: float = 0.74) -> BatteryEvaluationInput:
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
            budget_adherence=True,
        ),
        calibration=CalibrationMetric(
            ece=0.04,
            brier_score=0.072,
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=max(0.95, s),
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
        usage=BudgetUsage(
            steps_used=12,
            wall_time_s=20.0,
            tokens_used=1500,
            cost_usd=0.25,
        ),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-latency-01",
            step=10,
            state_digest=_hex64("8"),
            recorded_at=1_700_000_050,
        ),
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
    p95_ms: float | None = None,
    p99_ms: float | None = None,
    embed_in_measurement_metrics: bool = False,
) -> AvcObservationInput:
    verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(task_id=f"task-{obs_id}", score_level=score_level),
        evaluator_private_key_hex=priv_hex,
        key_registry=registry,
        measured_at=measured_at,
        expires_at=expires_at,
        now=measured_at + 5,
    )
    if embed_in_measurement_metrics:
        enriched_metrics = dict(verdict.measurement.metrics)
        if p95_ms is not None:
            enriched_metrics["p95_ms"] = p95_ms
        if p99_ms is not None:
            enriched_metrics["p99_ms"] = p99_ms
        signed_meas = sign_measurement(
            measurement_id=verdict.measurement.measurement_id,
            task_id=verdict.measurement.task_id,
            manifest=manifest,
            metrics=enriched_metrics,
            outcome=verdict.measurement.outcome,
            measured_at=measured_at,
            expires_at=expires_at,
            receipt_hash=verdict.measurement.receipt_hash,
            evaluator_private_key_hex=priv_hex,
        )
        verdict = replace(verdict, measurement=signed_meas)
        return AvcObservationInput(
            observation_id=obs_id,
            manifest=manifest,
            battery_verdict=verdict,
            measurement=signed_meas,
        )

    return AvcObservationInput(
        observation_id=obs_id,
        manifest=manifest,
        battery_verdict=verdict,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
    )


def _make_observation_with_latency(
    *,
    obs_id: str,
    manifest: ExperimentManifest,
    priv_hex: str,
    registry: EvaluatorKeyRegistry,
    measured_at: int,
    expires_at: int,
    p95_ms: float | None = 55.0,
    p99_ms: float | None = 75.0,
    score_level: float = 0.74,
) -> tuple[AvcObservationInput, BatteryVerdict]:
    base_verdict = evaluate_agi_battery(
        manifest,
        _make_battery_input(task_id=f"task-{obs_id}", score_level=score_level),
        evaluator_private_key_hex=priv_hex,
        key_registry=registry,
        measured_at=measured_at,
        expires_at=expires_at,
        now=measured_at + 5,
    )
    metrics = dict(base_verdict.measurement.metrics)
    if p95_ms is not None:
        metrics["p95_ms"] = p95_ms
    if p99_ms is not None:
        metrics["p99_ms"] = p99_ms

    signed_measurement = sign_measurement(
        measurement_id=f"meas-{obs_id}",
        task_id=base_verdict.task_id,
        manifest=manifest,
        metrics=metrics,
        outcome=EvaluationOutcome.PASS,
        measured_at=measured_at,
        expires_at=expires_at,
        receipt_hash=base_verdict.measurement.receipt_hash,
        evaluator_private_key_hex=priv_hex,
    )
    verdict = replace(base_verdict, measurement=signed_measurement)
    obs_input = AvcObservationInput(
        observation_id=obs_id,
        manifest=manifest,
        battery_verdict=verdict,
        measurement=signed_measurement,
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


def test_flags_breach_against_locked_prereg_latency_budget() -> None:
    """Teste consumidor obrigatório: fail-closed via LatencyBudgetSpec (F1) e LatencyBudgetPolicy (F4)."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))

    # --- Parte A: Enforcement via LatencyBudgetSpec travado no ExperimentManifest F1 ---
    manifest_spec = _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=80.0, p99_ms=100.0))
    obs_spec_observatory = AvcViabilityObservatory(key_registry=registry)

    obs_1, _ = _make_observation_with_latency(
        obs_id="obs-lat-1",
        manifest=manifest_spec,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        p95_ms=52.0,
        p99_ms=78.0,
        score_level=0.74,
    )
    obs_2, _ = _make_observation_with_latency(
        obs_id="obs-lat-2",
        manifest=manifest_spec,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_200,
        expires_at=1_700_010_000,
        p95_ms=54.0,
        p99_ms=82.0,
        score_level=0.75,
    )
    obs_breach, _ = _make_observation_with_latency(
        obs_id="obs-lat-breach-p99",
        manifest=manifest_spec,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_300,
        expires_at=1_700_010_000,
        p95_ms=72.0,
        p99_ms=145.5,
        score_level=0.75,
    )

    eligible_1 = obs_spec_observatory.ingest_observation(obs_1, now=1_700_000_350)
    eligible_2 = obs_spec_observatory.ingest_observation(obs_2, now=1_700_000_350)
    eligible_breach = obs_spec_observatory.ingest_observation(obs_breach, now=1_700_000_350)

    assert eligible_1.latency_budget_exceeded is False
    assert eligible_2.latency_budget_exceeded is False
    assert eligible_breach.latency_budget_exceeded is True
    assert eligible_breach.latency_p99_ms == 145.5
    assert eligible_breach.latency_budget_ms == manifest_spec.latency_budget_ms

    trend = obs_spec_observatory.estimate_trend()
    assert trend.regime_report.status is RegimeStatus.RECALIBRATION_REQUIRED
    assert trend.regime_report.status is not RegimeStatus.STABLE
    assert trend.regime_report.recalibration_required is True
    assert "latency_budget_exceeded" in trend.regime_report.triggers
    assert "obs-lat-breach-p99" in trend.regime_report.affected_observation_ids

    forecast = obs_spec_observatory.issue_conditional_forecast(
        forecast_id="fc-lat-breach-01",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_observatory",
        assumptions=("latencia_operacional_limitada_ao_manifesto",),
        issued_at=1_700_000_400,
        valid_until=1_700_005_000,
    )
    assert forecast.admissibility is not ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert forecast.admissibility is ForecastAdmissibility.DEGRADED_RECALIBRATION_REQUIRED
    assert forecast.regime_status is RegimeStatus.RECALIBRATION_REQUIRED
    assert forecast.regime_status is not RegimeStatus.STABLE
    assert forecast.recalibration_required is True
    assert "latency_budget_exceeded" in forecast.reasons

    # --- Parte B: Enforcement fail-closed via LatencyBudgetPolicy travada no Observatório AVC ---
    manifest_policy = _make_manifest(experiment_id="exp-f4-latency-001")
    policy = LatencyBudgetPolicy(
        policy_id="prereg-avc-slo-v1",
        max_p95_ms=50.0,
        max_p99_ms=100.0,
    ).lock()
    assert policy.schema_version == LATENCY_BUDGET_POLICY_VERSION
    assert policy.locked_prereg_digest == policy.canonical_digest()

    observatory = AvcViabilityObservatory(
        key_registry=registry,
        latency_budget_policy=policy,
    )
    assert observatory.latency_budget_policy == policy

    # 1. Duas observações dentro do orçamento são aceitas na ingestão.
    for idx, (p95, p99) in enumerate(((32.5, 78.0), (48.0, 99.5))):
        obs = _make_observation(
            obs_id=f"obs-ok-{idx}",
            manifest=manifest_policy,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.70 + idx * 0.02,
            p95_ms=p95,
            p99_ms=p99,
        )
        eligible = observatory.ingest_observation(obs, now=1_700_001_000)
        assert eligible.p95_ms == p95
        assert eligible.p99_ms == p99

    # 2. Observação violando p95_ms é rejeitada em fail-closed na ingestão.
    breaching_p95 = _make_observation(
        obs_id="obs-breach-p95",
        manifest=manifest_policy,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_300,
        expires_at=1_700_050_000,
        score_level=0.74,
        p95_ms=54.2,
        p99_ms=92.0,
    )
    with pytest.raises(LatencyBudgetBreachError) as p95_err:
        observatory.ingest_observation(breaching_p95, now=1_700_001_000)
    assert p95_err.value.reason == "latency_budget_exceeded"
    assert p95_err.value.invariant == "F0-I05"
    assert p95_err.value.observation_id == "obs-breach-p95"
    assert p95_err.value.policy_id == "prereg-avc-slo-v1"
    assert p95_err.value.breaches == ("p95_ms_exceeded",)

    # 3. Observação violando p99_ms é rejeitada em fail-closed na ingestão.
    breaching_p99 = _make_observation(
        obs_id="obs-breach-p99",
        manifest=manifest_policy,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_400,
        expires_at=1_700_050_000,
        score_level=0.75,
        p95_ms=45.0,
        p99_ms=112.5,
    )
    with pytest.raises(LatencyBudgetBreachError) as p99_err:
        observatory.ingest_observation(breaching_p99, now=1_700_001_000)
    assert p99_err.value.reason == "latency_budget_exceeded"
    assert p99_err.value.breaches == ("p99_ms_exceeded",)

    # 4. Tentativa de contorno passando série externa com violação diretamente a issue_conditional_forecast
    #    deve falhar antes de emitir qualquer AvcConditionalForecast.
    unconstrained = AvcViabilityObservatory(key_registry=registry)
    bypass_series = []
    for idx, (p95, p99) in enumerate(((30.0, 70.0), (40.0, 85.0), (62.0, 140.0))):
        obs = _make_observation(
            obs_id=f"obs-bypass-{idx}",
            manifest=manifest_policy,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.70 + idx * 0.02,
            p95_ms=p95,
            p99_ms=p99,
        )
        bypass_series.append(unconstrained.ingest_observation(obs, now=1_700_001_000))

    with pytest.raises(LatencyBudgetBreachError) as fc_err:
        observatory.issue_conditional_forecast(
            forecast_id="fc-blocked-by-latency-budget",
            horizon_steps=1,
            horizon_label="+1-cycle",
            declared_scope="bounded_avc_viability_projection",
            assumptions=("latency_policy_locked",),
            issued_at=1_700_001_000,
            valid_until=1_700_010_000,
            observations=bypass_series,
        )
    assert fc_err.value.reason == "latency_budget_exceeded"
    assert fc_err.value.observation_id == "obs-bypass-2"
    assert fc_err.value.breaches == ("p95_ms_exceeded", "p99_ms_exceeded")


def test_missing_latency_metrics_rejected_fail_closed_under_policy() -> None:
    """Observação sem p95_ms/p99_ms deve ser rejeitada na ingestão e no forecast sob política ativa."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    policy = LatencyBudgetPolicy(max_p95_ms=50.0, max_p99_ms=100.0).lock()
    observatory = AvcViabilityObservatory(key_registry=registry, latency_budget_policy=policy)

    obs_missing = _make_observation(
        obs_id="obs-no-latency",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_050_000,
    )
    with pytest.raises(LatencyBudgetBreachError) as err:
        observatory.ingest_observation(obs_missing, now=1_700_001_000)
    assert err.value.reason == "missing_latency_metrics"
    assert err.value.breaches == ("missing_p95_ms", "missing_p99_ms")

    # Série pré-validada sem métricas de latência também é bloqueada em issue_conditional_forecast.
    unconstrained = AvcViabilityObservatory(key_registry=registry)
    no_latency_series = [
        unconstrained.ingest_observation(
            _make_observation(
                obs_id=f"obs-nolat-{idx}",
                manifest=manifest,
                priv_hex=priv_hex,
                registry=registry,
                measured_at=1_700_000_100 + idx * 100,
                expires_at=1_700_050_000,
            ),
            now=1_700_001_000,
        )
        for idx in range(3)
    ]
    with pytest.raises(LatencyBudgetBreachError) as fc_err:
        observatory.issue_conditional_forecast(
            forecast_id="fc-missing-latency",
            horizon_steps=1,
            horizon_label="+1-cycle",
            declared_scope="bounded_avc_viability_projection",
            assumptions=("latency_required",),
            issued_at=1_700_001_000,
            valid_until=1_700_010_000,
            observations=no_latency_series,
        )
    assert fc_err.value.reason == "missing_latency_metrics"


def test_locked_policy_rejects_post_hoc_ceiling_tampering_and_invalid_bounds() -> None:
    """Alteração pós-hoc do teto travado ou quantis inconsistentes devem falhar em fail-closed."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))

    locked = LatencyBudgetPolicy(max_p95_ms=50.0, max_p99_ms=100.0).lock()
    tampered = replace(locked, max_p95_ms=250.0, max_p99_ms=500.0)
    with pytest.raises(AvcObservatoryError) as tamper_err:
        AvcViabilityObservatory(key_registry=registry, latency_budget_policy=tampered)
    assert tamper_err.value.reason == "latency_policy_digest_mismatch"

    inconsistent = LatencyBudgetPolicy(max_p95_ms=120.0, max_p99_ms=80.0)
    with pytest.raises(AvcObservatoryError) as quant_err:
        AvcViabilityObservatory(key_registry=registry, latency_budget_policy=inconsistent)
    assert quant_err.value.reason == "inconsistent_latency_budget_quantiles"


def test_latency_within_budget_emits_forecast_via_instrument_and_signed_metrics() -> None:
    """Observações dentro do orçamento (via MeasurementRecord.metrics) emitem AvcConditionalForecast auditado."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    policy = LatencyBudgetPolicy(
        policy_id="prereg-avc-slo-instrument-v1",
        max_p95_ms=60.0,
        max_p99_ms=120.0,
    ).lock()

    instrument = EvaluatorInstrument(
        bare_model_runner=lambda _: 0.5,
        scaffolded_model_runner=lambda _: 0.8,
    )
    observations = [
        _make_observation(
            obs_id=f"obs-signed-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.68 + idx * 0.02,
            p95_ms=40.0 + idx * 5.0,
            p99_ms=90.0 + idx * 10.0,
            embed_in_measurement_metrics=True,
        )
        for idx in range(3)
    ]

    trend, forecast = instrument.evaluate_viability_observatory(
        observations=observations,
        key_registry=registry,
        forecast_id="fc-latency-ok-01",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("f1_manifest_pinned", "latency_budget_enforced"),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        now=1_700_001_000,
        latency_budget_policy=policy,
    )
    assert trend.observation_count == 3
    assert isinstance(forecast, AvcConditionalForecast)
    assert forecast.admissibility is ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert forecast.latency_budget_check is not None
    assert forecast.latency_budget_check.within_budget is True
    assert forecast.latency_budget_check.policy_id == "prereg-avc-slo-instrument-v1"
    assert forecast.latency_budget_check.policy_digest == policy.canonical_digest()
    assert forecast.latency_budget_check.observed_max_p95_ms == 50.0
    assert forecast.latency_budget_check.observed_max_p99_ms == 110.0
    assert forecast.latency_budget_check.checked_observation_ids == (
        "obs-signed-0",
        "obs-signed-1",
        "obs-signed-2",
    )

    # Verifica que divergência entre MeasurementRecord.metrics e AvcObservationInput falha em fail-closed.
    spoofed = replace(observations[0], p95_ms=10.0)
    observatory = AvcViabilityObservatory(key_registry=registry, latency_budget_policy=policy)
    with pytest.raises(LatencyBudgetBreachError) as mismatch_err:
        observatory.ingest_observation(spoofed, now=1_700_001_000)
    assert mismatch_err.value.reason == "latency_metric_mismatch"

    # Validação direta da função validate_series_latency_budget com série válida.
    for obs in observations:
        observatory.ingest_observation(obs, now=1_700_001_000)
    check = validate_series_latency_budget(observatory.observations, policy=policy)
    assert check.within_budget is True
    assert check.observed_max_p99_ms == 110.0


def test_within_prereg_latency_budget_preserves_stable_and_conditional_eligible() -> None:
    """Medições dentro de p95_ms e p99_ms preservam STABLE e CONDITIONAL_ELIGIBLE."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=80.0, p99_ms=100.0))
    observatory = AvcViabilityObservatory(key_registry=registry)

    for idx, (ts, p95, p99) in enumerate(
        [(1_700_000_100, 50.0, 75.0), (1_700_000_200, 60.0, 88.0), (1_700_000_300, 80.0, 100.0)],
        start=1,
    ):
        obs, _ = _make_observation_with_latency(
            obs_id=f"obs-ok-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=ts,
            expires_at=1_700_010_000,
            p95_ms=p95,
            p99_ms=p99,
            score_level=0.74 + 0.005 * idx,
        )
        eligible = observatory.ingest_observation(obs, now=1_700_000_350)
        assert eligible.latency_budget_exceeded is False

    trend = observatory.estimate_trend()
    assert trend.regime_report.status is RegimeStatus.STABLE
    assert "latency_budget_exceeded" not in trend.regime_report.triggers

    forecast = observatory.issue_conditional_forecast(
        forecast_id="fc-lat-ok-01",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_observatory",
        assumptions=("latencia_dentro_do_orcamento",),
        issued_at=1_700_000_400,
        valid_until=1_700_005_000,
    )
    assert forecast.admissibility is ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert forecast.regime_status is RegimeStatus.STABLE
    assert forecast.recalibration_required is False


def test_p95_breach_and_manifest_canonical_hash_lock() -> None:
    """Violação de p95_ms dispara recalibração e alterar latency_budget_ms altera o hash canônico."""
    manifest_tight = _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=40.0, p99_ms=100.0))
    manifest_relaxed = _make_manifest(
        latency_budget_ms=LatencyBudgetSpec(p95_ms=90.0, p99_ms=100.0)
    )
    manifest_none = _make_manifest(latency_budget_ms=None)

    assert manifest_tight.experiment_hash() != manifest_relaxed.experiment_hash()
    assert manifest_tight.artifact_digest() != manifest_none.artifact_digest()

    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    observatory = AvcViabilityObservatory(key_registry=registry)

    obs_p95_breach, _ = _make_observation_with_latency(
        obs_id="obs-p95-breach",
        manifest=manifest_tight,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        p95_ms=65.0,
        p99_ms=95.0,
    )
    # Tentar relaxar o manifesto após assinar a medição falha em modo fail-closed (digest mismatch).
    with pytest.raises(IneligibleObservationError) as tampered_err:
        validate_eligible_observation(
            obs_p95_breach,
            key_registry=registry,
            now=1_700_000_200,
            active_manifests={manifest_tight.experiment_id: manifest_relaxed},
        )
    assert tampered_err.value.reason == "f1_manifest_prereg_digest_mismatch"

    # Mesmo com uma única observação, p95_ms > budget.p95_ms sinaliza RECALIBRATION_REQUIRED.
    eligible = observatory.ingest_observation(obs_p95_breach, now=1_700_000_200)
    assert eligible.latency_budget_exceeded is True
    trend = observatory.estimate_trend()
    assert trend.regime_report.status is RegimeStatus.RECALIBRATION_REQUIRED
    assert "latency_budget_exceeded" in trend.regime_report.triggers


def test_latency_budget_spec_validation_and_missing_metrics_fail_closed() -> None:
    """Valida restrições do LatencyBudgetSpec e rejeita omissão de métricas quando travado."""
    with pytest.raises(ExperimentContractError) as bad_order:
        _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=120.0, p99_ms=100.0)).validate()
    assert bad_order.value.reason == "invalid_latency_budget_ordering"

    with pytest.raises(ExperimentContractError):
        _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=0.0, p99_ms=50.0)).validate()

    with pytest.raises(ExperimentContractError):
        _make_manifest(
            latency_budget_ms=LatencyBudgetSpec(p95_ms=float("nan"), p99_ms=50.0)
        ).validate()

    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=80.0, p99_ms=100.0))

    obs_missing, _ = _make_observation_with_latency(
        obs_id="obs-missing-latency",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_010_000,
        p95_ms=None,
        p99_ms=None,
    )
    with pytest.raises(IneligibleObservationError) as missing_err:
        validate_eligible_observation(obs_missing, key_registry=registry, now=1_700_000_200)
    assert missing_err.value.reason == "missing_prereg_latency_metrics"


def test_f3_candidate_cycle_disqualified_on_prereg_latency_budget_exceeded() -> None:
    """Ciclo F3 é rejeitado fail-closed por motivo prereg_latency_budget_exceeded ou estouro direto."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest(latency_budget_ms=LatencyBudgetSpec(p95_ms=80.0, p99_ms=100.0))
    baseline = FrozenBaseline(
        baseline_id="base-lat-001",
        artifact_digest=_hex64("8"),
        state_digest=_hex64("8"),
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        frozen_at=1_700_000_010,
        immutable=True,
    )
    prereg_contract = sign_cognitive_prereg_contract(
        contract_id="prereg-f4-latency-001",
        experiment_id=manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_700_000_005,
        signer_private_key_hex=priv_hex,
    )
    pipeline = CognitiveCandidatePipeline(
        manifest=manifest,
        roster=_make_f3_roster(),
        baseline=baseline,
        budget=CandidateCycleBudget(max_iterations=2),
        key_registry=registry,
        evaluator_private_key_hex=priv_hex,
        prereg_contract=prereg_contract,
    )
    battery_in = _make_battery_input(task_id="task-f3-lat-1", score_level=0.76)

    def _provider(iteration: int) -> tuple[CandidateProposal, BatteryEvaluationInput]:
        return (
            CandidateProposal(
                candidate_id=f"cand-lat-{iteration}",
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

    # 1. Motivo explícito em _DISQUALIFYING_F3_REASONS rejeita ciclo F3.
    obs_ok, _ = _make_observation_with_latency(
        obs_id="obs-f3-reason",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_200,
        expires_at=1_700_010_000,
        p95_ms=50.0,
        p99_ms=70.0,
    )
    disqualified_cycle = replace(
        cycle_result,
        reasons=(*cycle_result.reasons, "prereg_latency_budget_exceeded"),
    )
    with pytest.raises(IneligibleObservationError) as reason_err:
        validate_eligible_observation(
            replace(obs_ok, candidate_cycle=disqualified_cycle),
            key_registry=registry,
            now=1_700_000_250,
        )
    assert reason_err.value.reason == "f3_cycle_budget_or_role_violation"

    # 2. Estouro direto de p99_ms em observação vinculada a ciclo F3 rejeita fail-closed.
    obs_breach, _ = _make_observation_with_latency(
        obs_id="obs-f3-direct-breach",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_300,
        expires_at=1_700_010_000,
        p95_ms=70.0,
        p99_ms=150.0,
    )
    with pytest.raises(IneligibleObservationError) as direct_err:
        validate_eligible_observation(
            replace(obs_breach, candidate_cycle=cycle_result),
            key_registry=registry,
            now=1_700_000_350,
        )
    assert direct_err.value.reason == "prereg_latency_budget_exceeded"
