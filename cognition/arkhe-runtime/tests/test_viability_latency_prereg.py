"""Testes de consumidor e integração fail-closed do contrato LatencyBudgetPolicy (Fase F4)."""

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
    evaluate_agi_battery,
)
from arkhe_runtime.eval_harness import (
    LATENCY_BUDGET_POLICY_VERSION,
    AvcConditionalForecast,
    AvcObservationInput,
    AvcObservatoryError,
    AvcViabilityObservatory,
    EvaluatorInstrument,
    ForecastAdmissibility,
    LatencyBudgetBreachError,
    LatencyBudgetPolicy,
    validate_series_latency_budget,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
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


def _make_manifest(experiment_id: str = "exp-f4-latency-001") -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(model_id="arkhe-avc-subject", model_digest=_hex64("1"), version="4.0"),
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
            approval_conditions=("f2_battery_clean", "within_budget", "provenance_verified"),
            refutation_conditions=("contamination", "temporal_leakage", "regime_shift"),
            declared_scope="bounded_avc_viability_observatory",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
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
    custody = HeldOutCustodyManifest(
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
    battery_input = BatteryEvaluationInput(
        task_id=f"task-{obs_id}",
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
        custody_manifest=custody,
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
            checkpoint_id="ckpt-f4-lat-01",
            step=10,
            state_digest=_hex64("8"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )
    verdict = evaluate_agi_battery(
        manifest,
        battery_input,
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


def test_flags_breach_against_locked_prereg_latency_budget() -> None:
    """Garante falha explícita (fail-closed) quando p95_ms ou p99_ms viola o teto pré-registrado."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()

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
            manifest=manifest,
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
        manifest=manifest,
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
        manifest=manifest,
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
            manifest=manifest,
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
