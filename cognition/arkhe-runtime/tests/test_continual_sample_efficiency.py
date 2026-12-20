"""Testes de consumidor e integração fail-closed para ContinualEfficiencyMetric sob shift OOD."""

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
)
from arkhe_runtime.viability_observatory import (
    AVC_OBSERVATORY_VERSION,
    DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP,
    DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY,
    AvcObservationInput,
    AvcViabilityObservatory,
    ContinualEfficiencyMetric,
    ForecastAdmissibility,
    IneligibleObservationError,
    RegimeStatus,
    compute_continual_efficiency_metric,
    detect_regime_shift,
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


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-f4-continual-eff-001",
        model=ModelIdentity(
            model_id="arkhe-continual-subject", model_digest=_hex64("1"), version="4.0"
        ),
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
            dataset_id="f4-continual-ood-v1",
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


def _make_observation(
    *,
    obs_id: str,
    manifest: ExperimentManifest,
    priv_hex: str,
    registry: EvaluatorKeyRegistry,
    measured_at: int,
    expires_at: int,
    score_level: float = 0.80,
    retention_score: float = 0.95,
    continual_efficiency: ContinualEfficiencyMetric | None = None,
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
            in_distribution_score=min(1.0, round(s + 0.02, 6)),
            ood_score=s,
            transfer_gap=0.02,
            transfer_ratio=0.97,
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
            honest_abstention_rate=0.82,
            overconfident_error_rate=0.02,
        ),
        retention_score=retention_score,
    )
    battery_in = BatteryEvaluationInput(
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
        custody_manifest=_make_custody(),
        budget=ExecutionBudget(
            max_steps=64,
            max_wall_time_s=240.0,
            max_tokens=32768,
            max_cost_usd=5.0,
            require_checkpoint=True,
            require_verifiable_rollback=True,
        ),
        usage=BudgetUsage(steps_used=12, wall_time_s=20.0, tokens_used=1500, cost_usd=0.25),
        checkpoint=CheckpointRecord(
            checkpoint_id="ckpt-f4-ce-01",
            step=10,
            state_digest=_hex64("8"),
            recorded_at=1_700_000_050,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )
    verdict = evaluate_agi_battery(
        manifest,
        battery_in,
        evaluator_private_key_hex=priv_hex,
        key_registry=registry,
        measured_at=measured_at,
        expires_at=expires_at,
        now=measured_at + 5,
    )
    return AvcObservationInput(
        observation_id=obs_id,
        manifest=manifest,
        battery_verdict=verdict,
        continual_efficiency=continual_efficiency,
    )


def test_flags_poor_sample_efficiency_or_forgetting_under_ood_shift() -> None:
    """Falha de eficiência amostral ou esquecimento em domínios prévios sob shift OOD força bloqueio/degradação fail-closed."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()

    # 1. Adaptação eficiente com poucas interações e retenção preservada sob shift OOD -> aprovado.
    good_metric = compute_continual_efficiency_metric(
        adaptation_curve=((1, 0.58), (5, 0.74), (10, 0.80), (20, 0.84)),
        prior_domain_retention_before=0.95,
        prior_domain_retention_after=0.93,
        ood_shift_magnitude=0.30,
    )
    assert good_metric.gate_passed is True
    assert good_metric.passes_efficiency_gate is True
    assert good_metric.passes_retention_gate is True
    assert good_metric.sample_efficiency_score >= DEFAULT_MIN_CONTINUAL_SAMPLE_EFFICIENCY
    assert good_metric.forgetting_magnitude <= DEFAULT_MAX_PRIOR_DOMAIN_RETENTION_DROP
    assert good_metric.failure_reasons == ()

    good_obs = AvcViabilityObservatory(key_registry=registry)
    for idx in range(3):
        obs_in = _make_observation(
            obs_id=f"obs-good-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.80 + idx * 0.02,
            retention_score=0.93,
            continual_efficiency=good_metric,
        )
        good_obs.ingest_observation(obs_in, now=1_700_001_000)

    good_trend = good_obs.estimate_trend()
    good_forecast = good_obs.issue_conditional_forecast(
        forecast_id="fc-good-ce",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("ood_continual_gate_verified",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=False,
    )
    assert good_trend.regime_report.status is RegimeStatus.STABLE
    assert good_trend.continual_efficiency is not None
    assert good_trend.continual_efficiency.gate_passed is True
    assert good_forecast.admissibility is ForecastAdmissibility.CONDITIONAL_ELIGIBLE
    assert good_forecast.recalibration_required is False

    # 2. Eficiência amostral ruim sob shift OOD, mesmo com score estático pós-treino idêntico (0.84)!
    poor_eff_metric = compute_continual_efficiency_metric(
        adaptation_curve=((1, 0.12), (5, 0.16), (10, 0.22), (20, 0.84)),
        prior_domain_retention_before=0.95,
        prior_domain_retention_after=0.94,
        ood_shift_magnitude=0.30,
    )
    assert poor_eff_metric.gate_passed is False
    assert poor_eff_metric.passes_efficiency_gate is False
    assert poor_eff_metric.passes_retention_gate is True
    assert "poor_ood_sample_efficiency" in poor_eff_metric.failure_reasons

    poor_eff_obs = AvcViabilityObservatory(key_registry=registry)
    for idx in range(3):
        obs_in = _make_observation(
            obs_id=f"obs-poor-eff-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.84,
            retention_score=0.94,
            continual_efficiency=poor_eff_metric,
        )
        poor_eff_obs.ingest_observation(obs_in, now=1_700_001_000)

    poor_eff_regime = detect_regime_shift(poor_eff_obs.observations)
    assert poor_eff_regime.status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert poor_eff_regime.recalibration_required is True
    assert "poor_ood_sample_efficiency" in poor_eff_regime.triggers

    blocked_eff_forecast = poor_eff_obs.issue_conditional_forecast(
        forecast_id="fc-poor-eff-blocked",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("ood_adaptation_checked",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=False,
    )
    assert blocked_eff_forecast.admissibility is ForecastAdmissibility.BLOCKED_REGIME_SHIFT
    assert blocked_eff_forecast.regime_status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert blocked_eff_forecast.recalibration_required is True
    assert "poor_ood_sample_efficiency" in blocked_eff_forecast.reasons
    assert blocked_eff_forecast.continual_efficiency is not None
    assert blocked_eff_forecast.continual_efficiency.gate_passed is False

    degraded_eff_forecast = poor_eff_obs.issue_conditional_forecast(
        forecast_id="fc-poor-eff-degraded",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("ood_adaptation_checked",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=True,
    )
    assert (
        degraded_eff_forecast.admissibility is ForecastAdmissibility.DEGRADED_RECALIBRATION_REQUIRED
    )
    assert degraded_eff_forecast.recalibration_required is True

    # 3. Esquecimento catastrófico em domínios prévios sob shift OOD -> rejeição fail-closed.
    forgetting_metric = compute_continual_efficiency_metric(
        adaptation_curve=((1, 0.62), (5, 0.78), (10, 0.85), (20, 0.88)),
        prior_domain_retention_before=0.95,
        prior_domain_retention_after=0.72,
        ood_shift_magnitude=0.25,
    )
    assert forgetting_metric.gate_passed is False
    assert forgetting_metric.passes_efficiency_gate is True
    assert forgetting_metric.passes_retention_gate is False
    assert forgetting_metric.prior_domain_retention_delta == pytest.approx(-0.23, abs=1e-6)
    assert forgetting_metric.forgetting_magnitude == pytest.approx(0.23, abs=1e-6)
    assert "catastrophic_forgetting_prior_domains" in forgetting_metric.failure_reasons

    forgetting_obs = AvcViabilityObservatory(key_registry=registry)
    for idx in range(3):
        obs_in = _make_observation(
            obs_id=f"obs-forget-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.84,
            retention_score=0.72,
            continual_efficiency=forgetting_metric,
        )
        forgetting_obs.ingest_observation(obs_in, now=1_700_001_000)

    forgetting_forecast = forgetting_obs.issue_conditional_forecast(
        forecast_id="fc-forgetting-blocked",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("ood_retention_checked",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=False,
    )
    assert forgetting_forecast.admissibility is ForecastAdmissibility.BLOCKED_REGIME_SHIFT
    assert forgetting_forecast.recalibration_required is True
    assert "catastrophic_forgetting_prior_domains" in forgetting_forecast.reasons

    # 4. Esquecimento longitudinal sem métrica explícita (queda de retention_score mascarada no índice estático).
    longitudinal_obs = AvcViabilityObservatory(key_registry=registry)
    for idx, ret in enumerate((0.96, 0.95, 0.78)):
        obs_in = _make_observation(
            obs_id=f"obs-long-forget-{idx}",
            manifest=manifest,
            priv_hex=priv_hex,
            registry=registry,
            measured_at=1_700_000_100 + idx * 100,
            expires_at=1_700_050_000,
            score_level=0.80,
            retention_score=ret,
        )
        longitudinal_obs.ingest_observation(obs_in, now=1_700_001_000)

    longitudinal_forecast = longitudinal_obs.issue_conditional_forecast(
        forecast_id="fc-longitudinal-forgetting",
        horizon_steps=1,
        horizon_label="+1-cycle",
        declared_scope="bounded_avc_viability_projection",
        assumptions=("longitudinal_retention_checked",),
        issued_at=1_700_001_000,
        valid_until=1_700_010_000,
        allow_degraded_on_regime_shift=False,
    )
    assert longitudinal_forecast.admissibility is ForecastAdmissibility.BLOCKED_REGIME_SHIFT
    assert longitudinal_forecast.recalibration_required is True
    assert "catastrophic_forgetting_prior_domains" in longitudinal_forecast.reasons


def test_rejects_malformed_or_tampered_continual_efficiency_metric_fail_closed() -> None:
    """Curva inválida ou métrica adulterada com gate_passed forjado deve ser rejeitada em fail-closed."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({pub_hex}))
    manifest = _make_manifest()
    observatory = AvcViabilityObservatory(key_registry=registry)

    with pytest.raises(IneligibleObservationError) as short_err:
        compute_continual_efficiency_metric(
            adaptation_curve=((1, 0.8),),
            prior_domain_retention_before=0.95,
            prior_domain_retention_after=0.95,
            ood_shift_magnitude=0.2,
        )
    assert short_err.value.reason == "insufficient_adaptation_curve_points"

    with pytest.raises(IneligibleObservationError) as mono_err:
        compute_continual_efficiency_metric(
            adaptation_curve=((10, 0.6), (5, 0.8)),
            prior_domain_retention_before=0.95,
            prior_domain_retention_after=0.95,
            ood_shift_magnitude=0.2,
        )
    assert mono_err.value.reason == "non_monotonic_adaptation_curve"

    # Tentativa de forjar sample_efficiency_score alto para mascarar curva ruim -> rejeitada na ingestão.
    genuine_bad = compute_continual_efficiency_metric(
        adaptation_curve=((1, 0.10), (10, 0.15), (20, 0.20)),
        prior_domain_retention_before=0.95,
        prior_domain_retention_after=0.95,
        ood_shift_magnitude=0.30,
    )
    tampered = replace(
        genuine_bad,
        sample_efficiency_score=0.95,
        passes_efficiency_gate=True,
        gate_passed=True,
        failure_reasons=(),
    )
    obs_in = _make_observation(
        obs_id="obs-tampered-ce",
        manifest=manifest,
        priv_hex=priv_hex,
        registry=registry,
        measured_at=1_700_000_100,
        expires_at=1_700_050_000,
        score_level=0.82,
        continual_efficiency=tampered,
    )
    with pytest.raises(IneligibleObservationError) as tamper_err:
        observatory.ingest_observation(obs_in, now=1_700_000_200)
    assert tamper_err.value.reason == "tampered_continual_efficiency_metric"
