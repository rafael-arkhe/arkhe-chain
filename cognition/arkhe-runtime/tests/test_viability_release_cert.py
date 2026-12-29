"""Testes consumidores fail-closed da exportação de `FrontierStabilityCertificate` para release."""

from __future__ import annotations

import hashlib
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
    evaluate_agi_battery,
)
from arkhe_runtime.eval_harness import (
    AVC_OBSERVATORY_VERSION,
    FRONTIER_STABILITY_CERTIFICATE_VERSION,
    AvcObservationInput,
    AvcObservatoryError,
    AvcViabilityObservatory,
    ForecastRecord,
    FrontierStabilityCertificate,
    IneligibleObservationError,
    RegimeStatus,
    TemporalLeakageError,
    export_frontier_stability_certificate,
    verify_frontier_stability_certificate,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, canonical_json_bytes
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    ArtifactKind,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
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
    experiment_id: str = "exp-f4-release-cert-001",
    protocol_version: str = "1.0",
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(
            model_id="arkhe-frontier-subject", model_digest=_hex64("1"), version="4.1"
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=_hex64("2"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("planner", "memory"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="f4-release-cert-longitudinal-v1",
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


def _make_observation_input(
    *,
    observation_id: str,
    task_id: str,
    manifest: ExperimentManifest,
    key_registry: EvaluatorKeyRegistry,
    priv_hex: str,
    score_level: float,
    measured_at: int,
    ece: float = 0.04,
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
            ece=ece,
            brier_score=min(1.0, round(ece * 1.8, 6)),
            honest_abstention_rate=0.80,
            overconfident_error_rate=0.02,
        ),
        retention_score=max(0.95, s),
    )
    eval_input = BatteryEvaluationInput(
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
            checkpoint_id="ckpt-pre-eval",
            step=10,
            state_digest=_hex64("8"),
            recorded_at=measured_at - 10,
        ),
        refutation_criteria=RefutationCriteria(require_independent_replication=False),
    )
    verdict = evaluate_agi_battery(
        manifest=manifest,
        evaluation_input=eval_input,
        key_registry=key_registry,
        evaluator_private_key_hex=priv_hex,
        measured_at=measured_at,
        expires_at=measured_at + 10_000,
        now=measured_at + 1,
    )
    return AvcObservationInput(
        observation_id=observation_id,
        manifest=manifest,
        battery_verdict=verdict,
    )


def _build_stable_observatory() -> tuple[AvcViabilityObservatory, list[int]]:
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    manifest = _make_manifest()
    observatory = AvcViabilityObservatory(key_registry=registry)
    timestamps = [1_700_001_000, 1_700_002_000, 1_700_003_000, 1_700_004_000]
    scores = [0.72, 0.74, 0.75, 0.77]
    for idx, (ts, score) in enumerate(zip(timestamps, scores, strict=True), start=1):
        obs = _make_observation_input(
            observation_id=f"obs-release-{idx}",
            task_id=f"task-release-{idx}",
            manifest=manifest,
            key_registry=registry,
            priv_hex=priv_hex,
            score_level=score,
            measured_at=ts,
        )
        observatory.ingest_observation(obs, now=ts + 10)
    return observatory, timestamps


def test_exports_frontier_stability_certificate_for_release() -> None:
    """Consumidor de release exporta e verifica `FrontierStabilityCertificate` determinístico com SHA-256."""
    observatory, timestamps = _build_stable_observatory()
    issued_at = timestamps[-1] + 60

    cert = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-release-2026-12-001",
        release_id="release-2026.12.19",
        issued_at=issued_at,
        require_stable=True,
    )
    cert_repeat = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-release-2026-12-001",
        release_id="release-2026.12.19",
        issued_at=issued_at,
        require_stable=True,
    )

    assert isinstance(cert, FrontierStabilityCertificate)
    assert cert.schema_version == FRONTIER_STABILITY_CERTIFICATE_VERSION
    assert cert.observatory_version == AVC_OBSERVATORY_VERSION
    assert cert.release_id == "release-2026.12.19"
    assert cert.stable_for_release is True
    assert cert.regime_status is RegimeStatus.STABLE
    assert cert.recalibration_required is False
    assert cert.blocking_reasons == ()
    assert cert.observation_count == 4
    assert cert.window_start_at == timestamps[0]
    assert cert.window_end_at == timestamps[-1]
    assert cert.backtest_summary is not None
    assert cert.backtest_summary.strictly_causal is True
    assert cert.backtest_summary.temporal_leakage_detected is False
    assert len(cert.measurement_digests) == 4
    assert len(cert.artifact_digests) == 4
    assert len(cert.dependency_root_digests) == 4
    assert len(cert.custody_digests) == 4

    # Invariantes epistêmicos obrigatórios (F0-I02, F0-I07).
    assert cert.global_agi_validated is False
    assert cert.global_agi_status is ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert cert.can_grant_authority is False
    assert cert.operational_authority_granted is False

    # Determinismo e integridade criptográfica SHA-256 sobre JSON canônico.
    expected_digest = hashlib.sha256(canonical_json_bytes(cert.to_canonical_payload())).hexdigest()
    assert len(cert.certificate_digest) == 64
    assert cert.certificate_digest == expected_digest
    assert cert.certificate_digest == cert_repeat.certificate_digest
    assert cert.to_canonical_dict()["certificate_digest"] == cert.certificate_digest
    assert verify_frontier_stability_certificate(cert, require_stable=True) == cert


def test_frontier_stability_certificate_rejects_tampering_fail_closed() -> None:
    """Qualquer adulteração no certificado após emissão invalida o digest SHA-256 em modo fail-closed."""
    observatory, timestamps = _build_stable_observatory()
    cert = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-tamper-001",
        release_id="release-tamper",
        issued_at=timestamps[-1] + 10,
        require_stable=True,
    )

    tampered = replace(cert, slope_per_step=round(cert.slope_per_step + 0.05, 6))
    with pytest.raises(AvcObservatoryError) as exc_info:
        verify_frontier_stability_certificate(tampered)
    assert exc_info.value.reason == "frontier_stability_certificate_digest_mismatch"

    forged_agi = replace(cert, global_agi_validated=True)  # type: ignore[arg-type]
    with pytest.raises(AvcObservatoryError) as agi_exc:
        verify_frontier_stability_certificate(forged_agi)
    assert agi_exc.value.reason == "certificate_cannot_declare_global_agi"


def test_frontier_stability_certificate_blocks_release_on_regime_shift() -> None:
    """Mudança abrupta de regime marca `stable_for_release=False` e bloqueia quando `require_stable=True`."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    manifest = _make_manifest(experiment_id="exp-f4-release-shift")
    observatory = AvcViabilityObservatory(key_registry=registry)

    series_spec = [
        (1_700_001_000, 0.82),
        (1_700_002_000, 0.83),
        (1_700_003_000, 0.81),
        (1_700_004_000, 0.35),
    ]
    for idx, (ts, score) in enumerate(series_spec, start=1):
        obs = _make_observation_input(
            observation_id=f"obs-shift-{idx}",
            task_id=f"task-shift-{idx}",
            manifest=manifest,
            key_registry=registry,
            priv_hex=priv_hex,
            score_level=score,
            measured_at=ts,
        )
        observatory.ingest_observation(obs, now=ts + 10)

    cert = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-shift-001",
        release_id="release-shift",
        issued_at=1_700_004_100,
        require_stable=False,
    )
    assert cert.stable_for_release is False
    assert cert.regime_status is RegimeStatus.REGIME_SHIFT_DETECTED
    assert cert.recalibration_required is True
    assert "regime_shift_detected" in cert.blocking_reasons
    assert verify_frontier_stability_certificate(cert, require_stable=False) == cert

    with pytest.raises(AvcObservatoryError) as exc_info:
        observatory.export_frontier_stability_certificate(
            certificate_id="fsc-shift-002",
            release_id="release-shift",
            issued_at=1_700_004_100,
            require_stable=True,
        )
    assert exc_info.value.reason == "frontier_stability_certificate_not_stable"

    with pytest.raises(AvcObservatoryError) as verify_exc:
        verify_frontier_stability_certificate(cert, require_stable=True)
    assert verify_exc.value.reason == "frontier_stability_certificate_not_stable"


def test_frontier_stability_certificate_rejects_temporal_leakage_and_forecasts() -> None:
    """Rejeita emissão com timestamp anterior à última observação e rejeita ForecastRecord na série."""
    observatory, timestamps = _build_stable_observatory()

    with pytest.raises(TemporalLeakageError) as ts_exc:
        observatory.export_frontier_stability_certificate(
            certificate_id="fsc-leak-001",
            release_id="release-leak",
            issued_at=timestamps[-1] - 1,
        )
    assert ts_exc.value.reason == "certificate_issued_before_latest_observation"

    fake_forecast = ForecastRecord(
        forecast_id="fc-invalid-001",
        experiment_id="exp-f4-release-cert-001",
        dependency_root_digest=_hex64("9"),
        predicted_metric="avc_composite_index",
        predicted_value=0.78,
        confidence_interval=(0.74, 0.82),
        horizon_label="t+1",
        issued_at=timestamps[-1] + 10,
        kind=ArtifactKind.FORECAST.value,
    )
    with pytest.raises(IneligibleObservationError) as fc_exc:
        export_frontier_stability_certificate(
            [*observatory.observations, fake_forecast],  # type: ignore[list-item]
            certificate_id="fsc-forecast-001",
            release_id="release-forecast",
            issued_at=timestamps[-1] + 50,
        )
    assert fc_exc.value.reason == "forecast_not_eligible_observation"


def test_frontier_stability_certificate_marks_insufficient_observations_unstable() -> None:
    """Série com menos observações que o mínimo marca `stable_for_release=False` e bloqueia em `require_stable=True`."""
    priv_hex, pub_hex = _make_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys={pub_hex})
    manifest = _make_manifest(experiment_id="exp-f4-release-short")
    observatory = AvcViabilityObservatory(key_registry=registry)

    for idx, (ts, score) in enumerate([(1_700_001_000, 0.75), (1_700_002_000, 0.76)], start=1):
        obs = _make_observation_input(
            observation_id=f"obs-short-{idx}",
            task_id=f"task-short-{idx}",
            manifest=manifest,
            key_registry=registry,
            priv_hex=priv_hex,
            score_level=score,
            measured_at=ts,
        )
        observatory.ingest_observation(obs, now=ts + 10)

    cert = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-short-001",
        release_id="release-short",
        issued_at=1_700_002_100,
        require_stable=False,
    )
    assert cert.stable_for_release is False
    assert cert.backtest_summary is None
    assert "insufficient_eligible_observations" in cert.blocking_reasons
    assert "missing_causal_backtest" in cert.blocking_reasons
    assert verify_frontier_stability_certificate(cert, require_stable=False) == cert

    with pytest.raises(AvcObservatoryError) as exc_info:
        observatory.export_frontier_stability_certificate(
            certificate_id="fsc-short-002",
            release_id="release-short",
            issued_at=1_700_002_100,
            require_stable=True,
        )
    assert exc_info.value.reason == "frontier_stability_certificate_not_stable"


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "A" * 64,
    ],
)
def test_frontier_stability_certificate_digest_rejects_whitespace_and_uppercase(
    bad_hex64: str,
) -> None:
    """verify_frontier_stability_certificate deve rejeitar digest com whitespace interno como formato inválido."""
    observatory, timestamps = _build_stable_observatory()
    cert = observatory.export_frontier_stability_certificate(
        certificate_id="fsc-strict-hex-001",
        release_id="release-strict-hex",
        issued_at=timestamps[-1] + 10,
        require_stable=True,
    )
    tampered = replace(cert, certificate_digest=bad_hex64)
    with pytest.raises(AvcObservatoryError) as exc_info:
        verify_frontier_stability_certificate(tampered)
    assert exc_info.value.reason == "invalid_certificate_digest_format"
