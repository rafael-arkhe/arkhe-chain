"""Testes consumidores fail-closed para o perfil imutável HumanoidEnvelopePrereg."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace

import pytest
from arkhe_runtime.experiment_contract import (
    DEFAULT_HUMANOID_ENVELOPE_PREREG,
    HUMANOID_AAE_P99_MAX_US,
    HUMANOID_CONTROL_LOOP_MAX_MS,
    HUMANOID_PERCEPTION_MAX_MS,
    HUMANOID_PERCEPTION_MIN_MS,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentContractError,
    ExperimentManifest,
    HumanoidEnvelopePrereg,
    ModelIdentity,
    OperationalLimits,
    PosthocMetricRedefinitionError,
    PromptConfigIdentity,
    verify_humanoid_envelope_prereg,
)
from arkhe_runtime.perception import CONTROL_LOOP_BUDGET_US


def _hex64(ch: str) -> str:
    return ch * 64


def _make_humanoid_manifest(
    *,
    humanoid_envelope_prereg: HumanoidEnvelopePrereg | None = DEFAULT_HUMANOID_ENVELOPE_PREREG,
    experiment_id: str = "exp-humanoid-envelope-prereg-001",
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id=experiment_id,
        model=ModelIdentity(
            model_id="arkhe-humanoid-rt-v1",
            model_digest=_hex64("1"),
            version="1.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="a" * 40,
            code_digest=_hex64("2"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("3"),
            config_digest=_hex64("4"),
            tools=("ekf_1khz", "async_vision", "aae_broker"),
            parameters={"control_rate_hz": 1000},
        ),
        dataset=DatasetIdentity(
            dataset_id="humanoid-hil-bench-v1",
            dataset_digest=_hex64("5"),
            split="held_out",
            seeds=(11, 23, 37),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("6"),
            hardware_spec="stm32h7-orin-ethercat-ring",
            hardware_digest=_hex64("7"),
            limits=OperationalLimits(
                max_budget_usd=0.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="mandatory_pre_actuation",
                rollback_policy="active_stop_then_deenergize",
                authorization_scope=("humanoid_hil_eval",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="exec-humanoid-controller",
            role="executor",
            version="1.0",
            credential_id="cred-exec-humanoid",
            process_id="proc-exec-humanoid",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-humanoid-independent",
            role="evaluator",
            version="1.0",
            credential_id="cred-eval-humanoid",
            process_id="proc-eval-humanoid",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe.humanoid.envelope.v1",
            protocol_version="1.0",
            approval_conditions=(
                "control_loop_1khz_le_1ms",
                "perception_async_14_25ms",
                "aae_p99_le_100us",
            ),
            refutation_conditions=(
                "control_loop_exceeds_1ms",
                "perception_outside_14_25ms",
                "aae_p99_exceeds_100us",
            ),
            declared_scope="bounded_humanoid_realtime_envelope",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_700_000_000,
        humanoid_envelope_prereg=humanoid_envelope_prereg,
    )


def test_rejects_relaxed_humanoid_latency_budget_post_prereg() -> None:
    """Teste consumidor obrigatório: rejeita qualquer relaxamento post hoc com PosthocMetricRedefinitionError."""
    # 1. Tentativa de relaxar acima dos tetos normativos absolutos (> 1.0 ms controle, > 25.0 ms percepção,
    #    < 14.0 ms piso de percepção ou > 100.0 us AAE-6).
    with pytest.raises(PosthocMetricRedefinitionError) as ctrl_norm_err:
        _make_humanoid_manifest(
            humanoid_envelope_prereg=HumanoidEnvelopePrereg(control_loop_max_ms=1.05)
        ).validate()
    assert ctrl_norm_err.value.reason == "humanoid_control_loop_budget_relaxed"

    with pytest.raises(PosthocMetricRedefinitionError) as perc_max_norm_err:
        _make_humanoid_manifest(
            humanoid_envelope_prereg=HumanoidEnvelopePrereg(perception_max_ms=25.1)
        ).validate()
    assert perc_max_norm_err.value.reason == "humanoid_perception_max_budget_relaxed"

    with pytest.raises(PosthocMetricRedefinitionError) as perc_min_norm_err:
        _make_humanoid_manifest(
            humanoid_envelope_prereg=HumanoidEnvelopePrereg(perception_min_ms=13.5)
        ).validate()
    assert perc_min_norm_err.value.reason == "humanoid_perception_min_budget_relaxed"

    with pytest.raises(PosthocMetricRedefinitionError) as aae_norm_err:
        _make_humanoid_manifest(
            humanoid_envelope_prereg=HumanoidEnvelopePrereg(aae_p99_max_us=100.5)
        ).validate()
    assert aae_norm_err.value.reason == "humanoid_aae_p99_budget_relaxed"

    # 2. Tentativa de relaxamento post hoc em relação a um perfil mais restritivo já pré-registrado.
    strict_envelope = HumanoidEnvelopePrereg(
        control_loop_max_ms=0.80,
        perception_min_ms=15.0,
        perception_max_ms=22.0,
        aae_p99_max_us=80.0,
    )
    manifest = _make_humanoid_manifest(humanoid_envelope_prereg=strict_envelope)
    locked_digest = manifest.artifact_digest()

    # Verificação nominal com o mesmo envelope e digest congelado passa.
    verified = verify_humanoid_envelope_prereg(
        manifest,
        candidate_envelope=strict_envelope,
        expected_manifest_digest=locked_digest,
        observed_control_loop_ms=0.75,
        observed_perception_ms=18.5,
        observed_aae_p99_us=72.0,
    )
    assert verified == strict_envelope

    # Relaxar control_loop_max_ms após o pré-registro (mesmo <= 1.0 ms) falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as posthoc_ctrl:
        verify_humanoid_envelope_prereg(
            manifest,
            candidate_envelope=replace(strict_envelope, control_loop_max_ms=0.95),
            expected_manifest_digest=locked_digest,
        )
    assert posthoc_ctrl.value.reason == "posthoc_humanoid_control_loop_relaxed"

    # Relaxar perception_max_ms após o pré-registro (mesmo <= 25.0 ms) falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as posthoc_perc_max:
        verify_humanoid_envelope_prereg(
            manifest,
            candidate_envelope=replace(strict_envelope, perception_max_ms=24.0),
            expected_manifest_digest=locked_digest,
        )
    assert posthoc_perc_max.value.reason == "posthoc_humanoid_perception_window_relaxed"

    # Relaxar perception_min_ms após o pré-registro falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as posthoc_perc_min:
        verify_humanoid_envelope_prereg(
            manifest,
            candidate_envelope=replace(strict_envelope, perception_min_ms=14.0),
            expected_manifest_digest=locked_digest,
        )
    assert posthoc_perc_min.value.reason == "posthoc_humanoid_perception_window_relaxed"

    # Relaxar aae_p99_max_us após o pré-registro falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as posthoc_aae:
        verify_humanoid_envelope_prereg(
            manifest,
            candidate_envelope=replace(strict_envelope, aae_p99_max_us=95.0),
            expected_manifest_digest=locked_digest,
        )
    assert posthoc_aae.value.reason == "posthoc_humanoid_aae_p99_relaxed"


def test_humanoid_envelope_bound_to_manifest_canonical_hash_and_immutable() -> None:
    """Alterar HumanoidEnvelopePrereg altera o hash canônico do manifesto e falha se digest divergir."""
    manifest_default = _make_humanoid_manifest(
        humanoid_envelope_prereg=DEFAULT_HUMANOID_ENVELOPE_PREREG
    )
    manifest_tighter = _make_humanoid_manifest(
        humanoid_envelope_prereg=HumanoidEnvelopePrereg(control_loop_max_ms=0.75)
    )
    manifest_none = _make_humanoid_manifest(humanoid_envelope_prereg=None)

    assert manifest_default.experiment_hash() != manifest_tighter.experiment_hash()
    assert manifest_default.artifact_digest() != manifest_none.artifact_digest()
    assert "humanoid_envelope_prereg" not in manifest_none.to_canonical_dict()
    assert (
        manifest_default.to_canonical_dict()["humanoid_envelope_prereg_digest"]
        == DEFAULT_HUMANOID_ENVELOPE_PREREG.canonical_digest()
    )

    # Tentar apresentar manifesto alterado contra o digest canônico pré-registrado falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as digest_err:
        verify_humanoid_envelope_prereg(
            manifest_default,
            expected_manifest_digest=manifest_tighter.artifact_digest(),
        )
    assert digest_err.value.reason == "humanoid_manifest_digest_mismatch"

    # Instância congelada impede mutação in-place.
    with pytest.raises(FrozenInstanceError):
        DEFAULT_HUMANOID_ENVELOPE_PREREG.control_loop_max_ms = 2.0  # type: ignore[misc]


def test_refutation_criteria_and_missing_or_invalid_envelope_fail_closed() -> None:
    """Violações dos critérios explícitos de refutação e perfis ausentes/inválidos falham fechado."""
    manifest = _make_humanoid_manifest(humanoid_envelope_prereg=DEFAULT_HUMANOID_ENVELOPE_PREREG)

    # Medições na borda exata do envelope são admitidas.
    verify_humanoid_envelope_prereg(
        manifest,
        observed_control_loop_ms=HUMANOID_CONTROL_LOOP_MAX_MS,
        observed_perception_ms=HUMANOID_PERCEPTION_MIN_MS,
        observed_aae_p99_us=HUMANOID_AAE_P99_MAX_US,
    )
    verify_humanoid_envelope_prereg(
        manifest,
        observed_control_loop_ms=0.99,
        observed_perception_ms=HUMANOID_PERCEPTION_MAX_MS,
        observed_aae_p99_us=50.0,
    )

    # Violação de loop de controle 1 kHz (> 1.0 ms).
    with pytest.raises(PosthocMetricRedefinitionError) as ctrl_refute:
        verify_humanoid_envelope_prereg(manifest, observed_control_loop_ms=1.001)
    assert ctrl_refute.value.reason == "humanoid_control_loop_refutation_triggered"

    # Violação de percepção assíncrona (> 25.0 ms ou < 14.0 ms).
    with pytest.raises(PosthocMetricRedefinitionError) as perc_high_refute:
        verify_humanoid_envelope_prereg(manifest, observed_perception_ms=25.01)
    assert perc_high_refute.value.reason == "humanoid_perception_window_refutation_triggered"

    with pytest.raises(PosthocMetricRedefinitionError) as perc_low_refute:
        verify_humanoid_envelope_prereg(manifest, observed_perception_ms=13.99)
    assert perc_low_refute.value.reason == "humanoid_perception_window_refutation_triggered"

    # Violação de AAE-6 (> 100.0 us p99).
    with pytest.raises(PosthocMetricRedefinitionError) as aae_refute:
        verify_humanoid_envelope_prereg(manifest, observed_aae_p99_us=100.1)
    assert aae_refute.value.reason == "humanoid_aae_p99_refutation_triggered"

    # Manifesto sem HumanoidEnvelopePrereg falha fechado.
    with pytest.raises(PosthocMetricRedefinitionError) as missing_err:
        verify_humanoid_envelope_prereg(_make_humanoid_manifest(humanoid_envelope_prereg=None))
    assert missing_err.value.reason == "missing_humanoid_envelope_prereg"

    # Janela de percepção invertida ou valores não finitos falham fechado.
    with pytest.raises(ExperimentContractError) as inverted_err:
        HumanoidEnvelopePrereg(perception_min_ms=22.0, perception_max_ms=18.0).validate()
    assert inverted_err.value.reason == "invalid_humanoid_perception_window"

    with pytest.raises(ExperimentContractError):
        HumanoidEnvelopePrereg(control_loop_max_ms=float("nan")).validate()

    with pytest.raises(ExperimentContractError):
        HumanoidEnvelopePrereg(aae_p99_max_us=0.0).validate()


def test_perception_harness_reads_control_loop_budget_from_humanoid_envelope_prereg() -> None:
    """Garante delete-first: perception.CONTROL_LOOP_BUDGET_US deriva diretamente de HumanoidEnvelopePrereg."""
    assert CONTROL_LOOP_BUDGET_US == DEFAULT_HUMANOID_ENVELOPE_PREREG.control_loop_max_us
    assert CONTROL_LOOP_BUDGET_US == 1000.0
