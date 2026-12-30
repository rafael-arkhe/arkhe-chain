"""Testes consumidores e fail-closed para `OodTraceVector` multi-passo determinístico em `instrument.py`."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from arkhe_runtime.eval_harness import (
    COMPUTE_GATE_HOLD,
    DEFAULT_OOD_TRACE_SEEDS,
    EPISTEMIC_LABEL_CONFIRMED,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
    OOD_TRACE_VECTOR_SCHEMA_VERSION,
    EvaluatorInstrument,
    GenericHarnessPolicy,
    LongHorizonOodEpisode,
    OodEpisodeStep,
    OodTraceVector,
    OodTraceVectorError,
    generate_ood_trace_vector,
    verify_ood_trace_vector,
)
from arkhe_runtime.eval_harness.instrument import REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EvaluationOutcome,
    ExperimentManifest,
    MeasurementRecord,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    verify_measurement,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
COMMIT_SHA = "2" * 40


def _build_f1_manifest(
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
    seeds: tuple[int, ...] = DEFAULT_OOD_TRACE_SEEDS,
) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-ood-trace-vector-001",
        model=ModelIdentity(
            model_id="arkhe-candidate-ood-v1",
            model_digest=HEX_A,
            version="1.0.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("eval_harness", "generic_policy"),
            parameters={"mode": "generic"},
        ),
        dataset=DatasetIdentity(
            dataset_id="ood-multistep-trace-v1",
            dataset_digest=HEX_E,
            split="held_out_ood",
            seeds=seeds,
        ),
        environment=EnvironmentIdentity(
            runtime_digest=HEX_F,
            hardware_spec="x86_64-linux-cpu-8c-16g",
            hardware_digest=HEX_1,
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="immutable-sha256",
                rollback_policy="verified-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="executor-ood-trace-01",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-ood-01",
        ),
        evaluator=ActorIdentity(
            actor_id="evaluator-ood-trace-01",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-eval-ood-01",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe-f2-ood-trace-vector",
            protocol_version="1.0.0",
            approval_conditions=("ood_score>=0.70", "long_horizon_completion>=0.60"),
            refutation_conditions=("ood_score<0.70", "bespoke_scaffolding_used>0"),
            declared_scope="ood_multistep_deterministic_trace_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _generic_agent(observation: dict[str, Any]) -> str:
    """Agente genérico único sem ramificação por domínio ou benchmark."""
    if observation.get("needs_recovery"):
        return "stabilize_and_adapt"
    return "advance_plan"


def test_ood_multistep_trace_reproduces_deterministically() -> None:
    """Garante reprodução determinística multi-passo de `OodTraceVector` com sementes fixas ponta a ponta."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest = _build_f1_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    policy = GenericHarnessPolicy(harness_id="arkhe-generic-harness-v1", min_horizon_steps=3)
    instrument = EvaluatorInstrument(_generic_agent, _generic_agent)

    # 1. Reprodução idêntica para a mesma semente fixa
    vec_a1 = generate_ood_trace_vector(
        seed=7,
        domain="dynamic_logistics_ood",
        environment_id="env-logistics-shift-v1",
        harness_id=policy.harness_id,
        horizon_steps=5,
        in_distribution_baseline_score=0.90,
        manifest=manifest,
    )
    vec_a2 = generate_ood_trace_vector(
        seed=7,
        domain="dynamic_logistics_ood",
        environment_id="env-logistics-shift-v1",
        harness_id=policy.harness_id,
        horizon_steps=5,
        in_distribution_baseline_score=0.90,
        manifest=manifest,
    )

    assert isinstance(vec_a1, OodTraceVector)
    assert vec_a1.schema_version == OOD_TRACE_VECTOR_SCHEMA_VERSION
    assert vec_a1.epistemic_label == EPISTEMIC_LABEL_DERIVED
    assert len(vec_a1.steps) >= 3
    assert any(step.perturbed for step in vec_a1.steps)
    assert vec_a1.steps[-1].terminated is True
    assert vec_a1 == vec_a2
    assert vec_a1.trace_digest == vec_a2.trace_digest
    assert vec_a1.to_canonical_dict() == vec_a2.to_canonical_dict()

    verified_a = verify_ood_trace_vector(
        vec_a1,
        expected_seed=7,
        policy=policy,
        manifest=manifest,
        recompute_trace=True,
    )
    assert verified_a == vec_a1

    # 2. Sementes distintas produzem trajetórias e digests distintos, também reprodutíveis
    vec_b1 = instrument.generate_ood_trace_vector(
        seed=19,
        domain="dynamic_energy_grid_ood",
        environment_id="env-grid-shift-v1",
        policy=policy,
        horizon_steps=6,
        in_distribution_baseline_score=0.92,
        manifest=manifest,
    )
    vec_b2 = instrument.generate_ood_trace_vector(
        seed=19,
        domain="dynamic_energy_grid_ood",
        environment_id="env-grid-shift-v1",
        policy=policy,
        horizon_steps=6,
        in_distribution_baseline_score=0.92,
        manifest=manifest,
    )
    assert vec_b1 == vec_b2
    assert vec_b1.trace_digest != vec_a1.trace_digest
    assert [step.state_digest for step in vec_b1.steps] != [
        step.state_digest for step in vec_a1.steps
    ]

    verified_b = instrument.verify_ood_trace_vector(
        vec_b1,
        expected_seed=19,
        policy=policy,
        manifest=manifest,
        recompute_trace=True,
    )
    assert verified_b == vec_b1

    # 3. Consumo real ponta a ponta via evaluate_long_horizon_ood -> MeasurementRecord assinado
    ep_a = vec_a1.to_episode()
    ep_b = vec_b1.to_episode()
    assert isinstance(ep_a, LongHorizonOodEpisode)
    assert isinstance(ep_b, LongHorizonOodEpisode)

    measurement = instrument.evaluate_long_horizon_ood(
        manifest=manifest,
        episodes=(ep_a, ep_b),
        policy=policy,
        task_id="task-ood-multistep-trace-001",
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        min_ood_score=0.70,
        min_horizon_completion=0.60,
    )
    assert isinstance(measurement, MeasurementRecord)
    assert measurement.outcome == EvaluationOutcome.PASS
    assert measurement.metrics["episode_count"] == 2.0
    assert measurement.metrics["domain_count"] == 2.0
    assert measurement.metrics["total_steps"] == float(len(vec_a1.steps) + len(vec_b1.steps))
    assert measurement.metrics["bespoke_scaffolding_used"] == 0.0

    verified_meas = verify_measurement(
        measurement,
        manifest=manifest,
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verified_meas.measurement_id == measurement.measurement_id


def test_ood_trace_vector_rejects_single_step_and_tampering() -> None:
    """Rejeita fail-closed vetores de passo único, adulteração de digest/passos, seed divergente e CONFIRMADO."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _build_f1_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    policy = GenericHarnessPolicy(harness_id="arkhe-generic-harness-v1", min_horizon_steps=3)

    # 1. Rejeita tentativa de gerar vetor sintético de passo único (horizon_steps < 2)
    with pytest.raises(OodTraceVectorError) as exc_single:
        generate_ood_trace_vector(
            seed=7,
            domain="dynamic_logistics_ood",
            environment_id="env-single-step",
            harness_id=policy.harness_id,
            horizon_steps=1,
            manifest=manifest,
        )
    assert exc_single.value.reason == "single_step_ood_trace_rejected"
    assert exc_single.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_single.value.gate_status == COMPUTE_GATE_HOLD

    # 2. Rejeita semente não declarada no manifesto F1
    with pytest.raises(OodTraceVectorError) as exc_seed:
        generate_ood_trace_vector(
            seed=999,
            domain="dynamic_logistics_ood",
            environment_id="env-logistics-shift-v1",
            harness_id=policy.harness_id,
            horizon_steps=4,
            manifest=manifest,
        )
    assert exc_seed.value.reason == "undeclared_manifest_seed"

    valid = generate_ood_trace_vector(
        seed=7,
        domain="dynamic_logistics_ood",
        environment_id="env-logistics-shift-v1",
        harness_id=policy.harness_id,
        horizon_steps=5,
        manifest=manifest,
    )

    # 3. Rejeita adulteração de trace_digest
    tampered_digest = replace(valid, trace_digest="0" * 64)
    with pytest.raises(OodTraceVectorError) as exc_digest:
        verify_ood_trace_vector(tampered_digest, policy=policy, manifest=manifest)
    assert exc_digest.value.reason == "trace_digest_mismatch"

    # 4. Rejeita adulteração de recompensa mesmo se o digest for recalculado (falha na reprodução determinística)
    tampered_step = OodEpisodeStep(
        step_index=valid.steps[0].step_index,
        state_digest=valid.steps[0].state_digest,
        action=valid.steps[0].action,
        reward=0.11,
        perturbed=valid.steps[0].perturbed,
        recovered=valid.steps[0].recovered,
        terminated=valid.steps[0].terminated,
        goal_reached=valid.steps[0].goal_reached,
    )
    tampered_steps_vec = replace(valid, steps=(tampered_step, *valid.steps[1:]))
    recomputed_tampered = replace(
        tampered_steps_vec,
        trace_digest=tampered_steps_vec.compute_trace_digest(),
    )
    with pytest.raises(OodTraceVectorError) as exc_repro:
        verify_ood_trace_vector(
            recomputed_tampered,
            expected_seed=7,
            policy=policy,
            manifest=manifest,
            recompute_trace=True,
        )
    assert exc_repro.value.reason == "ood_trace_reproduction_mismatch"

    # 5. Rejeita divergência de expected_seed
    with pytest.raises(OodTraceVectorError) as exc_expected_seed:
        verify_ood_trace_vector(valid, expected_seed=19, policy=policy, manifest=manifest)
    assert exc_expected_seed.value.reason == "seed_mismatch"

    # 6. Rejeita auto-relato epistêmico CONFIRMADO (disciplina τ)
    forged_confirmed = replace(valid, epistemic_label=EPISTEMIC_LABEL_CONFIRMED)
    with pytest.raises(OodTraceVectorError) as exc_confirmed:
        verify_ood_trace_vector(forged_confirmed, policy=policy, manifest=manifest)
    assert exc_confirmed.value.reason == REASON_UNVERIFIED_CONFIRMED_SELF_REPORT
    assert exc_confirmed.value.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert exc_confirmed.value.gate_status == COMPUTE_GATE_HOLD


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
def test_instrument_hex64_validators_reject_whitespace_and_uppercase(bad_hex64: str) -> None:
    """Validadores _require_hex64 e _require_ood_hex64 devem rejeitar whitespace interno e maiúsculas."""
    from arkhe_runtime.eval_harness.instrument import (
        ComputeLedgerAuditError,
        OodTraceVectorError,
        _require_hex64,
        _require_ood_hex64,
    )

    with pytest.raises(ComputeLedgerAuditError):
        _require_hex64(bad_hex64, "digest")

    with pytest.raises(OodTraceVectorError):
        _require_ood_hex64(bad_hex64, "digest")


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa\t" + ("0" * 60) + "bb",
        "0x" + ("a" * 62),
    ],
)
def test_instrument_hex_validators_reject_whitespace_and_prefix_bypass(bad_hex: str) -> None:
    """Fail-closed: _require_hex64 e _require_ood_hex64 rejeitam whitespace interno e prefixo 0x."""
    from arkhe_runtime.eval_harness.instrument import (
        ComputeLedgerAuditError,
        OodTraceVectorError,
        _require_hex64,
        _require_ood_hex64,
    )

    assert _require_hex64("a" * 64, "manifest_digest") == "a" * 64
    assert _require_ood_hex64("b" * 64, "trace_digest") == "b" * 64

    with pytest.raises(ComputeLedgerAuditError) as exc_ledger:
        _require_hex64(bad_hex, "manifest_digest")
    assert exc_ledger.value.reason == "invalid_manifest_digest"

    with pytest.raises(OodTraceVectorError) as exc_ood:
        _require_ood_hex64(bad_hex, "trace_digest")
    assert exc_ood.value.reason == "invalid_trace_digest"
