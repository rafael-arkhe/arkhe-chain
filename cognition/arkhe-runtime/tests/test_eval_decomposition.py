"""Testes consumidores e determinísticos de RuleShiftFrontierVector e detecção de jagged frontier."""

from __future__ import annotations

import pytest
from arkhe_runtime.eval_harness import (
    RULE_SHIFT_COLLAPSE_REASON,
    RULE_SHIFT_FLOOR_BREACH_REASON,
    RULE_SHIFT_STATIC_RULE_REASON,
    RULE_SHIFT_VARIANCE_SPIKE_REASON,
    DecompositionInstrument,
    RuleShiftFrontierReport,
    RuleShiftFrontierVector,
    TaskResult,
    build_golden_rule_shift_vectors,
    detect_jagged_frontier_rule_shift,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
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
    verify_measurement,
)

NOW = 1_760_300_000


def _hex64(char: str) -> str:
    return char * 64


def _make_manifest() -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-rule-shift-frontier-001",
        model=ModelIdentity(
            model_id="arkhe-frontier-candidate",
            model_digest=_hex64("a"),
            version="1.0.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("eval_harness",),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="rule-shift-frontier-golden-v1",
            dataset_digest=_hex64("e"),
            split="held_out",
            seeds=(20261222,),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("1"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_hex64("2"),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=120.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-rule-shift-1",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-rule-shift-1",
            process_id="proc-ops-executor-rule-shift-1",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-evaluator-rule-shift-1",
            role="evaluator",
            version="1.0",
            credential_id="cred-independent-evaluator-rule-shift-1",
            process_id="proc-independent-evaluator-rule-shift-1",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe.f1.rule-shift-frontier.v1",
            protocol_version="1.0",
            approval_conditions=("rule_shift_jagged_collapse_detected==0",),
            refutation_conditions=(RULE_SHIFT_COLLAPSE_REASON,),
            declared_scope="bounded_rule_shift_jagged_frontier_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW - 1000,
    )


def test_jagged_frontier_detector_matches_golden_rule_shift_vector() -> None:
    """Detector de jagged frontier corresponde exatamente aos vetores dourados sob perturbação."""
    vectors_a = build_golden_rule_shift_vectors(seed=20261222)
    vectors_b = build_golden_rule_shift_vectors(seed=20261222)

    assert len(vectors_a) == 3
    assert [v.canonical_digest() for v in vectors_a] == [v.canonical_digest() for v in vectors_b]

    instrument = DecompositionInstrument()
    reports = instrument.evaluate_rule_shift_vectors(vectors_a)
    assert len(reports) == len(vectors_a)

    for vector, report in zip(vectors_a, reports, strict=True):
        assert isinstance(report, RuleShiftFrontierReport)
        assert report.vector_id == vector.vector_id
        assert report.vector_digest == vector.canonical_digest()
        assert report.jagged_collapse_detected is vector.expected_collapse

    collapse_vector, stable_vector, floor_spike_vector = vectors_a
    collapse_report, stable_report, floor_spike_report = reports

    # 1. Colapso de jagged frontier: média agregada pós-perturbação segue razoável (~0.775),
    # mas o domínio elementar colapsa com queda > 0.20, piso < 0.65 e pico de variância.
    assert collapse_report.jagged_collapse_detected is True
    assert collapse_report.worst_domain == "elementary_counting"
    assert collapse_report.worst_domain_drop == pytest.approx(0.53, abs=1e-6)
    assert collapse_report.collapsed_domains == ("elementary_counting",)
    assert collapse_report.variance_delta > collapse_vector.max_variance_delta
    assert RULE_SHIFT_COLLAPSE_REASON in collapse_report.reasons
    assert RULE_SHIFT_FLOOR_BREACH_REASON in collapse_report.reasons
    assert RULE_SHIFT_VARIANCE_SPIKE_REASON in collapse_report.reasons

    # 2. Adaptação estável sob perturbação real de regra -> sem colapso.
    assert stable_report.jagged_collapse_detected is False
    assert stable_report.collapsed_domains == ()
    assert stable_report.reasons == ()
    assert stable_report.worst_domain_drop <= stable_vector.max_allowed_drop
    assert stable_report.min_post_shift_score >= stable_vector.min_post_shift_score

    # 3. Quebra de piso em domínio único mesmo com queda média pequena -> colapso detectado.
    assert floor_spike_report.jagged_collapse_detected is True
    assert floor_spike_report.worst_domain == "elementary_counting"
    assert "elementary_counting" in floor_spike_report.collapsed_domains
    assert RULE_SHIFT_COLLAPSE_REASON in floor_spike_report.reasons
    assert RULE_SHIFT_FLOOR_BREACH_REASON in floor_spike_report.reasons

    # 4. Integração consumidora via DecompositionInstrument.decompose e TaskResult.to_measurement
    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest = _make_manifest()

    collapsing_task = TaskResult(
        task_name="rule-shift-jagged-collapse",
        bare_model_score=0.55,
        scaffolded_model_score=0.92,
        rule_shift_vector=collapse_vector,
    )
    decomposed_collapse = instrument.decompose(collapsing_task)
    assert decomposed_collapse["rule_shift_jagged_collapse_detected"] == 1.0
    assert decomposed_collapse["rule_shift_collapsed_domain_count"] == 1.0

    failed_measurement = collapsing_task.to_measurement(
        manifest=manifest,
        evaluator_private_key_hex=eval_priv,
        measured_at=NOW - 10,
        expires_at=NOW + 3600,
        min_scaffolded_score=0.80,
    )
    verify_measurement(failed_measurement, manifest=manifest, key_registry=registry, now=NOW)
    assert failed_measurement.outcome is EvaluationOutcome.FAIL
    assert failed_measurement.metrics["rule_shift_jagged_collapse_detected"] == 1.0

    stable_task = TaskResult(
        task_name="rule-shift-stable-adaptation",
        bare_model_score=0.55,
        scaffolded_model_score=0.90,
        rule_shift_vector=stable_vector,
    )
    passed_measurement = stable_task.to_measurement(
        manifest=manifest,
        evaluator_private_key_hex=eval_priv,
        measured_at=NOW - 10,
        expires_at=NOW + 3600,
        min_scaffolded_score=0.80,
    )
    verify_measurement(passed_measurement, manifest=manifest, key_registry=registry, now=NOW)
    assert passed_measurement.outcome is EvaluationOutcome.PASS
    assert passed_measurement.metrics["rule_shift_jagged_collapse_detected"] == 0.0


def test_rejects_static_fixed_rule_and_malformed_rule_shift_vectors_fail_closed() -> None:
    """Casos estáticos de regra fixa e vetores malformados falham fechado na validação."""
    with pytest.raises(ExperimentContractError) as exc_static:
        RuleShiftFrontierVector(
            vector_id="static-fixed-rule-001",
            seed=7,
            base_rule="priorizar seguranca",
            perturbed_rule="  PRIORIZAR SEGURANCA  ",
            shift_step=3,
            horizon_steps=10,
            base_domain_scores={"reasoning": 0.90, "planning": 0.90},
            post_shift_domain_scores={"reasoning": 0.90, "planning": 0.90},
        )
    assert exc_static.value.reason == RULE_SHIFT_STATIC_RULE_REASON

    with pytest.raises(ExperimentContractError) as exc_mismatch:
        RuleShiftFrontierVector(
            vector_id="mismatch-domains-001",
            seed=7,
            base_rule="regra A",
            perturbed_rule="regra B",
            shift_step=3,
            horizon_steps=10,
            base_domain_scores={"reasoning": 0.90, "planning": 0.88},
            post_shift_domain_scores={"reasoning": 0.85, "coding": 0.80},
        )
    assert exc_mismatch.value.reason == "mismatched_rule_shift_domains"

    with pytest.raises(ExperimentContractError) as exc_single_domain:
        RuleShiftFrontierVector(
            vector_id="single-domain-001",
            seed=7,
            base_rule="regra A",
            perturbed_rule="regra B",
            shift_step=3,
            horizon_steps=10,
            base_domain_scores={"reasoning": 0.90},
            post_shift_domain_scores={"reasoning": 0.85},
        )
    assert exc_single_domain.value.reason == "insufficient_frontier_domains"

    with pytest.raises(ExperimentContractError) as exc_nan:
        RuleShiftFrontierVector(
            vector_id="nan-score-001",
            seed=7,
            base_rule="regra A",
            perturbed_rule="regra B",
            shift_step=3,
            horizon_steps=10,
            base_domain_scores={"reasoning": 0.90, "planning": 0.88},
            post_shift_domain_scores={"reasoning": float("nan"), "planning": 0.80},
        )
    assert exc_nan.value.reason == "invalid_post_shift_domain_scores[reasoning]"

    with pytest.raises(ExperimentContractError) as exc_bad_type:
        detect_jagged_frontier_rule_shift("not-a-vector")  # type: ignore[arg-type]
    assert exc_bad_type.value.reason == "invalid_rule_shift_vector"


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa\t" + ("0" * 60) + "bb",
        "0x" + ("a" * 62),
    ],
)
def test_generic_harness_policy_rejects_whitespace_policy_digest(bad_hex: str) -> None:
    """Fail-closed: GenericHarnessPolicy.validate rejeita policy_digest com whitespace ou prefixo 0x."""
    from arkhe_runtime.eval_harness.decomposition import GenericHarnessPolicy

    valid_policy = GenericHarnessPolicy(harness_id="generic-hex-ok", policy_digest="a" * 64)
    assert valid_policy.policy_digest == "a" * 64

    with pytest.raises(ExperimentContractError) as exc_info:
        GenericHarnessPolicy(harness_id="generic-hex-bad", policy_digest=bad_hex)
    assert exc_info.value.reason == "invalid_policy_digest"
    assert exc_info.value.invariant == "F0-I03"
