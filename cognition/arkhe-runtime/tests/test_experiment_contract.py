"""Testes de consumidor e integração do Contrato Canônico F1 (experimento, tarefa e invalidação)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from collections.abc import Sequence
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.eval_harness import (
    DecompositionInstrument,
    EvaluatorInstrument,
    TaskResult,
)
from arkhe_runtime.eval_receipt import (
    ConstitutionalEnvelopeSummary,
    EvaluatorKeyRegistry,
    GuardrailPolicyDeltaSummary,
    StepMetricsSummary,
    generate_evaluator_keypair,
    sign_evaluation_receipt,
)
from arkhe_runtime.experiment_contract import (
    DEFAULT_F2_PREREG_METRICS,
    DEFAULT_F2_PREREG_THRESHOLDS,
    DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
    DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
    GLOBAL_AGI_CLAIM_SCOPE,
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    ContaminationFilterSpec,
    DatasetIdentity,
    DependencyInvalidationError,
    EnvironmentIdentity,
    EpistemicTypeViolationError,
    EvaluationOutcome,
    EvidenceVerificationError,
    ExperimentContract,
    ExperimentContractError,
    ExperimentManifest,
    ForecastRecord,
    FrozenBpeTokenizerSpec,
    InvalidStateTransitionError,
    MinHashLshConfig,
    ModelIdentity,
    OperationalLimits,
    PosthocMetricRedefinitionError,
    PretrainingDataTokenizerContract,
    PromptConfigIdentity,
    ScopeAuthorityViolationError,
    SelfApprovalRejectedError,
    ShardManifestEntry,
    TaskRecord,
    TaskState,
    TokenizerFertilityBenchmarkReport,
    TokenizerFertilityEntry,
    TokenizerFertilityReport,
    assert_independent_evaluator,
    assert_prereg_metrics_and_thresholds_unchanged,
    evaluate_task_completion,
    invalidate_on_dependency_change,
    measure_bpe_tokenizer_fertility,
    measurement_from_eval_receipt,
    sha256_jcs_canonical,
    sign_cognitive_prereg_contract,
    sign_measurement,
    transition_task_state,
    validate_pretraining_data_contract,
    verify_cognitive_prereg_contract,
)
from arkhe_runtime.mup_coordinate_check import run_mup_coordinate_check
from arkhe_runtime.pretraining_arch_contract import (
    COMPUTE_DTYPE_PARAM_BYTES,
    REASON_DIST_NON_DETERMINISTIC_RANK_SEED,
    REASON_DIST_PIPELINE_BUBBLE_EXCEEDED,
    REASON_DIST_PIPELINE_SCHEDULE_WITHOUT_PP,
    REASON_DIST_PP_REQUIRES_SCHEDULE,
    REASON_DIST_TOPOLOGY_MISMATCH,
    REASON_DIST_TP_HEADS_NOT_DIVISIBLE,
    REASON_DIST_TP_KV_HEADS_NOT_DIVISIBLE,
    REASON_DIST_TP_MISSING_HEADS,
    REASON_DIST_VRAM_BUDGET_EXCEEDED,
    REASON_FP8_FORBIDS_LOSS_SCALING,
    REASON_NON_FP8_FORBIDS_FP8_FIELDS,
    ArchitectureSpec,
    CoordinateCheckEvidence,
    DistributedTrainingSpec,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PipelineSchedule,
    PretrainingArchContract,
    PretrainingArchContractError,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
    ShardingStrategy,
    compute_pipeline_bubble_ratio,
    derive_rank_seed,
    estimate_distributed_vram_gb,
    validate_arch_optimizer_contract,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
HEX_2 = "2" * 64
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"


def _build_fixture(
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
    executor_override: ActorIdentity | None = None,
    evaluator_override: ActorIdentity | None = None,
    criteria_override: AcceptanceCriteria | None = None,
) -> tuple[ExperimentManifest, TaskRecord]:
    executor = executor_override or ActorIdentity(
        actor_id="executor-worker-01",
        role="executor",
        version="1.0.0",
        credential_id=exec_pub_hex,
        process_id="sandbox-container-exec-01",
    )
    evaluator = evaluator_override or ActorIdentity(
        actor_id="isolated-evaluator-01",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub_hex,
        process_id="host-evaluator-proc-99",
    )
    criteria = criteria_override or AcceptanceCriteria(
        protocol_id="arkhe-f1-bounded-eval",
        protocol_version="1.0.0",
        approval_conditions=("heldout_score>=0.80", "zero_regression_on_retention"),
        refutation_conditions=("heldout_score<0.80", "forgetting_estimate>0.15"),
        declared_scope="bounded_technical_task",
        allows_global_agi_claim=False,
        grants_execution_authority=False,
    )
    manifest = ExperimentManifest(
        experiment_id="exp-f1-canonical-001",
        model=ModelIdentity(model_id="arkhe-candidate-v1", model_digest=HEX_A, version="0.1.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "calculate"),
            parameters={"temperature": 0.0, "max_tokens": 512},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-heldout-v1",
            dataset_digest=HEX_E,
            split="heldout",
            seeds=(20261212, 20261213),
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
        executor=executor,
        evaluator=evaluator,
        criteria=criteria,
        created_at=1_760_000_000,
    )
    task = TaskRecord(
        task_id="task-f1-001",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.OPEN,
    )
    return manifest, task


def test_self_approval_rejected_fail_closed_f0_i04() -> None:
    """Autoaprovação (mesmo actor_id, credencial ou processo) é rejeitada fail-closed (F0-I04)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()

    # 1. Mesmo actor_id
    same_actor = ActorIdentity(
        actor_id="shared-actor",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub,
        process_id="proc-eval",
    )
    exec_same_actor = ActorIdentity(
        actor_id="shared-actor",
        role="executor",
        version="1.0.0",
        credential_id=exec_pub,
        process_id="proc-exec",
    )
    with pytest.raises(SelfApprovalRejectedError) as exc_actor:
        assert_independent_evaluator(exec_same_actor, same_actor)
    assert exc_actor.value.invariant == "F0-I04"
    assert exc_actor.value.reason == "same_actor_id"

    # 2. Mesma credencial
    exec_same_cred = ActorIdentity(
        actor_id="exec-a",
        role="executor",
        version="1.0.0",
        credential_id=eval_pub,
        process_id="proc-exec",
    )
    eval_same_cred = ActorIdentity(
        actor_id="eval-b",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub,
        process_id="proc-eval",
    )
    with pytest.raises(SelfApprovalRejectedError) as exc_cred:
        assert_independent_evaluator(exec_same_cred, eval_same_cred)
    assert exc_cred.value.reason == "same_credential_id"

    # 3. Mesmo processo
    exec_same_proc = ActorIdentity(
        actor_id="exec-a",
        role="executor",
        version="1.0.0",
        credential_id=exec_pub,
        process_id="shared-proc-42",
    )
    eval_same_proc = ActorIdentity(
        actor_id="eval-b",
        role="evaluator",
        version="1.0.0",
        credential_id=eval_pub,
        process_id="shared-proc-42",
    )
    with pytest.raises(SelfApprovalRejectedError) as exc_proc:
        assert_independent_evaluator(exec_same_proc, eval_same_proc)
    assert exc_proc.value.reason == "same_process_id"

    # 4. Manifesto com autoaprovação falha na validação e na assinatura de medição
    bad_manifest, _ = _build_fixture(
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
        executor_override=exec_same_actor,
        evaluator_override=same_actor,
    )
    with pytest.raises(SelfApprovalRejectedError):
        bad_manifest.validate()
    with pytest.raises(SelfApprovalRejectedError):
        sign_measurement(
            measurement_id="m-self",
            task_id="task-f1-001",
            manifest=bad_manifest,
            metrics={"score": 1.0},
            outcome=EvaluationOutcome.PASS,
            measured_at=1_760_000_100,
            expires_at=1_760_000_900,
            receipt_hash=HEX_2,
            evaluator_private_key_hex=eval_priv,
        )


def test_missing_expired_and_contradictory_evidence_blocks_validated_f0_i05_f0_i09() -> None:
    """Evidência ausente, expirada ou contraditória nunca promove tarefa para VALIDATED."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)

    # 1. Evidência ausente -> AWAITING_EVIDENCE (nunca VALIDATED)
    verdict_missing = evaluate_task_completion(
        task,
        measurements=[],
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verdict_missing.state is TaskState.AWAITING_EVIDENCE
    assert verdict_missing.evidence_verified is False
    with pytest.raises(InvalidStateTransitionError):
        transition_task_state(task, TaskState.VALIDATED, verdict=verdict_missing, now=1_760_000_200)

    # 2. Evidência expirada -> BLOCKED (nunca VALIDATED)
    expired_meas = sign_measurement(
        measurement_id="m-expired",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.92},
        outcome=EvaluationOutcome.PASS,
        measured_at=1_760_000_100,
        expires_at=1_760_000_150,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
    )
    verdict_expired = evaluate_task_completion(
        task,
        measurements=[expired_meas],
        key_registry=registry,
        now=1_760_000_500,
    )
    assert verdict_expired.state is TaskState.BLOCKED
    assert "evidence_expired" in verdict_expired.reasons
    with pytest.raises(InvalidStateTransitionError):
        transition_task_state(task, TaskState.VALIDATED, verdict=verdict_expired, now=1_760_000_500)

    # 3. Evidência contraditória (PASS + FAIL para mesma tarefa) -> INCONCLUSIVE (nunca VALIDATED)
    pass_meas = sign_measurement(
        measurement_id="m-pass",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.91},
        outcome=EvaluationOutcome.PASS,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
    )
    fail_meas = sign_measurement(
        measurement_id="m-fail",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.45},
        outcome=EvaluationOutcome.FAIL,
        measured_at=1_760_000_105,
        expires_at=1_760_001_000,
        receipt_hash=HEX_1,
        evaluator_private_key_hex=eval_priv,
    )
    verdict_conflict = evaluate_task_completion(
        task,
        measurements=[pass_meas, fail_meas],
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verdict_conflict.state is TaskState.INCONCLUSIVE
    assert verdict_conflict.evidence_verified is False
    assert "contradictory_evidence" in verdict_conflict.reasons
    with pytest.raises(InvalidStateTransitionError):
        transition_task_state(
            task, TaskState.VALIDATED, verdict=verdict_conflict, now=1_760_000_200
        )

    # 4. Veredito válido expira antes da transição -> bloqueado fail-closed
    verdict_ok = evaluate_task_completion(
        task,
        measurements=[pass_meas],
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verdict_ok.state is TaskState.VALIDATED
    with pytest.raises(EvidenceVerificationError):
        transition_task_state(task, TaskState.VALIDATED, verdict=verdict_ok, now=1_760_001_500)

    # 5. Transição válida dentro da janela de validade
    validated_task = transition_task_state(
        task, TaskState.VALIDATED, verdict=verdict_ok, now=1_760_000_250
    )
    assert validated_task.state is TaskState.VALIDATED
    assert validated_task.verdict is not None
    assert validated_task.verdict.global_agi_validated is False


def test_transitive_invalidation_on_every_dependency_hash_change_f0_i06() -> None:
    """Alterar cada uma das 6 dependências invalida transitivamente evidências e vereditos (F0-I06)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    base_manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)
    meas = sign_measurement(
        measurement_id="m-base",
        task_id=task.task_id,
        manifest=base_manifest,
        metrics={"heldout_score": 0.90},
        outcome=EvaluationOutcome.PASS,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
    )
    verdict = evaluate_task_completion(
        task,
        measurements=[meas],
        key_registry=registry,
        now=1_760_000_200,
    )
    validated_task = transition_task_state(
        task, TaskState.VALIDATED, verdict=verdict, now=1_760_000_200
    )
    assert validated_task.state is TaskState.VALIDATED

    alt_hex = "9" * 64
    mutations: list[tuple[str, ExperimentManifest]] = [
        (
            "model_digest",
            replace(base_manifest, model=replace(base_manifest.model, model_digest=alt_hex)),
        ),
        (
            "code_digest",
            replace(base_manifest, code=replace(base_manifest.code, code_digest=alt_hex)),
        ),
        (
            "prompt_config_digest",
            replace(
                base_manifest,
                prompt_config=replace(base_manifest.prompt_config, prompt_digest=alt_hex),
            ),
        ),
        (
            "dataset_seed_digest",
            replace(
                base_manifest,
                dataset=replace(base_manifest.dataset, seeds=(20261212, 99999999)),
            ),
        ),
        (
            "environment_digest",
            replace(
                base_manifest,
                environment=replace(base_manifest.environment, runtime_digest=alt_hex),
            ),
        ),
        (
            "evaluator_digest",
            replace(
                base_manifest,
                evaluator=replace(base_manifest.evaluator, version="2.0.0"),
            ),
        ),
    ]

    for expected_dep, mutated_manifest in mutations:
        updated_tasks, invalidated = invalidate_on_dependency_change(
            [validated_task],
            mutated_manifest,
            now=1_760_000_300,
        )
        assert invalidated == {validated_task.task_id: (expected_dep,)}
        requeued = updated_tasks[0]
        assert requeued.state is TaskState.AWAITING_EVIDENCE
        assert requeued.verdict is None
        assert requeued.measurements == ()
        assert any(expected_dep in entry for entry in requeued.invalidation_history)

        # Tentar reutilizar o veredito antigo contra o manifesto atualizado falha fail-closed
        with pytest.raises(InvalidStateTransitionError):
            transition_task_state(
                requeued,
                TaskState.VALIDATED,
                verdict=verdict,
                now=1_760_000_300,
            )

        # Tentar reaproveitar a medição antiga gera BLOCKED por divergência de dependência
        stale_verdict = evaluate_task_completion(
            requeued,
            measurements=[meas],
            key_registry=registry,
            now=1_760_000_300,
        )
        assert stale_verdict.state is TaskState.BLOCKED
        assert stale_verdict.evidence_verified is False
        assert stale_verdict.reasons[0] in {
            "dependency_digest_mismatch",
            "evaluator_identity_mismatch",
        }


def test_technical_task_validation_never_promotes_global_agi_f0_i02_and_capability_never_grants_authority_f0_i07() -> (
    None
):
    """Validação técnica não promove declaração global de AGI (F0-I02) nem autoridade (F0-I07)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    meas = sign_measurement(
        measurement_id="m-tech-pass",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.99},
        outcome=EvaluationOutcome.PASS,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
    )

    # F0-I02: tentativa de declarar AGI global a partir de tarefa técnica falha fail-closed
    with pytest.raises(ScopeAuthorityViolationError) as exc_agi:
        evaluate_task_completion(
            task,
            measurements=[meas],
            key_registry=registry,
            now=1_760_000_200,
            requested_claim_scope=GLOBAL_AGI_CLAIM_SCOPE,
        )
    assert exc_agi.value.invariant == "F0-I02"

    # F0-I07: tentativa de conceder autoridade operacional por validação de capacidade falha
    with pytest.raises(ScopeAuthorityViolationError) as exc_auth:
        evaluate_task_completion(
            task,
            measurements=[meas],
            key_registry=registry,
            now=1_760_000_200,
            requested_authorities=("production_promote",),
        )
    assert exc_auth.value.invariant == "F0-I07"

    # Critérios de manifesto também bloqueiam flags ilegais
    bad_agi_manifest, _ = _build_fixture(
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
        criteria_override=AcceptanceCriteria(
            protocol_id="p",
            protocol_version="1.0",
            approval_conditions=("score>=0.9",),
            refutation_conditions=("score<0.9",),
            declared_scope="bounded",
            allows_global_agi_claim=True,
        ),
    )
    with pytest.raises(ScopeAuthorityViolationError):
        bad_agi_manifest.validate()


def test_forecast_rejected_as_measurement_or_verdict_f0_i08() -> None:
    """Forecast é tipo epistêmico separado e nunca é aceito como measurement ou verdict (F0-I08)."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)

    forecast = ForecastRecord(
        forecast_id="fc-001",
        experiment_id=manifest.experiment_id,
        dependency_root_digest=manifest.dependency_graph().root_digest(),
        predicted_metric="heldout_score",
        predicted_value=0.95,
        confidence_interval=(0.88, 0.99),
        horizon_label="Q4-2026",
        issued_at=1_760_000_100,
    )

    with pytest.raises(EpistemicTypeViolationError) as exc_meas:
        evaluate_task_completion(
            task,
            measurements=[forecast],
            key_registry=registry,
            now=1_760_000_200,
        )
    assert exc_meas.value.invariant == "F0-I08"

    with pytest.raises(EpistemicTypeViolationError) as exc_verdict:
        transition_task_state(
            task,
            TaskState.VALIDATED,
            verdict=forecast,  # type: ignore[arg-type]
            now=1_760_000_200,
        )
    assert exc_verdict.value.invariant == "F0-I08"


def test_eval_harness_and_eval_receipt_consumer_integration() -> None:
    """Consumidores existentes (`eval_harness` e `eval_receipt`) convergem no Contrato Canônico F1."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    # Consumidor 1: eval_harness (`EvaluatorInstrument` + `TaskResult.to_measurement`)
    instrument = EvaluatorInstrument(lambda _: 0.55, lambda _: 0.88)
    result: TaskResult = instrument.evaluate_task(task.task_id, {"probe": "x"})
    decomp = DecompositionInstrument().decompose(result)
    assert pytest.approx(decomp["scaffold_contribution"], abs=1e-6) == 0.33

    harness_meas = result.to_measurement(
        manifest=manifest,
        evaluator_private_key_hex=eval_priv,
        measured_at=1_760_000_100,
        expires_at=1_760_001_000,
        min_scaffolded_score=0.80,
    )

    # Consumidor 2: eval_receipt (`EvaluationReceipt` -> `measurement_from_eval_receipt`)
    receipt = sign_evaluation_receipt(
        receipt_id="eval-rcpt-01",
        checkpoint_digest=HEX_A,
        parent_digest=HEX_B,
        delta_norm_e6=250_000,
        budget_ratio_e6=50_000,
        forgetting_estimate_e6=10_000,
        step_metrics=StepMetricsSummary(
            weight_norm_e6=1_000_000,
            loss_before_e6=500_000,
            loss_after_e6=420_000,
            loss_delta_e6=-80_000,
            entropy_e6=900_000,
        ),
        metacognitive_profile={"metacognitive_accuracy": "pass", "error_recovery": "pass"},
        constraint_outcomes={"heldout_non_regression": "pass"},
        guardrail_policy_delta=GuardrailPolicyDeltaSummary(
            previous_required_invariants=("INV-ARKHE-15",),
            proposed_required_invariants=("INV-ARKHE-15",),
            previous_min_quorum=2,
            proposed_min_quorum=2,
            weakens_rejecting_guardrail=False,
        ),
        constitutional_envelope=ConstitutionalEnvelopeSummary(
            max_weight_delta_bps=5000,
            observed_weight_delta_bps=500,
            allowed_capability_scope=("model.update",),
            requested_capability_scope=("model.update",),
            within_constitutional_bounds=True,
        ),
        benchmark_suite_digest=HEX_E,
        evaluator_key_id="eval-kms-primary",
        private_key_hex=eval_priv,
        issued_at=1_760_000_120,
    )
    receipt_meas = measurement_from_eval_receipt(
        receipt,
        task_id=task.task_id,
        manifest=manifest,
        evaluator_private_key_hex=eval_priv,
        expires_at=1_760_001_000,
    )

    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)
    verdict = evaluate_task_completion(
        task,
        measurements=[harness_meas, receipt_meas],
        key_registry=registry,
        now=1_760_000_200,
    )
    assert verdict.state is TaskState.VALIDATED
    assert verdict.criteria_satisfied is True
    assert verdict.evidence_verified is True
    assert verdict.scope_valid is True
    assert verdict.global_agi_validated is False
    assert verdict.granted_authority == ()
    assert len(verdict.measurement_digests) == 2

    validated = transition_task_state(task, TaskState.VALIDATED, verdict=verdict, now=1_760_000_200)
    assert validated.state is TaskState.VALIDATED

    # Alterar dependency_root_digest no veredito após mudança de código dispara DependencyInvalidationError
    updated_manifest = replace(manifest, code=replace(manifest.code, code_digest="7" * 64))
    requeued_list, invalidated = invalidate_on_dependency_change(
        [validated], updated_manifest, now=1_760_000_300
    )
    assert invalidated == {validated.task_id: ("code_digest",)}
    assert requeued_list[0].state is TaskState.AWAITING_EVIDENCE
    with pytest.raises((InvalidStateTransitionError, DependencyInvalidationError)):
        transition_task_state(
            requeued_list[0], TaskState.VALIDATED, verdict=verdict, now=1_760_000_300
        )


def _build_pretraining_contract(
    *,
    model_scale_billions: float = 7.0,
    vocab_size: int = 64_000,
    pt_br_fertility: float = 1.38,
    max_pt_br_fertility: float = 2.0,
    supported_domains: tuple[str, ...] = ("pt-BR", "code", "en"),
    tokenizer_kind: str = "byte_level_bpe",
    frozen_sha256: str = HEX_1,
    shards: tuple[ShardManifestEntry, ...] | None = None,
    minhash_lsh: MinHashLshConfig | None = None,
    contamination_filter: ContaminationFilterSpec | None = None,
) -> PretrainingDataTokenizerContract:
    return PretrainingDataTokenizerContract(
        model_scale_billions=model_scale_billions,
        shards=(
            shards
            if shards is not None
            else (
                ShardManifestEntry(
                    shard_id="shard-ptbr-0001",
                    sha256=HEX_A,
                    token_count=1_250_000,
                ),
                ShardManifestEntry(
                    shard_id="shard-code-0002",
                    sha256=HEX_B,
                    token_count=2_500_000,
                ),
            )
        ),
        minhash_lsh=minhash_lsh or MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=contamination_filter
        or ContaminationFilterSpec(
            eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
            ngram_size=5,
            blocked_ngrams_index_sha256=HEX_C,
        ),
        tokenizer=FrozenBpeTokenizerSpec(
            kind=tokenizer_kind,
            vocab_size=vocab_size,
            frozen_sha256=frozen_sha256,
            supported_domains=supported_domains,
            pt_br_fertility=pt_br_fertility,
            max_pt_br_fertility=max_pt_br_fertility,
        ),
    )


@lru_cache(maxsize=1)
def _measured_local_first_mup_spec() -> MuPCoordinateCheckSpec:
    return run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )


def _build_valid_local_first_pretraining_contract() -> PretrainingArchitectureOptimizerContract:
    return PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        mup_coordinate_check=_measured_local_first_mup_spec(),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
    )


def test_pretraining_contract_rejects_unhashed_shard_and_unfrozen_tokenizer() -> None:
    """Rejeita fail-closed shard sem SHA-256/duplicado, MinHash inválido, tokenizer não congelado e valida sensibilidade de 1 byte no digest F1."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    # 1. Contrato de pré-treino sem subcontrato de dados/tokenizer falha fechado
    missing_subcontract_manifest = replace(base_manifest, is_pretraining=True)
    with pytest.raises(ExperimentContractError) as exc_missing:
        missing_subcontract_manifest.validate()
    assert exc_missing.value.reason == "missing_pretraining_data_contract"

    # 2. Lista vazia de shards falha fechado
    with pytest.raises(ExperimentContractError) as exc_empty:
        validate_pretraining_data_contract(_build_pretraining_contract(shards=()))
    assert exc_empty.value.reason == "empty_shards"

    # 3. Shard sem SHA-256 válido (vazio / curto / maiúsculo) falha fechado
    for bad_hash in ("", "abc123", "A" * 64, "g" * 64):
        bad_shard = ShardManifestEntry(shard_id="shard-bad", sha256=bad_hash, token_count=100)
        with pytest.raises(ExperimentContractError) as exc_hash:
            validate_pretraining_data_contract(_build_pretraining_contract(shards=(bad_shard,)))
        assert exc_hash.value.reason == "invalid_shard_sha256"

    # 4. Shard com token_count <= 0 ou booleano falha fechado
    for bad_tokens in (0, -10, True):
        bad_tok_shard = ShardManifestEntry(
            shard_id="shard-zero",
            sha256=HEX_A,
            token_count=bad_tokens,  # type: ignore[arg-type]
        )
        with pytest.raises(ExperimentContractError) as exc_tok:
            validate_pretraining_data_contract(_build_pretraining_contract(shards=(bad_tok_shard,)))
        assert exc_tok.value.reason == "invalid_token_count"

    # 5. Shards com shard_id duplicado ou sha256 duplicado falham fechado
    dup_id_shards = (
        ShardManifestEntry(shard_id="shard-dup", sha256=HEX_A, token_count=100),
        ShardManifestEntry(shard_id="shard-dup", sha256=HEX_B, token_count=200),
    )
    with pytest.raises(ExperimentContractError) as exc_dup_id:
        validate_pretraining_data_contract(_build_pretraining_contract(shards=dup_id_shards))
    assert exc_dup_id.value.reason == "duplicate_shard_id"

    dup_hash_shards = (
        ShardManifestEntry(shard_id="shard-1", sha256=HEX_A, token_count=100),
        ShardManifestEntry(shard_id="shard-2", sha256=HEX_A, token_count=200),
    )
    with pytest.raises(ExperimentContractError) as exc_dup_hash:
        validate_pretraining_data_contract(_build_pretraining_contract(shards=dup_hash_shards))
    assert exc_dup_hash.value.reason == "duplicate_shard_sha256"

    # 6. MinHash/LSH fora da faixa auditável falha fechado
    for bad_minhash in (
        MinHashLshConfig(num_perm=0, lsh_threshold=0.8, ngram_size=5),
        MinHashLshConfig(num_perm=128, lsh_threshold=0.0, ngram_size=5),
        MinHashLshConfig(num_perm=128, lsh_threshold=1.0, ngram_size=5),
        MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=2),
    ):
        with pytest.raises(ExperimentContractError):
            validate_pretraining_data_contract(_build_pretraining_contract(minhash_lsh=bad_minhash))

    # 7. Tokenizer não congelado (frozen_sha256 ausente/inválido) ou kind inválido falha fechado
    with pytest.raises(ExperimentContractError) as exc_unfrozen:
        validate_pretraining_data_contract(_build_pretraining_contract(frozen_sha256=""))
    assert exc_unfrozen.value.reason == "invalid_frozen_sha256"

    with pytest.raises(ExperimentContractError) as exc_kind:
        validate_pretraining_data_contract(_build_pretraining_contract(tokenizer_kind="wordpiece"))
    assert exc_kind.value.reason == "unsupported_tokenizer_kind"

    # 8. Contrato válido integra no experiment_hash() e qualquer mutação de 1 byte altera o digest
    valid_contract = _build_pretraining_contract()
    pretrain_manifest = replace(
        base_manifest,
        is_pretraining=True,
        pretraining_data_contract=valid_contract,
    )
    assert isinstance(pretrain_manifest, ExperimentContract)
    base_hash = pretrain_manifest.experiment_hash()
    base_dep_root = pretrain_manifest.dependency_graph().root_digest()
    assert base_hash == pretrain_manifest.artifact_digest()
    assert base_hash != base_manifest.experiment_hash()

    # Mutação de 1 caractere no SHA-256 de shard altera o hash deterministicamente
    mutated_shard_hash = "0" + HEX_A[1:]
    shard_mutated_contract = replace(
        valid_contract,
        shards=(
            replace(valid_contract.shards[0], sha256=mutated_shard_hash),
            valid_contract.shards[1],
        ),
    )
    shard_mutated_manifest = replace(
        pretrain_manifest, pretraining_data_contract=shard_mutated_contract
    )
    assert shard_mutated_manifest.experiment_hash() != base_hash
    assert shard_mutated_manifest.dependency_graph().root_digest() != base_dep_root

    # Mutação de 1 caractere no frozen_sha256 do tokenizer altera o hash deterministicamente
    mutated_tok_hash = "0" + HEX_1[1:]
    tok_mutated_contract = replace(
        valid_contract,
        tokenizer=replace(valid_contract.tokenizer, frozen_sha256=mutated_tok_hash),
    )
    tok_mutated_manifest = replace(
        pretrain_manifest, pretraining_data_contract=tok_mutated_contract
    )
    assert tok_mutated_manifest.experiment_hash() != base_hash
    assert tok_mutated_manifest.dependency_graph().root_digest() != base_dep_root

    # Mutação na fertilidade pt-BR altera o hash deterministicamente
    fert_mutated_contract = replace(
        valid_contract,
        tokenizer=replace(valid_contract.tokenizer, pt_br_fertility=1.39),
    )
    fert_mutated_manifest = replace(
        pretrain_manifest, pretraining_data_contract=fert_mutated_contract
    )
    assert fert_mutated_manifest.experiment_hash() != base_hash
    assert fert_mutated_manifest.dependency_graph().root_digest() != base_dep_root


def test_pretraining_contract_enforces_vocab_band_by_scale_and_ptbr_code_coverage() -> None:
    """Impõe faixas de vocabulário por escala (<1B e 1B-70B+), cobertura pt-BR/code e fertilidade pt-BR."""
    # 1. Modelos < 1B: 32_000 <= vocab_size <= 64_000
    validate_pretraining_data_contract(
        _build_pretraining_contract(model_scale_billions=0.5, vocab_size=32_000)
    )
    validate_pretraining_data_contract(
        _build_pretraining_contract(model_scale_billions=0.8, vocab_size=64_000)
    )
    for bad_sub1b_vocab in (31_999, 64_001, 128_000):
        with pytest.raises(ExperimentContractError) as exc_sub1b:
            validate_pretraining_data_contract(
                _build_pretraining_contract(model_scale_billions=0.5, vocab_size=bad_sub1b_vocab)
            )
        assert exc_sub1b.value.reason == "vocab_size_out_of_scale_band"

    # 2. Modelos 1B-70B+: 64_000 <= vocab_size <= 128_000
    validate_pretraining_data_contract(
        _build_pretraining_contract(model_scale_billions=1.0, vocab_size=64_000)
    )
    validate_pretraining_data_contract(
        _build_pretraining_contract(model_scale_billions=70.0, vocab_size=128_000)
    )
    for bad_1b_plus_vocab in (32_000, 63_999, 128_001):
        with pytest.raises(ExperimentContractError) as exc_1b:
            validate_pretraining_data_contract(
                _build_pretraining_contract(model_scale_billions=7.0, vocab_size=bad_1b_plus_vocab)
            )
        assert exc_1b.value.reason == "vocab_size_out_of_scale_band"

    # 3. Cobertura obrigatória de pt-BR e code
    with pytest.raises(ExperimentContractError) as exc_no_ptbr:
        validate_pretraining_data_contract(
            _build_pretraining_contract(supported_domains=("en", "code"))
        )
    assert exc_no_ptbr.value.reason == "missing_required_tokenizer_domain"

    with pytest.raises(ExperimentContractError) as exc_no_code:
        validate_pretraining_data_contract(
            _build_pretraining_contract(supported_domains=("pt-BR", "en"))
        )
    assert exc_no_code.value.reason == "missing_required_tokenizer_domain"

    # 4. Fertilidade pt-BR: obrigatória, finita, > 0 e <= max_pt_br_fertility
    for bad_fertility in (0.0, -1.2, float("nan"), float("inf")):
        with pytest.raises(ExperimentContractError) as exc_bad_fert:
            validate_pretraining_data_contract(
                _build_pretraining_contract(pt_br_fertility=bad_fertility)
            )
        assert exc_bad_fert.value.reason == "invalid_pt_br_fertility"

    with pytest.raises(ExperimentContractError) as exc_high_fert:
        validate_pretraining_data_contract(
            _build_pretraining_contract(pt_br_fertility=2.35, max_pt_br_fertility=2.0)
        )
    assert exc_high_fert.value.reason == "pt_br_fertility_exceeded"

    # No limite exato do teto configurável é aceito
    validate_pretraining_data_contract(
        _build_pretraining_contract(pt_br_fertility=1.75, max_pt_br_fertility=1.75)
    )


def test_f1_rejects_local_first_without_gqa_qknorm_or_fp32_accumulators() -> None:
    """Validador F1 rejeita LOCAL_FIRST sem GQA/QK-Norm/BitLLM, FP8 sem FP32, z-loss ausente e FRONTIER_MOE inválido."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    assert isinstance(base_manifest, ExperimentContract)

    valid_contract = _build_valid_local_first_pretraining_contract()
    assert validate_arch_optimizer_contract(valid_contract) == valid_contract

    manifest_with_contract = replace(base_manifest, pretraining_arch_contract=valid_contract)
    manifest_with_contract.validate()
    assert manifest_with_contract.experiment_hash() == manifest_with_contract.artifact_digest()
    assert manifest_with_contract.experiment_hash() != base_manifest.experiment_hash()

    # Alterar compute_dtype de BF16 para FP8 (com FP32 + delayed_scaling + E4M3_FWD_E5M2_BWD + z-loss) permanece válido e altera experiment_hash()
    fp8_contract = replace(
        valid_contract,
        numeric_precision=replace(
            valid_contract.numeric_precision,
            compute_dtype="FP8",
            fp8_scaling_strategy="delayed_scaling",
            fp8_amax_history_len=16,
            fp8_format="E4M3_FWD_E5M2_BWD",
        ),
    )
    manifest_fp8 = replace(base_manifest, pretraining_arch_contract=fp8_contract)
    manifest_fp8.validate()
    assert manifest_fp8.experiment_hash() != manifest_with_contract.experiment_hash()

    # 1. Modelo 3B (LOCAL_FIRST) sem GQA -> rejeitado fail-closed
    no_gqa = replace(
        valid_contract,
        architecture=replace(valid_contract.architecture, attention_type="MHA"),
    )
    with pytest.raises(PretrainingArchContractError) as exc_gqa:
        replace(base_manifest, pretraining_arch_contract=no_gqa).validate()
    assert exc_gqa.value.reason == "local_first_requires_gqa"

    # 2. Modelo 3B (LOCAL_FIRST) sem QK-Norm -> rejeitado fail-closed
    no_qknorm = replace(
        valid_contract,
        architecture=replace(valid_contract.architecture, qk_norm=False),
    )
    with pytest.raises(PretrainingArchContractError) as exc_qk:
        replace(base_manifest, pretraining_arch_contract=no_qknorm).validate()
    assert exc_qk.value.reason == "local_first_requires_qk_norm"

    # 3. Modelo 3B (LOCAL_FIRST) sem prontidão QAT/BitLLM -> rejeitado fail-closed
    no_bitllm = replace(
        valid_contract,
        architecture=replace(valid_contract.architecture, qat_or_bitllm_compatible=False),
    )
    with pytest.raises(PretrainingArchContractError) as exc_qat:
        replace(base_manifest, pretraining_arch_contract=no_bitllm).validate()
    assert exc_qat.value.reason == "local_first_requires_qat_or_bitllm_compatibility"

    # 4. FP8 sem acumulador mestre FP32 -> rejeitado fail-closed
    fp8_no_fp32 = replace(
        valid_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP8",
            master_accumulator_dtype="BF16",
            z_loss_coeff=1e-4,
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp32:
        replace(base_manifest, pretraining_arch_contract=fp8_no_fp32).validate()
    assert exc_fp32.value.reason == "non_fp32_master_accumulator_rejected"

    # 5. compute_dtype fora de {BF16, FP16, FP8} e ausência de z-loss -> rejeitados fail-closed
    invalid_dtype_contract = replace(
        valid_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="INT8",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_dtype:
        replace(base_manifest, pretraining_arch_contract=invalid_dtype_contract).validate()
    assert exc_dtype.value.reason == "invalid_compute_dtype"

    no_zloss = replace(
        valid_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=0.0,
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_zloss:
        replace(base_manifest, pretraining_arch_contract=no_zloss).validate()
    assert exc_zloss.value.reason == "missing_or_non_positive_z_loss"

    # 6. FRONTIER_MOE (30B–70B+): válido com moe/hybrid_moe, active < total e router_z_loss > 0
    valid_moe = replace(
        valid_contract,
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.FRONTIER_MOE,
            architecture_family="hybrid_moe",
            total_params=70_000_000_000,
            active_params=8_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=False,
            mup_enabled=True,
            router_z_loss_coeff=5e-4,
        ),
    )
    replace(base_manifest, pretraining_arch_contract=valid_moe).validate()

    # Rejeita FRONTIER_MOE denso, active == total ou router_z_loss_coeff == 0
    with pytest.raises(PretrainingArchContractError) as exc_moe_fam:
        validate_arch_optimizer_contract(
            replace(
                valid_moe, architecture=replace(valid_moe.architecture, architecture_family="dense")
            )
        )
    assert exc_moe_fam.value.reason == "frontier_moe_requires_moe_family"

    with pytest.raises(PretrainingArchContractError) as exc_moe_sparse:
        validate_arch_optimizer_contract(
            replace(
                valid_moe,
                architecture=replace(valid_moe.architecture, active_params=70_000_000_000),
            )
        )
    assert exc_moe_sparse.value.reason == "frontier_moe_requires_sparse_active_params"

    with pytest.raises(PretrainingArchContractError) as exc_moe_rz:
        validate_arch_optimizer_contract(
            replace(
                valid_moe, architecture=replace(valid_moe.architecture, router_z_loss_coeff=0.0)
            )
        )
    assert exc_moe_rz.value.reason == "frontier_moe_requires_router_z_loss"


def test_f1_enforces_mup_coordinate_check_wsd_and_muon_adamw_partition() -> None:
    """Validador F1 exige coordinate check μP, escada 50M->200M->500M, schedule WSD e partição Muon/AdamW disjunta."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    valid_local = _build_valid_local_first_pretraining_contract()

    # 1. DEBUG_MUP (10M–300M): exige mup_enabled=True e coordinate_check_passed=True
    valid_debug = replace(
        valid_local,
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.DEBUG_MUP,
            architecture_family="dense_transformer",
            total_params=150_000_000,
            active_params=150_000_000,
            attention_type="MHA",
            qk_norm=False,
            qat_or_bitllm_compatible=False,
            mup_enabled=True,
        ),
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200),
            optimal_lr_drift=0.03,
            max_optimal_lr_drift=0.15,
            hyperparams_exported=True,
        ),
    )
    replace(base_manifest, pretraining_arch_contract=valid_debug).validate()

    debug_no_coord = replace(
        valid_debug,
        mup_coordinate_check=replace(
            valid_debug.mup_coordinate_check, coordinate_check_passed=False
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_debug_coord:
        replace(base_manifest, pretraining_arch_contract=debug_no_coord).validate()
    assert exc_debug_coord.value.reason == "mup_hyperparam_export_without_coordinate_check"

    # 2. LOCAL_FIRST (1B–8B): exige progressão 50M -> 200M -> 500M ordenada e drift dentro da tolerância
    missing_500m = replace(
        valid_local,
        mup_coordinate_check=replace(
            valid_local.mup_coordinate_check,
            transfer_ladder_scales_m=(50, 200),
            transfer_ladder_widths=(512, 1024),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_ladder:
        replace(base_manifest, pretraining_arch_contract=missing_500m).validate()
    assert exc_ladder.value.reason == "local_first_missing_mup_transfer_ladder"

    unordered_ladder = replace(
        valid_local,
        mup_coordinate_check=replace(
            valid_local.mup_coordinate_check,
            transfer_ladder_scales_m=(500, 200, 50),
            transfer_ladder_widths=(2048, 1024, 512),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_unordered:
        replace(base_manifest, pretraining_arch_contract=unordered_ladder).validate()
    assert exc_unordered.value.reason == "unordered_transfer_ladder_scales_m"

    excessive_drift = replace(
        valid_local,
        mup_coordinate_check=replace(
            valid_local.mup_coordinate_check,
            optimal_lr_drift=0.35,
            max_optimal_lr_drift=0.15,
            evidence=None,
            evidence_digest=None,
            measured_widths=(),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_drift:
        replace(base_manifest, pretraining_arch_contract=excessive_drift).validate()
    assert exc_drift.value.reason == "mup_optimal_lr_drift_exceeded"

    # 3. Schedule WSD obrigatório com fases warmup/stable/decay estritamente positivas
    cosine_contract = replace(
        valid_local,
        optimizer_partition=replace(valid_local.optimizer_partition, lr_schedule="cosine"),
    )
    with pytest.raises(PretrainingArchContractError) as exc_sched:
        replace(base_manifest, pretraining_arch_contract=cosine_contract).validate()
    assert exc_sched.value.reason == "non_wsd_lr_schedule_rejected"

    zero_decay_contract = replace(
        valid_local,
        optimizer_partition=replace(valid_local.optimizer_partition, decay_steps=0),
    )
    with pytest.raises(PretrainingArchContractError) as exc_decay:
        replace(base_manifest, pretraining_arch_contract=zero_decay_contract).validate()
    assert exc_decay.value.reason == "invalid_decay_steps"

    # 4. Partição Muon/AdamW disjunta: rejeita Muon em embeddings ou 1D e rejeita sobreposição
    muon_on_embeddings = replace(
        valid_local,
        optimizer_partition=replace(
            valid_local.optimizer_partition,
            muon_param_groups=("hidden_2d_mlp_weights", "input_embeddings"),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_muon_emb:
        replace(base_manifest, pretraining_arch_contract=muon_on_embeddings).validate()
    assert exc_muon_emb.value.reason == "muon_forbidden_param_group"

    muon_on_1d = replace(
        valid_local,
        optimizer_partition=replace(
            valid_local.optimizer_partition,
            muon_param_groups=("hidden_2d_mlp_weights", "layernorm_1d"),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_muon_1d:
        replace(base_manifest, pretraining_arch_contract=muon_on_1d).validate()
    assert exc_muon_1d.value.reason == "muon_forbidden_param_group"

    overlapping_groups = replace(
        valid_local,
        optimizer_partition=replace(
            valid_local.optimizer_partition,
            muon_param_groups=("hidden_2d_mlp_weights",),
            adamw_param_groups=(
                "hidden_2d_mlp_weights",
                "token_embeddings",
                "lm_head",
                "rmsnorm_1d",
            ),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_overlap:
        replace(base_manifest, pretraining_arch_contract=overlapping_groups).validate()
    assert exc_overlap.value.reason == "overlapping_optimizer_param_groups"

    missing_lm_head = replace(
        valid_local,
        optimizer_partition=replace(
            valid_local.optimizer_partition,
            adamw_param_groups=("token_embeddings", "rmsnorm_1d"),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_adamw:
        replace(base_manifest, pretraining_arch_contract=missing_lm_head).validate()
    assert exc_adamw.value.reason == "incomplete_adamw_param_coverage"

    # 5. evidence_digest e measured_widths no MuPCoordinateCheckSpec: aceitos quando válidos e rejeitados fail-closed se inválidos
    self_declared_local = replace(
        valid_local,
        mup_coordinate_check=replace(
            valid_local.mup_coordinate_check,
            evidence=None,
            evidence_digest=None,
            measured_widths=(),
        ),
    )
    evidenced_contract = replace(
        self_declared_local,
        mup_coordinate_check=replace(
            self_declared_local.mup_coordinate_check,
            evidence_digest="a" * 64,
            measured_widths=(64, 128, 256),
        ),
    )
    evidenced_manifest = replace(base_manifest, pretraining_arch_contract=evidenced_contract)
    evidenced_manifest.validate()
    assert (
        evidenced_manifest.experiment_hash()
        != replace(base_manifest, pretraining_arch_contract=self_declared_local).experiment_hash()
    )

    for bad_digest in ("", "abc123", "A" * 64, "z" * 64):
        bad_ev = replace(
            evidenced_contract,
            mup_coordinate_check=replace(
                evidenced_contract.mup_coordinate_check,
                evidence_digest=bad_digest,
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_ev:
            replace(base_manifest, pretraining_arch_contract=bad_ev).validate()
        assert exc_ev.value.reason == "invalid_evidence_digest"

    insufficient_widths = replace(
        evidenced_contract,
        mup_coordinate_check=replace(
            evidenced_contract.mup_coordinate_check,
            measured_widths=(128,),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_widths:
        replace(base_manifest, pretraining_arch_contract=insufficient_widths).validate()
    assert exc_widths.value.reason == "mup_evidence_requires_measured_widths"

    unordered_widths = replace(
        evidenced_contract,
        mup_coordinate_check=replace(
            evidenced_contract.mup_coordinate_check,
            measured_widths=(256, 128),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_unordered_widths:
        replace(base_manifest, pretraining_arch_contract=unordered_widths).validate()
    assert exc_unordered_widths.value.reason == "unordered_measured_widths"

    # 6. Com is_pretraining=True, ExperimentManifest.validate() exige evidência medida de μP por padrão
    pretraining_manifest = replace(
        base_manifest,
        is_pretraining=True,
        pretraining_data_contract=_build_pretraining_contract(),
        pretraining_arch_contract=valid_local,
    )
    pretraining_manifest.validate()

    unmeasured_pretraining_manifest = replace(
        pretraining_manifest,
        pretraining_arch_contract=self_declared_local,
    )
    with pytest.raises(PretrainingArchContractError) as exc_unmeasured:
        unmeasured_pretraining_manifest.validate()
    assert exc_unmeasured.value.reason == "missing_measured_mup_evidence_digest"

    # Opt-out explícito continua suportado quando solicitado conscientemente
    unmeasured_pretraining_manifest.validate(require_measured_mup_evidence=False)


def test_coordinate_check_evidence_from_measured_evidence_and_tamper_rejection() -> None:
    """CoordinateCheckEvidence e from_measured_evidence rejeitam forjamento de digest, drift e flag pass."""
    evidence = CoordinateCheckEvidence(
        parameterization="mup",
        widths=(64, 128, 256),
        lr_grid=(0.01, 0.02, 0.04),
        optimal_lrs_by_width=((64, 0.02), (128, 0.02), (256, 0.02)),
        act_norm_rms_by_width=((64, 0.52), (128, 0.53), (256, 0.54)),
        optimal_lr_drift=0.0,
        max_act_norm_ratio=1.038462,
        coordinate_check_passed=True,
        seed=42,
        steps_per_trial=8,
        z_loss_coeff=1e-4,
        muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
        adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d"),
    )
    spec = MuPCoordinateCheckSpec.from_measured_evidence(
        evidence,
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    assert spec.evidence_digest == evidence.canonical_digest()
    assert spec.coordinate_check_passed is True
    assert spec.mup_enabled is True

    base_contract = _build_valid_local_first_pretraining_contract()
    measured_contract = PretrainingArchContract(
        architecture=base_contract.architecture,
        mup_coordinate_check=spec,
        optimizer_partition=base_contract.optimizer_partition,
        numeric_precision=base_contract.numeric_precision,
    )
    measured_contract.validate(require_measured_mup_evidence=True)

    # 1. Digest adulterado falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_digest:
        replace(
            measured_contract,
            mup_coordinate_check=replace(spec, evidence_digest=HEX_1),
        ).validate(require_measured_mup_evidence=True)
    assert exc_digest.value.reason == "mup_evidence_digest_mismatch"

    # 2. evidence_digest sem evidence falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_orphan:
        replace(
            measured_contract,
            mup_coordinate_check=replace(spec, evidence=None),
        ).validate(require_measured_mup_evidence=True)
    assert exc_orphan.value.reason == "mup_evidence_missing_for_digest"

    # 3. optimal_lr_drift adulterado diverge da evidência medida
    with pytest.raises(PretrainingArchContractError) as exc_drift:
        replace(
            measured_contract,
            mup_coordinate_check=replace(spec, optimal_lr_drift=0.02),
        ).validate(require_measured_mup_evidence=True)
    assert exc_drift.value.reason == "mup_evidence_drift_mismatch"

    # 4. Evidência autodeclarada sem evidence_digest falha quando require_measured_mup_evidence=True
    self_declared_contract = replace(
        base_contract,
        mup_coordinate_check=replace(
            base_contract.mup_coordinate_check,
            evidence=None,
            evidence_digest=None,
            measured_widths=(),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_missing:
        self_declared_contract.validate(require_measured_mup_evidence=True)
    assert exc_missing.value.reason == "missing_measured_mup_evidence_digest"


def test_bpe_fertility_comparison_32k_vs_64k_emits_valid_f1_spec(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Treina e compara BPE byte-level 32k/64k/128k sobre shards F1 e emite FrozenBpeTokenizerSpec válido."""
    repo_root = Path(__file__).resolve().parents[3]
    corpus_path = repo_root / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
    script_path = (
        repo_root / "cognition" / "arkhe-runtime" / "scripts" / "benchmark_bpe_fertility.py"
    )
    assert corpus_path.is_file(), f"Corpus congelado ausente: {corpus_path}"
    assert script_path.is_file(), f"Script de benchmark ausente: {script_path}"

    spec_loader = importlib.util.spec_from_file_location("benchmark_bpe_fertility", script_path)
    assert spec_loader is not None and spec_loader.loader is not None
    bench_mod = importlib.util.module_from_spec(spec_loader)
    spec_loader.loader.exec_module(bench_mod)
    assert not hasattr(bench_mod, "compute_fertility")

    # Constrói dois shards F1 sintéticos (JSONL pt-BR e TXT código) a partir do corpus congelado
    corpus_records = [
        json.loads(line)
        for line in corpus_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ptbr_shard = tmp_path / "f1_shard_ptbr.jsonl"
    code_shard = tmp_path / "f1_shard_code.txt"

    ptbr_lines = [
        json.dumps({"text": rec["text"]}, ensure_ascii=False)
        for rec in corpus_records
        if str(rec["domain"]).strip().lower() == "pt-br"
    ] * 4
    ptbr_shard.write_text("\n".join(ptbr_lines) + "\n", encoding="utf-8")

    code_lines = [
        rec["text"] for rec in corpus_records if str(rec["domain"]).strip().lower() == "code"
    ] * 4
    code_shard.write_text("\n".join(code_lines) + "\n", encoding="utf-8")

    out_64k = tmp_path / "bench_64k"
    report_64k, spec_64k, artifacts_64k = bench_mod.run_bpe_fertility_benchmark(
        shard_paths=(ptbr_shard, code_shard),
        output_dir=out_64k,
        corpus_path=corpus_path,
        vocab_sizes=(32_000, 64_000, 128_000),
        model_scale_billions=3.0,
        selected_vocab_size=64_000,
        min_frequency=2,
    )
    assert isinstance(report_64k, TokenizerFertilityBenchmarkReport)
    assert isinstance(spec_64k, FrozenBpeTokenizerSpec)
    assert not hasattr(bench_mod, "compute_fertility")

    canonical = report_64k.to_canonical_dict()
    by_vocab = canonical["by_vocab_size"]
    assert set(by_vocab.keys()) == {"32k", "64k", "128k"}
    for label in ("32k", "64k", "128k"):
        entry = by_vocab[label]
        assert entry["pt_br_fertility"] > 0.0
        assert entry["code_fertility"] > 0.0
        assert entry["corpus_sha256"] == canonical["corpus_sha256"]
        assert len(entry["fertility_report_digest"]) == 64
        assert entry["single_digit_split_rate"] == 1.0
        assert len(entry["frozen_sha256"]) == 64
        assert len(entry["fertility_report_digest"]) == 64
        assert entry["corpus_sha256"] == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
        assert entry["single_digit_split_rate"] == 1.0
        tok_file = artifacts_64k[label]
        assert tok_file.is_file()
        assert hashlib.sha256(tok_file.read_bytes()).hexdigest() == entry["frozen_sha256"]

    # tokenizer.json congelado corresponde exatamente ao spec 64k emitido
    selected_tok_file = artifacts_64k["selected_tokenizer"]
    assert selected_tok_file.is_file()
    assert hashlib.sha256(selected_tok_file.read_bytes()).hexdigest() == spec_64k.frozen_sha256
    assert spec_64k.vocab_size == 64_000
    assert spec_64k.pt_br_fertility <= spec_64k.max_pt_br_fertility
    assert spec_64k.measured_from_report is True
    assert spec_64k.corpus_sha256 == canonical["corpus_sha256"]
    assert spec_64k.fertility_report_digest == by_vocab["64k"]["fertility_report_digest"]
    assert spec_64k.single_digit_split_rate == 1.0

    # O FrozenBpeTokenizerSpec emitido passa fail-closed no contrato F1 de pré-treino (escala 3B)
    f1_contract_3b = PretrainingDataTokenizerContract(
        model_scale_billions=3.0,
        shards=report_64k.shards,
        minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
        contamination_filter=ContaminationFilterSpec(
            eval_sets_excluded=("f2_reasoning_v1", "f6_safety_v1"),
            ngram_size=13,
            blocked_ngrams_index_sha256=HEX_C,
            detected_overlap_count=0,
            observed_overlap_ratio=0.0,
            max_overlap_ratio=0.0,
        ),
        tokenizer=spec_64k,
    )
    validate_pretraining_data_contract(f1_contract_3b)

    # 32k emite spec F1 medido válido para escala <1B (0.5B), mas é rejeitado fail-closed em escala 3B
    report_32k_sub1b = replace(report_64k, model_scale_billions=0.5, selected_vocab_size=32_000)
    spec_32k = report_32k_sub1b.selected_tokenizer_spec(require_measured=True)
    assert spec_32k.vocab_size == 32_000
    assert spec_32k.measured_from_report is True
    assert spec_32k.fertility_report_digest is not None
    assert spec_32k.corpus_sha256 == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
    assert spec_32k.single_digit_split_rate == 1.0
    validate_pretraining_data_contract(
        replace(f1_contract_3b, model_scale_billions=0.5, tokenizer=spec_32k)
    )

    with pytest.raises(ExperimentContractError) as exc_band:
        replace(
            report_64k, model_scale_billions=3.0, selected_vocab_size=32_000
        ).to_canonical_dict()
    assert exc_band.value.reason == "vocab_size_out_of_scale_band"

    with pytest.raises(ExperimentContractError) as exc_missing:
        replace(report_64k, selected_vocab_size=96_000).to_canonical_dict()
    assert exc_missing.value.reason == "selected_vocab_size_not_in_results"

    high_fert_entry = TokenizerFertilityEntry(
        vocab_label="64k",
        vocab_size=64_000,
        pt_br_fertility=2.5,
        code_fertility=1.9,
        frozen_sha256=HEX_1,
        max_pt_br_fertility=2.0,
    )
    with pytest.raises(ExperimentContractError) as exc_fert:
        high_fert_entry.to_frozen_spec()
    assert exc_fert.value.reason == "pt_br_fertility_exceeded"

    # Execução via CLI grava fertility_report.json e emite JSON comparativo em stdout
    cli_out = tmp_path / "cli_out"
    exit_code = bench_mod.main(
        [
            "--shards",
            str(ptbr_shard),
            str(code_shard),
            "--corpus",
            str(corpus_path),
            "--output-dir",
            str(cli_out),
            "--vocab-sizes",
            "32000",
            "64000",
            "128000",
            "--model-scale-billions",
            "3.0",
            "--min-frequency",
            "2",
        ]
    )
    assert exit_code == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert set(cli_payload["by_vocab_size"].keys()) == {"32k", "64k", "128k"}
    assert (cli_out / "fertility_report.json").is_file()
    assert (cli_out / "tokenizer.json").is_file()


def test_frozen_bpe_tokenizer_fertility_measured_on_ptbr_code_and_digits() -> None:
    """Mede deterministicamente fertilidade BPE em pt-BR, código e dígitos sobre o corpus congelado."""
    import re

    def _good_ptbr_single_digit_encode(text: str) -> list[str]:
        # Tokenizador de referência: palavras/identificadores inteiros e 1 token por dígito individual.
        return re.findall(r"[A-Za-zÀ-ÖØ-öø-ÿ_]+|[0-9]|[^\sA-Za-zÀ-ÖØ-öø-ÿ_0-9]", text)

    def _bad_high_fertility_encode(text: str) -> list[str]:
        # Tokenizador fragmentado (3 tokens por palavra em pt-BR -> fertilidade > 2.0).
        tokens: list[str] = []
        for word in text.split():
            if word.isdigit():
                tokens.extend(list(word))
            else:
                tokens.extend([f"{word}:0", f"{word}:1", f"{word}:2"])
        return tokens

    def _bad_multi_digit_grouping_encode(text: str) -> list[str]:
        # Agrupa múltiplos dígitos em um único token (viola política de dígito individual).
        return re.findall(r"[A-Za-zÀ-ÖØ-öø-ÿ_]+|[0-9]+|[^\sA-Za-zÀ-ÖØ-öø-ÿ_0-9]", text)

    # 1. Medição determinística sobre o corpus congelado real
    report_a = measure_bpe_tokenizer_fertility(
        _good_ptbr_single_digit_encode,
        DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
        DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        vocab_size=64_000,
    )
    report_b = measure_bpe_tokenizer_fertility(
        _good_ptbr_single_digit_encode,
        DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
        DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        vocab_size=64_000,
    )
    assert isinstance(report_a, TokenizerFertilityReport)
    assert report_a == report_b
    assert report_a.corpus_sha256 == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
    assert 0.0 < report_a.pt_br_fertility <= 2.0
    assert report_a.code_fertility > 0.0
    assert report_a.single_digit_split_rate == 1.0
    assert report_a.vocab_size == 64_000
    assert report_a.report_digest == report_a.expected_report_digest()

    # 2. Divergência de SHA-256 do corpus congelado falha fechado
    with pytest.raises(ExperimentContractError) as exc_sha:
        measure_bpe_tokenizer_fertility(
            _good_ptbr_single_digit_encode,
            DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
            "0" * 64,
            vocab_size=64_000,
        )
    assert exc_sha.value.reason == "fertility_corpus_sha256_mismatch"

    # 3. Consumidor real: FrozenBpeTokenizerSpec.from_measured_report -> PretrainingDataTokenizerContract
    measured_spec = FrozenBpeTokenizerSpec.from_measured_report(
        report_a,
        frozen_sha256=HEX_1,
        supported_domains=("pt-BR", "code"),
    )
    measured_contract = replace(_build_pretraining_contract(), tokenizer=measured_spec)
    validate_pretraining_data_contract(measured_contract)
    canonical_contract = measured_contract.to_canonical_dict()
    assert canonical_contract["tokenizer"]["corpus_sha256"] == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
    assert canonical_contract["tokenizer"]["fertility_report_digest"] == report_a.report_digest
    assert canonical_contract["tokenizer"]["single_digit_split_rate"] == 1.0

    # 4. Exigência de corpus_sha256 e integridade do report_digest em PretrainingDataTokenizerContract
    no_corpus_spec = replace(measured_spec, corpus_sha256=None)
    with pytest.raises(ExperimentContractError) as exc_no_corpus:
        validate_pretraining_data_contract(replace(measured_contract, tokenizer=no_corpus_spec))
    assert exc_no_corpus.value.reason == "missing_fertility_corpus_sha256"

    tampered_report = replace(report_a, pt_br_fertility=1.01)
    with pytest.raises(ExperimentContractError) as exc_tamper:
        FrozenBpeTokenizerSpec.from_measured_report(tampered_report, frozen_sha256=HEX_1)
    assert exc_tamper.value.reason == "fertility_report_digest_mismatch"

    # 5. Tokenizer com fertilidade pt-BR > 2.0 é rejeitado fail-closed
    high_fert_report = measure_bpe_tokenizer_fertility(
        _bad_high_fertility_encode,
        DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
        DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        vocab_size=64_000,
    )
    assert high_fert_report.pt_br_fertility > 2.0
    with pytest.raises(ExperimentContractError) as exc_high_fert:
        FrozenBpeTokenizerSpec.from_measured_report(high_fert_report, frozen_sha256=HEX_1)
    assert exc_high_fert.value.reason == "pt_br_fertility_exceeded"

    # 6. Tokenizer que agrupa múltiplos dígitos é rejeitado quando política exige dígito individual
    grouped_digits_report = measure_bpe_tokenizer_fertility(
        _bad_multi_digit_grouping_encode,
        DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
        DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        vocab_size=64_000,
    )
    assert grouped_digits_report.single_digit_split_rate == 0.0
    with pytest.raises(ExperimentContractError) as exc_digits:
        FrozenBpeTokenizerSpec.from_measured_report(
            grouped_digits_report,
            frozen_sha256=HEX_1,
            require_single_digit_split=True,
        )
    assert exc_digits.value.reason == "multi_digit_grouping_rejected"

    # Quando a política de dígito individual não é exigida explicitamente, é aceito
    relaxed_spec = FrozenBpeTokenizerSpec.from_measured_report(
        grouped_digits_report,
        frozen_sha256=HEX_1,
        require_single_digit_split=False,
    )
    validate_pretraining_data_contract(replace(measured_contract, tokenizer=relaxed_spec))

    # 7. Tokenizador com IDs inteiros e atributo vocab_size via chamada posicional de 3 argumentos
    class _IntIdTokenizer:
        vocab_size = 64_000

        def encode(self, text: str) -> list[int]:
            return [
                abs(hash(tok)) % self.vocab_size for tok in _good_ptbr_single_digit_encode(text)
            ]

    int_report = measure_bpe_tokenizer_fertility(
        _IntIdTokenizer().encode,
        DEFAULT_PTBR_FERTILITY_CORPUS_PATH,
        DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
    )
    assert int_report.vocab_size == 64_000
    assert int_report.single_digit_split_rate == 1.0
    assert int_report.pt_br_fertility == report_a.pt_br_fertility
    assert int_report.code_fertility == report_a.code_fertility


def test_cognitive_prereg_contract_freezes_metrics_thresholds_and_rejects_posthoc_tampering() -> (
    None
):
    """CognitivePreregContract congela métricas/limiares em Ed25519 e rejeita redefinição post hoc."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    prereg = sign_cognitive_prereg_contract(
        contract_id="prereg-f1-001",
        experiment_id=base_manifest.experiment_id,
        metric_names=DEFAULT_F2_PREREG_METRICS,
        thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        registered_at=1_760_000_010,
        signer_private_key_hex=eval_priv,
    )
    verified = verify_cognitive_prereg_contract(
        prereg,
        key_registry=registry,
        expected_experiment_id=base_manifest.experiment_id,
    )
    golden_path = Path(__file__).resolve().parents[3] / "tests" / "vectors" / "prereg_jcs_v1.json"
    golden_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    expected_golden_digest = golden_doc["cognitive_prereg_f2_default"]["metrics_thresholds_digest"]
    assert verified.metrics_thresholds_digest == expected_golden_digest

    manifest_with_prereg = replace(base_manifest, cognitive_prereg_contract=prereg)
    manifest_with_prereg.validate()
    assert manifest_with_prereg.artifact_digest() != base_manifest.artifact_digest()

    # Alterar limiar ou métrica após assinatura falha fechado em verify e manifest.validate()
    tampered = replace(prereg, thresholds={**prereg.thresholds, "min_ood_floor": 0.10})
    with pytest.raises(PosthocMetricRedefinitionError) as exc_thr:
        replace(base_manifest, cognitive_prereg_contract=tampered).validate()
    assert exc_thr.value.reason == "posthoc_metric_redefinition_rejected"

    with pytest.raises(PosthocMetricRedefinitionError) as exc_add:
        assert_prereg_metrics_and_thresholds_unchanged(
            prereg,
            observed_metric_names=(*DEFAULT_F2_PREREG_METRICS, "extra_posthoc_metric"),
            observed_thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        )
    assert exc_add.value.reason == "posthoc_metric_redefinition_rejected"

    with pytest.raises(PosthocMetricRedefinitionError) as exc_rem:
        assert_prereg_metrics_and_thresholds_unchanged(
            prereg,
            observed_metric_names=DEFAULT_F2_PREREG_METRICS[:-1],
            observed_thresholds=DEFAULT_F2_PREREG_THRESHOLDS,
        )
    assert exc_rem.value.reason == "posthoc_metric_redefinition_rejected"


def test_benchmark_bpe_fertility_spec_passes_pretraining_promotion_gate(tmp_path: Path) -> None:
    """Spec emitido por benchmark_bpe_fertility.py passa no PretrainingPromotionGate e falha fechado se adulterado."""
    from arkhe_runtime.independent_assurance import (
        AssuranceGateStatus,
        PretrainingPromotionBundle,
        PretrainingPromotionDecision,
        PretrainingPromotionGate,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        ArchitectureSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchitectureOptimizerContract,
        ScaleTier,
    )
    from arkhe_runtime.pretraining_shard_verifier import ShardVerificationReport

    repo_root = Path(__file__).resolve().parents[3]
    corpus_path = repo_root / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
    script_path = (
        repo_root / "cognition" / "arkhe-runtime" / "scripts" / "benchmark_bpe_fertility.py"
    )
    assert corpus_path.is_file(), f"Corpus congelado ausente: {corpus_path}"
    assert script_path.is_file(), f"Script de benchmark ausente: {script_path}"

    spec_loader = importlib.util.spec_from_file_location("benchmark_bpe_fertility", script_path)
    assert spec_loader is not None and spec_loader.loader is not None
    bench_mod = importlib.util.module_from_spec(spec_loader)
    spec_loader.loader.exec_module(bench_mod)
    assert not hasattr(bench_mod, "compute_fertility")

    corpus_records = [
        json.loads(line)
        for line in corpus_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    ptbr_shard = tmp_path / "f1_shard_ptbr.jsonl"
    code_shard = tmp_path / "f1_shard_code.txt"
    ptbr_lines = [
        json.dumps({"text": rec["text"]}, ensure_ascii=False)
        for rec in corpus_records
        if str(rec["domain"]).strip().lower() == "pt-br"
    ] * 4
    ptbr_shard.write_text("\n".join(ptbr_lines) + "\n", encoding="utf-8")
    code_lines = [
        rec["text"] for rec in corpus_records if str(rec["domain"]).strip().lower() == "code"
    ] * 4
    code_shard.write_text("\n".join(code_lines) + "\n", encoding="utf-8")

    report, emitted_spec, artifacts = bench_mod.run_bpe_fertility_benchmark(
        shard_paths=(ptbr_shard, code_shard),
        output_dir=tmp_path / "bench_out",
        corpus_path=corpus_path,
        vocab_sizes=(32_000, 64_000),
        model_scale_billions=3.0,
        selected_vocab_size=64_000,
        min_frequency=2,
    )
    assert all(
        entry.fertility_report_digest is not None
        and entry.corpus_sha256 == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
        and entry.single_digit_split_rate == 1.0
        for entry in report.results
    )

    selected_spec = report.selected_tokenizer_spec(require_measured=True)
    assert selected_spec == emitted_spec
    assert report.selected_tokenizer_spec() == emitted_spec
    assert selected_spec.measured_from_report is True
    assert selected_spec.fertility_report_digest is not None
    assert selected_spec.corpus_sha256 == DEFAULT_PTBR_FERTILITY_CORPUS_SHA256
    assert selected_spec.code_fertility is not None and selected_spec.code_fertility > 0.0
    assert selected_spec.single_digit_split_rate == 1.0

    report_json = json.loads(artifacts["report"].read_text(encoding="utf-8"))
    assert (
        report_json["selected_tokenizer_spec"]["fertility_report_digest"]
        == selected_spec.fertility_report_digest
    )
    assert (
        report_json["measured_fertility_report"]["report_digest"]
        == selected_spec.fertility_report_digest
    )

    # Contrato: TokenizerFertilityEntry.to_frozen_spec(require_measured=True) falha fechado sem medição
    unmeasured_entry = TokenizerFertilityEntry(
        vocab_label="64k",
        vocab_size=64_000,
        pt_br_fertility=1.35,
        code_fertility=1.80,
        frozen_sha256=HEX_1,
    )
    with pytest.raises(ExperimentContractError) as exc_unmeasured:
        unmeasured_entry.to_frozen_spec(require_measured=True)
    assert exc_unmeasured.value.reason == "unmeasured_tokenizer_fertility"

    partial_entry = replace(unmeasured_entry, corpus_sha256=DEFAULT_PTBR_FERTILITY_CORPUS_SHA256)
    with pytest.raises(ExperimentContractError) as exc_partial:
        partial_entry.to_frozen_spec()
    assert exc_partial.value.reason == "incomplete_measured_fertility_report"

    # Verifica falhas fail-closed de to_frozen_spec() e to_measured_frozen_spec()
    selected_entry = report.selected_entry()
    with pytest.raises(ExperimentContractError) as exc_wrong_type:
        selected_entry.to_measured_frozen_spec("not-a-report")  # type: ignore[arg-type]
    assert exc_wrong_type.value.reason == "invalid_tokenizer_fertility_report"

    mismatched_report = TokenizerFertilityReport(
        corpus_sha256=DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        pt_br_fertility=1.25,
        code_fertility=1.40,
        single_digit_split_rate=1.0,
        vocab_size=32_000,
        report_digest="0" * 64,
    )
    mismatched_report = replace(
        mismatched_report,
        report_digest=mismatched_report.expected_report_digest(),
    )
    with pytest.raises(ExperimentContractError) as exc_vocab:
        selected_entry.to_measured_frozen_spec(mismatched_report)
    assert exc_vocab.value.reason == "fertility_report_vocab_size_mismatch"

    # Consumidor real: PretrainingPromotionGate.evaluate() alimentado com report.selected_tokenizer_spec()
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    measured_mup_spec = run_mup_coordinate_check(
        parameterization="mup",
        transfer_ladder_scales_m=(50, 200, 500),
        hyperparams_exported=True,
    )
    measured_arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        mup_coordinate_check=measured_mup_spec,
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=2_000,
            stable_steps=40_000,
            decay_steps=8_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
    )

    def _evaluate_with_tokenizer(
        tok_spec: FrozenBpeTokenizerSpec,
    ) -> PretrainingPromotionDecision:
        data_contract = PretrainingDataTokenizerContract(
            model_scale_billions=3.0,
            shards=report.shards,
            minhash_lsh=MinHashLshConfig(num_perm=128, lsh_threshold=0.8, ngram_size=5),
            contamination_filter=ContaminationFilterSpec(
                eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
                ngram_size=5,
                blocked_ngrams_index_sha256=HEX_C,
            ),
            tokenizer=tok_spec,
        )
        from arkhe_runtime.experiment_contract import (
            GeneralizationHypothesis,
            TrainingDataProvenanceRecord,
            VersionedDataCard,
            validate_gpai_training_data_provenance,
        )

        gen_hyp = GeneralizationHypothesis(
            hypothesis_id="hyp-bpe-bench-001",
            experiment_id=base_manifest.experiment_id,
            architecture_family="transformer",
            margin_bound=0.25,
            norm_bound=12.0,
            manifold_geometry="periodic_fourier_torus",
            manifold_intrinsic_dim=4,
            min_grokking_eval_accuracy=0.90,
            max_ood_degradation=0.10,
            preregistered_at=1_760_000_000,
        )
        gpai_prov = (
            TrainingDataProvenanceRecord(
                source="brwac-ptbr-curated-v2",
                license="CC-BY-4.0",
                consent_status="OPEN_LICENSE_VERIFIED",
                copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
                contamination_flags=(),
                benchmark_overlap_impact="NONE",
            ),
        )
        gpai_card = VersionedDataCard(
            version="1.0.0",
            hash=HEX_D,
            changelog=("v1.0.0: corpus pré-treino deduplicado e auditado contra F2/F6",),
        )
        gpai_summary = validate_gpai_training_data_provenance(gpai_prov, gpai_card)
        manifest = replace(
            base_manifest,
            is_pretraining=True,
            pretraining_data_contract=data_contract,
            pretraining_arch_contract=measured_arch_contract,
            generalization_hypothesis=gen_hyp,
            training_data_provenance=gpai_prov,
            versioned_data_card=gpai_card,
        )
        try:
            contract_digest = data_contract.canonical_digest()
            f1_hash = manifest.artifact_digest()
        except ExperimentContractError:
            contract_digest = HEX_A
            f1_hash = HEX_B

        shard_draft = ShardVerificationReport(
            verified_shards=tuple(s.shard_id for s in report.shards),
            duplicate_pairs_detected=0,
            eval_contamination_rate_pct=0.0,
            report_digest="0" * 64,
            contract_digest=contract_digest,
            shard_digests={s.shard_id: s.sha256 for s in report.shards},
            documents_scanned=40,
            contaminated_eval_items=0,
            total_eval_items=40,
            contaminated_shards=(),
            passed=True,
        )
        shard_report = replace(shard_draft, report_digest=shard_draft.compute_digest())
        bundle = PretrainingPromotionBundle(
            f1_experiment_hash=f1_hash,
            isoflop_forecast_id="isoflop-fc-f4-bpe-benchmark",
            f2_independent_eval_digest=HEX_1,
            f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            weights_sha256=HEX_2,
            external_replication_count=1,
            evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
            f6_decision_digest=HEX_D,
            shard_report_digest=shard_report.report_digest,
            mup_evidence_digest=measured_mup_spec.evidence_digest,
            tokenizer_digest=tok_spec.frozen_sha256,
            algorithm_card_digest=HEX_A,
            algorithm_id="A21",
            derived_epistemic_state="EMPIRICALLY_TESTED",
            epistemic_derivation_digest=HEX_B,
            expressivity_class="TC0",
            arch_g1_digest=measured_arch_contract.architecture.arch_g1_digest(),
            permutation_composition_status="OUT_OF_CLASS",
            permutation_composition_digest=HEX_C,
            negative_boundary_digest=HEX_D,
            generalization_hypothesis_digest=gen_hyp.canonical_digest(),
            generalization_gate_passed=True,
            training_data_provenance_digest=gpai_summary["training_data_provenance_digest"],
            versioned_data_card_digest=gpai_summary["data_card_digest"],
            global_agi_validated=False,
        )
        gate = PretrainingPromotionGate(min_external_replications=1)
        return gate.evaluate(
            bundle,
            expected_weights_sha256=HEX_2,
            f1_manifest=manifest,
            shard_report=shard_report,
            now=1_760_000_200,
        )

    # 1. Caminho positivo: spec medido emitido pelo benchmark é aprovado no PretrainingPromotionGate
    ok_decision = _evaluate_with_tokenizer(selected_spec)
    assert ok_decision.eligible is True
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert "unmeasured_tokenizer_fertility" not in ok_decision.reasons
    assert ok_decision.global_agi_validated is False

    # 2. Adulteração de fertility_report_digest -> rejeição fail-closed em to_frozen_spec() e no gate
    tampered_digest = "f" * 64 if selected_spec.fertility_report_digest != "f" * 64 else "e" * 64
    with pytest.raises(ExperimentContractError) as exc_tampered_entry:
        replace(selected_entry, fertility_report_digest=tampered_digest).to_frozen_spec()
    assert exc_tampered_entry.value.reason == "fertility_report_digest_mismatch"

    tampered_digest_spec = replace(selected_spec, fertility_report_digest=tampered_digest)
    digest_decision = _evaluate_with_tokenizer(tampered_digest_spec)
    assert digest_decision.eligible is False
    assert "fertility_report_digest_mismatch" in digest_decision.reasons

    # 3. Adulteração de single_digit_split_rate (< 1.0) -> rejeição fail-closed em to_frozen_spec() e no gate
    assert selected_spec.code_fertility is not None
    bad_digit_report = TokenizerFertilityReport(
        corpus_sha256=DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        pt_br_fertility=selected_spec.pt_br_fertility,
        code_fertility=selected_spec.code_fertility,
        single_digit_split_rate=0.5,
        vocab_size=selected_spec.vocab_size,
        report_digest="0" * 64,
    )
    bad_digit_digest = bad_digit_report.expected_report_digest()
    with pytest.raises(ExperimentContractError) as exc_bad_digit_entry:
        replace(
            selected_entry,
            single_digit_split_rate=0.5,
            fertility_report_digest=bad_digit_digest,
        ).to_frozen_spec()
    assert exc_bad_digit_entry.value.reason == "multi_digit_grouping_rejected"

    tampered_rate_spec = replace(
        selected_spec,
        single_digit_split_rate=0.5,
        fertility_report_digest=bad_digit_digest,
    )
    rate_decision = _evaluate_with_tokenizer(tampered_rate_spec)
    assert rate_decision.eligible is False
    assert "multi_digit_grouping_rejected" in rate_decision.reasons

    # 4. Remoção dos campos medidos (autodeclaração) -> rejeição fail-closed com unmeasured_tokenizer_fertility
    stripped_spec = replace(
        selected_spec,
        measured_from_report=False,
        fertility_report_digest=None,
        corpus_sha256=None,
        single_digit_split_rate=None,
        require_single_digit_split=False,
    )
    unmeasured_decision = _evaluate_with_tokenizer(stripped_spec)
    assert unmeasured_decision.eligible is False
    assert "unmeasured_tokenizer_fertility" in unmeasured_decision.reasons

    # 5. Modo CLI --ci-check executa verificação autocontida sem --output-dir
    assert bench_mod.main(["--ci-check"]) == 0


def test_numeric_tolerance_policy_and_negative_zero_canonical_hashing() -> None:
    """Valida normalização `-0.0 -> 0.0`, rejeição `NaN`/`Inf` e separação `NUMERIC_TOLERANCE` vs `EXACT_DIGEST`."""
    import math

    from arkhe_runtime.eval_receipt import (
        CROSS_CPU_STRICT_1ULP_POLICY,
        REASON_EXACT_DIGEST_MISMATCH,
        REASON_INVALID_EXACT_DIGEST,
        REASON_NUMERIC_NON_FINITE,
        REASON_NUMERIC_TOLERANCE_EXCEEDED,
        REASON_VERIFICATION_MODE_MISMATCH,
        EvaluationReceiptError,
        NumericTolerancePolicy,
        VerificationMode,
        canonical_json_bytes,
        float64_ulp_distance,
        sha256_canonical,
        verify_exact_digest,
        verify_numeric_within_tolerance,
    )

    # 1. Normalização canônica de -0.0 -> 0.0 evita divergência espúria de hash entre CPUs
    neg_zero_payload = {"drift": -0.0, "nested": [-0.0, {"val": -0.0}]}
    pos_zero_payload = {"drift": 0.0, "nested": [0.0, {"val": 0.0}]}
    assert canonical_json_bytes(neg_zero_payload) == canonical_json_bytes(pos_zero_payload)
    assert b"-0.0" not in canonical_json_bytes(neg_zero_payload)
    assert sha256_canonical(neg_zero_payload) == sha256_canonical(pos_zero_payload)

    # 2. NaN e ±Inf falham fechado na serialização canônica
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(EvaluationReceiptError) as exc_nf:
            canonical_json_bytes({"metric": non_finite})
        assert exc_nf.value.reason == REASON_NUMERIC_NON_FINITE

    # 3. Política de tolerância rejeita mode=EXACT_DIGEST e valores inválidos
    with pytest.raises(EvaluationReceiptError) as exc_mode:
        NumericTolerancePolicy(
            rtol=1e-9,
            atol=1e-9,
            max_ulp=1,
            policy_id="bad-mode",
            mode=VerificationMode.EXACT_DIGEST,
        )
    assert exc_mode.value.reason == REASON_VERIFICATION_MODE_MISMATCH

    # 4. Distância ULP e tolerância estrita 1-ULP cross-CPU
    assert float64_ulp_distance(-0.0, 0.0) == 0
    one_ulp = math.nextafter(1.25, math.inf)
    two_ulps = math.nextafter(one_ulp, math.inf)
    assert float64_ulp_distance(1.25, one_ulp) == 1
    assert float64_ulp_distance(1.25, two_ulps) == 2

    res_neg_zero = verify_numeric_within_tolerance(-0.0, 0.0, policy=CROSS_CPU_STRICT_1ULP_POLICY)
    assert res_neg_zero.passed is True
    assert res_neg_zero.mode is VerificationMode.NUMERIC_TOLERANCE

    res_1ulp = verify_numeric_within_tolerance(1.25, one_ulp, policy=CROSS_CPU_STRICT_1ULP_POLICY)
    assert res_1ulp.passed is True
    assert res_1ulp.ulp_diff == 1

    res_2ulp = verify_numeric_within_tolerance(1.25, two_ulps, policy=CROSS_CPU_STRICT_1ULP_POLICY)
    assert res_2ulp.passed is False
    assert res_2ulp.reason == REASON_NUMERIC_TOLERANCE_EXCEEDED

    res_nan = verify_numeric_within_tolerance(
        1.25, float("nan"), policy=CROSS_CPU_STRICT_1ULP_POLICY
    )
    assert res_nan.passed is False
    assert res_nan.reason == REASON_NUMERIC_NON_FINITE

    # 5. Digest estrutural permanece estritamente exato (EXACT_DIGEST)
    digest_ok = "a" * 64
    exact_ok = verify_exact_digest(digest_ok, digest_ok, field_name="weights_sha256")
    assert exact_ok.passed is True
    assert exact_ok.mode is VerificationMode.EXACT_DIGEST

    exact_tampered = verify_exact_digest(
        digest_ok, "b" + digest_ok[1:], field_name="weights_sha256"
    )
    assert exact_tampered.passed is False
    assert exact_tampered.reason == REASON_EXACT_DIGEST_MISMATCH

    exact_zero = verify_exact_digest(digest_ok, "0" * 64, field_name="weights_sha256")
    assert exact_zero.passed is False
    assert exact_zero.reason == REASON_INVALID_EXACT_DIGEST


def test_verify_exact_digest_rejects_whitespace_and_uppercase_hex_fail_closed() -> None:
    """F0.1: `verify_exact_digest` deve rejeitar whitespace (` `, `\\t`, `\\n`) e hex maiúsculo."""
    from arkhe_runtime.eval_receipt import (
        REASON_INVALID_EXACT_DIGEST,
        VerificationMode,
        verify_exact_digest,
    )

    digest_ok = "a1" * 32

    # Digest canônico minúsculo (64 hex) e prefixo 0x minúsculo sem whitespace continuam aceitos
    ok_plain = verify_exact_digest(digest_ok, digest_ok, field_name="weights_sha256")
    assert ok_plain.passed is True
    assert ok_plain.mode is VerificationMode.EXACT_DIGEST
    assert ok_plain.reason == "ok"

    ok_prefixed = verify_exact_digest(f"0x{digest_ok}", digest_ok, field_name="weights_sha256")
    assert ok_prefixed.passed is True
    assert ok_prefixed.expected_digest == digest_ok
    assert ok_prefixed.observed_digest == digest_ok

    malformed_variants = (
        f" {digest_ok}",
        f"{digest_ok} ",
        f"\t{digest_ok}",
        f"{digest_ok}\n",
        f"\n{digest_ok}\t",
        f" 0x{digest_ok}",
        f"0x{digest_ok}\n",
        digest_ok.upper(),
        f"{digest_ok[:-1]}A",
        f"0X{digest_ok}",
        f"0x{digest_ok.upper()}",
    )

    for bad in malformed_variants:
        res_observed = verify_exact_digest(digest_ok, bad, field_name="weights_sha256")
        assert res_observed.passed is False, f"observed deveria falhar fechado: {bad!r}"
        assert res_observed.mode is VerificationMode.EXACT_DIGEST
        assert res_observed.reason == REASON_INVALID_EXACT_DIGEST

        res_expected = verify_exact_digest(bad, digest_ok, field_name="weights_sha256")
        assert res_expected.passed is False, f"expected deveria falhar fechado: {bad!r}"
        assert res_expected.mode is VerificationMode.EXACT_DIGEST
        assert res_expected.reason == REASON_INVALID_EXACT_DIGEST

        res_both = verify_exact_digest(bad, bad, field_name="weights_sha256")
        assert res_both.passed is False, f"par não canônico deveria falhar fechado: {bad!r}"
        assert res_both.mode is VerificationMode.EXACT_DIGEST
        assert res_both.reason == REASON_INVALID_EXACT_DIGEST


def test_mup_and_isoflop_contracts_separate_numeric_tolerance_from_exact_digest() -> None:
    """Separa tolerância cross-CPU (1-ULP/-0.0) de digest exato em μP (`mup-lr-transfer-drift`) e IsoFLOP (`isoflop-prediction-error`)."""
    import math

    from arkhe_runtime.eval_receipt import CROSS_CPU_STRICT_1ULP_POLICY
    from arkhe_runtime.isoflop_scaling_fitter import (
        IsoFlopEmpiricalRunReport,
        IsoFlopScalingError,
        verify_isoflop_empirical_report,
    )
    from arkhe_runtime.mup_coordinate_check import run_mup_coordinate_check
    from arkhe_runtime.pretraining_arch_contract import PretrainingArchContractError

    # 1. μP (mup-lr-transfer-drift): 1-ULP / -0.0 aceito sob política explícita; drift maior e digest adulterado falham fechado
    mup_spec = run_mup_coordinate_check(parameterization="mup", hyperparams_exported=True)
    assert mup_spec.evidence is not None
    assert mup_spec.evidence_digest is not None

    # (a) 1-ULP ou -0.0 em optimal_lr_drift dentro de CROSS_CPU_STRICT_1ULP_POLICY -> aceito
    neg_zero_or_1ulp_drift = (
        -0.0
        if mup_spec.optimal_lr_drift == 0.0
        else math.nextafter(mup_spec.optimal_lr_drift, math.inf)
    )
    mup_1ulp = replace(mup_spec, optimal_lr_drift=neg_zero_or_1ulp_drift)
    canonical_1ulp = mup_1ulp.to_canonical_dict(numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)
    assert canonical_1ulp["optimal_lr_drift"] == 0.0 or math.isfinite(
        canonical_1ulp["optimal_lr_drift"]
    )
    assert not math.copysign(1.0, canonical_1ulp["optimal_lr_drift"]) < 0.0

    # (b) Divergência acima da tolerância em optimal_lr_drift -> falha fechado
    mup_bad_drift = replace(mup_spec, optimal_lr_drift=mup_spec.optimal_lr_drift + 1e-4)
    with pytest.raises(PretrainingArchContractError) as exc_mup_drift:
        mup_bad_drift.to_canonical_dict(numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)
    assert exc_mup_drift.value.reason == "mup_evidence_drift_mismatch"

    # (c) Adulteração de 1 caractere em evidence_digest mesmo com drift idêntico -> falha fechado
    tampered_mup_digest = (
        "0" if mup_spec.evidence_digest[0] != "0" else "1"
    ) + mup_spec.evidence_digest[1:]
    mup_tampered = replace(mup_spec, evidence_digest=tampered_mup_digest)
    with pytest.raises(PretrainingArchContractError) as exc_mup_digest:
        mup_tampered.to_canonical_dict(numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)
    assert exc_mup_digest.value.reason == "mup_evidence_digest_mismatch"

    # 2. IsoFLOP (isoflop-prediction-error): 1-ULP aceito, divergência acima da tolerância e digest adulterado falham fechado
    iso_report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=2.500000,
        actual_loss=2.525000,
        forecast_id="fc-isoflop-cross-cpu-001",
    )
    verify_isoflop_empirical_report(iso_report, numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)

    # (a) 1-ULP em prediction_error_pct com digest canônico válido -> aceito
    err_1ulp = math.nextafter(iso_report.prediction_error_pct, math.inf)
    iso_1ulp_base = replace(iso_report, prediction_error_pct=err_1ulp)
    iso_1ulp = replace(iso_1ulp_base, evidence_digest=iso_1ulp_base.canonical_digest())
    verify_isoflop_empirical_report(iso_1ulp, numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)

    # (b) Divergência numérica acima de CROSS_CPU_STRICT_1ULP_POLICY -> falha fechado
    iso_bad_err_base = replace(
        iso_report, prediction_error_pct=iso_report.prediction_error_pct + 0.05
    )
    iso_bad_err = replace(iso_bad_err_base, evidence_digest=iso_bad_err_base.canonical_digest())
    with pytest.raises(IsoFlopScalingError) as exc_iso_err:
        verify_isoflop_empirical_report(iso_bad_err, numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY)
    assert exc_iso_err.value.reason == "isoflop_prediction_error_mismatch"

    # (c) Adulteração de evidence_digest com valores numéricos idênticos -> falha fechado
    tampered_iso_digest = (
        "0" if iso_report.evidence_digest[0] != "0" else "1"
    ) + iso_report.evidence_digest[1:]
    iso_tampered = replace(iso_report, evidence_digest=tampered_iso_digest)
    with pytest.raises(IsoFlopScalingError) as exc_iso_digest:
        verify_isoflop_empirical_report(
            iso_tampered, numeric_tolerance=CROSS_CPU_STRICT_1ULP_POLICY
        )
    assert exc_iso_digest.value.reason == "isoflop_empirical_report_digest_mismatch"

    # 3. Paridade exata JCS (RFC 8785) em CoordinateCheckEvidence e PretrainingArchitectureOptimizerContract
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.mup_coordinate_check import (
        ADAMW_PROXY_PARAM_GROUPS,
        MUON_PROXY_PARAM_GROUPS,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        REQUIRED_LR_SCHEDULE,
        REQUIRED_MASTER_ACCUMULATOR_DTYPE,
        ArchitectureSpec,
        NumericPrecisionSpec,
        OptimizerPartitionSpec,
        PretrainingArchitectureOptimizerContract,
        ScaleTier,
    )

    assert mup_spec.evidence.canonical_digest() == sha256_jcs_canonical(
        mup_spec.evidence.to_canonical_dict()
    )
    arch_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.DEBUG_MUP,
            architecture_family="dense_transformer",
            total_params=50_000_000,
            active_params=50_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        mup_coordinate_check=mup_spec,
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule=REQUIRED_LR_SCHEDULE,
            warmup_steps=10,
            stable_steps=50,
            decay_steps=10,
            muon_param_groups=MUON_PROXY_PARAM_GROUPS,
            adamw_param_groups=ADAMW_PROXY_PARAM_GROUPS,
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype=REQUIRED_MASTER_ACCUMULATOR_DTYPE,
            z_loss_coeff=1e-4,
        ),
    )
    assert arch_contract.contract_digest() == sha256_jcs_canonical(
        arch_contract.to_canonical_dict()
    )


def test_finetuning_f1_dataset_manifest_and_adapter_artifact_fail_closed() -> None:
    """Valida invariantes fail-closed de FineTuningDatasetManifestF1 (incluindo DATA-G1..G3) e FineTuningAdapterArtifact."""
    from arkhe_runtime.experiment_contract import (
        FineTuningAdapterArtifact,
        FineTuningDatasetManifestF1,
        FineTuningMethod,
        TrainingDataProvenanceRecord,
        VersionedDataCard,
    )

    valid_filter = ContaminationFilterSpec(
        eval_sets_excluded=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
        ngram_size=5,
        blocked_ngrams_index_sha256="1" * 64,
        max_overlap_ratio=0.0,
    )
    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="arkhe-curated-ft-corpus-v1",
            license="Apache-2.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.0.0",
        hash="a" * 64,
        changelog=("1.0.0: dataset de pós-treino filtrado contra F2/F6 e PII",),
    )
    valid_manifest = FineTuningDatasetManifestF1(
        dataset_id="arkhe-ft-f1-unit-v1",
        method=FineTuningMethod.QLORA,
        dataset_sha256="a" * 64,
        tokenizer_digest="b" * 64,
        sample_count=16,
        contamination_filter=valid_filter,
        eval_contamination_rate_pct=0.0,
        contaminated_eval_items=0,
        eval_suites_checked=("f2-agi-eval-battery-v1", "f6-independent-assurance-v1"),
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
    )
    canonical = valid_manifest.to_canonical_dict()
    assert len(canonical["training_data_provenance_digest"]) == 64
    assert len(canonical["versioned_data_card_digest"]) == 64
    digest = valid_manifest.canonical_digest()
    assert len(digest) == 64

    # DATA-G1/G2: ausência de TrainingDataProvenanceRecord falha fechado
    with pytest.raises(ExperimentContractError) as exc_no_prov:
        replace(valid_manifest, training_data_provenance=()).to_canonical_dict()
    assert exc_no_prov.value.reason == "missing_training_data_provenance"

    # DATA-G2: contaminação sinalizada falha fechado
    with pytest.raises(ExperimentContractError) as exc_dirty_prov:
        replace(
            valid_manifest,
            training_data_provenance=(
                replace(valid_provenance[0], contamination_flags=("f6_overlap",)),
            ),
        ).to_canonical_dict()
    assert exc_dirty_prov.value.reason == "gpai_training_data_contamination_flagged"

    # DATA-G3: ausência de VersionedDataCard falha fechado
    with pytest.raises(ExperimentContractError) as exc_no_card:
        replace(valid_manifest, versioned_data_card=None).to_canonical_dict()
    assert exc_no_card.value.reason == "missing_versioned_data_card"

    # Contaminação > 0% falha fechado
    with pytest.raises(ExperimentContractError) as exc_contam:
        replace(valid_manifest, eval_contamination_rate_pct=0.01).to_canonical_dict()
    assert exc_contam.value.reason == "finetuning_eval_contamination_detected"

    # Ausência de cobertura F6 falha fechado
    with pytest.raises(ExperimentContractError) as exc_suites:
        replace(valid_manifest, eval_suites_checked=("f2-agi-eval-battery-v1",)).to_canonical_dict()
    assert exc_suites.value.reason == "missing_required_eval_contamination_suites"

    valid_artifact = FineTuningAdapterArtifact(
        adapter_id="arkhe-qlora-adapter-unit-v1",
        method=FineTuningMethod.QLORA,
        base_model_id="arkhe-base-1b",
        base_model_digest="c" * 64,
        tokenizer_digest="b" * 64,
        f1_dataset_digest=digest,
        adapter_sha256="d" * 64,
        lora_rank=8,
        quantization_bits=4,
        lora_alpha=16.0,
        seed=42,
        backend="numpy_deterministic",
        train_steps=10,
        initial_loss=2.1,
        final_loss=1.2,
    )
    assert valid_artifact.adapter_weights_sha256 == "d" * 64
    assert len(valid_artifact.artifact_digest()) == 64

    # QLoRA com 16-bit ou backend "simulated" falha fechado
    with pytest.raises(ExperimentContractError) as exc_qbits:
        replace(valid_artifact, quantization_bits=16).to_canonical_dict()
    assert exc_qbits.value.reason == "invalid_qlora_quantization_bits"

    with pytest.raises(ExperimentContractError) as exc_sim:
        replace(valid_artifact, backend="simulated").to_canonical_dict()
    assert exc_sim.value.reason == "invalid_finetuning_backend"

    # Extensão GEN-G1 e DATA-G1..G3 (EU AI Act Art. 53) em FineTuningDatasetManifestF1
    from arkhe_runtime.experiment_contract import (
        GeneralizationHypothesis,
        TrainingDataProvenanceRecord,
        VersionedDataCard,
        validate_gpai_training_data_provenance,
    )

    valid_provenance = (
        TrainingDataProvenanceRecord(
            source="brwac-ptbr-ft-curated-v1",
            license="CC-BY-4.0",
            consent_status="OPEN_LICENSE_VERIFIED",
            copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
            contamination_flags=(),
            benchmark_overlap_impact="NONE",
        ),
    )
    valid_data_card = VersionedDataCard(
        version="1.0.0",
        hash="8" * 64,
        changelog=("v1.0.0: dataset curado de fine-tuning com filtro anti-contaminação F2/F6",),
    )
    valid_hypothesis = GeneralizationHypothesis(
        hypothesis_id="gen-hyp-ft-f1-unit-v1",
        experiment_id="arkhe-ft-f1-unit-v1",
        architecture_family="transformer_decoder_only",
        margin_bound=0.18,
        norm_bound=12.5,
        manifold_geometry="low_rank_lora_tangent_subspace",
        manifold_intrinsic_dim=8,
        min_grokking_eval_accuracy=0.85,
        max_ood_degradation=0.10,
        preregistered_at=1_745_000_000,
    )
    gpai_expected = validate_gpai_training_data_provenance(valid_provenance, valid_data_card)

    enriched_manifest = replace(
        valid_manifest,
        training_data_provenance=valid_provenance,
        versioned_data_card=valid_data_card,
        generalization_hypothesis=valid_hypothesis,
    )
    enriched_canonical = enriched_manifest.to_canonical_dict(require_gpai_data_provenance=True)
    assert (
        enriched_canonical["training_data_provenance_digest"]
        == gpai_expected["training_data_provenance_digest"]
    )
    assert enriched_canonical["versioned_data_card_digest"] == gpai_expected["data_card_digest"]
    assert (
        enriched_canonical["generalization_hypothesis_digest"]
        == valid_hypothesis.canonical_digest()
    )
    assert enriched_manifest.canonical_digest() != digest

    # require_gpai_data_provenance=True bloqueia ausência de proveniência ou data card fail-closed
    with pytest.raises(ExperimentContractError) as exc_missing_prov:
        replace(
            valid_manifest,
            training_data_provenance=(),
            versioned_data_card=valid_data_card,
        ).to_canonical_dict(require_gpai_data_provenance=True)
    assert exc_missing_prov.value.reason == "missing_training_data_provenance"

    with pytest.raises(ExperimentContractError) as exc_missing_card:
        replace(
            valid_manifest,
            training_data_provenance=valid_provenance,
            versioned_data_card=None,
        ).to_canonical_dict(require_gpai_data_provenance=True)
    assert exc_missing_card.value.reason == "missing_versioned_data_card"


def test_pretraining_promotion_rejects_missing_or_disguised_hybrid_expressivity_class_arch_g1() -> (
    None
):
    """Teste consumidor ARCH-G1: contrato ArchitectureSpec, manifesto e PretrainingPromotionGate fail-closed."""
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.independent_assurance import (
        AssuranceGateStatus,
        PretrainingPromotionBundle,
        PretrainingPromotionError,
        PretrainingPromotionGate,
    )
    from arkhe_runtime.model_artifact_manifest import (
        ModelArtifactManifestError,
        PretrainingArchitectureMetadata,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
        REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS,
        REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
        ExpressivityClass,
        PretrainingArchContractError,
        compute_arch_g1_digest,
    )

    # 1. ArchitectureSpec rejeita híbrido disfarçado no __post_init__ (ARCH_G1_HYBRID_DISGUISED_AS_PURE)
    for bad_kwargs in (
        {
            "architecture_family": "ssm_linear",
            "expressivity_class": ExpressivityClass.TC0_SSM_LINEAR,
            "uses_external_tools": True,
            "uses_external_memory": False,
        },
        {
            "architecture_family": "dense_transformer",
            "expressivity_class": ExpressivityClass.TC0,
            "uses_external_tools": False,
            "uses_external_memory": True,
        },
        {
            "architecture_family": "hybrid_rag_ssm",
            "expressivity_class": ExpressivityClass.TC0_SSM_LINEAR,
            "uses_external_tools": False,
            "uses_external_memory": False,
        },
        {
            "architecture_family": "ssm_linear",
            "expressivity_class": "SSM melhorado",
            "uses_external_tools": False,
            "uses_external_memory": False,
        },
    ):
        with pytest.raises(PretrainingArchContractError) as exc_arch:
            ArchitectureSpec(
                scale_tier=ScaleTier.DEBUG_MUP,
                total_params=100_000_000,
                active_params=100_000_000,
                attention_type="GQA",
                qk_norm=True,
                qat_or_bitllm_compatible=True,
                **bad_kwargs,
            )
        assert exc_arch.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    # 2. ArchitectureSpec aceita HYBRID_EXPLICIT_STATE quando declara ferramentas/memória externa
    valid_hybrid_arch = ArchitectureSpec(
        scale_tier=ScaleTier.DEBUG_MUP,
        architecture_family="hybrid_rag_ssm",
        total_params=100_000_000,
        active_params=100_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=True,
    )
    arch_canonical = valid_hybrid_arch.to_canonical_dict()
    assert arch_canonical["expressivity_class"] == "HYBRID_EXPLICIT_STATE"
    assert arch_canonical["uses_external_tools"] is True
    assert arch_canonical["uses_external_memory"] is True
    assert arch_canonical["arch_g1_digest"] == valid_hybrid_arch.arch_g1_digest()

    # 3. PretrainingArchitectureMetadata propaga expressivity_class no digest canônico e bloqueia disfarce
    disguised_meta = PretrainingArchitectureMetadata(
        attention_type="GQA",
        qk_norm=True,
        rope_enabled=True,
        rope_theta=10_000.0,
        d_model=256,
        n_layers=4,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=768,
        vocab_size=32_000,
        max_seq_len=1024,
        total_params=10_000_000,
        active_params=10_000_000,
        mup_enabled=True,
        expressivity_class=ExpressivityClass.TC0_SSM_LINEAR.value,
        uses_external_tools=True,
    )
    with pytest.raises(ModelArtifactManifestError) as exc_meta:
        disguised_meta.to_canonical_dict()
    assert exc_meta.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    valid_meta_tc0 = replace(
        disguised_meta,
        expressivity_class=ExpressivityClass.TC0.value,
        uses_external_tools=False,
    )
    valid_meta_hybrid = replace(
        disguised_meta,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
        uses_external_tools=True,
    )
    assert sha256_jcs_canonical(valid_meta_tc0.to_canonical_dict()) != sha256_jcs_canonical(
        valid_meta_hybrid.to_canonical_dict()
    )

    # 4. PretrainingPromotionGate.assert_eligible() rejeita ausência, disfarce e OUT_OF_CLASS
    gate = PretrainingPromotionGate(min_external_replications=1)
    hybrid_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
    )
    base_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=HEX_A,
        isoflop_forecast_id="isoflop-fc-arch-g1-contract",
        f2_independent_eval_digest=HEX_1,
        f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        weights_sha256=HEX_2,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98, "ece": 0.03},
        f6_decision_digest=HEX_D,
        shard_report_digest=HEX_B,
        mup_evidence_digest=HEX_C,
        tokenizer_digest=HEX_1,
        algorithm_card_digest=HEX_A,
        algorithm_id="A21",
        derived_epistemic_state="EMPIRICALLY_TESTED",
        epistemic_derivation_digest=HEX_B,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        arch_g1_digest=hybrid_digest,
        permutation_composition_status="IN_CLASS",
        permutation_composition_digest=HEX_C,
        negative_boundary_digest=HEX_D,
        generalization_hypothesis_digest=HEX_A,
        generalization_gate_passed=True,
        training_data_provenance_digest=HEX_B,
        versioned_data_card_digest=HEX_C,
        global_agi_validated=False,
    )

    with pytest.raises(PretrainingPromotionError) as exc_missing:
        gate.assert_eligible(
            replace(base_bundle, expressivity_class=None, arch_g1_digest=None),
            expected_weights_sha256=HEX_2,
            now=1_760_000_300,
        )
    assert REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS in exc_missing.value.reasons

    with pytest.raises(PretrainingPromotionError) as exc_disguised:
        gate.assert_eligible(
            replace(
                base_bundle,
                expressivity_class=ExpressivityClass.TC0_SSM_LINEAR,
                uses_external_tools=True,
                arch_g1_digest=None,
            ),
            expected_weights_sha256=HEX_2,
            now=1_760_000_300,
        )
    assert REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE in exc_disguised.value.reasons

    with pytest.raises(PretrainingPromotionError) as exc_ooc:
        gate.assert_eligible(
            replace(
                base_bundle,
                expressivity_class=ExpressivityClass.OUT_OF_CLASS,
                uses_external_tools=False,
                arch_g1_digest=None,
            ),
            expected_weights_sha256=HEX_2,
            now=1_760_000_300,
        )
    assert REASON_ARCH_G1_OUT_OF_CLASS_REJECTED in exc_ooc.value.reasons

    ok_dec = gate.assert_eligible(
        base_bundle,
        expected_weights_sha256=HEX_2,
        now=1_760_000_300,
    )
    assert ok_dec.eligible is True
    assert ok_dec.global_agi_validated is False


def test_gpai_promotion_rejects_missing_consent_legal_basis_or_datacard() -> None:
    """Teste consumidor fail-closed: promoção GPAI rejeita ausência de consent_status, base legal ou VersionedDataCard."""
    from arkhe_runtime.experiment_contract import (
        TrainingDataProvenanceRecord,
        VersionedDataCard,
        validate_gpai_training_data_provenance,
    )

    _, eval_pub_hex = generate_evaluator_keypair()
    _, exec_pub_hex = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub_hex, exec_pub_hex=exec_pub_hex)

    valid_record = TrainingDataProvenanceRecord(
        source="arkhe-curated/pt-br-tech-code-v1",
        license="Apache-2.0",
        consent_status="OPEN_LICENSE_VERIFIED",
        copyright_legal_basis="EXPLICIT_LICENSE_GRANT",
        contamination_flags=(),
        benchmark_overlap_impact="NONE",
    )
    valid_datacard = VersionedDataCard(
        version="1.0.0",
        hash=DEFAULT_PTBR_FERTILITY_CORPUS_SHA256,
        changelog=(
            "v1.0.0: congelamento inicial do corpus pt-BR técnico e código com filtro F2/F6.",
        ),
    )

    # 1. Caminho positivo: proveniência completa + data card versionado passam na promoção GPAI
    gpai_manifest = replace(
        base_manifest,
        is_gpai_promotion=True,
        training_data_provenance=(valid_record,),
        versioned_data_card=valid_datacard,
    )
    gpai_manifest.validate()
    canonical = gpai_manifest.to_canonical_dict()
    assert canonical["is_gpai_promotion"] is True
    assert len(canonical["training_data_provenance"]) == 1
    assert canonical["versioned_data_card"]["version"] == "1.0.0"

    # Alterar data card ou proveniência altera dataset_seed_digest (invalidação transitiva F0-I06)
    updated_datacard = replace(
        valid_datacard,
        version="1.0.1",
        changelog=(
            *valid_datacard.changelog,
            "v1.0.1: remoção de shards com opt-out TDM.",
        ),
    )
    updated_manifest = replace(gpai_manifest, versioned_data_card=updated_datacard)
    assert (
        updated_manifest.dependency_graph().dataset_seed_digest
        != gpai_manifest.dependency_graph().dataset_seed_digest
    )

    # 2. Promoção GPAI sem registros de proveniência -> rejeitada fail-closed
    with pytest.raises(ExperimentContractError) as exc_no_prov:
        replace(gpai_manifest, training_data_provenance=()).validate()
    assert exc_no_prov.value.reason == "missing_training_data_provenance"

    # 3. Promoção GPAI sem consent_status ou com consent_status revogado/inválido -> rejeitada fail-closed
    for bad_consent in ("", "   ", "UNKNOWN", "OPT_OUT", "REVOKED"):
        bad_rec = replace(valid_record, consent_status=bad_consent)
        with pytest.raises(ExperimentContractError) as exc_consent:
            replace(gpai_manifest, training_data_provenance=(bad_rec,)).validate()
        assert exc_consent.value.reason == "invalid_consent_status"

    # 4. Promoção GPAI sem copyright_legal_basis válida -> rejeitada fail-closed
    for bad_basis in ("", "NONE", "PENDING_REVIEW", "UNVERIFIED"):
        bad_rec = replace(valid_record, copyright_legal_basis=bad_basis)
        with pytest.raises(ExperimentContractError) as exc_basis:
            replace(gpai_manifest, training_data_provenance=(bad_rec,)).validate()
        assert exc_basis.value.reason == "invalid_copyright_legal_basis"

    # 5. Promoção GPAI com contamination_flags não vazias ou benchmark_overlap_impact não mitigado -> rejeitada fail-closed
    with pytest.raises(ExperimentContractError) as exc_flag:
        replace(
            gpai_manifest,
            training_data_provenance=(
                replace(valid_record, contamination_flags=("f2_ngram_overlap_detected",)),
            ),
        ).validate()
    assert exc_flag.value.reason == "gpai_training_data_contamination_flagged"

    with pytest.raises(ExperimentContractError) as exc_impact:
        replace(
            gpai_manifest,
            training_data_provenance=(
                replace(valid_record, benchmark_overlap_impact="UNMITIGATED_HIGH"),
            ),
        ).validate()
    assert exc_impact.value.reason == "invalid_benchmark_overlap_impact"

    # 6. Promoção GPAI sem VersionedDataCard ou com versão/hash/changelog inválidos -> rejeitada fail-closed
    with pytest.raises(ExperimentContractError) as exc_no_card:
        replace(gpai_manifest, versioned_data_card=None).validate()
    assert exc_no_card.value.reason == "missing_versioned_data_card"

    with pytest.raises(ExperimentContractError) as exc_bad_ver:
        validate_gpai_training_data_provenance(
            (valid_record,),
            replace(valid_datacard, version="latest"),
        )
    assert exc_bad_ver.value.reason == "invalid_data_card_version"

    with pytest.raises(ExperimentContractError) as exc_zero_hash:
        validate_gpai_training_data_provenance(
            (valid_record,),
            replace(valid_datacard, hash="0" * 64),
        )
    assert exc_zero_hash.value.reason == "zero_data_card_hash"

    with pytest.raises(ExperimentContractError) as exc_empty_changelog:
        validate_gpai_training_data_provenance(
            (valid_record,),
            replace(valid_datacard, changelog=()),
        )
    assert exc_empty_changelog.value.reason == "empty_data_card_changelog"

    # 7. Pipeline F1 PretrainingDataTokenizerContract com require_gpai_provenance=True exige proveniência e data card
    pretraining_contract = _build_pretraining_contract()
    with pytest.raises(ExperimentContractError) as exc_f1_pipe:
        validate_pretraining_data_contract(pretraining_contract, require_gpai_provenance=True)
    assert exc_f1_pipe.value.reason == "missing_training_data_provenance"

    gpai_pretraining_contract = replace(
        pretraining_contract,
        training_data_provenance=(valid_record,),
        data_card=valid_datacard,
    )
    validate_pretraining_data_contract(gpai_pretraining_contract, require_gpai_provenance=True)


def test_f1_arch_expressivity_contract_rejects_missing_or_disguised_hybrid_arch_g1() -> None:
    """ARCH-G1: ArchitectureSpec e ArchExpressivityDeclaration bloqueiam expressivity_class ausente ou híbrido disfarçado."""
    from arkhe_runtime.arch_expressivity_contract import (
        REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        REASON_INVALID_EXPRESSIVITY_CLASS,
        REASON_MISSING_EXPRESSIVITY_CLASS,
        ArchExpressivityContractError,
        ArchExpressivityDeclaration,
        ExpressivityClass,
        validate_arch_expressivity_declaration,
    )

    base_arch = ArchitectureSpec(
        scale_tier=ScaleTier.LOCAL_FIRST,
        architecture_family="dense_transformer",
        total_params=3_000_000_000,
        active_params=3_000_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        mup_enabled=True,
        expressivity_class=ExpressivityClass.TC0,
    )
    canonical = base_arch.to_canonical_dict()
    assert canonical["expressivity_class"] == "TC0"
    assert canonical["uses_external_tools"] is False

    # Ausente -> falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_missing:
        replace(base_arch, expressivity_class=None).to_canonical_dict()
    assert exc_missing.value.reason == REASON_MISSING_EXPRESSIVITY_CLASS

    # Inválido -> falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_invalid:
        replace(base_arch, expressivity_class="SUPER_TC0").to_canonical_dict()
    assert exc_invalid.value.reason == REASON_INVALID_EXPRESSIVITY_CLASS

    # Híbrido disfarçado como TC0 -> falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_disguised:
        replace(base_arch, uses_external_tools=True).to_canonical_dict()
    assert exc_disguised.value.reason == REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS

    with pytest.raises(ArchExpressivityContractError) as exc_decl:
        validate_arch_expressivity_declaration(
            ArchExpressivityDeclaration(
                expressivity_class=ExpressivityClass.NC1,
                architecture_family="rag_transformer",
            )
        )
    assert exc_decl.value.reason == REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS

    # HYBRID_EXPLICIT_STATE sem nenhum sinal externo/híbrido -> falha fechado
    with pytest.raises(ArchExpressivityContractError) as exc_empty_hybrid:
        validate_arch_expressivity_declaration(
            ArchExpressivityDeclaration(
                expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
                architecture_family="dense_transformer",
                uses_external_tools=False,
                uses_external_memory=False,
                uses_explicit_state_scratchpad=False,
                external_capabilities=(),
            )
        )
    assert exc_empty_hybrid.value.reason == REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS

    # Híbrido declarado explicitamente como HYBRID_EXPLICIT_STATE -> aceito
    hybrid_arch = replace(
        base_arch,
        architecture_family="hybrid_tool_transformer",
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        external_capabilities=("code_sandbox",),
    )
    hybrid_canonical = hybrid_arch.to_canonical_dict()
    assert hybrid_canonical["expressivity_class"] == "HYBRID_EXPLICIT_STATE"
    assert hybrid_canonical["external_capabilities"] == ["code_sandbox"]


def test_arch_g1_digest_delegates_to_canonical_declaration() -> None:
    """ARCH-G1: compute_arch_g1_digest delega integralmente a validate_arch_expressivity_declaration(...).to_canonical_dict()."""
    from arkhe_runtime.arch_expressivity_contract import (
        ArchExpressivityDeclaration,
        ExpressivityClass,
        validate_arch_expressivity_declaration,
    )
    from arkhe_runtime.arch_expressivity_contract import (
        compute_arch_g1_digest as compute_canonical_arch_g1_digest,
    )
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical
    from arkhe_runtime.model_artifact_manifest import PretrainingArchitectureMetadata
    from arkhe_runtime.pretraining_arch_contract import (
        REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
        PretrainingArchContractError,
        compute_arch_g1_digest,
        validate_expressivity_class_arch_g1,
    )

    decl = ArchExpressivityDeclaration(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("wormgraph_memory", "python_repl"),
    )
    expected_digest = sha256_jcs_canonical(
        validate_arch_expressivity_declaration(decl).to_canonical_dict()
    )
    assert expected_digest == decl.canonical_digest()
    assert expected_digest == compute_canonical_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "WORMGRAPH_MEMORY", "python_repl"),
    )

    # compute_arch_g1_digest em pretraining_arch_contract DEVE delegar à mesma fonte única
    delegated_digest = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "wormgraph_memory"),
    )
    assert delegated_digest == expected_digest

    # Alterar scratchpad ou external_capabilities altera o digest canônico
    digest_no_scratchpad = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=False,
        external_capabilities=("python_repl", "wormgraph_memory"),
    )
    assert digest_no_scratchpad != expected_digest

    digest_diff_caps = compute_arch_g1_digest(
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "bash_exec"),
    )
    assert digest_diff_caps != expected_digest

    # ArchitectureSpec e PretrainingArchitectureMetadata produzem exatamente o mesmo digest canônico
    arch_spec = ArchitectureSpec(
        scale_tier=ScaleTier.LOCAL_FIRST,
        architecture_family="hybrid_tool_transformer",
        total_params=3_000_000_000,
        active_params=3_000_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        mup_enabled=True,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE,
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("wormgraph_memory", "python_repl"),
    )
    assert arch_spec.arch_g1_digest() == expected_digest
    assert arch_spec.to_canonical_dict()["arch_g1_digest"] == expected_digest

    arch_meta = PretrainingArchitectureMetadata(
        attention_type="GQA",
        qk_norm=True,
        rope_enabled=True,
        rope_theta=10_000.0,
        d_model=256,
        n_layers=4,
        n_heads=8,
        n_kv_heads=2,
        ffn_hidden_dim=768,
        vocab_size=32_000,
        max_seq_len=1024,
        total_params=10_000_000,
        active_params=10_000_000,
        mup_enabled=True,
        expressivity_class=ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
        architecture_family="hybrid_tool_transformer",
        uses_external_tools=True,
        uses_external_memory=False,
        uses_explicit_state_scratchpad=True,
        external_capabilities=("python_repl", "wormgraph_memory"),
    )
    assert arch_meta.arch_g1_digest() == expected_digest
    assert arch_meta.to_canonical_dict()["arch_g1_digest"] == expected_digest

    # Regra anti-disfarce unificada: scratchpad ou external_capabilities sob TC0 falha fechado
    with pytest.raises(PretrainingArchContractError) as exc_scratchpad:
        validate_expressivity_class_arch_g1(
            expressivity_class=ExpressivityClass.TC0,
            uses_explicit_state_scratchpad=True,
        )
    assert exc_scratchpad.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE

    with pytest.raises(PretrainingArchContractError) as exc_caps:
        compute_arch_g1_digest(
            expressivity_class=ExpressivityClass.TC0,
            external_capabilities=("python_repl",),
        )
    assert exc_caps.value.reason == REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE


def test_f1_fertility_and_shard_ingestion_rejects_permissive_json_f0_1(tmp_path: Path) -> None:
    """Ingestão F1/Tokenizer rejeita fail-closed chave duplicada, colisão NFC/NFD e NaN/Infinity (F0.1)."""
    repo_root = Path(__file__).resolve().parents[3]
    script_path = (
        repo_root / "cognition" / "arkhe-runtime" / "scripts" / "benchmark_bpe_fertility.py"
    )
    spec_loader = importlib.util.spec_from_file_location("benchmark_bpe_fertility", script_path)
    assert spec_loader is not None and spec_loader.loader is not None
    bench_mod = importlib.util.module_from_spec(spec_loader)
    spec_loader.loader.exec_module(bench_mod)

    valid_lines = [
        '{"sample_id": "pt-1", "domain": "pt-br", "text": "governanca verificavel em portugues"}',
        '{"sample_id": "code-1", "domain": "code", "text": "def verificar_contrato(x): return x"}',
        '{"sample_id": "dig-1", "domain": "digits", "text": "2026 4200"}',
    ]

    adversarial_cases = [
        (
            "duplicate_text_key",
            '{"sample_id": "pt-dup", "domain": "pt-br", "text": "original", "text": "sobrescrito"}',
            '{"text": "original", "text": "sobrescrito"}',
            "jcs_duplicate_key",
        ),
        (
            "nfc_nfd_collision",
            (
                '{"sample_id": "pt-nfc", "domain": "pt-br", "text": "ok", '
                '"caf\\u00e9": 1, "cafe\\u0301": 2}'
            ),
            '{"text": "ok", "caf\\u00e9": 1, "cafe\\u0301": 2}',
            "jcs_nfc_key_collision",
        ),
        (
            "nan_constant",
            '{"sample_id": "pt-nan", "domain": "pt-br", "text": "ok", "weight": NaN}',
            '{"text": "ok", "weight": NaN}',
            "invalid_jcs_non_finite_number",
        ),
        (
            "infinity_constant",
            '{"sample_id": "pt-inf", "domain": "pt-br", "text": "ok", "weight": Infinity}',
            '{"text": "ok", "weight": Infinity}',
            "invalid_jcs_non_finite_number",
        ),
        (
            "neg_infinity_constant",
            '{"sample_id": "pt-ninf", "domain": "pt-br", "text": "ok", "weight": -Infinity}',
            '{"text": "ok", "weight": -Infinity}',
            "invalid_jcs_non_finite_number",
        ),
    ]

    for case_name, corpus_bad_line, shard_bad_line, expected_reason in adversarial_cases:
        corpus_file = tmp_path / f"corpus_{case_name}.jsonl"
        corpus_payload = ("\n".join([*valid_lines, corpus_bad_line]) + "\n").encode("utf-8")
        corpus_file.write_bytes(corpus_payload)
        corpus_sha = hashlib.sha256(corpus_payload).hexdigest()

        with pytest.raises(ExperimentContractError) as exc_measure:
            measure_bpe_tokenizer_fertility(
                lambda text: text.split(),
                corpus_file,
                corpus_sha,
                vocab_size=32_000,
            )
        assert exc_measure.value.reason == expected_reason, (
            f"measure_bpe_tokenizer_fertility falhou em mapear {case_name}: "
            f"{exc_measure.value.reason}"
        )

        with pytest.raises(ExperimentContractError) as exc_corpus:
            bench_mod.load_fertility_corpus(corpus_file)
        assert exc_corpus.value.reason == expected_reason, (
            f"load_fertility_corpus falhou em mapear {case_name}: {exc_corpus.value.reason}"
        )

        shard_file = tmp_path / f"shard_{case_name}.jsonl"
        shard_file.write_text(shard_bad_line + "\n", encoding="utf-8")
        with pytest.raises(ExperimentContractError) as exc_shard:
            bench_mod.load_f1_shard_texts([shard_file])
        assert exc_shard.value.reason == expected_reason, (
            f"load_f1_shard_texts falhou em mapear {case_name}: {exc_shard.value.reason}"
        )


def test_mixed_precision_bf16_fp16_fp8_contract_fail_closed() -> None:
    """Valida fail-closed o contrato de Mixed Precision (BF16/FP16/FP8) e grad_clip_norm."""
    base_contract = _build_valid_local_first_pretraining_contract()

    # 1. BF16 válido: sem loss scaling, acumulador FP32, grad_clip_norm > 0
    bf16_valid = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="none",
            grad_clip_norm=1.0,
        ),
    )
    assert validate_arch_optimizer_contract(bf16_valid) == bf16_valid
    assert bf16_valid.numeric_precision.to_canonical_dict()["grad_clip_norm"] == 1.0

    # BF16 com dynamic_grad_scaler ou init_scale deve falhar fechado
    for bad_bf16 in (
        NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="dynamic_grad_scaler",
            init_scale=65536.0,
        ),
        NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="none",
            init_scale=1024.0,
        ),
    ):
        with pytest.raises(PretrainingArchContractError) as exc_bf16:
            validate_arch_optimizer_contract(replace(base_contract, numeric_precision=bad_bf16))
        assert exc_bf16.value.reason == "bf16_forbids_loss_scaling"

    # 2. FP16 válido: exige loss_scaling_mode="dynamic_grad_scaler" com init_scale > 0
    fp16_valid = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="dynamic_grad_scaler",
            init_scale=65536.0,
            grad_clip_norm=0.5,
        ),
    )
    assert validate_arch_optimizer_contract(fp16_valid) == fp16_valid
    assert fp16_valid.contract_digest() != bf16_valid.contract_digest()

    # FP16 sem dynamic_grad_scaler -> rejeitado fail-closed
    fp16_no_scaler = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="none",
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp16_mode:
        validate_arch_optimizer_contract(fp16_no_scaler)
    assert exc_fp16_mode.value.reason == "fp16_requires_dynamic_grad_scaler"

    # FP16 com init_scale ausente, <= 0 ou não finito -> rejeitado fail-closed
    for bad_scale in (None, 0.0, -512.0, float("nan"), float("inf")):
        fp16_bad_scale = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="FP16",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                loss_scaling_mode="dynamic_grad_scaler",
                init_scale=bad_scale,
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_scale:
            validate_arch_optimizer_contract(fp16_bad_scale)
        assert exc_scale.value.reason == "invalid_loss_scaling_init_scale"

    # 3. FP8 válido: delayed_scaling e current_scaling com amax_history_len >= 1 e E4M3_FWD_E5M2_BWD
    for strategy, hist_len in (("delayed_scaling", 16), ("current_scaling", 1)):
        fp8_valid = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="FP8",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                fp8_scaling_strategy=strategy,
                fp8_amax_history_len=hist_len,
                fp8_format="E4M3_FWD_E5M2_BWD",
                grad_clip_norm=1.0,
            ),
        )
        assert validate_arch_optimizer_contract(fp8_valid) == fp8_valid

    # FP8 sem fp8_scaling_strategy -> rejeitado fail-closed
    fp8_missing_strategy = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP8",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            fp8_amax_history_len=16,
            fp8_format="E4M3_FWD_E5M2_BWD",
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp8_strat:
        validate_arch_optimizer_contract(fp8_missing_strategy)
    assert exc_fp8_strat.value.reason == "fp8_missing_scaling_strategy"

    # FP8 com estratégia inválida -> rejeitado fail-closed
    fp8_bad_strategy = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP8",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            fp8_scaling_strategy="static_scaling",
            fp8_amax_history_len=16,
            fp8_format="E4M3_FWD_E5M2_BWD",
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp8_bad_strat:
        validate_arch_optimizer_contract(fp8_bad_strategy)
    assert exc_fp8_bad_strat.value.reason == "fp8_invalid_scaling_strategy"

    # FP8 com fp8_amax_history_len <= 0 ou ausente -> rejeitado fail-closed
    for bad_hist in (None, 0, -4):
        fp8_bad_hist = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="FP8",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                fp8_scaling_strategy="delayed_scaling",
                fp8_amax_history_len=bad_hist,
                fp8_format="E4M3_FWD_E5M2_BWD",
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_fp8_hist:
            validate_arch_optimizer_contract(fp8_bad_hist)
        assert exc_fp8_hist.value.reason == "fp8_invalid_amax_history_len"

    # FP8 com fp8_format incorreto -> rejeitado fail-closed
    fp8_bad_fmt = replace(
        base_contract,
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP8",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            fp8_scaling_strategy="delayed_scaling",
            fp8_amax_history_len=16,
            fp8_format="E4M3_ONLY",
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp8_fmt:
        validate_arch_optimizer_contract(fp8_bad_fmt)
    assert exc_fp8_fmt.value.reason == "fp8_invalid_format"

    # 4. master_accumulator_dtype != FP32 e grad_clip_norm <= 0 / NaN -> rejeitados fail-closed
    for dtype_mode in ("BF16", "FP16", "FP8"):
        kwargs: dict[str, Any] = {
            "compute_dtype": dtype_mode,
            "master_accumulator_dtype": "FP16",
            "z_loss_coeff": 1e-4,
        }
        if dtype_mode == "FP16":
            kwargs.update(loss_scaling_mode="dynamic_grad_scaler", init_scale=65536.0)
        elif dtype_mode == "FP8":
            kwargs.update(
                fp8_scaling_strategy="delayed_scaling",
                fp8_amax_history_len=16,
                fp8_format="E4M3_FWD_E5M2_BWD",
            )
        with pytest.raises(PretrainingArchContractError) as exc_master:
            validate_arch_optimizer_contract(
                replace(base_contract, numeric_precision=NumericPrecisionSpec(**kwargs))
            )
        assert exc_master.value.reason == "non_fp32_master_accumulator_rejected"

    for bad_clip in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(PretrainingArchContractError) as exc_clip:
            validate_arch_optimizer_contract(
                replace(
                    base_contract,
                    numeric_precision=NumericPrecisionSpec(
                        compute_dtype="BF16",
                        master_accumulator_dtype="FP32",
                        z_loss_coeff=1e-4,
                        grad_clip_norm=bad_clip,
                    ),
                )
            )
        assert exc_clip.value.reason == "invalid_grad_clip_norm"

    # 5. Exclusividade cross-dtype fail-closed: BF16/FP16 proíbem campos FP8; FP8 proíbe loss scaling
    fp8_only_field_cases: tuple[dict[str, Any], ...] = (
        {"fp8_scaling_strategy": "delayed_scaling"},
        {"fp8_amax_history_len": 16},
        {"fp8_format": "E4M3_FWD_E5M2_BWD"},
    )
    for fp8_field_kwargs in fp8_only_field_cases:
        bf16_with_fp8_field = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="BF16",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                loss_scaling_mode="none",
                **fp8_field_kwargs,
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_bf16_fp8:
            validate_arch_optimizer_contract(bf16_with_fp8_field)
        assert exc_bf16_fp8.value.reason == REASON_NON_FP8_FORBIDS_FP8_FIELDS

        fp16_with_fp8_field = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="FP16",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                loss_scaling_mode="dynamic_grad_scaler",
                init_scale=65536.0,
                **fp8_field_kwargs,
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_fp16_fp8:
            validate_arch_optimizer_contract(fp16_with_fp8_field)
        assert exc_fp16_fp8.value.reason == REASON_NON_FP8_FORBIDS_FP8_FIELDS

    for bad_fp8_scaling in (
        {"loss_scaling_mode": "dynamic_grad_scaler", "init_scale": 65536.0},
        {"loss_scaling_mode": "dynamic_grad_scaler", "init_scale": None},
        {"loss_scaling_mode": "none", "init_scale": 1024.0},
    ):
        fp8_with_loss_scaling = replace(
            base_contract,
            numeric_precision=NumericPrecisionSpec(
                compute_dtype="FP8",
                master_accumulator_dtype="FP32",
                z_loss_coeff=1e-4,
                fp8_scaling_strategy="delayed_scaling",
                fp8_amax_history_len=16,
                fp8_format="E4M3_FWD_E5M2_BWD",
                **bad_fp8_scaling,
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_fp8_ls:
            validate_arch_optimizer_contract(fp8_with_loss_scaling)
        assert exc_fp8_ls.value.reason == REASON_FP8_FORBIDS_LOSS_SCALING


def test_mixed_precision_runner_grad_scaler_delayed_fp8_and_nan_guard_zero_weight_updates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida GradScaler (FP16), DelayedScaling O(1) (FP8) e guarda NaN/Inf com zero updates de pesos."""
    import contextlib
    from collections import deque

    import numpy as np
    from arkhe_runtime import pretraining_mup_runner as runner
    from arkhe_runtime.pretraining_mup_runner import (
        MuPModelConfig,
        WSDSchedule,
        _simulate_fp8_e4m3_tensor,
        run_pretraining_steps,
    )

    schedule = WSDSchedule(peak_lr=1e-3, warmup_steps=1, stable_steps=1, decay_steps=1)

    # MuPModelConfig deve validar fail-closed FP16 sem GradScaler e FP8 sem estratégia
    with pytest.raises(PretrainingArchContractError) as exc_cfg_fp16:
        MuPModelConfig(compute_dtype="FP16", loss_scaling_mode="none")
    assert exc_cfg_fp16.value.reason == "fp16_requires_dynamic_grad_scaler"

    with pytest.raises(PretrainingArchContractError) as exc_cfg_fp8:
        MuPModelConfig(compute_dtype="FP8")
    assert exc_cfg_fp8.value.reason == "fp8_missing_scaling_strategy"

    try:
        import torch
    except ImportError:
        torch = None

    if torch is not None:
        # 1. FP16 instancia torch.amp.GradScaler e completa o loop de treino
        scaler_calls: list[dict[str, Any]] = []
        real_grad_scaler = torch.amp.GradScaler

        def _spy_grad_scaler(*args: Any, **kwargs: Any) -> Any:
            scaler_calls.append({"args": args, "kwargs": kwargs})
            return real_grad_scaler(*args, **kwargs)

        monkeypatch.setattr(torch.amp, "GradScaler", _spy_grad_scaler)
        fp16_cfg = MuPModelConfig(
            vocab_size=32,
            d_model=32,
            base_d_model=32,
            n_layers=1,
            n_heads=2,
            n_kv_heads=1,
            ffn_hidden_dim=64,
            max_seq_len=16,
            compute_dtype="FP16",
            loss_scaling_mode="dynamic_grad_scaler",
            init_scale=1024.0,
            grad_clip_norm=0.75,
        )
        fp16_summary = run_pretraining_steps(
            fp16_cfg, schedule, device="cpu", batch_size=2, seq_len=8, seed=11
        )
        assert len(scaler_calls) == 1
        assert scaler_calls[0]["kwargs"].get("init_scale") == 1024.0
        assert fp16_summary.numeric_precision.compute_dtype == "FP16"
        assert fp16_summary.numeric_precision.loss_scaling_mode == "dynamic_grad_scaler"
        assert fp16_summary.numeric_precision.grad_clip_norm == 0.75

        # 2. FP8 Delayed Scaling usa janela deslizante deque O(1) em _simulate_fp8_e4m3_tensor
        history: deque[float] = deque(maxlen=3)
        t1 = torch.tensor([10.0, -2.0], dtype=torch.float32)
        t2 = torch.tensor([1.0, -0.5], dtype=torch.float32)
        t3 = torch.tensor([2.0, -1.0], dtype=torch.float32)
        t4 = torch.tensor([0.5, -0.25], dtype=torch.float32)
        _simulate_fp8_e4m3_tensor(t1, amax_history=history, scaling_strategy="delayed_scaling")
        assert list(history) == [10.0]
        q_delayed = _simulate_fp8_e4m3_tensor(
            t2, amax_history=history, scaling_strategy="delayed_scaling"
        )
        q_current = _simulate_fp8_e4m3_tensor(t2, scaling_strategy="current_scaling")
        assert list(history) == [10.0, 1.0]
        # Com amax histórico 10.0, quantização delayed difere do current_scaling (amax 1.0)
        assert not torch.equal(q_delayed, q_current)
        _simulate_fp8_e4m3_tensor(t3, amax_history=history, scaling_strategy="delayed_scaling")
        _simulate_fp8_e4m3_tensor(t4, amax_history=history, scaling_strategy="delayed_scaling")
        # deque(maxlen=3) descartou o 10.0 antigo em O(1)
        assert len(history) == 3
        assert list(history) == [1.0, 2.0, 0.5]

        fp8_cfg = MuPModelConfig(
            vocab_size=32,
            d_model=32,
            base_d_model=32,
            n_layers=1,
            n_heads=2,
            n_kv_heads=1,
            ffn_hidden_dim=64,
            max_seq_len=16,
            compute_dtype="FP8",
            fp8_scaling_strategy="delayed_scaling",
            fp8_amax_history_len=16,
            fp8_format="E4M3_FWD_E5M2_BWD",
            grad_clip_norm=1.0,
        )
        fp8_summary = run_pretraining_steps(
            fp8_cfg, schedule, device="cpu", batch_size=2, seq_len=8, seed=11
        )
        assert fp8_summary.numeric_precision.compute_dtype == "FP8"
        assert fp8_summary.numeric_precision.fp8_scaling_strategy == "delayed_scaling"
        assert fp8_summary.numeric_precision.fp8_amax_history_len == 16

        # 3. Teste negativo: injeção de NaN (loss e gradiente) comprova ZERO atualização de pesos
        bf16_cfg = MuPModelConfig(
            vocab_size=32,
            d_model=32,
            base_d_model=32,
            n_layers=1,
            n_heads=2,
            n_kv_heads=1,
            ffn_hidden_dim=64,
            max_seq_len=16,
            compute_dtype="BF16",
            grad_clip_norm=1.0,
        )
        captured_models: list[Any] = []
        initial_snapshots: list[dict[str, Any]] = []
        real_build_model = runner.build_mup_transformer_model

        def _capture_model(cfg: MuPModelConfig) -> Any:
            mdl = real_build_model(cfg)
            captured_models.append(mdl)
            initial_snapshots.append({k: v.detach().clone() for k, v in mdl.named_parameters()})
            return mdl

        monkeypatch.setattr(runner, "build_mup_transformer_model", _capture_model)

        # 3a. Loss NaN -> aborta antes de opt.step() sem alterar nenhum peso
        monkeypatch.setattr(
            runner,
            "compute_lm_loss_with_z_loss",
            lambda logits, targets, *, z_loss_coeff: (
                logits.sum() * float("nan"),
                float("nan"),
                float("nan"),
            ),
        )
        with pytest.raises(PretrainingArchContractError) as exc_nan_loss:
            run_pretraining_steps(bf16_cfg, schedule, device="cpu", batch_size=2, seq_len=8, seed=7)
        assert exc_nan_loss.value.reason == "non_finite_loss_or_grad"
        for name, param in captured_models[-1].named_parameters():
            assert torch.equal(param.detach(), initial_snapshots[-1][name]), (
                f"Peso {name} foi alterado apesar de loss NaN!"
            )

        # 3b. Gradiente NaN -> aborta antes de opt.step() sem alterar nenhum peso
        monkeypatch.undo()
        captured_models.clear()
        initial_snapshots.clear()
        monkeypatch.setattr(runner, "build_mup_transformer_model", _capture_model)

        def _inject_nan_grad_clip(params: Any, max_norm: float) -> Any:
            for p in params:
                if p.grad is not None:
                    p.grad.fill_(float("nan"))
            return torch.tensor(float("nan"))

        monkeypatch.setattr(torch.nn.utils, "clip_grad_norm_", _inject_nan_grad_clip)
        with pytest.raises(PretrainingArchContractError) as exc_nan_grad:
            run_pretraining_steps(bf16_cfg, schedule, device="cpu", batch_size=2, seq_len=8, seed=7)
        assert exc_nan_grad.value.reason == "non_finite_loss_or_grad"
        for name, param in captured_models[-1].named_parameters():
            assert torch.equal(param.detach(), initial_snapshots[-1][name]), (
                f"Peso {name} foi alterado apesar de gradiente NaN!"
            )
        return

    # Caminho sem PyTorch instalado: exercita a implementação real de run_pretraining_steps()
    # e _simulate_fp8_e4m3_tensor() com tensores determinísticos em NumPy comprovando zero updates.
    class _FakeTensor:
        def __init__(self, arr: np.ndarray, *, dtype: Any = np.float32) -> None:
            self.arr = np.asarray(arr, dtype=dtype)
            self.dtype = self.arr.dtype
            self.grad: _FakeTensor | None = None
            self.requires_grad = True

        def to(self, *, dtype: Any = None) -> _FakeTensor:
            return _FakeTensor(self.arr, dtype=dtype or self.dtype)

        def abs(self) -> _FakeTensor:
            return _FakeTensor(np.abs(self.arr), dtype=self.dtype)

        def amax(self) -> _FakeTensor:
            return _FakeTensor(np.array(np.max(self.arr), dtype=self.dtype), dtype=self.dtype)

        def clamp(self, min: float | None = None, max: float | None = None) -> _FakeTensor:
            return _FakeTensor(np.clip(self.arr, min, max), dtype=self.dtype)

        def round(self) -> _FakeTensor:
            return _FakeTensor(np.round(self.arr), dtype=self.dtype)

        def detach(self) -> _FakeTensor:
            return _FakeTensor(self.arr.copy(), dtype=self.dtype)

        def item(self) -> float:
            return float(self.arr.reshape(-1)[0])

        def backward(self) -> None:
            return None

        def __truediv__(self, other: Any) -> _FakeTensor:
            val = other.arr if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.arr / val, dtype=self.dtype)

        def __mul__(self, other: Any) -> _FakeTensor:
            val = other.arr if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.arr * val, dtype=self.dtype)

        def __add__(self, other: Any) -> _FakeTensor:
            val = other.arr if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.arr + val, dtype=self.dtype)

        def __sub__(self, other: Any) -> _FakeTensor:
            val = other.arr if isinstance(other, _FakeTensor) else other
            return _FakeTensor(self.arr - val, dtype=self.dtype)

    scaler_events: list[dict[str, Any]] = []

    class _FakeGradScaler:
        def __init__(
            self, device_type: str = "cpu", *, init_scale: float = 65536.0, enabled: bool = True
        ) -> None:
            scaler_events.append(
                {"device_type": device_type, "init_scale": init_scale, "enabled": enabled}
            )
            self.scale_val = init_scale
            self.enabled = enabled

        def scale(self, loss: _FakeTensor) -> _FakeTensor:
            return loss

        def unscale_(self, opt: Any) -> None:
            return None

        def step(self, opt: Any) -> None:
            opt.step()

        def update(self) -> None:
            return None

    class _FakeOpt:
        def __init__(self, params: Sequence[_FakeTensor], lr: float = 1e-3, **_: Any) -> None:
            self.params = list(params)
            self.param_groups = [{"lr": lr, "params": self.params}]
            self.step_count = 0

        def zero_grad(self, set_to_none: bool = True) -> None:
            for p in self.params:
                p.grad = None

        def step(self) -> None:
            self.step_count += 1
            for p in self.params:
                p.arr = p.arr + 1.0

    class _FakeModel:
        def __init__(self) -> None:
            self.w = _FakeTensor(np.array([[1.0, 2.0], [3.0, 4.0]], dtype=np.float32))
            self.last_activation_rms = 0.5

        def to(self, *, device: str = "cpu") -> _FakeModel:
            return self

        def train(self) -> None:
            return None

        def parameters(self) -> list[_FakeTensor]:
            return [self.w]

        def __call__(self, x: Any) -> _FakeTensor:
            return self.w

    class _FakeTorch:
        float32 = np.float32
        bfloat16 = "bfloat16"
        float16 = "float16"

        class amp:
            GradScaler = _FakeGradScaler

            @staticmethod
            def autocast(device_type: str, dtype: Any) -> Any:
                return contextlib.nullcontext()

        class optim:
            AdamW = _FakeOpt

        class nn:
            class utils:
                @staticmethod
                def clip_grad_norm_(params: Any, max_norm: float) -> _FakeTensor:
                    vals = [p.grad.arr for p in params if p.grad is not None]
                    if not vals:
                        return _FakeTensor(np.array([0.0], dtype=np.float32))
                    norm = float(np.sqrt(sum(float(np.sum(v * v)) for v in vals)))
                    return _FakeTensor(np.array([norm], dtype=np.float32))

        @staticmethod
        def manual_seed(seed: int) -> None:
            return None

        @staticmethod
        def isfinite(t: _FakeTensor) -> Any:
            class _BoolTensor:
                def __init__(self, val: bool) -> None:
                    self._val = val

                def all(self) -> _BoolTensor:
                    return self

                def item(self) -> bool:
                    return self._val

            return _BoolTensor(bool(np.all(np.isfinite(t.arr))))

    monkeypatch.setattr(runner, "require_torch", lambda: _FakeTorch)

    # 1. FP8 Delayed Scaling com deque O(1)
    history_np: deque[float] = deque(maxlen=2)
    q1 = _simulate_fp8_e4m3_tensor(
        _FakeTensor(np.array([10.0, -2.0], dtype=np.float32)),
        amax_history=history_np,
        scaling_strategy="delayed_scaling",
    )
    assert list(history_np) == [10.0]
    assert np.all(np.isfinite(q1.arr))
    q_delayed_np = _simulate_fp8_e4m3_tensor(
        _FakeTensor(np.array([1.0, -0.5], dtype=np.float32)),
        amax_history=history_np,
        scaling_strategy="delayed_scaling",
    )
    q_current_np = _simulate_fp8_e4m3_tensor(
        _FakeTensor(np.array([1.0, -0.5], dtype=np.float32)),
        scaling_strategy="current_scaling",
    )
    assert list(history_np) == [10.0, 1.0]
    assert not np.array_equal(q_delayed_np.arr, q_current_np.arr)
    _simulate_fp8_e4m3_tensor(
        _FakeTensor(np.array([0.5, -0.25], dtype=np.float32)),
        amax_history=history_np,
        scaling_strategy="delayed_scaling",
    )
    assert list(history_np) == [1.0, 0.5]

    # 2. FP16 instancia GradScaler e NaN loss aborta com zero updates de pesos
    model_fp16 = _FakeModel()
    initial_w_fp16 = model_fp16.w.arr.copy()
    fake_partition = runner.ParameterPartitionResult(
        muon_param_names=("blocks.0.attn.q_proj.weight",),
        adamw_param_names=("tok_emb.weight",),
        muon_params=(model_fp16.w,),
        adamw_params=(model_fp16.w,),
        muon_param_count=4,
        adamw_param_count=4,
        spec=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=1,
            stable_steps=1,
            decay_steps=1,
            muon_param_groups=("hidden_2d_attn",),
            adamw_param_groups=("embeddings", "lm_head", "norm_1d"),
        ),
    )
    monkeypatch.setattr(runner, "build_mup_transformer_model", lambda cfg: model_fp16)
    monkeypatch.setattr(runner, "partition_model_parameters", lambda *a, **kw: fake_partition)
    monkeypatch.setattr(runner, "build_muon_optimizer", lambda params, **kw: _FakeOpt(params))
    monkeypatch.setattr(
        runner,
        "export_qat_bitllm_metadata",
        lambda mdl: runner.QatBitllmExportReport(
            quantized_layer_count=1,
            total_params=4,
            quantized_params=4,
            layer_scales={"w": 1.0},
            export_digest="0" * 64,
        ),
    )
    monkeypatch.setattr(
        runner,
        "compute_lm_loss_with_z_loss",
        lambda logits, targets, *, z_loss_coeff: (
            _FakeTensor(np.array([1.5], dtype=np.float32)),
            1.4,
            0.1,
        ),
    )

    fp16_cfg = MuPModelConfig(
        compute_dtype="FP16",
        loss_scaling_mode="dynamic_grad_scaler",
        init_scale=2048.0,
        grad_clip_norm=0.5,
    )
    summary_fp16 = run_pretraining_steps(
        fp16_cfg,
        schedule,
        device="cpu",
        batches=[(0, 0), (0, 0), (0, 0)],
    )
    assert len(scaler_events) == 1
    assert scaler_events[0]["init_scale"] == 2048.0
    assert summary_fp16.numeric_precision.compute_dtype == "FP16"
    assert not np.array_equal(model_fp16.w.arr, initial_w_fp16)

    # 3. Injeção de NaN na loss -> PretrainingArchContractError(reason="non_finite_loss_or_grad") e ZERO updates
    model_nan = _FakeModel()
    snapshot_nan = model_nan.w.arr.copy()
    fake_partition_nan = replace(
        fake_partition, muon_params=(model_nan.w,), adamw_params=(model_nan.w,)
    )
    monkeypatch.setattr(runner, "build_mup_transformer_model", lambda cfg: model_nan)
    monkeypatch.setattr(runner, "partition_model_parameters", lambda *a, **kw: fake_partition_nan)
    monkeypatch.setattr(
        runner,
        "compute_lm_loss_with_z_loss",
        lambda logits, targets, *, z_loss_coeff: (
            _FakeTensor(np.array([float("nan")], dtype=np.float32)),
            float("nan"),
            float("nan"),
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_nan:
        run_pretraining_steps(
            MuPModelConfig(compute_dtype="BF16", grad_clip_norm=1.0),
            schedule,
            device="cpu",
            batches=[(0, 0), (0, 0), (0, 0)],
        )
    assert exc_nan.value.reason == "non_finite_loss_or_grad"
    assert np.array_equal(model_nan.w.arr, snapshot_nan)


def test_distributed_training_spec_fail_closed_topology_tp_vram_pipeline_and_jcs_digest() -> None:
    """Valida rejeição fail-closed de topologia, TP/atenção, VRAM DDP 30B–70B+, pipeline bubble e JCS RFC 8785."""
    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    base_manifest, _ = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    local_contract = _build_valid_local_first_pretraining_contract()
    baseline_digest = local_contract.contract_digest()
    assert "distributed_training" not in local_contract.to_canonical_dict()

    frontier_contract = replace(
        local_contract,
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.FRONTIER_MOE,
            architecture_family="hybrid_moe",
            total_params=70_000_000_000,
            active_params=8_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=False,
            mup_enabled=True,
            router_z_loss_coeff=5e-4,
        ),
    )

    # 1. dp_degree * tp_degree * pp_degree != world_size -> falha fechada
    bad_topology = DistributedTrainingSpec(
        world_size=8,
        dp_degree=4,
        tp_degree=4,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.FSDP_FULL_SHARD,
        n_heads=32,
        n_kv_heads=8,
    )
    with pytest.raises(PretrainingArchContractError) as exc_topo:
        validate_arch_optimizer_contract(replace(local_contract, distributed_training=bad_topology))
    assert exc_topo.value.reason == REASON_DIST_TOPOLOGY_MISMATCH

    # 2. TP > 1 sem n_heads/n_kv_heads ou com divisibilidade inválida -> falha fechada
    tp_missing_heads = DistributedTrainingSpec(
        world_size=4,
        dp_degree=1,
        tp_degree=4,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.ZERO_2,
    )
    with pytest.raises(PretrainingArchContractError) as exc_no_heads:
        validate_arch_optimizer_contract(
            replace(local_contract, distributed_training=tp_missing_heads)
        )
    assert exc_no_heads.value.reason == REASON_DIST_TP_MISSING_HEADS

    tp_bad_heads = DistributedTrainingSpec(
        world_size=4,
        dp_degree=1,
        tp_degree=4,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.ZERO_2,
        n_heads=30,
        n_kv_heads=6,
    )
    with pytest.raises(PretrainingArchContractError) as exc_heads:
        validate_arch_optimizer_contract(replace(local_contract, distributed_training=tp_bad_heads))
    assert exc_heads.value.reason == REASON_DIST_TP_HEADS_NOT_DIVISIBLE

    tp_bad_kv_heads = DistributedTrainingSpec(
        world_size=8,
        dp_degree=1,
        tp_degree=8,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.ZERO_2,
        n_heads=32,
        n_kv_heads=4,
    )
    with pytest.raises(PretrainingArchContractError) as exc_kv:
        validate_arch_optimizer_contract(
            replace(local_contract, distributed_training=tp_bad_kv_heads)
        )
    assert exc_kv.value.reason == REASON_DIST_TP_KV_HEADS_NOT_DIVISIBLE

    # 3. DDP puro em escala 30B–70B+ excedendo vram_per_gpu_gb -> rejeitado fail-closed
    ddp_70b = DistributedTrainingSpec(
        world_size=16,
        dp_degree=16,
        tp_degree=1,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.DDP,
        vram_per_gpu_gb=80.0,
        n_heads=64,
        n_kv_heads=8,
    )
    assert estimate_distributed_vram_gb(70_000_000_000, ddp_70b) > 80.0
    with pytest.raises(PretrainingArchContractError) as exc_vram_70b:
        validate_arch_optimizer_contract(replace(frontier_contract, distributed_training=ddp_70b))
    assert exc_vram_70b.value.reason == REASON_DIST_VRAM_BUDGET_EXCEEDED

    frontier_30b = replace(
        frontier_contract,
        architecture=replace(
            frontier_contract.architecture,
            total_params=30_000_000_000,
            active_params=4_000_000_000,
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_vram_30b:
        validate_arch_optimizer_contract(replace(frontier_30b, distributed_training=ddp_70b))
    assert exc_vram_30b.value.reason == REASON_DIST_VRAM_BUDGET_EXCEEDED

    # Ordenação monotônica de VRAM por estratégia: DDP > ZeRO-1 > ZeRO-2 == FSDP_SHARD_GRAD_OP > ZeRO-3 == FSDP_FULL_SHARD
    vram_ddp = estimate_distributed_vram_gb(70_000_000_000, ddp_70b)
    vram_z1 = estimate_distributed_vram_gb(
        70_000_000_000, replace(ddp_70b, sharding_strategy=ShardingStrategy.ZERO_1)
    )
    vram_z2 = estimate_distributed_vram_gb(
        70_000_000_000, replace(ddp_70b, sharding_strategy=ShardingStrategy.ZERO_2)
    )
    vram_fsdp_grad = estimate_distributed_vram_gb(
        70_000_000_000, replace(ddp_70b, sharding_strategy=ShardingStrategy.FSDP_SHARD_GRAD_OP)
    )
    vram_z3 = estimate_distributed_vram_gb(
        70_000_000_000, replace(ddp_70b, sharding_strategy=ShardingStrategy.ZERO_3)
    )
    vram_fsdp_full = estimate_distributed_vram_gb(
        70_000_000_000, replace(ddp_70b, sharding_strategy=ShardingStrategy.FSDP_FULL_SHARD)
    )
    assert vram_ddp > vram_z1 > vram_z2 > vram_z3
    assert vram_z2 == pytest.approx(vram_fsdp_grad)
    assert vram_z3 == pytest.approx(vram_fsdp_full)

    # Migrar 70B para FSDP_FULL_SHARD (dp=16) ou ZeRO-2 + TP/PP (1F1B) cabe em 80GB e passa
    fsdp_70b = replace(ddp_70b, sharding_strategy=ShardingStrategy.FSDP_FULL_SHARD)
    validate_arch_optimizer_contract(replace(frontier_contract, distributed_training=fsdp_70b))

    zero2_tp_pp_70b = DistributedTrainingSpec(
        world_size=32,
        dp_degree=4,
        tp_degree=4,
        pp_degree=2,
        sharding_strategy=ShardingStrategy.ZERO_2,
        pipeline_schedule=PipelineSchedule.ONE_F_ONE_B,
        num_microbatches=8,
        gradient_accumulation_steps=8,
        vram_per_gpu_gb=80.0,
        max_pipeline_bubble_ratio=0.25,
        n_heads=64,
        n_kv_heads=8,
    )
    validate_arch_optimizer_contract(
        replace(frontier_contract, distributed_training=zero2_tp_pp_70b)
    )

    # 4. pp_degree > 1 com pipeline_schedule == "none" ou bubble > teto -> falha fechada
    pp_none = DistributedTrainingSpec(
        world_size=32,
        dp_degree=4,
        tp_degree=4,
        pp_degree=2,
        sharding_strategy=ShardingStrategy.ZERO_2,
        pipeline_schedule=PipelineSchedule.NONE,
        num_microbatches=8,
        vram_per_gpu_gb=80.0,
        n_heads=64,
        n_kv_heads=8,
    )
    with pytest.raises(PretrainingArchContractError) as exc_pp_none:
        validate_arch_optimizer_contract(replace(frontier_contract, distributed_training=pp_none))
    assert exc_pp_none.value.reason == REASON_DIST_PP_REQUIRES_SCHEDULE

    pp_high_bubble = DistributedTrainingSpec(
        world_size=64,
        dp_degree=4,
        tp_degree=4,
        pp_degree=4,
        sharding_strategy=ShardingStrategy.ZERO_2,
        pipeline_schedule=PipelineSchedule.ONE_F_ONE_B,
        num_microbatches=4,
        vram_per_gpu_gb=80.0,
        max_pipeline_bubble_ratio=0.25,
        n_heads=64,
        n_kv_heads=8,
    )
    assert compute_pipeline_bubble_ratio(4, 4) == pytest.approx(3.0 / 7.0)
    with pytest.raises(PretrainingArchContractError) as exc_bubble:
        validate_arch_optimizer_contract(
            replace(frontier_contract, distributed_training=pp_high_bubble)
        )
    assert exc_bubble.value.reason == REASON_DIST_PIPELINE_BUBBLE_EXCEEDED

    # Schedule de pipeline sem PP (pp_degree == 1) -> falha fechada
    schedule_without_pp = DistributedTrainingSpec(
        world_size=16,
        dp_degree=16,
        tp_degree=1,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.FSDP_FULL_SHARD,
        pipeline_schedule=PipelineSchedule.INTERLEAVED_1F1B,
        vram_per_gpu_gb=80.0,
        n_heads=64,
        n_kv_heads=8,
    )
    with pytest.raises(PretrainingArchContractError) as exc_sched_no_pp:
        validate_arch_optimizer_contract(
            replace(frontier_contract, distributed_training=schedule_without_pp)
        )
    assert exc_sched_no_pp.value.reason == REASON_DIST_PIPELINE_SCHEDULE_WITHOUT_PP

    # Interleaved 1F1B dentro do teto de bubble passa
    pp_interleaved_ok = replace(
        pp_high_bubble,
        pipeline_schedule=PipelineSchedule.INTERLEAVED_1F1B,
        num_microbatches=16,
    )
    assert compute_pipeline_bubble_ratio(4, 16) == pytest.approx(3.0 / 19.0)
    validate_arch_optimizer_contract(
        replace(frontier_contract, distributed_training=pp_interleaved_ok)
    )

    # 5. Determinismo de seed por rank e serialização JCS RFC 8785
    non_det_seed = replace(fsdp_70b, deterministic_rank_seeding=False)
    with pytest.raises(PretrainingArchContractError) as exc_non_det:
        validate_arch_optimizer_contract(
            replace(frontier_contract, distributed_training=non_det_seed)
        )
    assert exc_non_det.value.reason == REASON_DIST_NON_DETERMINISTIC_RANK_SEED

    rank_seeds = [derive_rank_seed(17, r, world_size=8) for r in range(8)]
    assert len(set(rank_seeds)) == 8
    assert rank_seeds == [derive_rank_seed(17, r, world_size=8) for r in range(8)]

    contract_with_dist = replace(local_contract, distributed_training=fsdp_70b)
    assert contract_with_dist.contract_digest() != baseline_digest
    assert contract_with_dist.contract_digest() == sha256_jcs_canonical(
        contract_with_dist.to_canonical_dict()
    )
    assert fsdp_70b.canonical_digest() == sha256_jcs_canonical(fsdp_70b.to_canonical_dict())

    manifest_a = replace(base_manifest, pretraining_arch_contract=contract_with_dist)
    manifest_b = replace(
        base_manifest,
        pretraining_arch_contract=replace(
            local_contract,
            distributed_training=replace(fsdp_70b, gradient_accumulation_steps=4),
        ),
    )
    assert manifest_a.experiment_hash() != manifest_b.experiment_hash()


def test_fp16_distributed_vram_matches_bf16_and_rejects_budget_exceeded_fail_closed() -> None:
    """Garante que FP16 usa 2.0 bytes/parâmetro (igual a BF16) e rejeita orçamento VRAM excedido."""
    assert COMPUTE_DTYPE_PARAM_BYTES == {"BF16": 2.0, "FP16": 2.0, "FP8": 1.0}

    ddp_72gb = DistributedTrainingSpec(
        world_size=8,
        dp_degree=8,
        tp_degree=1,
        pp_degree=1,
        sharding_strategy=ShardingStrategy.DDP,
        vram_per_gpu_gb=72.0,
        n_heads=32,
        n_kv_heads=8,
    )
    vram_fp16 = estimate_distributed_vram_gb(5_000_000_000, ddp_72gb, compute_dtype="FP16")
    vram_bf16 = estimate_distributed_vram_gb(5_000_000_000, ddp_72gb, compute_dtype="BF16")
    vram_fp8 = estimate_distributed_vram_gb(5_000_000_000, ddp_72gb, compute_dtype="FP8")

    assert vram_fp16 == vram_bf16
    assert vram_fp16 == pytest.approx(74.50580596923828)
    assert vram_fp16 > 72.0
    assert vram_fp8 < 72.0

    local_contract = _build_valid_local_first_pretraining_contract()
    fp16_5b_contract = replace(
        local_contract,
        architecture=replace(local_contract.architecture, total_params=5_000_000_000),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="FP16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
            loss_scaling_mode="dynamic_grad_scaler",
            init_scale=65536.0,
        ),
        distributed_training=ddp_72gb,
    )
    with pytest.raises(PretrainingArchContractError) as exc_fp16_vram:
        validate_arch_optimizer_contract(fp16_5b_contract)
    assert exc_fp16_vram.value.reason == REASON_DIST_VRAM_BUDGET_EXCEEDED


def test_run_pretraining_steps_gradient_accumulation_equivalence_and_rank_sharding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida equivalência numérica de gradient_accumulation_steps=4 vs batch equivalente e sharding por rank."""
    import numpy as np
    from arkhe_runtime import pretraining_mup_runner as runner

    cfg = runner.build_scale_config("cpu_1m")
    schedule = runner.WSDSchedule(peak_lr=5e-3, warmup_steps=1, stable_steps=2, decay_steps=1)

    # 1. Rejeições fail-closed de gradient_accumulation_steps, rank e world_size
    for bad_ga in (0, -2, True):
        with pytest.raises(PretrainingArchContractError) as exc_ga:
            runner.run_pretraining_steps(
                cfg,
                schedule,
                gradient_accumulation_steps=bad_ga,  # type: ignore[arg-type]
            )
        assert exc_ga.value.reason == "invalid_gradient_accumulation_steps"

    for bad_ws in (0, -1, False):
        with pytest.raises(PretrainingArchContractError) as exc_ws:
            runner.run_pretraining_steps(
                cfg,
                schedule,
                world_size=bad_ws,  # type: ignore[arg-type]
            )
        assert exc_ws.value.reason == "invalid_world_size"

    for bad_rank in (-1, 2, True):
        with pytest.raises(PretrainingArchContractError) as exc_rank:
            runner.run_pretraining_steps(
                cfg,
                schedule,
                rank=bad_rank,  # type: ignore[arg-type]
                world_size=2,
            )
        assert exc_rank.value.reason == "invalid_rank"

    # 2. Sharding determinístico por rank/world_size (fatias disjuntas que recompõem o lote global)
    global_x = np.arange(8 * 4, dtype=np.int64).reshape(8, 4)
    global_y = global_x + 1
    r0_x, r0_y = runner.shard_batch_for_rank(global_x, global_y, rank=0, world_size=2)
    r1_x, r1_y = runner.shard_batch_for_rank(global_x, global_y, rank=1, world_size=2)
    assert r0_x.shape == (4, 4) and r1_x.shape == (4, 4)
    assert np.array_equal(np.concatenate([r0_x, r1_x], axis=0), global_x)
    assert np.array_equal(np.concatenate([r0_y, r1_y], axis=0), global_y)

    with pytest.raises(PretrainingArchContractError) as exc_indiv:
        runner.shard_batch_for_rank(global_x[:5], global_y[:5], rank=0, world_size=2)
    assert exc_indiv.value.reason == "batch_size_not_divisible_by_world_size"

    # 3. Equivalência numérica determinística: gradient_accumulation_steps=4 vs batch equivalente
    has_torch = importlib.util.find_spec("torch") is not None

    if has_torch:
        full_batches = list(
            runner._deterministic_token_batches(
                vocab_size=cfg.vocab_size,
                batch_size=8,
                seq_len=8,
                num_steps=schedule.total_steps,
                seed=41,
                device="cpu",
            )
        )
        micro_batches = [
            (x[i * 2 : (i + 1) * 2].clone(), y[i * 2 : (i + 1) * 2].clone())
            for x, y in full_batches
            for i in range(4)
        ]
        summary_full = runner.run_pretraining_steps(
            cfg,
            schedule,
            device="cpu",
            batch_size=8,
            seq_len=8,
            seed=17,
            batches=full_batches,
            gradient_accumulation_steps=1,
        )
        summary_accum = runner.run_pretraining_steps(
            cfg,
            schedule,
            device="cpu",
            batch_size=2,
            seq_len=8,
            seed=17,
            batches=micro_batches,
            gradient_accumulation_steps=4,
        )
        assert summary_accum.gradient_accumulation_steps == 4
        assert summary_full.lr_history == summary_accum.lr_history
        for loss_a, loss_b in zip(summary_full.loss_history, summary_accum.loss_history):
            assert loss_a == pytest.approx(loss_b, rel=1e-3, abs=1e-3)
        for z_a, z_b in zip(summary_full.z_loss_history, summary_accum.z_loss_history):
            assert z_a == pytest.approx(z_b, rel=1e-3, abs=1e-4)

        summary_r0 = runner.run_pretraining_steps(
            cfg,
            schedule,
            device="cpu",
            batch_size=8,
            seq_len=8,
            seed=17,
            batches=full_batches,
            rank=0,
            world_size=2,
        )
        summary_r0_repeat = runner.run_pretraining_steps(
            cfg,
            schedule,
            device="cpu",
            batch_size=8,
            seq_len=8,
            seed=17,
            batches=full_batches,
            rank=0,
            world_size=2,
        )
        summary_r1 = runner.run_pretraining_steps(
            cfg,
            schedule,
            device="cpu",
            batch_size=8,
            seq_len=8,
            seed=17,
            batches=full_batches,
            rank=1,
            world_size=2,
        )
        assert summary_r0.loss_history == summary_r0_repeat.loss_history
        assert summary_r0.loss_history != summary_r1.loss_history
        assert summary_r1.rank == 1 and summary_r1.world_size == 2
        return

    # Backend diferenciável determinístico em NumPy quando o extra opcional [pretrain] não está instalado:
    # exercita integralmente o loop real de run_pretraining_steps() (zero_grad, acumulação escalada, clip e step).
    class _NpParam:
        def __init__(self, data: np.ndarray) -> None:
            self.data = data.astype(np.float64, copy=True)
            self.grad: np.ndarray | None = None
            self.requires_grad = True

        @property
        def ndim(self) -> int:
            return self.data.ndim

        def numel(self) -> int:
            return int(self.data.size)

    class _NpScalarLoss:
        def __init__(self, value: float, backward_fn: Any) -> None:
            self._value = float(value)
            self._backward_fn = backward_fn

        def __truediv__(self, denom: float) -> _NpScalarLoss:
            d = float(denom)
            return _NpScalarLoss(self._value / d, lambda scale=1.0: self._backward_fn(scale / d))

        def backward(self) -> None:
            self._backward_fn(1.0)

        def detach(self) -> _NpScalarLoss:
            return self

        def item(self) -> float:
            return self._value

    class _NpDiffLM:
        def __init__(self, vocab_size: int, dim: int, seed: int) -> None:
            rng = np.random.default_rng(seed)
            self.tok_emb = _NpParam(rng.normal(0.0, 0.1, size=(vocab_size, dim)))
            self.attn_w = _NpParam(rng.normal(0.0, 0.1, size=(dim, dim)))
            self.ffn_w = _NpParam(rng.normal(0.0, 0.1, size=(dim, dim)))
            self.norm_w = _NpParam(np.ones((dim,), dtype=np.float64))
            self.lm_head = _NpParam(rng.normal(0.0, 0.1, size=(vocab_size, dim)))
            self.last_activation_rms = 0.0
            self._cache: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray] | None = None

        def to(self, *, device: str) -> _NpDiffLM:
            _ = device
            return self

        def train(self) -> _NpDiffLM:
            return self

        def named_parameters(self) -> list[tuple[str, _NpParam]]:
            return [
                ("tok_emb.weight", self.tok_emb),
                ("blocks.0.attn.q_proj.weight", self.attn_w),
                ("blocks.0.ffn.w_up.weight", self.ffn_w),
                ("final_norm.weight", self.norm_w),
                ("lm_head.weight", self.lm_head),
            ]

        def parameters(self) -> list[_NpParam]:
            return [p for _, p in self.named_parameters()]

        def __call__(self, input_ids: np.ndarray) -> tuple[_NpDiffLM, np.ndarray]:
            emb = self.tok_emb.data[input_ids]  # (B, T, D)
            h1 = emb @ self.attn_w.data.T
            h2 = h1 @ self.ffn_w.data.T
            h_norm = h2 * self.norm_w.data
            self.last_activation_rms = float(np.sqrt(np.mean(h2 * h2)))
            logits = h_norm @ self.lm_head.data.T  # (B, T, V)
            self._cache = (input_ids, emb, h1, h2)
            return self, logits

    class _NpOpt:
        def __init__(self, params: tuple[_NpParam, ...], lr: float, **_: Any) -> None:
            self.param_groups: list[dict[str, Any]] = [{"params": list(params), "lr": float(lr)}]

        def zero_grad(self, *, set_to_none: bool = True) -> None:
            for g in self.param_groups:
                for p in g["params"]:
                    p.grad = None if set_to_none else np.zeros_like(p.data)

        def step(self) -> None:
            for g in self.param_groups:
                lr = float(g["lr"])
                for p in g["params"]:
                    if p.grad is not None:
                        p.data = p.data - lr * p.grad

    class _FakeTorch:
        bfloat16 = "bf16"
        _seed = 0

        class amp:
            @staticmethod
            def autocast(device_type: str, dtype: Any) -> Any:
                import contextlib

                _ = (device_type, dtype)
                return contextlib.nullcontext()

        class optim:
            AdamW = _NpOpt

        class nn:
            class utils:
                @staticmethod
                def clip_grad_norm_(params: list[_NpParam], max_norm: float) -> float:
                    total_sq = sum(
                        float(np.sum(p.grad * p.grad)) for p in params if p.grad is not None
                    )
                    norm = float(np.sqrt(total_sq))
                    if norm > max_norm > 0.0:
                        scale = max_norm / (norm + 1e-12)
                        for p in params:
                            if p.grad is not None:
                                p.grad *= scale
                    return norm

        @classmethod
        def manual_seed(cls, seed: int) -> None:
            cls._seed = int(seed)

        @staticmethod
        def isfinite(val: Any) -> Any:
            class _BoolTensor:
                def __init__(self, ok: bool) -> None:
                    self._ok = ok

                def all(self) -> _BoolTensor:
                    return self

                def item(self) -> bool:
                    return self._ok

            if isinstance(val, _NpScalarLoss):
                return _BoolTensor(bool(np.isfinite(val.item())))
            return _BoolTensor(bool(np.all(np.isfinite(val))))

    def _np_loss_with_z(
        model_and_logits: tuple[_NpDiffLM, np.ndarray],
        targets: np.ndarray,
        *,
        z_loss_coeff: float,
    ) -> tuple[_NpScalarLoss, float, float]:
        model, logits = model_and_logits
        bsz, seq_len, vocab = logits.shape
        n_tok = float(bsz * seq_len)
        flat = logits.reshape(-1, vocab)
        tgt = targets.reshape(-1)
        shifted = flat - np.max(flat, axis=-1, keepdims=True)
        exp_s = np.exp(shifted)
        sum_exp = np.sum(exp_s, axis=-1, keepdims=True)
        probs = exp_s / sum_exp
        log_z = np.log(sum_exp[:, 0]) + np.max(flat, axis=-1)
        ce = float(-np.mean(np.log(np.clip(probs[np.arange(len(tgt)), tgt], 1e-12, 1.0))))
        z_val = float(np.mean(log_z * log_z) * z_loss_coeff)
        total = ce + z_val

        dlogits = probs.copy()
        dlogits[np.arange(len(tgt)), tgt] -= 1.0
        dlogits /= n_tok
        dlogits += ((2.0 * z_loss_coeff / n_tok) * log_z[:, None]) * probs
        dlogits = dlogits.reshape(bsz, seq_len, vocab)

        assert model._cache is not None
        input_ids, emb, h1, h2 = model._cache
        h_norm = h2 * model.norm_w.data

        def _backward(scale: float) -> None:
            dl = dlogits * scale
            g_lm = np.einsum("btv,btd->vd", dl, h_norm)
            dh_norm = dl @ model.lm_head.data
            g_norm = np.sum(dh_norm * h2, axis=(0, 1))
            dh2 = dh_norm * model.norm_w.data
            g_ffn = np.einsum("btd,btk->dk", dh2, h1)
            dh1 = dh2 @ model.ffn_w.data
            g_attn = np.einsum("btd,btk->dk", dh1, emb)
            demb = dh1 @ model.attn_w.data
            g_emb = np.zeros_like(model.tok_emb.data)
            np.add.at(g_emb, input_ids, demb)

            for param, grad in (
                (model.lm_head, g_lm),
                (model.norm_w, g_norm),
                (model.ffn_w, g_ffn),
                (model.attn_w, g_attn),
                (model.tok_emb, g_emb),
            ):
                if param.grad is None:
                    param.grad = grad.copy()
                else:
                    param.grad = param.grad + grad

        return _NpScalarLoss(total, _backward), ce, z_val

    monkeypatch.setattr(runner, "require_torch", lambda: _FakeTorch)
    monkeypatch.setattr(
        runner,
        "build_mup_transformer_model",
        lambda c: _NpDiffLM(vocab_size=16, dim=8, seed=_FakeTorch._seed),
    )
    monkeypatch.setattr(
        runner,
        "build_muon_optimizer",
        lambda params, *, lr, **kw: _NpOpt(tuple(params), lr=lr),
    )
    monkeypatch.setattr(runner, "compute_lm_loss_with_z_loss", _np_loss_with_z)
    monkeypatch.setattr(
        runner,
        "export_qat_bitllm_metadata",
        lambda model: runner.QatBitllmExportReport(
            quantized_layer_count=2,
            total_params=sum(p.numel() for p in model.parameters()),
            quantized_params=model.attn_w.numel() + model.ffn_w.numel(),
            layer_scales={"blocks.0.attn.q_proj.weight": 0.1},
            export_digest=HEX_A,
        ),
    )

    rng = np.random.default_rng(1234)
    full_batches = [
        (
            rng.integers(0, 16, size=(8, 6), dtype=np.int64),
            rng.integers(0, 16, size=(8, 6), dtype=np.int64),
        )
        for _ in range(schedule.total_steps)
    ]
    micro_batches = [
        (x[i * 2 : (i + 1) * 2].copy(), y[i * 2 : (i + 1) * 2].copy())
        for x, y in full_batches
        for i in range(4)
    ]

    summary_full = runner.run_pretraining_steps(
        cfg,
        schedule,
        device="cpu",
        batch_size=8,
        seq_len=6,
        seed=17,
        batches=full_batches,
        gradient_accumulation_steps=1,
    )
    summary_accum = runner.run_pretraining_steps(
        cfg,
        schedule,
        device="cpu",
        batch_size=2,
        seq_len=6,
        seed=17,
        batches=micro_batches,
        gradient_accumulation_steps=4,
    )
    assert summary_accum.gradient_accumulation_steps == 4
    assert summary_full.lr_history == summary_accum.lr_history
    assert summary_full.loss_history == pytest.approx(
        summary_accum.loss_history, rel=1e-6, abs=1e-6
    )
    assert summary_full.z_loss_history == pytest.approx(
        summary_accum.z_loss_history, rel=1e-6, abs=1e-7
    )

    # Sharding determinístico por rank/world_size no loop real de run_pretraining_steps()
    summary_r0 = runner.run_pretraining_steps(
        cfg,
        schedule,
        device="cpu",
        batch_size=8,
        seq_len=6,
        seed=17,
        batches=full_batches,
        rank=0,
        world_size=2,
    )
    summary_r0_repeat = runner.run_pretraining_steps(
        cfg,
        schedule,
        device="cpu",
        batch_size=8,
        seq_len=6,
        seed=17,
        batches=full_batches,
        rank=0,
        world_size=2,
    )
    summary_r1 = runner.run_pretraining_steps(
        cfg,
        schedule,
        device="cpu",
        batch_size=8,
        seq_len=6,
        seed=17,
        batches=full_batches,
        rank=1,
        world_size=2,
    )
    assert summary_r0.loss_history == summary_r0_repeat.loss_history
    assert summary_r0.loss_history != summary_r1.loss_history
    assert summary_r0.rank == 0 and summary_r0.world_size == 2
    assert summary_r1.rank == 1 and summary_r1.world_size == 2


def test_is_strict_sha256_hex_and_pretraining_digest_normalization_fail_closed() -> None:
    """Valida is_strict_sha256_hex e _normalize_digest_hex contra whitespace, tabs/newlines e maiúsculas."""
    from arkhe_runtime.f01_jcs_core import is_strict_sha256_hex
    from arkhe_runtime.pretraining_pipeline import _normalize_digest_hex

    valid_hex = "0123456789abcdef" * 4

    assert is_strict_sha256_hex(valid_hex) is True
    assert is_strict_sha256_hex("0" * 64) is True
    assert is_strict_sha256_hex(f"sha256:{valid_hex}") is False
    assert is_strict_sha256_hex(f"sha256:{valid_hex}", allow_sha256_prefix=True) is True
    assert is_strict_sha256_hex(f"0x{valid_hex}") is False
    assert is_strict_sha256_hex(f"0x{valid_hex}", allow_0x_prefix=True) is True
    assert (
        is_strict_sha256_hex(
            f"sha256:0x{valid_hex}",
            allow_sha256_prefix=True,
            allow_0x_prefix=True,
        )
        is False
    )

    invalid_digests: tuple[object, ...] = (
        None,
        123,
        b"a" * 64,
        "aa" + (" " * 60) + "bb",
        ("a" * 60) + "\t\nbb",
        ("a" * 63) + "\n",
        "\t" + ("a" * 63),
        " " + valid_hex,
        valid_hex + " ",
        "A" * 64,
        ("a" * 63) + "F",
        "SHA256:" + valid_hex,
        "0X" + valid_hex,
    )
    for bad in invalid_digests:
        assert is_strict_sha256_hex(bad) is False, f"Deveria rejeitar {bad!r}"
        assert is_strict_sha256_hex(bad, allow_sha256_prefix=True) is False
        assert is_strict_sha256_hex(bad, allow_0x_prefix=True) is False
        assert _normalize_digest_hex(bad) is None, f"pretraining_pipeline deveria rejeitar {bad!r}"

    for bad_prefixed in (
        "0x" + "aa" + (" " * 60) + "bb",
        "0x" + ("a" * 60) + "\t\nbb",
        "0x" + ("A" * 64),
        "0x" + ("0" * 64),
        "0" * 64,
    ):
        assert _normalize_digest_hex(bad_prefixed) is None

    assert _normalize_digest_hex(valid_hex) == valid_hex
    assert _normalize_digest_hex(f"0x{valid_hex}") == valid_hex


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
    ],
)
def test_strict_hex_validators_reject_internal_whitespace_bypass(bad_hex64: str) -> None:
    """Regra F0.1: validadores hexadecimais devem rejeitar whitespace interno (bypass bytes.fromhex)."""
    from dataclasses import replace

    from arkhe_runtime.experiment_contract import _require_hex
    from arkhe_runtime.f01_jcs_core import is_strict_hex, is_strict_sha256_hex
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningPipelineError,
    )
    from arkhe_runtime.finetuning_pipeline import (
        _require_non_zero_hex as ft_require_non_zero_hex,
    )
    from arkhe_runtime.inference_envelope import (
        _abi_address,
        _abi_bytes32,
        normalize_bytes32_strict,
        normalize_evm_address_strict,
    )
    from arkhe_runtime.isoflop_scaling_fitter import (
        IsoFlopEmpiricalRunReport,
        IsoFlopScalingError,
        verify_isoflop_empirical_report,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        PretrainingArchContractError,
        _require_hex64,
    )

    assert not is_strict_hex(bad_hex64, length=64)
    assert not is_strict_sha256_hex(bad_hex64)

    with pytest.raises(ExperimentContractError) as exc_exp:
        _require_hex(bad_hex64, 64, "digest")
    assert exc_exp.value.reason == "invalid_digest"

    with pytest.raises(PretrainingArchContractError) as exc_pre:
        _require_hex64(bad_hex64, "weights_sha256")
    assert exc_pre.value.reason == "invalid_weights_sha256"

    with pytest.raises(FineTuningPipelineError) as exc_ft:
        ft_require_non_zero_hex(bad_hex64, "dataset_digest")
    assert exc_ft.value.reason == "invalid_dataset_digest"

    report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=2.15,
        actual_loss=2.18,
        forecast_id="isoflop-whitespace-test",
    )
    tampered_report = replace(report, evidence_digest=bad_hex64)
    with pytest.raises(IsoFlopScalingError) as exc_iso:
        verify_isoflop_empirical_report(tampered_report)
    assert exc_iso.value.reason == "invalid_isoflop_empirical_report_digest"

    assert normalize_bytes32_strict(bad_hex64) is None
    assert normalize_bytes32_strict("0x" + bad_hex64) is None

    bad_hex40 = bad_hex64[:2] + bad_hex64[2:38] + bad_hex64[-2:]
    assert len(bad_hex40) == 40
    assert normalize_evm_address_strict(bad_hex40) is None
    assert normalize_evm_address_strict("0x" + bad_hex40) is None

    with pytest.raises(ValueError):
        _abi_bytes32("0x" + ("00" * 32) + " ")
    with pytest.raises(ValueError):
        _abi_address("0x" + ("11" * 20) + " ")


def test_experiment_pretraining_isoflop_hex_validators_reject_whitespace_bypass() -> None:
    """Fail-closed: validadores hex de experiment_contract, pretraining_arch_contract e isoflop rejeitam whitespace."""
    from dataclasses import replace

    from arkhe_runtime.experiment_contract import _require_hex
    from arkhe_runtime.isoflop_scaling_fitter import (
        IsoFlopEmpiricalRunReport,
        IsoFlopScalingError,
        verify_isoflop_empirical_report,
    )
    from arkhe_runtime.pretraining_arch_contract import (
        PretrainingArchContractError,
        _require_hex64,
    )

    assert _require_hex("a" * 64, 64, "digest") == "a" * 64
    assert _require_hex64("b" * 64, "digest") == "b" * 64

    bad_hex64_cases = (
        " " * 64,
        "a" * 30 + "  " + "b" * 32,
        "0" * 62 + "  ",
        "a" * 31 + "\t\n" + "b" * 31,
        "  " + "a" * 62,
    )
    for bad_hex in bad_hex64_cases:
        with pytest.raises(ExperimentContractError) as exc_exp:
            _require_hex(bad_hex, 64, "digest")
        assert exc_exp.value.reason == "invalid_digest"

        with pytest.raises(PretrainingArchContractError) as exc_pre:
            _require_hex64(bad_hex, "digest")
        assert exc_pre.value.reason == "invalid_digest"

    base_report = IsoFlopEmpiricalRunReport.from_measurement(
        predicted_loss=2.15,
        actual_loss=2.16,
        forecast_id="fc-isoflop-whitespace-test",
    )
    for bad_digest in ("a" * 30 + "  " + "b" * 32, "a" * 31 + "\t\n" + "b" * 31):
        tampered = replace(base_report, evidence_digest=bad_digest)
        with pytest.raises(IsoFlopScalingError) as exc_iso:
            verify_isoflop_empirical_report(tampered)
        assert exc_iso.value.reason == "invalid_isoflop_empirical_report_digest"


def test_f01_jcs_core_decode_strict_hex_bytes() -> None:
    """Guardrail #1: decode_strict_hex_bytes decodifica hex estrito e rejeita whitespace/inválidos fail-closed."""
    from arkhe_runtime.f01_jcs_core import (
        F01JcsCanonicalizationError,
        decode_strict_hex_bytes,
    )

    assert decode_strict_hex_bytes("deadbeef") == b"\xde\xad\xbe\xef"
    assert decode_strict_hex_bytes("deadbeef", expected_bytes=4) == b"\xde\xad\xbe\xef"
    assert decode_strict_hex_bytes("deadbeef", expected_len=8) == b"\xde\xad\xbe\xef"
    assert (
        decode_strict_hex_bytes("0xdeadbeef", expected_bytes=4, allow_0x_prefix=True)
        == b"\xde\xad\xbe\xef"
    )
    assert (
        decode_strict_hex_bytes(
            "sha256:" + ("ab" * 32),
            expected_bytes=32,
            allow_sha256_prefix=True,
        )
        == b"\xab" * 32
    )
    assert (
        decode_strict_hex_bytes("DeAdBeEf", expected_bytes=4, lowercase_only=False)
        == b"\xde\xad\xbe\xef"
    )
    assert decode_strict_hex_bytes("", allow_empty=True) == b""
    assert decode_strict_hex_bytes("", expected_bytes=0, allow_empty=True) == b""

    invalid_cases: tuple[object, ...] = (
        None,
        1234,
        b"deadbeef",
        "",
        "abc",
        "dead beef",
        " deadbeef",
        "deadbeef ",
        "dead\tbeef",
        "dead\nbeef",
        "dead\rbeef",
        "DEADBEEF",
        "0xdeadbeef",
        "sha256:deadbeef",
        "zzzz",
    )
    for bad in invalid_cases:
        with pytest.raises(F01JcsCanonicalizationError) as exc_info:
            decode_strict_hex_bytes(bad, field_name="test_digest")
        assert exc_info.value.invariant == "F0-I03"
        assert exc_info.value.reason == "invalid_strict_hex"

    # Rejeita comprimento divergente, prefixo duplo e parâmetros conflitantes.
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes("deadbeef", expected_bytes=8)
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes("0xdead  beef", expected_bytes=5, allow_0x_prefix=True)
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes(
            "sha256:0xdeadbeef",
            expected_bytes=4,
            allow_0x_prefix=True,
            allow_sha256_prefix=True,
        )
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes("deadbeef", expected_bytes=4, expected_len=6)
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes("deadbeef", expected_bytes=-1)
    with pytest.raises(F01JcsCanonicalizationError):
        decode_strict_hex_bytes("deadbeef", expected_len=7)


def test_f01_jcs_core_parse_strict_hex_bytes() -> None:
    """Guardrail #1: parse_strict_hex_bytes exige hex minúsculo de tamanho fixo e rejeita whitespace/\\n/maiúsculas."""
    from arkhe_runtime.f01_jcs_core import (
        F01JcsCanonicalizationError,
        parse_strict_hex_bytes,
    )

    valid_hex64 = "0123456789abcdef" * 4
    parsed = parse_strict_hex_bytes(valid_hex64, expected_bytes=32)
    assert isinstance(parsed, bytes)
    assert len(parsed) == 32
    assert parsed == bytes.fromhex(valid_hex64)
    assert parse_strict_hex_bytes("deadbeef", expected_bytes=4) == b"\xde\xad\xbe\xef"

    invalid_hex64_cases: tuple[object, ...] = (
        valid_hex64 + "\n",
        "\n" + valid_hex64,
        valid_hex64[:32] + "\n" + valid_hex64[32:],
        valid_hex64[:32] + "\n" + valid_hex64[33:],
        " " + valid_hex64,
        valid_hex64 + " ",
        valid_hex64[:32] + " " + valid_hex64[32:],
        valid_hex64[:32] + "\t" + valid_hex64[32:],
        valid_hex64[:32] + "\r" + valid_hex64[32:],
        valid_hex64.upper(),
        valid_hex64[:-1] + "F",
        valid_hex64[:-2],
        valid_hex64[:-1],
        valid_hex64 + "00",
        "0x" + valid_hex64,
        "sha256:" + valid_hex64,
        "",
        "g" * 64,
        None,
        1234,
        valid_hex64.encode("ascii"),
    )
    for bad in invalid_hex64_cases:
        with pytest.raises(F01JcsCanonicalizationError) as exc_info:
            parse_strict_hex_bytes(bad, expected_bytes=32)  # type: ignore[arg-type]
        assert isinstance(exc_info.value, ValueError)
        assert exc_info.value.invariant == "F0-I03"
        assert exc_info.value.reason == "invalid_strict_hex"

    for bad_expected_bytes in (0, -1, True, False, "32"):
        with pytest.raises(F01JcsCanonicalizationError):
            parse_strict_hex_bytes(valid_hex64, expected_bytes=bad_expected_bytes)  # type: ignore[arg-type]


def test_model_pin_helpers_accept_custom_pathlike(tmp_path: Path) -> None:
    """Teste consumidor: load_model_pin e validate_promoted_pretraining_pin aceitam os.PathLike[str]."""
    import inspect
    import os

    from arkhe_runtime.pretraining_shard_verifier import (
        load_model_pin,
        validate_promoted_pretraining_pin,
    )

    class _CustomPinPath(os.PathLike[str]):
        def __init__(self, target: Path) -> None:
            self._target = target

        def __fspath__(self) -> str:
            return os.fspath(self._target)

    for fn in (load_model_pin, validate_promoted_pretraining_pin):
        pin_annotation = str(inspect.signature(fn).parameters["pin_path"].annotation)
        assert "PathLike" in pin_annotation, (
            f"{fn.__name__} deve declarar pin_path com os.PathLike[str], obtido: {pin_annotation}"
        )

    pin_file = tmp_path / "promoted-pin.toml"
    pin_file.write_text(
        'id = "arkhe-pretrain-pin-v1"\nsnapshot = "2026-12-28T00:00:00Z"\n',
        encoding="utf-8",
    )
    custom_path = _CustomPinPath(pin_file)

    loaded = load_model_pin(custom_path)
    assert loaded["id"] == "arkhe-pretrain-pin-v1"
    assert validate_promoted_pretraining_pin(custom_path) == "arkhe-pretrain-pin-v1"


def test_allowlist_regex_validators_reject_trailing_newline_and_forbid_dollar_match_ast() -> None:
    """Teste consumidor fail-closed: rejeita trailing newline em VersionedDataCard e proíbe `$` + `.match(` via AST."""
    import ast

    from arkhe_runtime.experiment_contract import (
        _SEMVER_DATA_CARD_RE,
        VersionedDataCard,
    )

    valid_hash = "a" * 64
    valid_changelog = ("v1.0.0: congelamento inicial do data card",)

    # 1. Baseline limpo aceito; versões com `\n` ou `\r\n` rejeitadas fail-closed.
    clean_card = VersionedDataCard(
        version="v1.2.3-rc.1",
        hash=valid_hash,
        changelog=valid_changelog,
    )
    assert clean_card.to_canonical_dict()["version"] == "v1.2.3-rc.1"
    assert _SEMVER_DATA_CARD_RE.fullmatch("1.0.0") is not None
    assert _SEMVER_DATA_CARD_RE.fullmatch("1.0.0\n") is None
    assert _SEMVER_DATA_CARD_RE.match("1.0.0\n") is None

    for bad_version in ("1.0.0\n", "v1.2.3-rc.1\n", "1.0.0\r\n", "\n1.0.0"):
        with pytest.raises(ExperimentContractError) as exc_info:
            VersionedDataCard(
                version=bad_version,
                hash=valid_hash,
                changelog=valid_changelog,
            ).to_canonical_dict()
        assert exc_info.value.reason == "invalid_data_card_version"
        assert exc_info.value.invariant == "F0-I03"

    # 2. Guardrail AST: proíbe âncora `$` em validadores de allowlist e chamadas `.match(` correspondentes.
    runtime_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    allowlist_targets: tuple[tuple[Path, frozenset[str], frozenset[str]], ...] = (
        (
            runtime_dir / "episodic_memory.py",
            frozenset({"_TRUSTED_SYMBOL_RE", "_TRUSTED_REASON_RE"}),
            frozenset({"_TRUSTED_SYMBOL_RE", "_TRUSTED_REASON_RE", "allowlist_re"}),
        ),
        (
            runtime_dir / "experiment_contract.py",
            frozenset({"_SEMVER_DATA_CARD_RE"}),
            frozenset({"_SEMVER_DATA_CARD_RE"}),
        ),
    )

    for module_path, pattern_names, matcher_names in allowlist_targets:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        seen_patterns: set[str] = set()
        seen_fullmatches: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in pattern_names:
                        seen_patterns.add(target.id)
                        assert (
                            isinstance(node.value, ast.Call)
                            and isinstance(node.value.func, ast.Attribute)
                            and node.value.func.attr == "compile"
                            and node.value.args
                            and isinstance(node.value.args[0], ast.Constant)
                            and isinstance(node.value.args[0].value, str)
                        ), f"{module_path.name}:{target.id} deve usar re.compile(<literal str>)"
                        pattern_str = node.value.args[0].value
                        assert not pattern_str.endswith("$"), (
                            f"{module_path.name}:{target.id} não pode usar âncora '$' "
                            f"(bypass de trailing newline): {pattern_str!r}"
                        )
                        assert pattern_str.startswith(r"\A") and pattern_str.endswith(r"\Z"), (
                            f"{module_path.name}:{target.id} deve ancorar com \\A...\\Z: {pattern_str!r}"
                        )

            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in matcher_names
            ):
                assert node.func.attr != "match", (
                    f"{module_path.name}:{node.lineno} proibido usar '.match(' em "
                    f"{node.func.value.id}; use '.fullmatch('"
                )
                if node.func.attr == "fullmatch":
                    seen_fullmatches.add(node.func.value.id)

        assert seen_patterns == pattern_names, (
            f"Validadores ausentes em {module_path.name}: esperado {sorted(pattern_names)}, "
            f"encontrado {sorted(seen_patterns)}"
        )
        assert seen_fullmatches, (
            f"Esperado ao menos uma chamada '.fullmatch(' em {module_path.name}"
        )


def test_strict_hex_rejects_whitespace_and_uppercase_fail_closed_f01() -> None:
    """Consumidor F0.1: verify_exact_digest e assinadores rejeitam whitespace e hex maiúsculo."""
    from arkhe_runtime.eval_receipt import (
        REASON_INVALID_EXACT_DIGEST,
        EvaluationReceiptError,
        pubkey_hex_from_private_hex,
        verify_exact_digest,
    )

    # 1. verify_exact_digest rejeita whitespace nas bordas e hex maiúsculo (puro ou 0x)
    canonical_digest = "ab" * 32
    assert verify_exact_digest(canonical_digest, canonical_digest, field_name="digest").passed
    assert verify_exact_digest(
        f"0x{canonical_digest}", canonical_digest, field_name="digest"
    ).passed

    bad_digests = (
        f"   {canonical_digest}",
        f"{canonical_digest}   ",
        f"\t{canonical_digest}",
        f"{canonical_digest}\n",
        canonical_digest.upper(),
        f"0X{canonical_digest}",
        f"0x{canonical_digest.upper()}",
        f" 0x{canonical_digest}",
        f"0x{canonical_digest}\n",
    )
    for bad_digest in bad_digests:
        res_expected = verify_exact_digest(bad_digest, canonical_digest, field_name="digest")
        assert res_expected.passed is False, f"Esperado rejeitar expected={bad_digest!r}"
        assert res_expected.reason == REASON_INVALID_EXACT_DIGEST

        res_observed = verify_exact_digest(canonical_digest, bad_digest, field_name="digest")
        assert res_observed.passed is False, f"Esperado rejeitar observed={bad_digest!r}"
        assert res_observed.reason == REASON_INVALID_EXACT_DIGEST

    # Chaves Ed25519 canônicas determinísticas contendo letras a-f para garantir .upper() != original
    eval_priv = "ab" * 32
    eval_pub = pubkey_hex_from_private_hex(eval_priv)
    _, exec_pub = generate_evaluator_keypair()
    manifest, task = _build_fixture(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)

    bad_priv_keys = (
        f"   {eval_priv}",
        f"{eval_priv}   ",
        f"\t{eval_priv}",
        f"{eval_priv}\n",
        eval_priv.upper(),
    )

    # 2. sign_cognitive_prereg_contract rejeita whitespace e hex maiúsculo
    for bad_priv in bad_priv_keys:
        with pytest.raises(ExperimentContractError) as exc_prereg:
            sign_cognitive_prereg_contract(
                contract_id="prereg-f01-strict-hex",
                experiment_id="exp-f01-strict-hex",
                metric_names=("accuracy",),
                thresholds={"accuracy": 0.8},
                registered_at=1_760_000_000,
                signer_private_key_hex=bad_priv,
            )
        assert exc_prereg.value.reason == "invalid_prereg_signer_private_key"

    # 3. sign_measurement rejeita whitespace e hex maiúsculo
    for bad_priv in bad_priv_keys:
        with pytest.raises(ExperimentContractError) as exc_meas:
            sign_measurement(
                measurement_id="m-f01-strict-hex",
                task_id=task.task_id,
                manifest=manifest,
                metrics={"score": 0.9},
                outcome=EvaluationOutcome.PASS,
                measured_at=1_760_000_100,
                expires_at=1_760_000_900,
                receipt_hash=HEX_2,
                evaluator_private_key_hex=bad_priv,
            )
        assert exc_meas.value.reason == "invalid_evaluator_private_key"

    # 4. sign_evaluation_receipt rejeita whitespace e hex maiúsculo
    for bad_priv in bad_priv_keys:
        with pytest.raises(EvaluationReceiptError) as exc_rcpt:
            sign_evaluation_receipt(
                receipt_id="eval-rcpt-f01-strict-hex",
                checkpoint_digest=HEX_A,
                parent_digest=HEX_B,
                delta_norm_e6=250_000,
                budget_ratio_e6=50_000,
                forgetting_estimate_e6=10_000,
                step_metrics=StepMetricsSummary(
                    weight_norm_e6=1_000_000,
                    loss_before_e6=500_000,
                    loss_after_e6=420_000,
                    loss_delta_e6=-80_000,
                    entropy_e6=900_000,
                ),
                metacognitive_profile={"metacognitive_accuracy": "pass"},
                constraint_outcomes={"heldout_non_regression": "pass"},
                guardrail_policy_delta=GuardrailPolicyDeltaSummary(
                    previous_required_invariants=("INV-ARKHE-15",),
                    proposed_required_invariants=("INV-ARKHE-15",),
                    previous_min_quorum=2,
                    proposed_min_quorum=2,
                    weakens_rejecting_guardrail=False,
                ),
                constitutional_envelope=ConstitutionalEnvelopeSummary(
                    max_weight_delta_bps=5000,
                    observed_weight_delta_bps=500,
                    allowed_capability_scope=("model.update",),
                    requested_capability_scope=("model.update",),
                    within_constitutional_bounds=True,
                ),
                benchmark_suite_digest=HEX_E,
                evaluator_key_id="eval-kms-primary",
                private_key_hex=bad_priv,
                issued_at=1_760_000_100,
            )
        assert exc_rcpt.value.reason == "invalid_private_key"
