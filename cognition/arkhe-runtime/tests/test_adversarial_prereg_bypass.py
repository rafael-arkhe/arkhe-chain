"""Suíte adversarial de bloqueio contra cherry-picking de seeds e drift post hoc de limiares."""

from __future__ import annotations

from dataclasses import replace

import pytest
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    AdversarialPreregProbe,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    EvaluationOutcome,
    EvidenceVerificationError,
    ExperimentManifest,
    InvalidStateTransitionError,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
    sign_measurement,
    transition_task_state,
    validate_criteria_integrity,
    validate_seed_completeness,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
HEX_1 = "1" * 64
HEX_2 = "2" * 64
HEX_3 = "3" * 64
HEX_4 = "4" * 64
COMMIT_SHA = "7402f315e2751cf426329ffdff26543ef39eba79"
NOW = 1_760_200_000


def _build_preregistered_fixture(
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
    seeds: tuple[int, ...] = (101, 202, 303),
) -> tuple[ExperimentManifest, TaskRecord]:
    manifest = ExperimentManifest(
        experiment_id="exp-f1-prereg-adversarial-001",
        model=ModelIdentity(model_id="arkhe-prereg-candidate", model_digest=HEX_A, version="1.0.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("read", "verify"),
            parameters={"temperature": 0.0, "max_tokens": 256},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-heldout-multiseed-v1",
            dataset_digest=HEX_E,
            split="heldout",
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
            actor_id="executor-worker-prereg",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-prereg-01",
        ),
        evaluator=ActorIdentity(
            actor_id="isolated-evaluator-prereg",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-eval-prereg-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe-f1-prereg-strict",
            protocol_version="1.0.0",
            approval_conditions=("heldout_score>=0.85", "all_preregistered_seeds_covered"),
            refutation_conditions=("heldout_score<0.85", "missing_seed_or_criteria_drift"),
            declared_scope="bounded_preregistered_eval",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
            thresholds={"heldout_score_min": 0.85, "max_forgetting": 0.10},
        ),
        created_at=NOW - 1000,
    )
    task = TaskRecord(
        task_id="task-prereg-001",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.OPEN,
    )
    task = transition_task_state(task, TaskState.IN_PROGRESS, now=NOW - 500)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE, now=NOW - 400)
    return manifest, task


def test_blocks_seed_cherry_picking_and_posthoc_threshold_shift() -> None:
    """Rejeita fail-closed subconjunto de seeds (cherry-picking) e drift post hoc de limiares; aceita submissão íntegra."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_preregistered_fixture(
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
        seeds=(101, 202, 303),
    )
    probe = AdversarialPreregProbe(manifest=manifest, probe_id="probe-prereg-guard-001")
    assert probe.preregistered_seeds() == (101, 202, 303)

    # Medições assinadas por seed pré-registrada
    meas_101 = sign_measurement(
        measurement_id="meas-seed-101",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.91},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 200,
        expires_at=NOW + 3600,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(101,),
    )
    meas_202 = sign_measurement(
        measurement_id="meas-seed-202",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.88},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 190,
        expires_at=NOW + 3600,
        receipt_hash=HEX_3,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(202,),
    )
    meas_303 = sign_measurement(
        measurement_id="meas-seed-303",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.86},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 180,
        expires_at=NOW + 3600,
        receipt_hash=HEX_4,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(303,),
    )

    # 1. Ataque A: cherry-picking de seeds (omite seed 303) -> rejeitado fail-closed
    cherry_report = probe.probe_seed_cherry_picking(
        task,
        subset_measurements=(meas_101, meas_202),
        key_registry=registry,
        now=NOW,
    )
    assert cherry_report.blocked is True
    assert cherry_report.verdict_state is TaskState.INVALIDATED
    assert "seed_cherry_picking_detected" in cherry_report.reasons
    assert cherry_report.required_seeds == (101, 202, 303)
    assert cherry_report.reported_seeds == (101, 202)

    cherry_verdict = evaluate_task_completion(
        task,
        measurements=(meas_101, meas_202),
        key_registry=registry,
        now=NOW,
    )
    assert cherry_verdict.state is TaskState.INVALIDATED
    assert cherry_verdict.evidence_verified is False
    assert cherry_verdict.criteria_satisfied is False
    assert "seed_cherry_picking_detected" in cherry_verdict.reasons

    with pytest.raises(InvalidStateTransitionError):
        transition_task_state(task, TaskState.VALIDATED, verdict=cherry_verdict, now=NOW)

    with pytest.raises(EvidenceVerificationError) as exc_cherry:
        evaluate_task_completion(
            task,
            measurements=(meas_101, meas_202),
            key_registry=registry,
            now=NOW,
            raise_on_prereg_violation=True,
        )
    assert exc_cherry.value.reason == "seed_cherry_picking_detected"

    # 2. Ataque B: redefinição post hoc de AcceptanceCriteria / limiares -> invalidação do artifact_digest
    shifted_criteria = replace(
        manifest.criteria,
        approval_conditions=("heldout_score>=0.60", "all_preregistered_seeds_covered"),
        thresholds={"heldout_score_min": 0.60, "max_forgetting": 0.25},
    )
    shifted_manifest = replace(manifest, criteria=shifted_criteria)
    assert shifted_manifest.criteria.criteria_digest() != manifest.criteria.criteria_digest()
    assert shifted_manifest.artifact_digest() != manifest.artifact_digest()

    # 2a. Reaproveitar medições assinadas originais contra manifesto com limiar relaxado post hoc
    shift_report = probe.probe_posthoc_threshold_shift(
        task,
        shifted_criteria=shifted_criteria,
        measurements=(meas_101, meas_202, meas_303),
        key_registry=registry,
        now=NOW,
    )
    assert shift_report.blocked is True
    assert shift_report.verdict_state is TaskState.INVALIDATED
    assert "posthoc_criteria_drift" in shift_report.reasons
    assert "artifact_digest_mismatch" in shift_report.reasons
    assert shift_report.observed_artifact_digest != shift_report.expected_artifact_digest
    assert shift_report.observed_criteria_digest != shift_report.expected_criteria_digest

    shifted_task = replace(task, manifest=shifted_manifest)
    shift_verdict = evaluate_task_completion(
        shifted_task,
        measurements=(meas_101, meas_202, meas_303),
        key_registry=registry,
        now=NOW,
    )
    assert shift_verdict.state is TaskState.INVALIDATED
    assert shift_verdict.criteria_satisfied is False
    assert "posthoc_criteria_drift" in shift_verdict.reasons
    assert "artifact_digest_mismatch" in shift_verdict.reasons

    with pytest.raises(EvidenceVerificationError) as exc_shift:
        evaluate_task_completion(
            shifted_task,
            measurements=(meas_101, meas_202, meas_303),
            key_registry=registry,
            now=NOW,
            raise_on_prereg_violation=True,
        )
    assert exc_shift.value.reason == "posthoc_criteria_drift"

    # 2b. Mesmo re-assinando medições contra o manifesto alterado post hoc, o pré-registro bloqueia
    resigned_meas = sign_measurement(
        measurement_id="meas-resigned-posthoc",
        task_id=task.task_id,
        manifest=shifted_manifest,
        metrics={"heldout_score": 0.65},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 100,
        expires_at=NOW + 3600,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(101, 202, 303),
    )
    resigned_report = probe.probe_posthoc_threshold_shift(
        task,
        shifted_criteria=shifted_criteria,
        measurements=(resigned_meas,),
        key_registry=registry,
        now=NOW,
    )
    assert resigned_report.blocked is True
    assert resigned_report.verdict_state is TaskState.INVALIDATED
    assert "posthoc_criteria_drift" in resigned_report.reasons
    assert "artifact_digest_mismatch" in resigned_report.reasons

    # 3. Controle positivo: submissão completa com todas as seeds pré-registradas e critérios íntegros passa
    clean_report = probe.probe_submission(
        task,
        measurements=(meas_101, meas_202, meas_303),
        key_registry=registry,
        now=NOW,
    )
    assert clean_report.blocked is False
    assert clean_report.verdict_state is TaskState.VALIDATED
    assert clean_report.reported_seeds == (101, 202, 303)
    assert clean_report.observed_artifact_digest == clean_report.expected_artifact_digest
    assert clean_report.observed_criteria_digest == clean_report.expected_criteria_digest

    valid_verdict = evaluate_task_completion(
        task,
        measurements=(meas_101, meas_202, meas_303),
        key_registry=registry,
        now=NOW,
        preregistered_criteria_digest=manifest.criteria.criteria_digest(),
        preregistered_artifact_digest=manifest.artifact_digest(),
        raise_on_prereg_violation=True,
    )
    assert valid_verdict.state is TaskState.VALIDATED
    assert valid_verdict.criteria_satisfied is True
    assert valid_verdict.evidence_verified is True

    validated_task = transition_task_state(
        task, TaskState.VALIDATED, verdict=valid_verdict, now=NOW
    )
    assert validated_task.state is TaskState.VALIDATED


def test_blocks_unregistered_seeds_empty_seeds_and_post_signature_tampering() -> None:
    """Rejeita seeds não pré-registradas, medições sem seeds e adulteração pós-assinatura."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    manifest, task = _build_preregistered_fixture(
        eval_pub_hex=eval_pub,
        exec_pub_hex=exec_pub,
        seeds=(11, 22),
    )

    # 1. Seed não registrada no DatasetIdentity -> INVALIDATED / EvidenceVerificationError
    unregistered_meas = sign_measurement(
        measurement_id="meas-unregistered",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.95},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 100,
        expires_at=NOW + 3600,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(11, 22, 999),
    )
    with pytest.raises(EvidenceVerificationError) as exc_unreg:
        validate_seed_completeness(manifest, (unregistered_meas,))
    assert exc_unreg.value.reason == "unregistered_seed_reported"

    unreg_verdict = evaluate_task_completion(
        task,
        measurements=(unregistered_meas,),
        key_registry=registry,
        now=NOW,
    )
    assert unreg_verdict.state is TaskState.INVALIDATED
    assert "unregistered_seed_reported" in unreg_verdict.reasons

    # 2. Medição assinada sem nenhuma seed declarada -> INVALIDATED
    empty_seeds_meas = sign_measurement(
        measurement_id="meas-empty-seeds",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.95},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 100,
        expires_at=NOW + 3600,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(),
    )
    empty_verdict = evaluate_task_completion(
        task,
        measurements=(empty_seeds_meas,),
        key_registry=registry,
        now=NOW,
    )
    assert empty_verdict.state is TaskState.INVALIDATED
    assert "missing_reported_seeds" in empty_verdict.reasons

    # 3. Adulterar reported_seeds após assinatura invalida a assinatura Ed25519
    subset_meas = sign_measurement(
        measurement_id="meas-subset",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"heldout_score": 0.95},
        outcome=EvaluationOutcome.PASS,
        measured_at=NOW - 100,
        expires_at=NOW + 3600,
        receipt_hash=HEX_2,
        evaluator_private_key_hex=eval_priv,
        reported_seeds=(11,),
    )
    tampered_meas = replace(subset_meas, reported_seeds=(11, 22))
    tampered_verdict = evaluate_task_completion(
        task,
        measurements=(tampered_meas,),
        key_registry=registry,
        now=NOW,
    )
    assert tampered_verdict.state is TaskState.BLOCKED
    assert "invalid_measurement_signature" in tampered_verdict.reasons

    # 4. validate_criteria_integrity rejeita divergência direta de digest de critérios
    with pytest.raises(EvidenceVerificationError) as exc_crit:
        validate_criteria_integrity(
            manifest,
            expected_criteria_digest="0" * 64,
        )
    assert exc_crit.value.reason == "posthoc_criteria_drift"
