"""Testes consumidores e negativos da máquina de gates AACA (`A-G0..A-G8`) e Seam S4."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_COVERAGE_EROSION,
    REASON_REJECTED_EXPIRED_EVIDENCE,
    REASON_REJECTED_GATE_INFERENCE,
    REASON_REJECTED_INVALIDATED_DEPENDENCY,
    REASON_REJECTED_LEAKAGE,
    REASON_REJECTED_MISSING_EVIDENCE,
    REASON_REJECTED_SELF_APPROVAL,
    REASON_REJECTED_TAINTED_PROOF_SORRY,
    REASON_REJECTED_TAU_DISCIPLINE,
    REASON_REJECTED_UNLABELED_CLAIM,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    REASON_REJECTED_UNSCOPED_PROOF,
    REASON_REJECTED_UNVERIFIED_SIGNATURE,
    AacaEpistemicState,
    AacaGateId,
    AacaGateVerdict,
    CalibrationEvidence,
    ContainmentReceipt,
    DataSplitAuditEvidence,
    FormalProofArtifact,
    GateEvidenceBundle,
    SignedGateEvidence,
    SplitLeakageContract,
    derive_epistemic_state,
    evaluate_aaca_gate,
    evaluate_aaca_gate_matrix,
    evaluate_gate_ag0_split_contract,
    sign_formal_proof_artifact,
    sign_gate_evidence,
    validate_ag0_split_evidence,
    verify_formal_proof_artifact,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    DependencyGraph,
    EnvironmentIdentity,
    EvaluationOutcome,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
    TaskRecord,
    TaskState,
    evaluate_task_completion,
    invalidate_on_dependency_change,
    sign_measurement,
    transition_task_state,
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
COMMIT_SHA = "32cd05002751cf426329ffdff26543ef39eba796"
NOW_TS = 1_760_000_200


def _build_manifest_and_task(
    *,
    eval_pub_hex: str,
    exec_pub_hex: str,
) -> tuple[ExperimentManifest, TaskRecord]:
    manifest = ExperimentManifest(
        experiment_id="exp-aaca-seam-s4-001",
        model=ModelIdentity(model_id="a3-logreg-v1", model_digest=HEX_A, version="1.0.0"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=HEX_B,
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=HEX_C,
            config_digest=HEX_D,
            tools=("verify",),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="aaca-shift-heldout-v1",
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
        executor=ActorIdentity(
            actor_id="executor-aaca-01",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-exec-01",
        ),
        evaluator=ActorIdentity(
            actor_id="evaluator-aaca-01",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="isolated-eval-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe-aaca-gate-v1",
            protocol_version="1.0.0",
            approval_conditions=("ece<=0.05", "conformal_coverage>=0.90"),
            refutation_conditions=("ece>0.05", "conformal_coverage<0.90"),
            declared_scope="bounded_algorithmic_competence",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )
    task = TaskRecord(
        task_id="task-aaca-001",
        experiment_id=manifest.experiment_id,
        manifest=manifest,
        state=TaskState.OPEN,
    )
    return manifest, task


def _build_dependency_graph() -> DependencyGraph:
    return DependencyGraph(
        model_digest=HEX_A,
        code_digest=HEX_B,
        prompt_config_digest=HEX_C,
        dataset_seed_digest=HEX_D,
        environment_digest=HEX_E,
        evaluator_digest=HEX_F,
    )


def _sign_pass_evidence(
    *,
    gate_id: AacaGateId,
    dep_root: str,
    eval_priv: str,
    algorithm_id: str = "A3",
    provenance: str = "verified_artifact",
    inferred_from_gates: tuple[AacaGateId, ...] = (),
    evaluator_id: str = "evaluator-aaca-01",
    executor_id: str = "executor-aaca-01",
    expires_at: int | None = 1_760_001_000,
    metrics: Mapping[str, Any] | None = None,
) -> SignedGateEvidence:
    resolved_metrics: dict[str, Any]
    if metrics is not None:
        resolved_metrics = dict(metrics)
    else:
        resolved_metrics = {"ece": 0.03, "conformal_coverage": 0.94}
        if gate_id is AacaGateId.A_G0:
            resolved_metrics.update(
                DataSplitAuditEvidence(
                    split_strategy="temporal",
                    train_max_ts=1_760_000_000,
                    eval_min_ts=1_760_000_050,
                    group_overlap_count=0,
                    fit_scope="train_only",
                    dataset_manifest_sha256=HEX_E,
                ).to_metrics()
            )
    return sign_gate_evidence(
        evidence_id=f"ev-{gate_id.value.lower()}",
        algorithm_id=algorithm_id,
        gate_id=gate_id,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=HEX_2,
        metrics=resolved_metrics,
        evaluated_at=1_760_000_100,
        expires_at=expires_at,
        evaluator_id=evaluator_id,
        executor_id=executor_id,
        evaluator_private_key_hex=eval_priv,
        inferred_from_gates=inferred_from_gates,
        provenance=provenance,
    )


def _sign_valid_proof(
    *,
    dep_root: str,
    verifier_priv: str,
    contains_sorry: bool = False,
    contains_axiom: bool = False,
    proof_source: str | None = "theorem logreg_convex : ConvexOn ℝ Set.univ loss := by exact h",
) -> FormalProofArtifact:
    return sign_formal_proof_artifact(
        proof_id="proof-a3-convexity-001",
        property_id="A3-LOGREG-CONVEXITY-V1",
        assumptions=("l2_regularization_lambda_gt_0", "bounded_feature_norm"),
        artifact_hash=HEX_3,
        verifier_tool="lean4",
        dependency_root_digest=dep_root,
        contains_sorry=contains_sorry,
        contains_axiom=contains_axiom,
        proof_source=proof_source,
        verified_at=1_760_000_150,
        expires_at=1_760_001_000,
        verifier_private_key_hex=verifier_priv,
    )


def test_gate_matrix_forbids_cross_gate_inference_and_requires_formal_proof_for_formally_verified() -> (
    None
):
    """Guardrail 1: passar em A-G0..A-G7 nunca infere A-G8 e FORMALLY_VERIFIED exige formal_proof."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, verifier_pub])
    dep_graph = _build_dependency_graph()
    dep_root = dep_graph.root_digest()

    # 1. Evidência assinada válida apenas para A-G0..A-G7 (A-G8 ausente).
    evidences_g0_to_g7 = {
        gate: _sign_pass_evidence(gate_id=gate, dep_root=dep_root, eval_priv=eval_priv)
        for gate in (
            AacaGateId.A_G0,
            AacaGateId.A_G1,
            AacaGateId.A_G2,
            AacaGateId.A_G3,
            AacaGateId.A_G4,
            AacaGateId.A_G5,
            AacaGateId.A_G6,
            AacaGateId.A_G7,
        )
    }
    calibration = CalibrationEvidence(
        ece=0.03,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=HEX_4,
    )

    bundle_without_proof = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=evidences_g0_to_g7,
        calibration=calibration,
        formal_proof=None,
        # Tentativa maliciosa de auto-declaração deve ser ignorada pelo derivador Seam S4.
        raw_payload={"epistemic_state": "FORMALLY_VERIFIED"},
    )

    # Passar em todos os outros 8 gates nunca infere PASS em A-G8.
    prior_all_pass = {gate: AacaGateVerdict.PASS for gate in evidences_g0_to_g7}
    g8_eval = evaluate_aaca_gate(
        AacaGateId.A_G8,
        bundle_without_proof,
        key_registry=registry,
        now=NOW_TS,
        prior_verdicts=prior_all_pass,
    )
    assert g8_eval.verdict is AacaGateVerdict.NOT_EVALUATED
    assert g8_eval.evidence_verified is False
    assert REASON_REJECTED_MISSING_EVIDENCE in g8_eval.reasons

    # Reutilizar evidência assinada de A-G7 no slot de A-G8 é rejeitado com REJECTED_GATE_INFERENCE.
    spoofed_cross_gate = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences={**evidences_g0_to_g7, AacaGateId.A_G8: evidences_g0_to_g7[AacaGateId.A_G7]},
        calibration=calibration,
    )
    g8_spoofed_eval = evaluate_aaca_gate(
        AacaGateId.A_G8,
        spoofed_cross_gate,
        key_registry=registry,
        now=NOW_TS,
    )
    assert g8_spoofed_eval.verdict is AacaGateVerdict.FAIL
    assert g8_spoofed_eval.evidence_verified is False
    assert REASON_REJECTED_GATE_INFERENCE in g8_spoofed_eval.reasons

    # Evidência com inferred_from_gates preenchido é rejeitada fail-closed (AACA-I12).
    inferred_g8 = _sign_pass_evidence(
        gate_id=AacaGateId.A_G8,
        dep_root=dep_root,
        eval_priv=eval_priv,
        inferred_from_gates=(AacaGateId.A_G7,),
    )
    inferred_bundle = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences={**evidences_g0_to_g7, AacaGateId.A_G8: inferred_g8},
        calibration=calibration,
    )
    g8_inferred_eval = evaluate_aaca_gate(
        AacaGateId.A_G8,
        inferred_bundle,
        key_registry=registry,
        now=NOW_TS,
    )
    assert g8_inferred_eval.verdict is AacaGateVerdict.FAIL
    assert REASON_REJECTED_GATE_INFERENCE in g8_inferred_eval.reasons

    # 2. Sem formal_proof, epistemic_state NUNCA alcança FORMALLY_VERIFIED, mesmo com auto-declaração.
    derivation_no_proof = derive_epistemic_state(
        bundle_without_proof,
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_no_proof.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    assert derivation_no_proof.formal_proof_verified is False
    assert derivation_no_proof.ignored_self_declared_state == "FORMALLY_VERIFIED"
    assert REASON_REJECTED_UNLABELED_CLAIM in derivation_no_proof.reasons
    assert derivation_no_proof.gate_matrix[AacaGateId.A_G8].verdict is AacaGateVerdict.NOT_EVALUATED

    # 3. formal_proof com `sorry` (flag ou código-fonte) bloqueia FORMALLY_VERIFIED.
    tainted_proof = _sign_valid_proof(
        dep_root=dep_root,
        verifier_priv=verifier_priv,
        contains_sorry=True,
    )
    derivation_sorry = derive_epistemic_state(
        replace(bundle_without_proof, formal_proof=tainted_proof),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_sorry.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    assert derivation_sorry.formal_proof_verified is False
    assert REASON_REJECTED_TAINTED_PROOF_SORRY in derivation_sorry.reasons

    source_sorry_proof = _sign_valid_proof(
        dep_root=dep_root,
        verifier_priv=verifier_priv,
        contains_sorry=False,
        proof_source="theorem fake_proof : True := by sorry",
    )
    derivation_source_sorry = derive_epistemic_state(
        replace(bundle_without_proof, formal_proof=source_sorry_proof),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_source_sorry.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    assert derivation_source_sorry.formal_proof_verified is False
    assert REASON_REJECTED_TAINTED_PROOF_SORRY in derivation_source_sorry.reasons

    # 4. Com formal_proof verificado independentemente (sem sorry, assinatura válida), deriva FORMALLY_VERIFIED.
    valid_proof = _sign_valid_proof(dep_root=dep_root, verifier_priv=verifier_priv)
    derivation_formal = derive_epistemic_state(
        replace(bundle_without_proof, formal_proof=valid_proof, raw_payload={}),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_formal.epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED
    assert derivation_formal.formal_proof_verified is True
    assert derivation_formal.tau_label == "DERIVADO"
    assert REASON_REJECTED_UNLABELED_CLAIM not in derivation_formal.reasons


def test_transitive_invalidation_via_experiment_contract_immediately_downgrades_to_hypothesis() -> (
    None
):
    """Invalidação transitiva em qualquer uma das 6 dependências rebaixa imediatamente para HYPOTHESIS."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, verifier_pub])

    manifest, task = _build_manifest_and_task(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    dep_graph = manifest.dependency_graph()
    dep_root = dep_graph.root_digest()

    # Valida a tarefa F1 original em experiment_contract.py.
    task = transition_task_state(task, TaskState.IN_PROGRESS)
    task = transition_task_state(task, TaskState.AWAITING_EVIDENCE)
    meas = sign_measurement(
        measurement_id="m-aaca-001",
        task_id=task.task_id,
        manifest=manifest,
        metrics={"ece": 0.03, "conformal_coverage": 0.94},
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
        now=NOW_TS,
    )
    validated_task = transition_task_state(task, TaskState.VALIDATED, verdict=verdict, now=NOW_TS)
    assert validated_task.state is TaskState.VALIDATED

    g2_ev = _sign_pass_evidence(gate_id=AacaGateId.A_G2, dep_root=dep_root, eval_priv=eval_priv)
    calibration = CalibrationEvidence(
        ece=0.03,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=HEX_4,
    )
    proof = _sign_valid_proof(dep_root=dep_root, verifier_priv=verifier_priv)
    containment = ContainmentReceipt(
        receipt_id="rcpt-containment-001",
        gate_decision_digest=HEX_1,
        finality_receipt_hash=HEX_2,
        dependency_root_digest=dep_root,
        containment_level="L4",
        hardware_attested=True,
        reconciled=True,
    )

    # Antes da mutação de dependência: deriva PRODUCTION_CONTAINED (`CONFIRMADO`).
    base_bundle = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G2: g2_ev},
        calibration=calibration,
        formal_proof=proof,
        containment_receipt=containment,
        invalidation_tasks=(validated_task,),
    )
    before = derive_epistemic_state(base_bundle, key_registry=registry, now=NOW_TS)
    assert before.epistemic_state is AacaEpistemicState.PRODUCTION_CONTAINED
    assert before.tau_label == "CONFIRMADO"
    assert before.transitively_invalidated is False

    # Mutar código dispara invalidação transitiva em `experiment_contract.py` -> rebaixa para HYPOTHESIS.
    mutated_manifest = replace(manifest, code=replace(manifest.code, code_digest="9" * 64))
    updated_tasks, invalidated_map = invalidate_on_dependency_change(
        [validated_task],
        mutated_manifest,
        now=NOW_TS + 10,
    )
    assert invalidated_map == {validated_task.task_id: ("code_digest",)}

    # Mesmo passando o grafo antigo ou o novo junto com a tarefa invalidada, rebaixa imediatamente.
    after_with_new_graph = derive_epistemic_state(
        replace(
            base_bundle,
            dependency_graph=mutated_manifest.dependency_graph(),
            invalidation_tasks=tuple(updated_tasks),
            raw_payload={"epistemic_state": "PRODUCTION_CONTAINED"},
        ),
        key_registry=registry,
        now=NOW_TS + 10,
    )
    assert after_with_new_graph.epistemic_state is AacaEpistemicState.HYPOTHESIS
    assert after_with_new_graph.tau_label == "HIPÓTESE"
    assert after_with_new_graph.transitively_invalidated is True
    assert after_with_new_graph.formal_proof_verified is False
    assert REASON_REJECTED_INVALIDATED_DEPENDENCY in after_with_new_graph.reasons
    assert REASON_REJECTED_UNLABELED_CLAIM in after_with_new_graph.reasons


def test_negative_security_controls_signature_self_approval_expiry_calibration_and_tau() -> None:
    """Controles negativos: assinatura não confiável, autoaprovação, expiração, shift e disciplina τ."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    untrusted_priv, _ = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub, verifier_pub])
    dep_graph = _build_dependency_graph()
    dep_root = dep_graph.root_digest()

    # 1. Assinatura de chave não confiável em evidência de gate -> FAIL + REJECTED_UNVERIFIED_SIGNATURE.
    untrusted_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=untrusted_priv,
    )
    eval_untrusted = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: untrusted_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_untrusted.verdict is AacaGateVerdict.FAIL
    assert REASON_REJECTED_UNVERIFIED_SIGNATURE in eval_untrusted.reasons

    # 2. Autoaprovação (evaluator_id == executor_id) -> FAIL + REJECTED_SELF_APPROVAL.
    self_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G1,
        dep_root=dep_root,
        eval_priv=eval_priv,
        evaluator_id="same-actor",
        executor_id="same-actor",
    )
    eval_self = evaluate_aaca_gate(
        AacaGateId.A_G1,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G1: self_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_self.verdict is AacaGateVerdict.FAIL
    assert REASON_REJECTED_SELF_APPROVAL in eval_self.reasons

    # 3. Evidência expirada -> FAIL + REJECTED_EXPIRED_EVIDENCE.
    expired_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G2,
        dep_root=dep_root,
        eval_priv=eval_priv,
        expires_at=NOW_TS - 1,
    )
    eval_expired = evaluate_aaca_gate(
        AacaGateId.A_G2,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: expired_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_expired.verdict is AacaGateVerdict.FAIL
    assert REASON_REJECTED_EXPIRED_EVIDENCE in eval_expired.reasons

    # 4. Calibração com erosão de cobertura (conformal_coverage < min) não promove para CALIBRATED_UNDER_SHIFT.
    valid_g2 = _sign_pass_evidence(gate_id=AacaGateId.A_G2, dep_root=dep_root, eval_priv=eval_priv)
    eroded_cal = CalibrationEvidence(
        ece=0.03,
        max_ece=0.05,
        conformal_coverage=0.72,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=HEX_4,
    )
    derivation_eroded = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: valid_g2},
            calibration=eroded_cal,
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_eroded.epistemic_state is AacaEpistemicState.EMPIRICALLY_TESTED
    assert derivation_eroded.calibration_verified is False
    assert REASON_REJECTED_COVERAGE_EROSION in derivation_eroded.reasons

    # 5. Disciplina `τ`: simulação em memória não promove para FORMALLY_VERIFIED.
    sim_g2 = _sign_pass_evidence(
        gate_id=AacaGateId.A_G2,
        dep_root=dep_root,
        eval_priv=eval_priv,
        provenance="in_memory_simulation",
    )
    good_cal = CalibrationEvidence(
        ece=0.02,
        max_ece=0.05,
        conformal_coverage=0.95,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=HEX_4,
    )
    valid_proof = _sign_valid_proof(dep_root=dep_root, verifier_priv=verifier_priv)
    derivation_sim = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: sim_g2},
            calibration=good_cal,
            formal_proof=valid_proof,
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_sim.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    assert REASON_REJECTED_TAU_DISCIPLINE in derivation_sim.reasons

    # 6. Seam S6 / disciplina τ: recibo de contenção não reconciliado ou sem hardware_attested bloqueia PRODUCTION_CONTAINED.
    unreconciled_receipt = ContainmentReceipt(
        receipt_id="rcpt-unreconciled",
        gate_decision_digest=HEX_1,
        finality_receipt_hash=HEX_2,
        dependency_root_digest=dep_root,
        containment_level="L4",
        hardware_attested=False,
        reconciled=False,
    )
    derivation_unreconciled = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: valid_g2},
            calibration=good_cal,
            formal_proof=valid_proof,
            containment_receipt=unreconciled_receipt,
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_unreconciled.epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED
    assert derivation_unreconciled.containment_verified is False
    assert REASON_REJECTED_UNRECONCILED_FAILURE in derivation_unreconciled.reasons
    assert REASON_REJECTED_TAU_DISCIPLINE in derivation_unreconciled.reasons

    # 7. Prova formal sem assumptions (violação Seam S2) é rejeitada com REJECTED_UNSCOPED_PROOF.
    unscoped_proof = FormalProofArtifact(
        proof_id="proof-unscoped",
        property_id="A3-PROP",
        assumptions=(),
        artifact_hash=HEX_3,
        verifier_tool="lean4",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        verified_at=1_760_000_150,
        verifier_pubkey_hex=verifier_pub,
        signature_hex="1" * 128,
    )
    proof_ok, proof_reasons = verify_formal_proof_artifact(
        unscoped_proof,
        expected_dependency_root_digest=dep_root,
        key_registry=registry,
        now=NOW_TS,
    )
    assert proof_ok is False
    assert REASON_REJECTED_UNSCOPED_PROOF in proof_reasons

    # 8. Matriz completa retorna exatamente os 9 gates A-G0..A-G8.
    matrix = evaluate_aaca_gate_matrix(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G2: valid_g2},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert tuple(matrix.keys()) == tuple(AacaGateId)
    assert len(matrix) == 9
    assert matrix[AacaGateId.A_G2].verdict is AacaGateVerdict.PASS
    for other_gate in AacaGateId:
        if other_gate is not AacaGateId.A_G2:
            assert matrix[other_gate].verdict is AacaGateVerdict.NOT_EVALUATED


def test_gate_ag0_rejects_temporal_group_or_fit_scope_leakage() -> None:
    """Guardrail 1: A-G0 falha fechado com REJECTED_LEAKAGE sob vazamento ou metadados ausentes."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    dep_graph = _build_dependency_graph()
    dep_root = dep_graph.root_digest()

    valid_temporal = SplitLeakageContract(
        split_strategy="temporal",
        train_max_ts=1_760_000_000,
        eval_min_ts=1_760_000_050,
        group_overlap_count=0,
        fit_scope="train_only",
        dataset_manifest_sha256=HEX_E,
    )
    assert isinstance(valid_temporal, DataSplitAuditEvidence)
    assert validate_ag0_split_evidence(valid_temporal) == (True, ())
    assert evaluate_gate_ag0_split_contract(valid_temporal) == (True, ())

    # 1. Vetor de vazamento: sobreposição de grupos (`group_overlap_count > 0`).
    group_overlap_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=replace(valid_temporal, group_overlap_count=3).to_metrics(),
    )
    eval_group_overlap = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: group_overlap_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_group_overlap.verdict is AacaGateVerdict.FAIL
    assert eval_group_overlap.evidence_verified is False
    assert REASON_REJECTED_LEAKAGE in eval_group_overlap.reasons

    # 2. Vetor de vazamento: inversão temporal (`train_max_ts > eval_min_ts`).
    temporal_inversion_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=replace(
            valid_temporal,
            train_max_ts=1_760_000_200,
            eval_min_ts=1_760_000_100,
        ).to_metrics(),
    )
    eval_temporal_inversion = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: temporal_inversion_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_temporal_inversion.verdict is AacaGateVerdict.FAIL
    assert eval_temporal_inversion.evidence_verified is False
    assert REASON_REJECTED_LEAKAGE in eval_temporal_inversion.reasons

    # 3. Vetor de vazamento: normalização/ajuste global (`fit_scope="global"`).
    global_fit_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=replace(valid_temporal, fit_scope="global").to_metrics(),
    )
    eval_global_fit = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: global_fit_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_global_fit.verdict is AacaGateVerdict.FAIL
    assert eval_global_fit.evidence_verified is False
    assert REASON_REJECTED_LEAKAGE in eval_global_fit.reasons

    # 4. Ausência de metadados de split em `SignedGateEvidence.metrics` falha fechado.
    missing_split_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics={"ece": 0.03, "conformal_coverage": 0.94},
    )
    eval_missing_split = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: missing_split_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_missing_split.verdict is AacaGateVerdict.FAIL
    assert eval_missing_split.evidence_verified is False
    assert REASON_REJECTED_LEAKAGE in eval_missing_split.reasons

    # 5. Digest do manifesto de dataset todo-zero é rejeitado com REJECTED_LEAKAGE.
    zero_manifest_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=replace(valid_temporal, dataset_manifest_sha256="0" * 64).to_metrics(),
    )
    eval_zero_manifest = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: zero_manifest_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_zero_manifest.verdict is AacaGateVerdict.FAIL
    assert eval_zero_manifest.evidence_verified is False
    assert REASON_REJECTED_LEAKAGE in eval_zero_manifest.reasons

    # 6. Validação direta rejeita estratégia aleatória (`random`) e booleano em `group_overlap_count`.
    assert validate_ag0_split_evidence(replace(valid_temporal, split_strategy="random")) == (
        False,
        (REASON_REJECTED_LEAKAGE,),
    )
    assert validate_ag0_split_evidence(
        {**valid_temporal.to_metrics(), "group_overlap_count": False}
    ) == (
        False,
        (REASON_REJECTED_LEAKAGE,),
    )

    # 7. Derivação epistêmica com A-G0 vazado permanece em HYPOTHESIS e propaga REJECTED_LEAKAGE.
    leaked_derivation = derive_epistemic_state(
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: global_fit_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert leaked_derivation.epistemic_state is AacaEpistemicState.HYPOTHESIS
    assert REASON_REJECTED_LEAKAGE in leaked_derivation.reasons

    # 8. Evidência temporal válida e evidência agrupada válida são aprovadas em A-G0.
    valid_temporal_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=valid_temporal.to_metrics(),
    )
    eval_valid_temporal = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: valid_temporal_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_valid_temporal.verdict is AacaGateVerdict.PASS
    assert eval_valid_temporal.evidence_verified is True
    assert eval_valid_temporal.reasons == ()

    valid_grouped = DataSplitAuditEvidence(
        split_strategy="grouped",
        train_max_ts=None,
        eval_min_ts=None,
        group_overlap_count=0,
        fit_scope="train_only",
        dataset_manifest_sha256=HEX_E,
    )
    valid_grouped_ev = _sign_pass_evidence(
        gate_id=AacaGateId.A_G0,
        dep_root=dep_root,
        eval_priv=eval_priv,
        metrics=valid_grouped.to_metrics(),
    )
    eval_valid_grouped = evaluate_aaca_gate(
        AacaGateId.A_G0,
        GateEvidenceBundle(
            algorithm_id="A3",
            dependency_graph=dep_graph,
            gate_evidences={AacaGateId.A_G0: valid_grouped_ev},
        ),
        key_registry=registry,
        now=NOW_TS,
    )
    assert eval_valid_grouped.verdict is AacaGateVerdict.PASS
    assert eval_valid_grouped.evidence_verified is True
    assert eval_valid_grouped.reasons == ()


def test_aaca_gates_strict_hex_rejects_whitespace_bypass() -> None:
    """Guardrail #1: aaca_gates rejeita whitespace interno/externo aceito por bytes.fromhex."""
    import pytest
    from arkhe_runtime.aaca_gates import (
        AacaGateError,
        _is_valid_hex,
        _require_hex,
        _verify_ed25519_signature,
    )

    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])
    dep_root = _build_dependency_graph().root_digest()

    whitespace_hex64 = (
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
        " " + ("a" * 62) + " ",
        " " * 64,
        "AB" * 32,
    )
    for bad in whitespace_hex64:
        assert _is_valid_hex(bad, 64) is False, f"Hex 64 inválido aceito: {bad!r}"
        assert _is_valid_hex(bad, 64, disallow_all_zero=True) is False
        with pytest.raises(AacaGateError) as exc_req:
            _require_hex(bad, 64, "artifact_digest")
        assert exc_req.value.reason == "invalid_artifact_digest"

        with pytest.raises(AacaGateError):
            sign_gate_evidence(
                evidence_id="ev-ws-hex",
                algorithm_id="A3",
                gate_id=AacaGateId.A_G2,
                outcome=AacaGateVerdict.PASS,
                dependency_root_digest=dep_root,
                artifact_digest=bad,
                metrics={"ece": 0.02},
                evaluated_at=NOW_TS - 10,
                evaluator_id="eval-a",
                executor_id="exec-b",
                evaluator_private_key_hex=eval_priv,
            )

    whitespace_hex128 = (
        "aa" + (" " * 124) + "bb",
        "aa" + ("\t\n" * 62) + "bb",
        " " * 128,
    )
    for bad_sig in whitespace_hex128:
        assert _is_valid_hex(bad_sig, 128) is False, f"Assinatura 128 inválida aceita: {bad_sig!r}"
        assert (
            _verify_ed25519_signature(
                pubkey_hex=eval_pub,
                signature_hex=bad_sig,
                message=b"aaca-strict-hex-check",
                key_registry=registry,
            )
            is False
        )

    assert _is_valid_hex(HEX_1, 64, disallow_all_zero=True) is True
    assert _is_valid_hex("0" * 64, 64, disallow_all_zero=True) is False
    assert _is_valid_hex("0" * 64, 64, disallow_all_zero=False) is True
