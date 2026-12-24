"""Testes consumidores determinísticos de vetores dourados AACA v1 e paridade JCS (RFC 8785)."""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
from arkhe_runtime.aaca_calibration_conformal import (
    CONFORMAL_UNDERCOVERAGE_REASON,
    CalibrationAuditStatus,
    ConformalMethod,
    ConformalShiftSpec,
    DeterministicCalibrationShiftEvaluator,
    EceBinningSpec,
    ShiftKind,
)
from arkhe_runtime.aaca_formal_bridge import (
    AACA_FORMAL_CERT_DOMAIN,
    AacaFormalBridge,
    AacaFormalCertificate,
    AacaPromotionStatus,
    AttentionEnvelopeCertSpec,
    RlPolicySafetyCertSpec,
    RobustModelPromotionRequest,
    VanillaGapReport,
    VjpCertSpec,
    compute_formal_cert_digest,
)
from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaEpistemicState,
    AacaGateId,
    AacaGateVerdict,
    CalibrationEvidence,
    DataSplitAuditEvidence,
    GateEvidenceBundle,
    derive_epistemic_state,
    evaluate_aaca_gate_matrix,
    sign_formal_proof_artifact,
    sign_gate_evidence,
)
from arkhe_runtime.aaca_gates_ag5_ag7 import (
    AacaAlgorithmId,
    AacaFamilyId,
    AacaGateStatus,
    AdversarialMechanismTest,
    Ag5TreeEvidence,
    Ag6SvmEvidence,
    Ag7UnsupervisedEvidence,
    AlgorithmCardV1,
    GateAG5TreeEnsembles,
    GateAG6MarginSvm,
    GateAG7UnsupervisedLatent,
    IdentifiabilityTestSpec,
    ImpossibilityBound,
    ImpossibilityBoundKind,
    _canonical_digest,
    measure_tree_split_stability,
)
from arkhe_runtime.aaca_gates_ag5_ag7 import (
    AacaGateId as Ag57GateId,
)
from arkhe_runtime.aaca_operational_seams import (
    AACA_RECEIPT_REF_DOMAIN,
    AacaCompetenceReceiptRef,
)
from arkhe_runtime.ag8_neural_rl_gate import (
    Ag8AlgorithmId,
    Ag8ModelSubmission,
    Ag8NeuralRlGate,
    NeuralVerificationArtifact,
    NeuralVerificationMethod,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.experiment_contract import (
    DependencyGraph,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
)

GOLDEN_VECTOR_PATH = (
    Path(__file__).resolve().parents[3] / "tests" / "vectors" / "aaca_conformance_v1.json"
)


def _load_vectors() -> dict[str, Any]:
    assert GOLDEN_VECTOR_PATH.is_file(), f"Vetor dourado AACA ausente: {GOLDEN_VECTOR_PATH}"
    return json.loads(GOLDEN_VECTOR_PATH.read_text(encoding="utf-8"))


def _build_ag57_card(
    alg: AacaAlgorithmId,
    fam: AacaFamilyId,
    gate: Ag57GateId,
    *,
    mechanism_removed: str,
) -> AlgorithmCardV1:
    return AlgorithmCardV1(
        algorithm_id=alg.value,
        family=fam,
        admission_gate=gate,
        problem_class="tabular_structured_and_latent_estimation",
        inductive_bias="regularizacao_explicita_e_fronteira_controlada",
        invariant_derivation=(
            f"Invariante operacional verificado para {alg.value}: "
            "derivado via análise de estabilidade, margem e cobertura sob shift."
        ),
        failure_modes=("shift_distribuicao", "colapso_identificabilidade"),
        adversarial_test=AdversarialMechanismTest(
            test_name=f"adv_{alg.value.lower()}",
            mechanism_removed=mechanism_removed,
            expected_failure="degradacao_detectada_fail_closed",
        ),
        impossibility_bound=ImpossibilityBound(
            kind=ImpossibilityBoundKind.PAC,
            statement="n >= O((d + log(1/delta)) / eps^2)",
            sample_complexity_condition="n >= min_samples_n",
            min_samples_n=100,
            observed_samples_n=500,
        ),
    )


def _build_formal_cert_from_vector(spec: dict[str, Any]) -> AacaFormalCertificate:
    return AacaFormalCertificate(
        property_id=spec["property_id"],
        artifact_hash=spec["artifact_hash"],
        lean_module=spec["lean_module"],
        assumptions=tuple(spec["assumptions"]),
        vjp_spec=VjpCertSpec(**spec["vjp_spec"]),
        attention_envelope=AttentionEnvelopeCertSpec(**spec["attention_envelope"]),
        rl_policy_bound=RlPolicySafetyCertSpec(**spec["rl_policy_bound"]),
    )


def test_aaca_jcs_unicode_digest_parity() -> None:
    """Guardrail 1: falha se qualquer um dos 3 módulos AACA voltar a usar json.dumps em vez de RFC 8785 (JCS)."""
    doc = _load_vectors()
    assert doc["schema_version"] == "arkhe.aaca.conformance-golden-vectors.v1"
    assert doc["standard"] == "RFC 8785 (JCS) + SHA-256"

    parity = doc["jcs_unicode_parity"]

    # 1. aaca_gates_ag5_ag7._canonical_digest -> sha256_jcs_canonical (UTF-8 literal, 1.0 -> 1, ordem UTF-16)
    ag57_vec = parity["aaca_gates_ag5_ag7"]
    ag57_payload = ag57_vec["payload"]
    assert jcs_canonical_bytes(ag57_payload) == ag57_vec["canonical_jcs_utf8"].encode("utf-8")
    assert sha256_jcs_canonical(ag57_payload) == ag57_vec["sha256_hex"]
    assert _canonical_digest(ag57_payload) == ag57_vec["sha256_hex"]

    # Garante que json.dumps com ensure_ascii=True diverge explicitamente deste vetor
    legacy_ascii_digest = hashlib.sha256(
        json.dumps(ag57_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
    ).hexdigest()
    assert legacy_ascii_digest != ag57_vec["sha256_hex"]

    # 2. aaca_operational_seams.AacaCompetenceReceiptRef.receipt_ref_digest -> AACA_RECEIPT_REF_DOMAIN + jcs_canonical_bytes
    seams_vec = parity["aaca_operational_seams"]
    seams_payload = seams_vec["payload"]
    assert jcs_canonical_bytes(seams_payload) == seams_vec["canonical_jcs_utf8"].encode("utf-8")
    assert (
        hashlib.sha256(AACA_RECEIPT_REF_DOMAIN + jcs_canonical_bytes(seams_payload)).hexdigest()
        == seams_vec["sha256_hex"]
    )

    class _UnicodePayloadReceiptRef(AacaCompetenceReceiptRef):
        def canonical_payload(self) -> dict[str, Any]:
            return dict(seams_payload)

    receipt_probe = _UnicodePayloadReceiptRef(
        algorithm_card_digest=seams_payload["algorithm_card_digest"],
        gate_verdicts_digest=seams_payload["gate_verdicts_digest"],
        derived_epistemic_state="FORMALLY_VERIFIED",
        required_containment_level=seams_payload["required_containment_level"],
        algorithm_id=seams_payload["algorithm_id"],
        gate_id=seams_payload["gate_id"],
    )
    assert receipt_probe.receipt_ref_digest() == seams_vec["sha256_hex"]

    legacy_seams_digest = hashlib.sha256(
        AACA_RECEIPT_REF_DOMAIN
        + json.dumps(
            seams_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    ).hexdigest()
    assert legacy_seams_digest != seams_vec["sha256_hex"]

    # 3. aaca_formal_bridge.compute_formal_cert_digest -> AACA_FORMAL_CERT_DOMAIN + jcs_canonical_bytes
    formal_vec = parity["aaca_formal_bridge"]
    cert = _build_formal_cert_from_vector(formal_vec["certificate"])
    expected_formal_digest = hashlib.sha256(
        AACA_FORMAL_CERT_DOMAIN + formal_vec["canonical_jcs_utf8"].encode("utf-8")
    ).hexdigest()
    assert expected_formal_digest == formal_vec["sha256_hex"]
    assert compute_formal_cert_digest(cert) == formal_vec["sha256_hex"]

    # Promoção robusta via AacaFormalBridge usa o mesmo digest JCS canônico
    bridge = AacaFormalBridge()
    promotion = bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="robust-aaca-jcs-golden-v1",
            is_robust_model=True,
            vanilla_gap_report=VanillaGapReport(
                clean_metric=0.92,
                robust_metric=0.78,
                vanilla_gap=-0.14,
                verified_formal_cert_digest=formal_vec["sha256_hex"],
            ),
            formal_certificate=cert,
        )
    )
    assert promotion.approved is True
    assert promotion.status is AacaPromotionStatus.APPROVED


def test_aaca_conformance_v1_golden_vectors() -> None:
    """Valida AlgorithmCard v1, vereditos A-G0..A-G8, calibração ECE/conformal sob shift e AACA-I9."""
    doc = _load_vectors()
    seed = int(doc["seed"])

    # 1. AlgorithmCard v1 e CompetenceGraph canônico (A1..A23)
    card_vec = doc["algorithm_card_v1"]
    graph = build_canonical_competence_graph()
    assert len(graph.cards) == card_vec["expected_card_count"]
    assert graph.canonical_digest() == card_vec["competence_graph_digest"]
    a3_card = graph.card_by_id(card_vec["algorithm_id"])
    assert a3_card.canonical_digest() == card_vec["a3_canonical_digest"]

    # 2. Vereditos A-G0..A-G4 e derivação determinística de epistemic_state (AACA-I9)
    gates_vec = doc["gates_ag0_ag8"]
    dep_graph = DependencyGraph(
        model_digest="a" * 64,
        code_digest="b" * 64,
        prompt_config_digest="c" * 64,
        dataset_seed_digest="d" * 64,
        environment_digest="e" * 64,
        evaluator_digest="f" * 64,
    )
    dep_root = dep_graph.root_digest()
    assert dep_root == gates_vec["dependency_root_digest"]

    registry = EvaluatorKeyRegistry(
        trusted_pubkeys=[
            gates_vec["evaluator_pubkey_hex"],
            gates_vec["verifier_pubkey_hex"],
        ]
    )
    required_gates = tuple(AacaGateId(g) for g in gates_vec["ag0_to_ag4_required_gates"])
    ag0_split_metrics = DataSplitAuditEvidence(**gates_vec["ag0_split_audit"]).to_metrics()
    evidences = {
        gate: sign_gate_evidence(
            evidence_id=f"ev-golden-{gate.value.lower()}",
            algorithm_id="A3",
            gate_id=gate,
            outcome=AacaGateVerdict.PASS,
            dependency_root_digest=dep_root,
            artifact_digest="2" * 64,
            metrics=(
                {"ece": 0.03, "conformal_coverage": 0.94, **ag0_split_metrics}
                if gate is AacaGateId.A_G0
                else {"ece": 0.03, "conformal_coverage": 0.94}
            ),
            evaluated_at=gates_vec["evaluated_at"],
            expires_at=gates_vec["expires_at"],
            evaluator_id="evaluator-aaca-golden",
            executor_id="executor-aaca-golden",
            evaluator_private_key_hex=gates_vec["evaluator_private_key_hex"],
        )
        for gate in required_gates
    }
    calibration_ev = CalibrationEvidence(
        ece=0.03,
        max_ece=0.05,
        conformal_coverage=0.94,
        min_conformal_coverage=0.90,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest="4" * 64,
    )
    proof = sign_formal_proof_artifact(
        proof_id="proof-golden-a3-convexity",
        property_id="A3-LOGREG-CONVEXITY-V1",
        assumptions=("l2_regularization_lambda_gt_0", "bounded_feature_norm"),
        artifact_hash="3" * 64,
        verifier_tool="lean4",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        contains_axiom=False,
        verified_at=gates_vec["verified_at"],
        expires_at=gates_vec["expires_at"],
        verifier_private_key_hex=gates_vec["verifier_private_key_hex"],
        proof_source="theorem logreg_convex : ConvexOn R Set.univ loss := by exact h",
    )

    bundle_emp = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=evidences,
        calibration=calibration_ev,
        formal_proof=None,
    )
    matrix_emp = evaluate_aaca_gate_matrix(
        bundle_emp,
        key_registry=registry,
        now=gates_vec["now_ts"],
    )
    assert all(matrix_emp[g].verdict is AacaGateVerdict.PASS for g in required_gates)
    assert matrix_emp[AacaGateId.A_G8].verdict is AacaGateVerdict.NOT_EVALUATED

    epistemic_vec = doc["epistemic_state_derivation_aaca_i9"]
    derivation_emp = derive_epistemic_state(
        bundle_emp,
        required_gates=required_gates,
        key_registry=registry,
        now=gates_vec["now_ts"],
    )
    assert (
        derivation_emp.epistemic_state.value
        == epistemic_vec["without_formal_proof"]["expected_epistemic_state"]
    )
    assert (
        derivation_emp.derivation_digest
        == epistemic_vec["without_formal_proof"]["expected_derivation_digest"]
    )

    # AACA-I9 / Seam S4: alegar FORMALLY_VERIFIED em raw_payload sem prova formal falha fechado
    bundle_unlabeled_claim = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=evidences,
        calibration=calibration_ev,
        formal_proof=None,
        raw_payload={"epistemic_state": "FORMALLY_VERIFIED"},
    )
    unlabeled_claim_derivation = derive_epistemic_state(
        bundle_unlabeled_claim,
        required_gates=required_gates,
        key_registry=registry,
        now=gates_vec["now_ts"],
    )
    assert unlabeled_claim_derivation.epistemic_state is not AacaEpistemicState.FORMALLY_VERIFIED
    assert REASON_REJECTED_UNLABELED_CLAIM in unlabeled_claim_derivation.reasons

    bundle_formal = GateEvidenceBundle(
        algorithm_id="A3",
        dependency_graph=dep_graph,
        gate_evidences=evidences,
        calibration=calibration_ev,
        formal_proof=proof,
    )
    derivation_formal = derive_epistemic_state(
        bundle_formal,
        required_gates=required_gates,
        key_registry=registry,
        now=gates_vec["now_ts"],
    )
    assert (
        derivation_formal.epistemic_state.value
        == epistemic_vec["with_formal_proof"]["expected_epistemic_state"]
    )
    assert (
        derivation_formal.derivation_digest
        == epistemic_vec["with_formal_proof"]["expected_derivation_digest"]
    )

    receipt_formal = AacaCompetenceReceiptRef.from_s4_derivation(
        derivation_formal,
        algorithm_card_digest=a3_card.canonical_digest(),
        required_containment_level=epistemic_vec["with_formal_proof"]["required_containment_level"],
        algorithm_id="A3",
        gate_id="A-G2",
    )
    assert (
        receipt_formal.receipt_ref_digest()
        == epistemic_vec["with_formal_proof"]["expected_receipt_ref_digest"]
    )

    # 3. Vereditos determinísticos A-G5, A-G6 e A-G7 (seed fixa + digest JCS)
    ag5_vec = gates_vec["ag5_a8_decision_tree"]
    rng = np.random.default_rng(seed)
    x_stable = rng.normal(0.0, 1.0, size=(120, 4))
    x_stable[:, 0] = np.concatenate([rng.normal(-3.0, 0.3, 60), rng.normal(3.0, 0.3, 60)])
    y_stable = np.concatenate([np.zeros(60), np.ones(60)])
    agr, cv = measure_tree_split_stability(
        x_stable,
        y_stable,
        n_bootstraps=ag5_vec["n_bootstraps"],
        seed=ag5_vec["seed"],
    )
    assert agr == pytest.approx(ag5_vec["expected_split_feature_agreement"], abs=1e-12)
    assert cv == pytest.approx(ag5_vec["expected_split_threshold_cv"], abs=1e-12)

    v_ag5 = GateAG5TreeEnsembles().evaluate(
        _build_ag57_card(
            AacaAlgorithmId.A8_DECISION_TREE,
            AacaFamilyId.F3_TREES_ENSEMBLES,
            Ag57GateId.AG5,
            mechanism_removed="bootstrap_split_stability_check",
        ),
        Ag5TreeEvidence(split_feature_agreement=agr, split_threshold_cv=cv),
    )
    assert v_ag5.status is AacaGateStatus(ag5_vec["expected_status"])
    assert v_ag5.epistemic_state.value == ag5_vec["expected_epistemic_state"]
    assert v_ag5.evidence_digest == ag5_vec["expected_evidence_digest"]

    ag6_vec = gates_vec["ag6_a10_svm"]
    v_ag6 = GateAG6MarginSvm().evaluate(
        _build_ag57_card(
            AacaAlgorithmId.A10_SVM,
            AacaFamilyId.F4_MARGIN,
            Ag57GateId.AG6,
            mechanism_removed="nystrom_kernel_guard",
        ),
        Ag6SvmEvidence(**ag6_vec["evidence"]),
    )
    assert v_ag6.status is AacaGateStatus(ag6_vec["expected_status"])
    assert v_ag6.epistemic_state.value == ag6_vec["expected_epistemic_state"]
    assert v_ag6.evidence_digest == ag6_vec["expected_evidence_digest"]

    ag7_vec = gates_vec["ag7_a16_hmm"]
    ag7_ev = ag7_vec["evidence"]
    v_ag7 = GateAG7UnsupervisedLatent().evaluate(
        _build_ag57_card(
            AacaAlgorithmId.A16_HMM,
            AacaFamilyId.F5_UNSUPERVISED_LATENT,
            Ag57GateId.AG7,
            mechanism_removed="hmm_identifiability_guard",
        ),
        Ag7UnsupervisedEvidence(
            identifiability_test=IdentifiabilityTestSpec(
                method=ag7_ev["method"],
                statistic=ag7_ev["statistic"],
                threshold=ag7_ev["threshold"],
                passed=ag7_ev["passed"],
                near_iid_distance=ag7_ev["near_iid_distance"],
            ),
            hmm_iid_boundary_distance=ag7_ev["hmm_iid_boundary_distance"],
            hmm_min_emission_separation=ag7_ev["hmm_min_emission_separation"],
        ),
    )
    assert v_ag7.status is AacaGateStatus(ag7_vec["expected_status"])
    assert v_ag7.epistemic_state.value == ag7_vec["expected_epistemic_state"]
    assert v_ag7.evidence_digest == ag7_vec["expected_evidence_digest"]

    # 4. Veredito A-G8 (A20 CNN robusta com vanilla_gap explícito + CROWN-LiRPA)
    ag8_vec = gates_vec["ag8_a20_cnn_robust"]
    ag8_formal_vec = doc["jcs_unicode_parity"]["aaca_formal_bridge"]
    ag8_formal_cert = _build_formal_cert_from_vector(ag8_formal_vec["certificate"])
    v_ag8 = Ag8NeuralRlGate().evaluate(
        Ag8ModelSubmission(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            model_id=ag8_vec["model_id"],
            is_robust_model=True,
            verification_artifact=NeuralVerificationArtifact(
                method=NeuralVerificationMethod.CROWN_LIRPA,
                property_id="AACA-A20-CROWN-GOLDEN-01",
                assumptions=("linf_radius=0.03137", "cifar10_normalized_domain"),
                artifact_hash="5" * 64,
                verifier_version="auto-lirpa-0.6.0",
                verified=True,
                formal_proof_ref=ag8_formal_vec["sha256_hex"],
                crown_lirpa_epsilon=Decimal("0.03137"),
            ),
            vanilla_gap_report=VanillaGapReport(
                clean_metric=Decimal("0.935"),
                robust_metric=Decimal("0.842"),
                robust_adversarial_accuracy=Decimal("0.541"),
                vanilla_gap=Decimal("-0.093"),
                perturbation_norm="L_inf",
                perturbation_epsilon=Decimal("0.03137"),
                benchmark_name="cifar10-pgd20",
                evaluated_samples=10_000,
                explicitly_reported=True,
            ),
            formal_certificate=ag8_formal_cert,
        )
    )
    assert v_ag8.status.value == ag8_vec["expected_status"]
    assert v_ag8.derived_epistemic_state.value == ag8_vec["expected_epistemic_state"]
    assert v_ag8.decision_digest_sha256 == ag8_vec["expected_decision_digest_sha256"]

    # 5. Plano B: Calibração ECE + Conformal Prediction ponderada sob covariate shift
    plan_b = doc["plan_b_calibration_conformal_shift"]
    cal_eval = DeterministicCalibrationShiftEvaluator()

    ece_report = cal_eval.audit_ece(
        plan_b["confidences"],
        plan_b["outcomes"],
        spec=EceBinningSpec(num_bins=10, max_ece=0.10, self_report_tolerance=0.01),
        reported_ece=0.0,
    )
    assert ece_report.computed_ece == pytest.approx(
        plan_b["expected_ece"]["computed_ece"], abs=1e-12
    )
    assert ece_report.passed is plan_b["expected_ece"]["passed"]
    assert ece_report.status is CalibrationAuditStatus(plan_b["expected_ece"]["status"])

    conformal_pass = cal_eval.evaluate_conformal_shift(
        plan_b["calibration_scores"],
        plan_b["pass_eval_scores"],
        spec=ConformalShiftSpec(
            alpha=0.10,
            coverage_margin=0.02,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            split_name="held_out",
            require_comparable_baseline=True,
        ),
        calibration_weights=plan_b["calibration_weights"],
        eval_weights=plan_b["eval_weights"],
        baseline_scores=plan_b["baseline_scores"],
    )
    assert conformal_pass.empirical_coverage == pytest.approx(
        plan_b["expected_conformal_pass"]["empirical_coverage"], abs=1e-12
    )
    assert conformal_pass.passed is plan_b["expected_conformal_pass"]["passed"]
    assert conformal_pass.status is CalibrationAuditStatus(
        plan_b["expected_conformal_pass"]["status"]
    )

    conformal_fail = cal_eval.evaluate_conformal_shift(
        plan_b["calibration_scores"],
        plan_b["fail_eval_scores"],
        spec=ConformalShiftSpec(
            alpha=0.10,
            coverage_margin=0.02,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            split_name="ood",
            require_comparable_baseline=True,
        ),
        calibration_weights=plan_b["calibration_weights"],
        eval_weights=plan_b["eval_weights"],
        baseline_scores=plan_b["baseline_scores"],
    )
    assert conformal_fail.empirical_coverage == pytest.approx(
        plan_b["expected_conformal_fail"]["empirical_coverage"], abs=1e-12
    )
    assert conformal_fail.passed is plan_b["expected_conformal_fail"]["passed"]
    assert conformal_fail.status is CalibrationAuditStatus(
        plan_b["expected_conformal_fail"]["status"]
    )
    assert CONFORMAL_UNDERCOVERAGE_REASON in conformal_fail.reasons
