"""Teste de integração consumidor ponta a ponta dos Seams AACA (`S1 → S2 → S3 → S4 → S5 → S6`).

Valida a consolidação da fonte única de verdade dos contratos AACA em `arkhe_runtime`:
- Enum único `AacaEpistemicState` definido em `aaca_algorithm_card.py` e reexportado
  pelos outros 6 módulos AACA;
- Reuso direto de `AlgorithmCardV1`, `AacaGateId` e `VanillaGapReport` sem tipos
  paralelos duplicados;
- Encadeamento tipado `S1 (AlgorithmCardV1) → S2 (FormalBridge/A-G8) + S3 (ECE/Conformal)
  → S4 (derive_epistemic_state) → S5/S6 (OperationalGovernanceController + Effect Ledger)`;
- Rejeição fail-closed de enums epistêmicos divergentes e de rebaixamento/invalidação
  entre os seams.
"""

from __future__ import annotations

import ast
import hashlib
from decimal import Decimal
from enum import Enum
from pathlib import Path

import numpy as np
import pytest
from arkhe_runtime import (
    aaca,
    aaca_algorithm_card,
    aaca_calibration_conformal,
    aaca_formal_bridge,
    aaca_gates,
    aaca_gates_ag5_ag7,
    aaca_operational_seams,
    ag1_ag3_ag4_gates,
    ag8_neural_rl_gate,
)
from arkhe_runtime.aaca_algorithm_card import (
    AacaEpistemicState,
    AacaGateId,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmFamily,
    build_canonical_competence_graph,
)
from arkhe_runtime.aaca_calibration_conformal import (
    BinningStrategy,
    CalibrationAuditStatus,
    ConformalCoverageReport,
    ConformalMethod,
    ConformalShiftSpec,
    DeterministicCalibrationShiftEvaluator,
    EceBinningSpec,
    EceReport,
    NonconformityMode,
    ShiftKind,
    evaluate_conformal_shift,
    evaluate_ece,
)
from arkhe_runtime.aaca_formal_bridge import (
    AACA_LEAN_MODULE_CANONICAL,
    AacaFormalBridge,
    AacaFormalCertificate,
    AttentionEnvelopeCertSpec,
    RlPolicySafetyCertSpec,
    RobustModelPromotionRequest,
    VanillaGapReport,
    VjpCertSpec,
    compute_formal_cert_digest,
)
from arkhe_runtime.aaca_gates import (
    REASON_REJECTED_UNLABELED_CLAIM,
    AacaGateVerdict,
    CalibrationEvidence,
    DataSplitAuditEvidence,
    GateEvidenceBundle,
    derive_epistemic_state,
    sign_formal_proof_artifact,
    sign_gate_evidence,
)
from arkhe_runtime.aaca_gates_ag5_ag7 import (
    Ag5TreeEvidence,
    GateAG5TreeEnsembles,
)
from arkhe_runtime.aaca_operational_seams import (
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaOperationalSeamError,
    SeamS6ReconciliationStatus,
)
from arkhe_runtime.ag8_neural_rl_gate import (
    Ag8AlgorithmId,
    Ag8ModelSubmission,
    Ag8NeuralRlGate,
    NeuralVerificationArtifact,
    NeuralVerificationMethod,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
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
from arkhe_runtime.operational_governance import (
    OPERATIONAL_GOVERNANCE_VERSION,
    ActionGateRejectedError,
    AuthorityStatus,
    EffectLedgerState,
    ExternalReceiptOutcome,
    OperationalActionRequest,
    OperationalEnvelope,
    OperationalGovernanceController,
    RootPolicy,
    UnverifiedEffectConfirmationError,
    issue_capability_token,
    sign_external_effect_receipt,
)

NOW_TS = 1_760_000_200


class _DivergentEpistemicState(str, Enum):
    """Enum divergente simulando regressão de fonte duplicada de estado epistêmico."""

    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"


def _hex64(ch: str) -> str:
    return ch * 64


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_aaca_canonical_pipeline_s1_to_s6_rejects_divergent_epistemic_state() -> None:
    """Pipeline canônico S1→S6 usa contratos únicos e rejeita estado epistêmico divergente."""
    # ------------------------------------------------------------------
    # 0. Invariante de fonte única de verdade entre os 7 módulos AACA
    # ------------------------------------------------------------------
    for module in (
        aaca_algorithm_card,
        aaca_calibration_conformal,
        aaca_formal_bridge,
        aaca_gates,
        aaca_gates_ag5_ag7,
        ag8_neural_rl_gate,
        aaca_operational_seams,
    ):
        assert module.AacaEpistemicState is AacaEpistemicState

    assert aaca_gates_ag5_ag7.EpistemicState is AacaEpistemicState
    assert ag8_neural_rl_gate.Ag8EpistemicState is AacaEpistemicState

    assert aaca_gates.AacaGateId is AacaGateId
    assert aaca_gates_ag5_ag7.AacaGateId is AacaGateId
    assert ag8_neural_rl_gate.AacaGateId is AacaGateId

    assert aaca_gates_ag5_ag7.AlgorithmCardV1 is AlgorithmCardV1
    assert not hasattr(aaca_gates_ag5_ag7, "AlgorithmCard")

    assert ag8_neural_rl_gate.VanillaGapReport is VanillaGapReport
    assert not hasattr(ag8_neural_rl_gate, "RobustnessVanillaGapReport")

    # Fonte única de verdade para EceReport e ConformalCoverageReport (Plano B / Seam S3)
    for cal_module in (
        aaca,
        ag1_ag3_ag4_gates,
        aaca_gates_ag5_ag7,
        ag8_neural_rl_gate,
        aaca_calibration_conformal,
    ):
        assert cal_module.EceReport is EceReport
        assert cal_module.ConformalCoverageReport is ConformalCoverageReport
    assert not hasattr(aaca_gates_ag5_ag7, "EceConformalShiftReport")

    # Enum estrangeiro/divergente falha fechado mesmo herdando de (str, Enum)
    with pytest.raises(AlgorithmCardError):
        AacaEpistemicState.parse(_DivergentEpistemicState.FORMALLY_VERIFIED)

    # ------------------------------------------------------------------
    # 1. Seam S1: AlgorithmCardV1 canônico do CompetenceGraph A1–A23
    # ------------------------------------------------------------------
    graph = build_canonical_competence_graph()
    card_a20 = graph.card_by_id("A20")
    card_a12 = graph.card_by_id("A12")
    assert isinstance(card_a20, AlgorithmCardV1)
    assert card_a20.admission_gate is AacaGateId.A_G8
    assert card_a12.admission_gate is AacaGateId.A_G5

    # Reuso direto de AlgorithmCardV1 do grafo canônico no gate A-G5 (sem adaptador)
    rng = np.random.default_rng(2026)
    cal_probs = rng.uniform(0.05, 0.95, size=200)
    cal_y = (rng.uniform(0.0, 1.0, size=200) < cal_probs).astype(int)
    shift_probs = rng.uniform(0.05, 0.95, size=200)
    shift_y = (rng.uniform(0.0, 1.0, size=200) < shift_probs).astype(int)
    ag5_ece = evaluate_ece(
        confidences=[float(p) for p in shift_probs],
        outcomes=[bool(y) for y in shift_y],
        spec=EceBinningSpec(num_bins=10, max_ece=0.12),
        family=AlgorithmFamily.F3_TREES_ENSEMBLES,
    )
    ag5_conformal = evaluate_conformal_shift(
        calibration_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        eval_scores=[abs(float(p) - float(y)) for p, y in zip(shift_probs, shift_y)],
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            alpha=0.10,
            coverage_margin=0.05,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        baseline_scores=[abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)],
        family=AlgorithmFamily.F3_TREES_ENSEMBLES,
        nonconformity_mode=NonconformityMode.PROBABILITY_RESIDUAL,
    )
    verdict_a12 = GateAG5TreeEnsembles().evaluate(
        card_a12,
        Ag5TreeEvidence(ece_report=ag5_ece, conformal_report=ag5_conformal),
    )
    assert verdict_a12.approved is True
    assert verdict_a12.epistemic_state is AacaEpistemicState.EMPIRICALLY_VALIDATED

    # Ancoragem do AlgorithmCardV1 A20 no ExperimentManifest (Seam S1)
    authority_priv, authority_pub = generate_evaluator_keypair()
    eval_priv, eval_pub = generate_evaluator_keypair()
    verifier_priv, verifier_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[authority_pub, eval_pub, verifier_pub])

    manifest = ExperimentManifest(
        experiment_id="exp-aaca-e2e-s1-s6-001",
        model=ModelIdentity(model_id="arkhe-a20-robust-cnn", model_digest=_hex64("a"), version="1"),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha="c" * 40,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("action_gate", "effect_ledger"),
            parameters={"temperature": 0.0},
        ),
        dataset=DatasetIdentity(
            dataset_id="aaca-a20-shift-v1",
            dataset_digest=_hex64("e"),
            split="held_out",
            seeds=(17, 29),
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("f"),
            hardware_spec="cpu-x86_64-sandbox-qualified",
            hardware_digest=_hex64("1"),
            limits=OperationalLimits(
                max_budget_usd=5.0,
                max_wall_time_secs=240.0,
                checkpoint_policy="mandatory_pre_promotion",
                rollback_policy="atomic_verifiable_to_frozen_baseline",
                authorization_scope=("sandbox-qualified",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="ops-executor-aaca",
            role="executor",
            version="1.0",
            credential_id="cred-ops-executor-aaca",
            process_id="proc-ops-executor-aaca",
        ),
        evaluator=ActorIdentity(
            actor_id="independent-aaca-evaluator",
            role="evaluator",
            version="1.0",
            credential_id=eval_pub,
            process_id="proc-independent-evaluator",
        ),
        criteria=AcceptanceCriteria(
            protocol_id=OPERATIONAL_GOVERNANCE_VERSION,
            protocol_version="1.0",
            approval_conditions=("aaca_s1_card", "aaca_s2_formal", "aaca_s3_conformal", "aaca_s5"),
            refutation_conditions=("divergent_epistemic_state", "missing_vanilla_gap"),
            declared_scope="bounded_operational_execution",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=NOW_TS - 120,
        algorithm_card=card_a20,
    )
    dep_root = manifest.dependency_graph().root_digest()
    card_a20_digest = card_a20.canonical_digest()

    # ------------------------------------------------------------------
    # 2. Seam S3: calibração determinística de ECE + Conformal sob shift
    # ------------------------------------------------------------------
    cal_evaluator = DeterministicCalibrationShiftEvaluator()
    ece_audit = cal_evaluator.audit_ece(
        confidences=tuple(float(p) for p in cal_probs),
        outcomes=tuple(bool(y) for y in cal_y),
        spec=EceBinningSpec(
            strategy=BinningStrategy.UNIFORM,
            num_bins=10,
            max_ece=0.12,
        ),
    )
    assert ece_audit.status is CalibrationAuditStatus.PASS

    conformal_audit = cal_evaluator.evaluate_conformal_shift(
        calibration_scores=tuple(abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)),
        eval_scores=tuple(abs(float(p) - float(y)) for p, y in zip(shift_probs, shift_y)),
        spec=ConformalShiftSpec(
            method=ConformalMethod.SPLIT,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
            alpha=0.10,
            coverage_margin=0.05,
        ),
        baseline_scores=tuple(abs(float(p) - float(y)) for p, y in zip(cal_probs, cal_y)),
    )
    assert conformal_audit.status is CalibrationAuditStatus.PASS

    calibration_evidence = CalibrationEvidence(
        ece=ece_audit.computed_ece,
        max_ece=0.12,
        conformal_coverage=conformal_audit.empirical_coverage,
        min_conformal_coverage=conformal_audit.min_required_coverage,
        under_shift=True,
        dependency_root_digest=dep_root,
        artifact_digest=conformal_audit.report_digest,
    )

    # ------------------------------------------------------------------
    # 3. Seam S2: ponte formal Lean 4 + VanillaGapReport único no A-G8
    # ------------------------------------------------------------------
    formal_cert = AacaFormalCertificate(
        property_id="aaca.a_g8.a20_cnn_robust.v1",
        artifact_hash=_sha256_text("lean4-a20-cert-v1"),
        lean_module=AACA_LEAN_MODULE_CANONICAL,
        vjp_spec=VjpCertSpec(
            cotangent_norm=1.0,
            affine_spectral_norm=1.2,
            activation_lipschitz=1.0,
            vjp_norm_bound=1.25,
        ),
        attention_envelope=AttentionEnvelopeCertSpec(
            value_lower=0.1,
            value_upper=0.9,
            value_max_abs=0.9,
            simplex_sum=1.0,
            simplex_l1_perturbation=0.1,
            output_lower=0.05,
            output_upper=0.95,
            output_lipschitz_radius=0.1,
        ),
        rl_policy_bound=RlPolicySafetyCertSpec(
            kernel_sum=1.0,
            safety_floor=0.80,
            discount_factor=0.95,
            expected_step_safety=0.85,
            horizon_steps=10,
            discounted_safety_bound=6.0,
        ),
        assumptions=("bounded_spectral_norm", "linf_radius=0.03137"),
    )
    cert_digest = compute_formal_cert_digest(formal_cert)

    # Um único objeto VanillaGapReport trafega da ponte formal (S2) para o gate A-G8
    shared_vanilla_gap = VanillaGapReport(
        clean_metric=Decimal("0.935"),
        robust_metric=Decimal("0.842"),
        vanilla_gap=Decimal("-0.093"),
        verified_formal_cert_digest=cert_digest,
        robust_adversarial_accuracy=Decimal("0.541"),
        perturbation_norm="L_inf",
        perturbation_epsilon=Decimal("0.03137"),
        benchmark_name="cifar10-pgd20",
        evaluated_samples=10_000,
        explicitly_reported=True,
    )

    formal_bridge = AacaFormalBridge()
    formal_verdict = formal_bridge.evaluate_robust_model_promotion(
        RobustModelPromotionRequest(
            model_id="arkhe-a20-robust-cnn",
            is_robust_model=True,
            vanilla_gap_report=shared_vanilla_gap,
            formal_certificate=formal_cert,
        )
    )
    assert formal_verdict.approved is True
    assert formal_verdict.epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED

    ag8_verdict = Ag8NeuralRlGate(formal_proof_verifier=formal_bridge).evaluate(
        Ag8ModelSubmission(
            algorithm_id=Ag8AlgorithmId.A20_CNN,
            model_id="arkhe-a20-robust-cnn",
            is_robust_model=True,
            verification_artifact=NeuralVerificationArtifact(
                method=NeuralVerificationMethod.CROWN_LIRPA,
                property_id=formal_cert.property_id,
                assumptions=formal_cert.assumptions,
                artifact_hash=cert_digest,
                verifier_version="auto-lirpa-0.6.0",
                verified=True,
                formal_proof_ref=cert_digest,
                crown_lirpa_epsilon=Decimal("0.03137"),
            ),
            vanilla_gap_report=shared_vanilla_gap,
            formal_certificate=formal_cert,
        )
    )
    assert ag8_verdict.admitted is True
    assert ag8_verdict.derived_epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED

    # ------------------------------------------------------------------
    # 4. Seam S4: derivação de estado epistêmico na máquina de gates
    # ------------------------------------------------------------------
    split_audit = DataSplitAuditEvidence(
        split_strategy="temporal_grouped",
        train_max_ts=NOW_TS - 1_000,
        eval_min_ts=NOW_TS - 500,
        group_overlap_count=0,
        fit_scope="train_only",
        dataset_manifest_sha256=manifest.dataset.dataset_digest,
    )
    ev_g0 = sign_gate_evidence(
        evidence_id="ev-a20-ag0",
        algorithm_id="A20",
        gate_id=AacaGateId.A_G0,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=card_a20_digest,
        metrics={"card_verified": 1.0, **split_audit.to_metrics()},
        evaluated_at=NOW_TS - 60,
        expires_at=NOW_TS + 600,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
    )
    ev_g8 = sign_gate_evidence(
        evidence_id="ev-a20-ag8",
        algorithm_id="A20",
        gate_id=AacaGateId.A_G8,
        outcome=AacaGateVerdict.PASS,
        dependency_root_digest=dep_root,
        artifact_digest=ag8_verdict.decision_digest_sha256,
        metrics={"vanilla_gap": -0.093},
        evaluated_at=NOW_TS - 50,
        expires_at=NOW_TS + 600,
        evaluator_id="independent-aaca-evaluator",
        executor_id="ops-executor-aaca",
        evaluator_private_key_hex=eval_priv,
    )

    dep_graph = manifest.dependency_graph()
    bundle_without_proof = GateEvidenceBundle(
        algorithm_id="A20",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G0: ev_g0, AacaGateId.A_G8: ev_g8},
        calibration=calibration_evidence,
    )
    derivation_calibrated = derive_epistemic_state(
        bundle_without_proof,
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_calibrated.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT

    # Reivindicar FORMALLY_VERIFIED via auto-declaração sem prova formal é rejeitado (AACA-I9)
    bundle_unlabeled = GateEvidenceBundle(
        algorithm_id="A20",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G0: ev_g0, AacaGateId.A_G8: ev_g8},
        calibration=calibration_evidence,
        raw_payload={"epistemic_state": "FORMALLY_VERIFIED"},
    )
    derivation_unlabeled = derive_epistemic_state(
        bundle_unlabeled,
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_unlabeled.epistemic_state is AacaEpistemicState.CALIBRATED_UNDER_SHIFT
    assert derivation_unlabeled.ignored_self_declared_state == "FORMALLY_VERIFIED"
    assert REASON_REJECTED_UNLABELED_CLAIM in derivation_unlabeled.reasons

    signed_proof = sign_formal_proof_artifact(
        proof_id="proof-a20-lean4-001",
        property_id=formal_cert.property_id,
        assumptions=formal_cert.assumptions,
        artifact_hash=cert_digest,
        verifier_tool="lean4",
        dependency_root_digest=dep_root,
        contains_sorry=False,
        contains_axiom=False,
        proof_source="theorem a20_vjp_sound : True := by trivial",
        verified_at=NOW_TS - 40,
        expires_at=NOW_TS + 600,
        verifier_private_key_hex=verifier_priv,
    )
    bundle_with_proof = GateEvidenceBundle(
        algorithm_id="A20",
        dependency_graph=dep_graph,
        gate_evidences={AacaGateId.A_G0: ev_g0, AacaGateId.A_G8: ev_g8},
        calibration=calibration_evidence,
        formal_proof=signed_proof,
    )
    derivation_formal = derive_epistemic_state(
        bundle_with_proof,
        key_registry=registry,
        now=NOW_TS,
    )
    assert derivation_formal.epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED

    # ------------------------------------------------------------------
    # 5. Seam S5/S6: OperationalGovernanceController + Effect Ledger v1
    # ------------------------------------------------------------------
    # Recibo S5 com enum epistêmico divergente falha fechado na construção
    with pytest.raises(AacaOperationalSeamError):
        AacaCompetenceReceiptRef(
            algorithm_card_digest=card_a20_digest,
            gate_verdicts_digest=derivation_formal.derivation_digest,
            derived_epistemic_state=_DivergentEpistemicState.FORMALLY_VERIFIED,  # type: ignore[arg-type]
            required_containment_level="L4",
            algorithm_id="A20",
            gate_id="A-G8",
        )

    root_policy = RootPolicy.test_only_fixture(
        policy_id="root-policy-aaca-e2e-v1",
        policy_authority_id="p0-governance-authority",
        allowed_scopes=("bounded_operational_execution",),
        allowed_environments=("sandbox-qualified",),
        allowed_actions=("execute_aaca_policy",),
        max_token_ttl_s=3600,
    )
    envelope_l4 = OperationalEnvelope(
        envelope_id="env-aaca-e2e-l4",
        scope="bounded_operational_execution",
        qualified_environment="sandbox-qualified",
        allowed_actions=("execute_aaca_policy",),
        max_rate_per_minute=30.0,
        max_cost_usd=2.0,
        max_latency_ms=500.0,
        valid_from=NOW_TS - 60,
        valid_until=NOW_TS + 600,
        manifest_digest=manifest.artifact_digest(),
        dependency_root_digest=dep_root,
        containment_level="L4",
        require_aaca_receipt=True,
        aaca_algorithm_id="A20",
    )
    token = issue_capability_token(
        token_id="tok-aaca-e2e-001",
        root_policy=root_policy,
        issuer_id="p0-governance-authority",
        holder_id="ops-executor-aaca",
        allowed_scopes=("bounded_operational_execution",),
        allowed_actions=("execute_aaca_policy",),
        qualified_environment="sandbox-qualified",
        issued_at=NOW_TS - 30,
        expires_at=NOW_TS + 600,
        nonce="nonce-aaca-e2e-001",
        issuer_private_key_hex=authority_priv,
    )
    controller = OperationalGovernanceController(
        root_policy=root_policy,
        key_registry=registry,
        active_manifests={manifest.experiment_id: manifest},
        require_aaca_receipt=True,
        enforce_trajectory_safety=False,
    )

    # 5a. Em L4, CALIBRATED_UNDER_SHIFT derivado do Seam S4 é insuficiente (fail-closed)
    receipt_calibrated = AacaCompetenceReceiptRef(
        algorithm_card_digest=card_a20_digest,
        gate_verdicts_digest=derivation_calibrated.derivation_digest,
        derived_epistemic_state=derivation_calibrated.epistemic_state,
        required_containment_level="L2",
        algorithm_id="A20",
        gate_id="A-G8",
    )
    req_insufficient = OperationalActionRequest(
        operation_id=_hex64("7"),
        prepare_id="prep-e2e-insufficient",
        idempotency_key="idem-e2e-insufficient",
        action="execute_aaca_policy",
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-aaca",
        requested_at=NOW_TS,
        estimated_cost_usd=0.25,
        estimated_latency_ms=45.0,
        current_rate_per_minute=2.0,
        payload_digest=_hex64("8"),
        manifest=manifest,
        capability_token=token,
        envelope=envelope_l4,
        aaca_competence_receipt=receipt_calibrated,
        containment_level="L4",
        aaca_algorithm_id="A20",
    )
    with pytest.raises(ActionGateRejectedError) as rej_info:
        controller.prepare_action(req_insufficient, now=NOW_TS)
    assert rej_info.value.reason == REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE

    # 5b. Com FORMALLY_VERIFIED derivado do Seam S4, L4 admite Prepare -> Execute
    receipt_formal = AacaCompetenceReceiptRef(
        algorithm_card_digest=card_a20_digest,
        gate_verdicts_digest=derivation_formal.derivation_digest,
        derived_epistemic_state=derivation_formal.epistemic_state,
        required_containment_level="L4",
        algorithm_id="A20",
        gate_id="A-G8",
        signed_finality_receipt_digest=_sha256_text("signed-finality-receipt-a20-e2e-v1"),
    )
    req_formal = OperationalActionRequest(
        operation_id=_hex64("9"),
        prepare_id="prep-e2e-formal",
        idempotency_key="idem-e2e-formal",
        action="execute_aaca_policy",
        scope="bounded_operational_execution",
        environment="sandbox-qualified",
        actor_id="ops-executor-aaca",
        requested_at=NOW_TS,
        estimated_cost_usd=0.25,
        estimated_latency_ms=45.0,
        current_rate_per_minute=2.0,
        payload_digest=_hex64("8"),
        manifest=manifest,
        capability_token=token,
        envelope=envelope_l4,
        aaca_competence_receipt=receipt_formal,
        containment_level="L4",
        aaca_algorithm_id="A20",
    )
    decision = controller.prepare_action(req_formal, now=NOW_TS)
    assert decision.approved is True
    assert decision.ledger_state == EffectLedgerState.PREPARE
    assert decision.aaca_receipt_ref == receipt_formal

    exec_transition = controller.begin_execute(req_formal.operation_id, now=NOW_TS + 1)
    assert exec_transition.to_state == EffectLedgerState.EXECUTE
    assert exec_transition.algorithm_card_digest == card_a20_digest
    assert exec_transition.gate_verdicts_digest == derivation_formal.derivation_digest

    # 5c. Seam S6: divergência do digest do AlgorithmCardV1 dispara RECONCILIATION_REQUIRED + HOLD
    ext_receipt = sign_external_effect_receipt(
        receipt_id="ext-e2e-a20-001",
        operation_id=req_formal.operation_id,
        prepare_id=req_formal.prepare_id,
        idempotency_key=req_formal.idempotency_key,
        envelope_digest=decision.envelope_digest,
        result_digest=_hex64("5"),
        verifier_id="independent-aaca-evaluator",
        verified_at=NOW_TS + 2,
        evidence_source="cryptographic_receipt",
        outcome_status=ExternalReceiptOutcome.CONFIRMED,
        verifier_private_key_hex=verifier_priv,
    )
    with pytest.raises(UnverifiedEffectConfirmationError) as exc_reconcile:
        controller.confirm_external_effect(
            req_formal.operation_id,
            ext_receipt,
            now=NOW_TS + 3,
            observed_algorithm_card_digest=_hex64("4"),
            observed_gate_verdicts_digest=derivation_formal.derivation_digest,
        )
    assert REASON_REJECTED_UNRECONCILED_FAILURE in exc_reconcile.value.reason
    assert controller.operation_state(req_formal.operation_id) == (
        EffectLedgerState.RECONCILIATION_REQUIRED
    )
    assert controller.authority_status == AuthorityStatus.HOLD
    assert controller.aaca_reconciliation_records[-1].status == (
        SeamS6ReconciliationStatus.DIGEST_DIVERGENCE
    )


def test_ast_guard_forbids_duplicate_ece_or_conformal_report_definitions() -> None:
    """Guarda AST: proíbe redefinição de EceReport/ConformalCoverageReport fora de aaca_calibration_conformal.py."""
    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    canonical_file = "aaca_calibration_conformal.py"
    forbidden_classes = {
        "EceReport",
        "ConformalCoverageReport",
        "EceConformalShiftReport",
    }

    canonical_defined: set[str] = set()
    violations: list[str] = []

    for py_file in sorted(runtime_pkg_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name in forbidden_classes:
                if py_file.name == canonical_file:
                    canonical_defined.add(node.name)
                else:
                    rel = py_file.relative_to(runtime_pkg_dir).as_posix()
                    violations.append(f"{rel}:{node.lineno}: class {node.name}")

    assert {"EceReport", "ConformalCoverageReport"}.issubset(canonical_defined), (
        f"Contratos canônicos ausentes em {canonical_file}: {sorted(canonical_defined)}"
    )
    assert not violations, (
        "Redefinição paralela de EceReport/ConformalCoverageReport proibida fora de "
        f"{canonical_file}: {violations}"
    )


def test_single_source_of_truth_no_duplicate_asm_or_belief_modules() -> None:
    """Guarda AST F2/M1: garante fonte única de ASM e `BeliefState` em `autonomous_state_management.py`."""
    runtime_pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
    canonical_file = "autonomous_state_management.py"
    deleted_legacy_module = runtime_pkg_dir / "autonomous_state_manager.py"

    assert not deleted_legacy_module.exists(), (
        f"Módulo paralelo legado deve permanecer deletado: {deleted_legacy_module}"
    )

    canonical_symbols = {
        "BeliefKind",
        "BeliefRecord",
        "BeliefConflictRecord",
        "BeliefStateSnapshot",
        "BeliefStateStore",
        "BeliefStateError",
        "InMemoryBeliefStateStore",
        "AutonomousStateController",
        "WormGraphAsmStateManager",
    }

    canonical_defined: set[str] = set()
    duplicate_definitions: list[str] = []
    legacy_imports: list[str] = []

    for py_file in sorted(runtime_pkg_dir.rglob("*.py")):
        rel = py_file.relative_to(runtime_pkg_dir).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name in canonical_symbols:
                if py_file.name == canonical_file:
                    canonical_defined.add(node.name)
                else:
                    duplicate_definitions.append(f"{rel}:{node.lineno}: class {node.name}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if "autonomous_state_manager" in alias.name:
                        legacy_imports.append(f"{rel}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if "autonomous_state_manager" in mod:
                    legacy_imports.append(f"{rel}:{node.lineno}: from {mod} import ...")

    assert canonical_symbols.issubset(canonical_defined), (
        f"Contratos canônicos ASM/BeliefState ausentes em {canonical_file}: "
        f"faltando {sorted(canonical_symbols - canonical_defined)}"
    )
    assert not duplicate_definitions, (
        f"Definições paralelas de ASM/BeliefState proibidas fora de {canonical_file}: "
        f"{duplicate_definitions}"
    )
    assert not legacy_imports, (
        f"Imports proibidos do módulo deletado `autonomous_state_manager`: {legacy_imports}"
    )


def test_orchestrator_consumes_pinned_model_manifest_and_rejects_unpinned(tmp_path: Path) -> None:
    """Teste em consumidor INT-04 (M2 -> M3): consome pin verificável e rejeita unpinned/revogado/autoridade."""
    from dataclasses import replace
    from typing import Any

    from arkhe_runtime.model_artifact_manifest import (
        REASON_MODEL_AUTHORITY_VIOLATION,
        REASON_MODEL_DIGEST_MISMATCH,
        REASON_MODEL_REVOKED_IN_REGISTRY,
        REASON_MUTABLE_MODEL_ALIAS_REJECTED,
        REASON_UNPINNED_MODEL_REJECTED,
        ModelArtifactManifest,
        ModelArtifactManifestError,
        ModelInferenceProposal,
        ModelRegistryLifecycleError,
        PretrainingArchitectureMetadata,
        QatProfileMetadata,
        ResolvedModelArtifact,
        VerifiedModelPinSpec,
    )
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle

    repo_root = Path(__file__).resolve().parents[3]
    assert not (repo_root / "models" / "pins" / "unpinned.toml").exists(), (
        "models/pins/unpinned.toml deve permanecer removido (INT-04)"
    )
    assert (repo_root / "models" / "pins" / "verified-baseline.toml").is_file()

    pin_spec = VerifiedModelPinSpec.from_client_toml(repo_root / "models" / "client.toml")
    assert pin_spec.holds_keys is False
    assert pin_spec.writes_evidence is False
    assert pin_spec.releases_effect is False

    manifest = ModelArtifactManifest(
        model_id=pin_spec.pin_id,
        model_version=pin_spec.model_version,
        scale_tier="10M",
        architecture=PretrainingArchitectureMetadata(
            attention_type="GQA",
            qk_norm=True,
            rope_enabled=True,
            rope_theta=10000.0,
            d_model=256,
            n_layers=4,
            n_heads=8,
            n_kv_heads=2,
            ffn_hidden_dim=1024,
            vocab_size=32768,
            max_seq_len=1024,
            total_params=10_000_000,
            active_params=10_000_000,
            mup_enabled=True,
        ),
        qat_profile=QatProfileMetadata(
            scheme="1.58-bit/BitLLM",
            weight_bits=1.58,
            quantization_levels=(-1, 0, 1),
            absmean_scaling=True,
            quantized_layer_count=4,
            quantized_params=8_000_000,
            export_digest="b" * 64,
        ),
        weights_sha256=pin_spec.weights_sha256,
        dataset_manifest_blake3="a" * 64,
        mup_coordinate_digest="c" * 64,
        shard_report_digest="d" * 64,
        arch_contract_digest="e" * 64,
        tokenizer_digest=pin_spec.tokenizer_digest,
        seed=42,
    )

    class _PinnedRegistryAdapter:
        def __init__(self, m: ModelArtifactManifest, *, revoked: bool = False) -> None:
            self._manifest = m
            self._revoked = revoked

        def resolve(
            self,
            model_id: str | None = None,
            *,
            expected_weights_sha256: str | None = None,
            weights_bytes: bytes | None = None,
        ) -> ResolvedModelArtifact:
            if self._revoked or model_id != self._manifest.model_id:
                raise ModelRegistryLifecycleError(
                    f"modelo '{model_id}' revogado ou ausente no ModelRegistry",
                    reason="model_revoked_or_missing",
                )
            if (
                expected_weights_sha256 is not None
                and expected_weights_sha256.lower() != self._manifest.weights_sha256.lower()
            ):
                raise ModelRegistryLifecycleError(
                    "digest divergente no ModelRegistry",
                    reason="digest_mismatch",
                )
            return ResolvedModelArtifact(
                manifest=self._manifest,
                pin_record=None,
                promotion_record=None,
                weights_sha256=self._manifest.weights_sha256,
                manifest_digest=self._manifest.weights_sha256,
                verified=True,
            )

    registry = _PinnedRegistryAdapter(manifest)

    class _CountingProposalClient:
        def __init__(
            self,
            spec: VerifiedModelPinSpec,
            *,
            holds_keys: bool = False,
            writes_evidence: bool = False,
            releases_effect: bool = False,
        ) -> None:
            self._spec = spec
            self.holds_keys = holds_keys
            self.writes_evidence = writes_evidence
            self.releases_effect = releases_effect
            self.calls = 0

        @property
        def pin_spec(self) -> VerifiedModelPinSpec:
            return self._spec

        def propose(self, *, prompt: str, context: dict[str, Any]) -> ModelInferenceProposal:
            self.calls += 1
            return ModelInferenceProposal(
                model_id=self._spec.pin_id,
                model_version=self._spec.model_version,
                weights_sha256=self._spec.weights_sha256,
                suggested_action="HOLD",
                confidence_bps=8_500,
                rationale=f"proposal_only:{prompt}:{context.get('anchor')}",
                holds_keys=False,
                writes_evidence=False,
                releases_effect=False,
            )

    telemetry = {
        "battery": 0.9,
        "temp": 34.0,
        "cpu_load": 0.25,
        "memory_pressure": 0.2,
        "stability": 0.95,
    }

    # 1. Caminho válido: pin verificável + manifesto + ModelRegistry -> proposta sem autoridade.
    good_client = _CountingProposalClient(pin_spec)
    cycle = AgenticCognitiveCycle(
        identity="int04-verified-node",
        checkpoint_db_path=tmp_path / "ckpt-ok.db",
        allow_simulation_fallback=True,
        model_client=good_client,
        model_manifest=manifest,
        model_registry=registry,
        require_pinned_model=True,
    )
    decision = cycle.decide(telemetry)
    assert good_client.calls == 1
    proposal = decision["model_proposal"]
    assert isinstance(proposal, ModelInferenceProposal)
    assert proposal.model_id == pin_spec.pin_id
    assert proposal.weights_sha256 == pin_spec.weights_sha256
    assert proposal.holds_keys is False
    assert proposal.writes_evidence is False
    assert proposal.releases_effect is False

    # 2. Rejeição fail-closed: unpinned.
    unpinned_spec = replace(pin_spec, pin_id="unpinned", snapshot="")
    with pytest.raises(ModelArtifactManifestError) as exc_unpinned:
        AgenticCognitiveCycle(
            identity="int04-unpinned",
            checkpoint_db_path=tmp_path / "ckpt-unpinned.db",
            allow_simulation_fallback=True,
            model_client=_CountingProposalClient(unpinned_spec),
            model_manifest=manifest,
            require_pinned_model=True,
        ).decide(telemetry)
    assert exc_unpinned.value.reason == REASON_UNPINNED_MODEL_REJECTED

    # 3. Rejeição fail-closed: alias mutável ("latest").
    mutable_spec = replace(pin_spec, model_version="latest")
    with pytest.raises(ModelArtifactManifestError) as exc_mutable:
        AgenticCognitiveCycle(
            identity="int04-mutable",
            checkpoint_db_path=tmp_path / "ckpt-mutable.db",
            allow_simulation_fallback=True,
            model_client=_CountingProposalClient(mutable_spec),
            require_pinned_model=True,
        ).decide(telemetry)
    assert exc_mutable.value.reason == REASON_MUTABLE_MODEL_ALIAS_REJECTED

    # 4. Rejeição fail-closed: modelo revogado no ModelRegistry.
    with pytest.raises(ModelArtifactManifestError) as exc_revoked:
        AgenticCognitiveCycle(
            identity="int04-revoked",
            checkpoint_db_path=tmp_path / "ckpt-revoked.db",
            allow_simulation_fallback=True,
            model_client=_CountingProposalClient(pin_spec),
            model_manifest=manifest,
            revoked_model_ids=(pin_spec.pin_id,),
            require_pinned_model=True,
        ).decide(telemetry)
    assert exc_revoked.value.reason == REASON_MODEL_REVOKED_IN_REGISTRY

    # 5. Rejeição fail-closed: digest divergente contra ModelArtifactManifest.
    divergent_manifest = replace(manifest, weights_sha256="a" * 64)
    with pytest.raises(ModelArtifactManifestError) as exc_digest:
        AgenticCognitiveCycle(
            identity="int04-digest",
            checkpoint_db_path=tmp_path / "ckpt-digest.db",
            allow_simulation_fallback=True,
            model_client=_CountingProposalClient(pin_spec),
            model_manifest=divergent_manifest,
            require_pinned_model=True,
        ).decide(telemetry)
    assert exc_digest.value.reason == REASON_MODEL_DIGEST_MISMATCH

    # 6. Rejeição fail-closed: violação da barreira de não-autoridade (holds_keys/writes_evidence/releases_effect).
    for kwargs in (
        {"holds_keys": True},
        {"writes_evidence": True},
        {"releases_effect": True},
    ):
        with pytest.raises(ModelArtifactManifestError) as exc_auth:
            AgenticCognitiveCycle(
                identity="int04-auth",
                checkpoint_db_path=tmp_path / f"ckpt-auth-{next(iter(kwargs))}.db",
                allow_simulation_fallback=True,
                model_client=_CountingProposalClient(pin_spec, **kwargs),
                model_manifest=manifest,
                require_pinned_model=True,
            ).decide(telemetry)
        assert exc_auth.value.reason == REASON_MODEL_AUTHORITY_VIOLATION

    # 7. Rejeição fail-closed: require_pinned_model=True sem model_client (sem fallback implícito).
    with pytest.raises(ModelArtifactManifestError) as exc_missing:
        AgenticCognitiveCycle(
            identity="int04-missing",
            checkpoint_db_path=tmp_path / "ckpt-missing.db",
            allow_simulation_fallback=True,
            model_client=None,
            require_pinned_model=True,
        ).decide(telemetry)
    assert exc_missing.value.reason == REASON_UNPINNED_MODEL_REJECTED
