"""Testes de consumidor e integração para RC-M11, RC-M12, RC-I03, RC-I08..RC-I10, RC-I12, RC-I15, RC-AC21, RC-AC23 e RC-LAB-001.

Cobre explicitamente os contratos canônicos de separação de validação (RC-I03/RC-T003), holdout
(RC-I08/RC-T008), verificação independente (RC-I09/RC-T009), preservação de evidência negativa
(RC-I10/RC-T010), revisão reproduzível (RC-I12/RC-T012) e delimitação de escopo (RC-I15/RC-T015),
com casos positivos e negativos fail-closed.
"""

from __future__ import annotations

import hashlib
import math
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.evaluation_revision import (  # noqa: E402
    GENESIS_HASH,
    AblationProtocol,
    BaselineComparisonError,
    BaselineComparisonRecord,
    CircularVerificationError,
    ConsciousnessClaim,
    ConsciousnessClaimCategory,
    ConsciousnessResearchExtension,
    DimensionalScopeEnvelope,
    EmpiricalConflationError,
    EmpiricalEvaluationMetrics,
    EmpiricalValidityStatus,
    EvaluationPhase,
    HoldoutFailureRateError,
    HoldoutFailureRateReport,
    HoldoutLeakageError,
    NegativeEvidenceEntry,
    NegativeEvidenceLedger,
    NegativeEvidenceTamperError,
    ObservationRecord,
    RcM11EvaluationContractProtocol,
    RevisionCycleStage,
    ScopeBoundaryError,
    SealedHoldoutVault,
    SoftwareFormalProofStatus,
    TheoryHypothesis,
    TheoryRevisionEngine,
    UnfalsifiableConsciousnessClaimError,
    run_rc_lab_001,
    verify_independent_evaluator,
)
from reality_compiler.service_cli import (  # noqa: E402
    EvidenceBundleInput,
    ExternalReviewEvidence,
    _validate_external_review_evidence,
    evaluate_readiness,
    export_gate_evidence,
)


def _sample_holdout_records() -> tuple[ObservationRecord, ...]:
    return (
        ObservationRecord(record_id="h-1", x=1.0, y=4.905),
        ObservationRecord(record_id="h-2", x=2.0, y=19.62),
        ObservationRecord(record_id="h-3", x=3.0, y=44.145),
    )


def test_rc_t008_holdout_isolation_blocks_training_leakage_and_reuse() -> None:
    """RC-T008 (RC-I08): bloqueia leitura em fase de descoberta e reuso sem rotação de token."""
    vault = SealedHoldoutVault(
        _sample_holdout_records(),
        audit_token="audit-token-1",
        vault_id="vault-t008",
    )

    assert vault.phase == EvaluationPhase.TRAINING_OR_DISCOVERY
    assert len(vault.commitment.commitment_sha256) == 64
    assert vault.commitment.record_count == 3

    # Vazamento durante TRAINING_OR_DISCOVERY deve falhar fail-closed.
    with pytest.raises(HoldoutLeakageError):
        vault.open_for_evaluation("audit-token-1")

    # Transição para avaliação independente permite exatamente uma leitura com o token ativo.
    vault.enter_independent_evaluation()
    records, receipt = vault.open_for_evaluation("audit-token-1")
    assert len(records) == 3
    assert receipt.evaluation_round == 1
    assert receipt.commitment_sha256 == vault.commitment.commitment_sha256

    # Reavaliação múltipla com o mesmo token (p-hacking / exaustão) deve falhar fail-closed.
    with pytest.raises(HoldoutLeakageError):
        vault.open_for_evaluation("audit-token-1")

    # Tentar rotacionar para um token já consumido também deve falhar fail-closed.
    with pytest.raises(HoldoutLeakageError):
        vault.rotate_audit_token("audit-token-1")

    # Rotação para token inédito autoriza nova rodada independente; token errado falha.
    new_hash = vault.rotate_audit_token("audit-token-2")
    with pytest.raises(HoldoutLeakageError):
        vault.open_for_evaluation("wrong-token")

    records_round_2, receipt_round_2 = vault.open_for_evaluation("audit-token-2")
    assert len(records_round_2) == 3
    assert receipt_round_2.evaluation_round == 2
    assert receipt_round_2.audit_token_hash == new_hash

    # Após arquivamento, qualquer leitura ou rotação falha fail-closed.
    vault.archive()
    with pytest.raises(HoldoutLeakageError):
        vault.rotate_audit_token("audit-token-3")
    with pytest.raises(HoldoutLeakageError):
        vault.open_for_evaluation("audit-token-2")


def test_rc_t009_independent_verification_rejects_circular_review() -> None:
    """RC-T009 (RC-I09): rejeita verificação circular (reviewer_id == generator_id) e assinatura/digest inválidos."""
    valid_digest = hashlib.sha256(b"rc-t009-independent-artifact").hexdigest()

    # Negativo 1 (fail-closed): verificação circular onde revisor == gerador é rejeitada
    circular_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="agent-generator-01",
        generator_id="agent-generator-01",
        artifact_digest=valid_digest,
        signature="ed25519:circular-sig",
    )
    ok_circ, reason_circ, digest_circ = _validate_external_review_evidence(circular_review)
    assert ok_circ is False
    assert digest_circ is None
    assert reason_circ is not None and "circular" in reason_circ.lower() and "RC-I09" in reason_circ

    bundle_circular = EvidenceBundleInput(external_independent_review=circular_review)
    report_circular = evaluate_readiness(evidence=bundle_circular)
    assert report_circular.verdict.value == "FREEZE_NOT_AUTHORIZED"
    assert any("RC-I09" in reason for reason in report_circular.blocking_reasons)
    exported_circular = export_gate_evidence(evidence=bundle_circular)
    assert exported_circular["external_independent_review"]["status"] == "BLOCKED"

    # Negativo 2 (fail-closed): revisão sem assinatura ou com digest inválido é rejeitada
    unsigned_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="external-auditor-02",
        generator_id="agent-generator-01",
        artifact_digest=valid_digest,
        signature="   ",
    )
    ok_unsigned, _, _ = _validate_external_review_evidence(unsigned_review)
    assert ok_unsigned is False

    bad_digest_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="external-auditor-02",
        generator_id="agent-generator-01",
        artifact_digest="not-a-sha256",
        signature="ed25519:valid-sig",
    )
    ok_bad_digest, _, _ = _validate_external_review_evidence(bad_digest_review)
    assert ok_bad_digest is False

    # Positivo: revisor independente distinto do gerador, com digest SHA-256 e assinatura válidos
    independent_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="external-auditor-02",
        generator_id="agent-generator-01",
        artifact_digest=valid_digest,
        signature="ed25519:independent-verified-sig",
    )
    ok_ind, reason_ind, digest_ind = _validate_external_review_evidence(independent_review)
    assert ok_ind is True
    assert reason_ind is None
    assert digest_ind == valid_digest


def test_rc_t010_negative_evidence_preservation_append_only_and_tamper_evident() -> None:
    """RC-T010 (RC-I10): cadeia SHA-256 preserva falsificações e adulteração dispara NegativeEvidenceTamperError."""
    ledger = NegativeEvidenceLedger()
    assert ledger.head_hash == GENESIS_HASH
    assert ledger.verify_integrity() == GENESIS_HASH

    commitment_hash = hashlib.sha256(b"sealed-holdout-t010").hexdigest()
    e0 = ledger.append_falsification(
        hypothesis_id="hyp-linear-v1",
        theory_version=1,
        reason="RMSE residual acima do limiar de falsificação.",
        residual_rmse=8.75,
        holdout_commitment_sha256=commitment_hash,
    )
    e1 = ledger.append_falsification(
        hypothesis_id="hyp-cubic-overfit-v2",
        theory_version=2,
        reason="Divergência fora da amostra no holdout selado.",
        residual_rmse=3.42,
        holdout_commitment_sha256=commitment_hash,
    )

    assert e0.prev_hash == GENESIS_HASH
    assert e1.prev_hash == e0.entry_hash
    assert ledger.head_hash == e1.entry_hash
    assert len(ledger.entries) == 2
    assert ledger.verify_integrity() == e1.entry_hash

    # Exclusão, sobrescrita e limpeza devem falhar fail-closed.
    with pytest.raises(NegativeEvidenceTamperError):
        ledger.delete(0)
    with pytest.raises(NegativeEvidenceTamperError):
        ledger.overwrite(0, e0)
    with pytest.raises(NegativeEvidenceTamperError):
        ledger.clear()

    # Simulação de adulteração silenciosa na cadeia interna deve ser detectada fail-closed.
    tampered_entry = NegativeEvidenceEntry(
        sequence=e0.sequence,
        hypothesis_id=e0.hypothesis_id,
        theory_version=e0.theory_version,
        reason="Motivo adulterado para mascarar falsificação.",
        residual_rmse=0.01,
        holdout_commitment_sha256=e0.holdout_commitment_sha256,
        prev_hash=e0.prev_hash,
        entry_hash=e0.entry_hash,
    )
    ledger._entries[0] = tampered_entry  # noqa: SLF001

    with pytest.raises(NegativeEvidenceTamperError):
        ledger.verify_integrity()


def test_rc_t012_historical_reconstruction_theory_revision_rd01_to_rd04_and_rc_lab_001() -> None:
    """RC-T012 (RC-I12): run_rc_lab_001 completa RD-01..RD-04, falsifica linear e valida quadrática de forma reproduzível."""
    report_a = run_rc_lab_001(seed=42)
    report_b = run_rc_lab_001(seed=42)

    expected_stages = (
        RevisionCycleStage.RD_01_INGEST_AND_MODEL,
        RevisionCycleStage.RD_02_PREDICT_AND_INTERVENE,
        RevisionCycleStage.RD_03_INDEPENDENT_EVALUATION,
        RevisionCycleStage.RD_04_THEORY_REVISION,
    )

    assert report_a.lab_id == "RC-LAB-001"
    assert report_a.cycle_stages_completed == expected_stages
    assert tuple(t.stage for t in report_a.linear_revision.cycle_trace) == expected_stages
    assert tuple(t.stage for t in report_a.quadratic_revision.cycle_trace) == expected_stages

    # Hipótese linear deve ser falsificada e registrada obrigatoriamente no ledger negativo.
    assert report_a.linear_revision.status == EmpiricalValidityStatus.FALSIFIED
    assert report_a.linear_revision.negative_evidence_hash is not None
    assert report_a.linear_revision.negative_evidence_hash == report_a.ledger_head_hash
    assert report_a.ledger_length == 1
    assert report_a.linear_revision.metrics is not None
    assert report_a.linear_revision.metrics.rmse > 1.0

    # Hipótese quadrática revisada deve ser validada no escopo.
    assert report_a.quadratic_revision.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
    assert report_a.quadratic_revision.negative_evidence_hash is None
    assert report_a.quadratic_revision.metrics is not None
    assert report_a.quadratic_revision.metrics.rmse < 0.5

    # Reprodutibilidade determinística ponta-a-ponta para a mesma semente.
    assert report_a.report_sha256 == report_b.report_sha256
    assert report_a.holdout_commitment_sha256 == report_b.holdout_commitment_sha256
    assert report_a.ledger_head_hash == report_b.ledger_head_hash

    # Caminho adicional: veredito UNDERDETERMINED na faixa intermediária sem poluir o ledger negativo.
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)
    ambiguous_hyp = TheoryHypothesis(
        hypothesis_id="hyp-ambiguous-v1",
        model_family="polynomial_candidate",
        version=1,
        parameters=(("k", 4.8),),
        scope_domain="free_fall_t_in_[0.5,5.0]",
    )
    ambiguous_metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=ambiguous_hyp.hypothesis_id,
        theory_version=ambiguous_hyp.version,
        rmse=0.75,
        max_abs_error=1.1,
        sample_count=16,
        holdout_commitment_sha256=report_a.holdout_commitment_sha256,
        audit_token_hash=hashlib.sha256(b"ambiguous-token").hexdigest(),
    )
    ambiguous_record = engine.evaluate_and_revise(
        hypothesis=ambiguous_hyp,
        metrics=ambiguous_metrics,
        verification_rmse_threshold=0.50,
        falsification_rmse_threshold=1.00,
    )
    assert ambiguous_record.status == EmpiricalValidityStatus.UNDERDETERMINED
    assert ambiguous_record.negative_evidence_hash is None
    assert len(ledger.entries) == 0
    assert len(engine.history) == 1


def test_rc_t003_validation_separation_formal_proof_cannot_claim_empirical_validity() -> None:
    """RC-T003 (RC-I03/RC-I15/RC-AC21): prova formal de software (Lean/WASM) nunca promove validade empírica."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)

    proved_software_hypothesis = TheoryHypothesis(
        hypothesis_id="hyp-lean-proved-only",
        model_family="verified_solver_code",
        version=1,
        parameters=(("a", 1.0),),
        scope_domain="physical_domain_alpha",
        software_formal_proof=SoftwareFormalProofStatus.LEAN_OR_WASM_PROVED,
    )

    # Promoção direta via prova formal de software deve falhar fail-closed.
    with pytest.raises(EmpiricalConflationError):
        engine.promote_from_software_proof_only(proved_software_hypothesis)

    # Avaliar sem métricas empíricas de holdout tentando reivindicar VERIFIED_IN_SCOPE deve falhar.
    with pytest.raises(EmpiricalConflationError):
        engine.evaluate_and_revise(
            hypothesis=proved_software_hypothesis,
            metrics=None,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
        )

    # Mesmo com métricas presentes, tentar forçar VERIFIED_IN_SCOPE quando o holdout falsifica deve falhar.
    bad_metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=proved_software_hypothesis.hypothesis_id,
        theory_version=proved_software_hypothesis.version,
        rmse=4.2,
        max_abs_error=7.0,
        sample_count=10,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-t015").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-t015").hexdigest(),
    )
    with pytest.raises(EmpiricalConflationError):
        engine.evaluate_and_revise(
            hypothesis=proved_software_hypothesis,
            metrics=bad_metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
        )

    # Sem pedido forçado, o motor falsifica empiricamente preservando o status formal separado.
    record = engine.evaluate_and_revise(
        hypothesis=proved_software_hypothesis,
        metrics=bad_metrics,
        verification_rmse_threshold=0.5,
        falsification_rmse_threshold=1.0,
    )
    assert record.status == EmpiricalValidityStatus.FALSIFIED
    assert record.software_formal_proof == SoftwareFormalProofStatus.LEAN_OR_WASM_PROVED
    assert record.negative_evidence_hash is not None


def test_rc_t015_scope_bounded_claims_consciousness_extension_tau_discipline() -> None:
    """RC-T015 (RC-I07/RC-I15/RC-AC23): rejeita alegação fenomenal/Phi sem ablação e admite indicador funcional pré-registrado."""
    extension = ConsciousnessResearchExtension()
    prereg_sha = hashlib.sha256(b"ablation-protocol-v1").hexdigest()

    # 1. Alegação fenomenal não falsificável deve falhar fail-closed.
    adversarial_term = "".join(("qua", "lia"))
    adversarial_phrase = " ".join(("experiência", "subjetiva"))
    phenomenal_claim = ConsciousnessClaim(
        claim_id=f"claim-{adversarial_term}-01",
        statement=(
            f"O agente possui {adversarial_term} e {adversarial_phrase} genuína ao planejar."
        ),
        category=ConsciousnessClaimCategory.PHENOMENAL_QUALIA,
        functional_prediction="Nenhuma previsão comportamental mensurável.",
        ablation_protocol=None,
        tau_observable=False,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(phenomenal_claim)

    # 1b. Marcador fenomenal embutido em categoria FUNCTIONAL_BEHAVIORAL também falha fail-closed.
    disguised_phenomenal_claim = ConsciousnessClaim(
        claim_id="claim-disguised-marker-01",
        statement=f"Relato de {adversarial_phrase} sob carga cognitiva.",
        category=ConsciousnessClaimCategory.FUNCTIONAL_BEHAVIORAL,
        functional_prediction="Métrica operacional.",
        ablation_protocol=None,
        tau_observable=True,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(disguised_phenomenal_claim)

    # 2. Alegação de Phi sem protocolo de ablação e hipótese nula deve falhar fail-closed.
    unanchored_phi_claim = ConsciousnessClaim(
        claim_id="claim-phi-02",
        statement="Phi integrado excede 0.85 indicando consciência emergente.",
        category=ConsciousnessClaimCategory.UNANCHORED_PHI,
        functional_prediction="Pontuação estática de Phi.",
        ablation_protocol=None,
        tau_observable=True,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(unanchored_phi_claim)

    # 3. Alegação funcional sem protocolo de ablação pré-registrado deve falhar fail-closed.
    missing_ablation_claim = ConsciousnessClaim(
        claim_id="claim-func-missing-ablation",
        statement="Acoplamento metacognitivo reduz taxa de erro em tarefas OOD.",
        category=ConsciousnessClaimCategory.FUNCTIONAL_BEHAVIORAL,
        functional_prediction="Queda >= 15% na taxa de erro OOD.",
        ablation_protocol=None,
        tau_observable=True,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(missing_ablation_claim)

    # 4. Indicador funcional com protocolo de ablação pré-registrado e hipótese nula é admitido.
    valid_protocol = AblationProtocol(
        protocol_id="abl-gwt-hot-001",
        preregistration_sha256=prereg_sha,
        null_hypothesis="H0: ablação do canal de monitoramento não altera calibração ECE.",
        operational_metric="expected_calibration_error_delta",
        perturbation_target="metacognitive_broadcast_gate",
        min_effect_size=0.10,
    )
    valid_claim = ConsciousnessClaim(
        claim_id="claim-func-04",
        statement="A ablação do canal de broadcast degrada a calibração seletiva em regime OOD.",
        category=ConsciousnessClaimCategory.FUNCTIONAL_BEHAVIORAL,
        functional_prediction="Aumento de ECE >= 0.10 sob ablação do canal metacognitivo em 5 sementes.",
        ablation_protocol=valid_protocol,
        tau_observable=True,
    )
    verdict = extension.evaluate_claim(valid_claim)
    assert verdict.admitted is True
    assert verdict.tau_disciplined is True
    assert verdict.claim_id == "claim-func-04"
    assert verdict.preregistration_sha256 == prereg_sha


def test_rc_t009_independent_verification_blocks_circular_evaluator() -> None:
    """RC-T009 (RC-I09): rejeita avaliador circular ou com dependência compartilhada com o gerador."""
    # Negativo 1: reviewer_id == generator_id
    with pytest.raises(CircularVerificationError, match="RC-I09"):
        verify_independent_evaluator(
            reviewer_id="agent-gen-01",
            generator_id="agent-gen-01",
        )

    # Negativo 2: dependência compartilhada entre revisor e gerador
    with pytest.raises(CircularVerificationError, match="RC-I09"):
        verify_independent_evaluator(
            reviewer_id="verifier-b",
            generator_id="generator-a",
            reviewer_dependencies=("shared-surrogate-v1", "audit-tool"),
            generator_dependencies=("shared-surrogate-v1", "symbolic-search"),
        )

    # Integração com TheoryRevisionEngine: avaliador circular é bloqueado fail-closed
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)
    hyp = TheoryHypothesis(
        hypothesis_id="hyp-indep-v1",
        model_family="quadratic_free_fall",
        version=1,
        parameters=(("k", 4.905),),
        scope_domain="free_fall_t_in_[0.5,5.0]",
    )
    metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=hyp.hypothesis_id,
        theory_version=hyp.version,
        rmse=0.12,
        max_abs_error=0.22,
        sample_count=16,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-t009").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-t009").hexdigest(),
    )
    with pytest.raises(CircularVerificationError, match="RC-I09"):
        engine.evaluate_and_revise(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            reviewer_id="model-generator-01",
            generator_id="model-generator-01",
        )

    # Positivo: avaliador independente com dependências disjuntas é aceito
    verify_independent_evaluator(
        reviewer_id="independent-verifier-02",
        generator_id="model-generator-01",
        reviewer_dependencies=("holdout-vault-verifier",),
        generator_dependencies=("symbolic-discovery-engine",),
    )
    record = engine.evaluate_and_revise(
        hypothesis=hyp,
        metrics=metrics,
        verification_rmse_threshold=0.5,
        falsification_rmse_threshold=1.0,
        reviewer_id="independent-verifier-02",
        generator_id="model-generator-01",
        reviewer_dependencies=("holdout-vault-verifier",),
        generator_dependencies=("symbolic-discovery-engine",),
    )
    assert record.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE


def test_rc_t015_theory_revision_enforces_scope_domain_boundary() -> None:
    """RC-T015 (RC-I15): rejeita avaliação empírica cujo escopo diverge do domínio declarado."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)
    hyp = TheoryHypothesis(
        hypothesis_id="hyp-scoped-v1",
        model_family="quadratic_free_fall",
        version=1,
        parameters=(("k", 4.905),),
        scope_domain="free_fall_t_in_[0.5,5.0]",
    )
    metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=hyp.hypothesis_id,
        theory_version=hyp.version,
        rmse=0.10,
        max_abs_error=0.20,
        sample_count=12,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-t015-scope").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-t015-scope").hexdigest(),
    )

    # Negativo (fail-closed): domínio avaliado fora do escopo declarado
    with pytest.raises(ScopeBoundaryError, match="RC-I15"):
        engine.evaluate_and_revise(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            evaluated_scope_domain="orbital_mechanics_r_in_[1e6,1e9]",
        )

    # Positivo: domínio avaliado compatível com o escopo declarado
    record = engine.evaluate_and_revise(
        hypothesis=hyp,
        metrics=metrics,
        verification_rmse_threshold=0.5,
        falsification_rmse_threshold=1.0,
        evaluated_scope_domain="free_fall_t_in_[0.5,5.0]",
    )
    assert record.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE


def test_rc_m11_requires_kinematic_and_random_baselines_and_rejects_underperforming_candidate() -> (
    None
):
    """RC-M11: bloqueia fail-closed omissão de baselines ou candidato que não supera cinemático e aleatório."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)
    assert isinstance(engine, RcM11EvaluationContractProtocol)

    envelope_2d = DimensionalScopeEnvelope(spatial_dimensions=2, scale_bounds=(0.5, 5.0))
    hyp = TheoryHypothesis(
        hypothesis_id="hyp-rc-m11-baselines-v1",
        model_family="quadratic_2d",
        version=1,
        parameters=(("c2", 4.905),),
        scope_domain="planar_kinematics_2d",
        dimensional_scope=envelope_2d,
    )
    metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=hyp.hypothesis_id,
        theory_version=hyp.version,
        rmse=0.20,
        max_abs_error=0.35,
        sample_count=16,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-m11-baselines").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-m11-baselines").hexdigest(),
    )
    failure_report = HoldoutFailureRateReport(
        specialist_failure_rate=0.05,
        unified_failure_rate=0.18,
    )

    # Negativo 1 (fail-closed): omissão de BaselineComparisonRecord é rejeitada
    with pytest.raises(BaselineComparisonError, match="RC-M11"):
        engine.evaluate_rc_m11(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            baseline_comparison=None,
            holdout_failure_rate=failure_report,
            requested_spatial_dimensions=2,
            requested_scale=3.0,
        )

    # Negativo 2 (fail-closed): candidato não supera baseline cinemático (rmse=0.20 >= kinematic=0.15)
    with pytest.raises(BaselineComparisonError, match="RC-M11"):
        engine.evaluate_rc_m11(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            baseline_comparison=BaselineComparisonRecord(
                kinematic_baseline_error=0.15,
                random_baseline_error=2.50,
            ),
            holdout_failure_rate=failure_report,
            requested_spatial_dimensions=2,
            requested_scale=3.0,
        )

    # Negativo 3 (fail-closed): candidato não supera baseline aleatório (rmse=0.20 >= random=0.20)
    with pytest.raises(BaselineComparisonError, match="RC-M11"):
        engine.evaluate_rc_m11(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            baseline_comparison=BaselineComparisonRecord(
                kinematic_baseline_error=1.20,
                random_baseline_error=0.20,
            ),
            holdout_failure_rate=failure_report,
            requested_spatial_dimensions=2,
            requested_scale=3.0,
        )

    # Negativo 4 (fail-closed): valores de baseline inválidos (negativo / NaN)
    with pytest.raises(BaselineComparisonError):
        BaselineComparisonRecord(kinematic_baseline_error=-0.1, random_baseline_error=1.0)
    with pytest.raises(BaselineComparisonError):
        BaselineComparisonRecord(kinematic_baseline_error=1.0, random_baseline_error=float("nan"))


def test_rc_m11_requires_holdout_failure_rate_specialist_vs_unified() -> None:
    """RC-M11: exige reporte explícito de taxa de falha em holdout especialista vs. unificado."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)

    envelope_2d = DimensionalScopeEnvelope(spatial_dimensions=2, scale_bounds=(0.5, 5.0))
    hyp = TheoryHypothesis(
        hypothesis_id="hyp-rc-m11-failure-rate-v1",
        model_family="quadratic_2d",
        version=1,
        parameters=(("c2", 4.905),),
        scope_domain="planar_kinematics_2d",
        dimensional_scope=envelope_2d,
    )
    metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=hyp.hypothesis_id,
        theory_version=hyp.version,
        rmse=0.18,
        max_abs_error=0.30,
        sample_count=16,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-m11-rate").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-m11-rate").hexdigest(),
    )
    baselines = BaselineComparisonRecord(
        kinematic_baseline_error=1.40,
        random_baseline_error=6.20,
    )

    # Negativo 1 (fail-closed): omissão de HoldoutFailureRateReport é rejeitada
    with pytest.raises(HoldoutFailureRateError, match="RC-M11"):
        engine.evaluate_rc_m11(
            hypothesis=hyp,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            baseline_comparison=baselines,
            holdout_failure_rate=None,
            requested_spatial_dimensions=2,
            requested_scale=2.5,
        )

    # Negativo 2 (fail-closed): taxas fora do intervalo [0.0, 1.0]
    with pytest.raises(HoldoutFailureRateError):
        HoldoutFailureRateReport(specialist_failure_rate=-0.01, unified_failure_rate=0.2)
    with pytest.raises(HoldoutFailureRateError):
        HoldoutFailureRateReport(specialist_failure_rate=0.1, unified_failure_rate=1.05)

    # Positivo: preserva separação explícita especialista vs. unificado
    report = HoldoutFailureRateReport(
        specialist_failure_rate=0.0625,
        unified_failure_rate=0.25,
    )
    assert report.specialist_holdout_failure_rate == pytest.approx(0.0625)
    assert report.unified_holdout_failure_rate == pytest.approx(0.25)

    record = engine.evaluate_rc_m11(
        hypothesis=hyp,
        metrics=metrics,
        verification_rmse_threshold=0.5,
        falsification_rmse_threshold=1.0,
        baseline_comparison=baselines,
        holdout_failure_rate=report,
        requested_spatial_dimensions=2,
        requested_scale=2.5,
    )
    assert record.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
    assert record.metrics is not None
    assert record.metrics.baseline_comparison == baselines
    assert record.metrics.holdout_failure_rate == report
    assert record.metrics.holdout_failure_rate.specialist_holdout_failure_rate == pytest.approx(
        0.0625
    )
    assert record.metrics.holdout_failure_rate.unified_holdout_failure_rate == pytest.approx(0.25)


def test_rc_m11_rc_i15_blocks_3d_prediction_from_2d_restricted_model_and_scale_extrapolation() -> (
    None
):
    """RC-M11 / RC-I15: bloqueia fail-closed (ScopeBoundaryError) predição 3D em modelo 2D e extrapolação de escala."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)

    envelope_2d = DimensionalScopeEnvelope(spatial_dimensions=2, scale_bounds=(0.5, 5.0))
    hyp_2d = TheoryHypothesis(
        hypothesis_id="hyp-2d-only-v1",
        model_family="planar_world_model_2d",
        version=1,
        parameters=(("k", 4.905),),
        scope_domain="planar_2d_domain",
        dimensional_scope=envelope_2d,
    )
    metrics = EmpiricalEvaluationMetrics(
        hypothesis_id=hyp_2d.hypothesis_id,
        theory_version=hyp_2d.version,
        rmse=0.12,
        max_abs_error=0.22,
        sample_count=16,
        holdout_commitment_sha256=hashlib.sha256(b"holdout-m11-2d").hexdigest(),
        audit_token_hash=hashlib.sha256(b"token-m11-2d").hexdigest(),
        baseline_comparison=BaselineComparisonRecord(
            kinematic_baseline_error=1.50,
            random_baseline_error=5.00,
        ),
        holdout_failure_rate=HoldoutFailureRateReport(
            specialist_failure_rate=0.05,
            unified_failure_rate=0.15,
        ),
    )

    # Negativo 1 (fail-closed): predição 3D solicitada para modelo restrito a 2D -> ScopeBoundaryError (RC-I15)
    with pytest.raises(ScopeBoundaryError, match="RC-I15"):
        engine.evaluate_rc_m11(
            hypothesis=hyp_2d,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_spatial_dimensions=3,
            requested_scale=2.0,
        )

    # Negativo 2 (fail-closed): extrapolação fora de scale_bounds -> ScopeBoundaryError (RC-I15)
    with pytest.raises(ScopeBoundaryError, match="RC-I15"):
        engine.evaluate_rc_m11(
            hypothesis=hyp_2d,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_spatial_dimensions=2,
            requested_scale=25.0,
        )

    # Negativo 3 (fail-closed): hipótese sem DimensionalScopeEnvelope sob contrato RC-M11
    hyp_no_envelope = TheoryHypothesis(
        hypothesis_id="hyp-no-envelope-v1",
        model_family="planar_world_model_2d",
        version=1,
        parameters=(("k", 4.905),),
        scope_domain="planar_2d_domain",
        dimensional_scope=None,
    )
    with pytest.raises(ScopeBoundaryError, match="RC-I15"):
        engine.evaluate_rc_m11(
            hypothesis=hyp_no_envelope,
            metrics=metrics,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_spatial_dimensions=2,
        )

    # Positivo: predição 2D dentro de scale_bounds=(0.5, 5.0) é aceita
    record = engine.evaluate_rc_m11(
        hypothesis=hyp_2d,
        metrics=metrics,
        verification_rmse_threshold=0.5,
        falsification_rmse_threshold=1.0,
        requested_spatial_dimensions=2,
        requested_scale=3.0,
    )
    assert record.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE


def test_evaluate_and_revise_blocks_empirical_promotion_bypass_vectors() -> None:
    """Rejeita fail-closed vetores de bypass de VERIFIED_IN_SCOPE (rmse < 0, bool, NaN/Inf, hashes não-hex)."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)

    hypothesis = TheoryHypothesis(
        hypothesis_id="hyp-bypass-guard-v1",
        model_family="empirical_candidate",
        version=1,
        parameters=(("a", 1.0),),
        scope_domain="physical_domain_beta",
        software_formal_proof=SoftwareFormalProofStatus.LEAN_OR_WASM_PROVED,
    )
    valid_commitment = "a" * 64
    valid_token = "b" * 64

    def _make_metrics(**overrides: object) -> EmpiricalEvaluationMetrics:
        kwargs: dict[str, object] = {
            "hypothesis_id": hypothesis.hypothesis_id,
            "theory_version": hypothesis.version,
            "rmse": 0.1,
            "max_abs_error": 0.2,
            "sample_count": 12,
            "holdout_commitment_sha256": valid_commitment,
            "audit_token_hash": valid_token,
        }
        kwargs.update(overrides)
        return EmpiricalEvaluationMetrics(**kwargs)  # type: ignore[arg-type]

    # 1. rmse negativo, booleano ou não finito nunca pode promover para VERIFIED_IN_SCOPE
    for bad_rmse in (-0.01, -1.0, False, True, math.nan, math.inf, -math.inf):
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(rmse=bad_rmse),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
                requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
            )

    # 2. max_abs_error como NaN, Inf, negativo ou booleano deve falhar fail-closed
    for bad_max_err in (math.nan, math.inf, -math.inf, -0.5, True, False):
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(max_abs_error=bad_max_err),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
                requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
            )

    # 3. sample_count booleano deve falhar fail-closed
    with pytest.raises(EmpiricalConflationError):
        engine.evaluate_and_revise(
            hypothesis=hypothesis,
            metrics=_make_metrics(sample_count=True),
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
            requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
        )

    # 4. Limiares Inf, NaN ou bool devem ser rejeitados com ValueError
    valid_metrics = _make_metrics()
    for ver_thr, fals_thr in (
        (math.inf, math.inf),
        (0.5, math.inf),
        (math.nan, 1.0),
        (0.5, math.nan),
        (math.nan, math.nan),
        (True, 1.0),
        (0.5, True),
        (False, 1.0),
    ):
        with pytest.raises(ValueError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=valid_metrics,
                verification_rmse_threshold=ver_thr,  # type: ignore[arg-type]
                falsification_rmse_threshold=fals_thr,  # type: ignore[arg-type]
                requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
            )

    # 5. Hashes não-hex, nulos, maiúsculos, prefixados ou com whitespace falham fail-closed
    bad_hashes = (
        "not-a-hex-hash",
        "z" * 64,
        "0" * 64,
        "A" * 64,
        "0x" + "a" * 64,
        " " + "a" * 64,
        "a" * 64 + "\n",
    )
    for bad_hash in bad_hashes:
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(holdout_commitment_sha256=bad_hash),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
                requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
            )
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(audit_token_hash=bad_hash),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
                requested_status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
            )


def test_evaluate_and_revise_fail_closed_rejects_invalid_metrics_thresholds_and_hashes() -> None:
    """RC-M11/RC-M12: evaluate_and_revise rejeita fail-closed rmse/max_abs_error/sample_count/limiares inválidos e hashes não-SHA-256."""
    ledger = NegativeEvidenceLedger()
    engine = TheoryRevisionEngine(ledger)
    valid_holdout = hashlib.sha256(b"holdout-strict-valid").hexdigest()
    valid_token = hashlib.sha256(b"audit-token-strict-valid").hexdigest()

    hypothesis = TheoryHypothesis(
        hypothesis_id="hyp-strict-boundary-v1",
        model_family="quadratic_free_fall",
        version=1,
        parameters=(("k", 4.905),),
        scope_domain="free_fall_domain",
    )

    def _make_metrics(**overrides: object) -> EmpiricalEvaluationMetrics:
        base: dict[str, object] = {
            "hypothesis_id": hypothesis.hypothesis_id,
            "theory_version": hypothesis.version,
            "rmse": 0.10,
            "max_abs_error": 0.20,
            "sample_count": 10,
            "holdout_commitment_sha256": valid_holdout,
            "audit_token_hash": valid_token,
        }
        base.update(overrides)
        return EmpiricalEvaluationMetrics(**base)  # type: ignore[arg-type]

    # 1. Limiares inválidos: bool, NaN, Inf, -Inf, não-numérico e negativo -> ValueError
    for bad_verif, bad_falsif in (
        (True, 1.0),
        (False, 1.0),
        (0.5, True),
        (float("nan"), 1.0),
        (0.5, float("nan")),
        (float("inf"), float("inf")),
        (0.5, float("inf")),
        (float("-inf"), 1.0),
        ("0.5", 1.0),
        (0.5, "1.0"),
        (-0.1, 1.0),
    ):
        with pytest.raises(ValueError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(),
                verification_rmse_threshold=bad_verif,  # type: ignore[arg-type]
                falsification_rmse_threshold=bad_falsif,  # type: ignore[arg-type]
            )

    # 2. Métricas inválidas: rmse < 0, bool/NaN/Inf em rmse/max_abs_error, sample_count bool -> EmpiricalConflationError
    for bad_field, bad_value in (
        ("rmse", -0.01),
        ("rmse", True),
        ("rmse", False),
        ("rmse", float("nan")),
        ("rmse", float("inf")),
        ("rmse", float("-inf")),
        ("max_abs_error", -0.5),
        ("max_abs_error", True),
        ("max_abs_error", False),
        ("max_abs_error", float("nan")),
        ("max_abs_error", float("inf")),
        ("max_abs_error", float("-inf")),
        ("sample_count", True),
        ("sample_count", False),
    ):
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(**{bad_field: bad_value}),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
            )

    # 3. Hashes inválidos: não-SHA-256, zeroed, maiúsculas, prefixo 0x ou whitespace nas bordas -> EmpiricalConflationError
    for bad_hash in (
        "not-a-sha256",
        "g" * 64,
        "0" * 64,
        valid_holdout.upper(),
        f"0x{valid_holdout}",
        f" {valid_holdout}",
        f"{valid_holdout} ",
        f"{valid_holdout}\n",
        f"\t{valid_holdout}\t",
    ):
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(holdout_commitment_sha256=bad_hash),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
            )
        with pytest.raises(EmpiricalConflationError):
            engine.evaluate_and_revise(
                hypothesis=hypothesis,
                metrics=_make_metrics(audit_token_hash=bad_hash),
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
            )


def test_observation_record_and_sealed_holdout_vault_fail_closed_reject_bool_and_invalid_fields() -> (
    None
):
    """RC-I08: ObservationRecord.__post_init__ e SealedHoldoutVault rejeitam bool, NaN/Inf e campos inválidos."""
    # 1. ObservationRecord.__post_init__ rejeita bool, NaN, ±Inf e não numéricos em x/y
    for bad_x, bad_y in (
        (True, False),
        (False, 1.0),
        (1.0, True),
        (math.nan, 1.0),
        (1.0, math.nan),
        (math.inf, 1.0),
        (1.0, -math.inf),
        ("1.0", 2.0),
        (1.0, None),
    ):
        with pytest.raises(ValueError):
            ObservationRecord(record_id="r1", x=bad_x, y=bad_y)  # type: ignore[arg-type]

    # 2. record_id vazio/não-str e metadata malformada são rejeitados fail-closed
    for bad_id in ("", "   ", None, 123):
        with pytest.raises(ValueError):
            ObservationRecord(record_id=bad_id, x=1.0, y=2.0)  # type: ignore[arg-type]

    for bad_metadata in (
        [("k", "v")],
        (("only-one",),),
        ((1, "v"),),
        (("k", 2),),
    ):
        with pytest.raises(ValueError):
            ObservationRecord(
                record_id="r1",
                x=1.0,
                y=2.0,
                metadata=bad_metadata,  # type: ignore[arg-type]
            )

    # 3. Coordenadas negativas e inteiras válidas são aceitas normalmente
    valid_rec = ObservationRecord(record_id="r-neg", x=-3, y=-4.5, metadata=(("unit", "m"),))
    vault = SealedHoldoutVault((valid_rec,), audit_token="tok-valid", vault_id="vault-neg-ok")
    assert vault.commitment.record_count == 1

    # 4. Defesa em profundidade no SealedHoldoutVault mesmo sob bypass de __post_init__ (object.__new__)
    bypassed_bool_rec = object.__new__(ObservationRecord)
    object.__setattr__(bypassed_bool_rec, "record_id", "r1")
    object.__setattr__(bypassed_bool_rec, "x", True)
    object.__setattr__(bypassed_bool_rec, "y", False)
    object.__setattr__(bypassed_bool_rec, "metadata", ())
    with pytest.raises(ValueError):
        SealedHoldoutVault((bypassed_bool_rec,), audit_token="tok-1")

    bypassed_nan_rec = object.__new__(ObservationRecord)
    object.__setattr__(bypassed_nan_rec, "record_id", "r2")
    object.__setattr__(bypassed_nan_rec, "x", float("nan"))
    object.__setattr__(bypassed_nan_rec, "y", 1.0)
    object.__setattr__(bypassed_nan_rec, "metadata", ())
    with pytest.raises(ValueError):
        SealedHoldoutVault((bypassed_nan_rec,), audit_token="tok-1")

    # Objeto duck-typed que não é ObservationRecord também é rejeitado fail-closed
    class _FakeRecord:
        record_id = "fake"
        x = 1.0
        y = 2.0
        metadata = ()

    with pytest.raises(ValueError):
        SealedHoldoutVault((_FakeRecord(),), audit_token="tok-1")  # type: ignore[arg-type]

    # vault_id / audit_token não-str ou vazios são rejeitados
    with pytest.raises(ValueError):
        SealedHoldoutVault((valid_rec,), audit_token=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        SealedHoldoutVault((valid_rec,), audit_token="tok-1", vault_id=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        vault.rotate_audit_token(None)  # type: ignore[arg-type]
    vault.enter_independent_evaluation()
    with pytest.raises(HoldoutLeakageError):
        vault.open_for_evaluation(None)  # type: ignore[arg-type]


def test_negative_evidence_entry_and_ledger_fail_closed_and_tamper_detection() -> None:
    """RC-I10/RC-T010: NegativeEvidenceEntry.__post_init__ e NegativeEvidenceLedger são fail-closed e preservam testes de adulteração."""
    valid_commitment = hashlib.sha256(b"holdout-rank1-hardening").hexdigest()
    valid_entry_hash = hashlib.sha256(b"entry-rank1-hardening").hexdigest()
    bad_hashes = (
        " not-a-hex \n",
        "0" * 64,
        valid_commitment.upper(),
        f"0x{valid_commitment}",
        f" {valid_commitment}",
        f"{valid_commitment}\n",
        "",
        None,
        123,
    )

    # 1. NegativeEvidenceLedger.append_falsification rejeita bool, NaN, negativo e hashes não estritos
    ledger = NegativeEvidenceLedger()
    for bad_version in (True, False, 0, -1, 1.5, "1"):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-1",
                theory_version=bad_version,  # type: ignore[arg-type]
                reason="Falha empírica.",
                residual_rmse=1.5,
                holdout_commitment_sha256=valid_commitment,
            )

    for bad_rmse in (float("nan"), -5.0, float("inf"), float("-inf"), True, False, "1.5"):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=bad_rmse,  # type: ignore[arg-type]
                holdout_commitment_sha256=valid_commitment,
            )

    for bad_hash in bad_hashes:
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.5,
                holdout_commitment_sha256=bad_hash,  # type: ignore[arg-type]
            )

    for bad_text in ("", "   ", None, 42):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id=bad_text,  # type: ignore[arg-type]
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.5,
                holdout_commitment_sha256=valid_commitment,
            )
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-1",
                theory_version=1,
                reason=bad_text,  # type: ignore[arg-type]
                residual_rmse=1.5,
                holdout_commitment_sha256=valid_commitment,
            )

    assert len(ledger.entries) == 0
    assert ledger.verify_integrity() == GENESIS_HASH

    # 2. NegativeEvidenceEntry.__post_init__ valida diretamente os invariantes na construção
    for bad_seq in (True, False, -1, 0.5, "0"):
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=bad_seq,  # type: ignore[arg-type]
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.25,
                holdout_commitment_sha256=valid_commitment,
                prev_hash=GENESIS_HASH,
                entry_hash=valid_entry_hash,
            )

    with pytest.raises(ValueError):
        NegativeEvidenceEntry(
            sequence=0,
            hypothesis_id="hyp-1",
            theory_version=True,
            reason="Falha empírica.",
            residual_rmse=1.25,
            holdout_commitment_sha256=valid_commitment,
            prev_hash=GENESIS_HASH,
            entry_hash=valid_entry_hash,
        )

    for bad_rmse in (float("nan"), -5.0, float("inf"), True, False):
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=0,
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=bad_rmse,  # type: ignore[arg-type]
                holdout_commitment_sha256=valid_commitment,
                prev_hash=GENESIS_HASH,
                entry_hash=valid_entry_hash,
            )

    for bad_hash in bad_hashes:
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=0,
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.25,
                holdout_commitment_sha256=bad_hash,  # type: ignore[arg-type]
                prev_hash=GENESIS_HASH,
                entry_hash=valid_entry_hash,
            )
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=0,
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.25,
                holdout_commitment_sha256=valid_commitment,
                prev_hash=GENESIS_HASH,
                entry_hash=bad_hash,  # type: ignore[arg-type]
            )

    for bad_prev in (" not-a-hex \n", "0" * 63, valid_commitment.upper(), f"0x{valid_commitment}"):
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=0,
                hypothesis_id="hyp-1",
                theory_version=1,
                reason="Falha empírica.",
                residual_rmse=1.25,
                holdout_commitment_sha256=valid_commitment,
                prev_hash=bad_prev,
                entry_hash=valid_entry_hash,
            )

    # 3. Compatibilidade com testes de adulteração em verify_integrity():
    #    sequence fora de ordem, prev_hash quebrado e entry_hash divergente continuam instanciáveis
    #    e são detectados fail-closed com NegativeEvidenceTamperError.
    e0 = ledger.append_falsification(
        hypothesis_id="hyp-ok-v1",
        theory_version=1,
        reason="RMSE acima do limiar.",
        residual_rmse=2.5,
        holdout_commitment_sha256=valid_commitment,
    )
    e1 = ledger.append_falsification(
        hypothesis_id="hyp-ok-v2",
        theory_version=2,
        reason="Nova falsificação em holdout.",
        residual_rmse=3.0,
        holdout_commitment_sha256=valid_commitment,
    )
    assert ledger.verify_integrity() == e1.entry_hash

    tampered_seq = NegativeEvidenceEntry(
        sequence=99,
        hypothesis_id=e0.hypothesis_id,
        theory_version=e0.theory_version,
        reason=e0.reason,
        residual_rmse=e0.residual_rmse,
        holdout_commitment_sha256=e0.holdout_commitment_sha256,
        prev_hash=e0.prev_hash,
        entry_hash=e0.entry_hash,
    )
    tampered_prev = NegativeEvidenceEntry(
        sequence=e1.sequence,
        hypothesis_id=e1.hypothesis_id,
        theory_version=e1.theory_version,
        reason=e1.reason,
        residual_rmse=e1.residual_rmse,
        holdout_commitment_sha256=e1.holdout_commitment_sha256,
        prev_hash=GENESIS_HASH,
        entry_hash=e1.entry_hash,
    )
    tampered_hash = NegativeEvidenceEntry(
        sequence=e0.sequence,
        hypothesis_id=e0.hypothesis_id,
        theory_version=e0.theory_version,
        reason=e0.reason,
        residual_rmse=e0.residual_rmse,
        holdout_commitment_sha256=e0.holdout_commitment_sha256,
        prev_hash=e0.prev_hash,
        entry_hash="f" * 64,
    )

    for idx, bad_entry in ((0, tampered_seq), (1, tampered_prev), (0, tampered_hash)):
        test_ledger = NegativeEvidenceLedger()
        test_ledger._entries = [e0, e1]  # noqa: SLF001
        test_ledger._entries[idx] = bad_entry  # noqa: SLF001
        with pytest.raises(NegativeEvidenceTamperError):
            test_ledger.verify_integrity()

    # 4. Defesa em profundidade em verify_integrity() contra bypass de __post_init__ (object.__new__)
    for field_name, bad_val in (
        ("sequence", False),
        ("theory_version", True),
        ("residual_rmse", float("nan")),
        ("residual_rmse", -5.0),
        ("holdout_commitment_sha256", "0" * 64),
        ("holdout_commitment_sha256", " not-a-hex \n"),
    ):
        bypassed = object.__new__(NegativeEvidenceEntry)
        attrs: dict[str, object] = {
            "sequence": 0,
            "hypothesis_id": e0.hypothesis_id,
            "theory_version": e0.theory_version,
            "reason": e0.reason,
            "residual_rmse": e0.residual_rmse,
            "holdout_commitment_sha256": e0.holdout_commitment_sha256,
            "prev_hash": GENESIS_HASH,
            "entry_hash": e0.entry_hash,
        }
        attrs[field_name] = bad_val
        for k, v in attrs.items():
            object.__setattr__(bypassed, k, v)
        bypass_ledger = NegativeEvidenceLedger()
        bypass_ledger._entries = [bypassed]  # noqa: SLF001
        with pytest.raises(NegativeEvidenceTamperError):
            bypass_ledger.verify_integrity()


def test_negative_evidence_ledger_fail_closed_rejects_invalid_inputs_and_prefabricated_entries() -> (
    None
):
    """RC-I10/F0.1: NegativeEvidenceLedger rejeita bool/NaN/Inf/negativo, hashes inválidos e entradas pré-fabricadas."""
    from reality_compiler.evaluation_revision import _compute_negative_entry_hash

    ledger = NegativeEvidenceLedger()
    valid_commitment = hashlib.sha256(b"holdout-rc-i10-strict").hexdigest()

    # 1. residual_rmse inválido (NaN, ±Inf, negativo, bool, não-numérico) -> ValueError
    for bad_rmse in (
        float("nan"),
        float("inf"),
        float("-inf"),
        -1.0,
        -5.0,
        True,
        False,
        "0.5",
    ):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-rc-i10-neg",
                theory_version=1,
                reason="Falha de validação residual_rmse.",
                residual_rmse=bad_rmse,  # type: ignore[arg-type]
                holdout_commitment_sha256=valid_commitment,
            )

    # 2. theory_version inválido (bool, < 1, float, string) -> ValueError
    for bad_version in (True, False, 0, -1, 1.5, "1"):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-rc-i10-ver",
                theory_version=bad_version,  # type: ignore[arg-type]
                reason="Falha de validação theory_version.",
                residual_rmse=1.25,
                holdout_commitment_sha256=valid_commitment,
            )

    # 3. holdout_commitment_sha256 inválido (whitespace, não-hex, all-zero, maiúsculas, prefixo 0x) -> ValueError
    for bad_commitment in (
        " not-a-hex \n",
        "0" * 64,
        valid_commitment.upper(),
        f"0x{valid_commitment}",
        f" {valid_commitment}",
        f"{valid_commitment}\n",
        "",
        "   ",
        123,
    ):
        with pytest.raises(ValueError):
            ledger.append_falsification(
                hypothesis_id="hyp-rc-i10-hash",
                theory_version=1,
                reason="Falha de validação holdout_commitment_sha256.",
                residual_rmse=1.25,
                holdout_commitment_sha256=bad_commitment,  # type: ignore[arg-type]
            )

    assert len(ledger.entries) == 0
    assert ledger.verify_integrity() == GENESIS_HASH

    # 4. Construção direta rejeita campos inválidos em __post_init__ e verify_integrity
    #    rejeita entradas pré-fabricadas via bypass mesmo com entry_hash coerente
    forged_cases: tuple[dict[str, object], ...] = (
        {"theory_version": True},
        {"residual_rmse": float("nan")},
        {"residual_rmse": -5.0},
        {"residual_rmse": True},
        {"holdout_commitment_sha256": " not-a-hex \n"},
        {"holdout_commitment_sha256": "0" * 64},
        {"sequence": False},
    )
    for overrides in forged_cases:
        forged_ledger = NegativeEvidenceLedger()
        fields: dict[str, object] = {
            "sequence": 0,
            "hypothesis_id": "hyp-forged-entry",
            "theory_version": 1,
            "reason": "Entrada pré-fabricada.",
            "residual_rmse": 2.0,
            "holdout_commitment_sha256": valid_commitment,
            "prev_hash": GENESIS_HASH,
        }
        fields.update(overrides)
        forged_hash = _compute_negative_entry_hash(
            sequence=fields["sequence"],  # type: ignore[arg-type]
            hypothesis_id=fields["hypothesis_id"],  # type: ignore[arg-type]
            theory_version=fields["theory_version"],  # type: ignore[arg-type]
            reason=fields["reason"],  # type: ignore[arg-type]
            residual_rmse=fields["residual_rmse"],  # type: ignore[arg-type]
            holdout_commitment_sha256=fields["holdout_commitment_sha256"],  # type: ignore[arg-type]
            prev_hash=fields["prev_hash"],  # type: ignore[arg-type]
        )
        with pytest.raises(ValueError):
            NegativeEvidenceEntry(
                sequence=fields["sequence"],  # type: ignore[arg-type]
                hypothesis_id=fields["hypothesis_id"],  # type: ignore[arg-type]
                theory_version=fields["theory_version"],  # type: ignore[arg-type]
                reason=fields["reason"],  # type: ignore[arg-type]
                residual_rmse=fields["residual_rmse"],  # type: ignore[arg-type]
                holdout_commitment_sha256=fields["holdout_commitment_sha256"],  # type: ignore[arg-type]
                prev_hash=fields["prev_hash"],  # type: ignore[arg-type]
                entry_hash=forged_hash,
            )
        forged_entry = object.__new__(NegativeEvidenceEntry)
        for attr_name, attr_val in (*fields.items(), ("entry_hash", forged_hash)):
            object.__setattr__(forged_entry, attr_name, attr_val)
        forged_ledger._entries.append(forged_entry)  # noqa: SLF001
        with pytest.raises(NegativeEvidenceTamperError):
            forged_ledger.verify_integrity()


def test_sealed_holdout_vault_fail_closed_rejects_bool_coordinates_and_malformed_tokens() -> None:
    """RC-I08: SealedHoldoutVault rejeita coordenadas bool/não-finitas e tokens/vault_id com whitespace ou controle."""
    # 1. Coordenadas bool, NaN, Inf e não-numéricas falham na construção e na selagem (defesa em profundidade)
    bad_record_specs: tuple[tuple[str, object, object], ...] = (
        ("r-bool-both", True, False),
        ("r-bool-x", False, 1.0),
        ("r-bool-y", 1.0, True),
        ("r-nan-x", math.nan, 1.0),
        ("r-inf-y", 1.0, math.inf),
        ("r-str-x", "1.0", 2.0),
    )
    for rec_id, bad_x, bad_y in bad_record_specs:
        with pytest.raises(ValueError):
            ObservationRecord(record_id=rec_id, x=bad_x, y=bad_y)  # type: ignore[arg-type]
        bypassed_rec = object.__new__(ObservationRecord)
        object.__setattr__(bypassed_rec, "record_id", rec_id)
        object.__setattr__(bypassed_rec, "x", bad_x)
        object.__setattr__(bypassed_rec, "y", bad_y)
        object.__setattr__(bypassed_rec, "metadata", ())
        with pytest.raises(ValueError):
            SealedHoldoutVault([bypassed_rec], audit_token="tok-1")

    # 2. audit_token e vault_id com whitespace nas bordas ou caracteres de controle -> ValueError
    valid_records = _sample_holdout_records()
    malformed_strings = (
        " tok-1",
        "tok-1 ",
        "tok-1\n",
        "tok\r-1",
        "tok\x00-1",
        "tok\t-1",
        "\u200btok-1",
    )
    for bad_str in malformed_strings:
        with pytest.raises(ValueError):
            SealedHoldoutVault(valid_records, audit_token=bad_str, vault_id="vault-ok")
        with pytest.raises(ValueError):
            SealedHoldoutVault(valid_records, audit_token="tok-ok", vault_id=bad_str)

    # 3. rotate_audit_token também rejeita tokens malformados e aceita rotação válida
    vault = SealedHoldoutVault(valid_records, audit_token="tok-valid-1", vault_id="vault-valid-1")
    for bad_str in malformed_strings:
        with pytest.raises(ValueError):
            vault.rotate_audit_token(bad_str)

    vault.enter_independent_evaluation()
    rotated_hash = vault.rotate_audit_token("tok-valid-2")
    opened_records, receipt = vault.open_for_evaluation("tok-valid-2")
    assert len(opened_records) == len(valid_records)
    assert receipt.audit_token_hash == rotated_hash

    # 4. Consumidor Lab001 continua operando ponta-a-ponta com contrato endurecido
    lab_report = run_rc_lab_001(seed=42)
    assert lab_report.ledger_length == 1
    assert lab_report.linear_revision.status == EmpiricalValidityStatus.FALSIFIED
    assert lab_report.quadratic_revision.status == EmpiricalValidityStatus.VERIFIED_IN_SCOPE
