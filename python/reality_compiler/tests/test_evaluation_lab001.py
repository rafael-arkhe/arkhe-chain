"""Testes de consumidor e integração para RC-M11, RC-M12, RC-I03, RC-I08..RC-I10, RC-I12, RC-I15, RC-AC21, RC-AC23 e RC-LAB-001.

Cobre explicitamente os contratos canônicos de separação de validação (RC-I03/RC-T003), holdout
(RC-I08/RC-T008), verificação independente (RC-I09/RC-T009), preservação de evidência negativa
(RC-I10/RC-T010), revisão reproduzível (RC-I12/RC-T012) e delimitação de escopo (RC-I15/RC-T015),
com casos positivos e negativos fail-closed.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.evaluation_revision import (  # noqa: E402
    GENESIS_HASH,
    AblationProtocol,
    CircularVerificationError,
    ConsciousnessClaim,
    ConsciousnessClaimCategory,
    ConsciousnessResearchExtension,
    EmpiricalConflationError,
    EmpiricalEvaluationMetrics,
    EmpiricalValidityStatus,
    EvaluationPhase,
    HoldoutLeakageError,
    NegativeEvidenceEntry,
    NegativeEvidenceLedger,
    NegativeEvidenceTamperError,
    ObservationRecord,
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
