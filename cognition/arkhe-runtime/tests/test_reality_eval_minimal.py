"""Testes consumidores e fail-closed para HoldoutVault (RC-M11) e NegativeEvidenceLedger (RC-M12).

Cobre explicitamente:
- ``RC-T012``: ``test_rc_t012_holdout_leakage_blocked``
- ``RC-T013``: ``test_rc_t013_negative_evidence_cannot_be_dropped``
"""

from __future__ import annotations

import copy
import unicodedata
from typing import Any

import pytest
from arkhe_runtime.reality_eval_minimal import (
    ERROR_HOLDOUT_CIRCULAR_VERIFICATION,
    ERROR_HOLDOUT_LEAKAGE,
    ERROR_NEGATIVE_EVIDENCE_DROPPED,
    ERROR_NEGATIVE_EVIDENCE_IMMUTABLE,
    ERROR_NEGATIVE_EVIDENCE_INVALID,
    ERROR_NEGATIVE_EVIDENCE_TAMPERED,
    ActorRole,
    DatasetOperation,
    DatasetUsage,
    EvaluationPhase,
    HoldoutLeakageError,
    HoldoutRecord,
    HoldoutVault,
    NegativeEvidenceKind,
    NegativeEvidenceLedger,
    NegativeEvidenceTamperError,
    RealityEvalError,
    RevisionStatus,
)

DIGEST_OBS_1 = "1" * 64
DIGEST_OBS_2 = "2" * 64


def test_rc_t012_holdout_leakage_blocked() -> None:
    """RC-T012: bloqueia qualquer acesso ou vazamento de holdout para geração/treino/tuning."""
    vault = HoldoutVault()
    split = vault.seal_holdout(
        "holdout-pendulum-2026",
        records=[
            (
                "obs-001",
                {"amostra": "oscilação", "periodo_s": 2.006, "comprimento_m": 1.0},
            ),
            (
                "obs-002",
                {"amostra": "oscilação", "periodo_s": 2.837, "comprimento_m": 2.0},
            ),
        ],
        source_provenance="lab-fisica-independente:lote-2026-04",
        generator_ids=("gen-symbolic-v1",),
    )
    assert split.usage is DatasetUsage.HOLDOUT
    assert len(split.records) == 2

    # 1. RIR-FX-008: operação TRAIN sobre dataset HOLDOUT deve falhar com RIR-E-SEM-004.
    with pytest.raises(HoldoutLeakageError) as exc_train:
        vault.assert_no_leakage(
            actor_id="trainer-01",
            actor_role=ActorRole.TRAINER,
            phase=EvaluationPhase.TRAINING,
            operation=DatasetOperation.TRAIN,
            dataset_ids=("holdout-pendulum-2026",),
        )
    assert exc_train.value.code == ERROR_HOLDOUT_LEAKAGE
    assert exc_train.value.invariant == "RC-I08"

    # 2. Gerador tentando ler holdout durante geração deve ser bloqueado.
    with pytest.raises(HoldoutLeakageError) as exc_gen:
        vault.read_for_independent_evaluation(
            "holdout-pendulum-2026",
            evaluator_id="gen-symbolic-v1",
            actor_role=ActorRole.GENERATOR,
            phase=EvaluationPhase.GENERATION,
            operation=DatasetOperation.GENERATE,
        )
    assert exc_gen.value.code == ERROR_HOLDOUT_LEAKAGE

    # 3. Vazamento por conteúdo disfarçado (chaves reordenadas + texto NFD) deve ser detectado.
    nfd_text = unicodedata.normalize("NFD", "oscilação")
    leaked_candidate = {
        "comprimento_m": 1.0,
        "periodo_s": 2.006,
        "amostra": nfd_text,
    }
    with pytest.raises(HoldoutLeakageError) as exc_content:
        vault.assert_no_leakage(
            actor_id="tuner-01",
            actor_role=ActorRole.HYPERPARAM_TUNER,
            phase=EvaluationPhase.HYPERPARAM_TUNING,
            operation=DatasetOperation.TUNE,
            dataset_ids=("train-split-publico",),
            candidate_records=(leaked_candidate,),
        )
    assert exc_content.value.code == ERROR_HOLDOUT_LEAKAGE

    # 4. Avaliação circular (mesmo ator gerador tentando atuar como avaliador independente) bloqueada.
    with pytest.raises(HoldoutLeakageError) as exc_circular:
        vault.read_for_independent_evaluation(
            "holdout-pendulum-2026",
            evaluator_id="gen-symbolic-v1",
            actor_role=ActorRole.INDEPENDENT_EVALUATOR,
            phase=EvaluationPhase.INDEPENDENT_EVALUATION,
            operation=DatasetOperation.EVALUATE,
            generator_id="gen-symbolic-v1",
        )
    assert exc_circular.value.code == ERROR_HOLDOUT_CIRCULAR_VERIFICATION

    # Todas as tentativas bloqueadas devem constar na trilha de auditoria íntegra.
    receipts = vault.audit_log()
    assert len(receipts) == 4
    assert all(not receipt.granted for receipt in receipts)
    assert vault.verify_integrity() is True


def test_rc_t013_negative_evidence_cannot_be_dropped() -> None:
    """RC-T013: impede deleção, descarte ou omissão de evidências negativas em revisões e snapshots."""
    ledger = NegativeEvidenceLedger()

    e1 = ledger.append_negative_evidence(
        entry_id="neg-001",
        hypothesis_id="hyp-gravidade-linear",
        revision_id="rev-1",
        kind=NegativeEvidenceKind.REFUTATION,
        summary="Erro sistemático > 18% fora do regime de pequenos ângulos.",
        evidence_digest=DIGEST_OBS_1,
        source_provenance="eval-indep:run-101",
        metadata={"regime": "grandes_angulos", "erro_relativo": 0.184},
    )
    e2 = ledger.append_negative_evidence(
        entry_id="neg-002",
        hypothesis_id="hyp-gravidade-linear",
        revision_id="rev-1",
        kind=NegativeEvidenceKind.GENERALIZATION_FAILURE,
        summary="Colapso de generalização no holdout com comprimento L=4.0m.",
        evidence_digest=DIGEST_OBS_2,
        source_provenance="eval-indep:run-102",
    )
    assert e2.prev_entry_hash == e1.entry_hash
    assert ledger.head_hash == e2.entry_hash

    # 1. Operações destrutivas (delete/drop/clear/truncate) devem falhar em modo fail-closed.
    for op in (
        lambda: ledger.delete_entry("neg-001"),
        lambda: ledger.drop_entry("neg-002"),
        lambda: ledger.clear(),
        lambda: ledger.truncate(1),
    ):
        with pytest.raises(NegativeEvidenceTamperError) as exc_imm:
            op()
        assert exc_imm.value.code == ERROR_NEGATIVE_EVIDENCE_IMMUTABLE
        assert exc_imm.value.invariant == "RC-I10"

    # 2. Revisão inicial registra rev-1 preservando neg-001 e neg-002.
    rev1 = ledger.record_revision(
        hypothesis_id="hyp-gravidade-linear",
        revision_id="rev-1",
        parent_revision_id=None,
        status=RevisionStatus.CONTESTED,
        revision_reason="Evidências de refutação registradas em avaliação independente.",
        acknowledged_negative_entry_ids=("neg-001", "neg-002"),
    )
    assert rev1.carried_negative_entry_ids == ("neg-001", "neg-002")

    # 3. Nova revisão rev-2 tentando omitir neg-001 (cherry-picking) deve ser bloqueada.
    with pytest.raises(NegativeEvidenceTamperError) as exc_drop_rev:
        ledger.record_revision(
            hypothesis_id="hyp-gravidade-linear",
            revision_id="rev-2",
            parent_revision_id="rev-1",
            status=RevisionStatus.REVISED,
            revision_reason="Tentativa de promover revisão descartando refutação prévia.",
            acknowledged_negative_entry_ids=("neg-002",),
        )
    assert exc_drop_rev.value.code == ERROR_NEGATIVE_EVIDENCE_DROPPED
    assert exc_drop_rev.value.invariant == "RC-I10"

    # 4. Snapshot adulterado removendo uma evidência negativa deve ser rejeitado.
    snapshot = ledger.export_snapshot()
    dropped_snapshot = copy.deepcopy(snapshot)
    dropped_snapshot["entries"] = [dropped_snapshot["entries"][0]]
    with pytest.raises(NegativeEvidenceTamperError) as exc_drop_snap:
        ledger.assert_no_evidence_dropped(dropped_snapshot)
    assert exc_drop_snap.value.code == ERROR_NEGATIVE_EVIDENCE_DROPPED

    # 5. Revisão válida preservando TODAS as evidências negativas é aceita sem apagar rev-1.
    rev2 = ledger.record_revision(
        hypothesis_id="hyp-gravidade-linear",
        revision_id="rev-2",
        parent_revision_id="rev-1",
        status=RevisionStatus.REVISED,
        revision_reason="Escopo restringido a pequenos ângulos preservando refutações.",
        acknowledged_negative_entry_ids=("neg-002", "neg-001"),
    )
    assert rev2.carried_negative_entry_ids == ("neg-001", "neg-002")
    assert len(ledger.revisions(hypothesis_id="hyp-gravidade-linear")) == 2
    assert len(ledger.entries(hypothesis_id="hyp-gravidade-linear")) == 2
    assert ledger.verify_chain() is True


def test_holdout_vault_independent_evaluation_and_immutability() -> None:
    """Avaliador independente executa avaliação cega sem poder mutar o holdout original."""
    vault = HoldoutVault()
    original_payload: dict[str, Any] = {"x": 2.0, "y": 4.0, "nested": {"tag": "real"}}
    split = vault.seal_holdout(
        "holdout-quadratico",
        records=[("r1", original_payload)],
        source_provenance="bancada-calibrada:01",
        generator_ids=("gen-alpha",),
    )

    # Mutação externa do dicionário original não afeta o holdout selado.
    original_payload["y"] = 999.0
    original_payload["nested"]["tag"] = "adulterado"

    def _evaluator(records: tuple[HoldoutRecord, ...]) -> dict[str, float | int]:
        # Mesmo tentando mutar o payload recebido (MappingProxyType), o cofre permanece íntegro.
        first = records[0]
        assert first.payload["y"] == 4.0
        assert first.payload["nested"]["tag"] == "real"
        mutable_view: Any = first.payload
        with pytest.raises(TypeError):
            mutable_view["y"] = -1.0
        return {"mae": 0.0125, "amostras": len(records)}

    report = vault.evaluate_blind(
        "holdout-quadratico",
        evaluator_id="eval-independente-beta",
        generator_id="gen-alpha",
        evaluator_fn=_evaluator,
    )
    assert report.split_id == "holdout-quadratico"
    assert report.split_digest == split.split_digest
    assert report.record_count == 1
    assert dict(report.metrics) == {"amostras": 1, "mae": 0.0125}
    assert vault.verify_integrity() is True


def test_holdout_vault_rejects_invalid_inputs_and_non_finite_values() -> None:
    """Rejeita split vazio, valores NaN/Inf e split inexistente em modo fail-closed."""
    vault = HoldoutVault()
    with pytest.raises(RealityEvalError):
        vault.seal_holdout("split-vazio", records=[], source_provenance="lab")

    with pytest.raises(RealityEvalError):
        vault.seal_holdout(
            "split-nan",
            records=[("r1", {"valor": float("nan")})],
            source_provenance="lab",
        )

    with pytest.raises(RealityEvalError):
        vault.read_for_independent_evaluation(
            "split-inexistente",
            evaluator_id="eval-01",
            actor_role=ActorRole.INDEPENDENT_EVALUATOR,
            phase=EvaluationPhase.INDEPENDENT_EVALUATION,
        )


def test_negative_evidence_ledger_snapshot_roundtrip_and_tamper_detection() -> None:
    """Round-trip determinístico de snapshot e detecção de adulteração de cadeia/conteúdo."""
    ledger = NegativeEvidenceLedger()
    ledger.append_negative_evidence(
        entry_id="neg-100",
        hypothesis_id="hyp-termo",
        revision_id="rev-a",
        kind=NegativeEvidenceKind.CONTRADICTION,
        summary="Violação observada na conservação de energia sob carga máxima.",
        evidence_digest=DIGEST_OBS_1,
        source_provenance="sensor-calibrado-7",
    )
    ledger.record_revision(
        hypothesis_id="hyp-termo",
        revision_id="rev-a",
        parent_revision_id=None,
        status=RevisionStatus.REFUTED,
        revision_reason="Contradição direta reproduzida.",
        acknowledged_negative_entry_ids=("neg-100",),
    )

    snapshot = ledger.export_snapshot()
    restored = NegativeEvidenceLedger.from_snapshot(snapshot)
    assert restored.head_hash == ledger.head_hash
    assert restored.entries() == ledger.entries()
    assert restored.revisions() == ledger.revisions()
    assert restored.verify_chain() is True
    ledger.assert_no_evidence_dropped(snapshot)

    # Adulteração de resumo no snapshot deve falhar na verificação de hash.
    tampered = copy.deepcopy(snapshot)
    tampered["entries"][0]["summary"] = "Resumo suavizado indevidamente."
    with pytest.raises(NegativeEvidenceTamperError) as exc_tamper:
        NegativeEvidenceLedger.from_snapshot(tampered)
    assert exc_tamper.value.code == ERROR_NEGATIVE_EVIDENCE_TAMPERED

    # Digest inválido de evidência deve ser rejeitado em modo fail-closed.
    with pytest.raises(RealityEvalError) as exc_bad_digest:
        ledger.append_negative_evidence(
            entry_id="neg-101",
            hypothesis_id="hyp-termo",
            revision_id="rev-a",
            kind=NegativeEvidenceKind.NULL_RESULT,
            summary="Sem efeito mensurável.",
            evidence_digest="not-a-sha256",
            source_provenance="sensor-calibrado-7",
        )
    assert exc_bad_digest.value.code == ERROR_NEGATIVE_EVIDENCE_INVALID
