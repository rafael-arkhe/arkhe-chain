"""Stage 1 tests: EpisodicWormGraph chain integrity, retention policy, multi-turn continuity, and HybridSOPRetriever."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agi_n1 import (
    EpisodicWormGraph,
    HybridSOPRetriever,
    SOPDocument,
    has_sufficient_evidence,
)


def test_wormgraph_retention_policy_decreto_13135_2026(tmp_path: Path):
    with pytest.raises(ValueError):
        EpisodicWormGraph(tmp_path / "bad_records.jsonl", record_retention_days=179)
    with pytest.raises(ValueError):
        EpisodicWormGraph(tmp_path / "bad_recs.jsonl", recording_retention_days=89)

    wg = EpisodicWormGraph(
        tmp_path / "wg.jsonl",
        sqlite_path=tmp_path / "wg.db",
        record_retention_days=180,
        recording_retention_days=90,
    )
    t_now = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    rec = wg.append_turn(
        conversation_id="conv-1",
        customer_message="Meu pedido esta atrasado.",
        intent="DELIVERY_DELAY",
        context_hash="a" * 64,
        proposal_id="p-1",
        receipt_hash="b" * 64,
        gate_status="APPROVED",
        action_type="REPLY",
        summary="Atraso elegivel",
        timestamp=t_now.isoformat(),
    )
    assert wg.is_within_retention(rec, now=t_now + timedelta(days=179))
    assert not wg.is_within_retention(rec, now=t_now + timedelta(days=181))
    assert wg.verify_chain()


def test_wormgraph_continuity_tamper_detection_and_similarity_retrieval(tmp_path: Path):
    log_file = tmp_path / "episodes.jsonl"
    db_file = tmp_path / "episodes.db"
    wg = EpisodicWormGraph(log_file, sqlite_path=db_file)

    wg.append_turn(
        conversation_id="conv-old-resolved",
        customer_message="Pedido atrasado ha 5 dias, quero reenvio prioritario",
        intent="DELIVERY_DELAY",
        context_hash="1" * 64,
        proposal_id="p-old",
        receipt_hash="2" * 64,
        gate_status="APPROVED",
        action_type="REPLY",
        human_decision="APPROVED",
        summary="Reenvio prioritario aprovado via sop-atendimento-atraso",
        evidence_refs=["sop-atendimento-atraso"],
    )
    wg.append_turn(
        conversation_id="conv-current",
        customer_message="Qual o status do meu pedido ORD-100?",
        intent="DELIVERY_DELAY",
        context_hash="3" * 64,
        proposal_id="p-cur-1",
        receipt_hash="4" * 64,
        gate_status="APPROVED",
        action_type="REPLY",
        summary="Status inicial verificado",
    )

    history = wg.get_conversation_history("conv-current")
    assert len(history) == 1
    assert history[0].turn_index == 0

    matches = wg.retrieve_similar_episodes(
        "meu pedido esta muito atrasado preciso de reenvio",
        intent="DELIVERY_DELAY",
        exclude_conversation_id="conv-current",
    )
    assert matches
    assert matches[0].turn.conversation_id == "conv-old-resolved"
    assert matches[0].similarity > 0.2

    # Reload from disk preserves chain
    wg_reloaded = EpisodicWormGraph(log_file, sqlite_path=db_file)
    assert wg_reloaded.verify_chain()
    assert len(wg_reloaded.turns) == 2

    # Tampering summary breaks SHA-256 chain check
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["summary"] = "Tampered summary"
    lines[0] = json.dumps(tampered)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not EpisodicWormGraph(log_file).verify_chain()


def test_hybrid_sop_retriever_ranks_hybrid_and_detects_insufficient_evidence():
    retriever = HybridSOPRetriever()
    items = retriever.retrieve("meu pedido atrasado quero cancelamento ou reenvio", intent="DELIVERY_DELAY")
    assert items
    assert items[0].source_id == "sop-atendimento-atraso"
    assert items[0].retrieval_channel in ("HYBRID", "BM25", "DENSE")
    assert has_sufficient_evidence(items)

    unrelated = retriever.retrieve("xyzqwerty unknown alien quantum toaster 999999", intent="UNKNOWN_INTENT")
    assert not has_sufficient_evidence(unrelated)

    # Custom corpus verifies BM25 exact error code hit
    custom = HybridSOPRetriever(
        [
            SOPDocument(
                source_id="sop-err-42",
                source_version="2026.2",
                title="Codigo de Erro E_GATE_TIMEOUT",
                content="Quando E_GATE_TIMEOUT ocorrer, reiniciar fila de recebimento.",
                excerpt="Reiniciar fila quando E_GATE_TIMEOUT ocorrer.",
                error_codes=("E_GATE_TIMEOUT",),
            )
        ]
    )
    err_hits = custom.retrieve("E_GATE_TIMEOUT")
    assert len(err_hits) == 1
    assert err_hits[0].source_id == "sop-err-42"
