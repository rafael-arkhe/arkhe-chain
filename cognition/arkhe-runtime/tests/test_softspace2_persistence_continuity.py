"""Testes consumidores de persistência, continuidade e tombstone LGPD (M3–M6 / SS-I9..SS-I16 / OD-23).

Valida em modo fail-closed:
- Atomicidade transacional e recuperação determinística após crash parcial (`SS-I9..SS-I12`, `TM-09..TM-13`);
- Continuidade de estado entre sessões com verificação integral de snapshot (`SS-I13..SS-I15`, `TM-11`, `TM-14`);
- Tombstone LGPD (`OD-23` / `SS-I16` / `TM-15`) via crypto-shredding por titular + `RetractionEvent`
  estritamente append-only sem mutação retroativa das folhas MMR (`ADR-022` / `evidence/arkhe-wormgraph`).
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.action_gate_client import ActionGateClient, LocalActionGateSimulator
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    ContinuityReplayToken,
    EpisodicMemoryAdapter,
    EpisodicMemoryWormGraphAdapter,
    LgpdTombstoneRecord,
    PersistenceContinuityError,
    SnapshotAnchor,
    compute_mmr_root,
    keccak256_hex,
)


def _anchor_sample_receipts(
    count: int = 3,
) -> tuple[LocalActionGateSimulator, EpisodicMemoryAdapter, list[str]]:
    sim = LocalActionGateSimulator()
    client = ActionGateClient(executor=sim.execute)
    memory = EpisodicMemoryAdapter(
        transport=sim.rpc_transport,
        policy_epoch=7,
        safety_plane_epoch=3,
    )
    telemetry = {
        "cpu_usage": 30.0,
        "network_latency": 20.0,
        "active_connections": 100.0,
        "memory_usage": 40.0,
    }
    receipt_hashes: list[str] = []
    for idx in range(1, count + 1):
        action = f"ACTION_STEP_{idx}"
        res = client.execute_action(
            action=action,
            goal="CONTINUITY_CHECK",
            anchor="NOMINAL_ACTIVE",
            telemetry=telemetry,
            step_index=idx,
        )
        assert res.approved
        memory.record_local_metadata(
            res.receipt_hash,
            action=action,
            goal="CONTINUITY_CHECK",
            anchor_state="NOMINAL_ACTIVE",
            outcome="APPROVED",
            reward=0.8,
        )
        receipt_hashes.append(res.receipt_hash)
    return sim, memory, receipt_hashes


def test_m3_m6_atomic_snapshot_replay_and_lgpd_tombstone_preserve_mmr_immutability(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório (M3–M6, SS-I9..SS-I16, TM-09..TM-15, OD-23)."""
    storage_dir = tmp_path / "wormgraph-continuity"
    sim, memory, receipt_hashes = _anchor_sample_receipts(count=3)
    wormgraph = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)

    # (a) Atomicidade transacional e recovery determinístico após crash parcial (SS-I9..SS-I12, TM-09..TM-13)
    anchor_1 = wormgraph.commit_snapshot_anchor(
        session_id="sess-001",
        state_projection={"phase": "M3", "step": 1, "active_goal": "CONTINUITY_CHECK"},
    )
    assert isinstance(anchor_1, SnapshotAnchor)
    assert anchor_1.anchor_seq == 1
    assert anchor_1.mmr_leaf_count == 3
    assert anchor_1.mmr_root == compute_mmr_root(receipt_hashes)
    assert anchor_1.prev_snapshot_id == ZERO_BYTES32_HEX

    # Simula crash parcial após WAL sem atomic replace de commit.anchor (órfão não pode ser promovido)
    with pytest.raises(PersistenceContinuityError) as crash_after_wal:
        wormgraph.commit_snapshot_anchor(
            session_id="sess-001",
            state_projection={"phase": "M3", "step": 2, "orphan": True},
            simulate_crash_stage="after_wal",
        )
    assert "CRASH" in crash_after_wal.value.code

    # Simula crash com frame WAL rasgado (torn write)
    with pytest.raises(PersistenceContinuityError) as crash_torn:
        wormgraph.commit_snapshot_anchor(
            session_id="sess-001",
            state_projection={"phase": "M3", "step": 3, "torn": True},
            simulate_crash_stage="torn_wal",
        )
    assert "CRASH" in crash_torn.value.code

    # Nova instância recupera deterministicamente no ponto de linearização (anchor_1) sem promover órfãos
    recovered_wg = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    recovered_anchor = recovered_wg.recover_from_storage()
    assert recovered_anchor is not None
    assert recovered_anchor == anchor_1
    assert recovered_wg.last_committed_seq == 1
    assert recovered_wg.last_valid_frame_seq >= recovered_wg.last_committed_seq

    # (b) Continuidade de estado entre sessões com verificação integral de snapshot (SS-I13..SS-I15)
    token = recovered_wg.issue_continuity_token(session_id="sess-002")
    assert isinstance(token, ContinuityReplayToken)
    assert token.last_committed_seq == 1
    assert token.snapshot_anchor == anchor_1

    session_2_wg = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    resumed_anchor = session_2_wg.resume_session(
        token,
        expected_policy_epoch=7,
        expected_safety_plane_epoch=3,
    )
    assert resumed_anchor == anchor_1

    # Token adulterado ou com deriva de epoch falha em modo fail-closed (TM-09 / TM-11 / TM-14)
    tampered_token = replace(
        token,
        snapshot_anchor=replace(token.snapshot_anchor, state_root=keccak256_hex(b"poisoned")),
    )
    with pytest.raises(PersistenceContinuityError):
        session_2_wg.resume_session(tampered_token)

    with pytest.raises(PersistenceContinuityError):
        session_2_wg.resume_session(token, expected_policy_epoch=8)

    # (c) Tombstone LGPD (OD-23 / SS-I16) via crypto-shredding + RetractionEvent append-only
    subject_id = "titular-cpf-00011122233"
    target_hash = receipt_hashes[1]
    commitment = session_2_wg.record_subject_pii_payload(
        target_hash,
        subject_id=subject_id,
        pii_payload={"nome": "Maria Silva", "cpf": "000.111.222-33", "canal": "ouvidoria"},
        consent_scope="atendimento_n1_art7_i",
    )
    assert commitment.startswith("0x") and len(commitment) == 66

    # Antes do tombstone, a leitura autenticada do payload PII funciona e não altera folhas MMR
    decrypted = session_2_wg.read_subject_pii_payload(target_hash, subject_id=subject_id)
    assert decrypted["nome"] == "Maria Silva"
    assert session_2_wg.verify_append_only_consistency(3, anchor_1.mmr_root)

    # Nenhum PII em texto claro pode aparecer em disco nos arquivos de persistência
    for persisted_file in storage_dir.iterdir():
        if persisted_file.is_file():
            raw_text = persisted_file.read_text(encoding="utf-8", errors="ignore")
            assert "Maria Silva" not in raw_text
            assert "000.111.222-33" not in raw_text

    # Executa tombstone LGPD: destrói chave do titular e anexa RetractionEvent sem mutar folha 1
    tombstone = session_2_wg.tombstone_subject_lgpd(
        subject_id=subject_id,
        reason="LGPD_ART_18_VI_ELIMINACAO_SOLICITADA_PELO_TITULAR",
        target_receipt_hashes=(target_hash,),
        at_seq=4,
    )
    assert isinstance(tombstone, LgpdTombstoneRecord)
    assert tombstone.target_record_hashes == (target_hash,)
    assert tombstone.leaf_count_before == 3
    assert tombstone.leaf_count_after == 4
    assert tombstone.mmr_root_before == anchor_1.mmr_root
    assert tombstone.mmr_root_after != anchor_1.mmr_root
    assert tombstone.parent_hash == receipt_hashes[-1]
    assert session_2_wg.is_subject_shredded(subject_id)
    assert session_2_wg.is_retracted(target_hash)

    # Leitura do payload PII falha em modo fail-closed após destruição da chave
    with pytest.raises(PersistenceContinuityError):
        session_2_wg.read_subject_pii_payload(target_hash, subject_id=subject_id)

    # Nova gravação para titular já destruído também falha em modo fail-closed
    with pytest.raises(PersistenceContinuityError):
        session_2_wg.record_subject_pii_payload(
            receipt_hashes[2],
            subject_id=subject_id,
            pii_payload={"nome": "Maria Silva"},
            consent_scope="atendimento_n1_art7_i",
        )

    # Prova de consistência append-only M -> N (3 -> 4) permanece intacta e folha histórica preservada
    assert session_2_wg.verify_append_only_consistency(
        tombstone.leaf_count_before,
        tombstone.mmr_root_before,
        leaf_count_after=tombstone.leaf_count_after,
        mmr_root_after=tombstone.mmr_root_after,
    )

    # Persiste snapshot pós-tombstone e valida em uma terceira sessão fresca (Session 3)
    anchor_2 = session_2_wg.commit_snapshot_anchor(
        session_id="sess-002",
        state_projection={"phase": "M6", "step": 2, "tombstones": 1},
    )
    assert anchor_2.anchor_seq == 2
    assert anchor_2.prev_snapshot_id == anchor_1.snapshot_id
    assert anchor_2.mmr_leaf_count == 4
    assert anchor_2.mmr_root == tombstone.mmr_root_after
    assert anchor_2.retraction_count == 1

    token_3 = session_2_wg.issue_continuity_token(session_id="sess-003")
    session_3_wg = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    assert session_3_wg.resume_session(token_3) == anchor_2
    assert session_3_wg.is_subject_shredded(subject_id)
    assert session_3_wg.is_retracted(target_hash)
    with pytest.raises(PersistenceContinuityError):
        session_3_wg.read_subject_pii_payload(target_hash, subject_id=subject_id)
    assert session_3_wg.verify_append_only_consistency(
        3,
        anchor_1.mmr_root,
        leaf_count_after=4,
        mmr_root_after=anchor_2.mmr_root,
    )

    # Raiz histórica adulterada falha na prova de consistência (proteção contra mutação retroativa)
    with pytest.raises(PersistenceContinuityError):
        session_3_wg.verify_append_only_consistency(
            3,
            keccak256_hex(b"forged-historical-root"),
            leaf_count_after=4,
            mmr_root_after=anchor_2.mmr_root,
        )


def test_poisoned_checkpoint_rollback_and_symlink_fail_closed(tmp_path: Path) -> None:
    """Verifica mitigações TM-01, TM-02, TM-09 e TM-12 em modo fail-closed."""
    storage_dir = tmp_path / "secure-store"
    _, memory, _ = _anchor_sample_receipts(count=2)
    wg = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)

    a1 = wg.commit_snapshot_anchor(session_id="s1", state_projection={"k": 1})
    assert a1.anchor_seq == 1
    a2 = wg.commit_snapshot_anchor(session_id="s1", state_projection={"k": 2})
    assert a2.anchor_seq == 2
    assert a2.prev_snapshot_id == a1.snapshot_id

    # TM-01 / TM-12: rollback de commit.anchor para anchor_seq anterior deve falhar
    anchor_path = storage_dir / "commit.anchor"
    original_a2_bytes = anchor_path.read_text(encoding="utf-8")
    history_lines = (storage_dir / "anchor_history.jsonl").read_text(encoding="utf-8").splitlines()
    anchor_path.write_text(history_lines[0], encoding="utf-8")

    wg_rollback = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    with pytest.raises(PersistenceContinuityError):
        wg_rollback.recover_from_storage()

    # TM-09: checkpoint envenenado (state_root adulterado) deve falhar
    poisoned_payload = json.loads(original_a2_bytes)
    poisoned_payload["state_root"] = keccak256_hex(b"tampered-state-root")
    anchor_path.write_text(json.dumps(poisoned_payload), encoding="utf-8")
    wg_poison = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    with pytest.raises(PersistenceContinuityError):
        wg_poison.recover_from_storage()

    # Restaura commit.anchor válido para verificar TM-02 (symlink)
    anchor_path.write_text(original_a2_bytes, encoding="utf-8")
    symlink_dir = tmp_path / "symlink-store"
    os.symlink(storage_dir, symlink_dir)
    wg_symlink = EpisodicMemoryWormGraphAdapter(memory, storage_dir=symlink_dir)
    with pytest.raises(PersistenceContinuityError):
        wg_symlink.recover_from_storage()


def test_tombstone_rejects_invalid_and_retroactive_requests_without_mutating_mmr(
    tmp_path: Path,
) -> None:
    """Garante paridade fail-closed com `MmrWormGraph::append_retraction`."""
    storage_dir = tmp_path / "retraction-validation"
    _, memory, receipt_hashes = _anchor_sample_receipts(count=2)
    wg = EpisodicMemoryWormGraphAdapter(memory, storage_dir=storage_dir)
    anchor = wg.commit_snapshot_anchor(session_id="s-val", state_projection={"step": 1})

    # Alvo zerado
    with pytest.raises(PersistenceContinuityError):
        wg.tombstone_subject_lgpd(
            subject_id="titular-1",
            reason="LGPD_ART_18_VI",
            target_receipt_hashes=(ZERO_BYTES32_HEX,),
            at_seq=5,
        )

    # Alvo inexistente
    with pytest.raises(PersistenceContinuityError):
        wg.tombstone_subject_lgpd(
            subject_id="titular-1",
            reason="LGPD_ART_18_VI",
            target_receipt_hashes=(keccak256_hex(b"non-existent-leaf"),),
            at_seq=5,
        )

    # Justificativa vazia
    with pytest.raises(PersistenceContinuityError):
        wg.tombstone_subject_lgpd(
            subject_id="titular-1",
            reason="   ",
            target_receipt_hashes=(receipt_hashes[0],),
            at_seq=5,
        )

    # Sequência retroativa (< sequence do alvo)
    with pytest.raises(PersistenceContinuityError):
        wg.tombstone_subject_lgpd(
            subject_id="titular-1",
            reason="LGPD_ART_18_VI",
            target_receipt_hashes=(receipt_hashes[1],),
            at_seq=1,
        )

    # Nenhuma folha ou retratação foi mutada/adicionada após falhas
    assert wg.retractions == ()
    assert wg.verify_append_only_consistency(2, anchor.mmr_root)
