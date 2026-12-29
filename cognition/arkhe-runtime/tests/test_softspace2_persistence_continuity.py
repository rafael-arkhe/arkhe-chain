"""Testes consumidores de persistência transacional, continuidade entre sessões e tombstones LGPD.

Cobre `M3`–`M6` (`SS-I9..SS-I16`), mitigações `TM-09..TM-15` e `OD-23` em
`EpisodicMemoryWormGraphAdapter`, preservando rigorosamente a imutabilidade append-only
das folhas MMR (`evidence/arkhe-wormgraph` / `ADR-022`).
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime import episodic_memory
from arkhe_runtime.action_gate_client import ActionGateClient, LocalActionGateSimulator
from arkhe_runtime.episodic_memory import (
    RETRACTION_PAYLOAD_DOMAIN,
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    ContinuityReplayToken,
    EpisodicMemoryAdapter,
    EpisodicMemoryWormGraphAdapter,
    LgpdTombstoneRecord,
    PersistenceContinuityError,
    SnapshotAnchor,
    compute_mmr_root,
    keccak256_hex,
    verify_receipt_chain,
)


def _seed_anchored_receipts(
    count: int = 3,
) -> tuple[LocalActionGateSimulator, EpisodicMemoryAdapter, list[str]]:
    """Cria uma cadeia local determinística de recibos `ReceiptAnchored` válidos."""
    sim = LocalActionGateSimulator()
    client = ActionGateClient(executor=sim.execute)
    memory = EpisodicMemoryAdapter(
        transport=sim.rpc_transport,
        policy_epoch=7,
        safety_plane_epoch=3,
    )
    nominal_telemetry = {
        "cpu_usage": 35.0,
        "network_latency": 25.0,
        "active_connections": 150.0,
        "memory_usage": 45.0,
    }
    receipt_hashes: list[str] = []
    for idx in range(1, count + 1):
        receipt = client.execute_action(
            action=f"ACTION_{idx}",
            goal="CONTINUITY_TEST",
            anchor="NOMINAL_ACTIVE",
            telemetry=nominal_telemetry,
            step_index=idx - 1,
        )
        assert receipt.approved
        memory.record_local_metadata(
            receipt.receipt_hash,
            action=f"ACTION_{idx}",
            goal="CONTINUITY_TEST",
            anchor_state="NOMINAL_ACTIVE",
            outcome="APPROVED",
            reward=1.0,
        )
        receipt_hashes.append(receipt.receipt_hash)
    return sim, memory, receipt_hashes


def test_m3_m6_atomic_snapshot_replay_and_lgpd_tombstone_preserve_mmr_immutability(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório para `SS-I9..SS-I16`, `TM-09..TM-15` e `OD-23`.

    Verifica:
    (a) atomicidade transacional e recovery determinístico após crash parcial (`SS-I9..SS-I12`, `TM-09..TM-12`);
    (b) continuidade de estado entre sessões com verificação de integridade de snapshot (`SS-I13..SS-I15`);
    (c) tombstone LGPD (`OD-23` / `SS-I16`) invalida leitura do payload PII após destruição de chave
        mantendo a prova de consistência append-only intacta.
    """
    storage_dir = tmp_path / "wormgraph_state"
    replay_secret = b"arkhe-softspace2-replay-secret-32b"
    sim, memory, receipt_hashes = _seed_anchored_receipts(count=3)
    target_hash = receipt_hashes[1]

    wg_s1 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-alpha",
        replay_secret=replay_secret,
    )

    # ------------------------------------------------------------------
    # (a) M3–M4: Atomicidade transacional e recovery após crash parcial
    # ------------------------------------------------------------------
    anchor_1 = wg_s1.commit_atomic_snapshot(timestamp_unix=1_000)
    assert isinstance(anchor_1, SnapshotAnchor)
    assert anchor_1.anchor_seq == 1
    assert anchor_1.wal_seq == 1
    assert anchor_1.mmr_leaf_count == 3
    assert anchor_1.mmr_root == compute_mmr_root(receipt_hashes)
    assert anchor_1.policy_epoch == 7
    assert anchor_1.safety_plane_epoch == 3

    # Simula três pontos críticos de crash parcial; nenhum pode corromper nem promover órfãos (TM-05, TM-13).
    for crash_stage in (
        "torn_wal_frame",
        "after_wal_before_anchor",
        "after_temp_before_rename",
    ):
        with pytest.raises(PersistenceContinuityError):
            wg_s1.commit_atomic_snapshot(
                timestamp_unix=1_100,
                simulate_crash_stage=crash_stage,
            )
        recovered = wg_s1.recover_from_crash()
        assert recovered == anchor_1
        assert not (storage_dir / "commit.anchor.tmp").exists()

    # Após recovery determinístico, um novo commit avança atomicamente para anchor_seq=2.
    pii_commitment = wg_s1.store_subject_pii_payload(
        receipt_hash=target_hash,
        subject_id="titular-cpf-00011122233",
        pii_payload={"nome": "Maria Silva", "cpf": "000.111.222-33"},
        timestamp_unix=1_200,
    )
    assert pii_commitment.startswith("0x") and len(pii_commitment) == 66
    # Antes do tombstone, leitura do payload PII do titular funciona com verificação de AAD.
    assert wg_s1.read_subject_pii_payload(
        receipt_hash=target_hash,
        subject_id="titular-cpf-00011122233",
    ) == {"nome": "Maria Silva", "cpf": "000.111.222-33"}

    # Verifica que nenhum arquivo persistido contém PII em texto claro.
    anchor_2 = wg_s1.commit_atomic_snapshot(timestamp_unix=1_250)
    assert anchor_2.anchor_seq == 2
    assert anchor_2.prev_anchor_hash == anchor_1.anchor_hash
    for persisted in storage_dir.rglob("*"):
        if persisted.is_file():
            raw = persisted.read_bytes()
            assert b"Maria Silva" not in raw
            assert b"000.111.222-33" not in raw

    # ------------------------------------------------------------------
    # (b) M5: Continuidade entre sessões com token autenticado + integridade de snapshot
    # ------------------------------------------------------------------
    token = wg_s1.issue_continuity_replay_token(
        target_session_id="session-beta",
        now_unix=1_300,
        ttl_secs=120,
    )
    assert isinstance(token, ContinuityReplayToken)
    assert token.anchor_seq == anchor_2.anchor_seq
    assert token.anchor_hash == anchor_2.anchor_hash

    wg_s2 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-beta",
        replay_secret=replay_secret,
    )

    # Rejeições fail-closed de token inválido: sessão errada, MAC adulterado e TTL expirado.
    with pytest.raises(PersistenceContinuityError):
        wg_s2.resume_session_with_replay_token(token, session_id="session-wrong", now_unix=1_310)
    with pytest.raises(PersistenceContinuityError):
        wg_s2.resume_session_with_replay_token(
            replace(token, token_mac="0x" + ("ff" * 32)),
            session_id="session-beta",
            now_unix=1_310,
        )
    with pytest.raises(PersistenceContinuityError):
        wg_s2.resume_session_with_replay_token(token, session_id="session-beta", now_unix=1_500)

    # Retomada válida preserva continuidade determinística do snapshot e dos payloads cifrados.
    resumed_anchor = wg_s2.resume_session_with_replay_token(
        token,
        session_id="session-beta",
        now_unix=1_310,
    )
    assert resumed_anchor == anchor_2
    assert wg_s2.session_id == "session-beta"
    assert wg_s2.read_subject_pii_payload(
        receipt_hash=target_hash,
        subject_id="titular-cpf-00011122233",
    ) == {"nome": "Maria Silva", "cpf": "000.111.222-33"}

    # Reuso do mesmo token (replay) deve falhar em modo fail-closed.
    with pytest.raises(PersistenceContinuityError):
        wg_s2.resume_session_with_replay_token(token, session_id="session-beta", now_unix=1_315)

    # ------------------------------------------------------------------
    # (c) M6 / OD-23: Tombstone LGPD via crypto-shredding + RetractionEvent append-only
    # ------------------------------------------------------------------
    leaves_before = wg_s2.leaf_hashes()
    mmr_root_before = wg_s2.current_mmr_root()
    assert leaves_before == tuple(receipt_hashes)
    assert len(leaves_before) == 3

    # Entradas inválidas ou retroativas devem falhar em modo fail-closed sem alterar o MMR.
    with pytest.raises(PersistenceContinuityError):
        wg_s2.apply_lgpd_tombstone(
            target_record_hash=ZERO_BYTES32_HEX,
            subject_id="titular-cpf-00011122233",
            reason="lgpd art. 18",
            timestamp_unix=2_000,
        )
    with pytest.raises(PersistenceContinuityError):
        wg_s2.apply_lgpd_tombstone(
            target_record_hash=keccak256_hex(b"folha-inexistente"),
            subject_id="titular-cpf-00011122233",
            reason="lgpd art. 18",
            timestamp_unix=2_000,
        )
    with pytest.raises(PersistenceContinuityError):
        wg_s2.apply_lgpd_tombstone(
            target_record_hash=target_hash,
            subject_id="titular-cpf-00011122233",
            reason="   ",
            timestamp_unix=2_000,
        )
    with pytest.raises(PersistenceContinuityError):
        wg_s2.apply_lgpd_tombstone(
            target_record_hash=target_hash,
            subject_id="titular-cpf-00011122233",
            reason="timestamp retroativo",
            timestamp_unix=1_199,
        )
    assert wg_s2.leaf_hashes() == leaves_before
    assert wg_s2.current_mmr_root() == mmr_root_before

    # Aplica tombstone LGPD válido (OD-23 / SS-I16):
    # - destrói a DEK do titular (crypto-shredding);
    # - anexa RetractionEvent canônico sem mutar folhas históricas.
    reason = "LGPD Art. 18 VI: eliminacao solicitada pelo titular"
    tombstone = wg_s2.apply_lgpd_tombstone(
        target_record_hash=target_hash,
        subject_id="titular-cpf-00011122233",
        reason=reason,
        timestamp_unix=2_000,
    )
    assert isinstance(tombstone, LgpdTombstoneRecord)
    assert tombstone.target_record_hash == target_hash
    assert tombstone.target_leaf_index == 1
    assert tombstone.retraction_leaf_index == 3
    assert tombstone.parent_hash == receipt_hashes[2]
    assert tombstone.key_shredded is True
    assert len(tombstone.shredded_key_fingerprint) == 64
    assert tombstone.mmr_root_before == mmr_root_before
    assert tombstone.mmr_root_after != mmr_root_before
    assert bytes.fromhex(tombstone.retraction_payload_hex).startswith(RETRACTION_PAYLOAD_DOMAIN)

    # Folhas históricas permanecem 100% imutáveis e a nova folha é estritamente append-only.
    leaves_after = wg_s2.leaf_hashes()
    assert len(leaves_after) == 4
    assert leaves_after[:3] == leaves_before
    assert leaves_after[3] == tombstone.tombstone_hash
    assert compute_mmr_root(leaves_after[:3]) == mmr_root_before
    assert compute_mmr_root(leaves_after) == tombstone.mmr_root_after
    assert wg_s2.is_retracted(target_hash) is True
    assert wg_s2.is_retracted(receipt_hashes[0]) is False
    assert wg_s2.verify_append_only_consistency(
        previous_leaf_count=3,
        previous_mmr_root=mmr_root_before,
    )
    # Raiz histórica adulterada falha na verificação de consistência append-only.
    assert not wg_s2.verify_append_only_consistency(
        previous_leaf_count=3,
        previous_mmr_root=keccak256_hex(b"raiz-forjada"),
    )

    # Leitura do payload PII após destruição da chave falha em modo fail-closed.
    with pytest.raises(PersistenceContinuityError, match="LGPD_TOMBSTONE_SHREDDED"):
        wg_s2.read_subject_pii_payload(
            receipt_hash=target_hash,
            subject_id="titular-cpf-00011122233",
        )

    # Persistência do tombstone sobrevive a novo snapshot e nova instância (reopen).
    anchor_3 = wg_s2.commit_atomic_snapshot(timestamp_unix=2_050)
    assert anchor_3.anchor_seq == 3
    assert anchor_3.mmr_leaf_count == 4
    assert anchor_3.mmr_root == tombstone.mmr_root_after

    wg_s3 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-gamma",
        replay_secret=replay_secret,
    )
    recovered_3 = wg_s3.recover_from_crash()
    assert recovered_3 == anchor_3
    assert wg_s3.is_retracted(target_hash) is True
    assert wg_s3.verify_append_only_consistency(
        previous_leaf_count=3,
        previous_mmr_root=mmr_root_before,
    )
    with pytest.raises(PersistenceContinuityError, match="LGPD_TOMBSTONE_SHREDDED"):
        wg_s3.read_subject_pii_payload(
            receipt_hash=target_hash,
            subject_id="titular-cpf-00011122233",
        )


def test_poisoned_snapshot_rollback_and_symlink_fail_closed(tmp_path: Path) -> None:
    """Valida mitigações `TM-01`, `TM-02` e `TM-09` (rollback, symlink e checkpoint envenenado)."""
    storage_dir = tmp_path / "wormgraph_hardened"
    _, memory, _ = _seed_anchored_receipts(count=2)

    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-sec",
        replay_secret=b"secret-sec-32-bytes-key-material",
    )
    anchor_1 = wg.commit_atomic_snapshot(timestamp_unix=1_000)
    anchor_1_bytes = (storage_dir / "commit.anchor").read_bytes()
    anchor_2 = wg.commit_atomic_snapshot(timestamp_unix=1_100)
    assert anchor_2.anchor_seq == 2

    # TM-01: Rollback de commit.anchor para versão anterior deve falhar em modo fail-closed.
    (storage_dir / "commit.anchor").write_bytes(anchor_1_bytes)
    with pytest.raises(PersistenceContinuityError, match="ROLLBACK"):
        wg.recover_from_crash()

    # Restaura anchor_2 e envenena state_root (TM-09).
    poisoned = json.loads(
        (storage_dir / "anchor_history.log").read_text(encoding="utf-8").splitlines()[-1]
    )
    poisoned["state_root"] = keccak256_hex(b"state-root-envenenado")
    (storage_dir / "commit.anchor").write_text(json.dumps(poisoned), encoding="utf-8")
    with pytest.raises(PersistenceContinuityError, match="POISONED|HASH_MISMATCH|INTEGRITY"):
        wg.recover_from_crash()

    # TM-02: Substituição de commit.anchor por symlink externo deve falhar em modo fail-closed.
    outside_file = tmp_path / "outside.anchor"
    outside_file.write_bytes(anchor_1_bytes)
    anchor_path = storage_dir / "commit.anchor"
    anchor_path.unlink()
    os.symlink(outside_file, anchor_path)
    with pytest.raises(PersistenceContinuityError, match="SYMLINK"):
        wg.recover_from_crash()
    assert anchor_1.anchor_seq == 1


def test_epoch_drift_shredded_reinsert_and_symlink_storage_dir_fail_closed(tmp_path: Path) -> None:
    """Valida deriva de epoch na retomada (TM-11/TM-14), bloqueio pós-shredding (OD-23) e storage_dir symlink (TM-02)."""
    storage_dir = tmp_path / "wormgraph_extra_guards"
    replay_secret = b"arkhe-softspace2-extra-secret-32"
    sim, memory, receipt_hashes = _seed_anchored_receipts(count=2)

    wg_s1 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-epoch-1",
        replay_secret=replay_secret,
    )
    wg_s1.commit_atomic_snapshot(timestamp_unix=1_000)
    token = wg_s1.issue_continuity_replay_token(
        target_session_id="session-epoch-2",
        now_unix=1_050,
        ttl_secs=120,
    )

    # TM-11/TM-14: deriva de policy_epoch na sessão de destino deve falhar em modo fail-closed.
    drifted_memory = EpisodicMemoryAdapter(
        transport=sim.rpc_transport,
        policy_epoch=8,
        safety_plane_epoch=3,
    )
    wg_drifted = EpisodicMemoryWormGraphAdapter(
        drifted_memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-epoch-2",
        replay_secret=replay_secret,
    )
    with pytest.raises(PersistenceContinuityError, match="EPOCH_DRIFT"):
        wg_drifted.resume_session_with_replay_token(
            token,
            session_id="session-epoch-2",
            now_unix=1_060,
        )

    # OD-23: nova gravação de PII para titular já submetido a crypto-shredding deve falhar em modo fail-closed.
    subject_id = "titular-shred-guard-001"
    wg_s1.store_subject_pii_payload(
        receipt_hash=receipt_hashes[0],
        subject_id=subject_id,
        pii_payload={"nome": "Ana Souza"},
        timestamp_unix=1_100,
    )
    wg_s1.apply_lgpd_tombstone(
        target_record_hash=receipt_hashes[0],
        subject_id=subject_id,
        reason="LGPD Art. 18 VI: eliminacao irreversivel",
        timestamp_unix=1_200,
    )
    with pytest.raises(PersistenceContinuityError, match="LGPD_TOMBSTONE_SHREDDED"):
        wg_s1.store_subject_pii_payload(
            receipt_hash=receipt_hashes[1],
            subject_id=subject_id,
            pii_payload={"nome": "Ana Souza"},
            timestamp_unix=1_250,
        )

    # TM-02: diretório storage_dir apontando para symlink deve falhar em modo fail-closed.
    symlink_dir = tmp_path / "wormgraph_symlink_dir"
    os.symlink(storage_dir, symlink_dir)
    wg_symlink = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=symlink_dir,
        session_id="session-symlink",
        replay_secret=replay_secret,
    )
    with pytest.raises(PersistenceContinuityError, match="SYMLINK"):
        wg_symlink.recover_from_crash()


def test_episodic_canonical_digest_and_replay_mac_enforce_nfc_jcs_fail_closed(
    tmp_path: Path,
) -> None:
    """Teste consumidor adversarial (`F0-I03`): exige `UTF-8 -> NFC -> RFC 8785 JCS` fail-closed.

    Falha imediatamente se normalização NFC, rejeição de `NaN`/`Inf`, rejeição de colisões de
    chaves NFC ou rejeição de tipos não-JSON forem removidas de `_canonical_sha256()` ou
    `_compute_replay_token_mac()`.
    """
    import hashlib
    import hmac
    import unicodedata

    from arkhe_runtime.episodic_memory import _canonical_sha256
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical

    nfc_label = unicodedata.normalize("NFC", "Decisão")
    nfd_label = unicodedata.normalize("NFD", "Decisão")
    assert nfc_label != nfd_label

    # 1. Paridade NFC == NFD em `_canonical_sha256()` e alinhamento exato com `sha256_jcs_canonical`
    tombstone_payload_nfc = {
        "kind": "lgpd_tombstone",
        "label": nfc_label,
        "reason": f"LGPD Art. 18 VI — {nfc_label} do titular",
    }
    tombstone_payload_nfd = {
        "kind": "lgpd_tombstone",
        "label": nfd_label,
        "reason": f"LGPD Art. 18 VI — {nfd_label} do titular",
    }
    assert _canonical_sha256(tombstone_payload_nfc) == _canonical_sha256(tombstone_payload_nfd)
    assert _canonical_sha256(tombstone_payload_nfd) == sha256_jcs_canonical(tombstone_payload_nfc)

    # 2. Paridade NFC == NFD em snapshots atômicos + tombstones LGPD no adaptador consumidor
    replay_secret = b"arkhe-softspace2-f0-i03-secret32"
    _, memory_nfc, hashes_nfc = _seed_anchored_receipts(count=2)
    _, memory_nfd, hashes_nfd = _seed_anchored_receipts(count=2)
    assert hashes_nfc == hashes_nfd

    dir_nfc = tmp_path / "wg_nfc"
    dir_nfd = tmp_path / "wg_nfd"
    wg_nfc = EpisodicMemoryWormGraphAdapter(
        memory_nfc,
        verify=True,
        storage_dir=dir_nfc,
        session_id=f"session-{nfc_label}",
        replay_secret=replay_secret,
    )
    wg_nfd = EpisodicMemoryWormGraphAdapter(
        memory_nfd,
        verify=True,
        storage_dir=dir_nfd,
        session_id=f"session-{nfd_label}",
        replay_secret=replay_secret,
    )

    wg_nfc.apply_lgpd_tombstone(
        target_record_hash=hashes_nfc[0],
        subject_id="titular-f0-i03",
        reason="LGPD Art. 18 VI: eliminacao",
        timestamp_unix=1_500,
    )
    wg_nfd.apply_lgpd_tombstone(
        target_record_hash=hashes_nfd[0],
        subject_id="titular-f0-i03",
        reason="LGPD Art. 18 VI: eliminacao",
        timestamp_unix=1_500,
    )

    anchor_nfc = wg_nfc.commit_atomic_snapshot(timestamp_unix=1_600)
    anchor_nfd = wg_nfd.commit_atomic_snapshot(timestamp_unix=1_600)
    assert anchor_nfc.state_root == anchor_nfd.state_root
    assert anchor_nfc.anchor_hash == anchor_nfd.anchor_hash

    wal_frame_nfc = json.loads((dir_nfc / "wal.log").read_text(encoding="utf-8").splitlines()[-1])
    wal_frame_nfd = json.loads((dir_nfd / "wal.log").read_text(encoding="utf-8").splitlines()[-1])
    assert wal_frame_nfc["frame_sha256"] == wal_frame_nfd["frame_sha256"]

    # 3. Paridade NFC == NFD em `_compute_replay_token_mac()` e alinhamento com `jcs_canonical_bytes`
    token_fields_base = {
        "token_id": "crt-f0-i03-fixed",
        "anchor_seq": anchor_nfc.anchor_seq,
        "anchor_hash": anchor_nfc.anchor_hash,
        "mmr_root": anchor_nfc.mmr_root,
        "state_root": anchor_nfc.state_root,
        "policy_epoch": anchor_nfc.policy_epoch,
        "safety_plane_epoch": anchor_nfc.safety_plane_epoch,
        "issued_at_unix": 1_700,
        "expires_at_unix": 1_820,
    }
    token_fields_nfc = {
        **token_fields_base,
        "source_session_id": f"session-{nfc_label}",
        "target_session_id": f"destino-{nfc_label}",
    }
    token_fields_nfd = {
        **token_fields_base,
        "source_session_id": f"session-{nfd_label}",
        "target_session_id": f"destino-{nfd_label}",
    }
    mac_nfc = wg_nfc._compute_replay_token_mac(token_fields_nfc)
    mac_nfd = wg_nfd._compute_replay_token_mac(token_fields_nfd)
    expected_mac = (
        "0x"
        + hmac.new(
            replay_secret,
            b"ARKHE:SOFTSPACE2:REPLAY_TOKEN:v1:" + jcs_canonical_bytes(token_fields_nfc),
            hashlib.sha256,
        ).hexdigest()
    )
    assert mac_nfc == mac_nfd == expected_mac

    # 4. Rejeição fail-closed de valores não finitos (`NaN`, `+Inf`, `-Inf`)
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:"):
            _canonical_sha256({"metric": bad_value})
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:"):
            wg_nfc._compute_replay_token_mac({**token_fields_nfc, "bad_metric": bad_value})

    # 5. Rejeição fail-closed de colisão de chaves após normalização NFC
    nfc_key = unicodedata.normalize("NFC", "café")
    nfd_key = unicodedata.normalize("NFD", "café")
    assert nfc_key != nfd_key
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:"):
        _canonical_sha256({nfc_key: 1, nfd_key: 2})
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:"):
        wg_nfc._compute_replay_token_mac({**token_fields_nfc, nfc_key: 1, nfd_key: 2})

    # 6. Rejeição fail-closed de objetos não-JSON (sem fallback implícito `default=str`)
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:"):
        _canonical_sha256({"unsupported": object()})


def test_missing_step_zero_trajectory_state_fails_closed() -> None:
    """Teste negativo: omitir o passo 0 (`step_index=1`) falha fechado com `missing_trajectory_state`."""
    sim = LocalActionGateSimulator()
    client = ActionGateClient(executor=sim.execute)
    assert client.enforce_trajectory_safety is True

    receipt = client.execute_action(
        action="ACTION_1",
        goal="CONTINUITY_TEST",
        anchor="NOMINAL_ACTIVE",
        telemetry={
            "cpu_usage": 35.0,
            "network_latency": 25.0,
            "active_connections": 150.0,
            "memory_usage": 45.0,
        },
        step_index=1,
    )

    assert receipt.approved is False
    assert receipt.trajectory_verdict == "HOLD"
    assert receipt.trajectory_triggered_rule == "missing_trajectory_state"
    assert receipt.trajectory_offending_step_index == 1


def _make_nested_dict(depth: int) -> dict:
    current: dict = {"leaf": "ok"}
    for _ in range(depth):
        current = {"nested": current}
    return current


def test_working_memory_asm_cross_instance_handoff_validates_self_reference_envelope_and_rolls_back() -> (
    None
):
    """Guardrail 1: falha se `SelfReferenceEnvelope` ou rollback determinístico em `AutonomousStateManager` for removido."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import (
        CrossInstanceContinuityProtocol,
        SelfReferenceContinuityError,
        WorkingMemorySnapshot,
    )
    from arkhe_runtime.metacognition import (
        MAX_SELF_REFERENCE_DEPTH,
        SelfReferenceEnvelope,
        VerificationOutcome,
    )

    asm_a = AutonomousStateManager(max_active_slots=3)
    assert isinstance(asm_a, CrossInstanceContinuityProtocol)

    asm_a.retain_with_uncertainty(
        "slot-root",
        "digest-contexto-inicial-instancia-a",
        uncertainty=0.2,
        relevance_score=0.8,
        provenance_refs=("instance-alpha:step:0",),
    )
    asm_a.retain_with_uncertainty(
        "slot-uncertain",
        "digest-hipotese-incerta",
        uncertainty=0.75,
        relevance_score=0.6,
        provenance_refs=("slot:slot-root",),
    )

    snap_a = asm_a.export_snapshot(
        instance_id="instance-alpha",
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        metadata={"phase": "handoff-1", "tags": ["a", "b"]},
    )
    assert isinstance(snap_a, WorkingMemorySnapshot)
    assert snap_a.self_reference.recursion_depth == 0
    assert snap_a.self_reference.non_predatory_verdict is VerificationOutcome.PASS
    assert len(snap_a.self_reference.lineage_hashes) == 1

    # Handoff cross-instância válido: instance-alpha -> instance-beta
    asm_b = AutonomousStateManager(max_active_slots=3)
    restored_b = asm_b.restore_snapshot(
        snap_a.to_dict(),
        target_instance_id="instance-beta",
        expected_lineage_prefix=snap_a.self_reference.lineage_hashes,
    )
    assert restored_b.snapshot_digest == snap_a.snapshot_digest
    assert asm_b.get_slot("slot-root") is not None
    assert asm_b.get_slot("slot-uncertain") is not None

    asm_b.retain_with_uncertainty(
        "slot-beta",
        "digest-continuacao-instancia-b",
        uncertainty=0.15,
        relevance_score=0.9,
        provenance_refs=("slot:slot-uncertain",),
    )
    snap_b = asm_b.export_snapshot(
        instance_id="instance-beta",
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    assert snap_b.self_reference.recursion_depth == 1
    assert len(snap_b.self_reference.lineage_hashes) == 2

    # Ciclo cross-instância: retornar snap_b para instance-alpha (já presente na linhagem) falha fechado e faz rollback.
    slots_before_a = tuple(s.slot_id for s in asm_a.active_slots())
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_CROSS_INSTANCE_CYCLE"):
        asm_a.restore_snapshot(snap_b, target_instance_id="instance-alpha")
    assert tuple(s.slot_id for s in asm_a.active_slots()) == slots_before_a
    assert asm_a.get_slot("slot-beta") is None

    # Excesso de profundidade (> MAX_SELF_REFERENCE_DEPTH) falha fechado.
    too_deep_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH + 1,
        lineage_hashes=tuple(
            f"inst-hop-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH + 1)
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=snap_b.self_reference.constitutional_receipt_digest,
        constitution_sha256=snap_b.self_reference.constitution_sha256,
        target_scope=snap_b.self_reference.target_scope,
    )
    with pytest.raises(SelfReferenceContinuityError, match="self_reference_depth_exceeded"):
        asm_b.export_snapshot(instance_id="instance-beta", self_reference=too_deep_env)

    # Ciclo ou ponto fixo degenerado no envelope falha fechado.
    cyclic_env = SelfReferenceEnvelope(
        recursion_depth=3,
        lineage_hashes=(
            f"inst-a:0x{'a' * 64}",
            f"inst-b:0x{'b' * 64}",
            f"inst-a:0x{'a' * 64}",
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=snap_b.self_reference.constitutional_receipt_digest,
        constitution_sha256=snap_b.self_reference.constitution_sha256,
        target_scope=snap_b.self_reference.target_scope,
    )
    with pytest.raises(SelfReferenceContinuityError, match="self_reference_lineage_cycle"):
        asm_b.export_snapshot(instance_id="instance-beta", self_reference=cyclic_env)

    # phi_c fora de Gap-1 / não-finito ou efeito predatório/reservado falham fechado.
    for bad_phi_c, bad_effect in (
        (0.577350, "prepare_evidence_bundle"),
        (0.999901, "prepare_evidence_bundle"),
        (float("nan"), "prepare_evidence_bundle"),
        (0.85, "rotate_master_key"),
        (0.85, ""),
    ):
        bad_env = SelfReferenceEnvelope(
            recursion_depth=1,
            lineage_hashes=(f"inst-root:0x{'1' * 64}",),
            phi_c=bad_phi_c,
            declared_effect=bad_effect,
            constitutional_receipt_digest=snap_b.self_reference.constitutional_receipt_digest,
            constitution_sha256=snap_b.self_reference.constitution_sha256,
            target_scope=snap_b.self_reference.target_scope,
        )
        with pytest.raises(SelfReferenceContinuityError):
            asm_b.export_snapshot(instance_id="instance-beta", self_reference=bad_env)

    # Envelope malformado/corrompido ou digest adulterado na restauração aciona rollback determinístico.
    asm_c = AutonomousStateManager(max_active_slots=3)
    asm_c.retain_with_uncertainty(
        "slot-local-safe",
        "digest-estado-saudavel",
        uncertainty=0.1,
        relevance_score=0.7,
        provenance_refs=("instance-gamma:step:0",),
    )
    corrupted_dict = snap_b.to_dict()
    corrupted_dict["self_reference"] = {"recursion_depth": 1}
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_MALFORMED_ENVELOPE"):
        asm_c.restore_snapshot(corrupted_dict, target_instance_id="instance-gamma")
    assert asm_c.get_slot("slot-local-safe") is not None
    assert asm_c.get_slot("slot-beta") is None

    tampered_dict = snap_b.to_dict()
    tampered_dict["metadata"] = {"tampered": True}
    with pytest.raises(
        SelfReferenceContinuityError, match="SELF_REFERENCE_SNAPSHOT_DIGEST_MISMATCH"
    ):
        asm_c.restore_snapshot(tampered_dict, target_instance_id="instance-gamma")
    assert asm_c.get_slot("slot-local-safe") is not None
    assert asm_c.get_slot("slot-beta") is None


def test_working_memory_asm_rejects_depth_exceeding_max_state_depth_and_cyclic_state_fail_closed() -> (
    None
):
    """Guardrail 1: falha se a guarda `MAX_STATE_DEPTH` / anti-ciclo for removida de `AutonomousStateManager`."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import MAX_STATE_DEPTH

    asm = AutonomousStateManager(max_active_slots=4)
    asm.retain_with_uncertainty(
        "slot-ok",
        "digest-estado-estavel",
        uncertainty=0.2,
        relevance_score=0.7,
        provenance_refs=("inst-clean:step:0",),
    )

    # 1. Profundidade > MAX_STATE_DEPTH (65 e 1500) bloqueada sem RecursionError na exportação.
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        asm.export_snapshot(
            instance_id="inst-deep",
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            metadata=_make_nested_dict(MAX_STATE_DEPTH + 1),
        )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        asm.export_snapshot(
            instance_id="inst-deep-1500",
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            metadata=_make_nested_dict(1500),
        )

    # 2. Referência cíclica em metadata bloqueada fail-closed na exportação e na restauração.
    cyclic_meta: dict = {"step": 1}
    cyclic_meta["self"] = cyclic_meta
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_CYCLE"):
        asm.export_snapshot(
            instance_id="inst-cycle",
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            metadata=cyclic_meta,
        )

    valid_snap = asm.export_snapshot(
        instance_id="inst-clean",
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    cyclic_snap_dict = valid_snap.to_dict()
    cyclic_snap_dict["metadata"] = cyclic_meta
    target_asm = AutonomousStateManager(max_active_slots=4)
    target_asm.retain_with_uncertainty(
        "slot-target",
        "digest-preservado",
        uncertainty=0.2,
        relevance_score=0.6,
        provenance_refs=("inst-target:step:0",),
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_CYCLE"):
        target_asm.restore_snapshot(cyclic_snap_dict, target_instance_id="inst-target")
    assert target_asm.get_slot("slot-target") is not None
    assert target_asm.get_slot("slot-ok") is None

    # 3. Sinal cíclico ou profundo (> MAX_STATE_DEPTH) bloqueado em evaluate_cycle.
    cyclic_signal: dict = {
        "slot_id": "slot-cyclic",
        "uncertainty": 0.2,
        "relevance_score": 0.5,
    }
    cyclic_signal["loop"] = cyclic_signal
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_CYCLE"):
        target_asm.evaluate_cycle([cyclic_signal], mutate=True)
    assert len(target_asm.active_slots()) == 1

    # 4. Ciclo causal entre slots em snapshot forjado é bloqueado com rollback determinístico.
    bad_causal_dict = valid_snap.to_dict()
    bad_causal_dict["slots"][0]["provenance_refs"] = ["slot-ok"]
    bad_causal_dict["snapshot_digest"] = AutonomousStateManager._compute_snapshot_digest(
        schema_version=bad_causal_dict["schema_version"],
        instance_id=bad_causal_dict["instance_id"],
        max_active_slots=bad_causal_dict["max_active_slots"],
        uncertainty_retention_threshold=bad_causal_dict["uncertainty_retention_threshold"],
        backprop_decay=bad_causal_dict["backprop_decay"],
        act_seq=bad_causal_dict["act_seq"],
        cycle_seq=bad_causal_dict["cycle_seq"],
        insertion_order=bad_causal_dict["insertion_order"],
        slots=bad_causal_dict["slots"],
        candidate_acts=bad_causal_dict["candidate_acts"],
        self_reference_serialized=bad_causal_dict["self_reference"],
        metadata=bad_causal_dict["metadata"],
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_CAUSAL_CYCLE"):
        target_asm.restore_snapshot(bad_causal_dict, target_instance_id="inst-target")
    assert target_asm.get_slot("slot-target") is not None
    assert target_asm.get_slot("slot-ok") is None


def test_softspace2_snapshot_and_replay_token_enforce_self_reference_envelope_and_block_cycles(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se `Softspace²` (`EpisodicMemoryWormGraphAdapter`) deixar de validar `SelfReferenceEnvelope`."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import (
        MAX_SELF_REFERENCE_DEPTH,
        MAX_STATE_DEPTH,
        SelfReferenceEnvelope,
    )

    storage_dir = tmp_path / "softspace2_self_ref"
    replay_secret = b"arkhe-softspace2-selfref-key-32b"
    _, memory, receipt_hashes = _seed_anchored_receipts(count=2)

    wg_s1 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-1",
        replay_secret=replay_secret,
    )
    wm_s1 = AutonomousStateManager(max_active_slots=4)
    wm_s1.retain_with_uncertainty(
        "wm-slot-1",
        "digest-mem-sessao-1",
        uncertainty=0.2,
        relevance_score=0.8,
        provenance_refs=("session-1:step:0",),
    )

    # Snapshot com envelope inválido falha fechado ANTES de gravar WAL ou âncora.
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    valid_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:softspace2",
    )
    bad_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH + 1,
        lineage_hashes=tuple(
            f"inst-h-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH + 1)
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=valid_receipt.receipt_digest,
        constitution_sha256=valid_receipt.constitution_sha256,
        target_scope=valid_receipt.target_scope,
    )
    with pytest.raises(SelfReferenceContinuityError, match="self_reference_depth_exceeded"):
        wg_s1.commit_atomic_snapshot(timestamp_unix=1_000, self_reference=bad_env)
    assert not (storage_dir / "commit.anchor").exists()

    # Snapshot válido com working_memory acoplada vincula SelfReferenceEnvelope na âncora e no WAL.
    anchor_1 = wg_s1.commit_atomic_snapshot(
        timestamp_unix=1_000,
        working_memory=wm_s1,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    assert anchor_1.self_reference is not None
    assert anchor_1.self_reference["recursion_depth"] == 0
    assert anchor_1.self_reference["phi_c"] == 0.85
    assert anchor_1.self_reference["declared_effect"] == "prepare_evidence_bundle"
    assert "non_predatory_verdict" not in anchor_1.self_reference

    # Token de continuidade avança recursion_depth automaticamente e vincula ao MAC.
    token_1_to_2 = wg_s1.issue_continuity_replay_token(
        target_session_id="session-2",
        now_unix=1_050,
        ttl_secs=120,
    )
    assert token_1_to_2.self_reference is not None
    assert token_1_to_2.self_reference["recursion_depth"] == 1
    assert f"session-1:{anchor_1.anchor_hash}" in token_1_to_2.self_reference["lineage_hashes"]

    # Adulteração do envelope no token invalida o MAC em modo fail-closed.
    wg_s2 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-2",
        replay_secret=replay_secret,
    )
    tampered_token = replace(
        token_1_to_2,
        self_reference={
            **token_1_to_2.self_reference,
            "recursion_depth": 0,
        },
    )
    with pytest.raises(PersistenceContinuityError, match="REPLAY_TOKEN_MAC_INVALID"):
        wg_s2.resume_session_with_replay_token(
            tampered_token,
            session_id="session-2",
            now_unix=1_060,
        )

    # Retomada válida na sessão 2 preserva continuidade.
    resumed = wg_s2.resume_session_with_replay_token(
        token_1_to_2,
        session_id="session-2",
        now_unix=1_060,
    )
    assert resumed == anchor_1

    # Tentativa de retomada com ciclo cross-instância (âncora já visitada na linhagem de wg_s2) falha fechado.
    token_cycle = wg_s1.issue_continuity_replay_token(
        target_session_id="session-2",
        now_unix=1_070,
        ttl_secs=120,
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_CROSS_INSTANCE_CYCLE"):
        wg_s2.resume_session_with_replay_token(
            token_cycle,
            session_id="session-2",
            now_unix=1_075,
        )

    # Emissão de token no limite máximo (recursion_depth == MAX_SELF_REFERENCE_DEPTH) bloqueia próximo salto.
    assert wg_s2._last_self_reference is not None
    base_lineage = wg_s2._last_self_reference.lineage_hashes
    extra_hops = tuple(
        f"inst-lim-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH - len(base_lineage))
    )
    at_limit_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH,
        lineage_hashes=(*base_lineage, *extra_hops),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=valid_receipt.receipt_digest,
        constitution_sha256=valid_receipt.constitution_sha256,
        target_scope=valid_receipt.target_scope,
    )
    wg_s2.commit_atomic_snapshot(timestamp_unix=1_100, self_reference=at_limit_env)
    with pytest.raises(SelfReferenceContinuityError, match="self_reference_depth_exceeded"):
        wg_s2.issue_continuity_replay_token(
            target_session_id="session-3",
            now_unix=1_110,
            ttl_secs=120,
        )

    # Payload PII cíclico ou com profundidade > MAX_STATE_DEPTH falha fechado antes da cifra.
    cyclic_pii: dict = {"nome": "Teste"}
    cyclic_pii["self"] = cyclic_pii
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_CYCLE"):
        wg_s2.store_subject_pii_payload(
            receipt_hash=receipt_hashes[0],
            subject_id="titular-ciclo",
            pii_payload=cyclic_pii,
            timestamp_unix=1_200,
        )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        wg_s2.store_subject_pii_payload(
            receipt_hash=receipt_hashes[0],
            subject_id="titular-profundo",
            pii_payload=_make_nested_dict(MAX_STATE_DEPTH + 1),
            timestamp_unix=1_201,
        )


def test_softspace2_recovery_rejects_corrupted_envelope_and_deep_nesting_above_max_state_depth(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se `recover_from_crash()` aceitar envelope corrompido ou JSON > `MAX_STATE_DEPTH`."""
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import (
        MAX_STATE_DEPTH,
        SelfReferenceEnvelope,
    )

    storage_dir = tmp_path / "softspace2_corrupt_recovery"
    replay_secret = b"arkhe-softspace2-corrupt-key-32b"
    _, memory, _ = _seed_anchored_receipts(count=2)

    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-rec",
        replay_secret=replay_secret,
    )
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    root_receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:softspace2_recovery",
    )
    root_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"session-rec:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=root_receipt.receipt_digest,
        constitution_sha256=root_receipt.constitution_sha256,
        target_scope=root_receipt.target_scope,
    )
    anchor_good = wg.commit_atomic_snapshot(timestamp_unix=2_000, self_reference=root_env)
    good_anchor_bytes = (storage_dir / "commit.anchor").read_bytes()

    # 1. Envelope corrompido em commit.anchor (efeito reservado/predatório) falha fechado e preserva estado em memória.
    corrupt_anchor = json.loads(good_anchor_bytes.decode("utf-8"))
    corrupt_anchor["self_reference"]["declared_effect"] = "rotate_master_key"
    (storage_dir / "commit.anchor").write_text(json.dumps(corrupt_anchor), encoding="utf-8")
    with pytest.raises(SelfReferenceContinuityError, match="self_reference_predatory_verdict"):
        wg.recover_from_crash()
    assert wg._last_anchor == anchor_good

    # 2. JSON aninhado além de MAX_STATE_DEPTH em commit.anchor falha fechado sem RecursionError.
    (storage_dir / "commit.anchor").write_text(
        json.dumps(_make_nested_dict(MAX_STATE_DEPTH + 5)),
        encoding="utf-8",
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        wg.recover_from_crash()
    assert wg._last_anchor == anchor_good

    # 3. Restaura commit.anchor válido e injeta JSON > MAX_STATE_DEPTH em pii_vault.json -> falha fechado com rollback.
    (storage_dir / "commit.anchor").write_bytes(good_anchor_bytes)
    (storage_dir / "pii_vault.json").write_text(
        json.dumps(_make_nested_dict(MAX_STATE_DEPTH + 2)),
        encoding="utf-8",
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        wg.recover_from_crash()
    assert wg._last_anchor == anchor_good


def test_belief_state_retraction_tombstone_blocks_stale_premise_and_preserves_mmr(
    tmp_path: Path,
) -> None:
    """F2/M1: retração via tombstone LGPD bloqueia premissa obsoleta em `M2` (`INT-03`)
    e preserva integralmente a imutabilidade append-only das folhas e provas do MMR
    sem depender de `orchestrator` / `numpy` (TCB mínimo `SS-I19`).
    """
    from arkhe_runtime.autonomous_state_management import (
        BeliefKind,
        BeliefRecord,
        BeliefStateError,
        InMemoryBeliefStateStore,
    )

    storage_dir = tmp_path / "belief_tombstone_mmr"
    replay_secret = b"arkhe-f2-m1-belief-tombstone-32b"
    _, memory, receipt_hashes = _seed_anchored_receipts(count=3)
    target_hash = receipt_hashes[1]

    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-belief-tombstone",
        replay_secret=replay_secret,
    )
    wg.commit_atomic_snapshot(timestamp_unix=1_000)
    wg.store_subject_pii_payload(
        receipt_hash=target_hash,
        subject_id="titular-belief-001",
        pii_payload={"consentimento": "ativo", "documento": "doc-123"},
        timestamp_unix=1_100,
    )

    leaves_before = wg.leaf_hashes()
    mmr_root_before = wg.current_mmr_root()
    assert len(leaves_before) == 3

    store = InMemoryBeliefStateStore(mmr_root=mmr_root_before)
    store.assert_belief(
        BeliefRecord(
            belief_id="fact-consentimento-ativo",
            kind=BeliefKind.VERIFIED_FACT,
            content_digest=keccak256_hex(b"consentimento-titular-belief-001"),
            provenance_refs=(target_hash,),
            epistemic_uncertainty_bps=120,
            aleatoric_uncertainty_bps=80,
        )
    )
    store.assert_belief(
        BeliefRecord(
            belief_id="fact-estavel",
            kind=BeliefKind.VERIFIED_FACT,
            content_digest=keccak256_hex(b"fato-estavel-nao-retratado"),
            provenance_refs=(receipt_hashes[0],),
            epistemic_uncertainty_bps=50,
            aleatoric_uncertainty_bps=25,
        )
    )

    # Antes da retração, ambas as premissas são admissíveis em M2 (INT-03).
    snap_before = store.snapshot()
    snap_before.verify_canonical_integrity()
    assert snap_before.mmr_root == mmr_root_before
    assert snap_before.is_admissible_fact_premise("fact-consentimento-ativo") is True
    assert snap_before.is_admissible_fact_premise("fact-estavel") is True
    snap_before.validate_verified_fact_premises(("fact-consentimento-ativo", "fact-estavel"))

    # Aplica tombstone LGPD append-only no WormGraph e vincula ao BeliefStateStore.
    tombstone = wg.apply_lgpd_tombstone(
        target_record_hash=target_hash,
        subject_id="titular-belief-001",
        reason="LGPD Art. 18 VI: revogação de consentimento",
        timestamp_unix=2_000,
    )
    retracted = store.retract_belief_with_lgpd_tombstone(
        belief_id="fact-consentimento-ativo",
        tombstone=tombstone,
    )
    assert retracted.is_tombstoned is True
    assert retracted.tombstone_ref == tombstone.tombstone_hash
    assert retracted.is_admissible_verified_fact_premise is False

    # Folhas históricas do MMR permanecem intactas e a prova de consistência append-only passa.
    leaves_after = wg.leaf_hashes()
    assert len(leaves_after) == 4
    assert leaves_after[:3] == leaves_before
    assert leaves_after[3] == tombstone.tombstone_hash
    assert compute_mmr_root(leaves_after[:3]) == mmr_root_before
    assert compute_mmr_root(leaves_after) == tombstone.mmr_root_after
    assert wg.verify_append_only_consistency(
        previous_leaf_count=3,
        previous_mmr_root=mmr_root_before,
    )

    # Snapshot pós-retração inclui mmr_root atualizado, bloqueia premissa retratada e mantém fato ativo.
    snap_after = store.snapshot()
    snap_after.verify_canonical_integrity()
    assert snap_after.mmr_root == tombstone.mmr_root_after
    assert snap_after.is_admissible_fact_premise("fact-consentimento-ativo") is False
    assert snap_after.is_admissible_fact_premise("fact-estavel") is True
    assert [r.belief_id for r in snap_after.verified_facts()] == ["fact-estavel"]

    with pytest.raises(BeliefStateError, match="retratada"):
        snap_after.validate_verified_fact_premises(("fact-consentimento-ativo",))

    # Premissa não retratada continua admissível em M2.
    snap_after.validate_verified_fact_premises(("fact-estavel",))


def test_deserialize_self_reference_rejects_unknown_keys() -> None:
    """Guardrail 1: falha se `deserialize_self_reference_envelope` aceitar chaves desconhecidas ou recibo inválido."""
    from arkhe_runtime.episodic_memory import (
        ALLOWED_SELF_REFERENCE_KEYS,
        SelfReferenceContinuityError,
        deserialize_self_reference_envelope,
        serialize_self_reference_envelope,
    )
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    assert ALLOWED_SELF_REFERENCE_KEYS == frozenset(
        {
            "recursion_depth",
            "lineage_hashes",
            "phi_c",
            "declared_effect",
            "constitutional_receipt_digest",
            "constitution_sha256",
            "target_scope",
        }
    )

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="simulate",
    )
    assert receipt.is_valid_pass is True

    valid_payload = {
        "recursion_depth": 1,
        "lineage_hashes": [f"inst-closed-schema:0x{'1' * 64}"],
        "phi_c": 0.85,
        "declared_effect": "simulate",
        "constitutional_receipt_digest": receipt.receipt_digest,
        "constitution_sha256": receipt.constitution_sha256,
        "target_scope": receipt.target_scope,
    }
    assert set(valid_payload.keys()) == set(ALLOWED_SELF_REFERENCE_KEYS)

    # Payload canônico fechado é aceito e preserva round-trip exato.
    parsed = deserialize_self_reference_envelope(valid_payload)
    assert parsed.recursion_depth == 1
    assert parsed.phi_c == 0.85
    assert parsed.declared_effect == "simulate"
    assert parsed.constitutional_receipt_digest == receipt.receipt_digest
    assert parsed.constitution_sha256 == receipt.constitution_sha256
    assert parsed.target_scope == receipt.target_scope
    assert serialize_self_reference_envelope(parsed) == valid_payload

    # Chave desconhecida/extra é rejeitada fail-closed.
    payload_with_extra = {**valid_payload, "injected_bypass": True}
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_UNKNOWN_KEYS",
    ):
        deserialize_self_reference_envelope(payload_with_extra)

    # Campo legado auto-atestado `non_predatory_verdict` também deve ser rejeitado como chave desconhecida.
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_UNKNOWN_KEYS",
    ):
        deserialize_self_reference_envelope({**valid_payload, "non_predatory_verdict": "pass"})

    # Ausência de constitutional_receipt_digest é rejeitada fail-closed.
    payload_missing_digest = {
        k: v for k, v in valid_payload.items() if k != "constitutional_receipt_digest"
    }
    with pytest.raises(SelfReferenceContinuityError, match="missing_keys"):
        deserialize_self_reference_envelope(payload_missing_digest)

    # Digest forjado (nunca emitido por operational_governance) é rejeitado fail-closed.
    payload_forged = {**valid_payload, "constitutional_receipt_digest": "sha256:" + "f" * 64}
    with pytest.raises(
        SelfReferenceContinuityError,
        match="self_reference_invalid_constitutional_receipt",
    ):
        deserialize_self_reference_envelope(payload_forged)


def test_episodic_disk_json_and_pii_enforce_f01_strict_loads_and_jcs(tmp_path: Path) -> None:
    """Guardrail #1 (`F0-I03`): falha se qualquer leitura ou escrita JSON/PII em disco voltar ao modo permissivo.

    Verifica:
    1. `_loads_json_bounded` rejeita fail-closed chaves duplicadas, colisões NFC, `NaN`/`Infinity` e UTF-8 inválido,
       mantendo conversão de `RecursionError` em `SelfReferenceContinuityError`.
    2. Leitura de `commit.anchor`, `wal.log`, `anchor_history.log` e `pii_vault.json` rejeita payloads não-F0.1.
    3. Decriptação de envelope PII (`read_subject_pii_payload`) rejeita chaves duplicadas, colisões NFC,
       constantes não finitas e JSON não-objeto.
    4. Escrita em `_atomic_write_json`, `wal.log`, `commit.anchor`/histórico e plaintext PII
       emite bytes canônicos `UTF-8 -> NFC -> RFC 8785 JCS` e rejeita `NaN`/`Infinity`/colisão NFC.
    """
    from arkhe_runtime.episodic_memory import (
        SelfReferenceContinuityError,
        _loads_json_bounded,
    )
    from arkhe_runtime.experiment_contract import (
        ExperimentContractError,
        jcs_canonical_bytes,
        strict_json_loads,
    )

    # ------------------------------------------------------------------
    # 1. `_loads_json_bounded` direto (str e bytes)
    # ------------------------------------------------------------------
    for raw_dup in ('{"k": 1, "k": 2}', b'{"k": 1, "k": 2}'):
        with pytest.raises(ExperimentContractError) as exc_info:
            _loads_json_bounded(raw_dup, context="test_dup")
        assert exc_info.value.reason == "jcs_duplicate_key"

    for raw_nfc in ('{"e\\u0301": 1, "\\u00e9": 2}', '{"e\u0301": 1, "\u00e9": 2}'.encode()):
        with pytest.raises(ExperimentContractError) as exc_info:
            _loads_json_bounded(raw_nfc, context="test_nfc")
        assert exc_info.value.reason == "jcs_nfc_key_collision"

    for raw_non_finite in ('{"x": NaN}', '{"x": Infinity}', b'{"x": -Infinity}'):
        with pytest.raises(ExperimentContractError) as exc_info:
            _loads_json_bounded(raw_non_finite, context="test_non_finite")
        assert exc_info.value.reason == "invalid_jcs_non_finite_number"

    with pytest.raises(ExperimentContractError) as exc_info:
        _loads_json_bounded(b"\xff\xfe", context="test_bad_utf8")
    assert exc_info.value.reason == "invalid_jcs_utf8_string"

    # Continua convertendo RecursionError em SelfReferenceContinuityError.
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_STATE_DEPTH_EXCEEDED"):
        _loads_json_bounded(("[" * 1500) + ("]" * 1500), context="unit_f01_recursion")

    # ------------------------------------------------------------------
    # 2. Setup de storage real e validação dos 4 caminhos de escrita JCS/NFC
    # ------------------------------------------------------------------
    storage_dir = tmp_path / "f01_disk_state"
    replay_secret = b"arkhe-f01-strict-json-secret-32b"
    _sim, memory, receipt_hashes = _seed_anchored_receipts(count=2)
    target_hash = receipt_hashes[0]
    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="sessa\u0303o-f01",  # NFD proposital para exigir normalização NFC + JCS
        replay_secret=replay_secret,
    )

    # (4a) `_atomic_write_json` rejeita NaN, Infinity e colisão NFC e emite JCS/NFC canônico.
    for bad_payload in (
        {"v": float("nan")},
        {"v": float("inf")},
        {"v": float("-inf")},
        {"e\u0301": 1, "\u00e9": 2},
    ):
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:CANONICAL_JCS_REJECTED"):
            wg._atomic_write_json("probe_bad.json", bad_payload)

    nfd_probe = {"ro\u0301tulo": "Cafe\u0301", "valor": 1.0}
    wg._atomic_write_json("probe_jcs.json", nfd_probe)
    probe_bytes = (storage_dir / "probe_jcs.json").read_bytes()
    assert probe_bytes == jcs_canonical_bytes(nfd_probe)
    assert "Café".encode() in probe_bytes
    assert b'"valor":1' in probe_bytes
    assert b"\\u00e9" not in probe_bytes

    # (4d) `store_subject_pii_payload` rejeita NaN, Infinity e colisão NFC e cifra plaintext JCS/NFC.
    for bad_pii in (
        {"score": float("nan")},
        {"score": float("inf")},
        {"score": float("-inf")},
        {"e\u0301": 1, "\u00e9": 2},
    ):
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:CANONICAL_JCS_REJECTED"):
            wg.store_subject_pii_payload(
                receipt_hash=target_hash,
                subject_id="titular-f01",
                pii_payload=bad_pii,
                timestamp_unix=1_000,
            )
    assert target_hash not in wg._pii_envelopes

    nfd_pii = {"nome": "Jose\u0301", "e\u0301": "ok"}
    wg.store_subject_pii_payload(
        receipt_hash=target_hash,
        subject_id="titular-f01",
        pii_payload=nfd_pii,
        timestamp_unix=1_000,
    )
    # Decripta diretamente o ciphertext persistido para provar serialização JCS/NFC do plaintext PII.
    subject_id_hash = wg._hash_subject_id("titular-f01")
    dek = bytes(wg._subject_keys[subject_id_hash])
    envelope = wg._pii_envelopes[target_hash]
    aesgcm = wg._get_aesgcm_cls()(dek)
    aad = f"{target_hash}|{subject_id_hash}".encode()
    raw_plaintext = aesgcm.decrypt(
        bytes.fromhex(str(envelope["nonce_hex"])),
        bytes.fromhex(str(envelope["ciphertext_hex"])),
        aad,
    )
    assert raw_plaintext == jcs_canonical_bytes(nfd_pii)
    assert "José".encode() in raw_plaintext
    assert b"\\u00e9" not in raw_plaintext

    # (4b & 4c) Commit grava `wal.log`, `commit.anchor` e `anchor_history.log` em JCS/NFC canônico.
    wg.commit_atomic_snapshot(timestamp_unix=1_050)

    anchor_path = storage_dir / "commit.anchor"
    history_path = storage_dir / "anchor_history.log"
    wal_path = storage_dir / "wal.log"
    vault_path = storage_dir / "pii_vault.json"

    anchor_bytes = anchor_path.read_bytes()
    assert anchor_bytes == jcs_canonical_bytes(strict_json_loads(anchor_bytes.decode("utf-8")))
    assert "sessão-f01".encode() in anchor_bytes
    assert b"\\u00e3" not in anchor_bytes

    history_line_bytes = history_path.read_bytes().splitlines()[-1]
    assert history_line_bytes == anchor_bytes

    wal_line_bytes = wal_path.read_bytes().splitlines()[-1]
    assert wal_line_bytes == jcs_canonical_bytes(strict_json_loads(wal_line_bytes.decode("utf-8")))
    assert "sessão-f01".encode() in wal_line_bytes
    assert b"\\u00e3" not in wal_line_bytes

    # ------------------------------------------------------------------
    # 3. Leitura em disco (`commit.anchor`, `wal.log`, `anchor_history.log`, `pii_vault.json`) rejeita não-F0.1
    # ------------------------------------------------------------------
    orig_anchor = anchor_path.read_bytes()
    orig_wal = wal_path.read_bytes()
    orig_history = history_path.read_bytes()
    orig_vault = vault_path.read_bytes()

    malformed_samples = (
        b'{"k":1,"k":2}',
        b'{"e\\u0301":1,"\\u00e9":2}',
        b'{"x":NaN}',
        b'{"x":Infinity}',
    )

    for sample in malformed_samples:
        anchor_path.write_bytes(sample)
        with pytest.raises(PersistenceContinuityError, match="POISONED_SNAPSHOT:INVALID_JSON"):
            wg.recover_from_crash()
    anchor_path.write_bytes(orig_anchor)

    for sample in malformed_samples:
        wal_path.write_bytes(sample + b"\n")
        with pytest.raises(PersistenceContinuityError, match="WAL_CORRUPTION:COMMITTED_FRAME_TORN"):
            wg.recover_from_crash()
    wal_path.write_bytes(orig_wal)

    for sample in malformed_samples:
        history_path.write_bytes(sample + b"\n")
        with pytest.raises(PersistenceContinuityError, match="HISTORY_CORRUPTION"):
            wg.recover_from_crash()
    history_path.write_bytes(orig_history)

    for sample in malformed_samples:
        vault_path.write_bytes(sample)
        with pytest.raises(PersistenceContinuityError, match="VAULT_CORRUPTION"):
            wg.recover_from_crash()
    vault_path.write_bytes(orig_vault)

    # Recovery volta a passar após restaurar os artefatos válidos.
    recovered = wg.recover_from_crash()
    assert recovered is not None
    assert recovered.session_id == "sess\u00e3o-f01"

    # ------------------------------------------------------------------
    # 4. Decriptação PII (`read_subject_pii_payload`) rejeita payloads não-F0.1 e não-dict
    # ------------------------------------------------------------------
    for crafted_plaintext in (
        b'{"k":1,"k":2}',
        '{"e\u0301":1,"\u00e9":2}'.encode(),
        b'{"x":NaN}',
        b'{"x":Infinity}',
        b'["not","a","dict"]',
    ):
        nonce = b"\x01" * 12
        ct = aesgcm.encrypt(nonce, crafted_plaintext, aad)
        wg._pii_envelopes[target_hash]["nonce_hex"] = nonce.hex()
        wg._pii_envelopes[target_hash]["ciphertext_hex"] = ct.hex()
        with pytest.raises(PersistenceContinuityError, match="PII_PAYLOAD_"):
            wg.read_subject_pii_payload(receipt_hash=target_hash, subject_id="titular-f01")


def test_episodic_json_loads_and_dumps_reject_non_finite_constants_fail_closed(
    tmp_path: Path,
) -> None:
    """Rejeita `NaN`, `Infinity` e `-Infinity` em `_loads_json_bounded`, `_default_json_rpc` e na persistência."""
    from arkhe_runtime.episodic_memory import (
        _default_json_rpc,
        _loads_json_bounded,
    )
    from arkhe_runtime.experiment_contract import ExperimentContractError

    # 1. `_loads_json_bounded` deve rejeitar constantes não finitas via `strict_json_loads` (`str` e `bytes`).
    for token in ("NaN", "Infinity", "-Infinity"):
        raw_str = f'{{"metric": {token}}}'
        with pytest.raises(ExperimentContractError) as exc_info:
            _loads_json_bounded(raw_str, context="unit_test")
        assert exc_info.value.reason == "invalid_jcs_non_finite_number"
        with pytest.raises(ExperimentContractError) as exc_info_bytes:
            _loads_json_bounded(raw_str.encode("utf-8"), context="unit_test_bytes")
        assert exc_info_bytes.value.reason == "invalid_jcs_non_finite_number"

    # 2. `_default_json_rpc` deve rejeitar valores não finitos via `allow_nan=False` antes da chamada HTTP.
    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="Out of range float values are not JSON compliant"):
            _default_json_rpc("http://127.0.0.1:1", "eth_getLogs", [{"value": bad_value}])

    # 3. Persistência (`_atomic_write_json` e `store_subject_pii_payload`) rejeita não finitos via JCS F0.1.
    storage_dir = tmp_path / "wormgraph_nan_guard"
    replay_secret = b"arkhe-softspace2-nan-guard-32b!!"
    _, memory, receipt_hashes = _seed_anchored_receipts(count=2)
    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-nan-guard",
        replay_secret=replay_secret,
    )
    anchor_1 = wg.commit_atomic_snapshot(timestamp_unix=1_000)

    for bad_value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:CANONICAL_JCS_REJECTED"):
            wg._atomic_write_json("probe.json", {"bad": bad_value})
        assert not (storage_dir / "probe.json").exists()
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:CANONICAL_JCS_REJECTED"):
            wg.store_subject_pii_payload(
                receipt_hash=receipt_hashes[0],
                subject_id="titular-nan-test",
                pii_payload={"score": bad_value},
                timestamp_unix=1_050,
            )
        assert receipt_hashes[0] not in wg._pii_envelopes

    # 4. `read_subject_pii_payload` rejeita JSON decifrado com constante não finita (fail-closed).
    wg.store_subject_pii_payload(
        receipt_hash=receipt_hashes[0],
        subject_id="titular-nan-decrypt",
        pii_payload={"nome": "Valido"},
        timestamp_unix=1_060,
    )
    anchor_2 = wg.commit_atomic_snapshot(timestamp_unix=1_070)
    assert anchor_2.anchor_seq == anchor_1.anchor_seq + 1
    subject_hash = wg._hash_subject_id("titular-nan-decrypt")
    dek = bytes(wg._subject_keys[subject_hash])
    aesgcm = wg._get_aesgcm_cls()(dek)
    nonce = b"\x01" * 12
    aad = f"{receipt_hashes[0]}|{subject_hash}".encode()
    tampered_ct = aesgcm.encrypt(nonce, b'{"score":NaN}', aad)
    wg._pii_envelopes[receipt_hashes[0]]["nonce_hex"] = nonce.hex()
    wg._pii_envelopes[receipt_hashes[0]]["ciphertext_hex"] = tampered_ct.hex()
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:PII_PAYLOAD_F01_REJECTED"):
        wg.read_subject_pii_payload(
            receipt_hash=receipt_hashes[0],
            subject_id="titular-nan-decrypt",
        )

    # 5. `recover_from_crash` rejeita constantes não finitas em `commit.anchor`, `wal.log` e `anchor_history.log`.
    anchor_path = storage_dir / "commit.anchor"
    original_anchor_text = anchor_path.read_text(encoding="utf-8")
    anchor_path.write_text('{"anchor_seq": NaN}', encoding="utf-8")
    with pytest.raises(
        PersistenceContinuityError, match="FAIL_CLOSED:POISONED_SNAPSHOT:INVALID_JSON"
    ):
        wg.recover_from_crash()
    anchor_path.write_text(original_anchor_text, encoding="utf-8")

    wal_path = storage_dir / "wal.log"
    original_wal_text = wal_path.read_text(encoding="utf-8")
    wal_path.write_text('{"wal_seq": Infinity}\n', encoding="utf-8")
    with pytest.raises(
        PersistenceContinuityError, match="FAIL_CLOSED:WAL_CORRUPTION:COMMITTED_FRAME_TORN"
    ):
        wg.recover_from_crash()
    wal_path.write_text(original_wal_text, encoding="utf-8")

    history_path = storage_dir / "anchor_history.log"
    original_history_text = history_path.read_text(encoding="utf-8")
    history_path.write_text('{"anchor_seq": -Infinity}\n', encoding="utf-8")
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:HISTORY_CORRUPTION"):
        wg.recover_from_crash()
    history_path.write_text(original_history_text, encoding="utf-8")

    # 6. `_load_vault_and_keys` rejeita constantes não finitas em `pii_vault.json`, `subject_keys.json` e `replayed_tokens.json`.
    vault_path = storage_dir / "pii_vault.json"
    original_vault_text = vault_path.read_text(encoding="utf-8")
    vault_path.write_text('{"k": NaN}', encoding="utf-8")
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:VAULT_CORRUPTION"):
        wg.recover_from_crash()
    vault_path.write_text(original_vault_text, encoding="utf-8")

    keys_path = storage_dir / "subject_keys.json"
    original_keys_text = keys_path.read_text(encoding="utf-8")
    keys_path.write_text('{"active_keys": Infinity}', encoding="utf-8")
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:KEY_VAULT_CORRUPTION"):
        wg.recover_from_crash()
    keys_path.write_text(original_keys_text, encoding="utf-8")

    tokens_path = storage_dir / "replayed_tokens.json"
    original_tokens_text = tokens_path.read_text(encoding="utf-8") if tokens_path.exists() else None
    tokens_path.write_text("[-Infinity]", encoding="utf-8")
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:REPLAY_STORE_CORRUPTION"):
        wg.recover_from_crash()
    if original_tokens_text is None:
        tokens_path.unlink()
    else:
        tokens_path.write_text(original_tokens_text, encoding="utf-8")

    # Recovery permanece saudável após restaurar os arquivos válidos.
    assert wg.recover_from_crash() == anchor_2


def test_episodic_replay_token_and_asm_snapshot_cross_process_constitutional_receipt_binding(
    tmp_path: Path,
) -> None:
    """Guardrail 1: verifica restauração cross-processo stateless e rejeição em adulteração de
    `target_scope`, `declared_effect`, `phi_c` ou `constitution_sha256`.
    """
    import os
    import subprocess
    import sys
    from dataclasses import asdict

    from arkhe_runtime import operational_governance
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import (
        SelfReferenceContinuityError,
        deserialize_self_reference_envelope,
    )

    # 1. Cache volátil em memória `_ISSUED_CONSTITUTIONAL_RECEIPTS` não existe mais.
    assert not hasattr(operational_governance, "_ISSUED_CONSTITUTIONAL_RECEIPTS")
    assert not hasattr(operational_governance, "_ISSUED_CONSTITUTIONAL_RECEIPTS_LOCK")

    # 2. Processo A exporta snapshot ASM e emite ContinuityReplayToken em disco.
    storage_dir = tmp_path / "cross_process_store"
    replay_secret = b"arkhe-cross-process-receipt-32by"
    _, memory, _ = _seed_anchored_receipts(count=0)

    wg_a = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-proc-a",
        replay_secret=replay_secret,
    )
    asm_a = AutonomousStateManager(max_active_slots=4)
    asm_a.retain_with_uncertainty(
        "slot-cross-proc",
        "digest-estado-processo-a",
        uncertainty=0.2,
        relevance_score=0.85,
        provenance_refs=("proc-a:step:0",),
    )

    snap_a = asm_a.export_snapshot(
        instance_id="proc-a",
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    anchor_a = wg_a.commit_atomic_snapshot(
        timestamp_unix=5_000,
        working_memory=asm_a,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    token_a_to_b = wg_a.issue_continuity_replay_token(
        target_session_id="session-proc-b",
        now_unix=5_010,
        ttl_secs=300,
    )
    assert anchor_a.self_reference is not None
    assert token_a_to_b.self_reference is not None

    snap_file = tmp_path / "asm_snapshot.json"
    token_file = tmp_path / "replay_token.json"
    snap_file.write_text(json.dumps(snap_a.to_dict()), encoding="utf-8")
    token_file.write_text(json.dumps(asdict(token_a_to_b)), encoding="utf-8")

    # 3. Processo B (subprocesso Python isolado, memória limpa) restaura ASM e ContinuityReplayToken.
    child_script = """
import json
import sys
from pathlib import Path
from arkhe_runtime.action_gate_client import LocalActionGateSimulator
from arkhe_runtime.autonomous_state_management import AutonomousStateManager
from arkhe_runtime.episodic_memory import (
    ContinuityReplayToken,
    EpisodicMemoryAdapter,
    EpisodicMemoryWormGraphAdapter,
    SelfReferenceContinuityError,
    deserialize_self_reference_envelope,
)

tmp_dir = Path(sys.argv[1])
storage_dir = tmp_dir / "cross_process_store"
snap_dict = json.loads((tmp_dir / "asm_snapshot.json").read_text(encoding="utf-8"))
token_dict = json.loads((tmp_dir / "replay_token.json").read_text(encoding="utf-8"))

# 3a. Restauração cross-processo de snapshot ASM deve passar stateless.
asm_b = AutonomousStateManager(max_active_slots=4)
restored = asm_b.restore_snapshot(snap_dict, target_instance_id="proc-b")
assert restored.snapshot_digest == snap_dict["snapshot_digest"]
assert asm_b.get_slot("slot-cross-proc") is not None

# 3b. Recuperação de disco e retomada de ContinuityReplayToken em processo isolado devem passar stateless.
sim_b = LocalActionGateSimulator()
memory_b = EpisodicMemoryAdapter(
    transport=sim_b.rpc_transport,
    policy_epoch=7,
    safety_plane_epoch=3,
)
wg_b = EpisodicMemoryWormGraphAdapter(
    memory_b,
    verify=True,
    storage_dir=storage_dir,
    session_id="session-proc-b",
    replay_secret=b"arkhe-cross-process-receipt-32by",
)
recovered_anchor = wg_b.recover_from_crash()
assert recovered_anchor is not None
token = ContinuityReplayToken(**token_dict)
resumed = wg_b.resume_session_with_replay_token(
    token,
    session_id="session-proc-b",
    now_unix=5_020,
)
assert resumed.anchor_hash == recovered_anchor.anchor_hash

# 3c. Adulteração de qualquer campo vinculado (mesmo com valores individualmente válidos) falha fechado.
base_sr = dict(snap_dict["self_reference"])
tamper_cases = [
    ("target_scope", "asm:proc-tampered", "self_reference_invalid_constitutional_receipt"),
    ("declared_effect", "simulate", "self_reference_invalid_constitutional_receipt"),
    ("phi_c", 0.77, "self_reference_invalid_constitutional_receipt"),
    ("constitution_sha256", "0" * 64, "self_reference_constitution_sha256_mismatch"),
]
for field, mutated_value, expected_code in tamper_cases:
    tampered_sr = {**base_sr, field: mutated_value}
    try:
        deserialize_self_reference_envelope(tampered_sr)
    except SelfReferenceContinuityError as exc:
        assert expected_code in str(exc), f"{field}: esperado {expected_code}, obtido {exc}"
    else:
        raise AssertionError(f"Adulteração de {field} deveria ter falhado fechado!")
"""
    proc = subprocess.run(
        [sys.executable, "-c", child_script, str(tmp_path)],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocesso falhou:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

    # 4. Adulteração em ASM restore_snapshot (mesmo recomputando snapshot_digest) falha fechado com rollback.
    for field, mutated_value, expected_code in (
        ("target_scope", "asm:proc-tampered", "self_reference_invalid_constitutional_receipt"),
        ("declared_effect", "simulate", "self_reference_invalid_constitutional_receipt"),
        ("phi_c", 0.77, "self_reference_invalid_constitutional_receipt"),
        ("constitution_sha256", "f" * 64, "self_reference_constitution_sha256_mismatch"),
    ):
        tampered_dict = snap_a.to_dict()
        tampered_sr = {**tampered_dict["self_reference"], field: mutated_value}
        tampered_dict["self_reference"] = tampered_sr
        tampered_dict["snapshot_digest"] = AutonomousStateManager._compute_snapshot_digest(
            schema_version=tampered_dict["schema_version"],
            instance_id=tampered_dict["instance_id"],
            max_active_slots=tampered_dict["max_active_slots"],
            uncertainty_retention_threshold=tampered_dict["uncertainty_retention_threshold"],
            backprop_decay=tampered_dict["backprop_decay"],
            act_seq=tampered_dict["act_seq"],
            cycle_seq=tampered_dict["cycle_seq"],
            insertion_order=tampered_dict["insertion_order"],
            slots=tampered_dict["slots"],
            candidate_acts=tampered_dict["candidate_acts"],
            self_reference_serialized=tampered_sr,
            metadata=tampered_dict["metadata"],
        )
        asm_target = AutonomousStateManager(max_active_slots=4)
        asm_target.retain_with_uncertainty(
            "slot-preserved",
            "digest-preservado",
            uncertainty=0.1,
            relevance_score=0.9,
            provenance_refs=("proc-target:step:0",),
        )
        with pytest.raises(SelfReferenceContinuityError, match=expected_code):
            asm_target.restore_snapshot(tampered_dict, target_instance_id="proc-target")
        assert asm_target.get_slot("slot-preserved") is not None
        assert asm_target.get_slot("slot-cross-proc") is None

        # Também falha diretamente em deserialize_self_reference_envelope.
        with pytest.raises(SelfReferenceContinuityError, match=expected_code):
            deserialize_self_reference_envelope(tampered_sr)


def test_asm_snapshot_cross_process_restore_verifies_stateless_constitutional_receipt_and_rejects_effect_replay(
    tmp_path: Path,
) -> None:
    """Guardrail 1: comprova restauração cross-processo stateless e rejeição de replay de efeito/Φ_C."""
    import os
    import subprocess
    import sys

    from arkhe_runtime import operational_governance
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import (
        SelfReferenceContinuityError,
        deserialize_self_reference_envelope,
    )

    assert not hasattr(operational_governance, "_ISSUED_CONSTITUTIONAL_RECEIPTS")
    assert not hasattr(operational_governance, "_ISSUED_CONSTITUTIONAL_RECEIPTS_LOCK")

    asm_exporter = AutonomousStateManager(max_active_slots=3)
    asm_exporter.retain_with_uncertainty(
        "slot-cross-proc",
        "digest-cross-process-state",
        uncertainty=0.15,
        relevance_score=0.9,
        provenance_refs=("proc-exporter:step:0",),
    )
    snapshot = asm_exporter.export_snapshot(
        instance_id="proc-exporter",
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        metadata={"phase": "cross-process-handoff"},
    )
    snapshot_dict = snapshot.to_dict()
    snapshot_file = tmp_path / "asm_snapshot.json"
    snapshot_file.write_text(json.dumps(snapshot_dict), encoding="utf-8")

    # 1. Restauração em processo Python limpo (sem qualquer cache em memória compartilhado).
    child_script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from arkhe_runtime.autonomous_state_management import AutonomousStateManager\n"
        "from arkhe_runtime.episodic_memory import deserialize_self_reference_envelope\n"
        "raw = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))\n"
        "env = deserialize_self_reference_envelope(raw['self_reference'])\n"
        "asm = AutonomousStateManager(max_active_slots=3)\n"
        "restored = asm.restore_snapshot(raw, target_instance_id='proc-restorer')\n"
        "assert restored.snapshot_digest == raw['snapshot_digest']\n"
        "assert asm.get_slot('slot-cross-proc') is not None\n"
        "assert env.constitutional_receipt_digest == raw['self_reference']['constitutional_receipt_digest']\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", child_script, str(snapshot_file)],
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Cross-process restore failed: {proc.stderr}\n{proc.stdout}"

    # 2. Replay de digest com declared_effect adulterado falha fechado com SelfReferenceContinuityError.
    tampered_effect_dict = json.loads(snapshot_file.read_text(encoding="utf-8"))
    tampered_effect_dict["self_reference"]["declared_effect"] = "prepare_release"
    with pytest.raises(
        SelfReferenceContinuityError, match="self_reference_invalid_constitutional_receipt"
    ):
        deserialize_self_reference_envelope(tampered_effect_dict["self_reference"])
    asm_target = AutonomousStateManager(max_active_slots=3)
    with pytest.raises(
        SelfReferenceContinuityError, match="self_reference_invalid_constitutional_receipt"
    ):
        asm_target.restore_snapshot(tampered_effect_dict, target_instance_id="proc-tamper-effect")
    assert asm_target.get_slot("slot-cross-proc") is None

    # 3. Replay de digest com phi_c adulterado (ainda na banda Gap-1) falha fechado.
    tampered_phi_dict = json.loads(snapshot_file.read_text(encoding="utf-8"))
    tampered_phi_dict["self_reference"]["phi_c"] = 0.90
    with pytest.raises(
        SelfReferenceContinuityError, match="self_reference_invalid_constitutional_receipt"
    ):
        deserialize_self_reference_envelope(tampered_phi_dict["self_reference"])
    with pytest.raises(
        SelfReferenceContinuityError, match="self_reference_invalid_constitutional_receipt"
    ):
        asm_target.restore_snapshot(tampered_phi_dict, target_instance_id="proc-tamper-phi")
    assert asm_target.get_slot("slot-cross-proc") is None


def test_resume_session_with_replay_token_handles_empty_root_lineage_without_index_error(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha com IndexError se resume_session_with_replay_token indexar lineage_hashes[-1] vazio."""
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    storage_dir = tmp_path / "softspace2_empty_root_lineage"
    replay_secret = b"arkhe-softspace2-empty-root-32b!"
    _, memory, _ = _seed_anchored_receipts(count=2)

    wg_s1 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-root-1",
        replay_secret=replay_secret,
    )
    anchor_1 = wg_s1.commit_atomic_snapshot(timestamp_unix=2_000)

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:empty-root-lineage",
    )
    assert receipt.is_valid_pass is True
    root_env = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=(),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    token_empty_lineage = wg_s1.issue_continuity_replay_token(
        target_session_id="session-root-2",
        now_unix=2_050,
        ttl_secs=120,
        self_reference=root_env,
    )
    assert token_empty_lineage.self_reference is not None
    assert token_empty_lineage.self_reference["recursion_depth"] == 0
    assert token_empty_lineage.self_reference["lineage_hashes"] == []

    # Destino com _last_self_reference na mesma profundidade raiz (0) aceita retomada sem IndexError.
    wg_s2_valid = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-root-2",
        replay_secret=replay_secret,
    )
    wg_s2_valid._last_self_reference = root_env
    resumed = wg_s2_valid.resume_session_with_replay_token(
        token_empty_lineage,
        session_id="session-root-2",
        now_unix=2_060,
    )
    assert resumed == anchor_1
    assert wg_s2_valid._last_self_reference == root_env

    # Destino com _last_self_reference em profundidade superior (1) rejeita regressão 1 -> 0 sem IndexError.
    token_empty_regressed = wg_s1.issue_continuity_replay_token(
        target_session_id="session-root-2b",
        now_unix=2_065,
        ttl_secs=120,
        self_reference=root_env,
    )
    wg_s2 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-root-2b",
        replay_secret=replay_secret,
    )
    prior_depth1_env = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"session-prior:0x{'a' * 64}",),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    wg_s2._last_self_reference = prior_depth1_env
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION",
    ):
        wg_s2.resume_session_with_replay_token(
            token_empty_regressed,
            session_id="session-root-2b",
            now_unix=2_066,
        )
    assert wg_s2._last_self_reference == prior_depth1_env
    assert token_empty_regressed.token_id not in wg_s2._used_replay_tokens

    # Controle negativo: mesmo com lineage_hashes vazio, se anchor_hash já estiver em prior_lineage, bloqueia ciclo.
    token_cycle = wg_s1.issue_continuity_replay_token(
        target_session_id="session-root-3",
        now_unix=2_070,
        ttl_secs=120,
        self_reference=root_env,
    )
    wg_s3 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-root-3",
        replay_secret=replay_secret,
    )
    wg_s3._last_self_reference = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"session-root-1:{anchor_1.anchor_hash}",),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_s3.resume_session_with_replay_token(
            token_cycle,
            session_id="session-root-3",
            now_unix=2_080,
        )


def test_asm_restore_rejects_cross_instance_cycle_after_process_restart() -> None:
    """Guardrail 1: falha se a checagem de ciclo cross-instância voltar para dentro de `if self._last_self_reference is not None:`."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError

    # 1. Instância alpha exporta snapshot inicial.
    asm_a = AutonomousStateManager(max_active_slots=3)
    asm_a.retain_with_uncertainty(
        "slot-alpha",
        "digest-alpha-0",
        uncertainty=0.2,
        relevance_score=0.8,
        provenance_refs=("instance-alpha:step:0",),
    )
    snap_a = asm_a.export_snapshot(
        instance_id="instance-alpha",
        phi_c=0.82,
        declared_effect="prepare_evidence_bundle",
    )

    # 2. Instância beta restaura snap_a e exporta snap_b (linhagem: instance-alpha -> instance-beta).
    asm_b = AutonomousStateManager(max_active_slots=3)
    asm_b.restore_snapshot(snap_a, target_instance_id="instance-beta")
    asm_b.retain_with_uncertainty(
        "slot-beta",
        "digest-beta-1",
        uncertainty=0.15,
        relevance_score=0.9,
        provenance_refs=("slot:slot-alpha",),
    )
    snap_b = asm_b.export_snapshot(
        instance_id="instance-beta",
        phi_c=0.84,
        declared_effect="prepare_evidence_bundle",
    )
    assert len(snap_b.self_reference.lineage_hashes) == 2

    # 3. Instância alpha reiniciada (memória limpa: _last_self_reference is None) deve rejeitar ciclo alpha -> beta -> alpha.
    asm_a_restarted = AutonomousStateManager(max_active_slots=3)
    assert asm_a_restarted._last_self_reference is None
    asm_a_restarted.retain_with_uncertainty(
        "slot-local-clean",
        "digest-local-pos-reinicio",
        uncertainty=0.1,
        relevance_score=0.75,
        provenance_refs=("instance-alpha:restart:0",),
    )

    with pytest.raises(
        SelfReferenceContinuityError,
        match=r"FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE:restore_snapshot:.*instance-alpha",
    ):
        asm_a_restarted.restore_snapshot(snap_b, target_instance_id="instance-alpha")

    # Rollback determinístico preservado e _last_self_reference permanece None.
    assert asm_a_restarted._last_self_reference is None
    assert asm_a_restarted.get_slot("slot-local-clean") is not None
    assert asm_a_restarted.get_slot("slot-beta") is None


def test_asm_export_snapshot_fails_closed_without_explicit_phi_c_and_refreshes_receipt(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se o fallback hardcoded `phi_c=0.85` ou o reuso silencioso de `prev_env.phi_c` forem restaurados."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import (
        SelfReferenceContinuityError,
        deserialize_self_reference_envelope,
    )

    asm_a = AutonomousStateManager(max_active_slots=3)
    asm_a.retain_with_uncertainty(
        "slot-root",
        "digest-root-0",
        uncertainty=0.2,
        relevance_score=0.85,
        provenance_refs=("inst-a:step:0",),
    )

    # 1. Sem self_reference e sem phi_c/declared_effect falha fechado (sem fallback hardcoded 0.85).
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_PHI_C"):
        asm_a.export_snapshot(instance_id="inst-a")
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_PHI_C"):
        asm_a.export_snapshot(instance_id="inst-a", declared_effect="prepare_evidence_bundle")
    with pytest.raises(
        SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_DECLARED_EFFECT"
    ):
        asm_a.export_snapshot(instance_id="inst-a", phi_c=0.82)

    # 2. Valores inválidos de phi_c ou efeito predatório falham fechado.
    for bad_phi in (float("nan"), float("inf"), 0.50, 0.99995, True):
        with pytest.raises(SelfReferenceContinuityError):
            asm_a.export_snapshot(
                instance_id="inst-a",
                phi_c=bad_phi,  # type: ignore[arg-type]
                declared_effect="prepare_evidence_bundle",
            )
    with pytest.raises(
        SelfReferenceContinuityError, match="SELF_REFERENCE_CONSTITUTIONAL_RECEIPT_REJECTED"
    ):
        asm_a.export_snapshot(
            instance_id="inst-a",
            phi_c=0.82,
            declared_effect="rotate_master_key",
        )

    # 3. Exportação raiz com phi_c e declared_effect explícitos emite recibo válido.
    snap_a = asm_a.export_snapshot(
        instance_id="inst-a",
        phi_c=0.81,
        declared_effect="prepare_evidence_bundle",
    )
    assert snap_a.self_reference.recursion_depth == 0
    assert snap_a.self_reference.phi_c == 0.81
    assert snap_a.self_reference.declared_effect == "prepare_evidence_bundle"
    assert snap_a.self_reference.target_scope == "asm:inst-a"

    # 4. Mesmo com _last_self_reference preenchido, omitir phi_c/declared_effect falha fechado (sem reuso silencioso).
    assert asm_a._last_self_reference is not None
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_PHI_C"):
        asm_a.export_snapshot(instance_id="inst-a")
    with pytest.raises(
        SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_DECLARED_EFFECT"
    ):
        asm_a.export_snapshot(instance_id="inst-a", phi_c=0.88)

    # 5. Exportação subsequente após restore emite recibo fresco com novos phi_c, declared_effect e target_scope.
    asm_b = AutonomousStateManager(max_active_slots=3)
    asm_b.restore_snapshot(snap_a, target_instance_id="inst-b")
    snap_b = asm_b.export_snapshot(
        instance_id="inst-b",
        phi_c=0.91,
        declared_effect="simulate",
    )
    assert snap_b.self_reference.recursion_depth == 1
    assert len(snap_b.self_reference.lineage_hashes) == 2
    assert snap_b.self_reference.phi_c == 0.91
    assert snap_b.self_reference.declared_effect == "simulate"
    assert snap_b.self_reference.target_scope == "asm:inst-b"
    assert (
        snap_b.self_reference.constitutional_receipt_digest
        != snap_a.self_reference.constitutional_receipt_digest
    )
    # Verifica que o recibo fresco passa na validação stateless.
    verified_b = deserialize_self_reference_envelope(snap_b.to_dict()["self_reference"])
    assert (
        verified_b.constitutional_receipt_digest
        == snap_b.self_reference.constitutional_receipt_digest
    )

    # 6. commit_atomic_snapshot com working_memory também falha fechado sem phi_c/declared_effect e passa quando explícitos.
    _, memory, _ = _seed_anchored_receipts(count=1)
    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=tmp_path / "wg_fail_closed_export",
        session_id="session-fc",
        replay_secret=b"arkhe-fail-closed-export-secret!",
    )
    with pytest.raises(SelfReferenceContinuityError, match="SELF_REFERENCE_MISSING_PHI_C"):
        wg.commit_atomic_snapshot(timestamp_unix=3_000, working_memory=asm_b)
    anchor = wg.commit_atomic_snapshot(
        timestamp_unix=3_000,
        working_memory=asm_b,
        phi_c=0.89,
        declared_effect="prepare_evidence_bundle",
    )
    assert anchor.self_reference is not None
    assert anchor.self_reference["phi_c"] == 0.89
    assert anchor.self_reference["declared_effect"] == "prepare_evidence_bundle"
    assert anchor.self_reference["recursion_depth"] == 2


def test_episodic_memory_hash_matches_softspace2_manifest() -> None:
    """Teste consumidor leve (`SS-I18`): detecta drift de `episodic_memory.py` no manifesto Softspace2.

    Usa apenas stdlib (`hashlib`, `hmac`, `Path`) em tempo `O(F)` linear no tamanho do
    arquivo e espaço extra `O(1)` (leitura em blocos fixos), comparando o digest em tempo
    constante contra `docs/contracts/SOFTSPACE2-MANIFEST.sha256`.
    """
    import hashlib
    import hmac

    repo_root = Path(__file__).resolve().parents[3]
    manifest_path = repo_root / "docs" / "contracts" / "SOFTSPACE2-MANIFEST.sha256"
    target_rel = "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py"
    target_path = repo_root / target_rel
    reseal_cmd = "python3 scripts/source_manifest.py --scope softspace2 --write"

    assert manifest_path.is_file(), (
        f"Manifesto escopado ausente: {manifest_path}. Resselar com:\n  {reseal_cmd}"
    )
    assert target_path.is_file(), f"Arquivo escopado ausente: {target_path}"

    expected_digest: str | None = None
    with manifest_path.open("r", encoding="utf-8") as manifest_fh:
        for raw_line in manifest_fh:
            stripped = raw_line.strip()
            if not stripped:
                continue
            parts = stripped.split(maxsplit=1)
            if len(parts) == 2 and parts[1].strip() == target_rel:
                assert expected_digest is None, (
                    f"Entrada duplicada para {target_rel} em {manifest_path}. "
                    f"Resselar com:\n  {reseal_cmd}"
                )
                expected_digest = parts[0].strip()

    assert expected_digest is not None, (
        f"Entrada ausente para {target_rel} em docs/contracts/SOFTSPACE2-MANIFEST.sha256. "
        f"Resselar com:\n  {reseal_cmd}"
    )

    hasher = hashlib.sha256()
    with target_path.open("rb") as target_fh:
        for chunk in iter(lambda: target_fh.read(65536), b""):
            hasher.update(chunk)
    actual_digest = hasher.hexdigest()

    if not hmac.compare_digest(expected_digest, actual_digest):
        pytest.fail(
            f"Drift de SHA-256 detectado para {target_rel} em "
            "docs/contracts/SOFTSPACE2-MANIFEST.sha256:\n"
            f"  esperado (manifesto): {expected_digest}\n"
            f"  atual (disco):        {actual_digest}\n"
            "Resselar o manifesto escopado executando:\n"
            f"  {reseal_cmd}"
        )


def test_commit_forbids_silent_self_reference_wipe_and_fresh_restart_blocks_cross_instance_cycle(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se commit apagar _last_self_reference ou reinício limpo burlar ciclo cross-instância."""
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import MAX_SELF_REFERENCE_DEPTH, SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    storage_dir = tmp_path / "softspace2_wipe_and_restart_cycle"
    replay_secret = b"arkhe-softspace2-wipe-cycle-32b!"
    _, memory, _ = _seed_anchored_receipts(count=2)

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:wipe-and-restart-cycle",
    )
    assert receipt.is_valid_pass is True

    # 1. Commit subsequente sem self_reference explícito não pode apagar profundidade/linhagem estabelecida.
    wg_s1 = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-alpha",
        replay_secret=replay_secret,
    )
    deep_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH,
        lineage_hashes=tuple(
            f"inst-hop-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH)
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    anchor_deep = wg_s1.commit_atomic_snapshot(timestamp_unix=3_000, self_reference=deep_env)
    assert anchor_deep.self_reference is not None
    assert anchor_deep.self_reference["recursion_depth"] == MAX_SELF_REFERENCE_DEPTH
    assert wg_s1._last_self_reference == deep_env

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN",
    ):
        wg_s1.commit_atomic_snapshot(timestamp_unix=3_010)

    # Estado em memória e âncora permanecem intactos após bloqueio fail-closed.
    assert wg_s1._last_self_reference == deep_env
    assert wg_s1._last_anchor == anchor_deep
    assert wg_s1._last_anchor is not None and wg_s1._last_anchor.self_reference is not None

    # 2. issue_continuity_replay_token rejeita target_session_id já presente em lineage_hashes.
    storage_cycle = tmp_path / "softspace2_restart_cycle"
    wg_a = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_cycle,
        session_id="session-origin",
        replay_secret=replay_secret,
    )
    env_with_origin = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(f"session-origin:0x{'1' * 64}",),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    anchor_origin = wg_a.commit_atomic_snapshot(
        timestamp_unix=4_000, self_reference=env_with_origin
    )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_a.issue_continuity_replay_token(
            target_session_id="session-origin",
            now_unix=4_010,
            ttl_secs=120,
        )

    # 3. Instância recém-iniciada (_last_self_reference is None antes do recovery) bloqueia ciclo cross-instância:
    # 3a. token com session_id presente em effective_env.lineage_hashes (forjado com MAC válido via caller/env).
    token_to_beta = wg_a.issue_continuity_replay_token(
        target_session_id="session-beta",
        now_unix=4_020,
        ttl_secs=120,
    )
    caller_with_beta_cycle = SelfReferenceEnvelope(
        recursion_depth=3,
        lineage_hashes=(
            f"session-origin:0x{'1' * 64}",
            f"session-origin:{anchor_origin.anchor_hash}",
            f"session-beta:0x{'2' * 64}",
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    wg_beta_fresh = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_cycle,
        session_id="session-beta",
        replay_secret=replay_secret,
    )
    assert wg_beta_fresh._last_self_reference is None
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_beta_fresh.resume_session_with_replay_token(
            token_to_beta,
            session_id="session-beta",
            now_unix=4_030,
            self_reference=caller_with_beta_cycle,
        )

    # 3b. Após commit de nova âncora cuja linhagem contém anchor_origin.anchor_hash,
    # uma instância recém-iniciada (_last_self_reference is None antes do recovery)
    # bloqueia retomada do token antigo apontando para anchor_origin.anchor_hash.
    wg_beta_valid = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_cycle,
        session_id="session-beta",
        replay_secret=replay_secret,
    )
    assert (
        wg_beta_valid.resume_session_with_replay_token(
            token_to_beta,
            session_id="session-beta",
            now_unix=4_035,
        )
        == anchor_origin
    )
    assert wg_beta_valid._last_self_reference is not None
    wg_beta_valid.commit_atomic_snapshot(
        timestamp_unix=4_040,
        self_reference=wg_beta_valid._last_self_reference,
    )

    token_stale_origin = wg_a.issue_continuity_replay_token(
        target_session_id="session-gamma",
        now_unix=4_045,
        ttl_secs=120,
    )
    wg_gamma_fresh = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_cycle,
        session_id="session-gamma",
        replay_secret=replay_secret,
    )
    assert wg_gamma_fresh._last_self_reference is None
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_gamma_fresh.resume_session_with_replay_token(
            token_stale_origin,
            session_id="session-gamma",
            now_unix=4_050,
        )


def test_verify_receipt_chain_incremental_mmr_parity_and_subquadratic_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: garante paridade MMR bit-a-bit, rejeição fail-closed e custo subquadrático.

    Para `N=64` recibos, a verificação incremental `O(N log N)` executa `~192` chamadas a
    `episodic_memory.keccak256`, enquanto a recomputação quadrática `O(N²)` executa `2.080`
    chamadas e falha imediatamente no limite `< 600`.
    """
    chain_len = 64
    model_id = keccak256_hex(b"arkhe-softspace2-mmr-model")
    chat_seed = keccak256_hex(b"arkhe-softspace2-mmr-seed")

    receipt_hashes = [keccak256_hex(f"softspace2-receipt-{i}".encode()) for i in range(chain_len)]
    prefix_roots = [compute_mmr_root(receipt_hashes[: i + 1]) for i in range(chain_len)]

    chain: list[AnchoredReceipt] = []
    parent_hash = ZERO_BYTES32_HEX
    for idx, (receipt_hash, mmr_root) in enumerate(zip(receipt_hashes, prefix_roots, strict=True)):
        chain.append(
            AnchoredReceipt(
                receipt_hash=receipt_hash,
                parent_hash=parent_hash,
                model_id=model_id,
                chat_seed=chat_seed,
                sequence=idx + 1,
                mmr_root=mmr_root,
            )
        )
        parent_hash = receipt_hash

    # Contabiliza chamadas reais a `episodic_memory.keccak256` sem alterar o hash computado.
    real_keccak256 = episodic_memory.keccak256
    keccak_calls = 0

    def counted_keccak256(data: bytes) -> bytes:
        nonlocal keccak_calls
        keccak_calls += 1
        return real_keccak256(data)

    monkeypatch.setattr(episodic_memory, "keccak256", counted_keccak256)

    ok, errors = verify_receipt_chain(chain)
    assert ok is True
    assert errors == []
    assert 0 < keccak_calls < 600, (
        f"verify_receipt_chain(N={chain_len}) excedeu o teto subquadrático: "
        f"{keccak_calls} chamadas a keccak256 (esperado < 600)"
    )

    # Confirma tratamento de cadeia vazia (todos os prefixos 1..64 já foram validados contra `compute_mmr_root()`).
    assert verify_receipt_chain([]) == (True, [])

    # Rejeição fail-closed quando `mmr_root`, `parent_hash` ou `sequence` é adulterado no meio.
    mid = chain_len // 2

    tampered_mmr = list(chain)
    tampered_mmr[mid] = replace(chain[mid], mmr_root=keccak256_hex(b"mmr-root-adulterado"))
    ok_mmr, errors_mmr = verify_receipt_chain(tampered_mmr)
    assert ok_mmr is False
    assert any("mmrRoot divergente" in err for err in errors_mmr)

    tampered_parent = list(chain)
    tampered_parent[mid] = replace(chain[mid], parent_hash=keccak256_hex(b"parent-adulterado"))
    ok_parent, errors_parent = verify_receipt_chain(tampered_parent)
    assert ok_parent is False
    assert any("parentHash divergente" in err for err in errors_parent)

    tampered_seq = list(chain)
    tampered_seq[mid] = replace(chain[mid], sequence=chain[mid].sequence + 10)
    ok_seq, errors_seq = verify_receipt_chain(tampered_seq)
    assert ok_seq is False
    assert any("sequência não monotônica" in err for err in errors_seq)


def test_asm_working_memory_replay_token_blocks_cross_instance_cycle_with_colon_lineage(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se issue/resume_replay_token aceitar ciclo cross-instância com linhagem '<instance_id>:<hex_hash>'."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import (
        ContinuityReplayToken,
        SelfReferenceContinuityError,
    )

    storage_dir = tmp_path / "softspace2_colon_lineage_cycle"
    replay_secret = b"arkhe-softspace2-colon-cycle-32b"
    _, memory, _ = _seed_anchored_receipts(count=2)

    asm = AutonomousStateManager(max_active_slots=3)
    asm.retain_with_uncertainty(
        "slot-inst-a",
        "digest-inst-a",
        uncertainty=0.15,
        relevance_score=0.9,
        provenance_refs=("inst-A:step:0",),
    )
    wg_a = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-A",
        replay_secret=replay_secret,
    )
    anchor_a = wg_a.commit_atomic_snapshot(
        timestamp_unix=5_000,
        session_id="inst-A",
        working_memory=asm,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
    )
    assert anchor_a.self_reference is not None
    lineage = anchor_a.self_reference["lineage_hashes"]
    assert len(lineage) == 1
    assert lineage[0].startswith("inst-A:0x")

    # 1. issue_continuity_replay_token para target_session_id='inst-A' deve bloquear ciclo imediato.
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_a.issue_continuity_replay_token(
            target_session_id="inst-A",
            now_unix=5_010,
            ttl_secs=120,
        )

    # 2. Token emitido legitimamente para inst-B; mesmo com MAC válido direcionado a inst-A,
    # resume_session_with_replay_token deve bloquear o ciclo via prefixo `inst-A:` na linhagem.
    token_to_b = wg_a.issue_continuity_replay_token(
        target_session_id="inst-B",
        now_unix=5_020,
        ttl_secs=120,
    )
    assert token_to_b.self_reference is not None
    assert f"inst-A:{anchor_a.anchor_hash}" in token_to_b.self_reference["lineage_hashes"]

    forged_return_fields = {
        "token_id": "crt-forged-return-a",
        "source_session_id": "inst-B",
        "target_session_id": "inst-A",
        "anchor_seq": token_to_b.anchor_seq,
        "anchor_hash": token_to_b.anchor_hash,
        "mmr_root": token_to_b.mmr_root,
        "state_root": token_to_b.state_root,
        "policy_epoch": token_to_b.policy_epoch,
        "safety_plane_epoch": token_to_b.safety_plane_epoch,
        "issued_at_unix": 5_025,
        "expires_at_unix": 5_145,
        "self_reference": token_to_b.self_reference,
    }
    forged_return_token = ContinuityReplayToken(
        **forged_return_fields,
        token_mac=wg_a._compute_replay_token_mac(forged_return_fields),
    )
    wg_a_restarted = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-A",
        replay_secret=replay_secret,
    )
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg_a_restarted.resume_session_with_replay_token(
            forged_return_token,
            session_id="inst-A",
            now_unix=5_030,
        )


def test_commit_and_export_reject_explicit_self_reference_depth_regression_and_lineage_reset(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se commit_atomic_snapshot ou ASM.export_snapshot aceitar regressão explícita 8 -> 0, reset de linhagem ou formato plano."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import MAX_SELF_REFERENCE_DEPTH, SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    storage_dir = tmp_path / "softspace2_explicit_depth_regression"
    replay_secret = b"arkhe-softspace2-depth-reg-32by!"
    _, memory, _ = _seed_anchored_receipts(count=2)

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:explicit-depth-regression",
    )
    assert receipt.is_valid_pass is True

    deep_lineage = tuple(f"inst-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH + 1))
    deep_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH,
        lineage_hashes=deep_lineage,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    # Envelope com regressão explícita de profundidade (8 -> 0) preservando prefixo válido.
    regressed_depth_env = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=deep_lineage,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    # Envelope com reset explícito de prefixo na mesma profundidade máxima.
    divergent_same_depth_env = SelfReferenceEnvelope(
        recursion_depth=MAX_SELF_REFERENCE_DEPTH,
        lineage_hashes=tuple(
            f"forged-{i}:0x{i + 1:064x}" for i in range(MAX_SELF_REFERENCE_DEPTH + 1)
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    # Envelope com formato plano legado ('fresh-root').
    flat_lineage_env = SelfReferenceEnvelope(
        recursion_depth=0,
        lineage_hashes=("fresh-root",),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    # 1. EpisodicMemoryWormGraphAdapter.commit_atomic_snapshot bloqueia regressão 8 -> 0, reset de prefixo e formato plano.
    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-8",
        replay_secret=replay_secret,
    )
    anchor_deep = wg.commit_atomic_snapshot(timestamp_unix=6_000, self_reference=deep_env)
    assert wg._last_self_reference == deep_env

    for bad_env, expected_match in (
        (regressed_depth_env, "FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION"),
        (divergent_same_depth_env, "FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN"),
        (
            flat_lineage_env,
            "FAIL_CLOSED:SELF_REFERENCE_ENVELOPE_VIOLATION:self_reference_invalid_lineage_format",
        ),
    ):
        with pytest.raises(SelfReferenceContinuityError, match=expected_match):
            wg.commit_atomic_snapshot(timestamp_unix=6_010, self_reference=bad_env)
        assert wg._last_self_reference == deep_env
        assert wg._last_anchor == anchor_deep

    # 2. AutonomousStateManager.export_snapshot bloqueia regressão 8 -> 0, reset de prefixo e formato plano.
    asm = AutonomousStateManager(max_active_slots=3)
    asm.retain_with_uncertainty(
        "slot-deep",
        "digest-deep",
        uncertainty=0.1,
        relevance_score=0.9,
        provenance_refs=("inst-8:step:0",),
    )
    snap_deep = asm.export_snapshot(instance_id="inst-8", self_reference=deep_env)
    assert snap_deep.self_reference == deep_env
    assert asm._last_self_reference == deep_env

    for bad_env, expected_match in (
        (regressed_depth_env, "FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION"),
        (divergent_same_depth_env, "FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN"),
        (
            flat_lineage_env,
            "FAIL_CLOSED:SELF_REFERENCE_ENVELOPE_VIOLATION:self_reference_invalid_lineage_format",
        ),
    ):
        with pytest.raises(SelfReferenceContinuityError, match=expected_match):
            asm.export_snapshot(instance_id="inst-8", self_reference=bad_env)
        assert asm._last_self_reference == deep_env


def test_issue_continuity_replay_token_rejects_explicit_self_reference_depth_regression_and_cycle(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se issue_continuity_replay_token aceitar regressão de profundidade, reset ou ciclo com self_reference explícito."""
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    storage_dir = tmp_path / "softspace2_issue_token_handoff_guard"
    replay_secret = b"arkhe-softspace2-issue-guard-32b"
    _, memory, _ = _seed_anchored_receipts(count=2)

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:issue-token-handoff-guard",
    )
    assert receipt.is_valid_pass is True

    base_lineage = tuple(f"inst-{i}:0x{i + 1:064x}" for i in range(4))
    base_env = SelfReferenceEnvelope(
        recursion_depth=4,
        lineage_hashes=base_lineage,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-3",
        replay_secret=replay_secret,
    )
    anchor_base = wg.commit_atomic_snapshot(timestamp_unix=7_000, self_reference=base_env)
    assert wg._last_self_reference == base_env

    regressed_env = SelfReferenceEnvelope(
        recursion_depth=2,
        lineage_hashes=(*base_lineage, f"inst-3:{anchor_base.anchor_hash}"),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    reset_lineage_env = SelfReferenceEnvelope(
        recursion_depth=5,
        lineage_hashes=tuple(f"forged-{i}:0x{i + 10:064x}" for i in range(5)),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    valid_extended_env = SelfReferenceEnvelope(
        recursion_depth=5,
        lineage_hashes=(*base_lineage, f"inst-3:{anchor_base.anchor_hash}"),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION",
    ):
        wg.issue_continuity_replay_token(
            target_session_id="inst-4",
            now_unix=7_010,
            ttl_secs=120,
            self_reference=regressed_env,
        )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN",
    ):
        wg.issue_continuity_replay_token(
            target_session_id="inst-4",
            now_unix=7_010,
            ttl_secs=120,
            self_reference=reset_lineage_env,
        )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg.issue_continuity_replay_token(
            target_session_id="inst-1",
            now_unix=7_010,
            ttl_secs=120,
            self_reference=valid_extended_env,
        )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        wg.issue_continuity_replay_token(
            target_session_id="inst-4",
            now_unix=7_010,
            ttl_secs=120,
            self_reference=base_env,
        )

    token_ok = wg.issue_continuity_replay_token(
        target_session_id="inst-4",
        now_unix=7_010,
        ttl_secs=120,
        self_reference=valid_extended_env,
    )
    assert token_ok.self_reference is not None
    assert token_ok.self_reference["recursion_depth"] == 5


def test_resume_session_with_replay_token_rejects_depth_regression_against_persisted_and_prerecovery_lineage(
    tmp_path: Path,
) -> None:
    """Guardrail 1: falha se resume_session_with_replay_token ignorar regressão/reset contra recovered_self_ref ou pre_recovery_self_ref."""
    from arkhe_runtime.episodic_memory import (
        ContinuityReplayToken,
        SelfReferenceContinuityError,
        serialize_self_reference_envelope,
        validate_cross_instance_handoff_transition,
    )
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    storage_dir = tmp_path / "softspace2_resume_multi_baseline_guard"
    replay_secret = b"arkhe-softspace2-multi-base-32b!"
    _, memory, _ = _seed_anchored_receipts(count=2)

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:resume-multi-baseline-guard",
    )
    assert receipt.is_valid_pass is True

    # 1. Baseline persistida (recovered_self_ref) em profundidade 3.
    persisted_lineage = tuple(f"inst-{i}:0x{i + 1:064x}" for i in range(3))
    persisted_env = SelfReferenceEnvelope(
        recursion_depth=3,
        lineage_hashes=persisted_lineage,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    wg_origin = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-2",
        replay_secret=replay_secret,
    )
    anchor_persisted = wg_origin.commit_atomic_snapshot(
        timestamp_unix=8_000,
        self_reference=persisted_env,
    )

    def _forge_token(
        env: SelfReferenceEnvelope, *, target_session: str, token_id: str
    ) -> ContinuityReplayToken:
        fields = {
            "token_id": token_id,
            "source_session_id": "inst-2",
            "target_session_id": target_session,
            "anchor_seq": anchor_persisted.anchor_seq,
            "anchor_hash": anchor_persisted.anchor_hash,
            "mmr_root": anchor_persisted.mmr_root,
            "state_root": anchor_persisted.state_root,
            "policy_epoch": anchor_persisted.policy_epoch,
            "safety_plane_epoch": anchor_persisted.safety_plane_epoch,
            "issued_at_unix": 8_010,
            "expires_at_unix": 8_200,
            "self_reference": serialize_self_reference_envelope(env),
        }
        return ContinuityReplayToken(
            **fields,
            token_mac=wg_origin._compute_replay_token_mac(fields),
        )

    regressed_vs_persisted = SelfReferenceEnvelope(
        recursion_depth=1,
        lineage_hashes=(*persisted_lineage, f"inst-2:{anchor_persisted.anchor_hash}"),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    reset_vs_persisted = SelfReferenceEnvelope(
        recursion_depth=4,
        lineage_hashes=tuple(f"forged-{i}:0x{i + 20:064x}" for i in range(4)),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    wg_fresh = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-3",
        replay_secret=replay_secret,
    )
    assert wg_fresh._last_self_reference is None

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION",
    ):
        wg_fresh.resume_session_with_replay_token(
            _forge_token(regressed_vs_persisted, target_session="inst-3", token_id="crt-reg-1"),
            session_id="inst-3",
            now_unix=8_020,
        )
    assert wg_fresh._last_self_reference is None
    assert "crt-reg-1" not in wg_fresh._used_replay_tokens

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN",
    ):
        wg_fresh.resume_session_with_replay_token(
            _forge_token(reset_vs_persisted, target_session="inst-3", token_id="crt-rst-1"),
            session_id="inst-3",
            now_unix=8_020,
        )
    assert wg_fresh._last_self_reference is None
    assert "crt-rst-1" not in wg_fresh._used_replay_tokens

    # 2. Composição multi-baseline: token válido contra recovered_self_ref (depth 3 -> 4),
    # mas regressivo contra pre_recovery_self_ref (depth 5 -> 4), preservando rollback atômico.
    token_valid_from_persisted = wg_origin.issue_continuity_replay_token(
        target_session_id="inst-5",
        now_unix=8_030,
        ttl_secs=180,
    )
    assert token_valid_from_persisted.self_reference is not None
    assert token_valid_from_persisted.self_reference["recursion_depth"] == 4

    pre_recovery_env = SelfReferenceEnvelope(
        recursion_depth=5,
        lineage_hashes=(
            *persisted_lineage,
            f"inst-3:0x{'3' * 64}",
            f"inst-4:0x{'4' * 64}",
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    wg_with_prerecovery = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="inst-5",
        replay_secret=replay_secret,
    )
    wg_with_prerecovery._last_self_reference = pre_recovery_env

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION",
    ):
        wg_with_prerecovery.resume_session_with_replay_token(
            token_valid_from_persisted,
            session_id="inst-5",
            now_unix=8_040,
        )
    assert wg_with_prerecovery._last_self_reference == pre_recovery_env
    assert token_valid_from_persisted.token_id not in wg_with_prerecovery._used_replay_tokens

    # 3. Contrato direto do helper com múltiplos baselines e detecção de anchor_hash já visitado.
    valid_candidate = SelfReferenceEnvelope(
        recursion_depth=6,
        lineage_hashes=(
            *pre_recovery_env.lineage_hashes,
            f"inst-5:0x{'5' * 64}",
        ),
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )
    validate_cross_instance_handoff_transition(
        valid_candidate,
        baselines=(persisted_env, pre_recovery_env),
        target_instance_id="inst-6",
        context="test_direct_multi_baseline",
        anchor_hash=f"0x{'9' * 64}",
    )
    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        validate_cross_instance_handoff_transition(
            valid_candidate,
            baselines=(persisted_env, pre_recovery_env),
            target_instance_id="inst-6",
            context="test_direct_multi_baseline",
            anchor_hash=f"0x{'4' * 64}",
        )


def test_asm_restore_snapshot_rejects_self_reference_depth_regression_and_lineage_reset() -> None:
    """Guardrail 1: falha se AutonomousStateManager.restore_snapshot aceitar regressão de profundidade ou reset de linhagem."""
    from arkhe_runtime.autonomous_state_management import AutonomousStateManager
    from arkhe_runtime.episodic_memory import SelfReferenceContinuityError
    from arkhe_runtime.metacognition import SelfReferenceEnvelope
    from arkhe_runtime.operational_governance import issue_constitutional_receipt

    receipt = issue_constitutional_receipt(
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        target_scope="test:asm-restore-handoff-guard",
    )
    assert receipt.is_valid_pass is True

    base_lineage = tuple(f"asm-inst-{i}:0x{i + 1:064x}" for i in range(4))
    base_env = SelfReferenceEnvelope(
        recursion_depth=4,
        lineage_hashes=base_lineage,
        phi_c=0.85,
        declared_effect="prepare_evidence_bundle",
        constitutional_receipt_digest=receipt.receipt_digest,
        constitution_sha256=receipt.constitution_sha256,
        target_scope=receipt.target_scope,
    )

    asm_target = AutonomousStateManager(max_active_slots=3)
    asm_target.retain_with_uncertainty(
        "slot-baseline",
        "digest-baseline",
        uncertainty=0.1,
        relevance_score=0.9,
        provenance_refs=("asm-inst-3:step:0",),
    )
    asm_target.export_snapshot(instance_id="asm-inst-3", self_reference=base_env)
    assert asm_target._last_self_reference == base_env

    def _build_snapshot_with_env(env: SelfReferenceEnvelope, *, source_id: str) -> object:
        asm_src = AutonomousStateManager(max_active_slots=3)
        asm_src.retain_with_uncertainty(
            "slot-incoming",
            "digest-incoming",
            uncertainty=0.2,
            relevance_score=0.85,
            provenance_refs=(f"{source_id}:step:0",),
        )
        return asm_src.export_snapshot(instance_id=source_id, self_reference=env)

    regressed_snap = _build_snapshot_with_env(
        SelfReferenceEnvelope(
            recursion_depth=1,
            lineage_hashes=(*base_lineage, f"asm-src:0x{'a' * 64}"),
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        ),
        source_id="asm-src",
    )
    reset_snap = _build_snapshot_with_env(
        SelfReferenceEnvelope(
            recursion_depth=5,
            lineage_hashes=tuple(f"forged-asm-{i}:0x{i + 30:064x}" for i in range(5)),
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        ),
        source_id="asm-forged",
    )
    valid_extended_snap = _build_snapshot_with_env(
        SelfReferenceEnvelope(
            recursion_depth=5,
            lineage_hashes=(*base_lineage, f"asm-src:0x{'b' * 64}"),
            phi_c=0.85,
            declared_effect="prepare_evidence_bundle",
            constitutional_receipt_digest=receipt.receipt_digest,
            constitution_sha256=receipt.constitution_sha256,
            target_scope=receipt.target_scope,
        ),
        source_id="asm-src",
    )

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_DEPTH_REGRESSION",
    ):
        asm_target.restore_snapshot(regressed_snap, target_instance_id="asm-inst-4")
    assert asm_target._last_self_reference == base_env
    assert "slot-baseline" in asm_target._slots
    assert "slot-incoming" not in asm_target._slots

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_LINEAGE_RESET_FORBIDDEN",
    ):
        asm_target.restore_snapshot(reset_snap, target_instance_id="asm-inst-4")
    assert asm_target._last_self_reference == base_env
    assert "slot-baseline" in asm_target._slots

    with pytest.raises(
        SelfReferenceContinuityError,
        match="FAIL_CLOSED:SELF_REFERENCE_CROSS_INSTANCE_CYCLE",
    ):
        asm_target.restore_snapshot(valid_extended_snap, target_instance_id="asm-inst-2")
    assert asm_target._last_self_reference == base_env

    restored = asm_target.restore_snapshot(valid_extended_snap, target_instance_id="asm-inst-4")
    assert restored.self_reference.recursion_depth == 5
    assert asm_target._last_self_reference == restored.self_reference
    assert "slot-incoming" in asm_target._slots


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "0xaa" + ("\n" * 60) + "bb",
        "A" * 64,
        "0x" + ("A" * 64),
    ],
)
def test_episodic_memory_hex_validators_reject_whitespace_and_uppercase(bad_hex: str) -> None:
    """Validadores hex de episodic_memory devem rejeitar whitespace interno e hex maiúsculo."""
    from arkhe_runtime.episodic_memory import (
        EpisodicMemoryVerificationError,
        _is_non_zero_hex,
        _normalize_hex32,
    )

    with pytest.raises(EpisodicMemoryVerificationError):
        _normalize_hex32(bad_hex)
    assert _is_non_zero_hex(bad_hex, exact_len=64) is False
    assert _is_non_zero_hex(bad_hex) is False


def test_m3_m6_rejects_whitespace_and_invalid_hex_in_receipt_log_and_pii_vault(
    tmp_path: Path,
) -> None:
    """Rejeita whitespace interno e hex inválido em decode_receipt_anchored_log, _load_vault_and_keys e read_subject_pii_payload."""
    from arkhe_runtime.episodic_memory import (
        RECEIPT_ANCHORED_TOPIC0,
        EpisodicMemoryVerificationError,
        decode_receipt_anchored_log,
    )

    base_topics = [
        RECEIPT_ANCHORED_TOPIC0,
        "0x" + ("11" * 32),
        ZERO_BYTES32_HEX,
        "0x" + ("22" * 32),
    ]
    valid_data_hex = "0x" + ("aa" * 32) + f"{1:064x}" + ("bb" * 32)
    valid_log = {
        "topics": base_topics,
        "data": valid_data_hex,
        "blockNumber": "0x1",
        "transactionHash": "0x" + ("33" * 32),
    }

    # Sanidade positiva: hex válido (minúsculo e maiúsculo) decodifica corretamente.
    decoded_valid = decode_receipt_anchored_log(valid_log)
    assert decoded_valid.sequence == 1
    assert decoded_valid.chat_seed == "0x" + ("aa" * 32)
    assert decoded_valid.mmr_root == "0x" + ("bb" * 32)
    decoded_upper = decode_receipt_anchored_log(
        {**valid_log, "data": "0x" + valid_data_hex[2:].upper()}
    )
    assert decoded_upper.chat_seed == decoded_valid.chat_seed
    assert decoded_upper.mmr_root == decoded_valid.mmr_root

    # Caso 1: `decode_receipt_anchored_log` rejeita whitespace interno que truncaria `raw_data` para < 96 bytes.
    whitespace_data = "0x" + "aa" + (" " * 188) + "bb"
    with pytest.raises(EpisodicMemoryVerificationError):
        decode_receipt_anchored_log({**valid_log, "data": whitespace_data})

    # Caso 2: `decode_receipt_anchored_log` rejeita caracteres não-hex sem vazar `ValueError`.
    invalid_hex_data = "0x" + ("zz" * 96)
    with pytest.raises(EpisodicMemoryVerificationError):
        decode_receipt_anchored_log({**valid_log, "data": invalid_hex_data})

    # Prepara cofre PII e chaves persistidas para casos 3–6.
    storage_dir = tmp_path / "wormgraph_hex_hardening"
    replay_secret = b"arkhe-softspace2-hex-hardening!!"
    _, memory, receipt_hashes = _seed_anchored_receipts(count=2)
    wg = EpisodicMemoryWormGraphAdapter(
        memory,
        verify=True,
        storage_dir=storage_dir,
        session_id="session-hex-hardening",
        replay_secret=replay_secret,
    )
    wg.commit_atomic_snapshot(timestamp_unix=1_000)
    wg.store_subject_pii_payload(
        receipt_hash=receipt_hashes[0],
        subject_id="titular-hex-guard",
        pii_payload={"nome": "Valido"},
        timestamp_unix=1_010,
    )
    anchor_valid = wg.commit_atomic_snapshot(timestamp_unix=1_020)

    subject_hash = wg._hash_subject_id("titular-hex-guard")
    keys_path = storage_dir / "subject_keys.json"
    original_keys_text = keys_path.read_text(encoding="utf-8")

    # Caso 3: `_load_vault_and_keys` rejeita whitespace interno na DEK AES-256 em `subject_keys.json`.
    keys_path.write_text(
        json.dumps(
            {
                "active_keys": {subject_hash: "aa" + (" " * 60) + "bb"},
                "shredded_subjects": {},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:KEY_VAULT_CORRUPTION"):
        wg.recover_from_crash()

    # Caso 4: `_load_vault_and_keys` rejeita hex inválido, tamanho incorreto e não-string na DEK.
    for bad_dek in ("zz" * 32, "aa" * 16, 12345):
        keys_path.write_text(
            json.dumps(
                {
                    "active_keys": {subject_hash: bad_dek},
                    "shredded_subjects": {},
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(PersistenceContinuityError, match="FAIL_CLOSED:KEY_VAULT_CORRUPTION"):
            wg.recover_from_crash()

    # Restaura `subject_keys.json` válido e confirma recuperação saudável.
    keys_path.write_text(original_keys_text, encoding="utf-8")
    assert wg.recover_from_crash() == anchor_valid

    envelope = wg._pii_envelopes[receipt_hashes[0]]
    original_nonce_hex = str(envelope["nonce_hex"])
    original_ct_hex = str(envelope["ciphertext_hex"])

    # Caso 5: `read_subject_pii_payload` rejeita whitespace e hex inválido em `nonce_hex`.
    for bad_nonce in (
        f" {original_nonce_hex} ",
        f"{original_nonce_hex[:12]} {original_nonce_hex[12:]}",
        "zz" * 12,
        "aa" * 8,
    ):
        envelope["nonce_hex"] = bad_nonce
        with pytest.raises(
            PersistenceContinuityError, match="FAIL_CLOSED:PII_DECRYPT_INTEGRITY_ERROR"
        ):
            wg.read_subject_pii_payload(
                receipt_hash=receipt_hashes[0],
                subject_id="titular-hex-guard",
            )
    envelope["nonce_hex"] = original_nonce_hex

    # Caso 6: `read_subject_pii_payload` rejeita whitespace, hex inválido, vazio ou ímpar em `ciphertext_hex`.
    for bad_ct in (
        f" {original_ct_hex} ",
        f"{original_ct_hex[:8]} {original_ct_hex[8:]}",
        "zz" * 16,
        "",
        "abc",
    ):
        envelope["ciphertext_hex"] = bad_ct
        with pytest.raises(
            PersistenceContinuityError, match="FAIL_CLOSED:PII_DECRYPT_INTEGRITY_ERROR"
        ):
            wg.read_subject_pii_payload(
                receipt_hash=receipt_hashes[0],
                subject_id="titular-hex-guard",
            )
    envelope["ciphertext_hex"] = original_ct_hex

    # Confirma leitura válida após restauração do envelope íntegro.
    assert wg.read_subject_pii_payload(
        receipt_hash=receipt_hashes[0],
        subject_id="titular-hex-guard",
    ) == {"nome": "Valido"}
