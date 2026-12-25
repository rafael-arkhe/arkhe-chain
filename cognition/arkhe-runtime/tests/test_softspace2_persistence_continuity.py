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
from arkhe_runtime.action_gate_client import ActionGateClient, LocalActionGateSimulator
from arkhe_runtime.episodic_memory import (
    RETRACTION_PAYLOAD_DOMAIN,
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
