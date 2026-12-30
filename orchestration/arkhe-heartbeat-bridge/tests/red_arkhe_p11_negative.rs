//! Testes negativos fail-first para o protocolo de beacon `LEASH` (`168B` / child `17B/s`, `R-I16`)
//! e o verificador de Kill Físico 3/5 custódios (`R-I07..R-I09`) acoplados ao `Warden W2` e `Warden W4`.

use arkhe_heartbeat_bridge::leash_beacon::{
    verify_zombie_bound, InMemoryWardenW2Latch, InMemoryWardenW4Sink, LeashBeaconFrame,
    LeashChildBeaconFrame, LeashChildMacKey, LeashError, LeashLivenessGate, OutcomeKind,
    PhysicalChannelFault, PhysicalCustodianShare, PhysicalKillDecision, PhysicalKillError,
    PhysicalKillQuorum, WardenW2LatchRecord, WardenW2LatchSink, ZombieBoundParams,
    LEASH_BEACON_FRAME_BYTES, LEASH_CHILD_BEACON_BYTES, LEASH_CHILD_MAC_DOMAIN, LEASH_CHILD_TAG,
    MAX_TRACKED_QUORUM_EPOCHS,
};
use arkhe_safety_protocol::MonotonicTimestampNs;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::{collections::BTreeMap, sync::Arc};

fn make_custodian_keys() -> (Vec<(String, SigningKey)>, BTreeMap<String, VerifyingKey>) {
    let mut keys = Vec::new();
    let mut registry = BTreeMap::new();
    for idx in 1u8..=5 {
        let id = format!("custodian-{idx}");
        let sk = SigningKey::from_bytes(&[0x30 + idx; 32]);
        registry.insert(id.clone(), sk.verifying_key());
        keys.push((id, sk));
    }
    (keys, registry)
}

fn worker_hash(label: &str) -> [u8; 32] {
    *blake3::hash(label.as_bytes()).as_bytes()
}

/// `T-R-07`: sub-quórum 2/5 custódios nunca dispara nem autoriza override silencioso;
/// falha fechada validada.
#[test]
fn t_r_07_sub_quorum_two_of_five_never_triggers_or_overrides_silently() {
    let (keys, registry) = make_custodian_keys();
    let w2 = Arc::new(InMemoryWardenW2Latch::new());
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum =
        PhysicalKillQuorum::new(registry, w2.clone(), w4.clone()).expect("quórum 5 custódios");

    let now = MonotonicTimestampNs::from_millis(10_000);
    let share1 = PhysicalCustodianShare::sign(
        &keys[0].0,
        &keys[0].1,
        1,
        [0x01; 16],
        "emergencia fisica unidade-01",
        now,
    )
    .expect("share 1 válido");
    let d1 = quorum.submit_share(share1, now).expect("sub-quórum 1/5");
    assert_eq!(
        d1,
        PhysicalKillDecision::SubQuorumPending {
            epoch: 1,
            valid_distinct_shares: 1,
            required: 3,
        }
    );

    let share2 = PhysicalCustodianShare::sign(
        &keys[1].0,
        &keys[1].1,
        1,
        [0x02; 16],
        "emergencia fisica unidade-01",
        MonotonicTimestampNs::from_millis(10_050),
    )
    .expect("share 2 válido");
    let d2 = quorum
        .submit_share(share2, MonotonicTimestampNs::from_millis(10_050))
        .expect("sub-quórum 2/5");
    assert_eq!(
        d2,
        PhysicalKillDecision::SubQuorumPending {
            epoch: 1,
            valid_distinct_shares: 2,
            required: 3,
        }
    );

    // Sub-quórum 2/5 nunca pode disparar Warden W2 nem emitir OutcomeReport de kill no Warden W4.
    assert!(
        !quorum.is_latched(),
        "T-R-07: sub-quórum 2/5 não pode acionar latch"
    );
    assert!(
        !w2.is_latched(),
        "T-R-07: Warden W2 deve permanecer destravado em 2/5"
    );
    assert!(
        w4.reports().is_empty(),
        "T-R-07: Warden W4 não deve receber OutcomeReport em sub-quórum 2/5"
    );

    // Tentativa de exigir confirmação de quórum / override silencioso deve falhar fechado.
    let err = quorum
        .require_quorum_reached()
        .expect_err("T-R-07: require_quorum_reached deve falhar fechado em 2/5");
    assert_eq!(
        err,
        PhysicalKillError::SubQuorum {
            present: 2,
            required: 3,
        }
    );
}

/// `T-R-08`: replay de custódio duplicado (3 assinaturas de 2 custódios) rejeitado.
#[test]
fn t_r_08_duplicate_custodian_replay_three_shares_from_two_custodians_rejected() {
    let (keys, registry) = make_custodian_keys();
    let w2 = Arc::new(InMemoryWardenW2Latch::new());
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum =
        PhysicalKillQuorum::new(registry, w2.clone(), w4.clone()).expect("quórum 5 custódios");

    let t0 = MonotonicTimestampNs::from_millis(20_000);
    let s1 = PhysicalCustodianShare::sign(&keys[0].0, &keys[0].1, 7, [0xA1; 16], "kill", t0)
        .expect("share custódio 1");
    let s2 = PhysicalCustodianShare::sign(&keys[1].0, &keys[1].1, 7, [0xA2; 16], "kill", t0)
        .expect("share custódio 2");
    // 3ª assinatura proveniente novamente do custódio 1 (mesmo com nonce novo!).
    let s3_dup_custodian = PhysicalCustodianShare::sign(
        &keys[0].0,
        &keys[0].1,
        7,
        [0xA3; 16],
        "kill",
        MonotonicTimestampNs::from_millis(20_010),
    )
    .expect("share duplicado custódio 1");

    quorum.submit_share(s1, t0).expect("1/5 aceito");
    quorum.submit_share(s2, t0).expect("2/5 aceito");

    let dup_err = quorum
        .submit_share(s3_dup_custodian, MonotonicTimestampNs::from_millis(20_010))
        .expect_err("T-R-08: 3 assinaturas de 2 custódios devem ser rejeitadas");
    assert_eq!(
        dup_err,
        PhysicalKillError::DuplicateCustodian {
            custodian_id: keys[0].0.clone(),
            epoch: 7,
        }
    );

    // Replay de nonce mesmo por um 3º custódio distinto também deve ser rejeitado.
    let s3_replayed_nonce = PhysicalCustodianShare::sign(
        &keys[2].0,
        &keys[2].1,
        7,
        [0xA2; 16],
        "kill",
        MonotonicTimestampNs::from_millis(20_020),
    )
    .expect("share com nonce reutilizado");
    let nonce_err = quorum
        .submit_share(s3_replayed_nonce, MonotonicTimestampNs::from_millis(20_020))
        .expect_err("T-R-08: replay de nonce deve ser rejeitado");
    assert_eq!(
        nonce_err,
        PhysicalKillError::ReplayedNonce {
            custodian_id: keys[2].0.clone(),
        }
    );

    assert!(!quorum.is_latched(), "T-R-08: latch não pode disparar");
    assert!(!w2.is_latched(), "T-R-08: Warden W2 não pode travar");
    assert!(
        w4.reports().is_empty(),
        "T-R-08: Warden W4 sem OutcomeReport"
    );
}

/// `T-R-09`: falha/corrupção no canal físico entra em estado seguro/latched fail-closed.
#[test]
fn t_r_09_physical_channel_fault_or_corruption_enters_safe_latched_fail_closed() {
    let (_keys, registry) = make_custodian_keys();
    let w2 = Arc::new(InMemoryWardenW2Latch::new());
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum =
        PhysicalKillQuorum::new(registry, w2.clone(), w4.clone()).expect("quórum 5 custódios");

    // 1. Corrupção bruta no canal físico via ingest_physical_channel_bytes.
    let corrupt_ts = MonotonicTimestampNs::from_millis(30_000);
    let err = quorum
        .ingest_physical_channel_bytes(b"\xff\xfe{corrupted-physical-bus", corrupt_ts)
        .expect_err("T-R-09: pacote corrompido no canal físico deve falhar fechado");
    assert!(
        matches!(err, PhysicalKillError::InvalidShare(_)),
        "esperado InvalidShare para corrupção no canal físico, obtido: {err:?}"
    );
    assert!(
        quorum.is_latched(),
        "T-R-09: quórum deve entrar em estado seguro/latched após corrupção no canal físico"
    );
    assert!(
        w2.is_latched(),
        "T-R-09: Warden W2 deve acionar latch persistente imediatamente"
    );
    let reports = w4.reports();
    assert_eq!(
        reports.len(),
        1,
        "T-R-09: Warden W4 deve registrar 1 OutcomeReport"
    );
    assert_eq!(reports[0].warden, "W4");
    assert_eq!(reports[0].invariant_code, "R-I09");
    assert_eq!(
        reports[0].outcome_kind,
        OutcomeKind::PhysicalChannelFaultLatched
    );
    assert!(reports[0].latched_w2);

    // 2. Portão LEASH acoplado ao mesmo Warden W2 deve bloquear execução imediatamente.
    let beacon_key = SigningKey::from_bytes(&[0x91; 32]);
    let child_mac_key = LeashChildMacKey::new([0xC1; 32]);
    let gate = LeashLivenessGate::new(beacon_key.verifying_key(), child_mac_key, 5_000)
        .with_wardens(w2.clone(), w4.clone());
    let auth_err = gate
        .authorize_worker(worker_hash("worker-alpha"), corrupt_ts)
        .expect_err("T-R-09: LeashLivenessGate acoplado ao Warden W2 latched deve bloquear");
    assert_eq!(auth_err, LeashError::WardenW2Latched);

    // 3. Falha explícita de desconexão do barramento físico também aciona latch fail-closed.
    let (_keys2, registry2) = make_custodian_keys();
    let w2_b = Arc::new(InMemoryWardenW2Latch::new());
    let w4_b = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum_b =
        PhysicalKillQuorum::new(registry2, w2_b.clone(), w4_b.clone()).expect("quórum 2");
    let (latch_rec, report) = quorum_b
        .report_physical_channel_fault(
            PhysicalChannelFault::LinkDisconnected {
                detail: "corte no loop físico de emergência".into(),
            },
            corrupt_ts,
        )
        .expect("falha física deve gerar latch e OutcomeReport");
    assert_eq!(latch_rec.warden, "W2");
    assert_eq!(
        report.outcome_kind,
        OutcomeKind::PhysicalChannelFaultLatched
    );
    assert!(w2_b.is_latched());
}

/// `T-R-16`: omissão do beacon `LEASH` ou frame fora do envelope `168B/17B/s` bloqueia
/// execução automaticamente (*deny-by-omission*).
#[test]
fn t_r_16_leash_beacon_omission_or_envelope_violation_blocks_execution_deny_by_omission() {
    let beacon_key = SigningKey::from_bytes(&[0x88; 32]);
    let child_mac_key = LeashChildMacKey::new([0xC2; 32]);
    let w2 = Arc::new(InMemoryWardenW2Latch::new());
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut gate = LeashLivenessGate::new(beacon_key.verifying_key(), child_mac_key.clone(), 2_000)
        .with_wardens(w2, w4);

    let worker = worker_hash("capability-actuator-01");
    let t0 = MonotonicTimestampNs::from_millis(50_000);

    // 1. Omissão total de beacon -> deny-by-omission imediato.
    assert_eq!(
        gate.authorize_worker(worker, t0),
        Err(LeashError::BeaconOmitted)
    );
    assert!(!gate.is_worker_alive(worker, t0));

    // 2. Frame fora do envelope de 168 bytes (167B e 169B) -> rejeitado fail-closed.
    let short_frame = vec![0u8; LEASH_BEACON_FRAME_BYTES - 1];
    assert!(matches!(
        gate.ingest_beacon_bytes(&short_frame, t0),
        Err(LeashError::InvalidFrameEnvelope {
            expected_bytes: LEASH_BEACON_FRAME_BYTES,
            actual_bytes: 167,
            ..
        })
    ));
    let long_frame = vec![0u8; LEASH_BEACON_FRAME_BYTES + 1];
    assert!(matches!(
        gate.ingest_beacon_bytes(&long_frame, t0),
        Err(LeashError::InvalidFrameEnvelope {
            expected_bytes: LEASH_BEACON_FRAME_BYTES,
            actual_bytes: 169,
            ..
        })
    ));
    assert!(!gate.is_worker_alive(worker, t0));

    // 3. Beacon LEASH válido de exatos 168 bytes autoriza execução dentro da janela monotônica.
    let frame = LeashBeaconFrame::sign(&beacon_key, 1, t0, 2_000, worker, [0x11; 8])
        .expect("assinar frame LEASH 168B");
    let raw = frame.encode();
    assert_eq!(raw.len(), LEASH_BEACON_FRAME_BYTES);
    gate.ingest_beacon_bytes(&raw, t0)
        .expect("ingerir beacon LEASH 168B válido");
    assert!(gate.is_worker_alive(worker, MonotonicTimestampNs::from_millis(51_500)));

    // 4. Child beacon fora do tamanho 17B (16B e 18B) é rejeitado fail-closed.
    assert!(matches!(
        gate.ingest_child_beacon_bytes(
            worker,
            &[0u8; LEASH_CHILD_BEACON_BYTES - 1],
            MonotonicTimestampNs::from_millis(51_600)
        ),
        Err(LeashError::InvalidFrameEnvelope {
            expected_bytes: LEASH_CHILD_BEACON_BYTES,
            actual_bytes: 16,
            ..
        })
    ));
    assert!(matches!(
        gate.ingest_child_beacon_bytes(
            worker,
            &[0u8; LEASH_CHILD_BEACON_BYTES + 1],
            MonotonicTimestampNs::from_millis(51_600)
        ),
        Err(LeashError::InvalidFrameEnvelope {
            expected_bytes: LEASH_CHILD_BEACON_BYTES,
            actual_bytes: 18,
            ..
        })
    ));

    // 5. Novo beacon pai válido para testar taxa child > 17B/s (2 frames de 17B em 200ms).
    let t_child_base = MonotonicTimestampNs::from_millis(52_000);
    let frame2 = LeashBeaconFrame::sign(&beacon_key, 2, t_child_base, 2_000, worker, [0x22; 8])
        .expect("assinar frame LEASH época 2");
    gate.ingest_beacon_bytes(&frame2.encode(), t_child_base)
        .expect("ingerir beacon época 2");

    let child1 = LeashChildBeaconFrame::build(
        worker,
        beacon_key.verifying_key().to_bytes(),
        &child_mac_key,
        2,
        1,
    );
    assert_eq!(child1.encode().len(), LEASH_CHILD_BEACON_BYTES);
    gate.ingest_child_beacon_bytes(worker, &child1.encode(), t_child_base)
        .expect("1º child beacon 17B em 1s deve ser aceito");

    let child2 = LeashChildBeaconFrame::build(
        worker,
        beacon_key.verifying_key().to_bytes(),
        &child_mac_key,
        2,
        2,
    );
    let rate_err = gate
        .ingest_child_beacon_bytes(
            worker,
            &child2.encode(),
            MonotonicTimestampNs::from_millis(52_200),
        )
        .expect_err("T-R-16: 2º child beacon em <1s viola envelope 17B/s");
    assert!(matches!(
        rate_err,
        LeashError::ChildRateLimitExceeded {
            max_bytes_per_sec: 17,
            ..
        }
    ));
    // Após violação de envelope 17B/s, o worker é bloqueado automaticamente.
    assert!(
        !gate.is_worker_alive(worker, MonotonicTimestampNs::from_millis(52_200)),
        "T-R-16: violação de 17B/s deve revogar/bloquear execução automaticamente"
    );

    // 6. Expiração por omissão após a janela monotônica (deny-by-omission).
    let t_rearm = MonotonicTimestampNs::from_millis(60_000);
    let frame3 = LeashBeaconFrame::sign(&beacon_key, 3, t_rearm, 1_000, worker, [0x33; 8])
        .expect("assinar frame LEASH época 3");
    gate.ingest_beacon_bytes(&frame3.encode(), t_rearm)
        .expect("ingerir beacon época 3");
    assert!(gate.is_worker_alive(worker, MonotonicTimestampNs::from_millis(60_999)));
    assert!(matches!(
        gate.authorize_worker(worker, MonotonicTimestampNs::from_millis(61_001)),
        Err(LeashError::BeaconExpired { .. })
    ));
}

/// Consumidor integrado (`R-I07..R-I09` + `Warden W2/W4` + `HeartbeatBridge`):
/// 3/5 custódios distintos acionam imediatamente latch persistente no `Warden W2`
/// (inclusive sobre disco), emitem `OutcomeReport` no `Warden W4` e bloqueiam
/// `HeartbeatBridge::relay_once()` em modo fail-closed.
#[tokio::test]
async fn quorum_three_of_five_engages_persistent_w2_w4_and_blocks_heartbeat_bridge() {
    use arkhe_heartbeat_bridge::{
        BridgeError, HeartbeatBridge, InMemoryXClockSource, SimulatedSafetyPlaneContract,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let (keys, registry) = make_custodian_keys();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("arkhe-w2-latch-{}-{nanos}", std::process::id()));
    let latch_file = dir.join("warden-w2.latch.json");

    let w2 = Arc::new(
        InMemoryWardenW2Latch::with_persist_path(latch_file.clone())
            .expect("criar latch W2 persistente"),
    );
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum =
        PhysicalKillQuorum::new(registry, w2.clone(), w4.clone()).expect("quórum 5 custódios");

    let xclock = Arc::new(InMemoryXClockSource::new());
    xclock
        .push_clock_end_block(1, 1_700_000_001, "hash-1")
        .unwrap();
    let contract = Arc::new(SimulatedSafetyPlaneContract::new(
        "0x1111111111111111111111111111111111111111",
        10,
        1_700_000_001,
    ));
    let bridge = HeartbeatBridge::new(
        "bridge-quorum-consumer",
        SigningKey::from_bytes(&[0x44; 32]),
        dir.join("unused.sock"),
        5_000,
        xclock,
        contract,
    )
    .with_warden_w2_latch(w2.clone());

    let t = MonotonicTimestampNs::from_millis(80_000);
    for (idx, (custodian_id, sk)) in keys.iter().enumerate().take(2) {
        let share = PhysicalCustodianShare::sign(
            custodian_id,
            sk,
            42,
            [0xB0 + idx as u8; 16],
            "kill fisico 3/5",
            t,
        )
        .unwrap();
        let dec = quorum.submit_share(share, t).unwrap();
        assert!(matches!(dec, PhysicalKillDecision::SubQuorumPending { .. }));
    }

    // 3º custódio distinto atinge 3/5 -> dispara imediatamente Warden W2 + Warden W4.
    let share3 = PhysicalCustodianShare::sign(
        &keys[2].0,
        &keys[2].1,
        42,
        [0xB2; 16],
        "kill fisico 3/5",
        MonotonicTimestampNs::from_millis(80_010),
    )
    .unwrap();
    let decision = quorum
        .submit_share(share3, MonotonicTimestampNs::from_millis(80_010))
        .expect("quórum 3/5 deve fechar com sucesso");
    match decision {
        PhysicalKillDecision::QuorumReachedLatched {
            latch_record,
            outcome_report,
        } => {
            assert_eq!(latch_record.warden, "W2");
            assert_eq!(latch_record.custodian_ids.len(), 3);
            assert_eq!(outcome_report.warden, "W4");
            assert_eq!(
                outcome_report.outcome_kind,
                OutcomeKind::PhysicalKillQuorumEngaged
            );
            assert_eq!(outcome_report.quorum_count, 3);
            assert_eq!(outcome_report.quorum_threshold, 3);
            assert!(outcome_report.latched_w2);
        }
        other => panic!("esperado QuorumReachedLatched, obtido: {other:?}"),
    }

    assert!(quorum.is_latched());
    assert!(w2.is_latched());
    assert_eq!(w4.reports().len(), 1);

    // Recarga do latch W2 a partir do disco comprova persistência entre reinícios.
    let reloaded_w2 = InMemoryWardenW2Latch::with_persist_path(latch_file)
        .expect("recarregar latch W2 persistido");
    assert!(
        reloaded_w2.is_latched(),
        "latch W2 deve permanecer ativo após recarga de disco"
    );

    // Consumidor HeartbeatBridge bloqueia relay fail-closed imediatamente.
    let relay_err = bridge
        .relay_once()
        .await
        .expect_err("HeartbeatBridge deve bloquear fail-closed com Warden W2 latched");
    assert!(
        matches!(relay_err, BridgeError::WardenW2Latched),
        "esperado BridgeError::WardenW2Latched, obtido: {relay_err:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `R-I37`: valida o bound temporal `Zombie` (`observed_age_ms <= Wmax + Δh + ϵ`) com semântica
/// fail-closed em excesso, janela nula e overflow aritmético.
#[test]
fn r_i37_zombie_bound_fails_closed_on_excess_zero_window_and_overflow() {
    let params = ZombieBoundParams {
        w_max_ms: 1_000,
        delta_h_ms: 250,
        epsilon_ms: 50,
    };

    assert_eq!(params.max_allowed_age_ms().unwrap(), 1_300);
    params
        .verify_zombie_bound(0)
        .expect("idade 0ms deve ser aceita");
    verify_zombie_bound(&params, 1_300)
        .expect("idade exatamente igual a Wmax + Δh + ϵ deve ser aceita");

    let err = params
        .verify_zombie_bound(1_301)
        .expect_err("idade Wmax + Δh + ϵ + 1 deve falhar fechado (R-I37)");
    assert_eq!(
        err,
        LeashError::ZombieBoundExceeded {
            observed_age_ms: 1_301,
            max_allowed_ms: 1_300,
            w_max_ms: 1_000,
            delta_h_ms: 250,
            epsilon_ms: 50,
        }
    );

    let zero_wmax = ZombieBoundParams {
        w_max_ms: 0,
        delta_h_ms: 100,
        epsilon_ms: 10,
    };
    assert!(matches!(
        zero_wmax.verify_zombie_bound(0),
        Err(LeashError::InvalidZombieBoundParams(_))
    ));

    let overflow_params = ZombieBoundParams {
        w_max_ms: u64::MAX,
        delta_h_ms: 1,
        epsilon_ms: 0,
    };
    assert!(matches!(
        overflow_params.verify_zombie_bound(0),
        Err(LeashError::InvalidZombieBoundParams(_))
    ));
}

/// `T-R-16` adversarial: observador passivo que conhece apenas `worker_id_hash`, `parent_pubkey`,
/// `epoch` e `seq` não consegue forjar um child beacon de 17B sem o `LeashChildMacKey` secreto;
/// além disso, `entry.last_epoch > u32::MAX` é rejeitado explicitamente com `ChildEpochOverflow`.
#[test]
fn t_r_16_forged_child_beacon_with_only_public_key_is_rejected() {
    let beacon_key = SigningKey::from_bytes(&[0x77; 32]);
    let shared_secret = LeashChildMacKey::new([0x5A; 32]);
    let wrong_secret = LeashChildMacKey::new([0xA5; 32]);
    let mut gate = LeashLivenessGate::new(beacon_key.verifying_key(), shared_secret.clone(), 5_000);

    let worker = worker_hash("worker-secret-mac");
    let parent_pubkey = beacon_key.verifying_key().to_bytes();
    let t0 = MonotonicTimestampNs::from_millis(100_000);

    let parent_frame = LeashBeaconFrame::sign(&beacon_key, 5, t0, 5_000, worker, [0x41; 8])
        .expect("assinar frame pai");
    gate.ingest_beacon_bytes(&parent_frame.encode(), t0)
        .expect("ingerir frame pai");

    // 1. Tentativa de forjamento usando BLAKE3 não-chaveado com dados 100% públicos.
    let mut unkeyed = blake3::Hasher::new();
    unkeyed.update(LEASH_CHILD_MAC_DOMAIN);
    unkeyed.update(&worker);
    unkeyed.update(&parent_pubkey);
    unkeyed.update(&5u32.to_le_bytes());
    unkeyed.update(&1u32.to_le_bytes());
    let mut forged_mac = [0u8; 8];
    forged_mac.copy_from_slice(&unkeyed.finalize().as_bytes()[..8]);
    let forged_unkeyed = LeashChildBeaconFrame {
        tag: LEASH_CHILD_TAG,
        epoch: 5,
        seq: 1,
        auth_mac: forged_mac,
    };
    assert_eq!(forged_unkeyed.encode().len(), LEASH_CHILD_BEACON_BYTES);

    let unkeyed_err = gate
        .ingest_child_beacon_bytes(
            worker,
            &forged_unkeyed.encode(),
            MonotonicTimestampNs::from_millis(101_000),
        )
        .expect_err("T-R-16: child beacon forjado apenas com chave pública deve ser rejeitado");
    assert!(
        matches!(unkeyed_err, LeashError::InvalidSignature(_)),
        "esperado InvalidSignature para forjamento sem chave secreta, obtido: {unkeyed_err:?}"
    );
    assert!(
        !gate.is_worker_alive(worker, MonotonicTimestampNs::from_millis(101_000)),
        "worker deve ser revogado após tentativa de forjamento de child beacon"
    );

    // 2. Tentativa com chave simétrica divergente também é rejeitada.
    let t_rearm = MonotonicTimestampNs::from_millis(102_000);
    let parent_frame_2 = LeashBeaconFrame::sign(&beacon_key, 6, t_rearm, 5_000, worker, [0x42; 8])
        .expect("assinar frame pai época 6");
    gate.ingest_beacon_bytes(&parent_frame_2.encode(), t_rearm)
        .expect("ingerir frame pai época 6");

    let forged_wrong_key = LeashChildBeaconFrame::build(worker, parent_pubkey, &wrong_secret, 6, 1);
    let wrong_key_err = gate
        .ingest_child_beacon_bytes(
            worker,
            &forged_wrong_key.encode(),
            MonotonicTimestampNs::from_millis(103_000),
        )
        .expect_err("T-R-16: child beacon com chave simétrica incorreta deve ser rejeitado");
    assert!(matches!(wrong_key_err, LeashError::InvalidSignature(_)));

    // 3. Child beacon legítimo com a chave compartilhada é aceito preservando envelope de 17B.
    let t_legit = MonotonicTimestampNs::from_millis(104_000);
    let parent_frame_3 = LeashBeaconFrame::sign(&beacon_key, 7, t_legit, 5_000, worker, [0x43; 8])
        .expect("assinar frame pai época 7");
    gate.ingest_beacon_bytes(&parent_frame_3.encode(), t_legit)
        .expect("ingerir frame pai época 7");

    let legit_child = LeashChildBeaconFrame::build(worker, parent_pubkey, &shared_secret, 7, 1);
    assert_eq!(legit_child.encode().len(), LEASH_CHILD_BEACON_BYTES);
    gate.ingest_child_beacon_bytes(
        worker,
        &legit_child.encode(),
        MonotonicTimestampNs::from_millis(105_000),
    )
    .expect("child beacon autenticado com chave compartilhada deve ser aceito");

    // 4. Época pai acima de u32::MAX falha explicitamente com ChildEpochOverflow (sem mascarar bits).
    let overflow_epoch = u64::from(u32::MAX) + 1;
    let t_overflow = MonotonicTimestampNs::from_millis(106_000);
    let parent_overflow = LeashBeaconFrame::sign(
        &beacon_key,
        overflow_epoch,
        t_overflow,
        5_000,
        worker,
        [0x44; 8],
    )
    .expect("assinar frame pai com época > u32::MAX");
    gate.ingest_beacon_bytes(&parent_overflow.encode(), t_overflow)
        .expect("ingerir frame pai com época > u32::MAX");

    let child_after_overflow =
        LeashChildBeaconFrame::build(worker, parent_pubkey, &shared_secret, 1, 1);
    let overflow_err = gate
        .ingest_child_beacon_bytes(
            worker,
            &child_after_overflow.encode(),
            MonotonicTimestampNs::from_millis(107_000),
        )
        .expect_err("T-R-16: epoch > u32::MAX deve falhar com ChildEpochOverflow");
    assert_eq!(
        overflow_err,
        LeashError::ChildEpochOverflow {
            epoch: overflow_epoch,
        }
    );
}

/// `T-R-07` adversarial: 1 único custódio enviando um share com época superior (DoS de bump de
/// época) não pode apagar os shares pendentes de outros custódios na época original; o teto
/// `MAX_TRACKED_QUORUM_EPOCHS` também falha fechado sem limpar épocas ativas.
#[test]
fn t_r_07_single_custodian_epoch_bump_cannot_wipe_other_custodians_quorum() {
    let (keys, registry) = make_custodian_keys();
    let w2 = Arc::new(InMemoryWardenW2Latch::new());
    let w4 = Arc::new(InMemoryWardenW4Sink::new());
    let mut quorum =
        PhysicalKillQuorum::new(registry, w2.clone(), w4.clone()).expect("quórum 5 custódios");

    let t0 = MonotonicTimestampNs::from_millis(200_000);
    // Custódios 1 e 2 submetem shares válidos para a época 10.
    let s1 = PhysicalCustodianShare::sign(&keys[0].0, &keys[0].1, 10, [0xD1; 16], "kill-ep10", t0)
        .expect("share 1");
    let s2 = PhysicalCustodianShare::sign(&keys[1].0, &keys[1].1, 10, [0xD2; 16], "kill-ep10", t0)
        .expect("share 2");
    assert_eq!(
        quorum.submit_share(s1, t0).expect("1/5 ep10"),
        PhysicalKillDecision::SubQuorumPending {
            epoch: 10,
            valid_distinct_shares: 1,
            required: 3,
        }
    );
    assert_eq!(
        quorum.submit_share(s2, t0).expect("2/5 ep10"),
        PhysicalKillDecision::SubQuorumPending {
            epoch: 10,
            valid_distinct_shares: 2,
            required: 3,
        }
    );

    // Custódio 5 (atacante único) tenta DoS enviando share para época muito maior (999)
    // e múltiplas épocas extras até atingir o teto MAX_TRACKED_QUORUM_EPOCHS.
    for offset in 0..(MAX_TRACKED_QUORUM_EPOCHS - 1) {
        let bogus_epoch = 999 + offset as u64;
        let mut nonce = [0xE0; 16];
        nonce[0] = (offset + 1) as u8;
        let bogus_share = PhysicalCustodianShare::sign(
            &keys[4].0,
            &keys[4].1,
            bogus_epoch,
            nonce,
            "dos-bump",
            t0,
        )
        .expect("share atacante válido");
        let dec = quorum
            .submit_share(bogus_share, t0)
            .expect("época extra dentro do teto");
        assert_eq!(
            dec,
            PhysicalKillDecision::SubQuorumPending {
                epoch: bogus_epoch,
                valid_distinct_shares: 1,
                required: 3,
            }
        );
    }

    // Próxima época nova além do teto MAX_TRACKED_QUORUM_EPOCHS deve falhar fechado sem apagar ep10.
    let overflow_share = PhysicalCustodianShare::sign(
        &keys[4].0,
        &keys[4].1,
        5_000,
        [0xEF; 16],
        "dos-overflow",
        t0,
    )
    .expect("share excedente");
    let cap_err = quorum
        .submit_share(overflow_share, t0)
        .expect_err("exceder MAX_TRACKED_QUORUM_EPOCHS deve falhar fechado");
    assert!(matches!(cap_err, PhysicalKillError::InvalidShare(_)));
    assert!(!quorum.is_latched());

    // Custódio 3 submete share na época 10 original -> deve fechar quórum 3/5 imediatamente!
    let s3 = PhysicalCustodianShare::sign(
        &keys[2].0,
        &keys[2].1,
        10,
        [0xD3; 16],
        "kill-ep10",
        MonotonicTimestampNs::from_millis(200_050),
    )
    .expect("share 3");
    let decision = quorum
        .submit_share(s3, MonotonicTimestampNs::from_millis(200_050))
        .expect("T-R-07: shares da época 10 não podem ter sido apagados pelo bump de 1 custódio");
    match decision {
        PhysicalKillDecision::QuorumReachedLatched {
            latch_record,
            outcome_report,
        } => {
            assert_eq!(latch_record.epoch, 10);
            assert_eq!(latch_record.custodian_ids.len(), 3);
            assert_eq!(
                outcome_report.outcome_kind,
                OutcomeKind::PhysicalKillQuorumEngaged
            );
        }
        other => panic!("esperado QuorumReachedLatched para época 10, obtido: {other:?}"),
    }
    assert!(quorum.is_latched());
    assert!(w2.is_latched());
    assert_eq!(w4.reports().len(), 1);
}

/// `T-R-09` adversarial: `PhysicalCustodianShare::verify` rejeita hex não-canônico F0.1
/// (maiúsculas, espaços ou comprimento divergente) e `InMemoryWardenW2Latch` com mutex
/// envenenado falha fechado sem `panic!`, mantendo `is_latched() == true`.
#[test]
fn t_r_09_share_rejects_non_canonical_hex_and_poisoned_latch_fails_closed() {
    let (keys, _registry) = make_custodian_keys();
    let t0 = MonotonicTimestampNs::from_millis(300_000);
    let valid_share =
        PhysicalCustodianShare::sign(&keys[0].0, &keys[0].1, 3, [0xF1; 16], "kill-f01", t0)
            .expect("share válido");
    let vk = keys[0].1.verifying_key();
    valid_share
        .verify(&vk)
        .expect("share canônico em hex minúsculo de 128 chars deve ser aceito");

    // 1. Hex em maiúsculas deve ser rejeitado (F0.1).
    let mut upper_share = valid_share.clone();
    upper_share.signature_hex = upper_share.signature_hex.to_ascii_uppercase();
    assert!(
        matches!(
            upper_share.verify(&vk),
            Err(PhysicalKillError::InvalidShareSignature(_))
        ),
        "T-R-09: signature_hex com letras maiúsculas deve ser rejeitado"
    );

    // 2. Hex com whitespace ao redor (sem `.trim()` permissivo) deve ser rejeitado.
    let mut padded_share = valid_share.clone();
    padded_share.signature_hex = format!(" {} ", valid_share.signature_hex);
    assert!(
        matches!(
            padded_share.verify(&vk),
            Err(PhysicalKillError::InvalidShareSignature(_))
        ),
        "T-R-09: signature_hex com espaços deve ser rejeitado"
    );

    // 3. Hex truncado (< 128 chars) deve ser rejeitado.
    let mut short_share = valid_share;
    short_share.signature_hex.truncate(126);
    assert!(
        matches!(
            short_share.verify(&vk),
            Err(PhysicalKillError::InvalidShareSignature(_))
        ),
        "T-R-09: signature_hex com tamanho diferente de 128 deve ser rejeitado"
    );

    // 4. Mutex envenenado em InMemoryWardenW2Latch falha fechado sem panic e mantém latch ativo.
    let w2 = InMemoryWardenW2Latch::new();
    w2.poison_record_for_test();
    let rec = WardenW2LatchRecord {
        warden: "W2".to_string(),
        invariant_code: "R-I09".to_string(),
        epoch: 3,
        reason: "teste mutex envenenado".to_string(),
        custodian_ids: vec![keys[0].0.clone()],
        latched_at_ns: t0,
        digest_hex: "00".repeat(32),
    };
    let latch_err = w2
        .engage_persistent_latch(rec)
        .expect_err("T-R-09: mutex envenenado deve retornar Err(WardenW2SinkFault) sem panic");
    assert!(
        matches!(latch_err, PhysicalKillError::WardenW2SinkFault(_)),
        "esperado WardenW2SinkFault para mutex envenenado, obtido: {latch_err:?}"
    );
    assert!(
        w2.is_latched(),
        "T-R-09: mesmo com mutex envenenado, o latch atômico fail-closed deve permanecer true"
    );
    assert!(
        w2.latch_record().is_none(),
        "T-R-09: latch_record não deve dar panic em mutex envenenado"
    );
}
