//! Testes negativos fail-first para o protocolo de beacon `LEASH` (`168B` / child `17B/s`, `R-I16`)
//! e o verificador de Kill Físico 3/5 custódios (`R-I07..R-I09`) acoplados ao `Warden W2` e `Warden W4`.

use arkhe_heartbeat_bridge::leash_beacon::{
    verify_zombie_bound, InMemoryWardenW2Latch, InMemoryWardenW4Sink, LeashBeaconFrame,
    LeashChildBeaconFrame, LeashChildMacKey, LeashError, LeashLivenessGate, OutcomeKind,
    PhysicalChannelFault, PhysicalCustodianShare, PhysicalKillDecision, PhysicalKillError,
    PhysicalKillQuorum, WardenW2LatchSink, ZombieBoundParams, LEASH_BEACON_FRAME_BYTES,
    LEASH_CHILD_BEACON_BYTES,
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
