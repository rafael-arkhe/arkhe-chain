use arkhe_crm_bridge_cli::{
    storage::{advance_and_verify_mmr, Store},
    v2::{self, Event, Policy, Producer, Request},
    ProvenanceRecord,
};
use arkhe_verify_core::mmr::Mmr;
use ed25519_dalek::SigningKey;
use std::{
    path::PathBuf,
    sync::{Arc, Barrier},
};

fn setup() -> (Policy, SigningKey, SigningKey, Request) {
    let bridge = SigningKey::from_bytes(&[1; 32]);
    let producer = SigningKey::from_bytes(&[2; 32]);
    let record: ProvenanceRecord =
        serde_json::from_str(include_str!("../fixtures/lead.json")).unwrap();
    let policy = Policy {
        schema: 2,
        log_id: "fixture-log".into(),
        bridge_public_key: v2::public_key(&bridge),
        producers: vec![Producer {
            id: "producer-1".into(),
            public_key: v2::public_key(&producer),
            org_id: record.org_id.clone(),
            object: record.object.clone(),
            source_system: record.source_system.clone(),
            fields: vec![record.field.clone()],
        }],
        max_age_secs: 300,
        max_ttl_secs: 300,
        future_skew_secs: 5,
    };
    let event = Event {
        schema: 2,
        log_id: policy.log_id.clone(),
        event_id: "evt-1".into(),
        producer_id: "producer-1".into(),
        issued_at: 1000,
        expires_at: 1300,
        record,
    };
    let request = Request::sign(event, &producer).unwrap();
    (policy, bridge, producer, request)
}
struct Database(PathBuf);
impl Database {
    fn new() -> Self {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        Self(std::env::temp_dir().join(format!("arkhe-crm-{}.db", hex::encode(id))))
    }
    fn open(&self) -> Store {
        Store::open(&self.0).unwrap()
    }
}
impl Drop for Database {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

#[test]
fn signed_roundtrip_reopen_retry_and_export() {
    let (policy, bridge, _, request) = setup();
    let db = Database::new();
    let first = db
        .open()
        .anchor(request.clone(), &policy, &bridge, 1001)
        .unwrap();
    v2::verify(&first, &policy).unwrap();
    let retry = db.open().anchor(request, &policy, &bridge, 9999).unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(retry).unwrap()
    );
    let saved = db.open().export("evt-1", &policy).unwrap();
    assert_eq!(
        saved.checkpoint.hash().unwrap(),
        first.checkpoint.hash().unwrap()
    );
}

fn write_fixture() -> (
    Policy,
    ed25519_dalek::SigningKey,
    arkhe_crm_bridge_cli::salesforce::WriteIntent,
) {
    use arkhe_crm_bridge_cli::salesforce::WriteIntent;
    let (mut policy, bridge, producer, mut request) = setup();
    policy.producers[0].org_id = "00D000000000001AAA".into();
    request.event.record.org_id = policy.producers[0].org_id.clone();
    request.event.record.record_id = "00Q000000000001AAA".into();
    request = Request::sign(request.event, &producer).unwrap();
    let bundle = Database::new()
        .open()
        .anchor(request, &policy, &bridge, 1001)
        .unwrap();
    let intent = WriteIntent::sign(
        bundle,
        "2026-10-25T12:00:00.123Z".into(),
        &producer,
        &policy,
    )
    .unwrap();
    (policy, producer, intent)
}

#[test]
fn salesforce_write_binds_version_and_preserves_exact_expiry() {
    let (policy, _, intent) = write_fixture();
    let payload = intent
        .approval(&policy, "00D000000000001AAA", 1002)
        .unwrap();
    assert_eq!(payload["Expected_Version__c"], "2026-10-25T12:00:00.123Z");
    assert_eq!(payload["Expires_At__c"], "1970-01-01T00:21:40.000Z");
    assert_eq!(payload["New_Value__c"], "Web");
    let mut changed = intent.clone();
    changed.expected_version = "2026-10-25T12:00:00.124Z".into();
    assert!(changed.verify(&policy).is_err());
    changed = intent.clone();
    changed.bundle.request.event.record.value = serde_json::json!("Forged");
    assert!(changed.verify(&policy).is_err());
}

#[test]
fn historical_verification_cannot_authorize_expired_or_wrong_org_write() {
    let (policy, _, intent) = write_fixture();
    assert!(intent.verify(&policy).is_ok());
    assert!(intent
        .approval(&policy, "00D000000000001AAA", 1300)
        .is_err());
    assert!(intent
        .approval(&policy, "00D000000000002AAA", 1002)
        .is_err());
    assert!(intent.approval(&policy, "00D000000000001AAA", 900).is_err());
}

#[test]
fn salesforce_write_rejects_other_signer_and_noncanonical_version() {
    use arkhe_crm_bridge_cli::salesforce::WriteIntent;
    let (policy, producer, intent) = write_fixture();
    assert!(WriteIntent::sign(
        intent.bundle.clone(),
        intent.expected_version.clone(),
        &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        &policy
    )
    .is_err());
    assert!(WriteIntent::sign(
        intent.bundle,
        "2026-10-25T12:00:00Z".into(),
        &producer,
        &policy
    )
    .is_err());
}

#[test]
fn signed_checkpoint_binds_every_security_field() {
    let (policy, bridge, _, request) = setup();
    let db = Database::new();
    let valid = db.open().anchor(request, &policy, &bridge, 1001).unwrap();
    for mutation in 0..9 {
        let mut b = valid.clone();
        match mutation {
            0 => b.checkpoint.leaf_count += 1,
            1 => b.checkpoint.root = "00".repeat(32),
            2 => b.checkpoint.log_id.push('x'),
            3 => b.checkpoint.previous_checkpoint_hash = "01".repeat(32),
            4 => b.checkpoint.issued_at += 1,
            5 => b.checkpoint.policy_hash = "00".repeat(32),
            6 => b.request.event.record.value = serde_json::json!("forged"),
            7 => b.request.signature = "00".repeat(64),
            _ => b.schema = 1,
        }
        assert!(v2::verify(&b, &policy).is_err(), "mutation {mutation}");
    }
    let mut untrusted = policy.clone();
    untrusted.bridge_public_key = v2::public_key(&SigningKey::from_bytes(&[3; 32]));
    assert!(v2::verify(&valid, &untrusted).is_err());
}

#[test]
fn scope_freshness_and_replay_conflicts_leave_no_new_leaf() {
    let (policy, bridge, producer, request) = setup();
    let db = Database::new();
    let mut store = db.open();
    let first = store
        .anchor(request.clone(), &policy, &bridge, 1001)
        .unwrap();
    for mutation in 0..8 {
        let mut e = request.event.clone();
        match mutation {
            0 => e.record.value = serde_json::json!("conflicting same event id"),
            1 => {
                e.event_id = "new".into();
                e.record.field = "Secret__c".into();
            }
            2 => {
                e.event_id = "new".into();
                e.record.org_id = "other".into();
            }
            3 => {
                e.event_id = "new".into();
                e.record.source_system = "other".into();
            }
            4 => {
                e.event_id = "new".into();
                e.issued_at = 1;
                e.expires_at = 10;
            }
            5 => {
                e.event_id = "new".into();
                e.issued_at = 2000;
                e.expires_at = 2100;
            }
            6 => {
                e.event_id = "new".into();
                e.expires_at = 9999;
            }
            _ => {
                e.event_id = "new".into();
                e.log_id = "other".into();
            }
        }
        assert!(store
            .anchor(Request::sign(e, &producer).unwrap(), &policy, &bridge, 1001)
            .is_err());
    }
    let mut e = request.event;
    e.event_id = "evt-2".into();
    let second = store
        .anchor(Request::sign(e, &producer).unwrap(), &policy, &bridge, 1002)
        .unwrap();
    assert_eq!(second.checkpoint.leaf_count, 2);
    assert_eq!(
        second.checkpoint.previous_checkpoint_hash,
        first.checkpoint.hash().unwrap()
    );
    let mut bad = second.clone();
    bad.proof.hashes[0][0] ^= 1;
    assert!(v2::verify(&bad, &policy).is_err());
}

#[test]
fn failed_commit_rolls_back_replay_key_and_policy_pin() {
    let (policy, bridge, _, request) = setup();
    let db = Database::new();
    let mut store = db.open();
    let sql = rusqlite::Connection::open(&db.0).unwrap();
    sql.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON bridge_events BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
    assert!(store
        .anchor(request.clone(), &policy, &bridge, 1001)
        .is_err());
    assert_eq!(
        sql.query_row("SELECT count(*) FROM bridge_meta", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    sql.execute_batch("DROP TRIGGER fail_insert").unwrap();
    assert_eq!(
        store
            .anchor(request, &policy, &bridge, 1001)
            .unwrap()
            .checkpoint
            .leaf_count,
        1
    );
}

#[test]
fn concurrent_exact_retries_commit_once() {
    let (policy, bridge, _, request) = setup();
    let db = Database::new();
    let stores = [db.open(), db.open()];
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = stores
        .into_iter()
        .map(|mut store| {
            let barrier = barrier.clone();
            let policy = policy.clone();
            let bridge = bridge.clone();
            let request = request.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.anchor(request, &policy, &bridge, 1001).unwrap()
            })
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().unwrap().checkpoint.leaf_count, 1);
    }
}

#[test]
fn canonical_contract_ignores_json_order_and_rejects_ambiguity() {
    let (_, _, producer, request) = setup();
    // Value's default sorted object map actually reorders struct properties.
    let encoded =
        serde_json::to_string_pretty(&serde_json::to_value(&request.event).unwrap()).unwrap();
    let event: Event = serde_json::from_str(&encoded).unwrap();
    assert_eq!(
        event.canonical().unwrap(),
        request.event.canonical().unwrap()
    );
    let mut e = event.clone();
    e.record.observed_at = "2026-10-22T12:00:00+00:00".into();
    assert!(Request::sign(e, &producer).is_err());
    let mut e = event.clone();
    e.record.value = serde_json::json!(1.5);
    assert!(e.canonical().is_err());
    let mut e = event.clone();
    e.schema = 3;
    assert!(e.canonical().is_err());
    let mut e = event;
    e.record.value = serde_json::json!("1");
    let string_hash = e.hash().unwrap();
    e.record.value = serde_json::json!(1);
    assert_ne!(string_hash, e.hash().unwrap());
}

#[test]
fn frozen_v2_vector_matches_bytes_hash_and_signature() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/golden-v2.json")).unwrap();
    let event: Event = serde_json::from_str(include_str!("../fixtures/event-v2.json")).unwrap();
    let signed = Request::sign(event, &SigningKey::from_bytes(&[2; 32])).unwrap();
    assert_eq!(
        hex::encode(signed.event.canonical().unwrap()),
        vector["canonical_hex"].as_str().unwrap()
    );
    assert_eq!(
        signed.event.hash().unwrap(),
        vector["event_hash"].as_str().unwrap()
    );
    assert_eq!(signed.signature, vector["signature"].as_str().unwrap());
}

#[test]
fn policy_changes_and_corrupt_history_are_rejected() {
    let (policy, bridge, producer, request) = setup();
    let db = Database::new();
    let mut store = db.open();
    store
        .anchor(request.clone(), &policy, &bridge, 1001)
        .unwrap();
    let mut event = request.event;
    event.event_id = "evt-2".into();
    let second = Request::sign(event, &producer).unwrap();
    let mut changed = policy.clone();
    changed.max_age_secs += 1;
    assert!(store
        .anchor(second.clone(), &changed, &bridge, 1002)
        .is_err());
    let sql = rusqlite::Connection::open(&db.0).unwrap();
    sql.execute("UPDATE bridge_events SET event_hash=?1", ["00".repeat(32)])
        .unwrap();
    assert!(store.anchor(second, &policy, &bridge, 1002).is_err());
}

#[test]
fn anchors_over_200_events_with_reopen_proofs_and_corruption_detection() {
    let (policy, bridge, producer, base_request) = setup();
    let db = Database::new();
    let mut store = db.open();

    let mut previous_hash = "00".repeat(32);
    let mut saved_bundles = Vec::new();
    let mut req_42 = None;

    for i in 0u64..205 {
        let mut event = base_request.event.clone();
        event.event_id = format!("evt-bulk-{i}");
        event.record.record_id = format!("00Q000000000{i:06}");
        event.record.value = serde_json::json!(format!("val-{i}"));
        let req = Request::sign(event, &producer).unwrap();
        if i == 42 {
            req_42 = Some(req.clone());
        }
        let bundle = store.anchor(req, &policy, &bridge, 1001 + i).unwrap();
        v2::verify(&bundle, &policy).unwrap();
        assert_eq!(bundle.checkpoint.leaf_count, i + 1);
        assert_eq!(bundle.checkpoint.previous_checkpoint_hash, previous_hash);
        previous_hash = bundle.checkpoint.hash().unwrap();
        saved_bundles.push(bundle);
    }

    // Reabre o store em nova conexão e ancora mais eventos verificando continuidade da cadeia e provas.
    let mut reopened = db.open();
    for i in 205u64..210 {
        let mut event = base_request.event.clone();
        event.event_id = format!("evt-bulk-{i}");
        event.record.record_id = format!("00Q000000000{i:06}");
        event.record.value = serde_json::json!(format!("val-{i}"));
        let req = Request::sign(event, &producer).unwrap();
        let bundle = reopened.anchor(req, &policy, &bridge, 1001 + i).unwrap();
        v2::verify(&bundle, &policy).unwrap();
        assert_eq!(bundle.checkpoint.leaf_count, i + 1);
        assert_eq!(bundle.checkpoint.previous_checkpoint_hash, previous_hash);
        previous_hash = bundle.checkpoint.hash().unwrap();
        saved_bundles.push(bundle);
    }

    // Verifica exportação e integridade das provas históricas após reabertura.
    for idx in [0usize, 42, 100, 204, 209] {
        let exported = reopened
            .export(&format!("evt-bulk-{idx}"), &policy)
            .unwrap();
        v2::verify(&exported, &policy).unwrap();
        assert_eq!(
            serde_json::to_value(&exported).unwrap(),
            serde_json::to_value(&saved_bundles[idx]).unwrap()
        );
    }

    // Retry idempotente e conflito de replay sobre evento histórico.
    let retry_42 = reopened
        .anchor(req_42.unwrap(), &policy, &bridge, 9999)
        .unwrap();
    assert_eq!(
        serde_json::to_value(&retry_42).unwrap(),
        serde_json::to_value(&saved_bundles[42]).unwrap()
    );
    let mut conflicting = base_request.event.clone();
    conflicting.event_id = "evt-bulk-42".into();
    conflicting.record.value = serde_json::json!("forged-replay");
    assert!(reopened
        .anchor(
            Request::sign(conflicting, &producer).unwrap(),
            &policy,
            &bridge,
            1250
        )
        .is_err());

    // Corrupção em linha histórica intermediária por conexão externa deve ser rejeitada (fail-closed).
    let external = rusqlite::Connection::open(&db.0).unwrap();
    external
        .execute(
            "UPDATE bridge_events SET event_hash = ?1 WHERE sequence = 100",
            ["ff".repeat(32)],
        )
        .unwrap();

    let mut next_event = base_request.event;
    next_event.event_id = "evt-bulk-210".into();
    next_event.record.value = serde_json::json!("val-210");
    let next_req = Request::sign(next_event, &producer).unwrap();
    assert!(reopened.anchor(next_req, &policy, &bridge, 1251).is_err());
}

#[test]
fn incremental_mmr_matches_from_raw_leaves_root_parity() {
    let mut leaves: Vec<Vec<u8>> = Vec::new();
    let mut incremental = Mmr::new();
    for index in 0u64..33 {
        let leaf = *blake3::hash(&index.to_le_bytes()).as_bytes();
        leaves.push(leaf.to_vec());
        let expected = Mmr::from_raw_leaves(&leaves);
        let expected_root = hex::encode(expected.root());

        let mut wrong_mmr = incremental.clone();
        let mut wrong_root_bytes = expected.root();
        wrong_root_bytes[0] ^= 0xff;
        assert!(
            advance_and_verify_mmr(&mut wrong_mmr, &leaf, &hex::encode(wrong_root_bytes)).is_err()
        );

        advance_and_verify_mmr(&mut incremental, &leaf, &expected_root).unwrap();
        assert_eq!(incremental.leaf_count(), leaves.len() as u64);
        assert_eq!(
            incremental.generate_proof(leaves.len() - 1).unwrap(),
            expected.generate_proof(leaves.len() - 1).unwrap()
        );
    }
}

#[test]
fn test_store_rejects_full_sqlite_rollback_against_external_witness() {
    use arkhe_crm_bridge_cli::witness::{
        ExternalCheckpointWitness, FileCheckpointWitness, InMemoryCheckpointWitness,
        RollbackDetected, WitnessCheckpoint, ERR_ROLLBACK_DETECTED,
    };

    let (policy, bridge, producer, request_1) = setup();
    let db = Database::new();
    let snapshot = Database::new();
    let witness_path = db.0.with_extension("witness.json");
    let witness = Arc::new(FileCheckpointWitness::new(&witness_path));

    // 1. Ancora evt-1 (época 1) e fecha o Store para descarregar o WAL no arquivo principal.
    let first = {
        let mut store = Store::open_with_witness(&db.0, witness.clone()).unwrap();
        store
            .anchor(request_1.clone(), &policy, &bridge, 1001)
            .unwrap()
    };
    assert_eq!(first.checkpoint.leaf_count, 1);
    assert_eq!(
        witness.latest_checkpoint().unwrap(),
        Some(WitnessCheckpoint::from_checkpoint(&first.checkpoint))
    );

    // Captura snapshot físico do SQLite na época 1 (antes de evt-2).
    std::fs::copy(&db.0, &snapshot.0).unwrap();

    // 2. Avança o banco vivo para evt-2 (época 2), atualizando a testemunha externa.
    let mut evt_2 = request_1.event.clone();
    evt_2.event_id = "evt-2".into();
    let request_2 = Request::sign(evt_2, &producer).unwrap();
    let second = {
        let mut store = Store::open_with_witness(&db.0, witness.clone()).unwrap();
        store
            .anchor(request_2.clone(), &policy, &bridge, 1002)
            .unwrap()
    };
    assert_eq!(second.checkpoint.leaf_count, 2);
    assert_eq!(
        witness.latest_checkpoint().unwrap(),
        Some(WitnessCheckpoint::from_checkpoint(&second.checkpoint))
    );

    // 3. Simula rollback completo do SQLite restaurando o snapshot da época 1.
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.0.display()));
    }
    std::fs::copy(&snapshot.0, &db.0).unwrap();

    // 4. Inicialização com testemunha externa DEVE falhar fechado com ERR_ROLLBACK_DETECTED.
    let open_err = Store::open_with_witness(&db.0, witness.clone())
        .err()
        .expect("rollback completo do SQLite deve ser rejeitado na inicialização");
    let rollback = open_err
        .downcast_ref::<RollbackDetected>()
        .expect("erro deve ser RollbackDetected");
    assert_eq!(rollback.code, ERR_ROLLBACK_DETECTED);
    assert_eq!(rollback.witnessed_epoch, 2);
    assert_eq!(rollback.local_epoch, 1);
    assert!(open_err.to_string().contains(ERR_ROLLBACK_DETECTED));

    // 5. Ancoragem em um Store aberto cujo witness avançou externamente também DEVE falhar fechado.
    let mut evt_3 = request_1.event.clone();
    evt_3.event_id = "evt-3".into();
    let request_3 = Request::sign(evt_3, &producer).unwrap();
    let mem_witness = Arc::new(InMemoryCheckpointWitness::with_checkpoint(
        WitnessCheckpoint::from_checkpoint(&first.checkpoint),
    ));
    let mut store_at_epoch_1 = Store::open_with_witness(&db.0, mem_witness.clone()).unwrap();
    // Outra réplica ou testemunha externa avança para época 2.
    mem_witness
        .record_checkpoint(&WitnessCheckpoint::from_checkpoint(&second.checkpoint))
        .unwrap();
    let anchor_err = store_at_epoch_1
        .anchor(request_3, &policy, &bridge, 1003)
        .expect_err("ancoragem após rollback/defasagem deve falhar fechado");
    let anchor_rollback = anchor_err
        .downcast_ref::<RollbackDetected>()
        .expect("erro de ancoragem deve ser RollbackDetected");
    assert_eq!(anchor_rollback.code, ERR_ROLLBACK_DETECTED);
    assert_eq!(anchor_rollback.witnessed_epoch, 2);
    assert_eq!(anchor_rollback.local_epoch, 1);

    // 6. Banco completamente zerado (vazio) contra testemunha na época 2 DEVE falhar fechado.
    let wiped_db = Database::new();
    let wipe_err = Store::open_with_witness(&wiped_db.0, witness.clone())
        .err()
        .expect("banco SQLite zerado deve ser rejeitado contra testemunha");
    let wipe_rollback = wipe_err
        .downcast_ref::<RollbackDetected>()
        .expect("erro de wipe deve ser RollbackDetected");
    assert_eq!(wipe_rollback.code, ERR_ROLLBACK_DETECTED);
    assert_eq!(wipe_rollback.witnessed_epoch, 2);
    assert_eq!(wipe_rollback.local_epoch, 0);
    assert_eq!(wipe_rollback.local_root_hash, None);

    // 7. Fork na mesma época (época 2 com root_hash divergente) DEVE falhar fechado.
    let mut fork_evt_2 = request_1.event;
    fork_evt_2.event_id = "evt-2-fork".into();
    let fork_req_2 = Request::sign(fork_evt_2, &producer).unwrap();
    {
        let mut forked = Store::open(&snapshot.0).unwrap();
        let forked_bundle = forked.anchor(fork_req_2, &policy, &bridge, 1002).unwrap();
        assert_eq!(forked_bundle.checkpoint.leaf_count, 2);
        assert_ne!(forked_bundle.checkpoint.root, second.checkpoint.root);
    }
    let fork_err = Store::open_with_witness(&snapshot.0, witness)
        .err()
        .expect("divergência de raiz na mesma época deve falhar fechado");
    let fork_rollback = fork_err
        .downcast_ref::<RollbackDetected>()
        .expect("erro de fork deve ser RollbackDetected");
    assert_eq!(fork_rollback.code, ERR_ROLLBACK_DETECTED);
    assert_eq!(fork_rollback.witnessed_epoch, 2);
    assert_eq!(fork_rollback.local_epoch, 2);

    let _ = std::fs::remove_file(&witness_path);
}

#[test]
fn test_cli_anchor_and_export_reject_sqlite_rollback_with_external_witness() {
    use arkhe_crm_bridge_cli::{
        v2::Bundle,
        witness::{WitnessCheckpoint, ERR_ROLLBACK_DETECTED},
    };
    use std::{
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).unwrap();
            let path = std::env::temp_dir().join(format!("arkhe-crm-cli-e2e-{}", hex::encode(id)));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir = TempDir::new();
    let bin = env!("CARGO_BIN_EXE_arkhe-crm-bridge-cli");
    let (policy, bridge, producer, base_request) = setup();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let policy_path = dir.0.join("policy.json");
    let bridge_key_path = dir.0.join("bridge.key");
    let db_path = dir.0.join("bridge.db");
    let snapshot_path = dir.0.join("bridge.snapshot.db");
    let witness_path = dir.0.join("bridge.witness.json");

    std::fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    std::fs::write(&bridge_key_path, hex::encode(bridge.to_bytes())).unwrap();

    let make_request = |event_id: &str, file_name: &str| -> PathBuf {
        let mut evt = base_request.event.clone();
        evt.event_id = event_id.into();
        evt.issued_at = now;
        evt.expires_at = now + 180;
        let req = Request::sign(evt, &producer).unwrap();
        let path = dir.0.join(file_name);
        std::fs::write(&path, serde_json::to_vec_pretty(&req).unwrap()).unwrap();
        path
    };

    let req1_path = make_request("evt-cli-1", "req1.json");
    let req2_path = make_request("evt-cli-2", "req2.json");
    let req3_path = make_request("evt-cli-3", "req3.json");

    // 1. Fail-closed por padrão sem --witness, ARKHE_CRM_WITNESS_PATH ou --allow-unwitnessed-dev.
    let no_witness_anchor = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req1_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .output()
        .unwrap();
    assert!(
        !no_witness_anchor.status.success(),
        "anchor sem testemunha e sem --allow-unwitnessed-dev deve falhar fechado"
    );
    let no_witness_stderr = String::from_utf8_lossy(&no_witness_anchor.stderr);
    assert!(
        no_witness_stderr.contains("ERR_WITNESS_REQUIRED")
            && no_witness_stderr.contains("FAIL_CLOSED"),
        "esperado FAIL_CLOSED e ERR_WITNESS_REQUIRED em stderr, obtido: {no_witness_stderr}"
    );

    let no_witness_export = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .output()
        .unwrap();
    assert!(
        !no_witness_export.status.success(),
        "export sem testemunha e sem --allow-unwitnessed-dev deve falhar fechado"
    );
    assert!(String::from_utf8_lossy(&no_witness_export.stderr).contains("ERR_WITNESS_REQUIRED"));

    // 2. Combinação conflitante --witness + --allow-unwitnessed-dev e witness == database -> fail-closed.
    let conflicting_flags = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req1_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .arg("--witness")
        .arg(&witness_path)
        .arg("--allow-unwitnessed-dev")
        .output()
        .unwrap();
    assert!(
        !conflicting_flags.status.success(),
        "combinação --witness + --allow-unwitnessed-dev deve falhar fechado"
    );

    let same_file_witness = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req1_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .arg("--witness")
        .arg(&db_path)
        .output()
        .unwrap();
    assert!(
        !same_file_witness.status.success(),
        "--witness apontando para o mesmo arquivo do banco SQLite deve falhar fechado"
    );

    // 3. Ancora evt-cli-1 (época 1) via --witness.
    let anchor_1 = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req1_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--witness")
        .arg(&witness_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .output()
        .unwrap();
    assert!(
        anchor_1.status.success(),
        "anchor evt-cli-1 falhou: {}",
        String::from_utf8_lossy(&anchor_1.stderr)
    );
    assert!(
        anchor_1.stderr.is_empty(),
        "não deve emitir aviso quando --witness é fornecido: {}",
        String::from_utf8_lossy(&anchor_1.stderr)
    );
    let bundle_1: Bundle = serde_json::from_slice(&anchor_1.stdout).unwrap();
    assert_eq!(bundle_1.checkpoint.leaf_count, 1);

    let w1: WitnessCheckpoint =
        serde_json::from_slice(&std::fs::read(&witness_path).unwrap()).unwrap();
    assert_eq!(w1.epoch, 1);

    // Captura snapshot físico do SQLite na época 1.
    std::fs::copy(&db_path, &snapshot_path).unwrap();

    // 4. Ancora evt-cli-2 (época 2) via variável ARKHE_CRM_WITNESS_PATH.
    let anchor_2 = Command::new(bin)
        .env("ARKHE_CRM_WITNESS_PATH", &witness_path)
        .args(["anchor", "--input"])
        .arg(&req2_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .output()
        .unwrap();
    assert!(
        anchor_2.status.success(),
        "anchor evt-cli-2 via ARKHE_CRM_WITNESS_PATH falhou: {}",
        String::from_utf8_lossy(&anchor_2.stderr)
    );
    assert!(
        anchor_2.stderr.is_empty(),
        "não deve emitir aviso quando ARKHE_CRM_WITNESS_PATH é fornecido: {}",
        String::from_utf8_lossy(&anchor_2.stderr)
    );
    let bundle_2: Bundle = serde_json::from_slice(&anchor_2.stdout).unwrap();
    assert_eq!(bundle_2.checkpoint.leaf_count, 2);

    let w2: WitnessCheckpoint =
        serde_json::from_slice(&std::fs::read(&witness_path).unwrap()).unwrap();
    assert_eq!(w2.epoch, 2);

    // Export íntegro na época 2 deve funcionar.
    let export_ok = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&db_path)
        .arg("--witness")
        .arg(&witness_path)
        .arg("--policy")
        .arg(&policy_path)
        .output()
        .unwrap();
    assert!(
        export_ok.status.success(),
        "export íntegro falhou: {}",
        String::from_utf8_lossy(&export_ok.stderr)
    );

    // 5. Restaura snapshot anterior do SQLite (época 1), simulando rollback completo.
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db_path.display()));
    }
    std::fs::copy(&snapshot_path, &db_path).unwrap();

    // 6. `anchor` com --witness DEVE falhar fechado com ERR_ROLLBACK_DETECTED.
    let anchor_rollback = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req3_path)
        .arg("--database")
        .arg(&db_path)
        .arg("--witness")
        .arg(&witness_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .output()
        .unwrap();
    assert!(
        !anchor_rollback.status.success(),
        "CLI anchor após rollback do SQLite deve retornar exit code != 0"
    );
    let anchor_rollback_stderr = String::from_utf8_lossy(&anchor_rollback.stderr);
    assert!(
        anchor_rollback_stderr.contains(ERR_ROLLBACK_DETECTED),
        "esperado {ERR_ROLLBACK_DETECTED} em stderr do anchor, obtido: {anchor_rollback_stderr}"
    );

    // 7. `export` com --witness DEVE falhar fechado com ERR_ROLLBACK_DETECTED.
    let export_rollback = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&db_path)
        .arg("--witness")
        .arg(&witness_path)
        .arg("--policy")
        .arg(&policy_path)
        .output()
        .unwrap();
    assert!(
        !export_rollback.status.success(),
        "CLI export após rollback do SQLite deve retornar exit code != 0"
    );
    let export_rollback_stderr = String::from_utf8_lossy(&export_rollback.stderr);
    assert!(
        export_rollback_stderr.contains(ERR_ROLLBACK_DETECTED),
        "esperado {ERR_ROLLBACK_DETECTED} em stderr do export, obtido: {export_rollback_stderr}"
    );

    // 8. `export` via ARKHE_CRM_WITNESS_PATH também DEVE falhar fechado com ERR_ROLLBACK_DETECTED.
    let export_env_rollback = Command::new(bin)
        .env("ARKHE_CRM_WITNESS_PATH", &witness_path)
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .output()
        .unwrap();
    assert!(
        !export_env_rollback.status.success(),
        "CLI export via ARKHE_CRM_WITNESS_PATH após rollback deve retornar exit code != 0"
    );
    let export_env_stderr = String::from_utf8_lossy(&export_env_rollback.stderr);
    assert!(
        export_env_stderr.contains(ERR_ROLLBACK_DETECTED),
        "esperado {ERR_ROLLBACK_DETECTED} em stderr do export via env, obtido: {export_env_stderr}"
    );

    // 9. Combinação ARKHE_CRM_WITNESS_PATH + --allow-unwitnessed-dev DEVE falhar fechado.
    let export_env_conflict = Command::new(bin)
        .env("ARKHE_CRM_WITNESS_PATH", &witness_path)
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--allow-unwitnessed-dev")
        .output()
        .unwrap();
    assert!(
        !export_env_conflict.status.success(),
        "CLI export com ARKHE_CRM_WITNESS_PATH e --allow-unwitnessed-dev deve falhar fechado"
    );
    assert!(String::from_utf8_lossy(&export_env_conflict.stderr).contains("FAIL_CLOSED"));

    // 10. Opt-in explícito --allow-unwitnessed-dev sem testemunha funciona apenas em dev local
    //     e emite aviso estruturado em stderr.
    let dev_db_path = dir.0.join("dev.db");
    let dev_anchor = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["anchor", "--input"])
        .arg(&req1_path)
        .arg("--database")
        .arg(&dev_db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--secret")
        .arg(&bridge_key_path)
        .arg("--allow-unwitnessed-dev")
        .output()
        .unwrap();
    assert!(
        dev_anchor.status.success(),
        "anchor com --allow-unwitnessed-dev falhou: {}",
        String::from_utf8_lossy(&dev_anchor.stderr)
    );
    let dev_anchor_warn: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&dev_anchor.stderr).unwrap().trim())
            .expect("stderr de anchor --allow-unwitnessed-dev deve conter JSON estruturado");
    assert_eq!(dev_anchor_warn["level"], "WARN");
    assert_eq!(dev_anchor_warn["code"], "WARN_WITNESS_OMITTED");
    assert_eq!(dev_anchor_warn["command"], "anchor");

    let dev_export = Command::new(bin)
        .env_remove("ARKHE_CRM_WITNESS_PATH")
        .args(["export", "--event-id", "evt-cli-1", "--database"])
        .arg(&dev_db_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--allow-unwitnessed-dev")
        .output()
        .unwrap();
    assert!(
        dev_export.status.success(),
        "export com --allow-unwitnessed-dev falhou: {}",
        String::from_utf8_lossy(&dev_export.stderr)
    );
    let dev_export_warn: serde_json::Value =
        serde_json::from_str(std::str::from_utf8(&dev_export.stderr).unwrap().trim())
            .expect("stderr de export --allow-unwitnessed-dev deve conter JSON estruturado");
    assert_eq!(dev_export_warn["level"], "WARN");
    assert_eq!(dev_export_warn["code"], "WARN_WITNESS_OMITTED");
    assert_eq!(dev_export_warn["command"], "export");
}
