use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_runtime::portable_wer::{
    append, append_with_signer, append_worm, InMemoryEd25519Signer, InMemoryPortableWerIndex,
    KmsHsmSigner, KmsSigningBackend, PgPortableWerStore, PortableWerIndex,
    ReplicatedWormObjectStore, Rfc3161TsaProvider, TeeEnclaveSigner, WerTrust,
    WitnessTimestampProvider, WormObjectStore, WormSealContext,
};
use arkhe_verify_core::tee_attestation::{TeePlatform, TeeTrustPolicy};
use arkhe_wormgraph::anchor::{
    CheckpointTrust, TimestampAuthorityTrust, TimestampTrust, TrustedKey, WitnessQuorumTrust,
};
use ed25519_dalek::{Signer, SigningKey};
use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

struct Fixture {
    dir: PathBuf,
    worker_key: SigningKey,
    log_key: SigningKey,
    trust: WerTrust,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("arkhe-wer-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let worker_key = SigningKey::from_bytes(&[17; 32]);
        let log_key = SigningKey::from_bytes(&[18; 32]);
        let trust = WerTrust {
            worker_public_key: worker_key.verifying_key().to_bytes(),
            worker_keys: vec![],
            checkpoint: CheckpointTrust {
                log_id: [19; 32],
                public_key: log_key.verifying_key().to_bytes(),
                tenant_id: "test".into(),
                stream_id: "pilot-wer".into(),
                minimum_leaf_count: 1,
                maximum_leaf_count: 100,
                earliest_issued_at: 1000,
                latest_issued_at: 2000,
                rotated_keys: vec![],
                timestamp_authority: None,
                witness_quorum: None,
                timestamp_trust: None,
            },
            tee_policy: None,
            require_production_custody: None,
        };
        Self {
            dir,
            worker_key,
            log_key,
            trust,
        }
    }
    fn objects(&self, id: &str) -> (WorkIntent, WorkerExecutionRecord) {
        let intent = WorkIntent {
            requested_by: "fixture".into(),
            intent_type: WorkIntentType::Simulate,
            target: Digest32([1; 32]),
            parameters_digest: Digest32([2; 32]),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(id.as_bytes()),
            claimed_created_at: 1000,
        };
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "test".into(),
            module_version: "1".into(),
            input_digest: intent.digest(),
            output_digest: Digest32([3; 32]),
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: id.into(),
        };
        (intent, worker)
    }
    fn add(&self, id: &str) -> arkhe_runtime::portable_wer::PortableWer {
        let (i, w) = self.objects(id);
        append(
            &self.dir.join("journal.jsonl"),
            i,
            w,
            &self.worker_key,
            &self.log_key,
            &self.trust,
            1500,
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn roundtrip_and_multi_peak_mmr_verify_offline() {
    let f = Fixture::new();
    for n in 0..7 {
        let b = f.add(&n.to_string());
        b.verify(&f.trust).unwrap();
        assert_eq!(b.leaf_index, n);
    }
}
#[test]
fn altered_worker_intent_signature_and_position_are_rejected() {
    let f = Fixture::new();
    let b = f.add("one");
    let mut x = b.clone();
    x.signed_wer.worker.output_digest = Digest32([9; 32]);
    assert!(x.verify(&f.trust).is_err());
    let mut x = b.clone();
    x.signed_wer.intent.requested_by = "other".into();
    assert!(x.verify(&f.trust).is_err());
    let mut x = b.clone();
    x.signed_wer.signature_hex = "00".repeat(64);
    assert!(x.verify(&f.trust).is_err());
    let mut x = b;
    x.leaf_index = 1;
    assert!(x.verify(&f.trust).is_err());
}
#[test]
fn untrusted_keys_scope_and_stale_checkpoint_are_rejected() {
    let f = Fixture::new();
    let b = f.add("one");
    let mut t = f.trust.clone();
    t.worker_public_key = [0; 32];
    assert!(b.verify(&t).is_err());
    let mut t = f.trust.clone();
    t.checkpoint.public_key = SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes();
    assert!(b.verify(&t).is_err());
    let mut t = f.trust.clone();
    t.checkpoint.tenant_id = "other".into();
    assert!(b.verify(&t).is_err());
    let mut t = f.trust.clone();
    t.checkpoint.earliest_issued_at = 1600;
    assert!(b.verify(&t).is_err());
    let mut t = f.trust.clone();
    t.checkpoint.minimum_leaf_count = 2;
    assert!(b.verify(&t).is_err());
}
#[test]
fn duplicate_run_and_binding_mismatch_do_not_append() {
    let f = Fixture::new();
    f.add("one");
    let path = f.dir.join("journal.jsonl");
    let old = fs::read(&path).unwrap();
    let (i, w) = f.objects("one");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    let (i, mut w) = f.objects("two");
    w.input_digest = Digest32::ZERO;
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    assert_eq!(old, fs::read(path).unwrap());
}
#[test]
fn modified_prefix_partial_tail_and_lock_fail_closed() {
    let f = Fixture::new();
    f.add("one");
    let path = f.dir.join("journal.jsonl");
    let old = fs::read(&path).unwrap();
    fs::write(path.with_extension("lock"), b"locked").unwrap();
    let (i, w) = f.objects("two");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    fs::remove_file(path.with_extension("lock")).unwrap();
    let mut broken = old.clone();
    broken.pop();
    fs::write(&path, broken).unwrap();
    let (i, w) = f.objects("two");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    let mut text = String::from_utf8(old).unwrap();
    text = text.replace("fixture", "changed");
    fs::write(&path, text).unwrap();
    let (i, w) = f.objects("two");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
}
#[test]
fn retained_floor_detects_tail_truncation() {
    let mut f = Fixture::new();
    f.add("one");
    let path = f.dir.join("journal.jsonl");
    let first = fs::read(&path).unwrap();
    f.add("two");
    f.trust.checkpoint.minimum_leaf_count = 2;
    fs::write(&path, first).unwrap();
    let (i, w) = f.objects("three");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
}

struct MockKmsBackend {
    keys: BTreeMap<String, SigningKey>,
    corrupt_signature: bool,
}

impl KmsSigningBackend for MockKmsBackend {
    fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<[u8; 64], String> {
        let sk = self
            .keys
            .get(key_id)
            .ok_or_else(|| format!("unknown KMS key_id {key_id}"))?;
        let mut sig = sk.sign(payload).to_bytes();
        if self.corrupt_signature {
            sig[0] ^= 0xff;
        }
        Ok(sig)
    }
}

#[test]
fn kms_signer_and_rfc3161_timestamp_verify_offline_and_reject_bad_kms_output() {
    let f = Fixture::new();
    let worker_sk = SigningKey::from_bytes(&[61; 32]);
    let log_sk = SigningKey::from_bytes(&[62; 32]);
    let tsa_sk = SigningKey::from_bytes(&[63; 32]);

    let backend = Arc::new(MockKmsBackend {
        keys: BTreeMap::from([
            ("kms-worker-v1".into(), worker_sk.clone()),
            ("kms-log-v1".into(), log_sk.clone()),
            ("kms-tsa-v1".into(), tsa_sk.clone()),
        ]),
        corrupt_signature: false,
    });
    let worker_signer = KmsHsmSigner::new(
        "kms-worker-v1",
        worker_sk.verifying_key().to_bytes(),
        backend.clone(),
    )
    .unwrap();
    let log_signer = KmsHsmSigner::new(
        "kms-log-v1",
        log_sk.verifying_key().to_bytes(),
        backend.clone(),
    )
    .unwrap();
    let tsa_signer = Arc::new(
        KmsHsmSigner::new("kms-tsa-v1", tsa_sk.verifying_key().to_bytes(), backend).unwrap(),
    );
    let tsa_provider = Rfc3161TsaProvider::new("arkhe-tsa-1", tsa_signer);

    let trust = WerTrust {
        worker_public_key: [0; 32],
        worker_keys: vec![TrustedKey {
            key_id: "kms-worker-v1".into(),
            public_key: worker_sk.verifying_key().to_bytes(),
            valid_from: 1000,
            valid_until: 2000,
            revoked_at: None,
        }],
        checkpoint: CheckpointTrust {
            log_id: [19; 32],
            public_key: [0; 32],
            tenant_id: "test".into(),
            stream_id: "pilot-wer".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
            rotated_keys: vec![TrustedKey {
                key_id: "kms-log-v1".into(),
                public_key: log_sk.verifying_key().to_bytes(),
                valid_from: 1000,
                valid_until: 2000,
                revoked_at: None,
            }],
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::from([(
                    "arkhe-tsa-1".into(),
                    tsa_sk.verifying_key().to_bytes(),
                )]),
                max_skew_secs: 60,
                required: true,
            }),
            witness_quorum: None,
            timestamp_trust: None,
        },
        tee_policy: None,
        require_production_custody: None,
    };

    let path = f.dir.join("kms-journal.jsonl");
    let (i, w) = f.objects("kms-run-1");
    let bundle = append_with_signer(
        &path,
        i,
        w,
        &worker_signer,
        &log_signer,
        &trust,
        1500,
        Some(&tsa_provider),
    )
    .unwrap();
    assert!(bundle.checkpoint.timestamp_proof.is_some());
    bundle.verify(&trust).unwrap();

    // Missing required RFC 3161 timestamp fails closed.
    let mut no_ts = bundle.clone();
    no_ts.checkpoint.timestamp_proof = None;
    assert!(no_ts.verify(&trust).is_err());

    // Corrupt KMS backend signature is rejected before bundle creation.
    let bad_backend = Arc::new(MockKmsBackend {
        keys: BTreeMap::from([("kms-worker-v1".into(), worker_sk.clone())]),
        corrupt_signature: true,
    });
    let bad_signer = KmsHsmSigner::new(
        "kms-worker-v1",
        worker_sk.verifying_key().to_bytes(),
        bad_backend,
    )
    .unwrap();
    let (i2, w2) = f.objects("kms-run-2");
    assert!(append_with_signer(
        &path,
        i2,
        w2,
        &bad_signer,
        &log_signer,
        &trust,
        1505,
        Some(&tsa_provider),
    )
    .is_err());
}

#[test]
fn key_rotation_and_revocation_reject_expired_or_revoked_while_preserving_historical_checkpoints() {
    let f = Fixture::new();
    let worker_v1 = SigningKey::from_bytes(&[71; 32]);
    let worker_v2 = SigningKey::from_bytes(&[72; 32]);
    let log_v1 = SigningKey::from_bytes(&[73; 32]);
    let log_v2 = SigningKey::from_bytes(&[74; 32]);
    let witness_sk = SigningKey::from_bytes(&[75; 32]);

    let ws1 = InMemoryEd25519Signer::with_key_id("worker-v1", worker_v1.clone());
    let ws2 = InMemoryEd25519Signer::with_key_id("worker-v2", worker_v2.clone());
    let ls1 = InMemoryEd25519Signer::with_key_id("log-v1", log_v1.clone());
    let ls2 = InMemoryEd25519Signer::with_key_id("log-v2", log_v2.clone());
    let witness = WitnessTimestampProvider::new(
        "witness-1",
        Arc::new(InMemoryEd25519Signer::with_key_id(
            "witness-1",
            witness_sk.clone(),
        )),
    );

    let trust = WerTrust {
        worker_public_key: [0; 32],
        worker_keys: vec![
            TrustedKey {
                key_id: "worker-v1".into(),
                public_key: worker_v1.verifying_key().to_bytes(),
                valid_from: 1000,
                valid_until: 2000,
                revoked_at: Some(1800),
            },
            TrustedKey {
                key_id: "worker-v2".into(),
                public_key: worker_v2.verifying_key().to_bytes(),
                valid_from: 1700,
                valid_until: 3000,
                revoked_at: None,
            },
        ],
        checkpoint: CheckpointTrust {
            log_id: [19; 32],
            public_key: [0; 32],
            tenant_id: "test".into(),
            stream_id: "pilot-wer".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1000,
            latest_issued_at: 3000,
            rotated_keys: vec![
                TrustedKey {
                    key_id: "log-v1".into(),
                    public_key: log_v1.verifying_key().to_bytes(),
                    valid_from: 1000,
                    valid_until: 2000,
                    revoked_at: Some(1800),
                },
                TrustedKey {
                    key_id: "log-v2".into(),
                    public_key: log_v2.verifying_key().to_bytes(),
                    valid_from: 1700,
                    valid_until: 3000,
                    revoked_at: None,
                },
            ],
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: BTreeMap::from([(
                    "witness-1".into(),
                    witness_sk.verifying_key().to_bytes(),
                )]),
                max_skew_secs: 60,
                required: true,
            }),
            witness_quorum: None,
            timestamp_trust: None,
        },
        tee_policy: None,
        require_production_custody: None,
    };

    let path = f.dir.join("rotated.jsonl");
    // 1) Historical entry signed with v1 keys at t=1500 (before revocation at 1800).
    let (i1, w1) = f.objects("hist-1");
    let b1 = append_with_signer(&path, i1, w1, &ws1, &ls1, &trust, 1500, Some(&witness)).unwrap();
    b1.verify(&trust).unwrap();

    // 2) Revoked worker-v1 key rejected at t=1800.
    let (i2, w2) = f.objects("revoked-worker");
    assert!(append_with_signer(&path, i2, w2, &ws1, &ls2, &trust, 1800, Some(&witness)).is_err());

    // 3) Revoked log-v1 key rejected at t=1800.
    let (i3, w3) = f.objects("revoked-log");
    assert!(append_with_signer(&path, i3, w3, &ws2, &ls1, &trust, 1800, Some(&witness)).is_err());

    // 4) Rotated v2 keys succeed at t=2200 while historical b1 stays verifiable!
    let (i4, w4) = f.objects("rotated-2");
    let b2 = append_with_signer(&path, i4, w4, &ws2, &ls2, &trust, 2200, Some(&witness)).unwrap();
    b1.verify(&trust).unwrap();
    b2.verify(&trust).unwrap();
    assert_eq!(b2.leaf_index, 1);

    // 5) Expired v2 keys rejected at t=3001.
    let (i5, w5) = f.objects("expired-v2");
    assert!(append_with_signer(&path, i5, w5, &ws2, &ls2, &trust, 3001, Some(&witness)).is_err());
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn postgres_portable_wer_enforces_rls_append_only_and_exports_offline_jsonl() {
    let admin_url = std::env::var("ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL")
        .expect("disposable PostgreSQL admin URL required");
    let setup = sqlx::PgPool::connect(&admin_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let database = format!("wer_custody_{suffix}");
    let login = format!("wer_login_{suffix}");
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&setup)
        .await
        .unwrap();
    let (base_url, _) = admin_url.rsplit_once('/').unwrap();
    let url = format!("{base_url}/{database}");
    setup.close().await;

    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("../../storage/sql/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "CREATE ROLE {login} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!("GRANT arkhe_append, arkhe_read TO {login}"))
        .execute(&pool)
        .await
        .unwrap();
    let runtime_url = url.replace("postgres@", &format!("{login}@"));
    let runtime_pool = sqlx::PgPool::connect(&runtime_url).await.unwrap();

    let f = Fixture::new();
    let ws = InMemoryEd25519Signer::new(f.worker_key.clone());
    let ls = InMemoryEd25519Signer::new(f.log_key.clone());
    let store = PgPortableWerStore::new(runtime_pool.clone()).with_append_role(true);

    let (i1, w1) = f.objects("pg-1");
    let b1 = store
        .append(i1, w1, &ws, &ls, &f.trust, 1500, None)
        .await
        .unwrap();
    let (i2, w2) = f.objects("pg-2");
    let b2 = store
        .append(i2, w2, &ws, &ls, &f.trust, 1505, None)
        .await
        .unwrap();
    assert_eq!(b1.leaf_index, 0);
    assert_eq!(b2.leaf_index, 1);

    // Tenant isolation: another tenant cannot read rows.
    let mut other_trust = f.trust.clone();
    other_trust.checkpoint.tenant_id = "other-tenant".into();
    assert!(store.load_stream(&other_trust).await.unwrap().is_empty());

    // Append-only trigger rejects mutation even as owner.
    let mut tx = pool.begin().await.unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &f.trust.checkpoint.tenant_id)
        .await
        .unwrap();
    let mutated = sqlx::query("DELETE FROM portable_wer_records")
        .execute(&mut *tx)
        .await;
    assert!(mutated.is_err());
    tx.rollback().await.unwrap();

    // Offline JSONL export verifies against trust policy.
    let export_path = f.dir.join("offline-export.jsonl");
    assert_eq!(store.export_jsonl(&f.trust, &export_path).await.unwrap(), 2);
    let offline = arkhe_runtime::portable_wer::read_log(&export_path, &f.trust).unwrap();
    assert_eq!(offline.len(), 2);
}

#[tokio::test]
async fn tee_attested_worm_custody_verifies_offline_and_rejects_tampering() {
    let f = Fixture::new();
    let endorsement_key = SigningKey::from_bytes(&[81u8; 32]);
    let w1 = SigningKey::from_bytes(&[82u8; 32]);
    let w2 = SigningKey::from_bytes(&[83u8; 32]);
    let w3 = SigningKey::from_bytes(&[84u8; 32]);
    let tsa_key = SigningKey::from_bytes(&[85u8; 32]);
    let pcr = [0xAAu8; 32];
    let model_digest = [0xBBu8; 32];
    let nonce = [0xCCu8; 32];

    let enclave = TeeEnclaveSigner::provision(
        TeePlatform::AmdSevSnp,
        pcr,
        model_digest,
        nonce,
        1500,
        "sev-snp-1.55.22".into(),
        &endorsement_key,
    );

    let trust = WerTrust {
        worker_public_key: [0u8; 32], // Authenticated via TEE attestation report
        worker_keys: vec![],
        checkpoint: CheckpointTrust {
            log_id: [19; 32],
            public_key: f.log_key.verifying_key().to_bytes(),
            tenant_id: "enterprise-a".into(),
            stream_id: "tee-retrieval".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
            rotated_keys: vec![],
            timestamp_authority: None,
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    w1.verifying_key().to_bytes(),
                    w2.verifying_key().to_bytes(),
                    w3.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: Some(TimestampTrust {
                allowed_tsa_keys: vec![tsa_key.verifying_key().to_bytes()],
                max_clock_skew_secs: 30,
            }),
        },
        tee_policy: Some(TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp, TeePlatform::IntelTdx],
            pinned_measurement_pcrs: vec![pcr],
            pinned_model_digest: model_digest,
            endorsement_public_keys: vec![endorsement_key.verifying_key().to_bytes()],
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
        }),
        require_production_custody: Some(true),
    };

    let replica_a = f.dir.join("worm-replica-a");
    let replica_b = f.dir.join("worm-replica-b");
    let store = ReplicatedWormObjectStore::new(vec![replica_a, replica_b]).unwrap();
    let index = InMemoryPortableWerIndex::default();

    let (intent, worker) = f.objects("tee-run-1");
    let witness_refs = [&w1, &w2];
    let ctx = WormSealContext {
        enclave_signer: &enclave,
        log_key: &f.log_key,
        witness_keys: &witness_refs,
        tsa_id: "arkhe-tsa@1".into(),
        tsa_key: &tsa_key,
        tsa_nonce: nonce,
        issued_at: 1500,
        tsa_timestamp_secs: 1505,
    };

    let (bundle, receipt) = append_worm(&store, &index, intent, worker, &ctx, &trust)
        .await
        .unwrap();

    // Offline verification succeeds.
    bundle.verify(&trust).unwrap();
    assert_eq!(receipt.replica_uris.len(), 2);
    assert_eq!(bundle.checkpoint.witness_signatures.len(), 2);
    assert!(bundle.tee_attestation.is_some());
    assert!(bundle.checkpoint.external_timestamp.is_some());

    // Index recorded the WORM object and TEE metadata.
    let entries = index
        .list_entries("enterprise-a", "tee-retrieval")
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].tee_measurement_pcr, Some(pcr));
    assert_eq!(entries[0].witness_count, 2);
    assert_eq!(entries[0].external_timestamp_secs, Some(1505));

    // WORM immutability rejects overwriting an existing key with different bytes.
    let object_key = format!(
        "enterprise-a/tee-retrieval/{:08}-{}.json",
        bundle.leaf_index,
        bundle.record_hash.to_hex()
    );
    assert!(store.put_immutable(&object_key, b"tampered").await.is_err());

    // Tampered TEE measurement PCR rejected.
    let mut bad_pcr = bundle.clone();
    bad_pcr.tee_attestation.as_mut().unwrap().measurement_pcr[0] ^= 1;
    assert!(bad_pcr.verify(&trust).is_err());

    // Insufficient witness quorum (< k) rejected.
    let mut bad_quorum = bundle.clone();
    bad_quorum.checkpoint.witness_signatures.pop();
    assert!(bad_quorum.verify(&trust).is_err());

    // Tampered external timestamp rejected.
    let mut bad_ts = bundle.clone();
    bad_ts
        .checkpoint
        .external_timestamp
        .as_mut()
        .unwrap()
        .timestamp_secs = 1510;
    assert!(bad_ts.verify(&trust).is_err());

    // Unpinned PCR in trust policy rejected.
    let mut wrong_pcr_trust = trust.clone();
    wrong_pcr_trust
        .tee_policy
        .as_mut()
        .unwrap()
        .pinned_measurement_pcrs = vec![[0xFFu8; 32]];
    assert!(bundle.verify(&wrong_pcr_trust).is_err());

    // Production custody flag rejects missing TEE policy.
    let mut weak_trust = trust;
    weak_trust.tee_policy = None;
    assert!(bundle.verify(&weak_trust).is_err());
}
