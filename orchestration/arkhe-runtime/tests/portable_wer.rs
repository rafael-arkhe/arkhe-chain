use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_runtime::portable_wer::{
    append, append_worm, InMemoryPortableWerIndex, PortableWerIndex, ReplicatedWormObjectStore,
    TeeEnclaveSigner, WerTrust, WormObjectStore, WormSealContext,
};
use arkhe_verify_core::tee_attestation::{TeePlatform, TeeTrustPolicy};
use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampTrust, WitnessQuorumTrust};
use ed25519_dalek::SigningKey;
use std::{fs, path::PathBuf};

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
                witness_quorum: None,
                timestamp_trust: None,
                rotated_keys: vec![],
                timestamp_authority: None,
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
            rotated_keys: vec![],
            timestamp_authority: None,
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
