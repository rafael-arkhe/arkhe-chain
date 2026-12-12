use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_runtime::portable_wer::{
    append, append_worm, append_worm_production, validate_seal_tee_production_env,
    InMemoryEd25519Signer, InMemoryPortableWerIndex, PortableWerIndex, ReplicatedWormObjectStore,
    Rfc3161TsaProvider, TeeEnclaveSigner, WerSigner, WerTrust, WormObjectStore,
    WormProductionSealContext, WormSealContext,
};
use arkhe_verify_core::{
    rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der,
        build_rfc3161_cms_token_from_seed,
    },
    tee_attestation::{
        build_amd_sev_snp_quote_from_seed, TeeAttestationReport, TeeHardwareQuote, TeePlatform,
        TeeTrustPolicy,
    },
};
use arkhe_wormgraph::anchor::{
    CheckpointTrust, TimestampAuthorityTrust, TimestampProof, TimestampTrust, WitnessQuorumTrust,
};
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
                rotated_keys: vec![],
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
            rotated_keys: vec![],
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
            pinned_vendor_root_certs_der_hex: vec![],
            require_hardware_quote: false,
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
        }),
        require_production_custody: None,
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

    // Production custody flag rejects simulated Ed25519 TEE/timestamp configs.
    let mut prod_trust = trust.clone();
    prod_trust.require_production_custody = Some(true);
    assert!(bundle.verify(&prod_trust).is_err());

    let mut weak_trust = trust;
    weak_trust.tee_policy = None;
    weak_trust.require_production_custody = Some(true);
    assert!(bundle.verify(&weak_trust).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_custody_rfc3161_cms_http_tsa_and_hardware_tee_quote_verify_offline() {
    use axum::{body::Bytes, http::StatusCode, routing::post, Router};

    let f = Fixture::new();
    let issued_at: u64 = 1_750_000_000;
    let gen_time: u64 = 1_750_000_005;

    // 1. Provision a P-256 TSA X.509 chain and spin up a local RFC 3161 HTTP TSA server.
    let tsa_root_seed = [0x31u8; 32];
    let tsa_leaf_seed = [0x32u8; 32];
    let (tsa_root_der, tsa_leaf_der) = build_p256_tsa_chain_from_seeds(
        &tsa_root_seed,
        &tsa_leaf_seed,
        issued_at - 3600,
        issued_at + 86_400,
    )
    .unwrap();
    let tsa_leaf_der_clone = tsa_leaf_der.clone();
    let app = Router::new().route(
        "/tsa",
        post(move |body: Bytes| {
            let leaf_der = tsa_leaf_der_clone.clone();
            async move {
                let pos = body
                    .windows(2)
                    .position(|w| w == [0x04, 0x20])
                    .expect("SHA-256 OCTET STRING in TimeStampReq");
                let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                let token_der = build_rfc3161_cms_token_from_seed(
                    &imprint,
                    42,
                    gen_time,
                    &tsa_leaf_seed,
                    &[leaf_der],
                )
                .unwrap();
                let resp_der = build_rfc3161_cms_resp_der(&token_der);
                (StatusCode::OK, resp_der)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 2. Build a real AMD SEV-SNP hardware quote bound to the ephemeral enclave worker key.
    let vendor_root_seed = [0x41u8; 32];
    let vcek_seed = [0x42u8; 32];
    let (vendor_root_der, vcek_der) = build_p256_tsa_chain_from_seeds(
        &vendor_root_seed,
        &vcek_seed,
        issued_at - 3600,
        issued_at + 86_400,
    )
    .unwrap();

    let enclave_worker_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let worker_pk = enclave_worker_key.verifying_key().to_bytes();
    let pcr = [0xAAu8; 32];
    let model_digest = [0xBBu8; 32];
    let nonce = [0xCCu8; 32];
    let report_data = TeeAttestationReport::expected_report_data(&worker_pk, &model_digest, &nonce);
    let quote_bytes = build_amd_sev_snp_quote_from_seed(&pcr, &report_data, &vcek_seed).unwrap();
    let attestation = TeeAttestationReport {
        platform: TeePlatform::AmdSevSnp,
        measurement_pcr: pcr,
        model_digest,
        worker_public_key: worker_pk,
        nonce,
        report_data,
        issued_at,
        tcb_version: "sev-snp-1.55.22".into(),
        endorsement_public_key: [0u8; 32],
        quote_signature_hex: String::new(),
        hardware_quote: Some(TeeHardwareQuote {
            quote_bytes_hex: hex::encode(quote_bytes),
            cert_chain_der_hex: vec![hex::encode(&vcek_der), hex::encode(&vendor_root_der)],
        }),
    };
    let enclave = TeeEnclaveSigner::provision_with_hardware_quote(enclave_worker_key, attestation)
        .unwrap();

    // 3. Configure production WerTrust requiring hardware TEE quotes + RFC 3161 CMS tokens.
    let w1 = SigningKey::from_bytes(&[82u8; 32]);
    let w2 = SigningKey::from_bytes(&[83u8; 32]);
    let trust = WerTrust {
        worker_public_key: [0u8; 32],
        worker_keys: vec![],
        checkpoint: CheckpointTrust {
            log_id: [19; 32],
            public_key: f.log_key.verifying_key().to_bytes(),
            tenant_id: "enterprise-prod".into(),
            stream_id: "prod-wer".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: issued_at - 60,
            latest_issued_at: issued_at + 60,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    w1.verifying_key().to_bytes(),
                    w2.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: Some(TimestampAuthorityTrust {
                trusted_authorities: std::collections::BTreeMap::new(),
                pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
                max_skew_secs: 30,
                required: true,
                require_rfc3161_cms: true,
            }),
        },
        tee_policy: Some(TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp],
            pinned_measurement_pcrs: vec![pcr],
            pinned_model_digest: model_digest,
            endorsement_public_keys: vec![],
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&vendor_root_der)],
            require_hardware_quote: true,
            earliest_issued_at: issued_at - 60,
            latest_issued_at: issued_at + 60,
        }),
        require_production_custody: Some(true),
    };

    let replica_a = f.dir.join("prod-worm-a");
    let replica_b = f.dir.join("prod-worm-b");
    let store = ReplicatedWormObjectStore::new(vec![replica_a, replica_b]).unwrap();
    let index = InMemoryPortableWerIndex::default();

    let log_signer = InMemoryEd25519Signer::new(f.log_key.clone());
    let ws1 = InMemoryEd25519Signer::new(w1);
    let ws2 = InMemoryEd25519Signer::new(w2);
    let witness_signers: [&dyn WerSigner; 2] = [&ws1, &ws2];
    let tsa_provider = Rfc3161TsaProvider::new(
        "arkhe-cms-tsa@1",
        format!("http://{addr}/tsa"),
        None,
    )
    .unwrap();

    let (intent, worker) = f.objects("prod-run-1");
    let ctx = WormProductionSealContext {
        enclave_signer: &enclave,
        log_signer: &log_signer,
        witness_signers: &witness_signers,
        tsa_provider: &tsa_provider,
        issued_at,
    };
    let (bundle, _receipt) = append_worm_production(&store, &index, intent, worker, &ctx, &trust)
        .await
        .unwrap();

    // Offline verification passes with zero network I/O after server stops.
    server.abort();
    bundle.verify(&trust).unwrap();
    assert!(matches!(
        bundle.checkpoint.timestamp_proof,
        Some(TimestampProof::Rfc3161CmsToken { .. })
    ));

    // Production custody rejects stripping the hardware quote.
    let mut no_hw = bundle.clone();
    no_hw.tee_attestation.as_mut().unwrap().hardware_quote = None;
    assert!(no_hw.verify(&trust).is_err());

    // Production custody rejects replacing CMS token with Ed25519-only Rfc3161Token.
    let mut ed_ts = bundle.clone();
    ed_ts.checkpoint.timestamp_proof = Some(TimestampProof::Rfc3161Token {
        tsa_id: "fake".into(),
        token_der_hex: "00".into(),
        gen_time,
        message_imprint_hex: hex::encode(ed_ts.checkpoint.timestamp_imprint()),
        tsa_signature_hex: "00".repeat(64),
    });
    assert!(ed_ts.verify(&trust).is_err());
}

#[test]
fn seal_tee_production_refuses_raw_key_hex_env_vars() {
    let forbidden = [
        "ARKHE_TEE_ENDORSEMENT_KEY_HEX",
        "ARKHE_LOG_KEY_HEX",
        "ARKHE_TSA_KEY_HEX",
        "ARKHE_WITNESS_KEYS_HEX",
    ];
    for var in forbidden {
        let err = validate_seal_tee_production_env(
            |name| {
                if name == var {
                    Some("11".repeat(32))
                } else {
                    None
                }
            },
            true,
        )
        .unwrap_err();
        assert!(err.contains(var), "expected {var} in error: {err}");
        // Non-production dev mode allows raw seeds.
        assert!(validate_seal_tee_production_env(
            |name| if name == var { Some("11".repeat(32)) } else { None },
            false
        )
        .is_ok());
    }
    // Clean environment passes in production mode.
    assert!(validate_seal_tee_production_env(|_| None, true).is_ok());
}
