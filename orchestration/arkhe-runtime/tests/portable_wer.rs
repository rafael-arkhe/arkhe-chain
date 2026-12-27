use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_runtime::portable_wer::{
    append, append_with_signer, append_worm, append_worm_production, read_log, read_log_verified,
    validate_seal_tee_production_env, HttpKmsBackend, HttpTimestampProvider, InMemoryEd25519Signer,
    InMemoryPortableWerIndex, KmsHsmSigner, KmsSigningBackend, PortableWerIndex,
    ReplicatedWormObjectStore, Rfc3161TsaProvider, TeeEnclaveSigner, TimestampProvider, WerSigner,
    WerTrust, WormObjectStore, WormProductionSealContext, WormSealContext,
};
use arkhe_verify_core::{
    mmr::Mmr,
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
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use std::{fs, path::PathBuf};

struct FixtureTsaProvider {
    leaf_seed: [u8; 32],
    leaf_cert_der: Vec<u8>,
}

#[async_trait]
impl TimestampProvider for FixtureTsaProvider {
    async fn timestamp_checkpoint(
        &self,
        checkpoint: &arkhe_wormgraph::anchor::SignedCheckpoint,
    ) -> Result<TimestampProof, String> {
        let imprint = checkpoint.timestamp_imprint();
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            checkpoint.leaf_count,
            checkpoint.issued_at,
            &self.leaf_seed,
            std::slice::from_ref(&self.leaf_cert_der),
        )?;
        Ok(TimestampProof::Rfc3161CmsToken {
            tsa_id: "fixture-tsa".into(),
            token_der_hex: hex::encode(&token_der),
            gen_time: checkpoint.issued_at,
            message_imprint_hex: hex::encode(imprint),
        })
    }
}

struct Fixture {
    dir: PathBuf,
    worker_key: SigningKey,
    log_key: SigningKey,
    tsa: FixtureTsaProvider,
    trust: WerTrust,
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("arkhe-wer-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let worker_key = SigningKey::from_bytes(&[17; 32]);
        let log_key = SigningKey::from_bytes(&[18; 32]);
        let root_seed = [29u8; 32];
        let leaf_seed = [30u8; 32];
        let (root_cert_der, leaf_cert_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1000, 3000).unwrap();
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
                timestamp_authority: Some(TimestampAuthorityTrust {
                    trusted_authorities: std::collections::BTreeMap::new(),
                    pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_cert_der)],
                    max_skew_secs: 60,
                    required: true,
                    require_rfc3161_cms: true,
                }),
            },
            tee_policy: None,
            require_production_custody: None,
        };
        Self {
            dir,
            worker_key,
            log_key,
            tsa: FixtureTsaProvider {
                leaf_seed,
                leaf_cert_der,
            },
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
            formal_invariant_proof: None,
        };
        (intent, worker)
    }
    async fn add(&self, id: &str) -> arkhe_runtime::portable_wer::PortableWer {
        let (i, w) = self.objects(id);
        let ws = InMemoryEd25519Signer::new(self.worker_key.clone());
        let ls = InMemoryEd25519Signer::new(self.log_key.clone());
        append_with_signer(
            &self.dir.join("journal.jsonl"),
            i,
            w,
            &ws,
            &ls,
            &self.trust,
            1500,
            Some(&self.tsa),
        )
        .await
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn roundtrip_and_multi_peak_mmr_verify_offline() {
    let f = Fixture::new();
    for n in 0..7 {
        let b = f.add(&n.to_string()).await;
        b.verify(&f.trust).unwrap();
        assert_eq!(b.leaf_index, n);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn read_log_and_incremental_mmr_match_multi_peak_checkpoints() {
    let f = Fixture::new();
    let path = f.dir.join("journal.jsonl");
    assert!(read_log(&path, &f.trust).unwrap().is_empty());

    let mut expected_mmr = Mmr::new();
    for n in 0..11 {
        let bundle = f.add(&format!("parity-{n}")).await;
        expected_mmr.append(bundle.record_hash.0);
        let (expected_root, expected_proof) = expected_mmr.root_and_proof(n).unwrap();
        assert_eq!(bundle.leaf_index, n);
        assert_eq!(bundle.checkpoint.leaf_count, expected_mmr.leaf_count());
        assert_eq!(bundle.checkpoint.mmr_size, expected_mmr.node_count() as u64);
        assert_eq!(bundle.checkpoint.root, expected_root);
        assert_eq!(bundle.checkpoint.peaks, expected_mmr.peaks());
        assert_eq!(bundle.proof, expected_proof);
    }

    let rows = read_log(&path, &f.trust).unwrap();
    assert_eq!(rows.len(), 11);
    let last = rows.last().unwrap();
    assert_eq!(last.checkpoint.root, expected_mmr.root());
    assert_eq!(last.checkpoint.peaks, expected_mmr.peaks());
}
#[tokio::test(flavor = "current_thread")]
async fn altered_worker_intent_signature_and_position_are_rejected() {
    let f = Fixture::new();
    let b = f.add("one").await;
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
#[tokio::test(flavor = "current_thread")]
async fn untrusted_keys_scope_and_stale_checkpoint_are_rejected() {
    let f = Fixture::new();
    let b = f.add("one").await;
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
#[tokio::test(flavor = "current_thread")]
async fn duplicate_run_and_binding_mismatch_do_not_append() {
    let f = Fixture::new();
    f.add("one").await;
    let path = f.dir.join("journal.jsonl");
    let old = fs::read(&path).unwrap();
    let (i, w) = f.objects("one");
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    let (i, mut w) = f.objects("two");
    w.input_digest = Digest32::ZERO;
    assert!(append(&path, i, w, &f.worker_key, &f.log_key, &f.trust, 1500).is_err());
    assert_eq!(old, fs::read(path).unwrap());
}
#[tokio::test(flavor = "current_thread")]
async fn modified_prefix_partial_tail_and_lock_fail_closed() {
    let f = Fixture::new();
    f.add("one").await;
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
#[tokio::test(flavor = "current_thread")]
async fn retained_floor_detects_tail_truncation() {
    let mut f = Fixture::new();
    f.add("one").await;
    let path = f.dir.join("journal.jsonl");
    let first = fs::read(&path).unwrap();
    f.add("two").await;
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
            timestamp_authority: None,
        },
        tee_policy: Some(TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp, TeePlatform::IntelTdx],
            pinned_measurement_pcrs: vec![pcr.to_vec()],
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
    assert_eq!(entries[0].tee_measurement_pcr, Some(pcr.to_vec()));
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
        .pinned_measurement_pcrs = vec![vec![0xFFu8; 32]];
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

#[tokio::test(flavor = "current_thread")]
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
        measurement_pcr: pcr.to_vec(),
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
    let enclave =
        TeeEnclaveSigner::provision_with_hardware_quote(enclave_worker_key, attestation).unwrap();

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
            pinned_measurement_pcrs: vec![pcr.to_vec()],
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
    let tsa_provider =
        Rfc3161TsaProvider::new("arkhe-cms-tsa@1", format!("http://{addr}/tsa"), None).unwrap();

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
            |name| if name == var {
                Some("11".repeat(32))
            } else {
                None
            },
            false
        )
        .is_ok());
    }
    // Clean environment passes in production mode.
    assert!(validate_seal_tee_production_env(|_| None, true).is_ok());
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL and ARKHE_TEST_ADMIN_DATABASE_URL"]
async fn pg_portable_wer_store_incremental_append_is_o1_and_uses_indexes() {
    use arkhe_runtime::portable_wer::PgPortableWerStore;
    use sqlx::PgPool;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let runtime_url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL").unwrap();
    let admin_url = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL").unwrap();
    let runtime_pool = PgPool::connect(&runtime_url).await.unwrap();
    let admin_pool = PgPool::connect(&admin_url).await.unwrap();
    let store = PgPortableWerStore::new(runtime_pool.clone()).with_append_role(true);

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut f = Fixture::new();
    f.trust.checkpoint.tenant_id = format!("wer-inc-reg-{unique}");
    f.trust.checkpoint.stream_id = "pg-wer-o1".into();
    f.trust.checkpoint.maximum_leaf_count = 1_000;

    let ws = InMemoryEd25519Signer::new(f.worker_key.clone());
    let ls = InMemoryEd25519Signer::new(f.log_key.clone());

    const SEED_COUNT: usize = 200;
    for i in 0..SEED_COUNT {
        let (intent, worker) = f.objects(&format!("exec-{i}"));
        let bundle = store
            .append(
                intent,
                worker,
                &ws,
                &ls,
                &f.trust,
                1500 + (i as u64 / 50),
                Some(&f.tsa),
            )
            .await
            .unwrap();
        assert_eq!(bundle.leaf_index, i);
        assert_eq!(bundle.checkpoint.leaf_count, i as u64 + 1);
    }

    // Verify full stream sequence matches incremental checkpoints.
    let loaded = store.load_stream(&f.trust).await.unwrap();
    assert_eq!(loaded.len(), SEED_COUNT);

    // Verify duplicate execution_id, issued_at regression, and minimum_leaf_count floor fail closed.
    let (dup_i, dup_w) = f.objects("exec-42");
    assert!(store
        .append(dup_i, dup_w, &ws, &ls, &f.trust, 1600, Some(&f.tsa))
        .await
        .is_err());
    let (reg_i, reg_w) = f.objects("exec-time-regression");
    assert!(store
        .append(reg_i, reg_w, &ws, &ls, &f.trust, 1499, Some(&f.tsa))
        .await
        .is_err());
    let mut high_floor_trust = f.trust.clone();
    high_floor_trust.checkpoint.minimum_leaf_count = (SEED_COUNT as u64) + 5;
    let (fl_i, fl_w) = f.objects("exec-below-floor");
    assert!(store
        .append(fl_i, fl_w, &ws, &ls, &high_floor_trust, 1600, Some(&f.tsa))
        .await
        .is_err());

    // Refresh planner stats and verify EXPLAIN (ANALYZE, BUFFERS) uses primary/unique indexes.
    sqlx::query("ANALYZE portable_wer_records")
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query("ANALYZE portable_wer_checkpoints")
        .execute(&admin_pool)
        .await
        .unwrap();

    let cp_plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT leaf_count, issued_at, covered_up_to, checkpoint \
         FROM portable_wer_checkpoints \
         WHERE tenant_id = $1 AND stream_id = $2 \
         ORDER BY leaf_count DESC LIMIT 1",
    )
    .bind(&f.trust.checkpoint.tenant_id)
    .bind(&f.trust.checkpoint.stream_id)
    .fetch_all(&admin_pool)
    .await
    .unwrap();
    let cp_plan_str = cp_plan.join("\n");
    println!("EXPLAIN portable_wer_checkpoints latest:\n{cp_plan_str}");
    assert!(
        cp_plan_str.contains("portable_wer_checkpoints_pkey"),
        "expected portable_wer_checkpoints_pkey, got:\n{cp_plan_str}"
    );

    let rec_plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT leaf_index, record_hash, issued_at \
         FROM portable_wer_records \
         WHERE tenant_id = $1 AND stream_id = $2 \
         ORDER BY leaf_index DESC LIMIT 1",
    )
    .bind(&f.trust.checkpoint.tenant_id)
    .bind(&f.trust.checkpoint.stream_id)
    .fetch_all(&admin_pool)
    .await
    .unwrap();
    let rec_plan_str = rec_plan.join("\n");
    println!("EXPLAIN portable_wer_records latest:\n{rec_plan_str}");
    assert!(
        rec_plan_str.contains("portable_wer_records_pkey"),
        "expected portable_wer_records_pkey, got:\n{rec_plan_str}"
    );

    let dup_plan: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT EXISTS( \
             SELECT 1 FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 AND execution_id = $3 \
         )",
    )
    .bind(&f.trust.checkpoint.tenant_id)
    .bind(&f.trust.checkpoint.stream_id)
    .bind("exec-201")
    .fetch_all(&admin_pool)
    .await
    .unwrap();
    let dup_plan_str = dup_plan.join("\n");
    println!("EXPLAIN portable_wer_records execution_id check:\n{dup_plan_str}");
    assert!(
        dup_plan_str.contains("portable_wer_records_tenant_id_stream_id_execution_id_key"),
        "expected unique index scan on execution_id, got:\n{dup_plan_str}"
    );

    // Measure pg_stat_user_tables tuple fetches for 5 consecutive appends at N=200.
    tokio::time::sleep(Duration::from_millis(200)).await;
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&admin_pool)
        .await
        .unwrap();
    let (rec_seq_before, rec_idx_before): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(seq_tup_read, 0), COALESCE(idx_tup_fetch, 0) \
         FROM pg_stat_user_tables WHERE relname = 'portable_wer_records'",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap();

    for i in SEED_COUNT..(SEED_COUNT + 5) {
        let (intent, worker) = f.objects(&format!("exec-{i}"));
        let bundle = store
            .append(intent, worker, &ws, &ls, &f.trust, 1600, Some(&f.tsa))
            .await
            .unwrap();
        assert_eq!(bundle.leaf_index, i);
        bundle.verify(&f.trust).unwrap();
    }

    tokio::time::sleep(Duration::from_millis(200)).await;
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&admin_pool)
        .await
        .unwrap();
    let (rec_seq_after, rec_idx_after): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(seq_tup_read, 0), COALESCE(idx_tup_fetch, 0) \
         FROM pg_stat_user_tables WHERE relname = 'portable_wer_records'",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap();

    let seq_delta = rec_seq_after - rec_seq_before;
    let idx_delta = rec_idx_after - rec_idx_before;
    println!(
        "PASS 5 consecutive PgPortableWerStore::append calls at N={SEED_COUNT}: seq_tup_read_delta={seq_delta}, idx_tup_fetch_delta={idx_delta}"
    );
    assert_eq!(
        seq_delta, 0,
        "PgPortableWerStore::append performed sequential scan on portable_wer_records"
    );
    assert!(
        idx_delta < 50,
        "PgPortableWerStore::append fetched {idx_delta} tuples across 5 appends (expected O(1), not O(N) >= {})",
        SEED_COUNT * 5
    );

    // Final full-stream cryptographic verification.
    let final_loaded = store.load_stream(&f.trust).await.unwrap();
    assert_eq!(final_loaded.len(), SEED_COUNT + 5);

    runtime_pool.close().await;
    admin_pool.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn http_kms_and_timestamp_providers_run_on_current_thread_and_reuse_connections() {
    use arkhe_runtime::portable_wer::{validate_service_url, MAX_HTTP_RESPONSE_BYTES};
    use arkhe_wormgraph::anchor::SignedCheckpoint;
    use axum::{
        body::Bytes,
        http::{header, HeaderMap, StatusCode},
        routing::{any, post},
        Json, Router,
    };
    use ed25519_dalek::{Signer, VerifyingKey};
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;

    // Fail-closed URL validation: reject SSRF / prefix-spoofing / link-local / metadata / userinfo /
    // control chars / leading-trailing whitespace / malformed URLs / non-HTTP(S) schemes.
    for forbidden_url in [
        "http://localhost.evil.com/kms",
        "http://127.0.0.1.evil.com/kms",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/kms",
        "https://[::ffff:169.254.169.254]/kms",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@kms.example/sign",
        "http://kms.example/sign",
        "ftp://kms.example/sign",
        "https://",
        "https://kms.example/sign\r\nX-Injected: 1",
        " https://kms.example/sign",
    ] {
        assert!(
            validate_service_url(forbidden_url).is_err(),
            "validate_service_url must reject {forbidden_url}"
        );
        assert!(
            HttpKmsBackend::new(forbidden_url, None).is_err(),
            "HttpKmsBackend::new must reject {forbidden_url}"
        );
        assert!(
            Rfc3161TsaProvider::new("rfc-tsa@1", forbidden_url, None).is_err(),
            "Rfc3161TsaProvider::new must reject {forbidden_url}"
        );
        assert!(
            HttpTimestampProvider::new(forbidden_url, None).is_err(),
            "HttpTimestampProvider::new must reject {forbidden_url}"
        );
    }

    let kms_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x62u8; 32];
    let tsa_leaf_seed = [0x63u8; 32];
    let issued_at: u64 = 1_750_000_000;
    let gen_time: u64 = 1_750_000_005;
    let (_tsa_root_der, tsa_leaf_der) = build_p256_tsa_chain_from_seeds(
        &tsa_root_seed,
        &tsa_leaf_seed,
        issued_at - 3600,
        issued_at + 86_400,
    )
    .unwrap();

    let kms_key_arc = Arc::new(kms_key);
    let kms_key_for_oversized = Arc::clone(&kms_key_arc);
    let tsa_leaf_for_rfc = tsa_leaf_der.clone();
    let tsa_leaf_for_http = tsa_leaf_der;

    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let redirect_leaked_auth = Arc::new(AtomicBool::new(false));
    let hits_clone = Arc::clone(&redirect_target_hits);
    let leaked_clone = Arc::clone(&redirect_leaked_auth);

    let app = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(body): Json<serde_json::Value>| {
                let sk = kms_key_arc.clone();
                async move {
                    let payload = hex::decode(body["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) })),
                    )
                }
            }),
        )
        .route(
            "/tsa/rfc3161",
            post(move |body: Bytes| {
                let leaf_der = tsa_leaf_for_rfc.clone();
                async move {
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 OCTET STRING in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        7,
                        gen_time,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    let resp_der = build_rfc3161_cms_resp_der(&token_der);
                    (StatusCode::OK, resp_der)
                }
            }),
        )
        .route(
            "/tsa/json",
            post(move |Json(body): Json<serde_json::Value>| {
                let leaf_der = tsa_leaf_for_http.clone();
                async move {
                    let imprint_hex = body["timestamp_imprint_hex"].as_str().unwrap().to_string();
                    let imprint: [u8; 32] = hex::decode(&imprint_hex).unwrap().try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        7,
                        gen_time,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    (
                        StatusCode::OK,
                        Json(TimestampProof::Rfc3161CmsToken {
                            tsa_id: "http-json-tsa@1".into(),
                            token_der_hex: hex::encode(&token_der),
                            gen_time,
                            message_imprint_hex: imprint_hex,
                        }),
                    )
                }
            }),
        )
        .route(
            "/redirect-302",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-307",
            post(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, "/redirect-target")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/redirect-target",
            any(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                let leaked = Arc::clone(&leaked_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if headers.contains_key(header::AUTHORIZATION) {
                        leaked.store(true, Ordering::SeqCst);
                    }
                    (StatusCode::OK, "leaked")
                }
            }),
        )
        .route(
            "/oversized/kms",
            post(move |Json(body): Json<serde_json::Value>| {
                let sk = kms_key_for_oversized.clone();
                async move {
                    let payload = hex::decode(body["payload_hex"].as_str().unwrap()).unwrap();
                    let sig = sk.sign(&payload);
                    let pad = "a".repeat(MAX_HTTP_RESPONSE_BYTES + 1024);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "signature_hex": hex::encode(sig.to_bytes()),
                            "padding": pad
                        })),
                    )
                }
            }),
        )
        .route(
            "/oversized/raw",
            post(|| async { (StatusCode::OK, vec![b'x'; MAX_HTTP_RESPONSE_BYTES + 1]) }),
        );

    let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_server = tokio::spawn(async move {
        let _ = axum::serve(backend_listener, app).await;
    });

    // Counting TCP proxy so we can assert exact client TCP connection reuse without extra crates.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy_listener.local_addr().unwrap();
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let accepted_clone = accepted_connections.clone();
    let proxy_server = tokio::spawn(async move {
        while let Ok((mut client_stream, _)) = proxy_listener.accept().await {
            accepted_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut upstream) = tokio::net::TcpStream::connect(backend_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
                }
            });
        }
    });

    // 1. Pooled HttpKmsBackend (with_timeout preserved) reuses a single TCP connection across sequential signs.
    let kms_backend = Arc::new(
        HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None)
            .unwrap()
            .with_timeout(Duration::from_secs(5)),
    );
    let kms_signer = KmsHsmSigner::new("kms-pool-key", kms_pk, kms_backend).unwrap();
    let vk = VerifyingKey::from_bytes(&kms_pk).unwrap();
    for i in 0..5u8 {
        let payload = [i; 32];
        let sig_bytes = kms_signer.sign(&payload).await.unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
        vk.verify_strict(&payload, &sig).unwrap();
    }
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        1,
        "HttpKmsBackend must reuse 1 keep-alive TCP connection across 5 sequential signatures"
    );

    // 2. Pooled Rfc3161TsaProvider (with_timeout preserved) runs on current_thread and reuses its connection.
    let cp = SignedCheckpoint {
        tenant_id: "tenant-1".into(),
        stream_id: "stream-1".into(),
        leaf_count: 1,
        mmr_size: 1,
        root: [0x11u8; 32],
        peaks: vec![[0x11u8; 32]],
        profile_digest: [0x22u8; 32],
        covered_up_to: [0x33u8; 32],
        log_id: [0x44u8; 32],
        issued_at,
        signature_hex: "00".repeat(64),
        key_id: None,
        witness_signatures: vec![],
        external_timestamp: None,
        timestamp_proof: None,
    };
    let rfc_tsa = Rfc3161TsaProvider::new("rfc-tsa@1", format!("http://{addr}/tsa/rfc3161"), None)
        .unwrap()
        .with_timeout(Duration::from_secs(5));
    for _ in 0..3 {
        let proof = rfc_tsa.timestamp_checkpoint(&cp).await.unwrap();
        assert!(matches!(proof, TimestampProof::Rfc3161CmsToken { .. }));
    }
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        2,
        "Rfc3161TsaProvider must reuse 1 keep-alive TCP connection across 3 sequential requests"
    );

    // 3. Pooled HttpTimestampProvider runs on current_thread and reuses its connection.
    let http_tsa = HttpTimestampProvider::new(format!("http://{addr}/tsa/json"), None).unwrap();
    for _ in 0..3 {
        let proof = http_tsa.timestamp_checkpoint(&cp).await.unwrap();
        assert!(matches!(proof, TimestampProof::Rfc3161CmsToken { .. }));
    }
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        3,
        "HttpTimestampProvider must reuse 1 keep-alive TCP connection across 3 sequential requests"
    );

    // 4. HTTP 302 and 307 redirects must fail closed without following or leaking Authorization
    //    Bearer token on both default and with_timeout clients.
    const TEST_BEARER_ENV: &str = "ARKHE_TEST_PORTABLE_WER_REDIRECT_TOKEN";
    std::env::set_var(TEST_BEARER_ENV, "super-secret-bearer-token");
    for (route, expected_code) in [("/redirect-302", "302"), ("/redirect-307", "307")] {
        let redirect_url = format!("http://{addr}{route}");
        let kms_redirect_default =
            HttpKmsBackend::new(redirect_url.clone(), Some(TEST_BEARER_ENV.to_string())).unwrap();
        let kms_default_err = kms_redirect_default
            .sign_payload("kms-redir-default", &[0xAAu8; 32])
            .await
            .unwrap_err();
        assert!(
            kms_default_err.contains(expected_code)
                || kms_default_err.to_lowercase().contains("redirect"),
            "expected default KMS {expected_code} redirect rejection, got: {kms_default_err}"
        );

        let kms_redirect =
            HttpKmsBackend::new(redirect_url.clone(), Some(TEST_BEARER_ENV.to_string()))
                .unwrap()
                .with_timeout(Duration::from_secs(5));
        let kms_redir_signer =
            KmsHsmSigner::new("kms-redir", kms_pk, Arc::new(kms_redirect)).unwrap();
        let kms_redir_err = kms_redir_signer.sign(&[0xAAu8; 32]).await.unwrap_err();
        assert!(
            kms_redir_err.contains(expected_code)
                || kms_redir_err.to_lowercase().contains("redirect"),
            "expected KMS (with_timeout) {expected_code} redirect rejection, got: {kms_redir_err}"
        );

        let rfc_redirect_default = Rfc3161TsaProvider::new(
            "rfc-redir-default@1",
            redirect_url.clone(),
            Some(TEST_BEARER_ENV.to_string()),
        )
        .unwrap();
        let rfc_default_err = rfc_redirect_default
            .timestamp_checkpoint(&cp)
            .await
            .unwrap_err();
        assert!(
            rfc_default_err.contains(expected_code)
                || rfc_default_err.to_lowercase().contains("redirect"),
            "expected default RFC 3161 TSA {expected_code} redirect rejection, got: {rfc_default_err}"
        );

        let rfc_redirect = Rfc3161TsaProvider::new(
            "rfc-redir@1",
            redirect_url.clone(),
            Some(TEST_BEARER_ENV.to_string()),
        )
        .unwrap()
        .with_timeout(Duration::from_secs(5));
        let rfc_redir_err = rfc_redirect.timestamp_checkpoint(&cp).await.unwrap_err();
        assert!(
            rfc_redir_err.contains(expected_code)
                || rfc_redir_err.to_lowercase().contains("redirect"),
            "expected RFC 3161 TSA (with_timeout) {expected_code} redirect rejection, got: {rfc_redir_err}"
        );

        let http_redirect =
            HttpTimestampProvider::new(redirect_url, Some(TEST_BEARER_ENV.to_string())).unwrap();
        let http_redir_err = http_redirect.timestamp_checkpoint(&cp).await.unwrap_err();
        assert!(
            http_redir_err.contains(expected_code)
                || http_redir_err.to_lowercase().contains("redirect"),
            "expected HTTP TSA {expected_code} redirect rejection, got: {http_redir_err}"
        );
    }
    std::env::remove_var(TEST_BEARER_ENV);

    assert_eq!(
        redirect_target_hits.load(Ordering::SeqCst),
        0,
        "HTTP redirect target must never be requested (Policy::none)"
    );
    assert!(
        !redirect_leaked_auth.load(Ordering::SeqCst),
        "Authorization header must never be sent to redirect target"
    );

    // 5. Response body > 2 MiB (exact +1 byte boundary on raw) must fail closed on all three providers.
    assert_eq!(MAX_HTTP_RESPONSE_BYTES, 2 * 1024 * 1024);
    let kms_oversized = HttpKmsBackend::new(format!("http://{addr}/oversized/kms"), None)
        .unwrap()
        .with_timeout(Duration::from_secs(5));
    let kms_over_signer = KmsHsmSigner::new("kms-over", kms_pk, Arc::new(kms_oversized)).unwrap();
    let kms_over_err = kms_over_signer.sign(&[0xBBu8; 32]).await.unwrap_err();
    assert!(
        kms_over_err.to_lowercase().contains("exceed")
            || kms_over_err.to_lowercase().contains("limit")
            || kms_over_err.to_lowercase().contains("large"),
        "expected KMS oversized body rejection, got: {kms_over_err}"
    );

    let rfc_oversized =
        Rfc3161TsaProvider::new("rfc-over@1", format!("http://{addr}/oversized/raw"), None)
            .unwrap()
            .with_timeout(Duration::from_secs(5));
    let rfc_over_err = rfc_oversized.timestamp_checkpoint(&cp).await.unwrap_err();
    assert!(
        rfc_over_err.to_lowercase().contains("exceed")
            || rfc_over_err.to_lowercase().contains("limit")
            || rfc_over_err.to_lowercase().contains("large"),
        "expected RFC 3161 TSA oversized body rejection, got: {rfc_over_err}"
    );

    let http_oversized =
        HttpTimestampProvider::new(format!("http://{addr}/oversized/raw"), None).unwrap();
    let http_over_err = http_oversized.timestamp_checkpoint(&cp).await.unwrap_err();
    assert!(
        http_over_err.to_lowercase().contains("exceed")
            || http_over_err.to_lowercase().contains("limit")
            || http_over_err.to_lowercase().contains("large"),
        "expected HTTP TSA oversized body rejection, got: {http_over_err}"
    );

    proxy_server.abort();
    backend_server.abort();
}

#[test]
fn append_with_signer_and_worm_put_immutable_run_on_current_thread_with_100_plus_appends() {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    rt.block_on(async {
        let mut f = Fixture::new();
        f.trust.checkpoint.maximum_leaf_count = 200;

        let path = f.dir.join("scale-journal.jsonl");
        let ws = InMemoryEd25519Signer::new(f.worker_key.clone());
        let ls = InMemoryEd25519Signer::new(f.log_key.clone());

        let done = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let done_bg = Arc::clone(&done);
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            while !done_bg.load(Ordering::Relaxed) {
                ticks_bg.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });

        const APPEND_COUNT: usize = 105;
        let mut last_bundle = None;
        for idx in 0..APPEND_COUNT {
            let (intent, worker) = f.objects(&format!("scale-run-{idx}"));
            let bundle = append_with_signer(
                &path,
                intent,
                worker,
                &ws,
                &ls,
                &f.trust,
                1500 + idx as u64,
                Some(&f.tsa),
            )
            .await
            .expect("append_with_signer must succeed on current_thread");
            assert_eq!(bundle.leaf_index, idx);
            last_bundle = Some(bundle);
        }

        // Verify ReplicatedWormObjectStore::put_immutable and get_verified on current_thread.
        let replica_a = f.dir.join("worm-ct-a");
        let replica_b = f.dir.join("worm-ct-b");
        let store = ReplicatedWormObjectStore::new(vec![replica_a, replica_b]).unwrap();
        for idx in 0..8usize {
            let key = format!("tenant-ct/stream-ct/{idx:08}.json");
            let payload = format!(r#"{{"seq":{idx}}}"#);
            let receipt = store
                .put_immutable(&key, payload.as_bytes())
                .await
                .expect("put_immutable must succeed on current_thread");
            assert_eq!(receipt.replica_uris.len(), 2);
            let loaded = store
                .get_verified(&key, &receipt.sha256)
                .await
                .expect("get_verified must succeed on current_thread");
            assert_eq!(loaded, payload.as_bytes());
        }

        done.store(true, Ordering::Relaxed);
        ticker.await.unwrap();
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "background task on current_thread runtime must make progress"
        );

        let verified = read_log_verified(&path, &f.trust).expect("read_log_verified must pass");
        assert_eq!(verified.entries.len(), APPEND_COUNT);
        let last = last_bundle.unwrap();
        assert_eq!(verified.mmr.len(), APPEND_COUNT);
        assert_eq!(verified.mmr.root(), last.checkpoint.root);
        assert_eq!(verified.mmr.peaks(), last.checkpoint.peaks);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_kms_and_tsa_providers_propagate_w3c_trace_headers() {
    use arkhe_runtime::portable_wer::KmsSigningBackend;
    use arkhe_wormgraph::anchor::SignedCheckpoint;
    use axum::{
        body::Bytes,
        http::{HeaderMap, StatusCode},
        routing::post,
        Json, Router,
    };
    use ed25519_dalek::Signer;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tracing::Instrument;

    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-portable-wer-test", "info").await;
        })
        .await;

    let kms_key = Arc::new(SigningKey::from_bytes(&[73u8; 32]));
    let tsa_root_seed = [74u8; 32];
    let tsa_leaf_seed = [75u8; 32];
    let issued_at = 1_750_000_000u64;
    let gen_time = 1_750_000_002u64;
    let (_tsa_root_der, tsa_leaf_der) = build_p256_tsa_chain_from_seeds(
        &tsa_root_seed,
        &tsa_leaf_seed,
        issued_at - 3600,
        issued_at + 3600,
    )
    .unwrap();

    type ObservedHeaders = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
    let kms_headers: ObservedHeaders = Arc::new(Mutex::new(Vec::new()));
    let rfc_headers: ObservedHeaders = Arc::new(Mutex::new(Vec::new()));
    let http_tsa_headers: ObservedHeaders = Arc::new(Mutex::new(Vec::new()));

    let kms_headers_clone = Arc::clone(&kms_headers);
    let rfc_headers_clone = Arc::clone(&rfc_headers);
    let http_tsa_headers_clone = Arc::clone(&http_tsa_headers);
    let kms_key_clone = Arc::clone(&kms_key);
    let tsa_leaf_for_rfc = tsa_leaf_der.clone();
    let tsa_leaf_for_http = tsa_leaf_der;

    let app = Router::new()
        .route(
            "/kms/sign",
            post(
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let recorded = Arc::clone(&kms_headers_clone);
                    let sk = Arc::clone(&kms_key_clone);
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        recorded.lock().unwrap().push((tp, ts));
                        let payload = hex::decode(body["payload_hex"].as_str().unwrap()).unwrap();
                        let sig = sk.sign(&payload);
                        (
                            StatusCode::OK,
                            Json(
                                serde_json::json!({ "signature_hex": hex::encode(sig.to_bytes()) }),
                            ),
                        )
                    }
                },
            ),
        )
        .route(
            "/tsa/rfc3161",
            post(move |headers: HeaderMap, body: Bytes| {
                let recorded = Arc::clone(&rfc_headers_clone);
                let leaf_der = tsa_leaf_for_rfc.clone();
                async move {
                    let tp = headers
                        .get("traceparent")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let ts = headers
                        .get("tracestate")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    recorded.lock().unwrap().push((tp, ts));
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 OCTET STRING in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        7,
                        gen_time,
                        &tsa_leaf_seed,
                        &[leaf_der],
                    )
                    .unwrap();
                    let resp_der = build_rfc3161_cms_resp_der(&token_der);
                    (StatusCode::OK, resp_der)
                }
            }),
        )
        .route(
            "/tsa/json",
            post(
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let recorded = Arc::clone(&http_tsa_headers_clone);
                    let leaf_der = tsa_leaf_for_http.clone();
                    async move {
                        let tp = headers
                            .get("traceparent")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let ts = headers
                            .get("tracestate")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        recorded.lock().unwrap().push((tp, ts));
                        let imprint_hex =
                            body["timestamp_imprint_hex"].as_str().unwrap().to_string();
                        let imprint: [u8; 32] =
                            hex::decode(&imprint_hex).unwrap().try_into().unwrap();
                        let token_der = build_rfc3161_cms_token_from_seed(
                            &imprint,
                            7,
                            gen_time,
                            &tsa_leaf_seed,
                            &[leaf_der],
                        )
                        .unwrap();
                        (
                            StatusCode::OK,
                            Json(TimestampProof::Rfc3161CmsToken {
                                tsa_id: "http-json-tsa@1".into(),
                                token_der_hex: hex::encode(&token_der),
                                gen_time,
                                message_imprint_hex: imprint_hex,
                            }),
                        )
                    }
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let parent_trace_id = "0af7651916cd43dd8448eb211c80319c";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-b7ad6b7169203331-01"),
    );
    incoming_trace.insert("tracestate".to_string(), "arkhe=portable-wer".to_string());

    let cp = SignedCheckpoint {
        tenant_id: "tenant-trace".into(),
        stream_id: "stream-trace".into(),
        leaf_count: 1,
        mmr_size: 1,
        root: [0x11u8; 32],
        peaks: vec![[0x11u8; 32]],
        profile_digest: [0x22u8; 32],
        covered_up_to: [0x33u8; 32],
        log_id: [0x44u8; 32],
        issued_at,
        signature_hex: "00".repeat(64),
        key_id: None,
        witness_signatures: vec![],
        external_timestamp: None,
        timestamp_proof: None,
    };

    let kms_backend = HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap();
    let kms_span = tracing::info_span!("test.portable_wer.kms_sign");
    arkhe_telemetry::restore_parent(&kms_span, &incoming_trace);
    kms_backend
        .sign_payload("kms-trace-key", b"trace-payload")
        .instrument(kms_span)
        .await
        .expect("HttpKmsBackend::sign_payload deve suceder");

    let rfc_tsa =
        Rfc3161TsaProvider::new("rfc-trace@1", format!("http://{addr}/tsa/rfc3161"), None).unwrap();
    let rfc_span = tracing::info_span!("test.portable_wer.rfc3161_tsa");
    arkhe_telemetry::restore_parent(&rfc_span, &incoming_trace);
    rfc_tsa
        .timestamp_checkpoint(&cp)
        .instrument(rfc_span)
        .await
        .expect("Rfc3161TsaProvider::timestamp_checkpoint deve suceder");

    let http_tsa = HttpTimestampProvider::new(format!("http://{addr}/tsa/json"), None).unwrap();
    let http_span = tracing::info_span!("test.portable_wer.http_tsa");
    arkhe_telemetry::restore_parent(&http_span, &incoming_trace);
    http_tsa
        .timestamp_checkpoint(&cp)
        .instrument(http_span)
        .await
        .expect("HttpTimestampProvider::timestamp_checkpoint deve suceder");

    let assert_valid_w3c = |label: &str, recorded: &ObservedHeaders| {
        let rows = recorded.lock().unwrap();
        assert_eq!(
            rows.len(),
            1,
            "{label} deve receber exatamente 1 requisição"
        );
        let tp = rows[0]
            .0
            .as_deref()
            .unwrap_or_else(|| panic!("{label} deve receber cabeçalho W3C traceparent"));
        let parts: Vec<&str> = tp.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "{label}: traceparent W3C deve ter 4 segmentos, obtido: {tp}"
        );
        assert_eq!(parts[0], "00");
        assert_eq!(
            parts[1], parent_trace_id,
            "{label}: traceparent recebido deve preservar o trace_id pai, obtido: {tp}"
        );
        assert_eq!(parts[2].len(), 16);
        assert_eq!(parts[3].len(), 2);
        assert_eq!(
            rows[0].1.as_deref(),
            Some("arkhe=portable-wer"),
            "{label} deve receber cabeçalho W3C tracestate"
        );
    };

    assert_valid_w3c("HttpKmsBackend::sign_payload", &kms_headers);
    assert_valid_w3c("Rfc3161TsaProvider::timestamp_checkpoint", &rfc_headers);
    assert_valid_w3c(
        "HttpTimestampProvider::timestamp_checkpoint",
        &http_tsa_headers,
    );

    server.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn shared_http_egress_contract_enforces_url_policy_no_redirects_and_bounded_body() {
    use arkhe_runtime::portable_wer::{
        build_hardened_http_client, read_http_body_bounded, validate_service_url_with_policy,
    };
    use axum::{
        http::{header, StatusCode},
        routing::get,
        Router,
    };
    use std::time::Duration;

    // Quando allow_loopback_http == false, somente https:// público válido é aceito.
    assert!(validate_service_url_with_policy("https://provider.example/v1/execute", false).is_ok());
    for rejected_no_loopback in [
        "http://127.0.0.1:8080/execute",
        "http://localhost:8080/execute",
        "http://[::1]:8080/execute",
        "http://localhost.evil.com/execute",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/execute",
        "https://[::ffff:169.254.169.254]/execute",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.1/execute",
        "https://172.16.0.1/execute",
        "https://192.168.1.1/execute",
        "https://100.64.0.1/execute",
        "https://[fc00::1]/execute",
        "https://user:pass@provider.example/execute",
        "ftp://provider.example/execute",
        "",
    ] {
        assert!(
            validate_service_url_with_policy(rejected_no_loopback, false).is_err(),
            "validate_service_url_with_policy(..., false) deve rejeitar {rejected_no_loopback}"
        );
    }

    // Quando allow_loopback_http == true, loopback estrito é aceito mas SSRF/spoofing continua bloqueado.
    for accepted_loopback in [
        "http://127.0.0.1:8080/execute",
        "http://localhost:8080/execute",
        "http://[::1]:8080/execute",
        "https://provider.example/execute",
    ] {
        assert!(
            validate_service_url_with_policy(accepted_loopback, true).is_ok(),
            "validate_service_url_with_policy(..., true) deve aceitar {accepted_loopback}"
        );
    }
    for rejected_loopback in [
        "http://localhost.evil.com/execute",
        "http://127.0.0.2:8080/execute",
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@127.0.0.1:8080/execute",
    ] {
        assert!(
            validate_service_url_with_policy(rejected_loopback, true).is_err(),
            "validate_service_url_with_policy(..., true) deve rejeitar {rejected_loopback}"
        );
    }

    let app = Router::new()
        .route("/ok", get(|| async { (StatusCode::OK, "ok-payload") }))
        .route(
            "/redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/ok")],
                    "redirecting",
                )
            }),
        )
        .route(
            "/oversized",
            get(|| async { (StatusCode::OK, vec![b'x'; 256]) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = build_hardened_http_client(Some(Duration::from_secs(5)), "contract-test")
        .expect("build_hardened_http_client deve construir cliente endurecido");

    // Redirect 3xx não é seguido automaticamente (fail-closed no consumidor).
    let redirect_resp = client
        .get(format!("http://{addr}/redirect"))
        .send()
        .await
        .expect("requisição de redirect deve retornar 302 diretamente");
    assert!(
        redirect_resp.status().is_redirection(),
        "cliente endurecido não deve seguir redirect 3xx"
    );

    // Leitura limitada aceita corpo dentro do teto.
    let ok_resp = client
        .get(format!("http://{addr}/ok"))
        .send()
        .await
        .expect("requisição /ok");
    let ok_bytes = read_http_body_bounded(ok_resp, 64, "contract-test")
        .await
        .expect("corpo dentro do limite deve ser aceito");
    assert_eq!(ok_bytes, b"ok-payload");

    // Leitura limitada rejeita corpo acima do teto.
    let big_resp = client
        .get(format!("http://{addr}/oversized"))
        .send()
        .await
        .expect("requisição /oversized");
    let big_err = read_http_body_bounded(big_resp, 64, "contract-test")
        .await
        .expect_err("corpo acima do limite deve falhar fechado");
    assert!(
        big_err.contains("exceeds maximum size limit"),
        "erro inesperado para corpo excessivo: {big_err}"
    );

    server.abort();
}
