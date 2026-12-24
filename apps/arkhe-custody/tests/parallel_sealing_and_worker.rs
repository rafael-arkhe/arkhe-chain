use arkhe_chain::{
    btc_op_return, synthetic_witness_for_digest, AnchorProof, RekorInclusionWitness,
};
use arkhe_custody::bundle::{
    canonical_tombstone_digest, BitcoinAnchorReceipt, CustodyCommitRequest, CustodyCommitResponse,
    CustodyCompensateRequest, CustodyCompensateResponse, CustodySagaStatus, MultiRailCustodyBundle,
};
use arkhe_custody::revocation::{HttpRevocationFetcher, RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router, BitcoinRail, CustodyAppState, CustodyService, KmsCheckpointSigner, RekorRail,
    TsaClient,
};
use arkhe_custody::store::{CustodyStore, InMemoryCustodyStore};
use arkhe_custody::worker::{AnchorWorker, AnchorWorkerConfig};
use arkhe_custody::CustodyError;
use arkhe_verify_core::rfc3161::{
    build_p256_crl_der, build_p256_tsa_chain_from_seeds, build_p256_tsa_chain_with_cdp_from_seeds,
    build_rfc3161_cms_token_from_seed,
};
use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use sqlx::postgres::PgPoolOptions;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn update_max(max_seen: &AtomicUsize, current: usize) {
    let mut prev = max_seen.load(Ordering::SeqCst);
    while current > prev {
        match max_seen.compare_exchange_weak(prev, current, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

struct TimedKmsSigner {
    sk: SigningKey,
    delay: Duration,
    calls: Arc<AtomicUsize>,
    shared_in_flight: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
}

#[async_trait]
impl KmsCheckpointSigner for TimedKmsSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((ref cur, ref max_seen)) = self.shared_in_flight {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            update_max(max_seen, now);
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if let Some((ref cur, _)) = self.shared_in_flight {
            cur.fetch_sub(1, Ordering::SeqCst);
        }
        let sig = self.sk.sign(commitment);
        Ok((STANDARD.encode(sig.to_bytes()), "kms-timed-01".into()))
    }
}

struct TimedTsaClient {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_seed: [u8; 32],
    gen_time: u64,
    delay: Duration,
    calls: Arc<AtomicUsize>,
    shared_in_flight: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
}

#[async_trait]
impl TsaClient for TimedTsaClient {
    async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((ref cur, ref max_seen)) = self.shared_in_flight {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            update_max(max_seen, now);
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if let Some((ref cur, _)) = self.shared_in_flight {
            cur.fetch_sub(1, Ordering::SeqCst);
        }
        build_rfc3161_cms_token_from_seed(
            commitment,
            1,
            self.gen_time,
            &self.leaf_seed,
            &[self.leaf_der.clone(), self.root_der.clone()],
        )
        .map_err(CustodyError::Tsa)
    }
}

struct TimedStaticCrlFetcher {
    crl_der: Vec<u8>,
    delay: Duration,
}

#[async_trait]
impl RevocationFetcher for TimedStaticCrlFetcher {
    async fn fetch_for_cms_token(
        &self,
        _token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        Ok(RevocationCollateral {
            crls_der_b64: vec![STANDARD.encode(&self.crl_der)],
            ocsp_responses_der_b64: Vec::new(),
            captured_at_unix: 1_770_000_000,
            source_urls: vec!["http://localhost/static.crl".into()],
        })
    }
}

struct TimedRekorRail {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    fail_first_n: usize,
    shared_in_flight: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
}

#[async_trait]
impl RekorRail for TimedRekorRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<RekorInclusionWitness, CustodyError> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some((ref cur, ref max_seen)) = self.shared_in_flight {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            update_max(max_seen, now);
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if let Some((ref cur, _)) = self.shared_in_flight {
            cur.fetch_sub(1, Ordering::SeqCst);
        }
        if attempt <= self.fail_first_n {
            return Err(CustodyError::Rekor(format!(
                "simulated transient Rekor error on attempt {attempt}"
            )));
        }
        let mut witness = synthetic_witness_for_digest(commitment);
        witness.log_index = 42;
        Ok(witness)
    }
}

struct TimedBitcoinRail {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    shared_in_flight: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
}

#[async_trait]
impl BitcoinRail for TimedBitcoinRail {
    async fn anchor_digest(
        &self,
        commitment: &[u8; 32],
    ) -> Result<BitcoinAnchorReceipt, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((ref cur, ref max_seen)) = self.shared_in_flight {
            let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
            update_max(max_seen, now);
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if let Some((ref cur, _)) = self.shared_in_flight {
            cur.fetch_sub(1, Ordering::SeqCst);
        }
        let op_return = btc_op_return(commitment);
        let proof = AnchorProof {
            raw_tx: vec![0x02, 0x00, 0x00, 0x00],
            txid: [0xab; 32],
            merkle_branch: Vec::new(),
            tx_index: 0,
            headers: vec![[0x01; 80]],
            confirmations: 3,
        };
        Ok(BitcoinAnchorReceipt {
            txid: proof.txid_display_hex(),
            op_return_hex: hex::encode(op_return),
            broadcast: true,
            proof,
        })
    }
}

fn make_request(snapshot_sk: &SigningKey, tenant_id: &str, tag: &str) -> CustodyCommitRequest {
    let mmr_root = *blake3::hash(format!("mmr-{tenant_id}-{tag}").as_bytes()).as_bytes();
    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: tenant_id.into(),
        snapshot_id: format!("snap-{tag}"),
        mmr_root,
        leaf_count: 10,
        issued_at: 1_770_000_000,
        key_id: "snap-key-1".into(),
        signature_hex: String::new(),
    };
    let sig = snapshot_sk.sign(&checkpoint.signing_bytes());
    checkpoint.signature_hex = hex::encode(sig.to_bytes());
    CustodyCommitRequest {
        query_digest_hex: hex::encode(blake3::hash(format!("q-{tag}").as_bytes()).as_bytes()),
        answer_digest_hex: hex::encode(blake3::hash(format!("a-{tag}").as_bytes()).as_bytes()),
        evidence_ids: vec![format!("ev-{tag}")],
        mmr_root_hex: hex::encode(mmr_root),
        snapshot_checkpoint: checkpoint,
        tenant_id: Some(tenant_id.into()),
    }
}

fn make_tsa_fixtures(root_seed: [u8; 32], leaf_seed: [u8; 32]) -> (Vec<u8>, Vec<u8>, Vec<u8>, u64) {
    let gen_time = 1_770_000_000u64;
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, gen_time - 3600, gen_time + 86_400)
            .unwrap();
    let crl_der =
        build_p256_crl_der(&root_der, &root_seed, gen_time - 60, gen_time + 86_400, &[]).unwrap();
    (root_der, leaf_der, crl_der, gen_time)
}

#[tokio::test]
async fn empty_tsa_trust_anchors_precheck_fails_fast_without_external_calls() {
    let snapshot_sk = SigningKey::from_bytes(&[0x10; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_calls = Arc::new(AtomicUsize::new(0));
    let tsa_calls = Arc::new(AtomicUsize::new(0));
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x21; 32], [0x22; 32]);

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::new()),
        snapshot_trust,
        Arc::new(TimedKmsSigner {
            sk: SigningKey::from_bytes(&[0x11; 32]),
            delay: Duration::from_millis(50),
            calls: Arc::clone(&kms_calls),
            shared_in_flight: None,
        }),
        Arc::new(TimedTsaClient {
            root_der,
            leaf_der,
            leaf_seed: [0x22; 32],
            gen_time,
            delay: Duration::from_millis(50),
            calls: Arc::clone(&tsa_calls),
            shared_in_flight: None,
        }),
        Vec::new(),
        Arc::new(TimedStaticCrlFetcher {
            crl_der,
            delay: Duration::ZERO,
        }),
        None,
        None,
    );

    let err = service
        .commit(make_request(&snapshot_sk, "tenant-precheck", "1"))
        .await
        .expect_err("empty tsa_trust_anchors_der must fail fast");
    assert!(matches!(err, CustodyError::Tsa(_)));
    assert_eq!(
        kms_calls.load(Ordering::SeqCst),
        0,
        "KMS must not be invoked when TSA trust anchors are empty"
    );
    assert_eq!(
        tsa_calls.load(Ordering::SeqCst),
        0,
        "TSA must not be invoked when TSA trust anchors are empty"
    );
}

#[tokio::test]
async fn parallel_kms_and_tsa_crl_sealing_runs_concurrently() {
    let snapshot_sk = SigningKey::from_bytes(&[0x12; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x31; 32], [0x32; 32]);

    let cur_in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::new()),
        snapshot_trust,
        Arc::new(TimedKmsSigner {
            sk: SigningKey::from_bytes(&[0x13; 32]),
            delay: Duration::from_millis(120),
            calls: Arc::new(AtomicUsize::new(0)),
            shared_in_flight: Some((Arc::clone(&cur_in_flight), Arc::clone(&max_in_flight))),
        }),
        Arc::new(TimedTsaClient {
            root_der: root_der.clone(),
            leaf_der,
            leaf_seed: [0x32; 32],
            gen_time,
            delay: Duration::from_millis(70),
            calls: Arc::new(AtomicUsize::new(0)),
            shared_in_flight: Some((Arc::clone(&cur_in_flight), Arc::clone(&max_in_flight))),
        }),
        vec![root_der],
        Arc::new(TimedStaticCrlFetcher {
            crl_der,
            delay: Duration::from_millis(60),
        }),
        None,
        None,
    );

    let started = Instant::now();
    let bundle = service
        .commit(make_request(&snapshot_sk, "tenant-par", "seal"))
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(!bundle.rfc3161_token_der_b64.is_empty());
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        2,
        "KMS signing and TSA timestamping must overlap concurrently"
    );
    // Sequential would be 120 + 70 + 60 = 250ms; parallel is max(120, 70+60) = 130ms.
    assert!(
        elapsed < Duration::from_millis(220),
        "expected parallel sealing under 220ms (sequential >= 250ms), got {elapsed:?}"
    );
}

#[tokio::test]
async fn bounded_parallel_crl_fetching_respects_semaphore_and_preserves_btreeset_order() {
    let cur_in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let gen_time = 1_770_000_000u64;

    let (root_a, _) = build_p256_tsa_chain_from_seeds(
        &[0x41; 32],
        &[0x42; 32],
        gen_time - 3600,
        gen_time + 86_400,
    )
    .unwrap();
    let crl_a =
        build_p256_crl_der(&root_a, &[0x41; 32], gen_time - 60, gen_time + 86_400, &[]).unwrap();
    let crl_b = build_p256_crl_der(
        &root_a,
        &[0x41; 32],
        gen_time - 50,
        gen_time + 86_400,
        &[(10, gen_time + 1000)],
    )
    .unwrap();
    let crl_c = build_p256_crl_der(
        &root_a,
        &[0x41; 32],
        gen_time - 40,
        gen_time + 86_400,
        &[(20, gen_time + 1000)],
    )
    .unwrap();
    let crl_d = build_p256_crl_der(
        &root_a,
        &[0x41; 32],
        gen_time - 30,
        gen_time + 86_400,
        &[(30, gen_time + 1000)],
    )
    .unwrap();

    let make_handler =
        |bytes: Vec<u8>, delay_ms: u64, cur: Arc<AtomicUsize>, max_seen: Arc<AtomicUsize>| {
            move || {
                let bytes = bytes.clone();
                let cur = Arc::clone(&cur);
                let max_seen = Arc::clone(&max_seen);
                async move {
                    let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                    update_max(&max_seen, active);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    cur.fetch_sub(1, Ordering::SeqCst);
                    ([(header::CONTENT_TYPE, "application/pkix-crl")], bytes)
                }
            }
        };

    // Intentionally make lexicographically earlier URLs slower than later URLs.
    let router = Router::new()
        .route(
            "/a.crl",
            get(make_handler(
                crl_a.clone(),
                120,
                Arc::clone(&cur_in_flight),
                Arc::clone(&max_in_flight),
            )),
        )
        .route(
            "/b.crl",
            get(make_handler(
                crl_b.clone(),
                90,
                Arc::clone(&cur_in_flight),
                Arc::clone(&max_in_flight),
            )),
        )
        .route(
            "/c.crl",
            get(make_handler(
                crl_c.clone(),
                45,
                Arc::clone(&cur_in_flight),
                Arc::clone(&max_in_flight),
            )),
        )
        .route(
            "/d.crl",
            get(make_handler(
                crl_d.clone(),
                15,
                Arc::clone(&cur_in_flight),
                Arc::clone(&max_in_flight),
            )),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());

    // Build 4 certificates in unsorted CDP order: d, a, c, b.
    let (_, cert_d) = build_p256_tsa_chain_with_cdp_from_seeds(
        &[0x41; 32],
        &[0x46; 32],
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/d.crl")),
    )
    .unwrap();
    let (_, cert_a) = build_p256_tsa_chain_with_cdp_from_seeds(
        &[0x41; 32],
        &[0x43; 32],
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/a.crl")),
    )
    .unwrap();
    let (_, cert_c) = build_p256_tsa_chain_with_cdp_from_seeds(
        &[0x41; 32],
        &[0x45; 32],
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/c.crl")),
    )
    .unwrap();
    let (_, cert_b) = build_p256_tsa_chain_with_cdp_from_seeds(
        &[0x41; 32],
        &[0x44; 32],
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/b.crl")),
    )
    .unwrap();

    let token_der = build_rfc3161_cms_token_from_seed(
        &[0x55; 32],
        1,
        gen_time,
        &[0x43; 32],
        &[cert_d, cert_a, cert_c, cert_b, root_a],
    )
    .unwrap();

    let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
        .unwrap()
        .with_allow_loopback_for_tests(true)
        .with_allowed_revocation_hosts(["127.0.0.1"])
        .with_max_concurrent_fetches(2);

    let started = Instant::now();
    let collateral = fetcher.fetch_for_cms_token(&token_der).await.unwrap();
    let elapsed = started.elapsed();

    server.abort();

    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        2,
        "semaphore must cap concurrent CRL fetches at 2 while executing concurrently"
    );
    // Sequential would be 120 + 90 + 45 + 15 = 270ms; bounded(2) completes in ~150-165ms.
    assert!(
        elapsed < Duration::from_millis(240),
        "expected bounded parallel CRL fetch under 240ms (sequential 270ms), got {elapsed:?}"
    );
    assert_eq!(
        collateral.source_urls,
        vec![
            format!("{base}/a.crl"),
            format!("{base}/b.crl"),
            format!("{base}/c.crl"),
            format!("{base}/d.crl"),
        ],
        "source_urls must preserve deterministic BTreeSet order"
    );
    assert_eq!(
        collateral.crls_der_b64,
        vec![
            STANDARD.encode(&crl_a),
            STANDARD.encode(&crl_b),
            STANDARD.encode(&crl_c),
            STANDARD.encode(&crl_d),
        ],
        "crls_der_b64 must match deterministic BTreeSet order"
    );
}

#[tokio::test]
async fn anchor_existing_parallelizes_rekor_and_bitcoin() {
    let snapshot_sk = SigningKey::from_bytes(&[0x14; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x51; 32], [0x52; 32]);

    let cur_rails = Arc::new(AtomicUsize::new(0));
    let max_rails = Arc::new(AtomicUsize::new(0));

    let service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::new()),
        snapshot_trust,
        Arc::new(TimedKmsSigner {
            sk: SigningKey::from_bytes(&[0x15; 32]),
            delay: Duration::ZERO,
            calls: Arc::new(AtomicUsize::new(0)),
            shared_in_flight: None,
        }),
        Arc::new(TimedTsaClient {
            root_der: root_der.clone(),
            leaf_der,
            leaf_seed: [0x52; 32],
            gen_time,
            delay: Duration::ZERO,
            calls: Arc::new(AtomicUsize::new(0)),
            shared_in_flight: None,
        }),
        vec![root_der],
        Arc::new(TimedStaticCrlFetcher {
            crl_der,
            delay: Duration::ZERO,
        }),
        Some(Arc::new(TimedRekorRail {
            delay: Duration::from_millis(140),
            calls: Arc::new(AtomicUsize::new(0)),
            fail_first_n: 0,
            shared_in_flight: Some((Arc::clone(&cur_rails), Arc::clone(&max_rails))),
        })),
        Some(Arc::new(TimedBitcoinRail {
            delay: Duration::from_millis(140),
            calls: Arc::new(AtomicUsize::new(0)),
            shared_in_flight: Some((Arc::clone(&cur_rails), Arc::clone(&max_rails))),
        })),
    )
    .with_eager_external_anchoring(false);

    let committed = service
        .commit(make_request(&snapshot_sk, "tenant-anchor", "1"))
        .await
        .unwrap();
    assert!(committed.rekor_witness.is_none());
    assert!(committed.bitcoin_anchor.is_none());

    let started = Instant::now();
    let anchored = service
        .anchor_existing("tenant-anchor", &committed.receipt_id)
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(anchored.rekor_witness.as_ref().unwrap().log_index, 42);
    assert!(anchored.bitcoin_anchor.as_ref().unwrap().broadcast);
    assert_eq!(
        max_rails.load(Ordering::SeqCst),
        2,
        "Rekor and Bitcoin must run concurrently inside anchor_existing"
    );
    assert!(
        elapsed < Duration::from_millis(240),
        "expected parallel anchor_existing under 240ms (sequential >= 280ms), got {elapsed:?}"
    );
}

#[tokio::test]
async fn deferred_commit_returns_immediately_and_worker_populates_external_anchors() {
    let snapshot_sk = SigningKey::from_bytes(&[0x16; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x61; 32], [0x62; 32]);

    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(InMemoryCustodyStore::new());

    let worker_cfg = AnchorWorkerConfig {
        channel_capacity: 16,
        max_concurrency: 2,
        sweep_interval: Duration::from_secs(60),
        sweep_batch_size: 16,
        max_retries: 4,
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(120),
    };
    let (tx, rx) = AnchorWorker::channel(worker_cfg.channel_capacity);

    let service = Arc::new(
        CustodyService::new(
            Arc::clone(&store) as Arc<dyn CustodyStore>,
            snapshot_trust,
            Arc::new(TimedKmsSigner {
                sk: SigningKey::from_bytes(&[0x17; 32]),
                delay: Duration::from_millis(30),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            Arc::new(TimedTsaClient {
                root_der: root_der.clone(),
                leaf_der,
                leaf_seed: [0x62; 32],
                gen_time,
                delay: Duration::from_millis(20),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            vec![root_der],
            Arc::new(TimedStaticCrlFetcher {
                crl_der,
                delay: Duration::from_millis(10),
            }),
            // Fail Rekor once to exercise retry backoff + partial Bitcoin persistence.
            Some(Arc::new(TimedRekorRail {
                delay: Duration::from_millis(120),
                calls: Arc::clone(&rekor_calls),
                fail_first_n: 1,
                shared_in_flight: None,
            })),
            Some(Arc::new(TimedBitcoinRail {
                delay: Duration::from_millis(150),
                calls: Arc::clone(&btc_calls),
                shared_in_flight: None,
            })),
        )
        .with_eager_external_anchoring(false)
        .with_anchor_sender(tx),
    );

    let worker = AnchorWorker::spawn(Arc::clone(&service), rx, worker_cfg);
    let app = build_router(Arc::new(CustodyAppState {
        service: Arc::clone(&service),
        bearer_token: "deferred-token".into(),
    }));

    let req_body = make_request(&snapshot_sk, "tenant-deferred", "1");
    let started = Instant::now();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer deferred-token")
                .body(Body::from(serde_json::to_vec(&req_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let commit_elapsed = started.elapsed();

    assert_eq!(resp.status(), StatusCode::CREATED);
    assert!(
        commit_elapsed < Duration::from_millis(120),
        "deferred commit must return immediately without awaiting slow Rekor/Bitcoin, took {commit_elapsed:?}"
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let receipt: CustodyCommitResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(receipt.tsa_sealed);
    assert_eq!(receipt.rekor_log_index, None);
    assert_eq!(receipt.bitcoin_txid, None);
    assert_eq!(receipt.bitcoin_confirmations, None);

    // Poll until background worker completes both rails (including Rekor retry).
    let deadline = Instant::now() + Duration::from_secs(3);
    let final_bundle = loop {
        let proof_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/custody/proofs/{}", receipt.receipt_id))
                    .header(header::AUTHORIZATION, "Bearer deferred-token")
                    .header("x-tenant-id", "tenant-deferred")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(proof_resp.status(), StatusCode::OK);
        let body = proof_resp.into_body().collect().await.unwrap().to_bytes();
        let bundle: MultiRailCustodyBundle = serde_json::from_slice(&body).unwrap();
        if bundle.rekor_witness.is_some() && bundle.bitcoin_anchor.is_some() {
            break bundle;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for background worker to populate Rekor and Bitcoin anchors"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(final_bundle.rekor_witness.as_ref().unwrap().log_index, 42);
    assert!(final_bundle.bitcoin_anchor.as_ref().unwrap().broadcast);
    assert_eq!(
        rekor_calls.load(Ordering::SeqCst),
        2,
        "Rekor should succeed on retry attempt 2"
    );
    assert_eq!(
        btc_calls.load(Ordering::SeqCst),
        1,
        "Bitcoin must be broadcast only once despite Rekor retry"
    );

    worker.shutdown().await;
}

#[tokio::test]
async fn concurrent_worker_and_manual_anchor_broadcast_bitcoin_once() {
    let snapshot_sk = SigningKey::from_bytes(&[0x18; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x71; 32], [0x72; 32]);

    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let worker_cfg = AnchorWorkerConfig {
        channel_capacity: 16,
        max_concurrency: 2,
        sweep_interval: Duration::from_secs(60),
        sweep_batch_size: 16,
        max_retries: 3,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
    };
    let (tx, rx) = AnchorWorker::channel(worker_cfg.channel_capacity);

    let service = Arc::new(
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust,
            Arc::new(TimedKmsSigner {
                sk: SigningKey::from_bytes(&[0x19; 32]),
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            Arc::new(TimedTsaClient {
                root_der: root_der.clone(),
                leaf_der,
                leaf_seed: [0x72; 32],
                gen_time,
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            vec![root_der],
            Arc::new(TimedStaticCrlFetcher {
                crl_der,
                delay: Duration::ZERO,
            }),
            Some(Arc::new(TimedRekorRail {
                delay: Duration::from_millis(80),
                calls: Arc::clone(&rekor_calls),
                fail_first_n: 0,
                shared_in_flight: None,
            })),
            Some(Arc::new(TimedBitcoinRail {
                delay: Duration::from_millis(120),
                calls: Arc::clone(&btc_calls),
                shared_in_flight: None,
            })),
        )
        .with_eager_external_anchoring(false)
        .with_anchor_sender(tx),
    );

    let worker = AnchorWorker::spawn(Arc::clone(&service), rx, worker_cfg);
    let app = build_router(Arc::new(CustodyAppState {
        service: Arc::clone(&service),
        bearer_token: "idem-token".into(),
    }));

    let committed = service
        .commit(make_request(&snapshot_sk, "tenant-idem", "1"))
        .await
        .unwrap();

    // Immediately race a manual POST /v1/custody/proofs/{receipt_id}/anchor against the worker.
    let manual_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/custody/proofs/{}/anchor",
                    committed.receipt_id
                ))
                .header(header::AUTHORIZATION, "Bearer idem-token")
                .header("x-tenant-id", "tenant-idem")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manual_resp.status(), StatusCode::OK);
    let body = manual_resp.into_body().collect().await.unwrap().to_bytes();
    let anchored: MultiRailCustodyBundle = serde_json::from_slice(&body).unwrap();
    assert!(anchored.rekor_witness.is_some());
    assert!(anchored.bitcoin_anchor.is_some());

    worker.shutdown().await;

    assert_eq!(
        btc_calls.load(Ordering::SeqCst),
        1,
        "concurrent worker + manual anchor must never broadcast duplicate Bitcoin transactions"
    );
    assert_eq!(
        rekor_calls.load(Ordering::SeqCst),
        1,
        "concurrent worker + manual anchor must anchor Rekor only once"
    );
}

#[tokio::test]
async fn worker_periodic_sweep_recovers_unanchored_records_and_drains_cleanly_before_pool_close() {
    let snapshot_sk = SigningKey::from_bytes(&[0x1a; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x81; 32], [0x82; 32]);

    let store = Arc::new(InMemoryCustodyStore::new());
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1:1/custody_db")
        .unwrap();

    // Commit WITHOUT anchor_sender to simulate a record left unanchored before restart or full channel.
    let service = Arc::new(
        CustodyService::new(
            Arc::clone(&store) as Arc<dyn CustodyStore>,
            snapshot_trust,
            Arc::new(TimedKmsSigner {
                sk: SigningKey::from_bytes(&[0x1b; 32]),
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            Arc::new(TimedTsaClient {
                root_der: root_der.clone(),
                leaf_der,
                leaf_seed: [0x82; 32],
                gen_time,
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            vec![root_der],
            Arc::new(TimedStaticCrlFetcher {
                crl_der,
                delay: Duration::ZERO,
            }),
            Some(Arc::new(TimedRekorRail {
                delay: Duration::from_millis(120),
                calls: Arc::new(AtomicUsize::new(0)),
                fail_first_n: 0,
                shared_in_flight: None,
            })),
            Some(Arc::new(TimedBitcoinRail {
                delay: Duration::from_millis(150),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            })),
        )
        .with_eager_external_anchoring(false),
    );

    let committed = service
        .commit(make_request(&snapshot_sk, "tenant-sweep", "1"))
        .await
        .unwrap();
    assert!(committed.rekor_witness.is_none());
    assert!(committed.bitcoin_anchor.is_none());

    let worker_cfg = AnchorWorkerConfig {
        channel_capacity: 8,
        max_concurrency: 2,
        sweep_interval: Duration::from_millis(25),
        sweep_batch_size: 16,
        max_retries: 2,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(100),
    };
    let (_tx, rx) = AnchorWorker::channel(worker_cfg.channel_capacity);
    let worker = AnchorWorker::spawn(Arc::clone(&service), rx, worker_cfg);

    // Wait briefly so the initial sweep picks up the record and starts anchoring in-flight.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Trigger graceful shutdown while anchoring is still in-flight; pool must still be open!
    assert!(!pool.is_closed());
    worker.shutdown().await;

    // After worker shutdown returns, the in-flight anchoring must be persisted BEFORE pool.close().
    let persisted = store
        .get_bundle("tenant-sweep", &committed.receipt_id)
        .await
        .unwrap()
        .expect("bundle must exist");
    assert!(
        persisted.rekor_witness.is_some(),
        "in-flight Rekor anchoring must drain cleanly before shutdown returns"
    );
    assert!(
        persisted.bitcoin_anchor.is_some(),
        "in-flight Bitcoin anchoring must drain cleanly before shutdown returns"
    );

    pool.close().await;
    assert!(pool.is_closed());
}

#[tokio::test]
async fn latency_measurement_eager_vs_deferred_under_slow_external_rails() {
    let snapshot_sk = SigningKey::from_bytes(&[0x1c; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x91; 32], [0x92; 32]);

    let make_service = |eager: bool| {
        CustodyService::new(
            Arc::new(InMemoryCustodyStore::new()),
            snapshot_trust.clone(),
            Arc::new(TimedKmsSigner {
                sk: SigningKey::from_bytes(&[0x1d; 32]),
                delay: Duration::from_millis(60),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            Arc::new(TimedTsaClient {
                root_der: root_der.clone(),
                leaf_der: leaf_der.clone(),
                leaf_seed: [0x92; 32],
                gen_time,
                delay: Duration::from_millis(50),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            vec![root_der.clone()],
            Arc::new(TimedStaticCrlFetcher {
                crl_der: crl_der.clone(),
                delay: Duration::from_millis(40),
            }),
            Some(Arc::new(TimedRekorRail {
                delay: Duration::from_millis(250),
                calls: Arc::new(AtomicUsize::new(0)),
                fail_first_n: 0,
                shared_in_flight: None,
            })),
            Some(Arc::new(TimedBitcoinRail {
                delay: Duration::from_millis(300),
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            })),
        )
        .with_eager_external_anchoring(eager)
    };

    // Baseline sequential theoretical: 60 + 50 + 40 + 250 + 300 = 700ms.
    let eager_service = make_service(true);
    let t0 = Instant::now();
    let eager_bundle = eager_service
        .commit(make_request(&snapshot_sk, "tenant-bench", "eager"))
        .await
        .unwrap();
    let eager_elapsed = t0.elapsed();
    assert!(eager_bundle.rekor_witness.is_some());
    assert!(eager_bundle.bitcoin_anchor.is_some());

    let deferred_service = make_service(false);
    let t1 = Instant::now();
    let deferred_bundle = deferred_service
        .commit(make_request(&snapshot_sk, "tenant-bench", "deferred"))
        .await
        .unwrap();
    let deferred_elapsed = t1.elapsed();
    assert!(deferred_bundle.rekor_witness.is_none());
    assert!(deferred_bundle.bitcoin_anchor.is_none());

    eprintln!(
        "LATENCY_BENCHMARK: sequential_theoretical_ms=700 eager_parallel_ms={} deferred_parallel_ms={}",
        eager_elapsed.as_millis(),
        deferred_elapsed.as_millis()
    );

    // Eager parallel: max(60, 50+40) + max(250, 300) ~= 390ms (< 550ms vs 700ms sequential).
    assert!(
        eager_elapsed < Duration::from_millis(550),
        "eager parallel commit should beat 700ms sequential waterfall, got {eager_elapsed:?}"
    );
    // Deferred parallel: max(60, 50+40) ~= 90ms.
    assert!(
        deferred_elapsed < Duration::from_millis(180),
        "deferred parallel commit should complete in ~90ms, got {deferred_elapsed:?}"
    );
    assert!(deferred_elapsed * 2 < eager_elapsed);
}

struct AlwaysFailingBitcoinRail {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl BitcoinRail for AlwaysFailingBitcoinRail {
    async fn anchor_digest(
        &self,
        _commitment: &[u8; 32],
    ) -> Result<BitcoinAnchorReceipt, CustodyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(CustodyError::Bitcoin(
            "simulated permanent Bitcoin RPC outage".into(),
        ))
    }
}

#[tokio::test]
async fn custody_worker_transitions_exhausted_partial_anchor_to_compensation_required() {
    use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey};

    let snapshot_sk = SigningKey::from_bytes(&[0x71; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x72; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();
    let (root_der, leaf_der, crl_der, gen_time) = make_tsa_fixtures([0x73; 32], [0x74; 32]);

    let store = Arc::new(InMemoryCustodyStore::default());
    let rekor_calls = Arc::new(AtomicUsize::new(0));
    let btc_calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = AnchorWorker::channel(16);

    let service = Arc::new(
        CustodyService::new(
            store.clone(),
            snapshot_trust,
            Arc::new(TimedKmsSigner {
                sk: kms_sk,
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            Arc::new(TimedTsaClient {
                root_der: root_der.clone(),
                leaf_der,
                leaf_seed: [0x74; 32],
                gen_time,
                delay: Duration::ZERO,
                calls: Arc::new(AtomicUsize::new(0)),
                shared_in_flight: None,
            }),
            vec![root_der],
            Arc::new(TimedStaticCrlFetcher {
                crl_der,
                delay: Duration::ZERO,
            }),
            Some(Arc::new(TimedRekorRail {
                delay: Duration::ZERO,
                calls: Arc::clone(&rekor_calls),
                fail_first_n: 0,
                shared_in_flight: None,
            })),
            Some(Arc::new(AlwaysFailingBitcoinRail {
                calls: Arc::clone(&btc_calls),
            })),
        )
        .with_eager_external_anchoring(false)
        .with_anchor_sender(tx),
    );

    let worker = AnchorWorker::spawn(
        Arc::clone(&service),
        rx,
        AnchorWorkerConfig {
            channel_capacity: 16,
            max_concurrency: 2,
            sweep_interval: Duration::from_millis(25),
            sweep_batch_size: 16,
            max_retries: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        },
    );

    let committed = service
        .commit(make_request(&snapshot_sk, "tenant-saga", "partial-fail"))
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut quarantined: Option<MultiRailCustodyBundle> = None;
    while Instant::now() < deadline {
        if let Some(bundle) = service
            .get_proof("tenant-saga", &committed.receipt_id)
            .await
            .unwrap()
        {
            if bundle.saga_status == Some(CustodySagaStatus::CompensationRequired) {
                quarantined = Some(bundle);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    worker.shutdown().await;

    let bundle = quarantined
        .expect("AnchorWorker must transition exhausted partial anchor to CompensationRequired");
    assert!(
        bundle.rekor_witness.is_some(),
        "successful Rekor witness must be preserved on partial failure"
    );
    assert!(bundle.bitcoin_anchor.is_none());
    assert!(btc_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(
        rekor_calls.load(Ordering::SeqCst),
        1,
        "Rekor must not be resubmitted once persisted"
    );

    let tombstone = bundle
        .compensation_tombstone
        .as_ref()
        .expect("quarantined bundle must include a signed CompensationTombstone");
    assert_eq!(tombstone.saga_id, bundle.commitment_digest_hex);
    assert_eq!(tombstone.receipt_id, bundle.receipt_id);
    let expected_digest = canonical_tombstone_digest(
        &tombstone.saga_id,
        &tombstone.receipt_id,
        &tombstone.stage,
        &tombstone.reason,
    );
    assert_eq!(tombstone.tombstone_digest_hex, hex::encode(expected_digest));
    let sig_bytes = STANDARD.decode(&tombstone.kms_signature_b64).unwrap();
    let sig = Ed25519Signature::from_slice(&sig_bytes).unwrap();
    VerifyingKey::from_bytes(&kms_vk)
        .unwrap()
        .verify(&expected_digest, &sig)
        .expect("quarantine tombstone KMS signature must verify offline");

    // Registros quarentenados não devem reentrar na varredura de não-ancorados.
    let unanchored = store.list_unanchored(true, true, 16).await.unwrap();
    assert!(
        !unanchored
            .iter()
            .any(|(_, rid)| rid == &committed.receipt_id),
        "quarantined receipt must be excluded from list_unanchored"
    );

    // Verifica métrica Prometheus arkhe_saga_compensation_total e idempotência do endpoint /compensate.
    let router = build_router(Arc::new(CustodyAppState {
        service: Arc::clone(&service),
        bearer_token: "custody-saga-token".into(),
    }));
    let metrics_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_body = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        metrics_body.contains("arkhe_saga_compensation_total"),
        "expected arkhe_saga_compensation_total in /metrics, got:\n{metrics_body}"
    );

    let comp_req = CustodyCompensateRequest {
        saga_id: committed.commitment_digest_hex.clone(),
        stage: "anchor_worker".into(),
        reason: "operator_semantic_tombstone".into(),
    };
    let comp_1 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/custody/proofs/{}/compensate",
                    committed.receipt_id
                ))
                .header(header::AUTHORIZATION, "Bearer custody-saga-token")
                .header("x-tenant-id", "tenant-saga")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&comp_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(comp_1.status(), StatusCode::OK);
    let body_1: CustodyCompensateResponse =
        serde_json::from_slice(&comp_1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body_1.saga_status, CustodySagaStatus::Compensated);

    // Segunda chamada é idempotente e retorna o mesmo tombstone imutável.
    let comp_2 = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/custody/proofs/{}/compensate",
                    committed.receipt_id
                ))
                .header(header::AUTHORIZATION, "Bearer custody-saga-token")
                .header("x-tenant-id", "tenant-saga")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&comp_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(comp_2.status(), StatusCode::OK);
    let body_2: CustodyCompensateResponse =
        serde_json::from_slice(&comp_2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(body_2.already_compensated);
    assert_eq!(body_1.tombstone, body_2.tombstone);
}

#[tokio::test]
async fn parallel_revocation_fetcher_rejects_ssrf_redirect_and_oversized_body() {
    use arkhe_custody::revocation::MAX_REVOCATION_RESPONSE_BYTES;
    use std::sync::atomic::AtomicBool;

    let gen_time = 1_770_000_000u64;
    let root_seed = [0xe1; 32];
    let leaf_seed = [0xe2; 32];

    // Rejeita CDP apontando para metadata/RFC1918 mesmo em lote concorrente.
    for blocked in [
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.1/private.crl",
    ] {
        let (root_der, leaf_der) = build_p256_tsa_chain_with_cdp_from_seeds(
            &root_seed,
            &leaf_seed,
            gen_time - 3600,
            gen_time + 86_400,
            Some(blocked),
        )
        .unwrap();
        let token = build_rfc3161_cms_token_from_seed(
            &[0xe3; 32],
            301,
            gen_time,
            &leaf_seed,
            &[leaf_der, root_der],
        )
        .unwrap();
        let fetcher = HttpRevocationFetcher::new(Duration::from_secs(2), true)
            .unwrap()
            .with_max_concurrent_fetches(2);
        let err = fetcher
            .fetch_for_cms_token(&token)
            .await
            .expect_err("URL CDP privada/metadata deve ser bloqueada");
        assert!(matches!(err, CustodyError::Revocation(_)));
    }

    // Rejeita redirect 302 e payload acima do teto em servidor local com opt-in de loopback.
    let redirect_hit = Arc::new(AtomicBool::new(false));
    let redirect_hit_srv = Arc::clone(&redirect_hit);
    let router = Router::new()
        .route(
            "/302.crl",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "/after-302.crl")],
                    "moved",
                )
            }),
        )
        .route(
            "/after-302.crl",
            get(move || {
                let hit = Arc::clone(&redirect_hit_srv);
                async move {
                    hit.store(true, Ordering::SeqCst);
                    (StatusCode::OK, vec![0x30u8; 16])
                }
            }),
        )
        .route(
            "/huge.crl",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/pkix-crl")],
                    vec![0x30u8; MAX_REVOCATION_RESPONSE_BYTES + 256],
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());

    let (root_der, leaf_302) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/302.crl")),
    )
    .unwrap();
    let token_302 = build_rfc3161_cms_token_from_seed(
        &[0xe4; 32],
        302,
        gen_time,
        &leaf_seed,
        &[leaf_302, root_der.clone()],
    )
    .unwrap();
    let fetcher = HttpRevocationFetcher::new(Duration::from_secs(5), true)
        .unwrap()
        .with_allow_loopback_for_tests(true)
        .with_allowed_revocation_hosts(["127.0.0.1"])
        .with_max_concurrent_fetches(2);
    assert!(
        fetcher.fetch_for_cms_token(&token_302).await.is_err(),
        "HTTP 302 em CDP paralelo deve falhar fechado"
    );
    assert!(
        !redirect_hit.load(Ordering::SeqCst),
        "redirect 302 não pode ser seguido"
    );

    let (_, leaf_huge) = build_p256_tsa_chain_with_cdp_from_seeds(
        &root_seed,
        &leaf_seed,
        gen_time - 3600,
        gen_time + 86_400,
        Some(&format!("{base}/huge.crl")),
    )
    .unwrap();
    let token_huge = build_rfc3161_cms_token_from_seed(
        &[0xe5; 32],
        303,
        gen_time,
        &leaf_seed,
        &[leaf_huge, root_der],
    )
    .unwrap();
    assert!(
        fetcher.fetch_for_cms_token(&token_huge).await.is_err(),
        "payload CRL acima de MAX_REVOCATION_RESPONSE_BYTES deve falhar fechado"
    );

    server.abort();
}
