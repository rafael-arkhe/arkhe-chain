//! End-to-end tests for async batched custody receipts, tenant-scoped
//! `GET /v1/ask/receipts/{receipt_id}`, KMS + RFC 3161 CMS batch sealing,
//! live HTTP OpenTimestamps calendar submission & upgrade, supervised worker
//! lifecycle, and completely offline bundle verification.

use arkhe_ask::{
    custody::{
        run_batch_sealer_worker, run_ots_upgrader_worker, BatchSealer, BatchSealerConfig,
        CustodyBatchRecord, CustodyReceiptResponse, CustodyReceiptStore, HttpOtsCalendarClient,
        InMemoryCustodyStore, OtsCalendarClient, OtsProofUpgrader, OtsSubmission,
        PendingCustodyReceipt, PendingOtsBatch, ReceiptStatus, SealedReceiptUpdate,
        DEFAULT_OTS_CONCURRENCY,
    },
    events::{AskCustodyConfig, PgProofJournal, ProofJournal, SealedBatchSqlExecutor},
    pipeline::{AskResponse, CitationProof, StoredChunk},
    providers::EchoProvider,
    router_with_custody,
};
use arkhe_core::Digest32;
use arkhe_runtime::portable_wer::{TimestampProvider, WerSigner};
use arkhe_supervisor::{BackoffPolicy, WorkerSupervisor};
use arkhe_verify_core::{
    ots::{
        build_ots_proof, encode_bitcoin_attestation, encode_pending_attestation, upgrade_ots_proof,
        verify_ots_against_bitcoin_header, verify_ots_proof,
    },
    rfc3161::{build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed},
};
use arkhe_wormgraph::anchor::{
    CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust, TimestampProof,
};
use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{Request, StatusCode},
    routing::{get, post},
    Router,
};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

const OTS_OP_APPEND: u8 = 0xf0;
const OTS_OP_SHA256: u8 = 0x08;

fn encode_ots_append_sha256(suffix: &[u8]) -> Vec<u8> {
    assert!(suffix.len() < 128);
    let mut out = Vec::with_capacity(suffix.len() + 3);
    out.push(OTS_OP_APPEND);
    out.push(suffix.len() as u8);
    out.extend_from_slice(suffix);
    out.push(OTS_OP_SHA256);
    out
}

struct TestKmsSigner {
    key_id: String,
    signing_key: SigningKey,
}

#[async_trait::async_trait]
impl WerSigner for TestKmsSigner {
    fn key_id(&self) -> Option<&str> {
        Some(&self.key_id)
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    async fn sign(&self, message: &[u8]) -> Result<[u8; 64], String> {
        Ok(self.signing_key.sign(message).to_bytes())
    }
}

/// Spy RFC 3161 TSA that records every timestamped imprint and emits a real
/// P-256 CMS `TimeStampToken` with `id-kp-timeStamping` EKU + SKI.
struct SpyRfc3161Tsa {
    root_der: Vec<u8>,
    tsa_der: Vec<u8>,
    tsa_seed: [u8; 32],
    calls: AtomicUsize,
    seen_imprints: Mutex<Vec<[u8; 32]>>,
}

impl SpyRfc3161Tsa {
    fn new(now_secs: u64) -> Self {
        let root_seed = [0x31u8; 32];
        let tsa_seed = [0x42u8; 32];
        let (root_der, tsa_der) = build_p256_tsa_chain_from_seeds(
            &root_seed,
            &tsa_seed,
            now_secs.saturating_sub(3_600),
            now_secs.saturating_add(86_400 * 365),
        )
        .expect("build P-256 TSA cert chain");
        Self {
            root_der,
            tsa_der,
            tsa_seed,
            calls: AtomicUsize::new(0),
            seen_imprints: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl TimestampProvider for SpyRfc3161Tsa {
    async fn timestamp_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<TimestampProof, String> {
        let seq = self.calls.fetch_add(1, Ordering::SeqCst) as u64 + 1;
        let imprint = checkpoint.timestamp_imprint();
        self.seen_imprints.lock().unwrap().push(imprint);
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            seq,
            checkpoint.issued_at,
            &self.tsa_seed,
            std::slice::from_ref(&self.tsa_der),
        )?;
        Ok(TimestampProof::Rfc3161CmsToken {
            tsa_id: "spy-rfc3161-tsa@1".into(),
            token_der_hex: hex::encode(token_der),
            gen_time: checkpoint.issued_at,
            message_imprint_hex: hex::encode(imprint),
        })
    }
}

/// Local mock OpenTimestamps calendar HTTP server implementing:
/// - `POST /digest` (accepts ONLY 32-byte digests, returns OTS ops ending in PendingAttestation)
/// - `GET /timestamp/{commitment_hex}` (returns 404 until `anchored` flag is flipped, then returns
///   upgraded OTS ops ending in `BitcoinBlockHeaderAttestation(block_height)`).
type CommitmentMap = HashMap<String, (Vec<u8>, [u8; 32])>;

#[derive(Clone)]
struct MockOtsCalendarState {
    base_url: String,
    block_height: u64,
    upgrade_delay: Duration,
    anchored: Arc<AtomicBool>,
    submitted_digests: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Map from `pending_commitment_hex` -> `(upgrade_ops, expected_bitcoin_merkle_root)`.
    commitments: Arc<Mutex<CommitmentMap>>,
}

async fn mock_ots_post_digest(
    State(state): State<MockOtsCalendarState>,
    body: Bytes,
) -> (StatusCode, Bytes) {
    assert_eq!(
        body.len(),
        32,
        "OTS calendar must receive strictly a 32-byte digest"
    );
    let digest: [u8; 32] = body.as_ref().try_into().unwrap();
    state.submitted_digests.lock().unwrap().push(body.to_vec());

    // Build deterministic OTS operations: Append(nonce) -> Sha256 -> PendingAttestation(base_url)
    let mut response_ops = encode_ots_append_sha256(b"arkhe-ots-nonce-01");
    response_ops.extend_from_slice(&encode_pending_attestation(&state.base_url));

    let pending_proof = build_ots_proof(&digest, &response_ops);
    let verified_pending = verify_ots_proof(&pending_proof, &digest).unwrap();
    let (_, pending_commitment) = verified_pending.first_pending().unwrap();
    let commitment_hex = hex::encode(pending_commitment);

    // Precompute the Bitcoin upgrade suffix from `pending_commitment`:
    // Append(merkle_sibling) -> Sha256 -> BitcoinBlockHeaderAttestation(block_height)
    let mut upgrade_ops = encode_ots_append_sha256(b"btc-merkle-sibling-01");
    upgrade_ops.extend_from_slice(&encode_bitcoin_attestation(state.block_height));

    let upgraded_proof =
        upgrade_ots_proof(&pending_proof, pending_commitment, &upgrade_ops).unwrap();
    let verified_upgraded = verify_ots_proof(&upgraded_proof, &digest).unwrap();
    let (_, btc_merkle_root) = verified_upgraded.first_bitcoin().unwrap();

    state
        .commitments
        .lock()
        .unwrap()
        .insert(commitment_hex, (upgrade_ops, btc_merkle_root));

    (StatusCode::OK, Bytes::from(response_ops))
}

async fn mock_ots_get_timestamp(
    State(state): State<MockOtsCalendarState>,
    Path(commitment_hex): Path<String>,
) -> (StatusCode, Bytes) {
    if !state.upgrade_delay.is_zero() {
        tokio::time::sleep(state.upgrade_delay).await;
    }
    if !state.anchored.load(Ordering::SeqCst) {
        return (StatusCode::NOT_FOUND, Bytes::new());
    }
    let guard = state.commitments.lock().unwrap();
    match guard.get(&commitment_hex) {
        Some((ops, _)) => (StatusCode::OK, Bytes::from(ops.clone())),
        None => (StatusCode::NOT_FOUND, Bytes::new()),
    }
}

async fn spawn_mock_ots_calendar(
    block_height: u64,
) -> (
    String,
    MockOtsCalendarState,
    tokio::sync::oneshot::Sender<()>,
) {
    spawn_mock_ots_calendar_with_delay(block_height, Duration::ZERO).await
}

async fn spawn_mock_ots_calendar_with_delay(
    block_height: u64,
    upgrade_delay: Duration,
) -> (
    String,
    MockOtsCalendarState,
    tokio::sync::oneshot::Sender<()>,
) {
    // Os testes locais de integração usam calendário OTS simulado em 127.0.0.1.
    std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = MockOtsCalendarState {
        base_url: base_url.clone(),
        block_height,
        upgrade_delay,
        anchored: Arc::new(AtomicBool::new(false)),
        submitted_digests: Arc::new(Mutex::new(Vec::new())),
        commitments: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route("/digest", post(mock_ots_post_digest))
        .route("/timestamp/{commitment}", get(mock_ots_get_timestamp))
        .with_state(state.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (base_url, state, tx)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn build_custody_config(now_secs: u64) -> (Arc<AskCustodyConfig>, Arc<SpyRfc3161Tsa>) {
    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let pk = signing_key.verifying_key().to_bytes();
    let signer: Arc<dyn WerSigner> = Arc::new(TestKmsSigner {
        key_id: "kms/arkhe-ask-batch-sealer@v1".into(),
        signing_key,
    });
    let tsa = Arc::new(SpyRfc3161Tsa::new(now_secs));
    let policy_digest = Digest32::blake3(b"AKG:TEST:POLICY:v1\0", b"custody-batch-policy");
    let log_id = Digest32::blake3(b"AKG:ASK:LOG-ID:v1\0", b"arkhe-ask").0;
    let trust = CheckpointTrust {
        log_id,
        public_key: pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 100_000_000,
        earliest_issued_at: 1,
        latest_issued_at: u64::MAX / 2,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa.root_der)],
            max_skew_secs: 300,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let cfg = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa.clone(),
        trust,
        require_production_custody: true,
    });
    (cfg, tsa)
}

struct QueryMatchingStore {
    chunks: Vec<StoredChunk>,
}

#[async_trait::async_trait]
impl arkhe_ask::pipeline::ChunkStore for QueryMatchingStore {
    async fn retrieve(
        &self,
        tenant_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        let q = query.to_lowercase();
        let matched: Vec<StoredChunk> = self
            .chunks
            .iter()
            .filter(|c| c.tenant_id == tenant_id && c.text.to_lowercase().contains(&q))
            .take(limit)
            .cloned()
            .collect();
        Ok(matched)
    }
}

fn corpus() -> Box<QueryMatchingStore> {
    Box::new(QueryMatchingStore {
        chunks: vec![
            StoredChunk {
                tenant_id: "tenant-alpha".into(),
                id: "alpha-1".into(),
                text: "Canberra is the capital of Australia.".into(),
            },
            StoredChunk {
                tenant_id: "tenant-alpha".into(),
                id: "alpha-2".into(),
                text: "Ottawa is the capital of Canada.".into(),
            },
            StoredChunk {
                tenant_id: "tenant-beta".into(),
                id: "beta-1".into(),
                text: "Brasilia is the capital of Brazil.".into(),
            },
        ],
    })
}

async fn post_ask(app: &Router, tenant: &str, query: &str) -> AskResponse {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/v1/ask")
                .header("content-type", "application/json")
                .header("x-tenant-id", tenant)
                .body(Body::from(
                    serde_json::json!({ "query": query }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn get_receipt(app: &Router, tenant: &str, receipt_id: &str) -> (StatusCode, Bytes) {
    let resp = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/ask/receipts/{receipt_id}"))
                .header("x-tenant-id", tenant)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

#[tokio::test]
async fn end_to_end_batched_custody_receipts_ots_upgrade_and_offline_verification() {
    let now_secs = current_unix_secs();
    let (custody_cfg, tsa) = build_custody_config(now_secs);
    let store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let app = router_with_custody(
        corpus(),
        Box::new(EchoProvider),
        None,
        store.clone(),
        store.clone(),
    );

    // 1. Fire multiple concurrent /v1/ask queries across two tenants.
    //    All must return immediately with deterministic custody_receipt_ids
    //    without triggering any TSA or OTS network call on the request path.
    let (r1, r2, r3) = tokio::join!(
        post_ask(&app, "tenant-alpha", "Australia"),
        post_ask(&app, "tenant-alpha", "Canada"),
        post_ask(&app, "tenant-beta", "Brazil"),
    );

    let id1 = r1.custody_receipt_id.clone().expect("r1 receipt id");
    let id2 = r2.custody_receipt_id.clone().expect("r2 receipt id");
    let id3 = r3.custody_receipt_id.clone().expect("r3 receipt id");
    assert_ne!(id1, id2);
    assert_ne!(id1, id3);
    assert_eq!(
        tsa.calls.load(Ordering::SeqCst),
        0,
        "TSA must never be called synchronously on /v1/ask"
    );

    // Identical verified proof yields the exact same deterministic receipt ID.
    let r1_repeat = post_ask(&app, "tenant-alpha", "Australia").await;
    assert_eq!(r1_repeat.custody_receipt_id.as_deref(), Some(id1.as_str()));

    // 2. Verify initial `pending` status and strict tenant isolation.
    let (status, body) = get_receipt(&app, "tenant-alpha", &id1).await;
    assert_eq!(status, StatusCode::OK);
    let pending: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(pending.status, ReceiptStatus::Pending);
    assert!(pending.bundle.is_none());

    // Cross-tenant lookup MUST return 404 Not Found.
    let (cross_status, _) = get_receipt(&app, "tenant-beta", &id1).await;
    assert_eq!(cross_status, StatusCode::NOT_FOUND);
    let (cross_status_2, _) = get_receipt(&app, "tenant-alpha", &id3).await;
    assert_eq!(cross_status_2, StatusCode::NOT_FOUND);

    // 3. Start local mock HTTP OpenTimestamps calendar and run ONE batch seal.
    let expected_btc_height = 890_123u64;
    let (ots_url, ots_state, ots_shutdown) = spawn_mock_ots_calendar(expected_btc_height).await;
    let ots_client: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![ots_url]).unwrap());
    let sealer = BatchSealer::new(store.clone(), custody_cfg.clone(), Some(ots_client), 64);

    let sealed_summary = sealer
        .seal_pending_batch(now_secs)
        .await
        .expect("batch seal succeeds")
        .expect("batch contained pending receipts");
    assert_eq!(sealed_summary.receipt_count, 3);
    assert_eq!(sealed_summary.status, ReceiptStatus::Sealed);

    // Exactly ONE RFC 3161 TSA call and ONE OTS calendar digest submission for all 3 queries!
    assert_eq!(tsa.calls.load(Ordering::SeqCst), 1);
    let submitted_digests = ots_state.submitted_digests.lock().unwrap().clone();
    assert_eq!(submitted_digests.len(), 1);
    assert_eq!(submitted_digests[0].len(), 32);
    assert_eq!(
        submitted_digests[0].as_slice(),
        tsa.seen_imprints.lock().unwrap()[0].as_slice()
    );

    // 4. Verify `sealed` status via GET /v1/ask/receipts/{receipt_id}.
    let (status, body) = get_receipt(&app, "tenant-alpha", &id1).await;
    assert_eq!(status, StatusCode::OK);
    let sealed_resp: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(sealed_resp.status, ReceiptStatus::Sealed);
    let sealed_bundle = sealed_resp.bundle.as_ref().expect("sealed bundle");
    assert_eq!(sealed_bundle.leaf_count, 3);
    assert!(sealed_bundle.ots_proof_hex.is_some());
    assert!(sealed_bundle.ots_bitcoin_block_height.is_none());
    sealed_bundle
        .verify_offline(&sealed_resp.envelope, &custody_cfg.trust)
        .expect("sealed bundle verifies offline");

    // Upgrade while calendar still returns 404 leaves batch sealed.
    assert_eq!(sealer.upgrade_pending_ots_once().await.unwrap(), 0);

    // 5. Flip calendar to anchored (Bitcoin block confirmed) and run OTS upgrade.
    ots_state.anchored.store(true, Ordering::SeqCst);
    assert_eq!(sealer.upgrade_pending_ots_once().await.unwrap(), 1);

    // Shut down the mock OTS calendar server completely to prove zero network I/O on verification.
    let _ = ots_shutdown.send(());

    // 6. Fetch all 3 receipts across both tenants and verify completely offline!
    let expected_btc_root = ots_state
        .commitments
        .lock()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .1;
    let mut mock_btc_header = [0u8; 80];
    mock_btc_header[36..68].copy_from_slice(&expected_btc_root);

    for (tenant, rid) in [
        ("tenant-alpha", &id1),
        ("tenant-alpha", &id2),
        ("tenant-beta", &id3),
    ] {
        let (status, body) = get_receipt(&app, tenant, rid).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp.status, ReceiptStatus::Anchored);
        assert_eq!(resp.tenant_id, tenant);
        let bundle = resp.bundle.as_ref().expect("anchored bundle");
        assert_eq!(bundle.batch_id, sealed_summary.batch_id);
        assert_eq!(bundle.leaf_count, 3);
        assert_eq!(bundle.ots_bitcoin_block_height, Some(expected_btc_height));
        assert_eq!(
            bundle.ots_bitcoin_merkle_root_hex.as_deref(),
            Some(hex::encode(expected_btc_root).as_str())
        );

        // Full offline cryptographic verification: policy + KMS Ed25519 + RFC 3161 CMS
        // + MMR inclusion proof + OpenTimestamps proof.
        bundle
            .verify_offline(&resp.envelope, &custody_cfg.trust)
            .expect("anchored custody bundle must verify offline");

        // Verify .ots proof directly against the 80-byte Bitcoin block header.
        let ots_bytes = hex::decode(bundle.ots_proof_hex.as_ref().unwrap()).unwrap();
        let verified_ots =
            verify_ots_proof(&ots_bytes, &bundle.checkpoint.timestamp_imprint()).unwrap();
        let matched_height = verify_ots_against_bitcoin_header(&verified_ots, &mock_btc_header)
            .expect("OTS proof must match Bitcoin header Merkle root offline");
        assert_eq!(matched_height, expected_btc_height);

        // Tampering with the envelope record_hash must fail offline verification.
        let mut tampered_env = resp.envelope.clone();
        tampered_env.record_hash.0[0] ^= 0x01;
        assert!(bundle
            .verify_offline(&tampered_env, &custody_cfg.trust)
            .is_err());

        // Tampering with the OTS proof must fail offline verification.
        let mut tampered_bundle = bundle.clone();
        let mut bad_ots = ots_bytes;
        let last = bad_ots.len() - 1;
        bad_ots[last] ^= 0xff;
        tampered_bundle.ots_proof_hex = Some(hex::encode(bad_ots));
        assert!(tampered_bundle
            .verify_offline(&resp.envelope, &custody_cfg.trust)
            .is_err());
    }
}

#[tokio::test]
async fn supervised_batch_sealer_worker_seals_upgrades_and_drains_cleanly() {
    let now_secs = current_unix_secs();
    let (custody_cfg, tsa) = build_custody_config(now_secs);
    let store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let app = router_with_custody(
        corpus(),
        Box::new(EchoProvider),
        None,
        store.clone(),
        store.clone(),
    );

    let (ots_url, ots_state, ots_shutdown) = spawn_mock_ots_calendar(890_500).await;
    ots_state.anchored.store(true, Ordering::SeqCst);
    let ots_client: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![ots_url]).unwrap());

    let sealer_cfg = BatchSealerConfig {
        batch_interval: Duration::from_millis(25),
        batch_max_size: 16,
        ots_upgrade_interval: Duration::from_millis(25),
        ots_calendars: vec![],
        ..BatchSealerConfig::default()
    };
    let sealer = Arc::new(BatchSealer::new(
        store.clone(),
        custody_cfg.clone(),
        Some(ots_client),
        sealer_cfg.batch_max_size,
    ));
    let ots_upgrader = Arc::new(sealer.ots_upgrader());
    let ots_upgrade_interval = sealer_cfg.ots_upgrade_interval;

    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(2));
    supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
        run_batch_sealer_worker(sealer, sealer_cfg, BackoffPolicy::default(), shutdown).await;
    });
    supervisor.spawn("custody_ots_upgrader", move |shutdown| async move {
        run_ots_upgrader_worker(
            ots_upgrader,
            ots_upgrade_interval,
            BackoffPolicy::default(),
            shutdown,
        )
        .await;
    });

    let ask_resp = post_ask(&app, "tenant-alpha", "Australia").await;
    let receipt_id = ask_resp.custody_receipt_id.expect("receipt id");

    // Wait briefly for the supervised background workers to seal and anchor the receipt.
    let mut anchored = false;
    for _ in 0..40 {
        let (status, body) = get_receipt(&app, "tenant-alpha", &receipt_id).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
        if resp.status == ReceiptStatus::Anchored {
            resp.bundle
                .as_ref()
                .unwrap()
                .verify_offline(&resp.envelope, &custody_cfg.trust)
                .unwrap();
            anchored = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        anchored,
        "supervised workers should seal and anchor pending receipt"
    );
    assert_eq!(tsa.calls.load(Ordering::SeqCst), 1);

    let report = supervisor.drain().await;
    assert!(report.is_clean(), "workers must drain cleanly on shutdown");
    let _ = ots_shutdown.send(());
}

#[derive(Clone)]
struct HangingUpgradeOtsState {
    base_url: String,
    upgrade_started: Arc<tokio::sync::Notify>,
    upgrade_calls: Arc<AtomicUsize>,
}

async fn hanging_ots_post_digest(
    State(state): State<HangingUpgradeOtsState>,
    body: Bytes,
) -> (StatusCode, Bytes) {
    assert_eq!(body.len(), 32);
    let mut response_ops = encode_ots_append_sha256(b"arkhe-hanging-ots-nonce");
    response_ops.extend_from_slice(&encode_pending_attestation(&state.base_url));
    (StatusCode::OK, Bytes::from(response_ops))
}

async fn hanging_ots_get_timestamp(
    State(state): State<HangingUpgradeOtsState>,
    Path(_commitment_hex): Path<String>,
) -> (StatusCode, Bytes) {
    state.upgrade_calls.fetch_add(1, Ordering::SeqCst);
    state.upgrade_started.notify_waiters();
    // Hang indefinitely to simulate an unresponsive OTS calendar upgrade endpoint.
    std::future::pending::<()>().await;
    unreachable!()
}

async fn spawn_hanging_ots_calendar() -> (
    String,
    HangingUpgradeOtsState,
    tokio::sync::oneshot::Sender<()>,
) {
    // Os testes locais de integração usam calendário OTS simulado em 127.0.0.1.
    std::env::set_var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS", "1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let state = HangingUpgradeOtsState {
        base_url: base_url.clone(),
        upgrade_started: Arc::new(tokio::sync::Notify::new()),
        upgrade_calls: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/digest", post(hanging_ots_post_digest))
        .route("/timestamp/{commitment}", get(hanging_ots_get_timestamp))
        .with_state(state.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (base_url, state, tx)
}

#[tokio::test]
async fn ask_sealer_local_seal_not_blocked_by_ots_timeout() {
    let now_secs = current_unix_secs();
    let (custody_cfg, _tsa) = build_custody_config(now_secs);
    let store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let app = router_with_custody(
        corpus(),
        Box::new(EchoProvider),
        None,
        store.clone(),
        store.clone(),
    );

    let (ots_url, ots_state, ots_shutdown) = spawn_hanging_ots_calendar().await;
    let ots_client: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![ots_url]).unwrap());

    let sealer_cfg = BatchSealerConfig {
        batch_interval: Duration::from_millis(20),
        batch_max_size: 16,
        ots_upgrade_interval: Duration::from_millis(20),
        ots_calendars: vec![],
        ..BatchSealerConfig::default()
    };
    let sealer = Arc::new(BatchSealer::new(
        store.clone(),
        custody_cfg.clone(),
        Some(ots_client),
        sealer_cfg.batch_max_size,
    ));
    let ots_upgrader = Arc::new(sealer.ots_upgrader());
    let ots_upgrade_interval = sealer_cfg.ots_upgrade_interval;

    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(2));
    supervisor.spawn("custody_batch_sealer", move |shutdown| async move {
        run_batch_sealer_worker(sealer, sealer_cfg, BackoffPolicy::default(), shutdown).await;
    });
    supervisor.spawn("custody_ots_upgrader", move |shutdown| async move {
        run_ots_upgrader_worker(
            ots_upgrader,
            ots_upgrade_interval,
            BackoffPolicy::default(),
            shutdown,
        )
        .await;
    });

    // 1. Seed a first receipt so a sealed batch with a pending OTS commitment exists,
    //    causing the OTS upgrader worker to enter the hanging GET /timestamp/{commitment}.
    let first = post_ask(&app, "tenant-alpha", "Australia").await;
    let first_id = first.custody_receipt_id.expect("first receipt id");

    let mut first_sealed = false;
    for _ in 0..40 {
        let (status, body) = get_receipt(&app, "tenant-alpha", &first_id).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
        if resp.status == ReceiptStatus::Sealed {
            first_sealed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(first_sealed, "first receipt should be sealed locally");

    // Wait until the OTS upgrader worker is actively hung inside GET /timestamp/{commitment}.
    if ots_state.upgrade_calls.load(Ordering::SeqCst) == 0 {
        tokio::time::timeout(Duration::from_secs(2), ots_state.upgrade_started.notified())
            .await
            .expect("OTS upgrader worker must start polling the hanging calendar");
    }
    assert!(ots_state.upgrade_calls.load(Ordering::SeqCst) >= 1);

    // 2. While the OTS upgrade HTTP poll is hung, submit a new receipt and assert that
    //    local batch sealing still completes promptly without waiting for OTS timeout.
    let second = post_ask(&app, "tenant-alpha", "Canada").await;
    let second_id = second.custody_receipt_id.expect("second receipt id");
    let start = std::time::Instant::now();
    let mut second_sealed = false;
    while start.elapsed() < Duration::from_millis(800) {
        let (status, body) = get_receipt(&app, "tenant-alpha", &second_id).await;
        assert_eq!(status, StatusCode::OK);
        let resp: CustodyReceiptResponse = serde_json::from_slice(&body).unwrap();
        if resp.status == ReceiptStatus::Sealed {
            resp.bundle
                .as_ref()
                .expect("sealed bundle")
                .verify_offline(&resp.envelope, &custody_cfg.trust)
                .expect("second sealed bundle must verify offline");
            second_sealed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        second_sealed,
        "local batch sealing must not be blocked while OTS upgrade polling hangs"
    );

    // 3. Shutdown must drain cleanly even while the OTS mock server is still hanging.
    let report = supervisor.drain().await;
    assert!(
        report.is_clean(),
        "supervised sealer and OTS upgrader must drain cleanly on cancellation"
    );
    let _ = ots_shutdown.send(());
}

struct FlakyFirstBatchOtsClient {
    inner: Arc<dyn OtsCalendarClient>,
    fail_first_upgrade: AtomicBool,
}

#[async_trait::async_trait]
impl OtsCalendarClient for FlakyFirstBatchOtsClient {
    async fn submit_digest(&self, digest: &[u8; 32]) -> Result<OtsSubmission, String> {
        self.inner.submit_digest(digest).await
    }

    async fn upgrade_commitment(
        &self,
        calendar_url: &str,
        commitment: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        if self.fail_first_upgrade.swap(false, Ordering::SeqCst) {
            return Err("simulated calendar error on first batch".into());
        }
        self.inner
            .upgrade_commitment(calendar_url, commitment)
            .await
    }
}

#[tokio::test]
async fn ots_upgrader_continues_past_failing_batch_and_upgrades_healthy_batch() {
    let now_secs = current_unix_secs();
    let (custody_cfg, _tsa) = build_custody_config(now_secs);
    let store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let app = router_with_custody(
        corpus(),
        Box::new(EchoProvider),
        None,
        store.clone(),
        store.clone(),
    );

    let (ots_url, ots_state, ots_shutdown) = spawn_mock_ots_calendar(890_999).await;
    let http_ots: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![ots_url]).unwrap());
    let flaky_ots: Arc<dyn OtsCalendarClient> = Arc::new(FlakyFirstBatchOtsClient {
        inner: http_ots,
        fail_first_upgrade: AtomicBool::new(true),
    });

    let sealer = BatchSealer::new(
        store.clone(),
        custody_cfg.clone(),
        Some(flaky_ots.clone()),
        1,
    );

    // Seal two separate batches while calendar is still pending.
    let r1 = post_ask(&app, "tenant-alpha", "Australia").await;
    let id1 = r1.custody_receipt_id.expect("r1 receipt id");
    sealer
        .seal_pending_batch(now_secs)
        .await
        .unwrap()
        .expect("batch 1 sealed");

    let r2 = post_ask(&app, "tenant-alpha", "Canada").await;
    let id2 = r2.custody_receipt_id.expect("r2 receipt id");
    sealer
        .seal_pending_batch(now_secs + 1)
        .await
        .unwrap()
        .expect("batch 2 sealed");

    // Flip calendar to anchored. The first upgrade call returns Err, but the second batch
    // must still be upgraded in the same pass instead of aborting on the first error.
    ots_state.anchored.store(true, Ordering::SeqCst);
    let upgrader = OtsProofUpgrader::new(store.clone(), Some(flaky_ots));
    let upgraded_first_pass = upgrader.upgrade_pending_ots_proofs().await.unwrap();
    assert_eq!(upgraded_first_pass, 1);

    // Second pass upgrades the remaining batch.
    let upgraded_second_pass = upgrader.upgrade_pending_ots_proofs().await.unwrap();
    assert_eq!(upgraded_second_pass, 1);

    for rid in [&id1, &id2] {
        let resp = store
            .get_receipt("tenant-alpha", rid)
            .await
            .unwrap()
            .expect("receipt present");
        assert_eq!(resp.status, ReceiptStatus::Anchored);
    }

    let _ = ots_shutdown.send(());
}

#[derive(Default)]
struct SqlStatementCounter {
    total_statements: AtomicUsize,
    update_statements: AtomicUsize,
    updated_receipts: AtomicUsize,
    executed_sql: Mutex<Vec<String>>,
}

struct CountingSqlExecutor {
    counter: Arc<SqlStatementCounter>,
}

#[async_trait::async_trait]
impl SealedBatchSqlExecutor for CountingSqlExecutor {
    async fn execute_insert_batch(
        &mut self,
        sql: &'static str,
        _batch: &CustodyBatchRecord,
        _checkpoint_json: serde_json::Value,
        _rekor_json: Option<serde_json::Value>,
    ) -> Result<(), String> {
        self.counter.total_statements.fetch_add(1, Ordering::SeqCst);
        self.counter
            .executed_sql
            .lock()
            .unwrap()
            .push(sql.to_string());
        Ok(())
    }

    async fn execute_mark_events_sealed_batch(
        &mut self,
        sql: &'static str,
        _batch_id: &str,
        _status: ReceiptStatus,
        receipt_ids: &[String],
        envelopes: &[serde_json::Value],
        leaf_indices: &[i64],
        leaf_counts: &[i64],
        mmr_inclusion_steps: &[serde_json::Value],
    ) -> Result<u64, String> {
        assert_eq!(receipt_ids.len(), envelopes.len());
        assert_eq!(receipt_ids.len(), leaf_indices.len());
        assert_eq!(receipt_ids.len(), leaf_counts.len());
        assert_eq!(receipt_ids.len(), mmr_inclusion_steps.len());
        self.counter.total_statements.fetch_add(1, Ordering::SeqCst);
        self.counter
            .update_statements
            .fetch_add(1, Ordering::SeqCst);
        self.counter
            .updated_receipts
            .fetch_add(receipt_ids.len(), Ordering::SeqCst);
        self.counter
            .executed_sql
            .lock()
            .unwrap()
            .push(sql.to_string());
        Ok(receipt_ids.len() as u64)
    }
}

struct CountingSqlCustodyStore {
    inner: Arc<InMemoryCustodyStore>,
    counter: Arc<SqlStatementCounter>,
}

#[async_trait::async_trait]
impl CustodyReceiptStore for CountingSqlCustodyStore {
    async fn get_receipt(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<CustodyReceiptResponse>, String> {
        self.inner.get_receipt(tenant_id, receipt_id).await
    }

    async fn list_pending_receipts(
        &self,
        limit: usize,
    ) -> Result<Vec<PendingCustodyReceipt>, String> {
        self.inner.list_pending_receipts(limit).await
    }

    async fn commit_sealed_batch(
        &self,
        batch: &CustodyBatchRecord,
        updates: &[SealedReceiptUpdate],
    ) -> Result<(), String> {
        let mut exec = CountingSqlExecutor {
            counter: Arc::clone(&self.counter),
        };
        PgProofJournal::commit_sealed_batch_with_executor(&mut exec, batch, updates).await?;
        self.inner.commit_sealed_batch(batch, updates).await
    }

    async fn mark_events_sealed_batch(
        &self,
        batch_id: &str,
        status: ReceiptStatus,
        updates: &[SealedReceiptUpdate],
    ) -> Result<u64, String> {
        let mut exec = CountingSqlExecutor {
            counter: Arc::clone(&self.counter),
        };
        let rows = PgProofJournal::mark_events_sealed_batch_with_executor(
            &mut exec, batch_id, status, updates,
        )
        .await?;
        self.inner
            .mark_events_sealed_batch(batch_id, status, updates)
            .await?;
        Ok(rows)
    }

    async fn list_pending_ots_batches(&self, limit: usize) -> Result<Vec<PendingOtsBatch>, String> {
        self.inner.list_pending_ots_batches(limit).await
    }

    async fn mark_batch_anchored(
        &self,
        batch_id: &str,
        ots_proof_hex: &str,
        block_height: u64,
        merkle_root_hex: &str,
    ) -> Result<(), String> {
        self.inner
            .mark_batch_anchored(batch_id, ots_proof_hex, block_height, merkle_root_hex)
            .await
    }
}

fn synthetic_citation_proof(tenant_id: &str, index: usize) -> CitationProof {
    let record_digest = Digest32::blake3(
        b"AKG:TEST:RECORD:v1\0",
        format!("{tenant_id}:{index}").as_bytes(),
    );
    CitationProof {
        tenant_id: tenant_id.to_string(),
        evidence_ids: vec![format!("chunk-{index}")],
        record_digest,
    }
}

#[tokio::test]
async fn ask_sealer_concurrent_ots_and_single_sql_update() {
    let now_secs = current_unix_secs();
    let (custody_cfg, _tsa) = build_custody_config(now_secs);

    // (a) 1 endpoint OTS lento (1s) + 4 endpoints OTS rápidos:
    //     os 4 lotes rápidos devem ser promovidos sem aguardar o lote lento (<300ms total).
    let ots_store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let (slow_url, slow_state, slow_shutdown) =
        spawn_mock_ots_calendar_with_delay(891_000, Duration::from_secs(1)).await;

    let mut fast_servers = Vec::new();
    for i in 0..4u64 {
        fast_servers.push(spawn_mock_ots_calendar(891_001 + i).await);
    }

    // Sela 1 lote no calendário lento (será o primeiro retornado em list_pending_ots_batches).
    let slow_receipt_id = ots_store
        .record(&synthetic_citation_proof("tenant-ots", 0))
        .await
        .unwrap();
    let slow_ots_client: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![slow_url.clone()]).unwrap());
    let slow_sealer = BatchSealer::new(
        ots_store.clone(),
        custody_cfg.clone(),
        Some(slow_ots_client),
        16,
    );
    slow_sealer
        .seal_pending_batch(now_secs)
        .await
        .unwrap()
        .expect("lote lento selado");

    // Sela 4 lotes nos calendários rápidos.
    let mut fast_receipt_ids = Vec::new();
    for (idx, (fast_url, _, _)) in fast_servers.iter().enumerate() {
        let rid = ots_store
            .record(&synthetic_citation_proof("tenant-ots", idx + 1))
            .await
            .unwrap();
        fast_receipt_ids.push(rid);
        let fast_ots_client: Arc<dyn OtsCalendarClient> =
            Arc::new(HttpOtsCalendarClient::new(vec![fast_url.clone()]).unwrap());
        let fast_sealer = BatchSealer::new(
            ots_store.clone(),
            custody_cfg.clone(),
            Some(fast_ots_client),
            16,
        );
        fast_sealer
            .seal_pending_batch(now_secs + (idx as u64) + 1)
            .await
            .unwrap()
            .expect("lote rápido selado");
    }

    // Marca todos os 5 calendários como ancorados no Bitcoin.
    slow_state.anchored.store(true, Ordering::SeqCst);
    for (_, fast_state, _) in &fast_servers {
        fast_state.anchored.store(true, Ordering::SeqCst);
    }

    // Executa upgrade concorrente com timeout por requisição de 200ms (< 1s do lento).
    let shared_ots_client: Arc<dyn OtsCalendarClient> =
        Arc::new(HttpOtsCalendarClient::new(vec![slow_url]).unwrap());
    let upgrader = BatchSealer::new(
        ots_store.clone(),
        custody_cfg.clone(),
        Some(shared_ots_client),
        16,
    )
    .with_ots_concurrency(DEFAULT_OTS_CONCURRENCY)
    .with_ots_upgrade_timeout(Duration::from_millis(200));

    let started = std::time::Instant::now();
    let upgraded = upgrader
        .upgrade_pending_ots_once()
        .await
        .expect("upgrade concorrente não deve abortar com timeout de um calendário");
    let elapsed = started.elapsed();

    assert_eq!(
        upgraded, 4,
        "todos os 4 lotes rápidos devem ser atualizados mesmo quando o lote lento sofre timeout"
    );
    assert!(
        elapsed < Duration::from_millis(300),
        "upgrade concorrente levou {:?}, acima do limite de 300ms (calendário lento bloqueou o ciclo)",
        elapsed
    );

    // Verifica que os 4 recibos rápidos estão Anchored e verificam offline,
    // enquanto o recibo do calendário lento permanece Sealed.
    for rid in &fast_receipt_ids {
        let receipt = ots_store
            .get_receipt("tenant-ots", rid)
            .await
            .unwrap()
            .expect("recibo rápido presente");
        assert_eq!(receipt.status, ReceiptStatus::Anchored);
        receipt
            .bundle
            .as_ref()
            .expect("bundle ancorado")
            .verify_offline(&receipt.envelope, &custody_cfg.trust)
            .expect("bundle rápido deve verificar offline");
    }
    let slow_receipt = ots_store
        .get_receipt("tenant-ots", &slow_receipt_id)
        .await
        .unwrap()
        .expect("recibo lento presente");
    assert_eq!(slow_receipt.status, ReceiptStatus::Sealed);

    let _ = slow_shutdown.send(());
    for (_, _, tx) in fast_servers {
        let _ = tx.send(());
    }

    // (b) Selar 50 eventos deve emitir <= 2 statements SQL (1 INSERT + 1 UPDATE em lote),
    //     em vez de 50 UPDATEs individuais.
    let inner_store = Arc::new(InMemoryCustodyStore::new(Some(custody_cfg.policy_digest)));
    let sql_counter = Arc::new(SqlStatementCounter::default());
    let counting_store: Arc<dyn CustodyReceiptStore> = Arc::new(CountingSqlCustodyStore {
        inner: Arc::clone(&inner_store),
        counter: Arc::clone(&sql_counter),
    });

    let mut receipt_ids = Vec::with_capacity(50);
    for i in 0..50 {
        let rid = inner_store
            .record(&synthetic_citation_proof("tenant-batch-50", i))
            .await
            .unwrap();
        receipt_ids.push(rid);
    }

    let batch_sealer = BatchSealer::new(counting_store, custody_cfg.clone(), None, 64);
    let summary = batch_sealer
        .seal_pending_batch(now_secs)
        .await
        .expect("selagem em lote de 50 eventos deve ter sucesso")
        .expect("resumo do lote selado");
    assert_eq!(summary.receipt_count, 50);
    assert_eq!(summary.status, ReceiptStatus::Sealed);

    let total_sql = sql_counter.total_statements.load(Ordering::SeqCst);
    assert!(
        total_sql <= 2,
        "selar 50 eventos emitiu {total_sql} statements SQL (esperado <= 2)"
    );
    assert_eq!(
        sql_counter.update_statements.load(Ordering::SeqCst),
        1,
        "deve emitir exatamente 1 UPDATE em conjunto para todos os 50 recibos"
    );
    assert_eq!(
        sql_counter.updated_receipts.load(Ordering::SeqCst),
        50,
        "o único UPDATE em conjunto deve abranger todos os 50 recibos"
    );
    {
        let executed = sql_counter.executed_sql.lock().unwrap();
        assert!(
            executed
                .iter()
                .any(|sql| sql.contains("UPDATE ask_custody_receipts") && sql.contains("UNNEST")),
            "esperada instrução set-based UPDATE ask_custody_receipts ... FROM UNNEST"
        );
    }

    for rid in &receipt_ids {
        let receipt = inner_store
            .get_receipt("tenant-batch-50", rid)
            .await
            .unwrap()
            .expect("recibo selado presente");
        assert_eq!(receipt.status, ReceiptStatus::Sealed);
        receipt
            .bundle
            .as_ref()
            .expect("bundle selado")
            .verify_offline(&receipt.envelope, &custody_cfg.trust)
            .expect("todos os 50 recibos devem verificar offline");
    }
}
