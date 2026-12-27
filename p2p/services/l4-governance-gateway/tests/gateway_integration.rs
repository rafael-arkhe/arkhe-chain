use arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, ConvergenceBounds, RsiEvidenceBundle,
    RsiNostrEvent, RsiVerificationPolicy, WindingAccumulatorState, FIXED_POINT_SCALE,
};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::{CryptoError, GatewayTrustPolicy, GatewayTrustRoot, RsiAdmissionCertificate};
use arkhe_openclaw::ProposalScope;
use axum::http::StatusCode;
use l4_governance_gateway::{
    build_router, GatewayError, GatewayKeyProvider, HttpGatewayState, IngestRsiRequest,
    IngestRsiResponse, IsolatedGatewayKeystore, L4GatewayService, PersistentReplayStore,
    ReplayError, SlhDsaContingencyCanonicalPayload, SlhDsaContingencyRequest,
    SlhDsaContingencyResponse, SlhDsaContingencyTrustPolicy, WeightArtifactManifest,
    MAX_SLH_DSA_PAYLOAD_HEX_LEN, RSI_INGEST_BODY_LIMIT_BYTES, SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REAL_RSI_FIXTURE: &str =
    include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
const TRUSTED_PUBKEY_HEX: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn temp_store_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "arkhe_gw_test_{name}_{}_{nanos}.json",
        std::process::id()
    ))
}

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("parse v2 fixture")
}

#[test]
fn test_gateway_blocks_replay_and_stale_watermark_across_restarts() {
    let store_path = temp_store_path("restart_replay");
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    // Instance 1 accepts the signed bundle and persists event_id, accumulator_hash, and created_at
    {
        let gw1 = L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-restart-1"),
            policy.clone(),
            &store_path,
        )
        .unwrap();
        let resp = gw1
            .ingest_and_certify(IngestRsiRequest {
                bundle: bundle.clone(),
                proposer_id: "trainer-1".into(),
                description: "initial run".into(),
                new_weights_cid: "bafk2-blake3-w1".into(),
                scope: ProposalScope::Standard, // caller override must be ignored
                artifact_manifest: None,
            })
            .expect("first submission must succeed");
        assert_eq!(gw1.verified_event_count(), 1);
        assert_eq!(resp.certified_scope, ProposalScope::ProtectedWeights);
        assert_eq!(resp.proposal.scope, ProposalScope::ProtectedWeights);
        let trust = GatewayTrustPolicy::single(gw1.trust_root());
        let delta_digest = Digest32::from_hex(&resp.delta_bundle_digest).unwrap();
        let acc_hash = Digest32::from_hex(&resp.final_accumulator_hash).unwrap();
        trust
            .verify_certificates(
                &[resp.certificate],
                &resp.proposal.proposal_id,
                &acc_hash,
                &delta_digest,
                ProposalScope::ProtectedWeights,
            )
            .expect("certificate must verify against gateway trust root");
    }

    // Instance 2 restarts from the same replay_store_path:
    // 1) Exact event replay must be rejected
    let gw2 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-restart-1"),
        policy,
        &store_path,
    )
    .unwrap();
    assert_eq!(gw2.verified_event_count(), 1);

    let replay_err = gw2.ingest_and_certify(IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-1".into(),
        description: "replayed after restart".into(),
        new_weights_cid: "bafk2-blake3-w1".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    });
    assert!(matches!(
        replay_err,
        Err(GatewayError::Replay(ReplayError::DuplicateEventId(_)))
    ));

    // 2) Re-signing the same bundle with an older created_at produces a new event_id,
    //    but must still be blocked by duplicate final_accumulator_hash / stale watermark
    let mut backdated = bundle;
    let content = backdated.nostr_event.parsed_content().unwrap();
    backdated.nostr_event = RsiNostrEvent::sign_nip01(
        &content,
        &TRUSTED_PRIVKEY_BYTES,
        backdated.nostr_event.created_at.saturating_sub(10),
        backdated.nostr_event.tags.clone(),
    )
    .unwrap();
    let backdated_err = gw2.ingest_and_certify(IngestRsiRequest {
        bundle: backdated,
        proposer_id: "trainer-1".into(),
        description: "backdated replay".into(),
        new_weights_cid: "bafk2-blake3-w2".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    });
    assert!(matches!(backdated_err, Err(GatewayError::Replay(_))));

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn test_multi_gateway_threshold_quorum_certification() {
    let store1 = temp_store_path("quorum_gw1");
    let store2 = temp_store_path("quorum_gw2");
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    let gw1 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-quorum-1"),
        policy.clone(),
        &store1,
    )
    .unwrap();
    let gw2 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-quorum-2"),
        policy,
        &store2,
    )
    .unwrap();

    let delta_digest_hex = bundle
        .nostr_event
        .parsed_content()
        .unwrap()
        .delta_bundle_digest
        .expect("delta_bundle_digest no fixture");
    let mut quorum_manifest = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-quorum".into(),
        target_layers: vec!["constitution_rules".into()],
        modifies_protected_weights: false,
        modifies_constitution: true,
        parameter_delta_count: bundle.steps.len() as u64,
        artifact_payload_digest: Some(delta_digest_hex),
        nostr_event_id: Some(bundle.nostr_event.id.clone()),
        publisher_signature: None,
    };
    quorum_manifest.sign_bip340(&TRUSTED_PRIVKEY_BYTES).unwrap();

    let req = IngestRsiRequest {
        bundle,
        proposer_id: "trainer-quorum".into(),
        description: "2-of-2 gateway quorum update".into(),
        new_weights_cid: "bafk2-blake3-quorum".into(),
        // Caller attempts to downgrade to Standard, but constitutional manifest overrides it
        scope: ProposalScope::Standard,
        artifact_manifest: Some(quorum_manifest),
    };
    let resp1 = gw1.ingest_and_certify(req.clone()).unwrap();
    let resp2 = gw2.ingest_and_certify(req).unwrap();
    assert_eq!(resp1.proposal.proposal_id, resp2.proposal.proposal_id);
    assert_eq!(resp1.proposal.scope, ProposalScope::ConstitutionalAmendment);
    assert_eq!(
        resp1.certificate.certified_scope,
        ProposalScope::ConstitutionalAmendment
    );
    assert_eq!(resp1.manifest_digest, resp2.manifest_digest);
    assert!(resp1.proposal.verify_id());

    let quorum_policy =
        GatewayTrustPolicy::quorum(vec![gw1.trust_root(), gw2.trust_root()], 2).unwrap();
    let acc_hash = Digest32::from_hex(&resp1.final_accumulator_hash).unwrap();
    let delta_digest = Digest32::from_hex(&resp1.delta_bundle_digest).unwrap();

    // Single certificate or duplicated certificate from gw1 cannot satisfy 2-of-2 quorum
    assert!(quorum_policy
        .verify_certificates(
            std::slice::from_ref(&resp1.certificate),
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
            ProposalScope::ConstitutionalAmendment,
        )
        .is_err());
    assert!(quorum_policy
        .verify_certificates(
            &[resp1.certificate.clone(), resp1.certificate.clone()],
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
            ProposalScope::ConstitutionalAmendment,
        )
        .is_err());

    // Scope downgrade check fails even with 2-of-2 certificates
    assert!(quorum_policy
        .verify_certificates(
            &[resp1.certificate.clone(), resp2.certificate.clone()],
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
            ProposalScope::Standard,
        )
        .is_err());

    // Distinct certificates from gw1 + gw2 satisfy 2-of-2 quorum
    quorum_policy
        .verify_certificates(
            &[resp1.certificate, resp2.certificate],
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
            ProposalScope::ConstitutionalAmendment,
        )
        .expect("2-of-2 distinct gateway certificates must satisfy quorum");

    let _ = std::fs::remove_file(&store1);
    let _ = std::fs::remove_file(&store2);
}

#[tokio::test]
async fn test_http_ingestion_endpoint_auth_and_error_codes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let store_path = temp_store_path("http_ingest");
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-http-1"),
            policy,
            &store_path,
        )
        .unwrap(),
    );
    let app = build_router(HttpGatewayState::new(
        service,
        "secret-gateway-token-v2".to_string(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    async fn send_post(
        addr: std::net::SocketAddr,
        auth: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let auth_hdr = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /v2/rsi/ingest HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status_line = raw.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let resp_body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, resp_body)
    }

    let valid_req = IngestRsiRequest {
        bundle: load_fixture(),
        proposer_id: "trainer-http".into(),
        description: "HTTP ingestion test".into(),
        new_weights_cid: "bafk2-blake3-http".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    };
    let valid_body = serde_json::to_string(&valid_req).unwrap();

    // 1. Missing bearer token -> 401 UNAUTHORIZED
    let (status, _) = send_post(addr, None, &valid_body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED.as_u16());

    // 2. Valid bearer token + valid signed v2 bundle -> 200 OK with certificate
    let (status, body) = send_post(addr, Some("secret-gateway-token-v2"), &valid_body).await;
    assert_eq!(status, StatusCode::OK.as_u16());
    let parsed: IngestRsiResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed.certificate.gateway_id, "gw-http-1");
    assert_eq!(parsed.proposal.scope, ProposalScope::ProtectedWeights);
    assert!(parsed.proposal.verify_id());

    // 2b. Versioned /v3/rsi/ingest endpoint also works (replay returns 409 CONFLICT)
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req_v3 = format!(
        "POST /v3/rsi/ingest HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Bearer secret-gateway-token-v2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_body}",
        valid_body.len()
    );
    stream.write_all(req_v3.as_bytes()).await.unwrap();
    let mut raw_v3 = String::new();
    stream.read_to_string(&mut raw_v3).await.unwrap();
    let status_v3: u16 = raw_v3
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    assert_eq!(status_v3, StatusCode::CONFLICT.as_u16());

    // 3. Replay over HTTP -> 409 CONFLICT
    let (status, _) = send_post(addr, Some("secret-gateway-token-v2"), &valid_body).await;
    assert_eq!(status, StatusCode::CONFLICT.as_u16());

    // 4. Tampered top-level metadata over HTTP -> 422 UNPROCESSABLE_ENTITY
    let mut tampered = valid_req;
    tampered.bundle.seed = 999;
    let tampered_body = serde_json::to_string(&tampered).unwrap();
    let (status, _) = send_post(addr, Some("secret-gateway-token-v2"), &tampered_body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY.as_u16());

    // 5. Strict ConvergenceBounds violation test via direct service
    let strict_store = temp_store_path("strict_bounds");
    let strict_policy = RsiVerificationPolicy::new(
        vec![TRUSTED_PUBKEY_HEX.to_string()],
        ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 0, 0, 100 * FIXED_POINT_SCALE).unwrap(),
    );
    let strict_gw = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-strict"),
        strict_policy,
        &strict_store,
    )
    .unwrap();
    assert!(matches!(
        strict_gw.ingest_and_certify(IngestRsiRequest {
            bundle: load_fixture(),
            proposer_id: "trainer-strict".into(),
            description: "strict bounds check".into(),
            new_weights_cid: "bafk2-blake3-strict".into(),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        }),
        Err(GatewayError::Evidence(
            arkhe_ann_spec::RsiEvidenceError::PolicyCeilingExceeded { .. }
                | arkhe_ann_spec::RsiEvidenceError::ConvergenceViolation { step: 1, .. }
        ))
    ));

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(&strict_store);
}

#[test]
fn test_gateway_sqlite_wal_blocks_concurrent_multi_worker_replay() {
    let store_path = temp_store_path("concurrent_wal").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    let workers = 8usize;
    let barrier = Arc::new(std::sync::Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for worker_idx in 0..workers {
        let path = store_path.clone();
        let bundle = bundle.clone();
        let policy = policy.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let gw = L4GatewayService::new(
                IsolatedGatewayKeystore::generate(format!("gw-wal-{worker_idx}")),
                policy,
                &path,
            )
            .expect("abrir gateway SQLite WAL");
            barrier.wait();
            gw.ingest_and_certify(IngestRsiRequest {
                bundle,
                proposer_id: "trainer-concurrent".into(),
                description: "concurrent replay race".into(),
                new_weights_cid: "bafk2-blake3-concurrent".into(),
                scope: ProposalScope::ProtectedWeights,
                artifact_manifest: None,
            })
        }));
    }

    let mut successes = 0usize;
    let mut replay_rejections = 0usize;
    for handle in handles {
        match handle.join().expect("worker não deve entrar em pânico") {
            Ok(_) => successes += 1,
            Err(GatewayError::Replay(_)) => replay_rejections += 1,
            Err(other) => panic!("erro inesperado na corrida concorrente SQLite WAL: {other:?}"),
        }
    }

    assert_eq!(
        successes, 1,
        "exatamente um worker deve vencer a corrida de ingestão no diário SQLite WAL"
    );
    assert_eq!(replay_rejections, workers - 1);

    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

struct SlowSignKeystore {
    inner: IsolatedGatewayKeystore,
    sign_delay: Duration,
    active_signers: Arc<AtomicUsize>,
    peak_signers: Arc<AtomicUsize>,
    entered_signers: Arc<AtomicUsize>,
}

impl SlowSignKeystore {
    fn new(gateway_id: &str, sign_delay: Duration) -> Self {
        Self {
            inner: IsolatedGatewayKeystore::generate(gateway_id),
            sign_delay,
            active_signers: Arc::new(AtomicUsize::new(0)),
            peak_signers: Arc::new(AtomicUsize::new(0)),
            entered_signers: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl GatewayKeyProvider for SlowSignKeystore {
    fn gateway_id(&self) -> &str {
        self.inner.gateway_id()
    }

    fn trust_root(&self) -> GatewayTrustRoot {
        self.inner.trust_root()
    }

    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    fn issue_certificate(
        &self,
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        certified_scope: ProposalScope,
        manifest_digest: Digest32,
        issued_at: u64,
    ) -> Result<RsiAdmissionCertificate, CryptoError> {
        self.entered_signers.fetch_add(1, Ordering::AcqRel);
        let current = self.active_signers.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.peak_signers.fetch_max(current, Ordering::AcqRel);
        std::thread::sleep(self.sign_delay);
        let result = self.inner.issue_certificate(
            proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            certified_scope,
            manifest_digest,
            issued_at,
        );
        self.active_signers.fetch_sub(1, Ordering::AcqRel);
        result
    }
}

fn build_distinct_signed_bundle(index: usize) -> (RsiEvidenceBundle, String) {
    let mut bundle = load_fixture();
    let mut privkey = [0u8; 32];
    privkey.fill(0x21u8.wrapping_add(index as u8));
    let signing_key =
        k256::schnorr::SigningKey::from_bytes((&privkey).into()).expect("chave BIP-340");
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let unique_param_hash = hash_blake3(format!("param-delta-concurrent-{index}").as_bytes());
    bundle.steps[0].payload.param_delta_hash = unique_param_hash.to_hex();

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len(),
        bundle.convergence_bounds,
    )
    .expect("inicializar acumulador");
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

    for (idx, record) in bundle.steps.iter_mut().enumerate() {
        let step = (idx + 1) as u64;
        let canonical_delta = record
            .payload
            .to_canonical_json_bytes()
            .expect("json canônico do passo");
        let delta_digest = hash_blake3(&canonical_delta);
        record.delta_digest = delta_digest.to_hex();
        concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

        let prev_hash = acc.accumulator_hash();
        record.previous_accumulator_hash = prev_hash.to_hex();
        let metrics = record.payload.to_step_metrics(step).expect("métricas");
        let next_hash = acc
            .wind_step(&canonical_delta, &metrics)
            .expect("transição do acumulador");
        record.winding_index = acc.winding_index();
        record.accumulator_hash = next_hash.to_hex();
    }

    let final_acc_hex = acc.accumulator_hash().to_hex();
    let delta_bundle_digest = hash_blake3(&concatenated_delta_digests).to_hex();
    bundle.final_accumulator_hash = final_acc_hex.clone();

    let mut content = bundle
        .nostr_event
        .parsed_content()
        .expect("conteúdo Nostr do fixture");
    content.accumulator_hash = Some(final_acc_hex);
    content.delta_bundle_digest = Some(delta_bundle_digest);
    content.bundle_header_digest = compute_bundle_header_digest(&bundle)
        .expect("digest do cabeçalho")
        .to_hex();
    content.state_digest = Some(
        compute_nostr_state_digest(&content)
            .expect("digest de estado")
            .to_hex(),
    );

    let created_at = bundle.nostr_event.created_at + index as u64 + 1;
    bundle.nostr_event = RsiNostrEvent::sign_nip01(
        &content,
        &privkey,
        created_at,
        bundle.nostr_event.tags.clone(),
    )
    .expect("assinar evento NIP-01");

    (bundle, pubkey_hex)
}

async fn send_raw_http_post(
    addr: std::net::SocketAddr,
    path: &str,
    auth: Option<&str>,
    body: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth_hdr = auth
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status: u16 = raw
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let resp_body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

async fn send_raw_http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status: u16 = raw
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let resp_body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_ingest_does_not_starve_health_and_readiness_probes() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("concurrent_probe_starvation").with_extension("sqlite");
    let mut bundles = Vec::with_capacity(4);
    let mut pubkeys = Vec::with_capacity(4);
    for idx in 0..4 {
        let (bundle, pubkey) = build_distinct_signed_bundle(idx);
        bundles.push(bundle);
        pubkeys.push(pubkey);
    }

    let keystore = SlowSignKeystore::new("gw-slow-sign", Duration::from_millis(400));
    let entered = Arc::clone(&keystore.entered_signers);
    let policy = RsiVerificationPolicy::with_training_defaults(pubkeys);
    let service = Arc::new(L4GatewayService::new(keystore, policy, &store_path).unwrap());
    let app = build_router(HttpGatewayState::with_concurrency(
        Arc::clone(&service),
        "probe-starvation-token".to_string(),
        4,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut ingest_handles = Vec::with_capacity(4);
    for (idx, bundle) in bundles.into_iter().enumerate() {
        let req = IngestRsiRequest {
            bundle,
            proposer_id: format!("trainer-concurrent-{idx}"),
            description: format!("concurrent ingest {idx}"),
            new_weights_cid: format!("bafk2-blake3-concurrent-{idx}"),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        };
        let body = serde_json::to_string(&req).unwrap();
        ingest_handles.push(tokio::spawn(async move {
            send_raw_http_post(
                addr,
                "/v2/rsi/ingest",
                Some("probe-starvation-token"),
                &body,
            )
            .await
        }));
    }

    // Aguarda pelo menos duas ingestões entrarem na assinatura lenta (400 ms) para garantir
    // que todas as 2 threads worker do Tokio ficariam bloqueadas se o handler fosse inline.
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while entered.load(Ordering::Acquire) < 2 {
        assert!(
            Instant::now() < wait_deadline,
            "ingestões concorrentes não entraram em issue_certificate dentro do prazo"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    for path in ["/healthz", "/readyz", "/v1/trust-root"] {
        let started = Instant::now();
        let (status, body) = tokio::time::timeout(
            Duration::from_millis(150),
            send_raw_http_get(addr, path),
        )
        .await
        .unwrap_or_else(|_| {
            panic!(
                "sonda {path} excedeu 150 ms durante rajada concorrente de ingestão (starvation do runtime Tokio)"
            )
        });
        let elapsed = started.elapsed();
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "sonda {path} retornou status inesperado {status}: {body}"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "sonda {path} levou {elapsed:?} (>= 150 ms) durante ingestão concorrente"
        );
    }

    for handle in ingest_handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "ingestão concorrente falhou com status {status}: {body}"
        );
    }
    assert_eq!(service.verified_event_count(), 4);

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_ingest_overlaps_signing_with_journal_commits() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("overlap_signing").with_extension("sqlite");
    let mut bundles = Vec::with_capacity(4);
    let mut pubkeys = Vec::with_capacity(4);
    for idx in 0..4 {
        let (bundle, pubkey) = build_distinct_signed_bundle(20 + idx);
        bundles.push(bundle);
        pubkeys.push(pubkey);
    }

    let keystore = SlowSignKeystore::new("gw-overlap-sign", Duration::from_millis(250));
    let peak_signers = Arc::clone(&keystore.peak_signers);
    let policy = RsiVerificationPolicy::with_training_defaults(pubkeys);
    let service = Arc::new(L4GatewayService::new(keystore, policy, &store_path).unwrap());

    let app = build_router(HttpGatewayState::with_concurrency(
        Arc::clone(&service),
        "overlap-token".to_string(),
        4,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let batch_start = Instant::now();
    let mut ingest_tasks = Vec::with_capacity(4);
    for (idx, bundle) in bundles.into_iter().enumerate() {
        let body = serde_json::to_string(&IngestRsiRequest {
            bundle,
            proposer_id: format!("trainer-overlap-{idx}"),
            description: format!("overlap ingest {idx}"),
            new_weights_cid: format!("bafk2-blake3-overlap-{idx}"),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        })
        .unwrap();
        ingest_tasks.push(tokio::spawn(async move {
            send_raw_http_post(addr, "/v2/rsi/ingest", Some("overlap-token"), &body).await
        }));
    }

    for task in ingest_tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "ingestão concorrente falhou com status {status}: {body}"
        );
    }
    let batch_elapsed = batch_start.elapsed();
    let peak = peak_signers.load(Ordering::Acquire);

    assert_eq!(service.verified_event_count(), 4);
    assert!(
        peak >= 2,
        "esperado paralelismo de assinatura >= 2 sem contenção de mutex, obtido {peak}"
    );
    assert!(
        batch_elapsed < Duration::from_millis(850),
        "lote de 4 assinaturas de 250ms deveria sobrepor em paralelo (< 850ms), levou {batch_elapsed:?}"
    );

    server.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ingest_backpressure_timeout_and_unauthenticated_bypass() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("backpressure_timeout").with_extension("sqlite");
    let (bundle1, pubkey1) = build_distinct_signed_bundle(10);
    let (bundle2, pubkey2) = build_distinct_signed_bundle(11);

    let keystore = SlowSignKeystore::new("gw-backpressure", Duration::from_millis(400));
    let entered = Arc::clone(&keystore.entered_signers);
    let policy = RsiVerificationPolicy::with_training_defaults(vec![pubkey1, pubkey2]);
    let service = Arc::new(L4GatewayService::new(keystore, policy, &store_path).unwrap());
    let app = build_router(
        HttpGatewayState::with_concurrency(service, "backpressure-token".to_string(), 1)
            .with_ingest_permit_timeout(Duration::from_millis(80)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let body1 = serde_json::to_string(&IngestRsiRequest {
        bundle: bundle1,
        proposer_id: "trainer-bp-1".into(),
        description: "permit holder".into(),
        new_weights_cid: "bafk2-blake3-bp-1".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    })
    .unwrap();
    let body2 = serde_json::to_string(&IngestRsiRequest {
        bundle: bundle2,
        proposer_id: "trainer-bp-2".into(),
        description: "queued request".into(),
        new_weights_cid: "bafk2-blake3-bp-2".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    })
    .unwrap();

    let first_handle = tokio::spawn(async move {
        send_raw_http_post(addr, "/v2/rsi/ingest", Some("backpressure-token"), &body1).await
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while entered.load(Ordering::Acquire) < 1 {
        assert!(Instant::now() < wait_deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 1. Requisição sem bearer token deve retornar 401 imediatamente sem consumir permissão.
    let unauth_start = Instant::now();
    let (unauth_status, _) = send_raw_http_post(addr, "/v2/rsi/ingest", None, &body2).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED.as_u16());
    assert!(
        unauth_start.elapsed() < Duration::from_millis(80),
        "401 não deve aguardar semáforo de ingestão"
    );

    // 2. /readyz permanece independente do semáforo de ingestão.
    let (readyz_status, _) = tokio::time::timeout(
        Duration::from_millis(150),
        send_raw_http_get(addr, "/readyz"),
    )
    .await
    .expect("/readyz deve responder sem bloquear no semáforo de ingestão");
    assert_eq!(readyz_status, StatusCode::OK.as_u16());

    // 3. Segunda requisição autenticada excede o timeout de backpressure e falha fechada com 503.
    let (overflow_status, overflow_body) =
        send_raw_http_post(addr, "/v2/rsi/ingest", Some("backpressure-token"), &body2).await;
    assert_eq!(
        overflow_status,
        StatusCode::SERVICE_UNAVAILABLE.as_u16(),
        "esperado HTTP 503 por backpressure, recebido {overflow_status}: {overflow_body}"
    );

    let (first_status, first_body) = first_handle.await.unwrap();
    assert_eq!(
        first_status,
        StatusCode::OK.as_u16(),
        "primeira ingestão deve concluir com 200: {first_body}"
    );

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[test]
fn test_gateway_rejects_unsigned_and_downgraded_artifact_manifest() {
    let store_path = temp_store_path("unsigned_manifest_reject");
    let bundle = load_fixture();
    let other_privkey: [u8; 32] = [0x22; 32];
    let other_pubkey_hex = hex::encode(
        k256::schnorr::SigningKey::from_bytes((&other_privkey).into())
            .expect("chave secundária BIP-340")
            .verifying_key()
            .to_bytes(),
    );
    let policy = RsiVerificationPolicy::with_training_defaults(vec![
        TRUSTED_PUBKEY_HEX.to_string(),
        other_pubkey_hex,
    ]);
    let gw = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-manifest-auth"),
        policy,
        &store_path,
    )
    .unwrap();

    let delta_digest_hex = bundle
        .nostr_event
        .parsed_content()
        .unwrap()
        .delta_bundle_digest
        .expect("delta_bundle_digest no fixture");
    let event_id_hex = bundle.nostr_event.id.clone();
    let step_count = bundle.steps.len() as u64;
    assert!(step_count > 0, "fixture deve conter passos de delta");

    let make_req = |manifest: WeightArtifactManifest| IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-auth".into(),
        description: "teste de autenticacao do manifesto".into(),
        new_weights_cid: "bafk2-blake3-auth".into(),
        scope: ProposalScope::Standard,
        artifact_manifest: Some(manifest),
    };

    // 1. Manifesto não assinado tentando downgrade para ProposalScope::Standard -> rejeitado
    let unsigned_downgrade = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["runtime_heuristic".into()],
        modifies_protected_weights: false,
        modifies_constitution: false,
        parameter_delta_count: 0,
        artifact_payload_digest: None,
        nostr_event_id: None,
        publisher_signature: None,
    };
    let err = gw
        .ingest_and_certify(make_req(unsigned_downgrade))
        .expect_err("manifesto não assinado deve ser rejeitado");
    assert!(matches!(
        err,
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));
    assert_eq!(
        gw.verified_event_count(),
        0,
        "manifesto rejeitado não pode queimar watermark de replay"
    );

    // 2. Manifesto assinado por outra chave confiável (diferente do pubkey do bundle) -> rejeitado
    let mut wrong_signer = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["protected_weights".into()],
        modifies_protected_weights: true,
        modifies_constitution: false,
        parameter_delta_count: step_count,
        artifact_payload_digest: Some(delta_digest_hex.clone()),
        nostr_event_id: Some(event_id_hex.clone()),
        publisher_signature: None,
    };
    wrong_signer.sign_bip340(&other_privkey).unwrap();
    let err = gw
        .ingest_and_certify(make_req(wrong_signer))
        .expect_err("assinatura de chave diferente do publicador do bundle deve falhar");
    assert!(matches!(
        err,
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 3. Manifesto assinado pelo publicador, mas com parameter_delta_count < bundle.steps.len() -> rejeitado
    let mut downgraded_steps = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["runtime_heuristic".into()],
        modifies_protected_weights: false,
        modifies_constitution: false,
        parameter_delta_count: 0,
        artifact_payload_digest: Some(delta_digest_hex.clone()),
        nostr_event_id: Some(event_id_hex.clone()),
        publisher_signature: None,
    };
    downgraded_steps
        .sign_bip340(&TRUSTED_PRIVKEY_BYTES)
        .unwrap();
    let err = gw
        .ingest_and_certify(make_req(downgraded_steps))
        .expect_err("parameter_delta_count menor que steps.len() deve falhar");
    assert!(matches!(
        err,
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 4. Manifesto assinado com digest em uppercase (não canônico) -> rejeitado
    let mut uppercase_digest = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["protected_weights".into()],
        modifies_protected_weights: true,
        modifies_constitution: false,
        parameter_delta_count: step_count,
        artifact_payload_digest: Some(delta_digest_hex.to_ascii_uppercase()),
        nostr_event_id: Some(event_id_hex.clone()),
        publisher_signature: None,
    };
    uppercase_digest
        .sign_bip340(&TRUSTED_PRIVKEY_BYTES)
        .unwrap();
    let err = gw
        .ingest_and_certify(make_req(uppercase_digest))
        .expect_err("artifact_payload_digest em uppercase deve falhar");
    assert!(matches!(
        err,
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 5. Manifesto reaproveitado de outro nostr_event_id -> rejeitado
    let mut replayed_event_manifest = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["protected_weights".into()],
        modifies_protected_weights: true,
        modifies_constitution: false,
        parameter_delta_count: step_count,
        artifact_payload_digest: Some(delta_digest_hex.clone()),
        nostr_event_id: Some("a".repeat(64)),
        publisher_signature: None,
    };
    replayed_event_manifest
        .sign_bip340(&TRUSTED_PRIVKEY_BYTES)
        .unwrap();
    let err = gw
        .ingest_and_certify(make_req(replayed_event_manifest))
        .expect_err("manifesto vinculado a outro nostr_event_id deve falhar");
    assert!(matches!(
        err,
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));
    assert_eq!(
        gw.verified_event_count(),
        0,
        "rejeições anteriores não devem gravar watermark de replay"
    );

    // 6. Manifesto autenticado e vinculado corretamente -> aceito com ProtectedWeights
    let mut valid_manifest = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-auth".into(),
        target_layers: vec!["runtime_heuristic".into()],
        modifies_protected_weights: false,
        modifies_constitution: false,
        parameter_delta_count: step_count,
        artifact_payload_digest: Some(delta_digest_hex),
        nostr_event_id: Some(event_id_hex),
        publisher_signature: None,
    };
    valid_manifest.sign_bip340(&TRUSTED_PRIVKEY_BYTES).unwrap();
    let resp = gw
        .ingest_and_certify(make_req(valid_manifest))
        .expect("manifesto autenticado e vinculado deve ser aceito");
    assert_eq!(resp.certified_scope, ProposalScope::ProtectedWeights);
    assert_eq!(gw.verified_event_count(), 1);

    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn test_http_ingest_rejects_unsigned_manifest_scope_downgrade() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("http_unsigned_manifest");
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-http-manifest-auth"),
            policy,
            &store_path,
        )
        .unwrap(),
    );
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        "manifest-auth-token".to_string(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let bundle = load_fixture();
    let forged_req = IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-http-downgrade".into(),
        description: "tentativa de downgrade com manifesto sem assinatura".into(),
        new_weights_cid: "bafk2-blake3-http-downgrade".into(),
        scope: ProposalScope::Standard,
        artifact_manifest: Some(WeightArtifactManifest {
            weights_cid: "bafk2-blake3-http-downgrade".into(),
            target_layers: vec!["runtime_heuristic".into()],
            modifies_protected_weights: false,
            modifies_constitution: false,
            parameter_delta_count: 0,
            artifact_payload_digest: None,
            nostr_event_id: None,
            publisher_signature: None,
        }),
    };
    let forged_body = serde_json::to_string(&forged_req).unwrap();

    let (status, resp_body) = send_raw_http_post(
        addr,
        "/v2/rsi/ingest",
        Some("manifest-auth-token"),
        &forged_body,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        "esperado HTTP 422 para manifesto não assinado, recebido {status}: {resp_body}"
    );
    assert_eq!(
        service.verified_event_count(),
        0,
        "rejeição HTTP 422 não deve queimar watermark de replay"
    );

    // Após a rejeição, o mesmo bundle com manifesto autenticado deve ser aceito com HTTP 200.
    let delta_digest_hex = bundle
        .nostr_event
        .parsed_content()
        .unwrap()
        .delta_bundle_digest
        .expect("delta_bundle_digest no fixture");
    let mut signed_manifest = WeightArtifactManifest {
        weights_cid: "bafk2-blake3-http-downgrade".into(),
        target_layers: vec!["protected_weights".into()],
        modifies_protected_weights: true,
        modifies_constitution: false,
        parameter_delta_count: bundle.steps.len() as u64,
        artifact_payload_digest: Some(delta_digest_hex),
        nostr_event_id: Some(bundle.nostr_event.id.clone()),
        publisher_signature: None,
    };
    signed_manifest.sign_bip340(&TRUSTED_PRIVKEY_BYTES).unwrap();
    let valid_req = IngestRsiRequest {
        bundle,
        proposer_id: "trainer-http-downgrade".into(),
        description: "ingestão válida após rejeição de manifesto não assinado".into(),
        new_weights_cid: "bafk2-blake3-http-downgrade".into(),
        scope: ProposalScope::Standard,
        artifact_manifest: Some(signed_manifest),
    };
    let valid_body = serde_json::to_string(&valid_req).unwrap();
    let (ok_status, ok_body) = send_raw_http_post(
        addr,
        "/v2/rsi/ingest",
        Some("manifest-auth-token"),
        &valid_body,
    )
    .await;
    assert_eq!(
        ok_status,
        StatusCode::OK.as_u16(),
        "manifesto autenticado deve retornar HTTP 200: {ok_body}"
    );
    let parsed: IngestRsiResponse = serde_json::from_str(&ok_body).unwrap();
    assert_eq!(parsed.certified_scope, ProposalScope::ProtectedWeights);

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn test_gateway_verifies_and_persists_slh_dsa_contingency_envelope() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("slh_dsa_contingency_http").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);

    let seed = [0x42u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN];
    let kp = arkhe_crypto::SlhDsa128sKeyPair::from_seed(&seed)
        .expect("derivação determinística SLH-DSA-128s");
    let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
    let commitment = hash_blake3(b"slh-dsa-quorum-root-epoch-2");
    let valset_hash = hash_blake3(b"emergency-valset-epoch-2").to_hex();
    let payload = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 2,
        quorum_root_commitment: *commitment.as_bytes(),
        new_validator_set_hash: Some(valset_hash.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig = kp
        .sign_deterministic_with_context(&payload, ctx)
        .expect("assinatura SLH-DSA-128s válida");

    let trust_policy = SlhDsaContingencyTrustPolicy::with_trusted_signers_and_roots(
        [hex::encode(&kp.public.key_bytes)],
        [commitment.to_hex()],
    );
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-slh-dsa-http"),
            policy,
            &store_path,
        )
        .unwrap()
        .with_slh_dsa_trust_policy(trust_policy),
    );
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        "slh-dsa-contingency-token".to_string(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let valid_req = SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 2,
        payload_hex: hex::encode(&payload),
        public_key_hex: hex::encode(&kp.public.key_bytes),
        signature_hex: hex::encode(&sig.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment.to_hex(),
        new_validator_set_hash: Some(valset_hash),
        issuer: Some("constitutional-quorum-l4".to_string()),
    };
    let valid_body = serde_json::to_string(&valid_req).unwrap();

    // 1. Sem token Bearer -> 401 UNAUTHORIZED
    let (status, _) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        None,
        &valid_body,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED.as_u16());

    // 2. Contexto FIPS 205 vazio -> 400 BAD_REQUEST
    let mut empty_ctx_req = valid_req.clone();
    empty_ctx_req.fips205_context = "".to_string();
    let (status, _) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-dsa-contingency-token"),
        &serde_json::to_string(&empty_ctx_req).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST.as_u16());

    // 3. Assinatura adulterada -> 422 UNPROCESSABLE_ENTITY
    let mut bad_sig_bytes = sig.sig_bytes.clone();
    bad_sig_bytes[0] ^= 0xff;
    let mut bad_sig_req = valid_req.clone();
    bad_sig_req.signature_hex = hex::encode(&bad_sig_bytes);
    let (status, _) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-dsa-contingency-token"),
        &serde_json::to_string(&bad_sig_req).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY.as_u16());

    // 4. Envelope SLH-DSA-SHA2-128s válido -> 200 OK com persistência WAL atômica em ambas as tabelas
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-dsa-contingency-token"),
        &valid_body,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "envelope SLH-DSA válido deve retornar 200 OK: {body}"
    );
    let resp: SlhDsaContingencyResponse = serde_json::from_str(&body).unwrap();
    assert!(resp.emergency_rotation_recorded);
    assert_eq!(resp.entry.chain_id, "arkhe-mainnet");
    assert_eq!(resp.entry.rotation_epoch, 2);
    assert_eq!(resp.entry.quorum_root_commitment, commitment.to_hex());
    assert_eq!(
        resp.entry.signer_pubkey_hex,
        hex::encode(&kp.public.key_bytes)
    );
    assert_eq!(
        resp.entry.fips205_context,
        std::str::from_utf8(ctx).unwrap()
    );
    assert!(!resp.entry.envelope_hash.is_empty());

    // 5. Reenvio imediato do mesmo envelope pela rota HTTP -> 409 CONFLICT
    let (replay_status, _) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-dsa-contingency-token"),
        &valid_body,
    )
    .await;
    assert_eq!(replay_status, StatusCode::CONFLICT.as_u16());

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test]
async fn test_gateway_rejects_untrusted_slh_dsa_signer_and_unbound_payload() {
    use tokio::net::TcpListener;

    let fail_closed_store = temp_store_path("slh_dsa_fail_closed_default").with_extension("sqlite");
    let _ = std::fs::remove_file(&fail_closed_store);

    let trusted_kp =
        arkhe_crypto::SlhDsa128sKeyPair::from_seed(&[0x61u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN])
            .expect("derivação determinística SLH-DSA-128s confiável");
    let untrusted_kp =
        arkhe_crypto::SlhDsa128sKeyPair::from_seed(&[0x62u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN])
            .expect("derivação determinística SLH-DSA-128s não autorizada");
    let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
    let commitment_ep5 = hash_blake3(b"slh-dsa-quorum-root-epoch-5");
    let valset_ep5 = hash_blake3(b"emergency-valset-epoch-5").to_hex();

    let canonical_ep5 = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 5,
        quorum_root_commitment: *commitment_ep5.as_bytes(),
        new_validator_set_hash: Some(valset_ep5.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig_ep5 = trusted_kp
        .sign_deterministic_with_context(&canonical_ep5, ctx)
        .expect("assinatura SLH-DSA-128s válida época 5");

    let valid_ep5_req = SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 5,
        payload_hex: hex::encode(&canonical_ep5),
        public_key_hex: hex::encode(&trusted_kp.public.key_bytes),
        signature_hex: hex::encode(&sig_ep5.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment_ep5.to_hex(),
        new_validator_set_hash: Some(valset_ep5.clone()),
        issuer: Some("constitutional-quorum-l4".to_string()),
    };

    // 1. Gateway padrão (política SLH-DSA vazia -> fail-closed) deve rejeitar com 403 sem persistir.
    {
        let default_service = Arc::new(
            L4GatewayService::new(
                IsolatedGatewayKeystore::generate("gw-slh-fail-closed"),
                RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]),
                &fail_closed_store,
            )
            .unwrap(),
        );
        let app = build_router(HttpGatewayState::new(
            Arc::clone(&default_service),
            "slh-hardening-token".to_string(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = send_raw_http_post(
            addr,
            "/v2/governance/slh-dsa/contingency",
            Some("slh-hardening-token"),
            &serde_json::to_string(&valid_ep5_req).unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN.as_u16(),
            "política SLH-DSA vazia deve falhar fechada com 403 FORBIDDEN: {body}"
        );

        let inspect = PersistentReplayStore::open(&fail_closed_store).unwrap();
        assert_eq!(inspect.slh_dsa_contingency_count(), 0);
        assert_eq!(inspect.slh_dsa_emergency_rotation_count(), 0);
        server_task.abort();
    }

    // 2. Gateway com política explícita de signatário confiável.
    let store_path = temp_store_path("slh_dsa_hardening_http").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);
    let trust_policy = SlhDsaContingencyTrustPolicy::with_trusted_signers([hex::encode(
        &trusted_kp.public.key_bytes,
    )]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-slh-hardening"),
            RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]),
            &store_path,
        )
        .unwrap()
        .with_slh_dsa_trust_policy(trust_policy),
    );
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        "slh-hardening-token".to_string(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 2a. Chave SLH-DSA não autorizada -> 403 FORBIDDEN sem persistir em nenhuma tabela WAL.
    let mut untrusted_req = valid_ep5_req.clone();
    untrusted_req.public_key_hex = hex::encode(&untrusted_kp.public.key_bytes);
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-hardening-token"),
        &serde_json::to_string(&untrusted_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN.as_u16(),
        "signatário SLH-DSA não autorizado deve retornar 403 FORBIDDEN: {body}"
    );

    // 2b. Payload arbitrário sem vínculo canônico de (chain_id, rotation_epoch, quorum_root_commitment, new_validator_set_hash) -> 422.
    let mut raw_unbound_req = valid_ep5_req.clone();
    raw_unbound_req.payload_hex = hex::encode(b"payload-arbitrario-nao-vinculado");
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-hardening-token"),
        &serde_json::to_string(&raw_unbound_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        "payload sem vínculo canônico deve retornar 422 UNPROCESSABLE_ENTITY: {body}"
    );

    // 2c. Payload assinado válido para época 5, porém adulterando new_validator_set_hash na requisição -> 422.
    let mut mismatched_valset_req = valid_ep5_req.clone();
    mismatched_valset_req.new_validator_set_hash =
        Some(hash_blake3(b"attacker-injected-valset").to_hex());
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-hardening-token"),
        &serde_json::to_string(&mismatched_valset_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        "divergência de new_validator_set_hash deve retornar 422 UNPROCESSABLE_ENTITY: {body}"
    );

    let inspect_before = PersistentReplayStore::open(&store_path).unwrap();
    assert_eq!(inspect_before.slh_dsa_contingency_count(), 0);
    assert_eq!(inspect_before.slh_dsa_emergency_rotation_count(), 0);

    // 2d. Submissão legítima na época 5 -> 200 OK e gravação atômica nas duas tabelas WAL.
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-hardening-token"),
        &serde_json::to_string(&valid_ep5_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK.as_u16(),
        "envelope canônico legítimo na época 5 deve retornar 200 OK: {body}"
    );
    let resp_ep5: SlhDsaContingencyResponse = serde_json::from_str(&body).unwrap();
    assert!(resp_ep5.emergency_rotation_recorded);
    assert_eq!(resp_ep5.entry.rotation_epoch, 5);

    let inspect_after_ep5 = PersistentReplayStore::open(&store_path).unwrap();
    assert_eq!(inspect_after_ep5.slh_dsa_contingency_count(), 1);
    assert_eq!(inspect_after_ep5.slh_dsa_emergency_rotation_count(), 1);

    // 2e. Submissão com rotation_epoch regressiva (época 4 após época 5), mesmo com assinatura válida
    //     e payload canônico válido -> 409 CONFLICT sem persistir em nenhuma tabela WAL.
    let commitment_ep4 = hash_blake3(b"slh-dsa-quorum-root-epoch-4");
    let valset_ep4 = hash_blake3(b"emergency-valset-epoch-4").to_hex();
    let canonical_ep4 = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 4,
        quorum_root_commitment: *commitment_ep4.as_bytes(),
        new_validator_set_hash: Some(valset_ep4.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig_ep4 = trusted_kp
        .sign_deterministic_with_context(&canonical_ep4, ctx)
        .expect("assinatura SLH-DSA-128s válida época 4");
    let regressive_ep4_req = SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 4,
        payload_hex: hex::encode(&canonical_ep4),
        public_key_hex: hex::encode(&trusted_kp.public.key_bytes),
        signature_hex: hex::encode(&sig_ep4.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment_ep4.to_hex(),
        new_validator_set_hash: Some(valset_ep4),
        issuer: Some("constitutional-quorum-l4".to_string()),
    };
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some("slh-hardening-token"),
        &serde_json::to_string(&regressive_ep4_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT.as_u16(),
        "rotation_epoch regressiva após época 5 deve retornar 409 CONFLICT: {body}"
    );

    let inspect_final = PersistentReplayStore::open(&store_path).unwrap();
    assert_eq!(inspect_final.slh_dsa_contingency_count(), 1);
    assert_eq!(inspect_final.slh_dsa_emergency_rotation_count(), 1);

    server_task.abort();
    let _ = std::fs::remove_file(&fail_closed_store);
    let _ = std::fs::remove_file(fail_closed_store.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(fail_closed_store.with_extension("sqlite-shm"));
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[test]
fn test_gateway_blocks_slh_dsa_contingency_replay_across_restarts() {
    let store_path = temp_store_path("slh_dsa_restart_replay").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);

    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let seed = [0x55u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN];
    let kp = arkhe_crypto::SlhDsa128sKeyPair::from_seed(&seed)
        .expect("derivação determinística SLH-DSA-128s");
    let trust_policy =
        SlhDsaContingencyTrustPolicy::with_trusted_signers([hex::encode(&kp.public.key_bytes)]);
    let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
    let commitment_ep1 = hash_blake3(b"slh-dsa-restart-quorum-root-1");
    let valset_ep1 = hash_blake3(b"emergency-valset-restart-1").to_hex();
    let payload_ep1 = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        quorum_root_commitment: *commitment_ep1.as_bytes(),
        new_validator_set_hash: Some(valset_ep1.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig_ep1 = kp
        .sign_deterministic_with_context(&payload_ep1, ctx)
        .expect("assinatura SLH-DSA-128s época 1");

    let req_ep1 = SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        payload_hex: hex::encode(&payload_ep1),
        public_key_hex: hex::encode(&kp.public.key_bytes),
        signature_hex: hex::encode(&sig_ep1.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment_ep1.to_hex(),
        new_validator_set_hash: Some(valset_ep1),
        issuer: Some("constitutional-quorum-restart".to_string()),
    };

    // Instância 1: verifica FIPS 205 e persiste atomicamente no diário SQLite WAL.
    let first_hash = {
        let gw1 = L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-slh-restart-1"),
            policy.clone(),
            &store_path,
        )
        .unwrap()
        .with_slh_dsa_trust_policy(trust_policy.clone());
        let resp = gw1
            .submit_slh_dsa_contingency(req_ep1.clone())
            .expect("primeiro envelope SLH-DSA deve ser aceito");
        assert!(resp.emergency_rotation_recorded);
        resp.entry.envelope_hash
    };

    // Instância 2 (reinício sobre o mesmo SQLite WAL):
    let gw2 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-slh-restart-2"),
        policy,
        &store_path,
    )
    .unwrap()
    .with_slh_dsa_trust_policy(trust_policy);

    // 1. Replay exato do mesmo envelope após reinício deve falhar explicitamente.
    let exact_replay_err = gw2.submit_slh_dsa_contingency(req_ep1);
    assert!(
        matches!(
            exact_replay_err,
            Err(GatewayError::Replay(
                ReplayError::DuplicateSlhDsaRotationEpoch { .. }
                    | ReplayError::DuplicateEnvelopeHash(_)
            ))
        ),
        "replay exato após reinício deve ser bloqueado, obtido: {exact_replay_err:?}"
    );

    // 2. Envelope distinto para a mesma (chain_id, rotation_epoch) também deve falhar.
    let payload_ep1_alt = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        quorum_root_commitment: *commitment_ep1.as_bytes(),
        new_validator_set_hash: None,
    }
    .to_canonical_bytes()
    .unwrap();
    let sig_ep1_alt = kp
        .sign_deterministic_with_context(&payload_ep1_alt, ctx)
        .expect("assinatura SLH-DSA-128s alternativa época 1");
    let same_epoch_err = gw2.submit_slh_dsa_contingency(SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        payload_hex: hex::encode(&payload_ep1_alt),
        public_key_hex: hex::encode(&kp.public.key_bytes),
        signature_hex: hex::encode(&sig_ep1_alt.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment_ep1.to_hex(),
        new_validator_set_hash: None,
        issuer: None,
    });
    assert!(
        matches!(
            same_epoch_err,
            Err(GatewayError::Replay(
                ReplayError::DuplicateSlhDsaRotationEpoch {
                    rotation_epoch: 1,
                    ..
                }
            ))
        ),
        "mesma (chain_id, rotation_epoch) após reinício deve falhar, obtido: {same_epoch_err:?}"
    );

    // 3. Nova época (rotation_epoch = 2) com envelope canônico distinto deve ser aceita normalmente.
    let commitment_ep2 = hash_blake3(b"slh-dsa-restart-quorum-root-2");
    let valset_ep2 = hash_blake3(b"emergency-valset-restart-2").to_hex();
    let payload_ep2 = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 2,
        quorum_root_commitment: *commitment_ep2.as_bytes(),
        new_validator_set_hash: Some(valset_ep2.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig_ep2 = kp
        .sign_deterministic_with_context(&payload_ep2, ctx)
        .expect("assinatura SLH-DSA-128s época 2");
    let resp_ep2 = gw2
        .submit_slh_dsa_contingency(SlhDsaContingencyRequest {
            chain_id: "arkhe-mainnet".to_string(),
            rotation_epoch: 2,
            payload_hex: hex::encode(&payload_ep2),
            public_key_hex: hex::encode(&kp.public.key_bytes),
            signature_hex: hex::encode(&sig_ep2.sig_bytes),
            fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
            quorum_root_commitment_hex: commitment_ep2.to_hex(),
            new_validator_set_hash: Some(valset_ep2),
            issuer: Some("constitutional-quorum-restart".to_string()),
        })
        .expect("nova época SLH-DSA após reinício deve ser aceita");
    assert!(resp_ep2.emergency_rotation_recorded);
    assert_ne!(resp_ep2.entry.envelope_hash, first_hash);

    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_slh_dsa_verification_offload_preserves_readyz_and_rejects_oversized_or_unknown_fields(
) {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("slh_dsa_offload_hardening").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);

    let kp =
        arkhe_crypto::SlhDsa128sKeyPair::from_seed(&[0x77u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN])
            .expect("derivação determinística SLH-DSA-128s");
    let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
    let commitment = hash_blake3(b"slh-dsa-offload-quorum-root-1");
    let valset = hash_blake3(b"slh-dsa-offload-valset-1").to_hex();
    let payload = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        quorum_root_commitment: *commitment.as_bytes(),
        new_validator_set_hash: Some(valset.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig = kp
        .sign_deterministic_with_context(&payload, ctx)
        .expect("assinatura SLH-DSA-128s válida");

    let trust_policy = SlhDsaContingencyTrustPolicy::with_trusted_signers_and_roots(
        [hex::encode(&kp.public.key_bytes)],
        [commitment.to_hex()],
    );
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-slh-offload"),
            policy,
            &store_path,
        )
        .unwrap()
        .with_slh_dsa_trust_policy(trust_policy),
    );
    let token = "slh-offload-token".to_string();
    let app = build_router(HttpGatewayState::with_concurrency(
        Arc::clone(&service),
        token.clone(),
        8,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let valid_slh_req = SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        payload_hex: hex::encode(&payload),
        public_key_hex: hex::encode(&kp.public.key_bytes),
        signature_hex: hex::encode(&sig.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment.to_hex(),
        new_validator_set_hash: Some(valset),
        issuer: Some("constitutional-quorum-offload".to_string()),
    };
    let valid_slh_body = serde_json::to_string(&valid_slh_req).unwrap();

    // 1. Dispara rajada concorrente de requisições SLH-DSA (1 válida + 4 com assinatura adulterada)
    //    enquanto mede /readyz e executa POST /v2/rsi/ingest no mesmo ator SQLite WAL.
    let mut burst_handles = Vec::new();
    for idx in 0..4usize {
        let mut tampered_sig = sig.sig_bytes.clone();
        tampered_sig[idx] ^= 0xff;
        let mut req = valid_slh_req.clone();
        req.signature_hex = hex::encode(&tampered_sig);
        let body = serde_json::to_string(&req).unwrap();
        let tok = token.clone();
        burst_handles.push(tokio::spawn(async move {
            send_raw_http_post(
                addr,
                "/v2/governance/slh-dsa/contingency",
                Some(&tok),
                &body,
            )
            .await
        }));
    }
    let valid_handle = {
        let body = valid_slh_body.clone();
        let tok = token.clone();
        tokio::spawn(async move {
            send_raw_http_post(
                addr,
                "/v2/governance/slh-dsa/contingency",
                Some(&tok),
                &body,
            )
            .await
        })
    };

    // Enquanto a rajada SLH-DSA roda em spawn_blocking, /readyz deve responder sem bloqueio.
    for _ in 0..3 {
        let (ready_status, ready_body) = tokio::time::timeout(
            Duration::from_millis(500),
            send_raw_http_get(addr, "/readyz"),
        )
        .await
        .expect("/readyz não pode bloquear no ator SQLite WAL durante rajada SLH-DSA");
        assert_eq!(
            ready_status,
            StatusCode::OK.as_u16(),
            "/readyz deve retornar 200 OK durante rajada SLH-DSA: {ready_body}"
        );
    }

    // POST /v2/rsi/ingest concorrente deve concluir com 200 OK sem ser bloqueado pelo ator WAL.
    let bundle = load_fixture();
    let ingest_body = serde_json::to_string(&IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-concurrent-offload".into(),
        description: "ingestão concorrente durante rajada SLH-DSA".into(),
        new_weights_cid: "bafk2-blake3-concurrent-offload".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    })
    .unwrap();
    let (ingest_status, ingest_resp) =
        send_raw_http_post(addr, "/v2/rsi/ingest", Some(&token), &ingest_body).await;
    assert_eq!(
        ingest_status,
        StatusCode::OK.as_u16(),
        "POST /v2/rsi/ingest concorrente deve retornar 200 OK: {ingest_resp}"
    );

    let (valid_status, valid_resp) = valid_handle.await.unwrap();
    assert_eq!(
        valid_status,
        StatusCode::OK.as_u16(),
        "envelope SLH-DSA válido na rajada deve retornar 200 OK: {valid_resp}"
    );
    for handle in burst_handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            "envelope SLH-DSA com assinatura adulterada deve retornar 422: {body}"
        );
    }

    // 2. Payloads acima do DefaultBodyLimit explícito por rota devem retornar 413 Payload Too Large.
    let oversized_slh_body = format!(
        "{{\"padding\":\"{}\"}}",
        "a".repeat(SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES + 1024)
    );
    let (status, _) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(&token),
        &oversized_slh_body,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        "payload acima de SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES deve retornar 413"
    );

    let oversized_ingest_body = format!(
        "{{\"padding\":\"{}\"}}",
        "b".repeat(RSI_INGEST_BODY_LIMIT_BYTES + 1024)
    );
    let (status, _) =
        send_raw_http_post(addr, "/v2/rsi/ingest", Some(&token), &oversized_ingest_body).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        "payload acima de RSI_INGEST_BODY_LIMIT_BYTES deve retornar 413"
    );

    // 3. public_key_hex / signature_hex fora de 32 / 7856 bytes e payload_hex acima do teto
    //    devem ser rejeitados ANTES de hex::decode com 400 Bad Request.
    let mut bad_pk_len_req = valid_slh_req.clone();
    bad_pk_len_req.public_key_hex = "zzzz".to_string(); // não-hex e tamanho != 64
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(&token),
        &serde_json::to_string(&bad_pk_len_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "public_key_hex fora de 32 bytes deve retornar 400: {body}"
    );
    assert!(
        body.contains("64 caracteres"),
        "validação de comprimento de public_key_hex deve ocorrer antes do hex::decode: {body}"
    );

    let mut bad_sig_len_req = valid_slh_req.clone();
    bad_sig_len_req.signature_hex = "zz".repeat(16); // não-hex e tamanho != 15712
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(&token),
        &serde_json::to_string(&bad_sig_len_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "signature_hex fora de 7856 bytes deve retornar 400: {body}"
    );
    assert!(
        body.contains("15712 caracteres"),
        "validação de comprimento de signature_hex deve ocorrer antes do hex::decode: {body}"
    );

    let mut oversized_payload_hex_req = valid_slh_req.clone();
    oversized_payload_hex_req.payload_hex = "aa".repeat(MAX_SLH_DSA_PAYLOAD_HEX_LEN / 2 + 1);
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(&token),
        &serde_json::to_string(&oversized_payload_hex_req).unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "payload_hex acima de MAX_SLH_DSA_PAYLOAD_HEX_LEN deve retornar 400: {body}"
    );

    // 4. Campos JSON extras devem ser rejeitados com 422/400 via #[serde(deny_unknown_fields)].
    let mut slh_with_unknown: serde_json::Value = serde_json::to_value(&valid_slh_req).unwrap();
    slh_with_unknown["unexpected_field"] = serde_json::json!("injected");
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(&token),
        &slh_with_unknown.to_string(),
    )
    .await;
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY.as_u16()
            || status == StatusCode::BAD_REQUEST.as_u16(),
        "campo extra em SlhDsaContingencyRequest deve ser rejeitado com 422/400, obtido {status}: {body}"
    );

    let mut ingest_with_unknown: serde_json::Value = serde_json::to_value(IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-unknown".into(),
        description: "campo extra".into(),
        new_weights_cid: "bafk2-blake3-unknown".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    })
    .unwrap();
    ingest_with_unknown["unexpected_top_field"] = serde_json::json!(42);
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/rsi/ingest",
        Some(&token),
        &ingest_with_unknown.to_string(),
    )
    .await;
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY.as_u16()
            || status == StatusCode::BAD_REQUEST.as_u16(),
        "campo extra em IngestRsiRequest deve ser rejeitado com 422/400, obtido {status}: {body}"
    );

    let mut ingest_with_unknown_manifest: serde_json::Value =
        serde_json::to_value(IngestRsiRequest {
            bundle,
            proposer_id: "trainer-unknown-manifest".into(),
            description: "campo extra no manifesto".into(),
            new_weights_cid: "bafk2-blake3-unknown-manifest".into(),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: Some(WeightArtifactManifest {
                weights_cid: "bafk2-blake3-unknown-manifest".into(),
                target_layers: vec!["protected_weights".into()],
                modifies_protected_weights: true,
                modifies_constitution: false,
                parameter_delta_count: 1,
                artifact_payload_digest: None,
                nostr_event_id: None,
                publisher_signature: None,
            }),
        })
        .unwrap();
    ingest_with_unknown_manifest["artifact_manifest"]["unexpected_manifest_field"] =
        serde_json::json!("forged");
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/rsi/ingest",
        Some(&token),
        &ingest_with_unknown_manifest.to_string(),
    )
    .await;
    assert!(
        status == StatusCode::UNPROCESSABLE_ENTITY.as_u16()
            || status == StatusCode::BAD_REQUEST.as_u16(),
        "campo extra em WeightArtifactManifest deve ser rejeitado com 422/400, obtido {status}: {body}"
    );

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

async fn send_raw_http_post_with_content_type(
    addr: std::net::SocketAddr,
    path: &str,
    auth: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let auth_hdr = auth
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let ct_hdr = content_type
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{ct_hdr}{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let status: u16 = raw
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let resp_body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

#[tokio::test]
async fn test_unauthenticated_malformed_request_returns_401_before_json_parse() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("unauth_401_before_parse").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-unauth-401"),
            policy,
            &store_path,
        )
        .unwrap(),
    );
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        "strict-auth-token".to_string(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Rotas públicas devem permanecer acessíveis sem Bearer.
    for public_path in ["/health", "/healthz", "/readyz", "/v1/trust-root"] {
        let (status, body) = send_raw_http_get(addr, public_path).await;
        assert_eq!(
            status,
            StatusCode::OK.as_u16(),
            "rota pública {public_path} deve responder 200 sem Bearer: {body}"
        );
    }

    let protected_routes = [
        ("/v2/rsi/ingest", RSI_INGEST_BODY_LIMIT_BYTES + 1024),
        ("/v3/rsi/ingest", RSI_INGEST_BODY_LIMIT_BYTES + 1024),
        (
            "/v2/governance/slh-dsa/contingency",
            SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES + 1024,
        ),
    ];

    for (path, oversized_len) in protected_routes {
        // 1. JSON malformado e chaves duplicadas sem Bearer ou com Bearer inválido -> sempre 401 (nunca 400/422).
        for auth in [None, Some("wrong-token")] {
            for malformed_body in ["{\"broken\":", r#"{"a":1,"a":2"#] {
                let (status, body) = send_raw_http_post_with_content_type(
                    addr,
                    path,
                    auth,
                    Some("application/json"),
                    malformed_body,
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED.as_u16(),
                    "rota {path} com JSON malformado e auth={auth:?} deve retornar 401 antes do parsing: {body}"
                );
            }
        }

        // 2. Content-Type inválido ou ausente sem Bearer -> 401 (nunca 415).
        for ct in [None, Some("text/plain")] {
            let (status, body) =
                send_raw_http_post_with_content_type(addr, path, None, ct, "nao-eh-json").await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED.as_u16(),
                "rota {path} com Content-Type={ct:?} sem Bearer deve retornar 401 (nunca 415): {body}"
            );
        }

        // 3. Payload acima de DefaultBodyLimit sem Bearer -> 401 (nunca 413).
        let oversized = format!("{{\"padding\":\"{}\"}}", "x".repeat(oversized_len));
        let (status, body) = send_raw_http_post_with_content_type(
            addr,
            path,
            None,
            Some("application/json"),
            &oversized,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED.as_u16(),
            "rota {path} com payload oversized sem Bearer deve retornar 401 (nunca 413): {body}"
        );
    }

    assert_eq!(service.verified_event_count(), 0);

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test]
async fn test_authenticated_duplicate_json_keys_rejected_fail_closed() {
    use tokio::net::TcpListener;

    let store_path = temp_store_path("dup_json_keys_fail_closed").with_extension("sqlite");
    let _ = std::fs::remove_file(&store_path);

    let kp =
        arkhe_crypto::SlhDsa128sKeyPair::from_seed(&[0x88u8; arkhe_crypto::SLH_DSA_128S_SEED_LEN])
            .expect("derivação determinística SLH-DSA-128s");
    let ctx = arkhe_crypto::FIPS205_CTX_L4_CONTINGENCY_V1;
    let commitment = hash_blake3(b"slh-dsa-dup-key-quorum-root-1");
    let valset = hash_blake3(b"slh-dsa-dup-key-valset-1").to_hex();
    let canonical_payload = SlhDsaContingencyCanonicalPayload {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        quorum_root_commitment: *commitment.as_bytes(),
        new_validator_set_hash: Some(valset.clone()),
    }
    .to_canonical_bytes()
    .unwrap();
    let sig = kp
        .sign_deterministic_with_context(&canonical_payload, ctx)
        .expect("assinatura SLH-DSA-128s válida");

    let trust_policy = SlhDsaContingencyTrustPolicy::with_trusted_signers_and_roots(
        [hex::encode(&kp.public.key_bytes)],
        [commitment.to_hex()],
    );
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-dup-json"),
            policy,
            &store_path,
        )
        .unwrap()
        .with_slh_dsa_trust_policy(trust_policy),
    );
    let token = "strict-dup-json-token";
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        token.to_string(),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. IngestRsiRequest com chave duplicada de topo (`proposer_id`) em /v2 e /v3 -> 400 Bad Request.
    let valid_ingest_json = serde_json::to_string(&IngestRsiRequest {
        bundle: load_fixture(),
        proposer_id: "trainer-valid".into(),
        description: "teste de chave duplicada".into(),
        new_weights_cid: "bafk2-blake3-dup".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    })
    .unwrap();
    let dup_top_ingest_json = valid_ingest_json.replacen(
        "\"proposer_id\":\"trainer-valid\"",
        "\"proposer_id\":\"trainer-spoofed\",\"proposer_id\":\"trainer-valid\"",
        1,
    );
    assert_ne!(dup_top_ingest_json, valid_ingest_json);

    for path in ["/v2/rsi/ingest", "/v3/rsi/ingest"] {
        let (status, body) =
            send_raw_http_post(addr, path, Some(token), &dup_top_ingest_json).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST.as_u16(),
            "chave duplicada `proposer_id` em {path} deve retornar 400 Bad Request: {body}"
        );
        assert!(
            body.contains("duplicada") && body.contains("proposer_id"),
            "mensagem de erro em {path} deve explicitar chave duplicada: {body}"
        );
    }

    // 2. IngestRsiRequest com chave duplicada aninhada dentro de `bundle.steps[0]` -> 400 Bad Request.
    let dup_nested_ingest_json = valid_ingest_json.replacen(
        "\"winding_index\":",
        "\"winding_index\":0,\"winding_index\":",
        1,
    );
    assert_ne!(dup_nested_ingest_json, valid_ingest_json);
    let (status, body) =
        send_raw_http_post(addr, "/v2/rsi/ingest", Some(token), &dup_nested_ingest_json).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "chave duplicada aninhada em IngestRsiRequest deve retornar 400 Bad Request: {body}"
    );
    assert!(
        body.contains("duplicada") && body.contains("winding_index"),
        "mensagem de erro deve indicar chave duplicada aninhada: {body}"
    );

    // 2b. Chave duplicada disfarçada com escape Unicode (`\u0070` == 'p') em /v2/rsi/ingest -> 400.
    let dup_unicode_ingest_json = valid_ingest_json.replacen(
        "\"proposer_id\":\"trainer-valid\"",
        "\"proposer_id\":\"trainer-valid\",\"\\u0070roposer_id\":\"unicode-spoof\"",
        1,
    );
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/rsi/ingest",
        Some(token),
        &dup_unicode_ingest_json,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "chave duplicada via escape Unicode em IngestRsiRequest deve retornar 400 Bad Request: {body}"
    );
    assert!(
        body.contains("duplicada") && body.contains("proposer_id"),
        "mensagem de erro deve indicar chave duplicada normalizada: {body}"
    );

    // 3. SlhDsaContingencyRequest com chave duplicada (`rotation_epoch` repetido e escape Unicode) -> 400 Bad Request.
    let valid_slh_json = serde_json::to_string(&SlhDsaContingencyRequest {
        chain_id: "arkhe-mainnet".to_string(),
        rotation_epoch: 1,
        payload_hex: hex::encode(&canonical_payload),
        public_key_hex: hex::encode(&kp.public.key_bytes),
        signature_hex: hex::encode(&sig.sig_bytes),
        fips205_context: std::str::from_utf8(ctx).unwrap().to_string(),
        quorum_root_commitment_hex: commitment.to_hex(),
        new_validator_set_hash: Some(valset),
        issuer: Some("constitutional-quorum-dup".to_string()),
    })
    .unwrap();
    let dup_slh_json = valid_slh_json.replacen(
        "\"rotation_epoch\":1",
        "\"rotation_epoch\":99,\"rotation_epoch\":1",
        1,
    );
    assert_ne!(dup_slh_json, valid_slh_json);
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(token),
        &dup_slh_json,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "chave duplicada `rotation_epoch` em SlhDsaContingencyRequest deve retornar 400 Bad Request: {body}"
    );
    assert!(
        body.contains("rotation_epoch"),
        "mensagem de erro deve identificar a chave duplicada `rotation_epoch`: {body}"
    );

    let dup_unicode_slh_json = valid_slh_json.replacen(
        "\"rotation_epoch\":1",
        "\"rotation\\u005fepoch\":99,\"rotation_epoch\":1",
        1,
    );
    let (status, body) = send_raw_http_post(
        addr,
        "/v2/governance/slh-dsa/contingency",
        Some(token),
        &dup_unicode_slh_json,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST.as_u16(),
        "chave duplicada via escape Unicode em SlhDsaContingencyRequest deve retornar 400 Bad Request: {body}"
    );

    // 4. Nenhuma entrada deve ter sido gravada no journal WAL.
    assert_eq!(service.verified_event_count(), 0);
    let wal_store = PersistentReplayStore::open(&store_path).unwrap();
    assert_eq!(wal_store.verified_event_count(), 0);
    assert_eq!(wal_store.slh_dsa_contingency_count(), 0);
    assert_eq!(wal_store.slh_dsa_emergency_rotation_count(), 0);

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test]
async fn test_gateway_rejects_duplicate_json_keys_in_signed_nostr_content() {
    use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};
    use k256::sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    let store_path = temp_store_path("dup_nostr_content").with_extension("sqlite");
    let mut bundle = load_fixture();

    // Injeta chave duplicada `"dim"` no JSON de `nostr_event.content` preservando o último
    // valor válido para que um parser permissivo (`serde_json::from_str`) aceite via last-write-wins,
    // e assina novamente o evento NIP-01 BIP-340 com a chave confiável.
    let dim_needle = format!("\"dim\":{}", bundle.dim);
    let dup_dim_pair = format!("\"dim\":64,\"dim\":{}", bundle.dim);
    let forged_content = bundle
        .nostr_event
        .content
        .replacen(&dim_needle, &dup_dim_pair, 1);
    assert_ne!(
        forged_content, bundle.nostr_event.content,
        "fixture deve conter o campo dim em nostr_event.content"
    );

    let signing_key =
        SigningKey::from_bytes((&TRUSTED_PRIVKEY_BYTES).into()).expect("chave BIP-340 confiável");
    let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
    assert_eq!(pubkey, TRUSTED_PUBKEY_HEX);

    let preimage = serde_json::to_string(&(
        0u8,
        &pubkey,
        bundle.nostr_event.created_at,
        bundle.nostr_event.kind,
        &bundle.nostr_event.tags,
        &forged_content,
    ))
    .expect("serializar pré-imagem NIP-01");
    let id_bytes: [u8; 32] = Sha256::digest(preimage.as_bytes()).into();
    let sig = signing_key
        .sign_prehash(&id_bytes)
        .expect("assinar pré-hash NIP-01");

    bundle.nostr_event.content = forged_content;
    bundle.nostr_event.pubkey = pubkey;
    bundle.nostr_event.id = hex::encode(id_bytes);
    bundle.nostr_event.sig = hex::encode(sig.to_bytes());

    // 1. `RsiNostrEvent::parsed_content()` deve falhar fechado sob AACA F0.1.
    match bundle.nostr_event.parsed_content() {
        Err(arkhe_ann_spec::RsiEvidenceError::Serialization(msg)) => {
            assert!(
                msg.contains("duplicada") && msg.contains("dim"),
                "parsed_content deve reportar erro estrito AACA F0.1 de chave duplicada `dim`, obtido: {msg}"
            );
        }
        other => panic!(
            "parsed_content deve rejeitar chave JSON duplicada em nostr_event.content, obtido: {other:?}"
        ),
    }

    // 2. `L4GatewayService::ingest_and_certify` deve rejeitar com `UnsignedOrUnboundTelemetry`.
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-dup-nostr-content"),
            policy,
            &store_path,
        )
        .unwrap(),
    );
    let req = IngestRsiRequest {
        bundle,
        proposer_id: "trainer-dup-nostr".into(),
        description: "signed nostr content with duplicate dim key".into(),
        new_weights_cid: "bafk2-blake3-dup-nostr".into(),
        scope: ProposalScope::ProtectedWeights,
        artifact_manifest: None,
    };
    let direct_err = service.ingest_and_certify(req.clone()).expect_err(
        "evento NIP-01 assinado com chave duplicada em content deve ser rejeitado pelo gateway",
    );
    match &direct_err {
        GatewayError::Evidence(arkhe_ann_spec::RsiEvidenceError::UnsignedOrUnboundTelemetry(
            reason,
        )) => {
            assert!(
                reason.contains("invalid_nostr_content_json")
                    && reason.contains("duplicada")
                    && reason.contains("dim"),
                "razão deve preservar erro estrito AACA F0.1 de chave duplicada `dim`, obtido: {reason}"
            );
        }
        other => panic!("esperado RsiEvidenceError::UnsignedOrUnboundTelemetry, obtido: {other:?}"),
    }

    // 3. Endpoint HTTP POST /v2/rsi/ingest deve retornar 422 Unprocessable Entity.
    let token = "dup-nostr-content-token";
    let app = build_router(HttpGatewayState::new(
        Arc::clone(&service),
        token.to_string(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let body_json = serde_json::to_string(&req).unwrap();
    let (status, resp_body) =
        send_raw_http_post(addr, "/v2/rsi/ingest", Some(token), &body_json).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
        "chave duplicada em nostr_event.content assinado deve retornar HTTP 422: {resp_body}"
    );
    assert!(
        resp_body.contains("duplicada") && resp_body.contains("dim"),
        "resposta HTTP 422 deve identificar rejeição estrita da chave duplicada `dim`: {resp_body}"
    );
    assert_eq!(service.verified_event_count(), 0);

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}
