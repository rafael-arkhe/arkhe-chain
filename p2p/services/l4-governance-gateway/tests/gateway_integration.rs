use arkhe_ann_spec::{
    ConvergenceBounds, RsiEvidenceBundle, RsiNostrEvent, RsiVerificationPolicy, FIXED_POINT_SCALE,
};
use arkhe_core::Digest32;
use arkhe_crypto::GatewayTrustPolicy;
use arkhe_openclaw::ProposalScope;
use axum::http::StatusCode;
use l4_governance_gateway::{
    build_router, GatewayError, HttpGatewayState, IngestRsiRequest, IngestRsiResponse,
    IsolatedGatewayKeystore, L4GatewayService, ReplayError, WeightArtifactManifest,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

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

    let req = IngestRsiRequest {
        bundle,
        proposer_id: "trainer-quorum".into(),
        description: "2-of-2 gateway quorum update".into(),
        new_weights_cid: "bafk2-blake3-quorum".into(),
        // Caller attempts to downgrade to Standard, but constitutional manifest overrides it
        scope: ProposalScope::Standard,
        artifact_manifest: Some(WeightArtifactManifest {
            weights_cid: "bafk2-blake3-quorum".into(),
            target_layers: vec!["constitution_rules".into()],
            modifies_protected_weights: false,
            modifies_constitution: true,
            parameter_delta_count: 0,
            artifact_payload_digest: None,
        }),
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
    let app = build_router(HttpGatewayState {
        service,
        bearer_token: "secret-gateway-token-v2".to_string(),
    });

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
    sign_delay: std::time::Duration,
    active_signers: Arc<std::sync::atomic::AtomicUsize>,
    peak_signers: Arc<std::sync::atomic::AtomicUsize>,
    entered_signers: Arc<std::sync::atomic::AtomicUsize>,
}

impl SlowSignKeystore {
    fn new(gateway_id: &str, sign_delay: std::time::Duration) -> Self {
        Self {
            inner: IsolatedGatewayKeystore::generate(gateway_id),
            sign_delay,
            active_signers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            peak_signers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            entered_signers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl l4_governance_gateway::GatewayKeyProvider for SlowSignKeystore {
    fn gateway_id(&self) -> &str {
        self.inner.gateway_id()
    }

    fn trust_root(&self) -> arkhe_crypto::GatewayTrustRoot {
        self.inner.trust_root()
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
    ) -> Result<arkhe_crypto::RsiAdmissionCertificate, arkhe_crypto::CryptoError> {
        use std::sync::atomic::Ordering;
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

fn make_unique_signed_bundle(seed_byte: u8) -> (RsiEvidenceBundle, String) {
    use arkhe_ann_spec::rsi_evidence::{compute_bundle_header_digest, compute_nostr_state_digest};
    use arkhe_core::hash_blake3;

    let mut bundle = load_fixture();
    let privkey = [seed_byte; 32];
    let mut param_bytes = [seed_byte; 32];
    param_bytes[0] = seed_byte.wrapping_add(1);
    bundle.steps[0].payload.param_delta_hash = hex::encode(param_bytes);

    let mut prev_hash = Digest32::ZERO;
    let mut winding_index: u64 = 0;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

    for record in &mut bundle.steps {
        record.payload.metric_delta_hash =
            record.payload.compute_metric_delta_hash().unwrap().to_hex();
        let canonical_delta = record.payload.to_canonical_json_bytes().unwrap();
        let delta_digest = hash_blake3(&canonical_delta);
        concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

        winding_index = (winding_index + 1) % bundle.quasi_periodic_modulus;
        let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
        transition_input.extend_from_slice(prev_hash.as_bytes());
        transition_input.extend_from_slice(&winding_index.to_be_bytes());
        transition_input.extend_from_slice(&canonical_delta);
        let next_hash = hash_blake3(&transition_input);

        record.previous_accumulator_hash = prev_hash.to_hex();
        record.delta_digest = delta_digest.to_hex();
        record.winding_index = winding_index;
        record.accumulator_hash = next_hash.to_hex();
        prev_hash = next_hash;
    }

    bundle.final_accumulator_hash = prev_hash.to_hex();
    let mut content = bundle.nostr_event.parsed_content().unwrap();
    content.accumulator_hash = Some(prev_hash.to_hex());
    content.delta_bundle_digest = Some(hash_blake3(&concatenated_delta_digests).to_hex());
    content.bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
    content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());
    let created_at = bundle.nostr_event.created_at + u64::from(seed_byte);
    let tags = bundle.nostr_event.tags.clone();
    bundle.nostr_event = RsiNostrEvent::sign_nip01(&content, &privkey, created_at, tags).unwrap();
    let pubkey = bundle.nostr_event.pubkey.clone();
    (bundle, pubkey)
}

async fn send_raw_http_request(
    addr: std::net::SocketAddr,
    request: String,
) -> (u16, String, std::time::Duration) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let start = std::time::Instant::now();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    let elapsed = start.elapsed();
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
    (status, resp_body, elapsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_ingest_does_not_starve_health_and_readiness_probes() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::TcpListener;

    let store_path = temp_store_path("non_starving_probes").with_extension("sqlite");
    let mut bundles = Vec::with_capacity(4);
    let mut pubkeys = Vec::with_capacity(4);
    for i in 0..4u8 {
        let (b, pk) = make_unique_signed_bundle(0x30 + i);
        bundles.push(b);
        pubkeys.push(pk);
    }

    let keystore = SlowSignKeystore::new("gw-slow-probes", Duration::from_millis(400));
    let entered_signers = Arc::clone(&keystore.entered_signers);
    let policy = RsiVerificationPolicy::with_training_defaults(pubkeys);
    let service = Arc::new(L4GatewayService::new(keystore, policy, &store_path).unwrap());

    let app = build_router(HttpGatewayState {
        service: Arc::clone(&service),
        bearer_token: "probe-token".to_string(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut ingest_tasks = Vec::with_capacity(4);
    for (i, bundle) in bundles.into_iter().enumerate() {
        let body = serde_json::to_string(&IngestRsiRequest {
            bundle,
            proposer_id: format!("trainer-starve-{i}"),
            description: format!("slow sign ingest {i}"),
            new_weights_cid: format!("bafk2-blake3-starve-{i}"),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        })
        .unwrap();
        ingest_tasks.push(tokio::spawn(async move {
            let req = format!(
                "POST /v2/rsi/ingest HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Bearer probe-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            send_raw_http_request(addr, req).await
        }));
    }

    // Aguarda até que pelo menos 2 requisições tenham entrado na assinatura lenta de 400 ms.
    let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while entered_signers.load(Ordering::Acquire) < 2 && std::time::Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        entered_signers.load(Ordering::Acquire) >= 2,
        "pelo menos 2 requisições de ingestão devem estar em assinatura concorrente"
    );

    // Enquanto os 4 ingests executam assinatura lenta, todas as sondas devem responder 200 em < 150 ms.
    for path in ["/healthz", "/readyz", "/v1/trust-root"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let (status, _body, elapsed) = send_raw_http_request(addr, req).await;
        assert_eq!(status, StatusCode::OK.as_u16(), "sonda {path} falhou");
        assert!(
            elapsed < Duration::from_millis(150),
            "sonda {path} sofreu starvation: {elapsed:?} >= 150ms"
        );
    }

    for task in ingest_tasks {
        let (status, _body, _elapsed) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK.as_u16());
    }
    assert_eq!(service.verified_event_count(), 4);

    server.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(store_path.with_extension("sqlite-shm"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_concurrent_ingest_overlaps_signing_with_journal_commits() {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::TcpListener;

    let store_path = temp_store_path("overlap_signing").with_extension("sqlite");
    let mut bundles = Vec::with_capacity(4);
    let mut pubkeys = Vec::with_capacity(4);
    for i in 0..4u8 {
        let (b, pk) = make_unique_signed_bundle(0x40 + i);
        bundles.push(b);
        pubkeys.push(pk);
    }

    let keystore = SlowSignKeystore::new("gw-overlap-sign", Duration::from_millis(250));
    let peak_signers = Arc::clone(&keystore.peak_signers);
    let policy = RsiVerificationPolicy::with_training_defaults(pubkeys);
    let service = Arc::new(L4GatewayService::new(keystore, policy, &store_path).unwrap());

    let app = build_router(HttpGatewayState {
        service: Arc::clone(&service),
        bearer_token: "overlap-token".to_string(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let batch_start = std::time::Instant::now();
    let mut ingest_tasks = Vec::with_capacity(4);
    for (i, bundle) in bundles.into_iter().enumerate() {
        let body = serde_json::to_string(&IngestRsiRequest {
            bundle,
            proposer_id: format!("trainer-overlap-{i}"),
            description: format!("overlap ingest {i}"),
            new_weights_cid: format!("bafk2-blake3-overlap-{i}"),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        })
        .unwrap();
        ingest_tasks.push(tokio::spawn(async move {
            let req = format!(
                "POST /v2/rsi/ingest HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAuthorization: Bearer overlap-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            send_raw_http_request(addr, req).await
        }));
    }

    for task in ingest_tasks {
        let (status, _body, _elapsed) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK.as_u16());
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
