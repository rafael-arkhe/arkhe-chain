use arkhe_ask::custody_client::{CustodyClient, HttpCustodyClient, MAX_CUSTODY_RESPONSE_BYTES};
use arkhe_ask::events::{
    ProofJournal, SagaCompensationCandidate, SagaCompensationCycleOutcome, SagaCompensationStore,
    SagaState, SAGA_COMPENSATION_RETRIES_METRIC,
};
use arkhe_ask::events_saga::SagaCompensationReconciler;
use arkhe_ask::pipeline::{AskResponse, ChunkStore, CitationProof, StoredChunk};
use arkhe_ask::providers::{invariant::InvariantRetriever, EchoProvider};
use arkhe_ask::{router_with_custody, router_with_readiness_and_custody, ReadinessState};
use arkhe_custody::bundle::{
    canonical_tombstone_digest, verify_custody_bundle_offline, CustodyCommitRequest,
    CustodyCommitResponse, CustodyCompensateRequest, CustodyCompensateResponse, CustodySagaStatus,
    MultiRailCustodyBundle, OfflineCustodyTrust,
};
use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router as build_custody_router, CustodyAppState, CustodyService, KmsCheckpointSigner,
    TsaClient,
};
use arkhe_custody::store::InMemoryCustodyStore;
use arkhe_custody::CustodyError;
use arkhe_verify_core::rfc3161::{
    build_p256_crl_der, build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
};
use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust, SNAPSHOT_CHECKPOINT_VERSION,
};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::middleware;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use opentelemetry::{global, trace::TracerProvider as _};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

struct DenseStub(Vec<StoredChunk>);

#[async_trait]
impl ChunkStore for DenseStub {
    async fn retrieve(&self, _: &str, _: &str, _: usize) -> Result<Vec<StoredChunk>, String> {
        Ok(self.0.clone())
    }
}

struct LocalKmsSigner(SigningKey);

#[async_trait]
impl KmsCheckpointSigner for LocalKmsSigner {
    async fn sign_commitment(
        &self,
        commitment: &[u8; 32],
    ) -> Result<(String, String), CustodyError> {
        let sig = self.0.sign(commitment);
        Ok((STANDARD.encode(sig.to_bytes()), "kms-local-ed25519".into()))
    }
}

struct LocalTsaClient {
    root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_seed: [u8; 32],
    gen_time: u64,
}

#[async_trait]
impl TsaClient for LocalTsaClient {
    async fn timestamp_digest(&self, commitment: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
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

struct StaticCrlFetcher(Vec<u8>);

#[async_trait]
impl RevocationFetcher for StaticCrlFetcher {
    async fn fetch_for_cms_token(
        &self,
        _token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral {
            crls_der_b64: vec![STANDARD.encode(&self.0)],
            ocsp_responses_der_b64: Vec::new(),
            captured_at_unix: 1_770_000_000,
            source_urls: vec!["http://localhost/static.crl".into()],
        })
    }
}

fn build_signed_retriever(
    snapshot_sk: &SigningKey,
    snapshot_trust: SnapshotCheckpointTrust,
) -> InvariantRetriever<DenseStub> {
    let chunks = vec![
        StoredChunk {
            tenant_id: "tenant-alpha".into(),
            id: "doc-art5".into(),
            text: "Article 5 requires explicit retention windows for all audit logs.".into(),
        },
        StoredChunk {
            tenant_id: "tenant-alpha".into(),
            id: "doc-art9".into(),
            text: "Article 9 governs offline cryptographic verification.".into(),
        },
    ];
    let base =
        InvariantRetriever::new(DenseStub(chunks.clone()), chunks, 1.2, 0.75, 60, 32).unwrap();
    let root = base.snapshot_root("tenant-alpha").unwrap();

    let mut checkpoint = SignedSnapshotCheckpoint {
        version: SNAPSHOT_CHECKPOINT_VERSION,
        tenant_id: "tenant-alpha".into(),
        snapshot_id: "snap-alpha-001".into(),
        mmr_root: root,
        leaf_count: 2,
        issued_at: 1_770_000_000,
        key_id: "snap-key-1".into(),
        signature_hex: String::new(),
    };
    let sig = snapshot_sk.sign(&checkpoint.signing_bytes());
    checkpoint.signature_hex = hex::encode(sig.to_bytes());

    let mut checkpoints = BTreeMap::new();
    checkpoints.insert("tenant-alpha".to_string(), checkpoint);
    base.with_signed_checkpoints(checkpoints, &snapshot_trust)
        .unwrap()
}

#[tokio::test]
async fn ask_commits_to_arkhe_custody_without_kafka_and_verifies_proof_offline() {
    // Explicitly independent of KAFKA_BROKERS.
    assert!(
        std::env::var("KAFKA_BROKERS")
            .unwrap_or_default()
            .trim()
            .is_empty(),
        "test must run without KAFKA_BROKERS"
    );

    let snapshot_sk = SigningKey::from_bytes(&[0x15; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x25; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    let root_seed = [0x35u8; 32];
    let leaf_seed = [0x36u8; 32];
    let gen_time = 1_770_000_000u64;
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, gen_time - 3600, gen_time + 86_400)
            .unwrap();
    let crl_der =
        build_p256_crl_der(&root_der, &root_seed, gen_time - 60, gen_time + 86_400, &[]).unwrap();

    // Start live local arkhe-custody server with W3C header capture middleware.
    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter)
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("custody-e2e")));

    type CapturedCustodyHeaders =
        Arc<tokio::sync::Mutex<Vec<(String, Option<String>, Option<String>)>>>;
    let captured_custody_headers: CapturedCustodyHeaders =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let capture_for_mw = Arc::clone(&captured_custody_headers);

    let custody_service = CustodyService::new(
        Arc::new(InMemoryCustodyStore::default()),
        snapshot_trust.clone(),
        Arc::new(LocalKmsSigner(kms_sk)),
        Arc::new(LocalTsaClient {
            root_der: root_der.clone(),
            leaf_der,
            leaf_seed,
            gen_time,
        }),
        vec![root_der.clone()],
        Arc::new(StaticCrlFetcher(crl_der)),
        None,
        None,
    );
    let custody_app = build_custody_router(Arc::new(CustodyAppState {
        service: Arc::new(custody_service),
        bearer_token: "ask-to-custody-token".into(),
    }))
    .layer(middleware::from_fn(
        move |req: axum::extract::Request, next: middleware::Next| {
            let captured = Arc::clone(&capture_for_mw);
            async move {
                let path = req.uri().path().to_string();
                let traceparent = req
                    .headers()
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let tracestate = req
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                captured.lock().await.push((path, traceparent, tracestate));
                next.run(req).await
            }
        },
    ));
    let custody_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let custody_port = custody_listener.local_addr().unwrap().port();
    let custody_handle = tokio::spawn(async move {
        let _ = axum::serve(custody_listener, custody_app).await;
    });

    // Wire arkhe-ask router with HttpCustodyClient and signed snapshot checkpoints.
    let custody_client = HttpCustodyClient::new(
        format!("http://127.0.0.1:{custody_port}"),
        "ask-to-custody-token",
        Duration::from_secs(5),
    )
    .unwrap();
    let retriever = build_signed_retriever(&snapshot_sk, snapshot_trust.clone());
    let ask_app = router_with_custody(
        Box::new(retriever),
        Box::new(EchoProvider),
        None,
        Arc::new(custody_client),
        Some(snapshot_trust.clone()),
    );

    let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let expected_tracestate = "arkhe=custody-e2e";

    let (receipt, bundle) = async {
        // 1. POST /v1/ask -> commits digest-only payload to arkhe-custody and returns custody_receipt.
        let ask_resp = ask_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/ask")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-tenant-id", "tenant-alpha")
                    .header(
                        "traceparent",
                        format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
                    )
                    .header("tracestate", expected_tracestate)
                    .body(Body::from(
                        r#"{"query":"Article 5 requires explicit retention windows?"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ask_resp.status(), StatusCode::OK);
        let ask_bytes = ask_resp.into_body().collect().await.unwrap().to_bytes();
        let ask_body: AskResponse = serde_json::from_slice(&ask_bytes).unwrap();
        let receipt = ask_body
            .custody_receipt
            .clone()
            .expect("custody_receipt must be populated when arkhe-custody is configured");
        assert!(receipt.tsa_sealed);

        // 2. GET /v1/proofs/{receipt_id} -> cross-tenant request must be rejected with 404.
        let cross_tenant_resp = ask_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/proofs/{}", receipt.receipt_id))
                    .header("x-tenant-id", "tenant-beta")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_tenant_resp.status(), StatusCode::NOT_FOUND);

        // 3. GET /v1/proofs/{receipt_id} -> fetches full custody bundle through arkhe-ask.
        let proof_resp = ask_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/proofs/{}", receipt.receipt_id))
                    .header("x-tenant-id", "tenant-alpha")
                    .header(
                        "traceparent",
                        format!("00-{expected_trace_id}-1111222233334444-01"),
                    )
                    .header("tracestate", expected_tracestate)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(proof_resp.status(), StatusCode::OK);
        let proof_etag = proof_resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .expect("GET /v1/proofs/{receipt_id} deve emitir header ETag forte");
        assert!(
            proof_etag.starts_with('"') && proof_etag.ends_with('"') && proof_etag.len() == 66,
            "ETag deve ser SHA-256 hexadecimal entre aspas, obtido: {proof_etag}"
        );
        assert_eq!(
            proof_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, max-age=31536000, immutable")
        );
        let proof_bytes = proof_resp.into_body().collect().await.unwrap().to_bytes();
        let bundle: MultiRailCustodyBundle = serde_json::from_slice(&proof_bytes).unwrap();

        // 3b. Revalidação condicional com If-None-Match -> 304 Not Modified sem corpo.
        let proof_304 = ask_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/proofs/{}", receipt.receipt_id))
                    .header("x-tenant-id", "tenant-alpha")
                    .header(header::IF_NONE_MATCH, &proof_etag)
                    .header(
                        "traceparent",
                        format!("00-{expected_trace_id}-1111222233334444-01"),
                    )
                    .header("tracestate", expected_tracestate)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(proof_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            proof_304
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(proof_etag.as_str())
        );
        assert_eq!(
            proof_304
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, max-age=31536000, immutable")
        );
        assert!(proof_304
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
        (receipt, bundle)
    }
    .with_subscriber(subscriber)
    .await;

    let recorded_headers = captured_custody_headers.lock().await.clone();
    let commit_trace = recorded_headers
        .iter()
        .find(|(path, _, _)| path == "/v1/custody/commit")
        .expect("arkhe-custody must have received POST /v1/custody/commit");
    assert!(
        commit_trace
            .1
            .as_deref()
            .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
        "arkhe-custody commit must receive propagated W3C trace_id {expected_trace_id}, got {:?}",
        commit_trace.1
    );
    assert_eq!(
        commit_trace.2.as_deref(),
        Some(expected_tracestate),
        "arkhe-custody commit must receive propagated W3C tracestate"
    );

    let proof_path = format!("/v1/custody/proofs/{}", receipt.receipt_id);
    let proof_trace = recorded_headers
        .iter()
        .rev()
        .find(|(path, _, _)| path == &proof_path)
        .expect("arkhe-custody must have received GET /v1/custody/proofs/{id}");
    assert!(
        proof_trace
            .1
            .as_deref()
            .is_some_and(|tp| tp.starts_with(&format!("00-{expected_trace_id}-"))),
        "arkhe-custody get_proof must receive propagated W3C trace_id {expected_trace_id}, got {:?}",
        proof_trace.1
    );
    assert_eq!(
        proof_trace.2.as_deref(),
        Some(expected_tracestate),
        "arkhe-custody get_proof must receive propagated W3C tracestate"
    );

    tracer_provider.shutdown().unwrap();

    // 4. Shut down arkhe-custody and verify bundle completely offline.
    custody_handle.abort();
    let trust = OfflineCustodyTrust {
        snapshot_trust,
        kms_verifying_key: kms_vk,
        tsa_trust_anchors_der: vec![root_der],
        rekor_trusted_root_json: None,
        require_rekor: false,
        require_bitcoin: false,
        min_bitcoin_confirmations: 0,
        bitcoin_chain_policy: None,
    };
    let report = verify_custody_bundle_offline(&bundle, &trust).unwrap();
    assert_eq!(
        hex::encode(report.commitment_digest),
        receipt.commitment_digest_hex
    );
}

#[tokio::test]
async fn ask_fails_closed_503_when_custody_service_is_unreachable() {
    let snapshot_sk = SigningKey::from_bytes(&[0x19; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let retriever = build_signed_retriever(&snapshot_sk, snapshot_trust.clone());

    // Reserve and immediately close a port so connections fail fast.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let custody_client = HttpCustodyClient::new(
        format!("http://127.0.0.1:{closed_port}"),
        "unreachable-token",
        Duration::from_secs(2),
    )
    .unwrap();
    let ask_app = router_with_custody(
        Box::new(retriever),
        Box::new(EchoProvider),
        None,
        Arc::new(custody_client),
        Some(snapshot_trust),
    );

    let ask_resp = ask_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::from(
                    r#"{"query":"Article 5 requires explicit retention windows?"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ask_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn custody_client_rejects_oversized_response_body_fail_closed() {
    let valid_commit_json = serde_json::to_string(&CustodyCommitResponse {
        receipt_id: "rcpt-oversized-test".into(),
        commitment_digest_hex: "ab".repeat(32),
        created_at_unix: 1_770_000_000,
        tsa_sealed: true,
        rekor_log_index: None,
        bitcoin_txid: None,
        bitcoin_confirmations: None,
    })
    .unwrap();
    let padding_len = MAX_CUSTODY_RESPONSE_BYTES + 1;
    let oversized_json = format!("{}{valid_commit_json}", " ".repeat(padding_len));

    // Cenário 1: resposta com Content-Length explícito acima de MAX_CUSTODY_RESPONSE_BYTES.
    let fixed_payload = oversized_json.clone();
    let fixed_app = axum::Router::new().route(
        "/v1/custody/commit",
        axum::routing::post(move || {
            let payload = fixed_payload.clone();
            async move {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    payload,
                )
            }
        }),
    );
    let fixed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixed_port = fixed_listener.local_addr().unwrap().port();
    let fixed_handle = tokio::spawn(async move {
        let _ = axum::serve(fixed_listener, fixed_app).await;
    });

    // Cenário 2: resposta em streaming chunked (sem Content-Length) acima de MAX_CUSTODY_RESPONSE_BYTES.
    let streamed_tail = valid_commit_json.clone();
    let streamed_app = axum::Router::new().route(
        "/v1/custody/commit",
        axum::routing::post(move || {
            let tail = streamed_tail.clone();
            async move {
                let chunk_size = 64 * 1024;
                let mut chunks: Vec<Result<Vec<u8>, std::io::Error>> = Vec::new();
                let mut remaining = MAX_CUSTODY_RESPONSE_BYTES + 1;
                while remaining > 0 {
                    let n = remaining.min(chunk_size);
                    chunks.push(Ok(vec![b' '; n]));
                    remaining -= n;
                }
                chunks.push(Ok(tail.into_bytes()));
                let body = Body::from_stream(futures_util::stream::iter(chunks));
                axum::http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .unwrap()
            }
        }),
    );
    let streamed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let streamed_port = streamed_listener.local_addr().unwrap().port();
    let streamed_handle = tokio::spawn(async move {
        let _ = axum::serve(streamed_listener, streamed_app).await;
    });

    let snapshot_sk = SigningKey::from_bytes(&[0x29; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let sample_retriever = build_signed_retriever(&snapshot_sk, snapshot_trust.clone());
    let checkpoint = sample_retriever
        .snapshot_checkpoint("tenant-alpha")
        .expect("signed snapshot checkpoint must exist");
    let commit_req = CustodyCommitRequest {
        query_digest_hex: "11".repeat(32),
        answer_digest_hex: "22".repeat(32),
        evidence_ids: vec!["doc-art5".into()],
        mmr_root_hex: hex::encode(checkpoint.mmr_root),
        snapshot_checkpoint: checkpoint.clone(),
        tenant_id: Some("tenant-alpha".into()),
    };

    for (label, port) in [
        ("content-length", fixed_port),
        ("chunked-stream", streamed_port),
    ] {
        let custody_client = HttpCustodyClient::new(
            format!("http://127.0.0.1:{port}"),
            "oversized-test-token",
            Duration::from_secs(5),
        )
        .unwrap();

        let err = custody_client
            .commit(&commit_req)
            .await
            .expect_err(&format!(
                "HttpCustodyClient::commit deve rejeitar corpo acima de MAX_CUSTODY_RESPONSE_BYTES ({label})"
            ));
        assert!(
            err.contains("exceeds maximum allowed size"),
            "erro esperado indicando excesso de tamanho ({label}), obtido: {err}"
        );

        let retriever = build_signed_retriever(&snapshot_sk, snapshot_trust.clone());
        let ask_app = router_with_custody(
            Box::new(retriever),
            Box::new(EchoProvider),
            None,
            Arc::new(custody_client),
            Some(snapshot_trust.clone()),
        );
        let ask_resp = ask_app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/ask")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-tenant-id", "tenant-alpha")
                    .body(Body::from(
                        r#"{"query":"Article 5 requires explicit retention windows?"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            ask_resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "POST /v1/ask deve falhar fechado com 503 quando custódia retorna corpo acima do limite ({label})"
        );
    }

    fixed_handle.abort();
    streamed_handle.abort();
}

#[test]
fn arkhe_ask_binary_rejects_raw_rekor_signing_key_env_var() {
    let bin = env!("CARGO_BIN_EXE_arkhe-ask");
    let out = std::process::Command::new(bin)
        .env(
            "ARKHE_ASK_REKOR_SIGNING_KEY_HEX",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        )
        .output()
        .expect("spawn arkhe-ask");
    assert!(
        !out.status.success(),
        "arkhe-ask must exit non-zero when ARKHE_ASK_REKOR_SIGNING_KEY_HEX is set"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ARKHE_ASK_REKOR_SIGNING_KEY_HEX"),
        "expected ARKHE_ASK_REKOR_SIGNING_KEY_HEX diagnostic on stderr, got: {stderr}"
    );
}

struct CountingCustodyClient {
    inner: HttpCustodyClient,
    commit_calls: Arc<std::sync::atomic::AtomicUsize>,
    last_receipt_id: Arc<tokio::sync::Mutex<Option<String>>>,
}

#[async_trait]
impl CustodyClient for CountingCustodyClient {
    async fn commit(&self, req: &CustodyCommitRequest) -> Result<CustodyCommitResponse, String> {
        self.commit_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let resp = self.inner.commit(req).await?;
        *self.last_receipt_id.lock().await = Some(resp.receipt_id.clone());
        Ok(resp)
    }

    async fn get_proof(
        &self,
        tenant_id: &str,
        receipt_id: &str,
    ) -> Result<Option<MultiRailCustodyBundle>, String> {
        self.inner.get_proof(tenant_id, receipt_id).await
    }

    async fn compensate(
        &self,
        tenant_id: &str,
        receipt_id: &str,
        req: &CustodyCompensateRequest,
    ) -> Result<CustodyCompensateResponse, String> {
        self.inner.compensate(tenant_id, receipt_id, req).await
    }
}

struct FailingOutboxJournal;

#[async_trait]
impl ProofJournal for FailingOutboxJournal {
    async fn record(&self, _proof: &CitationProof) -> Result<String, String> {
        Err("simulated_outbox_db_unavailable".into())
    }
}

type SagaTransitionLog = Arc<tokio::sync::Mutex<Vec<(String, SagaState, Option<String>)>>>;

#[derive(Default)]
struct SagaRecordingJournal {
    transitions: SagaTransitionLog,
    fail_on_committed: bool,
}

#[async_trait]
impl ProofJournal for SagaRecordingJournal {
    async fn record(&self, proof: &CitationProof) -> Result<String, String> {
        Ok(format!("evt-{}", proof.record_digest.to_hex()))
    }

    async fn record_saga_transition(
        &self,
        _tenant_id: &str,
        _event_id: &str,
        saga_id: &str,
        state: SagaState,
        custody_receipt_id: Option<&str>,
        _compensation_reason: Option<&str>,
    ) -> Result<(), String> {
        self.transitions.lock().await.push((
            saga_id.to_string(),
            state,
            custody_receipt_id.map(ToOwned::to_owned),
        ));
        if self.fail_on_committed && state == SagaState::CustodyCommitted {
            return Err("simulated_outbox_update_failure_after_custody_commit".into());
        }
        Ok(())
    }
}

#[tokio::test]
async fn ask_outbox_saga_reconciles_or_compensates_after_partial_custody_failure() {
    use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey};

    let snapshot_sk = SigningKey::from_bytes(&[0x45; 32]);
    let snapshot_trust =
        SnapshotCheckpointTrust::single_key("snap-key-1", snapshot_sk.verifying_key().to_bytes());
    let kms_sk = SigningKey::from_bytes(&[0x55; 32]);
    let kms_vk = kms_sk.verifying_key().to_bytes();

    let root_seed = [0x65u8; 32];
    let leaf_seed = [0x66u8; 32];
    let gen_time = 1_770_000_000u64;
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, gen_time - 3600, gen_time + 86_400)
            .unwrap();
    let crl_der =
        build_p256_crl_der(&root_der, &root_seed, gen_time - 60, gen_time + 86_400, &[]).unwrap();

    let custody_store = Arc::new(InMemoryCustodyStore::default());
    let custody_service = Arc::new(CustodyService::new(
        custody_store.clone(),
        snapshot_trust.clone(),
        Arc::new(LocalKmsSigner(kms_sk)),
        Arc::new(LocalTsaClient {
            root_der: root_der.clone(),
            leaf_der,
            leaf_seed,
            gen_time,
        }),
        vec![root_der],
        Arc::new(StaticCrlFetcher(crl_der)),
        None,
        None,
    ));
    let custody_app = build_custody_router(Arc::new(CustodyAppState {
        service: Arc::clone(&custody_service),
        bearer_token: "ask-saga-token".into(),
    }));
    let custody_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let custody_port = custody_listener.local_addr().unwrap().port();
    let custody_handle = tokio::spawn(async move {
        let _ = axum::serve(custody_listener, custody_app).await;
    });

    // Cenário 1 (outbox-first): falha no outbox ANTES de custody.commit impede commit órfão.
    let commit_calls_1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client_1 = Arc::new(CountingCustodyClient {
        inner: HttpCustodyClient::new(
            format!("http://127.0.0.1:{custody_port}"),
            "ask-saga-token",
            Duration::from_secs(5),
        )
        .unwrap(),
        commit_calls: Arc::clone(&commit_calls_1),
        last_receipt_id: Arc::new(tokio::sync::Mutex::new(None)),
    });
    let app_outbox_fail = router_with_readiness_and_custody(
        Box::new(build_signed_retriever(&snapshot_sk, snapshot_trust.clone())),
        Box::new(EchoProvider),
        None,
        Some(Arc::new(FailingOutboxJournal)),
        Some(client_1),
        Some(snapshot_trust.clone()),
        ReadinessState::default(),
    );
    let resp_1 = app_outbox_fail
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::from(
                    r#"{"query":"Article 5 requires explicit retention windows?"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_1.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        commit_calls_1.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "outbox-first Saga must NOT call custody.commit when outbox persistence fails"
    );

    // Cenário 2: outbox grava PendingCustody, custody.commit sucede, mas atualização final falha
    // -> aciona compensação semântica idempotente em arkhe-custody com tombstone assinado + métrica.
    let commit_calls_2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let last_receipt_id = Arc::new(tokio::sync::Mutex::new(None));
    let client_2 = Arc::new(CountingCustodyClient {
        inner: HttpCustodyClient::new(
            format!("http://127.0.0.1:{custody_port}"),
            "ask-saga-token",
            Duration::from_secs(5),
        )
        .unwrap(),
        commit_calls: Arc::clone(&commit_calls_2),
        last_receipt_id: Arc::clone(&last_receipt_id),
    });
    let transitions = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let journal_2 = Arc::new(SagaRecordingJournal {
        transitions: Arc::clone(&transitions),
        fail_on_committed: true,
    });
    let app_partial_fail = router_with_readiness_and_custody(
        Box::new(build_signed_retriever(&snapshot_sk, snapshot_trust.clone())),
        Box::new(EchoProvider),
        None,
        Some(journal_2),
        Some(client_2),
        Some(snapshot_trust),
        ReadinessState::default(),
    );
    let resp_2 = app_partial_fail
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::from(
                    r#"{"query":"Article 5 requires explicit retention windows?"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(commit_calls_2.load(std::sync::atomic::Ordering::SeqCst), 1);

    let recorded = transitions.lock().await.clone();
    assert!(
        recorded.len() >= 3,
        "expected PendingCustody -> CustodyCommitted (failed) -> Compensated transitions, got {recorded:?}"
    );
    assert_eq!(recorded[0].1, SagaState::PendingCustody);
    assert_eq!(
        recorded[0].0.len(),
        64,
        "saga_id must be 64-hex commitment_digest_hex"
    );
    assert_eq!(recorded[1].1, SagaState::CustodyCommitted);
    assert_eq!(recorded[2].1, SagaState::Compensated);

    let receipt_id = last_receipt_id
        .lock()
        .await
        .clone()
        .expect("custody receipt_id must have been issued before reconciliation failure");
    let bundle = custody_service
        .get_proof("tenant-alpha", &receipt_id)
        .await
        .unwrap()
        .expect("custody bundle must remain auditable with tombstone");
    assert_eq!(bundle.saga_status, Some(CustodySagaStatus::Compensated));
    let tombstone = bundle
        .compensation_tombstone
        .as_ref()
        .expect("semantic compensation must attach signed CompensationTombstone");
    assert_eq!(tombstone.saga_id, bundle.commitment_digest_hex);
    assert_eq!(tombstone.receipt_id, receipt_id);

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
        .expect("tombstone KMS signature must verify offline");

    let metrics_resp = app_partial_fail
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
    let metrics_text = String::from_utf8(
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
        metrics_text.contains("arkhe_saga_compensation_total"),
        "expected arkhe_saga_compensation_total in /metrics, got:\n{metrics_text}"
    );

    // Cenário 3 (fencing em local_abort): expiração de lease (mark_saga_compensated == false)
    // não deve promover nem reportar Reconciled; promoção válida (true) conclui local_abort.
    struct LocalAbortFencingStore {
        promote_result: bool,
        pending: std::sync::atomic::AtomicU64,
    }

    #[async_trait]
    impl SagaCompensationStore for LocalAbortFencingStore {
        async fn claim_next_compensation_required(
            &self,
            claim_token: &str,
            _lease_duration: Duration,
        ) -> Result<Option<SagaCompensationCandidate>, String> {
            Ok(Some(SagaCompensationCandidate {
                event_id: "evt-local-abort-fencing".into(),
                tenant_id: "tenant-alpha".into(),
                saga_id: "cd".repeat(32),
                custody_receipt_id: None,
                compensation_reason: "custody_commit_failed_before_receipt".into(),
                claim_token: claim_token.to_string(),
            }))
        }

        async fn mark_saga_compensated(
            &self,
            _candidate: &SagaCompensationCandidate,
        ) -> Result<bool, String> {
            if self.promote_result {
                self.pending.store(0, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(self.promote_result)
        }

        async fn defer_saga_compensation(
            &self,
            _candidate: &SagaCompensationCandidate,
            _retry_after: Duration,
            _reason: &str,
        ) -> Result<(), String> {
            Ok(())
        }

        async fn pending_saga_compensation_count(&self) -> Result<u64, String> {
            Ok(self.pending.load(std::sync::atomic::Ordering::SeqCst))
        }
    }

    struct UnusedCompensator(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait]
    impl arkhe_ask::events::SagaCompensator for UnusedCompensator {
        async fn compensate(
            &self,
            _tenant_id: &str,
            _saga_id: &str,
            _custody_receipt_id: &str,
            _stage: &str,
            _reason: &str,
        ) -> Result<CustodyCompensateResponse, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("local_abort must not invoke remote custody.compensate".into())
        }
    }

    let remote_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let expired_reconciler = SagaCompensationReconciler::new(
        Arc::new(LocalAbortFencingStore {
            promote_result: false,
            pending: std::sync::atomic::AtomicU64::new(1),
        }),
        Arc::new(UnusedCompensator(Arc::clone(&remote_calls))),
    );
    let expired_outcome = expired_reconciler
        .reconcile_once(Duration::from_secs(5), Duration::from_millis(25))
        .await
        .unwrap();
    assert_eq!(
        expired_outcome,
        SagaCompensationCycleOutcome::RetryScheduled,
        "local_abort com lease expirado (promoted=false) deve retornar RetryScheduled e não Reconciled"
    );
    assert_eq!(
        remote_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "local_abort não deve chamar custody.compensate remoto"
    );

    let promoted_reconciler = SagaCompensationReconciler::new(
        Arc::new(LocalAbortFencingStore {
            promote_result: true,
            pending: std::sync::atomic::AtomicU64::new(1),
        }),
        Arc::new(UnusedCompensator(Arc::clone(&remote_calls))),
    );
    let promoted_outcome = promoted_reconciler
        .reconcile_once(Duration::from_secs(5), Duration::from_millis(25))
        .await
        .unwrap();
    assert_eq!(
        promoted_outcome,
        SagaCompensationCycleOutcome::Reconciled,
        "local_abort com fencing válido (promoted=true) deve retornar Reconciled"
    );
    assert_eq!(remote_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let saga_metrics = arkhe_observability::render_metrics();
    assert!(
        saga_metrics.contains(SAGA_COMPENSATION_RETRIES_METRIC)
            && saga_metrics.contains(r#"outcome="lease_expired""#)
            && saga_metrics.contains(r#"outcome="local_abort""#),
        "esperadas métricas lease_expired e local_abort em {SAGA_COMPENSATION_RETRIES_METRIC}, obtido:\n{saga_metrics}"
    );

    custody_handle.abort();
}
