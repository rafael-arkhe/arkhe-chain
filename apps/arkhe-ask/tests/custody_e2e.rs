use arkhe_ask::custody_client::HttpCustodyClient;
use arkhe_ask::pipeline::{AskResponse, ChunkStore, StoredChunk};
use arkhe_ask::providers::{invariant::InvariantRetriever, EchoProvider};
use arkhe_ask::router_with_custody;
use arkhe_custody::bundle::{
    verify_custody_bundle_offline, MultiRailCustodyBundle, OfflineCustodyTrust,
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
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::ServiceExt;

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

    // Start live local arkhe-custody server.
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
    }));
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

    // 1. POST /v1/ask -> commits digest-only payload to arkhe-custody and returns custody_receipt.
    let ask_resp = ask_app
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
    assert_eq!(ask_resp.status(), StatusCode::OK);
    let ask_bytes = ask_resp.into_body().collect().await.unwrap().to_bytes();
    let ask_body: AskResponse = serde_json::from_slice(&ask_bytes).unwrap();
    let receipt = ask_body
        .custody_receipt
        .as_ref()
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
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/proofs/{}", receipt.receipt_id))
                .header("x-tenant-id", "tenant-alpha")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proof_resp.status(), StatusCode::OK);
    let proof_bytes = proof_resp.into_body().collect().await.unwrap().to_bytes();
    let bundle: MultiRailCustodyBundle = serde_json::from_slice(&proof_bytes).unwrap();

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
