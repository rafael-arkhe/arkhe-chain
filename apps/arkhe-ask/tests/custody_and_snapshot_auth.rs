use arkhe_ask::events::{AskCustodyConfig, InMemoryCustodyJournal};
use arkhe_ask::pipeline::{AskError, AskPipeline, AskResponse, CitationProof, StoredChunk};
use arkhe_ask::providers::invariant::InvariantRetriever;
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_ask::router_with_journal_and_snapshot_trust;
use arkhe_core::Digest32;
use arkhe_rag::{SignedSnapshotCheckpoint, SnapshotCheckpointTrust};
use arkhe_runtime::portable_wer::{
    HttpKmsBackend, KmsHsmSigner, Rfc3161TsaProvider, TimestampProvider, WerSigner,
};
use arkhe_verify_core::rfc3161::{
    build_p256_tsa_chain_from_seeds, build_rfc3161_cms_resp_der, build_rfc3161_cms_token_from_seed,
};
use arkhe_wormgraph::anchor::{CheckpointTrust, TimestampAuthorityTrust, TimestampProof};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

#[derive(Deserialize)]
struct LegacyAskResponse {
    answer: String,
    claims: Vec<serde_json::Value>,
    citation_proof: CitationProof,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_endpoint_seals_custody_proof_synchronously_and_fails_closed_on_outage() {
    // 1. Setup KMS Ed25519 key + P-256 RFC 3161 TSA chain.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let kms_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let kms_pk = kms_key.verifying_key().to_bytes();
    let tsa_root_seed = [0x41u8; 32];
    let tsa_leaf_seed = [0x42u8; 32];
    let (tsa_root_der, tsa_leaf_der) =
        build_p256_tsa_chain_from_seeds(&tsa_root_seed, &tsa_leaf_seed, now - 3600, now + 86_400)
            .unwrap();

    let kms_key_srv = kms_key.clone();
    let tsa_leaf_der_srv = tsa_leaf_der.clone();
    let mock_router = Router::new()
        .route(
            "/kms/sign",
            post(move |Json(req): Json<serde_json::Value>| {
                let kms_key_srv = kms_key_srv.clone();
                async move {
                    let msg_hex = req["payload_hex"].as_str().unwrap();
                    let msg = hex::decode(msg_hex).unwrap();
                    let sig = kms_key_srv.sign(&msg);
                    Json(serde_json::json!({
                        "signature_hex": hex::encode(sig.to_bytes()),
                    }))
                }
            }),
        )
        .route(
            "/tsa",
            post(move |body: axum::body::Bytes| {
                let tsa_leaf_der_srv = tsa_leaf_der_srv.clone();
                async move {
                    let pos = body
                        .windows(2)
                        .position(|w| w == [0x04, 0x20])
                        .expect("SHA-256 imprint in TimeStampReq");
                    let imprint: [u8; 32] = body[pos + 2..pos + 34].try_into().unwrap();
                    let gen_time = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let token_der = build_rfc3161_cms_token_from_seed(
                        &imprint,
                        77,
                        gen_time,
                        &tsa_leaf_seed,
                        &[tsa_leaf_der_srv],
                    )
                    .unwrap();
                    (StatusCode::OK, build_rfc3161_cms_resp_der(&token_der))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    // 2. Build authenticated InvariantRetriever with Ed25519-signed snapshot checkpoint.
    let corpus = vec![StoredChunk {
        tenant_id: "tenant-a".into(),
        id: "doc-1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let dense = InMemoryStore {
        chunks: corpus.clone(),
    };
    let retriever = InvariantRetriever::new(dense, corpus, 1.2, 0.75, 60, 8).unwrap();
    let root = retriever.snapshot_root("tenant-a").unwrap();
    let leaf_count = retriever.snapshot_leaf_count("tenant-a").unwrap();

    let snap_signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let snapshot_trust = SnapshotCheckpointTrust::single_key(
        "snap-key-1",
        snap_signing_key.verifying_key().to_bytes(),
    );
    let checkpoint = SignedSnapshotCheckpoint::sign(
        "tenant-a",
        "snapshot-v1",
        root,
        leaf_count,
        now,
        "snap-key-1",
        &snap_signing_key,
    )
    .unwrap();
    let mut checkpoints = BTreeMap::new();
    checkpoints.insert("tenant-a".to_string(), checkpoint);
    let retriever = retriever
        .with_signed_checkpoints(checkpoints, &snapshot_trust)
        .unwrap();

    // 3. Configure synchronous custody journal.
    let policy_digest = Digest32([0xAAu8; 32]);
    let kms_backend =
        Arc::new(HttpKmsBackend::new(format!("http://{addr}/kms/sign"), None).unwrap());
    let signer: Arc<dyn WerSigner> =
        Arc::new(KmsHsmSigner::new("kms-key-1", kms_pk, kms_backend).unwrap());
    let tsa: Arc<dyn TimestampProvider> =
        Arc::new(Rfc3161TsaProvider::new("tsa-1", format!("http://{addr}/tsa"), None).unwrap());
    let trust = CheckpointTrust {
        log_id: [0xBBu8; 32],
        public_key: kms_pk,
        tenant_id: "arkhe-ask".into(),
        stream_id: "citation-proofs".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 1_000_000,
        earliest_issued_at: now - 60,
        latest_issued_at: now + 3600,
        rotated_keys: vec![],
        witness_quorum: None,
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&tsa_root_der)],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    let custody = Arc::new(AskCustodyConfig {
        policy_digest,
        signer,
        tsa_provider: tsa,
        trust: trust.clone(),
        require_production_custody: true,
    });
    let journal = Arc::new(InMemoryCustodyJournal::new(custody));

    let app = router_with_journal_and_snapshot_trust(
        Box::new(retriever),
        Box::new(EchoProvider),
        None,
        journal,
        snapshot_trust.clone(),
    );

    // 4. Send /v1/ask and verify synchronous custody proof + backward-compatible fields.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/ask")
        .header("content-type", "application/json")
        .header("x-tenant-id", "tenant-a")
        .body(Body::from(r#"{"query":"capital of Australia"}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();

    // Backward-compatible legacy parser ignores optional fields.
    let legacy: LegacyAskResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(legacy.answer.contains("Canberra"));
    assert!(!legacy.claims.is_empty());
    assert_eq!(legacy.citation_proof.tenant_id, "tenant-a");

    // Full AskResponse contains verified synchronous custody proof and authenticated snapshot evidence.
    let full: AskResponse = serde_json::from_slice(&body_bytes).unwrap();
    let custody_proof = full
        .custody_proof
        .as_ref()
        .expect("custody_proof must be returned synchronously on /v1/ask");
    assert_eq!(custody_proof.policy_digest_hex, policy_digest.to_hex());
    assert!(matches!(
        custody_proof.checkpoint.timestamp_proof,
        Some(TimestampProof::Rfc3161CmsToken { .. })
    ));
    custody_proof
        .checkpoint
        .verify(&custody_proof.checkpoint.binding(), &trust)
        .expect("returned custody checkpoint must verify offline");

    assert_eq!(full.chunk_evidence.len(), 1);
    full.chunk_evidence[0]
        .verify_with_checkpoint("tenant-a", &snapshot_trust)
        .expect("chunk evidence must verify with authenticated snapshot checkpoint");

    // 5. Stop mock KMS/TSA server: /v1/ask must fail closed with 503 Service Unavailable.
    server.abort();
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/ask")
        .header("content-type", "application/json")
        .header("x-tenant-id", "tenant-a")
        .body(Body::from(r#"{"query":"capital of Australia"}"#))
        .unwrap();
    let resp2 = app.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn pipeline_rejects_missing_or_forged_snapshot_checkpoints() {
    let corpus = vec![StoredChunk {
        tenant_id: "tenant-a".into(),
        id: "doc-1".into(),
        text: "Canberra is the capital of Australia.".into(),
    }];
    let unauthenticated_retriever = InvariantRetriever::new(
        InMemoryStore {
            chunks: corpus.clone(),
        },
        corpus.clone(),
        1.2,
        0.75,
        60,
        8,
    )
    .unwrap();
    let root = unauthenticated_retriever.snapshot_root("tenant-a").unwrap();
    let leaf_count = unauthenticated_retriever
        .snapshot_leaf_count("tenant-a")
        .unwrap();

    let snap_signing_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let wrong_signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let snapshot_trust = SnapshotCheckpointTrust::single_key(
        "snap-key-1",
        snap_signing_key.verifying_key().to_bytes(),
    );

    // 1. Pipeline with pinned trust rejects unauthenticated retriever (missing checkpoint).
    let pipeline = AskPipeline::new(unauthenticated_retriever, EchoProvider)
        .with_snapshot_trust(snapshot_trust.clone());
    let err = pipeline
        .ask("tenant-a", "capital of Australia")
        .await
        .expect_err("must reject unauthenticated MMR root when snapshot trust is configured");
    assert!(matches!(err, AskError::Store(_)));

    // 2. Retriever rejects forged snapshot checkpoint signed by wrong key.
    let forged = SignedSnapshotCheckpoint::sign(
        "tenant-a",
        "snapshot-forged",
        root,
        leaf_count,
        1_700_000_000,
        "snap-key-1",
        &wrong_signing_key,
    )
    .unwrap();
    let mut forged_map = BTreeMap::new();
    forged_map.insert("tenant-a".to_string(), forged);
    let retriever2 = InvariantRetriever::new(
        InMemoryStore {
            chunks: corpus.clone(),
        },
        corpus,
        1.2,
        0.75,
        60,
        8,
    )
    .unwrap();
    assert!(retriever2
        .with_signed_checkpoints(forged_map, &snapshot_trust)
        .is_err());
}
