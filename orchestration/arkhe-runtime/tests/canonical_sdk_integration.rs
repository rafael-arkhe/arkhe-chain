//! Testes de integração validando `CanonicalPipelineClient` (usado pelos binários em `src/bin/`)
//! e `ArkheRuntimeClient` contra os contratos canônicos de `arkhe-runtime`.

use arkhe_core::evidence::EvidenceEnvelope;
use arkhe_runtime::canonical_submission::{
    CanonicalPipelineClient, CanonicalRuntimeSubmissionConfig,
};
use arkhe_runtime_client::{ArkheRuntimeClient, ProposedWork};
use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

#[tokio::test]
async fn canonical_pipeline_client_submits_protected_actions_with_bearer_auth() {
    let app = Router::new()
        .route(
            "/v1/work",
            post(
                |headers: HeaderMap, Json(work): Json<ProposedWork>| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    assert_eq!(auth, "Bearer segredo-canonico");
                    assert_eq!(work.intent.requested_by, "arkhe-capability-broker");
                    let intent_hex = work.intent.digest().to_hex();
                    let worker_hex = work
                        .worker_record
                        .as_ref()
                        .map(|w| w.output_digest.to_hex())
                        .unwrap_or_else(|| "11".repeat(32));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": "aa".repeat(32),
                            "intent_digest": intent_hex,
                            "worker_digest": worker_hex,
                            "formal_verdict": "OK",
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/evidence/{digest}",
            get(|Path(digest): Path<String>| async move {
                let payload_digest = arkhe_core::Digest32::from_hex(&digest)
                    .unwrap_or(arkhe_core::Digest32([0xaa; 32]));
                let envelope = EvidenceEnvelope {
                    record_hash: payload_digest,
                    kind: "ExecutionReceipt".into(),
                    subject: payload_digest,
                    payload_digest,
                    policy_digest: Some(arkhe_core::Digest32([0x11; 32])),
                    causal_parents: Vec::new(),
                };
                (StatusCode::OK, Json(envelope))
            }),
        )
        .route(
            "/v1/objects/{kind}/{digest}",
            get(|Path((kind, digest)): Path<(String, String)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "kind": kind,
                        "digest": digest,
                        "verified": true
                    })),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(
        Some(format!("http://{addr}")),
        Some("segredo-canonico".into()),
        "arkhe-capability-broker",
    )
    .expect("configuração canônica válida");
    let pipeline_client: CanonicalPipelineClient = cfg.build_client().unwrap();

    let resp = pipeline_client
        .submit_protected_action(
            "payment",
            "liquidar pagamento AP2 verificado",
            Some("policy:ap2-v1"),
        )
        .await
        .expect("submissão canônica deve ter sucesso");
    assert_eq!(resp.record_hash, "aa".repeat(32));
    assert_eq!(resp.formal_verdict.as_deref(), Some("OK"));

    let sdk =
        ArkheRuntimeClient::new(format!("http://{addr}"), Some("segredo-canonico".into())).unwrap();
    let evidence = sdk
        .get_evidence(&resp.record_hash)
        .await
        .expect("GET /v1/evidence/{digest} deve retornar EvidenceEnvelope");
    assert_eq!(evidence.record_hash.to_hex(), resp.record_hash);

    let raw_obj = sdk
        .get_object("receipt", &resp.record_hash)
        .await
        .expect("GET /v1/objects/{kind}/{digest} deve retornar payload");
    let obj: Value = serde_json::from_slice(&raw_obj).unwrap();
    assert_eq!(obj["kind"], "receipt");
    assert_eq!(obj["digest"], resp.record_hash);

    server.abort();
}
