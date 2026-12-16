//! Testes de integração de imposição de idioma HTTP (`pt-BR` por padrão) no `arkhe-ask`.

use arkhe_ask::pipeline::{GeneratedAnswer, InMemoryChunkStore, LlmProvider, StoredChunk};
use arkhe_ask::router;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

struct DummyLlm;
#[async_trait]
impl LlmProvider for DummyLlm {
    async fn generate(
        &self,
        _query: &str,
        _chunks: &[StoredChunk],
    ) -> Result<GeneratedAnswer, String> {
        Ok(GeneratedAnswer {
            answer: String::new(),
            claims: vec![],
        })
    }
}

#[tokio::test]
async fn ask_enforces_pt_br_default_negotiates_en_us_and_preserves_metrics_2xx() {
    let app = router(Box::new(InMemoryChunkStore::default()), Box::new(DummyLlm));

    // 1. 400 consulta vazia sem Accept-Language -> pt-BR + Vary: Accept-Language.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "tenant-a")
                .body(Body::from(r#"{"query":"   "}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    assert!(resp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("Accept-Language"));
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "empty_query");
    assert_eq!(json["message"], "A consulta não pode estar vazia.");

    // 2. 400 consulta vazia com Accept-Language: en-US -> en-US.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT_LANGUAGE, "en-US")
                .header("x-tenant-id", "tenant-a")
                .body(Body::from(r#"{"query":""}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["message"], "Query must not be empty.");

    // 3. Rejeição do extrator JSON do Axum — falha se LanguageEnforcementLayer for removido.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ask")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "tenant-a")
                .body(Body::from("{invalid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("pt-BR")
    );
    assert!(resp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("Accept-Language"));

    // 4. 200 /metrics preserva Content-Type do Prometheus intacto.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(arkhe_observability::PROMETHEUS_CONTENT_TYPE)
    );
}
