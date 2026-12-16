//! Testes de integração de imposição de idioma HTTP (`pt-BR` por padrão) no `arkhe-custody`.

use arkhe_custody::revocation::{RevocationCollateral, RevocationFetcher};
use arkhe_custody::service::{
    build_router, CustodyAppState, CustodyService, KmsCheckpointSigner, TsaClient,
};
use arkhe_custody::store::InMemoryCustodyStore;
use arkhe_custody::CustodyError;
use arkhe_verify_core::snapshot_checkpoint::SnapshotCheckpointTrust;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

struct DummySigner;
#[async_trait]
impl KmsCheckpointSigner for DummySigner {
    async fn sign_commitment(&self, _digest: &[u8; 32]) -> Result<(String, String), CustodyError> {
        Ok(("dummy".into(), String::new()))
    }
}

struct DummyTsa;
#[async_trait]
impl TsaClient for DummyTsa {
    async fn timestamp_digest(&self, _digest: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
        Ok(vec![])
    }
}

struct DummyRevocation;
#[async_trait]
impl RevocationFetcher for DummyRevocation {
    async fn fetch_for_cms_token(
        &self,
        _cms_token_der: &[u8],
    ) -> Result<RevocationCollateral, CustodyError> {
        Ok(RevocationCollateral::default())
    }
}

fn test_router() -> axum::Router {
    let store = Arc::new(InMemoryCustodyStore::default());
    let service = Arc::new(CustodyService::new(
        store,
        SnapshotCheckpointTrust::single_key("default", [0x11u8; 32]),
        Arc::new(DummySigner),
        Arc::new(DummyTsa),
        vec![],
        Arc::new(DummyRevocation),
        None,
        None,
    ));
    build_router(Arc::new(CustodyAppState {
        service,
        bearer_token: "secret-token".into(),
    }))
}

#[tokio::test]
async fn custody_enforces_pt_br_default_negotiates_en_us_and_covers_extractor_errors() {
    let app = test_router();

    // 1. 401 sem Accept-Language -> pt-BR + Vary: Accept-Language.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/custody/proofs/r-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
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
    assert_eq!(json["code"], "UNAUTHORIZED");
    assert_eq!(json["message"], "Não autorizado.");

    // 2. 401 com Accept-Language: en-US -> en-US.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/custody/proofs/r-1")
                .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["message"], "Unauthorized.");

    // 3. Erro de extrator JSON do Axum (400/415) — falha se LanguageEnforcementLayer for removido.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/custody/commit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{malformed"))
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

    // 4. 400 cabeçalho x-tenant-id ausente autenticado -> pt-BR.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/custody/proofs/r-1")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::empty())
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
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "MISSING_TENANT_HEADER");

    // 5. 200 /healthz preserva resposta JSON sem alterar Content-Type.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with("application/json"));
}
