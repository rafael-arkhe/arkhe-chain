//! Testes de integração de imposição de idioma HTTP (`pt-BR` por padrão) no `arkhe-provenance-mcp`.

use arkhe_provenance_mcp::{router_with, AppState};
use reqwest::header;
use tokio::net::TcpListener;

#[tokio::test]
async fn provenance_mcp_enforces_pt_br_default_negotiates_en_us_and_preserves_2xx() {
    let app = router_with(AppState::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();

    // 1. 404 em rota desconhecida — falha se LanguageEnforcementLayer for removido.
    let resp = client
        .get(format!("http://{addr}/v1/nao-existe"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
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
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"], "not_found");

    // 2. Rejeição de JSON malformado no /v1/verify com Accept-Language: en-US.
    let resp = client
        .post(format!("http://{addr}/v1/verify"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT_LANGUAGE, "en-US")
        .body("{malformed-json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en-US")
    );
    assert!(resp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("Accept-Language"));

    // 3. 200 /health preserva Content-Type JSON sem alterar resposta.
    let resp = client
        .get(format!("http://{addr}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .starts_with("application/json"));

    // 4. 200 /metrics preserva Content-Type do Prometheus intacto.
    let resp = client
        .get(format!("http://{addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(arkhe_observability::PROMETHEUS_CONTENT_TYPE)
    );

    server.abort();
}
