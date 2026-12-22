//! Contrato consumidor RFC 9457 (`application/problem+json`) para `arkhe-ask`.
//!
//! Falha imediatamente se a padronização de `ProblemDetails` ou a sanitização
//! de erros internos (`AskError::Store`, `AskError::Llm`) for removida.

use arkhe_ask::pipeline::{ChunkStore, GeneratedAnswer, LlmProvider, StoredChunk};
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_ask::router;
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

struct FailingStore;

#[async_trait]
impl ChunkStore for FailingStore {
    async fn retrieve(
        &self,
        _tenant_id: &str,
        _query: &str,
        _k: usize,
    ) -> Result<Vec<StoredChunk>, String> {
        Err(
            "sqlx::Error(Database): relation secret_chunks_table password=supersecret_db_pass"
                .into(),
        )
    }
}

struct FailingLlm;

#[async_trait]
impl LlmProvider for FailingLlm {
    async fn answer(
        &self,
        _query: &str,
        _chunks: &[StoredChunk],
    ) -> Result<GeneratedAnswer, String> {
        Err("upstream stack trace: api_key=sk-secret-llm-999 at line 42".into())
    }
}

struct HallucinatingProvider;

#[async_trait]
impl LlmProvider for HallucinatingProvider {
    async fn answer(
        &self,
        _query: &str,
        _chunks: &[StoredChunk],
    ) -> Result<GeneratedAnswer, String> {
        Ok(GeneratedAnswer {
            answer: "Sydney is the capital of Australia.".into(),
            claims: vec![ClaimData {
                text: "Sydney is the capital of Australia".into(),
                evidence_id: "e1".into(),
            }],
        })
    }
}

fn store_with(chunk_text: &str) -> InMemoryStore {
    InMemoryStore {
        chunks: vec![StoredChunk {
            tenant_id: "demo-tenant".into(),
            id: "e1".into(),
            text: chunk_text.into(),
        }],
    }
}

fn ask_request(query: &str) -> Request<Body> {
    Request::post("/v1/ask")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-tenant-id", "demo-tenant")
        .body(Body::from(
            serde_json::json!({ "query": query }).to_string(),
        ))
        .unwrap()
}

fn assert_rfc9457_problem(
    content_type: Option<&str>,
    body: &Value,
    expected_status: StatusCode,
    expected_code: &str,
) {
    let ct = content_type.expect("resposta de erro deve incluir cabeçalho Content-Type");
    assert!(
        ct.to_ascii_lowercase()
            .starts_with("application/problem+json"),
        "esperado Content-Type application/problem+json, obtido: {ct}"
    );
    assert!(
        body["type"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.type ausente ou vazio: {body}"
    );
    assert!(
        body["title"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.title ausente ou vazio: {body}"
    );
    assert_eq!(
        body["status"].as_u64(),
        Some(expected_status.as_u16() as u64),
        "ProblemDetails.status divergente: {body}"
    );
    assert!(
        body["detail"].as_str().is_some_and(|s| !s.is_empty()),
        "ProblemDetails.detail ausente ou vazio: {body}"
    );
    assert_eq!(
        body["code"].as_str(),
        Some(expected_code),
        "ProblemDetails.code divergente: {body}"
    );
}

#[tokio::test]
async fn ask_errors_return_rfc9457_problem_details_without_internal_leak() {
    // 0. Contrato OpenAPI 3.1 declara application/problem+json e ProblemDetails em todos os erros.
    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let doc: Value = serde_json::from_slice(&std::fs::read(&openapi_path).unwrap()).unwrap();
    let problem_schema = &doc["components"]["schemas"]["ProblemDetails"];
    assert!(
        problem_schema.is_object(),
        "apps/arkhe-ask/openapi.json deve declarar components.schemas.ProblemDetails"
    );
    assert!(
        doc["components"]["schemas"].get("ErrorResponse").is_none(),
        "schema legado ErrorResponse deve ser removido de apps/arkhe-ask/openapi.json"
    );
    for status in ["400", "401", "422", "502", "503"] {
        assert_eq!(
            doc["paths"]["/v1/ask"]["post"]["responses"][status]["content"]
                ["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ProblemDetails",
            "POST /v1/ask ({status}) deve usar application/problem+json -> ProblemDetails"
        );
    }

    // 1. 400 Bad Request (query vazia) -> RFC 9457 ProblemDetails
    let app_ok = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let resp_400 = app_ok.oneshot(ask_request("   ")).await.unwrap();
    assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);
    let ct_400 = resp_400
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes_400 = resp_400.into_body().collect().await.unwrap().to_bytes();
    let body_400: Value = serde_json::from_slice(&bytes_400).unwrap();
    assert_rfc9457_problem(
        ct_400.as_deref(),
        &body_400,
        StatusCode::BAD_REQUEST,
        "empty_query",
    );

    // 2. 502 Bad Gateway (AskError::Store) -> RFC 9457 sem vazamento SQL/credenciais
    let app_store_err = router(Box::new(FailingStore), Box::new(EchoProvider));
    let resp_store = app_store_err
        .oneshot(ask_request("capital of Australia"))
        .await
        .unwrap();
    assert_eq!(resp_store.status(), StatusCode::BAD_GATEWAY);
    let ct_store = resp_store
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes_store = resp_store.into_body().collect().await.unwrap().to_bytes();
    let raw_store = String::from_utf8_lossy(&bytes_store);
    let body_store: Value = serde_json::from_slice(&bytes_store).unwrap();
    assert_rfc9457_problem(
        ct_store.as_deref(),
        &body_store,
        StatusCode::BAD_GATEWAY,
        "store",
    );
    assert!(
        !raw_store.contains("secret_chunks_table")
            && !raw_store.contains("supersecret_db_pass")
            && !raw_store.contains("sqlx"),
        "AskError::Store não pode vazar detalhes internos de banco: {raw_store}"
    );

    // 3. 502 Bad Gateway (AskError::Llm) -> RFC 9457 sem vazamento de stack trace/API key
    let app_llm_err = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(FailingLlm),
    );
    let resp_llm = app_llm_err
        .oneshot(ask_request("capital of Australia"))
        .await
        .unwrap();
    assert_eq!(resp_llm.status(), StatusCode::BAD_GATEWAY);
    let ct_llm = resp_llm
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes_llm = resp_llm.into_body().collect().await.unwrap().to_bytes();
    let raw_llm = String::from_utf8_lossy(&bytes_llm);
    let body_llm: Value = serde_json::from_slice(&bytes_llm).unwrap();
    assert_rfc9457_problem(ct_llm.as_deref(), &body_llm, StatusCode::BAD_GATEWAY, "llm");
    assert!(
        !raw_llm.contains("sk-secret-llm-999") && !raw_llm.contains("stack trace"),
        "AskError::Llm não pode vazar detalhes internos do provedor: {raw_llm}"
    );

    // 4. 422 Unprocessable Entity (AskError::UnsupportedClaim) -> RFC 9457 ProblemDetails
    let app_hall = router(
        Box::new(store_with("Melbourne is the capital of Australia.")),
        Box::new(HallucinatingProvider),
    );
    let resp_422 = app_hall
        .oneshot(ask_request("capital of Australia"))
        .await
        .unwrap();
    assert_eq!(resp_422.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let ct_422 = resp_422
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes_422 = resp_422.into_body().collect().await.unwrap().to_bytes();
    let body_422: Value = serde_json::from_slice(&bytes_422).unwrap();
    assert_rfc9457_problem(
        ct_422.as_deref(),
        &body_422,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_claim",
    );
}
