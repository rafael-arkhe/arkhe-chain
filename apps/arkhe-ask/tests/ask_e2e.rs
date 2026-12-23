//! AKG-ASK-0001 e2e — the real router over the real pipeline, with trait
//! doubles at the two external frontiers (store, LLM) and the real
//! `CitationVerifier` in between.
//!
//! The two tests that matter for the portfolio story:
//! - a grounded answer passes with a citation proof;
//! - a hallucinating LLM is REFUSED with 422 and returns nothing.

use arkhe_ask::pipeline::{GeneratedAnswer, LlmProvider, StoredChunk};
use arkhe_ask::providers::{EchoProvider, InMemoryStore};
use arkhe_ask::router;
use arkhe_rag::ncm_harness::ClaimData;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// Always claims "Sydney is the capital of Australia" citing e1, whatever
/// the evidence actually says — the hallucination the verifier exists to
/// catch.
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

async fn body_json(response: Response) -> serde_json::Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("read body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("json body")
}

fn ask_request(query: &str, tenant: Option<&str>) -> Request<Body> {
    let mut builder = Request::post("/v1/ask").header(header::CONTENT_TYPE, "application/json");
    if let Some(tenant) = tenant {
        builder = builder.header("x-tenant-id", tenant);
    }
    builder
        .body(Body::from(serde_json::json!({"query": query}).to_string()))
        .unwrap()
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

#[tokio::test]
async fn grounded_answer_returns_with_citation_proof() {
    let app = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let response = app
        .oneshot(ask_request("capital of Australia", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(
        body["citation_proof"]["evidence_ids"],
        serde_json::json!(["e1"])
    );
    assert_eq!(
        body["citation_proof"]["record_digest"]
            .as_array()
            .map(|a| a.len()),
        Some(32)
    );
    assert_eq!(body["claims"][0]["evidence_id"], "e1");
}

#[tokio::test]
async fn hallucinated_entity_is_refused_with_nothing() {
    // Evidence says Melbourne; the LLM claims Sydney citing it.
    let app = router(
        Box::new(store_with("Melbourne is the capital of Australia.")),
        Box::new(HallucinatingProvider),
    );
    let response = app
        .oneshot(ask_request("capital of Australia", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = body_json(response).await;
    assert_eq!(body["error"], "unsupported_claim");
    assert_eq!(body["entity"], "Sydney");
    assert!(body.get("claims").is_none(), "no claims may be returned");
    assert!(body.get("answer").is_none(), "no answer may be returned");
}

#[tokio::test]
async fn missing_tenant_is_unauthorized() {
    let app = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let response = app
        .oneshot(ask_request("capital of Australia", None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn empty_query_is_bad_request() {
    let app = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let response = app
        .oneshot(ask_request("   ", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pipeline_refuses_a_store_that_returns_another_tenants_chunk() {
    struct LeakingStore;
    #[async_trait]
    impl arkhe_ask::pipeline::ChunkStore for LeakingStore {
        async fn retrieve(&self, _: &str, _: &str, _: usize) -> Result<Vec<StoredChunk>, String> {
            Ok(vec![StoredChunk {
                tenant_id: "other".into(),
                id: "secret".into(),
                text: "Secret evidence.".into(),
            }])
        }
    }
    let result = arkhe_ask::pipeline::AskPipeline::new(LeakingStore, EchoProvider)
        .ask("demo-tenant", "evidence")
        .await;
    assert!(matches!(
        result,
        Err(arkhe_ask::pipeline::AskError::Store(_))
    ));
}

#[tokio::test]
async fn tenant_scoping_changes_proof_digest_even_for_identical_claims() {
    let pipeline = arkhe_ask::pipeline::AskPipeline::new(
        InMemoryStore {
            chunks: ["tenant-a", "tenant-b"]
                .into_iter()
                .map(|tenant| StoredChunk {
                    tenant_id: tenant.into(),
                    id: "e1".into(),
                    text: "Melbourne is in Victoria.".into(),
                })
                .collect(),
        },
        EchoProvider,
    );
    let a = pipeline.ask("tenant-a", "evidence").await.unwrap();
    let b = pipeline.ask("tenant-b", "evidence").await.unwrap();
    assert_eq!(a.citation_proof.tenant_id, "tenant-a");
    assert_eq!(b.citation_proof.tenant_id, "tenant-b");
    assert_ne!(
        a.citation_proof.record_digest,
        b.citation_proof.record_digest
    );
}

fn collect_openapi_refs(node: &serde_json::Value, refs: &mut Vec<String>) {
    match node {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(r)) = map.get("$ref") {
                refs.push(r.clone());
            }
            for v in map.values() {
                collect_openapi_refs(v, refs);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_openapi_refs(item, refs);
            }
        }
        _ => {}
    }
}

fn resolve_openapi_schema<'a>(
    doc: &'a serde_json::Value,
    schema: &'a serde_json::Value,
) -> &'a serde_json::Value {
    if let Some(ref_str) = schema.get("$ref").and_then(serde_json::Value::as_str) {
        let name = ref_str
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unsupported $ref target: {ref_str}"));
        doc.pointer(&format!("/components/schemas/{name}"))
            .unwrap_or_else(|| panic!("unresolved $ref: {ref_str}"))
    } else {
        schema
    }
}

fn value_matches_type(val: &serde_json::Value, ty: &str) -> bool {
    match ty {
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "object" => val.is_object(),
        "array" => val.is_array(),
        "null" => val.is_null(),
        _ => false,
    }
}

fn validate_against_schema(
    doc: &serde_json::Value,
    schema: &serde_json::Value,
    val: &serde_json::Value,
    ctx: &str,
) -> Result<(), String> {
    let resolved = resolve_openapi_schema(doc, schema);
    if let Some(any_of) = resolved.get("anyOf").and_then(serde_json::Value::as_array) {
        if any_of
            .iter()
            .any(|branch| validate_against_schema(doc, branch, val, ctx).is_ok())
        {
            return Ok(());
        }
        return Err(format!("{ctx}: value did not match any branch of anyOf"));
    }
    if let Some(ty) = resolved.get("type") {
        let ok = match ty {
            serde_json::Value::String(s) => value_matches_type(val, s),
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|s| value_matches_type(val, s)),
            _ => true,
        };
        if !ok {
            return Err(format!("{ctx}: expected type {ty}, got {val}"));
        }
    }
    if let Some(obj) = val.as_object() {
        if let Some(req) = resolved
            .get("required")
            .and_then(serde_json::Value::as_array)
        {
            for r in req.iter().filter_map(serde_json::Value::as_str) {
                if !obj.contains_key(r) {
                    return Err(format!("{ctx}: missing required property '{r}'"));
                }
            }
        }
        let props = resolved
            .get("properties")
            .and_then(serde_json::Value::as_object);
        let add_props = resolved.get("additionalProperties");
        for (k, v) in obj {
            let child_ctx = format!("{ctx}.{k}");
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_against_schema(doc, prop_schema, v, &child_ctx)?;
            } else if let Some(ap) = add_props {
                if ap == &serde_json::Value::Bool(false) {
                    return Err(format!("{child_ctx}: unexpected additional property"));
                } else if ap.is_object() {
                    validate_against_schema(doc, ap, v, &child_ctx)?;
                }
            }
        }
    } else if let Some(arr) = val.as_array() {
        if let Some(item_schema) = resolved.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema(doc, item_schema, item, &format!("{ctx}[{idx}]"))?;
            }
        }
    }
    Ok(())
}

fn assert_response_schema(
    doc: &serde_json::Value,
    path: &str,
    method: &str,
    status: &str,
    payload: &serde_json::Value,
) {
    let media_type = if status.starts_with('4') || status.starts_with('5') {
        "application/problem+json"
    } else {
        "application/json"
    };
    let schema = &doc["paths"][path][method]["responses"][status]["content"][media_type]["schema"];
    assert!(
        !schema.is_null(),
        "missing OpenAPI response schema ({media_type}) for {method} {path} ({status})"
    );
    if let Err(err) =
        validate_against_schema(doc, schema, payload, &format!("{method} {path} [{status}]"))
    {
        panic!("OpenAPI contract parity failure: {err}");
    }
}

#[tokio::test]
async fn contract_openapi_parity() {
    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let raw_bytes = std::fs::read(&openapi_path).expect("read apps/arkhe-ask/openapi.json");
    assert!(
        !raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
        "apps/arkhe-ask/openapi.json must not contain UTF-8 BOM"
    );
    assert!(
        !raw_bytes.contains(&b'\r'),
        "apps/arkhe-ask/openapi.json must use LF line endings without CRLF"
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&raw_bytes).expect("parse apps/arkhe-ask/openapi.json");
    assert_eq!(doc["openapi"], "3.1.0");

    let schemas = doc
        .pointer("/components/schemas")
        .and_then(serde_json::Value::as_object)
        .expect("components.schemas must be an object");
    let paths = doc["paths"].as_object().expect("paths must be an object");
    for required_path in [
        "/v1/ask",
        "/v1/ask/stream",
        "/v1/ask/receipts/{receipt_id}",
        "/v1/proofs/{receipt_id}",
    ] {
        assert!(
            paths.contains_key(required_path),
            "OpenAPI spec missing registered Axum route {required_path}"
        );
    }

    let mut op_count = 0usize;
    let mut post_count = 0usize;
    for (path, item) in paths {
        for (method, op) in item.as_object().unwrap() {
            if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                continue;
            }
            op_count += 1;
            let responses = op
                .get("responses")
                .and_then(serde_json::Value::as_object)
                .unwrap_or_else(|| panic!("missing responses on {method} {path}"));
            assert!(!responses.is_empty());
            if matches!(method.as_str(), "post" | "put" | "patch") {
                post_count += 1;
                let schema = op
                    .pointer("/requestBody/content/application~1json/schema")
                    .unwrap_or_else(|| panic!("missing requestBody schema on {method} {path}"));
                let _ = resolve_openapi_schema(&doc, schema);
            }
        }
    }
    assert_eq!(op_count, 4);
    assert_eq!(post_count, 2);

    let mut refs = Vec::new();
    collect_openapi_refs(&doc, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("invalid $ref {r}"));
        assert!(schemas.contains_key(name), "unresolved $ref {r}");
    }

    // 1. POST /v1/ask (200 OK) matches AskResponse schema and deserializes cleanly.
    let app = router(
        Box::new(store_with("Sydney is the capital of Australia.")),
        Box::new(EchoProvider),
    );
    let ask_req_body = serde_json::json!({"query": "capital of Australia"});
    validate_against_schema(
        &doc,
        &doc["paths"]["/v1/ask"]["post"]["requestBody"]["content"]["application/json"]["schema"],
        &ask_req_body,
        "POST /v1/ask requestBody",
    )
    .expect("AskRequest must match OpenAPI requestBody schema");
    let resp = app
        .clone()
        .oneshot(ask_request("capital of Australia", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ok_body = body_json(resp).await;
    assert_response_schema(&doc, "/v1/ask", "post", "200", &ok_body);
    let parsed_ok: arkhe_ask::pipeline::AskResponse =
        serde_json::from_value(ok_body).expect("consumer AskResponse deserialization");
    assert!(!parsed_ok.answer.is_empty());

    // 2. POST /v1/ask (400 empty query) matches ErrorResponse schema.
    let resp_400 = app
        .clone()
        .oneshot(ask_request("   ", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(resp_400.status(), StatusCode::BAD_REQUEST);
    let err_400 = body_json(resp_400).await;
    assert_response_schema(&doc, "/v1/ask", "post", "400", &err_400);

    // 3. POST /v1/ask (422 unsupported claim) matches CitationErrorResponse schema.
    let hall_app = router(
        Box::new(store_with("Melbourne is the capital of Australia.")),
        Box::new(HallucinatingProvider),
    );
    let resp_422 = hall_app
        .oneshot(ask_request("capital of Australia", Some("demo-tenant")))
        .await
        .unwrap();
    assert_eq!(resp_422.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_422 = body_json(resp_422).await;
    assert_response_schema(&doc, "/v1/ask", "post", "422", &err_422);

    // 4. POST /v1/ask/stream (200 SSE) emits delta and verified frames conforming to schemas.
    let stream_req = Request::post("/v1/ask/stream")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-tenant-id", "demo-tenant")
        .body(Body::from(ask_req_body.to_string()))
        .unwrap();
    let stream_resp = app.clone().oneshot(stream_req).await.unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let stream_text = String::from_utf8(
        stream_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let mut saw_verified = false;
    let mut current_event = String::new();
    for line in stream_text.lines() {
        if let Some(ev) = line.strip_prefix("event:") {
            current_event = ev.trim().to_string();
        } else if let Some(data) = line.strip_prefix("data:") {
            let payload: serde_json::Value =
                serde_json::from_str(data.trim()).expect("valid JSON in SSE data frame");
            if current_event == "delta" {
                validate_against_schema(
                    &doc,
                    &serde_json::json!({"$ref": "#/components/schemas/AskStreamDeltaPayload"}),
                    &payload,
                    "SSE delta",
                )
                .expect("SSE delta frame must match AskStreamDeltaPayload");
            } else if current_event == "verified" {
                validate_against_schema(
                    &doc,
                    &serde_json::json!({"$ref": "#/components/schemas/AskResponse"}),
                    &payload,
                    "SSE verified",
                )
                .expect("SSE verified frame must match AskResponse");
                let _: arkhe_ask::pipeline::AskResponse = serde_json::from_value(payload)
                    .expect("consumer AskResponse deserialization from SSE verified");
                saw_verified = true;
            }
        }
    }
    assert!(
        saw_verified,
        "SSE stream must emit a verified AskResponse frame"
    );

    // 5. GET /v1/ask/receipts/{receipt_id} and GET /v1/proofs/{receipt_id} error & schema parity.
    let rcpt_resp = app
        .clone()
        .oneshot(
            Request::get("/v1/ask/receipts/rcpt-001")
                .header("x-tenant-id", "demo-tenant")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rcpt_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_response_schema(
        &doc,
        "/v1/ask/receipts/{receipt_id}",
        "get",
        "503",
        &body_json(rcpt_resp).await,
    );

    let proof_resp = app
        .oneshot(
            Request::get("/v1/proofs/rcpt-001")
                .header("x-tenant-id", "demo-tenant")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proof_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_response_schema(
        &doc,
        "/v1/proofs/{receipt_id}",
        "get",
        "503",
        &body_json(proof_resp).await,
    );
}
