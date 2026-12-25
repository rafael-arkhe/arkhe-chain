//! HTTP l10n contract tests for `arkhe-runtime` routes.
//!
//! Verifies that HTTP error responses across `arkhe-runtime` emit:
//! - RFC 9457 `application/problem+json` envelope (`type`, `title`, `status`, `detail`, `code`)
//! - backward-compatible extensions `{ "error", "message" }` with `error == message == detail`
//! - `Content-Language: pt-BR` by default (when `Accept-Language` is absent)
//! - `Content-Language: en-US` when `Accept-Language: en-US` is negotiated
//! - `Vary: Accept-Language` on every error response

use arkhe_core::{work::WorkIntentType, worker::WorkerExecutionRecord, Digest32};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_runtime::{
    http_error::PROBLEM_JSON_CONTENT_TYPE,
    run_report::{self, RunEndpoint, VerifiedWorkerCommitter},
    task_admission::{self, TaskEndpoint},
};
use arkhe_wormgraph::WormGraph;
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc};
use tower::ServiceExt;

const TOKEN: &str = "synthetic-token-synthetic-token-0";

struct NoopStore;

impl VerifiedWorkerCommitter for NoopStore {
    fn commit_verified_worker<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _record: &'life1 WorkerExecutionRecord,
    ) -> Pin<Box<dyn Future<Output = Result<Digest32, String>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(Digest32::ZERO) })
    }
}

async fn send(
    app: axum::Router,
    uri: &str,
    auth: Option<&str>,
    accept_language: Option<&str>,
    body: &str,
) -> (
    StatusCode,
    Option<String>,
    Option<String>,
    Option<String>,
    Value,
) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        builder = builder.header(header::AUTHORIZATION, a);
    }
    if let Some(lang) = accept_language {
        builder = builder.header(header::ACCEPT_LANGUAGE, lang);
    }
    let req = builder.body(Body::from(body.to_owned())).unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let content_language = resp
        .headers()
        .get(header::CONTENT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let vary = resp
        .headers()
        .get(header::VARY)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let bytes = to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).expect("structured JSON error body");
    (status, content_type, content_language, vary, json)
}

#[tokio::test]
async fn run_report_errors_default_to_pt_br_and_negotiate_en_us() {
    let app = run_report::router(Arc::new(RunEndpoint {
        store: Arc::new(NoopStore),
        token: TOKEN.into(),
        actor: "ops".into(),
    }));

    let valid_run_body = serde_json::json!({
        "module_id": "billing-cron",
        "module_version": "a1b2c3d",
        "execution_id": "billing-cron:2026-10-30T10:00Z"
    })
    .to_string();

    // 1. Default (no Accept-Language) -> pt-BR
    let (st_pt, ct_pt, lang_pt, vary_pt, body_pt) =
        send(app.clone(), "/v1/runs", None, None, &valid_run_body).await;
    assert_eq!(st_pt, StatusCode::UNAUTHORIZED);
    assert_eq!(ct_pt.as_deref(), Some(PROBLEM_JSON_CONTENT_TYPE));
    assert_eq!(lang_pt.as_deref(), Some("pt-BR"));
    assert_eq!(vary_pt.as_deref(), Some("Accept-Language"));
    assert_eq!(body_pt["type"], "urn:arkhe:problem:auth-required");
    assert_eq!(body_pt["title"], "Unauthorized");
    assert_eq!(body_pt["status"], 401);
    assert_eq!(body_pt["code"], "AUTH_REQUIRED");
    assert_eq!(body_pt["detail"], body_pt["message"]);
    assert_eq!(body_pt["error"], body_pt["message"]);
    assert!(
        body_pt["message"]
            .as_str()
            .unwrap()
            .contains("Autenticação"),
        "expected pt-BR message, got: {body_pt}"
    );

    // 2. Accept-Language: en-US -> en-US
    let (st_en, ct_en, lang_en, vary_en, body_en) = send(
        app,
        "/v1/runs",
        None,
        Some("en-US,en;q=0.9"),
        &valid_run_body,
    )
    .await;
    assert_eq!(st_en, StatusCode::UNAUTHORIZED);
    assert_eq!(ct_en.as_deref(), Some(PROBLEM_JSON_CONTENT_TYPE));
    assert_eq!(lang_en.as_deref(), Some("en-US"));
    assert_eq!(vary_en.as_deref(), Some("Accept-Language"));
    assert_eq!(body_en["type"], "urn:arkhe:problem:auth-required");
    assert_eq!(body_en["title"], "Unauthorized");
    assert_eq!(body_en["status"], 401);
    assert_eq!(body_en["code"], "AUTH_REQUIRED");
    assert_eq!(body_en["detail"], body_en["message"]);
    assert_eq!(body_en["error"], body_en["message"]);
    assert!(
        body_en["message"]
            .as_str()
            .unwrap()
            .contains("Authentication"),
        "expected en-US message, got: {body_en}"
    );
}

#[tokio::test]
async fn task_admission_errors_negotiate_accept_language_and_emit_headers() {
    let store = Arc::new(WormGraph::new());
    let app = task_admission::router(Arc::new(TaskEndpoint {
        store,
        token: TOKEN.into(),
        actor: "ops".into(),
        registry: Registry::new().with(Box::new(NoDirectIdentifier)),
        profile: InvariantProfile {
            policy_id: "test-profile".into(),
            version: 1,
            allowed: vec![(
                WorkIntentType::Publish,
                "invariant.no-direct-identifier".into(),
            )],
        },
        capability_gate: arkhe_kernel::CapabilityGate {
            capabilities: Vec::new(),
        },
        capability_checker: None,
    }));

    let bad_target_body = serde_json::json!({
        "intent_type": "Publish",
        "target": "abcd",
        "invariant_id": "invariant.no-direct-identifier",
        "request_key": "req-1",
        "claimed_created_at": 1_700_000_000,
        "module_id": "m1",
        "module_version": "1.0.0",
        "execution_id": "m1:1",
        "output": "deadbeef"
    })
    .to_string();

    let auth = format!("Bearer {TOKEN}");

    let (st_pt, ct_pt, lang_pt, vary_pt, body_pt) = send(
        app.clone(),
        "/v1/tasks",
        Some(&auth),
        Some("pt-BR,pt;q=0.9,en-US;q=0.8"),
        &bad_target_body,
    )
    .await;
    assert_eq!(st_pt, StatusCode::BAD_REQUEST);
    assert_eq!(ct_pt.as_deref(), Some(PROBLEM_JSON_CONTENT_TYPE));
    assert_eq!(lang_pt.as_deref(), Some("pt-BR"));
    assert_eq!(vary_pt.as_deref(), Some("Accept-Language"));
    assert_eq!(body_pt["type"], "urn:arkhe:problem:invalid-target-digest");
    assert_eq!(body_pt["title"], "Bad Request");
    assert_eq!(body_pt["status"], 400);
    assert_eq!(body_pt["code"], "INVALID_TARGET_DIGEST");
    assert_eq!(body_pt["detail"], body_pt["message"]);
    assert_eq!(body_pt["error"], body_pt["message"]);
    assert!(
        body_pt["message"].as_str().unwrap().contains("32 bytes"),
        "expected pt-BR message, got: {body_pt}"
    );

    let (st_en, ct_en, lang_en, vary_en, body_en) = send(
        app,
        "/v1/tasks",
        Some(&auth),
        Some("en-US"),
        &bad_target_body,
    )
    .await;
    assert_eq!(st_en, StatusCode::BAD_REQUEST);
    assert_eq!(ct_en.as_deref(), Some(PROBLEM_JSON_CONTENT_TYPE));
    assert_eq!(lang_en.as_deref(), Some("en-US"));
    assert_eq!(vary_en.as_deref(), Some("Accept-Language"));
    assert_eq!(body_en["type"], "urn:arkhe:problem:invalid-target-digest");
    assert_eq!(body_en["title"], "Bad Request");
    assert_eq!(body_en["status"], 400);
    assert_eq!(body_en["code"], "INVALID_TARGET_DIGEST");
    assert_eq!(body_en["detail"], body_en["message"]);
    assert_eq!(body_en["error"], body_en["message"]);
    assert!(
        body_en["message"]
            .as_str()
            .unwrap()
            .contains("32-byte hexadecimal digest"),
        "expected en-US message, got: {body_en}"
    );
}
