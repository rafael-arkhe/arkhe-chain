//! HTTP route contract with test handlers; no assertion about PostgreSQL uptime.
use arkhe_runtime::http_routes::{calibration_routes, edge_adapter_routes, versioned_routes};
use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Request, StatusCode},
    routing::{get, post},
};
use tower::ServiceExt;

async fn guarded(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer synthetic-token")
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok("same handler")
}

#[tokio::test]
async fn v1_and_legacy_routes_share_method_and_authentication_contract() {
    let app = versioned_routes(
        get(guarded),
        post(guarded),
        get(guarded),
        get(guarded),
        get(guarded),
    );
    for (method, path) in [
        ("GET", "/health"),
        ("GET", "/v1/health"),
        ("POST", "/work"),
        ("POST", "/v1/work"),
        ("GET", "/evidence/hash"),
        ("GET", "/v1/evidence/hash"),
        ("GET", "/objects/WorkIntent/hash"),
        ("GET", "/v1/objects/WorkIntent/hash"),
        ("GET", "/v1/retention"),
    ] {
        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED, "{path}");
        let accepted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", "Bearer synthetic-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK, "{path}");
        assert_eq!(
            to_bytes(accepted.into_body(), 1024).await.unwrap(),
            "same handler"
        );
    }
    let missing = app
        .oneshot(
            Request::builder()
                .uri("/v2/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn calibration_routes_enforce_method_and_authentication_contract() {
    let app = calibration_routes(
        post(guarded),
        post(guarded),
        post(guarded),
        get(guarded),
        post(guarded),
    );
    for (method, path) in [
        ("POST", "/v1/calibration/predictions"),
        ("POST", "/v1/calibration/outcomes"),
        ("POST", "/v1/calibration/pairs"),
        ("GET", "/v1/calibration/cohorts/cohort-digest/snapshot"),
        ("POST", "/v1/calibration/assess"),
    ] {
        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED, "{path}");
        let accepted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", "Bearer synthetic-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn versioned_routes_expose_metrics_with_bounded_cardinality() {
    let app = versioned_routes(
        get(guarded),
        post(guarded),
        get(guarded),
        get(guarded),
        get(guarded),
    );
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("authorization", "Bearer synthetic-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/unknown/secret-runtime-path-999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("http_requests_total"), "{body}");
    assert!(
        body.contains("http_request_duration_seconds_bucket"),
        "{body}"
    );
    assert!(body.contains("service=\"arkhe-runtime\""), "{body}");
    assert!(body.contains("path=\"/v1/health\""), "{body}");
    assert!(body.contains("path=\"unmatched\""), "{body}");
    assert!(!body.contains("secret-runtime-path-999"), "{body}");
}

#[tokio::test]
async fn edge_adapter_routes_enforce_post_method_and_bearer_auth() {
    let app = edge_adapter_routes(post(guarded));
    let path = "/v1/cognition/handoff";
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED, "{path}");

    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("authorization", "Bearer synthetic-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK, "{path}");

    let removed = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work/simple")
                .header("authorization", "Bearer synthetic-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::NOT_FOUND, "/v1/work/simple");
}

#[tokio::test]
async fn immutable_object_and_policy_return_etag_and_304_on_if_none_match() {
    use arkhe_runtime::http_routes::{
        conditional_json_response, conditional_response, strong_etag_from_bytes,
        strong_etag_from_digest_hex, CACHE_CONTROL_IMMUTABLE, CACHE_CONTROL_PUBLIC_REVALIDATE,
    };

    let canonical_object = b"canonical-work-intent-payload-v1".to_vec();
    let expected_obj_etag = strong_etag_from_bytes(&canonical_object);
    let obj_payload = canonical_object.clone();
    let app = versioned_routes(
        get(move |headers: HeaderMap| async move {
            let etag = strong_etag_from_digest_hex(&"ab".repeat(32));
            conditional_json_response(
                &headers,
                Some(&etag),
                CACHE_CONTROL_PUBLIC_REVALIDATE,
                &serde_json::json!({"policyDigest": "ab".repeat(32)}),
            )
            .unwrap()
        }),
        post(guarded),
        get(move |headers: HeaderMap| async move {
            conditional_json_response(
                &headers,
                None,
                CACHE_CONTROL_IMMUTABLE,
                &serde_json::json!({"kind": "work-authorization", "record_hash": "11".repeat(32)}),
            )
            .unwrap()
        }),
        get(move |headers: HeaderMap| {
            let bytes = obj_payload.clone();
            async move {
                let etag = strong_etag_from_bytes(&bytes);
                conditional_response(
                    &headers,
                    &etag,
                    CACHE_CONTROL_IMMUTABLE,
                    "application/octet-stream",
                    bytes,
                )
            }
        }),
        get(guarded),
    );

    // 1. Objeto imutável em /v1/objects/{kind}/{digest}
    let obj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/objects/WorkIntent/digest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(obj_resp.status(), StatusCode::OK);
    assert_eq!(
        obj_resp.headers().get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_obj_etag.as_str())
    );
    assert_eq!(
        obj_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some(CACHE_CONTROL_IMMUTABLE)
    );
    assert_eq!(
        to_bytes(obj_resp.into_body(), 1024).await.unwrap().as_ref(),
        canonical_object.as_slice()
    );

    // If-None-Match (incluindo forma fraca W/...) -> 304 Not Modified sem corpo
    let obj_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/objects/WorkIntent/digest")
                .header("if-none-match", format!("W/{expected_obj_etag}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(obj_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        obj_304.headers().get("etag").and_then(|v| v.to_str().ok()),
        Some(expected_obj_etag.as_str())
    );
    assert_eq!(
        obj_304
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some(CACHE_CONTROL_IMMUTABLE)
    );
    assert!(to_bytes(obj_304.into_body(), 1024)
        .await
        .unwrap()
        .is_empty());

    // 2. Evidência imutável em /v1/evidence/{digest}
    let ev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/evidence/digest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ev_resp.status(), StatusCode::OK);
    let ev_etag = ev_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_eq!(
        ev_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some(CACHE_CONTROL_IMMUTABLE)
    );
    let ev_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/evidence/digest")
                .header("if-none-match", &ev_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ev_304.status(), StatusCode::NOT_MODIFIED);
    assert!(to_bytes(ev_304.into_body(), 1024).await.unwrap().is_empty());

    // 3. Política com ETag baseado em policyDigest + Cache-Control público revalidável
    let pol_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_resp.status(), StatusCode::OK);
    let pol_etag = pol_resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    assert_eq!(pol_etag, format!("\"{}\"", "ab".repeat(32)));
    assert_eq!(
        pol_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some(CACHE_CONTROL_PUBLIC_REVALIDATE)
    );
    let pol_304 = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("if-none-match", &pol_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_304.status(), StatusCode::NOT_MODIFIED);
}
