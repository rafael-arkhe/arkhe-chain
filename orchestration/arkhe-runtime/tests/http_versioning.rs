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
    let app = edge_adapter_routes(post(guarded), post(guarded));
    for path in ["/v1/work/simple", "/v1/cognition/handoff"] {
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
    }
}
