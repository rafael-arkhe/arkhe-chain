use arkhe_orchestration_telemetry::{
    capture_context, restore_parent, HTTP_SPAN_ATTRIBUTES, JSON_LOG_FIELDS,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn http_middleware_extracts_traceparent_emits_json_logs_exports_spans_and_metrics() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let buffer = BufferWriter::default();
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(buffer.clone()),
        )
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("arkhe-telemetry-test")));

    let app = arkhe_orchestration_telemetry::http::instrument(
        Router::new()
            .route(
                "/v1/ping",
                get(|| async {
                    tracing::info!(event = "ping_handled", "ok");
                    StatusCode::OK
                }),
            )
            .route("/v1/fail", get(|| async { StatusCode::INTERNAL_SERVER_ERROR })),
    );

    async {
        let req = Request::get("/v1/ping?secret_query=leak")
            .header("authorization", "Bearer secret-jwt")
            .header("x-tenant-id", "tenant-secret")
            .header(
                "traceparent",
                "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            )
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let err_resp = app
            .clone()
            .oneshot(Request::get("/v1/fail").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let unmatched = app
            .clone()
            .oneshot(
                Request::get("/unknown/path-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unmatched.status(), StatusCode::NOT_FOUND);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body = metrics_resp.into_body().collect().await.unwrap().to_bytes();
        let metrics = String::from_utf8(body.to_vec()).unwrap();
        assert!(metrics.contains("axum_http_requests_total"));
        assert!(metrics.contains("axum_http_requests_duration_seconds_bucket"));
        assert!(metrics.contains("unmatched"));
        for secret in ["secret_query", "secret-jwt", "tenant-secret", "path-secret"] {
            assert!(!metrics.contains(secret), "metric leaked {secret}");
        }
    }
    .with_subscriber(subscriber)
    .await;

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let ping_span = spans
        .iter()
        .find(|s| s.name == "GET /v1/ping")
        .expect("missing GET /v1/ping span");
    assert_eq!(
        ping_span.span_context.trace_id().to_string(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(ping_span.parent_span_id.to_string(), "0123456789abcdef");

    let fail_span = spans
        .iter()
        .find(|s| s.name == "GET /v1/fail")
        .expect("missing GET /v1/fail span");
    let fail_attrs: Vec<String> = fail_span
        .attributes
        .iter()
        .map(|kv| kv.key.as_str().to_string())
        .collect();
    for required in ["http.request.method", "http.route", "http.response.status_code"] {
        assert!(
            fail_attrs.iter().any(|k| k == required),
            "missing span attribute {required}: {fail_attrs:?}"
        );
    }

    let all_attrs = format!(
        "{:?}",
        spans.iter().map(|s| &s.attributes).collect::<Vec<_>>()
    );
    for secret in ["secret_query", "secret-jwt", "tenant-secret", "path-secret"] {
        assert!(!all_attrs.contains(secret), "span leaked {secret}");
    }

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let first_line = logs.lines().next().expect("expected JSON log line");
    let parsed: serde_json::Value = serde_json::from_str(first_line).expect("valid JSON log");
    for field in JSON_LOG_FIELDS {
        assert!(parsed.get(*field).is_some(), "missing JSON log field {field}");
    }
    assert_eq!(
        HTTP_SPAN_ATTRIBUTES,
        &[
            "otel.name",
            "otel.kind",
            "http.request.method",
            "http.route",
            "http.response.status_code",
            "otel.status_code",
        ]
    );
    provider.shutdown().unwrap();
}

#[test]
fn context_capture_and_restore_preserves_trace_id() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ctx-test")));

    tracing::subscriber::with_default(subscriber, || {
        let root = tracing::info_span!("root");
        let _g = root.enter();
        let captured = capture_context();
        assert!(captured.contains_key("traceparent"));
        drop(_g);

        let child = tracing::info_span!("child");
        restore_parent(&child, &captured);
        let _cg = child.enter();
    });

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let root = spans.iter().find(|s| s.name == "root").unwrap();
    let child = spans.iter().find(|s| s.name == "child").unwrap();
    assert_eq!(root.span_context.trace_id(), child.span_context.trace_id());
    assert_eq!(child.parent_span_id, root.span_context.span_id());
    provider.shutdown().unwrap();
}
