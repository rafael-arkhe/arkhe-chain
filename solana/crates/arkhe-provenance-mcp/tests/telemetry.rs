use arkhe_provenance_mcp::telemetry::{instrument, HTTP_SPAN_ATTRIBUTES, JSON_LOG_FIELDS};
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
async fn solana_mcp_telemetry_traceparent_json_logs_spans_and_metrics() {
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
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("solana-mcp-test")));

    let app = instrument(Router::new().route(
        "/health",
        get(|| async {
            tracing::info!(event = "health_ok", "healthy");
            "ok"
        }),
    ));

    async {
        let resp = app
            .clone()
            .oneshot(
                Request::get("/health?token=secret-query")
                    .header("authorization", "Bearer jwt-secret")
                    .header(
                        "traceparent",
                        "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let metrics = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        let text = String::from_utf8(
            metrics
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("axum_http_requests_total"));
        assert!(!text.contains("secret-query"));
        assert!(!text.contains("jwt-secret"));
    }
    .with_subscriber(subscriber)
    .await;

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let health = spans.iter().find(|s| s.name == "GET /health").unwrap();
    assert_eq!(
        health.span_context.trace_id().to_string(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(health.parent_span_id.to_string(), "0123456789abcdef");

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(logs.lines().next().unwrap()).expect("valid JSON log");
    for field in JSON_LOG_FIELDS {
        assert!(parsed.get(*field).is_some(), "missing JSON field {field}");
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
