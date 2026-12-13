use arkhe_telemetry::{capture_context, restore_parent, JsonLogLayer};
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::sync::{Arc, Mutex};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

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

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

#[test]
fn json_logs_include_trace_id_and_span_id_when_span_is_active() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter)
        .build();
    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry()
        .with(JsonLogLayer::with_writer("test-daemon", buffer.clone()))
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test-daemon")));

    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!("worker.job");
        let _entered = span.enter();
        tracing::info!(status = "ready", job_id = 42, "processing job");
    });

    let raw = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let line = raw.lines().next().expect("at least one JSON log line");
    let parsed: serde_json::Value = serde_json::from_str(line).expect("valid NDJSON log line");
    assert_eq!(parsed["service"], "test-daemon");
    assert_eq!(parsed["level"], "INFO");
    assert_eq!(parsed["status"], "ready");
    assert_eq!(parsed["job_id"], 42);
    assert_eq!(parsed["message"], "processing job");
    let trace_id = parsed["trace_id"].as_str().expect("trace_id present");
    let span_id = parsed["span_id"].as_str().expect("span_id present");
    assert_eq!(trace_id.len(), 32);
    assert_eq!(span_id.len(), 16);
    provider.shutdown().unwrap();
}

#[test]
fn capture_and_restore_parent_propagates_w3c_context() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ipc-test")));

    tracing::subscriber::with_default(subscriber, || {
        let parent_span = tracing::info_span!("ipc.client");
        let carrier = {
            let _entered = parent_span.enter();
            capture_context()
        };
        assert!(carrier.contains_key("traceparent"));
        let child_span = tracing::info_span!("ipc.server");
        restore_parent(&child_span, &carrier);
        let _child = child_span.enter();
    });

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let parent = spans.iter().find(|s| s.name == "ipc.client").unwrap();
    let child = spans.iter().find(|s| s.name == "ipc.server").unwrap();
    assert_eq!(
        parent.span_context.trace_id(),
        child.span_context.trace_id()
    );
    assert_eq!(child.parent_span_id, parent.span_context.span_id());
    provider.shutdown().unwrap();
}

#[tokio::test]
async fn otlp_http_exporter_delivers_spans_to_in_memory_collector() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let received_clone = Arc::clone(&received);

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 65536];
            if let Ok(n) = stream.read(&mut buf).await {
                buf.truncate(n);
                received_clone.lock().unwrap().push(buf);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    });

    use opentelemetry_otlp::WithExportConfig;
    let endpoint = format!("http://{addr}/v1/traces");
    let exporter = tokio::task::spawn_blocking(move || {
        opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(endpoint)
            .with_timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap()
    })
    .await
    .unwrap();

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name("daemon-otlp-test")
                .build(),
        )
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("daemon-otlp-test")));

    async {
        let span = tracing::info_span!("daemon.work");
        let _entered = span.enter();
        tracing::info!("executing background job");
    }
    .with_subscriber(subscriber)
    .await;

    tokio::task::spawn_blocking(move || {
        let _ = provider.force_flush();
        let _ = provider.shutdown();
    })
    .await
    .unwrap();

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    let payloads = received.lock().unwrap();
    assert!(
        !payloads.is_empty(),
        "expected OTLP HTTP POST to in-memory collector"
    );
    let head = String::from_utf8_lossy(&payloads[0]);
    assert!(
        head.starts_with("POST /v1/traces HTTP/1.1"),
        "unexpected collector request: {head}"
    );
}

#[cfg(feature = "http")]
#[tokio::test]
async fn axum_instrument_propagates_traceparent_and_preserves_privacy() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("http-test")));

    let app =
        arkhe_telemetry::instrument(Router::new().route("/v1/ping", get(|| async { "pong" })));

    async {
        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/ping?secret_token=abc")
                    .header("authorization", "Bearer jwt-secret")
                    .header("x-tenant-id", "tenant-secret")
                    .header(
                        "traceparent",
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
        assert!(body.contains("le=\"0.25\""));
        for secret in ["secret_token", "jwt-secret", "tenant-secret"] {
            assert!(!body.contains(secret), "metric leaked {secret}");
        }
    }
    .with_subscriber(subscriber)
    .await;

    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    let http_span = spans.iter().find(|s| s.name == "GET /v1/ping").unwrap();
    assert_eq!(
        http_span.span_context.trace_id().to_string(),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(http_span.parent_span_id.to_string(), "00f067aa0ba902b7");
    let attrs = format!("{:?}", http_span.attributes);
    for secret in ["secret_token", "jwt-secret", "tenant-secret"] {
        assert!(!attrs.contains(secret), "span leaked {secret}");
    }
    provider.shutdown().unwrap();
}
