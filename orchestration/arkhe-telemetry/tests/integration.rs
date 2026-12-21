#[cfg(feature = "http")]
use arkhe_telemetry::DURATION_HISTOGRAM_BUCKETS;
use arkhe_telemetry::{
    build_meter_provider, capture_context, record_rpc_duration, restore_parent, rpc_status,
    JsonLogLayer,
};
use opentelemetry::{global, trace::TracerProvider};
#[cfg(feature = "http")]
use opentelemetry_sdk::metrics::{
    Aggregation, InMemoryMetricExporter, Instrument, SdkMeterProvider, Stream,
};
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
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
async fn otlp_http_exporter_delivers_spans_and_metrics_to_in_memory_collector() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<String>::new()));
    let received_clone = Arc::clone(&received);

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            else {
                break;
            };
            let mut buf = vec![0u8; 65536];
            if let Ok(n) = stream.read(&mut buf).await {
                if n > 0 {
                    buf.truncate(n);
                    let head = String::from_utf8_lossy(&buf)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    received_clone.lock().unwrap().push(head);
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    });

    use opentelemetry_otlp::WithExportConfig;
    let traces_endpoint = format!("http://{addr}/v1/traces");
    let metrics_endpoint = format!("http://{addr}/v1/metrics");
    let span_exporter = tokio::task::spawn_blocking(move || {
        opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(traces_endpoint)
            .with_timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    })
    .await
    .unwrap();

    let tracer_provider = SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name("daemon-otlp-test")
                .build(),
        )
        .build();
    let (meter_provider, metrics_enabled) = build_meter_provider(
        "daemon-otlp-test".to_string(),
        Some(metrics_endpoint),
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    assert!(metrics_enabled);
    global::set_meter_provider(meter_provider.clone());

    let subscriber = tracing_subscriber::registry().with(
        tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("daemon-otlp-test")),
    );

    async {
        let span = tracing::info_span!("daemon.work");
        let _entered = span.enter();
        tracing::info!("executing background job");
        record_rpc_duration("process_job", rpc_status(true), Duration::from_millis(42));
    }
    .with_subscriber(subscriber)
    .await;

    tokio::task::spawn_blocking(move || {
        let _ = tracer_provider.force_flush();
        let _ = tracer_provider.shutdown();
        let _ = meter_provider.force_flush();
        let _ = meter_provider.shutdown();
    })
    .await
    .unwrap();

    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    let heads = received.lock().unwrap().clone();
    assert!(
        heads
            .iter()
            .any(|h| h.starts_with("POST /v1/traces HTTP/1.1")),
        "expected OTLP HTTP POST /v1/traces, got {heads:?}"
    );
    assert!(
        heads
            .iter()
            .any(|h| h.starts_with("POST /v1/metrics HTTP/1.1")),
        "expected OTLP HTTP POST /v1/metrics, got {heads:?}"
    );
}

#[cfg(feature = "http")]
#[tokio::test]
async fn axum_instrument_records_otlp_histograms_propagates_traceparent_and_preserves_privacy() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        routing::get,
        Router,
    };
    use tower::ServiceExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter.clone())
        .build();

    let metric_exporter = InMemoryMetricExporter::default();
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter.clone())
        .with_view(|inst: &Instrument| {
            if matches!(
                inst.name(),
                "http.server.request.duration" | "rpc.server.duration"
            ) {
                Stream::builder()
                    .with_aggregation(Aggregation::ExplicitBucketHistogram {
                        boundaries: DURATION_HISTOGRAM_BUCKETS.to_vec(),
                        record_min_max: true,
                    })
                    .build()
                    .ok()
            } else {
                None
            }
        })
        .build();
    global::set_meter_provider(meter_provider.clone());

    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("http-test")));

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

        let unmatched = app
            .oneshot(
                Request::get("/unknown/path-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unmatched.status(), StatusCode::NOT_FOUND);

        record_rpc_duration(
            "route_inference",
            rpc_status(false),
            Duration::from_millis(12),
        );
    }
    .with_subscriber(subscriber)
    .await;

    tracer_provider.force_flush().unwrap();
    meter_provider.force_flush().unwrap();

    let spans = span_exporter.get_finished_spans().unwrap();
    let http_span = spans.iter().find(|s| s.name == "GET /v1/ping").unwrap();
    assert_eq!(
        http_span.span_context.trace_id().to_string(),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(http_span.parent_span_id.to_string(), "00f067aa0ba902b7");
    let attrs = format!("{:?}", http_span.attributes);
    for secret in ["secret_token", "jwt-secret", "tenant-secret", "path-secret"] {
        assert!(!attrs.contains(secret), "span leaked {secret}");
    }

    let exported_metrics = metric_exporter.get_finished_metrics().unwrap();
    let metrics_debug = format!("{exported_metrics:?}");
    assert!(
        metrics_debug.contains("http.server.request.duration"),
        "missing http.server.request.duration in {metrics_debug}"
    );
    assert!(
        metrics_debug.contains("http.request.method")
            && metrics_debug.contains("http.route")
            && metrics_debug.contains("http.response.status_code"),
        "missing HTTP semantic convention attributes in {metrics_debug}"
    );
    assert!(
        metrics_debug.contains("rpc.server.duration")
            && metrics_debug.contains("rpc.status")
            && metrics_debug.contains("error"),
        "missing rpc.server.duration with rpc.status=error in {metrics_debug}"
    );
    for secret in ["secret_token", "jwt-secret", "tenant-secret", "path-secret"] {
        assert!(!metrics_debug.contains(secret), "metric leaked {secret}");
    }

    tracer_provider.shutdown().unwrap();
    meter_provider.shutdown().unwrap();
}

#[cfg(feature = "http")]
#[tokio::test]
async fn bootstrap_router_emits_ndjson_with_traceparent_trace_id_and_span_id() {
    use axum::{body::Body, http::Request, routing::get, Router};
    use tower::ServiceExt;

    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter)
        .build();
    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry()
        .with(JsonLogLayer::with_writer(
            "bootstrap-http-test",
            buffer.clone(),
        ))
        .with(
            tracing_opentelemetry::layer()
                .with_tracer(tracer_provider.tracer("bootstrap-http-test")),
        );

    let app = arkhe_telemetry::bootstrap_router(
        Router::new().route("/v1/ping", get(|| async { "pong" })),
    );

    let resp = app
        .oneshot(
            Request::get("/v1/ping")
                .header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .with_subscriber(subscriber)
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);

    let raw = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let line = raw
        .lines()
        .find(|l| l.contains("http request completed"))
        .expect("linha NDJSON de conclusão HTTP esperada");
    let parsed: serde_json::Value = serde_json::from_str(line).expect("NDJSON válido");
    assert_eq!(parsed["service"], "bootstrap-http-test");
    assert_eq!(parsed["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
    let span_id = parsed["span_id"].as_str().expect("span_id presente");
    assert_eq!(span_id.len(), 16);

    tracer_provider.shutdown().unwrap();
}
