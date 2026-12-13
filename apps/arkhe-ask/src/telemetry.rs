//! Public low-cardinality HTTP metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.
use axum::{
    extract::{MatchedPath, Request},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use opentelemetry::{
    global,
    metrics::{Counter, Histogram},
    propagation::Extractor,
    trace::TracerProvider,
    KeyValue,
};
use opentelemetry_sdk::{
    metrics::{PeriodicReader, SdkMeterProvider},
    propagation::TraceContextPropagator,
    trace::{BatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider},
    Resource,
};
use std::{collections::HashMap, sync::OnceLock, time::Instant};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

const SLO_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

struct OtelHttpInstruments {
    duration: Histogram<f64>,
    errors: Counter<u64>,
}

fn otel_http_instruments() -> OtelHttpInstruments {
    let meter = global::meter("arkhe-ask");
    let duration = meter
        .f64_histogram("http.server.request.duration")
        .with_unit("s")
        .with_boundaries(SLO_LATENCY_BUCKETS.to_vec())
        .with_description("HTTP server request duration in seconds")
        .build();
    let errors = meter
        .u64_counter("http.server.request.errors")
        .with_description("Total HTTP 5xx server errors")
        .build();
    OtelHttpInstruments { duration, errors }
}

pub struct TelemetryGuard {
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
}

impl TelemetryGuard {
    pub fn shutdown(self) {
        if let Some(provider) = self.meter_provider {
            let _ = provider.shutdown();
        }
        if let Some(provider) = self.tracer_provider {
            let _ = provider.shutdown();
        }
    }
}

fn metrics() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        let handle = PrometheusBuilder::new()
            .set_buckets_for_metric(
                metrics_exporter_prometheus::Matcher::Full(
                    "axum_http_requests_duration_seconds".into(),
                ),
                SLO_LATENCY_BUCKETS,
            )
            .expect("valid metric buckets")
            .install_recorder()
            .expect("metrics recorder already installed");
        metrics::describe_counter!(
            "arkhe_gate_decisions_total",
            "Citation support gate outcomes, independent of HTTP journal success"
        );
        metrics::describe_gauge!(
            "arkhe_outbox_pending_rows",
            "Number of unrelayed rows currently pending in ask_verified_outbox"
        );
        metrics::describe_counter!(
            "arkhe_outbox_worker_retries_total",
            "Total Kafka outbox worker retry attempts by stage"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_consumer_offset_lag",
            "Kafka consumer offset lag between partition high watermark and durable cursor"
        );
        handle
    })
}

pub fn record_outbox_pending_rows(pending: u64) {
    metrics::gauge!("arkhe_outbox_pending_rows").set(pending as f64);
}

pub fn record_outbox_worker_retry(stage: &'static str) {
    metrics::counter!("arkhe_outbox_worker_retries_total", "stage" => stage).increment(1);
}

pub fn record_kafka_consumer_offset_lag(lag: u64) {
    metrics::gauge!("arkhe_kafka_consumer_offset_lag").set(lag as f64);
}
pub fn instrument(app: Router) -> Router {
    let handle = metrics().clone();
    let layer = PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
            "unmatched".into()
        }))
        .build();
    app.route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                handle.run_upkeep();
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    handle.render(),
                )
            }
        }),
    )
    .layer(layer)
    .layer(middleware::from_fn(http_span))
}

struct Headers<'a>(&'a axum::http::HeaderMap);
impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}
fn parse_traceparent(headers: &axum::http::HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex(version, 2)
        || version.eq_ignore_ascii_case("ff")
        || !is_hex(trace_id, 32)
        || !is_hex(parent_span_id, 16)
        || !is_hex(flags, 2)
        || trace_id.bytes().all(|b| b == b'0')
        || parent_span_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

async fn http_span(request: Request, next: Next) -> Response {
    let start = Instant::now();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_string();
    let method: &'static str = match request.method().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    };
    let span_method = if method == "_OTHER" { "HTTP" } else { method };
    let name = if route == "unmatched" {
        span_method.to_string()
    } else {
        format!("{span_method} {route}")
    };
    let parsed_tp = parse_traceparent(request.headers());
    let trace_id = parsed_tp.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed_tp.as_ref().map(|(_, p)| p.as_str());
    let span = tracing::info_span!("http.server",
        otel.name=%name, otel.kind="server", http.request.method=method, http.route=%route,
        trace_id=trace_id, parent_span_id=parent_span_id,
        http.response.status_code=tracing::field::Empty, otel.status_code=tracing::field::Empty);
    let parent = global::get_text_map_propagator(|p| p.extract(&Headers(request.headers())));
    let _ = span.set_parent(parent);
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16() as i64;
    span.record("http.response.status_code", status);
    if response.status().is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    let elapsed = start.elapsed().as_secs_f64();
    let instruments = otel_http_instruments();
    let attrs = [
        KeyValue::new("http.request.method", method),
        KeyValue::new("http.route", route.clone()),
        KeyValue::new("http.response.status_code", status),
    ];
    instruments.duration.record(elapsed, &attrs);
    if response.status().is_server_error() {
        instruments.errors.add(1, &attrs);
    }
    span.in_scope(|| {
        tracing::info!(
            http.request.method = method,
            http.route = %route,
            http.response.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

fn resolve_otlp_endpoint(specific_var: &str, suffix: &str) -> Option<String> {
    if let Ok(val) = std::env::var(specific_var) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(base) = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT") {
        let trimmed = base.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(format!("{trimmed}{suffix}"));
        }
    }
    None
}

pub async fn init() -> Result<Option<TelemetryGuard>, String> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("arkhe_ask=info"));
    let fmt = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false);
    let service = std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "arkhe-ask".into());
    let resource = Resource::builder().with_service_name(service).build();

    let traces_endpoint = resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces");
    let metrics_endpoint =
        resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics");

    let meter_provider = if let Some(endpoint) = metrics_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let metric_exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(std::time::Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let reader = PeriodicReader::builder(metric_exporter)
            .with_interval(std::time::Duration::from_secs(10))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader)
            .with_resource(resource.clone())
            .build();
        global::set_meter_provider(provider.clone());
        Some(provider)
    } else {
        None
    };

    let tracer_provider = if let Some(endpoint) = traces_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(std::time::Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let batch_config = BatchConfigBuilder::default()
            .with_max_queue_size(2048)
            .with_max_export_batch_size(512)
            .build();
        let processor = BatchSpanProcessor::builder(exporter)
            .with_batch_config(batch_config)
            .build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .with_resource(resource)
            .build();
        let tracer = provider.tracer("arkhe-ask");
        global::set_tracer_provider(provider.clone());
        global::set_text_map_propagator(TraceContextPropagator::new());
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .try_init()
            .map_err(|e| e.to_string())?;
        Some(provider)
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .try_init()
            .map_err(|e| e.to_string())?;
        None
    };

    if tracer_provider.is_some() || meter_provider.is_some() {
        Ok(Some(TelemetryGuard {
            tracer_provider,
            meter_provider,
        }))
    } else {
        Ok(None)
    }
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=terminate.recv()=>{}}
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Whitelisted W3C metadata only; it is persisted independently of proof commitments.
pub fn capture_context() -> HashMap<String, String> {
    let mut context = HashMap::new();
    global::get_text_map_propagator(|p| {
        p.inject_context(&tracing::Span::current().context(), &mut context)
    });
    context.retain(|k, v| matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512);
    context
}

pub fn restore_parent(span: &tracing::Span, context: &HashMap<String, String>) {
    let parent = global::get_text_map_propagator(|p| p.extract(context));
    let _ = span.set_parent(parent);
}
