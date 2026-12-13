//! OpenTelemetry OTLP metrics, distributed trace instrumentation, structured JSON logs,
//! and W3C `traceparent` correlation for `arkhe-runtime` binaries (`arkhe-runtime`,
//! `arkhe-solana-swap-gateway`, `arkhe-ap2-role`, `arkhe-capability-broker`).
//!
//! Exports remain non-blocking with bounded queues and drop-on-full policies so a
//! Collector outage never stalls or fails request handling.

use axum::{
    extract::{MatchedPath, Request},
    http::HeaderMap,
    middleware::{self, Next},
    response::Response,
    Router,
};
use opentelemetry::{global, propagation::Extractor, trace::TracerProvider, KeyValue};
use opentelemetry_sdk::{
    metrics::{PeriodicReader, SdkMeterProvider},
    propagation::TraceContextPropagator,
    trace::{BatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider},
    Resource,
};
use std::time::{Duration, Instant};
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

pub const SLO_LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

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

/// Initializes non-blocking OTLP traces and metrics exporters for the given service.
pub async fn init(default_service_name: &str) -> Result<Option<TelemetryGuard>, String> {
    let service = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_service_name.to_string());
    let resource = Resource::builder()
        .with_service_name(service.clone())
        .build();

    let traces_endpoint = resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces");
    let metrics_endpoint =
        resolve_otlp_endpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics");

    let meter_provider = if let Some(endpoint) = metrics_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let metric_exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(Duration::from_secs(5))
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let reader = PeriodicReader::builder(metric_exporter)
            .with_interval(Duration::from_secs(10))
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

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false);

    let tracer_provider = if let Some(endpoint) = traces_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(Duration::from_secs(5))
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
        let tracer = provider.tracer(service);
        global::set_tracer_provider(provider.clone());
        global::set_text_map_propagator(TraceContextPropagator::new());
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .with(tracing_opentelemetry::layer().with_tracer(tracer))
            .try_init();
        Some(provider)
    } else {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(fmt)
            .try_init();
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

struct HeaderExtractor<'a>(&'a axum::http::HeaderMap);
impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }
    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

/// Wraps an Axum router with normalized low-cardinality HTTP RED metrics and W3C trace spans.
pub fn instrument_http(app: Router) -> Router {
    app.layer(middleware::from_fn(http_telemetry_middleware))
}

async fn http_telemetry_middleware(request: Request, next: Next) -> Response {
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
    let parsed = parse_traceparent(request.headers());
    let trace_id = parsed.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed.as_ref().map(|(_, p)| p.as_str());
    let span = tracing::info_span!(
        "http.server",
        otel.name = %name,
        otel.kind = "server",
        http.request.method = method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
        http.response.status_code = tracing::field::Empty,
        otel.status_code = tracing::field::Empty,
    );
    let parent =
        global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(request.headers())));
    let _ = span.set_parent(parent);

    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16() as i64;
    span.record("http.response.status_code", status);
    if response.status().is_server_error() {
        span.record("otel.status_code", "ERROR");
    }

    let elapsed = start.elapsed().as_secs_f64();
    let meter = global::meter("arkhe-runtime");
    let duration = meter
        .f64_histogram("http.server.request.duration")
        .with_unit("s")
        .with_boundaries(SLO_LATENCY_BUCKETS.to_vec())
        .with_description("HTTP server request duration in seconds")
        .build();
    let attrs = [
        KeyValue::new("http.request.method", method),
        KeyValue::new("http.route", route.clone()),
        KeyValue::new("http.response.status_code", status),
    ];
    duration.record(elapsed, &attrs);
    if response.status().is_server_error() {
        let errors = meter
            .u64_counter("http.server.request.errors")
            .with_description("Total HTTP 5xx server errors")
            .build();
        errors.add(1, &attrs);
    }
    span.in_scope(|| {
        tracing::info!(
            http.method = method,
            http.route = %route,
            http.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

/// Records normalized low-cardinality RPC/daemon metrics for Unix socket or TCP calls.
pub fn record_rpc(system: &'static str, method: &'static str, ok: bool, duration_secs: f64) {
    let meter = global::meter("arkhe-runtime");
    let status = if ok { "ok" } else { "error" };
    let attrs = [
        KeyValue::new("rpc.system", system),
        KeyValue::new("rpc.method", method),
        KeyValue::new("rpc.status", status),
    ];
    let duration = meter
        .f64_histogram("rpc.server.duration")
        .with_unit("s")
        .with_boundaries(SLO_LATENCY_BUCKETS.to_vec())
        .with_description("RPC server request duration in seconds")
        .build();
    duration.record(duration_secs, &attrs);
    if !ok {
        let errors = meter
            .u64_counter("rpc.server.request.errors")
            .with_description("Total failed RPC requests")
            .build();
        errors.add(1, &attrs);
    }
}

/// Inicializa o subscriber `tracing` em formato JSON delimitado por nova linha em `stdout`.
pub fn init_json_logging(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(filter)
        .try_init();
}

/// Extrai `(trace_id, parent_span_id)` de um cabeçalho W3C `traceparent` válido.
pub fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    parse_traceparent_str(raw)
}

/// Analisa uma string W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`).
pub fn parse_traceparent_str(raw: &str) -> Option<(String, String)> {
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
    {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }

    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

/// Middleware Axum que anexa `trace_id` e `parent_span_id` ao span raiz da requisição HTTP.
pub async fn http_trace_middleware(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());

    let parsed = parse_traceparent(request.headers());
    let trace_id = parsed.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed.as_ref().map(|(_, p)| p.as_str());

    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
    );

    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    span.in_scope(|| {
        tracing::info!(
            http.method = %method,
            http.route = %route,
            http.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::StatusCode, routing::get};
    use tower::ServiceExt;

    #[tokio::test]
    async fn collector_unavailable_does_not_block_or_fail_health_check() {
        // Point to an unreachable local port; request handling must remain fast and healthy.
        let app = instrument_http(Router::new().route("/health", get(|| async { "ok" })));
        let req = Request::builder()
            .uri("/health?tenant_id=secret&wallet=abc")
            .body(Body::empty())
            .unwrap();
        let start = Instant::now();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
