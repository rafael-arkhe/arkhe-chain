//! Public low-cardinality HTTP metrics, structured JSON logs, and OTLP spans.
//! Query strings, request bodies, JWTs, and tenant identifiers are never telemetry attributes or metric labels.

use opentelemetry::{
    global,
    trace::{TraceContextExt, TracerProvider},
};
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::SdkTracerProvider, Resource};
use serde_json::{Map, Value};
use std::{
    collections::HashMap,
    fmt,
    io::{self, Write},
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::{
    dispatcher::WeakDispatch,
    field::{Field, Visit},
    Dispatch, Event, Subscriber,
};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::{
    fmt::MakeWriter, layer::Context, layer::SubscriberExt, registry::LookupSpan,
    util::SubscriberInitExt, EnvFilter, Layer,
};

/// Default bounded timeout for OTLP HTTP span exports.
pub const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default bounded timeout for flushing spans during graceful shutdown.
pub const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(6);

/// Campos canônicos exigidos nos logs estruturados JSON da plataforma Arkhe.
pub const JSON_LOG_FIELDS: &[&str] = &["timestamp", "level", "fields", "target"];

/// Atributos HTTP canônicos de baixa cardinalidade registrados no span `http.server`.
pub const HTTP_SPAN_ATTRIBUTES: &[&str] = &[
    "otel.name",
    "otel.kind",
    "http.request.method",
    "http.route",
    "http.response.status_code",
    "otel.status_code",
];

static RESOLVED_SERVICE_NAME: OnceLock<&'static str> = OnceLock::new();

/// Returns the service name registered during [`init`], or `"arkhe-service"` if unset.
pub fn resolved_service_name() -> &'static str {
    RESOLVED_SERVICE_NAME
        .get()
        .copied()
        .unwrap_or("arkhe-service")
}

/// Guard returned by [`init`] that flushes pending OTLP spans on [`TelemetryGuard::shutdown`].
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
    otlp_enabled: bool,
}

impl TelemetryGuard {
    /// Returns `true` when `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` was configured.
    pub fn otlp_enabled(&self) -> bool {
        self.otlp_enabled
    }

    /// Returns a reference to the underlying [`SdkTracerProvider`], if initialized.
    pub fn provider(&self) -> Option<&SdkTracerProvider> {
        self.provider.as_ref()
    }

    /// Flush pending spans and shut down the OpenTelemetry tracer provider with a bounded timeout.
    pub async fn shutdown(self) {
        let Some(provider) = self.provider else {
            return;
        };
        let _ = tokio::time::timeout(
            SHUTDOWN_FLUSH_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let _ = provider.force_flush();
                let _ = provider.shutdown();
            }),
        )
        .await;
    }
}

/// Encerra o provedor OTLP drenando spans pendentes com timeout limitado.
pub async fn shutdown(guard: TelemetryGuard) {
    guard.shutdown().await;
}

struct JsonFieldVisitor {
    fields: Map<String, Value>,
}

impl JsonFieldVisitor {
    fn new() -> Self {
        Self { fields: Map::new() }
    }
}

impl Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), Value::from(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if let Some(n) = serde_json::Number::from_f64(value) {
            self.fields
                .insert(field.name().to_string(), Value::Number(n));
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), Value::from(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), Value::from(value));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields
            .insert(field.name().to_string(), Value::from(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .insert(field.name().to_string(), Value::from(format!("{value:?}")));
    }
}

fn format_utc_rfc3339(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Newline-delimited JSON [`Layer`] that attaches active OpenTelemetry `trace_id` and `span_id`.
pub struct JsonLogLayer<W = fn() -> io::Stdout> {
    service_name: String,
    writer: W,
    dispatch: OnceLock<WeakDispatch>,
}

impl JsonLogLayer<fn() -> io::Stdout> {
    /// Creates a new JSON log layer writing to stdout, tagged with `service_name`.
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
            writer: io::stdout,
            dispatch: OnceLock::new(),
        }
    }
}

impl<W> JsonLogLayer<W> {
    /// Creates a new JSON log layer writing to a custom [`MakeWriter`].
    pub fn with_writer(service_name: impl Into<String>, writer: W) -> Self {
        Self {
            service_name: service_name.into(),
            writer,
            dispatch: OnceLock::new(),
        }
    }
}

impl<S, W> Layer<S> for JsonLogLayer<W>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: for<'a> MakeWriter<'a> + 'static,
{
    fn on_register_dispatch(&self, collector: &Dispatch) {
        let _ = self.dispatch.set(collector.downgrade());
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        let mut visitor = JsonFieldVisitor::new();
        event.record(&mut visitor);

        let mut record = Map::new();
        record.insert(
            "timestamp".to_string(),
            Value::from(format_utc_rfc3339(SystemTime::now())),
        );
        record.insert("level".to_string(), Value::from(meta.level().as_str()));
        record.insert("target".to_string(), Value::from(meta.target()));
        record.insert(
            "service".to_string(),
            Value::from(self.service_name.as_str()),
        );

        if let Some(span_ref) = ctx.event_span(event) {
            if let Some(dispatch) = self.dispatch.get().and_then(WeakDispatch::upgrade) {
                if let Some(otel_ctx) =
                    tracing_opentelemetry::get_otel_context(&span_ref.id(), &dispatch)
                {
                    let otel_span = otel_ctx.span();
                    let span_ctx = otel_span.span_context();
                    if span_ctx.is_valid() {
                        record.insert(
                            "trace_id".to_string(),
                            Value::from(span_ctx.trace_id().to_string()),
                        );
                        record.insert(
                            "span_id".to_string(),
                            Value::from(span_ctx.span_id().to_string()),
                        );
                    }
                }
            }
        }

        for (k, v) in visitor.fields {
            if !record.contains_key(&k) {
                record.insert(k, v);
            }
        }

        if let Ok(mut line) = serde_json::to_string(&Value::Object(record)) {
            line.push('\n');
            let mut out = self.writer.make_writer();
            let _ = out.write_all(line.as_bytes());
        }
    }
}

/// Initialize structured NDJSON logging (`EnvFilter` from `RUST_LOG` or `default_filter`)
/// and OpenTelemetry tracing with optional OTLP HTTP/protobuf export when
/// `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is configured.
pub async fn init(service_name: &str, default_filter: &str) -> Result<TelemetryGuard, String> {
    let resolved_service = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| service_name.to_string());
    let _ =
        RESOLVED_SERVICE_NAME.get_or_init(|| Box::leak(resolved_service.clone().into_boxed_str()));
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let fmt_layer = JsonLogLayer::new(resolved_service.clone());

    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let (provider, otlp_enabled) = if let Some(endpoint) = endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(OTLP_EXPORT_TIMEOUT)
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(
                Resource::builder()
                    .with_service_name(resolved_service.clone())
                    .build(),
            )
            .build();
        (provider, true)
    } else {
        // Local in-process tracer provider without an exporter: assigns W3C trace_id/span_id
        // and propagates traceparent headers with zero network traffic or export errors.
        let provider = SdkTracerProvider::builder()
            .with_resource(
                Resource::builder()
                    .with_service_name(resolved_service.clone())
                    .build(),
            )
            .build();
        (provider, false)
    };

    let tracer = provider.tracer(resolved_service);
    global::set_tracer_provider(provider.clone());
    global::set_text_map_propagator(TraceContextPropagator::new());

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer)
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .try_init()
        .map_err(|e| e.to_string())?;

    Ok(TelemetryGuard {
        provider: Some(provider),
        otlp_enabled,
    })
}

/// Convenience wrapper around [`TelemetryGuard::shutdown`] for services calling
/// `arkhe_telemetry::shutdown(guard).await`.
pub async fn shutdown(guard: TelemetryGuard) {
    guard.shutdown().await;
}

/// Shared graceful shutdown signal future listening for `SIGINT` and (on Unix) `SIGTERM`.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Capture whitelisted W3C trace context (`traceparent` and `tracestate`, <= 512 bytes)
/// from the currently active span for outbound HTTP clients, queues, or Unix-socket IPC.
pub fn capture_context() -> HashMap<String, String> {
    let mut context = HashMap::new();
    global::get_text_map_propagator(|p| {
        p.inject_context(&tracing::Span::current().context(), &mut context)
    });
    context.retain(|k, v| matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512);
    context
}

/// Restore a W3C parent trace context onto `span` from a carrier map produced by [`capture_context`].
pub fn restore_parent(span: &tracing::Span, context: &HashMap<String, String>) {
    let parent = global::get_text_map_propagator(|p| p.extract(context));
    let _ = span.set_parent(parent);
}

/// Return the active span's W3C `traceparent` header value, if a valid trace context is active.
pub fn current_traceparent() -> Option<String> {
    capture_context().remove("traceparent")
}

#[cfg(feature = "axum")]
pub mod http {
    use axum::{
        extract::{MatchedPath, Request},
        middleware::{self, Next},
        response::Response,
        Router,
    };
    use metrics_exporter_prometheus::PrometheusHandle;
    use opentelemetry::{global, propagation::Extractor};
    use tracing::Instrument;
    use tracing_opentelemetry::OpenTelemetrySpanExt;

    /// Returns the process-wide Prometheus recorder handle managed by `arkhe-observability`.
    pub fn metrics_handle() -> &'static PrometheusHandle {
        arkhe_observability::prometheus_handle()
    }

    /// Runs Prometheus upkeep and returns the rendered Prometheus text exposition payload.
    pub fn render_metrics() -> String {
        arkhe_observability::render_metrics()
    }

    /// Wraps an Axum [`Router`] with low-cardinality Prometheus metrics at `/metrics`
    /// (`http_requests_total` and `http_request_duration_seconds` via `arkhe-observability`)
    /// and W3C `traceparent` server span middleware.
    pub fn instrument(app: Router) -> Router {
        instrument_with_service(app, crate::resolved_service_name())
    }

    /// Wraps an Axum [`Router`] with an explicit `service` label for Prometheus metrics
    /// at `/metrics` and W3C `traceparent` server span middleware.
    pub fn instrument_with_service(app: Router, service: &'static str) -> Router {
        arkhe_observability::instrument_router(app, service).layer(middleware::from_fn(http_span))
    }

    /// Applies the low-cardinality Prometheus HTTP metrics layer (`arkhe-observability`)
    /// and W3C `traceparent` server span middleware without registering a `/metrics` route.
    ///
    /// Use this when a service already mounts `/metrics` and appends [`render_metrics`]
    /// alongside its domain-specific counters.
    pub fn instrument_layers(app: Router) -> Router {
        instrument_layers_with_service(app, crate::resolved_service_name())
    }

    /// Applies the low-cardinality Prometheus HTTP metrics layer with an explicit `service`
    /// label and W3C `traceparent` server span middleware without registering a `/metrics` route.
    pub fn instrument_layers_with_service(app: Router, service: &'static str) -> Router {
        arkhe_observability::apply_http_metrics_layer(app, service)
            .layer(middleware::from_fn(http_span))
    }

    /// Applies only the W3C `traceparent` server span middleware (`http_span`) without
    /// registering `/metrics` or adding a duplicate Prometheus metrics middleware layer.
    pub fn trace_layer(app: Router) -> Router {
        app.layer(middleware::from_fn(http_span))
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
        let is_hex =
            |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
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

    /// Axum middleware that creates the low-cardinality `http.server` span and extracts W3C `traceparent`.
    pub async fn http_span(request: Request, next: Next) -> Response {
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map(|m| m.as_str().to_owned())
            .unwrap_or_else(|| "unmatched".to_owned());
        let method = arkhe_observability::normalize_http_method(request.method().as_str());
        let span_method = if method == "_OTHER" { "HTTP" } else { method };
        let name = if route == "unmatched" {
            span_method.to_string()
        } else {
            format!("{span_method} {route}")
        };
        let parsed_tp = parse_traceparent(request.headers());
        let trace_id = parsed_tp.as_ref().map(|(t, _)| t.as_str());
        let parent_span_id = parsed_tp.as_ref().map(|(_, p)| p.as_str());
        let span = tracing::info_span!(
            "http.server",
            otel.name = %name,
            otel.kind = "server",
            http.request.method = method,
            http.route = %route,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty
        );
        let parent = global::get_text_map_propagator(|p| p.extract(&Headers(request.headers())));
        let _ = span.set_parent(parent);
        let response = next.run(request).instrument(span.clone()).await;
        let status = response.status().as_u16() as i64;
        span.record("http.response.status_code", status);
        if response.status().is_server_error() {
            span.record("otel.status_code", "ERROR");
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
}

/// Flush pending spans and shut down the OpenTelemetry tracer provider with a bounded timeout.
pub async fn shutdown(guard: TelemetryGuard) {
    guard.shutdown().await;
}

#[cfg(feature = "axum")]
pub mod http {
    pub use crate::http_axum::{instrument, instrument_layers, metrics_handle, render_metrics};
}

#[cfg(feature = "axum")]
pub use http::{
    instrument, instrument_layers, instrument_with_service, metrics_handle, render_metrics,
};
