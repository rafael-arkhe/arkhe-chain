//! Métricas HTTP públicas de baixa cardinalidade, logs estruturados JSON e spans OTLP.
//! Query strings, corpos de requisição, JWTs e identificadores de tenant nunca são atributos de telemetria.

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

/// Default bounded timeout for OTLP HTTP span exports.
pub const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default bounded timeout for flushing spans during graceful shutdown.
pub const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(6);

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

impl From<Option<SdkTracerProvider>> for TelemetryGuard {
    fn from(provider: Option<SdkTracerProvider>) -> Self {
        let otlp_enabled = provider.is_some();
        Self {
            provider,
            otlp_enabled,
        }
    }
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

/// Inicializa o subscriber de logs JSON (`tracing_subscriber`) e, quando
/// `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` estiver configurado e não vazio,
/// inicializa também o exportador OTLP HTTP/protobuf com propagação W3C `traceparent`.
pub async fn init(default_service: &str, default_filter: &str) -> Result<TelemetryGuard, String> {
    let resolved_service = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_service.to_string());
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let fmt = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(false)
        .with_span_list(false);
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
        .with(fmt)
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .try_init()
        .map_err(|e| e.to_string())?;

    Ok(TelemetryGuard {
        provider: Some(provider),
        otlp_enabled,
    })
}

/// Encerra o provedor OTLP em thread bloqueante dedicada para drenar spans pendentes.
pub async fn shutdown(guard: impl Into<TelemetryGuard>) {
    guard.into().shutdown().await;
}

/// Aguarda sinais de encerramento gracioso (`SIGINT` ou `SIGTERM`).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Captura apenas metadados W3C permitidos (`traceparent` e `tracestate`, <= 512 bytes).
pub fn capture_context() -> HashMap<String, String> {
    let mut context = HashMap::new();
    global::get_text_map_propagator(|p| {
        p.inject_context(&tracing::Span::current().context(), &mut context)
    });
    context.retain(|k, v| matches!(k.as_str(), "traceparent" | "tracestate") && v.len() <= 512);
    context
}

/// Restaura o contexto pai W3C em um span `tracing` a partir de um mapa de cabeçalhos.
pub fn restore_parent(span: &tracing::Span, context: &HashMap<String, String>) {
    let parent = global::get_text_map_propagator(|p| p.extract(context));
    let _ = span.set_parent(parent);
}

/// Return the active span's W3C `traceparent` header value, if a valid trace context is active.
pub fn current_traceparent() -> Option<String> {
    capture_context().remove("traceparent")
}

#[cfg(feature = "http")]
pub mod http {
    //! Camada Axum com métricas `/metrics` (Prometheus) e spans HTTP de baixa cardinalidade.
    //! Query strings, corpos, JWTs e identificadores de tenant não entram em atributos nem rótulos.

    use axum::{
        extract::{MatchedPath, Request},
        middleware::{self, Next},
        response::Response,
        routing::get,
        Router,
    };
    use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
    use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
    use opentelemetry::{global, propagation::Extractor};
    use std::sync::OnceLock;
    use tracing::Instrument;
    use tracing_opentelemetry::OpenTelemetrySpanExt;

    /// Returns the process-wide Prometheus recorder handle, installing it on first use.
    pub fn metrics_handle() -> &'static PrometheusHandle {
        static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
        HANDLE.get_or_init(|| {
            PrometheusBuilder::new()
                .set_buckets_for_metric(
                    metrics_exporter_prometheus::Matcher::Full(
                        "axum_http_requests_duration_seconds".into(),
                    ),
                    &[
                        0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
                    ],
                )
                .expect("valid metric buckets")
                .install_recorder()
                .expect("metrics recorder already installed")
        })
    }

    /// Runs Prometheus upkeep and returns the rendered Prometheus text exposition payload.
    pub fn render_metrics() -> String {
        let handle = metrics_handle();
        handle.run_upkeep();
        handle.render()
    }

    /// Instrumenta um `Router` Axum com endpoint `GET /metrics`, métricas HTTP Prometheus
    /// e middleware `http_span` com propagação W3C `traceparent`.
    pub fn instrument(app: Router) -> Router {
        let handle = metrics_handle().clone();
        let app = app.route(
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
        );
        instrument_layers(app)
    }

    /// Applies the low-cardinality Prometheus HTTP metrics layer and W3C `traceparent`
    /// server span middleware without registering a `/metrics` route.
    ///
    /// Use this when a service already mounts `/metrics` and appends [`render_metrics`]
    /// alongside its domain-specific counters.
    pub fn instrument_layers(app: Router) -> Router {
        let _ = metrics_handle();
        let layer = PrometheusMetricLayerBuilder::new()
            .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
                "unmatched".into()
            }))
            .build();
        app.layer(layer).layer(middleware::from_fn(http_span))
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

    /// Middleware Axum que cria o span `http.server` com atributos de baixa cardinalidade
    /// e extrai o contexto pai W3C `traceparent`.
    pub async fn http_span(request: Request, next: Next) -> Response {
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str)
            .unwrap_or("unmatched");
        let method = match request.method().as_str() {
            "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
            | "PATCH" => request.method().as_str(),
            _ => "_OTHER",
        };
        let span_method = if method == "_OTHER" { "HTTP" } else { method };
        let name = if route == "unmatched" {
            span_method.to_string()
        } else {
            format!("{span_method} {route}")
        };
        let span = tracing::info_span!(
            "http.server",
            otel.name = %name,
            otel.kind = "server",
            http.request.method = method,
            http.route = route,
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty
        );
        let parent = global::get_text_map_propagator(|p| p.extract(&Headers(request.headers())));
        let _ = span.set_parent(parent);
        let response = next.run(request).instrument(span.clone()).await;
        span.record(
            "http.response.status_code",
            response.status().as_u16() as i64,
        );
        if response.status().is_server_error() {
            span.record("otel.status_code", "ERROR");
        }
        response
    }
}

#[cfg(feature = "http")]
pub use http::{instrument, instrument_layers, metrics_handle, render_metrics};
