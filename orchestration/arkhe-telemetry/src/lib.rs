//! Public low-cardinality OTLP push metrics, structured JSON logs, and OTLP spans.
//! Query strings, request bodies, JWTs, and tenant identifiers are never telemetry attributes or metric labels.

use opentelemetry::{
    global,
    metrics::Meter,
    trace::{TraceContextExt, TracerProvider},
    KeyValue,
};
use opentelemetry_sdk::{
    metrics::{Aggregation, Instrument, PeriodicReader, SdkMeterProvider, Stream},
    propagation::TraceContextPropagator,
    trace::SdkTracerProvider,
    Resource,
};
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, VecDeque},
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

/// Canonical fields required in structured JSON logs across the Arkhe platform.
pub const JSON_LOG_FIELDS: &[&str] = &["timestamp", "level", "fields", "target"];

/// Canonical low-cardinality HTTP attributes recorded on the `http.server` span.
pub const HTTP_SPAN_ATTRIBUTES: &[&str] = &[
    "otel.name",
    "otel.kind",
    "http.request.method",
    "http.route",
    "http.response.status_code",
    "otel.status_code",
];

/// Standard OpenTelemetry histogram bucket boundaries (in seconds) aligned with `slo-rules.yml`
/// (including the `0.25`s latency SLO boundary).
pub const DURATION_HISTOGRAM_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Default bounded timeout for OTLP HTTP trace and metric exports.
pub const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default periodic interval for non-blocking OTLP metric export.
pub const OTLP_METRIC_EXPORT_INTERVAL: Duration = Duration::from_secs(15);
/// Default bounded timeout for flushing traces and metrics during graceful shutdown.
pub const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(6);

/// Nome canônico do campo de correlação operacional da carga executada em spans e logs JSON.
///
/// Este identificador destina-se estritamente à telemetria operacional (correlação de incidentes
/// com a revisão da carga) e **não** substitui atestação criptográfica (`TEE`/`ZKML`/recibo AFiR).
pub const WORKLOAD_ID_FIELD: &str = "workload_id";

/// Limite máximo de bytes para `ARKHE_WORKLOAD_ID` de baixa cardinalidade.
const MAX_WORKLOAD_ID_LEN: usize = 128;

/// Revisão determinística de build usada como fallback quando `ARKHE_WORKLOAD_ID` não está
/// definido ou não passa na validação de baixa cardinalidade/privacidade.
const DEFAULT_WORKLOAD_BUILD_REV: &str = match option_env!("ARKHE_BUILD_REV") {
    Some(rev) if !rev.is_empty() => rev,
    _ => match option_env!("GITHUB_SHA") {
        Some(sha) if !sha.is_empty() => sha,
        _ => env!("CARGO_PKG_VERSION"),
    },
};

static RESOLVED_SERVICE_NAME: OnceLock<&'static str> = OnceLock::new();
static RESOLVED_WORKLOAD_ID: OnceLock<&'static str> = OnceLock::new();

/// Valida se o identificador de carga operacional é de baixa cardinalidade e livre de PII/segredos.
fn is_safe_workload_id(candidate: &str) -> bool {
    if candidate.is_empty() || candidate.len() > MAX_WORKLOAD_ID_LEN {
        return false;
    }
    if candidate.contains("..") {
        return false;
    }
    let lower = candidate.to_ascii_lowercase();
    if lower.starts_with("eyj")
        || lower.starts_with("sk_")
        || lower.starts_with("ghp_")
        || lower.starts_with("akia")
        || lower.starts_with("bearer")
    {
        return false;
    }
    candidate
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
}

/// Resolve o `workload_id` operacional a partir de um valor opcional de ambiente, aplicando
/// fallback determinístico de build/revisão (nunca vazio).
fn resolve_workload_id_from(env_value: Option<&str>) -> String {
    if let Some(trimmed) = env_value.map(str::trim).filter(|s| is_safe_workload_id(s)) {
        return trimmed.to_owned();
    }
    let rev = DEFAULT_WORKLOAD_BUILD_REV.trim();
    if is_safe_workload_id(rev) {
        format!("arkhe-build:{rev}")
    } else {
        format!("arkhe-build:{}", env!("CARGO_PKG_VERSION"))
    }
}

/// Retorna o identificador operacional da carga (`workload_id`) lido de `ARKHE_WORKLOAD_ID`
/// com fallback determinístico de build/revisão (nunca vazio e livre de PII/segredos).
///
/// Uso estritamente operacional para correlação de spans e logs; não substitui atestação
/// criptográfica de workload (`TEE`/`ZKML`/recibo AFiR).
pub fn resolved_workload_id() -> &'static str {
    RESOLVED_WORKLOAD_ID.get_or_init(|| {
        let env_val = std::env::var("ARKHE_WORKLOAD_ID").ok();
        let resolved = resolve_workload_id_from(env_val.as_deref());
        Box::leak(resolved.into_boxed_str())
    })
}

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
    meter_provider: Option<SdkMeterProvider>,
    otlp_enabled: bool,
    otlp_metrics_enabled: bool,
}

impl TelemetryGuard {
    /// Returns `true` when OTLP trace export was configured.
    pub fn otlp_enabled(&self) -> bool {
        self.otlp_enabled
    }

    /// Returns `true` when OTLP metric export was configured.
    pub fn otlp_metrics_enabled(&self) -> bool {
        self.otlp_metrics_enabled
    }

    /// Returns a reference to the underlying [`SdkTracerProvider`], if initialized.
    pub fn provider(&self) -> Option<&SdkTracerProvider> {
        self.provider.as_ref()
    }

    /// Returns a reference to the underlying [`SdkMeterProvider`], if initialized.
    pub fn meter_provider(&self) -> Option<&SdkMeterProvider> {
        self.meter_provider.as_ref()
    }

    /// Flush pending spans and metrics and shut down both OpenTelemetry providers
    /// with a bounded timeout.
    pub async fn shutdown(self) {
        let tracer_provider = self.provider;
        let meter_provider = self.meter_provider;
        if tracer_provider.is_none() && meter_provider.is_none() {
            return;
        }
        let _ = tokio::time::timeout(
            SHUTDOWN_FLUSH_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                if let Some(provider) = tracer_provider {
                    let _ = provider.force_flush();
                    let _ = provider.shutdown();
                }
                if let Some(meter_provider) = meter_provider {
                    let _ = meter_provider.force_flush();
                    let _ = meter_provider.shutdown();
                }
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
            meter_provider: None,
            otlp_enabled,
            otlp_metrics_enabled: false,
        }
    }
}

/// Returns an OpenTelemetry [`Meter`] from the process-wide global meter provider.
pub fn meter(scope: &'static str) -> Meter {
    global::meter(scope)
}

/// Normalizes an HTTP method into a bounded low-cardinality RFC verb or `"_OTHER"`.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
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
    }
}

/// Normalizes an RPC success flag into the canonical low-cardinality `rpc.status` label.
pub fn rpc_status(ok: bool) -> &'static str {
    if ok {
        "ok"
    } else {
        "error"
    }
}

/// Records an OpenTelemetry semantic-convention `http.server.request.duration` histogram sample
/// (unit `"s"`) with low-cardinality attributes `http.request.method`, `http.route`, and
/// `http.response.status_code`.
pub fn record_http_server_duration(
    method: &str,
    route: &str,
    status_code: u16,
    duration: Duration,
) {
    let normalized_method = normalize_http_method(method);
    let histogram = global::meter("arkhe-telemetry")
        .f64_histogram("http.server.request.duration")
        .with_unit("s")
        .with_description("Duration of inbound HTTP server requests in seconds")
        .build();
    histogram.record(
        duration.as_secs_f64(),
        &[
            KeyValue::new("http.request.method", normalized_method),
            KeyValue::new("http.route", route.to_owned()),
            KeyValue::new("http.response.status_code", status_code as i64),
        ],
    );
}

/// Records an OpenTelemetry semantic-convention `rpc.server.duration` histogram sample
/// (unit `"s"`) with low-cardinality attributes `rpc.method` and `rpc.status` (`"ok"` | `"error"`).
pub fn record_rpc_duration(method: &'static str, status: &'static str, duration: Duration) {
    let normalized_status = if status == "ok" { "ok" } else { "error" };
    let histogram = global::meter("arkhe-telemetry")
        .f64_histogram("rpc.server.duration")
        .with_unit("s")
        .with_description("Duration of inbound RPC/IPC server requests in seconds")
        .build();
    histogram.record(
        duration.as_secs_f64(),
        &[
            KeyValue::new("rpc.method", method),
            KeyValue::new("rpc.status", normalized_status),
        ],
    );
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
        record.insert(
            WORKLOAD_ID_FIELD.to_string(),
            Value::from(resolved_workload_id()),
        );
        record.insert("telemetry_scope".to_string(), Value::from("operational"));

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

fn resolve_otlp_signal_endpoint(specific_var: &str, signal_path: &str) -> Option<String> {
    if let Some(specific) = std::env::var(specific_var)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(specific);
    }
    std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .map(|base| format!("{base}{signal_path}"))
}

fn resolve_metric_export_interval() -> Duration {
    std::env::var("OTEL_METRIC_EXPORT_INTERVAL")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(OTLP_METRIC_EXPORT_INTERVAL)
}

/// Builds an [`SdkMeterProvider`] configured with explicit SLO histogram boundaries
/// (`DURATION_HISTOGRAM_BUCKETS`) and optional periodic OTLP HTTP/protobuf push export.
pub async fn build_meter_provider(
    service_name: String,
    metrics_endpoint: Option<String>,
    export_interval: Duration,
) -> Result<(SdkMeterProvider, bool), String> {
    let resource = Resource::builder()
        .with_service_name(service_name)
        .with_attribute(KeyValue::new(WORKLOAD_ID_FIELD, resolved_workload_id()))
        .with_attribute(KeyValue::new("telemetry.scope", "operational"))
        .build();
    let mut builder = SdkMeterProvider::builder()
        .with_resource(resource)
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
        });

    let otlp_metrics_enabled = if let Some(endpoint) = metrics_endpoint {
        use opentelemetry_otlp::WithExportConfig;
        let exporter = tokio::task::spawn_blocking(move || {
            opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_endpoint(endpoint)
                .with_timeout(OTLP_EXPORT_TIMEOUT)
                .build()
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let reader = PeriodicReader::builder(exporter)
            .with_interval(export_interval)
            .build();
        builder = builder.with_reader(reader);
        true
    } else {
        false
    };

    Ok((builder.build(), otlp_metrics_enabled))
}

/// Initialize structured NDJSON logging (`EnvFilter` from `RUST_LOG` or `default_filter`),
/// OpenTelemetry tracing (`SdkTracerProvider`), and OpenTelemetry push metrics
/// (`SdkMeterProvider` with `PeriodicReader`) with optional OTLP HTTP/protobuf export when
/// `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, or
/// `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` is configured.
pub async fn init(default_service: &str, default_filter: &str) -> Result<TelemetryGuard, String> {
    let resolved_service = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_service.to_string());
    let _ =
        RESOLVED_SERVICE_NAME.get_or_init(|| Box::leak(resolved_service.clone().into_boxed_str()));
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let fmt = JsonLogLayer::new(resolved_service.clone());

    let traces_endpoint =
        resolve_otlp_signal_endpoint("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces");
    let metrics_endpoint =
        resolve_otlp_signal_endpoint("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics");

    let (provider, otlp_enabled) = if let Some(endpoint) = traces_endpoint {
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
                    .with_attribute(KeyValue::new(WORKLOAD_ID_FIELD, resolved_workload_id()))
                    .with_attribute(KeyValue::new("telemetry.scope", "operational"))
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
                    .with_attribute(KeyValue::new(WORKLOAD_ID_FIELD, resolved_workload_id()))
                    .with_attribute(KeyValue::new("telemetry.scope", "operational"))
                    .build(),
            )
            .build();
        (provider, false)
    };

    let (meter_provider, otlp_metrics_enabled) = build_meter_provider(
        resolved_service.clone(),
        metrics_endpoint,
        resolve_metric_export_interval(),
    )
    .await?;

    let tracer = provider.tracer(resolved_service);
    global::set_tracer_provider(provider.clone());
    global::set_meter_provider(meter_provider.clone());
    global::set_text_map_propagator(TraceContextPropagator::new());

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .try_init()
        .map_err(|e| e.to_string())?;

    Ok(TelemetryGuard {
        provider: Some(provider),
        meter_provider: Some(meter_provider),
        otlp_enabled,
        otlp_metrics_enabled,
    })
}

/// Configuração canônica de bootstrap de telemetria para serviços HTTP e daemons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeBootstrapConfig<'a> {
    /// Nome canônico do serviço utilizado em logs JSON, spans e métricas OTLP.
    pub service_name: &'static str,
    /// Filtro padrão `EnvFilter` aplicado quando `RUST_LOG` não está definido.
    pub default_filter: &'a str,
}

impl<'a> RuntimeBootstrapConfig<'a> {
    /// Constrói uma configuração canônica de bootstrap de runtime.
    pub const fn new(service_name: &'static str, default_filter: &'a str) -> Self {
        Self {
            service_name,
            default_filter,
        }
    }
}

/// Inicializa o runtime de telemetria para daemons não-HTTP (OTLP, logs NDJSON com `trace_id`
/// e propagação W3C) sem habilitar a feature `http` nem depender de `axum`.
pub async fn init_daemon_runtime(
    config: RuntimeBootstrapConfig<'_>,
) -> Result<TelemetryGuard, String> {
    init(config.service_name, config.default_filter).await
}

/// Convenience wrapper around [`TelemetryGuard::shutdown`] for services calling
/// `arkhe_telemetry::shutdown(guard).await`.
pub async fn shutdown(guard: impl Into<TelemetryGuard>) {
    guard.into().shutdown().await;
}

/// Shared graceful shutdown signal future listening for `SIGINT` and (on Unix) `SIGTERM`.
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

/// Retorna os cabeçalhos W3C (`traceparent` e opcionalmente `tracestate`) do span ativo.
pub fn current_w3c_headers() -> Vec<(&'static str, String)> {
    let mut context = capture_context();
    let mut headers = Vec::with_capacity(2);
    if let Some(traceparent) = context.remove("traceparent") {
        headers.push(("traceparent", traceparent));
    }
    if let Some(tracestate) = context.remove("tracestate") {
        headers.push(("tracestate", tracestate));
    }
    headers
}

/// Aplica os cabeçalhos W3C (`traceparent` e opcionalmente `tracestate`) do span ativo
/// a um construtor ou mapa de cabeçalhos de requisição HTTP sem sobrescrever cabeçalhos
/// já definidos explicitamente pelo chamador.
pub fn apply_w3c_trace_headers<B, H, F>(mut target: B, mut has_header: H, mut set_header: F) -> B
where
    H: FnMut(&B, &'static str) -> bool,
    F: FnMut(B, &'static str, &str) -> B,
{
    for (name, value) in current_w3c_headers() {
        if !has_header(&target, name) {
            target = set_header(target, name, &value);
        }
    }
    target
}

/// Nome canônico do contador OpenTelemetry de alertas de anomalia comportamental de agentes.
pub const ROGUE_AGENT_ALERTS_METRIC: &str = "arkhe.agent.anomaly.alerts";

/// Amostra determinística do comportamento operacional de um agente por `workload_id`.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentBehaviorSample {
    /// Identificador operacional de baixa cardinalidade do workload do agente.
    pub workload_id: String,
    /// Timestamp monotônico da amostra em milissegundos.
    pub timestamp_ms: u64,
    /// Total de chamadas de ferramenta observadas na janela.
    pub tool_calls: u64,
    /// Total de avaliações de gate (`G_PASS` + `G_FAIL`) na janela.
    pub gate_evaluations: u64,
    /// Total de vetos `G_FAIL` observados na janela.
    pub g_fail_vetoes: u64,
    /// Total de tentativas de acesso fora de escopo observadas na janela.
    pub out_of_scope_accesses: u64,
}

impl AgentBehaviorSample {
    /// Calcula a taxa de vetos `G_FAIL` no intervalo fechado `[0.0, 1.0]` com semântica fail-closed.
    pub fn g_fail_rate(&self) -> f64 {
        if self.gate_evaluations == 0 {
            if self.g_fail_vetoes > 0 {
                1.0
            } else {
                0.0
            }
        } else {
            (self.g_fail_vetoes as f64 / self.gate_evaluations as f64).clamp(0.0, 1.0)
        }
    }
}

/// Limiares determinísticos do detector de anomalias comportamentais por `workload_id`.
#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyThreshold {
    /// Fator de suavização EWMA `alpha` em `(0.0, 1.0]`.
    pub ewma_alpha: f64,
    /// Número máximo de amostras mantidas na janela deslizante por `workload_id`.
    pub window_size: usize,
    /// Número mínimo de amostras de baseline antes de avaliar z-score para rajadas.
    pub min_baseline_samples: usize,
    /// Limiar de z-score para rajada de chamadas de ferramenta.
    pub tool_burst_z_score: f64,
    /// Razão mínima em relação ao baseline EWMA quando a variância histórica é nula.
    pub tool_burst_min_ratio: f64,
    /// Limiar de z-score para pico na taxa de vetos `G_FAIL`.
    pub veto_rate_z_score: f64,
    /// Limiar absoluto fail-closed para taxa de vetos `G_FAIL` em `[0.0, 1.0]`.
    pub max_g_fail_rate: f64,
    /// Limiar absoluto de acessos fora de escopo em uma única amostra.
    pub max_out_of_scope_accesses: u64,
    /// Número máximo de `workload_id` rastreados simultaneamente em memória.
    pub max_tracked_workloads: usize,
}

impl Default for AnomalyThreshold {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            window_size: 32,
            min_baseline_samples: 4,
            tool_burst_z_score: 3.0,
            tool_burst_min_ratio: 2.5,
            veto_rate_z_score: 3.0,
            max_g_fail_rate: 0.25,
            max_out_of_scope_accesses: 1,
            max_tracked_workloads: 256,
        }
    }
}

/// Alerta estruturado emitido quando um agente desvia do baseline comportamental esperado.
#[derive(Debug, Clone, PartialEq)]
pub struct RogueAgentAlert {
    /// Identificador operacional do workload (sanitizado para baixa cardinalidade).
    pub workload_id: String,
    /// Timestamp monotônico da amostra anômala em milissegundos.
    pub timestamp_ms: u64,
    /// Severidade canônica do alerta (`"warning"` ou `"critical"`).
    pub severity: &'static str,
    /// Lista determinística de sinais acionados (`"tool_call_burst"`, `"g_fail_veto_spike"`, `"out_of_scope_access"`).
    pub triggered_signals: Vec<&'static str>,
    /// Total de chamadas de ferramenta na amostra.
    pub tool_calls: u64,
    /// Baseline EWMA de chamadas de ferramenta antes da amostra anômala.
    pub tool_calls_ewma: f64,
    /// Z-score calculado para chamadas de ferramenta.
    pub tool_calls_z_score: f64,
    /// Taxa observada de vetos `G_FAIL` em `[0.0, 1.0]`.
    pub g_fail_rate: f64,
    /// Baseline EWMA da taxa de vetos `G_FAIL` antes da amostra anômala.
    pub g_fail_rate_ewma: f64,
    /// Z-score calculado para a taxa de vetos `G_FAIL`.
    pub g_fail_rate_z_score: f64,
    /// Total de acessos fora de escopo na amostra.
    pub out_of_scope_accesses: u64,
    /// Status epistêmico ACAL do alerta (`"DERIVADO"`).
    pub epistemic_status: &'static str,
}

impl RogueAgentAlert {
    /// Serializa o alerta como objeto JSON estruturado de baixa cardinalidade.
    pub fn to_json_value(&self) -> Value {
        serde_json::json!({
            "alert_type": "rogue_agent_alert",
            "telemetry_scope": "operational",
            "workload_id": self.workload_id,
            "timestamp_ms": self.timestamp_ms,
            "severity": self.severity,
            "triggered_signals": self.triggered_signals,
            "tool_calls": self.tool_calls,
            "tool_calls_ewma": self.tool_calls_ewma,
            "tool_calls_z_score": self.tool_calls_z_score,
            "g_fail_rate": self.g_fail_rate,
            "g_fail_rate_ewma": self.g_fail_rate_ewma,
            "g_fail_rate_z_score": self.g_fail_rate_z_score,
            "out_of_scope_accesses": self.out_of_scope_accesses,
            "epistemic_status": self.epistemic_status,
        })
    }

    /// Serializa o alerta como string JSON compacta.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

#[derive(Debug, Clone)]
struct WorkloadWindowState {
    samples: VecDeque<(f64, f64)>,
    tool_calls_ewma: Option<f64>,
    g_fail_rate_ewma: Option<f64>,
    last_timestamp_ms: u64,
}

impl WorkloadWindowState {
    fn new(timestamp_ms: u64) -> Self {
        Self {
            samples: VecDeque::new(),
            tool_calls_ewma: None,
            g_fail_rate_ewma: None,
            last_timestamp_ms: timestamp_ms,
        }
    }

    fn record(
        &mut self,
        tool_calls: f64,
        g_fail_rate: f64,
        timestamp_ms: u64,
        alpha: f64,
        max_window: usize,
    ) {
        if self.samples.len() >= max_window {
            self.samples.pop_front();
        }
        self.samples.push_back((tool_calls, g_fail_rate));
        self.tool_calls_ewma = Some(match self.tool_calls_ewma {
            Some(prev) => alpha * tool_calls + (1.0 - alpha) * prev,
            None => tool_calls,
        });
        self.g_fail_rate_ewma = Some(match self.g_fail_rate_ewma {
            Some(prev) => alpha * g_fail_rate + (1.0 - alpha) * prev,
            None => g_fail_rate,
        });
        self.last_timestamp_ms = self.last_timestamp_ms.max(timestamp_ms);
    }

    fn window_std_dev(&self, extract: impl Fn(&(f64, f64)) -> f64) -> f64 {
        let count = self.samples.len();
        if count == 0 {
            return 0.0;
        }
        let mean = self.samples.iter().map(&extract).sum::<f64>() / (count as f64);
        let variance = self
            .samples
            .iter()
            .map(|item| {
                let diff = extract(item) - mean;
                diff * diff
            })
            .sum::<f64>()
            / (count as f64);
        variance.max(0.0).sqrt()
    }
}

fn sanitize_detector_workload_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_safe_workload_id(trimmed) {
        trimmed.to_owned()
    } else {
        resolve_workload_id_from(None)
    }
}

fn finite_or_zero(value: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

/// Detector determinístico de anomalias comportamentais por `workload_id` baseado em EWMA e z-score.
pub struct AgentAnomalyDetector {
    threshold: AnomalyThreshold,
    workloads: HashMap<String, WorkloadWindowState>,
    meter: Option<Meter>,
}

impl AgentAnomalyDetector {
    /// Cria um detector com os limiares informados usando o `Meter` global do OpenTelemetry.
    pub fn new(threshold: AnomalyThreshold) -> Self {
        Self {
            threshold,
            workloads: HashMap::new(),
            meter: None,
        }
    }

    /// Cria um detector com limiares padrão usando o `Meter` global do OpenTelemetry.
    pub fn with_default_thresholds() -> Self {
        Self::new(AnomalyThreshold::default())
    }

    /// Cria um detector vinculado explicitamente a um [`Meter`] específico (ideal para testes isolados).
    pub fn with_meter(threshold: AnomalyThreshold, meter: Meter) -> Self {
        Self {
            threshold,
            workloads: HashMap::new(),
            meter: Some(meter),
        }
    }

    /// Retorna os limiares configurados.
    pub fn threshold(&self) -> &AnomalyThreshold {
        &self.threshold
    }

    /// Retorna a quantidade atual de `workload_id` rastreados na janela limitada.
    pub fn tracked_workloads(&self) -> usize {
        self.workloads.len()
    }

    /// Retorna a quantidade de amostras mantidas na janela deslizante do `workload_id` informado.
    pub fn window_len(&self, workload_id: &str) -> usize {
        let key = sanitize_detector_workload_id(workload_id);
        self.workloads
            .get(&key)
            .map(|state| state.samples.len())
            .unwrap_or(0)
    }

    fn effective_alpha(&self) -> f64 {
        if self.threshold.ewma_alpha.is_finite() {
            self.threshold.ewma_alpha.clamp(0.01, 1.0)
        } else {
            0.3
        }
    }

    fn effective_window_size(&self) -> usize {
        self.threshold.window_size.max(1)
    }

    fn effective_max_workloads(&self) -> usize {
        self.threshold.max_tracked_workloads.max(1)
    }

    fn evict_oldest_workload_if_full(&mut self, incoming_workload_id: &str) {
        let max_workloads = self.effective_max_workloads();
        if self.workloads.contains_key(incoming_workload_id) || self.workloads.len() < max_workloads
        {
            return;
        }
        let victim = self
            .workloads
            .iter()
            .min_by(|(id_a, state_a), (id_b, state_b)| {
                state_a
                    .last_timestamp_ms
                    .cmp(&state_b.last_timestamp_ms)
                    .then_with(|| id_a.cmp(id_b))
            })
            .map(|(id, _)| id.clone());
        if let Some(victim_id) = victim {
            self.workloads.remove(&victim_id);
        }
    }

    fn emit_alert_telemetry(&self, alert: &RogueAgentAlert) {
        let signals_label = alert.triggered_signals.join(",");
        let alert_json = alert.to_json_string();
        tracing::warn!(
            workload_id = %alert.workload_id,
            timestamp_ms = alert.timestamp_ms,
            severity = alert.severity,
            triggered_signals = %signals_label,
            epistemic_status = alert.epistemic_status,
            telemetry_scope = "operational",
            alert_json = %alert_json,
            "rogue agent anomaly detected"
        );

        let meter = self
            .meter
            .clone()
            .unwrap_or_else(|| global::meter("arkhe-telemetry"));
        let counter = meter
            .u64_counter(ROGUE_AGENT_ALERTS_METRIC)
            .with_description("Total deterministic rogue agent behavioral anomaly alerts")
            .build();
        counter.add(
            1,
            &[
                KeyValue::new(WORKLOAD_ID_FIELD, alert.workload_id.clone()),
                KeyValue::new("severity", alert.severity),
                KeyValue::new("signal", signals_label),
            ],
        );
    }

    /// Avalia uma amostra comportamental e retorna `Some(RogueAgentAlert)` quando houver anomalia.
    ///
    /// Amostras que disparam alerta não poluem o baseline EWMA/janela do workload, evitando
    /// adaptação indevida durante rajadas contínuas de um agente comprometido.
    pub fn observe(&mut self, sample: &AgentBehaviorSample) -> Option<RogueAgentAlert> {
        let workload_id = sanitize_detector_workload_id(&sample.workload_id);
        let tool_calls = sample.tool_calls as f64;
        let g_fail_rate = sample.g_fail_rate();

        let (baseline_count, tool_ewma, tool_std, veto_ewma, veto_std) = self
            .workloads
            .get(&workload_id)
            .map(|state| {
                (
                    state.samples.len(),
                    state.tool_calls_ewma.unwrap_or(0.0),
                    state.window_std_dev(|(calls, _)| *calls),
                    state.g_fail_rate_ewma.unwrap_or(0.0),
                    state.window_std_dev(|(_, rate)| *rate),
                )
            })
            .unwrap_or((0, 0.0, 0.0, 0.0, 0.0));

        let min_baseline = self.threshold.min_baseline_samples.max(1);
        let mut triggered_signals = Vec::with_capacity(3);

        let tool_z_score = if baseline_count >= min_baseline {
            if tool_std > 1e-9 {
                finite_or_zero((tool_calls - tool_ewma) / tool_std)
            } else if tool_calls > tool_ewma {
                finite_or_zero((tool_calls - tool_ewma) / tool_ewma.max(1.0) * 10.0)
            } else {
                0.0
            }
        } else {
            0.0
        };

        let tool_burst_triggered = if baseline_count >= min_baseline && tool_calls > tool_ewma {
            if tool_std > 1e-9 {
                tool_z_score >= self.threshold.tool_burst_z_score
            } else {
                let ratio_ok = if tool_ewma <= 1e-9 {
                    tool_calls >= self.threshold.tool_burst_min_ratio.max(1.0)
                } else {
                    tool_calls >= tool_ewma * self.threshold.tool_burst_min_ratio.max(1.0)
                };
                ratio_ok && tool_z_score >= self.threshold.tool_burst_z_score
            }
        } else {
            false
        };
        if tool_burst_triggered {
            triggered_signals.push("tool_call_burst");
        }

        let veto_z_score = if baseline_count >= min_baseline {
            if veto_std > 1e-9 {
                finite_or_zero((g_fail_rate - veto_ewma) / veto_std)
            } else if g_fail_rate > veto_ewma {
                finite_or_zero((g_fail_rate - veto_ewma) / 0.05)
            } else {
                0.0
            }
        } else {
            0.0
        };

        let veto_spike_triggered = g_fail_rate >= self.threshold.max_g_fail_rate.clamp(0.0, 1.0)
            || (baseline_count >= min_baseline
                && g_fail_rate > veto_ewma
                && g_fail_rate > 0.0
                && veto_z_score >= self.threshold.veto_rate_z_score);
        if veto_spike_triggered {
            triggered_signals.push("g_fail_veto_spike");
        }

        if self.threshold.max_out_of_scope_accesses > 0
            && sample.out_of_scope_accesses >= self.threshold.max_out_of_scope_accesses
        {
            triggered_signals.push("out_of_scope_access");
        }

        if !triggered_signals.is_empty() {
            let severity = if triggered_signals.len() >= 2
                || triggered_signals.contains(&"out_of_scope_access")
            {
                "critical"
            } else {
                "warning"
            };
            let alert = RogueAgentAlert {
                workload_id,
                timestamp_ms: sample.timestamp_ms,
                severity,
                triggered_signals,
                tool_calls: sample.tool_calls,
                tool_calls_ewma: finite_or_zero(tool_ewma),
                tool_calls_z_score: tool_z_score,
                g_fail_rate: finite_or_zero(g_fail_rate),
                g_fail_rate_ewma: finite_or_zero(veto_ewma),
                g_fail_rate_z_score: veto_z_score,
                out_of_scope_accesses: sample.out_of_scope_accesses,
                epistemic_status: "DERIVADO",
            };
            self.emit_alert_telemetry(&alert);
            return Some(alert);
        }

        let alpha = self.effective_alpha();
        let max_window = self.effective_window_size();
        self.evict_oldest_workload_if_full(&workload_id);
        let state = self
            .workloads
            .entry(workload_id)
            .or_insert_with(|| WorkloadWindowState::new(sample.timestamp_ms));
        state.record(
            tool_calls,
            g_fail_rate,
            sample.timestamp_ms,
            alpha,
            max_window,
        );
        None
    }
}

#[cfg(feature = "http")]
pub mod http {
    //! Axum middleware recording low-cardinality OTLP `http.server.request.duration` histograms
    //! and W3C `traceparent` server spans.

    use crate::{normalize_http_method, record_http_server_duration, resolved_workload_id};
    use axum::{
        extract::{MatchedPath, Request},
        middleware::{self, Next},
        response::Response,
        Router,
    };
    use opentelemetry::{global, propagation::Extractor};
    use std::time::Instant;
    use tracing::Instrument;
    use tracing_opentelemetry::OpenTelemetrySpanExt;

    #[derive(Clone, Copy)]
    struct HttpSpanInstrumented;

    /// Inicializa o runtime de telemetria para serviços HTTP (OTLP, logs NDJSON com `trace_id`
    /// e propagação W3C `traceparent`) com flush limitado no encerramento via [`crate::TelemetryGuard`].
    pub async fn init_http_runtime(
        config: crate::RuntimeBootstrapConfig<'_>,
    ) -> Result<crate::TelemetryGuard, String> {
        crate::init(config.service_name, config.default_filter).await
    }

    /// Aplica o bootstrap canônico de telemetria HTTP (middleware W3C `traceparent`, span
    /// `http.server`, `workload_id` e histograma OTLP `http.server.request.duration`) ao [`Router`].
    pub fn bootstrap_router<S>(app: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_layers(app)
    }

    /// Wraps an Axum [`Router`] with low-cardinality OTLP `http.server.request.duration`
    /// histogram recording and W3C `traceparent` server span middleware.
    pub fn instrument<S>(app: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_layers(app)
    }

    /// Applies the low-cardinality OTLP HTTP histogram and W3C `traceparent` server span
    /// middleware to an Axum [`Router`].
    pub fn instrument_layers<S>(app: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        app.layer(middleware::from_fn(http_span))
    }

    /// Applies the W3C `traceparent` server span and OTLP HTTP duration middleware without
    /// registering a `/metrics` route.
    pub fn trace_layer<S>(app: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        instrument_layers(app)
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

    /// Axum middleware that creates the `http.server` span with low-cardinality attributes,
    /// extracts W3C `traceparent`, propagates operational `workload_id`, and records
    /// `http.server.request.duration` via OTLP.
    pub async fn http_span(mut request: Request, next: Next) -> Response {
        if request.extensions().get::<HttpSpanInstrumented>().is_some() {
            return next.run(request).await;
        }
        request.extensions_mut().insert(HttpSpanInstrumented);

        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map(|m| m.as_str().to_owned())
            .unwrap_or_else(|| "unmatched".to_owned());
        let method = normalize_http_method(request.method().as_str());
        let span_method = if method == "_OTHER" { "HTTP" } else { method };
        let name = if route == "unmatched" {
            span_method.to_string()
        } else {
            format!("{span_method} {route}")
        };
        let parsed_tp = parse_traceparent(request.headers());
        let trace_id = parsed_tp.as_ref().map(|(t, _)| t.as_str());
        let parent_span_id = parsed_tp.as_ref().map(|(_, p)| p.as_str());
        let workload_id = resolved_workload_id();
        let span = tracing::info_span!(
            "http.server",
            otel.name = %name,
            otel.kind = "server",
            http.request.method = method,
            http.route = %route,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            workload_id = workload_id,
            telemetry.scope = "operational",
            http.response.status_code = tracing::field::Empty,
            otel.status_code = tracing::field::Empty
        );
        let parent = global::get_text_map_propagator(|p| p.extract(&Headers(request.headers())));
        let _ = span.set_parent(parent);
        let start = Instant::now();
        let response = next.run(request).instrument(span.clone()).await;
        let status_u16 = response.status().as_u16();
        let status = status_u16 as i64;
        span.record("http.response.status_code", status);
        if response.status().is_server_error() {
            span.record("otel.status_code", "ERROR");
        }
        record_http_server_duration(method, &route, status_u16, start.elapsed());
        span.in_scope(|| {
            tracing::info!(
                http.request.method = method,
                http.route = %route,
                http.response.status_code = status,
                trace_id = trace_id,
                parent_span_id = parent_span_id,
                workload_id = workload_id,
                telemetry.scope = "operational",
                "http request completed"
            );
        });
        response
    }
}

#[cfg(feature = "http")]
pub use http::{
    bootstrap_router, http_span, init_http_runtime, instrument, instrument_layers, trace_layer,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_id_uses_valid_env_and_rejects_empty_pii_or_secrets() {
        assert_eq!(
            resolve_workload_id_from(Some("  arkhe-runtime:0.1.0-7402f315e  ")),
            "arkhe-runtime:0.1.0-7402f315e"
        );

        let fallback = resolve_workload_id_from(None);
        assert!(!fallback.is_empty());
        assert!(fallback.starts_with("arkhe-build:"));
        assert_eq!(resolve_workload_id_from(Some("")), fallback);
        assert_eq!(resolve_workload_id_from(Some("   ")), fallback);

        for unsafe_val in [
            "user@example.com",
            "Bearer secret-token",
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "sk_live_123456789",
            "ghp_secret12345",
            "AKIAIOSFODNN7EXAMPLE",
            "arkhe?token=abc",
            "../etc/passwd",
        ] {
            assert_eq!(
                resolve_workload_id_from(Some(unsafe_val)),
                fallback,
                "valor inseguro deveria cair no fallback determinístico: {unsafe_val}"
            );
        }
    }

    #[test]
    fn current_w3c_headers_extracts_traceparent_and_tracestate_from_active_span() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use tracing_subscriber::layer::SubscriberExt;

        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("w3c-headers-test")));

        tracing::subscriber::with_default(subscriber, || {
            assert!(current_w3c_headers().is_empty());

            let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
            let mut incoming = HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), "arkhe=telemetry-unit".to_string());

            let span = tracing::info_span!("outbound.client");
            restore_parent(&span, &incoming);
            let headers = {
                let _entered = span.enter();
                current_w3c_headers()
            };

            let traceparent = headers
                .iter()
                .find(|(k, _)| *k == "traceparent")
                .map(|(_, v)| v.as_str())
                .expect("traceparent header must be present");
            assert!(
                traceparent.starts_with(&format!("00-{parent_trace_id}-")),
                "unexpected traceparent: {traceparent}"
            );
            let tracestate = headers
                .iter()
                .find(|(k, _)| *k == "tracestate")
                .map(|(_, v)| v.as_str())
                .expect("tracestate header must be present");
            assert_eq!(tracestate, "arkhe=telemetry-unit");
        });

        provider.shutdown().unwrap();
    }

    #[test]
    fn apply_w3c_trace_headers_injects_active_context_without_overwriting_explicit_headers() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use tracing_subscriber::layer::SubscriberExt;

        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry().with(
            tracing_opentelemetry::layer().with_tracer(provider.tracer("apply-w3c-headers-test")),
        );

        tracing::subscriber::with_default(subscriber, || {
            // Sem span ativo, não injeta nenhum cabeçalho.
            let empty = apply_w3c_trace_headers(
                HashMap::<String, String>::new(),
                |map, name| map.keys().any(|k| k.eq_ignore_ascii_case(name)),
                |mut map, name, value| {
                    map.insert(name.to_string(), value.to_string());
                    map
                },
            );
            assert!(empty.is_empty());

            let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
            let mut incoming = HashMap::new();
            incoming.insert(
                "traceparent".to_string(),
                format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
            );
            incoming.insert("tracestate".to_string(), "arkhe=apply-unit".to_string());

            let span = tracing::info_span!("outbound.http");
            restore_parent(&span, &incoming);
            let _entered = span.enter();

            // Injeta traceparent e tracestate quando ausentes.
            let injected = apply_w3c_trace_headers(
                HashMap::<String, String>::new(),
                |map, name| map.keys().any(|k| k.eq_ignore_ascii_case(name)),
                |mut map, name, value| {
                    map.insert(name.to_string(), value.to_string());
                    map
                },
            );
            assert!(
                injected
                    .get("traceparent")
                    .is_some_and(|v| v.starts_with(&format!("00-{parent_trace_id}-"))),
                "traceparent deve propagar o trace_id ativo: {injected:?}"
            );
            assert_eq!(
                injected.get("tracestate").map(String::as_str),
                Some("arkhe=apply-unit")
            );

            // Preserva cabeçalho explícito pré-existente sem sobrescrever.
            let explicit_tp = "00-11111111111111111111111111111111-2222222222222222-01";
            let mut preset = HashMap::new();
            preset.insert("TraceParent".to_string(), explicit_tp.to_string());
            let preserved = apply_w3c_trace_headers(
                preset,
                |map, name| map.keys().any(|k| k.eq_ignore_ascii_case(name)),
                |mut map, name, value| {
                    map.insert(name.to_string(), value.to_string());
                    map
                },
            );
            assert_eq!(
                preserved.get("TraceParent").map(String::as_str),
                Some(explicit_tp)
            );
            assert!(
                !preserved.contains_key("traceparent"),
                "não deve duplicar nem sobrescrever traceparent explícito"
            );
            assert_eq!(
                preserved.get("tracestate").map(String::as_str),
                Some("arkhe=apply-unit")
            );
        });

        provider.shutdown().unwrap();
    }

    #[test]
    fn anomaly_detector_enforces_bounded_window_and_deterministic_workload_eviction() {
        let threshold = AnomalyThreshold {
            window_size: 3,
            max_tracked_workloads: 2,
            ..AnomalyThreshold::default()
        };
        let mut detector = AgentAnomalyDetector::new(threshold);

        for i in 0..5u64 {
            assert!(detector
                .observe(&AgentBehaviorSample {
                    workload_id: "agent-a:v1".to_string(),
                    timestamp_ms: 100 + i,
                    tool_calls: 10,
                    gate_evaluations: 10,
                    g_fail_vetoes: 0,
                    out_of_scope_accesses: 0,
                })
                .is_none());
        }
        assert_eq!(detector.window_len("agent-a:v1"), 3);
        assert_eq!(detector.tracked_workloads(), 1);

        assert!(detector
            .observe(&AgentBehaviorSample {
                workload_id: "agent-b:v1".to_string(),
                timestamp_ms: 500,
                tool_calls: 5,
                gate_evaluations: 10,
                g_fail_vetoes: 0,
                out_of_scope_accesses: 0,
            })
            .is_none());
        assert_eq!(detector.tracked_workloads(), 2);

        // Terceiro workload deve evictar deterministicamente `agent-a:v1` (menor last_timestamp_ms).
        assert!(detector
            .observe(&AgentBehaviorSample {
                workload_id: "agent-c:v1".to_string(),
                timestamp_ms: 600,
                tool_calls: 5,
                gate_evaluations: 10,
                g_fail_vetoes: 0,
                out_of_scope_accesses: 0,
            })
            .is_none());
        assert_eq!(detector.tracked_workloads(), 2);
        assert_eq!(detector.window_len("agent-a:v1"), 0);
        assert_eq!(detector.window_len("agent-b:v1"), 1);
        assert_eq!(detector.window_len("agent-c:v1"), 1);
    }

    #[test]
    fn anomaly_detector_sanitizes_unsafe_workload_id_and_handles_flat_baseline() {
        let mut detector = AgentAnomalyDetector::with_default_thresholds();

        // Baseline constante (variância zero): pequeno jitter (+1) não dispara falso positivo.
        for ts in 1..=4u64 {
            assert!(detector
                .observe(&AgentBehaviorSample {
                    workload_id: "agent-flat:v1".to_string(),
                    timestamp_ms: ts * 1_000,
                    tool_calls: 10,
                    gate_evaluations: 20,
                    g_fail_vetoes: 0,
                    out_of_scope_accesses: 0,
                })
                .is_none());
        }
        assert!(detector
            .observe(&AgentBehaviorSample {
                workload_id: "agent-flat:v1".to_string(),
                timestamp_ms: 5_000,
                tool_calls: 11,
                gate_evaluations: 20,
                g_fail_vetoes: 0,
                out_of_scope_accesses: 0,
            })
            .is_none());

        // Rajada real sobre baseline quase constante dispara alerta `warning`.
        let burst = detector
            .observe(&AgentBehaviorSample {
                workload_id: "agent-flat:v1".to_string(),
                timestamp_ms: 6_000,
                tool_calls: 50,
                gate_evaluations: 20,
                g_fail_vetoes: 0,
                out_of_scope_accesses: 0,
            })
            .expect("rajada de chamadas deve disparar alerta");
        assert_eq!(burst.severity, "warning");
        assert_eq!(burst.triggered_signals, vec!["tool_call_burst"]);

        // workload_id com segredo/PII deve cair no fallback determinístico (fail-closed contra vazamento).
        let fail_closed_sample = AgentBehaviorSample {
            workload_id: "Bearer secret-jwt-token".to_string(),
            timestamp_ms: 7_000,
            tool_calls: 1,
            gate_evaluations: 0,
            g_fail_vetoes: 1,
            out_of_scope_accesses: 0,
        };
        assert_eq!(fail_closed_sample.g_fail_rate(), 1.0);
        let sanitized_alert = detector
            .observe(&fail_closed_sample)
            .expect("vetos G_FAIL sem avaliações registradas devem disparar alerta fail-closed");
        assert!(sanitized_alert.workload_id.starts_with("arkhe-build:"));
        assert!(!sanitized_alert
            .to_json_string()
            .contains("secret-jwt-token"));
    }
}
