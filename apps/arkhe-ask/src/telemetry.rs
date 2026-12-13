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
use metrics_exporter_prometheus::PrometheusHandle;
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

use axum::Router;
use std::sync::Once;

pub use arkhe_telemetry::{capture_context, restore_parent, shutdown_signal, TelemetryGuard};

fn metrics() -> &'static PrometheusHandle {
    let handle = arkhe_observability::prometheus_handle();
    static DESCRIBED: OnceLock<()> = OnceLock::new();
    DESCRIBED.get_or_init(|| {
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
    });
    handle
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
    let app = app.route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                handle.run_upkeep();
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        arkhe_observability::PROMETHEUS_CONTENT_TYPE,
                    )],
                    handle.render(),
                )
            }
        }),
    );
    arkhe_observability::apply_http_metrics_layer(app, "arkhe-ask")
        .layer(layer)
        .layer(middleware::from_fn(http_span))
}

pub fn instrument(app: Router) -> Router {
    describe_ask_metrics();
    arkhe_telemetry::instrument(app)
}

pub async fn init() -> Result<TelemetryGuard, String> {
    arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await
}
