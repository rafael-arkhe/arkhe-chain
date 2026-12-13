//! Public low-cardinality HTTP metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.

use axum::Router;
use std::sync::OnceLock;

pub use arkhe_telemetry::{capture_context, restore_parent, shutdown_signal, TelemetryGuard};

fn describe_ask_metrics() {
    let _ = arkhe_observability::prometheus_handle();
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
        metrics::describe_counter!(
            "arkhe_kafka_poison_pills_total",
            "Total Kafka poison-pill records quarantined by permanent error reason"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_quarantine_rows",
            "Current number of quarantined Kafka records in ask_kafka_quarantine"
        );
    });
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

pub fn record_kafka_poison_pill(reason: &'static str) {
    metrics::counter!("arkhe_kafka_poison_pills_total", "reason" => reason).increment(1);
}

pub fn record_kafka_quarantine_rows(rows: u64) {
    metrics::gauge!("arkhe_kafka_quarantine_rows").set(rows as f64);
}

pub fn instrument(app: Router) -> Router {
    let app = arkhe_telemetry::instrument(app);
    describe_ask_metrics();
    arkhe_telemetry::instrument_with_service(app, "arkhe-ask")
}

pub async fn init() -> Result<TelemetryGuard, String> {
    arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await
}
