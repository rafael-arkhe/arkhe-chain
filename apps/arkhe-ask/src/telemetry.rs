//! Public low-cardinality HTTP metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.

use axum::Router;
use std::sync::Once;

pub use arkhe_telemetry::{capture_context, restore_parent, shutdown_signal};

pub struct TelemetryGuard {
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl TelemetryGuard {
    pub async fn shutdown(self) {
        if let Some(provider) = self.provider {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = provider.shutdown();
            })
            .await;
        }
    }
}

fn describe_ask_metrics() {
    static DESCRIBED: Once = Once::new();
    DESCRIBED.call_once(|| {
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
            "Total permanent Kafka poison-pill records that halted proof consumption, labeled by reason"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_consumer_halted",
            "1 when the Kafka proof consumer is latched halted due to a permanent poison-pill error, 0 otherwise"
        );
        metrics::gauge!("arkhe_kafka_consumer_halted").set(0.0);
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

pub fn set_kafka_consumer_halted(halted: bool) {
    metrics::gauge!("arkhe_kafka_consumer_halted").set(if halted { 1.0 } else { 0.0 });
}

pub fn instrument(app: Router) -> Router {
    let app = arkhe_telemetry::http::instrument(app);
    describe_ask_metrics();
    app
}

pub async fn init() -> Result<TelemetryGuard, String> {
    let provider = arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await?;
    Ok(TelemetryGuard { provider })
}
