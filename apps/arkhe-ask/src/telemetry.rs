//! Public low-cardinality HTTP metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.

use axum::Router;
use std::sync::Once;

pub use arkhe_telemetry::{capture_context, restore_parent, shutdown_signal, TelemetryGuard};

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
        metrics::describe_gauge!(
            "arkhe_ask_outbox_pending_rows",
            "Number of unrelayed rows currently pending in ask_verified_outbox"
        );
        metrics::describe_counter!(
            "arkhe_outbox_worker_retries_total",
            "Total Kafka outbox worker retry attempts by stage"
        );
        metrics::describe_counter!(
            "arkhe_ask_worker_retries_total",
            "Total Kafka outbox worker retry attempts by phase"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_consumer_offset_lag",
            "Aggregate Kafka consumer offset lag across all partitions"
        );
        metrics::describe_gauge!(
            "arkhe_ask_kafka_offset_lag",
            "Aggregate Kafka consumer offset lag across all partitions"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_consumer_partition_offset_lag",
            "Per-partition Kafka consumer offset lag between high watermark and durable cursor"
        );
        metrics::describe_counter!(
            "arkhe_kafka_dlq_published_total",
            "Total poison-pill Kafka records published to the dead-letter topic by reason"
        );
        metrics::describe_gauge!(
            "arkhe_db_pool_connections",
            "Current PostgreSQL connection pool size by pool role and state"
        );
    });
}

pub fn record_outbox_pending_rows(pending: u64) {
    metrics::gauge!("arkhe_outbox_pending_rows").set(pending as f64);
    metrics::gauge!("arkhe_ask_outbox_pending_rows").set(pending as f64);
}

pub fn record_outbox_worker_retry(stage: &'static str) {
    metrics::counter!("arkhe_outbox_worker_retries_total", "stage" => stage).increment(1);
    metrics::counter!("arkhe_ask_worker_retries_total", "phase" => stage).increment(1);
}

pub fn record_kafka_consumer_offset_lag(lag: u64) {
    metrics::gauge!("arkhe_kafka_consumer_offset_lag").set(lag as f64);
    metrics::gauge!("arkhe_ask_kafka_offset_lag").set(lag as f64);
}

pub fn record_kafka_partition_offset_lag(partition: i32, lag: u64) {
    metrics::gauge!(
        "arkhe_kafka_consumer_partition_offset_lag",
        "partition" => partition.to_string()
    )
    .set(lag as f64);
}

pub fn record_kafka_dlq_published(reason: &'static str) {
    metrics::counter!("arkhe_kafka_dlq_published_total", "reason" => reason).increment(1);
}

pub fn record_db_pool_metrics(pool_name: &'static str, pool: &sqlx::PgPool) {
    let total = pool.size() as u64;
    let idle = pool.num_idle() as u64;
    let active = total.saturating_sub(idle);
    metrics::gauge!("arkhe_db_pool_connections", "pool" => pool_name, "state" => "total")
        .set(total as f64);
    metrics::gauge!("arkhe_db_pool_connections", "pool" => pool_name, "state" => "idle")
        .set(idle as f64);
    metrics::gauge!("arkhe_db_pool_connections", "pool" => pool_name, "state" => "active")
        .set(active as f64);
}

pub fn instrument(app: Router) -> Router {
    describe_ask_metrics();
    arkhe_telemetry::instrument(app)
}

pub async fn init() -> Result<TelemetryGuard, String> {
    arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await
}
