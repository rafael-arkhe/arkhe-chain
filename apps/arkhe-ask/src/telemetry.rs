//! Public low-cardinality OTLP push metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.

use axum::{routing::get, Router};
use opentelemetry::KeyValue;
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
        metrics::describe_counter!(
            "arkhe_outbox_lag_sample_retries_total",
            "Total background Kafka partition lag sampling retry attempts"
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
        metrics::describe_counter!(
            "arkhe_kafka_poison_pills_total",
            "Total Kafka poison-pill records quarantined by permanent error reason"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_quarantine_rows",
            "Current number of quarantined Kafka records in ask_kafka_quarantine"
        );
        metrics::describe_gauge!(
            "arkhe_kafka_consumer_halted",
            "1 when the Kafka proof consumer is latched halted due to a permanent poison-pill error, 0 otherwise"
        );
        metrics::describe_gauge!(
            "arkhe_ask_chunks_table_rows",
            "Estimated live row count in chunks table (partitioning trigger at 5,000,000 rows)"
        );
        metrics::describe_histogram!(
            crate::ASK_STREAM_TTFT_MS_METRIC,
            "Time to first SSE frame in milliseconds for POST /v1/ask/stream (verified-only post-verification streaming)"
        );
        metrics::describe_counter!(
            arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
            "Total de rejeições fail-closed anti-chaff e anti-duplicação no RAG (MITRE ATLAS AML.T0043)"
        );
        metrics::describe_counter!(
            arkhe_rag::retrieval::METRIC_RAG_SECURITY_REJECTIONS_TOTAL,
            "Total de rejeições fail-closed de segurança e isolamento row-level no RAG (MITRE ATLAS Collection)"
        );
        metrics::gauge!("arkhe_kafka_consumer_halted").set(0.0);
    });
}

pub fn record_outbox_pending_rows(pending: u64) {
    metrics::gauge!("arkhe_outbox_pending_rows").set(pending as f64);
    metrics::gauge!("arkhe_ask_outbox_pending_rows").set(pending as f64);
    arkhe_telemetry::meter("arkhe-ask")
        .u64_gauge("arkhe.outbox.pending_rows")
        .with_description("Number of unrelayed rows currently pending in ask_verified_outbox")
        .build()
        .record(pending, &[]);
}

pub fn record_outbox_worker_retry(stage: &'static str) {
    metrics::counter!("arkhe_outbox_worker_retries_total", "stage" => stage).increment(1);
    metrics::counter!("arkhe_ask_worker_retries_total", "phase" => stage).increment(1);
    arkhe_telemetry::meter("arkhe-ask")
        .u64_counter("arkhe.outbox.worker_retries")
        .with_description("Total Kafka outbox worker retry attempts by stage")
        .build()
        .add(1, &[KeyValue::new("stage", stage)]);
}

pub fn record_outbox_lag_sample_retry() {
    metrics::counter!("arkhe_outbox_lag_sample_retries_total").increment(1);
    arkhe_telemetry::meter("arkhe-ask")
        .u64_counter("arkhe.outbox.lag_sample_retries")
        .with_description("Total background Kafka partition lag sampling retry attempts")
        .build()
        .add(1, &[]);
}

pub fn record_kafka_consumer_offset_lag(lag: u64) {
    metrics::gauge!("arkhe_kafka_consumer_offset_lag").set(lag as f64);
    metrics::gauge!("arkhe_ask_kafka_offset_lag").set(lag as f64);
    arkhe_telemetry::meter("arkhe-ask")
        .u64_gauge("arkhe.kafka.consumer_offset_lag")
        .with_description(
            "Kafka consumer offset lag between partition high watermark and durable cursor",
        )
        .build()
        .record(lag, &[]);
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

pub fn record_kafka_poison_pill(reason: &'static str) {
    metrics::counter!("arkhe_kafka_poison_pills_total", "reason" => reason).increment(1);
}

pub fn record_kafka_quarantine_rows(rows: u64) {
    metrics::gauge!("arkhe_kafka_quarantine_rows").set(rows as f64);
}

pub fn set_kafka_consumer_halted(halted: bool) {
    metrics::gauge!("arkhe_kafka_consumer_halted").set(if halted { 1.0 } else { 0.0 });
}

/// Publica a estimativa de linhas vivas da tabela `chunks` (gatilho de
/// particionamento `HASH(tenant_id)` em `CHUNKS_PARTITION_ROW_THRESHOLD`).
pub fn record_chunks_table_rows(rows: u64) {
    describe_ask_metrics();
    metrics::gauge!("arkhe_ask_chunks_table_rows").set(rows as f64);
    arkhe_telemetry::meter("arkhe-ask")
        .u64_gauge("arkhe.ask.chunks.table_rows")
        .with_description(
            "Estimated live row count in chunks table (partitioning trigger at 5,000,000 rows)",
        )
        .build()
        .record(rows, &[]);
}

/// Registra a latência até o primeiro evento SSE (`arkhe_ask_stream_ttft_ms`)
/// emitido por `POST /v1/ask/stream` (modo `verified-only`).
pub fn record_ask_stream_ttft_ms(ttft_ms: f64, outcome: &'static str) {
    describe_ask_metrics();
    let clamped = if ttft_ms.is_finite() && ttft_ms >= 0.0 {
        ttft_ms
    } else {
        0.0
    };
    metrics::histogram!(crate::ASK_STREAM_TTFT_MS_METRIC, "outcome" => outcome).record(clamped);
    arkhe_telemetry::meter("arkhe-ask")
        .f64_histogram("arkhe.ask.stream.ttft_ms")
        .with_description(
            "Time to first SSE frame in milliseconds for POST /v1/ask/stream (verified-only)",
        )
        .build()
        .record(clamped, &[KeyValue::new("outcome", outcome)]);
}

/// Sincroniza os contadores internos de rejeições anti-chaff do `arkhe-rag` por `tenant_id`
/// (`arkhe_rag_chaff_rejections_total{tenant_id="..."}`, com teto rígido de cardinalidade
/// [`arkhe_rag::MAX_TRACKED_CHAFF_TENANTS`] e bucket de overflow `"__other__"`) com o registro
/// Prometheus antes da renderização de `/metrics`.
pub fn sync_rag_chaff_rejections_metric() -> u64 {
    describe_ask_metrics();
    let total = arkhe_rag::rag_chaff_rejections_total();
    for (tenant_id, count) in arkhe_rag::rag_chaff_rejections_by_tenant() {
        metrics::counter!(
            arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
            "tenant_id" => tenant_id
        )
        .absolute(count);
    }
    total
}

/// Sincroniza o contador atômico interno de rejeições de segurança/isolamento row-level do `arkhe-rag`
/// (`arkhe_rag_security_rejections_total`) com o registro Prometheus antes da renderização de `/metrics`.
pub fn sync_rag_security_rejections_metric() -> u64 {
    describe_ask_metrics();
    let total = arkhe_rag::retrieval::rag_security_rejections_total();
    metrics::counter!(arkhe_rag::retrieval::METRIC_RAG_SECURITY_REJECTIONS_TOTAL).absolute(total);
    total
}

pub fn instrument(app: Router) -> Router {
    describe_ask_metrics();
    let app = app.route(
        "/metrics",
        get(|| async {
            let _ = sync_rag_chaff_rejections_metric();
            let _ = sync_rag_security_rejections_metric();
            (
                [(
                    axum::http::header::CONTENT_TYPE,
                    arkhe_observability::PROMETHEUS_CONTENT_TYPE,
                )],
                arkhe_observability::render_metrics(),
            )
        }),
    );
    arkhe_telemetry::instrument(app)
}

pub async fn init() -> Result<TelemetryGuard, String> {
    arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn metrics_exposes_rag_chaff_rejections_total() {
        let before = arkhe_rag::rag_chaff_rejections_total();
        let mut guard =
            arkhe_rag::TenantChaffGuard::new(arkhe_rag::TenantIngestionPolicy::default())
                .expect("política padrão anti-chaff deve ser válida");
        let err = guard
            .admit_texts("tenant-metrics-test", ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
            .expect_err("payload de baixa entropia deve ser rejeitado fail-closed");
        assert_eq!(err.reason, arkhe_rag::ChaffRejectionReason::LowEntropyChaff);

        let after = arkhe_rag::rag_chaff_rejections_total();
        assert!(
            after > before,
            "contador interno arkhe_rag_chaff_rejections_total deve avançar após rejeição"
        );

        let app = instrument(Router::new());
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("requisição /metrics válida"),
            )
            .await
            .expect("rota /metrics deve responder");
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("corpo de /metrics legível")
            .to_bytes();
        let body = String::from_utf8(bytes.to_vec()).expect("texto UTF-8 válido em /metrics");

        let unlabeled_prefix = format!("{} ", arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL);
        assert!(
            !body
                .lines()
                .any(|line| !line.starts_with('#') && line.starts_with(&unlabeled_prefix)),
            "série sem label `{unlabeled_prefix}...` não deve ser emitida em /metrics:\n{body}"
        );

        let expected_series = format!(
            "{}{{tenant_id=\"tenant-metrics-test\"}}",
            arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL
        );
        let metric_line = body
            .lines()
            .find(|line| !line.starts_with('#') && line.starts_with(&expected_series))
            .unwrap_or_else(|| {
                panic!("métrica `{expected_series}` ausente no endpoint HTTP GET /metrics:\n{body}")
            });
        let value: u64 = metric_line
            .split_whitespace()
            .last()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| {
                panic!("valor inválido para métrica Prometheus na linha: {metric_line}")
            });
        assert!(
            value >= 1,
            "valor exportado em /metrics ({value}) para `{expected_series}` deve ser >= 1"
        );

        // Valida teto rígido de cardinalidade (MAX_TRACKED_CHAFF_TENANTS) e agregação no bucket "__other__".
        for idx in 0..(arkhe_rag::MAX_TRACKED_CHAFF_TENANTS + 5) {
            let synthetic_tenant = format!("tenant-cap-test-{idx:04}");
            let cap_err = guard
                .admit_texts(&synthetic_tenant, ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])
                .expect_err("payload de baixa entropia deve ser rejeitado fail-closed");
            assert_eq!(
                cap_err.reason,
                arkhe_rag::ChaffRejectionReason::LowEntropyChaff
            );
        }

        let cap_response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("requisição /metrics válida"),
            )
            .await
            .expect("rota /metrics deve responder");
        assert_eq!(cap_response.status(), StatusCode::OK);

        let cap_bytes = cap_response
            .into_body()
            .collect()
            .await
            .expect("corpo de /metrics legível")
            .to_bytes();
        let cap_body =
            String::from_utf8(cap_bytes.to_vec()).expect("texto UTF-8 válido em /metrics");

        let other_series = format!(
            "{}{{tenant_id=\"{}\"}}",
            arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
            arkhe_rag::CHAFF_TENANT_OVERFLOW_BUCKET
        );
        let other_line = cap_body
            .lines()
            .find(|line| !line.starts_with('#') && line.starts_with(&other_series))
            .unwrap_or_else(|| {
                panic!(
                    "bucket de overflow `{other_series}` ausente em GET /metrics após exceder MAX_TRACKED_CHAFF_TENANTS:\n{cap_body}"
                )
            });
        let other_value: u64 = other_line
            .split_whitespace()
            .last()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| {
                panic!("valor inválido para bucket de overflow na linha: {other_line}")
            });
        assert!(
            other_value >= 5,
            "bucket `{other_series}` deveria agregar excedentes (>= 5), obtido: {other_value}"
        );

        let labeled_prefix = format!("{}{{", arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL);
        let total_series = cap_body
            .lines()
            .filter(|line| !line.starts_with('#') && line.starts_with(&labeled_prefix))
            .count();
        assert!(
            total_series <= arkhe_rag::MAX_TRACKED_CHAFF_TENANTS + 1,
            "cardinalidade de `{}` ({total_series}) excedeu teto MAX_TRACKED_CHAFF_TENANTS + 1 ({})",
            arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
            arkhe_rag::MAX_TRACKED_CHAFF_TENANTS + 1
        );
    }
}
