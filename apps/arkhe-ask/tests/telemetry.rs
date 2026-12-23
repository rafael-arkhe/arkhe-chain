use arkhe_ask::{
    events::ProofJournal,
    pipeline::{CitationProof, StoredChunk},
    providers::{EchoProvider, InMemoryStore},
    router_with_journal,
};
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_sdk::{
    metrics::{InMemoryMetricExporter, SdkMeterProvider},
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::sync::Arc;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

struct Journal;
#[async_trait]
impl ProofJournal for Journal {
    async fn record(&self, _proof: &CitationProof) -> Result<String, String> {
        Ok("test-receipt-id".into())
    }
}

#[tokio::test]
async fn metrics_and_spans_include_failures_and_pipeline_without_sensitive_labels() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let metric_exporter = InMemoryMetricExporter::default();
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter.clone())
        .build();
    global::set_meter_provider(meter_provider.clone());
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")));
    let app = router_with_journal(
        Box::new(InMemoryStore {
            chunks: vec![StoredChunk {
                tenant_id: "tenant-sensitive".into(),
                id: "e1".into(),
                text: "Melbourne is in Victoria.".into(),
            }],
        }),
        Box::new(EchoProvider),
        None,
        Arc::new(Journal),
    );
    let request = Request::post("/v1/ask?secret_query_marker=1")
        .header("content-type", "application/json")
        .header("x-tenant-id", "tenant-sensitive")
        .header("authorization", "Bearer token-sensitive")
        .header(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        )
        .body(Body::from(r#"{"query":"body-sensitive"}"#))
        .unwrap();
    async {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await.unwrap();
        let unauthorized = app
            .clone()
            .oneshot(
                Request::post("/v1/ask")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"query":"x"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        unauthorized.into_body().collect().await.unwrap();
        app.clone()
            .oneshot(
                Request::get("/unknown/path-sensitive")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
        let rag_rejections_before = arkhe_rag::retrieval::rag_security_rejections_total();
        let security_ctx = arkhe_rag::retrieval::RetrievalSecurityContext::new(
            "tenant-sensitive",
            ["analyst"],
            arkhe_rag::retrieval::ClearanceLevel::Internal,
        )
        .unwrap();
        let filtered = arkhe_rag::retrieval::filter_authorized_chunks(
            &security_ctx,
            &[arkhe_rag::retrieval::RetrievedChunkCandidate {
                chunk_id: "cross-tenant-deny".into(),
                score: 0.99,
                text: "body-sensitive".into(),
                tenant_id: Some("tenant-other".into()),
                clearance_level: Some(arkhe_rag::retrieval::ClearanceLevel::Public),
                allowed_roles: std::collections::BTreeSet::new(),
                expires_at_ms: None,
            }],
        )
        .unwrap();
        assert!(filtered.authorized.is_empty());
        assert_eq!(filtered.rejections.len(), 1);
        let rag_rejections_after = arkhe_rag::retrieval::rag_security_rejections_total();
        assert!(
            rag_rejections_after > rag_rejections_before,
            "contador arkhe_rag_security_rejections_total deve incrementar após rejeição cross-tenant"
        );
        let response = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain"));
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let metrics = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(metrics.contains("arkhe_gate_decisions_total"));
        let rag_sec_line = metrics
            .lines()
            .find(|line| {
                !line.starts_with('#')
                    && line.starts_with(arkhe_rag::retrieval::METRIC_RAG_SECURITY_REJECTIONS_TOTAL)
            })
            .unwrap_or_else(|| {
                panic!("métrica arkhe_rag_security_rejections_total ausente em /metrics:\n{metrics}")
            });
        let rag_sec_val: u64 = rag_sec_line
            .split_whitespace()
            .last()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("valor inválido na linha Prometheus: {rag_sec_line}"));
        assert!(
            rag_sec_val >= rag_rejections_after,
            "valor exportado ({rag_sec_val}) deve refletir o contador interno ({rag_rejections_after})"
        );
        for secret in [
            "tenant-sensitive",
            "token-sensitive",
            "secret_query_marker",
            "body-sensitive",
            "path-sensitive",
        ] {
            assert!(!metrics.contains(secret), "metric leaked {secret}");
        }
    }
    .with_subscriber(subscriber)
    .await;
    meter_provider.force_flush().unwrap();
    let exported_metrics = metric_exporter.get_finished_metrics().unwrap();
    let metrics_debug = format!("{exported_metrics:?}");
    assert!(
        metrics_debug.contains("http.server.request.duration"),
        "missing OTLP http.server.request.duration histogram: {metrics_debug}"
    );
    assert!(
        metrics_debug.contains("http.response.status_code"),
        "missing http.response.status_code attribute"
    );
    assert!(
        metrics_debug.contains("401"),
        "missing 401 status code in OTLP HTTP metrics"
    );
    assert!(
        metrics_debug.contains("unmatched"),
        "missing unmatched route in OTLP HTTP metrics"
    );
    for secret in [
        "tenant-sensitive",
        "token-sensitive",
        "secret_query_marker",
        "body-sensitive",
        "path-sensitive",
    ] {
        assert!(
            !metrics_debug.contains(secret),
            "OTLP metric leaked {secret}"
        );
    }
    meter_provider.shutdown().unwrap();
    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();
    for expected in [
        "POST /v1/ask",
        "arkhe.ask.rag.retrieve",
        "arkhe.ask.rag.generate",
        "arkhe.ask.rag.verify",
        "arkhe.ask.proof.enqueue",
    ] {
        assert!(
            spans.iter().any(|s| s.name == expected),
            "missing {expected}"
        );
    }
    let traced: Vec<_> = spans
        .iter()
        .filter(|s| s.span_context.trace_id().to_string() == "0123456789abcdef0123456789abcdef")
        .collect();
    assert_eq!(
        traced.len(),
        5,
        "HTTP and its four pipeline child spans must share the supplied trace"
    );
    let root = traced.iter().find(|s| s.name == "POST /v1/ask").unwrap();
    assert_eq!(root.parent_span_id.to_string(), "0123456789abcdef");
    for child in traced.iter().filter(|s| s.name != "POST /v1/ask") {
        assert_eq!(
            child.parent_span_id,
            root.span_context.span_id(),
            "{} is not a sibling under HTTP",
            child.name
        );
    }
    let attributes = format!(
        "{:?}",
        spans.iter().map(|s| &s.attributes).collect::<Vec<_>>()
    );
    for secret in [
        "tenant-sensitive",
        "token-sensitive",
        "secret_query_marker",
        "body-sensitive",
        "path-sensitive",
    ] {
        assert!(!attributes.contains(secret), "span leaked {secret}");
    }
    provider.shutdown().unwrap();
}
