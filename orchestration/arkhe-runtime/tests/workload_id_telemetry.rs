//! Teste consumidor que verifica a propagação simultânea de `trace_id` e `workload_id`
//! nos spans HTTP e logs JSON estruturados das rotas do `arkhe-runtime`, preservando
//! privacidade e a separação estrita entre telemetria operacional e atestação criptográfica.

use arkhe_runtime::http_routes::versioned_routes;
use arkhe_telemetry::{resolved_workload_id, JsonLogLayer, WORKLOAD_ID_FIELD};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::{get, post},
};
use opentelemetry::{global, trace::TracerProvider};
use opentelemetry_sdk::{
    propagation::TraceContextPropagator,
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

async fn ok_handler() -> &'static str {
    tracing::info!(route_action = "health_check", "rota executada");
    "ok"
}

#[tokio::test]
async fn http_route_span_and_json_log_include_workload_id_with_trace_id() {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter.clone())
        .build();

    let buffer = SharedBuffer::default();
    let subscriber = tracing_subscriber::registry()
        .with(JsonLogLayer::with_writer("arkhe-runtime", buffer.clone()))
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("arkhe-runtime")));

    let app = versioned_routes(
        get(ok_handler),
        post(ok_handler),
        get(ok_handler),
        get(ok_handler),
        get(ok_handler),
    );

    let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let expected_workload_id = resolved_workload_id();
    assert!(
        !expected_workload_id.is_empty(),
        "resolved_workload_id() não pode retornar vazio"
    );

    async {
        let resp = app
            .oneshot(
                Request::get("/v1/health?secret_token=abc")
                    .header("authorization", "Bearer jwt-secret")
                    .header("x-tenant-id", "tenant-secret")
                    .header(
                        "traceparent",
                        format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    .with_subscriber(subscriber)
    .await;

    tracer_provider.force_flush().unwrap();

    // 1) Verifica o span HTTP OTel exportado.
    let spans = span_exporter.get_finished_spans().unwrap();
    let http_span = spans
        .iter()
        .find(|s| s.name == "GET /v1/health")
        .expect("span HTTP GET /v1/health deve ser exportado");
    assert_eq!(
        http_span.span_context.trace_id().to_string(),
        expected_trace_id
    );
    let span_workload_id = http_span
        .attributes
        .iter()
        .find(|kv| kv.key.as_str() == WORKLOAD_ID_FIELD)
        .map(|kv| kv.value.as_str().into_owned());
    assert_eq!(
        span_workload_id.as_deref(),
        Some(expected_workload_id),
        "span HTTP deve carregar atributo workload_id padronizado"
    );
    let span_scope = http_span
        .attributes
        .iter()
        .find(|kv| kv.key.as_str() == "telemetry.scope")
        .map(|kv| kv.value.as_str().into_owned());
    assert_eq!(
        span_scope.as_deref(),
        Some("operational"),
        "span HTTP deve rotular explicitamente a telemetria como operacional"
    );
    let span_attrs_debug = format!("{:?}", http_span.attributes);
    for secret in ["secret_token", "jwt-secret", "tenant-secret"] {
        assert!(
            !span_attrs_debug.contains(secret),
            "span HTTP vazou dado sensível: {secret}"
        );
    }

    // 2) Verifica os logs JSON estruturados capturados.
    let raw_logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    let records: Vec<serde_json::Value> = raw_logs
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("linha NDJSON válida"))
        .collect();
    assert!(
        !records.is_empty(),
        "ao menos uma linha de log JSON estruturado deve ser emitida"
    );

    let handler_log = records
        .iter()
        .find(|r| r["message"] == "rota executada")
        .expect("log estruturado do handler da rota deve estar presente");
    assert_eq!(handler_log["trace_id"].as_str(), Some(expected_trace_id));
    assert_eq!(
        handler_log[WORKLOAD_ID_FIELD].as_str(),
        Some(expected_workload_id),
        "log do handler deve conter workload_id junto com trace_id"
    );
    assert_eq!(
        handler_log["telemetry_scope"].as_str(),
        Some("operational"),
        "log do handler deve permanecer rotulado como telemetria operacional"
    );

    let completed_log = records
        .iter()
        .find(|r| r["message"] == "http request completed")
        .expect("log estruturado 'http request completed' deve estar presente");
    assert_eq!(completed_log["trace_id"].as_str(), Some(expected_trace_id));
    assert_eq!(
        completed_log[WORKLOAD_ID_FIELD].as_str(),
        Some(expected_workload_id),
        "log JSON estruturado deve conter workload_id junto com trace_id"
    );
    assert_eq!(
        completed_log["telemetry_scope"].as_str(),
        Some("operational"),
        "log JSON deve permanecer rotulado como telemetria operacional"
    );

    for record in &records {
        assert_eq!(
            record[WORKLOAD_ID_FIELD].as_str(),
            Some(expected_workload_id),
            "todo log JSON emitido deve carregar workload_id: {record}"
        );
        assert_eq!(
            record["telemetry_scope"].as_str(),
            Some("operational"),
            "todo log JSON emitido deve carregar telemetry_scope=operational: {record}"
        );
    }
    for secret in ["secret_token", "jwt-secret", "tenant-secret"] {
        assert!(
            !raw_logs.contains(secret),
            "log JSON vazou dado sensível: {secret}"
        );
    }

    tracer_provider.shutdown().unwrap();
}
