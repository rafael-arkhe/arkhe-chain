//! Public low-cardinality HTTP metrics and OTLP request/pipeline spans.
//! Query strings, bodies, JWTs and tenant identifiers are not telemetry attributes.

use axum::Router;
use std::sync::Once;

pub use arkhe_telemetry::{capture_context, restore_parent, shutdown_signal, TelemetryGuard};

fn describe_ask_metrics() {
    static DESCRIBED: Once = Once::new();
    DESCRIBED.call_once(|| {
        let _ = arkhe_telemetry::metrics_handle();
        metrics::describe_counter!(
            "arkhe_gate_decisions_total",
            "Citation support gate outcomes, independent of HTTP journal success"
        );
    });
}

pub fn instrument(app: Router) -> Router {
    describe_ask_metrics();
    arkhe_telemetry::instrument(app)
}

pub async fn init() -> Result<TelemetryGuard, String> {
    arkhe_telemetry::init("arkhe-ask", "arkhe_ask=info").await
}
