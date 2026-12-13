//! Compatibility facade delegating to the shared `arkhe-telemetry` crate for
//! `arkhe-runtime` auxiliary binaries (`arkhe-capability-broker`, `arkhe-ap2-role`,
//! `arkhe-solana-swap-gateway`).

use axum::Router;
use opentelemetry_sdk::trace::SdkTracerProvider;

pub struct TelemetryGuard(Option<SdkTracerProvider>);

impl TelemetryGuard {
    pub fn shutdown(self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.block_on(arkhe_telemetry::shutdown(self.0));
        }
    }
}

pub async fn init(service_name: &'static str) -> Result<Option<TelemetryGuard>, String> {
    let default_filter = format!("info,{}=info", service_name.replace('-', "_"));
    arkhe_telemetry::init(service_name, &default_filter)
        .await
        .map(|provider| Some(TelemetryGuard(provider)))
}

pub fn instrument_http(app: Router) -> Router {
    arkhe_telemetry::http::instrument(app)
}
