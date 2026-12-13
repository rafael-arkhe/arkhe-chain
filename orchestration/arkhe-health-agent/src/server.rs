//! Servidor HTTP minimalista expondo `/healthz` e `/readyz` a partir do cache.

use crate::{cache::ProbeSnapshot, probers::ProbeResult};
use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

#[derive(Clone)]
pub struct AppState {
    pub service: String,
    pub snapshot_rx: watch::Receiver<ProbeSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub service: String,
    pub endpoint: String,
    pub status: String,
    pub checked_at: i64,
    pub cache_ttl_ms: u64,
    pub checks: Vec<ProbeResult>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .with_state(state)
}

async fn healthz_handler(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let snap = state.snapshot_rx.borrow().clone();
    let ok = snap.is_live();
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let status = if snap.shutting_down {
        "draining"
    } else if ok {
        "ok"
    } else {
        "unhealthy"
    };
    (
        code,
        Json(HealthResponse {
            service: state.service,
            endpoint: "healthz".into(),
            status: status.into(),
            checked_at: snap.checked_at,
            cache_ttl_ms: snap.cache_ttl_ms,
            checks: snap.liveness_checks(),
        }),
    )
}

async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let snap = state.snapshot_rx.borrow().clone();
    let ok = snap.is_ready();
    let code = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let status = if snap.shutting_down {
        "draining"
    } else if ok {
        "ok"
    } else {
        "not_ready"
    };
    (
        code,
        Json(HealthResponse {
            service: state.service,
            endpoint: "readyz".into(),
            status: status.into(),
            checked_at: snap.checked_at,
            cache_ttl_ms: snap.cache_ttl_ms,
            checks: snap.readiness_checks(),
        }),
    )
}
