//! Versioned aliases reuse the exact MethodRouter, including handlers/auth.
use axum::{routing::MethodRouter, Router};

pub(crate) fn versioned_routes_raw<S: Clone + Send + Sync + 'static>(
    health: MethodRouter<S>,
    work: MethodRouter<S>,
    evidence: MethodRouter<S>,
    objects: MethodRouter<S>,
    retention: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/health", health.clone())
        .route("/work", work.clone())
        .route("/evidence/{digest}", evidence.clone())
        .route("/objects/{kind}/{digest}", objects.clone())
        .route("/v1/health", health)
        .route("/v1/work", work)
        .route("/v1/evidence/{digest}", evidence)
        .route("/v1/objects/{kind}/{digest}", objects)
        .route("/v1/retention", retention)
}

pub fn versioned_routes<S: Clone + Send + Sync + 'static>(
    health: MethodRouter<S>,
    work: MethodRouter<S>,
    evidence: MethodRouter<S>,
    objects: MethodRouter<S>,
    retention: MethodRouter<S>,
) -> Router<S> {
    arkhe_observability::instrument_router(
        versioned_routes_raw(health, work, evidence, objects, retention),
        "arkhe-runtime",
    )
}

pub(crate) fn calibration_routes_raw<S: Clone + Send + Sync + 'static>(
    predictions: MethodRouter<S>,
    outcomes: MethodRouter<S>,
    pairs: MethodRouter<S>,
    snapshot: MethodRouter<S>,
    assess: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/calibration/predictions", predictions)
        .route("/v1/calibration/outcomes", outcomes)
        .route("/v1/calibration/pairs", pairs)
        .route("/v1/calibration/cohorts/{cohort}/snapshot", snapshot)
        .route("/v1/calibration/assess", assess)
}

pub fn calibration_routes<S: Clone + Send + Sync + 'static>(
    predictions: MethodRouter<S>,
    outcomes: MethodRouter<S>,
    pairs: MethodRouter<S>,
    snapshot: MethodRouter<S>,
    assess: MethodRouter<S>,
) -> Router<S> {
    arkhe_observability::instrument_router(
        calibration_routes_raw(predictions, outcomes, pairs, snapshot, assess),
        "arkhe-runtime",
    )
}

pub(crate) fn edge_adapter_routes_raw<S: Clone + Send + Sync + 'static>(
    work_simple: MethodRouter<S>,
    cognition_handoff: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/work/simple", work_simple)
        .route("/v1/cognition/handoff", cognition_handoff)
}

/// Rotas de adaptador de borda (`/v1/work/simple`) e ingestão assíncrona (`/v1/cognition/handoff`).
pub fn edge_adapter_routes<S: Clone + Send + Sync + 'static>(
    work_simple: MethodRouter<S>,
    cognition_handoff: MethodRouter<S>,
) -> Router<S> {
    arkhe_observability::instrument_router(
        edge_adapter_routes_raw(work_simple, cognition_handoff),
        "arkhe-runtime",
    )
}

pub(crate) fn cognition_routes_raw<S: Clone + Send + Sync + 'static>(
    simulate: MethodRouter<S>,
    plan: MethodRouter<S>,
    shadow_rsi: MethodRouter<S>,
    rag_ground: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/cognition/simulate", simulate)
        .route("/v1/cognition/plan", plan)
        .route("/v1/cognition/shadow-rsi", shadow_rsi)
        .route("/v1/cognition/rag/ground", rag_ground)
}

/// Rotas versionadas e autenticadas dos motores cognitivos determinísticos no `arkhe-runtime`.
pub fn cognition_routes<S: Clone + Send + Sync + 'static>(
    simulate: MethodRouter<S>,
    plan: MethodRouter<S>,
    shadow_rsi: MethodRouter<S>,
    rag_ground: MethodRouter<S>,
) -> Router<S> {
    arkhe_observability::instrument_router(
        cognition_routes_raw(simulate, plan, shadow_rsi, rag_ground),
        "arkhe-runtime",
    )
}

/// Instruments a finalized Axum router with the shared Prometheus `/metrics`
/// endpoint and low-cardinality `http_requests_total` / `http_request_duration_seconds`
/// middleware from `arkhe-observability`.
pub fn instrument_with_metrics(router: Router, service: &'static str) -> Router {
    arkhe_observability::instrument_router(router, service)
}
