//! Versioned aliases reuse the exact MethodRouter, including handlers/auth.
use crate::http_telemetry;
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
    http_telemetry::instrument(versioned_routes_raw(
        health, work, evidence, objects, retention,
    ))
}

pub fn calibration_routes<S: Clone + Send + Sync + 'static>(
    predictions: MethodRouter<S>,
    outcomes: MethodRouter<S>,
    pairs: MethodRouter<S>,
    snapshot: MethodRouter<S>,
    assess: MethodRouter<S>,
) -> Router<S> {
    http_telemetry::instrument(
        Router::new()
            .route("/v1/calibration/predictions", predictions)
            .route("/v1/calibration/outcomes", outcomes)
            .route("/v1/calibration/pairs", pairs)
            .route("/v1/calibration/cohorts/{cohort}/snapshot", snapshot)
            .route("/v1/calibration/assess", assess),
    )
}
