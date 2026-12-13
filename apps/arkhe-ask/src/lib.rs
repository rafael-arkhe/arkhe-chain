//! arkhe-ask — job-plan endpoint: `POST /v1/ask`.
//!
//! retrieve (chunk store) → generate (LLM) → verify citations (real, from
//! arkhe-rag) → answer + citation proof, or 422 with nothing.
//!
//! Every external frontier is a trait with an in-memory default (see
//! `pipeline` and `providers`); the verification layer is the real one.

pub mod auth;
pub mod custody;
pub mod custody_client;
pub mod events;
pub mod pipeline;
pub mod providers;
pub mod telemetry;

use auth::{KeycloakAuth, Tenant};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Extension};
use axum::{Json, Router};
use pipeline::{AskError, AskPipeline, ChunkStore, LlmProvider};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use tracing::Instrument;

#[derive(Clone)]
struct AppState {
    journal: Option<Arc<dyn events::ProofJournal>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    custody_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    pipeline: Arc<AskPipeline<Box<dyn ChunkStore>, Box<dyn LlmProvider>>>,
}

#[derive(Deserialize)]
struct AskRequest {
    query: String,
}

async fn ask(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Json(req): Json<AskRequest>,
) -> Response {
    match state.pipeline.ask(&tenant, &req.query).await {
        Ok(mut response) => {
            metrics::counter!("arkhe_gate_decisions_total","decision"=>"accepted").increment(1);
            if let Some(custody) = &state.custody {
                let commit_req = match custody_client::build_custody_commit_request(
                    &tenant, &req.query, &response,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        tracing::error!(error = %err, "custody commit request rejected");
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error":"custody_commit_invalid","detail":err})),
                        )
                            .into_response();
                    }
                };
                match custody
                    .commit(&commit_req)
                    .instrument(tracing::info_span!("arkhe.ask.custody.commit"))
                    .await
                {
                    Ok(receipt) => {
                        response.custody_receipt = Some(receipt);
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "arkhe-custody commit failed");
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error":"custody_service_unavailable"})),
                        )
                            .into_response();
                    }
                }
            }
            if let Some(journal) = &state.journal {
                match journal
                    .record_with_custody(&response.citation_proof)
                    .instrument(tracing::info_span!("arkhe.ask.proof.enqueue"))
                    .await
                {
                    Ok((receipt_id, custody_proof)) => {
                        response.custody_receipt_id = Some(receipt_id);
                        response.custody_proof = custody_proof;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "verified outbox persistence or custody sealing failed");
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error":"proof_journal_unavailable"})),
                        )
                            .into_response();
                    }
                }
            }
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(err) => {
            if matches!(err, AskError::UnsupportedClaim(_)) {
                metrics::counter!("arkhe_gate_decisions_total","decision"=>"refused").increment(1);
            }
            err.into_response()
        }
    }
}

async fn get_receipt(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let Some(store) = &state.custody_store else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "custody_receipts_disabled"})),
        )
            .into_response();
    };
    match store.get_receipt(&tenant, &receipt_id).await {
        Ok(Some(receipt)) => (StatusCode::OK, Json(receipt)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "receipt_not_found"})),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "custody receipt lookup failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "custody_store_unavailable"})),
            )
                .into_response()
        }
    }
}

impl IntoResponse for AskError {
    fn into_response(self) -> Response {
        use AskError::*;
        let (status, body) = match self {
            EmptyQuery => (StatusCode::BAD_REQUEST, json!({"error": "empty_query"})),
            Unauthorized => (StatusCode::UNAUTHORIZED, json!({"error": "unauthorized"})),
            Store(detail) => (
                StatusCode::BAD_GATEWAY,
                json!({"error": "store", "detail": detail}),
            ),
            Llm(detail) => (
                StatusCode::BAD_GATEWAY,
                json!({"error": "llm", "detail": detail}),
            ),
            UnsupportedClaim(pipeline::CitationError::EntityNotInEvidence { entity, chunk }) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "unsupported_claim", "entity": entity, "chunk": chunk}),
            ),
            UnsupportedClaim(pipeline::CitationError::InsufficientSupport { claim, score }) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "insufficient_support", "claim": claim, "score": score}),
            ),
            UnsupportedClaim(pipeline::CitationError::UnknownEvidence(id)) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "unknown_evidence", "evidence_id": id}),
            ),
            UnsupportedClaim(pipeline::CitationError::SemanticContradiction {
                claim,
                chunk,
                verdict,
                entailment_score,
                contradiction_score,
            }) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({
                    "error": "semantic_contradiction",
                    "claim": claim,
                    "chunk": chunk,
                    "verdict": verdict.as_str(),
                    "entailment_score": entailment_score,
                    "contradiction_score": contradiction_score,
                }),
            ),
        };
        (status, Json(body)).into_response()
    }
}

async fn get_proof(
    State(state): State<AppState>,
    Extension(Tenant(_tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let Some(custody) = &state.custody else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "custody_service_not_configured"})),
        )
            .into_response();
    };
    match custody.get_proof(&receipt_id).await {
        Ok(Some(bundle)) => (StatusCode::OK, Json(bundle)).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "proof_not_found"})),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "arkhe-custody proof lookup failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": "custody_service_unavailable"})),
            )
                .into_response()
        }
    }
}

/// Explicit development/test router using the X-Tenant-Id placeholder.
pub fn router(store: Box<dyn ChunkStore>, llm: Box<dyn LlmProvider>) -> Router {
    telemetry::instrument(
        routes(store, llm, None, None, None, None, Vec::new())
            .route_layer(middleware::from_fn(auth::dev_identity))
            .merge(public_routes()),
    )
}

/// Production router: only verified bearer tokens provide tenant identity.
pub fn router_with_auth(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: KeycloakAuth,
) -> Router {
    telemetry::instrument(
        routes(store, llm, None, None, None, None, Vec::new())
            .route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
            .merge(public_routes()),
    )
}

fn public_routes() -> Router {
    Router::new().route("/healthz", get(|| async { "ok" }))
}

pub fn router_with_journal(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Arc<dyn events::ProofJournal>,
) -> Router {
    router_with_journal_and_snapshot_keys(store, llm, auth, journal, Vec::new())
}

pub fn router_with_journal_and_snapshot_keys(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Arc<dyn events::ProofJournal>,
    pinned_snapshot_keys: Vec<arkhe_rag::PinnedSnapshotKey>,
) -> Router {
    let app = routes(
        store,
        llm,
        Some(journal),
        None,
        None,
        None,
        pinned_snapshot_keys,
    );
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes()))
}

/// Production router backed by a durable `ProofJournal` and `CustodyReceiptStore`
/// (serving `GET /v1/ask/receipts/{receipt_id}`).
pub fn router_with_custody(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Arc<dyn events::ProofJournal>,
    custody_store: Arc<dyn custody::CustodyReceiptStore>,
) -> Router {
    let app = routes(
        store,
        llm,
        Some(journal),
        None,
        Some(custody_store),
        None,
        Vec::new(),
    );
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes()))
}

/// Durable custody router backed by `arkhe-custody` (completely independent of `KAFKA_BROKERS`).
pub fn router_with_custody_client(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    custody: Arc<dyn custody_client::CustodyClient>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
) -> Router {
    let app = routes(store, llm, None, Some(custody), None, snapshot_trust, Vec::new());
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes()))
}

fn routes(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    custody_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
    pinned_snapshot_keys: Vec<arkhe_rag::PinnedSnapshotKey>,
) -> Router {
    let mut pipeline = AskPipeline::new(store, llm).with_pinned_snapshot_keys(pinned_snapshot_keys);
    if let Some(trust) = snapshot_trust {
        pipeline = pipeline.with_snapshot_trust(trust);
    }
    Router::new()
        .route("/v1/ask", post(ask))
        .route("/v1/proofs/{receipt_id}", get(get_proof))
        .route("/v1/ask/receipts/{receipt_id}", get(get_receipt))
        .with_state(AppState {
            journal,
            custody,
            custody_store,
            pipeline: Arc::new(pipeline),
        })
}
