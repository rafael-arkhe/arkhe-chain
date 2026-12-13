use std::net::SocketAddr;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::guest::{groth16_selector, guest_image_id};
use crate::queue::BoundedProverQueue;
use crate::types::{GuestRequest, ProverError, ProverJobState, SubmitProofResponse};

pub fn build_router(queue: BoundedProverQueue) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/proofs", post(submit_proof))
        .route("/v1/proofs/{job_id}", get(get_proof_status))
        .with_state(queue)
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "zkvm-prover",
            "image_id": hex::encode(guest_image_id()),
            "groth16_selector": hex::encode(groth16_selector()),
        })),
    )
}

async fn readyz(State(queue): State<BoundedProverQueue>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "ready": true,
            "service": "zkvm-prover",
            "queue_capacity": queue.queue_capacity(),
            "pending_slots_available": queue.pending_slots_available(),
        })),
    )
}

async fn submit_proof(
    State(queue): State<BoundedProverQueue>,
    Json(request): Json<GuestRequest>,
) -> impl IntoResponse {
    match queue.submit(request).await {
        Ok(job_id) => (
            StatusCode::ACCEPTED,
            Json(json!(SubmitProofResponse {
                job_id,
                state: ProverJobState::Queued,
            })),
        ),
        Err(ProverError::QueueFull) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "fila do provador cheia" })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn get_proof_status(
    State(queue): State<BoundedProverQueue>,
    Path(job_id): Path<String>,
) -> impl IntoResponse {
    match queue.status(&job_id).await {
        Some(status) => (StatusCode::OK, Json(json!(status))),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("job não encontrado: {job_id}") })),
        ),
    }
}

/// Spawns the async `zkvm-prover` HTTP server on `bind_addr` (supports port `0` for tests).
pub async fn spawn_prover_server(
    bind_addr: SocketAddr,
    queue: BoundedProverQueue,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_router(queue);
    let handle = tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(service = "zkvm-prover", error = %err, "Erro no servidor HTTP do provador");
        }
    });
    Ok((local_addr, handle))
}
