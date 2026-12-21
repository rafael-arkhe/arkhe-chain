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
pub mod rls;
pub mod telemetry;

use auth::{KeycloakAuth, Tenant};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Extension};
use axum::{Json, Router};
use pipeline::{
    citation_error_json, AskError, AskPipeline, AskStreamEvent, ChunkStore, LlmProvider,
    StreamQueueConfig,
};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use tracing::Instrument;

/// Timeout padrão aplicado às sondas de prontidão (`/readyz`).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Estado das dependências monitoradas pelo endpoint `/readyz` do `arkhe-ask`.
#[derive(Clone)]
pub struct ReadinessState {
    pool: Option<sqlx::PgPool>,
    kafka_relay_ready: Option<Arc<AtomicBool>>,
    probe_timeout: Duration,
}

impl ReadinessState {
    pub fn new(pool: Option<sqlx::PgPool>, kafka_relay_ready: Option<Arc<AtomicBool>>) -> Self {
        Self {
            pool,
            kafka_relay_ready,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }
}

impl Default for ReadinessState {
    fn default() -> Self {
        Self::new(None, None)
    }
}

#[derive(Clone)]
struct AppState {
    journal: Option<Arc<dyn events::ProofJournal>>,
    receipt_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    pipeline: Arc<AskPipeline<Box<dyn ChunkStore>, Box<dyn LlmProvider>>>,
    stream_concurrency: Arc<Semaphore>,
    stream_queue_timeout: Duration,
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
                    .record_with_receipt_and_custody(&response.citation_proof)
                    .instrument(tracing::info_span!("arkhe.ask.proof.enqueue"))
                    .await
                {
                    Ok((receipt_id, proof)) => {
                        if !receipt_id.is_empty() {
                            response.custody_receipt_id = Some(receipt_id);
                        }
                        response.custody_proof = proof;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "verified outbox persistence failed");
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
            UnsupportedClaim(err) => (StatusCode::UNPROCESSABLE_ENTITY, citation_error_json(&err)),
        };
        (status, Json(body)).into_response()
    }
}

fn split_verified_deltas(answer: &str) -> Vec<String> {
    let trimmed = answer.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    words
        .chunks(4)
        .enumerate()
        .map(|(idx, group)| {
            let chunk = group.join(" ");
            if idx == 0 {
                chunk
            } else {
                format!(" {chunk}")
            }
        })
        .collect()
}

fn sse_frame(event: &AskStreamEvent) -> Event {
    Event::default()
        .event(event.event_name())
        .data(event.to_sse_json().to_string())
}

fn sse_error_frame(error: &str, detail: Option<&str>) -> Event {
    let payload = match detail {
        Some(d) => json!({ "error": error, "detail": d }),
        None => json!({ "error": error }),
    };
    Event::default().event("error").data(payload.to_string())
}

async fn ask_stream(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Json(req): Json<AskRequest>,
) -> Response {
    if req.query.trim().is_empty() {
        return AskError::EmptyQuery.into_response();
    }

    let permit = match tokio::time::timeout(
        state.stream_queue_timeout,
        Arc::clone(&state.stream_concurrency).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) | Err(_) => {
            metrics::counter!("arkhe_ask_stream_rejected_total", "reason" => "queue_saturated")
                .increment(1);
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "stream_queue_saturated" })),
            )
                .into_response();
        }
    };

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        let _permit = permit;
        let result = tokio::select! {
            _ = tx.closed() => return,
            res = state.pipeline.ask(&tenant, &req.query) => res,
        };

        match result {
            Ok(mut response) => {
                metrics::counter!("arkhe_gate_decisions_total", "decision" => "accepted")
                    .increment(1);
                if let Some(custody) = &state.custody {
                    let commit_req = match custody_client::build_custody_commit_request(
                        &tenant, &req.query, &response,
                    ) {
                        Ok(r) => r,
                        Err(err) => {
                            tracing::error!(error = %err, "custody commit request rejected");
                            let _ = tx
                                .send(Ok(sse_error_frame("custody_commit_invalid", Some(&err))))
                                .await;
                            return;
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
                            let _ = tx
                                .send(Ok(sse_error_frame("custody_service_unavailable", None)))
                                .await;
                            return;
                        }
                    }
                }
                if let Some(journal) = &state.journal {
                    match journal
                        .record_with_receipt_and_custody(&response.citation_proof)
                        .instrument(tracing::info_span!("arkhe.ask.proof.enqueue"))
                        .await
                    {
                        Ok((receipt_id, proof)) => {
                            if !receipt_id.is_empty() {
                                response.custody_receipt_id = Some(receipt_id);
                            }
                            response.custody_proof = proof;
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "verified outbox persistence failed");
                            let _ = tx
                                .send(Ok(sse_error_frame("proof_journal_unavailable", None)))
                                .await;
                            return;
                        }
                    }
                }

                for chunk in split_verified_deltas(&response.answer) {
                    let delta = AskStreamEvent::Delta(chunk);
                    if tx.send(Ok(sse_frame(&delta))).await.is_err() {
                        return;
                    }
                }
                let verified = AskStreamEvent::Verified(response);
                let _ = tx.send(Ok(sse_frame(&verified))).await;
            }
            Err(AskError::UnsupportedClaim(citation_err)) => {
                metrics::counter!("arkhe_gate_decisions_total", "decision" => "refused")
                    .increment(1);
                let refused = AskStreamEvent::Refused(citation_err);
                let _ = tx.send(Ok(sse_frame(&refused))).await;
            }
            Err(AskError::EmptyQuery) => {
                let _ = tx.send(Ok(sse_error_frame("empty_query", None))).await;
            }
            Err(AskError::Unauthorized) => {
                let _ = tx.send(Ok(sse_error_frame("unauthorized", None))).await;
            }
            Err(AskError::Store(detail)) => {
                let _ = tx.send(Ok(sse_error_frame("store", Some(&detail)))).await;
            }
            Err(AskError::Llm(detail)) => {
                let _ = tx.send(Ok(sse_error_frame("llm", Some(&detail)))).await;
            }
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn get_receipt(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let Some(receipt_store) = &state.receipt_store else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "custody_receipts_not_configured"})),
        )
            .into_response();
    };
    match receipt_store
        .get_receipt(&tenant, &receipt_id)
        .instrument(tracing::info_span!("arkhe.ask.custody.get_receipt"))
        .await
    {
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
                Json(json!({"error": "custody_receipt_store_unavailable"})),
            )
                .into_response()
        }
    }
}

async fn get_proof(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let Some(custody) = &state.custody else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "custody_service_not_configured"})),
        )
            .into_response();
    };
    match custody.get_proof(&tenant, &receipt_id).await {
        Ok(Some(bundle)) => {
            if bundle.snapshot_checkpoint.tenant_id != tenant {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({"error": "proof_not_found"})),
                )
                    .into_response();
            }
            (StatusCode::OK, Json(bundle)).into_response()
        }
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
    router_with_stream_queue(store, llm, StreamQueueConfig::from_env())
}

/// Development/test router com limite explícito de fila bounded para `POST /v1/ask/stream`.
pub fn router_with_stream_queue(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    queue: StreamQueueConfig,
) -> Router {
    telemetry::instrument(
        routes_with_queue(store, llm, None, None, None, None, queue)
            .route_layer(middleware::from_fn(auth::dev_identity))
            .merge(public_routes(ReadinessState::default())),
    )
}

/// Production router: only verified bearer tokens provide tenant identity.
pub fn router_with_auth(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: KeycloakAuth,
) -> Router {
    telemetry::instrument(
        routes(store, llm, None, None, None, None)
            .route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
            .merge(public_routes(ReadinessState::default())),
    )
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-ask",
        })),
    )
        .into_response()
}

async fn readyz(State(readiness): State<ReadinessState>) -> Response {
    if let Some(pool) = &readiness.pool {
        let probe = tokio::time::timeout(
            readiness.probe_timeout,
            sqlx::query("SELECT 1").execute(pool),
        )
        .await;
        if !matches!(probe, Ok(Ok(_))) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ready": false,
                    "service": "arkhe-ask",
                    "postgres": "unavailable",
                })),
            )
                .into_response();
        }
    }
    if let Some(relay_ready) = &readiness.kafka_relay_ready {
        if !relay_ready.load(Ordering::Acquire) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ready": false,
                    "service": "arkhe-ask",
                    "postgres": if readiness.pool.is_some() { "ready" } else { "absent" },
                    "kafka_relay": "unavailable",
                })),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ready": true,
            "service": "arkhe-ask",
            "postgres": if readiness.pool.is_some() { "ready" } else { "absent" },
            "kafka_relay": if readiness.kafka_relay_ready.is_some() { "ready" } else { "absent" },
        })),
    )
        .into_response()
}

fn public_routes(readiness: ReadinessState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(readiness)
}

pub fn router_with_journal(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Arc<dyn events::ProofJournal>,
) -> Router {
    router_with_readiness(store, llm, auth, Some(journal), ReadinessState::default())
}

pub fn router_with_journal_and_snapshot_trust(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Arc<dyn events::ProofJournal>,
    snapshot_trust: providers::invariant::SnapshotCheckpointTrust,
) -> Router {
    let app = routes(store, llm, Some(journal), None, None, Some(snapshot_trust));
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes(ReadinessState::default())))
}

/// Configuração alvo de [`router_with_custody`], suportando tanto recibos de custódia
/// assíncronos locais (`ProofJournal` + `CustodyReceiptStore`) quanto clientes externos
/// `arkhe-custody` (`CustodyClient` + `SnapshotCheckpointTrust` opcional).
pub struct CustodyRouterTarget {
    journal: Option<Arc<dyn events::ProofJournal>>,
    receipt_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
}

pub trait IntoCustodyRouterTarget<Arg5> {
    fn into_custody_router_target(self, arg5: Arg5) -> CustodyRouterTarget;
}

impl<C: custody_client::CustodyClient + 'static>
    IntoCustodyRouterTarget<Option<providers::invariant::SnapshotCheckpointTrust>> for Arc<C>
{
    fn into_custody_router_target(
        self,
        snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
    ) -> CustodyRouterTarget {
        CustodyRouterTarget {
            journal: None,
            receipt_store: None,
            custody: Some(self),
            snapshot_trust,
        }
    }
}

impl IntoCustodyRouterTarget<Option<providers::invariant::SnapshotCheckpointTrust>>
    for Arc<dyn custody_client::CustodyClient>
{
    fn into_custody_router_target(
        self,
        snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
    ) -> CustodyRouterTarget {
        CustodyRouterTarget {
            journal: None,
            receipt_store: None,
            custody: Some(self),
            snapshot_trust,
        }
    }
}

impl<J: events::ProofJournal + 'static, R: custody::CustodyReceiptStore + 'static>
    IntoCustodyRouterTarget<Arc<R>> for Arc<J>
{
    fn into_custody_router_target(self, receipt_store: Arc<R>) -> CustodyRouterTarget {
        CustodyRouterTarget {
            journal: Some(self),
            receipt_store: Some(receipt_store),
            custody: None,
            snapshot_trust: None,
        }
    }
}

impl IntoCustodyRouterTarget<Arc<dyn custody::CustodyReceiptStore>>
    for Arc<dyn events::ProofJournal>
{
    fn into_custody_router_target(
        self,
        receipt_store: Arc<dyn custody::CustodyReceiptStore>,
    ) -> CustodyRouterTarget {
        CustodyRouterTarget {
            journal: Some(self),
            receipt_store: Some(receipt_store),
            custody: None,
            snapshot_trust: None,
        }
    }
}

/// Durable custody router supporting both async batched custody receipts
/// (`GET /v1/ask/receipts/{receipt_id}`) and external `arkhe-custody` clients.
pub fn router_with_custody<A, B>(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    custody_or_journal: A,
    snapshot_trust_or_receipt_store: B,
) -> Router
where
    A: IntoCustodyRouterTarget<B>,
{
    let target = custody_or_journal.into_custody_router_target(snapshot_trust_or_receipt_store);
    let app = routes(
        store,
        llm,
        target.journal,
        target.receipt_store,
        target.custody,
        target.snapshot_trust,
    );
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes(ReadinessState::default())))
}

pub fn router_with_readiness(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    readiness: ReadinessState,
) -> Router {
    router_with_readiness_and_receipts(store, llm, auth, journal, None, readiness)
}

pub fn router_with_readiness_and_receipts(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    receipt_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    readiness: ReadinessState,
) -> Router {
    let app = routes(store, llm, journal, receipt_store, None, None);
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes(readiness)))
}

pub fn router_with_readiness_and_custody(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
    readiness: ReadinessState,
) -> Router {
    let app = routes(store, llm, journal, None, custody, snapshot_trust);
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes(readiness)))
}

#[allow(clippy::too_many_arguments)]
fn routes(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    receipt_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
) -> Router {
    routes_with_queue(
        store,
        llm,
        journal,
        receipt_store,
        custody,
        snapshot_trust,
        StreamQueueConfig::from_env(),
    )
}

#[allow(clippy::too_many_arguments)]
fn routes_with_queue(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    receipt_store: Option<Arc<dyn custody::CustodyReceiptStore>>,
    custody: Option<Arc<dyn custody_client::CustodyClient>>,
    snapshot_trust: Option<providers::invariant::SnapshotCheckpointTrust>,
    queue: StreamQueueConfig,
) -> Router {
    let mut pipeline = AskPipeline::new(store, llm);
    if let Some(trust) = snapshot_trust {
        pipeline = pipeline.with_snapshot_trust(trust);
    }
    Router::new()
        .route("/v1/ask", post(ask))
        .route("/v1/ask/stream", post(ask_stream))
        .route("/v1/ask/receipts/{receipt_id}", get(get_receipt))
        .route("/v1/proofs/{receipt_id}", get(get_proof))
        .with_state(AppState {
            journal,
            receipt_store,
            custody,
            pipeline: Arc::new(pipeline),
            stream_concurrency: Arc::new(Semaphore::new(queue.max_concurrent_streams.max(1))),
            stream_queue_timeout: queue.acquire_timeout,
        })
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn get_json(app: Router, path: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn healthz_and_readyz_cover_healthy_kafka_and_db_failure_states() {
        let relay_ready = Arc::new(AtomicBool::new(true));
        let app = public_routes(ReadinessState::new(None, Some(Arc::clone(&relay_ready))));

        let (status, body) = get_json(app.clone(), "/healthz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");

        let (status, body) = get_json(app.clone(), "/readyz").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ready"], true);
        assert_eq!(body["kafka_relay"], "ready");

        // Kafka relay stall/disconnect flips /readyz to 503.
        relay_ready.store(false, Ordering::Release);
        let (status, body) = get_json(app, "/readyz").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ready"], false);
        assert_eq!(body["kafka_relay"], "unavailable");

        // Unreachable PostgreSQL pool flips /readyz to 503 within bounded timeout.
        let bad_pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(150))
            .connect_lazy("postgres://postgres:secret@127.0.0.1:1/arkhe")
            .unwrap();
        let db_app = public_routes(
            ReadinessState::new(Some(bad_pool), None).with_timeout(Duration::from_millis(300)),
        );
        let (status, body) = get_json(db_app, "/readyz").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ready"], false);
        assert_eq!(body["postgres"], "unavailable");
        // Ensure no credentials or connection strings leak in the response body.
        assert!(!body.to_string().contains("secret"));
    }
}
