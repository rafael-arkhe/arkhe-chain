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

use arkhe_http_error::{resolve_locale, HttpApiError};
use arkhe_l10n::Locale;
use auth::{KeycloakAuth, Tenant};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{middleware, Extension};
use axum::{Json, Router};
use pipeline::{AskError, AskPipeline, ChunkStore, LlmProvider};
use serde::Deserialize;
use serde_json::json;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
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
}

#[derive(Deserialize)]
struct AskRequest {
    query: String,
}

async fn ask(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Json(req): Json<AskRequest>,
) -> Response {
    let locale = resolve_locale(&headers);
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
                        return HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "custody_commit_invalid",
                            "http.error.ASK_CUSTODY_COMMIT_INVALID",
                        )
                        .with_field("detail", json!(err))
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
                        return HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "custody_service_unavailable",
                            "http.error.ASK_CUSTODY_SERVICE_UNAVAILABLE",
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
                        return HttpApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "proof_journal_unavailable",
                            "http.error.ASK_PROOF_JOURNAL_UNAVAILABLE",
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
            ask_error_to_http_error(err, locale).into_response()
        }
    }
}

fn ask_error_to_http_error(err: AskError, locale: Locale) -> HttpApiError {
    use AskError::*;
    match err {
        EmptyQuery => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "empty_query",
            "http.error.ASK_EMPTY_QUERY",
        ),
        Unauthorized => HttpApiError::new(
            StatusCode::UNAUTHORIZED,
            locale,
            "unauthorized",
            "http.error.ASK_UNAUTHORIZED",
        ),
        Store(detail) => HttpApiError::new(
            StatusCode::BAD_GATEWAY,
            locale,
            "store",
            "http.error.ASK_STORE_ERROR",
        )
        .with_field("detail", json!(detail)),
        Llm(detail) => HttpApiError::new(
            StatusCode::BAD_GATEWAY,
            locale,
            "llm",
            "http.error.ASK_LLM_ERROR",
        )
        .with_field("detail", json!(detail)),
        UnsupportedClaim(pipeline::CitationError::EntityNotInEvidence { entity, chunk }) => {
            HttpApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                locale,
                "unsupported_claim",
                "http.error.ASK_UNSUPPORTED_CLAIM",
            )
            .with_field("entity", json!(entity))
            .with_field("chunk", json!(chunk))
        }
        UnsupportedClaim(pipeline::CitationError::InsufficientSupport { claim, score }) => {
            HttpApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                locale,
                "insufficient_support",
                "http.error.ASK_INSUFFICIENT_SUPPORT",
            )
            .with_field("claim", json!(claim))
            .with_field("score", json!(score))
        }
        UnsupportedClaim(pipeline::CitationError::UnknownEvidence(id)) => HttpApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            locale,
            "unknown_evidence",
            "http.error.ASK_UNKNOWN_EVIDENCE",
        )
        .with_field("evidence_id", json!(id)),
        UnsupportedClaim(pipeline::CitationError::SemanticContradiction {
            claim,
            chunk,
            verdict,
            entailment_score,
            contradiction_score,
        }) => HttpApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            locale,
            "semantic_contradiction",
            "http.error.ASK_SEMANTIC_CONTRADICTION",
        )
        .with_field("claim", json!(claim))
        .with_field("chunk", json!(chunk))
        .with_field("verdict", json!(verdict.as_str()))
        .with_field("entailment_score", json!(entailment_score))
        .with_field("contradiction_score", json!(contradiction_score)),
    }
}

impl IntoResponse for AskError {
    fn into_response(self) -> Response {
        ask_error_to_http_error(self, Locale::default()).into_response()
    }
}

async fn get_receipt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let locale = resolve_locale(&headers);
    let Some(receipt_store) = &state.receipt_store else {
        return HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "custody_receipts_not_configured",
            "http.error.ASK_CUSTODY_RECEIPTS_NOT_CONFIGURED",
        )
        .into_response();
    };
    match receipt_store
        .get_receipt(&tenant, &receipt_id)
        .instrument(tracing::info_span!("arkhe.ask.custody.get_receipt"))
        .await
    {
        Ok(Some(receipt)) => (StatusCode::OK, Json(receipt)).into_response(),
        Ok(None) => HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "receipt_not_found",
            "http.error.ASK_RECEIPT_NOT_FOUND",
        )
        .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "custody receipt lookup failed");
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "custody_receipt_store_unavailable",
                "http.error.ASK_CUSTODY_RECEIPT_STORE_UNAVAILABLE",
            )
            .into_response()
        }
    }
}

async fn get_proof(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(Tenant(tenant)): Extension<Tenant>,
    Path(receipt_id): Path<String>,
) -> Response {
    let locale = resolve_locale(&headers);
    let Some(custody) = &state.custody else {
        return HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "custody_service_not_configured",
            "http.error.ASK_CUSTODY_SERVICE_NOT_CONFIGURED",
        )
        .into_response();
    };
    match custody.get_proof(&tenant, &receipt_id).await {
        Ok(Some(bundle)) => {
            if bundle.snapshot_checkpoint.tenant_id != tenant {
                return HttpApiError::new(
                    StatusCode::NOT_FOUND,
                    locale,
                    "proof_not_found",
                    "http.error.ASK_PROOF_NOT_FOUND",
                )
                .into_response();
            }
            (StatusCode::OK, Json(bundle)).into_response()
        }
        Ok(None) => HttpApiError::new(
            StatusCode::NOT_FOUND,
            locale,
            "proof_not_found",
            "http.error.ASK_PROOF_NOT_FOUND",
        )
        .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "arkhe-custody proof lookup failed");
            HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "custody_service_unavailable",
                "http.error.ASK_CUSTODY_SERVICE_UNAVAILABLE",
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
        routes(store, llm, None, None, None, None, Vec::new())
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
    let app = routes(
        store,
        llm,
        Some(journal),
        None,
        None,
        Some(snapshot_trust),
        Vec::new(),
    );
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
        Vec::new(),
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
    let app = routes(store, llm, journal, receipt_store, None, None, Vec::new());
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
    let app = routes(
        store,
        llm,
        journal,
        None,
        custody,
        snapshot_trust,
        Vec::new(),
    );
    let app = if let Some(auth) = auth {
        app.route_layer(middleware::from_fn_with_state(auth, auth::authenticate))
    } else {
        app.route_layer(middleware::from_fn(auth::dev_identity))
    };
    telemetry::instrument(app.merge(public_routes(readiness)))
}

pub fn router_with_readiness_and_snapshot_keys(
    store: Box<dyn ChunkStore>,
    llm: Box<dyn LlmProvider>,
    auth: Option<KeycloakAuth>,
    journal: Option<Arc<dyn events::ProofJournal>>,
    pinned_snapshot_keys: Vec<arkhe_rag::PinnedSnapshotKey>,
    readiness: ReadinessState,
) -> Router {
    let app = routes(store, llm, journal, None, None, None, pinned_snapshot_keys);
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
    pinned_snapshot_keys: Vec<arkhe_rag::PinnedSnapshotKey>,
) -> Router {
    let mut pipeline = AskPipeline::new(store, llm);
    if let Some(trust) = snapshot_trust {
        pipeline = pipeline.with_snapshot_trust(trust);
    }
    if !pinned_snapshot_keys.is_empty() {
        pipeline = pipeline.with_pinned_snapshot_keys(pinned_snapshot_keys);
    }
    Router::new()
        .route("/v1/ask", post(ask))
        .route("/v1/ask/receipts/{receipt_id}", get(get_receipt))
        .route("/v1/proofs/{receipt_id}", get(get_proof))
        .with_state(AppState {
            journal,
            receipt_store,
            custody,
            pipeline: Arc::new(pipeline),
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
