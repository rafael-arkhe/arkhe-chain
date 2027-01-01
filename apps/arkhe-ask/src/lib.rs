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
pub mod events_custody;
pub mod events_outbox;
pub mod events_pg;
pub mod events_pool_config;
pub mod events_saga;
pub mod pipeline;
pub mod providers;
pub mod rls;
pub mod telemetry;

use arkhe_core::egress::{is_loopback_ip, is_metadata_hostname};
pub use arkhe_core::egress::{validate_outbound_ip, SafeEgressResolver};
use auth::{KeycloakAuth, Tenant};
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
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
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use tracing::Instrument;

/// Limite máximo de tamanho da consulta enviada em `POST /v1/ask` (16 KiB).
pub const MAX_ASK_QUERY_BYTES: usize = 16 * 1024;

/// Limite máximo de comprimento para `receipt_id` em rotas `/v1/ask/receipts/{receipt_id}` e `/v1/proofs/{receipt_id}`.
pub const MAX_RECEIPT_ID_LEN: usize = 128;

/// Nome canônico da métrica de TTFT (Time To First Token, em milissegundos) do endpoint
/// pós-verificação `POST /v1/ask/stream` (`verified-only`).
pub const ASK_STREAM_TTFT_MS_METRIC: &str = "arkhe_ask_stream_ttft_ms";

/// Header HTTP que explicita o modo de streaming de `POST /v1/ask/stream`.
pub const ASK_STREAM_MODE_HEADER: &str = "x-arkhe-stream-mode";

/// Valor do modo `verified-only` mantido em `POST /v1/ask/stream` (streaming pós-verificação).
pub const ASK_STREAM_MODE_VERIFIED_ONLY: &str = "verified-only";

/// Gateway canônico recomendado para clientes interativos com TTFT baixo.
pub const INTERACTIVE_SERVING_GATEWAY_REF: &str =
    "integrations/arkhe-python-runtime (arkhe_serving_gateway: POST /v1/serving/stream)";

/// Retorna se `ARKHE_ALLOW_LOOPBACK_UPSTREAMS=1` está explicitamente habilitado (apenas dev/teste).
pub fn allow_loopback_upstreams_from_env() -> bool {
    matches!(
        std::env::var("ARKHE_ALLOW_LOOPBACK_UPSTREAMS")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes")
    )
}

/// Valida URL de saída contra SSRF (fail-closed) antes de qualquer requisição externa.
///
/// Rejeita sempre:
/// - esquemas diferentes de `http` e `https` (`file://`, `gopher://`, `ftp://`, `data:`, etc.);
/// - `http://` em texto claro para hosts não-loopback;
/// - credenciais embutidas na URL (`user:pass@host`);
/// - endereços de metadata de nuvem (`169.254.169.254`, `169.254.0.0/16`, `metadata.google.internal`, `fd00:ec2::254`, `fe80::/10`);
/// - endereços não especificados (`0.0.0.0`, `::`).
///
/// Quando `allow_loopback == false` (modo estrito/produção), também rejeita loopback
/// (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) e redes privadas
/// RFC1918/ULA (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`).
pub fn validate_outbound_url(raw: &str, allow_loopback: bool) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL de saída ausente ou vazia".into());
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL de saída contém caracteres de controle inválidos".into());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "URL de saída malformada".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "esquema de URL de saída não permitido: {}",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("credenciais embutidas na URL de saída não são permitidas".into());
    }
    let Some(host_str) = parsed.host_str() else {
        return Err("URL de saída sem host".into());
    };
    let host_lower = host_str.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() || is_metadata_hostname(&host_lower) {
        return Err(format!("host de metadata bloqueado por SSRF: {host_lower}"));
    }
    let is_loopback_name = host_lower == "localhost" || host_lower.ends_with(".localhost");
    if !allow_loopback && is_loopback_name {
        return Err(format!("host loopback bloqueado por SSRF: {host_lower}"));
    }

    let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
    let parsed_ip = ip_candidate.parse::<IpAddr>().ok();
    if let Some(ip) = parsed_ip {
        validate_outbound_ip(ip, allow_loopback)?;
    }

    let is_loopback = is_loopback_name || parsed_ip.is_some_and(is_loopback_ip);
    if parsed.scheme() == "http" && !is_loopback {
        return Err(format!(
            "HTTP em texto claro não é permitido para host não-loopback: {host_lower}"
        ));
    }

    Ok(parsed)
}

/// Constrói um `reqwest::Client` de saída endurecido contra SSRF:
/// - `reqwest::redirect::Policy::none()` (impede redirecionamentos para redes internas/metadata);
/// - [`SafeEgressResolver`] (rejeita IPs privados/link-local/metadata na resolução DNS).
pub fn build_egress_client(
    timeout: Duration,
    allow_loopback: bool,
    user_agent: Option<&str>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeEgressResolver::new(allow_loopback)));
    if let Some(ua) = user_agent {
        builder = builder.user_agent(ua);
    }
    builder
        .build()
        .map_err(|e| format!("falha ao construir cliente HTTP de saída seguro: {e}"))
}

/// Constrói um `reqwest::blocking::Client` de saída endurecido contra SSRF:
/// - `reqwest::redirect::Policy::none()`;
/// - [`SafeEgressResolver`].
pub fn build_blocking_egress_client(
    timeout: Duration,
    allow_loopback: bool,
    user_agent: Option<&str>,
) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeEgressResolver::new(allow_loopback)));
    if let Some(ua) = user_agent {
        builder = builder.user_agent(ua);
    }
    builder
        .build()
        .map_err(|e| format!("falha ao construir cliente HTTP bloqueante de saída seguro: {e}"))
}

/// Valida `receipt_id` contra path traversal, CRLF e metacaracteres de injeção.
pub fn validate_receipt_id(receipt_id: &str) -> Result<(), &'static str> {
    if receipt_id.is_empty() || receipt_id.len() > MAX_RECEIPT_ID_LEN {
        return Err("invalid_receipt_id");
    }
    if receipt_id.contains("..") {
        return Err("invalid_receipt_id");
    }
    if !receipt_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("invalid_receipt_id");
    }
    Ok(())
}

/// Valida `query` de `POST /v1/ask` e `POST /v1/ask/stream` contra consulta vazia,
/// bytes NUL/CRLF, caracteres de controle e payloads excessivos.
pub fn validate_ask_query(query: &str) -> Result<(), &'static str> {
    if query.len() > MAX_ASK_QUERY_BYTES {
        return Err("query_too_large");
    }
    if query
        .bytes()
        .any(|b| b == 0 || b == b'\r' || (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f)
    {
        return Err("invalid_query");
    }
    if query.trim().is_empty() {
        return Err("empty_query");
    }
    Ok(())
}

/// Middleware defensivo que aplica headers HTTP de segurança em todas as respostas do `arkhe-ask`.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn finalize_router(app: Router) -> Router {
    telemetry::instrument(app).layer(middleware::from_fn(security_headers))
}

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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskRequest {
    query: String,
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(raw) = content_type.to_str() else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("application/json") {
        return true;
    }
    if let Some((ty, sub)) = essence.split_once('/') {
        ty.eq_ignore_ascii_case("application")
            && sub
                .rsplit_once('+')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json"))
    } else {
        false
    }
}

/// Requisição validada para `POST /v1/ask` e `POST /v1/ask/stream`.
///
/// Consolida em um único extrator `FromRequest` (fail-closed):
/// - verificação de `Content-Type` JSON (`application/json` ou `application/*+json`);
/// - leitura do corpo respeitando `DefaultBodyLimit`;
/// - parsing F0.1 sem chaves duplicadas via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`];
/// - desserialização estrita (`#[serde(deny_unknown_fields)]`) em `AskRequest`;
/// - validação de consulta (`validate_ask_query`) e rejeição de consulta vazia (`empty_query`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAskRequest(AskRequest);

impl ValidatedAskRequest {
    /// Retorna a consulta já validada (não vazia, sem NUL/CRLF/controles e dentro de [`MAX_ASK_QUERY_BYTES`]).
    pub fn query(&self) -> &str {
        &self.0.query
    }

    /// Consome o wrapper retornando a consulta validada.
    pub fn into_query(self) -> String {
        self.0.query
    }
}

impl<S> FromRequest<S> for ValidatedAskRequest
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(ask_problem(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "Cabeçalho Content-Type deve ser application/json.",
            ));
        }

        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|rejection| {
                ask_problem(
                    rejection.status(),
                    "invalid_request_body",
                    "Corpo da requisição inválido ou acima do limite permitido.",
                )
            })?;

        arkhe_verify_core::parse_json_value_no_duplicate_keys(&bytes).map_err(|err| match err {
            arkhe_verify_core::StrictJsonParseError::DuplicateKey(_) => ask_problem(
                StatusCode::BAD_REQUEST,
                "duplicate_json_key",
                "Payload JSON rejeitado em modo fail-closed por chave duplicada.",
            ),
            arkhe_verify_core::StrictJsonParseError::MaxDepthExceeded { .. } => ask_problem(
                StatusCode::BAD_REQUEST,
                "json_max_depth_exceeded",
                "Payload JSON rejeitado em modo fail-closed por exceder a profundidade máxima.",
            ),
            arkhe_verify_core::StrictJsonParseError::TrailingData(_) => ask_problem(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Payload JSON rejeitado em modo fail-closed por conter tokens remanescentes.",
            ),
            arkhe_verify_core::StrictJsonParseError::Syntax(_) => ask_problem(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Payload JSON malformado.",
            ),
        })?;

        let parsed = serde_json::from_slice::<AskRequest>(&bytes).map_err(|err| {
            if err.is_data() {
                ask_problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unprocessable_json_payload",
                    "Payload JSON incompatível com o esquema esperado.",
                )
            } else {
                ask_problem(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    "Payload JSON malformado.",
                )
            }
        })?;

        if let Err(code) = validate_ask_query(&parsed.query) {
            if code == "empty_query" {
                return Err(AskError::EmptyQuery.into_response());
            }
            return Err(ask_problem(
                StatusCode::BAD_REQUEST,
                code,
                "Consulta inválida ou fora dos limites permitidos.",
            ));
        }

        Ok(Self(parsed))
    }
}

async fn orchestrate_outbox_and_custody(
    state: &AppState,
    tenant: &str,
    query: &str,
    response: &mut pipeline::AskResponse,
) -> Result<(), (&'static str, Option<String>)> {
    let custody_plan = if let Some(custody) = &state.custody {
        let commit_req = custody_client::build_custody_commit_request(tenant, query, response)
            .map_err(|err| {
                tracing::error!(error = %err, "custody commit request rejected");
                ("custody_commit_invalid", Some(err))
            })?;
        let saga_id = commit_req
            .canonical_commitment_digest()
            .map(hex::encode)
            .map_err(|err| {
                tracing::error!(error = %err, "custody commitment digest invalid");
                ("custody_commit_invalid", Some(err.to_string()))
            })?;
        Some((Arc::clone(custody), commit_req, saga_id))
    } else {
        None
    };

    // Outbox-first: persiste a intenção no outbox ANTES de chamar arkhe-custody via HTTP,
    // eliminando commits órfãos em caso de indisponibilidade do PostgreSQL.
    let mut outbox_event_id: Option<String> = None;
    if let Some(journal) = &state.journal {
        let enqueue_res = if let Some((_, _, saga_id)) = custody_plan.as_ref() {
            journal
                .record_pending_saga_with_receipt(&response.citation_proof, saga_id)
                .instrument(tracing::info_span!("arkhe.ask.proof.enqueue"))
                .await
        } else {
            journal
                .record_with_receipt_and_custody(&response.citation_proof)
                .instrument(tracing::info_span!("arkhe.ask.proof.enqueue"))
                .await
        };
        match enqueue_res {
            Ok((receipt_id, proof)) => {
                if !receipt_id.is_empty() {
                    outbox_event_id = Some(receipt_id.clone());
                    response.custody_receipt_id = Some(receipt_id);
                }
                response.custody_proof = proof;
            }
            Err(err) => {
                tracing::error!(error = %err, "verified outbox persistence failed");
                return Err(("proof_journal_unavailable", None));
            }
        }
    }

    if let Some((custody, commit_req, saga_id)) = custody_plan {
        let receipt = match custody
            .commit(&commit_req)
            .instrument(tracing::info_span!("arkhe.ask.custody.commit"))
            .await
        {
            Ok(receipt) => receipt,
            Err(err) => {
                let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
                arkhe_observability::record_saga_compensation(
                    "ask_custody_commit",
                    "custody_commit_failed",
                );
                tracing::error!(
                    saga_id = %saga_id,
                    traceparent = %traceparent,
                    error = %err,
                    "arkhe-custody commit failed; marking Saga as compensation_required"
                );
                if let (Some(journal), Some(event_id)) =
                    (&state.journal, outbox_event_id.as_deref())
                {
                    if let Err(persist_err) = journal
                        .record_saga_transition(
                            tenant,
                            event_id,
                            &saga_id,
                            events::SagaState::CompensationRequired,
                            None,
                            Some("custody_commit_failed"),
                        )
                        .await
                    {
                        events::record_saga_persistence_error(
                            "ask_custody_commit",
                            events::SagaState::CompensationRequired,
                        );
                        tracing::error!(
                            saga_id = %saga_id,
                            event_id = %event_id,
                            target_state = %events::SagaState::CompensationRequired,
                            traceparent = %traceparent,
                            error = %persist_err,
                            "falha ao persistir transição Saga compensation_required após erro em custody.commit"
                        );
                        return Err((
                            "custody_service_unavailable",
                            Some(format!("saga_transition_persist_failed: {persist_err}")),
                        ));
                    }
                }
                return Err(("custody_service_unavailable", None));
            }
        };

        if let (Some(journal), Some(event_id)) = (&state.journal, outbox_event_id.as_deref()) {
            if let Err(err) = journal
                .record_saga_transition(
                    tenant,
                    event_id,
                    &saga_id,
                    events::SagaState::CustodyCommitted,
                    Some(&receipt.receipt_id),
                    None,
                )
                .await
            {
                let traceparent = arkhe_telemetry::current_traceparent().unwrap_or_default();
                arkhe_observability::record_saga_compensation(
                    "ask_outbox_reconcile",
                    "outbox_commit_update_failed",
                );
                tracing::warn!(
                    saga_id = %saga_id,
                    event_id = %event_id,
                    custody_receipt_id = %receipt.receipt_id,
                    traceparent = %traceparent,
                    error = %err,
                    "outbox Saga reconciliation failed after custody commit; triggering semantic compensation"
                );
                let comp_req = arkhe_custody::bundle::CustodyCompensateRequest {
                    saga_id: saga_id.clone(),
                    stage: "ask_outbox_reconcile".into(),
                    reason: "outbox_commit_update_failed".into(),
                };
                let terminal_state = match custody
                    .compensate(tenant, &receipt.receipt_id, &comp_req)
                    .instrument(tracing::info_span!("arkhe.ask.custody.compensate"))
                    .await
                {
                    Ok(_) => events::SagaState::Compensated,
                    Err(comp_err) => {
                        tracing::error!(
                            saga_id = %saga_id,
                            custody_receipt_id = %receipt.receipt_id,
                            traceparent = %traceparent,
                            error = %comp_err,
                            "semantic compensation call to arkhe-custody failed; retaining compensation_required"
                        );
                        events::SagaState::CompensationRequired
                    }
                };
                if let Err(persist_err) = journal
                    .record_saga_transition(
                        tenant,
                        event_id,
                        &saga_id,
                        terminal_state,
                        Some(&receipt.receipt_id),
                        Some("outbox_commit_update_failed"),
                    )
                    .await
                {
                    events::record_saga_persistence_error("ask_outbox_reconcile", terminal_state);
                    tracing::error!(
                        saga_id = %saga_id,
                        event_id = %event_id,
                        custody_receipt_id = %receipt.receipt_id,
                        target_state = %terminal_state,
                        traceparent = %traceparent,
                        error = %persist_err,
                        "falha ao persistir transição Saga terminal após reconciliação de compensação"
                    );
                    return Err((
                        "proof_journal_unavailable",
                        Some(format!("saga_transition_persist_failed: {persist_err}")),
                    ));
                }
                return Err(("proof_journal_unavailable", None));
            }
        }

        response.custody_receipt = Some(receipt);
    }

    Ok(())
}

fn ask_problem(status: StatusCode, code: &str, detail: &str) -> Response {
    arkhe_runtime::http_error::ProblemDetails::new(status, code, detail)
        .with_extension("error", serde_json::Value::String(code.to_string()))
        .into_response()
}

async fn ask(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    req: ValidatedAskRequest,
) -> Response {
    match state.pipeline.ask(&tenant, req.query()).await {
        Ok(mut response) => {
            metrics::counter!("arkhe_gate_decisions_total","decision"=>"accepted").increment(1);
            if let Err((code, detail)) =
                orchestrate_outbox_and_custody(&state, &tenant, req.query(), &mut response).await
            {
                if let Some(internal_detail) = detail {
                    tracing::error!(
                        code = %code,
                        internal_detail = %internal_detail,
                        "falha interna ao orquestrar outbox ou custódia"
                    );
                }
                return ask_problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    code,
                    "Serviço de prova ou custódia temporariamente indisponível.",
                );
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
        match self {
            EmptyQuery => ask_problem(
                StatusCode::BAD_REQUEST,
                "empty_query",
                "A consulta não pode ser vazia.",
            ),
            Unauthorized => ask_problem(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Identidade de tenant ausente ou não autorizada.",
            ),
            Store(detail) => {
                tracing::error!(error = %detail, "falha no armazenamento de evidências");
                ask_problem(
                    StatusCode::BAD_GATEWAY,
                    "store",
                    "Armazenamento de evidências temporariamente indisponível.",
                )
            }
            Llm(detail) => {
                tracing::error!(error = %detail, "falha no provedor LLM upstream");
                ask_problem(
                    StatusCode::BAD_GATEWAY,
                    "llm",
                    "Provedor de modelo temporariamente indisponível.",
                )
            }
            UnsupportedClaim(err) => {
                let citation = citation_error_json(&err);
                let code = citation
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unsupported_claim");
                let mut problem = arkhe_runtime::http_error::ProblemDetails::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    code,
                    "Alegação recusada em modo fail-closed por falta de suporte literal na evidência citada.",
                );
                if let Some(obj) = citation.as_object() {
                    for (k, v) in obj {
                        if !matches!(k.as_str(), "type" | "title" | "status" | "detail" | "code") {
                            problem.extensions.insert(k.clone(), v.clone());
                        }
                    }
                }
                problem.into_response()
            }
        }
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

fn sse_error_frame(error: &str) -> Event {
    Event::default()
        .event("error")
        .data(json!({ "error": error }).to_string())
}

async fn ask_stream(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    req: ValidatedAskRequest,
) -> Response {
    let query = req.into_query();
    let stream_started = std::time::Instant::now();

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
            return ask_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "stream_queue_saturated",
                "Fila de streaming temporariamente saturada; tente novamente em instantes.",
            );
        }
    };

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        let _permit = permit;
        let mut ttft_recorded = false;
        let mut record_ttft = |outcome: &'static str| {
            if !ttft_recorded {
                ttft_recorded = true;
                telemetry::record_ask_stream_ttft_ms(
                    stream_started.elapsed().as_secs_f64() * 1000.0,
                    outcome,
                );
            }
        };
        let (delta_tx, mut delta_rx) = mpsc::channel::<String>(32);
        let mut emitted_native_delta = false;

        let pipeline_fut = state.pipeline.ask_stream(&tenant, &query, delta_tx);
        tokio::pin!(pipeline_fut);

        let result = loop {
            tokio::select! {
                biased;
                _ = tx.closed() => return,
                maybe_chunk = delta_rx.recv() => {
                    if let Some(chunk) = maybe_chunk {
                        if !chunk.is_empty() {
                            emitted_native_delta = true;
                            let delta = AskStreamEvent::Delta(chunk);
                            record_ttft("delta");
                            if tx.send(Ok(sse_frame(&delta))).await.is_err() {
                                return;
                            }
                        }
                    } else {
                        break tokio::select! {
                            biased;
                            _ = tx.closed() => return,
                            res = &mut pipeline_fut => res,
                        };
                    }
                }
                res = &mut pipeline_fut => {
                    while let Ok(chunk) = delta_rx.try_recv() {
                        if !chunk.is_empty() {
                            emitted_native_delta = true;
                            let delta = AskStreamEvent::Delta(chunk);
                            record_ttft("delta");
                            if tx.send(Ok(sse_frame(&delta))).await.is_err() {
                                return;
                            }
                        }
                    }
                    break res;
                }
            }
        };

        match result {
            Ok(mut response) => {
                metrics::counter!("arkhe_gate_decisions_total", "decision" => "accepted")
                    .increment(1);
                if let Err((code, detail)) =
                    orchestrate_outbox_and_custody(&state, &tenant, &query, &mut response).await
                {
                    if let Some(internal_detail) = detail {
                        tracing::error!(
                            code = %code,
                            internal_detail = %internal_detail,
                            "falha interna ao orquestrar outbox ou custódia durante streaming"
                        );
                    }
                    record_ttft("error");
                    let _ = tx.send(Ok(sse_error_frame(code))).await;
                    return;
                }

                if !emitted_native_delta {
                    for chunk in split_verified_deltas(&response.answer) {
                        let delta = AskStreamEvent::Delta(chunk);
                        record_ttft("verified");
                        if tx.send(Ok(sse_frame(&delta))).await.is_err() {
                            return;
                        }
                    }
                }
                let verified = AskStreamEvent::Verified(response);
                record_ttft("verified");
                let _ = tx.send(Ok(sse_frame(&verified))).await;
            }
            Err(AskError::UnsupportedClaim(citation_err)) => {
                metrics::counter!("arkhe_gate_decisions_total", "decision" => "refused")
                    .increment(1);
                record_ttft("refused");
                let refused = AskStreamEvent::Refused(citation_err);
                let _ = tx.send(Ok(sse_frame(&refused))).await;
            }
            Err(AskError::EmptyQuery) => {
                record_ttft("error");
                let _ = tx.send(Ok(sse_error_frame("empty_query"))).await;
            }
            Err(AskError::Unauthorized) => {
                record_ttft("error");
                let _ = tx.send(Ok(sse_error_frame("unauthorized"))).await;
            }
            Err(AskError::Store(detail)) => {
                tracing::error!(error = %detail, "falha no armazenamento de evidências durante streaming");
                record_ttft("error");
                let _ = tx.send(Ok(sse_error_frame("store"))).await;
            }
            Err(AskError::Llm(detail)) => {
                tracing::error!(error = %detail, "falha no provedor LLM upstream durante streaming");
                record_ttft("error");
                let _ = tx.send(Ok(sse_error_frame("llm"))).await;
            }
        }
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    response.headers_mut().insert(
        HeaderName::from_static(ASK_STREAM_MODE_HEADER),
        HeaderValue::from_static(ASK_STREAM_MODE_VERIFIED_ONLY),
    );
    response
}

async fn get_receipt(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    if let Err(code) = validate_receipt_id(&receipt_id) {
        return ask_problem(
            StatusCode::BAD_REQUEST,
            code,
            "Identificador de recibo inválido.",
        );
    }
    let Some(receipt_store) = &state.receipt_store else {
        return ask_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "custody_receipts_not_configured",
            "Armazenamento de recibos de custódia não configurado.",
        );
    };
    match receipt_store
        .get_receipt(&tenant, &receipt_id)
        .instrument(tracing::info_span!("arkhe.ask.custody.get_receipt"))
        .await
    {
        Ok(Some(receipt)) => {
            let cache_control = if receipt.status == custody::ReceiptStatus::Pending {
                arkhe_runtime::http_routes::CACHE_CONTROL_PRIVATE_REVALIDATE
            } else {
                arkhe_runtime::http_routes::CACHE_CONTROL_IMMUTABLE
            };
            match arkhe_runtime::http_routes::conditional_json_response(
                &headers,
                None,
                cache_control,
                &receipt,
            ) {
                Ok(resp) => resp,
                Err(_) => ask_problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "receipt_serialization_failed",
                    "Falha ao serializar recibo de custódia.",
                ),
            }
        }
        Ok(None) => ask_problem(
            StatusCode::NOT_FOUND,
            "receipt_not_found",
            "Recibo de custódia não encontrado para o tenant autenticado.",
        ),
        Err(err) => {
            tracing::error!(error = %err, "custody receipt lookup failed");
            ask_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "custody_receipt_store_unavailable",
                "Armazenamento de recibos de custódia temporariamente indisponível.",
            )
        }
    }
}

async fn get_proof(
    State(state): State<AppState>,
    Extension(Tenant(tenant)): Extension<Tenant>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Response {
    if let Err(code) = validate_receipt_id(&receipt_id) {
        return ask_problem(
            StatusCode::BAD_REQUEST,
            code,
            "Identificador de recibo inválido.",
        );
    }
    let Some(custody) = &state.custody else {
        return ask_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "custody_service_not_configured",
            "Serviço de custódia não configurado.",
        );
    };
    match custody.get_proof(&tenant, &receipt_id).await {
        Ok(Some(bundle)) => {
            if bundle.snapshot_checkpoint.tenant_id != tenant {
                return ask_problem(
                    StatusCode::NOT_FOUND,
                    "proof_not_found",
                    "Prova de custódia não encontrada para o tenant autenticado.",
                );
            }
            match arkhe_runtime::http_routes::conditional_json_response(
                &headers,
                None,
                arkhe_runtime::http_routes::CACHE_CONTROL_IMMUTABLE,
                &bundle,
            ) {
                Ok(resp) => resp,
                Err(_) => ask_problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "proof_serialization_failed",
                    "Falha ao serializar prova de custódia.",
                ),
            }
        }
        Ok(None) => ask_problem(
            StatusCode::NOT_FOUND,
            "proof_not_found",
            "Prova de custódia não encontrada para o tenant autenticado.",
        ),
        Err(err) => {
            tracing::error!(error = %err, "arkhe-custody proof lookup failed");
            ask_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "custody_service_unavailable",
                "Serviço de custódia temporariamente indisponível.",
            )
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
    finalize_router(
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
    finalize_router(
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
    finalize_router(app.merge(public_routes(ReadinessState::default())))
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
    finalize_router(app.merge(public_routes(ReadinessState::default())))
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
    finalize_router(app.merge(public_routes(readiness)))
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
    finalize_router(app.merge(public_routes(readiness)))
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

    #[tokio::test]
    async fn saga_transition_persistence_failure_is_propagated_and_counted() {
        use crate::custody_client::CustodyClient;
        use crate::events::{ProofJournal, SagaState, SAGA_PERSISTENCE_ERRORS_METRIC};
        use crate::pipeline::{AskResponse, CitationProof};
        use crate::providers::invariant::{
            ChunkEvidence, InclusionProof, SignedSnapshotCheckpoint,
        };
        use arkhe_core::Digest32;
        use arkhe_custody::bundle::{
            CustodyCommitRequest, CustodyCommitResponse, CustodyCompensateRequest,
            CustodyCompensateResponse, MultiRailCustodyBundle,
        };
        use async_trait::async_trait;

        struct FailingSagaTransitionJournal;

        #[async_trait]
        impl ProofJournal for FailingSagaTransitionJournal {
            async fn record(&self, _proof: &CitationProof) -> Result<String, String> {
                Ok("evt-saga-persist-fail".into())
            }

            async fn record_saga_transition(
                &self,
                _tenant_id: &str,
                _event_id: &str,
                _saga_id: &str,
                state: SagaState,
                _custody_receipt_id: Option<&str>,
                _compensation_reason: Option<&str>,
            ) -> Result<(), String> {
                if state == SagaState::CompensationRequired {
                    return Err("pg write timeout during compensation_required".into());
                }
                Ok(())
            }
        }

        struct FailingCustodyCommitClient;

        #[async_trait]
        impl CustodyClient for FailingCustodyCommitClient {
            async fn commit(
                &self,
                _req: &CustodyCommitRequest,
            ) -> Result<CustodyCommitResponse, String> {
                Err("custody unavailable".into())
            }

            async fn get_proof(
                &self,
                _tenant_id: &str,
                _receipt_id: &str,
            ) -> Result<Option<MultiRailCustodyBundle>, String> {
                Ok(None)
            }

            async fn compensate(
                &self,
                _tenant_id: &str,
                _receipt_id: &str,
                _req: &CustodyCompensateRequest,
            ) -> Result<CustodyCompensateResponse, String> {
                Err("not expected".into())
            }
        }

        let state = AppState {
            journal: Some(Arc::new(FailingSagaTransitionJournal)),
            receipt_store: None,
            custody: Some(Arc::new(FailingCustodyCommitClient)),
            pipeline: Arc::new(AskPipeline::new(
                Box::new(crate::providers::InMemoryStore { chunks: vec![] }),
                Box::new(crate::providers::EchoProvider),
            )),
            stream_concurrency: Arc::new(Semaphore::new(1)),
            stream_queue_timeout: Duration::from_secs(1),
        };
        let mut response = AskResponse {
            answer: "Grounded answer".into(),
            claims: vec![],
            citation_proof: CitationProof {
                tenant_id: "tenant-a".into(),
                evidence_ids: vec!["e1".into()],
                record_digest: Digest32::blake3(b"AKG:TEST\0", b"saga-persist-err"),
            },
            chunk_evidence: vec![ChunkEvidence {
                tenant_id: "tenant-a".into(),
                id: "e1".into(),
                text: "Grounded evidence".into(),
                content_digest: Digest32::blake3(b"AKG:TEST\0", b"e1"),
                inclusion_proof: InclusionProof {
                    root: [7u8; 32],
                    leaf_index: 0,
                    leaf_count: 1,
                    proof: arkhe_wormgraph::akg_mmr::InclusionProof {
                        profile: arkhe_wormgraph::akg_mmr::PROFILE_ID.to_string(),
                        leaf_index: 0,
                        total_leaves: 1,
                        hashes: vec![],
                        directions: vec![],
                    },
                },
                snapshot_checkpoint: Some(SignedSnapshotCheckpoint {
                    version: 1,
                    tenant_id: "tenant-a".into(),
                    snapshot_id: "snap-1".into(),
                    mmr_root: [7u8; 32],
                    leaf_count: 1,
                    issued_at: 1_770_000_000,
                    key_id: "k1".into(),
                    signature_hex: "00".repeat(64),
                }),
            }],
            custody_proof: None,
            custody_receipt_id: None,
            custody_receipt: None,
        };

        let err = orchestrate_outbox_and_custody(&state, "tenant-a", "query", &mut response)
            .await
            .expect_err("falha de persistência Saga deve propagar erro explícito");
        assert_eq!(err.0, "custody_service_unavailable");
        let detail = err
            .1
            .expect("erro de persistência Saga não pode ser descartado silenciosamente");
        assert!(
            detail.contains("saga_transition_persist_failed"),
            "detalhe esperado mencionando saga_transition_persist_failed, obtido: {detail}"
        );

        let rendered = arkhe_observability::render_metrics();
        assert!(
            rendered.contains(SAGA_PERSISTENCE_ERRORS_METRIC),
            "métrica {SAGA_PERSISTENCE_ERRORS_METRIC} deve ser incrementada:\n{rendered}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn safe_egress_resolver_blocks_private_ips() {
        let strict = SafeEgressResolver::new(false);
        let loopback_allowed = SafeEgressResolver::new(true);

        for private_or_metadata in [
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "169.254.169.254:80",
            "240.0.0.1:443",
            "[fe80::1]:443",
            "[fc00::1]:443",
            "[fd00:ec2::254]:80",
            "[::ffff:10.0.0.1]:443",
            "[::ffff:169.254.169.254]:80",
        ] {
            let addr: SocketAddr = private_or_metadata.parse().unwrap();
            assert!(
                strict.validate_addrs(vec![addr]).is_err(),
                "SafeEgressResolver estrito deve rejeitar {private_or_metadata}"
            );
            assert!(
                loopback_allowed.validate_addrs(vec![addr]).is_err(),
                "SafeEgressResolver (allow_loopback=true) deve rejeitar IP privado/metadata {private_or_metadata}"
            );
        }

        // Loopback é bloqueado em modo estrito e permitido apenas quando allow_loopback=true.
        let loopback_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(strict.validate_addrs(vec![loopback_addr]).is_err());
        assert!(loopback_allowed.validate_addrs(vec![loopback_addr]).is_ok());

        // IP público válido é aceito.
        let public_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(strict.validate_addrs(vec![public_addr]).is_ok());
    }
}
