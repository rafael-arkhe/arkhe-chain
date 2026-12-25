use crate::keystore::GatewayKeyProvider;
use crate::replay_store::ReplayError;
use crate::service::{
    GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService, SlhDsaContingencyRequest,
    SlhDsaContingencyResponse,
};
use arkhe_ann_spec::RsiEvidenceError;
use arkhe_crypto::GatewayTrustRoot;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, MatchedPath, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tracing::Instrument;

const READINESS_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
pub const MIN_CONCURRENT_INGEST: usize = 2;
pub const MAX_CONCURRENT_INGEST: usize = 16;
pub const DEFAULT_INGEST_PERMIT_TIMEOUT: Duration = Duration::from_secs(30);
/// Limite explícito do corpo HTTP para a rota de contingência `SLH-DSA-SHA2-128s` (64 KiB).
pub const SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES: usize = 64 * 1024;
/// Limite explícito do corpo HTTP para as rotas de ingestão RSI `/v2/rsi/ingest` e `/v3/rsi/ingest` (2 MiB).
pub const RSI_INGEST_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

/// Calcula o limite padrão de ingestões concorrentes com base no paralelismo disponível,
/// limitado ao intervalo `[MIN_CONCURRENT_INGEST, MAX_CONCURRENT_INGEST]`.
pub fn default_max_concurrent_ingest() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(MIN_CONCURRENT_INGEST)
        .clamp(MIN_CONCURRENT_INGEST, MAX_CONCURRENT_INGEST)
}

pub struct HttpGatewayState<K: GatewayKeyProvider> {
    pub service: Arc<L4GatewayService<K>>,
    pub bearer_token: String,
    pub ingest_semaphore: Arc<Semaphore>,
    pub ingest_permit_timeout: Duration,
}

impl<K: GatewayKeyProvider> HttpGatewayState<K> {
    /// Cria o estado HTTP do gateway com o limite padrão de concorrência de ingestão.
    pub fn new(service: Arc<L4GatewayService<K>>, bearer_token: String) -> Self {
        Self::with_concurrency(service, bearer_token, default_max_concurrent_ingest())
    }

    /// Cria o estado HTTP do gateway com um limite explícito de ingestões concorrentes.
    pub fn with_concurrency(
        service: Arc<L4GatewayService<K>>,
        bearer_token: String,
        max_concurrent_ingest: usize,
    ) -> Self {
        let permits = max_concurrent_ingest.max(1);
        Self {
            service,
            bearer_token,
            ingest_semaphore: Arc::new(Semaphore::new(permits)),
            ingest_permit_timeout: DEFAULT_INGEST_PERMIT_TIMEOUT,
        }
    }

    /// Configura o tempo máximo de espera por uma permissão do semáforo de ingestão.
    pub fn with_ingest_permit_timeout(mut self, timeout: Duration) -> Self {
        self.ingest_permit_timeout = timeout;
        self
    }
}

impl<K: GatewayKeyProvider> Clone for HttpGatewayState<K> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            bearer_token: self.bearer_token.clone(),
            ingest_semaphore: Arc::clone(&self.ingest_semaphore),
            ingest_permit_timeout: self.ingest_permit_timeout,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub gateway_id: String,
    pub verified_events: usize,
}

#[derive(Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex(version, 2)
        || version.eq_ignore_ascii_case("ff")
        || !is_hex(trace_id, 32)
        || !is_hex(parent_span_id, 16)
        || !is_hex(flags, 2)
        || trace_id.bytes().all(|b| b == b'0')
        || parent_span_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

async fn http_trace_middleware(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());
    let parsed = parse_traceparent(request.headers());
    let trace_id = parsed.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed.as_ref().map(|(_, p)| p.as_str());

    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
    );
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    span.in_scope(|| {
        tracing::info!(
            http.method = %method,
            http.route = %route,
            http.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

/// Constrói o roteador Axum autenticado do L4 Governance Gateway com limites explícitos de corpo por rota.
pub fn build_router<K: GatewayKeyProvider + 'static>(state: HttpGatewayState<K>) -> Router {
    let protected_routes = Router::new()
        .route(
            "/v2/rsi/ingest",
            post(ingest_handler::<K>).layer(DefaultBodyLimit::max(RSI_INGEST_BODY_LIMIT_BYTES)),
        )
        .route(
            "/v3/rsi/ingest",
            post(ingest_handler::<K>).layer(DefaultBodyLimit::max(RSI_INGEST_BODY_LIMIT_BYTES)),
        )
        .route(
            "/v2/governance/slh-dsa/contingency",
            post(slh_dsa_contingency_handler::<K>)
                .layer(DefaultBodyLimit::max(SLH_DSA_CONTINGENCY_BODY_LIMIT_BYTES)),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth_middleware::<K>,
        ));

    let app = Router::new()
        .route("/health", get(health_handler::<K>))
        .route("/healthz", get(healthz_handler::<K>))
        .route("/readyz", get(readyz_handler::<K>))
        .route("/v1/trust-root", get(trust_root_handler::<K>))
        .merge(protected_routes)
        .layer(middleware::from_fn(http_trace_middleware))
        .with_state(state);
    arkhe_observability::instrument_router(app, "l4-governance-gateway")
}

async fn health_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        gateway_id: state.service.gateway_id().to_string(),
        verified_events: state.service.verified_event_count(),
    })
}

async fn healthz_handler<K: GatewayKeyProvider>(
    State(_state): State<HttpGatewayState<K>>,
) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "l4-governance-gateway",
        })),
    )
        .into_response()
}

async fn readyz_handler<K: GatewayKeyProvider + 'static>(
    State(state): State<HttpGatewayState<K>>,
) -> Response {
    match tokio::time::timeout(
        READINESS_PROBE_TIMEOUT,
        state.service.check_readiness_async(),
    )
    .await
    {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(json!({
                "ready": true,
                "service": "l4-governance-gateway",
                "replay_store": "ready",
                "keystore": "ready",
            })),
        )
            .into_response(),
        Ok(Err(component)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "l4-governance-gateway",
                "dependency": component,
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "l4-governance-gateway",
                "dependency": "probe_timeout",
            })),
        )
            .into_response(),
    }
}

async fn trust_root_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
) -> Json<GatewayTrustRoot> {
    Json(state.service.trust_root())
}

fn verify_bearer_token(headers: &HeaderMap, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return false;
    }
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(header_str) = raw.to_str() else {
        return false;
    };
    let Some(provided) = header_str.strip_prefix("Bearer ") else {
        return false;
    };
    provided.len() == expected_token.len()
        && bool::from(provided.as_bytes().ct_eq(expected_token.as_bytes()))
}

/// Middleware Axum que exige autenticação `Bearer` em tempo constante antes da leitura
/// do corpo HTTP, validação de `Content-Type` ou parsing JSON.
pub async fn require_bearer_auth_middleware<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
    request: Request,
    next: Next,
) -> Response {
    if !verify_bearer_token(request.headers(), &state.bearer_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "token de autenticação ausente ou inválido".to_string(),
            }),
        )
            .into_response();
    }
    next.run(request).await
}

/// Rejeição estruturada do extrator [`StrictJson`], preservando respostas JSON em `pt-BR`.
pub struct StrictJsonRejection {
    status: StatusCode,
    error: String,
}

impl StrictJsonRejection {
    fn new(status: StatusCode, error: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
        }
    }
}

impl IntoResponse for StrictJsonRejection {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorResponse { error: self.error })).into_response()
    }
}

/// Extrator JSON estrito que valida `Content-Type`, respeita `DefaultBodyLimit`, rejeita
/// chaves duplicadas em qualquer nível de aninhamento com `400 Bad Request` antes da
/// deserialização em `T`, e preserva `422 Unprocessable Entity` / `400 Bad Request` para
/// campos desconhecidos ou erros de formato.
pub struct StrictJson<T>(pub T);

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

struct DuplicateKeyDetector<'a> {
    duplicate_key: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for DuplicateKeyDetector<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DuplicateKeyVisitor {
            duplicate_key: self.duplicate_key,
        })
    }
}

struct DuplicateKeyVisitor<'a> {
    duplicate_key: &'a mut Option<String>,
}

impl<'de> Visitor<'de> for DuplicateKeyVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _v: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq
            .next_element_seed(DuplicateKeyDetector {
                duplicate_key: self.duplicate_key,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                *self.duplicate_key = Some(key.clone());
                return Err(serde::de::Error::custom(format!(
                    "chave JSON duplicada não permitida: {key}"
                )));
            }
            map.next_value_seed(DuplicateKeyDetector {
                duplicate_key: self.duplicate_key,
            })?;
        }
        Ok(())
    }
}

fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), StrictJsonRejection> {
    let mut duplicate_key = None;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    if let Err(err) = (DuplicateKeyDetector {
        duplicate_key: &mut duplicate_key,
    })
    .deserialize(&mut deserializer)
    {
        if let Some(key) = duplicate_key {
            return Err(StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                format!("chave JSON duplicada não permitida: {key}"),
            ));
        }
        return Err(StrictJsonRejection::new(
            StatusCode::BAD_REQUEST,
            format!("payload JSON malformado: {err}"),
        ));
    }
    deserializer.end().map_err(|err| {
        StrictJsonRejection::new(
            StatusCode::BAD_REQUEST,
            format!("payload JSON com dados excedentes: {err}"),
        )
    })?;
    Ok(())
}

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = StrictJsonRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(StrictJsonRejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "cabeçalho Content-Type deve ser application/json",
            ));
        }

        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            StrictJsonRejection::new(
                rejection.status(),
                format!(
                    "falha ao ler corpo HTTP da requisição: {}",
                    rejection.body_text()
                ),
            )
        })?;

        reject_duplicate_json_keys(&bytes)?;

        let value = serde_json::from_slice::<T>(&bytes).map_err(|err| {
            let status = if err.is_data() {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::BAD_REQUEST
            };
            StrictJsonRejection::new(status, format!("payload JSON inválido: {err}"))
        })?;

        Ok(Self(value))
    }
}

async fn ingest_handler<K: GatewayKeyProvider + 'static>(
    State(state): State<HttpGatewayState<K>>,
    StrictJson(payload): StrictJson<IngestRsiRequest>,
) -> Result<Json<IngestRsiResponse>, (StatusCode, Json<ErrorResponse>)> {
    let _permit = match tokio::time::timeout(
        state.ingest_permit_timeout,
        Arc::clone(&state.ingest_semaphore).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "fila de ingestão indisponível no momento".to_string(),
                }),
            ));
        }
        Err(_) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "capacidade de ingestão temporariamente esgotada; tente novamente mais tarde"
                        .to_string(),
                }),
            ));
        }
    };

    match state.service.ingest_and_certify_async(payload).await {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            let status = match &err {
                GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(msg))
                    if msg.contains("untrusted") || msg.contains("empty_trusted_pubkeys") =>
                {
                    StatusCode::FORBIDDEN
                }
                GatewayError::Evidence(RsiEvidenceError::UnsignedOrUnboundTelemetry(_)) => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                GatewayError::Replay(ReplayError::InvalidSlhDsaEnvelope(_)) => {
                    StatusCode::UNPROCESSABLE_ENTITY
                }
                GatewayError::Replay(ReplayError::InvalidInput(_)) => StatusCode::BAD_REQUEST,
                GatewayError::Replay(ReplayError::Persistence(_)) => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
                GatewayError::Replay(_) => StatusCode::CONFLICT,
                GatewayError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
                GatewayError::Evidence(_) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::JournalOverloaded(_) => StatusCode::SERVICE_UNAVAILABLE,
                GatewayError::Crypto(_)
                | GatewayError::LockPoisoned
                | GatewayError::JournalUnavailable(_)
                | GatewayError::TaskJoin(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Err((
                status,
                Json(ErrorResponse {
                    error: err.to_string(),
                }),
            ))
        }
    }
}

async fn slh_dsa_contingency_handler<K: GatewayKeyProvider + 'static>(
    State(state): State<HttpGatewayState<K>>,
    StrictJson(payload): StrictJson<SlhDsaContingencyRequest>,
) -> Result<Json<SlhDsaContingencyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let _permit = match tokio::time::timeout(
        state.ingest_permit_timeout,
        Arc::clone(&state.ingest_semaphore).acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "fila de contingência SLH-DSA indisponível no momento".to_string(),
                }),
            ));
        }
        Err(_) => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "capacidade temporariamente esgotada; tente novamente mais tarde"
                        .to_string(),
                }),
            ));
        }
    };

    match state
        .service
        .submit_slh_dsa_contingency_async(payload)
        .await
    {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            let status = match &err {
                GatewayError::InvalidRequest(_)
                | GatewayError::Replay(ReplayError::InvalidInput(_)) => StatusCode::BAD_REQUEST,
                GatewayError::Replay(ReplayError::UntrustedSlhDsaSigner(_)) => {
                    StatusCode::FORBIDDEN
                }
                GatewayError::Replay(
                    ReplayError::InvalidSlhDsaEnvelope(_) | ReplayError::UnboundSlhDsaPayload(_),
                ) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Replay(ReplayError::Persistence(_)) => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
                GatewayError::Replay(_) => StatusCode::CONFLICT,
                GatewayError::JournalOverloaded(_) => StatusCode::SERVICE_UNAVAILABLE,
                GatewayError::Evidence(_) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Crypto(_)
                | GatewayError::LockPoisoned
                | GatewayError::JournalUnavailable(_)
                | GatewayError::TaskJoin(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            Err((
                status,
                Json(ErrorResponse {
                    error: err.to_string(),
                }),
            ))
        }
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use crate::keystore::IsolatedGatewayKeystore;
    use arkhe_ann_spec::RsiVerificationPolicy;
    use arkhe_core::Digest32;
    use arkhe_crypto::{CryptoError, ProposalScope, RsiAdmissionCertificate};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct ToggleKeystore {
        inner: IsolatedGatewayKeystore,
        ready: Arc<AtomicBool>,
    }

    impl GatewayKeyProvider for ToggleKeystore {
        fn gateway_id(&self) -> &str {
            self.inner.gateway_id()
        }

        fn trust_root(&self) -> GatewayTrustRoot {
            self.inner.trust_root()
        }

        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        fn issue_certificate(
            &self,
            proposal_id: Digest32,
            final_accumulator_hash: Digest32,
            delta_bundle_digest: Digest32,
            nostr_event_id: Digest32,
            certified_scope: ProposalScope,
            manifest_digest: Digest32,
            issued_at: u64,
        ) -> Result<RsiAdmissionCertificate, CryptoError> {
            self.inner.issue_certificate(
                proposal_id,
                final_accumulator_hash,
                delta_bundle_digest,
                nostr_event_id,
                certified_scope,
                manifest_digest,
                issued_at,
            )
        }
    }

    async fn get_http(addr: std::net::SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn healthz_and_readyz_detect_keystore_and_replay_store_failures() {
        let dir = std::env::temp_dir().join(format!(
            "l4-gateway-probe-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("replay.json");

        let ready_flag = Arc::new(AtomicBool::new(true));
        let keystore = ToggleKeystore {
            inner: IsolatedGatewayKeystore::generate("gw-probe-test"),
            ready: Arc::clone(&ready_flag),
        };
        let service = Arc::new(
            L4GatewayService::new(
                keystore,
                RsiVerificationPolicy::with_training_defaults(vec![
                    "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa".to_string(),
                ]),
                &store_path,
            )
            .unwrap(),
        );
        let state = HttpGatewayState::new(Arc::clone(&service), "test-token".to_string());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");

        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        // Keystore failure -> 503.
        ready_flag.store(false, Ordering::Release);
        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["dependency"], "keystore_unavailable");

        // Restaura o keystore e encerra o canal do ator do diário -> 503.
        ready_flag.store(true, Ordering::Release);
        service.shutdown_journal_actor_for_test();
        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["dependency"], "replay_store_unavailable");

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ingest_returns_503_on_backpressure_and_500_on_closed_actor() {
        use crate::journal_actor::{ReplayJournalCommand, ReplayJournalHandle, ReplySender};
        use tokio::sync::{mpsc, oneshot};

        const FIXTURE: &str =
            include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
        let bundle: arkhe_ann_spec::RsiEvidenceBundle = serde_json::from_str(FIXTURE).unwrap();
        let req_body = serde_json::to_string(&IngestRsiRequest {
            bundle,
            proposer_id: "trainer-bp".to_string(),
            description: "backpressure test".to_string(),
            new_weights_cid: "bafk2-blake3-bp".to_string(),
            scope: ProposalScope::ProtectedWeights,
            artifact_manifest: None,
        })
        .unwrap();

        let policy = RsiVerificationPolicy::with_training_defaults(vec![
            "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa".to_string(),
        ]);

        // 1. Canal cheio sem consumidor -> 503 SERVICE_UNAVAILABLE após backpressure_timeout.
        let (tx, _rx) = mpsc::channel(1);
        let (reply_tx, _reply_rx) = oneshot::channel();
        tx.try_send(ReplayJournalCommand::HealthCheck {
            reply: ReplySender::Async(reply_tx),
        })
        .unwrap();
        let handle = ReplayJournalHandle::from_sender_for_test(tx, Duration::from_millis(20));
        let service = Arc::new(L4GatewayService::with_journal_handle_for_test(
            IsolatedGatewayKeystore::generate("gw-bp-test"),
            policy.clone(),
            handle,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(HttpGatewayState::new(service, "test-token".to_string()));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let post_req = format!(
            "POST /v2/rsi/ingest HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        );
        stream.write_all(post_req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status: u16 = raw
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(status, 503);
        server.abort();

        // 2. Canal fechado (ator encerrado inesperadamente) -> 500 INTERNAL_SERVER_ERROR.
        let (tx_closed, rx_closed) = mpsc::channel(1);
        drop(rx_closed);
        let closed_handle =
            ReplayJournalHandle::from_sender_for_test(tx_closed, Duration::from_millis(20));
        let closed_service = Arc::new(L4GatewayService::with_journal_handle_for_test(
            IsolatedGatewayKeystore::generate("gw-closed-test"),
            policy,
            closed_handle,
        ));
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let app2 = build_router(HttpGatewayState::new(
            closed_service,
            "test-token".to_string(),
        ));
        let server2 = tokio::spawn(async move {
            let _ = axum::serve(listener2, app2).await;
        });

        let mut stream2 = TcpStream::connect(addr2).await.unwrap();
        stream2.write_all(post_req.as_bytes()).await.unwrap();
        let mut raw2 = String::new();
        stream2.read_to_string(&mut raw2).await.unwrap();
        let status2: u16 = raw2
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(status2, 500);
        server2.abort();
    }
}
