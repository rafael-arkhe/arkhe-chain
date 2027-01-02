//! Roteador HTTP autenticado (Bearer e/ou mTLS) para o gateway stateless.

use crate::{AnchorGateway, AnchorRequest, CheckpointCosignRequest, GatewayError};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use arkhe_verify_core::{parse_json_value_no_duplicate_keys, StrictJsonParseError};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConstantTimeEq};

/// Limite explícito do corpo HTTP para `POST /v1/anchor` (1 MiB).
pub const ANCHOR_REQUEST_BODY_LIMIT_BYTES: usize = 1024 * 1024;
/// Limite explícito do corpo HTTP para `POST /v1/timestamp-and-cosign` (64 KiB).
pub const COSIGN_REQUEST_BODY_LIMIT_BYTES: usize = 64 * 1024;

/// Cabeçalho HTTP com a assinatura HMAC-SHA256 (hex) emitida pelo proxy reverso confiável.
pub const PROXY_HMAC_SIG_HEADER: &str = "x-arkhe-proxy-sig";
/// Cabeçalho HTTP com o timestamp Unix (segundos) assinado pelo proxy reverso confiável.
pub const PROXY_HMAC_TS_HEADER: &str = "x-arkhe-proxy-ts";
/// Janela máxima de tolerância (em segundos) para `x-arkhe-proxy-ts`.
pub const PROXY_HMAC_MAX_SKEW_SECS: u64 = 60;

/// Calcula HMAC-SHA256 (RFC 2104) sobre `"{ts}\n{verify}\n{subject_dn}"` e retorna em hexadecimal.
pub fn compute_proxy_hmac_hex(secret: &[u8], ts: &str, verify: &str, subject_dn: &str) -> String {
    hex::encode(compute_proxy_hmac_bytes(secret, ts, verify, subject_dn))
}

pub(crate) fn compute_proxy_hmac_bytes(
    secret: &[u8],
    ts: &str,
    verify: &str,
    subject_dn: &str,
) -> [u8; 32] {
    let mut message = Vec::with_capacity(ts.len() + verify.len() + subject_dn.len() + 2);
    message.extend_from_slice(ts.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(verify.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(subject_dn.as_bytes());
    hmac_sha256(secret, &message)
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Identidade de certificado cliente X.509 verificada criptograficamente pelo handshake TLS.
///
/// Construída exclusivamente pelo aceitador TLS nativo do crate, nunca a partir
/// de cabeçalhos HTTP enviados pelo cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientIdentity {
    subject: String,
}

impl VerifiedClientIdentity {
    pub(crate) fn from_verified_subject(subject: String) -> Self {
        Self { subject }
    }

    /// Retorna o Distinguished Name (DN) do sujeito verificado no certificado cliente.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// Política de autenticação do gateway (fail-closed).
#[derive(Debug, Clone)]
pub struct GatewayAuth {
    /// Tokens Bearer válidos (comparação em tempo constante).
    pub bearer_tokens: Vec<String>,
    /// Lista opcional de DNs de certificado cliente mTLS aceitos (TLS nativo ou proxy reverso confiável com HMAC).
    pub allowed_mtls_subjects: Vec<String>,
    /// Lista explícita de endereços IP de proxies reversos confiáveis autorizados a encaminhar cabeçalhos mTLS.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Segredo compartilhado para validar a assinatura HMAC-SHA256 (`x-arkhe-proxy-sig`) do proxy confiável.
    pub proxy_hmac_secret: Option<Vec<u8>>,
}

impl GatewayAuth {
    /// Autentica uma requisição por token Bearer, identidade mTLS verificada pelo transporte TLS
    /// nativo ou asserção mTLS de proxy reverso confiável com HMAC-SHA256.
    ///
    /// Falha fechado caso `allowed_mtls_subjects` seja verificado sem `VerifiedClientIdentity`
    /// do handshake TLS e sem `peer_ip` confiável + cabeçalhos HMAC-SHA256 válidos
    /// (`x-arkhe-proxy-sig` + `x-arkhe-proxy-ts`).
    pub fn authenticate(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
        client_identity: Option<&VerifiedClientIdentity>,
    ) -> Result<(), GatewayError> {
        if self.bearer_tokens.is_empty() && self.allowed_mtls_subjects.is_empty() {
            return Err(GatewayError::Unauthorized(
                "nenhuma credencial configurada no gateway".into(),
            ));
        }

        if let Some(auth_val) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(token) = auth_val.strip_prefix("Bearer ") {
                let matched = self.bearer_tokens.iter().any(|expected| {
                    expected.len() == token.len()
                        && bool::from(expected.as_bytes().ct_eq(token.as_bytes()))
                });
                if matched {
                    return Ok(());
                }
            }
        }

        if !self.allowed_mtls_subjects.is_empty() {
            if let Some(identity) = client_identity {
                let subject_bytes = identity.subject().as_bytes();
                let matched = self.allowed_mtls_subjects.iter().any(|allowed| {
                    let allowed_bytes = allowed.as_bytes();
                    allowed_bytes.len() == subject_bytes.len()
                        && bool::from(allowed_bytes.ct_eq(subject_bytes))
                });
                if matched {
                    return Ok(());
                }
            } else {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if self.verify_trusted_proxy_mtls(peer_ip, headers, now_secs) {
                    return Ok(());
                }
            }
        }

        Err(GatewayError::Unauthorized(
            "autenticação Bearer ou mTLS obrigatória".into(),
        ))
    }

    fn verify_trusted_proxy_mtls(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
        now_secs: u64,
    ) -> bool {
        let Some(peer_ip) = peer_ip else {
            return false;
        };
        if self.trusted_proxy_ips.is_empty() {
            return false;
        }
        let canonical_peer = peer_ip.to_canonical();
        if !self
            .trusted_proxy_ips
            .iter()
            .any(|allowed| allowed.to_canonical() == canonical_peer)
        {
            return false;
        }

        let Some(secret) = self.proxy_hmac_secret.as_deref().filter(|s| !s.is_empty()) else {
            return false;
        };

        let Some(verify) = headers
            .get("x-ssl-client-verify")
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(subject) = headers.get("x-ssl-client-dn").and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Some(ts_raw) = headers
            .get(PROXY_HMAC_TS_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some(sig_hex) = headers
            .get(PROXY_HMAC_SIG_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };

        if verify.contains(['\n', '\r', '\0']) || subject.contains(['\n', '\r', '\0']) {
            return false;
        }
        if ts_raw.is_empty() || !ts_raw.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(ts_secs) = ts_raw.parse::<u64>() else {
            return false;
        };
        if now_secs.abs_diff(ts_secs) > PROXY_HMAC_MAX_SKEW_SECS {
            return false;
        }

        let Ok(provided_sig) = hex::decode(sig_hex) else {
            return false;
        };
        if provided_sig.len() != 32 {
            return false;
        }

        let expected_sig = compute_proxy_hmac_bytes(secret, ts_raw, verify, subject);
        let sig_ok = expected_sig.as_slice().ct_eq(provided_sig.as_slice());
        let verify_ok = verify.as_bytes().ct_eq(b"SUCCESS");

        let mut subject_ok = Choice::from(0u8);
        for allowed in &self.allowed_mtls_subjects {
            subject_ok |= allowed.as_bytes().ct_eq(subject.as_bytes());
        }

        bool::from(sig_ok & verify_ok & subject_ok)
    }
}

#[derive(Clone)]
struct AppState {
    gateway: Arc<AnchorGateway>,
    auth: GatewayAuth,
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = match &self {
            GatewayError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            GatewayError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            GatewayError::RpcQuorum(_)
            | GatewayError::TimestampProof(_)
            | GatewayError::WitnessQuorum(_)
            | GatewayError::AttestationVerify(_) => StatusCode::BAD_GATEWAY,
        };
        (status, Json(json!({ "error": self.to_string() }))).into_response()
    }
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
        (self.status, Json(json!({ "error": self.error }))).into_response()
    }
}

/// Extrator JSON estrito que exige `Content-Type: application/json`, respeita `DefaultBodyLimit`,
/// rejeita chaves duplicadas em qualquer nível de aninhamento (F0.1) com `400 Bad Request` via
/// [`arkhe_verify_core::parse_json_value_no_duplicate_keys`] antes da deserialização em `T`, e
/// preserva `422 Unprocessable Entity` / `400 Bad Request` para erros de esquema ou formato.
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
                "FAIL_CLOSED: INVALID_REQUEST: cabeçalho Content-Type deve ser application/json",
            ));
        }

        let bytes = Bytes::from_request(req, state).await.map_err(|rejection| {
            StrictJsonRejection::new(
                rejection.status(),
                format!(
                    "FAIL_CLOSED: INVALID_REQUEST: falha ao ler corpo HTTP da requisição: {}",
                    rejection.body_text()
                ),
            )
        })?;

        parse_json_value_no_duplicate_keys(&bytes).map_err(|err| match err {
            StrictJsonParseError::DuplicateKey(msg) => StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                format!("FAIL_CLOSED: INVALID_REQUEST: JSON inválido (chave duplicada): {msg}"),
            ),
            StrictJsonParseError::MaxDepthExceeded { max_depth } => StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "FAIL_CLOSED: INVALID_REQUEST: profundidade máxima JSON excedida ({max_depth})"
                ),
            ),
            StrictJsonParseError::TrailingData(msg) => StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                format!("FAIL_CLOSED: INVALID_REQUEST: tokens remanescentes em JSON: {msg}"),
            ),
            StrictJsonParseError::Syntax(msg) => StrictJsonRejection::new(
                StatusCode::BAD_REQUEST,
                format!("FAIL_CLOSED: INVALID_REQUEST: JSON inválido: {msg}"),
            ),
        })?;

        let value = serde_json::from_slice::<T>(&bytes).map_err(|err| {
            let status = if err.is_data() {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::BAD_REQUEST
            };
            StrictJsonRejection::new(
                status,
                format!("FAIL_CLOSED: INVALID_REQUEST: payload JSON inválido: {err}"),
            )
        })?;

        Ok(Self(value))
    }
}

/// Middleware Axum que exige autenticação (Bearer, mTLS nativo ou proxy confiável com HMAC)
/// antes da leitura do corpo HTTP, validação de `Content-Type` ou parsing JSON.
async fn require_gateway_auth_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let client_identity = request.extensions().get::<VerifiedClientIdentity>();
    if let Err(err) = state
        .auth
        .authenticate(peer_ip, request.headers(), client_identity)
    {
        return err.into_response();
    }
    next.run(request).await
}

async fn handle_anchor(
    State(state): State<AppState>,
    StrictJson(req): StrictJson<AnchorRequest>,
) -> Result<impl IntoResponse, GatewayError> {
    let attestation = state.gateway.anchor(req).await?;
    Ok(Json(attestation))
}

async fn handle_timestamp_and_cosign(
    State(state): State<AppState>,
    StrictJson(req): StrictJson<CheckpointCosignRequest>,
) -> Result<impl IntoResponse, GatewayError> {
    let response = state.gateway.timestamp_and_cosign(req).await?;
    Ok(Json(response))
}

/// Constrói o registro `arkhe-health` com sondas para TSA, quórum de testemunhas,
/// quóruns RPC configurados e estado de drenagem.
pub fn build_health_registry(
    gateway: Arc<AnchorGateway>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    let tsa_gw = Arc::clone(&gateway);
    let witness_gw = Arc::clone(&gateway);
    let mut registry = HealthRegistry::new("arkhe-anchor-gateway")
        .with_check(AsyncHealthCheck::new("tsa", move || {
            let gw = Arc::clone(&tsa_gw);
            async move { ComponentStatus::from_ready(gw.timestamp_provider.health_check().await) }
        }))
        .with_check(AsyncHealthCheck::new("witness_quorum", move || {
            let gw = Arc::clone(&witness_gw);
            async move {
                ComponentStatus::from_ready(
                    gw.witness_collector
                        .health_check(gw.trust_policy.witness_threshold)
                        .await,
                )
            }
        }))
        .with_check(SyncHealthCheck::new("draining", move || {
            !draining.load(Ordering::SeqCst)
        }));

    if let Some(btc) = gateway.bitcoin_rpc.clone() {
        registry.register(AsyncHealthCheck::new("bitcoin_rpc_quorum", move || {
            let btc = btc.clone();
            async move { ComponentStatus::from_ready(btc.config.health_check().await) }
        }));
    }
    if let Some(eth) = gateway.ethereum_rpc.clone() {
        registry.register(AsyncHealthCheck::new("ethereum_rpc_quorum", move || {
            let eth = eth.clone();
            async move { ComponentStatus::from_ready(eth.config.health_check().await) }
        }));
    }
    if let Some(sol) = gateway.solana_rpc.clone() {
        registry.register(AsyncHealthCheck::new("solana_rpc_quorum", move || {
            let sol = sol.clone();
            async move { ComponentStatus::from_ready(sol.config.health_check().await) }
        }));
    }

    Arc::new(registry)
}

/// Constrói o roteador Axum autenticado apenas com as rotas de negócio da API do
/// `arkhe-anchor-gateway` (sem acoplar `/healthz` nem `/readyz`), permitindo que
/// consumidores como `arkhe_supervisor::serve_http_with_lifecycle` montem as sondas
/// de prontidão sem colisão de rotas.
pub fn build_api_router(gateway: Arc<AnchorGateway>, auth: GatewayAuth) -> Router {
    let state = AppState { gateway, auth };
    Router::new()
        .route(
            "/v1/anchor",
            post(handle_anchor).layer(DefaultBodyLimit::max(ANCHOR_REQUEST_BODY_LIMIT_BYTES)),
        )
        .route(
            "/v1/timestamp-and-cosign",
            post(handle_timestamp_and_cosign)
                .layer(DefaultBodyLimit::max(COSIGN_REQUEST_BODY_LIMIT_BYTES)),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_gateway_auth_middleware,
        ))
        .with_state(state)
}

/// Constrói o roteador Axum autenticado do `arkhe-anchor-gateway` com registro `arkhe-health`
/// explícito, exposição Prometheus `/metrics` e instrumentação W3C `traceparent`.
pub fn router_with_health(
    gateway: Arc<AnchorGateway>,
    auth: GatewayAuth,
    health_registry: Arc<HealthRegistry>,
) -> Router {
    let router = build_api_router(gateway, auth).merge(arkhe_health::axum::router(health_registry));
    arkhe_telemetry::bootstrap_router(arkhe_observability::bootstrap_http_router(
        router,
        "arkhe-anchor-gateway",
        None,
    ))
}

/// Constrói o roteador Axum autenticado do `arkhe-anchor-gateway`.
pub fn router(gateway: Arc<AnchorGateway>, auth: GatewayAuth) -> Router {
    let health_registry =
        build_health_registry(Arc::clone(&gateway), Arc::new(AtomicBool::new(false)));
    router_with_health(gateway, auth, health_registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 2 (chave curta)
        let mac_tc2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac_tc2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (chave > 64 bytes: 131 bytes de 0xaa)
        let long_key = [0xaau8; 131];
        let mac_tc6 = hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex::encode(mac_tc6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn trusted_proxy_mtls_accepts_ipv4_mapped_ipv6_and_rejects_invalid_cases() {
        let secret = b"unit-test-secret".to_vec();
        let auth = GatewayAuth {
            bearer_tokens: vec![],
            allowed_mtls_subjects: vec!["CN=arkhe-client".into()],
            trusted_proxy_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            proxy_hmac_secret: Some(secret.clone()),
        };

        let now = 1_760_000_000u64;
        let ts = now.to_string();
        let sig = compute_proxy_hmac_hex(&secret, &ts, "SUCCESS", "CN=arkhe-client");

        let mut headers = HeaderMap::new();
        headers.insert("x-ssl-client-verify", HeaderValue::from_static("SUCCESS"));
        headers.insert(
            "x-ssl-client-dn",
            HeaderValue::from_static("CN=arkhe-client"),
        );
        headers.insert(PROXY_HMAC_TS_HEADER, HeaderValue::from_str(&ts).unwrap());
        headers.insert(PROXY_HMAC_SIG_HEADER, HeaderValue::from_str(&sig).unwrap());

        // IPv4-mapped IPv6 (::ffff:127.0.0.1) equivale a 127.0.0.1
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1));
        assert!(auth.verify_trusted_proxy_mtls(Some(mapped), &headers, now));

        // Sem peer_ip falha fechado
        assert!(!auth.verify_trusted_proxy_mtls(None, &headers, now));

        // Timestamp fora da janela falha fechado
        assert!(!auth.verify_trusted_proxy_mtls(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &headers,
            now + PROXY_HMAC_MAX_SKEW_SECS + 1
        ));

        // Verify != SUCCESS falha fechado mesmo com HMAC válido para FAILED
        let failed_sig = compute_proxy_hmac_hex(&secret, &ts, "FAILED", "CN=arkhe-client");
        let mut failed_headers = headers.clone();
        failed_headers.insert("x-ssl-client-verify", HeaderValue::from_static("FAILED"));
        failed_headers.insert(
            PROXY_HMAC_SIG_HEADER,
            HeaderValue::from_str(&failed_sig).unwrap(),
        );
        assert!(!auth.verify_trusted_proxy_mtls(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &failed_headers,
            now
        ));

        // Segredo vazio falha fechado
        let empty_secret_auth = GatewayAuth {
            proxy_hmac_secret: Some(Vec::new()),
            ..auth.clone()
        };
        assert!(!empty_secret_auth.verify_trusted_proxy_mtls(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            &headers,
            now
        ));
    }
}
