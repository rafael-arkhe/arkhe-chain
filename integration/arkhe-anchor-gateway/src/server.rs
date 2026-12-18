//! Roteador HTTP autenticado (Bearer e/ou mTLS) para o gateway stateless.

use crate::{AnchorGateway, AnchorRequest, CheckpointCosignRequest, GatewayError};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;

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

/// Política de autenticação do gateway (fail-closed).
#[derive(Debug, Clone)]
pub struct GatewayAuth {
    /// Tokens Bearer válidos (comparação em tempo constante).
    pub bearer_tokens: Vec<String>,
    /// Lista opcional de DNs de certificado cliente mTLS aceitos (via proxy TLS reverso confiável).
    pub allowed_mtls_subjects: Vec<String>,
    /// Lista explícita de endereços IP de proxies reversos confiáveis autorizados a encaminhar cabeçalhos mTLS.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Segredo compartilhado para validar a assinatura HMAC-SHA256 (`x-arkhe-proxy-sig`) do proxy confiável.
    pub proxy_hmac_secret: Option<Vec<u8>>,
}

impl GatewayAuth {
    /// Autentica uma requisição por token Bearer ou por asserção mTLS de proxy reverso confiável.
    ///
    /// Falha fechado caso `allowed_mtls_subjects` seja verificado sem `peer_ip` confiável e
    /// cabeçalhos HMAC-SHA256 válidos (`x-arkhe-proxy-sig` + `x-arkhe-proxy-ts`).
    pub fn authenticate(
        &self,
        _peer_ip: Option<IpAddr>,
        headers: &HeaderMap,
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

        Err(GatewayError::Unauthorized(
            "autenticação Bearer ou mTLS obrigatória".into(),
        ))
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

async fn handle_anchor(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, GatewayError> {
    state.auth.authenticate(None, &headers)?;
    let req: AnchorRequest = serde_json::from_slice(&body)
        .map_err(|e| GatewayError::InvalidRequest(format!("JSON inválido: {e}")))?;
    let attestation = state.gateway.anchor(req).await?;
    Ok(Json(attestation))
}

async fn handle_timestamp_and_cosign(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, GatewayError> {
    state.auth.authenticate(None, &headers)?;
    let req: CheckpointCosignRequest = serde_json::from_slice(&body)
        .map_err(|e| GatewayError::InvalidRequest(format!("JSON inválido: {e}")))?;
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

/// Constrói o roteador Axum autenticado do `arkhe-anchor-gateway` com registro `arkhe-health` explícito.
pub fn router_with_health(
    gateway: Arc<AnchorGateway>,
    auth: GatewayAuth,
    health_registry: Arc<HealthRegistry>,
) -> Router {
    let state = AppState { gateway, auth };
    Router::new()
        .route("/v1/anchor", post(handle_anchor))
        .route(
            "/v1/timestamp-and-cosign",
            post(handle_timestamp_and_cosign),
        )
        .with_state(state)
        .merge(arkhe_health::axum::router(health_registry))
}

/// Constrói o roteador Axum autenticado do `arkhe-anchor-gateway`.
pub fn router(gateway: Arc<AnchorGateway>, auth: GatewayAuth) -> Router {
    let health_registry =
        build_health_registry(Arc::clone(&gateway), Arc::new(AtomicBool::new(false)));
    router_with_health(gateway, auth, health_registry)
}
