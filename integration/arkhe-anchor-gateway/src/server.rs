//! Roteador HTTP autenticado (Bearer e/ou mTLS) para o gateway stateless.

use crate::{AnchorGateway, AnchorRequest, CheckpointCosignRequest, GatewayError};
use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry, SyncHealthCheck};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Identidade de certificado cliente X.509 verificada criptograficamente pelo handshake TLS.
///
/// Construída exclusivamente pelo aceitador TLS nativo do crate, nunca a partir
/// de cabeçalhos HTTP enviados pelo cliente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientIdentity {
    subject: String,
}

impl VerifiedClientIdentity {
    #[allow(dead_code)]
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
    /// Lista opcional de DNs de certificado cliente mTLS aceitos (verificados via TLS nativo).
    pub allowed_mtls_subjects: Vec<String>,
}

impl GatewayAuth {
    /// Autentica uma requisição via Bearer token ou identidade mTLS verificada pelo transporte TLS.
    pub fn authenticate(
        &self,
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
    identity: Option<Extension<VerifiedClientIdentity>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, GatewayError> {
    state
        .auth
        .authenticate(&headers, identity.as_ref().map(|Extension(id)| id))?;
    let req: AnchorRequest = serde_json::from_slice(&body)
        .map_err(|e| GatewayError::InvalidRequest(format!("JSON inválido: {e}")))?;
    let attestation = state.gateway.anchor(req).await?;
    Ok(Json(attestation))
}

async fn handle_timestamp_and_cosign(
    State(state): State<AppState>,
    identity: Option<Extension<VerifiedClientIdentity>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, GatewayError> {
    state
        .auth
        .authenticate(&headers, identity.as_ref().map(|Extension(id)| id))?;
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
