//! Roteador HTTP autenticado (Bearer e/ou mTLS) para o gateway stateless.

use crate::{AnchorGateway, AnchorRequest, CheckpointCosignRequest, GatewayError};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Política de autenticação do gateway (fail-closed).
#[derive(Debug, Clone)]
pub struct GatewayAuth {
    /// Tokens Bearer válidos (comparação em tempo constante).
    pub bearer_tokens: Vec<String>,
    /// Lista opcional de DNs de certificado cliente mTLS aceitos (via proxy TLS reverso).
    pub allowed_mtls_subjects: Vec<String>,
}

impl GatewayAuth {
    fn authenticate(&self, headers: &HeaderMap) -> Result<(), GatewayError> {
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
            let verified = headers
                .get("x-ssl-client-verify")
                .and_then(|v| v.to_str().ok())
                == Some("SUCCESS");
            let subject = headers
                .get("x-ssl-client-dn")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if verified
                && self
                    .allowed_mtls_subjects
                    .iter()
                    .any(|allowed| allowed == subject)
            {
                return Ok(());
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

async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok", "stateless": true }))
}

async fn handle_anchor(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, GatewayError> {
    state.auth.authenticate(&headers)?;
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
    state.auth.authenticate(&headers)?;
    let req: CheckpointCosignRequest = serde_json::from_slice(&body)
        .map_err(|e| GatewayError::InvalidRequest(format!("JSON inválido: {e}")))?;
    let response = state.gateway.timestamp_and_cosign(req).await?;
    Ok(Json(response))
}

/// Constrói o roteador Axum autenticado do `arkhe-anchor-gateway`.
pub fn router(gateway: Arc<AnchorGateway>, auth: GatewayAuth) -> Router {
    let state = AppState { gateway, auth };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/anchor", post(handle_anchor))
        .route(
            "/v1/timestamp-and-cosign",
            post(handle_timestamp_and_cosign),
        )
        .with_state(state)
}
