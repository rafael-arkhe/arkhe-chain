use crate::keystore::GatewayKeyProvider;
use crate::service::{GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService};
use arkhe_ann_spec::RsiEvidenceError;
use arkhe_crypto::GatewayTrustRoot;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tracing::Instrument;

pub struct HttpGatewayState<K: GatewayKeyProvider> {
    pub service: Arc<L4GatewayService<K>>,
    pub bearer_token: String,
}

impl<K: GatewayKeyProvider> Clone for HttpGatewayState<K> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            bearer_token: self.bearer_token.clone(),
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

/// Builds the authenticated Axum router for the L4 Governance Gateway.
pub fn build_router<K: GatewayKeyProvider + 'static>(state: HttpGatewayState<K>) -> Router {
    let app = Router::new()
        .route("/health", get(health_handler::<K>))
        .route("/v1/trust-root", get(trust_root_handler::<K>))
        .route("/v2/rsi/ingest", post(ingest_handler::<K>))
        .route("/v3/rsi/ingest", post(ingest_handler::<K>))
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

async fn ingest_handler<K: GatewayKeyProvider>(
    State(state): State<HttpGatewayState<K>>,
    headers: HeaderMap,
    Json(payload): Json<IngestRsiRequest>,
) -> Result<Json<IngestRsiResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !verify_bearer_token(&headers, &state.bearer_token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "token de autenticação ausente ou inválido".to_string(),
            }),
        ));
    }

    match state.service.ingest_and_certify(payload) {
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
                GatewayError::Replay(_) => StatusCode::CONFLICT,
                GatewayError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
                GatewayError::Evidence(_) => StatusCode::UNPROCESSABLE_ENTITY,
                GatewayError::Crypto(_) | GatewayError::LockPoisoned => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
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
