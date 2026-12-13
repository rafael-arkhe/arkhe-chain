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
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use subtle::ConstantTimeEq;

const HTTP_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

fn normalize_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

fn metrics_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("axum_http_requests_duration_seconds".into()),
                HTTP_DURATION_BUCKETS,
            )
            .expect("valid axum histogram buckets")
            .set_buckets_for_metric(
                Matcher::Full("http_request_duration_seconds".into()),
                HTTP_DURATION_BUCKETS,
            )
            .expect("valid http histogram buckets")
            .install_recorder()
            .expect("metrics recorder already installed")
    })
}

async fn record_http_slo_metrics(request: Request, next: Next) -> Response {
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_string();
    let method = normalize_method(request.method().as_str());
    let start = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    let elapsed_secs = start.elapsed().as_secs_f64();

    metrics::counter!(
        "http_requests_total",
        "method" => method,
        "endpoint" => endpoint.clone(),
        "status" => status.clone(),
    )
    .increment(1);
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "endpoint" => endpoint,
        "status" => status,
    )
    .record(elapsed_secs);

    response
}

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

/// Builds the authenticated Axum router for the L4 Governance Gateway.
pub fn build_router<K: GatewayKeyProvider + 'static>(state: HttpGatewayState<K>) -> Router {
    let handle = metrics_handle().clone();
    let layer = PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
            "unmatched".into()
        }))
        .build();
    Router::new()
        .route("/health", get(health_handler::<K>))
        .route("/v1/trust-root", get(trust_root_handler::<K>))
        .route("/v2/rsi/ingest", post(ingest_handler::<K>))
        .route(
            "/metrics",
            get(move || {
                let handle = handle.clone();
                async move {
                    handle.run_upkeep();
                    (
                        [(
                            header::CONTENT_TYPE,
                            "text/plain; version=0.0.4; charset=utf-8",
                        )],
                        handle.render(),
                    )
                }
            }),
        )
        .layer(layer)
        .layer(middleware::from_fn(record_http_slo_metrics))
        .with_state(state)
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
                GatewayError::Evidence(RsiEvidenceError::UntrustedPublisher(_)) => {
                    StatusCode::FORBIDDEN
                }
                GatewayError::Evidence(
                    RsiEvidenceError::InvalidNostrSignature(_)
                    | RsiEvidenceError::UnsignedOrUnboundTelemetry(_),
                ) => StatusCode::UNAUTHORIZED,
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
