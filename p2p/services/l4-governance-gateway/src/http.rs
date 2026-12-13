use crate::keystore::GatewayKeyProvider;
use crate::service::{GatewayError, IngestRsiRequest, IngestRsiResponse, L4GatewayService};
use arkhe_ann_spec::RsiEvidenceError;
use arkhe_crypto::GatewayTrustRoot;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::Instrument;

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

const READINESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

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
    let handle = metrics_handle().clone();
    let layer = PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
            "unmatched".into()
        }))
        .build();
    Router::new()
        .route("/health", get(health_handler::<K>))
        .route("/healthz", get(healthz_handler::<K>))
        .route("/readyz", get(readyz_handler::<K>))
        .route("/v1/trust-root", get(trust_root_handler::<K>))
        .route("/v2/rsi/ingest", post(ingest_handler::<K>))
        .route("/v3/rsi/ingest", post(ingest_handler::<K>))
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
        .layer(middleware::from_fn(http_trace_middleware))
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
    let service = Arc::clone(&state.service);
    let check = tokio::time::timeout(
        READINESS_PROBE_TIMEOUT,
        tokio::task::spawn_blocking(move || service.check_readiness()),
    )
    .await;

    match check {
        Ok(Ok(Ok(()))) => (
            StatusCode::OK,
            Json(json!({
                "ready": true,
                "service": "l4-governance-gateway",
                "replay_store": "ready",
                "keystore": "ready",
            })),
        )
            .into_response(),
        Ok(Ok(Err(component))) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "l4-governance-gateway",
                "dependency": component,
            })),
        )
            .into_response(),
        _ => (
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

#[cfg(test)]
mod probe_tests {
    use super::*;
    use crate::keystore::IsolatedGatewayKeystore;
    use arkhe_ann_spec::RsiVerificationPolicy;
    use arkhe_core::Digest32;
    use arkhe_crypto::{CryptoError, RsiAdmissionCertificate};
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
            issued_at: u64,
        ) -> Result<RsiAdmissionCertificate, CryptoError> {
            self.inner.issue_certificate(
                proposal_id,
                final_accumulator_hash,
                delta_bundle_digest,
                nostr_event_id,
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
            L4GatewayService::new(keystore, RsiVerificationPolicy::default(), &store_path).unwrap(),
        );
        let state = HttpGatewayState {
            service: Arc::clone(&service),
            bearer_token: "test-token".to_string(),
        };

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

        // Restore keystore, poison replay store lock -> 503.
        ready_flag.store(true, Ordering::Release);
        service.poison_replay_store_lock_for_test();
        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["dependency"], "replay_store_unavailable");

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
