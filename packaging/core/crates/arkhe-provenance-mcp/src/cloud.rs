//! Managed cloud extensions for `arkhe-provenance-mcp`:
//! - Prometheus `/metrics` exposition
//! - `/readyz` readiness probe with PostgreSQL & event broker connectivity checks
//! - W3C `traceparent` distributed trace propagation
//! - `POST /v1/auth/tokens` stateless short-lived `CallerToken` minting
//! - `POST /v1/auth/revoke` distributed token revocation
//! - Asynchronous `billing.entitlement.updates` subscriber & periodic PostgreSQL reconciliation
//! - Bounded-spill drain worker for `billing.meter.events`

use axum::body::Bytes;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::Instrument;

const HTTP_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

fn normalize_http_method(method: &str) -> &'static str {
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

fn escape_prom_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[derive(Debug, Default)]
struct LatencyHistogram {
    buckets: [u64; 12],
    count: u64,
    sum_secs: f64,
}

impl LatencyHistogram {
    fn observe(&mut self, secs: f64) {
        self.count += 1;
        self.sum_secs += secs;
        for (idx, bound) in HTTP_DURATION_BUCKETS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx] += 1;
            }
        }
    }
}

#[derive(Debug, Default)]
struct HttpMetricsInner {
    requests: BTreeMap<(&'static str, String, u16), u64>,
    durations: BTreeMap<(&'static str, String), LatencyHistogram>,
}

/// Bounded-cardinality HTTP request counter and latency histogram registry.
#[derive(Debug, Default)]
pub struct HttpMetrics {
    inner: Mutex<HttpMetricsInner>,
}

impl HttpMetrics {
    pub fn record(&self, method: &str, endpoint: &str, status: u16, duration_secs: f64) {
        let method = normalize_http_method(method);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard
            .requests
            .entry((method, endpoint.to_string(), status))
            .or_insert(0) += 1;
        guard
            .durations
            .entry((method, endpoint.to_string()))
            .or_default()
            .observe(duration_secs);
    }

    pub fn render_prometheus(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        out.push_str(
            "# HELP http_requests_total Total HTTP requests handled by method, matched endpoint, and status.\n\
             # TYPE http_requests_total counter\n",
        );
        for ((method, endpoint, status), count) in &guard.requests {
            let ep = escape_prom_label(endpoint);
            let _ = writeln!(
                out,
                "http_requests_total{{method=\"{method}\",endpoint=\"{ep}\",status=\"{status}\"}} {count}"
            );
        }
        out.push_str(
            "# HELP http_request_duration_seconds HTTP request latency in seconds by method and matched endpoint.\n\
             # TYPE http_request_duration_seconds histogram\n",
        );
        for ((method, endpoint), hist) in &guard.durations {
            let ep = escape_prom_label(endpoint);
            for (idx, bound) in HTTP_DURATION_BUCKETS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "http_request_duration_seconds_bucket{{method=\"{method}\",endpoint=\"{ep}\",le=\"{bound}\"}} {}",
                    hist.buckets[idx]
                );
            }
            let _ = writeln!(
                out,
                "http_request_duration_seconds_bucket{{method=\"{method}\",endpoint=\"{ep}\",le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(
                out,
                "http_request_duration_seconds_sum{{method=\"{method}\",endpoint=\"{ep}\"}} {:.6}",
                hist.sum_secs
            );
            let _ = writeln!(
                out,
                "http_request_duration_seconds_count{{method=\"{method}\",endpoint=\"{ep}\"}} {}",
                hist.count
            );
        }
        out
    }
}

/// Axum middleware recording bounded-cardinality `http_requests_total` counters
/// and `http_request_duration_seconds` histograms using matched route templates.
pub async fn http_metrics_middleware(
    State(metrics): State<Arc<MetricsRegistry>>,
    request: Request,
    next: Next,
) -> Response {
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_string();
    let method = request.method().as_str().to_string();
    let start = Instant::now();
    let response = next.run(request).await;
    metrics.http.record(
        &method,
        &endpoint,
        response.status().as_u16(),
        start.elapsed().as_secs_f64(),
    );
    response
}

use crate::AppState;

/// Redacted wrapper for the operator Ed25519 signing seed used exclusively
/// on the server to mint short-lived [`arkhe_platform::CallerToken`] credentials.
#[derive(Clone)]
pub struct OperatorSigningSeed([u8; 32]);

impl OperatorSigningSeed {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(raw: &str) -> anyhow::Result<Self> {
        Ok(Self(arkhe_platform::parse_signing_seed_hex(raw)?))
    }

    pub fn load_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_hex(&content)
    }

    pub fn as_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&self.0)
                .verifying_key()
                .to_bytes(),
        )
    }
}

impl std::fmt::Debug for OperatorSigningSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OperatorSigningSeed([REDACTED])")
    }
}

/// Optional managed-cloud components attached to [`AppState`].
#[derive(Clone, Default)]
pub struct CloudState {
    pub oidc: Option<arkhe_platform::OidcConfig>,
    pub kms_keyring: Option<arkhe_platform::KmsKeyRing>,
    pub caller_token_signing_seed: Option<OperatorSigningSeed>,
    pub revocations: Option<Arc<arkhe_platform::RevocationList>>,
    pub rate_limiter: Option<Arc<arkhe_platform::TenantRateLimiter>>,
    pub entitlement_cache: Option<Arc<arkhe_platform::EntitlementCache>>,
    pub meter_publisher: Option<Arc<arkhe_platform::MeterPublisher>>,
    pub broker: Option<Arc<dyn arkhe_platform::BillingEventBroker>>,
    pub stripe_billing: Option<arkhe_platform::StripeBillingConfig>,
    pub stripe_checkout: Option<arkhe_platform::StripeCheckoutConfig>,
    pub stripe_client: Option<Arc<dyn crate::billing_api::StripeApiClient>>,
    pub billing_ledger: Option<Arc<arkhe_platform::BillingLedger>>,
    pub api_keys: Arc<crate::api_keys::ApiKeyStore>,
    pub metrics: Arc<MetricsRegistry>,
}

/// Lock-free Prometheus metrics registry for SRE observability.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    pub verify_pass: AtomicU64,
    pub verify_fail: AtomicU64,
    pub verify_inconclusive: AtomicU64,
    pub verify_duration_us_sum: AtomicU64,
    pub verify_duration_count: AtomicU64,
    pub verify_le_10ms: AtomicU64,
    pub verify_le_50ms: AtomicU64,
    pub verify_le_250ms: AtomicU64,
    pub verify_le_1000ms: AtomicU64,
    pub auth_rejected_missing: AtomicU64,
    pub auth_rejected_invalid: AtomicU64,
    pub auth_rejected_revoked: AtomicU64,
    pub auth_rejected_cross_seat: AtomicU64,
    pub rate_limit_rejected: AtomicU64,
    pub entitlement_rejected: AtomicU64,
    pub meter_appended: AtomicU64,
    pub meter_replayed: AtomicU64,
    pub meter_conflict: AtomicU64,
    pub meter_published: AtomicU64,
    pub meter_spilled: AtomicU64,
    pub meter_publish_errors: AtomicU64,
    pub meter_events_consumed: AtomicU64,
    pub meter_events_persisted: AtomicU64,
    pub meter_sync_flushed: AtomicU64,
    pub meter_sync_failed: AtomicU64,
    pub meter_sync_retries: AtomicU64,
    pub billing_rejected_inactive: AtomicU64,
    pub webhook_accepted: AtomicU64,
    pub webhook_rejected: AtomicU64,
    pub pg_obs_recorded: AtomicU64,
    pub pg_obs_unavailable: AtomicU64,
    pub http: HttpMetrics,
}

impl MetricsRegistry {
    pub fn record_verify(&self, overall: &str, duration_us: u64) {
        match overall {
            "PASS" => self.verify_pass.fetch_add(1, Ordering::Relaxed),
            "FAIL" => self.verify_fail.fetch_add(1, Ordering::Relaxed),
            _ => self.verify_inconclusive.fetch_add(1, Ordering::Relaxed),
        };
        self.verify_duration_us_sum
            .fetch_add(duration_us, Ordering::Relaxed);
        self.verify_duration_count.fetch_add(1, Ordering::Relaxed);
        if duration_us <= 10_000 {
            self.verify_le_10ms.fetch_add(1, Ordering::Relaxed);
        }
        if duration_us <= 50_000 {
            self.verify_le_50ms.fetch_add(1, Ordering::Relaxed);
        }
        if duration_us <= 250_000 {
            self.verify_le_250ms.fetch_add(1, Ordering::Relaxed);
        }
        if duration_us <= 1_000_000 {
            self.verify_le_1000ms.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn render_prometheus(&self) -> String {
        let pass = self.verify_pass.load(Ordering::Relaxed);
        let fail = self.verify_fail.load(Ordering::Relaxed);
        let inc = self.verify_inconclusive.load(Ordering::Relaxed);
        let count = self.verify_duration_count.load(Ordering::Relaxed);
        let sum_secs = self.verify_duration_us_sum.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let le_10 = self.verify_le_10ms.load(Ordering::Relaxed);
        let le_50 = self.verify_le_50ms.load(Ordering::Relaxed);
        let le_250 = self.verify_le_250ms.load(Ordering::Relaxed);
        let le_1000 = self.verify_le_1000ms.load(Ordering::Relaxed);

        let auth_missing = self.auth_rejected_missing.load(Ordering::Relaxed);
        let auth_invalid = self.auth_rejected_invalid.load(Ordering::Relaxed);
        let auth_revoked = self.auth_rejected_revoked.load(Ordering::Relaxed);
        let auth_cross = self.auth_rejected_cross_seat.load(Ordering::Relaxed);
        let rl_rej = self.rate_limit_rejected.load(Ordering::Relaxed);
        let ent_rej = self.entitlement_rejected.load(Ordering::Relaxed);

        let m_app = self.meter_appended.load(Ordering::Relaxed);
        let m_rep = self.meter_replayed.load(Ordering::Relaxed);
        let m_conf = self.meter_conflict.load(Ordering::Relaxed);
        let m_pub = self.meter_published.load(Ordering::Relaxed);
        let m_spill = self.meter_spilled.load(Ordering::Relaxed);
        let m_err = self.meter_publish_errors.load(Ordering::Relaxed);
        let m_cons = self.meter_events_consumed.load(Ordering::Relaxed);
        let m_pers = self.meter_events_persisted.load(Ordering::Relaxed);
        let ms_flushed = self.meter_sync_flushed.load(Ordering::Relaxed);
        let ms_failed = self.meter_sync_failed.load(Ordering::Relaxed);
        let ms_retries = self.meter_sync_retries.load(Ordering::Relaxed);
        let bill_rej = self.billing_rejected_inactive.load(Ordering::Relaxed);

        let wh_ok = self.webhook_accepted.load(Ordering::Relaxed);
        let wh_rej = self.webhook_rejected.load(Ordering::Relaxed);

        let pg_ok = self.pg_obs_recorded.load(Ordering::Relaxed);
        let pg_err = self.pg_obs_unavailable.load(Ordering::Relaxed);

        format!(
            "# HELP arkhe_verify_requests_total Total receipt verification verdicts emitted.\n\
             # TYPE arkhe_verify_requests_total counter\n\
             arkhe_verify_requests_total{{overall=\"PASS\"}} {pass}\n\
             arkhe_verify_requests_total{{overall=\"FAIL\"}} {fail}\n\
             arkhe_verify_requests_total{{overall=\"INCONCLUSIVE\"}} {inc}\n\
             # HELP arkhe_verify_duration_seconds Receipt verification latency in seconds.\n\
             # TYPE arkhe_verify_duration_seconds histogram\n\
             arkhe_verify_duration_seconds_bucket{{le=\"0.01\"}} {le_10}\n\
             arkhe_verify_duration_seconds_bucket{{le=\"0.05\"}} {le_50}\n\
             arkhe_verify_duration_seconds_bucket{{le=\"0.25\"}} {le_250}\n\
             arkhe_verify_duration_seconds_bucket{{le=\"1.0\"}} {le_1000}\n\
             arkhe_verify_duration_seconds_bucket{{le=\"+Inf\"}} {count}\n\
             arkhe_verify_duration_seconds_sum {sum_secs:.6}\n\
             arkhe_verify_duration_seconds_count {count}\n\
             # HELP arkhe_auth_rejections_total Authentication and authorization rejections.\n\
             # TYPE arkhe_auth_rejections_total counter\n\
             arkhe_auth_rejections_total{{reason=\"missing\"}} {auth_missing}\n\
             arkhe_auth_rejections_total{{reason=\"invalid\"}} {auth_invalid}\n\
             arkhe_auth_rejections_total{{reason=\"revoked\"}} {auth_revoked}\n\
             arkhe_auth_rejections_total{{reason=\"cross_seat\"}} {auth_cross}\n\
             # HELP arkhe_rate_limit_rejections_total Per-tenant token-bucket rate limit rejections.\n\
             # TYPE arkhe_rate_limit_rejections_total counter\n\
             arkhe_rate_limit_rejections_total {rl_rej}\n\
             # HELP arkhe_entitlement_rejections_total Verification requests rejected due to inactive billing entitlement.\n\
             # TYPE arkhe_entitlement_rejections_total counter\n\
             arkhe_entitlement_rejections_total {ent_rej}\n\
             # HELP arkhe_billing_meter_events_total Metered billing events by outcome.\n\
             # TYPE arkhe_billing_meter_events_total counter\n\
             arkhe_billing_meter_events_total{{outcome=\"appended\"}} {m_app}\n\
             arkhe_billing_meter_events_total{{outcome=\"replay\"}} {m_rep}\n\
             arkhe_billing_meter_events_total{{outcome=\"conflict\"}} {m_conf}\n\
             # HELP arkhe_meter_events_published_total Durable meter events published to event broker.\n\
             # TYPE arkhe_meter_events_published_total counter\n\
             arkhe_meter_events_published_total {m_pub}\n\
             # HELP arkhe_meter_events_spilled_total Durable meter events spilled locally during broker outage.\n\
             # TYPE arkhe_meter_events_spilled_total counter\n\
             arkhe_meter_events_spilled_total {m_spill}\n\
             # HELP arkhe_meter_publish_errors_total Meter event publish failures causing fail-closed 503.\n\
             # TYPE arkhe_meter_publish_errors_total counter\n\
             arkhe_meter_publish_errors_total {m_err}\n\
             # HELP arkhe_meter_events_consumed_total Meter events consumed from durable event broker.\n\
             # TYPE arkhe_meter_events_consumed_total counter\n\
             arkhe_meter_events_consumed_total {m_cons}\n\
             # HELP arkhe_meter_events_persisted_total Consumed meter events persisted under RLS.\n\
             # TYPE arkhe_meter_events_persisted_total counter\n\
             arkhe_meter_events_persisted_total {m_pers}\n\
             # HELP arkhe_billing_meter_sync_total Background Stripe meter sync outcomes.\n\
             # TYPE arkhe_billing_meter_sync_total counter\n\
             arkhe_billing_meter_sync_total{{status=\"flushed\"}} {ms_flushed}\n\
             arkhe_billing_meter_sync_total{{status=\"failed\"}} {ms_failed}\n\
             arkhe_billing_meter_sync_total{{status=\"retries\"}} {ms_retries}\n\
             # HELP arkhe_billing_inactive_rejections_total Verification requests rejected with HTTP 402 due to inactive billing account.\n\
             # TYPE arkhe_billing_inactive_rejections_total counter\n\
             arkhe_billing_inactive_rejections_total {bill_rej}\n\
             # HELP arkhe_stripe_webhooks_total Stripe billing webhook deliveries.\n\
             # TYPE arkhe_stripe_webhooks_total counter\n\
             arkhe_stripe_webhooks_total{{status=\"accepted\"}} {wh_ok}\n\
             arkhe_stripe_webhooks_total{{status=\"rejected\"}} {wh_rej}\n\
             # HELP arkhe_postgres_observations_total PostgreSQL observation writes.\n\
             # TYPE arkhe_postgres_observations_total counter\n\
             arkhe_postgres_observations_total{{status=\"recorded\"}} {pg_ok}\n\
             arkhe_postgres_observations_total{{status=\"unavailable\"}} {pg_err}\n"
        ) + &self.http.render_prometheus()
    }
}

/// Extrai `(trace_id, parent_span_id)` de um cabeçalho W3C `traceparent` válido.
pub fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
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

/// Middleware Axum que anexa `trace_id` e `parent_span_id` ao span raiz da requisição HTTP.
pub async fn http_trace_middleware(request: Request, next: Next) -> Response {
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

/// Extract an incoming W3C `traceparent` header or generate a valid new one.
pub fn resolve_traceparent(headers: &HeaderMap) -> String {
    if let Some(val) = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        let parts: Vec<&str> = val.split('-').collect();
        if parts.len() == 4
            && parts[0] == "00"
            && parts[1].len() == 32
            && parts[2].len() == 16
            && parts[3].len() == 2
            && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return val.to_string();
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let hash = Sha256::digest(nanos.to_le_bytes());
    let trace_id = hex::encode(&hash[..16]);
    let span_id = hex::encode(&hash[16..24]);
    format!("00-{trace_id}-{span_id}-01")
}

/// `GET /readyz`: verifies PostgreSQL connectivity when configured.
pub async fn readyz(State(state): State<AppState>, headers: HeaderMap) -> axum::response::Response {
    let locale = crate::http_error::resolve_locale(&headers);
    if let Some(pool) = &state.pool {
        if sqlx::query("SELECT 1").execute(pool).await.is_err() {
            return crate::http_error::HttpApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "POSTGRES_UNAVAILABLE",
                "verify.error.POSTGRES_UNAVAILABLE",
            )
            .with_field("ready", json!(false))
            .with_field("postgres", json!("unavailable"))
            .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ready": true,
            "postgres": if state.pool.is_some() { "ready" } else { "absent" }
        })),
    )
        .into_response()
}

/// `GET /metrics`: Prometheus text exposition format.
pub async fn metrics_http(State(state): State<AppState>) -> axum::response::Response {
    let body = state.cloud.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintTokenRequest {
    #[serde(default)]
    pub seat: Option<String>,
    pub subject: String,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

/// `POST /v1/auth/tokens`: mint a short-lived Ed25519-signed [`arkhe_platform::CallerToken`]
/// using the active key in [`arkhe_platform::KmsKeyRing`] (or legacy `CallerAuthKey`).
pub async fn mint_caller_token_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MintTokenRequest>,
) -> axum::response::Response {
    let locale = crate::http_error::resolve_locale(&headers);
    let traceparent = resolve_traceparent(&headers);

    let caller = match crate::authenticate_request(&state, &headers).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            state
                .cloud
                .metrics
                .auth_rejected_missing
                .fetch_add(1, Ordering::Relaxed);
            return crate::http_error::HttpApiError::new(
                StatusCode::UNAUTHORIZED,
                locale,
                "AUTH_REQUIRED",
                "verify.error.AUTH_REQUIRED",
            )
            .with_header("traceparent", &traceparent)
            .into_response();
        }
        Err(err) => {
            return err.with_header("traceparent", &traceparent).into_response();
        }
    };

    let Some(signing_seed) = &state.cloud.caller_token_signing_seed else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({
                "code": "TOKEN_MINTING_DISABLED",
                "error": "a emissão de CallerToken não está configurada neste serviço"
            })),
        )
            .into_response();
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let derived_pub = signing_seed.public_key_hex();
    let kid = if let Some(ring) = &state.cloud.kms_keyring {
        match ring.active_key() {
            Ok(active) => {
                if active.public_key_hex != derived_pub {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({
                            "code": "SIGNING_KEY_MISMATCH",
                            "error": "a semente Ed25519 configurada não corresponde à chave ativa no KmsKeyRing"
                        })),
                    )
                        .into_response();
                }
                if now_unix < active.created_at || now_unix >= active.expires_at {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "code": "ACTIVE_KEY_EXPIRED",
                            "error": "a chave ativa no KmsKeyRing está fora da janela de validade"
                        })),
                    )
                        .into_response();
                }
                Some(active.kid.clone())
            }
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "code": "KMS_KEYRING_INVALID",
                        "error": format!("falha ao resolver chave ativa do KmsKeyRing: {err}")
                    })),
                )
                    .into_response();
            }
        }
    } else if let Some(auth_key) = &state.caller_auth {
        if auth_key.public_key_hex != derived_pub {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "SIGNING_KEY_MISMATCH",
                    "error": "a semente Ed25519 configurada não corresponde à chave pública CallerAuthKey"
                })),
            )
                .into_response();
        }
        None
    } else {
        None
    };

    let seat = req
        .seat
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(caller.seat.as_str())
        .to_string();

    let is_operator = caller
        .roles
        .iter()
        .any(|r| matches!(r.as_str(), "operator" | "admin" | "owner"));
    if seat != caller.seat && !is_operator {
        state
            .cloud
            .metrics
            .auth_rejected_cross_seat
            .fetch_add(1, Ordering::Relaxed);
        return crate::http_error::HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "SEAT_MISMATCH",
            "verify.error.SEAT_MISMATCH",
        )
        .with_header("traceparent", &traceparent)
        .into_response();
    }

    if let Some(platform) = &state.platform {
        if arkhe_platform::require_active(&platform.seats, &seat).is_err() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "SEAT_INACTIVE",
                    "error": "o assento solicitado não está ativo"
                })),
            )
                .into_response();
        }
    }

    let ttl_seconds = req
        .ttl_seconds
        .unwrap_or(arkhe_platform::DEFAULT_CALLER_TOKEN_TTL_SECONDS);
    if let Err(err) = arkhe_platform::validate_caller_token_ttl(ttl_seconds) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "INVALID_TTL",
                "error": format!("validade (ttl_seconds) inválida: {err}")
            })),
        )
            .into_response();
    }

    let requested_scopes = req
        .scopes
        .unwrap_or_else(|| vec!["verify:read".to_string()]);
    let scopes = match arkhe_platform::validate_caller_token_scopes(&requested_scopes) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "code": "INVALID_SCOPE",
                    "error": format!("escopos inválidos: {err}")
                })),
            )
                .into_response();
        }
    };

    let subject = req.subject.trim();
    if subject.is_empty() || subject.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "INVALID_SUBJECT",
                "error": "o identificador (subject) deve ter entre 1 e 128 caracteres"
            })),
        )
            .into_response();
    }

    let nonce = arkhe_platform::generate_caller_token_nonce();
    let expires_at = now_unix.saturating_add(ttl_seconds);
    let token = match arkhe_platform::sign_caller_token_with_scopes(
        &seat,
        subject,
        now_unix,
        expires_at,
        &nonce,
        &scopes,
        signing_seed.as_bytes(),
    ) {
        Ok(tok) => tok,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "code": "INVALID_TOKEN_REQUEST",
                    "error": format!("não foi possível assinar o CallerToken: {err}")
                })),
            )
                .into_response();
        }
    };

    let bearer = match arkhe_platform::encode_caller_token_bearer(&token) {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "TOKEN_ENCODING_ERROR",
                    "error": format!("falha ao codificar CallerToken: {err}")
                })),
            )
                .into_response();
        }
    };

    let mut resp = (
        StatusCode::CREATED,
        Json(json!({
            "schema": token.schema,
            "token": bearer,
            "token_type": "Bearer",
            "kid": kid,
            "seat": token.seat,
            "subject": token.subject,
            "scopes": token.scopes,
            "nonce": token.nonce,
            "issued_at": token.issued_at,
            "expires_at": token.expires_at,
            "ttl_seconds": ttl_seconds,
        })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&traceparent) {
        resp.headers_mut().insert("traceparent", hv);
    }
    resp
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    pub token_id: String,
    pub expires_at: i64,
}

async fn persist_revoked_token(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    token_id: &str,
    expires_at_unix: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO revoked_tokens (token_id, tenant_id, expires_at) \
         VALUES ($1, $2, to_timestamp($3::double precision)) \
         ON CONFLICT (token_id) DO UPDATE SET expires_at = EXCLUDED.expires_at",
    )
    .bind(token_id)
    .bind(tenant_id)
    .bind(expires_at_unix as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `POST /v1/auth/revoke`: revoke a token `jti` or `nonce` across the service.
pub async fn revoke_token_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> axum::response::Response {
    let Some(revocations) = &state.cloud.revocations else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "o armazenamento de revogação de tokens não está habilitado"})),
        )
            .into_response();
    };
    let auth_configured = state.caller_auth.is_some()
        || state.cloud.kms_keyring.is_some()
        || state.cloud.oidc.is_some()
        || state.cloud.api_keys.has_any_keys();
    let authenticated = if auth_configured {
        match crate::authenticate_request(&state, &headers).await {
            Ok(Some(c)) => Some(c),
            _ => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "credencial de operador autenticada é obrigatória para revogar tokens"})),
                )
                    .into_response();
            }
        }
    } else {
        None
    };
    if let Err(err) = revocations.revoke(&req.token_id, req.expires_at) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("falha ao revogar token: {err}")})),
        )
            .into_response();
    }
    if let (Some(pool), Some(caller)) = (&state.pool, authenticated) {
        let tenant_id = caller.tenant.unwrap_or(caller.seat);
        if let Err(err) =
            persist_revoked_token(pool, &tenant_id, &req.token_id, req.expires_at).await
        {
            tracing::warn!(
                token_id = %req.token_id,
                error = %err,
                "failed to persist revoked token to PostgreSQL revoked_tokens table"
            );
        }
    }
    (
        StatusCode::OK,
        Json(json!({"revoked": true, "token_id": req.token_id})),
    )
        .into_response()
}

/// Hydrate or reconcile the local [`arkhe_platform::EntitlementCache`] from PostgreSQL
/// `tenant_billing_accounts` under `SET LOCAL app.tenant_id` (`FORCE ROW LEVEL SECURITY`)
/// for the given tenant IDs.
pub async fn hydrate_entitlement_cache_from_db(
    pool: &sqlx::PgPool,
    cache: &arkhe_platform::EntitlementCache,
    tenant_ids: &[String],
) -> usize {
    let mut updated = 0usize;
    for tenant_id in tenant_ids {
        let Ok(mut tx) = pool.begin().await else {
            continue;
        };
        if sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .is_err()
        {
            continue;
        }
        let row = sqlx::query(
            "SELECT tenant_id, plan_tier, status, updated_at
             FROM tenant_billing_accounts
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await;
        let _ = tx.commit().await;
        if let Ok(Some(r)) = row {
            cache.hydrate([arkhe_platform::TenantEntitlement {
                tenant_id: r.get("tenant_id"),
                plan_tier: r.get("plan_tier"),
                status: r.get("status"),
                updated_at: r.get("updated_at"),
            }]);
            updated += 1;
        }
    }
    updated
}

/// Spawn a background subscriber listening on `billing.entitlement.updates`
/// that updates `cache` in real time across every running verification pod.
pub fn spawn_entitlement_subscriber(
    broker: Arc<dyn arkhe_platform::BillingEventBroker>,
    cache: Arc<arkhe_platform::EntitlementCache>,
    consumer_name: String,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let mut stream = match broker.subscribe_entitlement_updates(&consumer_name).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        consumer_name = %consumer_name,
                        error = %err,
                        "failed to subscribe to billing.entitlement.updates; retrying"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                    }
                    continue;
                }
            };

            loop {
                tokio::select! {
                    item = stream.next() => {
                        match item {
                            Some(msg) => {
                                cache.apply_update(&msg.payload);
                                let _ = msg.ack().await;
                            }
                            None => {
                                tracing::warn!(
                                    consumer_name = %consumer_name,
                                    "billing.entitlement.updates stream closed; reconnecting"
                                );
                                break;
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        }
    })
}

/// Require a verified caller credential for billing self-serve endpoints.
/// Always returns `401 Unauthorized` when unauthenticated or when auth is not configured.
async fn require_authenticated_tenant(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, (StatusCode, &'static str)> {
    let caller = match crate::authenticate_request(state, headers).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            state
                .cloud
                .metrics
                .auth_rejected_missing
                .fetch_add(1, Ordering::Relaxed);
            return Err((StatusCode::UNAUTHORIZED, "caller authentication required"));
        }
        Err(err) => {
            return Err((err.status, err.code));
        }
    };
    if !caller.scopes.is_empty() && !caller.scopes.iter().any(|s| s == "billing:read") {
        return Err((StatusCode::FORBIDDEN, "INSUFFICIENT_SCOPE"));
    }
    let tenant_id = caller.tenant.unwrap_or(caller.seat);
    Ok(tenant_id)
}

/// `GET /v1/billing/plans`: return configured commercial tier Stripe Payment Links
/// with `client_reference_id` populated from the caller's verified tenant claim.
pub async fn billing_plans_http(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(t) => t,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    let Some(cfg) = &state.cloud.stripe_billing else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stripe billing is not configured"})),
        )
            .into_response();
    };
    let mut plans = Vec::new();
    for tier in arkhe_platform::ALLOWED_PLAN_TIERS {
        if let Some(base_url) = cfg.payment_links.get(tier) {
            match arkhe_platform::build_payment_link_url(base_url, &tenant_id) {
                Ok(checkout_url) => {
                    plans.push(json!({
                        "tier": tier,
                        "checkout_url": checkout_url,
                        "client_reference_id": tenant_id,
                    }));
                }
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error": err.to_string()})),
                    )
                        .into_response();
                }
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "tenant_id": tenant_id,
            "currency": cfg.currency,
            "plans": plans,
        })),
    )
        .into_response()
}

/// `GET /v1/billing/portal`: return the configured static Stripe Customer Portal URL
/// to authenticated callers.
pub async fn billing_portal_http(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(t) => t,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    let Some(cfg) = &state.cloud.stripe_billing else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stripe billing is not configured"})),
        )
            .into_response();
    };
    let Some(portal_url) = &cfg.customer_portal_url else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stripe customer portal url is not configured"})),
        )
            .into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "tenant_id": tenant_id,
            "portal_url": portal_url,
        })),
    )
        .into_response()
}

/// `POST /v1/billing/webhooks/stripe`: verify `Stripe-Signature` HMAC-SHA256
/// and apply invoice settlement or checkout/subscription sync to the billing ledger,
/// atomically persist `stripe_webhook_events`, `tenant_billing_accounts`, and
/// `stripe_invoices` when PostgreSQL is configured, and broadcast entitlement updates
/// to `billing.entitlement.updates` when the event broker is configured.
pub async fn stripe_webhook_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let (Some(cfg), Some(ledger)) = (&state.cloud.stripe_billing, &state.cloud.billing_ledger)
    else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "o faturamento via Stripe não está configurado"})),
        )
            .into_response();
    };
    let Some(sig_header) = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
    else {
        state
            .cloud
            .metrics
            .webhook_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "cabeçalho Stripe-Signature ausente"})),
        )
            .into_response();
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if arkhe_platform::verify_stripe_webhook_signature(
        sig_header,
        &body,
        &cfg.webhook_secret,
        now_unix,
        cfg.webhook_tolerance_seconds,
    )
    .is_err()
    {
        state
            .cloud
            .metrics
            .webhook_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "falha na verificação do cabeçalho Stripe-Signature"})),
        )
            .into_response();
    }
    let payload_sha256 = hex::encode(Sha256::digest(&body));
    let raw_json: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            state
                .cloud
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("payload de webhook do Stripe inválido: {err}")})),
            )
                .into_response();
        }
    };
    let event = match arkhe_platform::StripeBillingWebhookEvent::parse(&raw_json) {
        Ok(ev) => ev,
        Err(err) => {
            state
                .cloud
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("payload de webhook do Stripe inválido: {err}")})),
            )
                .into_response();
        }
    };
    match ledger.apply_billing_webhook(&event, cfg) {
        Ok(arkhe_platform::WebhookApplyOutcome::Invoice(invoice)) => {
            if let Some(pool) = &state.pool {
                match crate::billing_api::pg_record_webhook_atomically(
                    pool,
                    &event.id,
                    &invoice.tenant_id,
                    &event.event_type,
                    &payload_sha256,
                    None,
                    Some(&invoice),
                )
                .await
                {
                    Ok(false) => {
                        state
                            .cloud
                            .metrics
                            .webhook_accepted
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::OK,
                            Json(json!({"replayed": true, "invoice": invoice, "account": null})),
                        )
                            .into_response();
                    }
                    Ok(true) => {}
                    Err(crate::billing_api::PersistWebhookError::Conflict(msg)) => {
                        state
                            .cloud
                            .metrics
                            .webhook_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": msg})))
                            .into_response();
                    }
                    Err(crate::billing_api::PersistWebhookError::Database(db_err)) => {
                        state
                            .cloud
                            .metrics
                            .webhook_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": format!("failed to persist invoice webhook: {db_err}")})),
                        )
                            .into_response();
                    }
                }
            }
            state
                .cloud
                .metrics
                .webhook_accepted
                .fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, Json(invoice)).into_response()
        }
        Ok(arkhe_platform::WebhookApplyOutcome::Account(account)) => {
            if let Some(pool) = &state.pool {
                match crate::billing_api::pg_record_webhook_atomically(
                    pool,
                    &event.id,
                    &account.tenant_id,
                    &event.event_type,
                    &payload_sha256,
                    Some(&account),
                    None,
                )
                .await
                {
                    Ok(false) => {
                        state
                            .cloud
                            .metrics
                            .webhook_accepted
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::OK,
                            Json(json!({"replayed": true, "invoice": null, "account": account})),
                        )
                            .into_response();
                    }
                    Ok(true) => {}
                    Err(crate::billing_api::PersistWebhookError::Conflict(msg)) => {
                        state
                            .cloud
                            .metrics
                            .webhook_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": msg})))
                            .into_response();
                    }
                    Err(crate::billing_api::PersistWebhookError::Database(db_err)) => {
                        state
                            .cloud
                            .metrics
                            .webhook_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": format!("failed to persist billing account: {db_err}")})),
                        )
                            .into_response();
                    }
                }
            }
            let entitlement_ev = arkhe_platform::EntitlementUpdateEvent::from_account(
                event.id.clone(),
                &account,
            );
            if let Some(cache) = &state.cloud.entitlement_cache {
                cache.apply_update(&entitlement_ev);
            }
            if let Some(broker) = &state.cloud.broker {
                if let Err(err) = broker.publish_entitlement_update(&entitlement_ev).await {
                    tracing::warn!(
                        tenant_id = %account.tenant_id,
                        event_id = %event.id,
                        error = %err,
                        "failed to publish entitlement update to event broker"
                    );
                }
            }
            state
                .cloud
                .metrics
                .webhook_accepted
                .fetch_add(1, Ordering::Relaxed);
            (StatusCode::OK, Json(account)).into_response()
        }
        Ok(arkhe_platform::WebhookApplyOutcome::Replayed { invoice, account }) => {
            state
                .cloud
                .metrics
                .webhook_accepted
                .fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::OK,
                Json(json!({"replayed": true, "invoice": invoice, "account": account})),
            )
                .into_response()
        }
        Err(err) => {
            state
                .cloud
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": format!("falha ao aplicar webhook do Stripe no ledger de faturamento: {err}")})),
            )
                .into_response()
        }
    }
}

/// Spawn a periodic PostgreSQL reconciliation loop to bound eventual consistency
/// of the local entitlement cache.
pub fn spawn_entitlement_reconciler(
    pool: sqlx::PgPool,
    cache: Arc<arkhe_platform::EntitlementCache>,
    static_tenants: Vec<String>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let mut all_tenants = cache.list_tenant_ids();
                    for t in &static_tenants {
                        if !all_tenants.contains(t) {
                            all_tenants.push(t.clone());
                        }
                    }
                    if !all_tenants.is_empty() {
                        let _ = hydrate_entitlement_cache_from_db(&pool, &cache, &all_tenants).await;
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

/// Spawn a background task to drain locally spilled meter events back to the
/// broker once connectivity recovers.
pub fn spawn_spill_drainer(
    publisher: Arc<arkhe_platform::MeterPublisher>,
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Ok(drained) = publisher.drain_spill().await {
                        if drained > 0 {
                            tracing::info!(drained, "drained locally spilled meter events to event broker");
                        }
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}
