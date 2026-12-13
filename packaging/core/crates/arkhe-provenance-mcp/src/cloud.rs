//! Managed cloud extensions for `arkhe-provenance-mcp`:
//! - Prometheus `/metrics` exposition
//! - `/readyz` readiness probe with PostgreSQL & event broker connectivity checks
//! - W3C `traceparent` distributed trace propagation
//! - `POST /v1/auth/revoke` distributed token revocation
//! - Asynchronous `billing.entitlement.updates` subscriber & periodic PostgreSQL reconciliation
//! - Bounded-spill drain worker for `billing.meter.events`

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

/// Optional managed-cloud components attached to [`AppState`].
#[derive(Clone, Default)]
pub struct CloudState {
    pub oidc: Option<arkhe_platform::OidcConfig>,
    pub kms_keyring: Option<arkhe_platform::KmsKeyRing>,
    pub revocations: Option<Arc<arkhe_platform::RevocationList>>,
    pub rate_limiter: Option<Arc<arkhe_platform::TenantRateLimiter>>,
    pub entitlement_cache: Option<Arc<arkhe_platform::EntitlementCache>>,
    pub meter_publisher: Option<Arc<arkhe_platform::MeterPublisher>>,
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
pub struct RevokeRequest {
    pub token_id: String,
    pub expires_at: i64,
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
        || state.cloud.oidc.is_some();
    if auth_configured && crate::authenticate_request(&state, &headers).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "credencial de operador autenticada é obrigatória para revogar tokens"})),
        )
            .into_response();
    }
    if let Err(err) = revocations.revoke(&req.token_id, req.expires_at) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("falha ao revogar token: {err}")})),
        )
            .into_response();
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
