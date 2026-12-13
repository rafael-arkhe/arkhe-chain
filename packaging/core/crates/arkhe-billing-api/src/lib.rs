//! Dedicated Billing Control-Plane Service (`arkhe-billing-api`).
//!
//! Isolates Stripe API credentials, self-serve Checkout / Billing Portal session
//! creation, Stripe webhook settlement, and asynchronous usage metering away from
//! the verification data plane (`arkhe-provenance-mcp` / `arkhe-verify-api`).
//!
//! Security guardrails:
//! - Every customer billing endpoint authenticates callers using OIDC EdDSA JWT
//!   or KMS KeyRing / operator CallerToken verification from `arkhe-platform::cloud_auth`.
//! - Every PostgreSQL read and write sets `app.tenant_id` inside a transaction to
//!   satisfy `FORCE ROW LEVEL SECURITY` in `001_cloud_billing_rls.sql`.
//! - All Stripe redirect URLs (`success_url`, `cancel_url`, `return_url`) are
//!   validated against a strict origin allowlist.
//! - Payment card details are NEVER accepted or persisted.

pub mod consumer;
pub mod db;
pub mod stripe_client;
pub mod telemetry;
pub mod worker;

pub use consumer::MeterEventConsumer;
pub use stripe_client::{
    CreateCheckoutRequest, CreatePortalRequest, HttpStripeClient, StripeApiError, StripeClient,
    StripeSessionResponse,
};
pub use worker::{MeterSyncWorker, RetryPolicy, SyncPassReport};

use arkhe_platform::{
    BillingEventBroker, BillingLedger, CallerAuthKey, CommercialPlan, EntitlementUpdateEvent,
    KmsKeyRing, OidcConfig, RevocationList, StripeBillingConfig, StripeBillingWebhookEvent,
    TenantRateLimiter, WebhookApplyOutcome,
};
use axum::body::Bytes;
use axum::extract::{MatchedPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::Instrument;
use url::Url;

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

async fn http_metrics_middleware(
    State(metrics): State<Arc<BillingMetrics>>,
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

/// Lock-free Prometheus metrics for `arkhe-billing-api`.
#[derive(Debug, Default)]
pub struct BillingMetrics {
    pub checkout_sessions_created: AtomicU64,
    pub portal_sessions_created: AtomicU64,
    pub webhook_accepted: AtomicU64,
    pub webhook_replayed: AtomicU64,
    pub webhook_rejected: AtomicU64,
    pub auth_rejected: AtomicU64,
    pub redirect_rejected: AtomicU64,
    pub meter_sync_flushed: AtomicU64,
    pub meter_sync_retries: AtomicU64,
    pub meter_sync_failed: AtomicU64,
    pub meter_events_consumed: AtomicU64,
    pub meter_events_persisted: AtomicU64,
    pub entitlement_updates_published: AtomicU64,
    pub entitlement_publish_failed: AtomicU64,
    pub http: HttpMetrics,
}

impl BillingMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP arkhe_billing_checkout_sessions_total Stripe Checkout sessions created.\n\
             # TYPE arkhe_billing_checkout_sessions_total counter\n\
             arkhe_billing_checkout_sessions_total {}\n\
             # HELP arkhe_billing_portal_sessions_total Stripe Billing Portal sessions created.\n\
             # TYPE arkhe_billing_portal_sessions_total counter\n\
             arkhe_billing_portal_sessions_total {}\n\
             # HELP arkhe_billing_webhooks_total Stripe webhook deliveries by outcome.\n\
             # TYPE arkhe_billing_webhooks_total counter\n\
             arkhe_billing_webhooks_total{{status=\"accepted\"}} {}\n\
             arkhe_billing_webhooks_total{{status=\"replayed\"}} {}\n\
             arkhe_billing_webhooks_total{{status=\"rejected\"}} {}\n\
             # HELP arkhe_billing_auth_rejections_total Unauthorized billing API requests.\n\
             # TYPE arkhe_billing_auth_rejections_total counter\n\
             arkhe_billing_auth_rejections_total {}\n\
             # HELP arkhe_billing_redirect_rejections_total Disallowed Stripe redirect URLs rejected.\n\
             # TYPE arkhe_billing_redirect_rejections_total counter\n\
             arkhe_billing_redirect_rejections_total {}\n\
             # HELP arkhe_billing_meter_sync_total Background meter sync events by outcome.\n\
             # TYPE arkhe_billing_meter_sync_total counter\n\
             arkhe_billing_meter_sync_total{{outcome=\"flushed\"}} {}\n\
             arkhe_billing_meter_sync_total{{outcome=\"retried\"}} {}\n\
             arkhe_billing_meter_sync_total{{outcome=\"failed\"}} {}\n\
             # HELP arkhe_billing_meter_consumed_total Broker meter events consumed and persisted.\n\
             # TYPE arkhe_billing_meter_consumed_total counter\n\
             arkhe_billing_meter_consumed_total{{outcome=\"consumed\"}} {}\n\
             arkhe_billing_meter_consumed_total{{outcome=\"persisted\"}} {}\n\
             # HELP arkhe_billing_entitlement_broadcasts_total Entitlement updates published to broker.\n\
             # TYPE arkhe_billing_entitlement_broadcasts_total counter\n\
             arkhe_billing_entitlement_broadcasts_total{{outcome=\"published\"}} {}\n\
             arkhe_billing_entitlement_broadcasts_total{{outcome=\"failed\"}} {}\n",
            self.checkout_sessions_created.load(Ordering::Relaxed),
            self.portal_sessions_created.load(Ordering::Relaxed),
            self.webhook_accepted.load(Ordering::Relaxed),
            self.webhook_replayed.load(Ordering::Relaxed),
            self.webhook_rejected.load(Ordering::Relaxed),
            self.auth_rejected.load(Ordering::Relaxed),
            self.redirect_rejected.load(Ordering::Relaxed),
            self.meter_sync_flushed.load(Ordering::Relaxed),
            self.meter_sync_retries.load(Ordering::Relaxed),
            self.meter_sync_failed.load(Ordering::Relaxed),
            self.meter_events_consumed.load(Ordering::Relaxed),
            self.meter_events_persisted.load(Ordering::Relaxed),
            self.entitlement_updates_published.load(Ordering::Relaxed),
            self.entitlement_publish_failed.load(Ordering::Relaxed),
        ) + &self.http.render_prometheus()
    }
}

const PLACEHOLDER_STRIPE_PRICES: &[&str] = &[
    "price_arkhe_starter",
    "price_arkhe_pro",
    "price_arkhe_enterprise",
    "price_starter",
    "price_pro",
    "price_enterprise",
    "price_placeholder",
    "price_changeme",
];

/// Validate that a configured Stripe Price ID is non-empty, starts with `price_`,
/// and is not a placeholder value.
pub fn validate_stripe_price_id(var_name: &str, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{var_name} must be set and non-empty");
    }
    if !trimmed.starts_with("price_") || trimmed.len() <= "price_".len() {
        anyhow::bail!("{var_name} must be a valid Stripe price ID starting with 'price_'");
    }
    if PLACEHOLDER_STRIPE_PRICES.contains(&trimmed) {
        anyhow::bail!("{var_name} cannot use placeholder value '{trimmed}'");
    }
    Ok(trimmed.to_string())
}

/// Strictly load and validate `ARKHE_STRIPE_PRICE_{STARTER,PRO,ENTERPRISE}` from environment.
pub fn load_required_stripe_prices() -> anyhow::Result<(String, String, String)> {
    let read_var = |name: &str| -> anyhow::Result<String> {
        let val = std::env::var(name)
            .map_err(|_| anyhow::anyhow!("{name} is required and cannot fall back to placeholders"))?;
        validate_stripe_price_id(name, &val)
    };
    let starter = read_var("ARKHE_STRIPE_PRICE_STARTER")?;
    let pro = read_var("ARKHE_STRIPE_PRICE_PRO")?;
    let enterprise = read_var("ARKHE_STRIPE_PRICE_ENTERPRISE")?;
    Ok((starter, pro, enterprise))
}

/// Shared application state for `arkhe-billing-api`.
#[derive(Clone)]
pub struct BillingAppState {
    pub pool: Option<PgPool>,
    pub oidc: Option<OidcConfig>,
    pub kms_keyring: Option<KmsKeyRing>,
    pub caller_auth: Option<CallerAuthKey>,
    pub revocations: Option<Arc<RevocationList>>,
    pub rate_limiter: Option<Arc<TenantRateLimiter>>,
    pub stripe_config: StripeBillingConfig,
    pub stripe_client: Arc<dyn StripeClient>,
    pub ledger: Arc<BillingLedger>,
    pub broker: Option<Arc<dyn BillingEventBroker>>,
    pub plans: Vec<CommercialPlan>,
    pub allowed_redirect_origins: Vec<String>,
    pub metrics: Arc<BillingMetrics>,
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

/// Build the Axum router for `arkhe-billing-api`.
pub fn router(state: BillingAppState) -> Router {
    let metrics = Arc::clone(&state.metrics);
    Router::new()
        .route("/health", get(health))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_http))
        .route("/v1/billing/plans", get(list_plans_http))
        .route("/v1/billing/account", get(get_account_http))
        .route("/v1/billing/usage", get(get_usage_http))
        .route("/v1/billing/invoices", get(list_invoices_http))
        .route(
            "/v1/billing/checkout-sessions",
            post(create_checkout_session_http),
        )
        .route(
            "/v1/billing/portal-sessions",
            post(create_portal_session_http),
        )
        .route("/v1/billing/webhooks/stripe", post(stripe_webhook_http))
        .layer(middleware::from_fn(http_trace_middleware))
        .layer(middleware::from_fn_with_state(
            metrics,
            http_metrics_middleware,
        ))
        .with_state(state)
}

#[derive(Debug, Clone)]
pub struct AuthenticatedCaller {
    pub tenant_id: String,
    pub seat: String,
    pub subject: String,
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Authenticate a customer request using OIDC EdDSA JWT or KMS KeyRing / CallerAuthKey
/// from `arkhe-platform::cloud_auth`.
pub fn authenticate_caller(
    state: &BillingAppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedCaller, (StatusCode, &'static str)> {
    let auth_enabled =
        state.oidc.is_some() || state.kms_keyring.is_some() || state.caller_auth.is_some();
    if !auth_enabled {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "billing authentication provider is not configured",
        ));
    }
    let Some(auth_header) = header_text(headers, "authorization") else {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "caller authentication required"));
    };
    let now = now_unix();

    // 1. Try OIDC EdDSA JWT if configured and bearer has 3 dot-separated segments.
    if let Some(oidc_cfg) = &state.oidc {
        if let Some(raw) = auth_header.strip_prefix("Bearer ").map(str::trim) {
            if raw.split('.').count() == 3 {
                let claims = arkhe_platform::verify_oidc_jwt(raw, oidc_cfg, now).map_err(|_| {
                    state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                    (StatusCode::UNAUTHORIZED, "oidc jwt verification failed")
                })?;
                if state
                    .revocations
                    .as_ref()
                    .is_some_and(|r| r.is_revoked(&claims.jti, now))
                {
                    state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                    return Err((StatusCode::UNAUTHORIZED, "caller token has been revoked"));
                }
                return Ok(AuthenticatedCaller {
                    tenant_id: claims.tenant,
                    seat: claims.seat,
                    subject: claims.sub,
                });
            }
        }
    }

    // 2. Try operator-signed CallerToken verified via KMS KeyRing or CallerAuthKey.
    if state.kms_keyring.is_none() && state.caller_auth.is_none() {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "invalid caller credential format"));
    }
    let token = arkhe_platform::parse_bearer_caller_token(&auth_header).map_err(|_| {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        (StatusCode::UNAUTHORIZED, "invalid caller credential format")
    })?;
    if state
        .revocations
        .as_ref()
        .is_some_and(|r| r.is_revoked(&token.nonce, now))
    {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "caller token has been revoked"));
    }
    let verified = if let Some(ring) = &state.kms_keyring {
        ring.verify_caller_token(&token, now).is_ok()
    } else if let Some(auth_key) = &state.caller_auth {
        arkhe_platform::verify_caller_token(&token, auth_key, now).is_ok()
    } else {
        false
    };
    if !verified {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "caller credential verification failed",
        ));
    }
    Ok(AuthenticatedCaller {
        tenant_id: token.seat.clone(),
        seat: token.seat,
        subject: token.subject,
    })
}

/// Validate a Stripe redirect URL (`success_url`, `cancel_url`, `return_url`)
/// against a strict origin allowlist. Rejects embedded credentials, opaque URLs,
/// and any `(scheme, host, port)` tuple not explicitly present in `allowed_origins`.
pub fn validate_redirect_url(raw_url: &str, allowed_origins: &[String]) -> anyhow::Result<String> {
    if allowed_origins.is_empty() {
        anyhow::bail!("no allowed redirect origins configured");
    }
    let parsed = Url::parse(raw_url).map_err(|e| anyhow::anyhow!("invalid redirect url: {e}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        anyhow::bail!("redirect url scheme must be https or http");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("redirect url must not contain userinfo");
    }
    let target_origin = parsed.origin();
    if !target_origin.is_tuple() {
        anyhow::bail!("redirect url must have a concrete host origin");
    }
    let matched = allowed_origins.iter().any(|allowed| {
        Url::parse(allowed)
            .ok()
            .is_some_and(|a| a.origin().is_tuple() && a.origin() == target_origin)
    });
    if !matched {
        anyhow::bail!(
            "redirect url origin '{}' is not in the allowed origins list",
            target_origin.ascii_serialization()
        );
    }
    Ok(parsed.to_string())
}

fn check_rate_limit(state: &BillingAppState, tenant_id: &str) -> Option<axum::response::Response> {
    let limiter = state.rate_limiter.as_ref()?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let decision = limiter.check_at(tenant_id, now_ms);
    if !decision.allowed {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "tenant rate limit exceeded",
                "retry_after_seconds": decision.retry_after_seconds
            })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&decision.retry_after_seconds.to_string()) {
            resp.headers_mut().insert("retry-after", hv);
        }
        return Some(resp);
    }
    None
}

async fn health(State(state): State<BillingAppState>) -> Json<Value> {
    let auth_mode = if state.oidc.is_some() {
        "oidc-jwt"
    } else if state.kms_keyring.is_some() {
        "kms-keyring"
    } else if state.caller_auth.is_some() {
        "operator-signed-token"
    } else {
        "absent"
    };
    Json(json!({
        "service": "arkhe-billing-api",
        "status": "ok",
        "auth": auth_mode,
        "postgres": if state.pool.is_some() { "ready" } else { "absent" },
        "plans_count": state.plans.len(),
    }))
}

async fn readyz(State(state): State<BillingAppState>) -> axum::response::Response {
    if let Some(pool) = &state.pool {
        if sqlx::query("SELECT 1").execute(pool).await.is_err() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"ready": false, "postgres": "unavailable"})),
            )
                .into_response();
        }
    }
    if let Some(broker) = &state.broker {
        if broker.health_check().await.is_err() {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"ready": false, "broker": "unavailable"})),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ready": true,
            "service": "arkhe-billing-api",
            "postgres": if state.pool.is_some() { "ready" } else { "absent" },
            "broker": if state.broker.is_some() { "ready" } else { "absent" }
        })),
    )
        .into_response()
}

async fn metrics_http(State(state): State<BillingAppState>) -> axum::response::Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

/// `GET /v1/billing/plans`: return commercial tiers for authenticated callers.
async fn list_plans_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-plans/v1",
            "currency": state.stripe_config.currency,
            "plans": state.plans,
        })),
    )
        .into_response()
}

/// `GET /v1/billing/account`: return the authenticated caller's tenant billing account.
/// Rejects any cross-tenant query parameter attempt.
async fn get_account_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    // Reject explicit cross-tenant header spoofing if X-Arkhe-Tenant is supplied.
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != caller.tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-tenant billing account access is forbidden"})),
            )
                .into_response();
        }
    }

    let account = if let Some(pool) = &state.pool {
        match db::get_tenant_account(pool, &caller.tenant_id).await {
            Ok(Some(acc)) => Some(acc),
            Ok(None) => state.ledger.get_account(&caller.tenant_id),
            Err(err) => {
                tracing::error!(tenant_id = %caller.tenant_id, error = %err, "postgres account lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to load tenant billing account"})),
                )
                    .into_response();
            }
        }
    } else {
        state.ledger.get_account(&caller.tenant_id)
    };

    let metered_units = if let Some(pool) = &state.pool {
        db::count_meter_events_for_tenant(pool, &caller.tenant_id)
            .await
            .unwrap_or_else(|_| state.ledger.meter_event_count_for_tenant(&caller.tenant_id))
    } else {
        state.ledger.meter_event_count_for_tenant(&caller.tenant_id)
    };

    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-account/v1",
            "tenant_id": caller.tenant_id,
            "account": account,
            "metered_units": metered_units,
        })),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct UsageQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub granularity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct InvoicesQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

fn current_utc_month_window(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .expect("valid start of month");
    let (next_year, next_month) = if now.month() == 12 {
        (now.year() + 1, 1)
    } else {
        (now.year(), now.month() + 1)
    };
    let end = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .expect("valid start of next month");
    (start, end)
}

fn parse_window_bound(raw: &str, is_end: bool) -> Result<DateTime<Utc>, &'static str> {
    let trimmed = raw.trim();
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let base = date
            .and_hms_opt(0, 0, 0)
            .ok_or("invalid date bound")?
            .and_utc();
        return Ok(if is_end {
            base + ChronoDuration::days(1)
        } else {
            base
        });
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| "timestamp must be YYYY-MM-DD or RFC3339")
}

fn encode_invoice_cursor(ts: DateTime<Utc>, invoice_id: &str) -> String {
    format!(
        "{}|{invoice_id}",
        ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    )
}

fn parse_invoice_cursor(raw: &str) -> Result<(DateTime<Utc>, String), &'static str> {
    let (ts_part, id_part) = raw
        .split_once('|')
        .ok_or("invalid cursor format; expected '<rfc3339>|<invoice_id>'")?;
    if id_part.trim().is_empty() || id_part.len() > 128 {
        return Err("invalid invoice id in cursor");
    }
    let ts = DateTime::parse_from_rfc3339(ts_part)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| "invalid timestamp in cursor")?;
    Ok((ts, id_part.to_string()))
}

/// `GET /v1/billing/usage`: return cycle-windowed metered usage, quota utilization,
/// and estimated cost for the authenticated tenant.
async fn get_usage_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
    Query(query): Query<UsageQuery>,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != caller.tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-tenant billing usage access is forbidden"})),
            )
                .into_response();
        }
    }

    let granularity = match query.granularity.as_deref().unwrap_or("day") {
        "day" => "day",
        "month" => "month",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "granularity must be 'day' or 'month'"})),
            )
                .into_response();
        }
    };
    let monthly = granularity == "month";

    let (default_from, default_to) = current_utc_month_window(Utc::now());
    let from = match query.from.as_deref() {
        Some(raw) => match parse_window_bound(raw, false) {
            Ok(dt) => dt,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid 'from' parameter: {msg}")})),
                )
                    .into_response();
            }
        },
        None => default_from,
    };
    let to = match query.to.as_deref() {
        Some(raw) => match parse_window_bound(raw, true) {
            Ok(dt) => dt,
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid 'to' parameter: {msg}")})),
                )
                    .into_response();
            }
        },
        None => default_to,
    };
    if from >= to {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "'from' must be strictly earlier than 'to'"})),
        )
            .into_response();
    }

    let account = if let Some(pool) = &state.pool {
        match db::get_tenant_account(pool, &caller.tenant_id).await {
            Ok(Some(acc)) => Some(acc),
            Ok(None) => state.ledger.get_account(&caller.tenant_id),
            Err(err) => {
                tracing::error!(tenant_id = %caller.tenant_id, error = %err, "postgres account lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to load tenant billing account"})),
                )
                    .into_response();
            }
        }
    } else {
        state.ledger.get_account(&caller.tenant_id)
    };

    let buckets = if let Some(pool) = &state.pool {
        match db::query_meter_usage_buckets(pool, &caller.tenant_id, from, to, monthly).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(tenant_id = %caller.tenant_id, error = %err, "postgres usage lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to query tenant metered usage"})),
                )
                    .into_response();
            }
        }
    } else {
        state
            .ledger
            .meter_usage_buckets_for_tenant(&caller.tenant_id, from, to, monthly)
            .into_iter()
            .map(|(bucket, units)| db::UsageBucket { bucket, units })
            .collect()
    };

    let total_units: u64 = buckets.iter().map(|b| b.units).sum();
    let plan = account
        .as_ref()
        .and_then(|acc| state.plans.iter().find(|p| p.plan_tier == acc.plan_tier));

    let included_units = plan.map(|p| p.included_units).unwrap_or(0);
    let overage_units = total_units.saturating_sub(included_units);
    let quota_utilization_pct = if included_units > 0 {
        ((total_units as f64 / included_units as f64) * 10_000.0).round() / 100.0
    } else {
        0.0
    };
    let monthly_base_minor = plan.map(|p| p.monthly_base_minor).unwrap_or(0);
    let unit_price_minor = plan
        .map(|p| p.unit_price_minor)
        .unwrap_or(state.stripe_config.unit_price_minor);
    let overage_cost_minor = i64::try_from(overage_units)
        .unwrap_or(i64::MAX)
        .saturating_mul(unit_price_minor);
    let estimated_cost_minor = if plan.is_some() {
        monthly_base_minor.saturating_add(overage_cost_minor)
    } else {
        i64::try_from(total_units)
            .unwrap_or(i64::MAX)
            .saturating_mul(unit_price_minor)
    };
    let currency = plan
        .map(|p| p.currency.clone())
        .unwrap_or_else(|| state.stripe_config.currency.clone());

    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-usage/v1",
            "tenant_id": caller.tenant_id,
            "plan_tier": account.as_ref().map(|a| a.plan_tier.as_str()),
            "plan_name": plan.map(|p| p.name.as_str()),
            "status": account.as_ref().map(|a| a.status.as_str()).unwrap_or("unconfigured"),
            "granularity": granularity,
            "from": from.to_rfc3339(),
            "to": to.to_rfc3339(),
            "currency": currency,
            "total_units": total_units,
            "included_units": included_units,
            "overage_units": overage_units,
            "quota_utilization_pct": quota_utilization_pct,
            "monthly_base_minor": monthly_base_minor,
            "unit_price_minor": unit_price_minor,
            "overage_cost_minor": overage_cost_minor,
            "estimated_cost_minor": estimated_cost_minor,
            "buckets": buckets,
        })),
    )
        .into_response()
}

/// `GET /v1/billing/invoices`: return paginated settled and open invoices for the
/// authenticated tenant under PostgreSQL `FORCE ROW LEVEL SECURITY`.
async fn list_invoices_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
    Query(query): Query<InvoicesQuery>,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != caller.tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-tenant billing invoice access is forbidden"})),
            )
                .into_response();
        }
    }

    let limit = query.limit.unwrap_or(20);
    if limit == 0 || limit > 100 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "limit must be between 1 and 100"})),
        )
            .into_response();
    }

    let cursor = match query.cursor.as_deref() {
        Some(raw) => match parse_invoice_cursor(raw) {
            Ok(parsed) => Some(parsed),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
            }
        },
        None => None,
    };

    let (invoices, has_more) = if let Some(pool) = &state.pool {
        let cursor_ref = cursor.as_ref().map(|(ts, id)| (*ts, id.as_str()));
        match db::list_tenant_invoices(pool, &caller.tenant_id, i64::from(limit), cursor_ref).await
        {
            Ok(res) => res,
            Err(err) => {
                tracing::error!(tenant_id = %caller.tenant_id, error = %err, "postgres invoice lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to query tenant invoices"})),
                )
                    .into_response();
            }
        }
    } else {
        let mut items: Vec<db::InvoiceRecord> = state
            .ledger
            .list_invoices_for_tenant(&caller.tenant_id)
            .into_iter()
            .map(|inv| {
                let updated_at = inv.settled_at.unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
                db::InvoiceRecord {
                    stripe_invoice_id: inv.stripe_invoice_id,
                    tenant_id: inv.tenant_id,
                    stripe_customer_id: inv.stripe_customer_id,
                    stripe_payment_intent_id: inv.stripe_payment_intent_id,
                    status: inv.status,
                    collects_payment: inv.collects_payment,
                    currency: inv.currency,
                    total_minor: inv.total_minor,
                    settled_at: inv.settled_at,
                    updated_at,
                }
            })
            .collect();
        items.sort_by(|a, b| {
            let a_key = (a.settled_at.unwrap_or(a.updated_at), &a.stripe_invoice_id);
            let b_key = (b.settled_at.unwrap_or(b.updated_at), &b.stripe_invoice_id);
            b_key.cmp(&a_key)
        });
        if let Some((cursor_ts, cursor_id)) = &cursor {
            items.retain(|item| {
                let ts = item.settled_at.unwrap_or(item.updated_at);
                (ts, item.stripe_invoice_id.as_str()) < (*cursor_ts, cursor_id.as_str())
            });
        }
        let max_len = limit as usize;
        let more = items.len() > max_len;
        if more {
            items.truncate(max_len);
        }
        (items, more)
    };

    let next_cursor = if has_more {
        invoices.last().map(|inv| {
            encode_invoice_cursor(
                inv.settled_at.unwrap_or(inv.updated_at),
                &inv.stripe_invoice_id,
            )
        })
    } else {
        None
    };

    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-invoices/v1",
            "tenant_id": caller.tenant_id,
            "invoices": invoices,
            "next_cursor": next_cursor,
            "has_more": has_more,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutSessionInput {
    pub plan_tier: String,
    pub success_url: String,
    pub cancel_url: String,
    #[serde(default)]
    pub customer_email: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckoutSessionOutput {
    pub session_id: String,
    pub url: String,
    pub plan_tier: String,
    pub tenant_id: String,
}

/// `POST /v1/billing/checkout-sessions`: create a Stripe Checkout Session for a commercial tier.
async fn create_checkout_session_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
    Json(input): Json<CheckoutSessionInput>,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    if let Some(req_tenant) = &input.tenant_id {
        if req_tenant != &caller.tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cannot create checkout session for another tenant"})),
            )
                .into_response();
        }
    }

    let Some(plan) = state.plans.iter().find(|p| p.plan_tier == input.plan_tier) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("unknown plan_tier '{}'", input.plan_tier)})),
        )
            .into_response();
    };

    let success_url =
        match validate_redirect_url(&input.success_url, &state.allowed_redirect_origins) {
            Ok(u) => u,
            Err(err) => {
                state
                    .metrics
                    .redirect_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": format!("invalid success_url: {err}")})),
                )
                    .into_response();
            }
        };
    let cancel_url = match validate_redirect_url(&input.cancel_url, &state.allowed_redirect_origins)
    {
        Ok(u) => u,
        Err(err) => {
            state
                .metrics
                .redirect_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid cancel_url: {err}")})),
            )
                .into_response();
        }
    };

    let existing_customer = if let Some(pool) = &state.pool {
        db::get_tenant_account(pool, &caller.tenant_id)
            .await
            .ok()
            .flatten()
            .map(|a| a.stripe_customer_id)
    } else {
        state
            .ledger
            .get_account(&caller.tenant_id)
            .map(|a| a.stripe_customer_id)
    };

    let idempotency_key = header_text(&headers, "idempotency-key")
        .unwrap_or_else(|| format!("chk:{}:{}:{}", caller.tenant_id, plan.plan_tier, now_unix()));

    let stripe_req = CreateCheckoutRequest {
        tenant_id: caller.tenant_id.clone(),
        plan_tier: plan.plan_tier.clone(),
        stripe_price_id: plan.stripe_price_id.clone(),
        success_url,
        cancel_url,
        stripe_customer_id: existing_customer,
        customer_email: input.customer_email,
        idempotency_key,
    };

    match state
        .stripe_client
        .create_checkout_session(&stripe_req)
        .await
    {
        Ok(session) => {
            state
                .metrics
                .checkout_sessions_created
                .fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::CREATED,
                Json(CheckoutSessionOutput {
                    session_id: session.id,
                    url: session.url,
                    plan_tier: plan.plan_tier.clone(),
                    tenant_id: caller.tenant_id,
                }),
            )
                .into_response()
        }
        Err(err) => {
            tracing::error!(tenant_id = %caller.tenant_id, error = %err, "stripe checkout session creation failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("stripe checkout failed: {err}")})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalSessionInput {
    pub return_url: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PortalSessionOutput {
    pub session_id: String,
    pub url: String,
    pub stripe_customer_id: String,
    pub tenant_id: String,
}

/// `POST /v1/billing/portal-sessions`: create a Stripe Billing Portal session
/// for the authenticated tenant's Stripe customer.
async fn create_portal_session_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
    Json(input): Json<PortalSessionInput>,
) -> axum::response::Response {
    let caller = match authenticate_caller(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
    if let Some(resp) = check_rate_limit(&state, &caller.tenant_id) {
        return resp;
    }
    if let Some(req_tenant) = &input.tenant_id {
        if req_tenant != &caller.tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cannot open billing portal for another tenant"})),
            )
                .into_response();
        }
    }

    let return_url = match validate_redirect_url(&input.return_url, &state.allowed_redirect_origins)
    {
        Ok(u) => u,
        Err(err) => {
            state
                .metrics
                .redirect_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid return_url: {err}")})),
            )
                .into_response();
        }
    };

    let account = if let Some(pool) = &state.pool {
        match db::get_tenant_account(pool, &caller.tenant_id).await {
            Ok(Some(acc)) => Some(acc),
            Ok(None) => state.ledger.get_account(&caller.tenant_id),
            Err(err) => {
                tracing::error!(tenant_id = %caller.tenant_id, error = %err, "postgres account lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to load tenant billing account"})),
                )
                    .into_response();
            }
        }
    } else {
        state.ledger.get_account(&caller.tenant_id)
    };

    let Some(account) = account else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no billing account found for tenant; complete checkout first"})),
        )
            .into_response();
    };

    let idempotency_key = header_text(&headers, "idempotency-key")
        .unwrap_or_else(|| format!("portal:{}:{}", caller.tenant_id, now_unix()));

    let stripe_req = CreatePortalRequest {
        tenant_id: caller.tenant_id.clone(),
        stripe_customer_id: account.stripe_customer_id.clone(),
        return_url,
        idempotency_key,
    };

    match state.stripe_client.create_portal_session(&stripe_req).await {
        Ok(session) => {
            state
                .metrics
                .portal_sessions_created
                .fetch_add(1, Ordering::Relaxed);
            (
                StatusCode::CREATED,
                Json(PortalSessionOutput {
                    session_id: session.id,
                    url: session.url,
                    stripe_customer_id: account.stripe_customer_id,
                    tenant_id: caller.tenant_id,
                }),
            )
                .into_response()
        }
        Err(err) => {
            tracing::error!(tenant_id = %caller.tenant_id, error = %err, "stripe portal session creation failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("stripe portal failed: {err}")})),
            )
                .into_response()
        }
    }
}

/// `POST /v1/billing/webhooks/stripe`: verify `Stripe-Signature` HMAC-SHA256,
/// apply idempotently to `BillingLedger`, and persist to PostgreSQL under RLS.
async fn stripe_webhook_http(
    State(state): State<BillingAppState>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let Some(sig_header) = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
    else {
        state
            .metrics
            .webhook_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "missing Stripe-Signature header"})),
        )
            .into_response();
    };

    if arkhe_platform::verify_stripe_webhook_signature(
        sig_header,
        &body,
        &state.stripe_config.webhook_secret,
        now_unix(),
        state.stripe_config.webhook_tolerance_seconds,
    )
    .is_err()
    {
        state
            .metrics
            .webhook_rejected
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Stripe-Signature verification failed"})),
        )
            .into_response();
    }

    let raw_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            state
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid stripe webhook JSON: {err}")})),
            )
                .into_response();
        }
    };

    let event = match StripeBillingWebhookEvent::parse(&raw_json) {
        Ok(ev) => ev,
        Err(err) => {
            state
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid stripe webhook payload: {err}")})),
            )
                .into_response();
        }
    };

    let outcome = match state.ledger.apply_billing_webhook(&event, &state.stripe_config) {
        Ok(o) => o,
        Err(err) => {
            state
                .metrics
                .webhook_rejected
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": err.to_string()})),
            )
                .into_response();
        }
    };

    let (settled_invoice, updated_account, is_replayed) = match outcome {
        WebhookApplyOutcome::Invoice(inv) => (Some(inv), None, false),
        WebhookApplyOutcome::Account(acc) => (None, Some(acc), false),
        WebhookApplyOutcome::Replayed { invoice, account } => (invoice, account, true),
    };

    if is_replayed {
        state
            .metrics
            .webhook_replayed
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::OK,
            Json(json!({
                "received": true,
                "replayed": true,
                "event_id": event.id,
                "invoice": settled_invoice,
                "account": updated_account,
            })),
        )
            .into_response();
    }

    let resolved_tenant = updated_account
        .as_ref()
        .map(|a| a.tenant_id.clone())
        .or_else(|| settled_invoice.as_ref().map(|i| i.tenant_id.clone()))
        .or_else(|| event.tenant_id().map(str::to_string))
        .or_else(|| state.ledger.tenant_for_customer(event.stripe_customer_id()));

    if let (Some(pool), Some(tid)) = (&state.pool, &resolved_tenant) {
        let payload_sha256 = hex::encode(Sha256::digest(&body));
        match db::persist_webhook_atomically(
            pool,
            tid,
            &event.id,
            &event.event_type,
            &payload_sha256,
            updated_account.as_ref(),
            settled_invoice.as_ref(),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                state
                    .metrics
                    .webhook_replayed
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::OK,
                    Json(json!({
                        "received": true,
                        "replayed": true,
                        "event_id": event.id,
                    })),
                )
                    .into_response();
            }
            Err(err) => {
                tracing::error!(event_id = %event.id, tenant_id = %tid, error = %err, "failed to persist stripe webhook under RLS");
                state
                    .metrics
                    .webhook_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to persist webhook state"})),
                )
                    .into_response();
            }
        }
    }

    // Broadcast entitlement state change to all arkhe-provenance-mcp verification pods.
    if let (Some(broker), Some(acc)) = (&state.broker, &updated_account) {
        let update_event = EntitlementUpdateEvent::from_account(&event.id, acc);
        match broker.publish_entitlement_update(&update_event).await {
            Ok(()) => {
                state
                    .metrics
                    .entitlement_updates_published
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                state
                    .metrics
                    .entitlement_publish_failed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    event_id = %event.id,
                    tenant_id = %acc.tenant_id,
                    error = %err,
                    "failed to broadcast entitlement update to event broker"
                );
            }
        }
    }

    state
        .metrics
        .webhook_accepted
        .fetch_add(1, Ordering::Relaxed);

    if let Some(invoice) = settled_invoice {
        (StatusCode::OK, Json(invoice)).into_response()
    } else {
        (
            StatusCode::OK,
            Json(json!({
                "received": true,
                "event_id": event.id,
                "event_type": event.event_type,
                "account": updated_account,
            })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stripe_client::BoxFuture;
    use arkhe_platform::{
        commercial_plans, sign_caller_token, sign_oidc_jwt, sign_stripe_webhook_payload,
        JwkEd25519, KmsKeyStatus, KmsKeyVersion, LedgerMeterEvent, OidcClaims, StripeUsagePayload,
        KMS_KEYRING_SCHEMA, OIDC_CONFIG_SCHEMA,
    };
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct MockStripeClient {
        checkout_calls: Mutex<Vec<CreateCheckoutRequest>>,
        portal_calls: Mutex<Vec<CreatePortalRequest>>,
        meter_calls: Mutex<Vec<StripeUsagePayload>>,
        /// Number of transient failures to inject before succeeding on `send_meter_event`.
        fail_meter_attempts: Mutex<u32>,
    }

    impl StripeClient for MockStripeClient {
        fn create_checkout_session<'a>(
            &'a self,
            req: &'a CreateCheckoutRequest,
        ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>> {
            Box::pin(async move {
                self.checkout_calls.lock().unwrap().push(req.clone());
                Ok(StripeSessionResponse {
                    id: format!("cs_test_{}", req.tenant_id),
                    url: format!(
                        "https://checkout.stripe.com/c/pay/cs_test_{}",
                        req.tenant_id
                    ),
                })
            })
        }

        fn create_portal_session<'a>(
            &'a self,
            req: &'a CreatePortalRequest,
        ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>> {
            Box::pin(async move {
                self.portal_calls.lock().unwrap().push(req.clone());
                Ok(StripeSessionResponse {
                    id: format!("bps_test_{}", req.stripe_customer_id),
                    url: format!(
                        "https://billing.stripe.com/p/session/bps_test_{}",
                        req.stripe_customer_id
                    ),
                })
            })
        }

        fn send_meter_event<'a>(
            &'a self,
            payload: &'a StripeUsagePayload,
        ) -> BoxFuture<'a, Result<String, StripeApiError>> {
            Box::pin(async move {
                self.meter_calls.lock().unwrap().push(payload.clone());
                let mut remaining = self.fail_meter_attempts.lock().unwrap();
                if *remaining > 0 {
                    *remaining -= 1;
                    return Err(StripeApiError::transient(
                        Some(429),
                        "rate limited by stripe",
                    ));
                }
                Ok(format!("mbur_{}", payload.identifier.replace(':', "_")))
            })
        }
    }

    async fn raw_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, text)
    }

    fn test_state(
        idp_seed: [u8; 32],
        kms_seed: [u8; 32],
        stripe_client: Arc<dyn StripeClient>,
    ) -> BillingAppState {
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let kms_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&kms_seed)
                .verifying_key()
                .to_bytes(),
        );
        let now = now_unix();
        let oidc = OidcConfig {
            schema: OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-billing-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let kms_keyring = KmsKeyRing {
            schema: KMS_KEYRING_SCHEMA.into(),
            custody_scope: "operator-auth-only".into(),
            keys: vec![KmsKeyVersion {
                kid: "kms-v1".into(),
                kms_key_arn: "arn:aws:kms:us-east-1:111122223333:key/v1".into(),
                public_key_hex: kms_pub,
                status: KmsKeyStatus::Active,
                created_at: now - 3600,
                rotates_at: now + 3600,
                expires_at: now + 7200,
            }],
        };
        let stripe_config = StripeBillingConfig {
            stripe_account_id: "acct_arkhe_test".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_billing_test_secret".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        };
        BillingAppState {
            pool: None,
            oidc: Some(oidc),
            kms_keyring: Some(kms_keyring),
            caller_auth: None,
            revocations: Some(Arc::new(RevocationList::new())),
            rate_limiter: Some(Arc::new(TenantRateLimiter::new(50, 10).unwrap())),
            stripe_config,
            stripe_client,
            ledger: Arc::new(BillingLedger::new()),
            broker: None,
            plans: commercial_plans(
                "USD",
                "price_starter".into(),
                "price_pro".into(),
                "price_enterprise".into(),
            ),
            allowed_redirect_origins: vec!["https://verify.arkhe.cloud".into()],
            metrics: Arc::new(BillingMetrics::default()),
        }
    }

    #[test]
    fn redirect_url_allowlist_rejects_untrusted_origins_and_userinfo() {
        let allowed = vec!["https://verify.arkhe.cloud".to_string()];
        assert!(validate_redirect_url("https://verify.arkhe.cloud/billing/done", &allowed).is_ok());
        assert!(validate_redirect_url("https://evil.example/phish", &allowed).is_err());
        assert!(validate_redirect_url("http://verify.arkhe.cloud/downgrade", &allowed).is_err());
        assert!(
            validate_redirect_url("https://user:pass@verify.arkhe.cloud/ok", &allowed).is_err()
        );
        assert!(validate_redirect_url("https://verify.arkhe.cloud.evil.com/ok", &allowed).is_err());
        assert!(validate_redirect_url("javascript:alert(1)", &allowed).is_err());
    }

    #[tokio::test]
    async fn end_to_end_self_serve_checkout_webhooks_portal_isolation_and_replay_safety() {
        let idp_seed = [0x41u8; 32];
        let kms_seed = [0x42u8; 32];
        let mock_stripe = Arc::new(MockStripeClient::default());
        let state = test_state(idp_seed, kms_seed, mock_stripe.clone());
        let webhook_secret = state.stripe_config.webhook_secret.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        let now = now_unix();
        let jwt_acme = format!(
            "Bearer {}",
            sign_oidc_jwt(
                "idp-1",
                &OidcClaims {
                    iss: "https://idp.arkhe.cloud".into(),
                    aud: "arkhe-billing-api".into(),
                    sub: "user-acme".into(),
                    jti: "jti-acme-1".into(),
                    iat: now - 10,
                    nbf: Some(now - 10),
                    exp: now + 600,
                    tenant: "acme".into(),
                    seat: "acme-prod".into(),
                    roles: vec!["billing_admin".into()],
                },
                idp_seed
            )
            .unwrap()
        );
        let jwt_beta = format!(
            "Bearer {}",
            sign_oidc_jwt(
                "idp-1",
                &OidcClaims {
                    iss: "https://idp.arkhe.cloud".into(),
                    aud: "arkhe-billing-api".into(),
                    sub: "user-beta".into(),
                    jti: "jti-beta-1".into(),
                    iat: now - 10,
                    nbf: Some(now - 10),
                    exp: now + 600,
                    tenant: "beta".into(),
                    seat: "beta-prod".into(),
                    roles: vec!["billing_admin".into()],
                },
                idp_seed
            )
            .unwrap()
        );
        let kms_tok =
            sign_caller_token("acme", "op-svc", now - 10, now + 600, "n-1", kms_seed).unwrap();
        let kms_bearer = format!("Bearer {}", serde_json::to_string(&kms_tok).unwrap());

        // 1. Health & readiness probes pass.
        let (sh, th) = raw_http(addr, "GET", "/health", &[], b"").await;
        assert_eq!(sh, 200, "{th}");
        assert!(th.contains("arkhe-billing-api"));
        let (sr, tr) = raw_http(addr, "GET", "/readyz", &[], b"").await;
        assert_eq!(sr, 200, "{tr}");
        assert!(tr.contains("\"ready\":true"));

        // 2. Unauthenticated billing calls are rejected with 401.
        let (su, _) = raw_http(addr, "GET", "/v1/billing/plans", &[], b"").await;
        assert_eq!(su, 401);

        // 3. Authenticated caller retrieves commercial plans (both OIDC JWT and KMS KeyRing work).
        let (sp, tp) = raw_http(
            addr,
            "GET",
            "/v1/billing/plans",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(sp, 200, "{tp}");
        assert!(
            tp.contains("\"starter\"") && tp.contains("\"pro\"") && tp.contains("\"enterprise\"")
        );

        let (sp_kms, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/plans",
            &[("Authorization", &kms_bearer)],
            b"",
        )
        .await;
        assert_eq!(sp_kms, 200);

        // 4. Disallowed redirect URL is rejected with 400.
        let bad_chk = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://evil.attacker/steal",
            "cancel_url": "https://verify.arkhe.cloud/cancel"
        }))
        .unwrap();
        let (s_bad_url, _) = raw_http(
            addr,
            "POST",
            "/v1/billing/checkout-sessions",
            &[("Authorization", &jwt_acme)],
            &bad_chk,
        )
        .await;
        assert_eq!(s_bad_url, 400);

        // 5. Cross-tenant checkout attempt is rejected with 403.
        let cross_chk = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "tenant_id": "beta",
            "success_url": "https://verify.arkhe.cloud/ok",
            "cancel_url": "https://verify.arkhe.cloud/cancel"
        }))
        .unwrap();
        let (s_cross, _) = raw_http(
            addr,
            "POST",
            "/v1/billing/checkout-sessions",
            &[("Authorization", &jwt_acme)],
            &cross_chk,
        )
        .await;
        assert_eq!(s_cross, 403);

        // 6. Valid checkout session succeeds.
        let ok_chk = serde_json::to_vec(&json!({
            "plan_tier": "pro",
            "success_url": "https://verify.arkhe.cloud/billing/success",
            "cancel_url": "https://verify.arkhe.cloud/billing/cancel",
            "customer_email": "billing@acme.example"
        }))
        .unwrap();
        let (s_chk, t_chk) = raw_http(
            addr,
            "POST",
            "/v1/billing/checkout-sessions",
            &[("Authorization", &jwt_acme)],
            &ok_chk,
        )
        .await;
        assert_eq!(s_chk, 201, "{t_chk}");
        assert!(t_chk.contains("cs_test_acme"));

        // 7. Signed Stripe checkout.session.completed webhook activates acme's account.
        let wh_body = serde_json::to_vec(&json!({
            "id": "evt_chk_acme_1",
            "type": "checkout.session.completed",
            "data": {
                "stripe_customer_id": "cus_acme_live",
                "stripe_subscription_id": "sub_acme_live",
                "tenant_id": "acme",
                "plan_tier": "pro",
                "subscription_status": "active"
            }
        }))
        .unwrap();
        // Bad signature -> 401.
        let (sw_bad, _) = raw_http(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", "t=1,v1=deadbeef")],
            &wh_body,
        )
        .await;
        assert_eq!(sw_bad, 401);

        let sig = sign_stripe_webhook_payload(&webhook_secret, now, &wh_body);
        let (sw_ok, tw_ok) = raw_http(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sig)],
            &wh_body,
        )
        .await;
        assert_eq!(sw_ok, 200, "{tw_ok}");
        assert!(tw_ok.contains("cus_acme_live"));

        // Replay of same webhook event is idempotent and does not alter state.
        let (sw_rep, _) = raw_http(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sig)],
            &wh_body,
        )
        .await;
        assert_eq!(sw_rep, 200);

        // 8. Cross-tenant isolation: acme sees cus_acme_live, beta sees null and cannot access acme.
        let (sa_acme, ta_acme) = raw_http(
            addr,
            "GET",
            "/v1/billing/account",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(sa_acme, 200, "{ta_acme}");
        assert!(ta_acme.contains("cus_acme_live"));

        let (sa_beta, ta_beta) = raw_http(
            addr,
            "GET",
            "/v1/billing/account",
            &[("Authorization", &jwt_beta)],
            b"",
        )
        .await;
        assert_eq!(sa_beta, 200, "{ta_beta}");
        assert!(!ta_beta.contains("cus_acme_live"));
        assert!(ta_beta.contains("\"account\":null"));

        let (sa_spoof, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/account",
            &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
            b"",
        )
        .await;
        assert_eq!(sa_spoof, 403);

        // 9. Portal session works for acme, returns 404 for beta (no account yet).
        let portal_body = serde_json::to_vec(&json!({
            "return_url": "https://verify.arkhe.cloud/settings/billing"
        }))
        .unwrap();
        let (sp_acme, tp_acme) = raw_http(
            addr,
            "POST",
            "/v1/billing/portal-sessions",
            &[("Authorization", &jwt_acme)],
            &portal_body,
        )
        .await;
        assert_eq!(sp_acme, 201, "{tp_acme}");
        assert!(tp_acme.contains("bps_test_cus_acme_live"));

        let (sp_beta, _) = raw_http(
            addr,
            "POST",
            "/v1/billing/portal-sessions",
            &[("Authorization", &jwt_beta)],
            &portal_body,
        )
        .await;
        assert_eq!(sp_beta, 404);

        // 10. Prometheus /metrics reports checkout, portal, and webhook counters.
        let (sm, tm) = raw_http(addr, "GET", "/metrics", &[], b"").await;
        assert_eq!(sm, 200);
        assert!(
            tm.contains("arkhe_billing_checkout_sessions_total 1"),
            "{tm}"
        );
        assert!(tm.contains("arkhe_billing_portal_sessions_total 1"), "{tm}");
        assert!(
            tm.contains("arkhe_billing_redirect_rejections_total 1"),
            "{tm}"
        );
    }

    #[tokio::test]
    async fn background_meter_worker_retries_with_backoff_and_marks_usage_record_id() {
        let mock_stripe = Arc::new(MockStripeClient::default());
        *mock_stripe.fail_meter_attempts.lock().unwrap() = 2;

        let ledger = Arc::new(BillingLedger::new());
        ledger
            .upsert_account(arkhe_platform::TenantBillingAccount {
                tenant_id: "acme".into(),
                stripe_customer_id: "cus_acme_1".into(),
                stripe_subscription_id: Some("sub_acme_1".into()),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: chrono::Utc::now(),
            })
            .unwrap();
        ledger
            .record_event(LedgerMeterEvent::new_now(
                "acme".into(),
                "acme-prod".into(),
                "idem-worker-1".into(),
                "ab".repeat(32),
                "PASS".into(),
            ))
            .unwrap();

        let cfg = StripeBillingConfig {
            stripe_account_id: "acct_test".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        };
        let metrics = Arc::new(BillingMetrics::default());
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(50),
        };
        assert_eq!(policy.delay_for_attempt(0), Duration::from_millis(5));
        assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(10));
        assert_eq!(policy.delay_for_attempt(2), Duration::from_millis(20));
        assert_eq!(policy.delay_for_attempt(5), Duration::from_millis(50));

        let worker = MeterSyncWorker::new(None, ledger.clone(), cfg, mock_stripe.clone(), metrics)
            .with_retry_policy(policy);
        let report = worker.flush_once().await;
        assert_eq!(report.flushed, 1);
        assert_eq!(report.retries, 2);
        assert_eq!(report.failed, 0);
        // All unsent events are now marked with stripe_usage_record_id.
        assert!(ledger.unsent_meter_events(10).is_empty());
        assert_eq!(mock_stripe.meter_calls.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn http_stripe_client_sends_form_requests_and_classifies_transient_errors() {
        let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let seen_clone = seen.clone();

        let fake_stripe = Router::new()
            .route(
                "/v1/checkout/sessions",
                post({
                    let seen = seen_clone.clone();
                    move |headers: HeaderMap, body: String| {
                        let seen = seen.clone();
                        async move {
                            assert_eq!(
                                headers.get("authorization").and_then(|v| v.to_str().ok()),
                                Some("Bearer sk_test_123")
                            );
                            assert_eq!(
                                headers.get("stripe-account").and_then(|v| v.to_str().ok()),
                                Some("acct_test_1")
                            );
                            assert!(headers.get("idempotency-key").is_some());
                            seen.lock().unwrap().push(("checkout".into(), body));
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "id": "cs_http_1",
                                    "url": "https://checkout.stripe.com/c/pay/cs_http_1"
                                })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/v1/billing/meter_events",
                post({
                    let seen = seen_clone.clone();
                    move |body: String| {
                        let seen = seen.clone();
                        async move {
                            let mut guard = seen.lock().unwrap();
                            let count = guard.iter().filter(|(k, _)| k == "meter").count();
                            guard.push(("meter".into(), body));
                            if count == 0 {
                                (
                                    StatusCode::TOO_MANY_REQUESTS,
                                    Json(json!({"error": "rate_limited"})),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    Json(json!({"identifier": "acme:idem-http-1"})),
                                )
                            }
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, fake_stripe).await.unwrap();
        });

        let client = HttpStripeClient::new(
            "sk_test_123".into(),
            Some("acct_test_1".into()),
            Some(format!("http://{addr}")),
        )
        .unwrap();

        let session = client
            .create_checkout_session(&CreateCheckoutRequest {
                tenant_id: "acme".into(),
                plan_tier: "pro".into(),
                stripe_price_id: "price_pro".into(),
                success_url: "https://verify.arkhe.cloud/ok".into(),
                cancel_url: "https://verify.arkhe.cloud/cancel".into(),
                stripe_customer_id: None,
                customer_email: Some("ops@acme.example".into()),
                idempotency_key: "idem-chk-1".into(),
            })
            .await
            .unwrap();
        assert_eq!(session.id, "cs_http_1");

        let cfg = StripeBillingConfig {
            stripe_account_id: "acct_test_1".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        };
        let ev = LedgerMeterEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "idem-http-1".into(),
            "dd".repeat(32),
            "PASS".into(),
        );
        let payload = arkhe_platform::build_stripe_usage_payload(&cfg, "cus_acme", &ev).unwrap();

        let first = client.send_meter_event(&payload).await.unwrap_err();
        assert!(first.retryable);
        assert_eq!(first.status_code, Some(429));

        let second = client.send_meter_event(&payload).await.unwrap();
        assert_eq!(second, "acme:idem-http-1");
    }

    #[test]
    fn strict_stripe_price_id_validation_rejects_placeholders_and_invalid_prefixes() {
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "   ").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "price_").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "prod_12345").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "price_arkhe_starter").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_PRO", "price_arkhe_pro").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_ENTERPRISE", "price_arkhe_enterprise").is_err());
        assert!(validate_stripe_price_id("ARKHE_STRIPE_PRICE_PRO", "price_placeholder").is_err());
        assert_eq!(
            validate_stripe_price_id("ARKHE_STRIPE_PRICE_STARTER", "price_1Q2w3e4r5t6y7u8i").unwrap(),
            "price_1Q2w3e4r5t6y7u8i"
        );
    }

    #[tokio::test]
    async fn stripe_data_object_webhooks_broadcast_entitlement_updates_to_all_pods() {
        use arkhe_platform::{EntitlementCache, EntitlementDecision, InMemoryBroker};
        use futures_util::StreamExt;

        let broker = Arc::new(InMemoryBroker::new());
        let mock_stripe = Arc::new(MockStripeClient::default());
        let mut state = test_state([0x51u8; 32], [0x52u8; 32], mock_stripe);
        state.broker = Some(broker.clone());
        let webhook_secret = state.stripe_config.webhook_secret.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        // Two independent verification pod subscribers.
        let mut pod1 = broker.subscribe_entitlement_updates("pod-1").await.unwrap();
        let mut pod2 = broker.subscribe_entitlement_updates("pod-2").await.unwrap();
        let cache1 = EntitlementCache::new();
        let cache2 = EntitlementCache::new();

        let now = now_unix();

        // 1. Real Stripe checkout.session.completed data.object webhook -> active.
        let chk_body = serde_json::to_vec(&json!({
            "id": "evt_do_chk_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_live_100",
                    "customer": "cus_do_acme",
                    "subscription": "sub_do_acme",
                    "client_reference_id": "acme",
                    "status": "complete",
                    "metadata": {
                        "tenant_id": "acme",
                        "plan_tier": "pro"
                    }
                }
            }
        }))
        .unwrap();
        let sig1 = sign_stripe_webhook_payload(&webhook_secret, now, &chk_body);
        let (s1, t1) = raw_http(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sig1)],
            &chk_body,
        )
        .await;
        assert_eq!(s1, 200, "{t1}");

        let msg1_p1 = pod1.next().await.unwrap();
        let msg1_p2 = pod2.next().await.unwrap();
        cache1.apply_update(&msg1_p1.payload);
        cache2.apply_update(&msg1_p2.payload);
        assert_eq!(
            cache1.check("acme"),
            EntitlementDecision::Allowed {
                plan_tier: "pro".into(),
                status: "active".into()
            }
        );
        assert_eq!(
            cache2.check("acme"),
            EntitlementDecision::Allowed {
                plan_tier: "pro".into(),
                status: "active".into()
            }
        );

        // 2. Real Stripe customer.subscription.deleted data.object webhook -> canceled.
        let del_body = serde_json::to_vec(&json!({
            "id": "evt_do_sub_del_1",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_do_acme",
                    "customer": "cus_do_acme"
                }
            }
        }))
        .unwrap();
        let sig2 = sign_stripe_webhook_payload(&webhook_secret, now, &del_body);
        let (s2, t2) = raw_http(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sig2)],
            &del_body,
        )
        .await;
        assert_eq!(s2, 200, "{t2}");

        let msg2_p1 = pod1.next().await.unwrap();
        let msg2_p2 = pod2.next().await.unwrap();
        cache1.apply_update(&msg2_p1.payload);
        cache2.apply_update(&msg2_p2.payload);
        assert_eq!(
            cache1.check("acme"),
            EntitlementDecision::Denied {
                status: "canceled".into()
            }
        );
        assert_eq!(
            cache2.check("acme"),
            EntitlementDecision::Denied {
                status: "canceled".into()
            }
        );
    }

    #[tokio::test]
    async fn meter_consumer_survives_crash_redelivery_and_flushes_idempotently_to_stripe() {
        use arkhe_platform::{InMemoryBroker, MeterUsageEvent, DEFAULT_METER_CONSUMER_GROUP};
        use futures_util::StreamExt;

        let broker = Arc::new(InMemoryBroker::new());
        let mock_stripe = Arc::new(MockStripeClient::default());
        let ledger = Arc::new(BillingLedger::new());
        ledger
            .upsert_account(arkhe_platform::TenantBillingAccount {
                tenant_id: "acme".into(),
                stripe_customer_id: "cus_acme_consumer".into(),
                stripe_subscription_id: Some("sub_acme_consumer".into()),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: chrono::Utc::now(),
            })
            .unwrap();

        let ev = MeterUsageEvent::new_now(
            "acme".into(),
            "acme-prod".into(),
            "idem-broker-e2e-1".into(),
            "ee".repeat(32),
            "PASS".into(),
        );
        broker.publish_meter_event(&ev).await.unwrap();

        // Simulate consumer pod 1 crashing before acking.
        {
            let mut s1 = broker
                .subscribe_meter_events(DEFAULT_METER_CONSUMER_GROUP)
                .await
                .unwrap();
            let _unacked = s1.next().await.unwrap();
        }
        assert_eq!(broker.unacked_meter_count(DEFAULT_METER_CONSUMER_GROUP), 1);

        // Consumer pod 2 restarts, processes redelivered message, and flushes to Stripe.
        let cfg = StripeBillingConfig {
            stripe_account_id: "acct_test".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        };
        let metrics = Arc::new(BillingMetrics::default());
        let worker = MeterSyncWorker::new(None, ledger.clone(), cfg, mock_stripe.clone(), metrics.clone());
        let consumer = MeterEventConsumer::new(
            broker.clone(),
            None,
            ledger.clone(),
            worker.clone(),
            metrics.clone(),
        );

        let mut s2 = broker
            .subscribe_meter_events(DEFAULT_METER_CONSUMER_GROUP)
            .await
            .unwrap();
        let redelivered = s2.next().await.unwrap();
        assert!(consumer.process_message(redelivered).await.unwrap());
        assert_eq!(broker.unacked_meter_count(DEFAULT_METER_CONSUMER_GROUP), 0);

        let report1 = worker.flush_once().await;
        assert_eq!(report1.flushed, 1);
        assert_eq!(report1.failed, 0);

        // Second flush pass sends zero duplicate charges to Stripe.
        let report2 = worker.flush_once().await;
        assert_eq!(report2.flushed, 0);
        assert_eq!(mock_stripe.meter_calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn usage_and_invoices_endpoints_enforce_cycle_window_pagination_and_tenant_isolation() {
        let idp_seed = [0x51u8; 32];
        let kms_seed = [0x52u8; 32];
        let mock_stripe = Arc::new(MockStripeClient::default());
        let state = test_state(idp_seed, kms_seed, mock_stripe);

        // Seed acme Pro account, meter events across two cycles, and two settled invoices.
        state
            .ledger
            .upsert_account(arkhe_platform::TenantBillingAccount {
                tenant_id: "acme".into(),
                stripe_customer_id: "cus_acme_usage".into(),
                stripe_subscription_id: Some("sub_acme_usage".into()),
                plan_tier: "pro".into(),
                status: "active".into(),
                updated_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            })
            .unwrap();

        let dec_02 = Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap();
        let dec_05 = Utc.with_ymd_and_hms(2026, 12, 5, 14, 30, 0).unwrap();
        let nov_18 = Utc.with_ymd_and_hms(2026, 11, 18, 9, 0, 0).unwrap();

        for (idx, ts) in [dec_02, dec_02, dec_05, nov_18].into_iter().enumerate() {
            state
                .ledger
                .record_event(LedgerMeterEvent {
                    tenant_id: "acme".into(),
                    seat: "acme-prod".into(),
                    idempotency_key: format!("idem-u-{idx}"),
                    receipt_id: format!("{:064x}", idx + 1),
                    overall: "PASS".into(),
                    units: 1,
                    recorded_at: ts,
                    stripe_usage_record_id: None,
                })
                .unwrap();
        }
        // Record an event for beta so we can verify cross-tenant isolation.
        state
            .ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "beta".into(),
                seat: "beta-prod".into(),
                idempotency_key: "idem-beta-1".into(),
                receipt_id: "cc".repeat(32),
                overall: "PASS".into(),
                units: 1,
                recorded_at: dec_02,
                stripe_usage_record_id: None,
            })
            .unwrap();

        // Settle two invoices for acme via webhook ledger API (total_minor = 4 units * 25 = 100).
        let inv_nov_ts = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
        let inv_dec_ts = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        for (ev_id, inv_id, paid_at) in [
            ("evt_inv_1", "in_acme_nov", inv_nov_ts),
            ("evt_inv_2", "in_acme_dec", inv_dec_ts),
        ] {
            state
                .ledger
                .apply_webhook(
                    &arkhe_platform::StripeWebhookEvent {
                        id: ev_id.into(),
                        event_type: "invoice.paid".into(),
                        data: arkhe_platform::StripeWebhookInvoiceData {
                            stripe_invoice_id: inv_id.into(),
                            stripe_customer_id: "cus_acme_usage".into(),
                            stripe_payment_intent_id: Some(format!("pi_{inv_id}")),
                            tenant_id: "acme".into(),
                            currency: "USD".into(),
                            amount_paid_minor: 100,
                            paid_at: Some(paid_at),
                            ..Default::default()
                        },
                    },
                    &state.stripe_config,
                )
                .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        let now = now_unix();
        let make_jwt = |tenant: &str| {
            format!(
                "Bearer {}",
                sign_oidc_jwt(
                    "idp-1",
                    &OidcClaims {
                        iss: "https://idp.arkhe.cloud".into(),
                        aud: "arkhe-billing-api".into(),
                        sub: format!("user-{tenant}"),
                        jti: format!("jti-{tenant}-usage"),
                        iat: now - 10,
                        nbf: Some(now - 10),
                        exp: now + 600,
                        tenant: tenant.into(),
                        seat: format!("{tenant}-prod"),
                        roles: vec!["billing_admin".into()],
                    },
                    idp_seed
                )
                .unwrap()
            )
        };
        let jwt_acme = make_jwt("acme");
        let jwt_beta = make_jwt("beta");

        let parse_json = |raw: &str| -> Value {
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or(raw);
            serde_json::from_str(body).unwrap()
        };

        // 1. Cycle-windowed daily usage for December 2026 returns 3 units (2 on Dec 2, 1 on Dec 5).
        let (st, raw) = raw_http(
            addr,
            "GET",
            "/v1/billing/usage?from=2026-12-01&to=2026-12-31&granularity=day",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st, 200, "{raw}");
        let body = parse_json(&raw);
        assert_eq!(body["schema"], "arkhe-billing-usage/v1");
        assert_eq!(body["tenant_id"], "acme");
        assert_eq!(body["plan_tier"], "pro");
        assert_eq!(body["total_units"], 3);
        assert_eq!(body["included_units"], 100_000);
        assert_eq!(body["monthly_base_minor"], 29_900);
        assert_eq!(body["estimated_cost_minor"], 29_900);
        assert_eq!(body["buckets"].as_array().unwrap().len(), 2);
        assert_eq!(body["buckets"][0]["bucket"], "2026-12-02");
        assert_eq!(body["buckets"][0]["units"], 2);
        assert_eq!(body["buckets"][1]["bucket"], "2026-12-05");
        assert_eq!(body["buckets"][1]["units"], 1);

        // 2. Monthly granularity across Nov-Dec returns 2 monthly buckets.
        let (st_m, raw_m) = raw_http(
            addr,
            "GET",
            "/v1/billing/usage?from=2026-11-01&to=2026-12-31&granularity=month",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st_m, 200, "{raw_m}");
        let body_m = parse_json(&raw_m);
        assert_eq!(body_m["total_units"], 4);
        assert_eq!(body_m["buckets"][0]["bucket"], "2026-11");
        assert_eq!(body_m["buckets"][0]["units"], 1);
        assert_eq!(body_m["buckets"][1]["bucket"], "2026-12");
        assert_eq!(body_m["buckets"][1]["units"], 3);

        // 3. Invalid granularity or inverted range returns 400.
        let (st_bad_g, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/usage?granularity=hour",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st_bad_g, 400);

        let (st_bad_range, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/usage?from=2026-12-20&to=2026-12-10",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st_bad_range, 400);

        // 4. Cross-tenant X-Arkhe-Tenant header is rejected with 403 on both endpoints.
        let (st_spoof_u, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/usage",
            &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
            b"",
        )
        .await;
        assert_eq!(st_spoof_u, 403);

        let (st_spoof_i, _) = raw_http(
            addr,
            "GET",
            "/v1/billing/invoices",
            &[("Authorization", &jwt_beta), ("X-Arkhe-Tenant", "acme")],
            b"",
        )
        .await;
        assert_eq!(st_spoof_i, 403);

        // 5. Paginated invoices for acme return newest first, and beta sees empty list.
        let (st_inv1, raw_inv1) = raw_http(
            addr,
            "GET",
            "/v1/billing/invoices?limit=1",
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st_inv1, 200, "{raw_inv1}");
        let inv1 = parse_json(&raw_inv1);
        assert_eq!(inv1["schema"], "arkhe-billing-invoices/v1");
        assert_eq!(inv1["invoices"].as_array().unwrap().len(), 1);
        assert_eq!(inv1["invoices"][0]["stripe_invoice_id"], "in_acme_dec");
        assert_eq!(inv1["has_more"], true);
        let cursor = inv1["next_cursor"].as_str().unwrap();

        let (st_inv2, raw_inv2) = raw_http(
            addr,
            "GET",
            &format!("/v1/billing/invoices?limit=1&cursor={cursor}"),
            &[("Authorization", &jwt_acme)],
            b"",
        )
        .await;
        assert_eq!(st_inv2, 200, "{raw_inv2}");
        let inv2 = parse_json(&raw_inv2);
        assert_eq!(inv2["invoices"].as_array().unwrap().len(), 1);
        assert_eq!(inv2["invoices"][0]["stripe_invoice_id"], "in_acme_nov");
        assert_eq!(inv2["has_more"], false);
        assert!(inv2["next_cursor"].is_null());

        let (st_inv_beta, raw_inv_beta) = raw_http(
            addr,
            "GET",
            "/v1/billing/invoices",
            &[("Authorization", &jwt_beta)],
            b"",
        )
        .await;
        assert_eq!(st_inv_beta, 200, "{raw_inv_beta}");
        let inv_beta = parse_json(&raw_inv_beta);
        assert_eq!(inv_beta["invoices"].as_array().unwrap().len(), 0);
    }
}
