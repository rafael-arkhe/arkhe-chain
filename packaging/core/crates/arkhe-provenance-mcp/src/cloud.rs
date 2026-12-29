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
use sqlx::postgres::PgListener;
use sqlx::Row;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::Instrument;

use crate::AppState;

/// Tamanho máximo aceito para o arquivo de semente de assinatura Ed25519 do operador (4 KiB).
pub const MAX_SIGNING_SEED_BYTES: usize = 4 * 1024;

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
        use std::io::Read;

        let meta = std::fs::symlink_metadata(path).map_err(|err| {
            anyhow::anyhow!(
                "FAIL_CLOSED: falha ao inspecionar metadados da semente de assinatura '{}': {err}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "FAIL_CLOSED: arquivo de semente de assinatura '{}' não pode ser symlink",
                path.display()
            );
        }
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "FAIL_CLOSED: caminho de semente de assinatura '{}' deve ser arquivo regular",
                path.display()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "FAIL_CLOSED: permissões inseguras ({mode:04o}) em '{}'; exigido modo restrito ao proprietário (mode & 0o077 == 0)",
                    path.display()
                );
            }
        }
        let file = std::fs::File::open(path)?;
        let max_read = (MAX_SIGNING_SEED_BYTES as u64).saturating_add(1);
        let mut raw = Vec::new();
        file.take(max_read).read_to_end(&mut raw)?;
        if raw.len() > MAX_SIGNING_SEED_BYTES {
            anyhow::bail!(
                "FAIL_CLOSED: arquivo de semente de assinatura '{}' excede o limite de {} bytes",
                path.display(),
                MAX_SIGNING_SEED_BYTES
            );
        }
        let content = String::from_utf8(raw).map_err(|err| {
            anyhow::anyhow!(
                "FAIL_CLOSED: arquivo de semente de assinatura '{}' contém UTF-8 inválido: {err}",
                path.display()
            )
        })?;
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
    pub stripe_meter_id: Option<String>,
    pub summary_cache: Arc<crate::billing_api::StripeSummaryCache>,
    pub quota_alerts: Arc<crate::meter_worker::QuotaAlertStore>,
    /// Optional HTTP email relay endpoint (`ARKHE_ALERT_EMAIL_RELAY_URL`) enabling `channel = "email"`.
    pub alert_email_relay_url: Option<String>,
    pub billing_ledger: Option<Arc<arkhe_platform::BillingLedger>>,
    /// Configuração opcional de boot para pricing, coortes/grandfathering, grants e feature flags validada fail-closed (`M-S19`–`M-S21`).
    pub pricing_boot_config: Option<arkhe_platform::PricingBootConfig>,
    /// When `true`, `/v1/verify` enforces `tenant_billing_accounts.status` (`active` or `trialing`)
    /// even when Stripe keys are not mounted locally (e.g., via `ARKHE_ENFORCE_BILLING_STATUS`).
    pub enforce_billing_status: bool,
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
    pub quota_alerts_triggered: AtomicU64,
    pub quota_alerts_failed: AtomicU64,
    pub webhook_accepted: AtomicU64,
    pub webhook_rejected: AtomicU64,
    pub pg_obs_recorded: AtomicU64,
    pub pg_obs_unavailable: AtomicU64,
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
        let qa_trig = self.quota_alerts_triggered.load(Ordering::Relaxed);
        let qa_fail = self.quota_alerts_failed.load(Ordering::Relaxed);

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
             # HELP arkhe_billing_quota_alerts_triggered_total Idempotent tenant quota threshold alerts triggered.\n\
             # TYPE arkhe_billing_quota_alerts_triggered_total counter\n\
             arkhe_billing_quota_alerts_triggered_total {qa_trig}\n\
             # HELP arkhe_billing_quota_alerts_failed_total Tenant quota alert notifications that failed delivery.\n\
             # TYPE arkhe_billing_quota_alerts_failed_total counter\n\
             arkhe_billing_quota_alerts_failed_total {qa_fail}\n\
             # HELP arkhe_stripe_webhooks_total Stripe billing webhook deliveries.\n\
             # TYPE arkhe_stripe_webhooks_total counter\n\
             arkhe_stripe_webhooks_total{{status=\"accepted\"}} {wh_ok}\n\
             arkhe_stripe_webhooks_total{{status=\"rejected\"}} {wh_rej}\n\
             # HELP arkhe_postgres_observations_total PostgreSQL observation writes.\n\
             # TYPE arkhe_postgres_observations_total counter\n\
             arkhe_postgres_observations_total{{status=\"recorded\"}} {pg_ok}\n\
             arkhe_postgres_observations_total{{status=\"unavailable\"}} {pg_err}\n"
        )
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

/// Extract an incoming W3C `traceparent` header or generate a valid new one via OpenTelemetry `TraceContextPropagator`.
pub fn resolve_traceparent(headers: &HeaderMap) -> String {
    arkhe_platform::telemetry::http::resolve_traceparent(headers)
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
    let domain_metrics = state.cloud.metrics.render_prometheus();
    let http_metrics = arkhe_observability::render_metrics();
    let body = format!("{domain_metrics}{http_metrics}");
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static(arkhe_observability::PROMETHEUS_CONTENT_TYPE),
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
    scoped_caller: crate::ScopedCaller<crate::AuthenticatedAny>,
    headers: HeaderMap,
    crate::http_error::StrictJson(req): crate::http_error::StrictJson<MintTokenRequest>,
) -> axum::response::Response {
    let locale = crate::http_error::resolve_locale(&headers);
    let traceparent = resolve_traceparent(&headers);
    let caller = &scoped_caller.caller;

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

    if seat != caller.seat && !caller.is_operator() {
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
    if !caller.allows_scopes(&scopes) {
        let msg = match locale {
            arkhe_l10n::Locale::EnUs => "Caller credential does not hold all requested scopes.",
            arkhe_l10n::Locale::PtBr | arkhe_l10n::Locale::PtPt => {
                "A credencial do chamador não possui todos os escopos solicitados."
            }
        };
        return crate::http_error::HttpApiError::with_message(
            StatusCode::FORBIDDEN,
            locale,
            "INSUFFICIENT_SCOPE",
            msg,
        )
        .with_header("traceparent", &traceparent)
        .into_response();
    }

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

const MAX_TENANT_REVOCATION_TTL_SECONDS: i64 = 30 * 86_400;

/// Canal PostgreSQL `LISTEN/NOTIFY` usado para propagar revogações de tokens entre réplicas.
pub const TOKEN_REVOCATION_CHANNEL: &str = "arkhe_token_revocation";

/// Intervalo padrão de limpeza periódica de entradas expiradas em [`arkhe_platform::RevocationList`].
pub const DEFAULT_REVOCATION_PRUNE_INTERVAL: Duration = Duration::from_secs(300);

const REVOCATION_LISTENER_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Backend PostgreSQL para [`arkhe_platform::RevocationSyncBackend`]:
/// persiste revogações em `revoked_tokens` sob `FORCE ROW LEVEL SECURITY`
/// (`SELECT set_config('app.tenant_id', $1, true)`), emite `NOTIFY arkhe_token_revocation`
/// na mesma transação e hidrata revogações ativas via `arkhe_list_active_revoked_tokens()`.
#[derive(Clone, Debug)]
pub struct PgRevocationBackend {
    pool: sqlx::PgPool,
}

impl PgRevocationBackend {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

impl arkhe_platform::RevocationSyncBackend for PgRevocationBackend {
    fn load_active_revocations(
        &self,
    ) -> arkhe_platform::RevocationBoxFuture<'_, anyhow::Result<Vec<arkhe_platform::RevocationEntry>>>
    {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT tenant_id, token_id, expires_at_unix, is_global \
                 FROM arkhe_list_active_revoked_tokens()",
            )
            .fetch_all(&self.pool)
            .await?;

            let mut entries = Vec::with_capacity(rows.len());
            for row in rows {
                entries.push(arkhe_platform::RevocationEntry {
                    tenant_id: row.try_get::<String, _>("tenant_id")?,
                    token_id: row.try_get::<String, _>("token_id")?,
                    expires_at: row.try_get::<i64, _>("expires_at_unix")?,
                    is_global: row.try_get::<bool, _>("is_global")?,
                });
            }
            Ok(entries)
        })
    }

    fn persist_revocation<'a>(
        &'a self,
        entry: &'a arkhe_platform::RevocationEntry,
    ) -> arkhe_platform::RevocationBoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let payload = serde_json::to_string(entry)?;
            let mut tx = self.pool.begin().await?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(&entry.tenant_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO revoked_tokens (tenant_id, token_id, expires_at, is_global) \
                 VALUES ( \
                     $1, \
                     $2, \
                     CASE WHEN $3 = 0 THEN 'infinity'::timestamptz ELSE to_timestamp($3::double precision) END, \
                     $4 \
                 ) \
                 ON CONFLICT (tenant_id, token_id) DO UPDATE \
                 SET expires_at = GREATEST(revoked_tokens.expires_at, EXCLUDED.expires_at), \
                     is_global = revoked_tokens.is_global OR EXCLUDED.is_global",
            )
            .bind(&entry.tenant_id)
            .bind(&entry.token_id)
            .bind(entry.expires_at)
            .bind(entry.is_global)
            .execute(&mut *tx)
            .await?;
            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(TOKEN_REVOCATION_CHANNEL)
                .bind(&payload)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        })
    }
}

/// Hidrata [`arkhe_platform::RevocationList`] com todas as revogações ativas
/// (não expiradas e permanentes) a partir do PostgreSQL via `arkhe_list_active_revoked_tokens()`.
pub async fn hydrate_revocations_from_db(
    pool: &sqlx::PgPool,
    revocations: &arkhe_platform::RevocationList,
) -> anyhow::Result<usize> {
    use arkhe_platform::RevocationSyncBackend;

    let backend = PgRevocationBackend::new(pool.clone());
    let entries = backend.load_active_revocations().await?;
    revocations.hydrate_entries(entries, current_unix_seconds())
}

/// Aplica imediatamente um payload JSON recebido no canal `arkhe_token_revocation`.
pub fn apply_revocation_notification_payload(
    revocations: &arkhe_platform::RevocationList,
    payload: &str,
) -> anyhow::Result<bool> {
    let entry: arkhe_platform::RevocationEntry = serde_json::from_str(payload)?;
    revocations.apply_entry(&entry, current_unix_seconds())
}

/// Inicia uma tarefa em segundo plano `PgListener` no canal `arkhe_token_revocation`.
///
/// Aplica notificações imediatamente em memória e executa re-hidratação completa
/// a partir do PostgreSQL após qualquer desconexão, erro ou reconexão do listener.
pub fn spawn_revocation_listener(
    pool: sqlx::PgPool,
    revocations: Arc<arkhe_platform::RevocationList>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let connect_res = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = PgListener::connect_with(&pool) => res,
            };
            let mut listener = match connect_res {
                Ok(listener) => listener,
                Err(err) => {
                    tracing::warn!(
                        channel = TOKEN_REVOCATION_CHANNEL,
                        error = %err,
                        "falha ao conectar PgListener de revogação de tokens; tentando reconectar"
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(REVOCATION_LISTENER_RECONNECT_BACKOFF) => continue,
                    }
                }
            };
            if let Err(err) = listener.listen(TOKEN_REVOCATION_CHANNEL).await {
                tracing::warn!(
                    channel = TOKEN_REVOCATION_CHANNEL,
                    error = %err,
                    "falha ao executar LISTEN no canal de revogação de tokens; tentando reconectar"
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(REVOCATION_LISTENER_RECONNECT_BACKOFF) => continue,
                }
            }
            match hydrate_revocations_from_db(&pool, &revocations).await {
                Ok(hydrated) => {
                    tracing::info!(
                        channel = TOKEN_REVOCATION_CHANNEL,
                        hydrated,
                        "listener de revogação de tokens ativo após hidratação"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        channel = TOKEN_REVOCATION_CHANNEL,
                        error = %err,
                        "falha ao re-hidratar revogações após conectar listener; reconectando"
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(REVOCATION_LISTENER_RECONNECT_BACKOFF) => continue,
                    }
                }
            }
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    recv_res = listener.try_recv() => {
                        match recv_res {
                            Ok(Some(notification)) => {
                                match apply_revocation_notification_payload(
                                    &revocations,
                                    notification.payload(),
                                ) {
                                    Ok(applied) => {
                                        tracing::debug!(
                                            channel = TOKEN_REVOCATION_CHANNEL,
                                            applied,
                                            "notificação de revogação de token aplicada"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::warn!(
                                            channel = TOKEN_REVOCATION_CHANNEL,
                                            error = %err,
                                            "payload inválido em NOTIFY de revogação; acionando re-hidratação completa"
                                        );
                                        if let Err(rehydrate_err) =
                                            hydrate_revocations_from_db(&pool, &revocations).await
                                        {
                                            tracing::warn!(
                                                channel = TOKEN_REVOCATION_CHANNEL,
                                                error = %rehydrate_err,
                                                "falha ao re-hidratar revogações após payload inválido"
                                            );
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(None) => {
                                tracing::warn!(
                                    channel = TOKEN_REVOCATION_CHANNEL,
                                    "listener de revogação reconectou após queda; re-hidratando a partir do PostgreSQL"
                                );
                                if let Err(err) =
                                    hydrate_revocations_from_db(&pool, &revocations).await
                                {
                                    tracing::warn!(
                                        channel = TOKEN_REVOCATION_CHANNEL,
                                        error = %err,
                                        "falha ao re-hidratar revogações após reconexão do listener; reiniciando conexão"
                                    );
                                    break;
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    channel = TOKEN_REVOCATION_CHANNEL,
                                    error = %err,
                                    "erro no listener de revogação de tokens; reconectando e re-hidratando"
                                );
                                break;
                            }
                        }
                    }
                }
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(REVOCATION_LISTENER_RECONNECT_BACKOFF) => {}
            }
        }
    })
}

/// Inicia limpeza periódica de entradas expiradas em [`arkhe_platform::RevocationList`]
/// para limitar o crescimento de memória.
pub fn spawn_revocation_pruner(
    revocations: Arc<arkhe_platform::RevocationList>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let tick_interval = if interval.is_zero() {
            Duration::from_secs(1)
        } else {
            interval
        };
        let mut ticker = tokio::time::interval(tick_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let pruned = revocations.prune_expired(current_unix_seconds());
                    if pruned > 0 {
                        tracing::debug!(pruned, "entradas expiradas removidas de RevocationList");
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

/// `POST /v1/auth/revoke`: revoke a token `jti` or `nonce` scoped to the
/// caller's tenant (or globally when invoked by a verified operator).
pub async fn revoke_token_http(
    State(state): State<AppState>,
    scoped_caller: Result<crate::ScopedCaller<crate::KeysManage>, crate::http_error::HttpApiError>,
    crate::http_error::StrictJson(req): crate::http_error::StrictJson<RevokeRequest>,
) -> axum::response::Response {
    let Some(revocations) = &state.cloud.revocations else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "o armazenamento de revogação de tokens não está habilitado"})),
        )
            .into_response();
    };
    let scoped_caller = match scoped_caller {
        Ok(caller) => caller,
        Err(err) => return err.into_response(),
    };

    let is_operator = scoped_caller.is_operator();
    let tenant_id = scoped_caller.tenant_id();

    if req.token_id.is_empty()
        || req.token_id.len() > 128
        || !req.token_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "code": "INVALID_TOKEN_ID",
                "error": "identificador de token inválido para revogação"
            })),
        )
            .into_response();
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let effective_expires_at = if is_operator {
        if req.expires_at < 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "code": "INVALID_EXPIRES_AT",
                    "error": "o campo expires_at não pode ser negativo"
                })),
            )
                .into_response();
        }
        req.expires_at
    } else {
        if req.expires_at <= 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "code": "INVALID_EXPIRES_AT",
                    "error": "o campo expires_at deve ser um timestamp Unix positivo"
                })),
            )
                .into_response();
        }
        req.expires_at
            .min(now_unix.saturating_add(MAX_TENANT_REVOCATION_TTL_SECONDS))
    };

    if let Some(pool) = &state.pool {
        use arkhe_platform::RevocationSyncBackend;

        let backend = PgRevocationBackend::new(pool.clone());
        let entry = arkhe_platform::RevocationEntry {
            tenant_id: tenant_id.clone(),
            token_id: req.token_id.clone(),
            expires_at: effective_expires_at,
            is_global: is_operator,
        };
        if let Err(err) = backend.persist_revocation(&entry).await {
            tracing::warn!(
                token_id = %req.token_id,
                tenant_id = %tenant_id,
                is_global = is_operator,
                error = %err,
                "failed to persist revoked token to PostgreSQL revoked_tokens table"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "REVOCATION_PERSISTENCE_ERROR",
                    "error": "falha ao persistir a revogação de token no banco de dados"
                })),
            )
                .into_response();
        }
    }

    let revoke_result = if is_operator {
        revocations.revoke(&req.token_id, effective_expires_at)
    } else {
        revocations.revoke_for_tenant(&tenant_id, &req.token_id, effective_expires_at)
    };
    if let Err(err) = revoke_result {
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
/// `tenant_billing_accounts` in bounded `SECURITY DEFINER` batches
/// (`arkhe_batch_get_tenant_entitlements`) for the given tenant IDs.
pub async fn hydrate_entitlement_cache_from_db(
    pool: &sqlx::PgPool,
    cache: &arkhe_platform::EntitlementCache,
    tenant_ids: &[String],
) -> usize {
    if tenant_ids.is_empty() {
        return 0;
    }
    match crate::billing_api::pg_batch_get_tenant_entitlements(pool, tenant_ids).await {
        Ok(entitlements) => {
            let updated = entitlements.len();
            if updated > 0 {
                cache.hydrate(entitlements);
            }
            updated
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                tenant_count = tenant_ids.len(),
                "failed to batch-hydrate entitlement cache from PostgreSQL"
            );
            0
        }
    }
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

/// `GET /v1/billing/portal`: return the configured static Stripe Customer Portal URL
/// to authenticated callers.
pub async fn billing_portal_http(
    State(state): State<AppState>,
    caller: crate::ScopedCaller<crate::BillingRead>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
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
    let raw_json: serde_json::Value =
        match arkhe_verify_core::parse_json_value_no_duplicate_keys(&body) {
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
    let mut event = match arkhe_platform::StripeBillingWebhookEvent::parse(&raw_json) {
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
    let resolved_tenant = match event.tenant_id() {
        Some(tid) => Some(tid.to_string()),
        None => {
            let cus = event.stripe_customer_id();
            match ledger.tenant_for_customer(cus) {
                Ok(Some(tid)) => Some(tid),
                Ok(None) => {
                    if let Some(pool) = &state.pool {
                        match crate::billing_api::pg_resolve_tenant_by_stripe_customer(pool, cus)
                            .await
                        {
                            Ok(tid) => tid,
                            Err(err) => {
                                state
                                    .cloud
                                    .metrics
                                    .webhook_rejected
                                    .fetch_add(1, Ordering::Relaxed);
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    Json(json!({"error": format!("failed to resolve stripe customer: {err}")})),
                                )
                                    .into_response();
                            }
                        }
                    } else {
                        None
                    }
                }
                Err(err) => {
                    state
                        .cloud
                        .metrics
                        .webhook_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "code": "BILLING_LEDGER_UNAVAILABLE",
                            "error": format!("billing ledger unavailable: {err}")
                        })),
                    )
                        .into_response();
                }
            }
        }
    };
    if let Some(tid) = resolved_tenant {
        event = event.with_resolved_tenant(tid.clone());
        match ledger.get_account(&tid) {
            Ok(None) => {
                if let Some(pool) = &state.pool {
                    if let Ok(Some(acc)) =
                        crate::billing_api::pg_get_billing_account(pool, &tid).await
                    {
                        let _ = ledger.upsert_account(acc);
                    }
                }
            }
            Ok(Some(_)) => {}
            Err(err) => {
                state
                    .cloud
                    .metrics
                    .webhook_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "code": "BILLING_LEDGER_UNAVAILABLE",
                        "error": format!("billing ledger unavailable: {err}")
                    })),
                )
                    .into_response();
            }
        }
    }
    match ledger.apply_billing_webhook(&event, cfg) {
        Ok(arkhe_platform::WebhookApplyOutcome::Invoice(invoice)) => {
            let updated_account = match ledger.get_account(&invoice.tenant_id) {
                Ok(acc) => acc,
                Err(err) => {
                    state
                        .cloud
                        .metrics
                        .webhook_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({
                            "code": "BILLING_LEDGER_UNAVAILABLE",
                            "error": format!("billing ledger unavailable: {err}")
                        })),
                    )
                        .into_response();
                }
            };
            if let Some(pool) = &state.pool {
                match crate::billing_api::pg_record_webhook_atomically(
                    pool,
                    &event.id,
                    &invoice.tenant_id,
                    &event.event_type,
                    &payload_sha256,
                    updated_account.as_ref(),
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
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"error": msg})),
                        )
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
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"error": msg})),
                        )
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
            let entitlement_ev =
                arkhe_platform::EntitlementUpdateEvent::from_account(event.id.clone(), &account);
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
            if err.to_string().contains("poisoned") {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "code": "BILLING_LEDGER_UNAVAILABLE",
                        "error": format!("billing ledger unavailable: {err}")
                    })),
                )
                    .into_response();
            }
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
