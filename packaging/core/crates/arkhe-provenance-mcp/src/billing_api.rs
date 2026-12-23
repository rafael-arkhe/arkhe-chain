//! Self-serve Stripe Checkout, Customer Portal, and commercial plan catalog API
//! with PostgreSQL `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.tenant_id`) persistence.

use arkhe_platform::{
    commercial_plans, default_plan_catalog, is_valid_plan_tier, CommercialPlan, LedgerMeterEvent,
    MeterOutcome, SettledInvoice, StripeCheckoutConfig, StripeUsagePayload, TenantBillingAccount,
    BILLING_ACCOUNT_SCHEMA,
};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::meter_worker::{current_cycle_window, QuotaAlertRule};
use crate::{AppState, BillingManage, BillingRead, ScopedCaller};

/// SQL statement executed at the start of every tenant-scoped billing transaction
/// to satisfy `FORCE ROW LEVEL SECURITY` (`arkhe_assert_tenant()`) in `001_cloud_billing_rls.sql`.
/// `set_config('app.tenant_id', $1, true)` is the parameterized equivalent of `SET LOCAL app.tenant_id`.
pub const SQL_SET_LOCAL_TENANT: &str = "SELECT set_config('app.tenant_id', $1, true)";

pub const SQL_SELECT_BILLING_ACCOUNT: &str = "\
SELECT tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at \
FROM tenant_billing_accounts \
WHERE tenant_id = $1";

pub const SQL_UPSERT_BILLING_ACCOUNT: &str = "\
INSERT INTO tenant_billing_accounts \
  (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at) \
VALUES ($1, $2, $3, $4, $5, clock_timestamp()) \
ON CONFLICT (tenant_id) DO UPDATE SET \
  stripe_customer_id = EXCLUDED.stripe_customer_id, \
  stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, tenant_billing_accounts.stripe_subscription_id), \
  plan_tier = EXCLUDED.plan_tier, \
  status = EXCLUDED.status, \
  updated_at = clock_timestamp() \
RETURNING tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at";

pub const SQL_INSERT_WEBHOOK_EVENT: &str = "\
INSERT INTO stripe_webhook_events (stripe_event_id, tenant_id, event_type, payload_sha256) \
VALUES ($1, $2, $3, $4) \
ON CONFLICT (stripe_event_id) DO NOTHING \
RETURNING stripe_event_id";

pub const SQL_UPSERT_BILLING_ACCOUNT_STRICT: &str = "\
INSERT INTO tenant_billing_accounts \
  (tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at) \
VALUES ($1, $2, $3, $4, $5, $6) \
ON CONFLICT (tenant_id) DO UPDATE SET \
  stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, tenant_billing_accounts.stripe_subscription_id), \
  plan_tier = EXCLUDED.plan_tier, \
  status = EXCLUDED.status, \
  updated_at = EXCLUDED.updated_at \
WHERE tenant_billing_accounts.stripe_customer_id = EXCLUDED.stripe_customer_id";

pub const SQL_UPSERT_STRIPE_INVOICE: &str = "\
INSERT INTO stripe_invoices ( \
  stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id, \
  status, collects_payment, currency, total_minor, settled_at, \
  hosted_invoice_url, invoice_pdf_url, updated_at \
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, clock_timestamp()) \
ON CONFLICT (stripe_invoice_id) DO UPDATE SET \
  stripe_payment_intent_id = COALESCE(EXCLUDED.stripe_payment_intent_id, stripe_invoices.stripe_payment_intent_id), \
  status = EXCLUDED.status, \
  total_minor = EXCLUDED.total_minor, \
  settled_at = COALESCE(EXCLUDED.settled_at, stripe_invoices.settled_at), \
  hosted_invoice_url = COALESCE(EXCLUDED.hosted_invoice_url, stripe_invoices.hosted_invoice_url), \
  invoice_pdf_url = COALESCE(EXCLUDED.invoice_pdf_url, stripe_invoices.invoice_pdf_url), \
  updated_at = clock_timestamp()";

pub const SQL_INSERT_METER_EVENT: &str = "\
INSERT INTO billing_meter_events \
  (tenant_id, seat, idempotency_key, receipt_id, overall, units, recorded_at) \
VALUES ($1, $2, $3, $4, $5, $6, $7) \
ON CONFLICT (tenant_id, idempotency_key) DO NOTHING \
RETURNING id";

pub const SQL_SELECT_METER_EVENT_BY_KEY: &str = "\
SELECT seat, receipt_id \
FROM billing_meter_events \
WHERE tenant_id = $1 AND idempotency_key = $2";

pub const SQL_DISCOVER_UNSENT_METER_TENANTS: &str = "\
SELECT tenant_id, stripe_customer_id \
FROM arkhe_discover_unsent_meter_tenants($1)";

pub const SQL_CLAIM_UNSENT_METER_TENANTS: &str = "\
SELECT tenant_id, stripe_customer_id, claim_expires_at \
FROM arkhe_claim_unsent_meter_tenants($1, $2, $3)";

pub const SQL_RELEASE_METER_TENANT_LEASE: &str = "\
SELECT arkhe_release_meter_tenant_lease($1, $2)";

/// Maximum number of tenant IDs passed to a single PostgreSQL batch helper call.
pub const BATCH_TENANT_CHUNK_SIZE: usize = 250;

pub const SQL_BATCH_GET_TENANT_ENTITLEMENTS: &str = "\
SELECT tenant_id, plan_tier, status, updated_at \
FROM arkhe_batch_get_tenant_entitlements($1)";

pub const SQL_BATCH_EVAL_QUOTA_ALERTS: &str = "\
SELECT tenant_id, threshold_percent, channel, destination, \
       last_triggered_cycle, last_triggered_at, plan_tier, current_units \
FROM arkhe_batch_eval_quota_alerts($1, $2, $3)";

pub const SQL_LIST_QUOTA_ALERT_TENANTS: &str = "\
SELECT tenant_id \
FROM arkhe_list_quota_alert_tenants($1)";

pub const SQL_SELECT_UNSENT_METER_EVENTS: &str = "\
SELECT tenant_id, seat, idempotency_key, receipt_id, overall, units, recorded_at, stripe_usage_record_id \
FROM billing_meter_events \
WHERE tenant_id = $1 AND stripe_usage_record_id IS NULL \
ORDER BY id ASC \
LIMIT $2";

pub const SQL_MARK_METER_EVENT_SYNCED: &str = "\
UPDATE billing_meter_events \
SET stripe_usage_record_id = $1 \
WHERE tenant_id = $2 AND idempotency_key = $3 AND stripe_usage_record_id IS NULL";

pub const SQL_MARK_METER_EVENTS_SYNCED_BATCH: &str = "\
UPDATE billing_meter_events AS bme \
SET stripe_usage_record_id = v.stripe_usage_record_id \
FROM UNNEST($2::text[], $3::text[]) AS v(idempotency_key, stripe_usage_record_id) \
WHERE bme.tenant_id = $1 \
  AND bme.idempotency_key = v.idempotency_key \
  AND bme.stripe_usage_record_id IS NULL";

pub const SQL_SELECT_USAGE_BUCKETS_DAY: &str = "\
SELECT to_char(date_trunc('day', recorded_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS bucket, \
       COALESCE(SUM(units), 0)::bigint AS total \
FROM billing_meter_events \
WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3 \
GROUP BY 1 \
ORDER BY 1 ASC";

pub const SQL_SELECT_USAGE_BUCKETS_MONTH: &str = "\
SELECT to_char(date_trunc('month', recorded_at AT TIME ZONE 'UTC'), 'YYYY-MM') AS bucket, \
       COALESCE(SUM(units), 0)::bigint AS total \
FROM billing_meter_events \
WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3 \
GROUP BY 1 \
ORDER BY 1 ASC";

pub const SQL_SELECT_INVOICES_FIRST_PAGE: &str = "\
SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id, \
       status, collects_payment, currency, total_minor, settled_at, updated_at, \
       hosted_invoice_url, invoice_pdf_url \
FROM stripe_invoices \
WHERE tenant_id = $1 \
ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC \
LIMIT $2";

pub const SQL_SELECT_INVOICES_NEXT_PAGE: &str = "\
SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id, \
       status, collects_payment, currency, total_minor, settled_at, updated_at, \
       hosted_invoice_url, invoice_pdf_url \
FROM stripe_invoices \
WHERE tenant_id = $1 \
  AND (COALESCE(settled_at, updated_at), stripe_invoice_id) < ($2, $3) \
ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC \
LIMIT $4";

/// Aggregated metered usage bucket for a UTC day (`YYYY-MM-DD`) or month (`YYYY-MM`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsageBucket {
    pub bucket: String,
    pub units: u64,
}

/// Invoice row projected from `stripe_invoices` under PostgreSQL RLS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvoiceRecord {
    pub stripe_invoice_id: String,
    pub tenant_id: String,
    pub stripe_customer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_payment_intent_id: Option<String>,
    pub status: String,
    pub collects_payment: bool,
    pub currency: String,
    pub total_minor: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_invoice_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice_pdf_url: Option<String>,
}

/// Request parameters for querying Stripe Billing Meter Event Summaries
/// (`GET /v1/billing/meters/{id}/event_summaries`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeterEventSummaryRequest {
    pub meter_id: String,
    pub stripe_customer_id: String,
    pub start_time: i64,
    pub end_time: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_grouping_window: Option<String>,
}

/// One time-bucketed summary returned by Stripe Billing Meter Event Summaries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeterEventSummaryBucket {
    pub start_time: i64,
    pub end_time: i64,
    pub aggregated_value: u64,
}

/// Aggregated Stripe meter summary response for a tenant billing window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeterEventSummaryResponse {
    pub total_units: u64,
    pub buckets: Vec<MeterEventSummaryBucket>,
    pub fetched_at: i64,
}

/// Invoice metadata fetched from Stripe (`GET /v1/invoices`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeInvoiceRecord {
    pub stripe_invoice_id: String,
    pub stripe_customer_id: String,
    pub status: String,
    pub currency: String,
    pub total_minor: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_invoice_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice_pdf_url: Option<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<i64>,
}

/// Outcome of a cached Stripe meter summary read with stale-while-revalidate fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSummaryResult {
    pub summary: Option<MeterEventSummaryResponse>,
    pub stale: bool,
    pub last_reconciled_at: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
struct SummaryCacheEntry {
    summary: MeterEventSummaryResponse,
    inserted_at: Instant,
}

/// Bounded per-tenant TTL cache for Stripe Meter Event Summaries with
/// stale-while-revalidate fallback on transient or permanent Stripe read failures.
#[derive(Debug)]
pub struct StripeSummaryCache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<String, SummaryCacheEntry>>,
}

impl Default for StripeSummaryCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(60), 1024)
    }
}

impl StripeSummaryCache {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn cache_key(tenant_id: &str, req: &MeterEventSummaryRequest) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            tenant_id,
            req.meter_id,
            req.stripe_customer_id,
            req.start_time,
            req.end_time,
            req.value_grouping_window.as_deref().unwrap_or("")
        )
    }

    /// Query Stripe meter summaries using bounded TTL cache and stale-while-revalidate fallback.
    pub async fn get_or_fetch(
        &self,
        client: &dyn StripeApiClient,
        tenant_id: &str,
        req: &MeterEventSummaryRequest,
        force_refresh: bool,
    ) -> CachedSummaryResult {
        let key = Self::cache_key(tenant_id, req);
        let cached = {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };

        if !force_refresh {
            if let Some(entry) = &cached {
                if entry.inserted_at.elapsed() < self.ttl {
                    return CachedSummaryResult {
                        last_reconciled_at: Some(entry.summary.fetched_at),
                        summary: Some(entry.summary.clone()),
                        stale: false,
                        error: None,
                    };
                }
            }
        }

        match client.get_meter_event_summaries(req).await {
            Ok(fresh) => {
                let fetched_at = fresh.fetched_at;
                let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= self.max_entries && !guard.contains_key(&key) {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.inserted_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
                guard.insert(
                    key,
                    SummaryCacheEntry {
                        summary: fresh.clone(),
                        inserted_at: Instant::now(),
                    },
                );
                CachedSummaryResult {
                    summary: Some(fresh),
                    stale: false,
                    last_reconciled_at: Some(fetched_at),
                    error: None,
                }
            }
            Err(err) => {
                if let Some(entry) = cached {
                    CachedSummaryResult {
                        last_reconciled_at: Some(entry.summary.fetched_at),
                        summary: Some(entry.summary),
                        stale: true,
                        error: Some(err.to_string()),
                    }
                } else {
                    CachedSummaryResult {
                        summary: None,
                        stale: true,
                        last_reconciled_at: None,
                        error: Some(err.to_string()),
                    }
                }
            }
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Error returned by Stripe API calls, distinguishing retryable transient failures
/// (429 rate-limit, 5xx server error, transport timeout) from permanent 4xx errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeApiError {
    pub message: String,
    pub status_code: Option<u16>,
    pub retryable: bool,
}

impl StripeApiError {
    pub fn transient(status_code: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status_code,
            retryable: true,
        }
    }

    pub fn permanent(status_code: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status_code,
            retryable: false,
        }
    }
}

impl std::fmt::Display for StripeApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status_code {
            Some(code) => write!(f, "stripe api error ({code}): {}", self.message),
            None => write!(f, "stripe api error: {}", self.message),
        }
    }
}

impl std::error::Error for StripeApiError {}

/// Created Stripe Customer reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeCustomer {
    pub id: String,
}

/// Parameters for creating a Stripe Checkout Session.
#[derive(Debug, Clone)]
pub struct CreateCheckoutParams {
    pub tenant_id: String,
    pub stripe_customer_id: String,
    pub plan_tier: String,
    pub price_id: String,
    pub success_url: String,
    pub cancel_url: String,
    pub currency: Option<String>,
}

/// Created Stripe Checkout Session reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeCheckoutSession {
    pub id: String,
    pub url: String,
}

/// Created Stripe Billing Portal Session reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripePortalSession {
    pub id: String,
    pub url: String,
}

/// Trait abstracting Stripe REST API calls so unit and integration tests can
/// inject a deterministic mock client without live network calls.
pub trait StripeApiClient: Send + Sync {
    fn create_customer<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>>;

    fn create_checkout_session<'a>(
        &'a self,
        params: CreateCheckoutParams,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>>;

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>>;

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>>;

    fn get_meter_event_summaries<'a>(
        &'a self,
        _req: &'a MeterEventSummaryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<MeterEventSummaryResponse, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async {
            Err(StripeApiError::permanent(
                None,
                "meter event summaries not supported by this stripe client",
            ))
        })
    }

    fn list_customer_invoices<'a>(
        &'a self,
        _stripe_customer_id: &'a str,
        _limit: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StripeInvoiceRecord>, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Live Stripe REST API client over HTTPS (rustls). Never logs secret keys or card data.
pub struct HttpStripeClient {
    http: reqwest::Client,
    read_timeout: Duration,
    api_base_url: String,
    secret_key: String,
}

impl HttpStripeClient {
    pub fn from_config(cfg: &StripeCheckoutConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?;
        Ok(Self {
            http,
            read_timeout: Duration::from_secs(5),
            api_base_url: cfg.api_base_url.trim_end_matches('/').to_string(),
            secret_key: cfg.secret_key.clone(),
        })
    }

    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    async fn get_json(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<serde_json::Value, StripeApiError> {
        let url = format!("{}{}", self.api_base_url, path);
        let req = self
            .http
            .get(&url)
            .timeout(self.read_timeout)
            .bearer_auth(&self.secret_key)
            .query(query);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|err| StripeApiError::transient(None, err.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|err| StripeApiError::transient(Some(status), err.to_string()))?;
        if (200..300).contains(&status) {
            serde_json::from_str::<serde_json::Value>(&text).map_err(|err| {
                StripeApiError::permanent(Some(status), format!("invalid json: {err}"))
            })
        } else if status == 429 || status >= 500 {
            Err(StripeApiError::transient(Some(status), text))
        } else {
            Err(StripeApiError::permanent(Some(status), text))
        }
    }
}

impl StripeApiClient for HttpStripeClient {
    fn create_customer<'a>(
        &'a self,
        tenant_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCustomer>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/customers", self.api_base_url);
            let form = [("metadata[tenant_id]", tenant_id)];
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| anyhow::anyhow!("stripe create_customer request failed: {err}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_customer returned HTTP {status}");
            }
            let body: serde_json::Value = resp.json().await?;
            let id = body
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("stripe create_customer response missing id"))?
                .to_string();
            Ok(StripeCustomer { id })
        })
    }

    fn create_checkout_session<'a>(
        &'a self,
        params: CreateCheckoutParams,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripeCheckoutSession>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/checkout/sessions", self.api_base_url);
            let mut form: Vec<(&str, String)> = vec![
                ("mode", "subscription".to_string()),
                ("customer", params.stripe_customer_id),
                ("line_items[0][price]", params.price_id),
                ("line_items[0][quantity]", "1".to_string()),
                ("success_url", params.success_url),
                ("cancel_url", params.cancel_url),
                ("client_reference_id", params.tenant_id.clone()),
                ("metadata[tenant_id]", params.tenant_id.clone()),
                ("metadata[plan_tier]", params.plan_tier.clone()),
                ("subscription_data[metadata][tenant_id]", params.tenant_id),
                ("subscription_data[metadata][plan_tier]", params.plan_tier),
            ];
            if let Some(currency) = params.currency {
                form.push(("currency", currency.to_ascii_lowercase()));
            }
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| {
                anyhow::anyhow!("stripe create_checkout_session request failed: {err}")
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_checkout_session returned HTTP {status}");
            }
            let body: serde_json::Value = resp.json().await?;
            let id = body
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("stripe checkout session response missing id"))?
                .to_string();
            let checkout_url = body
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("stripe checkout session response missing url"))?
                .to_string();
            Ok(StripeCheckoutSession {
                id,
                url: checkout_url,
            })
        })
    }

    fn create_portal_session<'a>(
        &'a self,
        customer_id: &'a str,
        return_url: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<StripePortalSession>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/billing_portal/sessions", self.api_base_url);
            let form = [("customer", customer_id), ("return_url", return_url)];
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| anyhow::anyhow!("stripe create_portal_session request failed: {err}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_portal_session returned HTTP {status}");
            }
            let body: serde_json::Value = resp.json().await?;
            let id = body
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("stripe portal session response missing id"))?
                .to_string();
            let portal_url = body
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("stripe portal session response missing url"))?
                .to_string();
            Ok(StripePortalSession {
                id,
                url: portal_url,
            })
        })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/billing/meter_events", self.api_base_url);
            let form = [
                ("event_name", payload.event_name.as_str()),
                ("identifier", payload.identifier.as_str()),
                ("timestamp", &payload.timestamp.to_string()),
                (
                    "payload[stripe_customer_id]",
                    payload.payload.stripe_customer_id.as_str(),
                ),
                ("payload[value]", payload.payload.value.as_str()),
            ];
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .header("Idempotency-Key", &payload.identifier)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| StripeApiError::transient(None, err.to_string()))?;
            let status = resp.status().as_u16();
            let text = resp
                .text()
                .await
                .map_err(|err| StripeApiError::transient(Some(status), err.to_string()))?;
            if (200..300).contains(&status) {
                let json: serde_json::Value = serde_json::from_str(&text).map_err(|err| {
                    StripeApiError::permanent(Some(status), format!("invalid json: {err}"))
                })?;
                let record_id = json
                    .get("identifier")
                    .or_else(|| json.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&payload.identifier)
                    .to_string();
                Ok(record_id)
            } else if status == 429 || status >= 500 {
                Err(StripeApiError::transient(Some(status), text))
            } else {
                Err(StripeApiError::permanent(Some(status), text))
            }
        })
    }

    fn get_meter_event_summaries<'a>(
        &'a self,
        req: &'a MeterEventSummaryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<MeterEventSummaryResponse, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut query = vec![
                ("customer".to_string(), req.stripe_customer_id.clone()),
                ("start_time".to_string(), req.start_time.to_string()),
                ("end_time".to_string(), req.end_time.to_string()),
            ];
            if let Some(window) = &req.value_grouping_window {
                query.push(("value_grouping_window".to_string(), window.clone()));
            }
            let path = format!("/v1/billing/meters/{}/event_summaries", req.meter_id);
            let json = self.get_json(&path, &query).await?;
            let data = json
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut buckets = Vec::with_capacity(data.len());
            let mut total_units = 0u64;
            for item in data {
                let start_time = item
                    .get("start_time")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(req.start_time);
                let end_time = item
                    .get("end_time")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(req.end_time);
                let aggregated_value = item
                    .get("aggregated_value")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_f64().map(|f| f.max(0.0).round() as u64))
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .unwrap_or(0);
                total_units = total_units.saturating_add(aggregated_value);
                buckets.push(MeterEventSummaryBucket {
                    start_time,
                    end_time,
                    aggregated_value,
                });
            }
            Ok(MeterEventSummaryResponse {
                total_units,
                buckets,
                fetched_at: now_unix_secs(),
            })
        })
    }

    fn list_customer_invoices<'a>(
        &'a self,
        stripe_customer_id: &'a str,
        limit: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StripeInvoiceRecord>, StripeApiError>> + Send + 'a>>
    {
        Box::pin(async move {
            let query = vec![
                ("customer".to_string(), stripe_customer_id.to_string()),
                ("limit".to_string(), limit.clamp(1, 100).to_string()),
            ];
            let json = self.get_json("/v1/invoices", &query).await?;
            let data = json
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(data.len());
            for item in data {
                let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                out.push(StripeInvoiceRecord {
                    stripe_invoice_id: id.to_string(),
                    stripe_customer_id: item
                        .get("customer")
                        .and_then(|v| v.as_str())
                        .unwrap_or(stripe_customer_id)
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("open")
                        .to_string(),
                    currency: item
                        .get("currency")
                        .and_then(|v| v.as_str())
                        .unwrap_or("usd")
                        .to_ascii_uppercase(),
                    total_minor: item
                        .get("total")
                        .or_else(|| item.get("amount_paid"))
                        .or_else(|| item.get("amount_due"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    hosted_invoice_url: item
                        .get("hosted_invoice_url")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    invoice_pdf_url: item
                        .get("invoice_pdf")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    created_at: item.get("created").and_then(|v| v.as_i64()).unwrap_or(0),
                    settled_at: item
                        .get("status_transitions")
                        .and_then(|st| st.get("paid_at"))
                        .and_then(|v| v.as_i64()),
                });
            }
            Ok(out)
        })
    }
}

/// Read a tenant's billing account from PostgreSQL under `SET LOCAL app.tenant_id`.
pub async fn pg_get_billing_account(
    pool: &PgPool,
    tenant_id: &str,
) -> anyhow::Result<Option<TenantBillingAccount>> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(SQL_SELECT_BILLING_ACCOUNT)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(row.map(|r| TenantBillingAccount {
        tenant_id: r.get("tenant_id"),
        stripe_customer_id: r.get("stripe_customer_id"),
        stripe_subscription_id: r.get("stripe_subscription_id"),
        plan_tier: r.get("plan_tier"),
        status: r.get("status"),
        updated_at: r.get::<DateTime<Utc>, _>("updated_at"),
    }))
}

/// Upsert a tenant's billing account in PostgreSQL under `SET LOCAL app.tenant_id`.
pub async fn pg_upsert_billing_account(
    pool: &PgPool,
    account: &TenantBillingAccount,
) -> anyhow::Result<TenantBillingAccount> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(&account.tenant_id)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(SQL_UPSERT_BILLING_ACCOUNT)
        .bind(&account.tenant_id)
        .bind(&account.stripe_customer_id)
        .bind(&account.stripe_subscription_id)
        .bind(&account.plan_tier)
        .bind(&account.status)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(TenantBillingAccount {
        tenant_id: row.get("tenant_id"),
        stripe_customer_id: row.get("stripe_customer_id"),
        stripe_subscription_id: row.get("stripe_subscription_id"),
        plan_tier: row.get("plan_tier"),
        status: row.get("status"),
        updated_at: row.get::<DateTime<Utc>, _>("updated_at"),
    })
}

/// Persist a verified Stripe webhook audit record (`stripe_webhook_events`) and optionally
/// upsert `tenant_billing_accounts` in a single transaction scoped by `SET LOCAL app.tenant_id`.
///
/// Returns `Ok(true)` if the webhook event was newly inserted, or `Ok(false)` if it was a
/// duplicate replay (`ON CONFLICT DO NOTHING`).
pub async fn pg_record_webhook_and_account(
    pool: &PgPool,
    stripe_event_id: &str,
    tenant_id: &str,
    event_type: &str,
    payload_sha256: &str,
    account: Option<&TenantBillingAccount>,
) -> anyhow::Result<bool> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(SQL_INSERT_WEBHOOK_EVENT)
        .bind(stripe_event_id)
        .bind(tenant_id)
        .bind(event_type)
        .bind(payload_sha256)
        .fetch_optional(&mut *tx)
        .await?;
    if inserted.is_none() {
        tx.commit().await?;
        return Ok(false);
    }
    if let Some(acc) = account {
        sqlx::query(SQL_UPSERT_BILLING_ACCOUNT)
            .bind(&acc.tenant_id)
            .bind(&acc.stripe_customer_id)
            .bind(&acc.stripe_subscription_id)
            .bind(&acc.plan_tier)
            .bind(&acc.status)
            .fetch_one(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

#[derive(Debug)]
pub enum PersistWebhookError {
    Conflict(String),
    Database(sqlx::Error),
}

/// Atomically persist a verified Stripe webhook audit record (`stripe_webhook_events`)
/// along with any updated `tenant_billing_accounts` and/or `stripe_invoices` rows inside
/// a single PostgreSQL transaction scoped by `SET LOCAL app.tenant_id`.
///
/// Returns `Ok(true)` if newly inserted, or `Ok(false)` on duplicate replay.
pub async fn pg_record_webhook_atomically(
    pool: &PgPool,
    stripe_event_id: &str,
    tenant_id: &str,
    event_type: &str,
    payload_sha256: &str,
    account: Option<&TenantBillingAccount>,
    invoice: Option<&SettledInvoice>,
) -> Result<bool, PersistWebhookError> {
    let mut tx = pool.begin().await.map_err(PersistWebhookError::Database)?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await
        .map_err(PersistWebhookError::Database)?;
    let inserted = sqlx::query(SQL_INSERT_WEBHOOK_EVENT)
        .bind(stripe_event_id)
        .bind(tenant_id)
        .bind(event_type)
        .bind(payload_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(PersistWebhookError::Database)?;
    if inserted.is_none() {
        tx.commit().await.map_err(PersistWebhookError::Database)?;
        return Ok(false);
    }

    if let Some(acc) = account {
        let res = sqlx::query(SQL_UPSERT_BILLING_ACCOUNT_STRICT)
            .bind(&acc.tenant_id)
            .bind(&acc.stripe_customer_id)
            .bind(&acc.stripe_subscription_id)
            .bind(&acc.plan_tier)
            .bind(&acc.status)
            .bind(acc.updated_at)
            .execute(&mut *tx)
            .await;
        match res {
            Ok(done) if done.rows_affected() == 0 => {
                return Err(PersistWebhookError::Conflict(format!(
                    "conflicting stripe_customer_id for tenant '{}' in tenant_billing_accounts",
                    acc.tenant_id
                )));
            }
            Ok(_) => {}
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                return Err(PersistWebhookError::Conflict(format!(
                    "stripe_customer_id '{}' is already bound to another tenant",
                    acc.stripe_customer_id
                )));
            }
            Err(err) => return Err(PersistWebhookError::Database(err)),
        }
    }

    if let Some(inv) = invoice {
        sqlx::query(SQL_UPSERT_STRIPE_INVOICE)
            .bind(&inv.stripe_invoice_id)
            .bind(&inv.tenant_id)
            .bind(&inv.stripe_customer_id)
            .bind(&inv.stripe_payment_intent_id)
            .bind(&inv.status)
            .bind(inv.collects_payment)
            .bind(&inv.currency)
            .bind(inv.total_minor)
            .bind(inv.settled_at)
            .bind(&inv.hosted_invoice_url)
            .bind(&inv.invoice_pdf_url)
            .execute(&mut *tx)
            .await
            .map_err(PersistWebhookError::Database)?;
    }

    tx.commit().await.map_err(PersistWebhookError::Database)?;
    Ok(true)
}

/// Persist one verification meter event into `billing_meter_events` under `SET LOCAL app.tenant_id`.
/// Enforces idempotency per `(tenant_id, idempotency_key)` and rejects conflicting receipt/seat reuse.
pub async fn pg_record_meter_event(
    pool: &PgPool,
    event: &LedgerMeterEvent,
) -> anyhow::Result<MeterOutcome> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(&event.tenant_id)
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(SQL_INSERT_METER_EVENT)
        .bind(&event.tenant_id)
        .bind(&event.seat)
        .bind(&event.idempotency_key)
        .bind(&event.receipt_id)
        .bind(&event.overall)
        .bind(i64::try_from(event.units).unwrap_or(1))
        .bind(event.recorded_at)
        .fetch_optional(&mut *tx)
        .await?;
    if inserted.is_some() {
        tx.commit().await?;
        return Ok(MeterOutcome::Appended);
    }
    let existing = sqlx::query(SQL_SELECT_METER_EVENT_BY_KEY)
        .bind(&event.tenant_id)
        .bind(&event.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    if let Some(row) = existing {
        let existing_seat: String = row.get("seat");
        let existing_receipt_id: String = row.get("receipt_id");
        if existing_seat != event.seat || existing_receipt_id != event.receipt_id {
            anyhow::bail!("idempotency key already recorded for another receipt");
        }
    }
    Ok(MeterOutcome::Replay)
}

/// Discover `(tenant_id, stripe_customer_id)` pairs that have unsent `billing_meter_events` rows
/// using the controlled `arkhe_discover_unsent_meter_tenants` SQL function.
pub async fn pg_discover_unsent_meter_tenants(
    pool: &PgPool,
    limit: i32,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows = sqlx::query(SQL_DISCOVER_UNSENT_METER_TENANTS)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("tenant_id"), r.get("stripe_customer_id")))
        .collect())
}

/// Resolve a `tenant_id` from a `stripe_customer_id` using the minimal `SECURITY DEFINER`
/// function `arkhe_resolve_tenant_by_stripe_customer`, used when Stripe invoice or subscription
/// webhooks omit `tenant_id` metadata after a pod restart.
pub async fn pg_resolve_tenant_by_stripe_customer(
    pool: &PgPool,
    stripe_customer_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let tenant_id: Option<String> =
        sqlx::query_scalar("SELECT arkhe_resolve_tenant_by_stripe_customer($1)")
            .bind(stripe_customer_id)
            .fetch_one(pool)
            .await?;
    Ok(tenant_id.filter(|t| !t.trim().is_empty()))
}

/// Deterministic 64-bit key scoped to a tenant's meter sync.
pub fn advisory_lock_key_for_tenant(tenant_id: &str) -> i64 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"arkhe-billing-meter-sync-v1:");
    hasher.update(tenant_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(bytes)
}

/// Claim a batch of `(tenant_id, stripe_customer_id)` pairs with unsent `billing_meter_events`
/// using `arkhe_claim_unsent_meter_tenants` (`FOR UPDATE SKIP LOCKED`) in a short transaction.
///
/// The PostgreSQL connection is returned to the pool immediately after the claim commits,
/// ensuring zero connections are held during subsequent Stripe API calls and retry backoffs.
pub async fn pg_claim_unsent_meter_tenants(
    pool: &PgPool,
    worker_id: &str,
    lease_duration: Duration,
    limit: i32,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let lease_ms = i64::try_from(lease_duration.as_millis().max(100)).unwrap_or(60_000);
    let mut tx = pool.begin().await?;
    let rows = sqlx::query(SQL_CLAIM_UNSENT_METER_TENANTS)
        .bind(worker_id)
        .bind(lease_ms)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("tenant_id"), r.get("stripe_customer_id")))
        .collect())
}

/// Release a previously claimed per-tenant sync lease in a short transaction.
pub async fn pg_release_meter_tenant_lease(
    pool: &PgPool,
    tenant_id: &str,
    worker_id: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let released: bool = sqlx::query_scalar(SQL_RELEASE_METER_TENANT_LEASE)
        .bind(tenant_id)
        .bind(worker_id)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(released)
}

/// Fetch unsent `billing_meter_events` rows for a single tenant under `SET LOCAL app.tenant_id`.
pub async fn pg_fetch_unsent_meter_events_for_tenant(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<LedgerMeterEvent>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(SQL_SELECT_UNSENT_METER_EVENTS)
        .bind(tenant_id)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let units_i64: i64 = r.get("units");
            LedgerMeterEvent {
                tenant_id: r.get("tenant_id"),
                seat: r.get("seat"),
                idempotency_key: r.get("idempotency_key"),
                receipt_id: r.get("receipt_id"),
                overall: r.get("overall"),
                units: u64::try_from(units_i64).unwrap_or(1),
                recorded_at: r.get::<DateTime<Utc>, _>("recorded_at"),
                stripe_usage_record_id: r.get("stripe_usage_record_id"),
            }
        })
        .collect())
}

/// Mark a flushed `billing_meter_events` row with `stripe_usage_record_id` under `SET LOCAL app.tenant_id`.
pub async fn pg_mark_meter_event_synced(
    pool: &PgPool,
    tenant_id: &str,
    idempotency_key: &str,
    stripe_usage_record_id: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query(SQL_MARK_METER_EVENT_SYNCED)
        .bind(stripe_usage_record_id)
        .bind(tenant_id)
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// Batch-mark flushed `billing_meter_events` rows with their `stripe_usage_record_id`
/// in a single PostgreSQL transaction scoped by `SET LOCAL app.tenant_id`.
///
/// Preserves `FORCE ROW LEVEL SECURITY` and the write-once trigger by only updating rows
/// where `stripe_usage_record_id IS NULL`.
pub async fn pg_mark_meter_events_synced_batch(
    pool: &PgPool,
    tenant_id: &str,
    updates: &[(String, String)],
) -> Result<u64, sqlx::Error> {
    if updates.is_empty() {
        return Ok(0);
    }
    let idempotency_keys: Vec<&str> = updates.iter().map(|(k, _)| k.as_str()).collect();
    let record_ids: Vec<&str> = updates.iter().map(|(_, r)| r.as_str()).collect();

    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query(SQL_MARK_METER_EVENTS_SYNCED_BATCH)
        .bind(tenant_id)
        .bind(&idempotency_keys)
        .bind(&record_ids)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(res.rows_affected())
}

/// Aggregate metered units for `tenant_id` in `[from, to)` grouped by UTC day or month
/// under PostgreSQL `FORCE ROW LEVEL SECURITY`.
pub async fn pg_query_meter_usage_buckets(
    pool: &PgPool,
    tenant_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    monthly: bool,
) -> Result<Vec<UsageBucket>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let query_str = if monthly {
        SQL_SELECT_USAGE_BUCKETS_MONTH
    } else {
        SQL_SELECT_USAGE_BUCKETS_DAY
    };
    let rows = sqlx::query(query_str)
        .bind(tenant_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let total: i64 = r.get("total");
            UsageBucket {
                bucket: r.get("bucket"),
                units: u64::try_from(total).unwrap_or(0),
            }
        })
        .collect())
}

/// List `stripe_invoices` for `tenant_id` under PostgreSQL `FORCE ROW LEVEL SECURITY`,
/// ordered by `COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC` with keyset pagination.
pub async fn pg_list_tenant_invoices(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
    cursor: Option<(DateTime<Utc>, &str)>,
) -> Result<(Vec<InvoiceRecord>, bool), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let fetch_limit = limit.saturating_add(1);
    let rows = if let Some((cursor_ts, cursor_id)) = cursor {
        sqlx::query(SQL_SELECT_INVOICES_NEXT_PAGE)
            .bind(tenant_id)
            .bind(cursor_ts)
            .bind(cursor_id)
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await?
    } else {
        sqlx::query(SQL_SELECT_INVOICES_FIRST_PAGE)
            .bind(tenant_id)
            .bind(fetch_limit)
            .fetch_all(&mut *tx)
            .await?
    };
    tx.commit().await?;

    let mut records: Vec<InvoiceRecord> = rows
        .into_iter()
        .map(|r| InvoiceRecord {
            stripe_invoice_id: r.get("stripe_invoice_id"),
            tenant_id: r.get("tenant_id"),
            stripe_customer_id: r.get("stripe_customer_id"),
            stripe_payment_intent_id: r.get("stripe_payment_intent_id"),
            status: r.get("status"),
            collects_payment: r.get("collects_payment"),
            currency: r.get("currency"),
            total_minor: r.get("total_minor"),
            settled_at: r.get("settled_at"),
            updated_at: r.get("updated_at"),
            hosted_invoice_url: r.get("hosted_invoice_url"),
            invoice_pdf_url: r.get("invoice_pdf_url"),
        })
        .collect();
    let max_len = usize::try_from(limit).unwrap_or(20);
    let has_more = records.len() > max_len;
    if has_more {
        records.truncate(max_len);
    }
    Ok((records, has_more))
}

/// Count metered units for `tenant_id` inside `[period_start, period_end)` under PostgreSQL RLS.
pub async fn pg_count_meter_events_in_window(
    pool: &PgPool,
    tenant_id: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        "SELECT COALESCE(SUM(units), 0)::bigint AS total
         FROM billing_meter_events
         WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3",
    )
    .bind(tenant_id)
    .bind(period_start)
    .bind(period_end)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let total: i64 = row.get("total");
    Ok(u64::try_from(total).unwrap_or(0))
}

/// Daily bucket returned from `billing_meter_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyUsageRow {
    pub day_start: DateTime<Utc>,
    pub local_units: u64,
}

/// Aggregate daily local metered units for `tenant_id` inside `[period_start, period_end)` under RLS.
pub async fn pg_daily_meter_events_in_window(
    pool: &PgPool,
    tenant_id: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<Vec<DailyUsageRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(
        "SELECT date_trunc('day', recorded_at, 'UTC') AS day_start,
                COALESCE(SUM(units), 0)::bigint AS local_units
         FROM billing_meter_events
         WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3
         GROUP BY 1
         ORDER BY 1 ASC",
    )
    .bind(tenant_id)
    .bind(period_start)
    .bind(period_end)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let local: i64 = r.get("local_units");
            DailyUsageRow {
                day_start: r.get("day_start"),
                local_units: u64::try_from(local).unwrap_or(0),
            }
        })
        .collect())
}

/// Derive ascending UTC daily (`YYYY-MM-DD`) or monthly (`YYYY-MM`) usage buckets
/// from a daily usage map.
pub fn usage_buckets_from_daily(
    daily_local: &BTreeMap<String, u64>,
    monthly: bool,
) -> Vec<UsageBucket> {
    if !monthly {
        return daily_local
            .iter()
            .map(|(day, &units)| UsageBucket {
                bucket: day.clone(),
                units,
            })
            .collect();
    }
    let mut by_month: BTreeMap<String, u64> = BTreeMap::new();
    for (day, &units) in daily_local {
        let month_key = day.get(..7).unwrap_or(day.as_str()).to_string();
        let entry = by_month.entry(month_key).or_insert(0);
        *entry = entry.saturating_add(units);
    }
    by_month
        .into_iter()
        .map(|(bucket, units)| UsageBucket { bucket, units })
        .collect()
}

/// Rollup row to upsert into `billing_usage_rollups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageRollupRecord<'a> {
    pub tenant_id: &'a str,
    pub granularity: &'a str,
    pub period_start: DateTime<Utc>,
    pub period_end: DateTime<Utc>,
    pub local_units: u64,
    pub stripe_units: Option<u64>,
    pub last_reconciled_at: Option<DateTime<Utc>>,
}

/// Upsert a pre-aggregated usage rollup row in `billing_usage_rollups` under PostgreSQL RLS.
pub async fn pg_upsert_usage_rollup(
    pool: &PgPool,
    record: &UsageRollupRecord<'_>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(record.tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO billing_usage_rollups (
             tenant_id, granularity, period_start, period_end,
             local_units, stripe_units, last_reconciled_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())
         ON CONFLICT (tenant_id, granularity, period_start) DO UPDATE SET
             period_end = EXCLUDED.period_end,
             local_units = EXCLUDED.local_units,
             stripe_units = COALESCE(EXCLUDED.stripe_units, billing_usage_rollups.stripe_units),
             last_reconciled_at = COALESCE(EXCLUDED.last_reconciled_at, billing_usage_rollups.last_reconciled_at),
             updated_at = clock_timestamp()",
    )
    .bind(record.tenant_id)
    .bind(record.granularity)
    .bind(record.period_start)
    .bind(record.period_end)
    .bind(i64::try_from(record.local_units).unwrap_or(i64::MAX))
    .bind(
        record
            .stripe_units
            .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
    )
    .bind(record.last_reconciled_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Quota alert threshold row stored in `billing_quota_alerts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaAlertRow {
    pub tenant_id: String,
    pub threshold_percent: u8,
    pub enabled: bool,
    pub channel: String,
    pub destination: String,
    pub last_triggered_cycle: Option<String>,
    pub last_triggered_at: Option<DateTime<Utc>>,
}

/// Fetch configured quota alert thresholds for `tenant_id` under PostgreSQL RLS.
pub async fn pg_get_quota_alerts(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<Vec<QuotaAlertRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(
        "SELECT tenant_id, threshold_percent, enabled, channel, destination,
                last_triggered_cycle, last_triggered_at
         FROM billing_quota_alerts
         WHERE tenant_id = $1
         ORDER BY threshold_percent ASC",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let pct: i16 = r.get("threshold_percent");
            QuotaAlertRow {
                tenant_id: r.get("tenant_id"),
                threshold_percent: u8::try_from(pct).unwrap_or(100),
                enabled: r.get("enabled"),
                channel: r.get("channel"),
                destination: r.get("destination"),
                last_triggered_cycle: r.get("last_triggered_cycle"),
                last_triggered_at: r.get("last_triggered_at"),
            }
        })
        .collect())
}

/// Replace all quota alert rules for `tenant_id` atomically under PostgreSQL RLS.
pub async fn pg_replace_quota_alerts(
    pool: &PgPool,
    tenant_id: &str,
    rules: &[QuotaAlertRow],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM billing_quota_alerts WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    for rule in rules {
        sqlx::query(
            "INSERT INTO billing_quota_alerts (
                 tenant_id, threshold_percent, enabled, channel, destination,
                 last_triggered_cycle, last_triggered_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp())",
        )
        .bind(tenant_id)
        .bind(i16::from(rule.threshold_percent))
        .bind(rule.enabled)
        .bind(&rule.channel)
        .bind(&rule.destination)
        .bind(&rule.last_triggered_cycle)
        .bind(rule.last_triggered_at)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Record a quota alert delivery idempotently under PostgreSQL RLS.
/// Returns `Ok(true)` if this is the first delivery for `(tenant_id, cycle_key, threshold_percent)`,
/// or `Ok(false)` if already triggered in this cycle.
pub async fn pg_record_quota_alert_delivery(
    pool: &PgPool,
    tenant_id: &str,
    cycle_key: &str,
    threshold_percent: u8,
    channel: &str,
    destination: &str,
    idempotency_key: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(
        "INSERT INTO billing_quota_alert_deliveries (
             idempotency_key, tenant_id, cycle_key, threshold_percent, channel, destination
         ) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT DO NOTHING
         RETURNING idempotency_key",
    )
    .bind(idempotency_key)
    .bind(tenant_id)
    .bind(cycle_key)
    .bind(i16::from(threshold_percent))
    .bind(channel)
    .bind(destination)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_some() {
        sqlx::query(
            "UPDATE billing_quota_alerts
             SET last_triggered_cycle = $1, last_triggered_at = clock_timestamp(), updated_at = clock_timestamp()
             WHERE tenant_id = $2 AND threshold_percent = $3",
        )
        .bind(cycle_key)
        .bind(tenant_id)
        .bind(i16::from(threshold_percent))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(inserted.is_some())
}

/// Row returned by `arkhe_batch_eval_quota_alerts` for one enabled alert rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchQuotaAlertEvalRow {
    pub tenant_id: String,
    pub threshold_percent: u8,
    pub channel: String,
    pub destination: String,
    pub last_triggered_cycle: Option<String>,
    pub last_triggered_at: Option<DateTime<Utc>>,
    pub plan_tier: Option<String>,
    pub current_units: u64,
}

/// Triggered quota alert delivery entry to persist under a single tenant RLS transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaAlertDeliveryInput<'a> {
    pub threshold_percent: u8,
    pub channel: &'a str,
    pub destination: &'a str,
    pub idempotency_key: &'a str,
}

/// Batch-fetch tenant entitlements for `tenant_ids` in chunks of at most
/// [`BATCH_TENANT_CHUNK_SIZE`] via `arkhe_batch_get_tenant_entitlements`.
pub async fn pg_batch_get_tenant_entitlements(
    pool: &PgPool,
    tenant_ids: &[String],
) -> Result<Vec<arkhe_platform::TenantEntitlement>, sqlx::Error> {
    if tenant_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(tenant_ids.len());
    for chunk in tenant_ids.chunks(BATCH_TENANT_CHUNK_SIZE) {
        let rows = sqlx::query(SQL_BATCH_GET_TENANT_ENTITLEMENTS)
            .bind(chunk)
            .fetch_all(pool)
            .await?;
        for r in rows {
            out.push(arkhe_platform::TenantEntitlement {
                tenant_id: r.get("tenant_id"),
                plan_tier: r.get("plan_tier"),
                status: r.get("status"),
                updated_at: r.get("updated_at"),
            });
        }
    }
    Ok(out)
}

/// Discover distinct `tenant_id`s with enabled `billing_quota_alerts` rules
/// using the controlled `SECURITY DEFINER` function `arkhe_list_quota_alert_tenants`.
pub async fn pg_list_quota_alert_tenants(
    pool: &PgPool,
    limit: i32,
) -> Result<Vec<String>, sqlx::Error> {
    let rows = sqlx::query(SQL_LIST_QUOTA_ALERT_TENANTS)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| r.get("tenant_id")).collect())
}

/// Batch-fetch enabled quota alert rules, plan tiers, and summed cycle usage totals
/// for `tenant_ids` in chunks of at most [`BATCH_TENANT_CHUNK_SIZE`] via
/// `arkhe_batch_eval_quota_alerts`.
pub async fn pg_batch_eval_quota_alerts(
    pool: &PgPool,
    tenant_ids: &[String],
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<Vec<BatchQuotaAlertEvalRow>, sqlx::Error> {
    if tenant_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in tenant_ids.chunks(BATCH_TENANT_CHUNK_SIZE) {
        let rows = sqlx::query(SQL_BATCH_EVAL_QUOTA_ALERTS)
            .bind(chunk)
            .bind(period_start)
            .bind(period_end)
            .fetch_all(pool)
            .await?;
        for r in rows {
            let pct: i16 = r.get("threshold_percent");
            let current_units: i64 = r.get("current_units");
            out.push(BatchQuotaAlertEvalRow {
                tenant_id: r.get("tenant_id"),
                threshold_percent: u8::try_from(pct).unwrap_or(100),
                channel: r.get("channel"),
                destination: r.get("destination"),
                last_triggered_cycle: r.get("last_triggered_cycle"),
                last_triggered_at: r.get("last_triggered_at"),
                plan_tier: r.get("plan_tier"),
                current_units: u64::try_from(current_units).unwrap_or(0),
            });
        }
    }
    Ok(out)
}

/// Record one or more triggered quota alert deliveries for a single `tenant_id`
/// in one `SET LOCAL app.tenant_id` (`FORCE ROW LEVEL SECURITY`) transaction.
///
/// Returns a `Vec<bool>` aligned with `deliveries`, where `true` indicates the
/// first delivery for `(tenant_id, cycle_key, threshold_percent)` in this cycle.
pub async fn pg_record_quota_alert_deliveries_for_tenant(
    pool: &PgPool,
    tenant_id: &str,
    cycle_key: &str,
    deliveries: &[QuotaAlertDeliveryInput<'_>],
) -> Result<Vec<bool>, sqlx::Error> {
    if deliveries.is_empty() {
        return Ok(Vec::new());
    }
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let mut results = Vec::with_capacity(deliveries.len());
    for delivery in deliveries {
        let inserted = sqlx::query(
            "INSERT INTO billing_quota_alert_deliveries (
                 idempotency_key, tenant_id, cycle_key, threshold_percent, channel, destination
             ) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT DO NOTHING
             RETURNING idempotency_key",
        )
        .bind(delivery.idempotency_key)
        .bind(tenant_id)
        .bind(cycle_key)
        .bind(i16::from(delivery.threshold_percent))
        .bind(delivery.channel)
        .bind(delivery.destination)
        .fetch_optional(&mut *tx)
        .await?;
        let first_time = inserted.is_some();
        if first_time {
            sqlx::query(
                "UPDATE billing_quota_alerts
                 SET last_triggered_cycle = $1, last_triggered_at = clock_timestamp(), updated_at = clock_timestamp()
                 WHERE tenant_id = $2 AND threshold_percent = $3",
            )
            .bind(cycle_key)
            .bind(tenant_id)
            .bind(i16::from(delivery.threshold_percent))
            .execute(&mut *tx)
            .await?;
        }
        results.push(first_time);
    }
    tx.commit().await?;
    Ok(results)
}

/// Consolidated single-transaction snapshot of a tenant's quota alert rules, billing account,
/// and metered cycle usage under PostgreSQL `FORCE ROW LEVEL SECURITY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantQuotaContext {
    pub rules: Vec<QuotaAlertRow>,
    pub account: Option<TenantBillingAccount>,
    pub current_units: u64,
}

/// Load a tenant's quota alert rules, billing account, and metered usage sum for
/// `[period_start, period_end)` inside a single PostgreSQL RLS transaction.
pub async fn pg_load_tenant_quota_context(
    pool: &PgPool,
    tenant_id: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<TenantQuotaContext, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

    let rule_rows = sqlx::query(
        "SELECT tenant_id, threshold_percent, enabled, channel, destination,
                last_triggered_cycle, last_triggered_at
         FROM billing_quota_alerts
         WHERE tenant_id = $1
         ORDER BY threshold_percent ASC",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?;

    let account_row = sqlx::query(SQL_SELECT_BILLING_ACCOUNT)
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await?;

    let usage_row = sqlx::query(
        "SELECT COALESCE(SUM(units), 0)::bigint AS total
         FROM billing_meter_events
         WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3",
    )
    .bind(tenant_id)
    .bind(period_start)
    .bind(period_end)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    let rules = rule_rows
        .into_iter()
        .map(|r| {
            let pct: i16 = r.get("threshold_percent");
            QuotaAlertRow {
                tenant_id: r.get("tenant_id"),
                threshold_percent: u8::try_from(pct).unwrap_or(100),
                enabled: r.get("enabled"),
                channel: r.get("channel"),
                destination: r.get("destination"),
                last_triggered_cycle: r.get("last_triggered_cycle"),
                last_triggered_at: r.get("last_triggered_at"),
            }
        })
        .collect();

    let account = account_row.map(|r| TenantBillingAccount {
        tenant_id: r.get("tenant_id"),
        stripe_customer_id: r.get("stripe_customer_id"),
        stripe_subscription_id: r.get("stripe_subscription_id"),
        plan_tier: r.get("plan_tier"),
        status: r.get("status"),
        updated_at: r.get::<DateTime<Utc>, _>("updated_at"),
    });

    let total: i64 = usage_row.get("total");
    let current_units = u64::try_from(total).unwrap_or(0);

    Ok(TenantQuotaContext {
        rules,
        account,
        current_units,
    })
}

/// Candidate quota alert delivery to persist idempotently inside a single per-tenant RLS transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaAlertDeliveryCandidate {
    pub threshold_percent: u8,
    pub channel: String,
    pub destination: String,
    pub idempotency_key: String,
}

/// Record all newly crossed quota alert deliveries for `tenant_id` in a single
/// PostgreSQL RLS transaction.
///
/// Returns a `Vec<bool>` aligned with `deliveries` where `true` indicates the delivery
/// was newly recorded for `(tenant_id, cycle_key, threshold_percent)` and `false`
/// indicates it was already delivered idempotently.
pub async fn pg_record_tenant_quota_alert_deliveries(
    pool: &PgPool,
    tenant_id: &str,
    cycle_key: &str,
    deliveries: &[QuotaAlertDeliveryCandidate],
) -> Result<Vec<bool>, sqlx::Error> {
    if deliveries.is_empty() {
        return Ok(Vec::new());
    }

    let idempotency_keys: Vec<&str> = deliveries
        .iter()
        .map(|d| d.idempotency_key.as_str())
        .collect();
    let thresholds: Vec<i16> = deliveries
        .iter()
        .map(|d| i16::from(d.threshold_percent))
        .collect();
    let channels: Vec<&str> = deliveries.iter().map(|d| d.channel.as_str()).collect();
    let destinations: Vec<&str> = deliveries.iter().map(|d| d.destination.as_str()).collect();

    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

    let inserted_rows = sqlx::query(
        "INSERT INTO billing_quota_alert_deliveries (
             idempotency_key, tenant_id, cycle_key, threshold_percent, channel, destination
         )
         SELECT v.idempotency_key, $1, $2, v.threshold_percent, v.channel, v.destination
         FROM UNNEST($3::text[], $4::smallint[], $5::text[], $6::text[])
              AS v(idempotency_key, threshold_percent, channel, destination)
         ON CONFLICT DO NOTHING
         RETURNING idempotency_key, threshold_percent",
    )
    .bind(tenant_id)
    .bind(cycle_key)
    .bind(&idempotency_keys)
    .bind(&thresholds)
    .bind(&channels)
    .bind(&destinations)
    .fetch_all(&mut *tx)
    .await?;

    let mut inserted_keys: HashSet<String> = HashSet::with_capacity(inserted_rows.len());
    let mut inserted_thresholds: Vec<i16> = Vec::with_capacity(inserted_rows.len());
    for row in inserted_rows {
        inserted_keys.insert(row.get::<String, _>("idempotency_key"));
        inserted_thresholds.push(row.get::<i16, _>("threshold_percent"));
    }

    if !inserted_thresholds.is_empty() {
        sqlx::query(
            "UPDATE billing_quota_alerts
             SET last_triggered_cycle = $1, last_triggered_at = clock_timestamp(), updated_at = clock_timestamp()
             WHERE tenant_id = $2 AND threshold_percent = ANY($3::smallint[])",
        )
        .bind(cycle_key)
        .bind(tenant_id)
        .bind(&inserted_thresholds)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(deliveries
        .iter()
        .map(|d| inserted_keys.remove(&d.idempotency_key))
        .collect())
}

async fn load_tenant_account(
    state: &AppState,
    tenant_id: &str,
) -> Result<Option<TenantBillingAccount>, (StatusCode, String)> {
    if let Some(pool) = &state.pool {
        return pg_get_billing_account(pool, tenant_id)
            .await
            .map_err(|err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("billing store error: {err}"),
                )
            });
    }
    Ok(state
        .cloud
        .billing_ledger
        .as_ref()
        .and_then(|ledger| ledger.get_account(tenant_id)))
}

async fn persist_tenant_account(
    state: &AppState,
    account: &TenantBillingAccount,
) -> Result<TenantBillingAccount, (StatusCode, String)> {
    if let Some(ledger) = &state.cloud.billing_ledger {
        ledger
            .upsert_account(account.clone())
            .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()))?;
    }
    if let Some(pool) = &state.pool {
        return pg_upsert_billing_account(pool, account)
            .await
            .map_err(|err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("billing store error: {err}"),
                )
            });
    }
    Ok(account.clone())
}

/// `GET /v1/billing/plans`: return commercial tiers (`starter`, `pro`, `enterprise`),
/// currencies, and billing modes mapped to `arkhe/README.md` §12.
pub async fn billing_plans_http(State(state): State<AppState>) -> axum::response::Response {
    let catalog = default_plan_catalog(state.cloud.stripe_checkout.as_ref());
    (StatusCode::OK, Json(catalog)).into_response()
}

/// Return whether a Stripe subscription status entitles the tenant to anchor documents.
/// Both `active` and `trialing` subscriptions unlock document anchoring consistently
/// across local and cloud services.
pub fn is_anchoring_allowed_status(status: &str) -> bool {
    matches!(status, "active" | "trialing")
}

/// `GET /v1/billing/account`: return the authenticated caller's current `plan_tier`,
/// `status`, computed `anchoring_allowed` entitlement, and subscription metadata
/// from `tenant_billing_accounts`.
pub async fn billing_account_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingRead>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    match load_tenant_account(&state, &tenant_id).await {
        Ok(Some(account)) => {
            let anchoring_allowed = is_anchoring_allowed_status(&account.status);
            (
                StatusCode::OK,
                Json(json!({
                    "schema": BILLING_ACCOUNT_SCHEMA,
                    "tenant_id": account.tenant_id,
                    "stripe_customer_id": account.stripe_customer_id,
                    "stripe_subscription_id": account.stripe_subscription_id,
                    "plan_tier": account.plan_tier,
                    "status": account.status,
                    "anchoring_allowed": anchoring_allowed,
                    "updated_at": account.updated_at,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "billing account not found for tenant"})),
        )
            .into_response(),
        Err((status, msg)) => (status, Json(json!({"error": msg}))).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCheckoutSessionRequest {
    pub plan_tier: String,
    pub success_url: String,
    pub cancel_url: String,
    #[serde(default)]
    pub currency: Option<String>,
}

/// `POST /v1/billing/checkout-sessions`: create or reuse a Stripe Customer for the
/// authenticated tenant, create a Stripe Checkout Session for the requested tier,
/// and return the hosted checkout URL.
pub async fn create_checkout_session_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingManage>,
    Json(req): Json<CreateCheckoutSessionRequest>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    let (Some(checkout_cfg), Some(stripe_client)) =
        (&state.cloud.stripe_checkout, &state.cloud.stripe_client)
    else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stripe checkout is not configured"})),
        )
            .into_response();
    };
    if !is_valid_plan_tier(&req.plan_tier) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("unknown plan_tier '{}'", req.plan_tier)})),
        )
            .into_response();
    }
    let Some(price_id) = checkout_cfg.price_id_for_tier(&req.plan_tier) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error": format!("plan_tier '{}' has no configured price", req.plan_tier)}),
            ),
        )
            .into_response();
    };
    if let Some(ref currency) = req.currency {
        let upper = currency.to_ascii_uppercase();
        if !matches!(upper.as_str(), "USD" | "BRL") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("unsupported currency '{currency}'")})),
            )
                .into_response();
        }
    }
    let success_url = match checkout_cfg.validate_redirect_url(&req.success_url) {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid success_url: {err}")})),
            )
                .into_response();
        }
    };
    let cancel_url = match checkout_cfg.validate_redirect_url(&req.cancel_url) {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid cancel_url: {err}")})),
            )
                .into_response();
        }
    };

    let existing_account = match load_tenant_account(&state, &tenant_id).await {
        Ok(acc) => acc,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };

    let stripe_customer_id = match existing_account {
        Some(acc) => acc.stripe_customer_id,
        None => {
            let customer = match stripe_client.create_customer(&tenant_id).await {
                Ok(c) => c,
                Err(err) => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({"error": format!("failed to create stripe customer: {err}")})),
                    )
                        .into_response();
                }
            };
            let initial_account = TenantBillingAccount {
                tenant_id: tenant_id.clone(),
                stripe_customer_id: customer.id.clone(),
                stripe_subscription_id: None,
                plan_tier: req.plan_tier.clone(),
                status: "incomplete".to_string(),
                updated_at: Utc::now(),
            };
            if let Err((status, msg)) = persist_tenant_account(&state, &initial_account).await {
                return (status, Json(json!({"error": msg}))).into_response();
            }
            customer.id
        }
    };

    let session = match stripe_client
        .create_checkout_session(CreateCheckoutParams {
            tenant_id: tenant_id.clone(),
            stripe_customer_id: stripe_customer_id.clone(),
            plan_tier: req.plan_tier.clone(),
            price_id: price_id.to_string(),
            success_url,
            cancel_url,
            currency: req.currency.map(|c| c.to_ascii_uppercase()),
        })
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("failed to create checkout session: {err}")})),
            )
                .into_response();
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "session_id": session.id,
            "url": session.url,
            "stripe_customer_id": stripe_customer_id,
            "plan_tier": req.plan_tier,
            "tenant_id": tenant_id,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePortalSessionRequest {
    pub return_url: String,
}

/// `POST /v1/billing/portal-sessions`: create a Stripe Billing Portal session
/// for the authenticated tenant's `stripe_customer_id`.
pub async fn create_portal_session_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingManage>,
    Json(req): Json<CreatePortalSessionRequest>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    let (Some(checkout_cfg), Some(stripe_client)) =
        (&state.cloud.stripe_checkout, &state.cloud.stripe_client)
    else {
        return (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stripe billing portal is not configured"})),
        )
            .into_response();
    };
    let return_url = match checkout_cfg.validate_redirect_url(&req.return_url) {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid return_url: {err}")})),
            )
                .into_response();
        }
    };

    let account = match load_tenant_account(&state, &tenant_id).await {
        Ok(Some(acc)) => acc,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "no billing account exists for tenant"})),
            )
                .into_response();
        }
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };

    let session = match stripe_client
        .create_portal_session(&account.stripe_customer_id, &return_url)
        .await
    {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"error": format!("failed to create portal session: {err}")})),
            )
                .into_response();
        }
    };

    (
        StatusCode::OK,
        Json(json!({
            "session_id": session.id,
            "url": session.url,
            "stripe_customer_id": account.stripe_customer_id,
            "tenant_id": tenant_id,
        })),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct UsageQuery {
    #[serde(default)]
    pub cycle: Option<String>,
    #[serde(default)]
    pub refresh: Option<bool>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub granularity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct InvoicesQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UsageSeriesPoint {
    pub date: String,
    pub local_units: u64,
    pub stripe_units: Option<u64>,
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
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

fn parse_cycle_window(
    cycle: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(String, DateTime<Utc>, DateTime<Utc>), &'static str> {
    let Some(raw) = cycle.filter(|s| !s.trim().is_empty()) else {
        return Ok(current_cycle_window(now));
    };
    let mut parts = raw.split('-');
    let year: i32 = parts
        .next()
        .and_then(|s| if s.len() == 4 { s.parse().ok() } else { None })
        .ok_or("invalid cycle format; expected YYYY-MM")?;
    let month: u32 = parts
        .next()
        .and_then(|s| if s.len() == 2 { s.parse().ok() } else { None })
        .ok_or("invalid cycle format; expected YYYY-MM")?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(2020..=2100).contains(&year) {
        return Err("invalid cycle format; expected YYYY-MM");
    }
    let start = Utc
        .with_ymd_and_hms(year, month, 1, 0, 0, 0)
        .single()
        .ok_or("invalid cycle date")?;
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .ok_or("invalid cycle end date")?;
    Ok((format!("{year:04}-{month:02}"), start, end))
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

/// `GET /v1/billing/usage`: return cycle-windowed metered usage, Stripe reconciliation
/// with stale-while-revalidate fallback, burn rate, projections, and estimated cost
/// for the authenticated tenant.
pub async fn billing_usage_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingRead>,
    headers: HeaderMap,
    Query(query): Query<UsageQuery>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != tenant_id {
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

    let now = Utc::now();
    let (cycle_key, from, to) = if query.from.is_some() || query.to.is_some() {
        let (default_from, default_to) = current_utc_month_window(now);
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
        (format!("{:04}-{:02}", from.year(), from.month()), from, to)
    } else {
        match parse_cycle_window(query.cycle.as_deref(), now) {
            Ok(window) => window,
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
            }
        }
    };

    let account = match load_tenant_account(&state, &tenant_id).await {
        Ok(acc) => acc,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };

    let local_usage_fut = async {
        let mut daily_local: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(pool) = &state.pool {
            let rows = pg_daily_meter_events_in_window(pool, &tenant_id, from, to).await?;
            let mut total = 0u64;
            for row in rows {
                let day_key = row.day_start.format("%Y-%m-%d").to_string();
                let entry = daily_local.entry(day_key).or_insert(0);
                *entry = entry.saturating_add(row.local_units);
                total = total.saturating_add(row.local_units);
            }
            let buckets = usage_buckets_from_daily(&daily_local, monthly);
            Ok::<(Vec<UsageBucket>, BTreeMap<String, u64>, u64), sqlx::Error>((
                buckets,
                daily_local,
                total,
            ))
        } else if let Some(ledger) = &state.cloud.billing_ledger {
            let buckets: Vec<UsageBucket> = ledger
                .meter_usage_buckets_for_tenant(&tenant_id, from, to, monthly)
                .into_iter()
                .map(|(bucket, units)| UsageBucket { bucket, units })
                .collect();
            let evs = ledger.meter_events_in_window(&tenant_id, from, to);
            let mut total = 0u64;
            for ev in &evs {
                let day_key = ev.recorded_at.format("%Y-%m-%d").to_string();
                let entry = daily_local.entry(day_key).or_insert(0);
                *entry = entry.saturating_add(ev.units);
                total = total.saturating_add(ev.units);
            }
            Ok((buckets, daily_local, total))
        } else {
            Ok((Vec::new(), daily_local, 0))
        }
    };

    let stripe_summary_fut = async {
        if let (Some(acc), Some(meter_id), Some(stripe_client)) = (
            &account,
            &state.cloud.stripe_meter_id,
            &state.cloud.stripe_client,
        ) {
            let req = MeterEventSummaryRequest {
                meter_id: meter_id.clone(),
                stripe_customer_id: acc.stripe_customer_id.clone(),
                start_time: from.timestamp(),
                end_time: to.timestamp(),
                value_grouping_window: Some("day".to_string()),
            };
            Some(
                state
                    .cloud
                    .summary_cache
                    .get_or_fetch(
                        stripe_client.as_ref(),
                        &tenant_id,
                        &req,
                        query.refresh.unwrap_or(false),
                    )
                    .await,
            )
        } else {
            None
        }
    };

    let (local_result, stripe_result) = tokio::join!(local_usage_fut, stripe_summary_fut);

    let (buckets, daily_local, local_units) = match local_result {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(tenant_id = %tenant_id, error = %err, "postgres usage lookup failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to query tenant metered usage"})),
            )
                .into_response();
        }
    };

    let mut stripe_units: Option<u64> = None;
    let mut daily_stripe: BTreeMap<String, u64> = BTreeMap::new();
    let mut stale = false;
    let mut last_reconciled_at: Option<DateTime<Utc>> = None;
    let mut reconciliation_error: Option<String> = None;
    let mut reconciliation_status = "local_only";

    if let Some(cached) = stripe_result {
        stale = cached.stale;
        reconciliation_error = cached.error;
        last_reconciled_at = cached
            .last_reconciled_at
            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0));
        if let Some(summary) = cached.summary {
            stripe_units = Some(summary.total_units);
            for bucket in summary.buckets {
                if let Some(dt) = DateTime::<Utc>::from_timestamp(bucket.start_time, 0) {
                    let day_key = dt.format("%Y-%m-%d").to_string();
                    *daily_stripe.entry(day_key).or_insert(0) += bucket.aggregated_value;
                }
            }
            reconciliation_status = if stale { "stale" } else { "reconciled" };
        } else {
            reconciliation_status = "stale";
        }
    }

    if let Some(pool) = &state.pool {
        let _ = pg_upsert_usage_rollup(
            pool,
            &UsageRollupRecord {
                tenant_id: &tenant_id,
                granularity: "monthly",
                period_start: from,
                period_end: to,
                local_units,
                stripe_units,
                last_reconciled_at,
            },
        )
        .await;
    }

    let default_currency = state
        .cloud
        .stripe_billing
        .as_ref()
        .map(|cfg| cfg.currency.as_str())
        .unwrap_or("USD");
    let default_unit_price_minor = state
        .cloud
        .stripe_billing
        .as_ref()
        .map(|cfg| cfg.unit_price_minor)
        .unwrap_or(25);
    let checkout_cfg = state.cloud.stripe_checkout.as_ref();
    let plans = commercial_plans(
        default_currency,
        checkout_cfg
            .map(|c| c.starter_price_id.clone())
            .unwrap_or_default(),
        checkout_cfg
            .map(|c| c.pro_price_id.clone())
            .unwrap_or_default(),
        checkout_cfg
            .map(|c| c.enterprise_price_id.clone())
            .unwrap_or_default(),
    );

    let total_units: u64 = buckets.iter().map(|b| b.units).sum();
    let plan = account
        .as_ref()
        .and_then(|acc| plans.iter().find(|p| p.plan_tier == acc.plan_tier));

    let effective_plan =
        plan.or_else(|| plans.first())
            .cloned()
            .unwrap_or_else(|| CommercialPlan {
                plan_tier: account
                    .as_ref()
                    .map(|a| a.plan_tier.clone())
                    .unwrap_or_else(|| "starter".to_string()),
                name: "Starter".to_string(),
                description: String::new(),
                currency: default_currency.to_string(),
                monthly_base_minor: 4_900,
                unit_price_minor: default_unit_price_minor,
                included_units: 10_000,
                stripe_price_id: String::new(),
                features: Vec::new(),
            });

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
        .unwrap_or(default_unit_price_minor);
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
        .unwrap_or_else(|| default_currency.to_string());

    let total_days = ((to - from).num_days()).max(1) as f64;
    let elapsed_days = if now <= from {
        1.0
    } else if now >= to {
        total_days
    } else {
        ((now - from).num_seconds() as f64 / 86_400.0).max(1.0)
    };
    let burn_rate_per_day = (local_units as f64 / elapsed_days).round() as u64;
    let projected_cycle_units = if now >= to {
        local_units
    } else {
        ((local_units as f64 / elapsed_days) * total_days).round() as u64
    };
    let projected_overage_units =
        projected_cycle_units.saturating_sub(effective_plan.included_units);
    let projected_overage_cost_minor = i64::try_from(projected_overage_units)
        .unwrap_or(i64::MAX)
        .saturating_mul(effective_plan.unit_price_minor);
    let projected_cycle_cost_minor = effective_plan
        .monthly_base_minor
        .saturating_add(projected_overage_cost_minor);
    let usage_percent = if effective_plan.included_units > 0 {
        ((local_units as f64 / effective_plan.included_units as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let divergence_units = stripe_units
        .map(|s| local_units as i64 - s as i64)
        .unwrap_or(0);
    let sync_lag_seconds = last_reconciled_at.map(|ts| (now - ts).num_seconds().max(0));

    let mut all_days: BTreeMap<String, ()> = BTreeMap::new();
    for k in daily_local.keys() {
        all_days.insert(k.clone(), ());
    }
    for k in daily_stripe.keys() {
        all_days.insert(k.clone(), ());
    }
    let mut cum_local = 0u64;
    let mut cum_stripe = 0u64;
    let has_stripe_series = !daily_stripe.is_empty();
    let series: Vec<UsageSeriesPoint> = all_days
        .into_keys()
        .map(|day| {
            cum_local = cum_local.saturating_add(*daily_local.get(&day).unwrap_or(&0));
            let s_val = if has_stripe_series {
                cum_stripe = cum_stripe.saturating_add(*daily_stripe.get(&day).unwrap_or(&0));
                Some(cum_stripe)
            } else {
                None
            };
            UsageSeriesPoint {
                date: day,
                local_units: cum_local,
                stripe_units: s_val,
            }
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-usage/v1",
            "tenant_id": tenant_id,
            "cycle": cycle_key,
            "period_start": from,
            "period_end": to,
            "plan_tier": account.as_ref().map(|a| a.plan_tier.as_str()),
            "plan_name": plan.map(|p| p.name.as_str()),
            "status": account.as_ref().map(|a| a.status.as_str()).unwrap_or("unconfigured"),
            "granularity": granularity,
            "from": from.to_rfc3339(),
            "to": to.to_rfc3339(),
            "currency": currency,
            "local_units": local_units,
            "total_units": total_units,
            "included_units": included_units,
            "overage_units": overage_units,
            "stripe_units": stripe_units,
            "divergence_units": divergence_units,
            "usage_percent": usage_percent,
            "quota_utilization_pct": quota_utilization_pct,
            "monthly_base_minor": monthly_base_minor,
            "unit_price_minor": unit_price_minor,
            "overage_cost_minor": overage_cost_minor,
            "estimated_cost_minor": estimated_cost_minor,
            "burn_rate_per_day": burn_rate_per_day,
            "projected_cycle_units": projected_cycle_units,
            "projected_cycle_cost_minor": projected_cycle_cost_minor,
            "reconciliation_status": reconciliation_status,
            "stale": stale,
            "last_reconciled_at": last_reconciled_at,
            "sync_lag_seconds": sync_lag_seconds,
            "reconciliation_error": reconciliation_error,
            "series": series,
            "buckets": buckets,
        })),
    )
        .into_response()
}

/// `GET /v1/billing/invoices`: return paginated settled and open invoices for the
/// authenticated tenant under PostgreSQL `FORCE ROW LEVEL SECURITY`, including
/// `hosted_invoice_url` and `invoice_pdf_url` when available from Stripe.
pub async fn billing_invoices_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingRead>,
    headers: HeaderMap,
    Query(query): Query<InvoicesQuery>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != tenant_id {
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

    let (mut invoices, has_more) = if let Some(pool) = &state.pool {
        let cursor_ref = cursor.as_ref().map(|(ts, id)| (*ts, id.as_str()));
        match pg_list_tenant_invoices(pool, &tenant_id, i64::from(limit), cursor_ref).await {
            Ok(res) => res,
            Err(err) => {
                tracing::error!(tenant_id = %tenant_id, error = %err, "postgres invoice lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to query tenant invoices"})),
                )
                    .into_response();
            }
        }
    } else if let Some(ledger) = &state.cloud.billing_ledger {
        let mut items: Vec<InvoiceRecord> = ledger
            .list_invoices_for_tenant(&tenant_id)
            .into_iter()
            .map(|inv| {
                let updated_at = inv.settled_at.unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
                InvoiceRecord {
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
                    hosted_invoice_url: inv.hosted_invoice_url,
                    invoice_pdf_url: inv.invoice_pdf_url,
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
    } else {
        (Vec::new(), false)
    };

    // Best-effort enrichment from Stripe if any invoice is missing URLs or local list is empty.
    let needs_enrichment = (cursor.is_none() && invoices.is_empty())
        || invoices
            .iter()
            .any(|inv| inv.hosted_invoice_url.is_none() || inv.invoice_pdf_url.is_none());
    if needs_enrichment {
        if let Some(stripe_client) = &state.cloud.stripe_client {
            if let Ok(Some(acc)) = load_tenant_account(&state, &tenant_id).await {
                if let Ok(remote) = stripe_client
                    .list_customer_invoices(&acc.stripe_customer_id, 25)
                    .await
                {
                    let mut by_id: BTreeMap<String, StripeInvoiceRecord> = remote
                        .into_iter()
                        .map(|r| (r.stripe_invoice_id.clone(), r))
                        .collect();
                    for inv in &mut invoices {
                        if let Some(r) = by_id.remove(&inv.stripe_invoice_id) {
                            if inv.hosted_invoice_url.is_none() {
                                inv.hosted_invoice_url = r.hosted_invoice_url;
                            }
                            if inv.invoice_pdf_url.is_none() {
                                inv.invoice_pdf_url = r.invoice_pdf_url;
                            }
                        }
                    }
                    if cursor.is_none() && invoices.is_empty() {
                        for (_, r) in by_id {
                            let settled_at = r
                                .settled_at
                                .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0));
                            let updated_at = settled_at
                                .or_else(|| DateTime::<Utc>::from_timestamp(r.created_at, 0))
                                .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
                            invoices.push(InvoiceRecord {
                                stripe_invoice_id: r.stripe_invoice_id,
                                tenant_id: tenant_id.clone(),
                                stripe_customer_id: r.stripe_customer_id,
                                stripe_payment_intent_id: None,
                                status: r.status,
                                collects_payment: true,
                                currency: r.currency,
                                total_minor: r.total_minor,
                                settled_at,
                                updated_at,
                                hosted_invoice_url: r.hosted_invoice_url,
                                invoice_pdf_url: r.invoice_pdf_url,
                            });
                        }
                    }
                }
            }
        }
    }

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
            "tenant_id": tenant_id,
            "invoices": invoices,
            "next_cursor": next_cursor,
            "has_more": has_more,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaAlertRuleInput {
    pub threshold_percent: i32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_alert_channel")]
    pub channel: String,
    #[serde(default)]
    pub destination: String,
}

fn default_true() -> bool {
    true
}

fn default_alert_channel() -> String {
    "email".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaAlertsPutInput {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub thresholds: Vec<QuotaAlertRuleInput>,
}

fn validate_alert_destination(channel: &str, destination: &str) -> Result<(), &'static str> {
    let dest = destination.trim();
    match channel {
        "email" => {
            if dest.is_empty() || dest.len() > 254 || !dest.contains('@') || dest.contains(' ') {
                return Err("valid email destination is required for enabled email alerts");
            }
            let parts: Vec<&str> = dest.split('@').collect();
            if parts.len() != 2 || parts[0].is_empty() || !parts[1].contains('.') {
                return Err("valid email destination is required for enabled email alerts");
            }
            Ok(())
        }
        "webhook" => {
            crate::meter_worker::validate_webhook_url_static(dest)?;
            Ok(())
        }
        _ => Err("unsupported alert channel; expected 'email' or 'webhook'"),
    }
}

/// `GET /v1/billing/alerts`: return configured quota alert thresholds for the authenticated tenant.
pub async fn billing_get_alerts_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingRead>,
    headers: HeaderMap,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-tenant billing alerts access is forbidden"})),
            )
                .into_response();
        }
    }

    let rules = if let Some(pool) = &state.pool {
        match pg_get_quota_alerts(pool, &tenant_id).await {
            Ok(rows) if !rows.is_empty() => rows
                .into_iter()
                .map(|r| QuotaAlertRule {
                    threshold_percent: r.threshold_percent,
                    enabled: r.enabled,
                    channel: r.channel,
                    destination: r.destination,
                    last_triggered_cycle: r.last_triggered_cycle,
                    last_triggered_at: r.last_triggered_at,
                })
                .collect(),
            Ok(_) => state.cloud.quota_alerts.get_rules(&tenant_id),
            Err(err) => {
                tracing::error!(tenant_id = %tenant_id, error = %err, "postgres quota alerts lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to load quota alerts"})),
                )
                    .into_response();
            }
        }
    } else {
        state.cloud.quota_alerts.get_rules(&tenant_id)
    };

    let (current_cycle, _, _) = current_cycle_window(Utc::now());
    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-alerts/v1",
            "tenant_id": tenant_id,
            "cycle": current_cycle,
            "thresholds": rules,
        })),
    )
        .into_response()
}

/// `PUT /v1/billing/alerts`: validate and persist quota alert thresholds for the authenticated tenant.
pub async fn billing_put_alerts_http(
    State(state): State<AppState>,
    caller: ScopedCaller<BillingManage>,
    headers: HeaderMap,
    Json(input): Json<QuotaAlertsPutInput>,
) -> axum::response::Response {
    let tenant_id = caller.tenant_id();
    if let Some(hdr_tenant) = header_text(&headers, "x-arkhe-tenant") {
        if hdr_tenant != tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cross-tenant billing alerts access is forbidden"})),
            )
                .into_response();
        }
    }
    if let Some(req_tenant) = &input.tenant_id {
        if req_tenant != &tenant_id {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "cannot modify quota alerts for another tenant"})),
            )
                .into_response();
        }
    }
    if input.thresholds.len() > 20 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "at most 20 quota alert thresholds are allowed"})),
        )
            .into_response();
    }

    let email_relay_configured = state
        .cloud
        .alert_email_relay_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|v| !v.is_empty())
        || std::env::var("ARKHE_ALERT_EMAIL_RELAY_URL")
            .ok()
            .is_some_and(|v| !v.trim().is_empty());

    let mut seen_pcts = HashSet::new();
    let mut validated: Vec<QuotaAlertRule> = Vec::with_capacity(input.thresholds.len());
    for item in input.thresholds {
        if !(1..=100).contains(&item.threshold_percent) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "threshold_percent must be an integer between 1 and 100"})),
            )
                .into_response();
        }
        let pct = item.threshold_percent as u8;
        if !seen_pcts.insert(pct) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("duplicate threshold_percent {pct}")})),
            )
                .into_response();
        }
        let channel = item.channel.trim().to_ascii_lowercase();
        if !matches!(channel.as_str(), "email" | "webhook") {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "channel must be 'email' or 'webhook'"})),
            )
                .into_response();
        }
        if channel == "email" && !email_relay_configured {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "email alert channel is not available because ARKHE_ALERT_EMAIL_RELAY_URL is not configured"
                })),
            )
                .into_response();
        }
        if item.enabled || !item.destination.trim().is_empty() {
            if let Err(msg) = validate_alert_destination(&channel, &item.destination) {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
            }
        }
        validated.push(QuotaAlertRule {
            threshold_percent: pct,
            enabled: item.enabled,
            channel,
            destination: item.destination.trim().to_string(),
            last_triggered_cycle: None,
            last_triggered_at: None,
        });
    }
    validated.sort_by_key(|r| r.threshold_percent);

    state.cloud.quota_alerts.set_rules(&tenant_id, validated);
    let persisted = state.cloud.quota_alerts.get_rules(&tenant_id);

    if let Some(pool) = &state.pool {
        let rows: Vec<QuotaAlertRow> = persisted
            .iter()
            .map(|r| QuotaAlertRow {
                tenant_id: tenant_id.clone(),
                threshold_percent: r.threshold_percent,
                enabled: r.enabled,
                channel: r.channel.clone(),
                destination: r.destination.clone(),
                last_triggered_cycle: r.last_triggered_cycle.clone(),
                last_triggered_at: r.last_triggered_at,
            })
            .collect();
        if let Err(err) = pg_replace_quota_alerts(pool, &tenant_id, &rows).await {
            tracing::error!(tenant_id = %tenant_id, error = %err, "failed to persist quota alerts under RLS");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to persist quota alerts"})),
            )
                .into_response();
        }
    }

    let (current_cycle, _, _) = current_cycle_window(Utc::now());
    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-alerts/v1",
            "tenant_id": tenant_id,
            "cycle": current_cycle,
            "thresholds": persisted,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_buckets_from_daily_handles_empty_window() {
        let daily: BTreeMap<String, u64> = BTreeMap::new();
        assert!(usage_buckets_from_daily(&daily, false).is_empty());
        assert!(usage_buckets_from_daily(&daily, true).is_empty());
    }

    #[test]
    fn usage_buckets_from_daily_preserves_ascending_daily_order() {
        let mut daily = BTreeMap::new();
        daily.insert("2026-12-05".to_string(), 1);
        daily.insert("2026-11-20".to_string(), 4);
        daily.insert("2026-12-02".to_string(), 2);

        let buckets = usage_buckets_from_daily(&daily, false);
        assert_eq!(
            buckets,
            vec![
                UsageBucket {
                    bucket: "2026-11-20".to_string(),
                    units: 4,
                },
                UsageBucket {
                    bucket: "2026-12-02".to_string(),
                    units: 2,
                },
                UsageBucket {
                    bucket: "2026-12-05".to_string(),
                    units: 1,
                },
            ]
        );
    }

    #[test]
    fn usage_buckets_from_daily_rolls_up_multi_month_with_saturation() {
        let mut daily = BTreeMap::new();
        daily.insert("2026-11-15".to_string(), 3);
        daily.insert("2026-11-30".to_string(), 7);
        daily.insert("2026-12-01".to_string(), u64::MAX - 1);
        daily.insert("2026-12-02".to_string(), 10);
        daily.insert("2027-01-03".to_string(), 5);

        let buckets = usage_buckets_from_daily(&daily, true);
        assert_eq!(
            buckets,
            vec![
                UsageBucket {
                    bucket: "2026-11".to_string(),
                    units: 10,
                },
                UsageBucket {
                    bucket: "2026-12".to_string(),
                    units: u64::MAX,
                },
                UsageBucket {
                    bucket: "2027-01".to_string(),
                    units: 5,
                },
            ]
        );
    }

    fn assert_valid_w3c_traceparent(raw: &str, expected_trace_id: &str) {
        let parts: Vec<&str> = raw.split('-').collect();
        assert_eq!(
            parts.len(),
            4,
            "traceparent deve ter 4 segmentos W3C (00-<32hex>-<16hex>-<2hex>), obtido: {raw}"
        );
        assert_eq!(parts[0], "00", "versão W3C inválida em traceparent: {raw}");
        assert_eq!(
            parts[1].len(),
            32,
            "trace_id deve ter 32 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[1]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "trace_id deve ser hexadecimal minúsculo: {raw}"
        );
        assert_eq!(
            parts[1], expected_trace_id,
            "traceparent deve preservar o trace_id pai ativo: {raw}"
        );
        assert_eq!(
            parts[2].len(),
            16,
            "parent_id deve ter 16 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[2]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && parts[2].bytes().any(|b| b != b'0'),
            "parent_id deve ser hexadecimal minúsculo não-nulo: {raw}"
        );
        assert_eq!(
            parts[3].len(),
            2,
            "trace_flags deve ter 2 dígitos hexadecimais: {raw}"
        );
        assert!(
            parts[3]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "trace_flags deve ser hexadecimal minúsculo: {raw}"
        );
    }

    #[tokio::test]
    async fn http_stripe_client_propagates_w3c_trace_headers_on_all_outbound_calls() {
        use arkhe_platform::StripeUsageEventData;
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::Arc;
        use tracing::Instrument as _;

        static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
        TELEMETRY_INIT
            .get_or_init(|| async {
                let _ = arkhe_telemetry::init("arkhe-provenance-mcp-test", "info").await;
            })
            .await;

        struct RecordedStripeCall {
            endpoint: String,
            traceparent: Option<String>,
            tracestate: Option<String>,
        }

        #[derive(Clone, Default)]
        struct RecordedStripeTraces {
            calls: Arc<Mutex<Vec<RecordedStripeCall>>>,
        }

        let record = |st: &RecordedStripeTraces, endpoint: &str, headers: &HeaderMap| {
            let traceparent = headers
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let tracestate = headers
                .get("tracestate")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            st.calls.lock().unwrap().push(RecordedStripeCall {
                endpoint: endpoint.to_string(),
                traceparent,
                tracestate,
            });
        };

        let state = RecordedStripeTraces::default();
        let app = Router::new()
            .route(
                "/v1/customers",
                post({
                    let st = state.clone();
                    move |headers: HeaderMap| async move {
                        record(&st, "POST /v1/customers", &headers);
                        Json(json!({ "id": "cus_test_123" }))
                    }
                }),
            )
            .route(
                "/v1/checkout/sessions",
                post({
                    let st = state.clone();
                    move |headers: HeaderMap| async move {
                        record(&st, "POST /v1/checkout/sessions", &headers);
                        Json(json!({
                            "id": "cs_test_123",
                            "url": "https://checkout.stripe.com/c/pay/cs_test_123"
                        }))
                    }
                }),
            )
            .route(
                "/v1/billing_portal/sessions",
                post({
                    let st = state.clone();
                    move |headers: HeaderMap| async move {
                        record(&st, "POST /v1/billing_portal/sessions", &headers);
                        Json(json!({
                            "id": "bps_test_123",
                            "url": "https://billing.stripe.com/p/session/bps_test_123"
                        }))
                    }
                }),
            )
            .route(
                "/v1/billing/meter_events",
                post({
                    let st = state.clone();
                    move |headers: HeaderMap| async move {
                        record(&st, "POST /v1/billing/meter_events", &headers);
                        Json(json!({ "identifier": "evt_test_123" }))
                    }
                }),
            )
            .route(
                "/v1/invoices",
                get({
                    let st = state.clone();
                    move |headers: HeaderMap| async move {
                        record(&st, "GET /v1/invoices", &headers);
                        Json(json!({ "data": [] }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = StripeCheckoutConfig {
            api_base_url: format!("http://{addr}"),
            secret_key: "sk_test_w3c_trace".to_string(),
            allowed_redirect_origins: vec!["https://app.arkhe.test".to_string()],
            starter_price_id: "price_1ArkheStarterW3c01".to_string(),
            pro_price_id: "price_1ArkheProW3c00001".to_string(),
            enterprise_price_id: "price_1ArkheEntW3c00001".to_string(),
        };
        let client = HttpStripeClient::from_config(&cfg).expect("build HttpStripeClient");

        let parent_trace_id = "6af92f3577b34da6a3ce929d0e0e4736";
        let mut incoming_trace = HashMap::new();
        incoming_trace.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming_trace.insert("tracestate".to_string(), "arkhe=stripe-test".to_string());
        let stripe_span = tracing::info_span!("test.billing_api.stripe_client");
        arkhe_telemetry::restore_parent(&stripe_span, &incoming_trace);

        async {
            let customer = client
                .create_customer("tenant-w3c")
                .await
                .expect("create_customer");
            assert_eq!(customer.id, "cus_test_123");

            let checkout = client
                .create_checkout_session(CreateCheckoutParams {
                    tenant_id: "tenant-w3c".to_string(),
                    stripe_customer_id: customer.id.clone(),
                    plan_tier: "starter".to_string(),
                    price_id: "price_starter".to_string(),
                    currency: Some("usd".to_string()),
                    success_url: "https://app.arkhe.test/success".to_string(),
                    cancel_url: "https://app.arkhe.test/cancel".to_string(),
                })
                .await
                .expect("create_checkout_session");
            assert_eq!(checkout.id, "cs_test_123");

            let portal = client
                .create_portal_session(&customer.id, "https://app.arkhe.test/billing")
                .await
                .expect("create_portal_session");
            assert_eq!(portal.id, "bps_test_123");

            let meter_payload = StripeUsagePayload {
                schema: "arkhe.stripe.usage.v1".to_string(),
                event_name: "arkhe_verified_receipts".to_string(),
                identifier: "evt_test_123".to_string(),
                timestamp: 1_765_000_000,
                payload: StripeUsageEventData {
                    stripe_customer_id: customer.id.clone(),
                    value: "1".to_string(),
                    tenant_id: "tenant-w3c".to_string(),
                    seat: "seat-1".to_string(),
                },
            };
            let meter_id = client
                .send_meter_event(&meter_payload)
                .await
                .expect("send_meter_event");
            assert_eq!(meter_id, "evt_test_123");

            let invoices = client
                .list_customer_invoices(&customer.id, 10)
                .await
                .expect("list_customer_invoices");
            assert!(invoices.is_empty());
        }
        .instrument(stripe_span)
        .await;

        let calls = state.calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            5,
            "todas as 5 chamadas HTTP de saída do HttpStripeClient devem ser observadas"
        );
        for call in calls.iter() {
            let received_tp = call.traceparent.as_deref().unwrap_or_else(|| {
                panic!(
                    "{} deve receber cabeçalho W3C traceparent válido",
                    call.endpoint
                )
            });
            assert_valid_w3c_traceparent(received_tp, parent_trace_id);
            assert_eq!(
                call.tracestate.as_deref(),
                Some("arkhe=stripe-test"),
                "{} deve propagar cabeçalho W3C tracestate",
                call.endpoint
            );
        }
    }
}
