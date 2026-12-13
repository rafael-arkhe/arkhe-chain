//! Self-serve Stripe Checkout, Customer Portal, and commercial plan catalog API
//! with PostgreSQL `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.tenant_id`) persistence.

use arkhe_platform::{
    commercial_plans, default_plan_catalog, is_valid_plan_tier, LedgerMeterEvent, MeterOutcome,
    SettledInvoice, StripeCheckoutConfig, StripeUsagePayload, TenantBillingAccount,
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
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::Ordering;

use crate::AppState;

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
  status, collects_payment, currency, total_minor, settled_at, updated_at \
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, clock_timestamp()) \
ON CONFLICT (stripe_invoice_id) DO UPDATE SET \
  stripe_payment_intent_id = COALESCE(EXCLUDED.stripe_payment_intent_id, stripe_invoices.stripe_payment_intent_id), \
  status = EXCLUDED.status, \
  total_minor = EXCLUDED.total_minor, \
  settled_at = COALESCE(EXCLUDED.settled_at, stripe_invoices.settled_at), \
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
       status, collects_payment, currency, total_minor, settled_at, updated_at \
FROM stripe_invoices \
WHERE tenant_id = $1 \
ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC \
LIMIT $2";

pub const SQL_SELECT_INVOICES_NEXT_PAGE: &str = "\
SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id, \
       status, collects_payment, currency, total_minor, settled_at, updated_at \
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
}

/// Live Stripe REST API client over HTTPS (rustls). Never logs secret keys or card data.
pub struct HttpStripeClient {
    http: reqwest::Client,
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
            api_base_url: cfg.api_base_url.trim_end_matches('/').to_string(),
            secret_key: cfg.secret_key.clone(),
        })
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
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form)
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
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form)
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
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form)
                .send()
                .await
                .map_err(|err| {
                    anyhow::anyhow!("stripe create_portal_session request failed: {err}")
                })?;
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
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .header("Idempotency-Key", &payload.identifier)
                .form(&form)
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

/// Deterministic 64-bit PostgreSQL advisory lock key scoped to a tenant's meter sync.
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

/// Try to acquire a non-blocking per-tenant PostgreSQL advisory lock on a dedicated pooled
/// connection so multiple replicas never concurrently flush the same tenant's meter events.
pub async fn pg_try_acquire_tenant_sync_lock(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<Option<sqlx::pool::PoolConnection<sqlx::Postgres>>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let key = advisory_lock_key_for_tenant(tenant_id);
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut *conn)
        .await?;
    if acquired {
        Ok(Some(conn))
    } else {
        Ok(None)
    }
}

/// Release a previously acquired per-tenant PostgreSQL advisory lock.
pub async fn pg_release_tenant_sync_lock(
    mut conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
    tenant_id: &str,
) {
    let key = advisory_lock_key_for_tenant(tenant_id);
    let _ = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .fetch_one(&mut *conn)
        .await;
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
        })
        .collect();
    let max_len = usize::try_from(limit).unwrap_or(20);
    let has_more = records.len() > max_len;
    if has_more {
        records.truncate(max_len);
    }
    Ok((records, has_more))
}

/// Require an authenticated caller via `crate::authenticate_request` and derive `tenant_id`
/// exclusively from the verified credential. Never trusts caller-supplied `tenant_id`.
async fn require_authenticated_tenant(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<String, (StatusCode, &'static str)> {
    match crate::authenticate_request(state, headers)
        .await
        .map_err(|err| (err.status, err.code))?
    {
        Some(caller) => Ok(caller.tenant.unwrap_or(caller.seat)),
        None => {
            state
                .cloud
                .metrics
                .auth_rejected_missing
                .fetch_add(1, Ordering::Relaxed);
            Err((StatusCode::UNAUTHORIZED, "caller authentication required"))
        }
    }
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
    headers: HeaderMap,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(tid) => tid,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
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
    headers: HeaderMap,
    Json(req): Json<CreateCheckoutSessionRequest>,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(tid) => tid,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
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
    headers: HeaderMap,
    Json(req): Json<CreatePortalSessionRequest>,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(tid) => tid,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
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
    pub from: Option<String>,
    pub to: Option<String>,
    pub granularity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct InvoicesQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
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
pub async fn billing_usage_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UsageQuery>,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(tid) => tid,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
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

    let account = match load_tenant_account(&state, &tenant_id).await {
        Ok(acc) => acc,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };

    let buckets = if let Some(pool) = &state.pool {
        match pg_query_meter_usage_buckets(pool, &tenant_id, from, to, monthly).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::error!(tenant_id = %tenant_id, error = %err, "postgres usage lookup failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "failed to query tenant metered usage"})),
                )
                    .into_response();
            }
        }
    } else if let Some(ledger) = &state.cloud.billing_ledger {
        ledger
            .meter_usage_buckets_for_tenant(&tenant_id, from, to, monthly)
            .into_iter()
            .map(|(bucket, units)| UsageBucket { bucket, units })
            .collect()
    } else {
        Vec::new()
    };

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

    (
        StatusCode::OK,
        Json(json!({
            "schema": "arkhe-billing-usage/v1",
            "tenant_id": tenant_id,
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
pub async fn billing_invoices_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<InvoicesQuery>,
) -> axum::response::Response {
    let tenant_id = match require_authenticated_tenant(&state, &headers).await {
        Ok(tid) => tid,
        Err((status, msg)) => return (status, Json(json!({"error": msg}))).into_response(),
    };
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

    let (invoices, has_more) = if let Some(pool) = &state.pool {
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
