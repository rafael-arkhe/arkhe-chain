//! Adaptador de persistência PostgreSQL (`sqlx`), constantes SQL, rollups e alertas
//! sob isolamento multi-tenant (`FORCE ROW LEVEL SECURITY` / `SET LOCAL app.tenant_id`).

use arkhe_platform::{LedgerMeterEvent, MeterOutcome, SettledInvoice, TenantBillingAccount};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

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

pub const SQL_SELECT_SUBSCRIPTION_SCD2_HISTORY: &str = "\
SELECT scd_id, tenant_id, plan_tier, status, mrr_minor, currency, churn_kind, \
       valid_from, valid_to, is_current \
FROM dim_tenant_subscription_scd2 \
WHERE tenant_id = $1 \
ORDER BY valid_from DESC, scd_id DESC \
LIMIT $2";

pub const SQL_INSERT_BILLING_REVENUE_EVENT: &str = "\
INSERT INTO fact_billing_revenue_events \
  (tenant_id, amount_minor, currency, event_kind, occurred_at, stripe_invoice_id, definition_version) \
VALUES ($1, $2, $3, $4, $5, $6, $7) \
RETURNING event_id";

pub const SQL_SELECT_TENANT_MRR_MONTHLY: &str = "\
SELECT tenant_id, currency, revenue_month, gross_revenue_minor, refund_minor, \
       med2_reversal_minor, chargeback_minor, net_revenue_minor, event_count \
FROM v_tenant_mrr_monthly \
WHERE tenant_id = $1 \
  AND revenue_month >= $2 \
  AND revenue_month < $3 \
ORDER BY revenue_month ASC, currency ASC";

pub const SQL_SELECT_TENANT_RETENTION_COHORT_MONTHLY: &str = "\
SELECT tenant_id, currency, cohort_month, activity_month, months_since_cohort, \
       cohort_initial_revenue_minor, retained_net_revenue_minor, net_retention_bps, \
       active_event_count \
FROM v_tenant_retention_cohort_monthly \
WHERE tenant_id = $1 \
  AND cohort_month >= $2 \
  AND cohort_month < $3 \
ORDER BY cohort_month ASC, activity_month ASC, currency ASC";

pub const SQL_REFRESH_REVENUE_ANALYTICS_MVS: &str = "SELECT arkhe_refresh_revenue_analytics_mvs()";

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

#[derive(Debug)]
pub enum PersistWebhookError {
    Conflict(String),
    Database(sqlx::Error),
}

/// Daily bucket returned from `billing_meter_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyUsageRow {
    pub day_start: DateTime<Utc>,
    pub local_units: u64,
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

/// Consolidated single-transaction snapshot of a tenant's quota alert rules, billing account,
/// and metered cycle usage under PostgreSQL `FORCE ROW LEVEL SECURITY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantQuotaContext {
    pub rules: Vec<QuotaAlertRow>,
    pub account: Option<TenantBillingAccount>,
    pub current_units: u64,
}

/// Candidate quota alert delivery to persist idempotently inside a single per-tenant RLS transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaAlertDeliveryCandidate {
    pub threshold_percent: u8,
    pub channel: String,
    pub destination: String,
    pub idempotency_key: String,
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

/// Linha histórica SCD Type 2 de `dim_tenant_subscription_scd2` sob `FORCE ROW LEVEL SECURITY`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantSubscriptionScd2Row {
    pub scd_id: i64,
    pub tenant_id: String,
    pub plan_tier: String,
    pub status: String,
    pub mrr_minor: i64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub churn_kind: Option<String>,
    pub valid_from: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<DateTime<Utc>>,
    pub is_current: bool,
}

/// Evento financeiro imutável a inserir em `fact_billing_revenue_events` (em centavos `i64`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BillingRevenueEventInput {
    pub tenant_id: String,
    pub amount_minor: i64,
    pub currency: String,
    pub event_kind: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_invoice_id: Option<String>,
    pub definition_version: String,
}

/// Agregado mensal de MRR e receita líquida projetado de `v_tenant_mrr_monthly` (em centavos `i64`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantMrrMonthlyRow {
    pub tenant_id: String,
    pub currency: String,
    pub revenue_month: DateTime<Utc>,
    pub gross_revenue_minor: i64,
    pub refund_minor: i64,
    pub med2_reversal_minor: i64,
    pub chargeback_minor: i64,
    pub net_revenue_minor: i64,
    pub event_count: i64,
}

/// Agregado mensal de retenção por coorte projetado de `v_tenant_retention_cohort_monthly`
/// (valores inteiros em centavos `i64` e *basis points* `net_retention_bps`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantRetentionCohortMonthlyRow {
    pub tenant_id: String,
    pub currency: String,
    pub cohort_month: DateTime<Utc>,
    pub activity_month: DateTime<Utc>,
    pub months_since_cohort: i64,
    pub cohort_initial_revenue_minor: i64,
    pub retained_net_revenue_minor: i64,
    pub net_retention_bps: i64,
    pub active_event_count: i64,
}

/// Lista o histórico SCD Type 2 de assinaturas de `tenant_id` sob `SET LOCAL app.tenant_id`.
pub async fn pg_list_subscription_scd2_history(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<TenantSubscriptionScd2Row>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(SQL_SELECT_SUBSCRIPTION_SCD2_HISTORY)
        .bind(tenant_id)
        .bind(limit.clamp(1, 500))
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| TenantSubscriptionScd2Row {
            scd_id: r.get("scd_id"),
            tenant_id: r.get("tenant_id"),
            plan_tier: r.get("plan_tier"),
            status: r.get("status"),
            mrr_minor: r.get("mrr_minor"),
            currency: r.get("currency"),
            churn_kind: r.get("churn_kind"),
            valid_from: r.get("valid_from"),
            valid_to: r.get("valid_to"),
            is_current: r.get("is_current"),
        })
        .collect())
}

/// Registra um evento financeiro append-only em `fact_billing_revenue_events` sob `FORCE RLS`.
pub async fn pg_record_billing_revenue_event(
    pool: &PgPool,
    event: &BillingRevenueEventInput,
) -> Result<i64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(&event.tenant_id)
        .execute(&mut *tx)
        .await?;
    let event_id: i64 = sqlx::query_scalar(SQL_INSERT_BILLING_REVENUE_EVENT)
        .bind(&event.tenant_id)
        .bind(event.amount_minor)
        .bind(&event.currency)
        .bind(&event.event_kind)
        .bind(event.occurred_at)
        .bind(&event.stripe_invoice_id)
        .bind(&event.definition_version)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(event_id)
}

/// Consulta séries mensais de MRR/receita líquida de `tenant_id` via view `SECURITY INVOKER`
/// `v_tenant_mrr_monthly` sob `SET LOCAL app.tenant_id`.
pub async fn pg_query_tenant_mrr_monthly(
    pool: &PgPool,
    tenant_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<TenantMrrMonthlyRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(SQL_SELECT_TENANT_MRR_MONTHLY)
        .bind(tenant_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| TenantMrrMonthlyRow {
            tenant_id: r.get("tenant_id"),
            currency: r.get("currency"),
            revenue_month: r.get("revenue_month"),
            gross_revenue_minor: r.get("gross_revenue_minor"),
            refund_minor: r.get("refund_minor"),
            med2_reversal_minor: r.get("med2_reversal_minor"),
            chargeback_minor: r.get("chargeback_minor"),
            net_revenue_minor: r.get("net_revenue_minor"),
            event_count: r.get("event_count"),
        })
        .collect())
}

/// Consulta séries mensais de retenção por coorte de `tenant_id` via view `SECURITY INVOKER`
/// `v_tenant_retention_cohort_monthly` sob `SET LOCAL app.tenant_id`.
pub async fn pg_query_tenant_retention_cohort_monthly(
    pool: &PgPool,
    tenant_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<TenantRetentionCohortMonthlyRow>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(SQL_SET_LOCAL_TENANT)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let rows = sqlx::query(SQL_SELECT_TENANT_RETENTION_COHORT_MONTHLY)
        .bind(tenant_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| TenantRetentionCohortMonthlyRow {
            tenant_id: r.get("tenant_id"),
            currency: r.get("currency"),
            cohort_month: r.get("cohort_month"),
            activity_month: r.get("activity_month"),
            months_since_cohort: r.get("months_since_cohort"),
            cohort_initial_revenue_minor: r.get("cohort_initial_revenue_minor"),
            retained_net_revenue_minor: r.get("retained_net_revenue_minor"),
            net_retention_bps: r.get("net_retention_bps"),
            active_event_count: r.get("active_event_count"),
        })
        .collect())
}

/// Atualiza concorrentemente as Materialized Views analíticas (`mv_tenant_mrr_monthly` e
/// `mv_tenant_retention_cohort_monthly`) via `arkhe_refresh_revenue_analytics_mvs()`.
pub async fn pg_refresh_revenue_analytics_mvs(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SQL_REFRESH_REVENUE_ANALYTICS_MVS)
        .execute(pool)
        .await?;
    Ok(())
}
