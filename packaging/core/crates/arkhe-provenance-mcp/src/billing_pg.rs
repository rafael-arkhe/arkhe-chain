//! Contratos SQLx, constantes SQL e tipos de persistência PostgreSQL com
//! isolamento multi-tenant (`FORCE ROW LEVEL SECURITY` / `SET LOCAL app.tenant_id`).

use arkhe_platform::TenantBillingAccount;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
