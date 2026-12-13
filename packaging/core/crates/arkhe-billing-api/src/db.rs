//! PostgreSQL persistence layer enforcing `FORCE ROW LEVEL SECURITY` by setting
//! `app.tenant_id` (`SELECT set_config('app.tenant_id', $1, true)`) inside every
//! database transaction before reading or writing any multi-tenant table.

use arkhe_platform::{LedgerMeterEvent, SettledInvoice, TenantBillingAccount};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosted_invoice_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoice_pdf_url: Option<String>,
}

/// Begin a tenant-scoped transaction and bind `app.tenant_id` for PostgreSQL RLS.
async fn begin_tenant_tx<'a>(
    pool: &'a PgPool,
    tenant_id: &str,
) -> Result<Transaction<'a, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Fetch `tenant_billing_accounts` for `tenant_id` under PostgreSQL RLS.
pub async fn get_tenant_account(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<Option<TenantBillingAccount>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let row = sqlx::query(
        "SELECT tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at
         FROM tenant_billing_accounts
         WHERE tenant_id = $1",
    )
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
        updated_at: r.get("updated_at"),
    }))
}

/// Upsert `tenant_billing_accounts` for `account.tenant_id` under PostgreSQL RLS.
pub async fn upsert_tenant_account(
    pool: &PgPool,
    account: &TenantBillingAccount,
) -> Result<(), sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, &account.tenant_id).await?;
    sqlx::query(
        "INSERT INTO tenant_billing_accounts (
             tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id) DO UPDATE SET
             stripe_customer_id = EXCLUDED.stripe_customer_id,
             stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, tenant_billing_accounts.stripe_subscription_id),
             plan_tier = EXCLUDED.plan_tier,
             status = EXCLUDED.status,
             updated_at = EXCLUDED.updated_at",
    )
    .bind(&account.tenant_id)
    .bind(&account.stripe_customer_id)
    .bind(&account.stripe_subscription_id)
    .bind(&account.plan_tier)
    .bind(&account.status)
    .bind(account.updated_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Persist a verified Stripe webhook audit row and optional account or invoice update
/// atomically inside a single RLS-bound transaction. Returns `Ok(false)` on replay.
pub async fn persist_webhook_atomically(
    pool: &PgPool,
    tenant_id: &str,
    stripe_event_id: &str,
    event_type: &str,
    payload_sha256: &str,
    account: Option<&TenantBillingAccount>,
    invoice: Option<&SettledInvoice>,
) -> Result<bool, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let inserted = sqlx::query(
        "INSERT INTO stripe_webhook_events (stripe_event_id, tenant_id, event_type, payload_sha256)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (stripe_event_id) DO NOTHING
         RETURNING stripe_event_id",
    )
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
        sqlx::query(
            "INSERT INTO tenant_billing_accounts (
                 tenant_id, stripe_customer_id, stripe_subscription_id, plan_tier, status, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (tenant_id) DO UPDATE SET
                 stripe_customer_id = EXCLUDED.stripe_customer_id,
                 stripe_subscription_id = COALESCE(EXCLUDED.stripe_subscription_id, tenant_billing_accounts.stripe_subscription_id),
                 plan_tier = EXCLUDED.plan_tier,
                 status = EXCLUDED.status,
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(&acc.tenant_id)
        .bind(&acc.stripe_customer_id)
        .bind(&acc.stripe_subscription_id)
        .bind(&acc.plan_tier)
        .bind(&acc.status)
        .bind(acc.updated_at)
        .execute(&mut *tx)
        .await?;
    }

    if let Some(inv) = invoice {
        sqlx::query(
            "INSERT INTO stripe_invoices (
                 stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id,
                 status, collects_payment, currency, total_minor, settled_at,
                 hosted_invoice_url, invoice_pdf_url, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, clock_timestamp())
             ON CONFLICT (stripe_invoice_id) DO UPDATE SET
                 stripe_payment_intent_id = COALESCE(EXCLUDED.stripe_payment_intent_id, stripe_invoices.stripe_payment_intent_id),
                 status = EXCLUDED.status,
                 total_minor = EXCLUDED.total_minor,
                 settled_at = COALESCE(EXCLUDED.settled_at, stripe_invoices.settled_at),
                 hosted_invoice_url = COALESCE(EXCLUDED.hosted_invoice_url, stripe_invoices.hosted_invoice_url),
                 invoice_pdf_url = COALESCE(EXCLUDED.invoice_pdf_url, stripe_invoices.invoice_pdf_url),
                 updated_at = clock_timestamp()",
        )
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
        .await?;
    }

    tx.commit().await?;
    Ok(true)
}

/// Fetch unsent `billing_meter_events` rows for a single tenant under PostgreSQL RLS.
pub async fn fetch_unsent_meter_events_for_tenant(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<LedgerMeterEvent>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        "SELECT tenant_id, seat, idempotency_key, receipt_id, overall, units, recorded_at, stripe_usage_record_id
         FROM billing_meter_events
         WHERE tenant_id = $1 AND stripe_usage_record_id IS NULL
         ORDER BY id ASC
         LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let units_i64: i64 = r.get("units");
            let recorded_at: DateTime<Utc> = r.get("recorded_at");
            LedgerMeterEvent {
                tenant_id: r.get("tenant_id"),
                seat: r.get("seat"),
                idempotency_key: r.get("idempotency_key"),
                receipt_id: r.get("receipt_id"),
                overall: r.get("overall"),
                units: u64::try_from(units_i64).unwrap_or(1),
                recorded_at,
                stripe_usage_record_id: r.get("stripe_usage_record_id"),
            }
        })
        .collect())
}

/// Mark a flushed `billing_meter_events` row with `stripe_usage_record_id` under PostgreSQL RLS.
pub async fn mark_meter_event_synced_db(
    pool: &PgPool,
    tenant_id: &str,
    idempotency_key: &str,
    stripe_usage_record_id: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let res = sqlx::query(
        "UPDATE billing_meter_events
         SET stripe_usage_record_id = $1
         WHERE tenant_id = $2 AND idempotency_key = $3 AND stripe_usage_record_id IS NULL",
    )
    .bind(stripe_usage_record_id)
    .bind(tenant_id)
    .bind(idempotency_key)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// Count total metered units for `tenant_id` under PostgreSQL RLS.
pub async fn count_meter_events_for_tenant(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<u64, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let row = sqlx::query(
        "SELECT COALESCE(SUM(units), 0)::bigint AS total
         FROM billing_meter_events
         WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let total: i64 = row.get("total");
    Ok(u64::try_from(total).unwrap_or(0))
}

/// Count metered units for `tenant_id` inside `[period_start, period_end)` under PostgreSQL RLS.
pub async fn count_meter_events_in_window(
    pool: &PgPool,
    tenant_id: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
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

/// Daily bucket returned from `billing_meter_events` or `billing_usage_rollups`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyUsageRow {
    pub day_start: DateTime<Utc>,
    pub local_units: u64,
}

/// Aggregate daily local metered units for `tenant_id` inside `[period_start, period_end)` under RLS.
pub async fn daily_meter_events_in_window(
    pool: &PgPool,
    tenant_id: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<Vec<DailyUsageRow>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        "SELECT date_trunc('day', recorded_at) AS day_start,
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

/// Aggregate metered units for `tenant_id` in `[from, to)` grouped by UTC day or month
/// under PostgreSQL `FORCE ROW LEVEL SECURITY`.
pub async fn query_meter_usage_buckets(
    pool: &PgPool,
    tenant_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    monthly: bool,
) -> Result<Vec<UsageBucket>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let query_str = if monthly {
        "SELECT to_char(date_trunc('month', recorded_at AT TIME ZONE 'UTC'), 'YYYY-MM') AS bucket,
                COALESCE(SUM(units), 0)::bigint AS total
         FROM billing_meter_events
         WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3
         GROUP BY 1
         ORDER BY 1 ASC"
    } else {
        "SELECT to_char(date_trunc('day', recorded_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS bucket,
                COALESCE(SUM(units), 0)::bigint AS total
         FROM billing_meter_events
         WHERE tenant_id = $1 AND recorded_at >= $2 AND recorded_at < $3
         GROUP BY 1
         ORDER BY 1 ASC"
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
pub async fn upsert_usage_rollup(
    pool: &PgPool,
    record: &UsageRollupRecord<'_>,
) -> Result<(), sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, record.tenant_id).await?;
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
    .bind(record.stripe_units.map(|v| i64::try_from(v).unwrap_or(i64::MAX)))
    .bind(record.last_reconciled_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// List invoices for `tenant_id` from `stripe_invoices` under PostgreSQL RLS.
pub async fn list_invoices_for_tenant(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
) -> Result<Vec<SettledInvoice>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let rows = sqlx::query(
        "SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id,
                status, collects_payment, currency, total_minor, settled_at,
                hosted_invoice_url, invoice_pdf_url
         FROM stripe_invoices
         WHERE tenant_id = $1
         ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC
         LIMIT $2",
    )
    .bind(tenant_id)
    .bind(limit.clamp(1, 100))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| SettledInvoice {
            schema: arkhe_platform::CLOUD_INVOICE_SCHEMA.to_string(),
            status: r.get("status"),
            collects_payment: r.get("collects_payment"),
            tenant_id: r.get("tenant_id"),
            stripe_customer_id: r.get("stripe_customer_id"),
            stripe_invoice_id: r.get("stripe_invoice_id"),
            stripe_payment_intent_id: r.get("stripe_payment_intent_id"),
            settled_at: r.get("settled_at"),
            currency: r.get("currency"),
            unit_price_minor: 0,
            lines: Vec::new(),
            total_minor: r.get("total_minor"),
            hosted_invoice_url: r.get("hosted_invoice_url"),
            invoice_pdf_url: r.get("invoice_pdf_url"),
        })
        .collect())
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
pub async fn get_quota_alerts(
    pool: &PgPool,
    tenant_id: &str,
) -> Result<Vec<QuotaAlertRow>, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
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
pub async fn replace_quota_alerts(
    pool: &PgPool,
    tenant_id: &str,
    rules: &[QuotaAlertRow],
) -> Result<(), sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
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
pub async fn record_quota_alert_delivery(
    pool: &PgPool,
    tenant_id: &str,
    cycle_key: &str,
    threshold_percent: u8,
    channel: &str,
    destination: &str,
    idempotency_key: &str,
) -> Result<bool, sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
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

/// List `stripe_invoices` for `tenant_id` under PostgreSQL `FORCE ROW LEVEL SECURITY`,
/// ordered by `COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC` with keyset pagination.
pub async fn list_tenant_invoices(
    pool: &PgPool,
    tenant_id: &str,
    limit: i64,
    cursor: Option<(DateTime<Utc>, &str)>,
) -> Result<(Vec<InvoiceRecord>, bool), sqlx::Error> {
    let mut tx = begin_tenant_tx(pool, tenant_id).await?;
    let fetch_limit = limit.saturating_add(1);
    let rows = if let Some((cursor_ts, cursor_id)) = cursor {
        sqlx::query(
            "SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id,
                    status, collects_payment, currency, total_minor, settled_at, updated_at,
                    hosted_invoice_url, invoice_pdf_url
             FROM stripe_invoices
             WHERE tenant_id = $1
               AND (COALESCE(settled_at, updated_at), stripe_invoice_id) < ($2, $3)
             ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC
             LIMIT $4",
        )
        .bind(tenant_id)
        .bind(cursor_ts)
        .bind(cursor_id)
        .bind(fetch_limit)
        .fetch_all(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "SELECT stripe_invoice_id, tenant_id, stripe_customer_id, stripe_payment_intent_id,
                    status, collects_payment, currency, total_minor, settled_at, updated_at,
                    hosted_invoice_url, invoice_pdf_url
             FROM stripe_invoices
             WHERE tenant_id = $1
             ORDER BY COALESCE(settled_at, updated_at) DESC, stripe_invoice_id DESC
             LIMIT $2",
        )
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
