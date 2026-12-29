//! Self-serve Stripe Checkout, Customer Portal, and commercial plan catalog API
//! with PostgreSQL `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.tenant_id`) persistence.

use arkhe_platform::{
    commercial_plans, default_plan_catalog, is_valid_plan_tier, CommercialPlan,
    TenantBillingAccount, BILLING_ACCOUNT_SCHEMA,
};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};

use crate::meter_worker::{current_cycle_window, QuotaAlertRule};
use crate::{AppState, BillingManage, BillingRead, ScopedCaller};

pub use crate::billing_pg::{
    advisory_lock_key_for_tenant, pg_batch_eval_quota_alerts, pg_batch_get_tenant_entitlements,
    pg_claim_unsent_meter_tenants, pg_count_meter_events_in_window,
    pg_daily_meter_events_in_window, pg_discover_unsent_meter_tenants,
    pg_fetch_unsent_meter_events_for_tenant, pg_get_billing_account, pg_get_quota_alerts,
    pg_list_quota_alert_tenants, pg_list_tenant_invoices, pg_load_tenant_quota_context,
    pg_mark_meter_event_synced, pg_mark_meter_events_synced_batch, pg_query_meter_usage_buckets,
    pg_record_meter_event, pg_record_quota_alert_deliveries_for_tenant,
    pg_record_quota_alert_delivery, pg_record_tenant_quota_alert_deliveries,
    pg_record_webhook_and_account, pg_record_webhook_and_account_with_metadata,
    pg_record_webhook_atomically, pg_record_webhook_atomically_with_metadata,
    pg_release_meter_tenant_lease, pg_replace_quota_alerts, pg_resolve_tenant_by_stripe_customer,
    pg_tx_record_fact_revenue_event, pg_tx_upsert_subscription_scd2, pg_upsert_billing_account,
    pg_upsert_usage_rollup, usage_buckets_from_daily, BatchQuotaAlertEvalRow, DailyUsageRow,
    InvoiceRecord, PersistWebhookError, QuotaAlertDeliveryCandidate, QuotaAlertDeliveryInput,
    QuotaAlertRow, SubscriptionScd2Metadata, TenantQuotaContext, UsageBucket, UsageRollupRecord,
    BATCH_TENANT_CHUNK_SIZE, DEFAULT_REVENUE_DEFINITION_VERSION, SQL_BATCH_EVAL_QUOTA_ALERTS,
    SQL_BATCH_GET_TENANT_ENTITLEMENTS, SQL_CLAIM_UNSENT_METER_TENANTS,
    SQL_CLOSE_CURRENT_SUBSCRIPTION_SCD2, SQL_DISCOVER_UNSENT_METER_TENANTS,
    SQL_INSERT_FACT_REVENUE_EVENT, SQL_INSERT_METER_EVENT, SQL_INSERT_SUBSCRIPTION_SCD2,
    SQL_INSERT_WEBHOOK_EVENT, SQL_LIST_QUOTA_ALERT_TENANTS, SQL_MARK_METER_EVENTS_SYNCED_BATCH,
    SQL_MARK_METER_EVENT_SYNCED, SQL_RELEASE_METER_TENANT_LEASE, SQL_SELECT_BILLING_ACCOUNT,
    SQL_SELECT_CURRENT_SUBSCRIPTION_SCD2, SQL_SELECT_INVOICES_FIRST_PAGE,
    SQL_SELECT_INVOICES_NEXT_PAGE, SQL_SELECT_METER_EVENT_BY_KEY, SQL_SELECT_UNSENT_METER_EVENTS,
    SQL_SELECT_USAGE_BUCKETS_DAY, SQL_SELECT_USAGE_BUCKETS_MONTH, SQL_SET_LOCAL_TENANT,
    SQL_UPSERT_BILLING_ACCOUNT, SQL_UPSERT_BILLING_ACCOUNT_STRICT, SQL_UPSERT_STRIPE_INVOICE,
};
pub use crate::billing_stripe::{
    CachedSummaryResult, CreateCheckoutParams, HttpStripeClient, MeterEventSummaryBucket,
    MeterEventSummaryRequest, MeterEventSummaryResponse, StripeApiClient, StripeApiError,
    StripeCheckoutSession, StripeCustomer, StripeInvoiceRecord, StripePortalSession,
    StripeSummaryCache, MAX_STRIPE_RESPONSE_BYTES,
};
pub use arkhe_platform::LedgerMeterEvent;

fn billing_error_response(
    status: StatusCode,
    code: &'static str,
    msg: impl Into<String>,
) -> axum::response::Response {
    (status, Json(json!({ "code": code, "error": msg.into() }))).into_response()
}

async fn load_tenant_account(
    state: &AppState,
    tenant_id: &str,
) -> Result<Option<TenantBillingAccount>, (StatusCode, &'static str, String)> {
    if let Some(pool) = &state.pool {
        return pg_get_billing_account(pool, tenant_id)
            .await
            .map_err(|err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BILLING_STORE_UNAVAILABLE",
                    format!("billing store error: {err}"),
                )
            });
    }
    match &state.cloud.billing_ledger {
        Some(ledger) => ledger.get_account(tenant_id).map_err(|err| {
            tracing::error!(tenant_id = %tenant_id, error = %err, "billing ledger account lookup failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "BILLING_LEDGER_UNAVAILABLE",
                format!("billing ledger unavailable: {err}"),
            )
        }),
        None => Ok(None),
    }
}

async fn persist_tenant_account(
    state: &AppState,
    account: &TenantBillingAccount,
) -> Result<TenantBillingAccount, (StatusCode, &'static str, String)> {
    if let Some(ledger) = &state.cloud.billing_ledger {
        ledger.upsert_account(account.clone()).map_err(|err| {
            let msg = err.to_string();
            if msg.contains("poisoned") {
                tracing::error!(tenant_id = %account.tenant_id, error = %err, "billing ledger upsert failed (poisoned)");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BILLING_LEDGER_UNAVAILABLE",
                    format!("billing ledger unavailable: {err}"),
                )
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "BILLING_LEDGER_ERROR",
                    msg,
                )
            }
        })?;
    }
    if let Some(pool) = &state.pool {
        return pg_upsert_billing_account(pool, account)
            .await
            .map_err(|err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BILLING_STORE_UNAVAILABLE",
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
        Err((status, code, msg)) => billing_error_response(status, code, msg),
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
    crate::http_error::StrictJson(req): crate::http_error::StrictJson<CreateCheckoutSessionRequest>,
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
        Err((status, code, msg)) => return billing_error_response(status, code, msg),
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
            if let Err((status, code, msg)) = persist_tenant_account(&state, &initial_account).await
            {
                return billing_error_response(status, code, msg);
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
    crate::http_error::StrictJson(req): crate::http_error::StrictJson<CreatePortalSessionRequest>,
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
        Err((status, code, msg)) => return billing_error_response(status, code, msg),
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
        Err((status, code, msg)) => return billing_error_response(status, code, msg),
    };

    let local_usage_fut = async {
        let mut daily_local: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(pool) = &state.pool {
            let rows = pg_daily_meter_events_in_window(pool, &tenant_id, from, to)
                .await
                .map_err(|err| {
                    tracing::error!(tenant_id = %tenant_id, error = %err, "postgres usage lookup failed");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "BILLING_STORE_ERROR",
                        "failed to query tenant metered usage".to_string(),
                    )
                })?;
            let mut total = 0u64;
            for row in rows {
                let day_key = row.day_start.format("%Y-%m-%d").to_string();
                let entry = daily_local.entry(day_key).or_insert(0);
                *entry = entry.saturating_add(row.local_units);
                total = total.saturating_add(row.local_units);
            }
            let buckets = usage_buckets_from_daily(&daily_local, monthly);
            Ok::<(Vec<UsageBucket>, BTreeMap<String, u64>, u64), (StatusCode, &'static str, String)>(
                (buckets, daily_local, total),
            )
        } else if let Some(ledger) = &state.cloud.billing_ledger {
            let buckets: Vec<UsageBucket> = ledger
                .meter_usage_buckets_for_tenant(&tenant_id, from, to, monthly)
                .map_err(|err| {
                    tracing::error!(tenant_id = %tenant_id, error = %err, "billing ledger usage buckets lookup failed");
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "BILLING_LEDGER_UNAVAILABLE",
                        format!("billing ledger unavailable: {err}"),
                    )
                })?
                .into_iter()
                .map(|(bucket, units)| UsageBucket { bucket, units })
                .collect();
            let evs = ledger
                .meter_events_in_window(&tenant_id, from, to)
                .map_err(|err| {
                    tracing::error!(tenant_id = %tenant_id, error = %err, "billing ledger usage window lookup failed");
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "BILLING_LEDGER_UNAVAILABLE",
                        format!("billing ledger unavailable: {err}"),
                    )
                })?;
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
        Err((status, code, msg)) => return billing_error_response(status, code, msg),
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
        let ledger_invoices = match ledger.list_invoices_for_tenant(&tenant_id) {
            Ok(invs) => invs,
            Err(err) => {
                tracing::error!(tenant_id = %tenant_id, error = %err, "billing ledger invoice lookup failed");
                return billing_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "BILLING_LEDGER_UNAVAILABLE",
                    format!("billing ledger unavailable: {err}"),
                );
            }
        };
        let mut items: Vec<InvoiceRecord> = ledger_invoices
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
    crate::http_error::StrictJson(input): crate::http_error::StrictJson<QuotaAlertsPutInput>,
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

/// Consumidor de billing do Walking Skeleton "Cobrar R$ 1,00".
///
/// Executa a cadeia determinística `Candidate Act -> SINGLE_USE -> V1/H5 -> Ring 6 -> G0`
/// contra um [`arkhe_platform::ChargeSink`] (Stripe ou Pix Automático / MED 2.0) e registra
/// o evento de medição idempotente no [`arkhe_platform::BillingLedger`] apenas após a
/// aprovação `G0GateDecision::Allow`.
pub fn execute_cobrar_1_real_skeleton(
    engine: &arkhe_platform::DeterministicChargeEngine,
    ledger: &arkhe_platform::BillingLedger,
    act: &arkhe_platform::ChargeCandidateAct,
    token: &arkhe_platform::SingleUseChargeToken,
    sink: &dyn arkhe_platform::ChargeSink,
    now_unix: i64,
) -> Result<arkhe_platform::ChargeReceiptV1H5, arkhe_platform::ChargeError> {
    let receipt = engine.execute(act, token, sink, now_unix)?;
    receipt.verify_integrity()?;
    let recorded_at = DateTime::<Utc>::from_timestamp(now_unix, 0).unwrap_or_else(Utc::now);
    let rail_seat = match receipt.psp_rail {
        arkhe_platform::PspRail::Stripe => "walking-skeleton-stripe",
        arkhe_platform::PspRail::PixAutomaticoMed2 => "walking-skeleton-pix-med2",
    };
    let meter_event = arkhe_platform::LedgerMeterEvent {
        tenant_id: receipt.tenant_id.clone(),
        seat: rail_seat.to_string(),
        idempotency_key: format!("single_use:{}", receipt.single_use_nonce_hex),
        receipt_id: receipt.receipt_id.clone(),
        overall: "PASS".to_string(),
        units: 1,
        recorded_at,
        stripe_usage_record_id: Some(receipt.settlement.provider_tx_id.clone()),
    };
    ledger.record_event(meter_event).map_err(|err| {
        arkhe_platform::ChargeError::ReceiptIntegrityFailure(format!(
            "falha ao registrar recibo V1/H5 no BillingLedger: {err}"
        ))
    })?;
    Ok(receipt)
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
        use arkhe_platform::{StripeCheckoutConfig, StripeUsageEventData, StripeUsagePayload};
        use axum::routing::{get, post};
        use axum::Router;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};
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

        {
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

        // --- Casos negativos de segurança HTTP (anti-SSRF, bloqueio de 302 e teto de 2 MiB) ---

        // 1. Rejeição de URLs SSRF (link-local, metadados, userinfo e HTTP não-loopback).
        for forbidden_url in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "https://[fe80::1]",
            "https://metadata.google.internal",
            "https://user:pass@api.stripe.com",
            "http://api.stripe.com",
        ] {
            let mut bad_cfg = cfg.clone();
            bad_cfg.api_base_url = forbidden_url.to_string();
            assert!(
                HttpStripeClient::from_config(&bad_cfg).is_err(),
                "HttpStripeClient deve rejeitar URL proibida: {forbidden_url}"
            );
        }

        // 2. Bloqueio de redirecionamento HTTP 302 sem vazar Authorization Stripe.
        let leaked_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let leaked_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let leak_app = Router::new().route(
            "/leak",
            post({
                let leaked_auth = Arc::clone(&leaked_auth);
                let leaked_hits = Arc::clone(&leaked_hits);
                move |headers: HeaderMap| async move {
                    leaked_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
                        *leaked_auth.lock().unwrap() = auth.to_str().ok().map(str::to_string);
                    }
                    Json(json!({ "id": "cus_leaked" }))
                }
            })
            .get({
                let leaked_auth = Arc::clone(&leaked_auth);
                let leaked_hits = Arc::clone(&leaked_hits);
                move |headers: HeaderMap| async move {
                    leaked_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
                        *leaked_auth.lock().unwrap() = auth.to_str().ok().map(str::to_string);
                    }
                    Json(json!({ "id": "cus_leaked" }))
                }
            }),
        );
        let leak_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leak_addr = leak_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(leak_listener, leak_app).await;
        });

        let redirect_target = format!("http://{leak_addr}/leak");
        let redirect_app = Router::new().route(
            "/v1/customers",
            post({
                let target = redirect_target.clone();
                move || async move {
                    (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, target)],
                    )
                }
            }),
        );
        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(redirect_listener, redirect_app).await;
        });

        let mut redirect_cfg = cfg.clone();
        redirect_cfg.api_base_url = format!("http://{redirect_addr}");
        let redirect_client =
            HttpStripeClient::from_config(&redirect_cfg).expect("build redirect HttpStripeClient");
        assert!(
            redirect_client.create_customer("tenant-302").await.is_err(),
            "HTTP 302 deve ser bloqueado pelo HttpStripeClient"
        );
        assert_eq!(
            leaked_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirecionamento HTTP 302 não deve ser seguido"
        );
        assert!(
            leaked_auth.lock().unwrap().is_none(),
            "cabeçalho Authorization do Stripe não pode vazar via redirecionamento"
        );

        // 3. Rejeição de resposta acima do teto de 2 MiB.
        let oversized_json = format!(
            "{{\"id\":\"cus_big\",\"pad\":\"{}\"}}",
            "x".repeat(crate::billing_stripe::MAX_STRIPE_RESPONSE_BYTES + 1024)
        );
        let oversized_invoices = format!(
            "{{\"data\":[],\"pad\":\"{}\"}}",
            "y".repeat(crate::billing_stripe::MAX_STRIPE_RESPONSE_BYTES + 1024)
        );
        let huge_app = Router::new()
            .route(
                "/v1/customers",
                post({
                    let body = oversized_json.clone();
                    move || async move {
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            body,
                        )
                    }
                }),
            )
            .route(
                "/v1/invoices",
                get({
                    let body = oversized_invoices.clone();
                    move || async move {
                        (
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            body,
                        )
                    }
                }),
            );
        let huge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let huge_addr = huge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(huge_listener, huge_app).await;
        });

        let mut huge_cfg = cfg.clone();
        huge_cfg.api_base_url = format!("http://{huge_addr}");
        let huge_client =
            HttpStripeClient::from_config(&huge_cfg).expect("build huge HttpStripeClient");
        assert!(
            huge_client.create_customer("tenant-big").await.is_err(),
            "resposta > 2 MiB em create_customer deve falhar de modo fail-closed"
        );
        assert!(
            huge_client
                .list_customer_invoices("cus_big", 10)
                .await
                .is_err(),
            "resposta > 2 MiB em list_customer_invoices deve falhar de modo fail-closed"
        );
    }

    #[tokio::test]
    async fn http_stripe_client_rejects_ssrf_and_insecure_api_base_urls() {
        use arkhe_core::egress::SafeEgressResolver;
        use arkhe_platform::StripeCheckoutConfig;
        use axum::routing::get;
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let make_cfg = |api_base_url: &str| StripeCheckoutConfig {
            api_base_url: api_base_url.to_string(),
            secret_key: "sk_test_hardening".to_string(),
            allowed_redirect_origins: vec!["https://app.arkhe.test".to_string()],
            starter_price_id: "price_1ArkheStarterHard01".to_string(),
            pro_price_id: "price_1ArkheProHard0001".to_string(),
            enterprise_price_id: "price_1ArkheEntHard0001".to_string(),
        };

        let forbidden = [
            "http://api.stripe.com",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254",
            "https://[::ffff:169.254.169.254]",
            "https://[fe80::1]",
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.10",
            "https://100.64.0.1",
            "https://0.0.0.0",
            "https://[::]",
            "https://[fc00::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal",
            "https://metadata.aws.internal",
            "https://metadata.azure.internal",
            "https://user:pass@api.stripe.com",
            "https://api.stripe.com?foo=bar",
            "ftp://api.stripe.com",
        ];

        for raw in forbidden {
            assert!(
                HttpStripeClient::from_config(&make_cfg(raw)).is_err(),
                "HttpStripeClient::from_config deve rejeitar api_base_url insegura/SSRF: {raw}"
            );
        }

        for allowed in ["https://api.stripe.com", "http://127.0.0.1:8080"] {
            assert!(
                HttpStripeClient::from_config(&make_cfg(allowed)).is_ok(),
                "HttpStripeClient::from_config deve aceitar api_base_url válida: {allowed}"
            );
        }

        // Valida rejeição de DNS rebinding no SafeEgressResolver canônico e no cliente Stripe.
        let strict_resolver = SafeEgressResolver::new(false);
        assert!(strict_resolver
            .validate_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "169.254.169.254:80".parse().unwrap(),
            ])
            .is_err());

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = Router::new().route(
                "/",
                get(move || {
                    let hits = Arc::clone(&hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, "ok")
                    }
                }),
            );
            let _ = axum::serve(listener, app).await;
        });

        let prod_client = HttpStripeClient::from_config(&make_cfg("https://api.stripe.com"))
            .expect("build prod HttpStripeClient");
        assert!(
            prod_client
                .http_client()
                .get(format!("http://localhost:{}/", addr.port()))
                .send()
                .await
                .is_err(),
            "HttpStripeClient de produção deve bloquear resolução DNS para localhost via SafeEgressResolver"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nenhuma requisição pode atingir o destino local bloqueado pelo SafeEgressResolver"
        );
        server.abort();
    }

    #[tokio::test]
    async fn http_stripe_client_blocks_http_redirects_with_policy_none() {
        use arkhe_platform::StripeCheckoutConfig;
        use axum::http::header::LOCATION;
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let secret_hits = Arc::new(AtomicUsize::new(0));
        let hits_for_route = Arc::clone(&secret_hits);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redirect_target = format!("http://{addr}/internal-secret");

        let target_post = redirect_target.clone();
        let target_get = redirect_target.clone();
        let app = Router::new()
            .route(
                "/v1/customers",
                post(move || {
                    let loc = target_post.clone();
                    async move { (StatusCode::FOUND, [(LOCATION, loc)]) }
                }),
            )
            .route(
                "/v1/invoices",
                get(move || {
                    let loc = target_get.clone();
                    async move { (StatusCode::FOUND, [(LOCATION, loc)]) }
                }),
            )
            .route(
                "/internal-secret",
                get(move || {
                    let hits = Arc::clone(&hits_for_route);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "id": "cus_redirected", "data": [] }))
                    }
                }),
            );

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = StripeCheckoutConfig {
            api_base_url: format!("http://{addr}"),
            secret_key: "sk_test_redirect".to_string(),
            allowed_redirect_origins: vec!["https://app.arkhe.test".to_string()],
            starter_price_id: "price_1ArkheStarterRed01".to_string(),
            pro_price_id: "price_1ArkheProRed00001".to_string(),
            enterprise_price_id: "price_1ArkheEntRed00001".to_string(),
        };
        let client = HttpStripeClient::from_config(&cfg).expect("build HttpStripeClient");

        let post_err = client
            .create_customer("tenant-redirect")
            .await
            .expect_err("POST /v1/customers não pode seguir redirect 302");
        assert!(
            post_err.to_string().contains("302"),
            "erro esperado com status 302 em create_customer, obtido: {post_err}"
        );

        let get_err = client
            .list_customer_invoices("cus_test", 10)
            .await
            .expect_err("GET /v1/invoices não pode seguir redirect 302");
        assert_eq!(get_err.status_code, Some(302));
        assert_eq!(
            secret_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() deve impedir qualquer requisição ao destino do redirect"
        );
    }

    #[tokio::test]
    async fn http_stripe_client_rejects_responses_exceeding_2mib_cap() {
        use arkhe_platform::StripeCheckoutConfig;
        use axum::body::Body;
        use axum::routing::{get, post};
        use axum::Router;

        let oversized_payload = format!(
            "{{\"id\":\"cus_big\",\"pad\":\"{}\"}}",
            "A".repeat(MAX_STRIPE_RESPONSE_BYTES + 1024)
        );
        let payload_post = oversized_payload.clone();
        let payload_get = oversized_payload;

        let app = Router::new()
            .route(
                "/v1/customers",
                post(move || {
                    let body = payload_post.clone();
                    async move { (StatusCode::OK, body) }
                }),
            )
            .route(
                "/v1/invoices",
                get(move || {
                    let body = payload_get.clone();
                    async move {
                        let stream = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(
                            axum::body::Bytes::from(body),
                        )]);
                        (StatusCode::OK, Body::from_stream(stream))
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
            secret_key: "sk_test_oversized".to_string(),
            allowed_redirect_origins: vec!["https://app.arkhe.test".to_string()],
            starter_price_id: "price_1ArkheStarterBig01".to_string(),
            pro_price_id: "price_1ArkheProBig00001".to_string(),
            enterprise_price_id: "price_1ArkheEntBig00001".to_string(),
        };
        let client = HttpStripeClient::from_config(&cfg).expect("build HttpStripeClient");

        let post_err = client
            .create_customer("tenant-big")
            .await
            .expect_err("create_customer deve rejeitar resposta acima de 2 MiB");
        assert!(
            post_err.to_string().contains("2 MiB") || post_err.to_string().contains("limite"),
            "erro esperado de limite de 2 MiB em create_customer, obtido: {post_err}"
        );

        let get_err = client
            .list_customer_invoices("cus_big", 10)
            .await
            .expect_err("list_customer_invoices deve rejeitar resposta em stream acima de 2 MiB");
        assert!(
            get_err.message.contains("2 MiB") || get_err.message.contains("limite"),
            "erro esperado de limite de 2 MiB em list_customer_invoices, obtido: {get_err}"
        );
    }
}
