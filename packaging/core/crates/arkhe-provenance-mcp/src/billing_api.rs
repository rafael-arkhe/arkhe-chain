//! Self-serve Stripe Checkout, Customer Portal, and commercial plan catalog API
//! with PostgreSQL `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.tenant_id`) persistence.

use arkhe_platform::{
    default_plan_catalog, is_valid_plan_tier, StripeCheckoutConfig, TenantBillingAccount,
    BILLING_ACCOUNT_SCHEMA,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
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
