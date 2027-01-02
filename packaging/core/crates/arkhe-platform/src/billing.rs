//! Transactional multi-tenant billing ledger synchronized to Stripe metered
//! billing and webhook settlement.
//!
//! Preserves the existing on-prem draft invoicing (`bill()` with
//! `collects_payment: false`) while providing cloud-mode metered billing,
//! RFC 2104 HMAC-SHA256 Stripe webhook verification, settled invoices
//! (`collects_payment: true`), and automated reconciliation against PostgreSQL
//! `provenance_observations`.

use crate::{
    is_hex64, valid_id, valid_key, InvoiceLine, MeterOutcome, ObservationRow, ReconcileDiscrepancy,
    ReconcileReport, SeatReconcileSummary, RECONCILE_SCHEMA,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

pub const CLOUD_INVOICE_SCHEMA: &str = "arkhe-invoice/v1";
pub const STRIPE_METER_EVENT_SCHEMA: &str = "arkhe-stripe-meter-event/v1";
pub const BILLING_PLANS_SCHEMA: &str = "arkhe-billing-plans/v1";
pub const BILLING_ACCOUNT_SCHEMA: &str = "arkhe-billing-account/v1";
pub const DEFAULT_STRIPE_API_BASE_URL: &str = "https://api.stripe.com";
/// Número máximo de assinaturas `v1=` aceitas em um único cabeçalho `Stripe-Signature`.
pub const MAX_STRIPE_WEBHOOK_SIGNATURES: usize = 16;

pub const VALID_PLAN_TIERS: [&str; 3] = ["starter", "pro", "enterprise"];
pub const VALID_SUBSCRIPTION_STATUSES: [&str; 8] = [
    "incomplete",
    "incomplete_expired",
    "trialing",
    "active",
    "past_due",
    "canceled",
    "unpaid",
    "paused",
];

pub fn is_valid_plan_tier(tier: &str) -> bool {
    VALID_PLAN_TIERS.contains(&tier)
}

pub fn is_valid_subscription_status(status: &str) -> bool {
    VALID_SUBSCRIPTION_STATUSES.contains(&status)
}

/// Returns `true` when a tenant's Stripe subscription status permits verification requests.
/// Explicitly blocks `canceled`, `unpaid`, `incomplete_expired`, and `paused`.
pub fn is_entitled_status(status: &str) -> bool {
    !matches!(
        status,
        "canceled" | "unpaid" | "incomplete_expired" | "paused"
    )
}

/// One commercial tier exposed by `GET /v1/billing/plans` (mapped to `arkhe/README.md` §12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BillingPlan {
    pub tier: String,
    pub name: String,
    pub description: String,
    pub billing_mode: String,
    pub currencies: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_price_id: Option<String>,
}

/// Catalog of commercial billing plans returned by `GET /v1/billing/plans`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanCatalog {
    pub schema: String,
    pub plans: Vec<BillingPlan>,
}

/// Configuration for Stripe Checkout and Customer Portal API sessions.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripeCheckoutConfig {
    #[serde(default = "default_stripe_api_base_url")]
    pub api_base_url: String,
    pub secret_key: String,
    pub allowed_redirect_origins: Vec<String>,
    pub starter_price_id: String,
    pub pro_price_id: String,
    pub enterprise_price_id: String,
}

impl std::fmt::Debug for StripeCheckoutConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StripeCheckoutConfig")
            .field("api_base_url", &self.api_base_url)
            .field("secret_key", &"[REDACTED]")
            .field("allowed_redirect_origins", &self.allowed_redirect_origins)
            .field("starter_price_id", &self.starter_price_id)
            .field("pro_price_id", &self.pro_price_id)
            .field("enterprise_price_id", &self.enterprise_price_id)
            .finish()
    }
}

fn default_stripe_api_base_url() -> String {
    DEFAULT_STRIPE_API_BASE_URL.to_string()
}

fn canonical_http_origin(raw: &str) -> anyhow::Result<String> {
    let parsed =
        url::Url::parse(raw.trim()).map_err(|err| anyhow::anyhow!("invalid URL '{raw}': {err}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("redirect URL scheme must be http or https");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("redirect URL must not contain userinfo credentials");
    }
    if parsed.host_str().is_none() {
        anyhow::bail!("redirect URL must include a host");
    }
    Ok(parsed.origin().ascii_serialization())
}

fn validate_stripe_price_id(tier: &str, raw: &str) -> anyhow::Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{tier} Stripe price ID must be non-empty");
    }
    if !trimmed.starts_with("price_") {
        anyhow::bail!("{tier} Stripe price ID '{trimmed}' must start with 'price_'");
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "price_starter" | "price_pro" | "price_enterprise"
    ) || lower.starts_with("price_arkhe_")
        || lower.starts_with("price_placeholder")
        || lower.starts_with("price_changeme")
        || lower.starts_with("price_todo")
        || lower.starts_with("price_replace")
    {
        anyhow::bail!(
            "{tier} Stripe price ID '{trimmed}' is a placeholder; configure a real Stripe price ID"
        );
    }
    Ok(())
}

impl StripeCheckoutConfig {
    /// Valida invariantes estruturais da configuração Stripe em modo não-produtivo,
    /// rejeitando sempre chaves publicáveis (`pk_*`) como `secret_key`.
    ///
    /// Na inicialização de serviços de produção, utilize [`Self::validate_for_environment`]
    /// passando `is_production = true` para impor prefixos live (`sk_live_` / `rk_live_`)
    /// em modo *fail-closed*.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.validate_for_environment(false)
    }

    /// Valida a configuração Stripe de acordo com o ambiente efetivo (`is_production`).
    ///
    /// - Rejeita sempre chaves publicáveis (`pk_test_` / `pk_live_`) como `secret_key`.
    /// - Quando `is_production == true`, exige prefixo live (`sk_live_` ou `rk_live_`)
    ///   e retorna erro explícito `FAIL_CLOSED` caso receba `sk_test_`, `rk_test_` ou
    ///   qualquer prefixo não-live.
    /// - Quando `is_production == false`, continua aceitando `sk_test_`, `rk_test_` e
    ///   chaves locais de mock de teste.
    pub fn validate_for_environment(&self, is_production: bool) -> anyhow::Result<()> {
        let secret_key = self.secret_key.trim();
        if secret_key.is_empty() {
            anyhow::bail!("stripe secret_key must be non-empty");
        }
        let lower_key = secret_key.to_ascii_lowercase();
        if lower_key.starts_with("pk_") {
            anyhow::bail!(
                "FAIL_CLOSED: chave publicável Stripe (pk_*) não pode ser usada como secret_key de servidor"
            );
        }
        if is_production {
            let is_live_key = secret_key
                .strip_prefix("sk_live_")
                .is_some_and(|rest| !rest.is_empty())
                || secret_key
                    .strip_prefix("rk_live_")
                    .is_some_and(|rest| !rest.is_empty());
            if !is_live_key {
                if lower_key.starts_with("sk_test_") || lower_key.starts_with("rk_test_") {
                    anyhow::bail!(
                        "FAIL_CLOSED: chave Stripe de teste (sk_test_/rk_test_) é proibida em produção; configure uma chave live (sk_live_ ou rk_live_)"
                    );
                }
                anyhow::bail!(
                    "FAIL_CLOSED: chave Stripe em produção deve usar prefixo live não-vazio (sk_live_ ou rk_live_)"
                );
            }
        }
        canonical_http_origin(&self.api_base_url)?;
        validate_stripe_price_id("starter", &self.starter_price_id)?;
        validate_stripe_price_id("pro", &self.pro_price_id)?;
        validate_stripe_price_id("enterprise", &self.enterprise_price_id)?;
        for origin in &self.allowed_redirect_origins {
            canonical_http_origin(origin)?;
        }
        Ok(())
    }

    /// Valida a configuração do Stripe Checkout considerando o [`crate::RuntimeEnvironment`].
    ///
    /// Em [`crate::RuntimeEnvironment::Production`], rejeita fail-closed chaves de teste
    /// (`sk_test_`, `rk_test_`, `pk_test_`) e exige chave live (`sk_live_` ou `rk_live_`).
    pub fn validate_in(&self, env: crate::RuntimeEnvironment) -> anyhow::Result<()> {
        self.validate_for_environment(env.is_production())
    }

    /// Return the Stripe Price ID configured for a commercial tier (`starter`, `pro`, `enterprise`).
    pub fn price_id_for_tier(&self, tier: &str) -> Option<&str> {
        match tier {
            "starter" if !self.starter_price_id.trim().is_empty() => Some(&self.starter_price_id),
            "pro" if !self.pro_price_id.trim().is_empty() => Some(&self.pro_price_id),
            "enterprise" if !self.enterprise_price_id.trim().is_empty() => {
                Some(&self.enterprise_price_id)
            }
            _ => None,
        }
    }

    /// Validate a caller-supplied redirect URL (`success_url`, `cancel_url`, `return_url`)
    /// against `allowed_redirect_origins` to prevent open redirects.
    pub fn validate_redirect_url(&self, raw_url: &str) -> anyhow::Result<String> {
        if self.allowed_redirect_origins.is_empty() {
            anyhow::bail!("no allowed redirect origins are configured");
        }
        let target_origin = canonical_http_origin(raw_url)?;
        let allowed = self.allowed_redirect_origins.iter().any(|allowed_raw| {
            canonical_http_origin(allowed_raw)
                .map(|o| o == target_origin)
                .unwrap_or(false)
        });
        if !allowed {
            anyhow::bail!("redirect URL origin '{target_origin}' is not in the allowlist");
        }
        Ok(raw_url.trim().to_string())
    }
}

/// Build the commercial plan catalog mapped to `arkhe/README.md` §12.
pub fn default_plan_catalog(checkout: Option<&StripeCheckoutConfig>) -> PlanCatalog {
    PlanCatalog {
        schema: BILLING_PLANS_SCHEMA.to_string(),
        plans: vec![
            BillingPlan {
                tier: "starter".to_string(),
                name: "Verifiable API".to_string(),
                description: "Hosted REST verification endpoint returning portable ML-DSA-65 receipts with metered usage billing.".to_string(),
                billing_mode: "metered".to_string(),
                currencies: vec!["USD".to_string(), "BRL".to_string()],
                stripe_price_id: checkout.and_then(|c| c.price_id_for_tier("starter").map(str::to_string)),
            },
            BillingPlan {
                tier: "pro".to_string(),
                name: "Attested Node".to_string(),
                description: "Containerized verifier & receipt emitter for infrastructure and DePIN partners with recurring subscription billing.".to_string(),
                billing_mode: "subscription".to_string(),
                currencies: vec!["USD".to_string(), "BRL".to_string()],
                stripe_price_id: checkout.and_then(|c| c.price_id_for_tier("pro").map(str::to_string)),
            },
            BillingPlan {
                tier: "enterprise".to_string(),
                name: "Sovereign Attestation".to_string(),
                description: "Jurisdiction-anchored attestation layer with DID/ML-DSA-65 compliance packs and enterprise licensing.".to_string(),
                billing_mode: "subscription".to_string(),
                currencies: vec!["USD".to_string(), "BRL".to_string()],
                stripe_price_id: checkout.and_then(|c| c.price_id_for_tier("enterprise").map(str::to_string)),
            },
        ],
    }
}

/// Tenant Stripe billing account state mirroring PostgreSQL `tenant_billing_accounts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TenantBillingAccount {
    pub tenant_id: String,
    pub stripe_customer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_subscription_id: Option<String>,
    pub plan_tier: String,
    pub status: String,
    pub updated_at: DateTime<Utc>,
}

/// Parsed Stripe webhook data for `checkout.session.completed`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeCheckoutWebhookData {
    pub tenant_id: String,
    pub stripe_customer_id: String,
    #[serde(default)]
    pub stripe_subscription_id: Option<String>,
    #[serde(default)]
    pub plan_tier: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// Parsed Stripe webhook data for `customer.subscription.{created,updated,deleted}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeSubscriptionWebhookData {
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub stripe_customer_id: String,
    pub stripe_subscription_id: String,
    #[serde(default)]
    pub plan_tier: Option<String>,
    pub status: String,
}

/// Discriminated Stripe webhook event payload across invoice, checkout, and subscription events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StripeWebhookKind {
    Invoice(StripeWebhookInvoiceData),
    CheckoutSessionCompleted(StripeCheckoutWebhookData),
    SubscriptionChanged(StripeSubscriptionWebhookData),
    SubscriptionDeleted(StripeSubscriptionWebhookData),
}

/// Unified verified Stripe webhook event supporting both flat Arkhe JSON and Stripe `data.object` JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeBillingWebhookEvent {
    pub id: String,
    pub event_type: String,
    pub kind: StripeWebhookKind,
}

impl StripeBillingWebhookEvent {
    pub fn tenant_id(&self) -> Option<&str> {
        match &self.kind {
            StripeWebhookKind::Invoice(d) => {
                let t = d.tenant_id.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            }
            StripeWebhookKind::CheckoutSessionCompleted(d) => Some(&d.tenant_id),
            StripeWebhookKind::SubscriptionChanged(d)
            | StripeWebhookKind::SubscriptionDeleted(d) => d.tenant_id.as_deref(),
        }
    }

    /// Inject a `tenant_id` resolved from PostgreSQL or the billing ledger when
    /// the webhook payload only carried `stripe_customer_id`.
    pub fn with_resolved_tenant(mut self, tenant_id: String) -> Self {
        match &mut self.kind {
            StripeWebhookKind::Invoice(d) => {
                if d.tenant_id.trim().is_empty() {
                    d.tenant_id = tenant_id;
                }
            }
            StripeWebhookKind::CheckoutSessionCompleted(d) => {
                if d.tenant_id.trim().is_empty() {
                    d.tenant_id = tenant_id;
                }
            }
            StripeWebhookKind::SubscriptionChanged(d)
            | StripeWebhookKind::SubscriptionDeleted(d) => {
                if d.tenant_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    d.tenant_id = Some(tenant_id);
                }
            }
        }
        self
    }

    pub fn stripe_customer_id(&self) -> &str {
        match &self.kind {
            StripeWebhookKind::Invoice(d) => &d.stripe_customer_id,
            StripeWebhookKind::CheckoutSessionCompleted(d) => &d.stripe_customer_id,
            StripeWebhookKind::SubscriptionChanged(d)
            | StripeWebhookKind::SubscriptionDeleted(d) => &d.stripe_customer_id,
        }
    }

    /// Parse a verified Stripe webhook JSON value supporting both flat `data.*` payloads
    /// and standard Stripe `data.object.*` payloads.
    pub fn parse(raw: &serde_json::Value) -> anyhow::Result<Self> {
        let id = raw
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("stripe webhook missing id"))?
            .to_string();
        let event_type = raw
            .get("type")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("stripe webhook missing type"))?
            .to_string();
        let data = raw
            .get("data")
            .ok_or_else(|| anyhow::anyhow!("stripe webhook missing data"))?;
        let obj = data.get("object").unwrap_or(data);

        let kind = match event_type.as_str() {
            "invoice.paid" | "invoice.payment_failed" | "invoice.voided" => {
                let inv = parse_invoice_webhook_data(obj)?;
                StripeWebhookKind::Invoice(inv)
            }
            "checkout.session.completed" => {
                let tenant_id = json_str(obj, "tenant_id")
                    .or_else(|| json_metadata_str(obj, "tenant_id"))
                    .or_else(|| json_str(obj, "client_reference_id"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("checkout.session.completed missing tenant_id")
                    })?;
                let stripe_customer_id = json_str(obj, "stripe_customer_id")
                    .or_else(|| json_str(obj, "customer"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("checkout.session.completed missing stripe_customer_id")
                    })?;
                let stripe_subscription_id = json_str(obj, "stripe_subscription_id")
                    .or_else(|| json_str(obj, "subscription"));
                let plan_tier =
                    json_str(obj, "plan_tier").or_else(|| json_metadata_str(obj, "plan_tier"));
                let status = json_str(obj, "subscription_status")
                    .or_else(|| json_str(obj, "status"))
                    .map(|s| match s.as_str() {
                        "complete" | "paid" => "active".to_string(),
                        _ => s,
                    });
                StripeWebhookKind::CheckoutSessionCompleted(StripeCheckoutWebhookData {
                    tenant_id,
                    stripe_customer_id,
                    stripe_subscription_id,
                    plan_tier,
                    status,
                })
            }
            "customer.subscription.created" | "customer.subscription.updated" => {
                let sub = parse_subscription_webhook_data(obj, None)?;
                StripeWebhookKind::SubscriptionChanged(sub)
            }
            "customer.subscription.paused" => {
                let sub = parse_subscription_webhook_data(obj, Some("paused"))?;
                StripeWebhookKind::SubscriptionChanged(sub)
            }
            "customer.subscription.resumed" => {
                let sub = parse_subscription_webhook_data(obj, Some("active"))?;
                StripeWebhookKind::SubscriptionChanged(sub)
            }
            "customer.subscription.deleted" => {
                let sub = parse_subscription_webhook_data(obj, Some("canceled"))?;
                StripeWebhookKind::SubscriptionDeleted(sub)
            }
            other => anyhow::bail!("unsupported stripe webhook event type {other}"),
        };

        Ok(Self {
            id,
            event_type,
            kind,
        })
    }
}

fn json_str(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_metadata_str(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get("metadata").and_then(|m| json_str(m, key))
}

fn json_nested_metadata_str(obj: &serde_json::Value, path: &[&str], key: &str) -> Option<String> {
    let mut cur = obj;
    for segment in path {
        cur = cur.get(*segment)?;
    }
    json_metadata_str(cur, key)
}

fn parse_invoice_webhook_data(obj: &serde_json::Value) -> anyhow::Result<StripeWebhookInvoiceData> {
    let stripe_invoice_id = json_str(obj, "stripe_invoice_id")
        .or_else(|| json_str(obj, "id"))
        .ok_or_else(|| anyhow::anyhow!("invoice webhook missing stripe_invoice_id / id"))?;
    let stripe_customer_id = json_str(obj, "stripe_customer_id")
        .or_else(|| json_str(obj, "customer"))
        .ok_or_else(|| anyhow::anyhow!("invoice webhook missing stripe_customer_id / customer"))?;
    let stripe_payment_intent_id =
        json_str(obj, "stripe_payment_intent_id").or_else(|| json_str(obj, "payment_intent"));
    let stripe_subscription_id = json_str(obj, "stripe_subscription_id")
        .or_else(|| json_str(obj, "subscription"))
        .or_else(|| {
            obj.get("parent")
                .and_then(|p| p.get("subscription_details"))
                .and_then(|sd| json_str(sd, "subscription"))
        });
    let tenant_id = json_str(obj, "tenant_id")
        .or_else(|| json_metadata_str(obj, "tenant_id"))
        .or_else(|| json_nested_metadata_str(obj, &["subscription_details"], "tenant_id"))
        .or_else(|| json_nested_metadata_str(obj, &["parent", "subscription_details"], "tenant_id"))
        .or_else(|| {
            obj.get("lines")
                .and_then(|l| l.get("data"))
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .find_map(|item| json_metadata_str(item, "tenant_id"))
                })
        })
        .unwrap_or_default();
    let plan_tier = json_str(obj, "plan_tier")
        .or_else(|| json_metadata_str(obj, "plan_tier"))
        .or_else(|| json_nested_metadata_str(obj, &["subscription_details"], "plan_tier"))
        .or_else(|| {
            json_nested_metadata_str(obj, &["parent", "subscription_details"], "plan_tier")
        });
    let subscription_status = json_str(obj, "subscription_status");
    let currency = json_str(obj, "currency")
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or_default();
    let amount_paid_minor = obj
        .get("amount_paid_minor")
        .and_then(serde_json::Value::as_i64)
        .or_else(|| obj.get("amount_paid").and_then(serde_json::Value::as_i64))
        .or_else(|| obj.get("amount_due").and_then(serde_json::Value::as_i64))
        .unwrap_or(0);
    let paid_at = obj
        .get("paid_at")
        .and_then(parse_timestamp_value)
        .or_else(|| {
            obj.get("status_transitions")
                .and_then(|st| st.get("paid_at"))
                .and_then(parse_timestamp_value)
        });
    let hosted_invoice_url = json_str(obj, "hosted_invoice_url");
    let invoice_pdf_url = json_str(obj, "invoice_pdf_url").or_else(|| json_str(obj, "invoice_pdf"));
    Ok(StripeWebhookInvoiceData {
        stripe_invoice_id,
        stripe_customer_id,
        stripe_payment_intent_id,
        stripe_subscription_id,
        tenant_id,
        plan_tier,
        subscription_status,
        currency,
        amount_paid_minor,
        paid_at,
        hosted_invoice_url,
        invoice_pdf_url,
    })
}

fn parse_timestamp_value(val: &serde_json::Value) -> Option<DateTime<Utc>> {
    if let Some(secs) = val.as_i64() {
        return DateTime::from_timestamp(secs, 0);
    }
    if let Some(s) = val.as_str() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return Some(dt.with_timezone(&Utc));
        }
        if let Ok(secs) = s.trim().parse::<i64>() {
            return DateTime::from_timestamp(secs, 0);
        }
    }
    None
}

fn parse_subscription_webhook_data(
    obj: &serde_json::Value,
    default_status: Option<&str>,
) -> anyhow::Result<StripeSubscriptionWebhookData> {
    let tenant_id = json_str(obj, "tenant_id").or_else(|| json_metadata_str(obj, "tenant_id"));
    let stripe_customer_id = json_str(obj, "stripe_customer_id")
        .or_else(|| json_str(obj, "customer"))
        .ok_or_else(|| anyhow::anyhow!("subscription webhook missing stripe_customer_id"))?;
    let stripe_subscription_id = json_str(obj, "stripe_subscription_id")
        .or_else(|| json_str(obj, "id"))
        .ok_or_else(|| anyhow::anyhow!("subscription webhook missing stripe_subscription_id"))?;
    let plan_tier = json_str(obj, "plan_tier").or_else(|| json_metadata_str(obj, "plan_tier"));
    let status = json_str(obj, "subscription_status")
        .or_else(|| json_str(obj, "status"))
        .or_else(|| default_status.map(str::to_string))
        .ok_or_else(|| anyhow::anyhow!("subscription webhook missing status"))?;
    Ok(StripeSubscriptionWebhookData {
        tenant_id,
        stripe_customer_id,
        stripe_subscription_id,
        plan_tier,
        status,
    })
}

/// Result of applying a verified Stripe webhook event to [`BillingLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookApplyOutcome {
    Invoice(SettledInvoice),
    Account(TenantBillingAccount),
    Replayed {
        invoice: Option<SettledInvoice>,
        account: Option<TenantBillingAccount>,
    },
}

/// Commercial plan tiers supported for static Stripe Payment Links and `tenant_billing_accounts`.
pub const ALLOWED_PLAN_TIERS: [&str; 3] = ["starter", "pro", "enterprise"];

/// Subscription statuses matching `tenant_billing_accounts` CHECK constraint.
pub const ALLOWED_SUBSCRIPTION_STATUSES: [&str; 8] = [
    "incomplete",
    "incomplete_expired",
    "trialing",
    "active",
    "past_due",
    "canceled",
    "unpaid",
    "paused",
];

/// Validate that a configured Stripe Payment Link or Customer Portal URL uses
/// `https://` and an allowed Stripe hosted domain (`buy.stripe.com` or `billing.stripe.com`).
pub fn validate_stripe_hosted_url(raw_url: &str) -> anyhow::Result<()> {
    if raw_url.is_empty()
        || raw_url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        anyhow::bail!(
            "stripe hosted url must be non-empty without whitespace or control characters"
        );
    }
    let Some(without_scheme) = raw_url.strip_prefix("https://") else {
        anyhow::bail!("stripe hosted url must use https://");
    };
    if without_scheme.contains('#') {
        anyhow::bail!("stripe hosted url must not contain URL fragments");
    }
    let split_idx = without_scheme
        .find(['/', '?'])
        .unwrap_or(without_scheme.len());
    let authority = &without_scheme[..split_idx];
    let rest = &without_scheme[split_idx..];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains(':')
        || authority.contains('\\')
    {
        anyhow::bail!("stripe hosted url has invalid authority");
    }
    let host = authority.to_ascii_lowercase();
    if !matches!(host.as_str(), "buy.stripe.com" | "billing.stripe.com") {
        anyhow::bail!(
            "stripe hosted url host '{host}' is not an allowed Stripe domain (buy.stripe.com or billing.stripe.com)"
        );
    }
    if !rest.starts_with('/') || rest.len() <= 1 {
        anyhow::bail!("stripe hosted url must include a non-empty path");
    }
    Ok(())
}

/// Configuration for Stripe metered billing, static Payment Links, Customer Portal,
/// and webhook verification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StripeBillingConfig {
    pub stripe_account_id: String,
    pub meter_event_name: String,
    pub webhook_secret: String,
    pub currency: String,
    pub unit_price_minor: i64,
    #[serde(default = "default_webhook_tolerance")]
    pub webhook_tolerance_seconds: i64,
    #[serde(default)]
    pub payment_links: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_portal_url: Option<String>,
}

fn default_webhook_tolerance() -> i64 {
    300
}

impl StripeBillingConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.stripe_account_id.trim().is_empty()
            || self.meter_event_name.trim().is_empty()
            || self.webhook_secret.trim().is_empty()
        {
            anyhow::bail!("stripe account, meter_event_name, and webhook_secret must be non-empty");
        }
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            anyhow::bail!("currency must be three uppercase ASCII letters");
        }
        if self.unit_price_minor < 0 {
            anyhow::bail!("unit_price_minor cannot be negative");
        }
        if self.webhook_tolerance_seconds <= 0 || self.webhook_tolerance_seconds > 3600 {
            anyhow::bail!("webhook_tolerance_seconds must be 1..=3600");
        }
        for (tier, url) in &self.payment_links {
            if !ALLOWED_PLAN_TIERS.contains(&tier.as_str()) {
                anyhow::bail!(
                    "unsupported payment link tier '{tier}'; expected one of starter, pro, enterprise"
                );
            }
            validate_stripe_hosted_url(url)
                .map_err(|e| anyhow::anyhow!("invalid payment link for tier '{tier}': {e}"))?;
        }
        if let Some(portal_url) = &self.customer_portal_url {
            validate_stripe_hosted_url(portal_url)
                .map_err(|e| anyhow::anyhow!("invalid customer_portal_url: {e}"))?;
        }
        Ok(())
    }
}

/// One transactional tenant-scoped billing ledger row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LedgerMeterEvent {
    pub tenant_id: String,
    pub seat: String,
    pub idempotency_key: String,
    pub receipt_id: String,
    pub overall: String,
    pub units: u64,
    pub recorded_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_usage_record_id: Option<String>,
}

impl LedgerMeterEvent {
    pub fn new_now(
        tenant_id: String,
        seat: String,
        idempotency_key: String,
        receipt_id: String,
        overall: String,
    ) -> Self {
        Self {
            tenant_id,
            seat,
            idempotency_key,
            receipt_id,
            overall,
            units: 1,
            recorded_at: Utc::now(),
            stripe_usage_record_id: None,
        }
    }
}

/// Payload formatted for the Stripe Billing Meter Events API (`POST /v1/billing/meter_events`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeUsagePayload {
    pub schema: String,
    pub event_name: String,
    pub identifier: String,
    pub timestamp: i64,
    pub payload: StripeUsageEventData,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeUsageEventData {
    pub stripe_customer_id: String,
    pub value: String,
    pub tenant_id: String,
    pub seat: String,
}

/// Build an idempotent Stripe Billing Meter Event payload from a ledger row.
pub fn build_stripe_usage_payload(
    config: &StripeBillingConfig,
    stripe_customer_id: &str,
    event: &LedgerMeterEvent,
) -> anyhow::Result<StripeUsagePayload> {
    config.validate()?;
    if stripe_customer_id.trim().is_empty() {
        anyhow::bail!("stripe_customer_id must be non-empty");
    }
    Ok(StripeUsagePayload {
        schema: STRIPE_METER_EVENT_SCHEMA.to_string(),
        event_name: config.meter_event_name.clone(),
        identifier: format!("{}:{}", event.tenant_id, event.idempotency_key),
        timestamp: event.recorded_at.timestamp(),
        payload: StripeUsageEventData {
            stripe_customer_id: stripe_customer_id.to_string(),
            value: event.units.to_string(),
            tenant_id: event.tenant_id.clone(),
            seat: event.seat.clone(),
        },
    })
}

/// Verified Stripe webhook payload for invoice settlement (`invoice.paid`,
/// `invoice.payment_failed`, `invoice.voided`), checkout completion
/// (`checkout.session.completed`), and subscription lifecycle events
/// (`customer.subscription.*`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeWebhookEvent {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub data: StripeWebhookInvoiceData,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeWebhookInvoiceData {
    #[serde(default)]
    pub stripe_invoice_id: String,
    pub stripe_customer_id: String,
    #[serde(default)]
    pub stripe_payment_intent_id: Option<String>,
    #[serde(default)]
    pub stripe_subscription_id: Option<String>,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub plan_tier: Option<String>,
    #[serde(default)]
    pub subscription_status: Option<String>,
    #[serde(default)]
    pub currency: String,
    #[serde(default)]
    pub amount_paid_minor: i64,
    #[serde(default)]
    pub paid_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub hosted_invoice_url: Option<String>,
    #[serde(default)]
    pub invoice_pdf_url: Option<String>,
}

/// Allowed Stripe subscription statuses matching `tenant_billing_accounts.status`.
pub const VALID_BILLING_STATUSES: &[&str] = &[
    "incomplete",
    "incomplete_expired",
    "trialing",
    "active",
    "past_due",
    "canceled",
    "unpaid",
    "paused",
];

impl TenantBillingAccount {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !valid_id(&self.tenant_id) {
            anyhow::bail!("invalid tenant_id {}", self.tenant_id);
        }
        if self.stripe_customer_id.trim().is_empty() {
            anyhow::bail!("stripe_customer_id must be non-empty");
        }
        if !VALID_PLAN_TIERS.contains(&self.plan_tier.as_str()) {
            anyhow::bail!("unsupported plan_tier {}", self.plan_tier);
        }
        if !VALID_BILLING_STATUSES.contains(&self.status.as_str()) {
            anyhow::bail!("unsupported billing status {}", self.status);
        }
        Ok(())
    }
}

/// Commercial tier definition exposed by `GET /v1/billing/plans`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommercialPlan {
    pub plan_tier: String,
    pub name: String,
    pub description: String,
    pub currency: String,
    pub monthly_base_minor: i64,
    pub unit_price_minor: i64,
    pub included_units: u64,
    pub stripe_price_id: String,
    pub features: Vec<String>,
}

/// Build the default commercial tier catalog (`starter`, `pro`, `enterprise`).
pub fn commercial_plans(
    currency: &str,
    starter_price_id: String,
    pro_price_id: String,
    enterprise_price_id: String,
) -> Vec<CommercialPlan> {
    let curr = currency.to_string();
    vec![
        CommercialPlan {
            plan_tier: "starter".to_string(),
            name: "Starter".to_string(),
            description: "Self-serve cloud verification for early teams and pilots.".to_string(),
            currency: curr.clone(),
            monthly_base_minor: 4_900,
            unit_price_minor: 25,
            included_units: 10_000,
            stripe_price_id: starter_price_id,
            features: vec![
                "ML-DSA-65 & Ed25519 receipt verification".to_string(),
                "OIDC JWT caller authentication".to_string(),
                "Metered usage sync to Stripe".to_string(),
            ],
        },
        CommercialPlan {
            plan_tier: "pro".to_string(),
            name: "Pro".to_string(),
            description: "Production multi-tenant verification with HA Postgres and SLA probes."
                .to_string(),
            currency: curr.clone(),
            monthly_base_minor: 29_900,
            unit_price_minor: 15,
            included_units: 100_000,
            stripe_price_id: pro_price_id,
            features: vec![
                "All Starter capabilities".to_string(),
                "Multi-tenant trust rosters & KMS key rotation".to_string(),
                "99.90% availability SLO with multi-region external probes".to_string(),
            ],
        },
        CommercialPlan {
            plan_tier: "enterprise".to_string(),
            name: "Enterprise Sovereign".to_string(),
            description: "Dedicated sovereign attestation, custom SLAs, and compliance reporting."
                .to_string(),
            currency: curr,
            monthly_base_minor: 149_900,
            unit_price_minor: 8,
            included_units: 1_000_000,
            stripe_price_id: enterprise_price_id,
            features: vec![
                "All Pro capabilities".to_string(),
                "Sovereign deployment & dedicated audit retention".to_string(),
                "Custom enterprise invoicing & 24/7 SRE escalation".to_string(),
            ],
        },
    ]
}

/// Cloud metered invoice synchronized with Stripe (`collects_payment: true`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettledInvoice {
    pub schema: String,
    pub status: String,
    pub collects_payment: bool,
    pub tenant_id: String,
    pub stripe_customer_id: String,
    pub stripe_invoice_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_payment_intent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled_at: Option<DateTime<Utc>>,
    pub currency: String,
    pub unit_price_minor: i64,
    pub lines: Vec<InvoiceLine>,
    pub total_minor: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_invoice_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoice_pdf_url: Option<String>,
}

/// Compute RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Constant-time byte slice equality.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Limite máximo de bytes aceito para o cabeçalho `Stripe-Signature`.
pub const MAX_STRIPE_SIGNATURE_HEADER_BYTES: usize = 4_096;
/// Limite máximo de entradas `v1=` aceitas em um único cabeçalho `Stripe-Signature`.
pub const MAX_STRIPE_SIGNATURE_V1_ENTRIES: usize = MAX_STRIPE_WEBHOOK_SIGNATURES;

/// Cabeçalho `Stripe-Signature` analisado e validado com limites explícitos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStripeSignatureHeader {
    /// Timestamp Unix (`t=`) extraído do cabeçalho.
    pub timestamp: i64,
    /// Assinaturas HMAC-SHA256 (`v1=`) decodificadas com exatamente 32 bytes cada.
    pub v1_signatures: Vec<[u8; 32]>,
}

impl ParsedStripeSignatureHeader {
    /// Analisa e valida um cabeçalho `Stripe-Signature` aplicando teto de bytes,
    /// unicidade e positividade de `t=`, validação estrita de 32 bytes em hex minúsculo
    /// para `v1=` e limite de entradas.
    pub fn parse(header: &str) -> anyhow::Result<Self> {
        if header.len() > MAX_STRIPE_SIGNATURE_HEADER_BYTES {
            anyhow::bail!(
                "cabeçalho Stripe-Signature excede o limite máximo de {MAX_STRIPE_SIGNATURE_HEADER_BYTES} bytes"
            );
        }
        let mut timestamp: Option<i64> = None;
        let mut v1_signatures: Vec<[u8; 32]> = Vec::new();
        for part in header.split(',') {
            let part = part.trim();
            if let Some(t) = part.strip_prefix("t=") {
                if timestamp.is_some() {
                    anyhow::bail!("cabeçalho Stripe-Signature contém múltiplos campos t=");
                }
                let parsed_ts = t.parse::<i64>().map_err(|_| {
                    anyhow::anyhow!("timestamp t= inválido no cabeçalho Stripe-Signature")
                })?;
                if parsed_ts <= 0 {
                    anyhow::bail!("Stripe-Signature timestamp must be positive");
                }
                timestamp = Some(parsed_ts);
            } else if let Some(v1) = part.strip_prefix("v1=") {
                if v1_signatures.len() >= MAX_STRIPE_SIGNATURE_V1_ENTRIES {
                    anyhow::bail!(
                        "cabeçalho Stripe-Signature excede o limite máximo de {MAX_STRIPE_SIGNATURE_V1_ENTRIES} entradas v1="
                    );
                }
                if !is_hex64(v1) {
                    anyhow::bail!(
                        "assinatura v1= deve possuir exatamente 64 caracteres hexadecimais minúsculos no cabeçalho Stripe-Signature"
                    );
                }
                let mut sig = [0u8; 32];
                hex::decode_to_slice(v1, &mut sig).map_err(|_| {
                    anyhow::anyhow!(
                        "assinatura v1= com codificação hexadecimal inválida no cabeçalho Stripe-Signature"
                    )
                })?;
                v1_signatures.push(sig);
            }
        }
        let timestamp =
            timestamp.ok_or_else(|| anyhow::anyhow!("Stripe-Signature missing timestamp"))?;
        if v1_signatures.is_empty() {
            anyhow::bail!("Stripe-Signature missing v1 signature");
        }
        Ok(Self {
            timestamp,
            v1_signatures,
        })
    }
}

/// Construct a valid `Stripe-Signature` header value (`t=<ts>,v1=<hex>`) for tests/CLI.
pub fn sign_stripe_webhook_payload(secret: &str, timestamp: i64, payload: &[u8]) -> String {
    let mut signed = format!("{timestamp}.").into_bytes();
    signed.extend_from_slice(payload);
    let mac = hmac_sha256(secret.as_bytes(), &signed);
    format!("t={timestamp},v1={}", hex::encode(mac))
}

/// Verify a `Stripe-Signature` header against `payload` and `webhook_secret`,
/// enforcing constant-time MAC comparison and replay timestamp tolerance.
pub fn verify_stripe_webhook_signature(
    header: &str,
    payload: &[u8],
    webhook_secret: &str,
    now_unix: i64,
    tolerance_seconds: i64,
) -> anyhow::Result<i64> {
    if webhook_secret.is_empty() {
        anyhow::bail!("webhook_secret must be non-empty");
    }
    if now_unix <= 0 {
        anyhow::bail!("now_unix must be positive");
    }
    let tolerance = u64::try_from(tolerance_seconds)
        .map_err(|_| anyhow::anyhow!("tolerance_seconds deve ser não negativo"))?;
    let parsed = ParsedStripeSignatureHeader::parse(header)?;
    if now_unix.abs_diff(parsed.timestamp) > tolerance {
        anyhow::bail!("Stripe-Signature timestamp outside tolerance window");
    }
    let mut signed = format!("{}.", parsed.timestamp).into_bytes();
    signed.extend_from_slice(payload);
    let expected = hmac_sha256(webhook_secret.as_bytes(), &signed);
    if parsed.v1_signatures.iter().any(|sig| ct_eq(sig, &expected)) {
        Ok(parsed.timestamp)
    } else {
        anyhow::bail!("Stripe-Signature verification failed")
    }
}

/// In-memory transactional billing ledger mirroring the PostgreSQL
/// `billing_meter_events` + `stripe_invoices` + `stripe_webhook_events` schema.
#[derive(Debug, Default)]
pub struct BillingLedger {
    inner: Mutex<LedgerState>,
}

#[derive(Debug, Default)]
struct LedgerState {
    events: Vec<LedgerMeterEvent>,
    event_index: HashMap<(String, String), usize>,
    processed_webhooks: HashSet<String>,
    invoices: BTreeMap<String, SettledInvoice>,
    accounts: BTreeMap<String, TenantBillingAccount>,
    customer_to_tenant: BTreeMap<String, String>,
}

impl BillingLedger {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_ledger(&self) -> anyhow::Result<MutexGuard<'_, LedgerState>> {
        self.inner
            .lock()
            .map_err(|_| anyhow::anyhow!("billing ledger mutex poisoned (fail-closed)"))
    }

    /// Envenena o mutex interno exclusivamente em testes unitários e de integração.
    #[cfg(any(test, feature = "test-support"))]
    pub fn poison_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = self.inner.lock().unwrap();
                    panic!("simulated panic to poison BillingLedger mutex");
                })
                .join();
        });
    }

    /// Return the current billing account state for `tenant_id`, if any.
    pub fn get_account(&self, tenant_id: &str) -> anyhow::Result<Option<TenantBillingAccount>> {
        let guard = self.lock_ledger()?;
        Ok(guard.accounts.get(tenant_id).cloned())
    }

    /// Resolve a `tenant_id` from a `stripe_customer_id`, if recorded.
    pub fn tenant_for_customer(&self, stripe_customer_id: &str) -> anyhow::Result<Option<String>> {
        let guard = self.lock_ledger()?;
        Ok(guard.customer_to_tenant.get(stripe_customer_id).cloned())
    }

    /// Insert or update a tenant billing account in memory (mirroring `tenant_billing_accounts`).
    pub fn upsert_account(
        &self,
        account: TenantBillingAccount,
    ) -> anyhow::Result<TenantBillingAccount> {
        if !valid_id(&account.tenant_id) {
            anyhow::bail!("tenant_id is out of range");
        }
        if account.stripe_customer_id.trim().is_empty() {
            anyhow::bail!("stripe_customer_id must be non-empty");
        }
        if !is_valid_plan_tier(&account.plan_tier) {
            anyhow::bail!("invalid plan_tier '{}'", account.plan_tier);
        }
        if !is_valid_subscription_status(&account.status) {
            anyhow::bail!("invalid subscription status '{}'", account.status);
        }
        let mut guard = self.lock_ledger()?;
        guard.customer_to_tenant.insert(
            account.stripe_customer_id.clone(),
            account.tenant_id.clone(),
        );
        guard
            .accounts
            .insert(account.tenant_id.clone(), account.clone());
        Ok(account)
    }

    /// Record one metered unit idempotently per `(tenant_id, idempotency_key)`.
    pub fn record_event(&self, event: LedgerMeterEvent) -> anyhow::Result<MeterOutcome> {
        if event.units != 1 {
            anyhow::bail!("ledger meter event must be 1 unit");
        }
        if !valid_id(&event.tenant_id)
            || !valid_id(&event.seat)
            || !valid_key(&event.idempotency_key)
            || !is_hex64(&event.receipt_id)
        {
            anyhow::bail!("ledger meter identity is out of range");
        }
        if !matches!(event.overall.as_str(), "PASS" | "FAIL" | "INCONCLUSIVE") {
            anyhow::bail!("overall is not a verdict");
        }
        let key = (event.tenant_id.clone(), event.idempotency_key.clone());
        let mut guard = self.lock_ledger()?;
        if let Some(&idx) = guard.event_index.get(&key) {
            let existing = &guard.events[idx];
            if existing.seat != event.seat || existing.receipt_id != event.receipt_id {
                anyhow::bail!("idempotency key already recorded for another receipt");
            }
            return Ok(MeterOutcome::Replay);
        }
        let idx = guard.events.len();
        guard.events.push(event);
        guard.event_index.insert(key, idx);
        Ok(MeterOutcome::Appended)
    }

    /// Build a Stripe-backed billable invoice (`collects_payment: true`) for `tenant_id`.
    pub fn build_invoice(
        &self,
        tenant_id: &str,
        stripe_customer_id: &str,
        stripe_invoice_id: &str,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<SettledInvoice> {
        config.validate()?;
        if !valid_id(tenant_id) || stripe_customer_id.is_empty() || stripe_invoice_id.is_empty() {
            anyhow::bail!("tenant_id, stripe_customer_id, and stripe_invoice_id are required");
        }
        let guard = self.lock_ledger()?;
        let mut units_by_seat: BTreeMap<String, u64> = BTreeMap::new();
        for ev in guard.events.iter().filter(|e| e.tenant_id == tenant_id) {
            let entry = units_by_seat.entry(ev.seat.clone()).or_insert(0);
            *entry = entry
                .checked_add(ev.units)
                .ok_or_else(|| anyhow::anyhow!("unit overflow"))?;
        }
        let mut lines = Vec::new();
        let mut total_minor: i64 = 0;
        for (seat, units) in units_by_seat {
            let amount = i64::try_from(units)
                .ok()
                .and_then(|c| c.checked_mul(config.unit_price_minor))
                .ok_or_else(|| anyhow::anyhow!("amount overflow"))?;
            total_minor = total_minor
                .checked_add(amount)
                .ok_or_else(|| anyhow::anyhow!("amount overflow"))?;
            lines.push(InvoiceLine {
                seat,
                units,
                amount_minor: amount,
            });
        }
        Ok(SettledInvoice {
            schema: CLOUD_INVOICE_SCHEMA.to_string(),
            status: "open".to_string(),
            collects_payment: true,
            tenant_id: tenant_id.to_string(),
            stripe_customer_id: stripe_customer_id.to_string(),
            stripe_invoice_id: stripe_invoice_id.to_string(),
            stripe_payment_intent_id: None,
            settled_at: None,
            currency: config.currency.clone(),
            unit_price_minor: config.unit_price_minor,
            lines,
            total_minor,
            hosted_invoice_url: None,
            invoice_pdf_url: None,
        })
    }

    /// Return up to `limit` unsent meter events (`stripe_usage_record_id.is_none()`).
    pub fn unsent_meter_events(&self, limit: usize) -> anyhow::Result<Vec<LedgerMeterEvent>> {
        let guard = self.lock_ledger()?;
        Ok(guard
            .events
            .iter()
            .filter(|e| e.stripe_usage_record_id.is_none())
            .take(limit)
            .cloned()
            .collect())
    }

    /// Mark a recorded meter event as synced to Stripe by setting `stripe_usage_record_id`.
    /// Enforces write-once semantics: re-marking with the same ID returns `Ok(false)` while
    /// attempting to overwrite with a different ID fails.
    pub fn mark_meter_event_synced(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        stripe_usage_record_id: &str,
    ) -> anyhow::Result<bool> {
        if stripe_usage_record_id.trim().is_empty() {
            anyhow::bail!("stripe_usage_record_id must be non-empty");
        }
        let mut guard = self.lock_ledger()?;
        let Some(ev) = guard
            .events
            .iter_mut()
            .find(|e| e.tenant_id == tenant_id && e.idempotency_key == idempotency_key)
        else {
            anyhow::bail!("meter event not found for ({tenant_id}, {idempotency_key})");
        };
        match &ev.stripe_usage_record_id {
            None => {
                ev.stripe_usage_record_id = Some(stripe_usage_record_id.to_string());
                Ok(true)
            }
            Some(existing) if existing == stripe_usage_record_id => Ok(false),
            Some(existing) => anyhow::bail!(
                "meter event ({tenant_id}, {idempotency_key}) already synced with record {existing}"
            ),
        }
    }

    /// Count total metered units recorded for `tenant_id`.
    pub fn meter_event_count_for_tenant(&self, tenant_id: &str) -> anyhow::Result<u64> {
        let guard = self.lock_ledger()?;
        Ok(guard
            .events
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .map(|e| e.units)
            .sum())
    }

    /// Return metered events recorded for `tenant_id` within `[start, end)`.
    pub fn meter_events_in_window(
        &self,
        tenant_id: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> anyhow::Result<Vec<LedgerMeterEvent>> {
        let guard = self.lock_ledger()?;
        Ok(guard
            .events
            .iter()
            .filter(|e| e.tenant_id == tenant_id && e.recorded_at >= start && e.recorded_at < end)
            .cloned()
            .collect())
    }

    /// Aggregate metered units for `tenant_id` in `[from, to)` grouped by UTC day (`YYYY-MM-DD`)
    /// or UTC month (`YYYY-MM`).
    pub fn meter_usage_buckets_for_tenant(
        &self,
        tenant_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        monthly: bool,
    ) -> anyhow::Result<Vec<(String, u64)>> {
        let guard = self.lock_ledger()?;
        let mut buckets: BTreeMap<String, u64> = BTreeMap::new();
        for ev in guard
            .events
            .iter()
            .filter(|e| e.tenant_id == tenant_id && e.recorded_at >= from && e.recorded_at < to)
        {
            let key = if monthly {
                ev.recorded_at.format("%Y-%m").to_string()
            } else {
                ev.recorded_at.format("%Y-%m-%d").to_string()
            };
            let entry = buckets.entry(key).or_insert(0);
            *entry = entry.saturating_add(ev.units);
        }
        Ok(buckets.into_iter().collect())
    }

    /// List settled/recorded invoices for `tenant_id`, newest first.
    pub fn list_invoices_for_tenant(&self, tenant_id: &str) -> anyhow::Result<Vec<SettledInvoice>> {
        let guard = self.lock_ledger()?;
        let mut out: Vec<SettledInvoice> = guard
            .invoices
            .values()
            .filter(|inv| inv.tenant_id == tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.settled_at
                .cmp(&a.settled_at)
                .then_with(|| b.stripe_invoice_id.cmp(&a.stripe_invoice_id))
        });
        Ok(out)
    }

    /// List all known tenant billing accounts.
    pub fn list_accounts(&self) -> anyhow::Result<Vec<TenantBillingAccount>> {
        let guard = self.lock_ledger()?;
        Ok(guard.accounts.values().cloned().collect())
    }

    /// Apply a verified [`StripeBillingWebhookEvent`] idempotently and return a [`WebhookApplyOutcome`].
    pub fn apply_billing_webhook(
        &self,
        event: &StripeBillingWebhookEvent,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<WebhookApplyOutcome> {
        if event.id.trim().is_empty() {
            anyhow::bail!("stripe webhook event id must be non-empty");
        }
        {
            let guard = self.lock_ledger()?;
            if guard.processed_webhooks.contains(&event.id) {
                let (invoice, account) = match &event.kind {
                    StripeWebhookKind::Invoice(inv) => {
                        (guard.invoices.get(&inv.stripe_invoice_id).cloned(), None)
                    }
                    StripeWebhookKind::CheckoutSessionCompleted(data) => {
                        (None, guard.accounts.get(&data.tenant_id).cloned())
                    }
                    StripeWebhookKind::SubscriptionChanged(data)
                    | StripeWebhookKind::SubscriptionDeleted(data) => {
                        let tid = data.tenant_id.clone().or_else(|| {
                            guard
                                .customer_to_tenant
                                .get(&data.stripe_customer_id)
                                .cloned()
                        });
                        (None, tid.and_then(|t| guard.accounts.get(&t).cloned()))
                    }
                };
                return Ok(WebhookApplyOutcome::Replayed { invoice, account });
            }
        }
        match &event.kind {
            StripeWebhookKind::Invoice(inv) => {
                let mut inv_resolved = inv.clone();
                if inv_resolved.tenant_id.trim().is_empty() {
                    if let Some(tid) = self.tenant_for_customer(&inv_resolved.stripe_customer_id)? {
                        inv_resolved.tenant_id = tid;
                    }
                }
                let flat = StripeWebhookEvent {
                    id: event.id.clone(),
                    event_type: event.event_type.clone(),
                    data: inv_resolved,
                };
                match self.apply_webhook(&flat, config)? {
                    Some(settled) => Ok(WebhookApplyOutcome::Invoice(settled)),
                    None => Ok(WebhookApplyOutcome::Replayed {
                        invoice: None,
                        account: None,
                    }),
                }
            }
            StripeWebhookKind::CheckoutSessionCompleted(data) => {
                {
                    let guard = self.lock_ledger()?;
                    if guard.processed_webhooks.contains(&event.id) {
                        return Ok(WebhookApplyOutcome::Replayed {
                            invoice: None,
                            account: guard.accounts.get(&data.tenant_id).cloned(),
                        });
                    }
                }
                let account = TenantBillingAccount {
                    tenant_id: data.tenant_id.clone(),
                    stripe_customer_id: data.stripe_customer_id.clone(),
                    stripe_subscription_id: data.stripe_subscription_id.clone(),
                    plan_tier: data
                        .plan_tier
                        .clone()
                        .unwrap_or_else(|| "starter".to_string()),
                    status: data.status.clone().unwrap_or_else(|| "active".to_string()),
                    updated_at: Utc::now(),
                };
                self.upsert_account(account.clone())?;
                let mut guard = self.lock_ledger()?;
                guard.processed_webhooks.insert(event.id.clone());
                Ok(WebhookApplyOutcome::Account(account))
            }
            StripeWebhookKind::SubscriptionChanged(data)
            | StripeWebhookKind::SubscriptionDeleted(data) => {
                {
                    let guard = self.lock_ledger()?;
                    if guard.processed_webhooks.contains(&event.id) {
                        let existing_acct = data
                            .tenant_id
                            .as_deref()
                            .or_else(|| {
                                guard
                                    .customer_to_tenant
                                    .get(&data.stripe_customer_id)
                                    .map(String::as_str)
                            })
                            .and_then(|t| guard.accounts.get(t).cloned());
                        return Ok(WebhookApplyOutcome::Replayed {
                            invoice: None,
                            account: existing_acct,
                        });
                    }
                }
                let tenant_id = match &data.tenant_id {
                    Some(t) if !t.trim().is_empty() => t.clone(),
                    _ => {
                        let guard = self.lock_ledger()?;
                        guard
                            .customer_to_tenant
                            .get(&data.stripe_customer_id)
                            .cloned()
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "unknown stripe_customer_id for subscription webhook"
                                )
                            })?
                    }
                };
                let existing = self.get_account(&tenant_id)?;
                let existing_tier = existing
                    .as_ref()
                    .map(|a| a.plan_tier.clone())
                    .unwrap_or_else(|| "starter".to_string());
                let account = TenantBillingAccount {
                    tenant_id,
                    stripe_customer_id: data.stripe_customer_id.clone(),
                    stripe_subscription_id: Some(data.stripe_subscription_id.clone()),
                    plan_tier: data.plan_tier.clone().unwrap_or(existing_tier),
                    status: data.status.clone(),
                    updated_at: Utc::now(),
                };
                self.upsert_account(account.clone())?;
                let mut guard = self.lock_ledger()?;
                guard.processed_webhooks.insert(event.id.clone());
                Ok(WebhookApplyOutcome::Account(account))
            }
        }
    }

    /// Apply a verified Stripe webhook event idempotently to settle/update an invoice
    /// or update `tenant_billing_accounts` for checkout and subscription lifecycle events.
    pub fn apply_webhook(
        &self,
        event: &StripeWebhookEvent,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<Option<SettledInvoice>> {
        if event.id.trim().is_empty() {
            anyhow::bail!("stripe webhook event id must be non-empty");
        }
        {
            let guard = self.lock_ledger()?;
            if guard.processed_webhooks.contains(&event.id) {
                return Ok(if !event.data.stripe_invoice_id.is_empty() {
                    guard.invoices.get(&event.data.stripe_invoice_id).cloned()
                } else {
                    None
                });
            }
        }

        match event.event_type.as_str() {
            "invoice.paid" | "invoice.payment_failed" | "invoice.voided" => {
                let resolved_tenant = if !event.data.tenant_id.trim().is_empty() {
                    event.data.tenant_id.clone()
                } else {
                    let guard = self.lock_ledger()?;
                    guard
                        .customer_to_tenant
                        .get(&event.data.stripe_customer_id)
                        .cloned()
                        .or_else(|| {
                            guard
                                .accounts
                                .values()
                                .find(|a| a.stripe_customer_id == event.data.stripe_customer_id)
                                .map(|a| a.tenant_id.clone())
                        })
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "cannot resolve tenant_id for invoice customer {}",
                                event.data.stripe_customer_id
                            )
                        })?
                };
                let mut invoice = self.build_invoice(
                    &resolved_tenant,
                    &event.data.stripe_customer_id,
                    &event.data.stripe_invoice_id,
                    config,
                )?;
                invoice.hosted_invoice_url = event.data.hosted_invoice_url.clone();
                invoice.invoice_pdf_url = event.data.invoice_pdf_url.clone();
                match event.event_type.as_str() {
                    "invoice.paid" => {
                        if invoice.lines.is_empty() && event.data.amount_paid_minor >= 0 {
                            invoice.total_minor = event.data.amount_paid_minor;
                        } else if event.data.amount_paid_minor != invoice.total_minor {
                            anyhow::bail!(
                                "stripe paid amount {} does not match ledger total {}",
                                event.data.amount_paid_minor,
                                invoice.total_minor
                            );
                        }
                        invoice.status = "paid".to_string();
                        invoice.stripe_payment_intent_id =
                            event.data.stripe_payment_intent_id.clone();
                        invoice.settled_at = event.data.paid_at;
                    }
                    "invoice.payment_failed" => {
                        if invoice.lines.is_empty() && event.data.amount_paid_minor >= 0 {
                            invoice.total_minor = event.data.amount_paid_minor;
                        }
                        invoice.status = "past_due".to_string();
                    }
                    "invoice.voided" => {
                        invoice.status = "void".to_string();
                    }
                    _ => unreachable!(),
                }
                let mut guard = self.lock_ledger()?;
                if !guard.processed_webhooks.insert(event.id.clone()) {
                    return Ok(guard.invoices.get(&event.data.stripe_invoice_id).cloned());
                }
                if event.event_type == "invoice.payment_failed" {
                    if let Some(acc) = guard.accounts.get_mut(&event.data.tenant_id) {
                        acc.status = "past_due".to_string();
                        acc.updated_at = Utc::now();
                    }
                } else if event.event_type == "invoice.paid" {
                    if let Some(acc) = guard.accounts.get_mut(&event.data.tenant_id) {
                        if matches!(acc.status.as_str(), "incomplete" | "past_due" | "unpaid") {
                            acc.status = "active".to_string();
                            acc.updated_at = Utc::now();
                        }
                    }
                }
                guard
                    .invoices
                    .insert(invoice.stripe_invoice_id.clone(), invoice.clone());
                Ok(Some(invoice))
            }
            "checkout.session.completed"
            | "customer.subscription.created"
            | "customer.subscription.updated"
            | "customer.subscription.deleted"
            | "customer.subscription.paused"
            | "customer.subscription.resumed" => {
                let mut guard = self.lock_ledger()?;
                if guard.processed_webhooks.contains(&event.id) {
                    return Ok(None);
                }
                let resolved_tenant = if !event.data.tenant_id.trim().is_empty() {
                    event.data.tenant_id.clone()
                } else {
                    guard
                        .accounts
                        .values()
                        .find(|a| a.stripe_customer_id == event.data.stripe_customer_id)
                        .map(|a| a.tenant_id.clone())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "cannot resolve tenant_id for stripe customer {}",
                                event.data.stripe_customer_id
                            )
                        })?
                };
                let existing = guard.accounts.get(&resolved_tenant).cloned();
                let plan_tier = event
                    .data
                    .plan_tier
                    .clone()
                    .or_else(|| existing.as_ref().map(|a| a.plan_tier.clone()))
                    .unwrap_or_else(|| "starter".to_string());
                let status = match event.event_type.as_str() {
                    "checkout.session.completed" => event
                        .data
                        .subscription_status
                        .clone()
                        .unwrap_or_else(|| "active".to_string()),
                    "customer.subscription.deleted" => "canceled".to_string(),
                    "customer.subscription.paused" => "paused".to_string(),
                    "customer.subscription.resumed" => event
                        .data
                        .subscription_status
                        .clone()
                        .unwrap_or_else(|| "active".to_string()),
                    "customer.subscription.created" | "customer.subscription.updated" => event
                        .data
                        .subscription_status
                        .clone()
                        .or_else(|| existing.as_ref().map(|a| a.status.clone()))
                        .unwrap_or_else(|| "active".to_string()),
                    _ => unreachable!(),
                };
                let stripe_subscription_id = event
                    .data
                    .stripe_subscription_id
                    .clone()
                    .or_else(|| existing.and_then(|a| a.stripe_subscription_id));
                let account = TenantBillingAccount {
                    tenant_id: resolved_tenant,
                    stripe_customer_id: event.data.stripe_customer_id.clone(),
                    stripe_subscription_id,
                    plan_tier,
                    status,
                    updated_at: event.data.paid_at.unwrap_or_else(Utc::now),
                };
                account.validate()?;
                guard.processed_webhooks.insert(event.id.clone());
                guard.accounts.insert(account.tenant_id.clone(), account);
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Reconcile the transactional billing ledger for `tenant_id` against
    /// exported PostgreSQL `provenance_observations` rows.
    pub fn reconcile_with_observations(
        &self,
        tenant_id: &str,
        observations: &[ObservationRow],
        window_start: Option<DateTime<Utc>>,
        window_end: Option<DateTime<Utc>>,
    ) -> anyhow::Result<ReconcileReport> {
        let guard = self.lock_ledger()?;
        let meter_events: Vec<&LedgerMeterEvent> = guard
            .events
            .iter()
            .filter(|e| {
                e.tenant_id == tenant_id
                    && window_start.is_none_or(|s| e.recorded_at >= s)
                    && window_end.is_none_or(|end| e.recorded_at <= end)
            })
            .collect();
        let filtered_obs: Vec<&ObservationRow> = observations
            .iter()
            .filter(|row| {
                window_start.is_none_or(|s| row.observed_at >= s)
                    && window_end.is_none_or(|end| row.observed_at <= end)
            })
            .collect();

        let mut db_counts: BTreeMap<(String, String, String, Option<String>), usize> =
            BTreeMap::new();
        let mut by_seat: BTreeMap<String, SeatReconcileSummary> = BTreeMap::new();

        for row in &filtered_obs {
            let seat = row.seat.clone().unwrap_or_else(|| "unknown".into());
            by_seat.entry(seat.clone()).or_default().db_rows += 1;
            let key = (
                seat,
                row.receipt_id.clone(),
                row.overall.clone(),
                row.idempotency_key.clone(),
            );
            *db_counts.entry(key).or_insert(0) += 1;
        }

        let mut missing_in_db = Vec::new();
        for ev in &meter_events {
            by_seat.entry(ev.seat.clone()).or_default().meter_units += ev.units;
            let exact_key = (
                ev.seat.clone(),
                ev.receipt_id.clone(),
                ev.overall.clone(),
                Some(ev.idempotency_key.clone()),
            );
            let fallback_key = (
                ev.seat.clone(),
                ev.receipt_id.clone(),
                ev.overall.clone(),
                None,
            );
            let matched = if let Some(c) = db_counts.get_mut(&exact_key).filter(|c| **c > 0) {
                *c -= 1;
                true
            } else if let Some(c) = db_counts.get_mut(&fallback_key).filter(|c| **c > 0) {
                *c -= 1;
                true
            } else {
                false
            };
            if !matched {
                by_seat.entry(ev.seat.clone()).or_default().missing_in_db += 1;
                missing_in_db.push(ReconcileDiscrepancy {
                    source: "ledger".into(),
                    seat: ev.seat.clone(),
                    receipt_id: ev.receipt_id.clone(),
                    overall: ev.overall.clone(),
                    idempotency_key: Some(ev.idempotency_key.clone()),
                });
            }
        }

        let mut missing_in_meter = Vec::new();
        for ((seat, receipt_id, overall, idempotency_key), remaining) in db_counts {
            for _ in 0..remaining {
                by_seat.entry(seat.clone()).or_default().missing_in_meter += 1;
                missing_in_meter.push(ReconcileDiscrepancy {
                    source: "database".into(),
                    seat: seat.clone(),
                    receipt_id: receipt_id.clone(),
                    overall: overall.clone(),
                    idempotency_key: idempotency_key.clone(),
                });
            }
        }

        let ok = missing_in_db.is_empty() && missing_in_meter.is_empty();
        Ok(ReconcileReport {
            schema: RECONCILE_SCHEMA.into(),
            ok,
            meter_count: meter_events.len(),
            db_count: filtered_obs.len(),
            missing_in_db,
            missing_in_meter,
            by_seat,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn cfg() -> StripeBillingConfig {
        StripeBillingConfig {
            stripe_account_id: "acct_arkhe_live".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_test_secret_12345".into(),
            currency: "USD".into(),
            unit_price_minor: 25,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        }
    }

    #[test]
    fn stripe_webhook_signature_verifies_and_rejects_tamper_or_replay() {
        let payload = br#"{"id":"evt_1","type":"invoice.paid"}"#;
        let ts = 1_700_000_000;
        let sig = sign_stripe_webhook_payload("whsec_test", ts, payload);
        assert_eq!(
            verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts + 10, 300).unwrap(),
            ts
        );
        // Tampered payload rejected.
        assert!(
            verify_stripe_webhook_signature(&sig, b"tampered", "whsec_test", ts + 10, 300).is_err()
        );
        // Outside replay tolerance rejected.
        assert!(
            verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts + 600, 300).is_err()
        );
        // Overflow aritmético com i64::MIN rejeitado sem panic.
        let sig_i64_min = sign_stripe_webhook_payload("whsec_test", i64::MIN, payload);
        assert!(
            verify_stripe_webhook_signature(&sig_i64_min, payload, "whsec_test", ts, 300).is_err(),
            "ts = i64::MIN deve ser rejeitado fail-closed"
        );
        // Overflow aritmético com now_unix.wrapping_sub(i64::MIN) rejeitado sem panic (inclusive em --release).
        let wrapped_ts = ts.wrapping_sub(i64::MIN);
        let sig_wrapped = sign_stripe_webhook_payload("whsec_test", wrapped_ts, payload);
        assert!(
            verify_stripe_webhook_signature(&sig_wrapped, payload, "whsec_test", ts, 300).is_err(),
            "ts = now_unix.wrapping_sub(i64::MIN) deve ser rejeitado fail-closed"
        );
        // Timestamp extremo positivo (i64::MAX) rejeitado sem overflow.
        let sig_i64_max = sign_stripe_webhook_payload("whsec_test", i64::MAX, payload);
        assert!(
            verify_stripe_webhook_signature(&sig_i64_max, payload, "whsec_test", ts, 300).is_err(),
            "ts = i64::MAX deve ser rejeitado sem overflow"
        );
        // Timestamps não positivos (ts <= 0) rejeitados.
        for bad_ts in [0_i64, -1_i64] {
            let sig_bad_ts = sign_stripe_webhook_payload("whsec_test", bad_ts, payload);
            assert!(
                verify_stripe_webhook_signature(&sig_bad_ts, payload, "whsec_test", ts, 300)
                    .is_err(),
                "ts = {bad_ts} deve ser rejeitado"
            );
        }
        // now_unix <= 0 rejeitado.
        for bad_now in [0_i64, -1_i64, i64::MIN] {
            assert!(
                verify_stripe_webhook_signature(&sig, payload, "whsec_test", bad_now, 300).is_err(),
                "now_unix = {bad_now} deve ser rejeitado"
            );
        }
        // tolerance_seconds < 0 rejeitado.
        assert!(
            verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts, -1).is_err(),
            "tolerance_seconds < 0 deve ser rejeitado"
        );
        // Campo t= duplicado rejeitado mesmo com MAC válido.
        let valid_v1 = sig
            .split(',')
            .find_map(|part| part.strip_prefix("v1="))
            .unwrap();
        let dup_t_header = format!("t={ts},t={ts},v1={valid_v1}");
        assert!(
            verify_stripe_webhook_signature(&dup_t_header, payload, "whsec_test", ts, 300).is_err(),
            "cabeçalho com t= duplicado deve ser rejeitado"
        );
        // Assinaturas v1= malformadas rejeitadas mesmo na presença de um v1= válido.
        let malformed_headers = [
            format!("t={ts},v1=not-valid-hex,v1={valid_v1}"),
            format!("t={ts},v1=abcd,v1={valid_v1}"),
            format!("t={ts},v1={},v1={valid_v1}", valid_v1.to_ascii_uppercase()),
        ];
        for malformed in malformed_headers {
            assert!(
                verify_stripe_webhook_signature(&malformed, payload, "whsec_test", ts, 300)
                    .is_err(),
                "v1= malformado deve ser rejeitado fail-closed: {malformed}"
            );
        }
        // Exatamente MAX_STRIPE_WEBHOOK_SIGNATURES (16) entradas v1= com a última válida é aceito.
        let dummy_v1 = "00".repeat(32);
        let mut at_limit_parts = vec![format!("t={ts}")];
        for _ in 0..(MAX_STRIPE_WEBHOOK_SIGNATURES - 1) {
            at_limit_parts.push(format!("v1={dummy_v1}"));
        }
        at_limit_parts.push(format!("v1={valid_v1}"));
        let at_limit_header = at_limit_parts.join(",");
        assert_eq!(
            verify_stripe_webhook_signature(&at_limit_header, payload, "whsec_test", ts, 300)
                .unwrap(),
            ts
        );
        // Mais de MAX_STRIPE_WEBHOOK_SIGNATURES (17) entradas v1= falha fechado.
        let mut over_limit_parts = vec![format!("t={ts}")];
        for _ in 0..MAX_STRIPE_WEBHOOK_SIGNATURES {
            over_limit_parts.push(format!("v1={dummy_v1}"));
        }
        over_limit_parts.push(format!("v1={valid_v1}"));
        let over_limit_header = over_limit_parts.join(",");
        assert!(
            verify_stripe_webhook_signature(&over_limit_header, payload, "whsec_test", ts, 300)
                .is_err(),
            "mais de MAX_STRIPE_WEBHOOK_SIGNATURES entradas v1= deve ser rejeitado"
        );
    }

    #[test]
    fn parsed_stripe_signature_header_enforces_limits_uniqueness_and_v1_strictness() {
        let valid_v1_a = "11".repeat(32);
        let valid_v1_b = "22".repeat(32);

        // Cabeçalho válido com v1 de 32 bytes e esquema adicional v0 ignorado.
        let header = format!("t=1700000000, v1={valid_v1_a}, v0=deadbeef, v1={valid_v1_b}");
        let parsed = ParsedStripeSignatureHeader::parse(&header)
            .expect("cabeçalho Stripe-Signature válido deve ser aceito");
        assert_eq!(parsed.timestamp, 1_700_000_000);
        assert_eq!(parsed.v1_signatures, vec![[0x11u8; 32], [0x22u8; 32]]);

        // Exatamente MAX_STRIPE_SIGNATURE_V1_ENTRIES entradas v1= deve ser aceito.
        let max_v1s = (0..MAX_STRIPE_SIGNATURE_V1_ENTRIES)
            .map(|i| format!("v1={}", hex::encode([i as u8; 32])))
            .collect::<Vec<_>>()
            .join(",");
        let boundary_header = format!("t=1700000000,{max_v1s}");
        let parsed_max = ParsedStripeSignatureHeader::parse(&boundary_header)
            .expect("limite exato de entradas v1= deve ser aceito");
        assert_eq!(
            parsed_max.v1_signatures.len(),
            MAX_STRIPE_SIGNATURE_V1_ENTRIES
        );

        // Mais de MAX_STRIPE_SIGNATURE_V1_ENTRIES entradas v1= deve falhar.
        let too_many_v1s = (0..=MAX_STRIPE_SIGNATURE_V1_ENTRIES)
            .map(|i| format!("v1={}", hex::encode([i as u8; 32])))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            ParsedStripeSignatureHeader::parse(&format!("t=1700000000,{too_many_v1s}")).is_err(),
            "excesso de entradas v1= deve ser rejeitado"
        );

        // Cabeçalho acima de MAX_STRIPE_SIGNATURE_HEADER_BYTES deve falhar.
        let oversized = format!(
            "t=1700000000,v1={valid_v1_a},v0={}",
            "a".repeat(MAX_STRIPE_SIGNATURE_HEADER_BYTES)
        );
        assert!(oversized.len() > MAX_STRIPE_SIGNATURE_HEADER_BYTES);
        assert!(
            ParsedStripeSignatureHeader::parse(&oversized).is_err(),
            "cabeçalho acima do teto de bytes deve ser rejeitado"
        );

        // t= duplicado (igual ou diferente) deve falhar.
        assert!(
            ParsedStripeSignatureHeader::parse(&format!(
                "t=1700000000,t=1700000000,v1={valid_v1_a}"
            ))
            .is_err(),
            "t= duplicado com mesmo valor deve ser rejeitado"
        );
        assert!(
            ParsedStripeSignatureHeader::parse(&format!(
                "t=1699999000,t=1700000000,v1={valid_v1_a}"
            ))
            .is_err(),
            "t= duplicado com valores diferentes deve ser rejeitado"
        );

        // v1= inválido (hex malformado, tamanho != 32 bytes ou vazio) deve falhar mesmo junto de um v1= válido.
        for bad_v1 in [
            "",
            "deadbeef",
            &"aa".repeat(31),
            &"aa".repeat(33),
            &"zz".repeat(32),
        ] {
            let mixed = format!("t=1700000000,v1={valid_v1_a},v1={bad_v1}");
            assert!(
                ParsedStripeSignatureHeader::parse(&mixed).is_err(),
                "v1='{bad_v1}' inválido deve falhar mesmo acompanhado de v1 válido"
            );
        }

        // Ausência de t= ou v1= deve falhar.
        assert!(ParsedStripeSignatureHeader::parse(&format!("v1={valid_v1_a}")).is_err());
        assert!(ParsedStripeSignatureHeader::parse("t=1700000000").is_err());
    }

    #[test]
    fn verify_stripe_webhook_signature_hardens_overflow_duplicate_t_and_header_caps() {
        let secret = "whsec_hardening_test";
        let payload = br#"{"id":"evt_hardening_1","type":"invoice.paid"}"#;
        let now = 1_700_000_000i64;
        let valid_sig = sign_stripe_webhook_payload(secret, now, payload);

        // i64::MIN não pode causar overflow/panic e deve ser rejeitado.
        let min_sig = sign_stripe_webhook_payload(secret, i64::MIN, payload);
        assert!(
            verify_stripe_webhook_signature(&min_sig, payload, secret, now, 300).is_err(),
            "timestamp i64::MIN deve retornar erro sem panic"
        );

        // now.wrapping_sub(i64::MIN) não pode causar overflow/panic nem contornar tolerância.
        let wrap_ts = now.wrapping_sub(i64::MIN);
        let wrap_sig = sign_stripe_webhook_payload(secret, wrap_ts, payload);
        assert!(
            verify_stripe_webhook_signature(&wrap_sig, payload, secret, now, 300).is_err(),
            "timestamp now.wrapping_sub(i64::MIN) deve retornar erro sem panic ou bypass"
        );

        // i64::MAX com relógio negativo também não pode causar overflow/panic.
        let max_sig = sign_stripe_webhook_payload(secret, i64::MAX, payload);
        assert!(
            verify_stripe_webhook_signature(&max_sig, payload, secret, -10, 300).is_err(),
            "timestamp i64::MAX com now negativo deve retornar erro sem panic"
        );

        // t= duplicado deve falhar mesmo quando o segundo t= é válido e a assinatura bate.
        let dup_t_header = format!("t={},{}", now - 1_000, valid_sig);
        assert!(
            verify_stripe_webhook_signature(&dup_t_header, payload, secret, now, 300).is_err(),
            "t= duplicado deve ser rejeitado"
        );

        // Cabeçalho acima do teto de bytes deve falhar mesmo com assinatura válida.
        let oversized_header = format!(
            "{valid_sig},v0={}",
            "a".repeat(MAX_STRIPE_SIGNATURE_HEADER_BYTES)
        );
        assert!(
            verify_stripe_webhook_signature(&oversized_header, payload, secret, now, 300).is_err(),
            "cabeçalho acima do teto de bytes deve ser rejeitado"
        );

        // Tolerância negativa deve falhar (fail-closed).
        assert!(
            verify_stripe_webhook_signature(&valid_sig, payload, secret, now, -1).is_err(),
            "tolerance_seconds negativo deve ser rejeitado"
        );
    }

    #[test]
    fn ledger_meters_builds_stripe_usage_settles_invoice_and_reconciles() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let ev1 = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "idem-1".into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        assert_eq!(
            ledger.record_event(ev1.clone()).unwrap(),
            MeterOutcome::Appended
        );
        assert_eq!(
            ledger.record_event(ev1.clone()).unwrap(),
            MeterOutcome::Replay
        );
        // Conflicting receipt for same idempotency key fails.
        assert!(ledger
            .record_event(LedgerMeterEvent {
                receipt_id: "bb".repeat(32),
                ..ev1.clone()
            })
            .is_err());

        let usage = build_stripe_usage_payload(&cfg(), "cus_acme_1", &ev1).unwrap();
        assert_eq!(usage.identifier, "acme:idem-1");
        assert_eq!(usage.payload.value, "1");

        let webhook = StripeWebhookEvent {
            id: "evt_paid_1".into(),
            event_type: "invoice.paid".into(),
            data: StripeWebhookInvoiceData {
                stripe_invoice_id: "in_123".into(),
                stripe_customer_id: "cus_acme_1".into(),
                stripe_payment_intent_id: Some("pi_123".into()),
                tenant_id: "acme".into(),
                currency: "USD".into(),
                amount_paid_minor: 25,
                paid_at: Some(now),
                ..Default::default()
            },
        };
        let settled = ledger.apply_webhook(&webhook, &cfg()).unwrap().unwrap();
        assert!(settled.collects_payment);
        assert_eq!(settled.status, "paid");
        assert_eq!(settled.total_minor, 25);
        assert_eq!(settled.stripe_payment_intent_id.as_deref(), Some("pi_123"));

        // Reconcile against matching PostgreSQL observation rows.
        let obs = vec![ObservationRow {
            observed_at: now,
            seat: Some("acme-prod".into()),
            idempotency_key: Some("idem-1".into()),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
        }];
        let report = ledger
            .reconcile_with_observations("acme", &obs, None, None)
            .unwrap();
        assert!(report.ok);
        assert_eq!(report.meter_count, 1);
        assert_eq!(report.db_count, 1);
    }

    #[test]
    fn checkout_and_subscription_webhooks_update_accounts_idempotently() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

        let checkout = StripeWebhookEvent {
            id: "evt_chk_1".into(),
            event_type: "checkout.session.completed".into(),
            data: StripeWebhookInvoiceData {
                stripe_customer_id: "cus_acme_1".into(),
                stripe_subscription_id: Some("sub_acme_1".into()),
                tenant_id: "acme".into(),
                plan_tier: Some("pro".into()),
                subscription_status: Some("active".into()),
                paid_at: Some(now),
                ..Default::default()
            },
        };
        assert!(ledger.apply_webhook(&checkout, &cfg()).unwrap().is_none());
        let acc = ledger.get_account("acme").unwrap().unwrap();
        assert_eq!(acc.stripe_customer_id, "cus_acme_1");
        assert_eq!(acc.stripe_subscription_id.as_deref(), Some("sub_acme_1"));
        assert_eq!(acc.plan_tier, "pro");
        assert_eq!(acc.status, "active");

        // Replay of checkout event with mutated tier is a no-op because event id was already processed.
        let mut replay = checkout.clone();
        replay.data.plan_tier = Some("starter".into());
        assert!(ledger.apply_webhook(&replay, &cfg()).unwrap().is_none());
        assert_eq!(
            ledger.get_account("acme").unwrap().unwrap().plan_tier,
            "pro"
        );

        // Subscription upgrade resolves tenant by stripe_customer_id if tenant_id is omitted.
        let sub_upd = StripeWebhookEvent {
            id: "evt_sub_upd_1".into(),
            event_type: "customer.subscription.updated".into(),
            data: StripeWebhookInvoiceData {
                stripe_customer_id: "cus_acme_1".into(),
                stripe_subscription_id: Some("sub_acme_1".into()),
                plan_tier: Some("enterprise".into()),
                subscription_status: Some("past_due".into()),
                paid_at: Some(now),
                ..Default::default()
            },
        };
        assert!(ledger.apply_webhook(&sub_upd, &cfg()).unwrap().is_none());
        let acc = ledger.get_account("acme").unwrap().unwrap();
        assert_eq!(acc.plan_tier, "enterprise");
        assert_eq!(acc.status, "past_due");

        // Subscription deletion marks account canceled.
        let sub_del = StripeWebhookEvent {
            id: "evt_sub_del_1".into(),
            event_type: "customer.subscription.deleted".into(),
            data: StripeWebhookInvoiceData {
                stripe_customer_id: "cus_acme_1".into(),
                stripe_subscription_id: Some("sub_acme_1".into()),
                tenant_id: "acme".into(),
                paid_at: Some(now),
                ..Default::default()
            },
        };
        assert!(ledger.apply_webhook(&sub_del, &cfg()).unwrap().is_none());
        assert_eq!(
            ledger.get_account("acme").unwrap().unwrap().status,
            "canceled"
        );

        // Meter event sync marking enforces write-once semantics.
        let ev = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "idem-sync-1".into(),
            receipt_id: "cc".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        ledger.record_event(ev).unwrap();
        assert_eq!(ledger.unsent_meter_events(10).unwrap().len(), 1);
        assert!(ledger
            .mark_meter_event_synced("acme", "idem-sync-1", "mbur_123")
            .unwrap());
        assert_eq!(ledger.unsent_meter_events(10).unwrap().len(), 0);
        // Same record id is idempotent (false); different record id is rejected.
        assert!(!ledger
            .mark_meter_event_synced("acme", "idem-sync-1", "mbur_123")
            .unwrap());
        assert!(ledger
            .mark_meter_event_synced("acme", "idem-sync-1", "mbur_other")
            .is_err());
    }

    #[test]
    fn ledger_index_replay_conflict_and_multi_tenant_isolation() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

        let acme_ev = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "shared-key".into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        let beta_ev = LedgerMeterEvent {
            tenant_id: "beta".into(),
            seat: "beta-prod".into(),
            idempotency_key: "shared-key".into(),
            receipt_id: "bb".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };

        // Same idempotency_key across different tenants must both append.
        assert_eq!(
            ledger.record_event(acme_ev.clone()).unwrap(),
            MeterOutcome::Appended
        );
        assert_eq!(
            ledger.record_event(beta_ev.clone()).unwrap(),
            MeterOutcome::Appended
        );

        // Exact replay per tenant returns Replay without inflating event counts.
        assert_eq!(
            ledger.record_event(acme_ev.clone()).unwrap(),
            MeterOutcome::Replay
        );
        assert_eq!(
            ledger.record_event(beta_ev.clone()).unwrap(),
            MeterOutcome::Replay
        );

        // Conflict on receipt_id or seat within a tenant is rejected.
        let seat_conflict = ledger.record_event(LedgerMeterEvent {
            seat: "acme-staging".into(),
            ..acme_ev.clone()
        });
        assert!(seat_conflict
            .unwrap_err()
            .to_string()
            .contains("another receipt"));

        let receipt_conflict = ledger.record_event(LedgerMeterEvent {
            receipt_id: "cc".repeat(32),
            ..beta_ev.clone()
        });
        assert!(receipt_conflict
            .unwrap_err()
            .to_string()
            .contains("another receipt"));

        // Invoice and reconciliation parity per tenant.
        let acme_inv = ledger
            .build_invoice("acme", "cus_acme", "in_acme", &cfg())
            .unwrap();
        assert_eq!(acme_inv.lines.len(), 1);
        assert_eq!(acme_inv.lines[0].units, 1);
        assert_eq!(acme_inv.total_minor, 25);

        let beta_obs = vec![ObservationRow {
            observed_at: now,
            seat: Some("beta-prod".into()),
            idempotency_key: Some("shared-key".into()),
            receipt_id: "bb".repeat(32),
            overall: "PASS".into(),
        }];
        let beta_report = ledger
            .reconcile_with_observations("beta", &beta_obs, None, None)
            .unwrap();
        assert!(beta_report.ok);
        assert_eq!(beta_report.meter_count, 1);
        assert_eq!(beta_report.db_count, 1);
    }

    #[test]
    fn ledger_scaling_5000_events_stays_constant_time() {
        use std::time::{Duration, Instant};

        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let total = 5_000usize;
        let window = 500usize;

        let mut first_window = Duration::ZERO;
        let mut last_window = Duration::ZERO;

        for i in 0..total {
            let ev = LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: format!("ledger-scale-{i:05}"),
                receipt_id: format!("{i:064x}"),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            };
            let t0 = Instant::now();
            assert_eq!(ledger.record_event(ev).unwrap(), MeterOutcome::Appended);
            let dt = t0.elapsed();
            if i < window {
                first_window += dt;
            } else if i >= total - window {
                last_window += dt;
            }
        }

        let inv = ledger
            .build_invoice("acme", "cus_acme", "in_scale", &cfg())
            .unwrap();
        assert_eq!(inv.total_minor, (total as i64) * 25);

        eprintln!(
            "billing ledger 5000-event scaling: first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
        assert!(
            last_window <= first_window * 5 + Duration::from_millis(20),
            "expected constant per-write latency; first_{window}={first_window:?}, last_{window}={last_window:?}"
        );
    }

    #[test]
    fn stripe_data_object_envelopes_parse_and_apply_idempotently() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();

        // 1. Real Stripe checkout.session.completed data.object payload.
        let chk_json = serde_json::json!({
            "id": "evt_real_chk_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_live_1",
                    "customer": "cus_real_acme",
                    "subscription": "sub_real_acme",
                    "client_reference_id": "acme",
                    "status": "complete",
                    "metadata": {
                        "tenant_id": "acme",
                        "plan_tier": "pro"
                    }
                }
            }
        });
        let chk_ev = StripeBillingWebhookEvent::parse(&chk_json).unwrap();
        let outcome = ledger.apply_billing_webhook(&chk_ev, &cfg()).unwrap();
        match outcome {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.tenant_id, "acme");
                assert_eq!(acc.stripe_customer_id, "cus_real_acme");
                assert_eq!(acc.stripe_subscription_id.as_deref(), Some("sub_real_acme"));
                assert_eq!(acc.plan_tier, "pro");
                assert_eq!(acc.status, "active");
            }
            other => panic!("expected Account, got {other:?}"),
        }
        // Replay returns Replayed without mutating state.
        let replay = ledger.apply_billing_webhook(&chk_ev, &cfg()).unwrap();
        assert!(matches!(replay, WebhookApplyOutcome::Replayed { .. }));

        // 2. Real Stripe customer.subscription.updated data.object payload (status -> unpaid).
        let sub_upd_json = serde_json::json!({
            "id": "evt_real_sub_upd_1",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_real_acme",
                    "customer": "cus_real_acme",
                    "status": "unpaid",
                    "metadata": { "plan_tier": "enterprise" }
                }
            }
        });
        let sub_upd_ev = StripeBillingWebhookEvent::parse(&sub_upd_json).unwrap();
        let outcome = ledger.apply_billing_webhook(&sub_upd_ev, &cfg()).unwrap();
        match outcome {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.tenant_id, "acme");
                assert_eq!(acc.plan_tier, "enterprise");
                assert_eq!(acc.status, "unpaid");
                assert!(!is_entitled_status(&acc.status));
            }
            other => panic!("expected Account, got {other:?}"),
        }

        // 3. Real Stripe customer.subscription.deleted data.object payload.
        let sub_del_json = serde_json::json!({
            "id": "evt_real_sub_del_1",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_real_acme",
                    "customer": "cus_real_acme"
                }
            }
        });
        let sub_del_ev = StripeBillingWebhookEvent::parse(&sub_del_json).unwrap();
        let outcome = ledger.apply_billing_webhook(&sub_del_ev, &cfg()).unwrap();
        match outcome {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.status, "canceled");
                assert!(!is_entitled_status(&acc.status));
            }
            other => panic!("expected Account, got {other:?}"),
        }

        // 4. Real Stripe invoice.paid data.object payload (with 1 metered unit @ 25 minor).
        ledger
            .record_event(LedgerMeterEvent {
                tenant_id: "acme".into(),
                seat: "acme-prod".into(),
                idempotency_key: "inv-real-1".into(),
                receipt_id: "dd".repeat(32),
                overall: "PASS".into(),
                units: 1,
                recorded_at: now,
                stripe_usage_record_id: None,
            })
            .unwrap();
        let inv_json = serde_json::json!({
            "id": "evt_real_inv_paid_1",
            "type": "invoice.paid",
            "data": {
                "object": {
                    "id": "in_real_1",
                    "customer": "cus_real_acme",
                    "payment_intent": "pi_real_1",
                    "subscription": "sub_real_acme",
                    "currency": "usd",
                    "amount_paid": 25,
                    "status_transitions": {
                        "paid_at": now.timestamp()
                    }
                }
            }
        });
        let inv_ev = StripeBillingWebhookEvent::parse(&inv_json).unwrap();
        let outcome = ledger.apply_billing_webhook(&inv_ev, &cfg()).unwrap();
        match outcome {
            WebhookApplyOutcome::Invoice(inv) => {
                assert_eq!(inv.tenant_id, "acme");
                assert_eq!(inv.stripe_invoice_id, "in_real_1");
                assert_eq!(inv.stripe_customer_id, "cus_real_acme");
                assert_eq!(inv.stripe_payment_intent_id.as_deref(), Some("pi_real_1"));
                assert_eq!(inv.status, "paid");
                assert_eq!(inv.total_minor, 25);
                assert_eq!(inv.settled_at, Some(now));
            }
            other => panic!("expected Invoice, got {other:?}"),
        }
    }

    #[test]
    fn parse_stripe_data_object_invoice_and_checkout_webhooks() {
        let raw_paid = serde_json::json!({
            "id": "evt_inv_paid_nested_1",
            "type": "invoice.paid",
            "data": {
                "object": {
                    "id": "in_nested_1",
                    "customer": "cus_nested_1",
                    "payment_intent": "pi_nested_1",
                    "subscription": "sub_nested_1",
                    "currency": "usd",
                    "amount_paid": 250,
                    "metadata": {
                        "tenant_id": "acme",
                        "plan_tier": "pro"
                    },
                    "status_transitions": {
                        "paid_at": 1764590400
                    }
                }
            }
        });
        let parsed = StripeBillingWebhookEvent::parse(&raw_paid).unwrap();
        assert_eq!(parsed.id, "evt_inv_paid_nested_1");
        assert_eq!(parsed.event_type, "invoice.paid");
        match parsed.kind {
            StripeWebhookKind::Invoice(inv) => {
                assert_eq!(inv.stripe_invoice_id, "in_nested_1");
                assert_eq!(inv.stripe_customer_id, "cus_nested_1");
                assert_eq!(inv.stripe_payment_intent_id.as_deref(), Some("pi_nested_1"));
                assert_eq!(inv.stripe_subscription_id.as_deref(), Some("sub_nested_1"));
                assert_eq!(inv.tenant_id, "acme");
                assert_eq!(inv.currency, "USD");
                assert_eq!(inv.amount_paid_minor, 250);
                assert_eq!(inv.paid_at, DateTime::<Utc>::from_timestamp(1764590400, 0));
            }
            other => panic!("expected Invoice variant, got {other:?}"),
        }

        let raw_failed = serde_json::json!({
            "id": "evt_inv_fail_nested_1",
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "id": "in_fail_1",
                    "customer": "cus_nested_1",
                    "currency": "brl",
                    "amount_paid": 0,
                    "subscription_details": {
                        "metadata": { "tenant_id": "acme" }
                    }
                }
            }
        });
        let parsed_fail = StripeBillingWebhookEvent::parse(&raw_failed).unwrap();
        match parsed_fail.kind {
            StripeWebhookKind::Invoice(inv) => {
                assert_eq!(inv.stripe_invoice_id, "in_fail_1");
                assert_eq!(inv.tenant_id, "acme");
                assert_eq!(inv.currency, "BRL");
            }
            other => panic!("expected Invoice variant, got {other:?}"),
        }
    }

    #[test]
    fn stripe_checkout_config_rejects_placeholder_price_ids() {
        let valid = StripeCheckoutConfig {
            api_base_url: DEFAULT_STRIPE_API_BASE_URL.into(),
            secret_key: "sk_test_12345".into(),
            allowed_redirect_origins: vec!["https://verify.arkhe.cloud".into()],
            starter_price_id: "price_1QkStarterReal".into(),
            pro_price_id: "price_1QkProReal".into(),
            enterprise_price_id: "price_1QkEnterpriseReal".into(),
        };
        assert!(valid.validate().is_ok());

        for bad in [
            "",
            "starter_123",
            "price_starter",
            "price_pro",
            "price_enterprise",
            "price_arkhe_starter",
            "price_placeholder_1",
        ] {
            let mut invalid = valid.clone();
            invalid.starter_price_id = bad.into();
            assert!(
                invalid.validate().is_err(),
                "expected placeholder/invalid price ID '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn stripe_checkout_config_rejects_test_keys_in_production() {
        let base = StripeCheckoutConfig {
            api_base_url: DEFAULT_STRIPE_API_BASE_URL.into(),
            secret_key: "sk_live_prod_valid_12345".into(),
            allowed_redirect_origins: vec!["https://verify.arkhe.cloud".into()],
            starter_price_id: "price_1QkStarterReal".into(),
            pro_price_id: "price_1QkProReal".into(),
            enterprise_price_id: "price_1QkEnterpriseReal".into(),
        };

        // Chaves live (secreta ou restrita) são aceitas em produção.
        for live_key in ["sk_live_prod_valid_12345", "rk_live_prod_restricted_12345"] {
            let mut cfg = base.clone();
            cfg.secret_key = live_key.into();
            assert!(
                cfg.validate_in(crate::RuntimeEnvironment::Production)
                    .is_ok(),
                "esperava chave live '{live_key}' aceita em produção via validate_in"
            );
            assert!(
                cfg.validate_for_environment(true).is_ok(),
                "esperava chave live '{live_key}' aceita em produção via validate_for_environment"
            );
        }

        // Chaves de teste, publicáveis ou sem prefixo live são bloqueadas em produção (fail-closed).
        for bad_prod_key in [
            "sk_test_12345",
            "rk_test_12345",
            "pk_test_12345",
            "pk_live_12345",
            "whsec_12345",
            "mock_local_key",
            "sk_live_",
            "rk_live_",
            "arbitrary_non_stripe_key",
        ] {
            let mut cfg = base.clone();
            cfg.secret_key = bad_prod_key.into();
            let err_in = cfg
                .validate_in(crate::RuntimeEnvironment::Production)
                .expect_err("chave não-live deve falhar em produção via validate_in");
            let err_env = cfg
                .validate_for_environment(true)
                .expect_err("chave não-live deve falhar em produção via validate_for_environment");
            for msg in [err_in.to_string(), err_env.to_string()] {
                assert!(
                    msg.contains("FAIL_CLOSED"),
                    "erro de produção para '{bad_prod_key}' deve indicar FAIL_CLOSED, obteve: {msg}"
                );
                if !matches!(bad_prod_key, "sk_live_" | "rk_live_") {
                    assert!(
                        !msg.contains(bad_prod_key),
                        "mensagem de erro não deve vazar o segredo Stripe: {msg}"
                    );
                }
            }
        }

        // Em ambiente não-produtivo (development/staging), chaves de teste e mocks locais continuam aceitos.
        for dev_key in ["sk_test_12345", "rk_test_12345", "mock_local_key"] {
            let mut cfg = base.clone();
            cfg.secret_key = dev_key.into();
            assert!(
                cfg.validate_in(crate::RuntimeEnvironment::Development)
                    .is_ok(),
                "development deve aceitar '{dev_key}'"
            );
            assert!(
                cfg.validate_in(crate::RuntimeEnvironment::Staging).is_ok(),
                "staging deve aceitar '{dev_key}'"
            );
            assert!(
                cfg.validate_for_environment(false).is_ok(),
                "esperava chave '{dev_key}' aceita fora de produção"
            );
        }
    }

    #[test]
    fn stripe_checkout_config_rejects_publishable_key_as_secret() {
        let base = StripeCheckoutConfig {
            api_base_url: DEFAULT_STRIPE_API_BASE_URL.into(),
            secret_key: "sk_test_12345".into(),
            allowed_redirect_origins: vec!["https://verify.arkhe.cloud".into()],
            starter_price_id: "price_1QkStarterReal".into(),
            pro_price_id: "price_1QkProReal".into(),
            enterprise_price_id: "price_1QkEnterpriseReal".into(),
        };

        for pk in [
            "pk_test_12345",
            "pk_live_12345",
            "  pk_test_padded_12345  ",
            "PK_LIVE_UPPER_12345",
        ] {
            let mut cfg = base.clone();
            cfg.secret_key = pk.into();
            for is_production in [false, true] {
                let err = cfg
                    .validate_for_environment(is_production)
                    .expect_err("chave publicável pk_* deve ser rejeitada como secret_key");
                let msg = err.to_string();
                assert!(
                    msg.contains("FAIL_CLOSED"),
                    "erro para '{pk}' (is_production={is_production}) deve indicar FAIL_CLOSED, obteve: {msg}"
                );
                assert!(
                    !msg.contains(pk.trim()),
                    "mensagem de erro não deve vazar a chave configurada"
                );
            }
            for env in [
                crate::RuntimeEnvironment::Development,
                crate::RuntimeEnvironment::Staging,
                crate::RuntimeEnvironment::Production,
            ] {
                assert!(
                    cfg.validate_in(env).is_err(),
                    "validate_in({env}) também deve rejeitar chave publicável '{pk}'"
                );
            }
            assert!(
                cfg.validate().is_err(),
                "validate() também deve rejeitar chave publicável '{pk}'"
            );
        }
    }

    #[test]
    fn poisoned_billing_ledger_fails_closed_across_all_read_and_write_methods() {
        let ledger = BillingLedger::new();
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let account = TenantBillingAccount {
            tenant_id: "acme".into(),
            stripe_customer_id: "cus_acme_1".into(),
            stripe_subscription_id: Some("sub_acme_1".into()),
            plan_tier: "pro".into(),
            status: "active".into(),
            updated_at: now,
        };
        let ev = LedgerMeterEvent {
            tenant_id: "acme".into(),
            seat: "acme-prod".into(),
            idempotency_key: "idem-poison-1".into(),
            receipt_id: "aa".repeat(32),
            overall: "PASS".into(),
            units: 1,
            recorded_at: now,
            stripe_usage_record_id: None,
        };
        let webhook = StripeWebhookEvent {
            id: "evt_poison_1".into(),
            event_type: "invoice.paid".into(),
            data: StripeWebhookInvoiceData {
                stripe_invoice_id: "in_poison_1".into(),
                stripe_customer_id: "cus_acme_1".into(),
                tenant_id: "acme".into(),
                currency: "USD".into(),
                amount_paid_minor: 0,
                paid_at: Some(now),
                ..Default::default()
            },
        };
        let billing_webhook = StripeBillingWebhookEvent {
            id: "evt_poison_2".into(),
            event_type: "checkout.session.completed".into(),
            kind: StripeWebhookKind::CheckoutSessionCompleted(StripeCheckoutWebhookData {
                tenant_id: "acme".into(),
                stripe_customer_id: "cus_acme_1".into(),
                stripe_subscription_id: Some("sub_acme_1".into()),
                plan_tier: Some("pro".into()),
                status: Some("active".into()),
            }),
        };

        ledger.poison_for_test();

        let assert_poisoned = |res: anyhow::Error, method: &str| {
            let msg = res.to_string();
            assert!(
                msg.contains("poisoned"),
                "método {method} deve retornar erro de mutex envenenado, recebeu: {msg}"
            );
        };

        assert_poisoned(ledger.get_account("acme").unwrap_err(), "get_account");
        assert_poisoned(
            ledger.tenant_for_customer("cus_acme_1").unwrap_err(),
            "tenant_for_customer",
        );
        assert_poisoned(
            ledger.upsert_account(account).unwrap_err(),
            "upsert_account",
        );
        assert_poisoned(ledger.record_event(ev).unwrap_err(), "record_event");
        assert_poisoned(
            ledger
                .build_invoice("acme", "cus_acme_1", "in_1", &cfg())
                .unwrap_err(),
            "build_invoice",
        );
        assert_poisoned(
            ledger.unsent_meter_events(10).unwrap_err(),
            "unsent_meter_events",
        );
        assert_poisoned(
            ledger
                .mark_meter_event_synced("acme", "idem-poison-1", "mbur_1")
                .unwrap_err(),
            "mark_meter_event_synced",
        );
        assert_poisoned(
            ledger.meter_event_count_for_tenant("acme").unwrap_err(),
            "meter_event_count_for_tenant",
        );
        assert_poisoned(
            ledger
                .meter_events_in_window("acme", now, now + chrono::Duration::hours(1))
                .unwrap_err(),
            "meter_events_in_window",
        );
        assert_poisoned(
            ledger
                .meter_usage_buckets_for_tenant(
                    "acme",
                    now,
                    now + chrono::Duration::hours(1),
                    false,
                )
                .unwrap_err(),
            "meter_usage_buckets_for_tenant",
        );
        assert_poisoned(
            ledger.list_invoices_for_tenant("acme").unwrap_err(),
            "list_invoices_for_tenant",
        );
        assert_poisoned(ledger.list_accounts().unwrap_err(), "list_accounts");
        assert_poisoned(
            ledger
                .apply_billing_webhook(&billing_webhook, &cfg())
                .unwrap_err(),
            "apply_billing_webhook",
        );
        assert_poisoned(
            ledger.apply_webhook(&webhook, &cfg()).unwrap_err(),
            "apply_webhook",
        );
        assert_poisoned(
            ledger
                .reconcile_with_observations("acme", &[], None, None)
                .unwrap_err(),
            "reconcile_with_observations",
        );
    }
}
