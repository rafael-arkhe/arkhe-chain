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
use std::sync::Mutex;

pub const CLOUD_INVOICE_SCHEMA: &str = "arkhe-invoice/v1";
pub const STRIPE_METER_EVENT_SCHEMA: &str = "arkhe-stripe-meter-event/v1";
pub const BILLING_PLANS_SCHEMA: &str = "arkhe-billing-plans/v1";
pub const BILLING_ACCOUNT_SCHEMA: &str = "arkhe-billing-account/v1";
pub const DEFAULT_STRIPE_API_BASE_URL: &str = "https://api.stripe.com";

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
    let parsed = url::Url::parse(raw.trim())
        .map_err(|err| anyhow::anyhow!("invalid URL '{raw}': {err}"))?;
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

impl StripeCheckoutConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.secret_key.trim().is_empty() {
            anyhow::bail!("stripe secret_key must be non-empty");
        }
        canonical_http_origin(&self.api_base_url)?;
        if self.starter_price_id.trim().is_empty()
            || self.pro_price_id.trim().is_empty()
            || self.enterprise_price_id.trim().is_empty()
        {
            anyhow::bail!("starter, pro, and enterprise Stripe price IDs must be non-empty");
        }
        for origin in &self.allowed_redirect_origins {
            canonical_http_origin(origin)?;
        }
        Ok(())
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

// Tenant Stripe billing account state mirroring PostgreSQL `tenant_billing_accounts`
// is defined below with validation helpers.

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
            StripeWebhookKind::Invoice(d) => Some(&d.tenant_id),
            StripeWebhookKind::CheckoutSessionCompleted(d) => Some(&d.tenant_id),
            StripeWebhookKind::SubscriptionChanged(d)
            | StripeWebhookKind::SubscriptionDeleted(d) => d.tenant_id.as_deref(),
        }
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
                let inv: StripeWebhookInvoiceData = serde_json::from_value(data.clone())
                    .map_err(|err| anyhow::anyhow!("invalid invoice webhook data: {err}"))?;
                StripeWebhookKind::Invoice(inv)
            }
            "checkout.session.completed" => {
                let tenant_id = json_string(obj, "tenant_id")
                    .or_else(|| json_metadata_str(obj, "tenant_id"))
                    .or_else(|| json_string(obj, "client_reference_id"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("checkout.session.completed missing tenant_id")
                    })?;
                let stripe_customer_id = json_string(obj, "stripe_customer_id")
                    .or_else(|| json_string(obj, "customer"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("checkout.session.completed missing stripe_customer_id")
                    })?;
                let stripe_subscription_id = json_string(obj, "stripe_subscription_id")
                    .or_else(|| json_string(obj, "subscription"));
                let plan_tier = json_string(obj, "plan_tier")
                    .or_else(|| json_metadata_str(obj, "plan_tier"));
                let status = json_string(obj, "subscription_status")
                    .or_else(|| json_string(obj, "status"))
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

fn json_string(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_metadata_str(obj: &serde_json::Value, key: &str) -> Option<String> {
    obj.get("metadata").and_then(|m| json_string(m, key))
}

fn parse_subscription_webhook_data(
    obj: &serde_json::Value,
    default_status: Option<&str>,
) -> anyhow::Result<StripeSubscriptionWebhookData> {
    let tenant_id = json_string(obj, "tenant_id").or_else(|| json_metadata_str(obj, "tenant_id"));
    let stripe_customer_id = json_string(obj, "stripe_customer_id")
        .or_else(|| json_string(obj, "customer"))
        .ok_or_else(|| anyhow::anyhow!("subscription webhook missing stripe_customer_id"))?;
    let stripe_subscription_id = json_string(obj, "stripe_subscription_id")
        .or_else(|| json_string(obj, "id"))
        .ok_or_else(|| anyhow::anyhow!("subscription webhook missing stripe_subscription_id"))?;
    let plan_tier = json_string(obj, "plan_tier").or_else(|| json_metadata_str(obj, "plan_tier"));
    let status = json_string(obj, "status")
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
        || raw_url.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        anyhow::bail!("stripe hosted url must be non-empty without whitespace or control characters");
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

/// Append `client_reference_id=<tenant_id>` to a validated Stripe Payment Link URL.
pub fn build_payment_link_url(base_url: &str, tenant_id: &str) -> anyhow::Result<String> {
    validate_stripe_hosted_url(base_url)?;
    if !valid_id(tenant_id) {
        anyhow::bail!("tenant_id '{tenant_id}' is not a valid tenant identifier");
    }
    let sep = if base_url.contains('?') { '&' } else { '?' };
    Ok(format!("{base_url}{sep}client_reference_id={tenant_id}"))
}

/// Configuration for Stripe metered billing, static Payment Links, Customer Portal,
/// and webhook verification.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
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

/// Tenant Stripe billing account state mirroring `tenant_billing_accounts`
/// in `001_cloud_billing_rls.sql`.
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
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<Vec<u8>> = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if let Some(t) = part.strip_prefix("t=") {
            timestamp = Some(t.parse::<i64>()?);
        } else if let Some(v1) = part.strip_prefix("v1=") {
            if let Ok(decoded) = hex::decode(v1) {
                signatures.push(decoded);
            }
        }
    }
    let ts = timestamp.ok_or_else(|| anyhow::anyhow!("Stripe-Signature missing timestamp"))?;
    if signatures.is_empty() {
        anyhow::bail!("Stripe-Signature missing v1 signature");
    }
    if (now_unix - ts).abs() > tolerance_seconds {
        anyhow::bail!("Stripe-Signature timestamp outside tolerance window");
    }
    let mut signed = format!("{ts}.").into_bytes();
    signed.extend_from_slice(payload);
    let expected = hmac_sha256(webhook_secret.as_bytes(), &signed);
    if signatures.iter().any(|sig| ct_eq(sig, &expected)) {
        Ok(ts)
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

    /// Return the current billing account state for `tenant_id`, if any.
    pub fn get_account(&self, tenant_id: &str) -> Option<TenantBillingAccount> {
        let guard = self.inner.lock().expect("billing ledger lock");
        guard.accounts.get(tenant_id).cloned()
    }

    /// Resolve a `tenant_id` from a `stripe_customer_id`, if recorded.
    pub fn tenant_for_customer(&self, stripe_customer_id: &str) -> Option<String> {
        let guard = self.inner.lock().expect("billing ledger lock");
        guard.customer_to_tenant.get(stripe_customer_id).cloned()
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
        let mut guard = self.inner.lock().expect("billing ledger lock");
        guard
            .customer_to_tenant
            .insert(account.stripe_customer_id.clone(), account.tenant_id.clone());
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
        let mut guard = self.inner.lock().expect("billing ledger lock");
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
        let guard = self.inner.lock().expect("billing ledger lock");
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
        })
    }

    /// Return up to `limit` unsent meter events (`stripe_usage_record_id.is_none()`).
    pub fn unsent_meter_events(&self, limit: usize) -> Vec<LedgerMeterEvent> {
        let guard = self.inner.lock().expect("billing ledger lock");
        guard
            .events
            .iter()
            .filter(|e| e.stripe_usage_record_id.is_none())
            .take(limit)
            .cloned()
            .collect()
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
        let mut guard = self.inner.lock().expect("billing ledger lock");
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
    pub fn meter_event_count_for_tenant(&self, tenant_id: &str) -> u64 {
        let guard = self.inner.lock().expect("billing ledger lock");
        guard
            .events
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .map(|e| e.units)
            .sum()
    }

    /// List all known tenant billing accounts.
    pub fn list_accounts(&self) -> Vec<TenantBillingAccount> {
        let guard = self.inner.lock().expect("billing ledger lock");
        guard.accounts.values().cloned().collect()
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
        match event.event_type.as_str() {
            "invoice.paid" | "invoice.payment_failed" | "invoice.voided" => {
                let unified = StripeBillingWebhookEvent {
                    id: event.id.clone(),
                    event_type: event.event_type.clone(),
                    kind: StripeWebhookKind::Invoice(event.data.clone()),
                };
                match self.apply_billing_webhook(&unified, config)? {
                    WebhookApplyOutcome::Invoice(inv) => Ok(Some(inv)),
                    WebhookApplyOutcome::Replayed { invoice, .. } => Ok(invoice),
                    WebhookApplyOutcome::Account(_) => Ok(None),
                }
            }
            "checkout.session.completed"
            | "customer.subscription.created"
            | "customer.subscription.updated"
            | "customer.subscription.deleted"
            | "customer.subscription.paused"
            | "customer.subscription.resumed" => {
                let mut guard = self.inner.lock().expect("billing ledger lock");
                if guard.processed_webhooks.contains(&event.id) {
                    return Ok(None);
                }
                let resolved_tenant = if !event.data.tenant_id.trim().is_empty() {
                    event.data.tenant_id.clone()
                } else {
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
                guard
                    .customer_to_tenant
                    .insert(account.stripe_customer_id.clone(), account.tenant_id.clone());
                guard.accounts.insert(account.tenant_id.clone(), account);
                Ok(None)
            }
            other => anyhow::bail!("unsupported stripe webhook event type {other}"),
        }
    }

    /// Apply any verified Stripe billing webhook (`invoice.*`, `checkout.session.completed`,
    /// `customer.subscription.{created,updated,deleted}`) idempotently.
    pub fn apply_billing_webhook(
        &self,
        event: &StripeBillingWebhookEvent,
        config: &StripeBillingConfig,
    ) -> anyhow::Result<WebhookApplyOutcome> {
        {
            let guard = self.inner.lock().expect("billing ledger lock");
            if guard.processed_webhooks.contains(&event.id) {
                let invoice = match &event.kind {
                    StripeWebhookKind::Invoice(d) => guard.invoices.get(&d.stripe_invoice_id).cloned(),
                    _ => None,
                };
                let account = event
                    .tenant_id()
                    .and_then(|tid| guard.accounts.get(tid).cloned())
                    .or_else(|| {
                        guard
                            .customer_to_tenant
                            .get(event.stripe_customer_id())
                            .and_then(|tid| guard.accounts.get(tid).cloned())
                    });
                return Ok(WebhookApplyOutcome::Replayed { invoice, account });
            }
        }

        match &event.kind {
            StripeWebhookKind::Invoice(data) => {
                let mut invoice = self.build_invoice(
                    &data.tenant_id,
                    &data.stripe_customer_id,
                    &data.stripe_invoice_id,
                    config,
                )?;
                match event.event_type.as_str() {
                    "invoice.paid" => {
                        if data.amount_paid_minor != invoice.total_minor {
                            anyhow::bail!(
                                "stripe paid amount {} does not match ledger total {}",
                                data.amount_paid_minor,
                                invoice.total_minor
                            );
                        }
                        invoice.status = "paid".to_string();
                        invoice.stripe_payment_intent_id = data.stripe_payment_intent_id.clone();
                        invoice.settled_at = data.paid_at;
                    }
                    "invoice.payment_failed" => {
                        invoice.status = "past_due".to_string();
                    }
                    "invoice.voided" => {
                        invoice.status = "void".to_string();
                    }
                    other => anyhow::bail!("unsupported stripe webhook event type {other}"),
                }
                let mut guard = self.inner.lock().expect("billing ledger lock");
                if !guard.processed_webhooks.insert(event.id.clone()) {
                    return Ok(WebhookApplyOutcome::Replayed {
                        invoice: guard.invoices.get(&invoice.stripe_invoice_id).cloned(),
                        account: None,
                    });
                }
                guard
                    .invoices
                    .insert(invoice.stripe_invoice_id.clone(), invoice.clone());
                Ok(WebhookApplyOutcome::Invoice(invoice))
            }
            StripeWebhookKind::CheckoutSessionCompleted(data) => {
                if !valid_id(&data.tenant_id) {
                    anyhow::bail!("checkout webhook tenant_id is out of range");
                }
                let mut guard = self.inner.lock().expect("billing ledger lock");
                if guard.processed_webhooks.contains(&event.id) {
                    let account = guard.accounts.get(&data.tenant_id).cloned();
                    return Ok(WebhookApplyOutcome::Replayed {
                        invoice: None,
                        account,
                    });
                }
                let existing = guard.accounts.get(&data.tenant_id).cloned();
                let plan_tier = data
                    .plan_tier
                    .clone()
                    .or_else(|| existing.as_ref().map(|a| a.plan_tier.clone()))
                    .unwrap_or_else(|| "starter".to_string());
                if !is_valid_plan_tier(&plan_tier) {
                    anyhow::bail!("invalid plan_tier '{plan_tier}' in checkout webhook");
                }
                let status = data
                    .status
                    .clone()
                    .unwrap_or_else(|| "active".to_string());
                if !is_valid_subscription_status(&status) {
                    anyhow::bail!("invalid subscription status '{status}' in checkout webhook");
                }
                let account = TenantBillingAccount {
                    tenant_id: data.tenant_id.clone(),
                    stripe_customer_id: data.stripe_customer_id.clone(),
                    stripe_subscription_id: data
                        .stripe_subscription_id
                        .clone()
                        .or_else(|| existing.and_then(|a| a.stripe_subscription_id)),
                    plan_tier,
                    status,
                    updated_at: Utc::now(),
                };
                guard.processed_webhooks.insert(event.id.clone());
                guard
                    .customer_to_tenant
                    .insert(account.stripe_customer_id.clone(), account.tenant_id.clone());
                guard
                    .accounts
                    .insert(account.tenant_id.clone(), account.clone());
                Ok(WebhookApplyOutcome::Account(account))
            }
            StripeWebhookKind::SubscriptionChanged(data)
            | StripeWebhookKind::SubscriptionDeleted(data) => {
                let is_deleted = matches!(event.kind, StripeWebhookKind::SubscriptionDeleted(_));
                let mut guard = self.inner.lock().expect("billing ledger lock");
                let tenant_id = data
                    .tenant_id
                    .clone()
                    .or_else(|| guard.customer_to_tenant.get(&data.stripe_customer_id).cloned())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "cannot resolve tenant_id for stripe_customer_id '{}'",
                            data.stripe_customer_id
                        )
                    })?;
                if !valid_id(&tenant_id) {
                    anyhow::bail!("subscription webhook tenant_id is out of range");
                }
                if guard.processed_webhooks.contains(&event.id) {
                    let account = guard.accounts.get(&tenant_id).cloned();
                    return Ok(WebhookApplyOutcome::Replayed {
                        invoice: None,
                        account,
                    });
                }
                let existing = guard.accounts.get(&tenant_id).cloned();
                let plan_tier = data
                    .plan_tier
                    .clone()
                    .or_else(|| existing.as_ref().map(|a| a.plan_tier.clone()))
                    .unwrap_or_else(|| "starter".to_string());
                if !is_valid_plan_tier(&plan_tier) {
                    anyhow::bail!("invalid plan_tier '{plan_tier}' in subscription webhook");
                }
                let status = if is_deleted {
                    "canceled".to_string()
                } else {
                    data.status.clone()
                };
                if !is_valid_subscription_status(&status) {
                    anyhow::bail!("invalid subscription status '{status}' in subscription webhook");
                }
                let account = TenantBillingAccount {
                    tenant_id: tenant_id.clone(),
                    stripe_customer_id: data.stripe_customer_id.clone(),
                    stripe_subscription_id: Some(data.stripe_subscription_id.clone()),
                    plan_tier,
                    status,
                    updated_at: Utc::now(),
                };
                guard.processed_webhooks.insert(event.id.clone());
                guard
                    .customer_to_tenant
                    .insert(account.stripe_customer_id.clone(), account.tenant_id.clone());
                guard
                    .accounts
                    .insert(account.tenant_id.clone(), account.clone());
                Ok(WebhookApplyOutcome::Account(account))
            }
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
    ) -> ReconcileReport {
        let guard = self.inner.lock().expect("billing ledger lock");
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

        let mut db_counts: BTreeMap<(String, String, String, Option<String>), usize> = BTreeMap::new();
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
        ReconcileReport {
            schema: RECONCILE_SCHEMA.into(),
            ok,
            meter_count: meter_events.len(),
            db_count: filtered_obs.len(),
            missing_in_db,
            missing_in_meter,
            by_seat,
        }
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
        assert!(verify_stripe_webhook_signature(&sig, b"tampered", "whsec_test", ts + 10, 300).is_err());
        // Outside replay tolerance rejected.
        assert!(verify_stripe_webhook_signature(&sig, payload, "whsec_test", ts + 600, 300).is_err());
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
        assert_eq!(ledger.record_event(ev1.clone()).unwrap(), MeterOutcome::Appended);
        assert_eq!(ledger.record_event(ev1.clone()).unwrap(), MeterOutcome::Replay);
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
        let report = ledger.reconcile_with_observations("acme", &obs, None, None);
        assert!(report.ok);
        assert_eq!(report.meter_count, 1);
        assert_eq!(report.db_count, 1);
    }

    #[test]
    fn checkout_config_validates_redirect_origins_and_redacts_secret() {
        let checkout_cfg = StripeCheckoutConfig {
            api_base_url: DEFAULT_STRIPE_API_BASE_URL.into(),
            secret_key: "sk_test_super_secret_value".into(),
            allowed_redirect_origins: vec![
                "https://app.arkhe.cloud".into(),
                "http://localhost:3000/".into(),
            ],
            starter_price_id: "price_starter_1".into(),
            pro_price_id: "price_pro_1".into(),
            enterprise_price_id: "price_ent_1".into(),
        };
        checkout_cfg.validate().unwrap();
        let debug_str = format!("{checkout_cfg:?}");
        assert!(!debug_str.contains("sk_test_super_secret_value"));
        assert!(debug_str.contains("[REDACTED]"));

        assert!(checkout_cfg
            .validate_redirect_url("https://app.arkhe.cloud/billing/success?session=1")
            .is_ok());
        assert!(checkout_cfg
            .validate_redirect_url("http://localhost:3000/return")
            .is_ok());

        // Open-redirect attempts must be rejected.
        assert!(checkout_cfg
            .validate_redirect_url("https://evil.example/phish")
            .is_err());
        assert!(checkout_cfg
            .validate_redirect_url("https://app.arkhe.cloud.evil.com/phish")
            .is_err());
        assert!(checkout_cfg
            .validate_redirect_url("https://app.arkhe.cloud@evil.com/phish")
            .is_err());
        assert!(checkout_cfg
            .validate_redirect_url("javascript:alert(1)")
            .is_err());

        // Empty allowlist fails closed.
        let empty = StripeCheckoutConfig {
            allowed_redirect_origins: vec![],
            ..checkout_cfg.clone()
        };
        assert!(empty
            .validate_redirect_url("https://app.arkhe.cloud/ok")
            .is_err());

        let catalog = default_plan_catalog(Some(&checkout_cfg));
        assert_eq!(catalog.schema, BILLING_PLANS_SCHEMA);
        assert_eq!(catalog.plans.len(), 3);
        assert_eq!(catalog.plans[0].tier, "starter");
        assert_eq!(catalog.plans[1].tier, "pro");
        assert_eq!(catalog.plans[2].tier, "enterprise");
        assert_eq!(
            catalog.plans[1].stripe_price_id.as_deref(),
            Some("price_pro_1")
        );
    }

    #[test]
    fn checkout_and_subscription_webhooks_transition_state_idempotently() {
        let ledger = BillingLedger::new();
        let cfg = cfg();

        // 1. checkout.session.completed (Stripe data.object format)
        let checkout_raw = serde_json::json!({
            "id": "evt_cs_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": "cus_acme_99",
                    "subscription": "sub_acme_99",
                    "status": "complete",
                    "metadata": {
                        "tenant_id": "acme",
                        "plan_tier": "pro"
                    }
                }
            }
        });
        let ev1 = StripeBillingWebhookEvent::parse(&checkout_raw).unwrap();
        match ledger.apply_billing_webhook(&ev1, &cfg).unwrap() {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.tenant_id, "acme");
                assert_eq!(acc.stripe_customer_id, "cus_acme_99");
                assert_eq!(acc.stripe_subscription_id.as_deref(), Some("sub_acme_99"));
                assert_eq!(acc.plan_tier, "pro");
                assert_eq!(acc.status, "active");
            }
            other => panic!("expected Account outcome, got {other:?}"),
        }

        // Replaying evt_cs_1 is a safe no-op.
        assert!(matches!(
            ledger.apply_billing_webhook(&ev1, &cfg).unwrap(),
            WebhookApplyOutcome::Replayed { .. }
        ));

        // 2. customer.subscription.updated (resolves tenant from stripe_customer_id)
        let sub_upd_raw = serde_json::json!({
            "id": "evt_sub_upd_1",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_acme_99",
                    "customer": "cus_acme_99",
                    "status": "past_due",
                    "metadata": {
                        "plan_tier": "enterprise"
                    }
                }
            }
        });
        let ev2 = StripeBillingWebhookEvent::parse(&sub_upd_raw).unwrap();
        match ledger.apply_billing_webhook(&ev2, &cfg).unwrap() {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.tenant_id, "acme");
                assert_eq!(acc.plan_tier, "enterprise");
                assert_eq!(acc.status, "past_due");
            }
            other => panic!("expected Account outcome, got {other:?}"),
        }

        // 3. customer.subscription.deleted sets status = canceled.
        let sub_del_raw = serde_json::json!({
            "id": "evt_sub_del_1",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_acme_99",
                    "customer": "cus_acme_99",
                    "status": "canceled"
                }
            }
        });
        let ev3 = StripeBillingWebhookEvent::parse(&sub_del_raw).unwrap();
        match ledger.apply_billing_webhook(&ev3, &cfg).unwrap() {
            WebhookApplyOutcome::Account(acc) => {
                assert_eq!(acc.tenant_id, "acme");
                assert_eq!(acc.status, "canceled");
                assert_eq!(acc.plan_tier, "enterprise");
            }
            other => panic!("expected Account outcome, got {other:?}"),
        }
        assert_eq!(ledger.get_account("acme").unwrap().status, "canceled");
        assert!(ledger.get_account("other-tenant").is_none());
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
        let acc = ledger.get_account("acme").unwrap();
        assert_eq!(acc.stripe_customer_id, "cus_acme_1");
        assert_eq!(acc.stripe_subscription_id.as_deref(), Some("sub_acme_1"));
        assert_eq!(acc.plan_tier, "pro");
        assert_eq!(acc.status, "active");

        // Replay of checkout event with mutated tier is a no-op because event id was already processed.
        let mut replay = checkout.clone();
        replay.data.plan_tier = Some("starter".into());
        assert!(ledger.apply_webhook(&replay, &cfg()).unwrap().is_none());
        assert_eq!(ledger.get_account("acme").unwrap().plan_tier, "pro");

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
        let acc = ledger.get_account("acme").unwrap();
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
        assert_eq!(ledger.get_account("acme").unwrap().status, "canceled");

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
        assert_eq!(ledger.unsent_meter_events(10).len(), 1);
        assert!(ledger
            .mark_meter_event_synced("acme", "idem-sync-1", "mbur_123")
            .unwrap());
        assert_eq!(ledger.unsent_meter_events(10).len(), 0);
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
        assert_eq!(ledger.record_event(acme_ev.clone()).unwrap(), MeterOutcome::Appended);
        assert_eq!(ledger.record_event(beta_ev.clone()).unwrap(), MeterOutcome::Appended);

        // Exact replay per tenant returns Replay without inflating event counts.
        assert_eq!(ledger.record_event(acme_ev.clone()).unwrap(), MeterOutcome::Replay);
        assert_eq!(ledger.record_event(beta_ev.clone()).unwrap(), MeterOutcome::Replay);

        // Conflict on receipt_id or seat within a tenant is rejected.
        let seat_conflict = ledger.record_event(LedgerMeterEvent {
            seat: "acme-staging".into(),
            ..acme_ev.clone()
        });
        assert!(seat_conflict.unwrap_err().to_string().contains("another receipt"));

        let receipt_conflict = ledger.record_event(LedgerMeterEvent {
            receipt_id: "cc".repeat(32),
            ..beta_ev.clone()
        });
        assert!(receipt_conflict.unwrap_err().to_string().contains("another receipt"));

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
        let beta_report = ledger.reconcile_with_observations("beta", &beta_obs, None, None);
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
}
