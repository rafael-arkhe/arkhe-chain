//! Porta hexagonal, DTOs e tipos de erro da integração com a API REST do Stripe.

use arkhe_platform::StripeUsagePayload;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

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
