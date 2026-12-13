//! Stripe API client abstraction for Checkout Sessions, Billing Portal Sessions,
//! and Billing Meter Events (`POST /v1/billing/meter_events`).
//!
//! Card details are NEVER accepted, processed, or stored by Arkhe; all payment
//! instrument collection happens on Stripe-hosted Checkout and Billing Portal pages.

use arkhe_platform::StripeUsagePayload;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Request parameters for creating a Stripe Checkout Session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateCheckoutRequest {
    pub tenant_id: String,
    pub plan_tier: String,
    pub stripe_price_id: String,
    pub success_url: String,
    pub cancel_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customer_email: Option<String>,
    pub idempotency_key: String,
}

/// Request parameters for creating a Stripe Billing Portal Session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreatePortalRequest {
    pub tenant_id: String,
    pub stripe_customer_id: String,
    pub return_url: String,
    pub idempotency_key: String,
}

/// Response returned by Stripe for Checkout and Billing Portal session creation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeSessionResponse {
    pub id: String,
    pub url: String,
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

/// Trait abstracting Stripe HTTP API calls for production and deterministic tests.
pub trait StripeClient: Send + Sync {
    fn create_checkout_session<'a>(
        &'a self,
        req: &'a CreateCheckoutRequest,
    ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>>;

    fn create_portal_session<'a>(
        &'a self,
        req: &'a CreatePortalRequest,
    ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>>;

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> BoxFuture<'a, Result<String, StripeApiError>>;
}

/// Production HTTP client talking to Stripe REST API over TLS (`rustls`).
#[derive(Debug, Clone)]
pub struct HttpStripeClient {
    http: reqwest::Client,
    api_base: String,
    secret_key: String,
    stripe_account_id: Option<String>,
}

impl HttpStripeClient {
    pub fn new(
        secret_key: String,
        stripe_account_id: Option<String>,
        api_base: Option<String>,
    ) -> anyhow::Result<Self> {
        if secret_key.trim().is_empty() {
            anyhow::bail!("ARKHE_STRIPE_SECRET_KEY must be non-empty");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let base = api_base
            .unwrap_or_else(|| "https://api.stripe.com".to_string())
            .trim_end_matches('/')
            .to_string();
        Ok(Self {
            http,
            api_base: base,
            secret_key,
            stripe_account_id: stripe_account_id.filter(|s| !s.trim().is_empty()),
        })
    }

    async fn post_form(
        &self,
        path: &str,
        params: &[(String, String)],
        idempotency_key: &str,
    ) -> Result<serde_json::Value, StripeApiError> {
        let url = format!("{}{}", self.api_base, path);
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        let mut req = self
            .http
            .post(&url)
            .bearer_auth(&self.secret_key)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Idempotency-Key", idempotency_key)
            .body(body);
        if let Some(acct) = &self.stripe_account_id {
            req = req.header("Stripe-Account", acct);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StripeApiError::transient(None, e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| StripeApiError::transient(Some(status), e.to_string()))?;
        if (200..300).contains(&status) {
            serde_json::from_str::<serde_json::Value>(&text)
                .map_err(|e| StripeApiError::permanent(Some(status), format!("invalid json: {e}")))
        } else if status == 429 || status >= 500 {
            Err(StripeApiError::transient(Some(status), text))
        } else {
            Err(StripeApiError::permanent(Some(status), text))
        }
    }
}

impl StripeClient for HttpStripeClient {
    fn create_checkout_session<'a>(
        &'a self,
        req: &'a CreateCheckoutRequest,
    ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>> {
        Box::pin(async move {
            let mut params = vec![
                ("mode".to_string(), "subscription".to_string()),
                ("client_reference_id".to_string(), req.tenant_id.clone()),
                (
                    "line_items[0][price]".to_string(),
                    req.stripe_price_id.clone(),
                ),
                ("line_items[0][quantity]".to_string(), "1".to_string()),
                ("success_url".to_string(), req.success_url.clone()),
                ("cancel_url".to_string(), req.cancel_url.clone()),
                ("metadata[tenant_id]".to_string(), req.tenant_id.clone()),
                ("metadata[plan_tier]".to_string(), req.plan_tier.clone()),
                (
                    "subscription_data[metadata][tenant_id]".to_string(),
                    req.tenant_id.clone(),
                ),
                (
                    "subscription_data[metadata][plan_tier]".to_string(),
                    req.plan_tier.clone(),
                ),
            ];
            if let Some(cid) = &req.stripe_customer_id {
                params.push(("customer".to_string(), cid.clone()));
            } else if let Some(email) = &req.customer_email {
                params.push(("customer_email".to_string(), email.clone()));
            }
            let json = self
                .post_form("/v1/checkout/sessions", &params, &req.idempotency_key)
                .await?;
            let id = json
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    StripeApiError::permanent(Some(200), "stripe checkout response missing id")
                })?
                .to_string();
            let url = json
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    StripeApiError::permanent(Some(200), "stripe checkout response missing url")
                })?
                .to_string();
            Ok(StripeSessionResponse { id, url })
        })
    }

    fn create_portal_session<'a>(
        &'a self,
        req: &'a CreatePortalRequest,
    ) -> BoxFuture<'a, Result<StripeSessionResponse, StripeApiError>> {
        Box::pin(async move {
            let params = vec![
                ("customer".to_string(), req.stripe_customer_id.clone()),
                ("return_url".to_string(), req.return_url.clone()),
            ];
            let json = self
                .post_form("/v1/billing_portal/sessions", &params, &req.idempotency_key)
                .await?;
            let id = json
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    StripeApiError::permanent(Some(200), "stripe portal response missing id")
                })?
                .to_string();
            let url = json
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    StripeApiError::permanent(Some(200), "stripe portal response missing url")
                })?
                .to_string();
            Ok(StripeSessionResponse { id, url })
        })
    }

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> BoxFuture<'a, Result<String, StripeApiError>> {
        Box::pin(async move {
            let params = vec![
                ("event_name".to_string(), payload.event_name.clone()),
                ("identifier".to_string(), payload.identifier.clone()),
                ("timestamp".to_string(), payload.timestamp.to_string()),
                (
                    "payload[stripe_customer_id]".to_string(),
                    payload.payload.stripe_customer_id.clone(),
                ),
                ("payload[value]".to_string(), payload.payload.value.clone()),
            ];
            let json = self
                .post_form("/v1/billing/meter_events", &params, &payload.identifier)
                .await?;
            let record_id = json
                .get("identifier")
                .or_else(|| json.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or(&payload.identifier)
                .to_string();
            Ok(record_id)
        })
    }
}
