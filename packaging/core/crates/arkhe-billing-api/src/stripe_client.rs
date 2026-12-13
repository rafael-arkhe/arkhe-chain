//! Stripe API client abstraction for Checkout Sessions, Billing Portal Sessions,
//! and Billing Meter Events (`POST /v1/billing/meter_events`).
//!
//! Card details are NEVER accepted, processed, or stored by Arkhe; all payment
//! instrument collection happens on Stripe-hosted Checkout and Billing Portal pages.

use arkhe_platform::StripeUsagePayload;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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

#[derive(Debug, Clone)]
struct SummaryCacheEntry {
    summary: MeterEventSummaryResponse,
    inserted_at: Instant,
}

/// Bounded per-tenant TTL cache for Stripe Meter Event Summaries with
/// stale-while-revalidate fallback on transient or permanent Stripe read failures.
#[derive(Debug)]
pub struct StripeSummaryCache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<String, SummaryCacheEntry>>,
}

impl Default for StripeSummaryCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(60), 1024)
    }
}

impl StripeSummaryCache {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn cache_key(tenant_id: &str, req: &MeterEventSummaryRequest) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            tenant_id,
            req.meter_id,
            req.stripe_customer_id,
            req.start_time,
            req.end_time,
            req.value_grouping_window.as_deref().unwrap_or("")
        )
    }

    /// Query Stripe meter summaries using bounded TTL cache and stale-while-revalidate fallback.
    pub async fn get_or_fetch(
        &self,
        client: &dyn StripeClient,
        tenant_id: &str,
        req: &MeterEventSummaryRequest,
        force_refresh: bool,
    ) -> CachedSummaryResult {
        let key = Self::cache_key(tenant_id, req);
        let cached = {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };

        if !force_refresh {
            if let Some(entry) = &cached {
                if entry.inserted_at.elapsed() < self.ttl {
                    return CachedSummaryResult {
                        last_reconciled_at: Some(entry.summary.fetched_at),
                        summary: Some(entry.summary.clone()),
                        stale: false,
                        error: None,
                    };
                }
            }
        }

        match client.get_meter_event_summaries(req).await {
            Ok(fresh) => {
                let fetched_at = fresh.fetched_at;
                let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= self.max_entries && !guard.contains_key(&key) {
                    if let Some(oldest_key) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.inserted_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&oldest_key);
                    }
                }
                guard.insert(
                    key,
                    SummaryCacheEntry {
                        summary: fresh.clone(),
                        inserted_at: Instant::now(),
                    },
                );
                CachedSummaryResult {
                    summary: Some(fresh),
                    stale: false,
                    last_reconciled_at: Some(fetched_at),
                    error: None,
                }
            }
            Err(err) => {
                if let Some(entry) = cached {
                    CachedSummaryResult {
                        last_reconciled_at: Some(entry.summary.fetched_at),
                        summary: Some(entry.summary),
                        stale: true,
                        error: Some(err.to_string()),
                    }
                } else {
                    CachedSummaryResult {
                        summary: None,
                        stale: true,
                        last_reconciled_at: None,
                        error: Some(err.to_string()),
                    }
                }
            }
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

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

    fn get_meter_event_summaries<'a>(
        &'a self,
        _req: &'a MeterEventSummaryRequest,
    ) -> BoxFuture<'a, Result<MeterEventSummaryResponse, StripeApiError>> {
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
    ) -> BoxFuture<'a, Result<Vec<StripeInvoiceRecord>, StripeApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Production HTTP client talking to Stripe REST API over TLS (`rustls`).
#[derive(Debug, Clone)]
pub struct HttpStripeClient {
    http: reqwest::Client,
    read_timeout: Duration,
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
            read_timeout: Duration::from_secs(5),
            api_base: base,
            secret_key,
            stripe_account_id: stripe_account_id.filter(|s| !s.trim().is_empty()),
        })
    }

    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    async fn get_json(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<serde_json::Value, StripeApiError> {
        let mut url = format!("{}{}", self.api_base, path);
        if !query.is_empty() {
            let qs = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(query.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .finish();
            url.push('?');
            url.push_str(&qs);
        }
        let mut req = self
            .http
            .get(&url)
            .timeout(self.read_timeout)
            .bearer_auth(&self.secret_key);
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
                ("line_items[0][price]".to_string(), req.stripe_price_id.clone()),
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
                .ok_or_else(|| StripeApiError::permanent(Some(200), "stripe checkout response missing id"))?
                .to_string();
            let url = json
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| StripeApiError::permanent(Some(200), "stripe checkout response missing url"))?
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
                .ok_or_else(|| StripeApiError::permanent(Some(200), "stripe portal response missing id"))?
                .to_string();
            let url = json
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| StripeApiError::permanent(Some(200), "stripe portal response missing url"))?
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
                (
                    "payload[value]".to_string(),
                    payload.payload.value.clone(),
                ),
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

    fn get_meter_event_summaries<'a>(
        &'a self,
        req: &'a MeterEventSummaryRequest,
    ) -> BoxFuture<'a, Result<MeterEventSummaryResponse, StripeApiError>> {
        Box::pin(async move {
            let mut query = vec![
                ("customer".to_string(), req.stripe_customer_id.clone()),
                ("start_time".to_string(), req.start_time.to_string()),
                ("end_time".to_string(), req.end_time.to_string()),
            ];
            if let Some(window) = &req.value_grouping_window {
                query.push(("value_grouping_window".to_string(), window.clone()));
            }
            let path = format!("/v1/billing/meters/{}/event_summaries", req.meter_id);
            let json = self.get_json(&path, &query).await?;
            let data = json
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut buckets = Vec::with_capacity(data.len());
            let mut total_units = 0u64;
            for item in data {
                let start_time = item.get("start_time").and_then(|v| v.as_i64()).unwrap_or(req.start_time);
                let end_time = item.get("end_time").and_then(|v| v.as_i64()).unwrap_or(req.end_time);
                let aggregated_value = item
                    .get("aggregated_value")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_f64().map(|f| f.max(0.0).round() as u64))
                            .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                    })
                    .unwrap_or(0);
                total_units = total_units.saturating_add(aggregated_value);
                buckets.push(MeterEventSummaryBucket {
                    start_time,
                    end_time,
                    aggregated_value,
                });
            }
            Ok(MeterEventSummaryResponse {
                total_units,
                buckets,
                fetched_at: now_unix_secs(),
            })
        })
    }

    fn list_customer_invoices<'a>(
        &'a self,
        stripe_customer_id: &'a str,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<StripeInvoiceRecord>, StripeApiError>> {
        Box::pin(async move {
            let query = vec![
                ("customer".to_string(), stripe_customer_id.to_string()),
                ("limit".to_string(), limit.clamp(1, 100).to_string()),
            ];
            let json = self.get_json("/v1/invoices", &query).await?;
            let data = json
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(data.len());
            for item in data {
                let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                out.push(StripeInvoiceRecord {
                    stripe_invoice_id: id.to_string(),
                    stripe_customer_id: item
                        .get("customer")
                        .and_then(|v| v.as_str())
                        .unwrap_or(stripe_customer_id)
                        .to_string(),
                    status: item
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("open")
                        .to_string(),
                    currency: item
                        .get("currency")
                        .and_then(|v| v.as_str())
                        .unwrap_or("usd")
                        .to_ascii_uppercase(),
                    total_minor: item
                        .get("total")
                        .or_else(|| item.get("amount_paid"))
                        .or_else(|| item.get("amount_due"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0),
                    hosted_invoice_url: item
                        .get("hosted_invoice_url")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    invoice_pdf_url: item
                        .get("invoice_pdf")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    created_at: item.get("created").and_then(|v| v.as_i64()).unwrap_or(0),
                    settled_at: item
                        .get("status_transitions")
                        .and_then(|st| st.get("paid_at"))
                        .and_then(|v| v.as_i64()),
                });
            }
            Ok(out)
        })
    }
}
