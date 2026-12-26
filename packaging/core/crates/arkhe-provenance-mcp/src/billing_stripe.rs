//! Porta hexagonal, adaptador HTTP (`HttpStripeClient`), cache de resumos
//! (`StripeSummaryCache`), DTOs e tipos de erro da integração com a API REST do Stripe.

use arkhe_platform::{StripeCheckoutConfig, StripeUsagePayload};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
        client: &dyn StripeApiClient,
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

/// Limite máximo de corpo de resposta HTTP aceito da API do Stripe (2 MiB).
pub const MAX_STRIPE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const STRIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STRIPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

fn is_forbidden_stripe_ipv4(v4: std::net::Ipv4Addr) -> bool {
    if v4.is_loopback() {
        return false;
    }
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmarking = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_reserved = octets[0] >= 240;
    v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_benchmarking
        || is_reserved
}

fn is_forbidden_stripe_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
    ) {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_forbidden_stripe_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6.is_loopback() {
                return false;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_stripe_ipv4(mapped);
            }
            let segs = v6.segments();
            let is_v4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compatible && (segs[6] != 0 || segs[7] > 1) {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_forbidden_stripe_ipv4(v4);
            }
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            v6.is_unspecified() || v6.is_multicast() || is_link_local || is_unique_local
        }
        Err(_) => false,
    }
}

enum BoundedBodyError {
    TooLarge(u64),
    Transport(reqwest::Error),
}

async fn read_response_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(BoundedBodyError::TooLarge(len));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(BoundedBodyError::Transport)? {
        let next_len = body.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            return Err(BoundedBodyError::TooLarge(next_len as u64));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
/// Live Stripe REST API client over HTTPS (rustls). Never logs secret keys or card data.
pub struct HttpStripeClient {
    http: reqwest::Client,
    read_timeout: Duration,
    api_base_url: String,
    secret_key: String,
}

impl HttpStripeClient {
    /// Valida `api_base_url` contra SSRF antes de instanciar o cliente HTTP.
    pub fn validate_api_base_url(raw: &str) -> anyhow::Result<reqwest::Url> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("stripe api_base_url deve ser não-vazia");
        }
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|err| anyhow::anyhow!("stripe api_base_url inválida: {err}"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            anyhow::bail!("stripe api_base_url não pode conter credenciais userinfo");
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            anyhow::bail!("stripe api_base_url não pode conter query string ou fragmento");
        }
        let scheme = parsed.scheme();
        if scheme != "https" && scheme != "http" {
            anyhow::bail!("stripe api_base_url deve usar esquema https ou http (loopback)");
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("stripe api_base_url deve incluir um host válido"))?;
        if is_forbidden_stripe_host(host) {
            anyhow::bail!("stripe api_base_url bloqueada por proteção anti-SSRF (host proibido)");
        }
        if scheme == "http" && !is_loopback_host(host) {
            anyhow::bail!("stripe api_base_url com http em texto claro só é permitida em loopback");
        }
        Ok(parsed)
    }

    pub fn from_config(cfg: &StripeCheckoutConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        let parsed = Self::validate_api_base_url(&cfg.api_base_url)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(STRIPE_CONNECT_TIMEOUT)
            .timeout(STRIPE_REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            http,
            read_timeout: Duration::from_secs(5),
            api_base_url: parsed.as_str().trim_end_matches('/').to_string(),
            secret_key: cfg.secret_key.clone(),
        })
    }

    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    async fn get_json(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<serde_json::Value, StripeApiError> {
        let url = format!("{}{}", self.api_base_url, path);
        let req = self
            .http
            .get(&url)
            .timeout(self.read_timeout)
            .bearer_auth(&self.secret_key)
            .query(query);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|err| StripeApiError::transient(None, err.to_string()))?;
        let status = resp.status().as_u16();
        let bytes = read_response_body_bounded(resp, MAX_STRIPE_RESPONSE_BYTES)
            .await
            .map_err(|err| match err {
                BoundedBodyError::TooLarge(len) => StripeApiError::permanent(
                    Some(status),
                    format!(
                        "resposta da API Stripe excedeu o limite de 2 MiB ({len} bytes > {MAX_STRIPE_RESPONSE_BYTES})"
                    ),
                ),
                BoundedBodyError::Transport(err) => {
                    StripeApiError::transient(Some(status), err.to_string())
                }
            })?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if (200..300).contains(&status) {
            serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|err| {
                StripeApiError::permanent(Some(status), format!("invalid json: {err}"))
            })
        } else if status == 429 || status >= 500 {
            Err(StripeApiError::transient(Some(status), text))
        } else {
            Err(StripeApiError::permanent(Some(status), text))
        }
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
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| anyhow::anyhow!("stripe create_customer request failed: {err}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_customer returned HTTP {status}");
            }
            let bytes = read_response_body_bounded(resp, MAX_STRIPE_RESPONSE_BYTES)
                .await
                .map_err(|err| match err {
                    BoundedBodyError::TooLarge(len) => anyhow::anyhow!(
                        "stripe create_customer excedeu o limite de 2 MiB ({len} bytes)"
                    ),
                    BoundedBodyError::Transport(err) => {
                        anyhow::anyhow!("stripe create_customer body read failed: {err}")
                    }
                })?;
            let body: serde_json::Value = serde_json::from_slice(&bytes)?;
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
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| {
                anyhow::anyhow!("stripe create_checkout_session request failed: {err}")
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_checkout_session returned HTTP {status}");
            }
            let bytes = read_response_body_bounded(resp, MAX_STRIPE_RESPONSE_BYTES)
                .await
                .map_err(|err| match err {
                    BoundedBodyError::TooLarge(len) => anyhow::anyhow!(
                        "stripe create_checkout_session excedeu o limite de 2 MiB ({len} bytes)"
                    ),
                    BoundedBodyError::Transport(err) => {
                        anyhow::anyhow!("stripe create_checkout_session body read failed: {err}")
                    }
                })?;
            let body: serde_json::Value = serde_json::from_slice(&bytes)?;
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
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| anyhow::anyhow!("stripe create_portal_session request failed: {err}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                anyhow::bail!("stripe create_portal_session returned HTTP {status}");
            }
            let bytes = read_response_body_bounded(resp, MAX_STRIPE_RESPONSE_BYTES)
                .await
                .map_err(|err| match err {
                    BoundedBodyError::TooLarge(len) => anyhow::anyhow!(
                        "stripe create_portal_session excedeu o limite de 2 MiB ({len} bytes)"
                    ),
                    BoundedBodyError::Transport(err) => {
                        anyhow::anyhow!("stripe create_portal_session body read failed: {err}")
                    }
                })?;
            let body: serde_json::Value = serde_json::from_slice(&bytes)?;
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

    fn send_meter_event<'a>(
        &'a self,
        payload: &'a StripeUsagePayload,
    ) -> Pin<Box<dyn Future<Output = Result<String, StripeApiError>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/v1/billing/meter_events", self.api_base_url);
            let form = [
                ("event_name", payload.event_name.as_str()),
                ("identifier", payload.identifier.as_str()),
                ("timestamp", &payload.timestamp.to_string()),
                (
                    "payload[stripe_customer_id]",
                    payload.payload.stripe_customer_id.as_str(),
                ),
                ("payload[value]", payload.payload.value.as_str()),
            ];
            let req = self
                .http
                .post(&url)
                .bearer_auth(&self.secret_key)
                .header("Idempotency-Key", &payload.identifier)
                .form(&form);
            let resp = arkhe_telemetry::apply_w3c_trace_headers(
                req,
                |_, _| false,
                |req, name, value| req.header(name, value),
            )
            .send()
            .await
            .map_err(|err| StripeApiError::transient(None, err.to_string()))?;
            let status = resp.status().as_u16();
            let bytes = read_response_body_bounded(resp, MAX_STRIPE_RESPONSE_BYTES)
                .await
                .map_err(|err| match err {
                    BoundedBodyError::TooLarge(len) => StripeApiError::permanent(
                        Some(status),
                        format!(
                            "resposta de meter_events excedeu o limite de 2 MiB ({len} bytes > {MAX_STRIPE_RESPONSE_BYTES})"
                        ),
                    ),
                    BoundedBodyError::Transport(err) => {
                        StripeApiError::transient(Some(status), err.to_string())
                    }
                })?;
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if (200..300).contains(&status) {
                let json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|err| {
                    StripeApiError::permanent(Some(status), format!("invalid json: {err}"))
                })?;
                let record_id = json
                    .get("identifier")
                    .or_else(|| json.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&payload.identifier)
                    .to_string();
                Ok(record_id)
            } else if status == 429 || status >= 500 {
                Err(StripeApiError::transient(Some(status), text))
            } else {
                Err(StripeApiError::permanent(Some(status), text))
            }
        })
    }

    fn get_meter_event_summaries<'a>(
        &'a self,
        req: &'a MeterEventSummaryRequest,
    ) -> Pin<Box<dyn Future<Output = Result<MeterEventSummaryResponse, StripeApiError>> + Send + 'a>>
    {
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
                let start_time = item
                    .get("start_time")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(req.start_time);
                let end_time = item
                    .get("end_time")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(req.end_time);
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
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StripeInvoiceRecord>, StripeApiError>> + Send + 'a>>
    {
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
