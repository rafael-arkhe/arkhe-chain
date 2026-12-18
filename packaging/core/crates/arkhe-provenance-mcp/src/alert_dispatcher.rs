//! Multi-channel quota alert dispatcher supporting SSRF-guarded HTTP webhooks
//! and configured HTTP email provider APIs.

use crate::meter_worker::{AlertDispatcher, DeliveryOutcome, QuotaAlertNotification};
use serde_json::json;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

/// Default per-request HTTP timeout for outbound quota alert delivery.
pub const DEFAULT_ALERT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for outbound email delivery via an HTTP email provider API
/// (e.g., Resend / Postmark / SendGrid-compatible JSON endpoint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailProviderConfig {
    pub api_url: String,
    pub api_key: String,
    pub from_address: String,
}

impl EmailProviderConfig {
    /// Load email provider settings from environment variables.
    /// Returns `None` if `ARKHE_ALERT_EMAIL_API_URL` is unset or empty.
    pub fn from_env() -> Option<Self> {
        let api_url = std::env::var("ARKHE_ALERT_EMAIL_API_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())?;
        let api_key = std::env::var("ARKHE_ALERT_EMAIL_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        let from_address = std::env::var("ARKHE_ALERT_EMAIL_FROM")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "alerts@arkhe.cloud".to_string());
        Some(Self {
            api_url,
            api_key,
            from_address,
        })
    }
}

/// Returns `true` if `ip` belongs to a private, loopback, link-local/metadata,
/// CGNAT, multicast, broadcast, unspecified, or reserved range that must be
/// blocked to prevent SSRF attacks.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_reserved = octets[0] >= 240;
    let is_this_network = octets[0] == 0;
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
        || is_benchmark
        || is_reserved
        || is_this_network
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

/// Statically validate a tenant webhook URL at configuration time (`PUT /v1/billing/alerts`)
/// and prior to outbound dispatch, rejecting non-HTTP(S) schemes, embedded credentials,
/// localhost/internal domain suffixes, and private/loopback/metadata IP literals.
pub fn validate_webhook_url_static(raw_url: &str) -> Result<reqwest::Url, &'static str> {
    let trimmed = raw_url.trim();
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "valid http(s) URL destination is required for webhook alerts")?;
    if !matches!(parsed.scheme(), "https" | "http") || !parsed.origin().is_tuple() {
        return Err("webhook destination must use https or http with a valid host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("webhook destination must not contain embedded credentials");
    }
    let Some(host_str) = parsed.host_str() else {
        return Err("webhook destination must include a valid host");
    };
    let host_unbracketed = host_str.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(
                "webhook destination must not target private, loopback, or metadata IP addresses",
            );
        }
    } else {
        let lower = host_str.trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty()
            || lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
        {
            return Err("webhook destination must not target localhost or internal hostnames");
        }
    }
    Ok(parsed)
}

/// Resolve the webhook URL host via DNS and verify every resolved IP address is
/// publicly routable (unless `allow_private_ips` is explicitly enabled for local tests).
pub async fn resolve_and_validate_webhook_addrs(
    url: &reqwest::Url,
    allow_private_ips: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "webhook URL missing host".to_string())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "webhook URL missing port".to_string())?;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| format!("webhook DNS resolution failed: {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err("webhook DNS resolution returned no addresses".to_string());
    }
    if !allow_private_ips {
        for addr in &addrs {
            if is_blocked_ip(addr.ip()) {
                return Err(format!(
                    "SSRF guard blocked resolved IP address {}",
                    addr.ip()
                ));
            }
        }
    }
    Ok(addrs)
}

/// Production multi-channel quota alert dispatcher supporting SSRF-guarded HTTP webhooks
/// and configured HTTP email provider delivery.
#[derive(Debug, Clone)]
pub struct MultiChannelAlertDispatcher {
    pub http_timeout: Duration,
    pub email_config: Option<EmailProviderConfig>,
    allow_private_ips: bool,
}

impl Default for MultiChannelAlertDispatcher {
    fn default() -> Self {
        Self::new(DEFAULT_ALERT_HTTP_TIMEOUT, None)
    }
}

impl MultiChannelAlertDispatcher {
    pub fn new(http_timeout: Duration, email_config: Option<EmailProviderConfig>) -> Self {
        Self {
            http_timeout: http_timeout.max(Duration::from_millis(500)),
            email_config,
            allow_private_ips: false,
        }
    }

    /// Construct a production dispatcher configured from environment variables:
    /// - `ARKHE_ALERT_HTTP_TIMEOUT_SECS` (default 10s)
    /// - `ARKHE_ALERT_EMAIL_API_URL`, `ARKHE_ALERT_EMAIL_API_KEY`, `ARKHE_ALERT_EMAIL_FROM`
    pub fn from_env() -> Self {
        let timeout_secs: u64 = std::env::var("ARKHE_ALERT_HTTP_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&s| s > 0)
            .unwrap_or(DEFAULT_ALERT_HTTP_TIMEOUT.as_secs());
        Self::new(
            Duration::from_secs(timeout_secs),
            EmailProviderConfig::from_env(),
        )
    }

    /// Allow connecting to loopback/private IP addresses exclusively for local integration tests.
    pub fn with_allow_private_ips_for_tests(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    async fn dispatch_webhook(&self, notification: &QuotaAlertNotification) -> DeliveryOutcome {
        let parsed = if self.allow_private_ips {
            match reqwest::Url::parse(notification.destination.trim()) {
                Ok(u) if matches!(u.scheme(), "https" | "http") && u.origin().is_tuple() => u,
                _ => {
                    return DeliveryOutcome::PermanentFailure {
                        reason: "invalid webhook destination URL".to_string(),
                    };
                }
            }
        } else {
            match validate_webhook_url_static(&notification.destination) {
                Ok(u) => u,
                Err(msg) => {
                    return DeliveryOutcome::PermanentFailure {
                        reason: format!("SSRF validation rejected webhook URL: {msg}"),
                    };
                }
            }
        };

        let resolved_addrs =
            match resolve_and_validate_webhook_addrs(&parsed, self.allow_private_ips).await {
                Ok(addrs) => addrs,
                Err(reason) => {
                    if reason.starts_with("SSRF guard blocked") {
                        return DeliveryOutcome::PermanentFailure { reason };
                    }
                    return DeliveryOutcome::RetryableFailure { reason };
                }
            };

        let Some(host) = parsed.host_str() else {
            return DeliveryOutcome::PermanentFailure {
                reason: "webhook URL missing host".to_string(),
            };
        };

        // Pin the validated DNS resolution into a per-request client with redirects disabled
        // so DNS rebinding and 3xx redirects to internal metadata endpoints are blocked.
        let client = match reqwest::Client::builder()
            .timeout(self.http_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &resolved_addrs)
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                return DeliveryOutcome::RetryableFailure {
                    reason: format!("failed to build webhook HTTP client: {err}"),
                };
            }
        };

        let payload = json!({
            "schema": "arkhe-quota-alert/v1",
            "idempotency_key": notification.idempotency_key,
            "tenant_id": notification.tenant_id,
            "cycle_key": notification.cycle_key,
            "threshold_percent": notification.threshold_percent,
            "current_units": notification.current_units,
            "included_units": notification.included_units,
            "usage_percent": notification.usage_percent,
            "triggered_at": notification.triggered_at.to_rfc3339(),
        });

        let resp = match client
            .post(parsed)
            .header("Idempotency-Key", &notification.idempotency_key)
            .header("User-Agent", "arkhe-provenance-mcp-alerts/1")
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return DeliveryOutcome::RetryableFailure {
                    reason: format!("webhook HTTP request error: {err}"),
                };
            }
        };

        classify_http_status("webhook", resp.status())
    }

    async fn dispatch_email(&self, notification: &QuotaAlertNotification) -> DeliveryOutcome {
        let Some(cfg) = &self.email_config else {
            return DeliveryOutcome::PermanentFailure {
                reason: "email provider not configured (ARKHE_ALERT_EMAIL_API_URL unset)"
                    .to_string(),
            };
        };

        let client = match reqwest::Client::builder()
            .timeout(self.http_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                return DeliveryOutcome::RetryableFailure {
                    reason: format!("failed to build email HTTP client: {err}"),
                };
            }
        };

        let subject = format!(
            "[Arkhe] Quota alert: {}% threshold reached ({})",
            notification.threshold_percent, notification.cycle_key
        );
        let text = format!(
            "Tenant {} reached {}% of its included quota ({} / {} units) for billing cycle {}.",
            notification.tenant_id,
            notification.usage_percent,
            notification.current_units,
            notification.included_units,
            notification.cycle_key
        );
        let payload = json!({
            "from": cfg.from_address,
            "to": [notification.destination],
            "subject": subject,
            "text": text,
            "idempotency_key": notification.idempotency_key,
            "alert": {
                "tenant_id": notification.tenant_id,
                "cycle_key": notification.cycle_key,
                "threshold_percent": notification.threshold_percent,
                "current_units": notification.current_units,
                "included_units": notification.included_units,
                "usage_percent": notification.usage_percent,
                "triggered_at": notification.triggered_at.to_rfc3339(),
            }
        });

        let mut req = client
            .post(&cfg.api_url)
            .header("Idempotency-Key", &notification.idempotency_key)
            .header("User-Agent", "arkhe-provenance-mcp-alerts/1")
            .json(&payload);
        if !cfg.api_key.is_empty() {
            req = req.bearer_auth(&cfg.api_key);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return DeliveryOutcome::RetryableFailure {
                    reason: format!("email provider HTTP request error: {err}"),
                };
            }
        };

        classify_http_status("email", resp.status())
    }
}

fn classify_http_status(channel: &str, status: reqwest::StatusCode) -> DeliveryOutcome {
    if status.is_success() {
        DeliveryOutcome::Delivered
    } else if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        DeliveryOutcome::RetryableFailure {
            reason: format!("{channel} returned transient HTTP {}", status.as_u16()),
        }
    } else {
        DeliveryOutcome::PermanentFailure {
            reason: format!("{channel} returned non-retryable HTTP {}", status.as_u16()),
        }
    }
}

impl AlertDispatcher for MultiChannelAlertDispatcher {
    fn dispatch<'a>(
        &'a self,
        notification: &'a QuotaAlertNotification,
    ) -> Pin<Box<dyn Future<Output = DeliveryOutcome> + Send + 'a>> {
        Box::pin(async move {
            match notification.channel.as_str() {
                "webhook" => self.dispatch_webhook(notification).await,
                "email" => self.dispatch_email(notification).await,
                other => DeliveryOutcome::PermanentFailure {
                    reason: format!("unsupported alert channel '{other}'"),
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard_blocks_private_loopback_and_metadata_ips() {
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_blocked_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_blocked_ip(IpAddr::V6("fc00::1".parse().unwrap())));
        assert!(is_blocked_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(is_blocked_ip(IpAddr::V6(
            "::ffff:169.254.169.254".parse().unwrap()
        )));

        assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(!is_blocked_ip(IpAddr::V6(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        )));
    }

    #[test]
    fn static_webhook_validation_blocks_ssrf_targets_and_allows_public_hosts() {
        assert!(validate_webhook_url_static("https://hooks.example.com/alerts").is_ok());
        assert!(validate_webhook_url_static("http://127.0.0.1:8080/hook").is_err());
        assert!(validate_webhook_url_static("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_webhook_url_static("https://10.0.0.1/internal").is_err());
        assert!(validate_webhook_url_static("http://localhost:9000/hook").is_err());
        assert!(validate_webhook_url_static("http://metadata.google.internal/compute").is_err());
        assert!(validate_webhook_url_static("https://[::1]/hook").is_err());
        assert!(validate_webhook_url_static("https://user:pass@hooks.example.com/hook").is_err());
        assert!(validate_webhook_url_static("file:///etc/passwd").is_err());
    }
}
