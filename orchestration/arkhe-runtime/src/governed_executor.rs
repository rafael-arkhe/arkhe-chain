//! Allowlisted, host-configured capability executors for the mounted governed gateway.
//!
//! Security boundary:
//! - Only `WorkIntentType`s explicitly listed in the host configuration may execute.
//! - Callers and agents can NEVER supply target URLs, executable paths, or credentials.
//! - Every upstream dispatch passes a deterministic `intent.operation_id().to_hex()`
//!   idempotency key (`Idempotency-Key` and `X-Arkhe-Operation-Id` headers plus JSON body).
//! - External network calls NEVER execute inside `SqliteDispatchJournal::transact_authenticated`.

use arkhe_core::work::{WorkIntent, WorkIntentType};
use arkhe_kernel::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

/// Teto máximo de tamanho do corpo de resposta HTTP aceito de webhooks de capacidade (2 MiB).
pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Host-configured target for a single allowlisted capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityTarget {
    /// Outbound HTTP POST webhook with host-pinned URL, timeout, and optional static
    /// authorization header. Sends `Idempotency-Key: <operation_id_hex>` upstream.
    HttpWebhook {
        url: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authorization_header: Option<String>,
    },
    /// Deterministic local echo capability for single-node dry-run/staging verification.
    /// Produces `arkhe-local:<operation_id_hex>:<action_input_hex>` with zero external I/O.
    LocalEcho,
}

fn default_timeout_ms() -> u64 {
    10_000
}

/// One allowlisted capability binding a `WorkIntentType` to its host-configured target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistedCapabilityEntry {
    pub intent_type: WorkIntentType,
    pub target: CapabilityTarget,
}

/// Host-configured allowlist mapping `WorkIntentType` -> `CapabilityTarget`.
/// Default-deny: any `WorkIntentType` absent from `capabilities` is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistedCapabilitiesConfig {
    #[serde(default)]
    pub capabilities: Vec<AllowlistedCapabilityEntry>,
}

impl AllowlistedCapabilitiesConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read capabilities config {}: {e}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid capabilities config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        for (idx, entry) in self.capabilities.iter().enumerate() {
            if self.capabilities[..idx]
                .iter()
                .any(|prev| prev.intent_type == entry.intent_type)
            {
                return Err(format!(
                    "duplicate capability allowlist entry for {:?}",
                    entry.intent_type
                ));
            }
            if let CapabilityTarget::HttpWebhook {
                url, timeout_ms, ..
            } = &entry.target
            {
                validate_webhook_url(url).map_err(|reason| {
                    format!("capability {:?} url invalid: {reason}", entry.intent_type)
                })?;
                if *timeout_ms == 0 || *timeout_ms > 300_000 {
                    return Err(format!(
                        "capability {:?} timeout_ms must be between 1 and 300000",
                        entry.intent_type
                    ));
                }
            }
        }
        Ok(())
    }

    fn target_for(&self, intent_type: &WorkIntentType) -> Option<&CapabilityTarget> {
        self.capabilities
            .iter()
            .find(|e| &e.intent_type == intent_type)
            .map(|e| &e.target)
    }
}

/// Host-side capability executor enforcing the explicit allowlist, Lean 4 `AGIKernel`
/// formal invariants, and deterministic `intent.operation_id()` idempotency keys.
#[derive(Debug, Clone)]
pub struct AllowlistedCapabilityExecutor {
    config: AllowlistedCapabilitiesConfig,
    agi_gate: AgiGateBinding,
    http_client: reqwest::Client,
}

impl AllowlistedCapabilityExecutor {
    pub fn new(config: AllowlistedCapabilitiesConfig) -> Result<Self, String> {
        config.validate()?;
        let http_client = build_webhook_http_client()?;
        Ok(Self {
            config,
            agi_gate: AgiGateBinding::embedded_wasm(),
            http_client,
        })
    }

    /// Attaches an explicit fail-closed `AgiGateBinding` enforced before any effect.
    pub fn with_agi_gate(mut self, agi_gate: AgiGateBinding) -> Self {
        self.agi_gate = agi_gate;
        self
    }

    pub fn is_allowed(&self, intent_type: &WorkIntentType) -> bool {
        self.config.target_for(intent_type).is_some()
    }

    /// Rejects fail-closed when called without verified Lean 4 `AgiAuthorizationMetrics`.
    /// Callers must pass verified metrics via `execute_with_agi_metrics` or
    /// `execute_with_agi_metrics_async`.
    pub fn execute_with_input(
        &self,
        _intent: &WorkIntent,
        _action_input: &[u8],
    ) -> Result<Vec<u8>, String> {
        Err(
            "FAIL_CLOSED: AGI formal gate blocked capability execution: missing verified AgiAuthorizationMetrics (use execute_with_agi_metrics)"
                .into(),
        )
    }

    /// Execute an allowlisted capability asynchronously after the bound embedded WASM
    /// `AGIKernel` gate approves the supplied metrics.
    ///
    /// Reuses the shared `reqwest::Client` connection pool and awaits outbound HTTP webhook
    /// I/O directly on the Tokio runtime without spawning OS threads or blocking worker threads.
    pub async fn execute_with_agi_metrics_async(
        &self,
        intent: &WorkIntent,
        action_input: &[u8],
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<Vec<u8>, String> {
        self.agi_gate.check(metrics).map_err(|err| {
            format!("FAIL_CLOSED: AGI formal gate blocked capability execution: {err}")
        })?;
        let target = self
            .config
            .target_for(&intent.intent_type)
            .ok_or_else(|| format!("capability not in host allowlist: {:?}", intent.intent_type))?;
        let operation_id_hex = intent.operation_id().to_hex();
        match target {
            CapabilityTarget::LocalEcho => Ok(format!(
                "arkhe-local:{operation_id_hex}:{}",
                hex::encode(action_input)
            )
            .into_bytes()),
            CapabilityTarget::HttpWebhook {
                url,
                timeout_ms,
                authorization_header,
            } => {
                dispatch_http_webhook_async(
                    &self.http_client,
                    url,
                    *timeout_ms,
                    authorization_header.as_deref(),
                    intent,
                    &operation_id_hex,
                    action_input,
                )
                .await
            }
        }
    }

    /// Execute an allowlisted capability synchronously after the bound embedded WASM
    /// `AGIKernel` gate approves the supplied fixed-point state, causal transition,
    /// contracting RSI step, and any optional perturbation / RSI step-delta metrics.
    pub fn execute_with_agi_metrics(
        &self,
        intent: &WorkIntent,
        action_input: &[u8],
        metrics: &AgiAuthorizationMetrics,
    ) -> Result<Vec<u8>, String> {
        self.agi_gate.check(metrics).map_err(|err| {
            format!("FAIL_CLOSED: AGI formal gate blocked capability execution: {err}")
        })?;
        let target = self
            .config
            .target_for(&intent.intent_type)
            .ok_or_else(|| format!("capability not in host allowlist: {:?}", intent.intent_type))?;
        let operation_id_hex = intent.operation_id().to_hex();
        match target {
            CapabilityTarget::LocalEcho => Ok(format!(
                "arkhe-local:{operation_id_hex}:{}",
                hex::encode(action_input)
            )
            .into_bytes()),
            CapabilityTarget::HttpWebhook {
                url,
                timeout_ms,
                authorization_header,
            } => dispatch_http_webhook(
                url,
                *timeout_ms,
                authorization_header.as_deref(),
                intent,
                &operation_id_hex,
                action_input,
            ),
        }
    }
}

#[cfg(feature = "sqlite-dispatch")]
impl arkhe_kernel::broker::CapabilityExecutor for AllowlistedCapabilityExecutor {
    fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        Err(
            "FAIL_CLOSED: CapabilityExecutor::execute requires explicit verified AgiAuthorizationMetrics via execute_with_agi_metrics"
                .into(),
        )
    }
}

fn validate_webhook_url(url: &str) -> Result<(), String> {
    if url.is_empty() || url.trim() != url || url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("must be a valid URL without control chars".into());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| "malformed URL".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain embedded credentials".into());
    }
    let Some(host_str) = parsed.host_str() else {
        return Err("must include a valid host".into());
    };
    let host_lower = host_str.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err("must include a valid host".into());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let ip_candidate = host_lower.trim_start_matches('[').trim_end_matches(']');
            let is_loopback = host_lower == "localhost"
                || ip_candidate
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| match ip {
                        std::net::IpAddr::V4(v4) => v4.is_loopback(),
                        std::net::IpAddr::V6(v6) => {
                            v6.is_loopback()
                                || v6
                                    .to_ipv4_mapped()
                                    .is_some_and(|mapped| mapped.is_loopback())
                        }
                    });
            if is_loopback {
                Ok(())
            } else {
                Err("must use https:// or loopback http://".into())
            }
        }
        _ => Err("must use https:// or loopback http://".into()),
    }
}

fn build_webhook_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build webhook http client: {e}"))
}

async fn read_bounded_webhook_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(format!(
            "upstream capability response exceeds maximum allowed size of {max_bytes} bytes"
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("upstream capability response read failed: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "upstream capability response exceeds maximum allowed size of {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn dispatch_http_webhook_async(
    client: &reqwest::Client,
    url: &str,
    timeout_ms: u64,
    authorization_header: Option<&str>,
    intent: &WorkIntent,
    operation_id_hex: &str,
    action_input: &[u8],
) -> Result<Vec<u8>, String> {
    let payload = json!({
        "operation_id": operation_id_hex,
        "intent_digest": intent.digest().to_hex(),
        "intent_type": intent.intent_type,
        "requested_by": intent.requested_by,
        "target_hex": intent.target.to_hex(),
        "action_input_hex": hex::encode(action_input),
    });

    let mut req = client
        .post(url)
        .timeout(Duration::from_millis(timeout_ms))
        .header("Idempotency-Key", operation_id_hex)
        .header("X-Arkhe-Operation-Id", operation_id_hex)
        .json(&payload);
    if let Some(auth_val) = authorization_header {
        req = req.header("Authorization", auth_val);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("upstream capability dispatch failed: {e}"))?;
    let status = resp.status();
    let body = read_bounded_webhook_response(resp, MAX_WEBHOOK_RESPONSE_BYTES).await?;
    if !status.is_success() {
        return Err(format!(
            "upstream capability returned HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(body)
}

fn dispatch_http_webhook(
    url: &str,
    timeout_ms: u64,
    authorization_header: Option<&str>,
    intent: &WorkIntent,
    operation_id_hex: &str,
    action_input: &[u8],
) -> Result<Vec<u8>, String> {
    let url = url.to_string();
    let auth = authorization_header.map(str::to_string);
    let op_id = operation_id_hex.to_string();
    let intent = intent.clone();
    let action_input = action_input.to_vec();

    // Sync fallback for non-async callers: runs on an isolated thread/runtime.
    let handle = std::thread::spawn(move || -> Result<Vec<u8>, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build webhook runtime: {e}"))?;
        rt.block_on(async move {
            let client = build_webhook_http_client()?;
            dispatch_http_webhook_async(
                &client,
                &url,
                timeout_ms,
                auth.as_deref(),
                &intent,
                &op_id,
                &action_input,
            )
            .await
        })
    });

    handle
        .join()
        .map_err(|_| "upstream capability worker thread panicked".to_string())?
}
