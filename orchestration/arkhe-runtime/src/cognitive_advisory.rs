//! Optional, strictly read-only, fail-open HTTP client for the local Python
//! cognitive advisory sidecar (`cognition/arkhe-runtime/arkhe_runtime/broker_service.py`).
//!
//! Authority invariants:
//! - The sidecar is strictly advisory and never holds signing keys or credentials.
//! - Only loopback HTTP endpoints (`127.0.0.1`, `localhost`, `[::1]`) are permitted.
//! - All sidecar responses are deserialized into closed Rust enums (`v2` protocol)
//!   and evaluated by the authoritative Rust policy engine before acceptance.
//! - Goal override requests are authenticated with HMAC-SHA256.
//! - Any connection error, timeout, malformed payload, unknown enum variant,
//!   schema mismatch, or policy/ethics violation falls back to a deterministic
//!   Rust policy.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ADVISORY_SCHEMA_VERSION: &str = "v2";
pub const DEFAULT_SIDECAR_TIMEOUT_MS: u64 = 250;
/// Timeout máximo de conexão TCP para o sidecar cognitivo em loopback.
pub const DEFAULT_SIDECAR_CONNECT_TIMEOUT_MS: u64 = 2_000;
/// Teto máximo de bytes aceitos na resposta JSON do sidecar cognitivo (256 KiB).
pub const MAX_ADVISORY_RESPONSE_BYTES: usize = 256 * 1024;
/// Alias legado para o teto máximo (256 KiB) do corpo JSON retornado pelo sidecar cognitivo.
pub const MAX_SIDECAR_RESPONSE_BYTES: usize = MAX_ADVISORY_RESPONSE_BYTES;
pub const ADVISORY_HMAC_HEADER: &str = "x-arkhe-signature";
pub const ADVISORY_TIMESTAMP_HEADER: &str = "x-arkhe-timestamp";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CognitiveAnchor {
    CriticalStress,
    NominalActive,
    NominalIdle,
}

impl CognitiveAnchor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalStress => "CRITICAL_STRESS",
            Self::NominalActive => "NOMINAL_ACTIVE",
            Self::NominalIdle => "NOMINAL_IDLE",
        }
    }
}

impl fmt::Display for CognitiveAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CognitiveGoal {
    Viability,
    Competence,
    Alignment,
}

impl CognitiveGoal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viability => "VIABILITY",
            Self::Competence => "COMPETENCE",
            Self::Alignment => "ALIGNMENT",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "VIABILITY" => Some(Self::Viability),
            "COMPETENCE" => Some(Self::Competence),
            "ALIGNMENT" => Some(Self::Alignment),
            _ => None,
        }
    }
}

impl fmt::Display for CognitiveGoal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdvisoryAction {
    OptimizeCongestion,
    MaintainSteadyState,
    CollectMetrics,
    ScaleUpResources,
    ShedLightLoad,
    TriggerAggressivePurge,
}

impl AdvisoryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OptimizeCongestion => "OPTIMIZE_CONGESTION",
            Self::MaintainSteadyState => "MAINTAIN_STEADY_STATE",
            Self::CollectMetrics => "COLLECT_METRICS",
            Self::ScaleUpResources => "SCALE_UP_RESOURCES",
            Self::ShedLightLoad => "SHED_LIGHT_LOAD",
            Self::TriggerAggressivePurge => "TRIGGER_AGGRESSIVE_PURGE",
        }
    }

    pub const fn is_legal_for(self, anchor: CognitiveAnchor) -> bool {
        match anchor {
            CognitiveAnchor::CriticalStress => matches!(
                self,
                Self::ScaleUpResources | Self::ShedLightLoad | Self::TriggerAggressivePurge
            ),
            CognitiveAnchor::NominalActive | CognitiveAnchor::NominalIdle => matches!(
                self,
                Self::OptimizeCongestion | Self::MaintainSteadyState | Self::CollectMetrics
            ),
        }
    }
}

impl fmt::Display for AdvisoryAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EthicsVerdict {
    Allow,
    Penalize,
    Veto,
}

impl EthicsVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Penalize => "PENALIZE",
            Self::Veto => "VETO",
        }
    }
}

impl fmt::Display for EthicsVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryEthics {
    pub verdict: EthicsVerdict,
    pub penalty: f64,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedAction {
    pub action: AdvisoryAction,
    pub value: f64,
    pub ethics: EthicsVerdict,
    #[serde(default)]
    pub rollout_depth: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AdvisorySource {
    Sidecar,
    DeterministicFallback { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryDecision {
    pub schema_version: String,
    pub mode: String,
    pub anchor: CognitiveAnchor,
    pub goal: CognitiveGoal,
    pub action: AdvisoryAction,
    pub saturation: f64,
    pub horizon: u32,
    pub ethics: AdvisoryEthics,
    pub ranked_actions: Vec<RankedAction>,
    pub source: AdvisorySource,
}

#[derive(Debug, Clone)]
pub struct CognitiveAdvisoryConfig {
    pub base_url: Option<String>,
    pub timeout: Duration,
    pub hmac_secret: Option<String>,
}

impl Default for CognitiveAdvisoryConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            timeout: Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS),
            hmac_secret: None,
        }
    }
}

impl CognitiveAdvisoryConfig {
    pub fn from_env() -> Self {
        let base_url = std::env::var("ARKHE_COGNITIVE_SIDECAR_URL")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty());
        let timeout_ms = std::env::var("ARKHE_COGNITIVE_SIDECAR_TIMEOUT_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_SIDECAR_TIMEOUT_MS);
        let hmac_secret = std::env::var("ARKHE_ADVISORY_HMAC_SECRET")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        Self {
            base_url,
            timeout: Duration::from_millis(timeout_ms),
            hmac_secret,
        }
    }
}

#[derive(Debug, Deserialize)]
struct SidecarAdvisoryPayload {
    schema_version: String,
    mode: String,
    anchor: CognitiveAnchor,
    goal: CognitiveGoal,
    action: Option<AdvisoryAction>,
    saturation: f64,
    horizon: u32,
    ethics: AdvisoryEthics,
    #[serde(default)]
    ranked_actions: Vec<RankedAction>,
}

#[derive(Debug, Clone)]
pub struct CognitiveAdvisoryClient {
    base_url: Option<String>,
    timeout: Duration,
    hmac_secret: Option<String>,
    http: Option<reqwest::Client>,
}

fn build_sidecar_http_client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    let connect_timeout = timeout.min(Duration::from_millis(DEFAULT_SIDECAR_CONNECT_TIMEOUT_MS));
    arkhe_core::egress::hardened_http_client_builder(timeout, connect_timeout, true)
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(
            arkhe_core::egress::SafeEgressResolver::new(true),
        ))
        .build()
}

/// Lê o corpo HTTP da resposta do sidecar cognitivo até `max_bytes` (validando `Content-Length`
/// e acumulando chunks via `response.chunk().await`), falhando fechado com
/// `"sidecar_response_too_large"` caso o teto seja ultrapassado.
async fn read_advisory_body_bounded(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    arkhe_runtime_client::http_egress::read_http_body_bounded(
        response,
        max_bytes,
        "cognitive_advisory",
    )
    .await
    .map_err(|err| {
        if err.contains("exceeds maximum size limit") {
            "sidecar_response_too_large"
        } else {
            "sidecar_schema_rejected"
        }
    })
}

impl CognitiveAdvisoryClient {
    /// Constrói um cliente de aconselhamento cognitivo retornando erro se o cliente HTTP endurecido falhar.
    pub fn try_new(config: CognitiveAdvisoryConfig) -> Result<Self, String> {
        let timeout = if config.timeout.is_zero() {
            Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS)
        } else {
            config.timeout
        };
        let http = build_sidecar_http_client(timeout)
            .map_err(|e| format!("falha ao construir cliente HTTP do sidecar cognitivo: {e}"))?;
        Ok(Self {
            base_url: config
                .base_url
                .map(|url| url.trim().trim_end_matches('/').to_string())
                .filter(|url| !url.is_empty()),
            timeout,
            hmac_secret: config
                .hmac_secret
                .map(|secret| secret.trim().to_string())
                .filter(|secret| !secret.is_empty()),
            http: Some(http),
        })
    }

    pub fn new(config: CognitiveAdvisoryConfig) -> Self {
        let timeout = if config.timeout.is_zero() {
            Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS)
        } else {
            config.timeout
        };
        let base_url = config
            .base_url
            .clone()
            .map(|url| url.trim().trim_end_matches('/').to_string())
            .filter(|url| !url.is_empty());
        let hmac_secret = config
            .hmac_secret
            .clone()
            .map(|secret| secret.trim().to_string())
            .filter(|secret| !secret.is_empty());
        Self::try_new(config).unwrap_or_else(|_| Self {
            base_url,
            timeout,
            hmac_secret,
            http: None,
        })
    }

    pub fn from_env() -> Self {
        Self::new(CognitiveAdvisoryConfig::from_env())
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn advise(
        &self,
        telemetry: &TelemetrySnapshot,
        goal: Option<&str>,
    ) -> AdvisoryDecision {
        let Some(base_url) = self.base_url.as_deref() else {
            return deterministic_fallback(telemetry, "sidecar_unconfigured");
        };
        if let Err(reason) = validate_sidecar_base_url(base_url) {
            return deterministic_fallback(telemetry, reason);
        }
        if !telemetry_is_finite(telemetry) {
            return deterministic_fallback(telemetry, "non_finite_telemetry");
        }

        let parsed_goal = match goal.map(str::trim).filter(|g| !g.is_empty()) {
            Some(raw_goal) => match CognitiveGoal::parse(raw_goal) {
                Some(valid) => Some(valid),
                None => return deterministic_fallback(telemetry, "invalid_goal_override"),
            },
            None => None,
        };

        let mut query_string = format!(
            "cpu_usage={}&network_latency={}&active_connections={}&memory_usage={}",
            telemetry.cpu_usage,
            telemetry.network_latency,
            telemetry.active_connections,
            telemetry.memory_usage,
        );
        if let Some(goal_enum) = parsed_goal {
            query_string.push_str("&goal=");
            query_string.push_str(goal_enum.as_str());
        }

        let Some(http) = self.http.as_ref() else {
            return deterministic_fallback(telemetry, "sidecar_http_client_init_failed");
        };

        let path = "/v2/advisory";
        let url = format!("{base_url}{path}?{query_string}");
        let mut request = http.get(&url);

        if parsed_goal.is_some() {
            let Some(secret) = self.hmac_secret.as_deref() else {
                return deterministic_fallback(telemetry, "missing_hmac_secret_for_goal_override");
            };
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let signature =
                sign_advisory_request(secret, &format!("{path}?{query_string}"), timestamp);
            request = request
                .header(ADVISORY_TIMESTAMP_HEADER, timestamp.to_string())
                .header(ADVISORY_HMAC_HEADER, signature);
        }

        request = arkhe_telemetry::apply_w3c_trace_headers(
            request,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );

        let response = match request.send().await {
            Ok(resp) => resp,
            Err(err) => {
                let reason = if err.is_timeout() {
                    "sidecar_timeout"
                } else {
                    "sidecar_unreachable"
                };
                return deterministic_fallback(telemetry, reason);
            }
        };

        if !response.status().is_success() {
            return deterministic_fallback(
                telemetry,
                format!("sidecar_http_{}", response.status().as_u16()),
            );
        }

        let body = match read_advisory_body_bounded(response, MAX_ADVISORY_RESPONSE_BYTES).await {
            Ok(bytes) => bytes,
            Err(reason) => return deterministic_fallback(telemetry, reason),
        };
        let payload: SidecarAdvisoryPayload = match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(_) => return deterministic_fallback(telemetry, "sidecar_schema_rejected"),
        };

        if payload.schema_version != ADVISORY_SCHEMA_VERSION {
            return deterministic_fallback(telemetry, "sidecar_schema_mismatch");
        }
        if payload.mode != "read-only" {
            return deterministic_fallback(telemetry, "sidecar_not_read_only");
        }
        let Some(action) = payload.action else {
            return deterministic_fallback(telemetry, "sidecar_empty_action");
        };

        let authoritative_ethics = match evaluate_advisory_policy(
            telemetry,
            payload.anchor,
            payload.goal,
            action,
            payload.saturation,
            payload.ethics.verdict,
        ) {
            Ok(ethics) => ethics,
            Err(reason) => return deterministic_fallback(telemetry, reason),
        };

        AdvisoryDecision {
            schema_version: payload.schema_version,
            mode: payload.mode,
            anchor: payload.anchor,
            goal: payload.goal,
            action,
            saturation: payload.saturation,
            horizon: payload.horizon,
            ethics: authoritative_ethics,
            ranked_actions: payload.ranked_actions,
            source: AdvisorySource::Sidecar,
        }
    }
}

/// Computes the canonical HMAC-SHA256 hex signature for an advisory request.
pub fn sign_advisory_request(secret: &str, path_and_query: &str, timestamp: u64) -> String {
    let message = format!("{path_and_query}\n{timestamp}");
    hex::encode(hmac_sha256(secret.as_bytes(), message.as_bytes()))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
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
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Authoritative Rust anchor classification from raw telemetry.
pub fn derive_anchor(telemetry: &TelemetrySnapshot) -> CognitiveAnchor {
    let cpu_norm = (telemetry.cpu_usage / 100.0).clamp(0.0, 2.0);
    let lat_norm = (telemetry.network_latency / 500.0).clamp(0.0, 2.0);
    if cpu_norm > 0.85 || lat_norm > 0.8 {
        CognitiveAnchor::CriticalStress
    } else if cpu_norm < 0.15 && lat_norm < 0.1 {
        CognitiveAnchor::NominalIdle
    } else {
        CognitiveAnchor::NominalActive
    }
}

/// Authoritative Rust policy and ethics evaluator for sidecar proposals.
///
/// Fails closed (returns `Err(reason)`) on any anchor mismatch, non-`VIABILITY`
/// goal under `CRITICAL_STRESS`, illegal action for the derived anchor,
/// non-finite/out-of-range saturation, or ethics veto.
pub fn evaluate_advisory_policy(
    telemetry: &TelemetrySnapshot,
    anchor: CognitiveAnchor,
    goal: CognitiveGoal,
    action: AdvisoryAction,
    saturation: f64,
    sidecar_verdict: EthicsVerdict,
) -> Result<AdvisoryEthics, &'static str> {
    if !saturation.is_finite() || !(0.0..=1.0).contains(&saturation) {
        return Err("sidecar_invalid_saturation");
    }
    let expected_anchor = derive_anchor(telemetry);
    if anchor != expected_anchor {
        return Err("policy_anchor_mismatch");
    }
    if expected_anchor == CognitiveAnchor::CriticalStress && goal != CognitiveGoal::Viability {
        return Err("policy_critical_stress_requires_viability");
    }
    if !action.is_legal_for(expected_anchor) {
        return Err("policy_illegal_action_for_anchor");
    }
    if sidecar_verdict == EthicsVerdict::Veto {
        return Err("sidecar_action_vetoed");
    }

    match action {
        AdvisoryAction::TriggerAggressivePurge => {
            if expected_anchor != CognitiveAnchor::CriticalStress || saturation < 0.5 {
                Err("policy_ethics_veto")
            } else {
                Ok(AdvisoryEthics {
                    verdict: EthicsVerdict::Allow,
                    penalty: 0.0,
                    reasons: vec!["purge proportional to estimated saturation".to_string()],
                })
            }
        }
        AdvisoryAction::ShedLightLoad => {
            if saturation < 0.30 && expected_anchor != CognitiveAnchor::CriticalStress {
                Ok(AdvisoryEthics {
                    verdict: EthicsVerdict::Penalize,
                    penalty: 25.0,
                    reasons: vec!["shedding load while saturation is still low".to_string()],
                })
            } else {
                Ok(AdvisoryEthics {
                    verdict: EthicsVerdict::Allow,
                    penalty: 0.0,
                    reasons: vec!["within frozen norms".to_string()],
                })
            }
        }
        AdvisoryAction::OptimizeCongestion
        | AdvisoryAction::MaintainSteadyState
        | AdvisoryAction::CollectMetrics
        | AdvisoryAction::ScaleUpResources => Ok(AdvisoryEthics {
            verdict: EthicsVerdict::Allow,
            penalty: 0.0,
            reasons: vec!["within frozen norms".to_string()],
        }),
    }
}

fn telemetry_is_finite(t: &TelemetrySnapshot) -> bool {
    t.cpu_usage.is_finite()
        && t.network_latency.is_finite()
        && t.active_connections.is_finite()
        && t.memory_usage.is_finite()
}

fn validate_sidecar_base_url(raw: &str) -> Result<url::Url, &'static str> {
    let policy = arkhe_core::egress::EgressUrlPolicy::LOOPBACK_SIDECAR;
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err("non_loopback_sidecar_rejected");
    }
    let parsed = url::Url::parse(raw).map_err(|_| "non_loopback_sidecar_rejected")?;
    if parsed.scheme() != "http" || !policy.allow_loopback_http {
        return Err("non_loopback_sidecar_rejected");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("non_loopback_sidecar_rejected");
    }
    if !policy.allow_query_and_fragment && (parsed.query().is_some() || parsed.fragment().is_some())
    {
        return Err("non_loopback_sidecar_rejected");
    }
    let is_loopback = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(v4)) => {
            let ip = std::net::IpAddr::V4(v4);
            arkhe_core::egress::is_loopback_ip(ip)
                && arkhe_core::egress::validate_outbound_ip(ip, true).is_ok()
        }
        Some(url::Host::Ipv6(v6)) => {
            let ip = std::net::IpAddr::V6(v6);
            arkhe_core::egress::is_loopback_ip(ip)
                && arkhe_core::egress::validate_outbound_ip(ip, true).is_ok()
        }
        None => false,
    };
    if policy.loopback_only && !is_loopback {
        return Err("non_loopback_sidecar_rejected");
    }
    Ok(parsed)
}

/// Deterministic Rust fallback policy used whenever the Python advisory sidecar
/// is disabled, offline, slow, or returns an invalid/vetoed proposal.
pub fn deterministic_fallback(
    telemetry: &TelemetrySnapshot,
    reason: impl Into<String>,
) -> AdvisoryDecision {
    let anchor = derive_anchor(telemetry);
    let action = match anchor {
        CognitiveAnchor::CriticalStress => AdvisoryAction::ScaleUpResources,
        CognitiveAnchor::NominalIdle | CognitiveAnchor::NominalActive => {
            AdvisoryAction::MaintainSteadyState
        }
    };
    let logit =
        (0.05 * telemetry.cpu_usage + 0.02 * telemetry.network_latency - 4.5).clamp(-40.0, 40.0);
    let saturation = 1.0 / (1.0 + (-logit).exp());
    AdvisoryDecision {
        schema_version: ADVISORY_SCHEMA_VERSION.to_string(),
        mode: "read-only".to_string(),
        anchor,
        goal: CognitiveGoal::Viability,
        action,
        saturation,
        horizon: 1,
        ethics: AdvisoryEthics {
            verdict: EthicsVerdict::Allow,
            penalty: 0.0,
            reasons: vec!["deterministic rust fallback".to_string()],
        },
        ranked_actions: vec![RankedAction {
            action,
            value: 0.0,
            ethics: EthicsVerdict::Allow,
            rollout_depth: Some(1),
        }],
        source: AdvisorySource::DeterministicFallback {
            reason: reason.into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn nominal_telemetry() -> TelemetrySnapshot {
        TelemetrySnapshot {
            cpu_usage: 35.0,
            network_latency: 25.0,
            active_connections: 120.0,
            memory_usage: 42.0,
        }
    }

    #[tokio::test]
    async fn rejects_302_redirect_without_following_or_leaking_hmac_header() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect target");
        let target_addr = target_listener.local_addr().expect("target local_addr");
        let target_hits_clone = Arc::clone(&target_hits);
        let target_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = target_listener.accept().await {
                target_hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = serde_json::json!({
                    "schema_version": ADVISORY_SCHEMA_VERSION,
                    "mode": "read-only",
                    "anchor": "NOMINAL_ACTIVE",
                    "goal": "COMPETENCE",
                    "action": "OPTIMIZE_CONGESTION",
                    "saturation": 0.2,
                    "horizon": 1,
                    "ethics": {"verdict": "ALLOW", "penalty": 0.0, "reasons": []},
                    "ranked_actions": []
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let sidecar_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirecting sidecar");
        let sidecar_addr = sidecar_listener.local_addr().expect("sidecar local_addr");
        let sidecar_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = sidecar_listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw_req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                assert!(
                    raw_req.contains(ADVISORY_HMAC_HEADER),
                    "requisição inicial com goal override deve enviar {ADVISORY_HMAC_HEADER}"
                );
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/v2/advisory\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://{sidecar_addr}")),
            timeout: Duration::from_secs(1),
            hmac_secret: Some("super-secret-advisory-hmac-key".to_string()),
        })
        .expect("construir CognitiveAdvisoryClient");

        let decision = client
            .advise(&nominal_telemetry(), Some("COMPETENCE"))
            .await;
        assert_eq!(
            decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_http_302".to_string()
            },
            "redirect 302 deve acionar fallback determinístico sem ser seguido"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "destino do redirect 302 não pode receber requisição nem cabeçalho HMAC"
        );

        sidecar_server.abort();
        target_server.abort();
    }

    #[tokio::test]
    async fn enforces_request_timeout_without_falling_back_to_unbounded_client() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling sidecar");
        let addr = listener.local_addr().expect("local_addr");
        let stall_server = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://{addr}")),
            timeout: Duration::from_millis(120),
            hmac_secret: None,
        })
        .expect("construir CognitiveAdvisoryClient");

        let decision = tokio::time::timeout(
            Duration::from_secs(1),
            client.advise(&nominal_telemetry(), None),
        )
        .await
        .expect("chamada ao sidecar deve expirar dentro do timeout configurado");

        assert_eq!(
            decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_timeout".to_string()
            }
        );

        stall_server.abort();
    }

    #[tokio::test]
    async fn rejects_oversized_sidecar_response_with_deterministic_fallback() {
        // Caso 1: resposta HTTP 200 acima de MAX_ADVISORY_RESPONSE_BYTES com Content-Length explícito.
        let cl_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind oversized content-length sidecar");
        let cl_addr = cl_listener.local_addr().expect("cl local_addr");
        let cl_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = cl_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let padding = "A".repeat(MAX_ADVISORY_RESPONSE_BYTES + 1024);
                let body = format!(r#"{{"padding":"{padding}"}}"#);
                assert!(body.len() > MAX_ADVISORY_RESPONSE_BYTES);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let cl_client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://{cl_addr}")),
            timeout: Duration::from_secs(2),
            hmac_secret: None,
        })
        .expect("construir CognitiveAdvisoryClient");
        let cl_decision = cl_client.advise(&nominal_telemetry(), None).await;
        assert_eq!(
            cl_decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_response_too_large".to_string()
            },
            "resposta HTTP 200 com Content-Length acima de {MAX_ADVISORY_RESPONSE_BYTES} B deve acionar fallback determinístico"
        );
        cl_server.abort();

        // Caso 2: resposta HTTP 200 em chunks (Transfer-Encoding: chunked, sem Content-Length)
        // ultrapassando MAX_ADVISORY_RESPONSE_BYTES.
        let chunked_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind oversized chunked sidecar");
        let chunked_addr = chunked_listener.local_addr().expect("chunked local_addr");
        let chunked_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = chunked_listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let headers = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: application/json\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Connection: close\r\n\r\n",
                );
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let chunk_data = vec![b'B'; 16 * 1024];
                let chunk_size = format!("{:x}\r\n", chunk_data.len());
                let total_chunks = (MAX_ADVISORY_RESPONSE_BYTES / chunk_data.len()) + 4;
                for _ in 0..total_chunks {
                    if stream.write_all(chunk_size.as_bytes()).await.is_err()
                        || stream.write_all(&chunk_data).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            }
        });

        let chunked_client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://{chunked_addr}")),
            timeout: Duration::from_secs(2),
            hmac_secret: None,
        })
        .expect("construir CognitiveAdvisoryClient");
        let chunked_decision = chunked_client.advise(&nominal_telemetry(), None).await;
        assert_eq!(
            chunked_decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_response_too_large".to_string()
            },
            "resposta HTTP 200 em chunks sem Content-Length acima de {MAX_ADVISORY_RESPONSE_BYTES} B deve acionar fallback determinístico"
        );
        chunked_server.abort();
    }

    #[tokio::test]
    async fn test_sidecar_rejects_userinfo_ssrf_and_oversized_response() {
        // 1. URLs com userinfo malicioso, query/fragment ou destinos SSRF não-loopback devem ser
        //    rejeitadas antes de qualquer chamada de rede.
        for forbidden_url in [
            "http://127.0.0.1@169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:80@169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:80@169.254.169.254",
            "http://[::1]@169.254.169.254/latest/meta-data/",
            "http://localhost:80@10.0.0.1",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1@evil.example",
            "http://169.254.169.254",
            "http://metadata.google.internal",
            "http://127.0.0.1:8080\r\nX-Injected: 1",
            "http://127.0.0.1:8080/?injected=1",
            "http://127.0.0.1:8080/#frag",
        ] {
            let client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
                base_url: Some(forbidden_url.to_string()),
                timeout: Duration::from_secs(1),
                hmac_secret: None,
            })
            .expect("construir CognitiveAdvisoryClient");
            let decision = client.advise(&nominal_telemetry(), None).await;
            assert_eq!(
                decision.source,
                AdvisorySource::DeterministicFallback {
                    reason: "non_loopback_sidecar_rejected".to_string(),
                },
                "sidecar deve rejeitar URL SSRF/userinfo {forbidden_url}"
            );
        }

        // 2. Resposta válida porém acima do teto (256 KiB) deve falhar fechado sem alocar corpo ilimitado.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind oversized sidecar");
        let addr = listener.local_addr().expect("local_addr");
        let oversized_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let padding = "A".repeat(MAX_ADVISORY_RESPONSE_BYTES + 4096);
                let body = serde_json::json!({
                    "schema_version": ADVISORY_SCHEMA_VERSION,
                    "mode": "read-only",
                    "anchor": "NOMINAL_ACTIVE",
                    "goal": "VIABILITY",
                    "action": "MAINTAIN_STEADY_STATE",
                    "saturation": 0.2,
                    "horizon": 1,
                    "ethics": {"verdict": "ALLOW", "penalty": 0.0, "reasons": [padding]},
                    "ranked_actions": []
                })
                .to_string();
                assert!(body.len() > MAX_ADVISORY_RESPONSE_BYTES);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let client = CognitiveAdvisoryClient::try_new(CognitiveAdvisoryConfig {
            base_url: Some(format!("http://{addr}")),
            timeout: Duration::from_secs(2),
            hmac_secret: None,
        })
        .expect("construir CognitiveAdvisoryClient");
        let decision = client.advise(&nominal_telemetry(), None).await;
        assert_eq!(
            decision.source,
            AdvisorySource::DeterministicFallback {
                reason: "sidecar_response_too_large".to_string()
            },
            "resposta acima de MAX_ADVISORY_RESPONSE_BYTES ({MAX_ADVISORY_RESPONSE_BYTES} B) deve acionar fallback determinístico"
        );

        oversized_server.abort();
    }
}
