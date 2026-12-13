//! Optional, strictly read-only, fail-open HTTP client for the local Python
//! cognitive advisory sidecar (`cognition/arkhe-runtime/arkhe_runtime/broker_service.py`).
//!
//! Authority invariants:
//! - The sidecar is strictly advisory and never holds signing keys or credentials.
//! - Only loopback HTTP endpoints (`127.0.0.1`, `localhost`, `[::1]`) are permitted.
//! - Any connection error, timeout, malformed payload, schema mismatch, or vetoed
//!   action fails open to a deterministic Rust fallback policy.

use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const ADVISORY_SCHEMA_VERSION: &str = "v1";
pub const DEFAULT_SIDECAR_TIMEOUT_MS: u64 = 250;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryEthics {
    pub verdict: String,
    pub penalty: f64,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedAction {
    pub action: String,
    pub value: f64,
    pub ethics: String,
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
    pub anchor: String,
    pub goal: String,
    pub action: String,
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
}

impl Default for CognitiveAdvisoryConfig {
    fn default() -> Self {
        Self {
            base_url: None,
            timeout: Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS),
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
        Self {
            base_url,
            timeout: Duration::from_millis(timeout_ms),
        }
    }
}

#[derive(Debug, Deserialize)]
struct SidecarAdvisoryPayload {
    schema_version: String,
    mode: String,
    anchor: String,
    goal: String,
    action: Option<String>,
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
    http: reqwest::Client,
}

impl CognitiveAdvisoryClient {
    pub fn new(config: CognitiveAdvisoryConfig) -> Self {
        let timeout = if config.timeout.is_zero() {
            Duration::from_millis(DEFAULT_SIDECAR_TIMEOUT_MS)
        } else {
            config.timeout
        };
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: config
                .base_url
                .map(|url| url.trim().trim_end_matches('/').to_string())
                .filter(|url| !url.is_empty()),
            timeout,
            http,
        }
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
        if !is_loopback_http_url(base_url) {
            return deterministic_fallback(telemetry, "non_loopback_sidecar_rejected");
        }
        if !telemetry_is_finite(telemetry) {
            return deterministic_fallback(telemetry, "non_finite_telemetry");
        }

        let mut query: Vec<(&str, String)> = vec![
            ("cpu_usage", telemetry.cpu_usage.to_string()),
            ("network_latency", telemetry.network_latency.to_string()),
            (
                "active_connections",
                telemetry.active_connections.to_string(),
            ),
            ("memory_usage", telemetry.memory_usage.to_string()),
        ];
        if let Some(goal_str) = goal.map(str::trim).filter(|g| !g.is_empty()) {
            query.push(("goal", goal_str.to_string()));
        }

        let url = format!("{base_url}/v1/advisory");
        let response = match self.http.get(&url).query(&query).send().await {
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

        let payload: SidecarAdvisoryPayload = match response.json().await {
            Ok(parsed) => parsed,
            Err(_) => return deterministic_fallback(telemetry, "sidecar_invalid_json"),
        };

        if payload.schema_version != ADVISORY_SCHEMA_VERSION {
            return deterministic_fallback(telemetry, "sidecar_schema_mismatch");
        }
        if payload.mode != "read-only" {
            return deterministic_fallback(telemetry, "sidecar_not_read_only");
        }
        if payload.ethics.verdict == "VETO" {
            return deterministic_fallback(telemetry, "sidecar_action_vetoed");
        }
        if !matches!(payload.ethics.verdict.as_str(), "ALLOW" | "PENALIZE") {
            return deterministic_fallback(telemetry, "sidecar_unknown_verdict");
        }
        let Some(action) = payload.action.filter(|act| !act.trim().is_empty()) else {
            return deterministic_fallback(telemetry, "sidecar_empty_action");
        };
        if !is_allowed_action_for_anchor(&payload.anchor, &action) {
            return deterministic_fallback(telemetry, "sidecar_disallowed_action");
        }
        if payload.anchor == "CRITICAL_STRESS" && payload.goal != "VIABILITY" {
            return deterministic_fallback(telemetry, "sidecar_critical_goal_mismatch");
        }
        if !payload.saturation.is_finite() {
            return deterministic_fallback(telemetry, "sidecar_invalid_saturation");
        }

        AdvisoryDecision {
            schema_version: payload.schema_version,
            mode: payload.mode,
            anchor: payload.anchor,
            goal: payload.goal,
            action,
            saturation: payload.saturation,
            horizon: payload.horizon,
            ethics: payload.ethics,
            ranked_actions: payload.ranked_actions,
            source: AdvisorySource::Sidecar,
        }
    }
}

fn is_allowed_action_for_anchor(anchor: &str, action: &str) -> bool {
    match anchor {
        "NOMINAL_ACTIVE" | "NOMINAL_IDLE" => matches!(
            action,
            "OPTIMIZE_CONGESTION" | "MAINTAIN_STEADY_STATE" | "COLLECT_METRICS"
        ),
        "CRITICAL_STRESS" => matches!(
            action,
            "TRIGGER_AGRESSIVE_PURGE"
                | "TRIGGER_AGGRESSIVE_PURGE"
                | "SCALE_UP_RESOURCES"
                | "SHED_LIGHT_LOAD"
        ),
        _ => false,
    }
}

fn telemetry_is_finite(t: &TelemetrySnapshot) -> bool {
    t.cpu_usage.is_finite()
        && t.network_latency.is_finite()
        && t.active_connections.is_finite()
        && t.memory_usage.is_finite()
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Deterministic Rust fallback policy used whenever the Python advisory sidecar
/// is disabled, offline, slow, or returns an invalid/vetoed proposal.
pub fn deterministic_fallback(
    telemetry: &TelemetrySnapshot,
    reason: impl Into<String>,
) -> AdvisoryDecision {
    let cpu_norm = (telemetry.cpu_usage / 100.0).clamp(0.0, 2.0);
    let lat_norm = (telemetry.network_latency / 500.0).clamp(0.0, 2.0);
    let (anchor, action) = if cpu_norm > 0.85 || lat_norm > 0.8 {
        ("CRITICAL_STRESS", "SCALE_UP_RESOURCES")
    } else if cpu_norm < 0.15 && lat_norm < 0.1 {
        ("NOMINAL_IDLE", "MAINTAIN_STEADY_STATE")
    } else {
        ("NOMINAL_ACTIVE", "MAINTAIN_STEADY_STATE")
    };
    let logit =
        (0.05 * telemetry.cpu_usage + 0.02 * telemetry.network_latency - 4.5).clamp(-40.0, 40.0);
    let saturation = 1.0 / (1.0 + (-logit).exp());
    AdvisoryDecision {
        schema_version: ADVISORY_SCHEMA_VERSION.to_string(),
        mode: "read-only".to_string(),
        anchor: anchor.to_string(),
        goal: "VIABILITY".to_string(),
        action: action.to_string(),
        saturation,
        horizon: 1,
        ethics: AdvisoryEthics {
            verdict: "ALLOW".to_string(),
            penalty: 0.0,
            reasons: vec!["deterministic rust fallback".to_string()],
        },
        ranked_actions: vec![RankedAction {
            action: action.to_string(),
            value: 0.0,
            ethics: "ALLOW".to_string(),
            rollout_depth: Some(1),
        }],
        source: AdvisorySource::DeterministicFallback {
            reason: reason.into(),
        },
    }
}
