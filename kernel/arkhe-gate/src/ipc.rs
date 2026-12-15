//! Protocolo IPC JSON delimitado por nova linha para o gateway canônico `arkhe-safety-daemon` sobre sockets Unix.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum SafetyPlaneRequest {
    Status,
    Heartbeat,
    Actuate {
        torque_nm: f64,
        velocity_radps: f64,
        position_rad: f64,
    },
    Disable,
    ModifyLimits {
        max_torque_nm: f64,
    },
    TriggerEstop {
        #[serde(default)]
        reason: Option<String>,
    },
    PreDispatch {
        intent_digest: String,
        action: String,
        principal: String,
    },
    PostExecution {
        intent_digest: String,
        authorization_ref: String,
        outcome: String,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub seq: u64,
    pub entry_hash: String,
    pub prev_hash: String,
    pub signature: String,
    pub public_key: String,
    pub stage: String,
    pub estop_active: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClampedActuation {
    pub torque_nm: f64,
    pub velocity_radps: f64,
    pub position_rad: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyPlaneResponse {
    pub ok: bool,
    pub allowed: bool,
    pub pid: u32,
    pub stage: String,
    pub estop_active: bool,
    pub audit_healthy: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub elapsed_since_heartbeat_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clamped: Option<ClampedActuation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<AuditReceipt>,
}
