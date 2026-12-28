//! Contratos de wire protocol IPC, decodificação estrita F0.1, digest/tokens
//! de checkpoint e tipos de proposta/erro da ponte cognitiva Rust-Python.

use std::collections::BTreeMap;
use std::time::Duration;

use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::acal::{
    scan_strict_f01_json_slice, validate_acal_telemetry_ipc_keys, AcalLesionMode, AcalSchemaError,
    AcalTelemetryIpc,
};
use crate::TelemetryInput;

#[derive(Debug, Serialize)]
pub(crate) struct WorkerRequest<'a> {
    pub(crate) backend: &'static str,
    pub(crate) telemetry: &'a TelemetryInput,
    pub(crate) external_goal: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) acal_lesion: Option<AcalLesionMode>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SnapshotWorkerRequest<'a> {
    pub(crate) op: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) telemetry: Option<&'a TelemetryInput>,
    pub(crate) advance_step: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) external_goal: Option<&'a str>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RestoreWorkerRequest<'a> {
    pub(crate) op: &'static str,
    pub(crate) checkpoint_handle: &'a str,
    pub(crate) target_layer_states: &'a BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) simulate_corrupt_layer: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerResponse {
    pub(crate) anchor: String,
    pub(crate) action: String,
    pub(crate) saturation: f64,
    pub(crate) goal: String,
    pub(crate) prediction_error: f64,
    pub(crate) horizon: u32,
    #[serde(default)]
    #[allow(dead_code)]
    l4_gate: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    backend: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    scenario_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    world_model_forecast: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    world_model_record: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    worker_record: Option<Value>,
    #[serde(default)]
    pub(crate) acal_telemetry: Option<AcalTelemetryIpc>,
    #[serde(default)]
    pub(crate) env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotWorkerResponse {
    pub(crate) layer_names: Vec<String>,
    pub(crate) layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    #[allow(dead_code)]
    live_state_digest: Option<String>,
    #[serde(default)]
    pub(crate) env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreWorkerResponse {
    pub(crate) checkpoint_handle: String,
    pub(crate) restored_layer_names: Vec<String>,
    pub(crate) post_restore_layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    #[allow(dead_code)]
    post_restore_digest: Option<String>,
    #[serde(default)]
    pub(crate) env_keys_seen: Vec<String>,
}

/// Decodifica um payload JSON IPC sob disciplina estrita F0.1 (UTF-8 válido,
/// sem chaves duplicadas nem colisões Unicode NFC em qualquer profundidade).
pub fn decode_strict_f01_json_slice<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, BridgeError> {
    let text = scan_strict_f01_json_slice(bytes).map_err(BridgeError::InvalidResponse)?;
    serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))
}

pub(crate) fn decode_strict_worker_response(bytes: &[u8]) -> Result<WorkerResponse, BridgeError> {
    let text = scan_strict_f01_json_slice(bytes).map_err(BridgeError::InvalidResponse)?;
    let raw: Value =
        serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
    if let Some(Value::Object(acal_obj)) = raw.get("acal_telemetry") {
        validate_acal_telemetry_ipc_keys(acal_obj)?;
    }
    serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))
}

/// Read-only opaque checkpoint handle token issued by Rust authority for Python IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointHandleToken {
    pub checkpoint_id: String,
    pub handle_token: String,
    pub live_state_digest: Digest32,
    pub layer_names: Vec<String>,
}

/// Canonical layer snapshot captured from the isolated Python worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerSnapshot {
    pub layer_names: Vec<String>,
    pub layer_states: BTreeMap<String, Value>,
    pub live_state_digest: Digest32,
    pub env_keys_seen: Vec<String>,
}

/// Verified post-restore outcome returned by the isolated Python worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub checkpoint_handle: String,
    pub restored_layer_names: Vec<String>,
    pub post_restore_layer_states: BTreeMap<String, Value>,
    pub post_restore_digest: Digest32,
    pub env_keys_seen: Vec<String>,
}

/// Computes the canonical BLAKE3 digest over a sorted layer-state map.
pub fn compute_layer_states_digest(
    layer_states: &BTreeMap<String, Value>,
) -> Result<Digest32, BridgeError> {
    let canonical = serde_json::to_vec(layer_states)
        .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
    Ok(Digest32::blake3(
        b"AKG:COGNITIVE:LAYER-STATE:v1\0",
        &canonical,
    ))
}

/// Issues a read-only opaque `CheckpointHandleToken` bound to `checkpoint_id` and `live_state_digest`.
pub fn issue_checkpoint_handle_token(
    checkpoint_id: &str,
    layer_states: &BTreeMap<String, Value>,
) -> Result<CheckpointHandleToken, BridgeError> {
    let live_state_digest = compute_layer_states_digest(layer_states)?;
    let handle_payload = format!("{checkpoint_id}|{}", live_state_digest.to_hex());
    let handle_digest = Digest32::blake3(
        b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0",
        handle_payload.as_bytes(),
    );
    Ok(CheckpointHandleToken {
        checkpoint_id: checkpoint_id.to_string(),
        handle_token: format!("chk:{}", handle_digest.to_hex()),
        live_state_digest,
        layer_names: layer_states.keys().cloned().collect(),
    })
}

/// Proposal returned by the cognitive bridge. Proposals are never authorizations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveProposal {
    pub anchor: String,
    pub action: String,
    pub saturation: f64,
    pub goal: String,
    pub prediction_error: f64,
    pub horizon: u32,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub env_keys_seen: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_telemetry: Option<AcalTelemetryIpc>,
    pub proposal_digest: Digest32,
}

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("failed to spawn python cognition worker: {0}")]
    SpawnFailed(String),
    #[error("python cognition worker exceeded wall-clock timeout ({0:?})")]
    Timeout(Duration),
    #[error("python cognition worker exited unsuccessfully: {0}")]
    WorkerFailed(String),
    #[error("python cognition worker returned invalid response: {0}")]
    InvalidResponse(String),
    #[error("telemetria IPC ACAL inválida (fail-closed): {0}")]
    AcalSchema(#[from] AcalSchemaError),
    #[error("sidecar Unix socket transport failed: {0}")]
    SidecarTransport(String),
    #[error("sidecar circuit breaker open (cooldown remaining: {remaining:?})")]
    CircuitOpen { remaining: Duration },
    #[error(
        "post-restore live-state digest mismatch: expected {expected:?}, observed {observed:?}"
    )]
    DigestMismatch {
        expected: Digest32,
        observed: Digest32,
    },
}
