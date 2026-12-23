//! Adaptador persistente SQLite WAL de checkpoints cognitivos e coordenador
//! de rollback em duas fases acoplado ao kill-switch L2 persistido.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Read-only opaque handle returned to Python callers. Contains no mutable state payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointHandle {
    pub checkpoint_id: String,
    pub handle_token: String,
    pub digest: String,
    pub layer_names: Vec<String>,
}

/// Phase-1 rollback payload emitted by the Rust coordinator after verifying
/// kill-switch status, stored BLAKE3 integrity, and complete layer coverage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreparedRollback {
    pub rollback_id: i64,
    pub handle: CheckpointHandle,
    pub layer_states: Value,
    pub expected_live_digest: String,
}

/// Persisted verification receipt recorded in SQLite WAL after Phase-2 digest check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackVerificationReceipt {
    pub rollback_id: i64,
    pub handle: CheckpointHandle,
    pub observed_live_digest: String,
    pub verified: bool,
}

/// Observed state of the persisted L2 kill switch in the checkpoint SQLite WAL database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointKillSwitchStatus {
    pub engaged: bool,
    pub epoch: u64,
    pub reason: String,
    pub updated_by: String,
}

/// Deterministic fail-closed errors returned by [`SqliteCheckpointStore`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    #[error("L2 kill switch engaged: {reason}")]
    KillSwitchEngaged { reason: String },
    #[error("L2 kill switch state unavailable or corrupted: {reason}")]
    KillSwitchUnavailable { reason: String },
    #[error("invalid checkpoint_id: {0}")]
    InvalidCheckpointId(String),
    #[error("invalid layer_states payload: {0}")]
    InvalidLayerStates(String),
    #[error("checkpoint '{0}' already exists")]
    DuplicateCheckpoint(String),
    #[error("checkpoint '{0}' not found")]
    CheckpointNotFound(String),
    #[error("checkpoint '{checkpoint_id}' failed BLAKE3 integrity verification: {reason}")]
    IntegrityViolation {
        checkpoint_id: String,
        reason: String,
    },
    #[error("incomplete layer coverage before restore; missing layers: {missing_layers:?}")]
    MissingLayerCoverage { missing_layers: Vec<String> },
    #[error("post-restore digest mismatch (expected {expected}, observed {observed}); compensated={compensated}")]
    PostRestoreDigestMismatch {
        expected: String,
        observed: String,
        compensated: bool,
    },
    #[error("uncompensated split-brain rollback failure engaged L2 kill switch (epoch={kill_switch_epoch}): {reason}")]
    SplitBrainKillSwitchEngaged {
        reason: String,
        kill_switch_epoch: u64,
    },
    #[error("rollback journal entry {0} not found or not in PREPARED phase")]
    InvalidRollbackPhase(i64),
    #[error("AGI invariant gate rejected step: {0}")]
    AgiGateRejected(String),
    #[error("checkpoint storage error: {0}")]
    Storage(String),
}

/// Compute the canonical `blake3:<64hex>` digest over a `layer_states` JSON object.
pub fn compute_layer_states_digest(_layer_states: &Value) -> Result<String, CheckpointError> {
    todo!("implementação movida no commit 2")
}

/// Compute the canonical `blake3:<64hex>` digest binding `checkpoint_id` and `layer_states`.
pub fn compute_checkpoint_digest(
    _checkpoint_id: &str,
    _layer_states: &Value,
) -> Result<String, CheckpointError> {
    todo!("implementação movida no commit 2")
}

/// Derive a deterministic opaque handle token from `checkpoint_id` and `payload_digest`.
pub fn compute_checkpoint_handle_token(_checkpoint_id: &str, _payload_digest: &str) -> String {
    todo!("implementação movida no commit 2")
}

/// Persistent SQLite WAL checkpoint store and two-phase rollback coordinator
/// bound directly to the L2 persisted kill switch (`kill_switch_model::decide_toggle`).
pub struct SqliteCheckpointStore {
    #[allow(dead_code)]
    conn: rusqlite::Connection,
}

impl SqliteCheckpointStore {
    /// Open or initialize a durable SQLite WAL checkpoint store on disk.
    pub fn open(_path: &std::path::Path, _busy_timeout_ms: u64) -> Result<Self, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Observe the current persisted L2 kill switch status.
    pub fn kill_switch_status(&self) -> Result<CheckpointKillSwitchStatus, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Engage the persisted L2 kill switch via `kill_switch_model::decide_toggle()`.
    pub fn engage_kill_switch_on_failure(
        &mut self,
        _operator: &str,
        _reason: &str,
        _now_ns: i64,
    ) -> Result<u64, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Return the currently active read-only [`CheckpointHandle`], if any.
    pub fn active_handle(&self) -> Result<Option<CheckpointHandle>, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Save an immutable canonical BLAKE3-verified checkpoint into SQLite WAL and
    /// return a read-only opaque [`CheckpointHandle`].
    pub fn save_checkpoint(
        &mut self,
        _checkpoint_id: &str,
        _layer_states: &Value,
        _now: i64,
    ) -> Result<CheckpointHandle, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Phase 1 of two-phase rollback: verifies kill-switch status, recomputes and
    /// validates the stored BLAKE3 digest, and enforces complete layer coverage
    /// BEFORE any live layer mutates.
    pub fn prepare_rollback(
        &mut self,
        _checkpoint_id: &str,
        _available_layers: &[String],
        _now: i64,
    ) -> Result<PreparedRollback, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Phase 2 of two-phase rollback: verifies the post-restore live-state BLAKE3
    /// digest against the target checkpoint. On restore error or digest mismatch,
    /// verifies whether compensation restored the pre-restore live digest; if live
    /// state remains inconsistent, engages the persisted L2 kill switch via
    /// `kill_switch_model::decide_toggle()`.
    pub fn complete_rollback(
        &mut self,
        _prepared: &PreparedRollback,
        _observed_live_states: Result<&Value, &str>,
        _compensation_live_states: Option<(&Value, &str)>,
        _now: i64,
    ) -> Result<RollbackVerificationReceipt, CheckpointError> {
        todo!("implementação movida no commit 2")
    }

    /// Execute a full two-phase rollback with automatic compensation and L2 kill-switch
    /// engagement on uncompensated split-brain.
    pub fn execute_two_phase_rollback<ApplyFn, CaptureFn>(
        &mut self,
        _checkpoint_id: &str,
        _available_layers: &[String],
        _pre_restore_live_states: &Value,
        _apply_fn: ApplyFn,
        _capture_fn: CaptureFn,
        _now: i64,
    ) -> Result<RollbackVerificationReceipt, CheckpointError>
    where
        ApplyFn: FnMut(&Value) -> Result<(), String>,
        CaptureFn: FnMut() -> Result<Value, String>,
    {
        todo!("implementação movida no commit 2")
    }

    /// Evaluate `AgiGateBinding` against formal metrics; if rejected, execute a
    /// verified two-phase rollback to `checkpoint_id` (engaging the L2 kill switch
    /// if rollback leaves split-brain state).
    #[allow(clippy::too_many_arguments)]
    pub fn enforce_agi_gate_or_rollback<ApplyFn, CaptureFn>(
        &mut self,
        _agi_gate: &crate::agi_gate::AgiGateBinding,
        _metrics: &crate::agi_gate::AgiAuthorizationMetrics,
        _checkpoint_id: &str,
        _available_layers: &[String],
        _pre_restore_live_states: &Value,
        _apply_fn: ApplyFn,
        _capture_fn: CaptureFn,
        _now: i64,
    ) -> Result<(), CheckpointError>
    where
        ApplyFn: FnMut(&Value) -> Result<(), String>,
        CaptureFn: FnMut() -> Result<Value, String>,
    {
        todo!("implementação movida no commit 2")
    }
}
