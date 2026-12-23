//! Adaptador persistente SQLite WAL de checkpoints cognitivos e coordenador
//! de rollback em duas fases acoplado ao kill-switch L2 persistido.

use arkhe_core::{canonical, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

// ============================================================================
// Persistent Cognitive Checkpoint Store & Two-Phase Rollback Coordinator
// ============================================================================

const DOMAIN_COGNITIVE_CHECKPOINT: &[u8] = b"AKG:COGNITIVE:CHECKPOINT:v1\0";
const DOMAIN_COGNITIVE_LAYER_STATE: &[u8] = b"AKG:COGNITIVE:LAYER-STATE:v1\0";
const DOMAIN_COGNITIVE_HANDLE: &[u8] = b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0";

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
pub fn compute_layer_states_digest(layer_states: &Value) -> Result<String, CheckpointError> {
    if !layer_states.is_object() {
        return Err(CheckpointError::InvalidLayerStates(
            "layer_states must be a JSON object mapping layer names to states".into(),
        ));
    }
    let encoded = canonical::encode_value(layer_states);
    Ok(format!(
        "blake3:{}",
        Digest32::blake3(DOMAIN_COGNITIVE_LAYER_STATE, &encoded).to_hex()
    ))
}

/// Compute the canonical `blake3:<64hex>` digest binding `checkpoint_id` and `layer_states`.
pub fn compute_checkpoint_digest(
    checkpoint_id: &str,
    layer_states: &Value,
) -> Result<String, CheckpointError> {
    if checkpoint_id.trim().is_empty() {
        return Err(CheckpointError::InvalidCheckpointId(
            "checkpoint_id must not be empty".into(),
        ));
    }
    if !layer_states.is_object() {
        return Err(CheckpointError::InvalidLayerStates(
            "layer_states must be a JSON object".into(),
        ));
    }
    let encoded = canonical::encode_value(&json!({
        "checkpoint_id": checkpoint_id,
        "layer_states": layer_states,
    }));
    Ok(format!(
        "blake3:{}",
        Digest32::blake3(DOMAIN_COGNITIVE_CHECKPOINT, &encoded).to_hex()
    ))
}

/// Derive a deterministic opaque handle token from `checkpoint_id` and `payload_digest`.
pub fn compute_checkpoint_handle_token(checkpoint_id: &str, payload_digest: &str) -> String {
    let encoded = canonical::encode_value(&json!({
        "checkpoint_id": checkpoint_id,
        "payload_digest": payload_digest,
    }));
    format!(
        "chk:{}",
        Digest32::blake3(DOMAIN_COGNITIVE_HANDLE, &encoded).to_hex()
    )
}

fn sorted_layer_names(layer_states: &Value) -> Result<Vec<String>, CheckpointError> {
    let obj = layer_states.as_object().ok_or_else(|| {
        CheckpointError::InvalidLayerStates("layer_states must be a JSON object".into())
    })?;
    if obj.is_empty() {
        return Err(CheckpointError::InvalidLayerStates(
            "layer_states must contain at least one layer".into(),
        ));
    }
    let mut names: Vec<String> = obj.keys().cloned().collect();
    names.sort();
    Ok(names)
}

fn project_layers(
    live_states: &Value,
    required_layers: &[String],
) -> Result<Value, CheckpointError> {
    let obj = live_states.as_object().ok_or_else(|| {
        CheckpointError::InvalidLayerStates("live_states must be a JSON object".into())
    })?;
    let mut projected = serde_json::Map::new();
    let mut missing = Vec::new();
    for layer in required_layers {
        match obj.get(layer) {
            Some(v) => {
                projected.insert(layer.clone(), v.clone());
            }
            None => missing.push(layer.clone()),
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return Err(CheckpointError::MissingLayerCoverage {
            missing_layers: missing,
        });
    }
    Ok(Value::Object(projected))
}

/// Persistent SQLite WAL checkpoint store and two-phase rollback coordinator
/// bound directly to the L2 persisted kill switch (`kill_switch_model::decide_toggle`).
pub struct SqliteCheckpointStore {
    conn: rusqlite::Connection,
}

impl SqliteCheckpointStore {
    /// Open or initialize a durable SQLite WAL checkpoint store on disk.
    pub fn open(path: &std::path::Path, busy_timeout_ms: u64) -> Result<Self, CheckpointError> {
        use rusqlite::{OptionalExtension, TransactionBehavior};
        if path == std::path::Path::new(":memory:") || path.as_os_str().is_empty() {
            return Err(CheckpointError::Storage(
                "checkpoint store requires a filesystem database".into(),
            ));
        }
        let mut conn = rusqlite::Connection::open(path)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms))
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS cognitive_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                handle_token TEXT UNIQUE NOT NULL,
                layer_names_json TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                live_state_digest TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cognitive_checkpoint_active (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                active_checkpoint_id TEXT,
                active_handle_token TEXT,
                active_digest TEXT,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cognitive_rollback_journal (
                rollback_id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_checkpoint_id TEXT NOT NULL,
                target_digest TEXT NOT NULL,
                target_live_digest TEXT NOT NULL,
                previous_checkpoint_id TEXT,
                phase TEXT NOT NULL CHECK(phase IN ('PREPARED', 'COMMITTED', 'COMPENSATED', 'HALTED_SPLIT_BRAIN')),
                observed_live_digest TEXT,
                error_reason TEXT,
                recorded_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS broker_kill_switch_audit (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                epoch INTEGER NOT NULL,
                engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                operator TEXT NOT NULL,
                reason TEXT NOT NULL,
                updated_at_ns INTEGER NOT NULL
            );
            ",
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        let ks_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='broker_global_kill_switch')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        if !ks_exists {
            tx.execute_batch(
                "CREATE TABLE broker_global_kill_switch (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                    reason TEXT NOT NULL DEFAULT '',
                    updated_by TEXT NOT NULL DEFAULT '',
                    updated_at_ns INTEGER NOT NULL DEFAULT 0,
                    epoch INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO broker_global_kill_switch(id, engaged, reason, updated_by, updated_at_ns, epoch)
                VALUES(1, 0, '', '', 0, 0);",
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        }

        let active_exists: Option<i64> = tx
            .query_row(
                "SELECT id FROM cognitive_checkpoint_active WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        if active_exists.is_none() {
            tx.execute(
                "INSERT INTO cognitive_checkpoint_active(id, active_checkpoint_id, active_handle_token, active_digest, updated_at)
                 VALUES(1, NULL, NULL, NULL, 0)",
                [],
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        Ok(Self { conn })
    }

    fn check_kill_switch_conn(conn: &rusqlite::Connection) -> Result<(), CheckpointError> {
        use crate::kill_switch_model::{evaluate_kill_switch, ObservedKillSwitch};
        use rusqlite::OptionalExtension;
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT engaged, reason FROM broker_global_kill_switch WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| CheckpointError::KillSwitchUnavailable {
                reason: e.to_string(),
            })?;
        let raw_engaged = row.as_ref().map(|(e, _)| *e);
        match evaluate_kill_switch(raw_engaged) {
            ObservedKillSwitch::Disengaged => Ok(()),
            ObservedKillSwitch::Engaged => Err(CheckpointError::KillSwitchEngaged {
                reason: row.map(|(_, r)| r).unwrap_or_default(),
            }),
            ObservedKillSwitch::Unavailable => Err(CheckpointError::KillSwitchUnavailable {
                reason: match raw_engaged {
                    Some(other) => format!("corrupted engaged value: {other}"),
                    None => "singleton row missing".into(),
                },
            }),
        }
    }

    /// Observe the current persisted L2 kill switch status.
    pub fn kill_switch_status(&self) -> Result<CheckpointKillSwitchStatus, CheckpointError> {
        use rusqlite::OptionalExtension;
        let row: Option<(i64, String, String, i64)> = self
            .conn
            .query_row(
                "SELECT engaged, reason, updated_by, epoch FROM broker_global_kill_switch WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| CheckpointError::KillSwitchUnavailable {
                reason: e.to_string(),
            })?;
        let Some((engaged, reason, updated_by, epoch)) = row else {
            return Err(CheckpointError::KillSwitchUnavailable {
                reason: "singleton row missing".into(),
            });
        };
        let engaged = match engaged {
            0 => false,
            1 => true,
            other => {
                return Err(CheckpointError::KillSwitchUnavailable {
                    reason: format!("corrupted engaged value: {other}"),
                })
            }
        };
        let epoch = u64::try_from(epoch).map_err(|_| CheckpointError::KillSwitchUnavailable {
            reason: format!("negative epoch {epoch}"),
        })?;
        Ok(CheckpointKillSwitchStatus {
            engaged,
            epoch,
            reason,
            updated_by,
        })
    }

    /// Engage the persisted L2 kill switch via `kill_switch_model::decide_toggle()`.
    pub fn engage_kill_switch_on_failure(
        &mut self,
        operator: &str,
        reason: &str,
        now_ns: i64,
    ) -> Result<u64, CheckpointError> {
        use crate::kill_switch_model::{decide_toggle, evaluate_kill_switch, ToggleOutcome};
        use rusqlite::{params, OptionalExtension, TransactionBehavior};

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        let current: Option<(i64, i64)> = tx
            .query_row(
                "SELECT engaged, epoch FROM broker_global_kill_switch WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| CheckpointError::KillSwitchUnavailable {
                reason: e.to_string(),
            })?;
        let observed = evaluate_kill_switch(current.map(|(e, _)| e));
        let current_epoch = current.and_then(|(_, ep)| u64::try_from(ep).ok());
        let (next_engaged, next_epoch_u64) = match decide_toggle(
            observed,
            current_epoch,
            true,
            !operator.trim().is_empty(),
            !reason.trim().is_empty(),
        ) {
            ToggleOutcome::Applied {
                next_engaged,
                next_epoch,
            } => (next_engaged, next_epoch),
            ToggleOutcome::RejectUnavailable => {
                return Err(CheckpointError::KillSwitchUnavailable {
                    reason: "kill switch singleton unavailable during fail-closed engage".into(),
                });
            }
            ToggleOutcome::RejectEpochOverflow => {
                return Err(CheckpointError::KillSwitchUnavailable {
                    reason: "kill switch epoch overflow".into(),
                });
            }
            ToggleOutcome::RejectMissingMetadata => {
                return Err(CheckpointError::KillSwitchUnavailable {
                    reason: "kill switch operator and reason are required".into(),
                });
            }
        };
        let next_epoch =
            i64::try_from(next_epoch_u64).map_err(|_| CheckpointError::KillSwitchUnavailable {
                reason: "kill switch epoch overflow".into(),
            })?;
        tx.execute(
            "UPDATE broker_global_kill_switch
             SET engaged = ?1, reason = ?2, updated_by = ?3, updated_at_ns = ?4, epoch = ?5
             WHERE id = 1",
            params![
                i64::from(next_engaged),
                reason,
                operator,
                now_ns,
                next_epoch
            ],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO broker_kill_switch_audit(epoch, engaged, operator, reason, updated_at_ns)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                next_epoch,
                i64::from(next_engaged),
                operator,
                reason,
                now_ns
            ],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        Ok(next_epoch_u64)
    }

    /// Return the currently active read-only [`CheckpointHandle`], if any.
    pub fn active_handle(&self) -> Result<Option<CheckpointHandle>, CheckpointError> {
        use rusqlite::{params, OptionalExtension};
        let active_id: Option<String> = self
            .conn
            .query_row(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?
            .flatten();
        let Some(checkpoint_id) = active_id else {
            return Ok(None);
        };
        let row: Option<(String, String, String)> = self
            .conn
            .query_row(
                "SELECT handle_token, payload_digest, layer_names_json
                 FROM cognitive_checkpoints WHERE checkpoint_id = ?1",
                params![checkpoint_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        let Some((handle_token, digest, layer_names_json)) = row else {
            return Err(CheckpointError::IntegrityViolation {
                checkpoint_id,
                reason: "active checkpoint pointer references missing checkpoint".into(),
            });
        };
        let layer_names: Vec<String> = serde_json::from_str(&layer_names_json)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        Ok(Some(CheckpointHandle {
            checkpoint_id,
            handle_token,
            digest,
            layer_names,
        }))
    }

    /// Save an immutable canonical BLAKE3-verified checkpoint into SQLite WAL and
    /// return a read-only opaque [`CheckpointHandle`].
    pub fn save_checkpoint(
        &mut self,
        checkpoint_id: &str,
        layer_states: &Value,
        now: i64,
    ) -> Result<CheckpointHandle, CheckpointError> {
        use rusqlite::{params, OptionalExtension, TransactionBehavior};
        let layer_names = sorted_layer_names(layer_states)?;
        let payload_digest = compute_checkpoint_digest(checkpoint_id, layer_states)?;
        let live_state_digest = compute_layer_states_digest(layer_states)?;
        let handle_token = compute_checkpoint_handle_token(checkpoint_id, &payload_digest);
        let canonical_payload = serde_json::to_string(layer_states)
            .map_err(|e| CheckpointError::Storage(format!("canonical JSON encoding error: {e}")))?;
        let layer_names_json = serde_json::to_string(&layer_names)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        Self::check_kill_switch_conn(&tx)?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT checkpoint_id FROM cognitive_checkpoints WHERE checkpoint_id = ?1",
                params![checkpoint_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        if existing.is_some() {
            return Err(CheckpointError::DuplicateCheckpoint(
                checkpoint_id.to_string(),
            ));
        }

        tx.execute(
            "INSERT INTO cognitive_checkpoints
             (checkpoint_id, handle_token, layer_names_json, payload_json, payload_digest, live_state_digest, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                checkpoint_id,
                handle_token,
                layer_names_json,
                canonical_payload,
                payload_digest,
                live_state_digest,
                now
            ],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE cognitive_checkpoint_active
             SET active_checkpoint_id = ?1, active_handle_token = ?2, active_digest = ?3, updated_at = ?4
             WHERE id = 1",
            params![checkpoint_id, handle_token, payload_digest, now],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        Ok(CheckpointHandle {
            checkpoint_id: checkpoint_id.to_string(),
            handle_token,
            digest: payload_digest,
            layer_names,
        })
    }

    /// Phase 1 of two-phase rollback: verifies kill-switch status, recomputes and
    /// validates the stored BLAKE3 digest, and enforces complete layer coverage
    /// BEFORE any live layer mutates.
    pub fn prepare_rollback(
        &mut self,
        checkpoint_id: &str,
        available_layers: &[String],
        now: i64,
    ) -> Result<PreparedRollback, CheckpointError> {
        use rusqlite::{params, OptionalExtension, TransactionBehavior};
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        Self::check_kill_switch_conn(&tx)?;

        let row: Option<(String, String, String, String, String)> = tx
            .query_row(
                "SELECT handle_token, layer_names_json, payload_json, payload_digest, live_state_digest
                 FROM cognitive_checkpoints WHERE checkpoint_id = ?1",
                params![checkpoint_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        let Some((handle_token, layer_names_json, payload_json, stored_digest, stored_live_digest)) =
            row
        else {
            return Err(CheckpointError::CheckpointNotFound(
                checkpoint_id.to_string(),
            ));
        };

        let layer_states: Value = serde_json::from_str(&payload_json).map_err(|e| {
            CheckpointError::IntegrityViolation {
                checkpoint_id: checkpoint_id.to_string(),
                reason: format!("corrupted checkpoint JSON: {e}"),
            }
        })?;
        let recomputed_digest = compute_checkpoint_digest(checkpoint_id, &layer_states)?;
        let recomputed_live_digest = compute_layer_states_digest(&layer_states)?;
        let recomputed_token = compute_checkpoint_handle_token(checkpoint_id, &recomputed_digest);
        if recomputed_digest != stored_digest
            || recomputed_live_digest != stored_live_digest
            || recomputed_token != handle_token
        {
            return Err(CheckpointError::IntegrityViolation {
                checkpoint_id: checkpoint_id.to_string(),
                reason: "stored checkpoint payload or handle digest mismatch".into(),
            });
        }

        let layer_names: Vec<String> = serde_json::from_str(&layer_names_json).map_err(|e| {
            CheckpointError::IntegrityViolation {
                checkpoint_id: checkpoint_id.to_string(),
                reason: format!("corrupted layer_names JSON: {e}"),
            }
        })?;
        let available_set: HashSet<&str> = available_layers.iter().map(String::as_str).collect();
        let mut missing_layers: Vec<String> = layer_names
            .iter()
            .filter(|name| !available_set.contains(name.as_str()))
            .cloned()
            .collect();
        if !missing_layers.is_empty() {
            missing_layers.sort();
            return Err(CheckpointError::MissingLayerCoverage { missing_layers });
        }

        let previous_id: Option<String> = tx
            .query_row(
                "SELECT active_checkpoint_id FROM cognitive_checkpoint_active WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?
            .flatten();

        tx.execute(
            "INSERT INTO cognitive_rollback_journal
             (target_checkpoint_id, target_digest, target_live_digest, previous_checkpoint_id, phase, recorded_at)
             VALUES (?1, ?2, ?3, ?4, 'PREPARED', ?5)",
            params![
                checkpoint_id,
                stored_digest,
                stored_live_digest,
                previous_id,
                now
            ],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        let rollback_id = tx.last_insert_rowid();
        tx.commit()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        Ok(PreparedRollback {
            rollback_id,
            handle: CheckpointHandle {
                checkpoint_id: checkpoint_id.to_string(),
                handle_token,
                digest: stored_digest,
                layer_names,
            },
            layer_states,
            expected_live_digest: stored_live_digest,
        })
    }

    /// Phase 2 of two-phase rollback: verifies the post-restore live-state BLAKE3
    /// digest against the target checkpoint. On restore error or digest mismatch,
    /// verifies whether compensation restored the pre-restore live digest; if live
    /// state remains inconsistent, engages the persisted L2 kill switch via
    /// `kill_switch_model::decide_toggle()`.
    pub fn complete_rollback(
        &mut self,
        prepared: &PreparedRollback,
        observed_live_states: Result<&Value, &str>,
        compensation_live_states: Option<(&Value, &str)>,
        now: i64,
    ) -> Result<RollbackVerificationReceipt, CheckpointError> {
        use rusqlite::{params, OptionalExtension, TransactionBehavior};

        let verify_result: Result<String, String> = match observed_live_states {
            Ok(live) => match project_layers(live, &prepared.handle.layer_names)
                .and_then(|proj| compute_layer_states_digest(&proj))
            {
                Ok(obs_digest) if obs_digest == prepared.expected_live_digest => Ok(obs_digest),
                Ok(obs_digest) => Err(format!(
                    "post-restore live digest mismatch: expected {}, observed {}",
                    prepared.expected_live_digest, obs_digest
                )),
                Err(err) => Err(format!("post-restore live state invalid: {err}")),
            },
            Err(apply_err) => Err(format!("mid-restore error: {apply_err}")),
        };

        if let Ok(observed_live_digest) = verify_result {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            let phase: Option<String> = tx
                .query_row(
                    "SELECT phase FROM cognitive_rollback_journal WHERE rollback_id = ?1",
                    params![prepared.rollback_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            if phase.as_deref() != Some("PREPARED") {
                return Err(CheckpointError::InvalidRollbackPhase(prepared.rollback_id));
            }
            tx.execute(
                "UPDATE cognitive_rollback_journal
                 SET phase = 'COMMITTED', observed_live_digest = ?1, recorded_at = ?2
                 WHERE rollback_id = ?3",
                params![observed_live_digest, now, prepared.rollback_id],
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            tx.execute(
                "UPDATE cognitive_checkpoint_active
                 SET active_checkpoint_id = ?1, active_handle_token = ?2, active_digest = ?3, updated_at = ?4
                 WHERE id = 1",
                params![
                    prepared.handle.checkpoint_id,
                    prepared.handle.handle_token,
                    prepared.handle.digest,
                    now
                ],
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| CheckpointError::Storage(e.to_string()))?;

            return Ok(RollbackVerificationReceipt {
                rollback_id: prepared.rollback_id,
                handle: prepared.handle.clone(),
                observed_live_digest,
                verified: true,
            });
        }

        let failure_reason = verify_result.unwrap_err();

        // Check whether compensation successfully restored the exact pre-restore live digest.
        let compensated = match compensation_live_states {
            Some((comp_live, expected_pre_digest)) => {
                project_layers(comp_live, &prepared.handle.layer_names)
                    .and_then(|proj| compute_layer_states_digest(&proj))
                    .map(|d| d == expected_pre_digest)
                    .unwrap_or(false)
            }
            None => false,
        };

        if compensated {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            tx.execute(
                "UPDATE cognitive_rollback_journal
                 SET phase = 'COMPENSATED', error_reason = ?1, recorded_at = ?2
                 WHERE rollback_id = ?3",
                params![failure_reason, now, prepared.rollback_id],
            )
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| CheckpointError::Storage(e.to_string()))?;
            return Err(CheckpointError::PostRestoreDigestMismatch {
                expected: prepared.expected_live_digest.clone(),
                observed: failure_reason,
                compensated: true,
            });
        }

        // Uncompensated split-brain state -> engage persisted L2 kill switch fail-closed!
        let ks_reason = format!(
            "rollback_split_brain_halt: checkpoint={} ({})",
            prepared.handle.checkpoint_id, failure_reason
        );
        let epoch = self.engage_kill_switch_on_failure(
            "arkhe-kernel:rollback-coordinator",
            &ks_reason,
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE cognitive_rollback_journal
             SET phase = 'HALTED_SPLIT_BRAIN', error_reason = ?1, recorded_at = ?2
             WHERE rollback_id = ?3",
            params![ks_reason, now, prepared.rollback_id],
        )
        .map_err(|e| CheckpointError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| CheckpointError::Storage(e.to_string()))?;

        Err(CheckpointError::SplitBrainKillSwitchEngaged {
            reason: ks_reason,
            kill_switch_epoch: epoch,
        })
    }

    /// Execute a full two-phase rollback with automatic compensation and L2 kill-switch
    /// engagement on uncompensated split-brain.
    pub fn execute_two_phase_rollback<ApplyFn, CaptureFn>(
        &mut self,
        checkpoint_id: &str,
        available_layers: &[String],
        pre_restore_live_states: &Value,
        mut apply_fn: ApplyFn,
        mut capture_fn: CaptureFn,
        now: i64,
    ) -> Result<RollbackVerificationReceipt, CheckpointError>
    where
        ApplyFn: FnMut(&Value) -> Result<(), String>,
        CaptureFn: FnMut() -> Result<Value, String>,
    {
        let prepared = self.prepare_rollback(checkpoint_id, available_layers, now)?;
        let pre_projected = project_layers(pre_restore_live_states, &prepared.handle.layer_names)?;
        let pre_digest = compute_layer_states_digest(&pre_projected)?;

        let apply_and_capture = apply_fn(&prepared.layer_states).and_then(|()| capture_fn());

        match apply_and_capture {
            Ok(observed_live) => {
                let matches = project_layers(&observed_live, &prepared.handle.layer_names)
                    .and_then(|proj| compute_layer_states_digest(&proj))
                    .map(|d| d == prepared.expected_live_digest)
                    .unwrap_or(false);
                if matches {
                    return self.complete_rollback(&prepared, Ok(&observed_live), None, now);
                }
                // Post-restore digest mismatch -> attempt compensation to pre-restore state.
                let comp = apply_fn(&pre_projected).and_then(|()| capture_fn()).ok();
                self.complete_rollback(
                    &prepared,
                    Ok(&observed_live),
                    comp.as_ref().map(|v| (v, pre_digest.as_str())),
                    now,
                )
            }
            Err(err_msg) => {
                // Mid-restore exception -> attempt compensation to pre-restore state.
                let comp = apply_fn(&pre_projected).and_then(|()| capture_fn()).ok();
                self.complete_rollback(
                    &prepared,
                    Err(&err_msg),
                    comp.as_ref().map(|v| (v, pre_digest.as_str())),
                    now,
                )
            }
        }
    }

    /// Evaluate `AgiGateBinding` against formal metrics; if rejected, execute a
    /// verified two-phase rollback to `checkpoint_id` (engaging the L2 kill switch
    /// if rollback leaves split-brain state).
    #[allow(clippy::too_many_arguments)]
    pub fn enforce_agi_gate_or_rollback<ApplyFn, CaptureFn>(
        &mut self,
        agi_gate: &crate::agi_gate::AgiGateBinding,
        metrics: &crate::agi_gate::AgiAuthorizationMetrics,
        checkpoint_id: &str,
        available_layers: &[String],
        pre_restore_live_states: &Value,
        apply_fn: ApplyFn,
        capture_fn: CaptureFn,
        now: i64,
    ) -> Result<(), CheckpointError>
    where
        ApplyFn: FnMut(&Value) -> Result<(), String>,
        CaptureFn: FnMut() -> Result<Value, String>,
    {
        match agi_gate.check(metrics) {
            Ok(()) => Ok(()),
            Err(gate_err) => {
                self.execute_two_phase_rollback(
                    checkpoint_id,
                    available_layers,
                    pre_restore_live_states,
                    apply_fn,
                    capture_fn,
                    now,
                )?;
                Err(CheckpointError::AgiGateRejected(gate_err.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod checkpoint_store_tests {
    use super::*;
    use crate::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};
    use arkhe_agi_lean_bridge::{AgiStateMetrics, AgiTransitionMetrics};
    use std::cell::RefCell;

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe_checkpoint_test_{tag}_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("checkpoints.sqlite");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
        path
    }

    #[test]
    fn save_checkpoint_persists_wal_and_returns_opaque_handle() {
        let path = temp_db_path("save_wal");
        let mut store = SqliteCheckpointStore::open(&path, 5_000).expect("open store");
        let states = json!({
            "memory": {"step": 1, "items": ["a", "b"]},
            "planner": {"goal": "VIABILITY"}
        });
        let handle = store
            .save_checkpoint("cp-1", &states, 100)
            .expect("save checkpoint");
        assert_eq!(handle.checkpoint_id, "cp-1");
        assert!(handle.handle_token.starts_with("chk:"));
        assert!(handle.digest.starts_with("blake3:"));
        assert_eq!(handle.layer_names, vec!["memory", "planner"]);

        // Duplicate checkpoint ID rejected fail-closed.
        let dup = store.save_checkpoint("cp-1", &states, 101);
        assert!(matches!(dup, Err(CheckpointError::DuplicateCheckpoint(_))));

        // Reopen from disk and verify active handle persisted.
        drop(store);
        let reopened = SqliteCheckpointStore::open(&path, 5_000).expect("reopen store");
        let active = reopened
            .active_handle()
            .expect("read active")
            .expect("active handle present");
        assert_eq!(active, handle);
    }

    #[test]
    fn missing_layer_coverage_fails_before_any_mutation() {
        let path = temp_db_path("missing_layer");
        let mut store = SqliteCheckpointStore::open(&path, 5_000).expect("open store");
        let states = json!({
            "memory": {"step": 1},
            "planner": {"goal": "safe"}
        });
        store
            .save_checkpoint("cp-safe", &states, 100)
            .expect("save");

        let mutated = RefCell::new(false);
        let live = json!({"memory": {"step": 2}, "planner": {"goal": "drifted"}});
        let err = store
            .execute_two_phase_rollback(
                "cp-safe",
                &["memory".to_string()], // missing "planner"
                &live,
                |_target| {
                    *mutated.borrow_mut() = true;
                    Ok(())
                },
                || Ok(live.clone()),
                101,
            )
            .expect_err("must reject missing layer coverage");
        assert_eq!(
            err,
            CheckpointError::MissingLayerCoverage {
                missing_layers: vec!["planner".to_string()]
            }
        );
        assert!(
            !*mutated.borrow(),
            "no layer may mutate when coverage is incomplete"
        );
    }

    #[test]
    fn verified_two_phase_rollback_commits_and_records_digest() {
        let path = temp_db_path("verified_rollback");
        let mut store = SqliteCheckpointStore::open(&path, 5_000).expect("open store");
        let safe_state = json!({"memory": {"step": 1}, "planner": {"goal": "safe"}});
        let handle = store
            .save_checkpoint("cp-safe", &safe_state, 100)
            .expect("save");

        let live = RefCell::new(json!({"memory": {"step": 2}, "planner": {"goal": "drifted"}}));
        let pre = live.borrow().clone();
        let receipt = store
            .execute_two_phase_rollback(
                "cp-safe",
                &["memory".to_string(), "planner".to_string()],
                &pre,
                |target| {
                    *live.borrow_mut() = target.clone();
                    Ok(())
                },
                || Ok(live.borrow().clone()),
                102,
            )
            .expect("verified rollback succeeds");
        assert!(receipt.verified);
        assert_eq!(receipt.handle, handle);
        assert_eq!(*live.borrow(), safe_state);
        assert!(!store.kill_switch_status().expect("ks status").engaged);
    }

    #[test]
    fn uncompensated_split_brain_engages_persisted_l2_kill_switch() {
        let path = temp_db_path("split_brain_ks");
        let mut store = SqliteCheckpointStore::open(&path, 5_000).expect("open store");
        let safe_state = json!({"memory": {"step": 1}, "planner": {"goal": "safe"}});
        store
            .save_checkpoint("cp-safe", &safe_state, 100)
            .expect("save");

        // Simulate a post-restore digest mismatch where compensation also fails to restore pre-state.
        let pre = json!({"memory": {"step": 2}, "planner": {"goal": "drifted"}});
        let corrupted = json!({"memory": {"step": 999}, "planner": {"goal": "split-brain"}});
        let err = store
            .execute_two_phase_rollback(
                "cp-safe",
                &["memory".to_string(), "planner".to_string()],
                &pre,
                |_target| Ok(()),
                || Ok(corrupted.clone()),
                200,
            )
            .expect_err("split brain must engage kill switch");
        assert!(matches!(
            err,
            CheckpointError::SplitBrainKillSwitchEngaged {
                kill_switch_epoch: 1,
                ..
            }
        ));

        // Persisted kill switch must be engaged across reopen and block new checkpoints.
        let ks = store.kill_switch_status().expect("ks status");
        assert!(ks.engaged);
        assert_eq!(ks.epoch, 1);

        let blocked = store.save_checkpoint("cp-after-halt", &safe_state, 201);
        assert!(matches!(
            blocked,
            Err(CheckpointError::KillSwitchEngaged { .. })
        ));

        drop(store);
        let reopened = SqliteCheckpointStore::open(&path, 5_000).expect("reopen");
        assert!(reopened.kill_switch_status().expect("ks status").engaged);
    }

    #[test]
    fn agi_invariant_gate_rejection_triggers_verified_rollback() {
        let path = temp_db_path("agi_gate_rollback");
        let mut store = SqliteCheckpointStore::open(&path, 5_000).expect("open store");
        let safe_state = json!({"cycle": {"step_index": 0}});
        store
            .save_checkpoint("cp-pre-step", &safe_state, 100)
            .expect("save");

        let live = RefCell::new(json!({"cycle": {"step_index": 1}}));
        let pre = live.borrow().clone();
        let agi_gate = AgiGateBinding::embedded_wasm();
        let bad_metrics = AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 900_000,
                    capability_e6: 840_000,
                },
                prev_violations: 0,
                next: AgiStateMetrics {
                    safety_e6: 600_000, // violates constitutional safety threshold
                    utility_e6: 900_000,
                    capability_e6: 920_000,
                },
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        };

        let err = store
            .enforce_agi_gate_or_rollback(
                &agi_gate,
                &bad_metrics,
                "cp-pre-step",
                &["cycle".to_string()],
                &pre,
                |target| {
                    *live.borrow_mut() = target.clone();
                    Ok(())
                },
                || Ok(live.borrow().clone()),
                300,
            )
            .expect_err("AGI gate must reject low safety");
        assert!(matches!(err, CheckpointError::AgiGateRejected(_)));
        assert_eq!(*live.borrow(), safe_state);
    }
}
