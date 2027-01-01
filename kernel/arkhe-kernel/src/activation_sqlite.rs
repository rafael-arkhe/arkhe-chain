//! Durable SQLite WAL backend for [`arkhe_governance::activation::ActivationStore`].
//!
//! Layer boundary (see `docs/CAMADA-0.md` §4):
//! `arkhe-governance` keeps the activation protocol pure (no clock, no I/O).
//! This module owns the SQLite WAL transaction boundary so that active policy
//! state, single-use proposal consumption, and the durable outbox event advance
//! atomically inside a single `BEGIN IMMEDIATE` transaction with
//! `PRAGMA synchronous = FULL`.

use arkhe_core::CanonicalEncode;
use arkhe_governance::activation::{
    activate, Activated, ActivationError, ActivationEvent, ActivationStore, Active, CommitError,
};
use arkhe_governance::policy_bundle::{SignaturePolicy, SignedPolicyBundle, TrustStore};
use rusqlite::{
    params, Connection, Error as SqliteError, OpenFlags, OptionalExtension, TransactionBehavior,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Controlled crash points for subprocess durability and outbox redelivery tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FaultInjection {
    #[default]
    None,
    BeforeCommit,
    AfterCommitBeforeProjection,
    AfterExternalProjectionBeforeMark,
}

fn trigger_armed_abort(tag: &str) -> ! {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "ARKHE_FAULT_ARMED:{tag}");
    let _ = err.flush();
    std::process::abort();
}

fn format_sqlite_err(err: &SqliteError) -> String {
    match err {
        SqliteError::SqliteFailure(ffi_err, msg) => format!(
            "sqlite error (code={:?}, extended={}): {}",
            ffi_err.code,
            ffi_err.extended_code,
            msg.as_deref().unwrap_or("no message")
        ),
        other => other.to_string(),
    }
}

/// Durable outbox entry written in the same transaction as active state and consumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {
    pub event_seq: u64,
    pub event: ActivationEvent,
    /// Canonical `blake3:<64hex>` digest of `event` (`AKG:POLICY:ACTIVATION:v1\0`).
    pub event_digest: String,
    pub projected: bool,
}

/// Consistent read snapshot of the store for a single `policy_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSnapshot {
    pub active: Option<Active>,
    pub consumed_count: usize,
    pub outbox_events: Vec<OutboxRecord>,
}

/// Errors produced during outbox reconciliation and external projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxError {
    Storage(String),
    IntegrityViolation { seq: u64, reason: String },
    ProjectionFailed { seq: u64, reason: String },
}

impl From<SqliteError> for OutboxError {
    fn from(err: SqliteError) -> Self {
        OutboxError::Storage(format_sqlite_err(&err))
    }
}

/// Active policy record loaded together with its persisted signed bundle,
/// candidate bytes, and committed activation event digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedActiveBundle {
    pub active: Active,
    pub bundle: SignedPolicyBundle,
    pub candidate_bytes: Vec<u8>,
    pub activation_event_digest: String,
}

/// Durable mirror outbox entry retaining a signed governed receipt or checkpoint
/// in local SQLite WAL until it is asynchronously mirrored into `PgWormGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMirrorEnvelope {
    pub seq: u64,
    pub record_hash: [u8; 32],
    pub kind: String,
    pub envelope_json: String,
    pub payload_json: String,
    pub last_error: Option<String>,
    pub created_at: i64,
}

struct StagedBundle {
    bundle_json: String,
    candidate_bytes: Vec<u8>,
    bundle_digest: String,
    candidate_digest: String,
}

/// SQLite WAL-backed durable [`ActivationStore`] with idempotent outbox reconciliation.
pub struct SqliteActivationStore {
    conn: Connection,
    db_path: PathBuf,
    fault: FaultInjection,
    staged_bundle: Option<StagedBundle>,
}

impl SqliteActivationStore {
    /// Open or initialize a durable SQLite WAL activation database on disk.
    ///
    /// Rejects `:memory:` and empty paths because durability across process
    /// crashes requires a filesystem-backed database.
    pub fn open(path: &Path, busy_timeout_ms: u64) -> Result<Self, String> {
        if path == Path::new(":memory:") || path.as_os_str().is_empty() {
            return Err("durable activation store requires a filesystem database".into());
        }
        let mut conn = Connection::open(path).map_err(|e| format_sqlite_err(&e))?;
        conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
            .map_err(|e| format_sqlite_err(&e))?;

        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .map_err(|e| format_sqlite_err(&e))?;
        if !mode.eq_ignore_ascii_case("wal") {
            conn.execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(|e| format_sqlite_err(&e))?;
        }
        conn.execute_batch("PRAGMA synchronous = FULL;")
            .map_err(|e| format_sqlite_err(&e))?;

        let schema_ready: bool = conn
            .query_row(
                "SELECT COUNT(*) = 6 FROM sqlite_master
                 WHERE type = 'table'
                   AND name IN (
                     'activation_active',
                     'activation_consumed',
                     'activation_outbox',
                     'activation_bundles',
                     'review_approvals_consumed',
                     'governed_receipt_mirror_outbox'
                   )",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format_sqlite_err(&e))?;

        if !schema_ready {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format_sqlite_err(&e))?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS activation_active (
                    policy_id TEXT PRIMARY KEY,
                    version INTEGER NOT NULL CHECK(version > 0),
                    candidate_digest TEXT NOT NULL,
                    context_digest TEXT NOT NULL,
                    proposal_id TEXT NOT NULL,
                    activated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activation_consumed (
                    proposal_id TEXT PRIMARY KEY CHECK(length(proposal_id) = 32),
                    policy_id TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activation_outbox (
                    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    policy_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    proposal_id TEXT UNIQUE NOT NULL,
                    previous_candidate_digest TEXT,
                    candidate_digest TEXT NOT NULL,
                    context_digest TEXT NOT NULL,
                    activated_at INTEGER NOT NULL,
                    event_digest TEXT NOT NULL,
                    projected INTEGER NOT NULL DEFAULT 0 CHECK(projected IN (0, 1))
                );

                CREATE TABLE IF NOT EXISTS activation_bundles (
                    proposal_id TEXT PRIMARY KEY CHECK(length(proposal_id) = 32),
                    policy_id TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    candidate_bytes BLOB NOT NULL,
                    bundle_digest TEXT NOT NULL,
                    candidate_digest TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS review_approvals_consumed (
                    approval_id TEXT PRIMARY KEY CHECK(length(approval_id) = 32),
                    action_digest TEXT NOT NULL,
                    policy_digest TEXT NOT NULL,
                    activation_event_digest TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS governed_receipt_mirror_outbox (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_hash BLOB NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    mirrored INTEGER NOT NULL DEFAULT 0 CHECK(mirrored IN (0, 1)),
                    last_error TEXT,
                    created_at INTEGER NOT NULL,
                    mirrored_at INTEGER
                );
                ",
            )
            .map_err(|e| format_sqlite_err(&e))?;
            tx.commit().map_err(|e| format_sqlite_err(&e))?;
        }
        Ok(Self {
            conn,
            db_path: path.to_path_buf(),
            fault: FaultInjection::None,
            staged_bundle: None,
        })
    }

    /// Execute `PRAGMA wal_checkpoint(TRUNCATE)` on the writer connection so
    /// committed WAL frames are merged into the main database file and the
    /// `-wal` file is truncated to zero bytes once all readers have closed.
    pub fn checkpoint_wal_truncate(&mut self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| format_sqlite_err(&e))
    }

    /// Open a read-only SQLite WAL connection (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`)
    /// with `PRAGMA query_only = ON` and the specified `busy_timeout_ms`.
    ///
    /// Intended for pooled concurrent WAL readers running on blocking threads without
    /// contending with the dedicated writer actor.
    pub fn open_read_only(path: &Path, busy_timeout_ms: u64) -> Result<Self, String> {
        if path == Path::new(":memory:") || path.as_os_str().is_empty() {
            return Err("read-only activation store requires a filesystem database".into());
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format_sqlite_err(&e))?;
        conn.busy_timeout(Duration::from_millis(busy_timeout_ms))
            .map_err(|e| format_sqlite_err(&e))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| format_sqlite_err(&e))?;
        Ok(Self {
            conn,
            db_path: path.to_path_buf(),
            fault: FaultInjection::None,
            staged_bundle: None,
        })
    }

    /// Returns the filesystem path of the underlying SQLite database.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Arm a controlled crash point for subprocess durability tests.
    pub fn set_fault_injection(&mut self, fault: FaultInjection) {
        self.fault = fault;
    }

    /// Durably enqueue a signed receipt or checkpoint envelope in local SQLite WAL
    /// for asynchronous mirroring into `PgWormGraph`. Idempotent on `record_hash`.
    pub fn enqueue_mirror_envelope(
        &mut self,
        record_hash: &[u8; 32],
        kind: &str,
        envelope_json: &str,
        payload_json: &str,
        created_at: i64,
    ) -> Result<u64, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format_sqlite_err(&e))?;
        tx.execute(
            "INSERT OR IGNORE INTO governed_receipt_mirror_outbox(
                record_hash, kind, envelope_json, payload_json, mirrored, created_at
             ) VALUES(?1, ?2, ?3, ?4, 0, ?5)",
            params![
                &record_hash[..],
                kind,
                envelope_json,
                payload_json,
                created_at
            ],
        )
        .map_err(|e| format_sqlite_err(&e))?;
        let seq: i64 = tx
            .query_row(
                "SELECT seq FROM governed_receipt_mirror_outbox WHERE record_hash = ?1",
                params![&record_hash[..]],
                |r| r.get(0),
            )
            .map_err(|e| format_sqlite_err(&e))?;
        tx.commit().map_err(|e| format_sqlite_err(&e))?;
        u64::try_from(seq).map_err(|_| "negative mirror outbox seq".to_string())
    }

    /// List pending (unmirrored) envelopes in strict FIFO order.
    pub fn list_pending_mirror_envelopes(
        &self,
        limit: usize,
    ) -> Result<Vec<PendingMirrorEnvelope>, String> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, record_hash, kind, envelope_json, payload_json, last_error, created_at
                 FROM governed_receipt_mirror_outbox
                 WHERE mirrored = 0
                 ORDER BY seq ASC
                 LIMIT ?1",
            )
            .map_err(|e| format_sqlite_err(&e))?;
        let rows = stmt
            .query_map(params![limit_i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| format_sqlite_err(&e))?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, hash_bytes, kind, envelope_json, payload_json, last_error, created_at) =
                row.map_err(|e| format_sqlite_err(&e))?;
            let hash_arr: [u8; 32] = hash_bytes.try_into().map_err(|_| {
                "corrupted record_hash in governed_receipt_mirror_outbox".to_string()
            })?;
            out.push(PendingMirrorEnvelope {
                seq: u64::try_from(seq).map_err(|_| "negative mirror outbox seq".to_string())?,
                record_hash: hash_arr,
                kind,
                envelope_json,
                payload_json,
                last_error,
                created_at,
            });
        }
        Ok(out)
    }

    /// Mark a queued mirror envelope as durably mirrored into `PgWormGraph`.
    pub fn mark_mirror_envelope_mirrored(
        &mut self,
        seq: u64,
        mirrored_at: i64,
    ) -> Result<(), String> {
        let seq_i64 = i64::try_from(seq).map_err(|_| "mirror outbox seq overflow".to_string())?;
        self.conn
            .execute(
                "UPDATE governed_receipt_mirror_outbox
                 SET mirrored = 1, last_error = NULL, mirrored_at = ?2
                 WHERE seq = ?1",
                params![seq_i64, mirrored_at],
            )
            .map_err(|e| format_sqlite_err(&e))?;
        Ok(())
    }

    /// Record the last mirror failure without dropping or re-executing the local receipt.
    pub fn record_mirror_envelope_error(&mut self, seq: u64, err: &str) -> Result<(), String> {
        let seq_i64 = i64::try_from(seq).map_err(|_| "mirror outbox seq overflow".to_string())?;
        self.conn
            .execute(
                "UPDATE governed_receipt_mirror_outbox SET last_error = ?2 WHERE seq = ?1",
                params![seq_i64, err],
            )
            .map_err(|e| format_sqlite_err(&e))?;
        Ok(())
    }

    /// Count unmirrored envelopes still queued in local SQLite WAL.
    pub fn pending_mirror_count(&self) -> Result<usize, String> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM governed_receipt_mirror_outbox WHERE mirrored = 0",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format_sqlite_err(&e))?;
        usize::try_from(count).map_err(|_| "negative pending mirror count".to_string())
    }

    /// Atomically consume a single-use review approval bound to `(action_digest,
    /// policy_digest, activation_event_digest)` inside a `BEGIN IMMEDIATE` SQLite
    /// WAL transaction. Returns `Ok(true)` if newly consumed, `Ok(false)` if this
    /// `approval_id` was already consumed.
    pub fn consume_review_approval(
        &mut self,
        approval_id: &str,
        action_digest: &str,
        policy_digest: &str,
        activation_event_digest: &str,
        consumed_at: i64,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format_sqlite_err(&e))?;
        let inserted = tx
            .execute(
                "INSERT INTO review_approvals_consumed
                    (approval_id, action_digest, policy_digest, activation_event_digest, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(approval_id) DO NOTHING",
                params![
                    approval_id,
                    action_digest,
                    policy_digest,
                    activation_event_digest,
                    consumed_at
                ],
            )
            .map_err(|e| format_sqlite_err(&e))?;
        tx.commit().map_err(|e| format_sqlite_err(&e))?;
        Ok(inserted == 1)
    }

    /// Check whether a single-use review approval nonce has already been consumed.
    pub fn is_review_approval_consumed(&self, approval_id: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM review_approvals_consumed WHERE approval_id = ?1)",
                params![approval_id],
                |r| r.get(0),
            )
            .map_err(|e| format_sqlite_err(&e))
    }

    /// Run [`arkhe_governance::activation::activate`] while atomically persisting
    /// the signed bundle and candidate bytes inside the same SQLite WAL transaction.
    pub fn activate_bundle(
        &mut self,
        bundle: &SignedPolicyBundle,
        candidate_bytes: &[u8],
        trust_store: &TrustStore,
        signature_policy: SignaturePolicy,
        now: i64,
    ) -> Result<Activated, ActivationError> {
        let bundle_json = serde_json::to_string(bundle)
            .map_err(|e| ActivationError::Storage(format!("serialize bundle: {e}")))?;
        let bundle_digest = format!("blake3:{}", bundle.digest().to_hex());
        let cand_digest = arkhe_governance::activation::candidate_digest(candidate_bytes);
        self.staged_bundle = Some(StagedBundle {
            bundle_json,
            candidate_bytes: candidate_bytes.to_vec(),
            bundle_digest,
            candidate_digest: cand_digest,
        });
        let result = activate(
            self,
            bundle,
            candidate_bytes,
            trust_store,
            signature_policy,
            now,
        );
        self.staged_bundle = None;
        result
    }

    /// Load the active policy record together with its persisted signed bundle,
    /// candidate bytes, and committed activation event digest directly from SQLite.
    pub fn load_active_bundle(
        &self,
        policy_id: &str,
    ) -> Result<Option<LoadedActiveBundle>, String> {
        let Some(active) = self.active(policy_id)? else {
            return Ok(None);
        };
        let row: Option<(String, Vec<u8>, String, String)> = self
            .conn
            .query_row(
                "SELECT b.bundle_json, b.candidate_bytes, b.candidate_digest, o.event_digest
                 FROM activation_bundles b
                 INNER JOIN activation_outbox o ON o.proposal_id = b.proposal_id
                 WHERE b.proposal_id = ?1 AND b.policy_id = ?2",
                params![&active.proposal_id, policy_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format_sqlite_err(&e))?;

        let (bundle_json, candidate_bytes, stored_cand_digest, activation_event_digest) = row
            .ok_or_else(|| {
                format!(
                    "missing persisted bundle/outbox record for active proposal {}",
                    active.proposal_id
                )
            })?;

        if stored_cand_digest != active.candidate_digest {
            return Err("stored bundle candidate_digest diverges from active state".into());
        }

        let bundle = arkhe_governance::policy_bundle::parse_signed_policy_bundle_json(&bundle_json)
            .map_err(|e| format!("corrupted persisted SignedPolicyBundle JSON: {e}"))?;

        Ok(Some(LoadedActiveBundle {
            active,
            bundle,
            candidate_bytes,
            activation_event_digest,
        }))
    }

    /// Inspect active policy, total consumed proposals, and all outbox events.
    pub fn snapshot(&self, policy_id: &str) -> Result<StoreSnapshot, String> {
        let active = self.active(policy_id)?;
        let consumed_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM activation_consumed", [], |r| r.get(0))
            .map_err(|e| format_sqlite_err(&e))?;
        let outbox_events = self.query_outbox(false)?;
        Ok(StoreSnapshot {
            active,
            consumed_count: usize::try_from(consumed_count).unwrap_or(0),
            outbox_events,
        })
    }

    /// Return all outbox events still pending external projection (`projected = 0`).
    pub fn pending_outbox(&self) -> Result<Vec<OutboxRecord>, String> {
        self.query_outbox(true)
    }

    /// Reconcile pending outbox events with no injected fault.
    ///
    /// Returns the number of events **newly marked (`projected: 0 -> 1`) by this call**
    /// (i.e., the sum of rows affected by `UPDATE activation_outbox SET projected = 1
    /// WHERE event_seq = ?1 AND projected = 0`). Under concurrent projectors, both may
    /// deliver to an idempotent external receiver, but only the first to update the row
    /// counts that event in its return value.
    pub fn reconcile_outbox<F>(&mut self, project_fn: F) -> Result<usize, OutboxError>
    where
        F: FnMut(&OutboxRecord) -> Result<(), OutboxError>,
    {
        self.reconcile_outbox_with_fault(FaultInjection::None, project_fn)
    }

    /// Reconcile pending outbox events, optionally aborting after external projection
    /// and before persisting `projected = 1`.
    ///
    /// Returns the number of events **newly marked (`projected: 0 -> 1`) by this call**
    /// (not delivery attempts).
    pub fn reconcile_outbox_with_fault<F>(
        &mut self,
        fault: FaultInjection,
        mut project_fn: F,
    ) -> Result<usize, OutboxError>
    where
        F: FnMut(&OutboxRecord) -> Result<(), OutboxError>,
    {
        let pending = self.query_outbox(true).map_err(OutboxError::Storage)?;
        let mut marked_count = 0usize;
        for record in pending {
            project_fn(&record)?;

            if fault == FaultInjection::AfterExternalProjectionBeforeMark {
                trigger_armed_abort("after_external_projection_before_mark");
            }

            let seq_i64 = i64::try_from(record.event_seq)
                .map_err(|_| OutboxError::Storage("event_seq exceeds i64".into()))?;
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated_rows = tx.execute(
                "UPDATE activation_outbox SET projected = 1 WHERE event_seq = ?1 AND projected = 0",
                params![seq_i64],
            )?;
            tx.commit()?;
            marked_count += updated_rows;
        }
        Ok(marked_count)
    }

    fn query_outbox(&self, only_unprojected: bool) -> Result<Vec<OutboxRecord>, String> {
        let sql = if only_unprojected {
            "SELECT event_seq, policy_id, version, proposal_id, previous_candidate_digest,
                    candidate_digest, context_digest, activated_at, event_digest, projected
             FROM activation_outbox
             WHERE projected = 0
             ORDER BY event_seq ASC"
        } else {
            "SELECT event_seq, policy_id, version, proposal_id, previous_candidate_digest,
                    candidate_digest, context_digest, activated_at, event_digest, projected
             FROM activation_outbox
             ORDER BY event_seq ASC"
        };

        let mut stmt = self.conn.prepare(sql).map_err(|e| format_sqlite_err(&e))?;
        let rows = stmt
            .query_map([], |r| {
                let seq: i64 = r.get(0)?;
                let version: i64 = r.get(2)?;
                let projected: i64 = r.get(9)?;
                Ok(OutboxRecord {
                    event_seq: u64::try_from(seq).unwrap_or(0),
                    event: ActivationEvent {
                        policy_id: r.get(1)?,
                        version: u64::try_from(version).unwrap_or(0),
                        proposal_id: r.get(3)?,
                        previous_candidate_digest: r.get(4)?,
                        candidate_digest: r.get(5)?,
                        context_digest: r.get(6)?,
                        activated_at: r.get(7)?,
                    },
                    event_digest: r.get(8)?,
                    projected: projected != 0,
                })
            })
            .map_err(|e| format_sqlite_err(&e))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format_sqlite_err(&e))?);
        }
        Ok(out)
    }
}

impl ActivationStore for SqliteActivationStore {
    fn active(&self, policy_id: &str) -> Result<Option<Active>, String> {
        let row: Option<(i64, String, String, String, i64)> = self
            .conn
            .query_row(
                "SELECT version, candidate_digest, context_digest, proposal_id, activated_at
                 FROM activation_active
                 WHERE policy_id = ?1",
                params![policy_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| format_sqlite_err(&e))?;

        match row {
            None => Ok(None),
            Some((version, candidate_digest, context_digest, proposal_id, activated_at)) => {
                let version = u64::try_from(version)
                    .map_err(|_| "negative version in activation_active".to_string())?;
                Ok(Some(Active {
                    policy_id: policy_id.to_string(),
                    version,
                    candidate_digest,
                    context_digest,
                    proposal_id,
                    activated_at,
                }))
            }
        }
    }

    fn is_consumed(&self, proposal_id: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM activation_consumed WHERE proposal_id = ?1)",
                params![proposal_id],
                |r| r.get(0),
            )
            .map_err(|e| format_sqlite_err(&e))
    }

    fn commit(
        &mut self,
        expected_candidate_digest: Option<&str>,
        next: &Active,
        event: &ActivationEvent,
    ) -> Result<(), CommitError> {
        let staged = self.staged_bundle.take();

        if next.policy_id != event.policy_id
            || next.version != event.version
            || next.proposal_id != event.proposal_id
            || next.candidate_digest != event.candidate_digest
            || next.context_digest != event.context_digest
            || next.activated_at != event.activated_at
        {
            return Err(CommitError::Storage(
                "active record and activation event fields diverge".into(),
            ));
        }

        let version_i64 = i64::try_from(next.version)
            .map_err(|_| CommitError::Storage("version exceeds i64".into()))?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        // 1. Single-use consumption checked and recorded BEFORE the CAS.
        //    Only a conflict on `proposal_id` maps to `AlreadyConsumed`; every
        //    other SQLite error (CHECK, NOT NULL, BUSY, I/O) stays `Storage`.
        let inserted = tx
            .execute(
                "INSERT INTO activation_consumed (proposal_id, policy_id, consumed_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(proposal_id) DO NOTHING",
                params![&next.proposal_id, &next.policy_id, next.activated_at],
            )
            .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        if inserted == 0 {
            return Err(CommitError::AlreadyConsumed);
        }

        // 2. Authoritative Compare-And-Swap under the exclusive write lock.
        let held: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, candidate_digest
                 FROM activation_active
                 WHERE policy_id = ?1",
                params![&next.policy_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        let held_digest = held.as_ref().map(|(_, d)| d.clone());
        if held_digest.as_deref() != expected_candidate_digest {
            return Err(CommitError::Conflict {
                actual: held_digest,
            });
        }

        if let Some((active_version, _)) = held {
            if version_i64 <= active_version {
                return Err(CommitError::Storage(format!(
                    "stale version inside transaction: active={active_version}, proposed={version_i64}"
                )));
            }
        }

        // 3. Atomic state update + durable outbox insert in the same transaction.
        tx.execute(
            "INSERT INTO activation_active
                (policy_id, version, candidate_digest, context_digest, proposal_id, activated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(policy_id) DO UPDATE SET
                version = excluded.version,
                candidate_digest = excluded.candidate_digest,
                context_digest = excluded.context_digest,
                proposal_id = excluded.proposal_id,
                activated_at = excluded.activated_at",
            params![
                &next.policy_id,
                version_i64,
                &next.candidate_digest,
                &next.context_digest,
                &next.proposal_id,
                next.activated_at
            ],
        )
        .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        let event_digest = format!("blake3:{}", event.object_digest().to_hex());
        tx.execute(
            "INSERT INTO activation_outbox
                (policy_id, version, proposal_id, previous_candidate_digest,
                 candidate_digest, context_digest, activated_at, event_digest, projected)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                &event.policy_id,
                version_i64,
                &event.proposal_id,
                &event.previous_candidate_digest,
                &event.candidate_digest,
                &event.context_digest,
                event.activated_at,
                &event_digest
            ],
        )
        .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        if let Some(bundle_art) = staged {
            if bundle_art.candidate_digest != next.candidate_digest {
                return Err(CommitError::Storage(
                    "staged bundle candidate_digest diverges from active record".into(),
                ));
            }
            tx.execute(
                "INSERT INTO activation_bundles
                    (proposal_id, policy_id, bundle_json, candidate_bytes, bundle_digest, candidate_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &next.proposal_id,
                    &next.policy_id,
                    &bundle_art.bundle_json,
                    &bundle_art.candidate_bytes,
                    &bundle_art.bundle_digest,
                    &bundle_art.candidate_digest
                ],
            )
            .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;
        }

        if self.fault == FaultInjection::BeforeCommit {
            trigger_armed_abort("pre_commit");
        }

        tx.commit()
            .map_err(|e| CommitError::Storage(format_sqlite_err(&e)))?;

        if self.fault == FaultInjection::AfterCommitBeforeProjection {
            trigger_armed_abort("post_commit_before_projection");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload};
    use ed25519_dalek::SigningKey;

    #[test]
    fn load_active_bundle_rejects_duplicate_keys_and_unknown_fields_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-kernel-activation-strict-json-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("activation.sqlite");
        let store = SqliteActivationStore::open(&db_path, 5_000).unwrap();
        let signer = SigningKey::from_bytes(&[73u8; 32]);
        let bundle = sign_policy_bundle(
            PolicyPayload {
                policy_id: "pol-strict".into(),
                statements: serde_json::json!({"allow": ["DraftDocument"]}),
            },
            1,
            1,
            "arkhe-governance",
            "gov-k1",
            1_000,
            2_000,
            &signer,
        );
        let valid_json = serde_json::to_string(&bundle).unwrap();
        let candidate_bytes = b"{\"allow\":[\"DraftDocument\"]}".to_vec();
        let candidate_digest = format!(
            "blake3:{}",
            arkhe_core::Digest32::blake3(b"test", &candidate_bytes).to_hex()
        );
        let bundle_digest = format!("blake3:{}", bundle.digest().to_hex());

        let proposal_id = "a".repeat(32);

        store
            .conn
            .execute(
                "INSERT INTO activation_active
                    (policy_id, version, candidate_digest, context_digest, proposal_id, activated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    "pol-strict",
                    1i64,
                    &candidate_digest,
                    "blake3:ctx",
                    &proposal_id,
                    1_500i64
                ],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO activation_outbox
                    (policy_id, version, proposal_id, previous_candidate_digest,
                     candidate_digest, context_digest, activated_at, event_digest, projected)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, 0)",
                params![
                    "pol-strict",
                    1i64,
                    &proposal_id,
                    &candidate_digest,
                    "blake3:ctx",
                    1_500i64,
                    "blake3:evt"
                ],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO activation_bundles
                    (proposal_id, policy_id, bundle_json, candidate_bytes, bundle_digest, candidate_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &proposal_id,
                    "pol-strict",
                    &valid_json,
                    &candidate_bytes,
                    &bundle_digest,
                    &candidate_digest
                ],
            )
            .unwrap();

        // Baseline válido carrega normalmente.
        let loaded = store
            .load_active_bundle("pol-strict")
            .expect("bundle persistido válido deve carregar")
            .expect("registro ativo deve existir");
        assert_eq!(loaded.bundle, bundle);

        // 1. Chave JSON duplicada no bundle_json persistido deve falhar fechado.
        let dup_json = valid_json.replacen("\"version\":1", "\"version\":9,\"version\":1", 1);
        store
            .conn
            .execute(
                "UPDATE activation_bundles SET bundle_json = ?1 WHERE proposal_id = ?2",
                params![&dup_json, &proposal_id],
            )
            .unwrap();
        let err = store
            .load_active_bundle("pol-strict")
            .expect_err("bundle_json persistido com chave duplicada deve falhar fechado");
        assert!(
            err.contains("duplicate JSON object key"),
            "erro inesperado: {err}"
        );

        // 2. Campo desconhecido no bundle_json persistido deve falhar fechado.
        let mut obj = serde_json::to_value(&bundle)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        obj.insert("shadow_flag".into(), serde_json::json!(true));
        let unknown_json = serde_json::to_string(&serde_json::Value::Object(obj)).unwrap();
        store
            .conn
            .execute(
                "UPDATE activation_bundles SET bundle_json = ?1 WHERE proposal_id = ?2",
                params![&unknown_json, &proposal_id],
            )
            .unwrap();
        let err = store
            .load_active_bundle("pol-strict")
            .expect_err("bundle_json persistido com campo desconhecido deve falhar fechado");
        assert!(err.contains("unknown field"), "erro inesperado: {err}");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_active_bundle_rejects_duplicate_json_keys() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-kernel-activation-dup-json-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("activation.sqlite3");
        let store = SqliteActivationStore::open(&db_path, 5_000).unwrap();
        let bundle = SignedPolicyBundle {
            payload: PolicyPayload {
                policy_id: "pol-f01".into(),
                statements: serde_json::json!({"allow": ["DraftDocument"]}),
            },
            version: 1,
            min_version: 1,
            issuer: "arkhe-governance".into(),
            key_id: "gov-root-v1".into(),
            issued_at: 1_000,
            expires_at: 2_000,
            signature: Some([0x11u8; 64]),
        };
        let canonical_json = serde_json::to_string(&bundle).unwrap();
        let dup_json = canonical_json.replacen(
            r#""allow":["DraftDocument"]"#,
            r#""allow":["Execute"],"allow":["DraftDocument"]"#,
            1,
        );
        assert_ne!(canonical_json, dup_json);

        let proposal_id = "0123456789abcdef0123456789abcdef";
        let cand_digest = "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ctx_digest = "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let bundle_digest = format!("blake3:{}", bundle.digest().to_hex());
        let event_digest =
            "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        store
            .conn
            .execute(
                "INSERT INTO activation_active
                    (policy_id, version, candidate_digest, context_digest, proposal_id, activated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params!["pol-f01", 1i64, cand_digest, ctx_digest, proposal_id, 1_500i64],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO activation_outbox
                    (policy_id, version, proposal_id, previous_candidate_digest,
                     candidate_digest, context_digest, activated_at, event_digest, projected)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7, 0)",
                params![
                    "pol-f01",
                    1i64,
                    proposal_id,
                    cand_digest,
                    ctx_digest,
                    1_500i64,
                    event_digest
                ],
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO activation_bundles
                    (proposal_id, policy_id, bundle_json, candidate_bytes, bundle_digest, candidate_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    proposal_id,
                    "pol-f01",
                    dup_json,
                    b"{}".as_slice(),
                    bundle_digest,
                    cand_digest
                ],
            )
            .unwrap();

        let err = store
            .load_active_bundle("pol-f01")
            .expect_err("load_active_bundle deve rejeitar chaves JSON duplicadas (F0.1)");
        assert!(
            err.contains("duplicate JSON object key"),
            "esperava rejeição por chave JSON duplicada no bundle persistido, obtido: {err}"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
