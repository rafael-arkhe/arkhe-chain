//! Durable SQLite WAL persistence for the Arkhe x 0x Solana Swap HTTP gateway.
//!
//! Guarantees:
//! - `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA busy_timeout = 5000;`
//! - Atomic `BEGIN IMMEDIATE` single-use tracking of authenticated 0x HTTP responses
//!   (`consumed_0x_responses`), written ONLY after RFC 9421 Ed25519 verification passes.
//! - Atomic `BEGIN IMMEDIATE` single-use consumption of issued test authorizations
//!   (`issued_authorizations`) at the signing boundary across process restarts.
//! - Append-only receipt log (`swap_receipts`) with BLAKE3 integrity verification on `open()`
//!   and deterministic `arkhe_verify_core::rbb::mmr` Frontier & inclusion proofs.

use std::path::{Path, PathBuf};
use std::time::Duration;

use arkhe_verify_core::hash::blake3_256;
use arkhe_verify_core::rbb::mmr::{self, Frontier, Proof};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthConsumeStatus {
    Consumed,
    NotFound,
    AlreadyConsumed,
    Expired,
    DigestMismatch {
        expected_sha256: String,
        expected_blake3: String,
    },
}

#[derive(Debug, Clone)]
pub struct AppendedReceipt {
    pub seq: u64,
    pub leaf_digest: [u8; 32],
    pub leaf_count: u64,
    pub mmr_root: [u8; 32],
    pub mmr_proof: Proof,
}

#[derive(Debug, Clone)]
pub struct StoredReceiptBundle {
    pub seq: u64,
    pub receipt_id: String,
    pub leaf_json: Vec<u8>,
    pub leaf_digest: [u8; 32],
    pub signature_hex: String,
    pub verdict: String,
    pub final_outcome: String,
    pub leaf_count: u64,
    pub mmr_root: [u8; 32],
    pub mmr_proof: Proof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolanaSwapStoreStats {
    pub receipt_count: u64,
    pub consumed_0x_count: u64,
    pub issued_auth_count: u64,
    pub consumed_auth_count: u64,
    pub signing_boundary_event_count: u64,
    pub onchain_confirmation_count: u64,
    pub pending_reconciliation_count: u64,
    pub mmr_root_hex: Option<String>,
}

/// Fases transacionais do contrato de liquidação idempotente do Solana Swap Gateway
/// (`Prepare -> Execute/Dispatched -> RECONCILIATION_REQUIRED -> Commit/Compensate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapSettlementPhase {
    Prepared,
    Dispatched,
    ReconciliationRequired,
    Committed,
    Compensated,
}

impl SwapSettlementPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "PREPARED",
            Self::Dispatched => "DISPATCHED",
            Self::ReconciliationRequired => "RECONCILIATION_REQUIRED",
            Self::Committed => "COMMITTED",
            Self::Compensated => "COMPENSATED",
        }
    }

    pub fn from_db_str(raw: &str) -> Result<Self, String> {
        match raw {
            "PREPARED" => Ok(Self::Prepared),
            "DISPATCHED" => Ok(Self::Dispatched),
            "RECONCILIATION_REQUIRED" => Ok(Self::ReconciliationRequired),
            "COMMITTED" => Ok(Self::Committed),
            "COMPENSATED" => Ok(Self::Compensated),
            other => Err(format!("fase de liquidação inválida no SQLite: '{other}'")),
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Compensated)
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        match self {
            Self::Prepared => matches!(
                next,
                Self::Prepared
                    | Self::Dispatched
                    | Self::ReconciliationRequired
                    | Self::Committed
                    | Self::Compensated
            ),
            Self::Dispatched => matches!(
                next,
                Self::Dispatched
                    | Self::ReconciliationRequired
                    | Self::Committed
                    | Self::Compensated
            ),
            Self::ReconciliationRequired => matches!(
                next,
                Self::ReconciliationRequired | Self::Committed | Self::Compensated
            ),
            Self::Committed | Self::Compensated => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReconciliationRow {
    pub receipt_id: String,
    pub idempotency_key: String,
    pub tx_signature: String,
    pub phase: SwapSettlementPhase,
    pub enqueued_at: i64,
    pub attempts: u64,
    pub last_error: Option<String>,
    pub completed: bool,
    pub completed_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentSettlementUpsert {
    pub inserted: bool,
    pub transitioned: bool,
    pub row: PendingReconciliationRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredConfirmationRow {
    pub receipt_id: String,
    pub tx_signature: String,
    pub slot: u64,
    pub confirmation_status: String,
    pub reconciliation_status: String,
    pub report_json: Vec<u8>,
    pub signature_hex: String,
    pub recorded_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptSummaryRow {
    pub seq: u64,
    pub receipt_id: String,
    pub leaf_digest: String,
    pub verdict: String,
    pub final_outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningBoundaryEventRow {
    pub seq: u64,
    pub auth_id: String,
    pub accepted: bool,
    pub reject_code: Option<String>,
    pub received_sha256: String,
    pub received_blake3: String,
    pub recorded_at: i64,
}

/// Raw receipt row fetched from SQLite without computing an MMR proof.
#[derive(Debug, Clone)]
pub struct StoredReceiptRow {
    pub seq: u64,
    pub receipt_id: String,
    pub leaf_json: Vec<u8>,
    pub leaf_digest: [u8; 32],
    pub signature_hex: String,
    pub verdict: String,
    pub final_outcome: String,
}

/// Synchronized in-memory MMR state updated strictly after SQLite commits
/// so concurrent read endpoints can serve consistent checkpoints and proofs
/// without blocking the dedicated SQLite writer actor.
#[derive(Debug, Clone, Default)]
pub struct SolanaSwapMmrSnapshot {
    records: Vec<[u8; 32]>,
    frontier: Frontier,
}

impl SolanaSwapMmrSnapshot {
    pub fn new(records: Vec<[u8; 32]>, frontier: Frontier) -> Self {
        Self { records, frontier }
    }

    pub fn leaf_count(&self) -> u64 {
        self.records.len() as u64
    }

    pub fn append_leaf(&mut self, leaf_digest: [u8; 32]) -> Result<(u64, [u8; 32]), String> {
        self.frontier
            .append(&leaf_digest)
            .map_err(|e| format!("mmr snapshot append failed: {e:?}"))?;
        self.records.push(leaf_digest);
        let root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr snapshot root failed: {e:?}"))?;
        Ok((self.records.len() as u64, root))
    }

    pub fn latest_mmr_state(&self) -> Result<Option<(u64, [u8; 32])>, String> {
        if self.records.is_empty() {
            return Ok(None);
        }
        let root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e:?}"))?;
        Ok(Some((self.records.len() as u64, root)))
    }

    pub fn root_hex(&self) -> Result<Option<String>, String> {
        Ok(self.latest_mmr_state()?.map(|(_, root)| hex::encode(root)))
    }

    pub fn prove(&self, seq: u64) -> Result<(u64, [u8; 32], Proof), String> {
        if (seq as usize) >= self.records.len() {
            return Err(format!(
                "mmr snapshot skew: seq {seq} not yet present in snapshot (leaf_count={})",
                self.records.len()
            ));
        }
        let mmr_root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e:?}"))?;
        let mmr_proof = mmr::prove(&self.records, seq as usize)
            .map_err(|e| format!("mmr prove failed: {e:?}"))?;
        Ok((self.records.len() as u64, mmr_root, mmr_proof))
    }
}

pub struct SqliteSolanaSwapStore {
    conn: Connection,
    db_path: PathBuf,
    records: Vec<[u8; 32]>,
    frontier: Frontier,
}

impl SqliteSolanaSwapStore {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let db_path = path.as_ref().to_path_buf();
        let conn = Connection::open(&db_path).map_err(|e| format!("sqlite open failed: {e}"))?;
        conn.busy_timeout(Duration::from_millis(5_000))
            .map_err(|e| format!("sqlite busy_timeout failed: {e}"))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS consumed_0x_responses (
                response_sig_digest TEXT PRIMARY KEY,
                key_id              TEXT NOT NULL,
                created_at          INTEGER NOT NULL,
                consumed_at         INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS issued_authorizations (
                auth_id         TEXT PRIMARY KEY,
                message_sha256  TEXT NOT NULL,
                message_blake3  TEXT NOT NULL,
                expires_at      INTEGER NOT NULL,
                consumed        INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
                consumed_at     INTEGER
            );

            CREATE TABLE IF NOT EXISTS swap_receipts (
                seq            INTEGER PRIMARY KEY,
                receipt_id     TEXT UNIQUE NOT NULL,
                leaf_json      BLOB NOT NULL,
                leaf_digest    TEXT NOT NULL,
                signature_hex  TEXT NOT NULL,
                verdict        TEXT NOT NULL,
                final_outcome  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS signing_boundary_events (
                seq              INTEGER PRIMARY KEY AUTOINCREMENT,
                auth_id          TEXT NOT NULL,
                accepted         INTEGER NOT NULL CHECK (accepted IN (0, 1)),
                reject_code      TEXT,
                received_sha256  TEXT NOT NULL,
                received_blake3  TEXT NOT NULL,
                recorded_at      INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS onchain_confirmations (
                receipt_id            TEXT PRIMARY KEY,
                tx_signature          TEXT NOT NULL,
                slot                  INTEGER NOT NULL,
                confirmation_status   TEXT NOT NULL,
                reconciliation_status TEXT NOT NULL,
                report_json           BLOB NOT NULL,
                signature_hex         TEXT NOT NULL,
                recorded_at           INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_reconciliations (
                receipt_id       TEXT PRIMARY KEY,
                idempotency_key  TEXT NOT NULL,
                tx_signature     TEXT NOT NULL,
                phase            TEXT NOT NULL DEFAULT 'DISPATCHED'
                                 CHECK (phase IN (
                                     'PREPARED',
                                     'DISPATCHED',
                                     'RECONCILIATION_REQUIRED',
                                     'COMMITTED',
                                     'COMPENSATED'
                                 )),
                enqueued_at      INTEGER NOT NULL,
                attempts         INTEGER NOT NULL DEFAULT 0,
                last_error       TEXT,
                completed        INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
                completed_at     INTEGER
            );
            ",
        )
        .map_err(|e| format!("sqlite schema init failed: {e}"))?;

        ensure_pending_reconciliations_idempotency_schema(&conn)?;

        let mut records = Vec::new();
        let mut frontier = Frontier::default();
        {
            let mut stmt = conn
                .prepare("SELECT seq, leaf_json, leaf_digest FROM swap_receipts ORDER BY seq ASC")
                .map_err(|e| format!("sqlite prepare failed: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    let seq: i64 = row.get(0)?;
                    let leaf_json: Vec<u8> = row.get(1)?;
                    let leaf_digest: String = row.get(2)?;
                    Ok((seq, leaf_json, leaf_digest))
                })
                .map_err(|e| format!("sqlite query failed: {e}"))?;

            for (expected_seq, row) in rows.enumerate() {
                let (seq, leaf_json, stored_digest) =
                    row.map_err(|e| format!("sqlite row decode failed: {e}"))?;
                if seq < 0 || seq as usize != expected_seq {
                    return Err(format!(
                        "swap_receipts sequence gap: expected {expected_seq}, got {seq}"
                    ));
                }
                let computed = blake3_256(&leaf_json);
                if hex::encode(computed) != stored_digest {
                    return Err(format!(
                        "swap_receipts integrity failure at seq {seq}: stored digest mismatch"
                    ));
                }
                frontier
                    .append(&computed)
                    .map_err(|e| format!("mmr frontier replay error: {e:?}"))?;
                records.push(computed);
            }
        }

        Ok(Self {
            conn,
            db_path,
            records,
            frontier,
        })
    }

    /// Execute `PRAGMA wal_checkpoint(TRUNCATE)` on the writer connection so
    /// committed WAL frames are merged into the main database file and the
    /// `-wal` file is truncated to zero bytes once all readers have closed.
    pub fn checkpoint_wal_truncate(&mut self) -> Result<(), String> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| format!("sqlite wal_checkpoint(TRUNCATE) failed: {e}"))
    }

    /// Open a read-only SQLite WAL connection (`SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`)
    /// with `PRAGMA query_only = ON` and 5,000 ms `busy_timeout`.
    ///
    /// Does not replay the MMR log; callers combine WAL row reads with the
    /// writer-published [`SolanaSwapMmrSnapshot`].
    pub fn open_read_only<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let db_path = path.as_ref().to_path_buf();
        if db_path == Path::new(":memory:") || db_path.as_os_str().is_empty() {
            return Err("read-only solana swap store requires a filesystem database".into());
        }
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("sqlite read-only open failed: {e}"))?;
        conn.busy_timeout(Duration::from_millis(5_000))
            .map_err(|e| format!("sqlite busy_timeout failed: {e}"))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| format!("sqlite query_only pragma failed: {e}"))?;
        Ok(Self {
            conn,
            db_path,
            records: Vec::new(),
            frontier: Frontier::default(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Snapshot the current post-commit MMR state for read-only endpoints.
    pub fn mmr_snapshot(&self) -> SolanaSwapMmrSnapshot {
        SolanaSwapMmrSnapshot::new(self.records.clone(), self.frontier.clone())
    }

    pub fn health(&self) -> Result<(), String> {
        let one: i64 = self
            .conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| format!("sqlite health check failed: {e}"))?;
        if one != 1 {
            return Err("unexpected health query result".to_string());
        }
        Ok(())
    }

    /// Atomically marks an authenticated 0x response signature digest as consumed.
    /// Returns `Ok(true)` on first use, `Ok(false)` on replay.
    pub fn consume_0x_response_once(
        &mut self,
        response_sig_digest: &str,
        key_id: &str,
        created_at: i64,
        consumed_at: i64,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO consumed_0x_responses (response_sig_digest, key_id, created_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![response_sig_digest, key_id, created_at, consumed_at],
            )
            .map_err(|e| format!("sqlite insert consumed_0x_responses failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(inserted == 1)
    }

    /// Persists a newly issued single-use test authorization bound to the compiled MessageV0 digests.
    pub fn record_issued_authorization(
        &mut self,
        auth_id: &str,
        message_sha256: &str,
        message_blake3: &str,
        expires_at: i64,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        tx.execute(
            "INSERT INTO issued_authorizations (auth_id, message_sha256, message_blake3, expires_at, consumed, consumed_at)
             VALUES (?1, ?2, ?3, ?4, 0, NULL)",
            params![auth_id, message_sha256, message_blake3, expires_at],
        )
        .map_err(|e| format!("sqlite insert issued_authorizations failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(())
    }

    /// Atomically verifies exact message digest binding and consumes a single-use authorization.
    pub fn consume_authorization_once(
        &mut self,
        auth_id: &str,
        received_sha256: &str,
        received_blake3: &str,
        now_unix_seconds: i64,
    ) -> Result<AuthConsumeStatus, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;

        let row: Option<(String, String, i64, i64)> = tx
            .query_row(
                "SELECT message_sha256, message_blake3, expires_at, consumed
                 FROM issued_authorizations WHERE auth_id = ?1",
                params![auth_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("sqlite query issued_authorizations failed: {e}"))?;

        let Some((expected_sha256, expected_blake3, expires_at, consumed)) = row else {
            tx.rollback().ok();
            return Ok(AuthConsumeStatus::NotFound);
        };

        if consumed != 0 {
            tx.rollback().ok();
            return Ok(AuthConsumeStatus::AlreadyConsumed);
        }

        if now_unix_seconds > expires_at {
            tx.rollback().ok();
            return Ok(AuthConsumeStatus::Expired);
        }

        if received_sha256 != expected_sha256 || received_blake3 != expected_blake3 {
            tx.rollback().ok();
            return Ok(AuthConsumeStatus::DigestMismatch {
                expected_sha256,
                expected_blake3,
            });
        }

        let updated = tx
            .execute(
                "UPDATE issued_authorizations SET consumed = 1, consumed_at = ?2
                 WHERE auth_id = ?1 AND consumed = 0",
                params![auth_id, now_unix_seconds],
            )
            .map_err(|e| format!("sqlite update issued_authorizations failed: {e}"))?;
        if updated != 1 {
            tx.rollback().ok();
            return Ok(AuthConsumeStatus::AlreadyConsumed);
        }

        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(AuthConsumeStatus::Consumed)
    }

    /// Appends a signed decision receipt atomically to SQLite WAL and advances the MMR frontier.
    pub fn append_receipt(
        &mut self,
        receipt_id: &str,
        leaf_json: &[u8],
        signature_hex: &str,
        verdict: &str,
        final_outcome: &str,
    ) -> Result<AppendedReceipt, String> {
        let leaf_digest = blake3_256(leaf_json);
        let leaf_digest_hex = hex::encode(leaf_digest);
        let seq = self.records.len() as u64;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        tx.execute(
            "INSERT INTO swap_receipts (seq, receipt_id, leaf_json, leaf_digest, signature_hex, verdict, final_outcome)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                seq as i64,
                receipt_id,
                leaf_json,
                leaf_digest_hex,
                signature_hex,
                verdict,
                final_outcome
            ],
        )
        .map_err(|e| format!("sqlite insert swap_receipts failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;

        self.records.push(leaf_digest);
        self.frontier
            .append(&leaf_digest)
            .map_err(|e| format!("mmr frontier append failed: {e:?}"))?;
        let mmr_root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e:?}"))?;
        let mmr_proof = mmr::prove(&self.records, seq as usize)
            .map_err(|e| format!("mmr prove failed: {e:?}"))?;

        Ok(AppendedReceipt {
            seq,
            leaf_digest,
            leaf_count: self.records.len() as u64,
            mmr_root,
            mmr_proof,
        })
    }

    pub fn get_receipt_bundle(
        &self,
        receipt_id: &str,
    ) -> Result<Option<StoredReceiptBundle>, String> {
        let row: Option<(i64, Vec<u8>, String, String, String, String)> = self
            .conn
            .query_row(
                "SELECT seq, leaf_json, leaf_digest, signature_hex, verdict, final_outcome
                 FROM swap_receipts WHERE receipt_id = ?1",
                params![receipt_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("sqlite query swap_receipts failed: {e}"))?;

        let Some((seq_i64, leaf_json, stored_digest, signature_hex, verdict, final_outcome)) = row
        else {
            return Ok(None);
        };
        let seq = seq_i64 as u64;
        let leaf_digest = blake3_256(&leaf_json);
        if hex::encode(leaf_digest) != stored_digest {
            return Err(format!("stored receipt integrity violation at seq {seq}"));
        }
        let mmr_root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e:?}"))?;
        let mmr_proof = mmr::prove(&self.records, seq as usize)
            .map_err(|e| format!("mmr prove failed: {e:?}"))?;

        Ok(Some(StoredReceiptBundle {
            seq,
            receipt_id: receipt_id.to_string(),
            leaf_json,
            leaf_digest,
            signature_hex,
            verdict,
            final_outcome,
            leaf_count: self.records.len() as u64,
            mmr_root,
            mmr_proof,
        }))
    }

    pub fn get_receipt_row(&self, receipt_id: &str) -> Result<Option<StoredReceiptRow>, String> {
        let row: Option<(i64, Vec<u8>, String, String, String, String)> = self
            .conn
            .query_row(
                "SELECT seq, leaf_json, leaf_digest, signature_hex, verdict, final_outcome
                 FROM swap_receipts WHERE receipt_id = ?1",
                params![receipt_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("sqlite query swap_receipts failed: {e}"))?;

        let Some((seq_i64, leaf_json, stored_digest, signature_hex, verdict, final_outcome)) = row
        else {
            return Ok(None);
        };
        let seq = seq_i64 as u64;
        let leaf_digest = blake3_256(&leaf_json);
        if hex::encode(leaf_digest) != stored_digest {
            return Err(format!("stored receipt integrity violation at seq {seq}"));
        }
        Ok(Some(StoredReceiptRow {
            seq,
            receipt_id: receipt_id.to_string(),
            leaf_json,
            leaf_digest,
            signature_hex,
            verdict,
            final_outcome,
        }))
    }

    pub fn stats(&self) -> Result<SolanaSwapStoreStats, String> {
        let mmr_root_hex = if self.records.is_empty() {
            None
        } else {
            Some(hex::encode(
                self.frontier
                    .root()
                    .map_err(|e| format!("mmr root failed: {e:?}"))?,
            ))
        };
        self.stats_with_mmr(self.records.len() as u64, mmr_root_hex)
    }

    pub fn stats_with_mmr(
        &self,
        receipt_count: u64,
        mmr_root_hex: Option<String>,
    ) -> Result<SolanaSwapStoreStats, String> {
        let consumed_0x_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM consumed_0x_responses", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("sqlite count consumed_0x_responses failed: {e}"))?;
        let issued_auth_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM issued_authorizations", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("sqlite count issued_authorizations failed: {e}"))?;
        let consumed_auth_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM issued_authorizations WHERE consumed = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("sqlite count consumed auths failed: {e}"))?;
        let signing_boundary_event_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM signing_boundary_events", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("sqlite count signing_boundary_events failed: {e}"))?;
        let onchain_confirmation_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM onchain_confirmations", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("sqlite count onchain_confirmations failed: {e}"))?;
        let pending_reconciliation_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM pending_reconciliations
                 WHERE completed = 0 AND phase NOT IN ('COMMITTED', 'COMPENSATED')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("sqlite count pending_reconciliations failed: {e}"))?;

        Ok(SolanaSwapStoreStats {
            receipt_count,
            consumed_0x_count: consumed_0x_count as u64,
            issued_auth_count: issued_auth_count as u64,
            consumed_auth_count: consumed_auth_count as u64,
            signing_boundary_event_count: signing_boundary_event_count as u64,
            onchain_confirmation_count: onchain_confirmation_count as u64,
            pending_reconciliation_count: pending_reconciliation_count as u64,
            mmr_root_hex,
        })
    }

    /// Registra ou transiciona de forma idempotente o estado transacional de liquidação
    /// associado a `idempotency_key` no SQLite WAL.
    ///
    /// Regras fail-closed:
    /// - Se `idempotency_key` já existir em `RECONCILIATION_REQUIRED` e a requisição tentar
    ///   re-despachar (`Prepared` ou `Dispatched`), retorna o registro existente sem mutar
    ///   (`inserted = false, transitioned = false`).
    /// - Estados terminais (`Committed` ou `Compensated`) são imutáveis.
    /// - Somente transições para `Committed` ou `Compensated` marcam `completed = 1`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_idempotent_settlement(
        &mut self,
        idempotency_key: &str,
        receipt_id: &str,
        tx_signature: &str,
        phase: SwapSettlementPhase,
        last_error: Option<&str>,
        now_unix_seconds: i64,
    ) -> Result<IdempotentSettlementUpsert, String> {
        let key = idempotency_key.trim();
        if key.is_empty() || key.len() > 128 {
            return Err("idempotency_key deve ser não vazia e ter no máximo 128 bytes".to_string());
        }
        let rcpt = receipt_id.trim();
        if rcpt.is_empty() {
            return Err("receipt_id deve ser não vazio".to_string());
        }
        let sig = tx_signature.trim();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;

        let existing =
            query_settlement_by_key(&tx, key)?.or(query_settlement_by_receipt(&tx, rcpt)?);

        if let Some(current) = existing {
            if current.phase.is_terminal() {
                tx.rollback().ok();
                return Ok(IdempotentSettlementUpsert {
                    inserted: false,
                    transitioned: false,
                    row: current,
                });
            }

            let is_duplicate_dispatch = matches!(
                (current.phase, phase),
                (
                    SwapSettlementPhase::ReconciliationRequired,
                    SwapSettlementPhase::Prepared | SwapSettlementPhase::Dispatched
                ) | (
                    SwapSettlementPhase::Dispatched,
                    SwapSettlementPhase::Prepared | SwapSettlementPhase::Dispatched
                ) | (SwapSettlementPhase::Prepared, SwapSettlementPhase::Prepared)
            );
            if is_duplicate_dispatch || !current.phase.can_transition_to(phase) {
                tx.rollback().ok();
                return Ok(IdempotentSettlementUpsert {
                    inserted: false,
                    transitioned: false,
                    row: current,
                });
            }

            let next_sig = if sig.is_empty() {
                current.tx_signature.as_str()
            } else {
                sig
            };
            let next_error = last_error.or(current.last_error.as_deref());
            let completed = phase.is_terminal();
            let completed_at = if completed {
                Some(now_unix_seconds)
            } else {
                None
            };
            let increment_attempts = i64::from(
                phase == SwapSettlementPhase::ReconciliationRequired
                    && current.phase == SwapSettlementPhase::ReconciliationRequired,
            );
            tx.execute(
                "UPDATE pending_reconciliations
                 SET tx_signature = ?2,
                     phase = ?3,
                     attempts = attempts + ?4,
                     last_error = ?5,
                     completed = ?6,
                     completed_at = ?7
                 WHERE receipt_id = ?1",
                params![
                    current.receipt_id,
                    next_sig,
                    phase.as_str(),
                    increment_attempts,
                    next_error,
                    i64::from(completed),
                    completed_at
                ],
            )
            .map_err(|e| format!("sqlite update pending_reconciliations failed: {e}"))?;

            let updated = query_settlement_by_receipt(&tx, &current.receipt_id)?
                .ok_or_else(|| "registro de liquidação ausente após atualização".to_string())?;
            tx.commit()
                .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
            return Ok(IdempotentSettlementUpsert {
                inserted: false,
                transitioned: true,
                row: updated,
            });
        }

        let completed = phase.is_terminal();
        let completed_at = if completed {
            Some(now_unix_seconds)
        } else {
            None
        };
        let initial_attempts: i64 = i64::from(phase == SwapSettlementPhase::ReconciliationRequired);
        tx.execute(
            "INSERT INTO pending_reconciliations (
                receipt_id, idempotency_key, tx_signature, phase,
                enqueued_at, attempts, last_error, completed, completed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rcpt,
                key,
                sig,
                phase.as_str(),
                now_unix_seconds,
                initial_attempts,
                last_error,
                i64::from(completed),
                completed_at
            ],
        )
        .map_err(|e| format!("sqlite insert pending_reconciliations failed: {e}"))?;

        let row = query_settlement_by_key(&tx, key)?
            .ok_or_else(|| "registro de liquidação ausente após inserção".to_string())?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(IdempotentSettlementUpsert {
            inserted: true,
            transitioned: true,
            row,
        })
    }

    /// Consulta o estado transacional persistido para uma `idempotency_key`.
    pub fn get_settlement_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<PendingReconciliationRow>, String> {
        query_settlement_by_key(&self.conn, idempotency_key.trim())
    }

    /// Consulta o estado transacional persistido para um `receipt_id`.
    pub fn get_settlement_by_receipt_id(
        &self,
        receipt_id: &str,
    ) -> Result<Option<PendingReconciliationRow>, String> {
        query_settlement_by_receipt(&self.conn, receipt_id.trim())
    }

    pub fn list_pending_reconciliations(
        &self,
        limit: u64,
    ) -> Result<Vec<PendingReconciliationRow>, String> {
        let clamped = limit.clamp(1, 200) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                        attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE completed = 0 AND phase NOT IN ('COMMITTED', 'COMPENSATED')
                 ORDER BY enqueued_at ASC LIMIT ?1",
            )
            .map_err(|e| format!("sqlite prepare pending_reconciliations failed: {e}"))?;
        let rows = stmt
            .query_map(params![clamped], decode_pending_reconciliation_row)
            .map_err(|e| format!("sqlite query pending_reconciliations failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("sqlite row decode failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn record_reconciliation_attempt(
        &mut self,
        receipt_id: &str,
        last_error: Option<&str>,
        phase: SwapSettlementPhase,
        now_unix_seconds: i64,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        let completed = phase.is_terminal();
        let completed_at = if completed {
            Some(now_unix_seconds)
        } else {
            None
        };
        tx.execute(
            "UPDATE pending_reconciliations
             SET attempts = attempts + 1,
                 phase = ?2,
                 last_error = ?3,
                 completed = ?4,
                 completed_at = ?5
             WHERE receipt_id = ?1",
            params![
                receipt_id,
                phase.as_str(),
                last_error,
                i64::from(completed),
                completed_at
            ],
        )
        .map_err(|e| format!("sqlite update pending_reconciliations failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(())
    }

    pub fn latest_mmr_state(&self) -> Result<Option<(u64, [u8; 32])>, String> {
        if self.records.is_empty() {
            return Ok(None);
        }
        let root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e:?}"))?;
        Ok(Some((self.records.len() as u64, root)))
    }

    /// Atomically persists an on-chain confirmation reconciliation bound to a receipt id.
    /// Returns `Ok(true)` if inserted, `Ok(false)` if this receipt already has a recorded confirmation.
    #[allow(clippy::too_many_arguments)]
    pub fn record_onchain_confirmation(
        &mut self,
        receipt_id: &str,
        tx_signature: &str,
        slot: u64,
        confirmation_status: &str,
        reconciliation_status: &str,
        report_json: &[u8],
        signature_hex: &str,
        recorded_at: i64,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO onchain_confirmations (
                    receipt_id, tx_signature, slot, confirmation_status,
                    reconciliation_status, report_json, signature_hex, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    receipt_id,
                    tx_signature,
                    slot as i64,
                    confirmation_status,
                    reconciliation_status,
                    report_json,
                    signature_hex,
                    recorded_at
                ],
            )
            .map_err(|e| format!("sqlite insert onchain_confirmations failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(inserted == 1)
    }

    pub fn get_onchain_confirmation(
        &self,
        receipt_id: &str,
    ) -> Result<Option<StoredConfirmationRow>, String> {
        self.conn
            .query_row(
                "SELECT receipt_id, tx_signature, slot, confirmation_status,
                        reconciliation_status, report_json, signature_hex, recorded_at
                 FROM onchain_confirmations WHERE receipt_id = ?1",
                params![receipt_id],
                |r| {
                    Ok(StoredConfirmationRow {
                        receipt_id: r.get(0)?,
                        tx_signature: r.get(1)?,
                        slot: r.get::<_, i64>(2)? as u64,
                        confirmation_status: r.get(3)?,
                        reconciliation_status: r.get(4)?,
                        report_json: r.get(5)?,
                        signature_hex: r.get(6)?,
                        recorded_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("sqlite query onchain_confirmations failed: {e}"))
    }

    pub fn record_signing_boundary_event(
        &mut self,
        auth_id: &str,
        accepted: bool,
        reject_code: Option<&str>,
        received_sha256: &str,
        received_blake3: &str,
        recorded_at: i64,
    ) -> Result<u64, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;
        tx.execute(
            "INSERT INTO signing_boundary_events (auth_id, accepted, reject_code, received_sha256, received_blake3, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                auth_id,
                i64::from(accepted),
                reject_code,
                received_sha256,
                received_blake3,
                recorded_at
            ],
        )
        .map_err(|e| format!("sqlite insert signing_boundary_events failed: {e}"))?;
        let id = tx.last_insert_rowid() as u64;
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(id)
    }

    pub fn list_receipts(&self, limit: u64, offset: u64) -> Result<Vec<ReceiptSummaryRow>, String> {
        let clamped_limit = limit.clamp(1, 200) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, receipt_id, leaf_digest, verdict, final_outcome
                 FROM swap_receipts ORDER BY seq ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| format!("sqlite prepare list_receipts failed: {e}"))?;
        let rows = stmt
            .query_map(params![clamped_limit, offset as i64], |r| {
                Ok(ReceiptSummaryRow {
                    seq: r.get::<_, i64>(0)? as u64,
                    receipt_id: r.get(1)?,
                    leaf_digest: r.get(2)?,
                    verdict: r.get(3)?,
                    final_outcome: r.get(4)?,
                })
            })
            .map_err(|e| format!("sqlite query list_receipts failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("sqlite row decode failed: {e}"))?);
        }
        Ok(out)
    }

    /// List receipts whose `seq < max_leaf_count`, guaranteeing every returned
    /// receipt is already present in the published MMR snapshot.
    pub fn list_receipts_up_to(
        &self,
        limit: u64,
        offset: u64,
        max_leaf_count: u64,
    ) -> Result<Vec<ReceiptSummaryRow>, String> {
        let clamped_limit = limit.clamp(1, 200) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, receipt_id, leaf_digest, verdict, final_outcome
                 FROM swap_receipts WHERE seq < ?3 ORDER BY seq ASC LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| format!("sqlite prepare list_receipts_up_to failed: {e}"))?;
        let rows = stmt
            .query_map(
                params![clamped_limit, offset as i64, max_leaf_count as i64],
                |r| {
                    Ok(ReceiptSummaryRow {
                        seq: r.get::<_, i64>(0)? as u64,
                        receipt_id: r.get(1)?,
                        leaf_digest: r.get(2)?,
                        verdict: r.get(3)?,
                        final_outcome: r.get(4)?,
                    })
                },
            )
            .map_err(|e| format!("sqlite query list_receipts_up_to failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("sqlite row decode failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_signing_boundary_events(
        &self,
        auth_id: Option<&str>,
    ) -> Result<Vec<SigningBoundaryEventRow>, String> {
        let mut out = Vec::new();
        if let Some(id) = auth_id {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT seq, auth_id, accepted, reject_code, received_sha256, received_blake3, recorded_at
                     FROM signing_boundary_events WHERE auth_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|e| format!("sqlite prepare signing_boundary_events failed: {e}"))?;
            let rows = stmt
                .query_map(params![id], |r| {
                    Ok(SigningBoundaryEventRow {
                        seq: r.get::<_, i64>(0)? as u64,
                        auth_id: r.get(1)?,
                        accepted: r.get::<_, i64>(2)? != 0,
                        reject_code: r.get(3)?,
                        received_sha256: r.get(4)?,
                        received_blake3: r.get(5)?,
                        recorded_at: r.get(6)?,
                    })
                })
                .map_err(|e| format!("sqlite query signing_boundary_events failed: {e}"))?;
            for row in rows {
                out.push(row.map_err(|e| format!("sqlite row decode failed: {e}"))?);
            }
        } else {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT seq, auth_id, accepted, reject_code, received_sha256, received_blake3, recorded_at
                     FROM signing_boundary_events ORDER BY seq ASC LIMIT 500",
                )
                .map_err(|e| format!("sqlite prepare signing_boundary_events failed: {e}"))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(SigningBoundaryEventRow {
                        seq: r.get::<_, i64>(0)? as u64,
                        auth_id: r.get(1)?,
                        accepted: r.get::<_, i64>(2)? != 0,
                        reject_code: r.get(3)?,
                        received_sha256: r.get(4)?,
                        received_blake3: r.get(5)?,
                        recorded_at: r.get(6)?,
                    })
                })
                .map_err(|e| format!("sqlite query signing_boundary_events failed: {e}"))?;
            for row in rows {
                out.push(row.map_err(|e| format!("sqlite row decode failed: {e}"))?);
            }
        }
        Ok(out)
    }
}

fn ensure_pending_reconciliations_idempotency_schema(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(pending_reconciliations)")
        .map_err(|e| format!("sqlite table_info pending_reconciliations failed: {e}"))?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("sqlite query table_info failed: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("sqlite decode table_info failed: {e}"))?;

    if !cols.iter().any(|c| c == "idempotency_key") {
        conn.execute(
            "ALTER TABLE pending_reconciliations ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''",
            [],
        )
        .map_err(|e| format!("sqlite alter pending_reconciliations add idempotency_key failed: {e}"))?;
        conn.execute(
            "UPDATE pending_reconciliations
             SET idempotency_key = 'receipt:' || receipt_id
             WHERE idempotency_key = ''",
            [],
        )
        .map_err(|e| format!("sqlite backfill idempotency_key failed: {e}"))?;
    }

    if !cols.iter().any(|c| c == "phase") {
        conn.execute(
            "ALTER TABLE pending_reconciliations ADD COLUMN phase TEXT NOT NULL DEFAULT 'DISPATCHED'",
            [],
        )
        .map_err(|e| format!("sqlite alter pending_reconciliations add phase failed: {e}"))?;
        conn.execute(
            "UPDATE pending_reconciliations
             SET phase = CASE WHEN completed = 1 THEN 'COMMITTED' ELSE 'DISPATCHED' END",
            [],
        )
        .map_err(|e| format!("sqlite backfill phase failed: {e}"))?;
    }

    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_reconciliations_idempotency_key
         ON pending_reconciliations(idempotency_key)",
        [],
    )
    .map_err(|e| format!("sqlite create unique index idempotency_key failed: {e}"))?;
    Ok(())
}

fn decode_pending_reconciliation_row(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<PendingReconciliationRow> {
    let phase_raw: String = r.get(3)?;
    let phase = SwapSettlementPhase::from_db_str(&phase_raw).map_err(|msg| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    })?;
    Ok(PendingReconciliationRow {
        receipt_id: r.get(0)?,
        idempotency_key: r.get(1)?,
        tx_signature: r.get(2)?,
        phase,
        enqueued_at: r.get(4)?,
        attempts: r.get::<_, i64>(5)? as u64,
        last_error: r.get(6)?,
        completed: r.get::<_, i64>(7)? != 0,
        completed_at: r.get(8)?,
    })
}

fn query_settlement_by_key(
    conn: &Connection,
    idempotency_key: &str,
) -> Result<Option<PendingReconciliationRow>, String> {
    conn.query_row(
        "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                attempts, last_error, completed, completed_at
         FROM pending_reconciliations
         WHERE idempotency_key = ?1",
        params![idempotency_key],
        decode_pending_reconciliation_row,
    )
    .optional()
    .map_err(|e| format!("sqlite query pending_reconciliations by idempotency_key failed: {e}"))
}

fn query_settlement_by_receipt(
    conn: &Connection,
    receipt_id: &str,
) -> Result<Option<PendingReconciliationRow>, String> {
    conn.query_row(
        "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                attempts, last_error, completed, completed_at
         FROM pending_reconciliations
         WHERE receipt_id = ?1",
        params![receipt_id],
        decode_pending_reconciliation_row,
    )
    .optional()
    .map_err(|e| format!("sqlite query pending_reconciliations by receipt_id failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "arkhe-solana-swap-sqlite-{label}-{}-{nanos}.db",
            std::process::id()
        ))
    }

    #[test]
    fn solana_swap_idempotent_settlement_enforces_unique_key_and_reconciliation_required_lifecycle()
    {
        let db_path = temp_db_path("lifecycle");
        let mut store = SqliteSolanaSwapStore::open(&db_path).expect("abrir store WAL");

        // 1. Prepare
        let prepared = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "",
                SwapSettlementPhase::Prepared,
                None,
                1_760_000_000,
            )
            .expect("inserir Prepared");
        assert!(prepared.inserted);
        assert!(prepared.transitioned);
        assert_eq!(prepared.row.phase, SwapSettlementPhase::Prepared);
        assert!(!prepared.row.completed);

        // 2. Execute / Dispatched
        let dispatched = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "5TxSig001",
                SwapSettlementPhase::Dispatched,
                None,
                1_760_000_005,
            )
            .expect("transicionar para Dispatched");
        assert!(!dispatched.inserted);
        assert!(dispatched.transitioned);
        assert_eq!(dispatched.row.phase, SwapSettlementPhase::Dispatched);
        assert_eq!(dispatched.row.tx_signature, "5TxSig001");

        // 3. Timeout de RPC -> RECONCILIATION_REQUIRED
        let recon = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "5TxSig001",
                SwapSettlementPhase::ReconciliationRequired,
                Some("RPC_TIMEOUT"),
                1_760_000_010,
            )
            .expect("transicionar para ReconciliationRequired");
        assert!(!recon.inserted);
        assert!(recon.transitioned);
        assert_eq!(recon.row.phase, SwapSettlementPhase::ReconciliationRequired);
        assert_eq!(recon.row.last_error.as_deref(), Some("RPC_TIMEOUT"));
        assert!(!recon.row.completed);

        // 4. Retry com mesma idempotency_key NÃO pode voltar a Prepared/Dispatched
        let retry_prepare = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-002",
                "5TxSig002",
                SwapSettlementPhase::Prepared,
                None,
                1_760_000_015,
            )
            .expect("retry Prepared deve retornar estado existente");
        assert!(!retry_prepare.inserted);
        assert!(!retry_prepare.transitioned);
        assert_eq!(retry_prepare.row.receipt_id, "rcpt-001");
        assert_eq!(
            retry_prepare.row.phase,
            SwapSettlementPhase::ReconciliationRequired
        );

        let retry_dispatch = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-002",
                "5TxSig002",
                SwapSettlementPhase::Dispatched,
                None,
                1_760_000_016,
            )
            .expect("retry Dispatched deve retornar estado existente");
        assert!(!retry_dispatch.inserted);
        assert!(!retry_dispatch.transitioned);
        assert_eq!(
            retry_dispatch.row.phase,
            SwapSettlementPhase::ReconciliationRequired
        );

        // Enquanto não finalizado, permanece em pending_reconciliations (inclusive após reabertura WAL)
        drop(store);
        let mut reopened = SqliteSolanaSwapStore::open(&db_path).expect("reabrir store WAL");
        let pending = reopened
            .list_pending_reconciliations(50)
            .expect("listar pendentes");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].idempotency_key, "idem-swap-001");
        assert_eq!(
            pending[0].phase,
            SwapSettlementPhase::ReconciliationRequired
        );

        // Tentativa não-terminal não remove de pending_reconciliations
        reopened
            .record_reconciliation_attempt(
                "rcpt-001",
                Some("CONFIRMATION_NOT_FINALIZED"),
                SwapSettlementPhase::ReconciliationRequired,
                1_760_000_020,
            )
            .expect("registrar tentativa pendente");
        assert_eq!(reopened.list_pending_reconciliations(50).unwrap().len(), 1);

        // 5. Commit finaliza e remove de pending_reconciliations
        reopened
            .record_reconciliation_attempt(
                "rcpt-001",
                None,
                SwapSettlementPhase::Committed,
                1_760_000_030,
            )
            .expect("registrar Commit");
        assert!(reopened
            .list_pending_reconciliations(50)
            .unwrap()
            .is_empty());
        let committed = reopened
            .get_settlement_by_idempotency_key("idem-swap-001")
            .unwrap()
            .expect("registro Committed deve existir");
        assert_eq!(committed.phase, SwapSettlementPhase::Committed);
        assert!(committed.completed);

        // 6. Compensated também finaliza e remove de pending_reconciliations
        let comp_start = reopened
            .upsert_idempotent_settlement(
                "idem-swap-002",
                "rcpt-comp-002",
                "5TxSigComp",
                SwapSettlementPhase::ReconciliationRequired,
                Some("RPC_TIMEOUT"),
                1_760_000_040,
            )
            .expect("inserir segundo settlement");
        assert!(comp_start.inserted);
        assert_eq!(reopened.list_pending_reconciliations(50).unwrap().len(), 1);

        reopened
            .record_reconciliation_attempt(
                "rcpt-comp-002",
                Some("TERMINAL_CONFLICT"),
                SwapSettlementPhase::Compensated,
                1_760_000_050,
            )
            .expect("registrar Compensated");
        assert!(reopened
            .list_pending_reconciliations(50)
            .unwrap()
            .is_empty());

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
