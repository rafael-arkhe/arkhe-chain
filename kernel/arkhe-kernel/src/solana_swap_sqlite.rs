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

/// Fase transacional persistida de uma intenção de liquidação no Solana Swap Gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapSettlementPhase {
    Prepared,
    Dispatched,
    ReconciliationRequired,
    Committed,
    Compensated,
}

impl SwapSettlementPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prepared => "PREPARED",
            Self::Dispatched => "DISPATCHED",
            Self::ReconciliationRequired => "RECONCILIATION_REQUIRED",
            Self::Committed => "COMMITTED",
            Self::Compensated => "COMPENSATED",
        }
    }

    pub fn from_str_value(raw: &str) -> Result<Self, String> {
        match raw {
            "PREPARED" => Ok(Self::Prepared),
            "DISPATCHED" => Ok(Self::Dispatched),
            "RECONCILIATION_REQUIRED" => Ok(Self::ReconciliationRequired),
            "COMMITTED" => Ok(Self::Committed),
            "COMPENSATED" => Ok(Self::Compensated),
            other => Err(format!("invalid swap settlement phase '{other}'")),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Committed | Self::Compensated)
    }

    pub fn blocks_redispatch(&self) -> bool {
        matches!(
            self,
            Self::Dispatched | Self::ReconciliationRequired | Self::Committed | Self::Compensated
        )
    }

    pub fn can_transition_to(&self, next: Self) -> bool {
        match self {
            Self::Prepared => matches!(
                next,
                Self::Prepared
                    | Self::Dispatched
                    | Self::ReconciliationRequired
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
            Self::Committed => matches!(next, Self::Committed),
            Self::Compensated => matches!(next, Self::Compensated),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReconciliationRow {
    pub idempotency_key: String,
    pub receipt_id: String,
    pub tx_signature: String,
    pub phase: SwapSettlementPhase,
    pub enqueued_at: i64,
    pub updated_at: i64,
    pub attempts: u64,
    pub last_error: Option<String>,
    pub completed: bool,
    pub completed_at: Option<i64>,
}

/// Resultado de `upsert_idempotent_settlement`, indicando se uma nova intenção
/// foi criada ou se um estado existente foi reutilizado/transicionado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentSettlementOutcome {
    pub created: bool,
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
                receipt_id      TEXT PRIMARY KEY,
                idempotency_key TEXT,
                tx_signature    TEXT NOT NULL,
                phase           TEXT NOT NULL DEFAULT 'DISPATCHED'
                    CHECK (phase IN ('PREPARED', 'DISPATCHED', 'RECONCILIATION_REQUIRED', 'COMMITTED', 'COMPENSATED')),
                enqueued_at     INTEGER NOT NULL,
                updated_at      INTEGER NOT NULL DEFAULT 0,
                attempts        INTEGER NOT NULL DEFAULT 0,
                last_error      TEXT,
                completed       INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
                completed_at    INTEGER
            );
            ",
        )
        .map_err(|e| format!("sqlite schema init failed: {e}"))?;

        Self::migrate_pending_reconciliations_additive(&conn)?;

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

    /// Migração aditiva compatível com bancos SQLite WAL existentes de `pending_reconciliations`.
    fn migrate_pending_reconciliations_additive(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(pending_reconciliations)")
            .map_err(|e| format!("sqlite table_info pending_reconciliations failed: {e}"))?;
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("sqlite query table_info failed: {e}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("sqlite decode table_info failed: {e}"))?;

        if !columns.iter().any(|c| c == "idempotency_key") {
            conn.execute(
                "ALTER TABLE pending_reconciliations ADD COLUMN idempotency_key TEXT",
                [],
            )
            .map_err(|e| format!("sqlite migrate add idempotency_key failed: {e}"))?;
        }
        if !columns.iter().any(|c| c == "phase") {
            conn.execute(
                "ALTER TABLE pending_reconciliations ADD COLUMN phase TEXT NOT NULL DEFAULT 'DISPATCHED'",
                [],
            )
            .map_err(|e| format!("sqlite migrate add phase failed: {e}"))?;
        }
        if !columns.iter().any(|c| c == "updated_at") {
            conn.execute(
                "ALTER TABLE pending_reconciliations ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| format!("sqlite migrate add updated_at failed: {e}"))?;
        }

        conn.execute_batch(
            "
            UPDATE pending_reconciliations
               SET idempotency_key = 'legacy:' || receipt_id
             WHERE idempotency_key IS NULL OR trim(idempotency_key) = '';

            UPDATE pending_reconciliations
               SET phase = 'COMMITTED'
             WHERE completed = 1 AND phase NOT IN ('COMMITTED', 'COMPENSATED');

            UPDATE pending_reconciliations
               SET updated_at = COALESCE(completed_at, enqueued_at)
             WHERE updated_at = 0;

            CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_reconciliations_idempotency_key
                ON pending_reconciliations (idempotency_key);
            ",
        )
        .map_err(|e| {
            format!("sqlite migrate pending_reconciliations backfill/index failed: {e}")
        })?;

        Ok(())
    }

    fn decode_pending_reconciliation_row(
        r: &rusqlite::Row<'_>,
    ) -> rusqlite::Result<PendingReconciliationRow> {
        let receipt_id: String = r.get(0)?;
        let idempotency_key: Option<String> = r.get(1)?;
        let tx_signature: String = r.get(2)?;
        let phase_raw: String = r.get(3)?;
        let enqueued_at: i64 = r.get(4)?;
        let updated_at: i64 = r.get(5)?;
        let attempts = r.get::<_, i64>(6)? as u64;
        let last_error: Option<String> = r.get(7)?;
        let completed = r.get::<_, i64>(8)? != 0;
        let completed_at: Option<i64> = r.get(9)?;
        let phase = SwapSettlementPhase::from_str_value(&phase_raw).map_err(|msg| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
            )
        })?;
        Ok(PendingReconciliationRow {
            idempotency_key: idempotency_key.unwrap_or_else(|| format!("legacy:{receipt_id}")),
            receipt_id,
            tx_signature,
            phase,
            enqueued_at,
            updated_at: if updated_at == 0 {
                completed_at.unwrap_or(enqueued_at)
            } else {
                updated_at
            },
            attempts,
            last_error,
            completed,
            completed_at,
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

    /// Persiste ou transiciona atomicamente uma intenção de liquidação identificada
    /// por `idempotency_key` única no SQLite WAL.
    ///
    /// - Se não existir registro para `idempotency_key` nem para `receipt_id`, insere
    ///   uma nova linha (`created = true`).
    /// - Se já existir registro para `idempotency_key`:
    ///   - Retries solicitando `Prepared` ou `Dispatched` quando o estado já avançou
    ///     (ex.: `Dispatched`, `ReconciliationRequired`, `Committed`, `Compensated`)
    ///     retornam o estado persistido sem mutar nem permitir re-despacho (`created = false`).
    ///   - Transições válidas para frente (ex.: `Prepared -> Dispatched`,
    ///     `Dispatched -> ReconciliationRequired`, `ReconciliationRequired -> Committed/Compensated`)
    ///     atualizam a fase atomicamente; `completed = 1` só é definido em `Committed` ou `Compensated`.
    /// - Se já existir registro para `receipt_id` com outra `idempotency_key`, retorna
    ///   o registro existente (`created = false`) preservando unicidade por recibo.
    pub fn upsert_idempotent_settlement(
        &mut self,
        idempotency_key: &str,
        receipt_id: &str,
        tx_signature: &str,
        phase: SwapSettlementPhase,
        now_unix_seconds: i64,
        last_error: Option<&str>,
    ) -> Result<IdempotentSettlementOutcome, String> {
        let key = idempotency_key.trim();
        if key.is_empty() {
            return Err("idempotency_key must be non-empty".to_string());
        }
        let receipt_id = receipt_id.trim();
        if receipt_id.is_empty() {
            return Err("receipt_id must be non-empty".to_string());
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite tx begin failed: {e}"))?;

        let existing_by_key: Option<PendingReconciliationRow> = tx
            .query_row(
                "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                        updated_at, attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE idempotency_key = ?1",
                params![key],
                Self::decode_pending_reconciliation_row,
            )
            .optional()
            .map_err(|e| format!("sqlite query settlement by idempotency_key failed: {e}"))?;

        if let Some(existing) = existing_by_key {
            // Bloqueia re-despacho quando já existe estado em andamento, pendente de reconciliação ou terminal.
            let is_duplicate_dispatch_attempt = existing.phase.blocks_redispatch()
                && matches!(
                    phase,
                    SwapSettlementPhase::Prepared | SwapSettlementPhase::Dispatched
                );
            if is_duplicate_dispatch_attempt
                || existing.phase == phase
                || !existing.phase.can_transition_to(phase)
            {
                tx.commit()
                    .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
                return Ok(IdempotentSettlementOutcome {
                    created: false,
                    row: existing,
                });
            }

            let next_tx_sig = if !tx_signature.trim().is_empty() {
                tx_signature.trim().to_string()
            } else {
                existing.tx_signature.clone()
            };
            let next_completed = phase.is_terminal();
            let next_completed_at = if next_completed {
                Some(now_unix_seconds)
            } else {
                None
            };
            let next_error = match last_error {
                Some(err) => Some(err.to_string()),
                None if next_completed => None,
                None => existing.last_error.clone(),
            };

            tx.execute(
                "UPDATE pending_reconciliations
                 SET tx_signature = ?2,
                     phase = ?3,
                     updated_at = ?4,
                     last_error = ?5,
                     completed = ?6,
                     completed_at = ?7
                 WHERE idempotency_key = ?1",
                params![
                    key,
                    next_tx_sig,
                    phase.as_str(),
                    now_unix_seconds,
                    next_error,
                    i64::from(next_completed),
                    next_completed_at,
                ],
            )
            .map_err(|e| format!("sqlite update idempotent settlement failed: {e}"))?;

            let updated = tx
                .query_row(
                    "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                            updated_at, attempts, last_error, completed, completed_at
                     FROM pending_reconciliations
                     WHERE idempotency_key = ?1",
                    params![key],
                    Self::decode_pending_reconciliation_row,
                )
                .map_err(|e| format!("sqlite reload updated settlement failed: {e}"))?;
            tx.commit()
                .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
            return Ok(IdempotentSettlementOutcome {
                created: false,
                row: updated,
            });
        }

        let existing_by_receipt: Option<PendingReconciliationRow> = tx
            .query_row(
                "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                        updated_at, attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE receipt_id = ?1",
                params![receipt_id],
                Self::decode_pending_reconciliation_row,
            )
            .optional()
            .map_err(|e| format!("sqlite query settlement by receipt_id failed: {e}"))?;

        if let Some(existing) = existing_by_receipt {
            tx.commit()
                .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
            return Ok(IdempotentSettlementOutcome {
                created: false,
                row: existing,
            });
        }

        let completed = phase.is_terminal();
        let completed_at = if completed {
            Some(now_unix_seconds)
        } else {
            None
        };
        tx.execute(
            "INSERT INTO pending_reconciliations (
                receipt_id, idempotency_key, tx_signature, phase,
                enqueued_at, updated_at, attempts, last_error, completed, completed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9)",
            params![
                receipt_id,
                key,
                tx_signature.trim(),
                phase.as_str(),
                now_unix_seconds,
                now_unix_seconds,
                last_error,
                i64::from(completed),
                completed_at,
            ],
        )
        .map_err(|e| format!("sqlite insert idempotent settlement failed: {e}"))?;

        let inserted = PendingReconciliationRow {
            idempotency_key: key.to_string(),
            receipt_id: receipt_id.to_string(),
            tx_signature: tx_signature.trim().to_string(),
            phase,
            enqueued_at: now_unix_seconds,
            updated_at: now_unix_seconds,
            attempts: 0,
            last_error: last_error.map(ToString::to_string),
            completed,
            completed_at,
        };
        tx.commit()
            .map_err(|e| format!("sqlite tx commit failed: {e}"))?;
        Ok(IdempotentSettlementOutcome {
            created: true,
            row: inserted,
        })
    }

    pub fn get_settlement_by_idempotency_key(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<PendingReconciliationRow>, String> {
        self.conn
            .query_row(
                "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                        updated_at, attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE idempotency_key = ?1",
                params![idempotency_key.trim()],
                Self::decode_pending_reconciliation_row,
            )
            .optional()
            .map_err(|e| format!("sqlite query settlement by idempotency_key failed: {e}"))
    }

    pub fn get_settlement_by_receipt_id(
        &self,
        receipt_id: &str,
    ) -> Result<Option<PendingReconciliationRow>, String> {
        self.conn
            .query_row(
                "SELECT receipt_id, idempotency_key, tx_signature, phase, enqueued_at,
                        updated_at, attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE receipt_id = ?1",
                params![receipt_id.trim()],
                Self::decode_pending_reconciliation_row,
            )
            .optional()
            .map_err(|e| format!("sqlite query settlement by receipt_id failed: {e}"))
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
                        updated_at, attempts, last_error, completed, completed_at
                 FROM pending_reconciliations
                 WHERE completed = 0 AND phase NOT IN ('COMMITTED', 'COMPENSATED')
                 ORDER BY enqueued_at ASC LIMIT ?1",
            )
            .map_err(|e| format!("sqlite prepare pending_reconciliations failed: {e}"))?;
        let rows = stmt
            .query_map(params![clamped], Self::decode_pending_reconciliation_row)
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
        phase: SwapSettlementPhase,
        last_error: Option<&str>,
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
                 updated_at = ?3,
                 last_error = ?4,
                 completed = ?5,
                 completed_at = ?6
             WHERE receipt_id = ?1",
            params![
                receipt_id,
                phase.as_str(),
                now_unix_seconds,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DB_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_db_path(label: &str) -> PathBuf {
        let seq = TEST_DB_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-solana-swap-sqlite-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir.join("swap.sqlite")
    }

    #[test]
    fn idempotent_settlement_state_machine_blocks_redispatch_and_only_clears_on_terminal() {
        let db = temp_db_path("state-machine");
        let mut store = SqliteSolanaSwapStore::open(&db).expect("open store");

        let prepared = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "5Sig001",
                SwapSettlementPhase::Prepared,
                1_700_000_000,
                None,
            )
            .expect("insert prepared");
        assert!(prepared.created);
        assert_eq!(prepared.row.phase, SwapSettlementPhase::Prepared);
        assert!(!prepared.row.completed);

        let dispatched = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "5Sig001",
                SwapSettlementPhase::Dispatched,
                1_700_000_001,
                None,
            )
            .expect("transition to dispatched");
        assert!(!dispatched.created);
        assert_eq!(dispatched.row.phase, SwapSettlementPhase::Dispatched);

        let recon = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-001",
                "5Sig001",
                SwapSettlementPhase::ReconciliationRequired,
                1_700_000_002,
                Some("RPC_TIMEOUT"),
            )
            .expect("transition to reconciliation_required");
        assert!(!recon.created);
        assert_eq!(recon.row.phase, SwapSettlementPhase::ReconciliationRequired);
        assert_eq!(recon.row.last_error.as_deref(), Some("RPC_TIMEOUT"));
        assert!(!recon.row.completed);

        // Retry with same idempotency_key trying to re-prepare/re-dispatch MUST NOT mutate phase.
        let retry = store
            .upsert_idempotent_settlement(
                "idem-swap-001",
                "rcpt-002",
                "5Sig002",
                SwapSettlementPhase::Dispatched,
                1_700_000_003,
                None,
            )
            .expect("idempotent retry");
        assert!(!retry.created);
        assert_eq!(retry.row.receipt_id, "rcpt-001");
        assert_eq!(retry.row.tx_signature, "5Sig001");
        assert_eq!(retry.row.phase, SwapSettlementPhase::ReconciliationRequired);

        // Still pending while in ReconciliationRequired.
        let pending = store
            .list_pending_reconciliations(50)
            .expect("list pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].idempotency_key, "idem-swap-001");
        assert_eq!(
            pending[0].phase,
            SwapSettlementPhase::ReconciliationRequired
        );

        // Non-terminal reconciliation attempt keeps row in pending_reconciliations.
        store
            .record_reconciliation_attempt(
                "rcpt-001",
                SwapSettlementPhase::ReconciliationRequired,
                Some("CONFIRMATION_NOT_FINALIZED"),
                1_700_000_004,
            )
            .expect("record non-terminal attempt");
        assert_eq!(
            store.list_pending_reconciliations(50).unwrap().len(),
            1,
            "row must remain in pending_reconciliations until Committed or Compensated"
        );

        // Only Committed (or Compensated) removes row from pending_reconciliations.
        store
            .record_reconciliation_attempt(
                "rcpt-001",
                SwapSettlementPhase::Committed,
                None,
                1_700_000_005,
            )
            .expect("record committed");
        assert!(store.list_pending_reconciliations(50).unwrap().is_empty());

        let loaded = store
            .get_settlement_by_idempotency_key("idem-swap-001")
            .unwrap()
            .expect("row persists after completion");
        assert_eq!(loaded.phase, SwapSettlementPhase::Committed);
        assert!(loaded.completed);
        assert_eq!(loaded.completed_at, Some(1_700_000_005));

        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn additive_migration_preserves_legacy_pending_reconciliations_and_enforces_unique_index() {
        let db = temp_db_path("legacy-migration");
        {
            let conn = Connection::open(&db).expect("open raw legacy sqlite");
            conn.execute_batch(
                "
                CREATE TABLE pending_reconciliations (
                    receipt_id    TEXT PRIMARY KEY,
                    tx_signature  TEXT NOT NULL,
                    enqueued_at   INTEGER NOT NULL,
                    attempts      INTEGER NOT NULL DEFAULT 0,
                    last_error    TEXT,
                    completed     INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0, 1)),
                    completed_at  INTEGER
                );
                INSERT INTO pending_reconciliations (receipt_id, tx_signature, enqueued_at, attempts, completed)
                VALUES ('rcpt-legacy-open', '5LegacyOpen', 1700000000, 2, 0);
                INSERT INTO pending_reconciliations (receipt_id, tx_signature, enqueued_at, attempts, completed, completed_at)
                VALUES ('rcpt-legacy-done', '5LegacyDone', 1700000001, 1, 1, 1700000010);
                ",
            )
            .expect("seed legacy schema");
        }

        let store = SqliteSolanaSwapStore::open(&db).expect("open store with additive migration");
        let pending = store
            .list_pending_reconciliations(50)
            .expect("list pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].receipt_id, "rcpt-legacy-open");
        assert_eq!(pending[0].idempotency_key, "legacy:rcpt-legacy-open");
        assert_eq!(pending[0].phase, SwapSettlementPhase::Dispatched);

        let done = store
            .get_settlement_by_receipt_id("rcpt-legacy-done")
            .unwrap()
            .expect("legacy done row preserved");
        assert_eq!(done.idempotency_key, "legacy:rcpt-legacy-done");
        assert_eq!(done.phase, SwapSettlementPhase::Committed);
        assert!(done.completed);

        // UNIQUE index rejects duplicate idempotency_key at SQLite constraint level.
        let dup_res = store.conn.execute(
            "INSERT INTO pending_reconciliations (receipt_id, idempotency_key, tx_signature, phase, enqueued_at, updated_at)
             VALUES ('rcpt-dup', 'legacy:rcpt-legacy-open', '5Dup', 'DISPATCHED', 1700000020, 1700000020)",
            [],
        );
        assert!(
            dup_res.is_err(),
            "UNIQUE index on idempotency_key must reject duplicates"
        );

        let _ = std::fs::remove_dir_all(db.parent().unwrap());
    }
}
