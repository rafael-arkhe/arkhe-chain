//! CLI independente em Rust para verificação cruzada byte-a-byte `AACA-F0.2` (`TC-157..TC-210+`).
//!
//! Lê um objeto JSON via `stdin` e emite a resposta canônica determinística via `stdout`.
//! O harness concreto SQLite `WAL + synchronous=FULL` (`B23/B28`) reside aqui (usando
//! `rusqlite` em `dev-dependencies` e `std::fs`) para manter `arkhe-verify-core/src/` 100% puro.

use arkhe_verify_core::aaca_f02_verifier::{
    canonicalize_json_bytes, compute_wal_receipt_digest, constant_time_eq,
    execute_normative_matrix_with_backend, verify_merkle_consistency, verify_merkle_inclusion,
    CrashPoint, CrashTransitionReport, WalCrashBackend,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct SqliteWalCrashHarness {
    db_path: PathBuf,
}

impl SqliteWalCrashHarness {
    fn open(db_path: &Path) -> Result<Self, String> {
        let conn = Self::connect_and_verify_pragmas(db_path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS reservations (
                tx_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                spec_digest TEXT NOT NULL,
                result_digest TEXT,
                reason_code TEXT
            );
            CREATE TABLE IF NOT EXISTS idempotency_log (
                idempotency_key TEXT PRIMARY KEY,
                tx_id TEXT NOT NULL,
                op TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                receipt_digest TEXT NOT NULL
            );",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            db_path: db_path.to_path_buf(),
        })
    }

    fn connect_and_verify_pragmas(db_path: &Path) -> Result<Connection, String> {
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if journal_mode.to_lowercase() != "wal" {
            return Err("ERR_B23_PRAGMA_WAL_REQUIRED".to_string());
        }
        conn.execute_batch(
            "PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| e.to_string())?;
        let sync_mode: i64 = conn
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let fk_mode: i64 = conn
            .query_row("PRAGMA foreign_keys;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        let busy_ms: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if sync_mode != 2 || fk_mode != 1 || busy_ms != 5000 {
            return Err("ERR_B23_PRAGMA_MISMATCH".to_string());
        }
        Ok(conn)
    }
}

impl WalCrashBackend for SqliteWalCrashHarness {
    fn verify_pragmas_summary(&self) -> Result<String, String> {
        let _conn = Self::connect_and_verify_pragmas(&self.db_path)?;
        Ok("wal=wal;synchronous=2;foreign_keys=1;busy_timeout=5000".to_string())
    }

    fn run_reserve(
        &mut self,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        spec_digest: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("wal pragma");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("begin immediate");

        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?1",
                params![idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .expect("select idempotency");

        if let Some((op, stored_req, stored_receipt)) = existing {
            if op == "RESERVE" && constant_time_eq(stored_req.as_bytes(), request_digest.as_bytes())
            {
                let state: String = conn
                    .query_row(
                        "SELECT state FROM reservations WHERE tx_id = ?1",
                        params![tx_id],
                        |r| r.get(0),
                    )
                    .unwrap_or_else(|_| "RESERVED".to_string());
                conn.execute_batch("COMMIT;").expect("commit");
                return CrashTransitionReport {
                    operation: "RESERVE".to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(stored_receipt),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNKNOWN".to_string(),
                final_state: "UNKNOWN".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_IDEMPOTENCY_CONFLICT".to_string()),
                attestation_preserved: true,
            };
        }

        let current_state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select reservation");
        if let Some(st) = current_state {
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: st.clone(),
                final_state: st,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = compute_wal_receipt_digest("RESERVE", tx_id, idempotency_key, spec_digest);
        conn.execute(
            "INSERT INTO reservations(tx_id, state, spec_digest) VALUES (?1, 'RESERVED', ?2)",
            params![tx_id, spec_digest],
        )
        .expect("insert reservation");
        conn.execute(
            "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) VALUES (?1, ?2, 'RESERVE', ?3, ?4)",
            params![idempotency_key, tx_id, request_digest, receipt],
        )
        .expect("insert idempotency");

        if crash_point == CrashPoint::BeforeCommit {
            conn.execute_batch("ROLLBACK;").expect("rollback crash");
            drop(conn);
            let (recovered_state, _) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("SIMULATED_CRASH_BEFORE_COMMIT".to_string()),
                attestation_preserved: true,
            };
        }

        conn.execute_batch("COMMIT;").expect("commit");
        if crash_point == CrashPoint::AfterCommitBeforeAck {
            drop(conn);
            let (recovered_state, recovered_receipt) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: "RESERVE".to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: recovered_receipt,
                rejection_code: Some("SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK".to_string()),
                attestation_preserved: true,
            };
        }

        CrashTransitionReport {
            operation: "RESERVE".to_string(),
            initial_state: "UNRESERVED".to_string(),
            final_state: "RESERVED".to_string(),
            idempotent_replay: false,
            receipt_digest_hex: Some(receipt),
            rejection_code: None,
            attestation_preserved: true,
        }
    }

    fn run_terminal_transition(
        &mut self,
        op_name: &str,
        target_state: &str,
        tx_id: &str,
        idempotency_key: &str,
        request_digest: &str,
        payload_value: &str,
        crash_point: CrashPoint,
    ) -> CrashTransitionReport {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("wal pragma");
        conn.execute_batch("BEGIN IMMEDIATE;")
            .expect("begin immediate");

        // Regra normativa B23: consulta `idempotency_log` ANTES da guarda `RESERVED`!
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT op, request_digest, receipt_digest FROM idempotency_log WHERE idempotency_key = ?1",
                params![idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .expect("select idempotency");

        if let Some((op, stored_req, stored_receipt)) = existing {
            if op == op_name && constant_time_eq(stored_req.as_bytes(), request_digest.as_bytes()) {
                let state: String = conn
                    .query_row(
                        "SELECT state FROM reservations WHERE tx_id = ?1",
                        params![tx_id],
                        |r| r.get(0),
                    )
                    .unwrap_or_else(|_| target_state.to_string());
                conn.execute_batch("COMMIT;").expect("commit");
                return CrashTransitionReport {
                    operation: op_name.to_string(),
                    initial_state: state.clone(),
                    final_state: state,
                    idempotent_replay: true,
                    receipt_digest_hex: Some(stored_receipt),
                    rejection_code: None,
                    attestation_preserved: true,
                };
            }
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "UNKNOWN".to_string(),
                final_state: "UNKNOWN".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_IDEMPOTENCY_CONFLICT".to_string()),
                attestation_preserved: true,
            };
        }

        let current_state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select reservation");
        let Some(st) = current_state else {
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "UNRESERVED".to_string(),
                final_state: "UNRESERVED".to_string(),
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        };
        if st != "RESERVED" {
            conn.execute_batch("ROLLBACK;").expect("rollback");
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: st.clone(),
                final_state: st,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("ERR_INVALID_STATE_TRANSITION".to_string()),
                attestation_preserved: true,
            };
        }

        let receipt = compute_wal_receipt_digest(op_name, tx_id, idempotency_key, payload_value);
        if op_name == "CONFIRM" {
            conn.execute(
                "UPDATE reservations SET state = 'CONFIRMED', result_digest = ?1 WHERE tx_id = ?2",
                params![payload_value, tx_id],
            )
            .expect("update confirm");
        } else {
            conn.execute(
                "UPDATE reservations SET state = 'ABANDONED', reason_code = ?1 WHERE tx_id = ?2",
                params![payload_value, tx_id],
            )
            .expect("update abandon");
        }
        conn.execute(
            "INSERT INTO idempotency_log(idempotency_key, tx_id, op, request_digest, receipt_digest) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![idempotency_key, tx_id, op_name, request_digest, receipt],
        )
        .expect("insert idempotency");

        if crash_point == CrashPoint::BeforeCommit {
            conn.execute_batch("ROLLBACK;").expect("rollback crash");
            drop(conn);
            let (recovered_state, _) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "RESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: None,
                rejection_code: Some("SIMULATED_CRASH_BEFORE_COMMIT".to_string()),
                attestation_preserved: true,
            };
        }

        conn.execute_batch("COMMIT;").expect("commit");
        if crash_point == CrashPoint::AfterCommitBeforeAck {
            drop(conn);
            let (recovered_state, recovered_receipt) = self.verify_recovery_after_reopen(tx_id);
            return CrashTransitionReport {
                operation: op_name.to_string(),
                initial_state: "RESERVED".to_string(),
                final_state: recovered_state,
                idempotent_replay: false,
                receipt_digest_hex: recovered_receipt,
                rejection_code: Some("SIMULATED_CRASH_AFTER_COMMIT_BEFORE_ACK".to_string()),
                attestation_preserved: true,
            };
        }

        CrashTransitionReport {
            operation: op_name.to_string(),
            initial_state: "RESERVED".to_string(),
            final_state: target_state.to_string(),
            idempotent_replay: false,
            receipt_digest_hex: Some(receipt),
            rejection_code: None,
            attestation_preserved: true,
        }
    }

    fn verify_recovery_after_reopen(&self, tx_id: &str) -> (String, Option<String>) {
        let conn = Self::connect_and_verify_pragmas(&self.db_path).expect("reopen wal");
        let state: Option<String> = conn
            .query_row(
                "SELECT state FROM reservations WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select state");
        let receipt: Option<String> = conn
            .query_row(
                "SELECT receipt_digest FROM idempotency_log WHERE tx_id = ?1 ORDER BY rowid DESC LIMIT 1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()
            .expect("select receipt");
        (state.unwrap_or_else(|| "UNRESERVED".to_string()), receipt)
    }
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum CliRequest {
    ExecuteNormativeMatrix,
    Canonicalize {
        raw_hex: String,
        #[serde(default)]
        validate_f00_schema: bool,
    },
    MerkleInclusion {
        leaf_hash_hex: String,
        leaf_index: u64,
        tree_size: u64,
        audit_path_hex: Vec<String>,
        expected_root_hex: String,
    },
    MerkleConsistency {
        first_size: u64,
        second_size: u64,
        first_root_hex: String,
        second_root_hex: String,
        consistency_path_hex: Vec<String>,
    },
}

fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("erro ao ler stdin: {err}");
        std::process::exit(2);
    }
    let req: CliRequest = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("requisição JSON inválida: {err}");
            std::process::exit(2);
        }
    };
    let output = match req {
        CliRequest::ExecuteNormativeMatrix => {
            let seq = TEMP_DIR_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
            let tmp_dir = std::env::temp_dir().join(format!(
                "aaca_f02_rust_wal_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = std::fs::create_dir_all(&tmp_dir);
            let db_path = tmp_dir.join("state.sqlite3");
            let _ = std::fs::remove_file(&db_path);
            let mut harness = SqliteWalCrashHarness::open(&db_path).expect("open wal harness");
            let cases = execute_normative_matrix_with_backend(&mut harness);
            let _ = std::fs::remove_dir_all(&tmp_dir);
            serde_json::to_string(&cases).expect("serialização determinística")
        }
        CliRequest::Canonicalize {
            raw_hex,
            validate_f00_schema,
        } => {
            let raw = hex::decode(&raw_hex).unwrap_or_default();
            let res = canonicalize_json_bytes(&raw, validate_f00_schema);
            serde_json::to_string(&res).expect("serialização determinística")
        }
        CliRequest::MerkleInclusion {
            leaf_hash_hex,
            leaf_index,
            tree_size,
            audit_path_hex,
            expected_root_hex,
        } => {
            let res = verify_merkle_inclusion(
                &leaf_hash_hex,
                leaf_index,
                tree_size,
                &audit_path_hex,
                &expected_root_hex,
            );
            serde_json::to_string(&res).expect("serialização determinística")
        }
        CliRequest::MerkleConsistency {
            first_size,
            second_size,
            first_root_hex,
            second_root_hex,
            consistency_path_hex,
        } => {
            let res = verify_merkle_consistency(
                first_size,
                second_size,
                &first_root_hex,
                &second_root_hex,
                &consistency_path_hex,
            );
            serde_json::to_string(&res).expect("serialização determinística")
        }
    };
    println!("{output}");
}
