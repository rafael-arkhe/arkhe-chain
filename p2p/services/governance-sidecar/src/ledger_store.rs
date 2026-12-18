//! Armazenamento SQLite em modo WAL com checkpoints periódicos BLAKE3 para o `AuditLedger`.

use crate::ledger::{
    verify_entry_link, AuditEventType, AuditLedgerEntry, AuditLedgerStore, CheckpointDigest,
    LedgerError, LedgerHeadSnapshot, DEFAULT_CHECKPOINT_INTERVAL,
};
use arkhe_core::{hash_blake3, Digest32};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

const BUSY_TIMEOUT_MS: u64 = 5_000;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Implementação SQLite WAL de [`AuditLedgerStore`] com digests de checkpoint a cada `K` entradas.
pub struct SqliteWalAuditLedgerStore {
    conn: Connection,
    checkpoint_interval: u64,
    path: Option<PathBuf>,
}

impl SqliteWalAuditLedgerStore {
    /// Abre (ou cria) o banco SQLite WAL em `path` com intervalo de checkpoint `checkpoint_interval`.
    ///
    /// Caso `path` já exista no formato legado NDJSON, executa uma migração verificada única
    /// preservando sequências e hashes antes de abrir em modo WAL.
    pub fn open<P: AsRef<Path>>(path: P, checkpoint_interval: u64) -> Result<Self, LedgerError> {
        if checkpoint_interval == 0 {
            return Err(LedgerError::Storage(
                "checkpoint_interval deve ser maior que zero".to_string(),
            ));
        }
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        if path_buf.exists() && !is_sqlite_database_file(&path_buf)? {
            import_legacy_ndjson_to_sqlite(&path_buf, checkpoint_interval)?;
        }

        let conn = open_configured_connection(&path_buf)?;
        let store = Self::init_with_connection(conn, checkpoint_interval, Some(path_buf))?;
        store.verify_tail_since_checkpoint()?;
        Ok(store)
    }

    /// Abre um banco SQLite em memória (útil para testes efêmeros e modo `--ephemeral-dev`).
    pub fn in_memory(checkpoint_interval: u64) -> Result<Self, LedgerError> {
        if checkpoint_interval == 0 {
            return Err(LedgerError::Storage(
                "checkpoint_interval deve ser maior que zero".to_string(),
            ));
        }
        let conn = Connection::open_in_memory().map_err(sqlite_err)?;
        configure_connection(&conn, false)?;
        Self::init_with_connection(conn, checkpoint_interval, None)
    }

    /// Retorna o caminho do arquivo SQLite quando persistente.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Retorna o intervalo de checkpoints configurado.
    pub fn checkpoint_interval(&self) -> u64 {
        self.checkpoint_interval
    }

    fn init_with_connection(
        conn: Connection,
        checkpoint_interval: u64,
        path: Option<PathBuf>,
    ) -> Result<Self, LedgerError> {
        ensure_schema(&conn)?;
        let effective_interval = ensure_meta_row(&conn, checkpoint_interval)?;
        Ok(Self {
            conn,
            checkpoint_interval: effective_interval,
            path,
        })
    }

    fn read_meta(&self) -> Result<(u64, String, u64), LedgerError> {
        self.conn
            .query_row(
                "SELECT head_sequence, head_hash, checkpoint_interval FROM audit_meta WHERE id = 1",
                [],
                |row| {
                    let seq: i64 = row.get(0)?;
                    let hash: String = row.get(1)?;
                    let interval: i64 = row.get(2)?;
                    Ok((seq as u64, hash, interval as u64))
                },
            )
            .map_err(sqlite_err)
    }

    fn read_latest_checkpoint(&self) -> Result<Option<CheckpointDigest>, LedgerError> {
        self.conn
            .query_row(
                "SELECT checkpoint_sequence, entry_count, entry_hash, previous_checkpoint_digest, \
                 checkpoint_digest, created_at_unix \
                 FROM audit_checkpoints \
                 ORDER BY checkpoint_sequence DESC \
                 LIMIT 1",
                [],
                row_to_checkpoint,
            )
            .optional()
            .map_err(sqlite_err)
    }

    fn read_entry_by_sequence(
        &self,
        sequence: u64,
    ) -> Result<Option<AuditLedgerEntry>, LedgerError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT sequence, timestamp_unix, event_type, runtime_id, payload_hash, \
                 payload_json, previous_hash, entry_hash \
                 FROM audit_entries \
                 WHERE sequence = ?1",
            )
            .map_err(sqlite_err)?;
        let raw = stmt
            .query_row(params![sequence as i64], row_to_raw_entry)
            .optional()
            .map_err(sqlite_err)?;
        match raw {
            Some(r) => Ok(Some(decode_raw_entry(r)?)),
            None => Ok(None),
        }
    }

    fn read_tip_entry_header(&self) -> Result<Option<(u64, String)>, LedgerError> {
        self.conn
            .query_row(
                "SELECT sequence, entry_hash FROM audit_entries ORDER BY sequence DESC LIMIT 1",
                [],
                |row| {
                    let seq: i64 = row.get(0)?;
                    let hash: String = row.get(1)?;
                    Ok((seq as u64, hash))
                },
            )
            .optional()
            .map_err(sqlite_err)
    }
}

impl AuditLedgerStore for SqliteWalAuditLedgerStore {
    fn head_snapshot(&self) -> Result<LedgerHeadSnapshot, LedgerError> {
        let (head_sequence, head_hash_hex, _) = self.read_meta()?;
        let head_hash = Digest32::from_hex(&head_hash_hex).map_err(|e| {
            LedgerError::ChainIntegrityViolation {
                sequence: head_sequence,
                reason: format!("head_hash inválido em audit_meta: {e}"),
            }
        })?;
        let latest_checkpoint = self.read_latest_checkpoint()?;
        Ok(LedgerHeadSnapshot {
            len: head_sequence,
            head_hash,
            latest_checkpoint,
        })
    }

    fn append(&mut self, entry: AuditLedgerEntry) -> Result<Option<CheckpointDigest>, LedgerError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let (head_sequence, head_hash, interval): (u64, String, u64) = tx
            .query_row(
                "SELECT head_sequence, head_hash, checkpoint_interval FROM audit_meta WHERE id = 1",
                [],
                |row| {
                    let seq: i64 = row.get(0)?;
                    let hash: String = row.get(1)?;
                    let interval: i64 = row.get(2)?;
                    Ok((seq as u64, hash, interval as u64))
                },
            )
            .map_err(sqlite_err)?;

        let expected_sequence = head_sequence + 1;
        if entry.sequence != expected_sequence {
            return Err(LedgerError::ChainIntegrityViolation {
                sequence: entry.sequence,
                reason: format!(
                    "sequência esperada {expected_sequence}, obtida {}",
                    entry.sequence
                ),
            });
        }
        if entry.previous_hash != head_hash {
            return Err(LedgerError::ChainIntegrityViolation {
                sequence: entry.sequence,
                reason: "divergência em previous_hash ao anexar no SQLite WAL".to_string(),
            });
        }

        let event_type_str = serde_json::to_string(&entry.event_type)?;
        let payload_json = serde_json::to_string(&entry.payload)?;

        tx.execute(
            "INSERT INTO audit_entries (
                sequence, timestamp_unix, event_type, runtime_id,
                payload_hash, payload_json, previous_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                entry.sequence as i64,
                entry.timestamp_unix as i64,
                event_type_str,
                entry.runtime_id,
                entry.payload_hash,
                payload_json,
                entry.previous_hash,
                entry.entry_hash,
            ],
        )
        .map_err(sqlite_err)?;

        tx.execute(
            "UPDATE audit_meta SET head_sequence = ?1, head_hash = ?2 WHERE id = 1",
            params![entry.sequence as i64, entry.entry_hash],
        )
        .map_err(sqlite_err)?;

        let created_checkpoint = if interval > 0 && entry.sequence.is_multiple_of(interval) {
            let prev_cp_digest: String = tx
                .query_row(
                    "SELECT checkpoint_digest FROM audit_checkpoints \
                     ORDER BY checkpoint_sequence DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_err)?
                .unwrap_or_else(|| Digest32::ZERO.to_hex());

            let checkpoint = CheckpointDigest::new(
                entry.sequence,
                entry.sequence,
                entry.entry_hash.clone(),
                prev_cp_digest,
                entry.timestamp_unix,
            )?;

            tx.execute(
                "INSERT INTO audit_checkpoints (
                    checkpoint_sequence, entry_count, entry_hash,
                    previous_checkpoint_digest, checkpoint_digest, created_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    checkpoint.checkpoint_sequence as i64,
                    checkpoint.entry_count as i64,
                    checkpoint.entry_hash,
                    checkpoint.previous_checkpoint_digest,
                    checkpoint.checkpoint_digest,
                    checkpoint.created_at_unix as i64,
                ],
            )
            .map_err(sqlite_err)?;
            Some(checkpoint)
        } else {
            None
        };

        tx.commit().map_err(sqlite_err)?;
        Ok(created_checkpoint)
    }

    fn verify_tail_since_checkpoint(&self) -> Result<LedgerHeadSnapshot, LedgerError> {
        let (head_sequence, head_hash_hex, _) = self.read_meta()?;
        let latest_checkpoint = self.read_latest_checkpoint()?;

        let (mut expected_seq, mut expected_prev) = if let Some(ref cp) = latest_checkpoint {
            if cp.checkpoint_sequence == 0
                || cp.checkpoint_sequence > head_sequence
                || cp.entry_count != cp.checkpoint_sequence
            {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: cp.checkpoint_sequence,
                    reason: format!(
                        "metadados de checkpoint inconsistentes (seq={}, count={}, head={head_sequence})",
                        cp.checkpoint_sequence, cp.entry_count
                    ),
                });
            }

            let computed_cp_digest = cp.compute_digest()?.to_hex();
            if cp.checkpoint_digest != computed_cp_digest {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: cp.checkpoint_sequence,
                    reason: "divergência em checkpoint_digest".to_string(),
                });
            }

            let cp_entry = self
                .read_entry_by_sequence(cp.checkpoint_sequence)?
                .ok_or_else(|| LedgerError::ChainIntegrityViolation {
                    sequence: cp.checkpoint_sequence,
                    reason: "entrada ancorada pelo checkpoint ausente no banco".to_string(),
                })?;

            let computed_payload_hash =
                hash_blake3(&serde_json::to_vec(&cp_entry.payload)?).to_hex();
            if cp_entry.payload_hash != computed_payload_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: cp.checkpoint_sequence,
                    reason: "divergência em payload_hash da entrada do checkpoint".to_string(),
                });
            }
            let computed_entry_hash = cp_entry.compute_entry_hash()?.to_hex();
            if cp_entry.entry_hash != computed_entry_hash || cp_entry.entry_hash != cp.entry_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: cp.checkpoint_sequence,
                    reason: "divergência em entry_hash da entrada do checkpoint".to_string(),
                });
            }

            (cp.checkpoint_sequence + 1, cp.entry_hash.clone())
        } else {
            (1u64, Digest32::ZERO.to_hex())
        };

        let tail_after = expected_seq - 1;
        let tail_entries = self.list_entries(Some(tail_after), None)?;
        for entry in &tail_entries {
            verify_entry_link(entry, expected_seq, &expected_prev)?;
            expected_prev = entry.entry_hash.clone();
            expected_seq += 1;
        }

        let verified_head_sequence = expected_seq - 1;
        if verified_head_sequence != head_sequence {
            return Err(LedgerError::ChainIntegrityViolation {
                sequence: head_sequence,
                reason: format!(
                    "comprimento verificado na cauda ({verified_head_sequence}) diverge de audit_meta ({head_sequence})"
                ),
            });
        }
        if expected_prev != head_hash_hex {
            return Err(LedgerError::ChainIntegrityViolation {
                sequence: head_sequence,
                reason: "head_hash em audit_meta diverge da cauda verificada".to_string(),
            });
        }

        match self.read_tip_entry_header()? {
            Some((tip_seq, tip_hash)) => {
                if tip_seq != head_sequence || tip_hash != head_hash_hex {
                    return Err(LedgerError::ChainIntegrityViolation {
                        sequence: tip_seq,
                        reason: "topo da tabela audit_entries diverge de audit_meta".to_string(),
                    });
                }
            }
            None => {
                if head_sequence != 0 || head_hash_hex != Digest32::ZERO.to_hex() {
                    return Err(LedgerError::ChainIntegrityViolation {
                        sequence: head_sequence,
                        reason: "audit_entries vazio com audit_meta não vazio".to_string(),
                    });
                }
            }
        }

        let head_hash = Digest32::from_hex(&head_hash_hex).map_err(|e| {
            LedgerError::ChainIntegrityViolation {
                sequence: head_sequence,
                reason: format!("head_hash inválido: {e}"),
            }
        })?;

        Ok(LedgerHeadSnapshot {
            len: head_sequence,
            head_hash,
            latest_checkpoint,
        })
    }

    fn list_entries(
        &self,
        after_sequence: Option<u64>,
        limit: Option<usize>,
    ) -> Result<Vec<AuditLedgerEntry>, LedgerError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        let after = after_sequence.unwrap_or(0) as i64;
        let raw_rows: Vec<RawEntryRow> = match limit {
            Some(max) => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT sequence, timestamp_unix, event_type, runtime_id, payload_hash, \
                         payload_json, previous_hash, entry_hash \
                         FROM audit_entries \
                         WHERE sequence > ?1 \
                         ORDER BY sequence ASC \
                         LIMIT ?2",
                    )
                    .map_err(sqlite_err)?;
                let iter = stmt
                    .query_map(params![after, max as i64], row_to_raw_entry)
                    .map_err(sqlite_err)?;
                iter.collect::<Result<Vec<_>, _>>().map_err(sqlite_err)?
            }
            None => {
                let mut stmt = self
                    .conn
                    .prepare(
                        "SELECT sequence, timestamp_unix, event_type, runtime_id, payload_hash, \
                         payload_json, previous_hash, entry_hash \
                         FROM audit_entries \
                         WHERE sequence > ?1 \
                         ORDER BY sequence ASC",
                    )
                    .map_err(sqlite_err)?;
                let iter = stmt
                    .query_map(params![after], row_to_raw_entry)
                    .map_err(sqlite_err)?;
                iter.collect::<Result<Vec<_>, _>>().map_err(sqlite_err)?
            }
        };

        let mut entries = Vec::with_capacity(raw_rows.len());
        for raw in raw_rows {
            entries.push(decode_raw_entry(raw)?);
        }
        Ok(entries)
    }
}

struct RawEntryRow {
    sequence: u64,
    timestamp_unix: u64,
    event_type_json: String,
    runtime_id: String,
    payload_hash: String,
    payload_json: String,
    previous_hash: String,
    entry_hash: String,
}

fn row_to_raw_entry(row: &Row<'_>) -> rusqlite::Result<RawEntryRow> {
    let sequence: i64 = row.get(0)?;
    let timestamp_unix: i64 = row.get(1)?;
    Ok(RawEntryRow {
        sequence: sequence as u64,
        timestamp_unix: timestamp_unix as u64,
        event_type_json: row.get(2)?,
        runtime_id: row.get(3)?,
        payload_hash: row.get(4)?,
        payload_json: row.get(5)?,
        previous_hash: row.get(6)?,
        entry_hash: row.get(7)?,
    })
}

fn decode_raw_entry(raw: RawEntryRow) -> Result<AuditLedgerEntry, LedgerError> {
    let event_type: AuditEventType = serde_json::from_str(&raw.event_type_json)?;
    let payload: serde_json::Value = serde_json::from_str(&raw.payload_json)?;
    Ok(AuditLedgerEntry {
        sequence: raw.sequence,
        timestamp_unix: raw.timestamp_unix,
        event_type,
        runtime_id: raw.runtime_id,
        payload_hash: raw.payload_hash,
        payload,
        previous_hash: raw.previous_hash,
        entry_hash: raw.entry_hash,
    })
}

fn row_to_checkpoint(row: &Row<'_>) -> rusqlite::Result<CheckpointDigest> {
    let checkpoint_sequence: i64 = row.get(0)?;
    let entry_count: i64 = row.get(1)?;
    let created_at_unix: i64 = row.get(5)?;
    Ok(CheckpointDigest {
        checkpoint_sequence: checkpoint_sequence as u64,
        entry_count: entry_count as u64,
        entry_hash: row.get(2)?,
        previous_checkpoint_digest: row.get(3)?,
        checkpoint_digest: row.get(4)?,
        created_at_unix: created_at_unix as u64,
    })
}

fn sqlite_err(err: rusqlite::Error) -> LedgerError {
    LedgerError::Storage(err.to_string())
}

fn open_configured_connection(path: &Path) -> Result<Connection, LedgerError> {
    let conn = Connection::open(path).map_err(sqlite_err)?;
    configure_connection(&conn, true)?;
    Ok(conn)
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<(), LedgerError> {
    conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
        .map_err(sqlite_err)?;
    if enable_wal {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(sqlite_err)?;
    } else {
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(sqlite_err)?;
    }
    Ok(())
}

fn ensure_schema(conn: &Connection) -> Result<(), LedgerError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_entries (
            sequence INTEGER PRIMARY KEY,
            timestamp_unix INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            runtime_id TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS audit_checkpoints (
            checkpoint_sequence INTEGER PRIMARY KEY,
            entry_count INTEGER NOT NULL,
            entry_hash TEXT NOT NULL,
            previous_checkpoint_digest TEXT NOT NULL,
            checkpoint_digest TEXT NOT NULL,
            created_at_unix INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS audit_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            checkpoint_interval INTEGER NOT NULL,
            head_sequence INTEGER NOT NULL,
            head_hash TEXT NOT NULL
         );",
    )
    .map_err(sqlite_err)
}

fn ensure_meta_row(conn: &Connection, default_interval: u64) -> Result<u64, LedgerError> {
    let interval = default_interval.max(1);
    conn.execute(
        "INSERT OR IGNORE INTO audit_meta (id, checkpoint_interval, head_sequence, head_hash)
         VALUES (1, ?1, 0, ?2)",
        params![interval as i64, Digest32::ZERO.to_hex()],
    )
    .map_err(sqlite_err)?;

    let stored_interval: i64 = conn
        .query_row(
            "SELECT checkpoint_interval FROM audit_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    if stored_interval <= 0 {
        return Err(LedgerError::Storage(format!(
            "checkpoint_interval inválido persistido em audit_meta: {stored_interval}"
        )));
    }
    Ok(stored_interval as u64)
}

fn is_sqlite_database_file(path: &Path) -> Result<bool, LedgerError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    let n = file.read(&mut header)?;
    Ok(n == 16 && &header == SQLITE_HEADER_MAGIC)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Importa de forma única e verificada um arquivo legado NDJSON para SQLite WAL.
///
/// Rejeita linhas malformadas ou adulteradas antes de alterar qualquer arquivo no disco.
fn import_legacy_ndjson_to_sqlite(
    path: &Path,
    checkpoint_interval: u64,
) -> Result<(), LedgerError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    let mut verified_entries = Vec::new();
    let mut expected_prev = Digest32::ZERO.to_hex();
    let mut expected_seq = 1u64;

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditLedgerEntry = serde_json::from_str(&line)?;
        verify_entry_link(&entry, expected_seq, &expected_prev)?;
        expected_prev = entry.entry_hash.clone();
        expected_seq += 1;
        verified_entries.push(entry);
    }

    let tmp_path = append_path_suffix(path, &format!(".sqlite.migrating.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let _ = fs::remove_file(append_path_suffix(&tmp_path, "-wal"));
    let _ = fs::remove_file(append_path_suffix(&tmp_path, "-shm"));

    let import_result = (|| -> Result<(), LedgerError> {
        let mut conn = open_configured_connection(&tmp_path)?;
        ensure_schema(&conn)?;
        ensure_meta_row(&conn, checkpoint_interval)?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_err)?;

        let mut head_seq = 0u64;
        let mut head_hash = Digest32::ZERO.to_hex();
        let mut last_cp_digest = Digest32::ZERO.to_hex();

        for entry in &verified_entries {
            let event_type_str = serde_json::to_string(&entry.event_type)?;
            let payload_json = serde_json::to_string(&entry.payload)?;
            tx.execute(
                "INSERT INTO audit_entries (
                    sequence, timestamp_unix, event_type, runtime_id,
                    payload_hash, payload_json, previous_hash, entry_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    entry.sequence as i64,
                    entry.timestamp_unix as i64,
                    event_type_str,
                    entry.runtime_id,
                    entry.payload_hash,
                    payload_json,
                    entry.previous_hash,
                    entry.entry_hash,
                ],
            )
            .map_err(sqlite_err)?;

            head_seq = entry.sequence;
            head_hash = entry.entry_hash.clone();

            if entry.sequence.is_multiple_of(checkpoint_interval) {
                let cp = CheckpointDigest::new(
                    entry.sequence,
                    entry.sequence,
                    entry.entry_hash.clone(),
                    last_cp_digest.clone(),
                    entry.timestamp_unix,
                )?;
                tx.execute(
                    "INSERT INTO audit_checkpoints (
                        checkpoint_sequence, entry_count, entry_hash,
                        previous_checkpoint_digest, checkpoint_digest, created_at_unix
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        cp.checkpoint_sequence as i64,
                        cp.entry_count as i64,
                        cp.entry_hash,
                        cp.previous_checkpoint_digest,
                        cp.checkpoint_digest,
                        cp.created_at_unix as i64,
                    ],
                )
                .map_err(sqlite_err)?;
                last_cp_digest = cp.checkpoint_digest;
            }
        }

        tx.execute(
            "UPDATE audit_meta SET head_sequence = ?1, head_hash = ?2 WHERE id = 1",
            params![head_seq as i64, head_hash],
        )
        .map_err(sqlite_err)?;
        tx.commit().map_err(sqlite_err)?;

        // Consolida WAL no arquivo principal antes do rename atômico.
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sqlite_err)?;
        drop(conn);
        let _ = fs::remove_file(append_path_suffix(&tmp_path, "-wal"));
        let _ = fs::remove_file(append_path_suffix(&tmp_path, "-shm"));
        Ok(())
    })();

    if let Err(err) = import_result {
        let _ = fs::remove_file(&tmp_path);
        let _ = fs::remove_file(append_path_suffix(&tmp_path, "-wal"));
        let _ = fs::remove_file(append_path_suffix(&tmp_path, "-shm"));
        return Err(err);
    }

    let backup_path = append_path_suffix(path, ".ndjson.bak");
    if backup_path.exists() {
        let _ = fs::remove_file(&backup_path);
    }
    fs::rename(path, &backup_path)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::rename(&backup_path, path);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Constrói uma instância padrão em memória do armazenamento SQLite WAL.
pub fn default_in_memory_store() -> Result<SqliteWalAuditLedgerStore, LedgerError> {
    SqliteWalAuditLedgerStore::in_memory(DEFAULT_CHECKPOINT_INTERVAL)
}
