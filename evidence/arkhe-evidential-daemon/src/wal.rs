//! WAL evidencial durável baseado em SQLite (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`,
//! `PRAGMA foreign_keys = ON`) com `fsync` do diretório pai na criação e validação fail-closed
//! contra arquivos legados NDJSON.

use crate::protocol::{
    AnchorProof, EvidentialError, EvidentialReceipt, EvidentialWalStore, WalEntry, WalTip,
};
use arkhe_core::{evidence::EvidenceEnvelope, Digest32};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const DEFAULT_MAX_PENDING_WAL_WRITES: usize = 16;

/// Sincroniza o descritor do diretório pai (`fsync`) para garantir durabilidade de entradas
/// recém-criadas ou renomeadas atomicamente no sistema de arquivos.
pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = File::open(dir_path)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Rejeita fail-closed arquivos existentes não vazios que não possuem o cabeçalho mágico SQLite 3
/// (por exemplo, arquivos WAL legados em formato NDJSON).
fn ensure_sqlite_or_empty(path: &Path) -> Result<(), EvidentialError> {
    if !path.exists() {
        return Ok(());
    }
    let meta = std::fs::metadata(path).map_err(|e| {
        EvidentialError::Wal(format!(
            "falha ao inspecionar arquivo WAL {}: {e}",
            path.display()
        ))
    })?;
    if meta.is_dir() {
        return Err(EvidentialError::Wal(format!(
            "caminho do WAL {} é um diretório, esperado arquivo SQLite",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Ok(());
    }
    let mut file = File::open(path).map_err(|e| {
        EvidentialError::Wal(format!(
            "falha ao ler cabeçalho do WAL {}: {e}",
            path.display()
        ))
    })?;
    let mut header = [0u8; 16];
    let read_res = file.read_exact(&mut header);
    if read_res.is_err() || &header != SQLITE_HEADER_MAGIC {
        return Err(EvidentialError::LegacyWalFormat {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

/// Armazenamento WAL durável em SQLite com modo WAL, `synchronous = FULL` e commits transacionais.
pub struct SqliteEvidentialWal {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
    entry_count: Arc<AtomicU64>,
    full_scan_count: AtomicU64,
    write_semaphore: Arc<Semaphore>,
}

impl SqliteEvidentialWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidentialError> {
        let (wal, _entries) = Self::open_and_load(path)?;
        Ok(wal)
    }

    /// Abre o WAL evidencial e carrega todas as entradas existentes em uma única varredura.
    pub fn open_and_load(path: impl AsRef<Path>) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    EvidentialError::Wal(format!(
                        "falha ao criar diretório do WAL {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        ensure_sqlite_or_empty(&path)?;
        let existed = path.exists();

        let conn = Connection::open(&path).map_err(|e| {
            EvidentialError::Wal(format!("falha ao abrir WAL SQLite {}: {e}", path.display()))
        })?;

        let journal_mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao ativar PRAGMA journal_mode = WAL: {e}"))
            })?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(EvidentialError::Wal(format!(
                "PRAGMA journal_mode não ativou modo WAL (obtido '{journal_mode}')"
            )));
        }
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS evidential_wal_entries (
                 wal_sequence INTEGER PRIMARY KEY,
                 record_hash TEXT UNIQUE NOT NULL,
                 envelope_json TEXT NOT NULL,
                 anchor_proof_json TEXT NOT NULL,
                 receipt_json TEXT NOT NULL
             );",
        )
        .map_err(|e| {
            EvidentialError::Wal(format!(
                "falha ao inicializar esquema do WAL SQLite {}: {e}",
                path.display()
            ))
        })?;

        if !existed {
            sync_parent_dir(&path).map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha ao sincronizar diretório pai do WAL {}: {e}",
                    path.display()
                ))
            })?;
        }

        let wal = Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
            entry_count: Arc::new(AtomicU64::new(0)),
            full_scan_count: AtomicU64::new(0),
            write_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_PENDING_WAL_WRITES)),
        };
        let entries = wal.load_entries()?;
        Ok((wal, entries))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna quantas varreduras completas do arquivo WAL foram executadas desde a abertura.
    pub fn full_scan_count(&self) -> u64 {
        self.full_scan_count.load(Ordering::Acquire)
    }

    /// Persiste atomicamente uma entrada no WAL sem bloquear worker threads do Tokio,
    /// despachando a transação SQLite via `spawn_blocking` protegido por semáforo limitado (fail-closed).
    pub async fn append_atomic_async(&self, entry: WalEntry) -> Result<(), EvidentialError> {
        let permit = Arc::clone(&self.write_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                EvidentialError::Wal(
                    "limite de escritas pendentes no WAL excedido (fail-closed)".into(),
                )
            })?;
        let conn = Arc::clone(&self.conn);
        let entry_count = Arc::clone(&self.entry_count);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Self::append_atomic_inner(&conn, &entry_count, &entry)
        })
        .await
        .map_err(|e| {
            EvidentialError::Wal(format!(
                "falha na tarefa bloqueante de escrita do WAL (fail-closed): {e}"
            ))
        })?
    }

    fn append_atomic_inner(
        conn_lock: &Mutex<Connection>,
        entry_count: &AtomicU64,
        entry: &WalEntry,
    ) -> Result<(), EvidentialError> {
        let seq_i64 = i64::try_from(entry.wal_sequence).map_err(|_| {
            EvidentialError::Wal(format!(
                "sequência WAL fora do intervalo suportado: {}",
                entry.wal_sequence
            ))
        })?;
        let record_hash = entry.envelope.record_hash.to_hex();
        let envelope_json = serde_json::to_string(&entry.envelope).map_err(|e| {
            EvidentialError::Wal(format!("falha ao serializar envelope para o WAL: {e}"))
        })?;
        let anchor_proof_json = serde_json::to_string(&entry.anchor_proof).map_err(|e| {
            EvidentialError::Wal(format!(
                "falha ao serializar prova de ancoragem para o WAL: {e}"
            ))
        })?;
        let receipt_json = serde_json::to_string(&entry.receipt).map_err(|e| {
            EvidentialError::Wal(format!("falha ao serializar recibo para o WAL: {e}"))
        })?;

        let mut conn = conn_lock
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao iniciar transação SQLite WAL: {e}"))
            })?;

        let current_max_i64: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(wal_sequence), 0) FROM evidential_wal_entries",
                [],
                |row| row.get(0),
            )
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao consultar sequência atual do WAL: {e}"))
            })?;
        let current_max = u64::try_from(current_max_i64).map_err(|_| {
            EvidentialError::Wal(format!(
                "sequência máxima WAL inválida no banco: {current_max_i64}"
            ))
        })?;
        let expected_seq = current_max.saturating_add(1);
        if entry.wal_sequence != expected_seq {
            return Err(EvidentialError::Wal(format!(
                "sequência WAL duplicada ou não contígua rejeitada em modo fail-closed: esperado {expected_seq}, recebido {}",
                entry.wal_sequence
            )));
        }

        tx.execute(
            "INSERT INTO evidential_wal_entries
                (wal_sequence, record_hash, envelope_json, anchor_proof_json, receipt_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                seq_i64,
                record_hash,
                envelope_json,
                anchor_proof_json,
                receipt_json
            ],
        )
        .map_err(|e| {
            EvidentialError::Wal(format!(
                "falha ao inserir entrada na sequência WAL {}: {e}",
                entry.wal_sequence
            ))
        })?;

        tx.commit().map_err(|e| {
            EvidentialError::Wal(format!("falha ao confirmar transação SQLite WAL: {e}"))
        })?;

        entry_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

impl EvidentialWalStore for SqliteEvidentialWal {
    fn load_entries(&self) -> Result<Vec<WalEntry>, EvidentialError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        self.full_scan_count.fetch_add(1, Ordering::AcqRel);
        let mut stmt = conn
            .prepare(
                "SELECT wal_sequence, record_hash, envelope_json, anchor_proof_json, receipt_json
                 FROM evidential_wal_entries
                 ORDER BY wal_sequence ASC",
            )
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao preparar consulta do WAL SQLite: {e}"))
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao consultar entradas do WAL SQLite: {e}"))
            })?;

        let mut entries = Vec::new();
        let mut expected_seq: u64 = 1;
        for row_res in rows {
            let (seq_i64, record_hash, envelope_json, anchor_proof_json, receipt_json) = row_res
                .map_err(|e| EvidentialError::Wal(format!("erro de leitura no WAL SQLite: {e}")))?;
            let wal_sequence = u64::try_from(seq_i64).map_err(|_| {
                EvidentialError::Wal(format!(
                    "sequência WAL inválida (negativa): {seq_i64} (fail-closed)"
                ))
            })?;
            if wal_sequence != expected_seq {
                return Err(EvidentialError::Wal(format!(
                    "sequência WAL não contígua no replay: esperado {expected_seq}, encontrado {wal_sequence} (fail-closed)"
                )));
            }
            let envelope: EvidenceEnvelope = serde_json::from_str(&envelope_json).map_err(|e| {
                EvidentialError::Wal(format!(
                    "envelope corrompido na sequência WAL {wal_sequence} (fail-closed): {e}"
                ))
            })?;
            if envelope.record_hash.to_hex() != record_hash.trim().to_ascii_lowercase() {
                return Err(EvidentialError::Wal(format!(
                    "divergência de record_hash na sequência WAL {wal_sequence} (fail-closed)"
                )));
            }
            let anchor_proof: AnchorProof =
                serde_json::from_str(&anchor_proof_json).map_err(|e| {
                    EvidentialError::Wal(format!(
                        "prova de ancoragem corrompida na sequência WAL {wal_sequence} (fail-closed): {e}"
                    ))
                })?;
            let receipt: EvidentialReceipt = serde_json::from_str(&receipt_json).map_err(|e| {
                EvidentialError::Wal(format!(
                    "recibo corrompido na sequência WAL {wal_sequence} (fail-closed): {e}"
                ))
            })?;
            entries.push(WalEntry {
                wal_sequence,
                envelope,
                anchor_proof,
                receipt,
            });
            expected_seq = expected_seq.saturating_add(1);
        }
        self.entry_count
            .store(entries.len() as u64, Ordering::Release);
        Ok(entries)
    }

    fn append_atomic(&self, entry: &WalEntry) -> Result<(), EvidentialError> {
        Self::append_atomic_inner(&self.conn, &self.entry_count, entry)
    }

    fn len(&self) -> Result<u64, EvidentialError> {
        Ok(self.entry_count.load(Ordering::Acquire))
    }

    fn wal_tip(&self) -> Result<WalTip, EvidentialError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidentialError::Wal("lock do WAL envenenado".into()))?;
        let row: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT wal_sequence, record_hash, receipt_json
                 FROM evidential_wal_entries
                 ORDER BY wal_sequence DESC
                 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao consultar topo do WAL SQLite: {e}"))
            })?;
        let Some((seq_i64, record_hash_hex, receipt_json)) = row else {
            return Ok(WalTip {
                wal_sequence: 0,
                record_hash: None,
                mmr_root: None,
            });
        };
        let wal_sequence = u64::try_from(seq_i64).map_err(|_| {
            EvidentialError::Wal(format!("sequência WAL inválida no topo: {seq_i64}"))
        })?;
        let record_hash = hex::decode(record_hash_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(Digest32);
        let receipt: EvidentialReceipt = serde_json::from_str(&receipt_json)
            .map_err(|e| EvidentialError::Wal(format!("recibo corrompido no topo do WAL: {e}")))?;
        let mmr_root = hex::decode(receipt.mmr_root_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(Digest32);
        Ok(WalTip {
            wal_sequence,
            record_hash,
            mmr_root,
        })
    }
}
