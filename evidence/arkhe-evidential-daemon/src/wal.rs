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
use std::sync::{mpsc, Arc};
use tokio::sync::oneshot;

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_ACTOR_QUEUE_CAPACITY: usize = 64;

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

/// Conexão SQLite exclusiva (sem `Mutex`) destinada à posse direta em thread/actor dedicada.
pub(crate) struct SqliteWalConnection {
    path: PathBuf,
    conn: Connection,
    entry_count: Arc<AtomicU64>,
    full_scan_count: Arc<AtomicU64>,
}

impl SqliteWalConnection {
    /// Abre o banco SQLite WAL em modo durável (`journal_mode = WAL`, `synchronous = FULL`,
    /// `foreign_keys = ON`) e realiza uma única varredura completa das entradas existentes.
    pub(crate) fn open_and_load(
        path: &Path,
        entry_count: Arc<AtomicU64>,
        full_scan_count: Arc<AtomicU64>,
    ) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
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

        ensure_sqlite_or_empty(path)?;
        let existed = path.exists();

        let conn = Connection::open(path).map_err(|e| {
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
            sync_parent_dir(path).map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha ao sincronizar diretório pai do WAL {}: {e}",
                    path.display()
                ))
            })?;
        }

        let mut wal = Self {
            path: path.to_path_buf(),
            conn,
            entry_count,
            full_scan_count,
        };
        let entries = wal.load_entries()?;
        Ok((wal, entries))
    }

    pub(crate) fn load_entries(&mut self) -> Result<Vec<WalEntry>, EvidentialError> {
        self.full_scan_count.fetch_add(1, Ordering::AcqRel);
        let mut stmt = self
            .conn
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

    pub(crate) fn append_atomic(&mut self, entry: &WalEntry) -> Result<(), EvidentialError> {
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

        let tx = self
            .conn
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

        self.entry_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub(crate) fn wal_tip(&mut self) -> Result<WalTip, EvidentialError> {
        let row: Option<(i64, String, String)> = self
            .conn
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

    /// Sonda a acessibilidade do banco SQLite WAL em disco, confirma `PRAGMA journal_mode = WAL`
    /// e consulta o topo atual da tabela `evidential_wal_entries`.
    pub(crate) fn probe_health(&mut self) -> Result<WalTip, EvidentialError> {
        let meta = std::fs::metadata(&self.path).map_err(|e| {
            EvidentialError::Wal(format!(
                "arquivo WAL SQLite inacessível em {}: {e}",
                self.path.display()
            ))
        })?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(EvidentialError::Wal(format!(
                "arquivo WAL SQLite ausente ou vazio em {}",
                self.path.display()
            )));
        }
        ensure_sqlite_or_empty(&self.path)?;

        let journal_mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(|e| {
                EvidentialError::Wal(format!("falha ao consultar PRAGMA journal_mode: {e}"))
            })?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            return Err(EvidentialError::Wal(format!(
                "PRAGMA journal_mode fora do modo WAL (obtido '{journal_mode}')"
            )));
        }
        self.wal_tip()
    }
}

enum WalActorRequest {
    LoadEntries(mpsc::SyncSender<Result<Vec<WalEntry>, EvidentialError>>),
    AppendAtomic {
        entry: Box<WalEntry>,
        reply: mpsc::SyncSender<Result<(), EvidentialError>>,
    },
    AppendAtomicAsync {
        entry: Box<WalEntry>,
        reply: oneshot::Sender<Result<(), EvidentialError>>,
    },
    WalTip(mpsc::SyncSender<Result<WalTip, EvidentialError>>),
}

/// Armazenamento WAL durável em SQLite com modo WAL, `synchronous = FULL` e commits transacionais
/// executados em uma thread dedicada proprietária da conexão SQLite (sem `std::sync::Mutex`).
pub struct SqliteEvidentialWal {
    path: PathBuf,
    tx: mpsc::SyncSender<WalActorRequest>,
    entry_count: Arc<AtomicU64>,
    full_scan_count: Arc<AtomicU64>,
}

impl SqliteEvidentialWal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidentialError> {
        let (wal, _entries) = Self::open_and_load(path)?;
        Ok(wal)
    }

    /// Abre o WAL evidencial em uma thread dedicada e carrega todas as entradas existentes em uma única varredura.
    pub fn open_and_load(path: impl AsRef<Path>) -> Result<(Self, Vec<WalEntry>), EvidentialError> {
        let path = path.as_ref().to_path_buf();
        let entry_count = Arc::new(AtomicU64::new(0));
        let full_scan_count = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::sync_channel::<WalActorRequest>(WAL_ACTOR_QUEUE_CAPACITY);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<Vec<WalEntry>, EvidentialError>>(1);

        let actor_path = path.clone();
        let actor_entry_count = Arc::clone(&entry_count);
        let actor_full_scan_count = Arc::clone(&full_scan_count);
        std::thread::Builder::new()
            .name("arkhe-evidential-wal".into())
            .spawn(move || {
                let (mut conn, entries) = match SqliteWalConnection::open_and_load(
                    &actor_path,
                    actor_entry_count,
                    actor_full_scan_count,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                if init_tx.send(Ok(entries)).is_err() {
                    return;
                }
                while let Ok(req) = rx.recv() {
                    match req {
                        WalActorRequest::LoadEntries(reply) => {
                            let _ = reply.send(conn.load_entries());
                        }
                        WalActorRequest::AppendAtomic { entry, reply } => {
                            let _ = reply.send(conn.append_atomic(&entry));
                        }
                        WalActorRequest::AppendAtomicAsync { entry, reply } => {
                            let _ = reply.send(conn.append_atomic(&entry));
                        }
                        WalActorRequest::WalTip(reply) => {
                            let _ = reply.send(conn.wal_tip());
                        }
                    }
                }
            })
            .map_err(|e| {
                EvidentialError::Wal(format!(
                    "falha ao iniciar thread dedicada do WAL SQLite: {e}"
                ))
            })?;

        let entries = init_rx.recv().map_err(|_| {
            EvidentialError::Wal(
                "thread dedicada do WAL SQLite encerrou antes da inicialização".into(),
            )
        })??;

        Ok((
            Self {
                path,
                tx,
                entry_count,
                full_scan_count,
            },
            entries,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna quantas varreduras completas do arquivo WAL foram executadas desde a abertura.
    pub fn full_scan_count(&self) -> u64 {
        self.full_scan_count.load(Ordering::Acquire)
    }

    /// Persiste atomicamente uma entrada no WAL sem bloquear worker threads do Tokio,
    /// despachando a transação SQLite para a thread dedicada do WAL via fila limitada (fail-closed).
    pub async fn append_atomic_async(&self, entry: WalEntry) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(WalActorRequest::AppendAtomicAsync {
                entry: Box::new(entry),
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: WAL_ACTOR_QUEUE_CAPACITY,
                },
                mpsc::TrySendError::Disconnected(_) => {
                    EvidentialError::Wal("actor dedicado do WAL encerrado".into())
                }
            })?;
        reply_rx.await.map_err(|_| {
            EvidentialError::Wal("actor dedicado do WAL encerrou antes de responder".into())
        })?
    }
}

impl EvidentialWalStore for SqliteEvidentialWal {
    fn load_entries(&self) -> Result<Vec<WalEntry>, EvidentialError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(WalActorRequest::LoadEntries(reply_tx))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: WAL_ACTOR_QUEUE_CAPACITY,
                },
                mpsc::TrySendError::Disconnected(_) => {
                    EvidentialError::Wal("actor dedicado do WAL encerrado".into())
                }
            })?;
        reply_rx.recv().map_err(|_| {
            EvidentialError::Wal("actor dedicado do WAL encerrou antes de responder".into())
        })?
    }

    fn append_atomic(&self, entry: &WalEntry) -> Result<(), EvidentialError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(WalActorRequest::AppendAtomic {
                entry: Box::new(entry.clone()),
                reply: reply_tx,
            })
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: WAL_ACTOR_QUEUE_CAPACITY,
                },
                mpsc::TrySendError::Disconnected(_) => {
                    EvidentialError::Wal("actor dedicado do WAL encerrado".into())
                }
            })?;
        reply_rx.recv().map_err(|_| {
            EvidentialError::Wal("actor dedicado do WAL encerrou antes de responder".into())
        })?
    }

    fn len(&self) -> Result<u64, EvidentialError> {
        Ok(self.entry_count.load(Ordering::Acquire))
    }

    fn wal_tip(&self) -> Result<WalTip, EvidentialError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(WalActorRequest::WalTip(reply_tx))
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => EvidentialError::PersistenceOverloaded {
                    capacity: WAL_ACTOR_QUEUE_CAPACITY,
                },
                mpsc::TrySendError::Disconnected(_) => {
                    EvidentialError::Wal("actor dedicado do WAL encerrado".into())
                }
            })?;
        reply_rx.recv().map_err(|_| {
            EvidentialError::Wal("actor dedicado do WAL encerrou antes de responder".into())
        })?
    }
}
