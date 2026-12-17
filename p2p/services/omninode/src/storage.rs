use arkhe_omninode_client::CidV1;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Erros de armazenamento de chunks do `omninode` (livres de pânico em mutex envenenado).
#[derive(Debug, Error)]
pub enum ChunkStorageError {
    #[error("mutex do armazenamento de chunks envenenado")]
    LockPoisoned,
    #[error("falha de persistência SQLite WAL do armazenamento de chunks: {0}")]
    Persistence(String),
    #[error("erro de E/S no armazenamento de chunks: {0}")]
    Io(#[from] std::io::Error),
}

/// Contrato de persistência de chunks para o serviço `omninode`.
pub trait ChunkStore: Send + Sync {
    fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError>;
    fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError>;
    fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError>;
    fn is_healthy(&self) -> bool;
}

/// Armazenamento durável de chunks do `omninode` apoiado em SQLite WAL
/// (`PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`).
#[derive(Clone)]
pub struct ChunkStorage {
    path: Option<PathBuf>,
    conn: Arc<Mutex<Connection>>,
}

impl Default for ChunkStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkStorage {
    /// Cria um armazenamento SQLite em memória (para testes unitários efêmeros).
    pub fn new() -> Self {
        Self::in_memory().expect("falha ao inicializar ChunkStorage SQLite em memória")
    }

    /// Cria um armazenamento SQLite em memória retornando erro tratável.
    pub fn in_memory() -> Result<Self, ChunkStorageError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
    }

    /// Abre (ou cria) o armazenamento durável SQLite WAL de chunks em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ChunkStorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    fn configure_and_init(
        conn: Connection,
        path: Option<PathBuf>,
    ) -> Result<Self, ChunkStorageError> {
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS chunks (
                cid TEXT PRIMARY KEY,
                data BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            );
            ",
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(Self {
            path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Retorna o caminho do arquivo SQLite WAL quando persistente em disco.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO chunks (cid, data, updated_at) VALUES (?1, ?2, ?3)",
            params![cid.to_string_repr(), data, now],
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    pub fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        self.get_by_cid_str(&cid.to_string_repr())
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        conn.query_row(
            "SELECT data FROM chunks WHERE cid = ?1",
            params![cid],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))
    }

    /// Verifica se o armazenamento SQLite WAL de chunks está acessível (mutex não envenenado).
    pub fn is_healthy(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
            .is_ok()
    }

    /// Envenena propositalmente o mutex interno para testes de segurança contra pânico.
    #[doc(hidden)]
    pub fn poison_lock_for_test(&self) {
        let conn = Arc::clone(&self.conn);
        let _ = std::thread::spawn(move || {
            let _guard = conn.lock().unwrap();
            panic!("envenenamento intencional de mutex em teste");
        })
        .join();
    }
}

impl ChunkStore for ChunkStorage {
    fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        ChunkStorage::put(self, cid, data)
    }

    fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        ChunkStorage::get(self, cid)
    }

    fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        ChunkStorage::get_by_cid_str(self, cid)
    }

    fn is_healthy(&self) -> bool {
        ChunkStorage::is_healthy(self)
    }
}
