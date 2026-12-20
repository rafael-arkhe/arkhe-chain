use arkhe_omninode_client::CidV1;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

/// Alias de compatibilidade para erros de armazenamento local de chunks do OmniNode.
pub type StorageError = ChunkStorageError;

const BUSY_TIMEOUT_MS: u64 = 5_000;

/// Erros tipados do armazenamento durável de chunks do OmniNode.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChunkStorageError {
    #[error("armazenamento de chunks indisponível: lock envenenado")]
    LockPoisoned,
    #[error("falha de persistência SQLite WAL no armazenamento de chunks: {0}")]
    Persistence(String),
}

/// Contrato de persistência de chunks endereçados por CIDv1.
pub trait ChunkStore: Send + Sync {
    fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError>;
    fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError>;
    fn health_check(&self) -> Result<(), ChunkStorageError>;
}

/// Implementação SQLite WAL durável de [`ChunkStore`] usando `PRAGMA journal_mode = WAL`,
/// `PRAGMA synchronous = FULL` e transações `BEGIN IMMEDIATE`.
pub struct SqliteChunkStore {
    path: Option<PathBuf>,
    conn: Mutex<Connection>,
}

impl SqliteChunkStore {
    /// Abre (ou cria) o banco SQLite WAL de chunks em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ChunkStorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
            }
        }
        let conn =
            Connection::open(&path).map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, Some(path))
    }

    /// Cria um banco SQLite em memória (para testes unitários efêmeros).
    pub fn in_memory() -> Result<Self, ChunkStorageError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Self::configure_and_init(conn, None)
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
            ",
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS omninode_chunks (
                cid TEXT PRIMARY KEY,
                data BLOB NOT NULL
            );
            ",
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;

        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

impl ChunkStore for SqliteChunkStore {
    fn put_chunk(&self, cid: &str, data: &[u8]) -> Result<(), ChunkStorageError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.execute(
            "INSERT OR REPLACE INTO omninode_chunks (cid, data) VALUES (?1, ?2)",
            params![cid, data],
        )
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        tx.commit()
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn get_chunk(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        conn.query_row(
            "SELECT data FROM omninode_chunks WHERE cid = ?1",
            params![cid],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|e| ChunkStorageError::Persistence(e.to_string()))
    }

    fn health_check(&self) -> Result<(), ChunkStorageError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        let _: i64 = conn
            .query_row("SELECT 1", [], |row| row.get(0))
            .map_err(|e| ChunkStorageError::Persistence(e.to_string()))?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct ChunkStorage {
    store: Arc<dyn ChunkStore>,
}

impl Default for ChunkStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkStorage {
    /// Cria um armazenamento apoiado por SQLite em memória (para testes efêmeros).
    pub fn new() -> Self {
        Self::in_memory().expect("falha ao inicializar banco SQLite em memória do OmniNode")
    }

    /// Abre um armazenamento durável de chunks apoiado por SQLite WAL em `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ChunkStorageError> {
        let store = SqliteChunkStore::open(path)?;
        Ok(Self {
            store: Arc::new(store),
        })
    }

    /// Cria um armazenamento SQLite em memória com tratamento explícito de erro.
    pub fn in_memory() -> Result<Self, ChunkStorageError> {
        let store = SqliteChunkStore::in_memory()?;
        Ok(Self {
            store: Arc::new(store),
        })
    }

    /// Constrói um `ChunkStorage` sobre uma implementação customizada de [`ChunkStore`].
    pub fn with_store(store: Arc<dyn ChunkStore>) -> Self {
        Self { store }
    }

    pub fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        self.store.put_chunk(&cid.to_string_repr(), &data)
    }

    pub fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        self.store.get_chunk(&cid.to_string_repr())
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        self.store.get_chunk(cid)
    }

    /// Executa a leitura de chunk por CID em uma thread bloqueante dedicada via
    /// `tokio::task::spawn_blocking`, evitando bloquear workers do runtime Tokio
    /// sob o `Mutex<Connection>` de [`SqliteChunkStore`].
    pub async fn get_by_cid_str_async(
        &self,
        cid: impl Into<String>,
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let store = Arc::clone(&self.store);
        let cid = cid.into();
        tokio::task::spawn_blocking(move || store.get_chunk(&cid))
            .await
            .map_err(|err| {
                ChunkStorageError::Persistence(format!(
                    "falha na tarefa bloqueante de leitura de chunk: {err}"
                ))
            })?
    }

    /// Verifica se o armazenamento local de chunks SQLite WAL está saudável e acessível.
    pub fn is_healthy(&self) -> bool {
        self.store.health_check().is_ok()
    }

    /// Verifica de forma assíncrona se o armazenamento local de chunks está saudável,
    /// executando a sonda bloqueante em `tokio::task::spawn_blocking` (fail-closed em erro).
    pub async fn is_healthy_async(&self) -> bool {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.health_check().is_ok())
            .await
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_chunk_storage_returns_error_and_marks_unhealthy() {
        let sqlite_store = Arc::new(SqliteChunkStore::in_memory().expect("in-memory sqlite"));
        let storage = ChunkStorage::with_store(sqlite_store.clone());
        assert!(storage.is_healthy());

        let poison_store = Arc::clone(&sqlite_store);
        let _ = std::thread::spawn(move || {
            if let Ok(_guard) = poison_store.conn.lock() {
                panic!("envenenamento intencional para teste");
            }
        })
        .join();

        assert!(!storage.is_healthy());
        let cid = CidV1::from_bytes(b"hello");
        assert_eq!(
            storage.put(cid.clone(), b"hello".to_vec()),
            Err(ChunkStorageError::LockPoisoned)
        );
        assert_eq!(storage.get(&cid), Err(ChunkStorageError::LockPoisoned));
        assert_eq!(
            storage.get_by_cid_str(&cid.to_string_repr()),
            Err(ChunkStorageError::LockPoisoned)
        );
    }
}
