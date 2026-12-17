use arkhe_omninode_client::CidV1;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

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

#[derive(Clone, Default)]
pub struct ChunkStorage {
    chunks: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl ChunkStorage {
    pub fn new() -> Self {
        Self {
            chunks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        let mut map = self
            .chunks
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        map.insert(cid.to_string_repr(), data);
        Ok(())
    }

    pub fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let map = self
            .chunks
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        Ok(map.get(&cid.to_string_repr()).cloned())
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let map = self
            .chunks
            .lock()
            .map_err(|_| ChunkStorageError::LockPoisoned)?;
        Ok(map.get(cid).cloned())
    }

    /// Verifica se o armazenamento local de chunks está acessível (mutex não envenenado).
    pub fn is_healthy(&self) -> bool {
        self.chunks.lock().is_ok()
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
