use arkhe_omninode_client::CidV1;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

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

    pub fn put(&self, cid: CidV1, data: Vec<u8>) {
        let mut map = self.chunks.lock().unwrap();
        map.insert(cid.to_string_repr(), data);
    }

    pub fn get(&self, cid: &CidV1) -> Option<Vec<u8>> {
        let map = self.chunks.lock().unwrap();
        map.get(&cid.to_string_repr()).cloned()
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Option<Vec<u8>> {
        let map = self.chunks.lock().unwrap();
        map.get(cid).cloned()
    }

    /// Verifica se o armazenamento local de chunks está acessível (mutex não envenenado).
    pub fn is_healthy(&self) -> bool {
        self.chunks.lock().is_ok()
    }
}
