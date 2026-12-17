use arkhe_omninode_client::CidV1;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Erros de acesso ao armazenamento local de chunks do OmniNode.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StorageError {
    #[error("mutex do armazenamento de chunks envenenado")]
    LockPoisoned,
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

    pub fn put(&self, cid: CidV1, data: Vec<u8>) -> Result<(), StorageError> {
        let mut map = self.chunks.lock().map_err(|_| StorageError::LockPoisoned)?;
        map.insert(cid.to_string_repr(), data);
        Ok(())
    }

    pub fn get(&self, cid: &CidV1) -> Result<Option<Vec<u8>>, StorageError> {
        let map = self.chunks.lock().map_err(|_| StorageError::LockPoisoned)?;
        Ok(map.get(&cid.to_string_repr()).cloned())
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let map = self.chunks.lock().map_err(|_| StorageError::LockPoisoned)?;
        Ok(map.get(cid).cloned())
    }

    /// Verifica se o armazenamento local de chunks está acessível (mutex não envenenado).
    pub fn is_healthy(&self) -> bool {
        self.chunks.lock().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_chunk_storage_returns_error_and_marks_unhealthy() {
        let storage = ChunkStorage::new();
        assert!(storage.is_healthy());

        let poison_clone = storage.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(_guard) = poison_clone.chunks.lock() {
                panic!("envenenamento intencional para teste");
            }
        })
        .join();

        assert!(!storage.is_healthy());
        let cid = CidV1::from_bytes(b"hello");
        assert_eq!(
            storage.put(cid.clone(), b"hello".to_vec()),
            Err(StorageError::LockPoisoned)
        );
        assert_eq!(storage.get(&cid), Err(StorageError::LockPoisoned));
        assert_eq!(
            storage.get_by_cid_str(&cid.to_string_repr()),
            Err(StorageError::LockPoisoned)
        );
    }
}
