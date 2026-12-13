use arkhe_omninode_client::CidV1;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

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

    /// Non-blocking availability check for readiness probes.
    /// Returns `false` if the underlying mutex is poisoned or cannot be acquired without blocking.
    pub fn is_available(&self) -> bool {
        self.chunks.try_lock().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_storage_reports_unavailable_when_mutex_is_poisoned() {
        let storage = ChunkStorage::new();
        assert!(storage.is_available());

        let poison_clone = storage.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poison_clone.chunks.lock().unwrap();
            panic!("simulate panic while holding ChunkStorage mutex");
        })
        .join();

        assert!(!storage.is_available());
    }
}
