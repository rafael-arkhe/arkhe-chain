#![deny(unsafe_code)]

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("chave nula: record_hash não pode ser [0u8; 32]")]
    NullKey,
    #[error("entrada expirada: {0}")]
    Expired(String),
    #[error("hash inconsistente: esperado {expected}, obtido {actual}")]
    HashMismatch {
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayEntry<V> {
    pub key: [u8; 32],
    pub value: V,
    pub inserted_at_ns: u64,
    pub ttl_secs: Option<u64>,
}

impl<V> ReplayEntry<V> {
    #[must_use]
    pub fn with_ttl(key: [u8; 32], value: V, ttl_secs: u64, inserted_at_ns: u64) -> Self {
        Self {
            key,
            value,
            inserted_at_ns,
            ttl_secs: Some(ttl_secs),
        }
    }

    #[must_use]
    pub fn permanent(key: [u8; 32], value: V, inserted_at_ns: u64) -> Self {
        Self {
            key,
            value,
            inserted_at_ns,
            ttl_secs: None,
        }
    }

    #[must_use]
    pub fn is_expired(&self, now_ns: u64) -> bool {
        match self.ttl_secs {
            None => false,
            Some(ttl) => {
                let ttl_ns = ttl.saturating_mul(1_000_000_000);
                now_ns.saturating_sub(self.inserted_at_ns) > ttl_ns
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ReplayStats {
    pub hits: u64,
    pub misses: u64,
    pub expired_hits: u64,
    pub inserts: u64,
    pub evictions: u64,
}

impl ReplayStats {
    #[must_use]
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses + self.expired_hits;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

#[derive(Debug)]
pub struct ReplayCache<V> {
    entries: HashMap<[u8; 32], ReplayEntry<V>>,
    order: VecDeque<[u8; 32]>,
    stats: Cell<ReplayStats>,
    max_entries: usize,
}

impl<V> ReplayCache<V> {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            stats: Cell::new(ReplayStats::default()),
            max_entries: max_entries.max(1),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    #[must_use]
    pub fn stats(&self) -> ReplayStats {
        self.stats.get()
    }

    pub fn insert(&mut self, entry: ReplayEntry<V>) -> Result<(), ReplayError> {
        if entry.key == [0u8; 32] {
            return Err(ReplayError::NullKey);
        }

        let is_update = self.entries.contains_key(&entry.key);

        if is_update {
            self.order.retain(|k| k != &entry.key);
        } else if self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
                self.bump(|s| s.evictions += 1);
            }
        }

        self.order.push_back(entry.key);
        self.entries.insert(entry.key, entry);
        self.bump(|s| s.inserts += 1);
        Ok(())
    }

    pub fn get(
        &self,
        key: &[u8; 32],
        now_ns: u64,
    ) -> Result<Option<&ReplayEntry<V>>, ReplayError> {
        let entry = match self.entries.get(key) {
            None => {
                self.bump(|s| s.misses += 1);
                return Ok(None);
            }
            Some(e) => e,
        };

        if entry.is_expired(now_ns) {
            self.bump(|s| s.expired_hits += 1);
            return Err(ReplayError::Expired(hex::encode(key)));
        }

        self.bump(|s| s.hits += 1);
        Ok(Some(entry))
    }

    pub fn get_checked(
        &self,
        key: &[u8; 32],
        expected_key: &[u8; 32],
        now_ns: u64,
    ) -> Result<Option<&ReplayEntry<V>>, ReplayError> {
        if key != expected_key {
            return Err(ReplayError::HashMismatch {
                expected: hex::encode(expected_key),
                actual: hex::encode(key),
            });
        }
        self.get(key, now_ns)
    }

    pub fn prune_expired(&mut self, now_ns: u64) -> usize {
        let expired: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(_, e)| e.is_expired(now_ns))
            .map(|(k, _)| *k)
            .collect();

        for key in &expired {
            self.entries.remove(key);
        }
        self.order.retain(|k| !expired.contains(k));

        expired.len()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn bump(&self, f: impl FnOnce(&mut ReplayStats)) {
        let mut s = self.stats.get();
        f(&mut s);
        self.stats.set(s);
    }
}

#[must_use]
pub fn record_hash(input: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("arkhe-replay-input-v1");
    h.update(&(input.len() as u64).to_le_bytes());
    h.update(input);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut cache = ReplayCache::new(10);
        let key = record_hash(b"input");
        cache
            .insert(ReplayEntry::permanent(key, 42u32, 1000))
            .unwrap();
        let got = cache.get(&key, 2000).unwrap().unwrap();
        assert_eq!(got.value, 42);
    }

    #[test]
    fn null_key_rejected() {
        let mut cache: ReplayCache<u32> = ReplayCache::new(10);
        let err = cache
            .insert(ReplayEntry::permanent([0u8; 32], 42u32, 1000))
            .unwrap_err();
        assert!(matches!(err, ReplayError::NullKey));
    }

    #[test]
    fn miss_returns_none() {
        let cache: ReplayCache<u32> = ReplayCache::new(10);
        let key = record_hash(b"absent");
        assert!(cache.get(&key, 2000).unwrap().is_none());
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn expired_rejected() {
        let mut cache = ReplayCache::new(10);
        let key = record_hash(b"input");
        cache
            .insert(ReplayEntry::with_ttl(key, 42u32, 1, 1_000_000_000))
            .unwrap();
        let err = cache.get(&key, 3_000_000_000).unwrap_err();
        assert!(matches!(err, ReplayError::Expired(_)));
        assert_eq!(cache.stats().expired_hits, 1);
    }

    #[test]
    fn hash_deterministic() {
        assert_eq!(record_hash(b"same"), record_hash(b"same"));
        assert_ne!(record_hash(b"same"), record_hash(b"other"));
    }

    #[test]
    fn capacity_clamped() {
        let cache: ReplayCache<u32> = ReplayCache::new(0);
        assert_eq!(cache.capacity(), 1);
    }

    #[test]
    fn eviction_is_fifo() {
        let mut cache = ReplayCache::new(2);
        let k1 = record_hash(b"a");
        let k2 = record_hash(b"b");
        let k3 = record_hash(b"c");
        cache.insert(ReplayEntry::permanent(k1, 1u32, 100)).unwrap();
        cache.insert(ReplayEntry::permanent(k2, 2u32, 200)).unwrap();
        cache.insert(ReplayEntry::permanent(k3, 3u32, 300)).unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1, 1000).unwrap().is_none());
        assert!(cache.get(&k2, 1000).unwrap().is_some());
        assert!(cache.get(&k3, 1000).unwrap().is_some());
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn update_moves_to_end_of_order() {
        let mut cache = ReplayCache::new(2);
        let k1 = record_hash(b"a");
        let k2 = record_hash(b"b");
        let k3 = record_hash(b"c");

        cache.insert(ReplayEntry::permanent(k1, 1u32, 100)).unwrap();
        cache.insert(ReplayEntry::permanent(k2, 2u32, 200)).unwrap();
        cache.insert(ReplayEntry::permanent(k1, 10u32, 300)).unwrap();
        cache.insert(ReplayEntry::permanent(k3, 3u32, 400)).unwrap();

        assert!(cache.get(&k1, 1000).unwrap().is_some());
        assert!(cache.get(&k2, 1000).unwrap().is_none());
    }

    #[test]
    fn get_checked_detects_mismatch() {
        let cache: ReplayCache<u32> = ReplayCache::new(10);
        let k = record_hash(b"a");
        let other = record_hash(b"b");
        let err = cache.get_checked(&k, &other, 1000).unwrap_err();
        assert!(matches!(err, ReplayError::HashMismatch { .. }));
    }

    #[test]
    fn prune_removes_only_expired() {
        let mut cache = ReplayCache::new(10);
        let k1 = record_hash(b"a");
        let k2 = record_hash(b"b");
        cache
            .insert(ReplayEntry::with_ttl(k1, 1u32, 1, 1_000_000_000))
            .unwrap();
        cache
            .insert(ReplayEntry::permanent(k2, 2u32, 1_000_000_000))
            .unwrap();
        let removed = cache.prune_expired(3_000_000_000);
        assert_eq!(removed, 1);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&k2, 3_000_000_000).unwrap().is_some());
    }

    #[test]
    fn clear_empties_entries_keeps_stats() {
        let mut cache = ReplayCache::new(10);
        let k = record_hash(b"a");
        cache.insert(ReplayEntry::permanent(k, 1u32, 100)).unwrap();
        assert_eq!(cache.stats().inserts, 1);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.stats().inserts, 1);
    }

    #[test]
    fn hit_rate_computation() {
        let mut cache = ReplayCache::new(10);
        let k = record_hash(b"a");
        cache.insert(ReplayEntry::permanent(k, 1u32, 100)).unwrap();

        let _ = cache.get(&k, 200);
        let _ = cache.get(&record_hash(b"b"), 200);
        let _ = cache.get(&k, 200);

        let s = cache.stats();
        assert_eq!(s.hits, 2);
        assert_eq!(s.misses, 1);
        assert!((s.hit_rate() - 2.0 / 3.0).abs() < 1e-9);
    }
}
