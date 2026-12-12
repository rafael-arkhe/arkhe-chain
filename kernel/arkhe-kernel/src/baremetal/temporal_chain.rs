// ============================================================================
// ARKHE TemporalHashChain — Kernel Implementation
// ============================================================================

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use sha3::{Digest, Sha3_256};

const VERIFY_CACHE_SIZE: usize = 10_000;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TemporalBlock {
    pub block_number: u64,
    pub previous_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp_ns: u64,
    pub active_shards: u32,
    pub block_hash: [u8; 32],
    pub signature: [u8; 64],
}

#[repr(C)]
#[derive(Debug)]
pub struct ChainHeader {
    pub version: u32,
    pub block_count: AtomicU64,
    pub genesis_hash: [u8; 32],
    pub head_hash: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MerkleNode {
    pub hash: [u8; 32],
    pub left: Option<u32>,
    pub right: Option<u32>,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VerifyEntry {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub is_valid: bool,
}

pub struct VerifyCache {
    entries: [Option<VerifyEntry>; VERIFY_CACHE_SIZE],
    count: usize,
}

impl VerifyCache {
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; VERIFY_CACHE_SIZE],
            count: 0,
        }
    }

    #[inline]
    fn slot(block_number: u64) -> usize {
        (block_number % (VERIFY_CACHE_SIZE as u64)) as usize
    }

    pub fn insert(&mut self, entry: VerifyEntry) {
        let idx = Self::slot(entry.block_number);
        if self.entries[idx].is_none() {
            self.count += 1;
        }
        self.entries[idx] = Some(entry);
    }

    pub fn get(&self, block_number: u64) -> Option<VerifyEntry> {
        if self.count == 0 {
            return None;
        }
        let idx = Self::slot(block_number);
        self.entries[idx].filter(|entry| entry.block_number == block_number)
    }
}

impl Default for VerifyCache {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TemporalHashChain {
    pub header: ChainHeader,
    verify_cache: VerifyCache,
    integrity_ok: bool,
}

pub struct MerkleProof {
    pub block_number: u64,
    pub path: Vec<[u8; 32]>,
}

#[repr(C)]
pub struct CausalProof {
    pub cause_block: u64,
    pub effect_block: u64,
    pub valid: bool,
    pub chain_depth: u64,
    pub proof_hash: [u8; 32],
}

impl TemporalHashChain {
    pub fn new(_total_shards: u32) -> Self {
        Self {
            header: ChainHeader {
                version: 0x00_06_00_00,
                block_count: AtomicU64::new(0),
                genesis_hash: [0u8; 32],
                head_hash: [0u8; 32],
            },
            verify_cache: VerifyCache::new(),
            integrity_ok: true,
        }
    }

    pub fn import_genesis(&mut self, genesis_addr: u64) {
        unsafe {
            let genesis: &TemporalBlock = &*(genesis_addr as *const TemporalBlock);
            let hash = self.calculate_block_hash(genesis);
            self.header.genesis_hash = hash;
            self.header.head_hash = hash;
            self.header.block_count.store(1, Ordering::SeqCst);
            self.verify_cache.insert(VerifyEntry {
                block_number: 0,
                block_hash: hash,
                is_valid: true,
            });
        }
    }

    pub fn add_block(&mut self, data: &[u8]) -> [u8; 32] {
        let prev_hash = self.header.head_hash;
        let block_number = self.header.block_count.load(Ordering::SeqCst);

        let block = TemporalBlock {
            block_number,
            previous_hash: prev_hash,
            merkle_root: Self::calculate_merkle_root(data),
            timestamp_ns: Self::atomic_timestamp(),
            active_shards: self.header.version,
            block_hash: [0u8; 32],
            signature: [0u8; 64],
        };

        let block_hash = self.calculate_block_hash(&block);
        self.header.head_hash = block_hash;
        self.header.block_count.fetch_add(1, Ordering::SeqCst);
        self.verify_cache.insert(VerifyEntry {
            block_number,
            block_hash,
            is_valid: true,
        });
        block_hash
    }

    fn calculate_block_hash(&self, block: &TemporalBlock) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(block.previous_hash);
        hasher.update(block.merkle_root);
        hasher.update(block.timestamp_ns.to_le_bytes());
        hasher.update(block.active_shards.to_le_bytes());
        hasher.update(block.block_number.to_le_bytes());
        hasher.finalize().into()
    }

    fn calculate_merkle_root(data: &[u8]) -> [u8; 32] {
        if data.len() <= 64 {
            let mut hasher = Sha3_256::new();
            hasher.update(data);
            return hasher.finalize().into();
        }
        let chunk_size = 4096;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        for chunk in data.chunks(chunk_size) {
            let mut hasher = Sha3_256::new();
            hasher.update(chunk);
            hashes.push(hasher.finalize().into());
        }
        while hashes.len() > 1 {
            let mut next_level = Vec::new();
            for pair in hashes.chunks(2) {
                let mut hasher = Sha3_256::new();
                hasher.update(pair[0]);
                if pair.len() > 1 {
                    hasher.update(pair[1]);
                } else {
                    hasher.update(pair[0]);
                }
                next_level.push(hasher.finalize().into());
            }
            hashes = next_level;
        }
        hashes[0]
    }

    pub fn verify_integrity(&mut self) -> bool {
        let count = self.header.block_count.load(Ordering::SeqCst);
        let start = count.saturating_sub(VERIFY_CACHE_SIZE as u64);
        for i in start..count {
            if let Some(entry) = self.verify_cache.get(i) {
                if !entry.is_valid {
                    self.integrity_ok = false;
                    return false;
                }
            }
        }
        true
    }

    fn atomic_timestamp() -> u64 {
        static TIMER: AtomicU64 = AtomicU64::new(1_715_300_000_000_000_000);
        TIMER.fetch_add(16_666_667, Ordering::SeqCst)
    }

    pub fn get_block(&self, number: u64) -> Option<TemporalBlock> {
        let _ = (number, self.header.block_count.load(Ordering::SeqCst));
        None
    }

    pub fn verify_causal_link(&self, cause: u64, effect: u64) -> bool {
        if cause >= effect {
            return false;
        }
        let mut current = effect;
        while current > cause {
            if let Some(_block) = self.get_block(current) {
                current = current.saturating_sub(1);
            } else {
                return false;
            }
        }
        current == cause
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cache_insert_and_get() {
        let mut c = VerifyCache::new();
        c.insert(VerifyEntry {
            block_number: 7,
            block_hash: [1u8; 32],
            is_valid: true,
        });
        let got = c.get(7).expect("entry present");
        assert_eq!(got.block_number, 7);
        assert!(got.is_valid);
        assert!(c.get(999).is_none());
    }

    #[test]
    fn merkle_root_is_deterministic() {
        let data = b"arkhe temporal block payload";
        let a = TemporalHashChain::calculate_merkle_root(data);
        let b = TemporalHashChain::calculate_merkle_root(data);
        assert_eq!(a, b);
        // Sensível ao conteúdo.
        let c = TemporalHashChain::calculate_merkle_root(b"outro payload");
        assert_ne!(a, c);
    }

    #[test]
    fn merkle_root_handles_large_multichunk_input() {
        // > 64 bytes força o caminho de árvore com múltiplos chunks.
        let big = alloc::vec![0xABu8; 12_000];
        let root = TemporalHashChain::calculate_merkle_root(&big);
        assert_ne!(root, [0u8; 32]);
    }

    #[test]
    fn add_block_links_and_advances_head() {
        let mut chain = TemporalHashChain::new(1);
        let h0 = chain.header.head_hash;
        let hash1 = chain.add_block(b"block-1");
        assert_eq!(chain.header.head_hash, hash1);
        assert_ne!(chain.header.head_hash, h0);
        let hash2 = chain.add_block(b"block-2");
        assert_ne!(hash1, hash2);
        assert_eq!(chain.header.block_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn causal_link_rejects_non_increasing() {
        let chain = TemporalHashChain::new(1);
        assert!(!chain.verify_causal_link(5, 5));
        assert!(!chain.verify_causal_link(9, 3));
    }

    #[test]
    fn verify_cache_duplicate_block_updates_without_incrementing_count() {
        let mut c = VerifyCache::new();
        assert_eq!(c.count, 0);
        assert!(c.get(7).is_none());

        c.insert(VerifyEntry {
            block_number: 7,
            block_hash: [1u8; 32],
            is_valid: true,
        });
        assert_eq!(c.count, 1);

        c.insert(VerifyEntry {
            block_number: 7,
            block_hash: [2u8; 32],
            is_valid: false,
        });
        assert_eq!(c.count, 1);

        let got = c.get(7).expect("updated entry present");
        assert_eq!(got.block_number, 7);
        assert_eq!(got.block_hash, [2u8; 32]);
        assert!(!got.is_valid);
    }

    #[test]
    fn verify_cache_wrap_around_eviction_and_collision_miss() {
        let mut c = VerifyCache::new();
        let cap = VERIFY_CACHE_SIZE as u64;

        // Non-sequential modulo collision: 7 and 7 + VERIFY_CACHE_SIZE map to the same slot.
        c.insert(VerifyEntry {
            block_number: 7,
            block_hash: [0x11u8; 32],
            is_valid: true,
        });
        c.insert(VerifyEntry {
            block_number: 7 + cap,
            block_hash: [0x22u8; 32],
            is_valid: true,
        });
        assert_eq!(c.count, 1);
        assert!(c.get(7).is_none());
        let newer = c.get(7 + cap).expect("newer colliding block present");
        assert_eq!(newer.block_hash, [0x22u8; 32]);

        // Sequential wrap-around past VERIFY_CACHE_SIZE entries.
        let mut seq = VerifyCache::new();
        let total = cap + 250;
        for block_number in 0..total {
            seq.insert(VerifyEntry {
                block_number,
                block_hash: [(block_number & 0xFF) as u8; 32],
                is_valid: true,
            });
        }
        assert_eq!(seq.count, VERIFY_CACHE_SIZE);
        for evicted in 0..250 {
            assert!(seq.get(evicted).is_none());
        }
        for retained in 250..total {
            let entry = seq.get(retained).expect("retained block present");
            assert_eq!(entry.block_number, retained);
            assert!(entry.is_valid);
        }
    }

    #[test]
    fn verify_integrity_empty_chain() {
        let mut chain = TemporalHashChain::new(1);
        assert!(chain.verify_integrity());
        assert!(chain.integrity_ok);
    }

    #[test]
    fn verify_integrity_valid_chain_past_cache_size() {
        let mut chain = TemporalHashChain::new(1);
        let total = (VERIFY_CACHE_SIZE as u64) + 2_000;
        for block_number in 0..total {
            chain.verify_cache.insert(VerifyEntry {
                block_number,
                block_hash: [(block_number & 0xFF) as u8; 32],
                is_valid: true,
            });
        }
        chain.header.block_count.store(total, Ordering::SeqCst);

        assert!(chain.verify_integrity());
        assert!(chain.integrity_ok);
    }

    #[test]
    fn verify_integrity_detects_invalid_cached_entry() {
        let mut chain = TemporalHashChain::new(1);
        let total = (VERIFY_CACHE_SIZE as u64) + 500;
        let bad_block = total - 123;
        for block_number in 0..total {
            chain.verify_cache.insert(VerifyEntry {
                block_number,
                block_hash: [0xAAu8; 32],
                is_valid: block_number != bad_block,
            });
        }
        chain.header.block_count.store(total, Ordering::SeqCst);

        assert!(!chain.verify_integrity());
        assert!(!chain.integrity_ok);
    }

    #[test]
    fn verify_integrity_100k_blocks_benchmark() {
        let mut chain = TemporalHashChain::new(1);
        const TOTAL_BLOCKS: u64 = 100_000;
        const FRAME_BUDGET_US: u128 = 16_667; // 60 Hz frame budget (16.67 ms)

        for block_number in 0..TOTAL_BLOCKS {
            chain.verify_cache.insert(VerifyEntry {
                block_number,
                block_hash: [0x5Au8; 32],
                is_valid: true,
            });
        }
        chain
            .header
            .block_count
            .store(TOTAL_BLOCKS, Ordering::SeqCst);

        let start = std::time::Instant::now();
        let ok = chain.verify_integrity();
        let elapsed = start.elapsed();

        assert!(ok);
        std::eprintln!(
            "verify_integrity at {} blocks took {:?} ({} us)",
            TOTAL_BLOCKS,
            elapsed,
            elapsed.as_micros()
        );
        assert!(
            elapsed.as_micros() < FRAME_BUDGET_US,
            "verify_integrity exceeded 60 Hz frame budget: {:?} >= 16.67 ms",
            elapsed
        );
    }
}
