#![allow(dead_code, clippy::len_without_is_empty, clippy::result_unit_err)]
pub mod cid;
pub mod cll;
pub mod index;
pub mod mmr;
pub mod record;
pub mod wal;

#[derive(Debug)]
pub struct MmrState {
    pub size: u64,
}
impl MmrState {
    pub fn empty() -> Self {
        Self { size: 0 }
    }
    pub fn append(&mut self, _: [u8; 32]) -> Result<(), ()> {
        self.size += 1;
        Ok(())
    }
    pub fn bagged_root(&self) -> [u8; 32] {
        [0x42; 32]
    }
}

#[derive(Debug, Default)]
pub struct WormGraph {
    size: usize,
}
impl WormGraph {
    pub fn new() -> Self {
        Self { size: 0 }
    }
    pub async fn append(&mut self, _id: u64, _data: Vec<u8>, _ts: u64) -> Result<(), ()> {
        self.size += 1;
        Ok(())
    }
    pub fn verify_chain(&self) -> Result<(), ()> {
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::cid::*;
    use super::mmr::*;
    use super::record::*;
    use arkhe_os_core::types::ArkheHash;

    #[test]
    fn test_wormgraph() {
        let cid = compute_cid_v1(b"test data");
        assert!(cid.starts_with("bafk"));

        let mut mmr = MerkleMountainRange::new();
        mmr.append(ArkheHash::from_bytes(b"data1"));
        mmr.append(ArkheHash::from_bytes(b"data2"));
        let root = mmr.root_hash();
        assert_ne!(root, ArkheHash::from_bytes(&[]));

        let rec = Record {
            id: 1,
            payload: vec![1, 2, 3],
            record_hash: ArkheHash::from_bytes(b"rec"),
        };
        assert_eq!(rec.id, 1);
    }
}
