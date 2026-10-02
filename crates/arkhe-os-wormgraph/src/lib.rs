pub mod cid;
pub mod index;
pub mod mmr;
pub mod record;
pub mod wal;
pub mod wal_entry;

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
