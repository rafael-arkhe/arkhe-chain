#![allow(dead_code, clippy::len_without_is_empty, clippy::result_unit_err)]
pub mod cid;
pub mod cll;
pub mod index;
pub mod mmr;
pub mod record;
pub mod wal;

use arkhe_wormgraph::akg_mmr::{Mmr, MmrWormGraph};

/// Estado real do `AKG-MMR-v2` delegado ao crate canônico `evidence/arkhe-wormgraph`.
#[derive(Debug, Default)]
pub struct MmrState {
    pub size: u64,
    mmr: Mmr,
}

impl MmrState {
    pub fn empty() -> Self {
        Self {
            size: 0,
            mmr: Mmr::new(),
        }
    }

    pub fn append(&mut self, leaf: [u8; 32]) -> Result<(), ()> {
        self.mmr.append(leaf);
        self.size = self.mmr.len() as u64;
        Ok(())
    }

    /// Retorna a raiz real `AKG-MMR-v2` (bagging de picos BLAKE3) computada por `arkhe-wormgraph`.
    pub fn bagged_root(&self) -> [u8; 32] {
        self.mmr.root()
    }
}

/// Adaptador OS sobre o `MmrWormGraph` canônico de `evidence/arkhe-wormgraph`.
#[derive(Debug, Default)]
pub struct WormGraph {
    inner: MmrWormGraph,
}

impl WormGraph {
    pub fn new() -> Self {
        Self {
            inner: MmrWormGraph::new(),
        }
    }

    /// Anexa um evento no grafo append-only `AKG-MMR-v2` real.
    pub async fn append(&mut self, id: u64, data: Vec<u8>, ts: u64) -> Result<[u8; 32], ()> {
        let mut payload = Vec::with_capacity(8 + data.len());
        payload.extend_from_slice(&id.to_le_bytes());
        payload.extend_from_slice(&data);
        Ok(self.inner.append(payload, ts))
    }

    /// Retorna a raiz `AKG-MMR-v2` real da cadeia.
    pub fn root(&self) -> [u8; 32] {
        self.inner.root()
    }

    /// Verifica a integridade causal e as provas de inclusão `AKG-MMR-v2` de todos os nós.
    pub fn verify_chain(&self) -> Result<(), String> {
        self.inner.verify_chain()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::cid::*;
    use super::mmr::*;
    use super::record::*;
    use super::{MmrState, WormGraph};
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

    #[tokio::test]
    async fn test_real_akg_mmr_replaces_fixed_stub() {
        let mut state = MmrState::empty();
        let empty_root = state.bagged_root();
        state.append(*blake3::hash(b"leaf-1").as_bytes()).unwrap();
        let root_1 = state.bagged_root();
        assert_ne!(root_1, [0x42; 32]);
        assert_ne!(root_1, empty_root);

        let mut wg = WormGraph::new();
        wg.append(0, b"evento-os-0".to_vec(), 1000).await.unwrap();
        wg.append(1, b"evento-os-1".to_vec(), 2000).await.unwrap();
        assert_eq!(wg.len(), 2);
        assert_ne!(wg.root(), [0x42; 32]);
        assert!(wg.verify_chain().is_ok());
    }
}
