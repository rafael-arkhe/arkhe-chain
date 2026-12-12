//! I-02 — Manifesto verificável: Model manifests are content-addressed and shard lists self-verifying.
//! Falsificador: Trocar CID ou remover chunk do manifesto => Manifesto rejeitado fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use arkhe_os_wormgraph::cid::compute_cid_v1;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkEntry {
    pub index: u32,
    pub size_bytes: u64,
    pub cid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelManifest {
    pub model_id: String,
    pub version: String,
    pub chunks: Vec<ChunkEntry>,
    pub root_cid: String,
}

impl ModelManifest {
    pub fn compute_root(chunks: &[ChunkEntry]) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-manifest-tree-v1:");
        for c in chunks {
            hasher.update(&c.index.to_be_bytes());
            hasher.update(&c.size_bytes.to_be_bytes());
            hasher.update(c.cid.as_bytes());
        }
        let hash = hasher.finalize();
        format!("bafk{}", hex::encode(hash.as_bytes()))
    }

    pub fn new(
        model_id: impl Into<String>,
        version: impl Into<String>,
        chunks: Vec<ChunkEntry>,
    ) -> Self {
        let root_cid = Self::compute_root(&chunks);
        Self {
            model_id: model_id.into(),
            version: version.into(),
            chunks,
            root_cid,
        }
    }

    pub fn verify(&self) -> Result<(), &'static str> {
        if self.chunks.is_empty() {
            return Err("Manifesto sem chunks");
        }
        // Verificar monotonicidade dos índices
        for (i, c) in self.chunks.iter().enumerate() {
            if c.index != i as u32 {
                return Err("Índice de chunk fora de ordem");
            }
        }
        let expected_root = Self::compute_root(&self.chunks);
        if self.root_cid != expected_root {
            return Err("Root CID do manifesto divergente do cálculo dos chunks");
        }
        Ok(())
    }
}

pub fn run_test_i02() -> FalsifierResult {
    let chunks = vec![
        ChunkEntry {
            index: 0,
            size_bytes: 1024,
            cid: compute_cid_v1(b"chunk-0"),
        },
        ChunkEntry {
            index: 1,
            size_bytes: 1024,
            cid: compute_cid_v1(b"chunk-1"),
        },
    ];

    let manifest = ModelManifest::new("arkhe-7b", "v1.0", chunks);
    let valid_ok = manifest.verify().is_ok();

    // Falsificador 1: Trocar CID de um chunk
    let mut bad_manifest_1 = manifest.clone();
    bad_manifest_1.chunks[0].cid = compute_cid_v1(b"tampered-chunk");
    let f1_rejected = bad_manifest_1.verify().is_err();

    // Falsificador 2: Remover chunk
    let mut bad_manifest_2 = manifest.clone();
    bad_manifest_2.chunks.pop();
    let f2_rejected = bad_manifest_2.verify().is_err();

    FalsifierResult::evaluate(
        InvariantId::I02,
        valid_ok,
        f1_rejected && f2_rejected,
        "Manifesto com chunk adulterado ou removido rejeitado imediatamente",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i02_falsifier() {
        let res = run_test_i02();
        assert!(res.passed);
    }
}
