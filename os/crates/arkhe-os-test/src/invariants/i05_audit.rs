//! I-05 — Auditoria offline: History rewrites are detectable by any third party, offline.
//! Falsificador: Corromper bundle ou remover evento e verificar => Verificador offline rejeita fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use arkhe_os_core::types::ArkheHash;
use arkhe_os_wormgraph::mmr::MerkleMountainRange;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineVerificationBundle {
    pub leaves: Vec<[u8; 32]>,
    pub declared_root: [u8; 32],
    pub leaf_count: usize,
}

impl OfflineVerificationBundle {
    pub fn new(leaves: Vec<[u8; 32]>) -> Self {
        let mut mmr = MerkleMountainRange::new();
        for l in &leaves {
            mmr.append(ArkheHash(*l));
        }
        let declared_root = mmr.root_hash().0;
        let leaf_count = leaves.len();
        Self {
            leaves,
            declared_root,
            leaf_count,
        }
    }

    pub fn verify_offline(&self) -> Result<(), &'static str> {
        if self.leaves.len() != self.leaf_count {
            return Err("Contagem de folhas divergente no bundle offline");
        }
        let mut mmr = MerkleMountainRange::new();
        for l in &self.leaves {
            mmr.append(ArkheHash(*l));
        }
        let computed = mmr.root_hash().0;
        if computed != self.declared_root {
            return Err(
                "Reescrita ou corrupção de histórico detectada: raiz recalculada não confere",
            );
        }
        Ok(())
    }
}

pub fn run_test_i05() -> FalsifierResult {
    let leaves = vec![[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
    let bundle = OfflineVerificationBundle::new(leaves);

    let valid_ok = bundle.verify_offline().is_ok();

    // Falsificador 1: Alterar 1 byte em qualquer folha do bundle
    let mut bad_bundle_1 = bundle.clone();
    bad_bundle_1.leaves[2][0] ^= 0xAA;
    let f1_corrupt_rejected = bad_bundle_1.verify_offline().is_err();

    // Falsificador 2: Remover 1 registro (reescrita de histórico por omissão)
    let mut bad_bundle_2 = bundle.clone();
    bad_bundle_2.leaves.pop();
    let f2_removal_rejected = bad_bundle_2.verify_offline().is_err();

    FalsifierResult::evaluate(
        InvariantId::I05,
        valid_ok,
        f1_corrupt_rejected && f2_removal_rejected,
        "Bundle offline detecta reescrita, substituição ou omissão sem depender de servidor",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i05_falsifier() {
        let res = run_test_i05();
        assert!(res.passed);
    }
}
