//! I-04 — MMR append-only: Receipt streams are append-only and locally sealed (MobileWER).
//! Falsificador: Remover ou reordenar registro no MMR => Operação detectada como corrupção/violação.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use arkhe_os_core::types::ArkheHash;
use arkhe_os_wormgraph::mmr::MerkleMountainRange;

#[derive(Debug, Clone)]
pub struct MobileWerRecord {
    pub sequence: u64,
    pub session_id: [u8; 16],
    pub payload_hash: ArkheHash,
}

impl MobileWerRecord {
    pub fn entry_hash(&self) -> ArkheHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-mobile-wer-v1:");
        hasher.update(&self.sequence.to_be_bytes());
        hasher.update(&self.session_id);
        hasher.update(&self.payload_hash.0);
        ArkheHash(*hasher.finalize().as_bytes())
    }
}

pub struct WerStream {
    records: Vec<MobileWerRecord>,
    pub mmr: MerkleMountainRange,
}

impl WerStream {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            mmr: MerkleMountainRange::new(),
        }
    }

    pub fn append(&mut self, record: MobileWerRecord) -> Result<ArkheHash, &'static str> {
        if let Some(last) = self.records.last() {
            if record.sequence != last.sequence + 1 {
                return Err("Sequência MobileWER deve ser estritamente sequencial append-only");
            }
        } else if record.sequence != 0 {
            return Err("Primeiro registro MobileWER deve ter sequência 0");
        }

        let leaf_hash = record.entry_hash();
        self.records.push(record);
        self.mmr.append(leaf_hash);
        Ok(self.mmr.root_hash())
    }

    pub fn verify_integrity(&self, expected_root: &ArkheHash) -> bool {
        let root = self.mmr.root_hash();
        root == *expected_root
    }
}

impl Default for WerStream {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_test_i04() -> FalsifierResult {
    let mut stream = WerStream::new();
    let r0 = MobileWerRecord {
        sequence: 0,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([1u8; 32]),
    };
    let r1 = MobileWerRecord {
        sequence: 1,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([2u8; 32]),
    };
    let r2 = MobileWerRecord {
        sequence: 2,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([3u8; 32]),
    };

    stream.append(r0).unwrap();
    stream.append(r1).unwrap();
    let root = stream.append(r2).unwrap();

    let valid_ok = stream.verify_integrity(&root);

    // Falsificador 1: Tentar append fora de ordem ou pulando sequência
    let bad_record = MobileWerRecord {
        sequence: 5,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([4u8; 32]),
    };
    let f1_sequence_rejected = stream.append(bad_record).is_err();

    // Falsificador 2: Remover/adulterar uma folha no MMR
    let mut tampered_mmr = MerkleMountainRange::new();
    // Inserir apenas duas folhas em vez de três (simulando remoção de folha)
    for leaf in &stream.mmr.leaves[0..2] {
        tampered_mmr.append(leaf.clone());
    }
    let f2_root_divergence = tampered_mmr.root_hash() != root;

    FalsifierResult::evaluate(
        InvariantId::I04,
        valid_ok,
        f1_sequence_rejected && f2_root_divergence,
        "Remoção ou reordenação de MobileWER na MMR altera a raiz ou quebra sequência",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i04_falsifier() {
        let res = run_test_i04();
        assert!(res.passed);
    }
}
