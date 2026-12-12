//! I-01 — Chunk íntegro: Every chunk consumed matches its content address.
//! Falsificador: Alterar 1 byte e tentar aceitar => Rejeição fail-closed.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use arkhe_os_wormgraph::cid::compute_cid_v1;

#[derive(Debug, thiserror::Error)]
pub enum ChunkVerificationError {
    #[error("CID divergente: esperado {expected}, calculado {actual}")]
    CidMismatch { expected: String, actual: String },
    #[error("Chunk vazio")]
    EmptyChunk,
}

pub fn verify_chunk(chunk: &[u8], declared_cid: &str) -> Result<(), ChunkVerificationError> {
    if chunk.is_empty() {
        return Err(ChunkVerificationError::EmptyChunk);
    }
    let actual_cid = compute_cid_v1(chunk);
    if actual_cid != declared_cid {
        return Err(ChunkVerificationError::CidMismatch {
            expected: declared_cid.to_string(),
            actual: actual_cid,
        });
    }
    Ok(())
}

pub fn run_test_i01() -> FalsifierResult {
    let payload = b"Arkhe model weights chunk data - 32MB payload block simulation";
    let valid_cid = compute_cid_v1(payload);

    // 1. Prova válida deve passar
    let valid_ok = verify_chunk(payload, &valid_cid).is_ok();

    // 2. Falsificador: alterar 1 byte
    let mut corrupted = payload.to_vec();
    corrupted[0] ^= 0xFF; // Inverter 1 byte
    let falsifier_rejected = verify_chunk(&corrupted, &valid_cid).is_err();

    FalsifierResult::evaluate(
        InvariantId::I01,
        valid_ok,
        falsifier_rejected,
        "Chunk corrompido rejeitado por re-hash BLAKE3/CIDv1 no recebimento",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_i01_falsifier() {
        let res = run_test_i01();
        assert!(
            res.passed,
            "I-01 deve passar tanto no válido quanto rejeitar o falsificado"
        );
    }
}
