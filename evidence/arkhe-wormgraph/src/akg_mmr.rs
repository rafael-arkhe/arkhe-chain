//! Primitivas `AKG-MMR-v2` (`arkhe-mmr`) para o `WormGraph` unificado.
//!
//! Todos os hashes causais e provas de inclusão/consistência utilizam `BLAKE3`
//! (`AKG-MMR-v2`), explicitamente separados de cadeias legadas `SHA-256`.
//!
//! A superfície mutável separada `MmrWormGraph` e o método inseguro `append_leaf`
//! foram removidos: todo append passa pelo [`crate::WormGraph`] unificado, que
//! garante o invariante `nodes.len() == mmr.len()` em toda operação.

pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID,
};

/// Nó causal append-only comprometido no `AKG-MMR-v2` do [`crate::WormGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

/// Calcula o hash causal BLAKE3 de um [`AuditNode`] encadeado ao nó anterior.
pub fn compute_audit_node_hash(
    parent: Option<[u8; 32]>,
    payload: &[u8],
    timestamp: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AKG-WORMGRAPH-NODE-v2:");
    match parent {
        Some(p) => {
            hasher.update(&[1u8]);
            hasher.update(&p);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    hasher.update(&timestamp.to_le_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}
