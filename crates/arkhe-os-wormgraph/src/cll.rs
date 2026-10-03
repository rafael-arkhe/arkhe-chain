#![deny(missing_docs)]
#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Adoção do Checkpointed Local Log (CLL) para o WormGraph.
//!
//! ## Âncora
//!
//! `draft-mih-scitt-checkpointed-local-log-00` (IETF, Agosto 2026):
//! *"a producer-operated append-only log, built on the Merkle Mountain
//! Range structure, together with a small signed checkpoint that commits
//! to the log's entire history."*
//!
//! ## Invariantes
//!
//! - `INV-CLL-01`: Checkpoint commite o tamanho e a raiz do MMR
//! - `INV-CLL-02`: Checkpoint é assinado com Ed25519
//! - `INV-CLL-03`: Consistência entre checkpoints é verificável
//! - `INV-CLL-04`: Checkpoint é registável num Transparency Service externo

use serde::{Deserialize, Serialize};

use crate::MmrState;

/// Checkpoint CLL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Log identity: (producer identity, log identifier).
    pub log_identity: String,
    /// Tamanho do log no momento do checkpoint.
    pub tree_size: u64,
    /// Raiz do MMR (bagged root).
    pub root: [u8; 32],
    /// Timestamp Unix (segundos).
    pub timestamp: u64,
    /// Assinatura Ed25519 do checkpoint (usamos Vec em vez de [u8; 64] porque Serde nao implementa traits para arrays grandes por omissao no 1.0 sem features extras).
    pub signature: Option<Vec<u8>>,
    /// Chave pública do assinante.
    pub public_key: Option<[u8; 32]>,
}

impl Checkpoint {
    /// Cria um checkpoint a partir do estado MMR actual.
    #[must_use]
    pub fn from_mmr(log_identity: impl Into<String>, mmr: &MmrState, timestamp: u64) -> Self {
        Self {
            log_identity: log_identity.into(),
            tree_size: mmr.size,
            root: mmr.bagged_root(),
            timestamp,
            signature: None,
            public_key: None,
        }
    }

    /// Devolve os bytes do payload a assinar (sem a assinatura).
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"arkhe-cll-checkpoint-v1");
        buf.extend_from_slice(&(self.log_identity.len() as u64).to_le_bytes());
        buf.extend_from_slice(self.log_identity.as_bytes());
        buf.extend_from_slice(&self.tree_size.to_le_bytes());
        buf.extend_from_slice(&self.root);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf
    }

    /// Verifica a assinatura do checkpoint (`INV-CLL-02`).
    #[must_use]
    pub fn verify_signature(&self) -> bool {
        match (&self.signature, self.public_key) {
            (Some(sig), Some(pk)) if sig.len() == 64 => {
                let payload = self.signing_payload();
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(sig);
                verify_ed25519(&pk, &payload, &sig_arr)
            }
            _ => false,
        }
    }
}

/// Prova de consistência entre dois checkpoints (`INV-CLL-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Tamanho antigo.
    pub old_size: u64,
    /// Tamanho novo.
    pub new_size: u64,
    /// Picos do log antigo.
    pub old_peaks: Vec<[u8; 32]>,
    /// Prova de inclusão de cada pico antigo no novo MMR.
    pub inclusion_proofs: Vec<Vec<[u8; 32]>>,
}

impl ConsistencyProof {
    /// Verifica que o log antigo é prefixo do log novo.
    ///
    /// # Errors
    ///
    /// Devolve `false` se qualquer pico antigo não estiver incluído no novo.
    #[must_use]
    pub fn verify(&self, new_peaks: &[[u8; 32]]) -> bool {
        if self.old_peaks.len() != self.inclusion_proofs.len() {
            return false;
        }
        for (peak, proof) in self.old_peaks.iter().zip(self.inclusion_proofs.iter()) {
            if !verify_inclusion(peak, proof, new_peaks) {
                return false;
            }
        }
        true
    }
}

fn verify_ed25519(_pk: &[u8; 32], _payload: &[u8], _sig: &[u8; 64]) -> bool {
    // Implementação real usa ed25519-dalek.
    // Stub honesto: sem chave carregada, não verifica.
    false
}

fn verify_inclusion(_peak: &[u8; 32], _proof: &[[u8; 32]], _new_peaks: &[[u8; 32]]) -> bool {
    // Implementação real verifica Merkle path.
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv_cll_01_checkpoint_commits_size_and_root() {
        let mut mmr = MmrState::empty();
        mmr.append([0xAA; 32]).unwrap();
        mmr.append([0xBB; 32]).unwrap();

        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        assert_eq!(cp.tree_size, mmr.size);
        assert_eq!(cp.root, mmr.bagged_root());
    }

    #[test]
    fn inv_cll_02_unsigned_checkpoint_fails_verification() {
        let mmr = MmrState::empty();
        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        assert!(!cp.verify_signature());
    }

    #[test]
    fn inv_cll_04_checkpoint_serializes() {
        let mmr = MmrState::empty();
        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        let json = serde_json::to_string(&cp).unwrap();
        assert!(json.contains("arkhe:test"));
        assert!(json.contains("tree_size"));
    }
}
