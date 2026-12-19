//! Grafo de auditoria causal append-only sobre `AKG-MMR-v2` (`arkhe-mmr`).
//!
//! Incorporado de `quadratic-agi/arkhe/crates/arkhe-wormgraph` no crate canônico
//! `evidence/arkhe-wormgraph`. Todos os hashes causais e provas de inclusão/consistência
//! utilizam `BLAKE3` (`AKG-MMR-v2`), explicitamente separados de cadeias legadas `SHA-256`.

pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Separador de domínio canônico para payloads de [`RetractionEvent`] em `AKG-MMR-v2`.
pub const RETRACTION_PAYLOAD_DOMAIN: &[u8] = b"AKG-WORMGRAPH-RETRACTION-v1:";

/// Nó causal append-only comprometido no `AKG-MMR-v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

/// Evento tipado de retratação estritamente append-only encadeado no `AKG-MMR-v2`.
///
/// Em vez de mutar ou remover folhas históricas, toda retratação anexa uma nova folha
/// referenciando `target_record_hash` e preservando a integridade das provas de inclusão
/// e consistência M-para-N.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetractionEvent {
    pub record_hash: [u8; 32],
    pub target_record_hash: [u8; 32],
    pub target_leaf_index: usize,
    pub retraction_leaf_index: usize,
    pub parent_hash: [u8; 32],
    pub reason: String,
    pub timestamp: u64,
}

/// Erros de validação fail-closed ao registrar um [`RetractionEvent`] em [`MmrWormGraph`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetractionError {
    /// O `target_record_hash` não pode ser totalmente zerado.
    ZeroTargetHash,
    /// O `target_record_hash` informado não existe no histórico comprometido do grafo.
    TargetNotFound([u8; 32]),
    /// A justificativa (`reason`) da retratação não pode estar vazia.
    EmptyReason,
    /// O `timestamp` da retratação é anterior ao `timestamp` da folha alvo.
    RetroactiveTimestamp {
        target_timestamp: u64,
        retraction_timestamp: u64,
    },
}

impl fmt::Display for RetractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTargetHash => {
                write!(f, "target_record_hash da retratação não pode ser zerado")
            }
            Self::TargetNotFound(hash) => write!(
                f,
                "target_record_hash {} não encontrado no histórico do MmrWormGraph",
                hex::encode(hash)
            ),
            Self::EmptyReason => {
                write!(f, "justificativa (reason) da retratação não pode estar vazia")
            }
            Self::RetroactiveTimestamp {
                target_timestamp,
                retraction_timestamp,
            } => write!(
                f,
                "timestamp da retratação ({retraction_timestamp}) não pode ser anterior ao timestamp do alvo ({target_timestamp})"
            ),
        }
    }
}

impl std::error::Error for RetractionError {}

/// Superfície síncrona `AKG-MMR-v2` do `WormGraph` com provas O(log N) de inclusão
/// e consistência M-para-N.
#[derive(Debug, Default)]
pub struct MmrWormGraph {
    nodes: Vec<AuditNode>,
    mmr: Mmr,
    retractions: Vec<RetractionEvent>,
}

impl MmrWormGraph {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            mmr: Mmr::new(),
            retractions: Vec::new(),
        }
    }

    /// Serializa de forma determinística o payload canônico de um [`RetractionEvent`].
    pub fn encode_retraction_payload(
        target_record_hash: [u8; 32],
        reason: &str,
        timestamp: u64,
    ) -> Vec<u8> {
        let _ = (target_record_hash, reason, timestamp);
        todo!("implementado no commit de validação e teste de integração")
    }

    /// Calcula o hash causal BLAKE3 de um nó encadeado ao nó anterior.
    pub fn compute_hash(parent: Option<[u8; 32]>, payload: &[u8], timestamp: u64) -> [u8; 32] {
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

    /// Anexa um registro causal e insere seu `record_hash` BLAKE3 no `AKG-MMR-v2`.
    pub fn append(&mut self, payload: Vec<u8>, timestamp: u64) -> [u8; 32] {
        let parent = self.nodes.last().map(|n| n.record_hash);
        let record_hash = Self::compute_hash(parent, &payload, timestamp);
        self.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            payload,
            timestamp,
        });
        self.mmr.append(record_hash);
        record_hash
    }

    /// Anexa um [`RetractionEvent`] encadeado ao topo atual do grafo sem mutar folhas históricas.
    ///
    /// Rejeita em modo fail-closed `target_record_hash` zerado ou inexistente, `reason` vazia
    /// ou `timestamp` anterior ao da folha alvo, preservando o histórico e o acumulador MMR.
    pub fn append_retraction(
        &mut self,
        target_record_hash: [u8; 32],
        reason: impl Into<String>,
        timestamp: u64,
    ) -> Result<RetractionEvent, RetractionError> {
        let _ = (target_record_hash, reason.into(), timestamp);
        todo!("implementado no commit de validação e teste de integração")
    }

    /// Retorna os eventos de retratação registrados em ordem de anexação (somente leitura).
    pub fn retractions(&self) -> &[RetractionEvent] {
        &self.retractions
    }

    /// Indica se `record_hash` possui ao menos um [`RetractionEvent`] encadeado no grafo.
    pub fn is_retracted(&self, record_hash: &[u8; 32]) -> bool {
        self.retractions
            .iter()
            .any(|event| &event.target_record_hash == record_hash)
    }

    /// Retorna a raiz `AKG-MMR-v2` atual (bagging de picos).
    pub fn root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    /// Retorna o número de folhas comprometidas no MMR.
    pub fn len(&self) -> usize {
        self.mmr.len()
    }

    /// Retorna `true` se nenhuma folha foi comprometida.
    pub fn is_empty(&self) -> bool {
        self.mmr.is_empty()
    }

    /// Retorna os nós causais registrados.
    pub fn nodes(&self) -> &[AuditNode] {
        &self.nodes
    }

    /// Gera prova de inclusão O(log N) `AKG-MMR-v2` para `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        self.mmr.generate_proof(leaf_index)
    }

    /// Gera prova de consistência M-para-N `AKG-MMR-v2` a partir de `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.mmr.generate_consistency_proof(old_size)
    }

    /// Verifica a integridade causal de todos os nós e suas provas de inclusão contra a raiz atual.
    pub fn verify_chain(&self) -> Result<(), String> {
        if self.nodes.len() != self.mmr.len() {
            return Err(format!(
                "MmrWormGraph dessincronizado: nodes.len() ({}) != mmr.len() ({})",
                self.nodes.len(),
                self.mmr.len()
            ));
        }
        let root = self.root();
        let mut expected_parent: Option<[u8; 32]> = None;
        for (idx, node) in self.nodes.iter().enumerate() {
            if node.parent_hash != expected_parent {
                return Err(format!("parent hash mismatch at node {idx}"));
            }
            let recomputed = Self::compute_hash(node.parent_hash, &node.payload, node.timestamp);
            if recomputed != node.record_hash {
                return Err(format!("record hash mismatch at node {idx}"));
            }
            let proof = self
                .generate_proof(idx)
                .map_err(|e| format!("failed to generate proof at node {idx}: {e:?}"))?;
            if !verify_inclusion_proof(&node.record_hash, &proof, &root) {
                return Err(format!("MMR inclusion proof failed at node {idx}"));
            }
            expected_parent = Some(node.record_hash);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn akg_mmr_v2_append_inclusion_and_consistency() {
        let mut wg = MmrWormGraph::new();
        assert!(wg.is_empty());

        let h0 = wg.append(b"evento-0".to_vec(), 1000);
        let h1 = wg.append(b"evento-1".to_vec(), 2000);
        let root_2 = wg.root();
        let h2 = wg.append(b"evento-2".to_vec(), 3000);
        let root_3 = wg.root();

        assert_eq!(wg.len(), 3);
        assert_ne!(root_2, root_3);
        assert_ne!(root_3, [0x42; 32]);
        assert!(wg.verify_chain().is_ok());

        for (idx, hash) in [h0, h1, h2].iter().enumerate() {
            let proof = wg.generate_proof(idx).expect("inclusion proof");
            assert!(verify_inclusion_proof(hash, &proof, &root_3));
        }

        let consistency = wg.generate_consistency_proof(2).expect("consistency proof");
        assert!(verify_consistency_proof(&root_2, &root_3, &consistency));
    }

    #[test]
    fn akg_mmr_v2_detects_tampered_node() {
        let mut wg = MmrWormGraph::new();
        wg.append(b"evento-0".to_vec(), 1000);
        wg.append(b"evento-1".to_vec(), 2000);
        assert!(wg.verify_chain().is_ok());

        wg.nodes[0].payload = b"adulterado".to_vec();
        assert!(wg.verify_chain().is_err());
    }

    #[test]
    fn akg_mmr_v2_rejects_nodes_mmr_length_mismatch() {
        let mut wg = MmrWormGraph::new();
        wg.append(b"evento-0".to_vec(), 1000);
        wg.append(b"evento-1".to_vec(), 2000);
        assert!(wg.verify_chain().is_ok());

        // Simula desincronização onde o MMR possui mais folhas do que `nodes`.
        wg.mmr.append([0xABu8; 32]);
        assert_ne!(wg.nodes.len(), wg.mmr.len());
        let err = wg
            .verify_chain()
            .expect_err("verify_chain deve rejeitar nodes.len() != mmr.len()");
        assert!(
            err.contains("nodes.len()"),
            "mensagem de erro inesperada: {err}"
        );

        // Simula desincronização onde `nodes` possui mais elementos do que o MMR.
        let mut wg2 = MmrWormGraph::new();
        wg2.append(b"evento-0".to_vec(), 1000);
        let extra = wg2.nodes[0].clone();
        wg2.nodes.push(extra);
        assert_ne!(wg2.nodes.len(), wg2.mmr.len());
        assert!(wg2.verify_chain().is_err());
    }
}
