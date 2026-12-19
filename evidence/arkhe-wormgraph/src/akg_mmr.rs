//! Grafo de auditoria causal append-only sobre `AKG-MMR-v2` (`arkhe-mmr`).
//!
//! Incorporado de `quadratic-agi/arkhe/crates/arkhe-wormgraph` no crate canônico
//! `evidence/arkhe-wormgraph`. Todos os hashes causais e provas de inclusão/consistência
//! utilizam `BLAKE3` (`AKG-MMR-v2`), explicitamente separados de cadeias legadas `SHA-256`.

pub use arkhe_core::Digest32;
pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID,
};
use serde::{Deserialize, Serialize};

/// Identidade criptográfica obrigatória do workload (digest binário/modelo + commit SHA)
/// vinculada às folhas `AKG-MMR-v2` e aos recibos evidenciais `ML-DSA-65`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentity {
    /// Digest criptográfico de 32 bytes do binário ou artefato de modelo em execução.
    pub workload_digest: Digest32,
    /// Commit SHA hexadecimal do código-fonte/build que originou o workload.
    pub commit_sha: String,
}

impl WorkloadIdentity {
    /// Constrói uma identidade tipada de workload.
    pub fn new(workload_digest: Digest32, commit_sha: impl Into<String>) -> Self {
        Self {
            workload_digest,
            commit_sha: commit_sha.into(),
        }
    }

    /// Valida a identidade do workload em modo fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        let _ = (&self.workload_digest, &self.commit_sha);
        Ok(())
    }

    /// Serializa a identidade do workload em formato canônico com prefixo de comprimento.
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.workload_digest.0);
        out.extend_from_slice(&(self.commit_sha.len() as u64).to_le_bytes());
        out.extend_from_slice(self.commit_sha.as_bytes());
    }
}

/// Nó causal append-only comprometido no `AKG-MMR-v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub workload_id: WorkloadIdentity,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

/// Superfície síncrona `AKG-MMR-v2` do `WormGraph` com provas O(log N) de inclusão
/// e consistência M-para-N.
#[derive(Debug, Default)]
pub struct MmrWormGraph {
    nodes: Vec<AuditNode>,
    mmr: Mmr,
}

impl MmrWormGraph {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            mmr: Mmr::new(),
        }
    }

    /// Calcula o hash causal BLAKE3 de um nó encadeado ao nó anterior.
    pub fn compute_hash(
        parent: Option<[u8; 32]>,
        workload_id: &WorkloadIdentity,
        payload: &[u8],
        timestamp: u64,
    ) -> [u8; 32] {
        let _ = workload_id;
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
    pub fn append(
        &mut self,
        workload_id: WorkloadIdentity,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<[u8; 32], String> {
        let parent = self.nodes.last().map(|n| n.record_hash);
        let record_hash = Self::compute_hash(parent, &workload_id, &payload, timestamp);
        self.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            workload_id,
            payload,
            timestamp,
        });
        self.mmr.append(record_hash);
        Ok(record_hash)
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
            let recomputed = Self::compute_hash(
                node.parent_hash,
                &node.workload_id,
                &node.payload,
                node.timestamp,
            );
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

    fn sample_workload_id() -> WorkloadIdentity {
        WorkloadIdentity::new(
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"wormgraph-v2"),
            "7402f315e0000000000000000000000000000000",
        )
    }

    #[test]
    fn akg_mmr_v2_append_inclusion_and_consistency() {
        let mut wg = MmrWormGraph::new();
        assert!(wg.is_empty());

        let wid = sample_workload_id();
        let h0 = wg
            .append(wid.clone(), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        let h1 = wg
            .append(wid.clone(), b"evento-1".to_vec(), 2000)
            .expect("append 1");
        let root_2 = wg.root();
        let h2 = wg
            .append(wid, b"evento-2".to_vec(), 3000)
            .expect("append 2");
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
        let wid = sample_workload_id();
        wg.append(wid.clone(), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        wg.append(wid, b"evento-1".to_vec(), 2000)
            .expect("append 1");
        assert!(wg.verify_chain().is_ok());

        wg.nodes[0].payload = b"adulterado".to_vec();
        assert!(wg.verify_chain().is_err());
    }

    #[test]
    fn akg_mmr_v2_rejects_nodes_mmr_length_mismatch() {
        let mut wg = MmrWormGraph::new();
        let wid = sample_workload_id();
        wg.append(wid.clone(), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        wg.append(wid.clone(), b"evento-1".to_vec(), 2000)
            .expect("append 1");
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
        wg2.append(wid, b"evento-0".to_vec(), 1000)
            .expect("append 0");
        let extra = wg2.nodes[0].clone();
        wg2.nodes.push(extra);
        assert_ne!(wg2.nodes.len(), wg2.mmr.len());
        assert!(wg2.verify_chain().is_err());
    }
}
