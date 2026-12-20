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
    ///
    /// Rejeita `workload_digest` zerado ou `commit_sha` vazio, com espaços,
    /// fora da faixa de 7 a 64 caracteres hexadecimais ou composto apenas de zeros.
    pub fn validate(&self) -> Result<(), String> {
        if self.workload_digest == Digest32::ZERO {
            return Err("FAIL_CLOSED: workload_digest não pode ser zero".into());
        }
        if self.commit_sha.is_empty() || self.commit_sha.trim().len() != self.commit_sha.len() {
            return Err("FAIL_CLOSED: commit_sha não pode ser vazio ou conter espaços".into());
        }
        if !(7..=64).contains(&self.commit_sha.len())
            || !self.commit_sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(
                "FAIL_CLOSED: commit_sha deve ser hexadecimal com 7 a 64 caracteres".into(),
            );
        }
        if self.commit_sha.bytes().all(|b| b == b'0') {
            return Err("FAIL_CLOSED: commit_sha não pode ser composto apenas de zeros".into());
        }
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

    /// Calcula o hash causal BLAKE3 de um nó encadeado ao nó anterior,
    /// vinculando obrigatoriamente `workload_id` (`workload_digest` + `commit_sha`).
    pub fn compute_hash(
        parent: Option<[u8; 32]>,
        workload_id: &WorkloadIdentity,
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
        hasher.update(&workload_id.workload_digest.0);
        hasher.update(&(workload_id.commit_sha.len() as u64).to_le_bytes());
        hasher.update(workload_id.commit_sha.as_bytes());
        hasher.update(&timestamp.to_le_bytes());
        hasher.update(&(payload.len() as u64).to_le_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    /// Anexa um registro causal e insere seu `record_hash` BLAKE3 no `AKG-MMR-v2`.
    /// Falha fechado quando `workload_id` é inválido.
    pub fn append(
        &mut self,
        workload_id: WorkloadIdentity,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<[u8; 32], String> {
        workload_id.validate()?;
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
            node.workload_id
                .validate()
                .map_err(|e| format!("invalid workload_id at node {idx}: {e}"))?;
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

    #[test]
    fn akg_mmr_v2_binds_workload_id_into_record_hash() {
        let wid_a = WorkloadIdentity::new(
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-a"),
            "7402f315e0000000000000000000000000000000",
        );
        let wid_b_digest = WorkloadIdentity::new(
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-b"),
            "7402f315e0000000000000000000000000000000",
        );
        let wid_b_commit = WorkloadIdentity::new(
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-a"),
            "32cd050020000000000000000000000000000000",
        );

        let mut wg_a = MmrWormGraph::new();
        let h_a = wg_a
            .append(wid_a.clone(), b"mesmo-payload".to_vec(), 4242)
            .expect("append com workload A");

        let mut wg_b_digest = MmrWormGraph::new();
        let h_b_digest = wg_b_digest
            .append(wid_b_digest, b"mesmo-payload".to_vec(), 4242)
            .expect("append com digest divergente");

        let mut wg_b_commit = MmrWormGraph::new();
        let h_b_commit = wg_b_commit
            .append(wid_b_commit, b"mesmo-payload".to_vec(), 4242)
            .expect("append com commit_sha divergente");

        assert_ne!(
            h_a, h_b_digest,
            "workload_digest distinto deve alterar record_hash BLAKE3"
        );
        assert_ne!(
            wg_a.root(),
            wg_b_digest.root(),
            "workload_digest distinto deve alterar a raiz AKG-MMR-v2"
        );
        assert_ne!(
            h_a, h_b_commit,
            "commit_sha distinto deve alterar record_hash BLAKE3"
        );
        assert_ne!(
            wg_a.root(),
            wg_b_commit.root(),
            "commit_sha distinto deve alterar a raiz AKG-MMR-v2"
        );

        // Adulterar workload_id após inserção deve falhar fechado na verificação da cadeia.
        assert!(wg_a.verify_chain().is_ok());
        wg_a.nodes[0].workload_id.workload_digest.0[0] ^= 0xFF;
        assert!(
            wg_a.verify_chain().is_err(),
            "adulteração de workload_digest deve invalidar verify_chain()"
        );

        let mut wg_tamper_sha = MmrWormGraph::new();
        wg_tamper_sha
            .append(wid_a, b"mesmo-payload".to_vec(), 4242)
            .expect("append válido");
        wg_tamper_sha.nodes[0].workload_id.commit_sha =
            "deadbeef00000000000000000000000000000000".to_string();
        assert!(
            wg_tamper_sha.verify_chain().is_err(),
            "adulteração de commit_sha deve invalidar verify_chain()"
        );

        // Identidades inválidas devem ser rejeitadas fail-closed antes de mutar o MMR.
        let mut wg_invalid = MmrWormGraph::new();
        assert!(wg_invalid
            .append(
                WorkloadIdentity::new(Digest32::ZERO, "7402f315e"),
                b"payload".to_vec(),
                1
            )
            .is_err());
        assert!(wg_invalid
            .append(
                WorkloadIdentity::new(Digest32::blake3(b"W", b"ok"), ""),
                b"payload".to_vec(),
                2
            )
            .is_err());
        assert!(wg_invalid
            .append(
                WorkloadIdentity::new(Digest32::blake3(b"W", b"ok"), "not-a-hex-sha"),
                b"payload".to_vec(),
                3
            )
            .is_err());
        assert!(wg_invalid
            .append(
                WorkloadIdentity::new(
                    Digest32::blake3(b"W", b"ok"),
                    "0000000000000000000000000000000000000000"
                ),
                b"payload".to_vec(),
                4
            )
            .is_err());
        assert!(
            wg_invalid.is_empty(),
            "rejeições fail-closed não podem inserir folhas no MMR"
        );
    }
}
