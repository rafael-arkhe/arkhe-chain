//! Grafo de auditoria causal append-only sobre `AKG-MMR-v2` (`arkhe-mmr`).
//!
//! Incorporado de `quadratic-agi/arkhe/crates/arkhe-wormgraph` no crate canônico
//! `evidence/arkhe-wormgraph`. Todos os hashes causais e provas de inclusão/consistência
//! utilizam `BLAKE3` (`AKG-MMR-v2`), explicitamente separados de cadeias legadas `SHA-256`.

pub use arkhe_core::{Digest32, WorkloadAttestationKind, WorkloadIdentity, WorkloadIdentityError};
pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Separador de domínio canônico para payloads de [`RetractionEvent`] em `AKG-MMR-v2`.
pub const RETRACTION_PAYLOAD_DOMAIN: &[u8] = b"AKG-WORMGRAPH-RETRACTION-v1:";

/// Nó causal append-only comprometido no `AKG-MMR-v2`, vinculado a uma [`WorkloadIdentity`] canônica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub workload_identity: WorkloadIdentity,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

/// Evento tipado de retratação estritamente append-only encadeado no `AKG-MMR-v2`.
///
/// Em vez de mutar ou remover folhas históricas, toda retratação anexa uma nova folha
/// referenciando `target_record_hash` e preservando a integridade das provas de inclusão
/// e consistência M-para-N.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// A [`WorkloadIdentity`] informada para a retratação é inválida.
    InvalidWorkloadIdentity(WorkloadIdentityError),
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
            Self::InvalidWorkloadIdentity(err) => {
                write!(f, "workload_identity inválida na retratação: {err}")
            }
        }
    }
}

impl std::error::Error for RetractionError {}

/// Superfície síncrona `AKG-MMR-v2` do `WormGraph` com provas O(log N) de inclusão
/// e consistência M-para-N.
#[derive(Debug, Default)]
pub struct MmrWormGraph {
    nodes: Vec<AuditNode>,
    #[cfg(not(kani))]
    mmr: Mmr,
    #[cfg(kani)]
    mmr_leaves: Vec<[u8; 32]>,
    retractions: Vec<RetractionEvent>,
}

impl MmrWormGraph {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            #[cfg(not(kani))]
            mmr: Mmr::new(),
            #[cfg(kani)]
            mmr_leaves: Vec::new(),
            retractions: Vec::new(),
        }
    }

    /// Serializa de forma determinística o payload canônico de um [`RetractionEvent`].
    pub fn encode_retraction_payload(
        target_record_hash: [u8; 32],
        reason: &str,
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(RETRACTION_PAYLOAD_DOMAIN.len() + 32 + 8 + reason.len() + 8);
        buf.extend_from_slice(RETRACTION_PAYLOAD_DOMAIN);
        buf.extend_from_slice(&target_record_hash);
        buf.extend_from_slice(&(reason.len() as u64).to_le_bytes());
        buf.extend_from_slice(reason.as_bytes());
        buf.extend_from_slice(&timestamp.to_le_bytes());
        buf
    }

    /// Calcula o hash causal BLAKE3 de um nó encadeado ao nó anterior e vinculado à [`WorkloadIdentity`].
    pub fn compute_hash(
        parent: Option<[u8; 32]>,
        workload_identity: &WorkloadIdentity,
        payload: &[u8],
        timestamp: u64,
    ) -> [u8; 32] {
        #[cfg(not(kani))]
        {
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
            let wi_bytes = workload_identity.canonical_bytes();
            hasher.update(&(wi_bytes.len() as u64).to_le_bytes());
            hasher.update(&wi_bytes);
            hasher.update(&timestamp.to_le_bytes());
            hasher.update(&(payload.len() as u64).to_le_bytes());
            hasher.update(payload);
            *hasher.finalize().as_bytes()
        }
        #[cfg(kani)]
        {
            let mut hasher = arkhe_core::digest::KaniHasher::new(b"AKG-WORMGRAPH-NODE-v2:");
            match parent {
                Some(p) => {
                    hasher.update(&[1u8]);
                    hasher.update(&p);
                }
                None => {
                    hasher.update(&[0u8]);
                }
            }
            let wi_bytes = workload_identity.canonical_bytes();
            hasher.update(&(wi_bytes.len() as u64).to_le_bytes());
            hasher.update(&wi_bytes);
            hasher.update(&timestamp.to_le_bytes());
            hasher.update(&(payload.len() as u64).to_le_bytes());
            hasher.update(payload);
            hasher.finalize().0
        }
    }

    /// Anexa um registro causal vinculado a uma [`WorkloadIdentity`] validada em modo fail-closed
    /// e insere seu `record_hash` BLAKE3 no `AKG-MMR-v2`.
    pub fn append(
        &mut self,
        workload_identity: WorkloadIdentity,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<[u8; 32], WorkloadIdentityError> {
        workload_identity.validate()?;
        let parent = self.nodes.last().map(|n| n.record_hash);
        let record_hash = Self::compute_hash(parent, &workload_identity, &payload, timestamp);
        self.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            workload_identity,
            payload,
            timestamp,
        });
        #[cfg(not(kani))]
        self.mmr.append(record_hash);
        #[cfg(kani)]
        self.mmr_leaves.push(record_hash);
        Ok(record_hash)
    }

    /// Anexa um [`RetractionEvent`] encadeado ao topo atual do grafo sem mutar folhas históricas.
    ///
    /// Rejeita em modo fail-closed [`WorkloadIdentity`] inválida, `target_record_hash` zerado ou
    /// inexistente, `reason` vazia ou `timestamp` anterior ao da folha alvo, preservando o
    /// histórico e o acumulador MMR.
    pub fn append_retraction(
        &mut self,
        workload_identity: WorkloadIdentity,
        target_record_hash: [u8; 32],
        reason: impl Into<String>,
        timestamp: u64,
    ) -> Result<RetractionEvent, RetractionError> {
        if target_record_hash == [0u8; 32] {
            return Err(RetractionError::ZeroTargetHash);
        }
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(RetractionError::EmptyReason);
        }
        let (target_leaf_index, target_timestamp) = self
            .nodes
            .iter()
            .enumerate()
            .find(|(_, node)| node.record_hash == target_record_hash)
            .map(|(idx, node)| (idx, node.timestamp))
            .ok_or(RetractionError::TargetNotFound(target_record_hash))?;
        if timestamp < target_timestamp {
            return Err(RetractionError::RetroactiveTimestamp {
                target_timestamp,
                retraction_timestamp: timestamp,
            });
        }

        // Como `target_record_hash` existe em `self.nodes`, há sempre um topo anterior válido.
        let parent_hash = self
            .nodes
            .last()
            .map(|node| node.record_hash)
            .ok_or(RetractionError::TargetNotFound(target_record_hash))?;
        let retraction_leaf_index = self.nodes.len();
        let payload = Self::encode_retraction_payload(target_record_hash, &reason, timestamp);
        let record_hash = self
            .append(workload_identity, payload, timestamp)
            .map_err(RetractionError::InvalidWorkloadIdentity)?;

        let event = RetractionEvent {
            record_hash,
            target_record_hash,
            target_leaf_index,
            retraction_leaf_index,
            parent_hash,
            reason,
            timestamp,
        };
        self.retractions.push(event.clone());
        Ok(event)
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
    #[cfg(not(kani))]
    pub fn root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    /// Retorna o número de folhas comprometidas no MMR.
    pub fn len(&self) -> usize {
        #[cfg(not(kani))]
        {
            self.mmr.len()
        }
        #[cfg(kani)]
        {
            self.mmr_leaves.len()
        }
    }

    /// Retorna `true` se nenhuma folha foi comprometida.
    pub fn is_empty(&self) -> bool {
        #[cfg(not(kani))]
        {
            self.mmr.is_empty()
        }
        #[cfg(kani)]
        {
            self.mmr_leaves.is_empty()
        }
    }

    /// Retorna os nós causais registrados.
    pub fn nodes(&self) -> &[AuditNode] {
        &self.nodes
    }

    /// Gera prova de inclusão O(log N) `AKG-MMR-v2` para `leaf_index`.
    #[cfg(not(kani))]
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        self.mmr.generate_proof(leaf_index)
    }

    /// Gera prova de consistência M-para-N `AKG-MMR-v2` a partir de `old_size`.
    #[cfg(not(kani))]
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.mmr.generate_consistency_proof(old_size)
    }

    /// Verifica a integridade causal de todos os nós, suas identidades de workload e suas
    /// provas de inclusão contra a raiz atual.
    #[cfg(not(kani))]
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
            node.workload_identity
                .validate()
                .map_err(|e| format!("invalid workload_identity at node {idx}: {e}"))?;
            if node.parent_hash != expected_parent {
                return Err(format!("parent hash mismatch at node {idx}"));
            }
            let recomputed = Self::compute_hash(
                node.parent_hash,
                &node.workload_identity,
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
        for (idx, retraction) in self.retractions.iter().enumerate() {
            if retraction.target_leaf_index >= retraction.retraction_leaf_index {
                return Err(format!(
                    "retraction {idx} possui índice alvo ({}) >= índice da retratação ({})",
                    retraction.target_leaf_index, retraction.retraction_leaf_index
                ));
            }
            let target_node = self
                .nodes
                .get(retraction.target_leaf_index)
                .ok_or_else(|| format!("retraction {idx} referencia folha alvo inexistente"))?;
            if target_node.record_hash != retraction.target_record_hash {
                return Err(format!(
                    "retraction {idx} divergente do record_hash da folha alvo"
                ));
            }
            let retraction_node = self
                .nodes
                .get(retraction.retraction_leaf_index)
                .ok_or_else(|| {
                    format!("retraction {idx} referencia nó de retratação inexistente")
                })?;
            if retraction_node.record_hash != retraction.record_hash {
                return Err(format!(
                    "retraction {idx} divergente do record_hash do nó de retratação"
                ));
            }
            if retraction_node.parent_hash != Some(retraction.parent_hash) {
                return Err(format!(
                    "retraction {idx} divergente do parent_hash encadeado"
                ));
            }
            if retraction_node.timestamp != retraction.timestamp {
                return Err(format!(
                    "retraction {idx} divergente do timestamp registrado"
                ));
            }
            let expected_payload = Self::encode_retraction_payload(
                retraction.target_record_hash,
                &retraction.reason,
                retraction.timestamp,
            );
            if retraction_node.payload != expected_payload {
                return Err(format!(
                    "retraction {idx} divergente do payload canônico comprometido"
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_workload(tag: &str) -> WorkloadIdentity {
        WorkloadIdentity::new(
            format!("spiffe://arkhe.local/ns/mmr/sa/{tag}"),
            Digest32::blake3(b"TEST:MMR:BIN", tag.as_bytes()),
            Some(Digest32::blake3(b"TEST:MMR:MODEL", tag.as_bytes())),
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"TEST:MMR:QUOTE", tag.as_bytes()),
        )
        .expect("workload identity válida")
    }

    #[test]
    fn akg_mmr_v2_append_inclusion_and_consistency() {
        let mut wg = MmrWormGraph::new();
        assert!(wg.is_empty());

        let h0 = wg
            .append(test_workload("w0"), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        let h1 = wg
            .append(test_workload("w1"), b"evento-1".to_vec(), 2000)
            .expect("append 1");
        let root_2 = wg.root();
        let h2 = wg
            .append(test_workload("w2"), b"evento-2".to_vec(), 3000)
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
    fn akg_mmr_v2_detects_tampered_node_and_tampered_workload_identity() {
        let mut wg = MmrWormGraph::new();
        wg.append(test_workload("w0"), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        wg.append(test_workload("w1"), b"evento-1".to_vec(), 2000)
            .expect("append 1");
        assert!(wg.verify_chain().is_ok());

        wg.nodes[0].payload = b"adulterado".to_vec();
        assert!(wg.verify_chain().is_err());

        let mut wg_wi = MmrWormGraph::new();
        wg_wi
            .append(test_workload("w0"), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        assert!(wg_wi.verify_chain().is_ok());
        wg_wi.nodes[0].workload_identity.workload_id =
            "spiffe://arkhe.local/ns/mmr/sa/forged".into();
        assert!(wg_wi.verify_chain().is_err());
    }

    #[test]
    fn akg_mmr_v2_rejects_invalid_workload_identity_fail_closed() {
        let mut wg = MmrWormGraph::new();
        let invalid = WorkloadIdentity {
            workload_id: String::new(),
            binary_digest: Digest32::blake3(b"TEST:BIN", b"bin"),
            model_digest: None,
            attestation_kind: WorkloadAttestationKind::Zkml,
            attestation_quote_digest: Digest32::blake3(b"TEST:QUOTE", b"quote"),
        };
        assert_eq!(
            wg.append(invalid, b"evento-invalido".to_vec(), 1000),
            Err(WorkloadIdentityError::EmptyWorkloadId)
        );
        assert!(wg.is_empty());
        assert!(wg.nodes().is_empty());
    }

    #[test]
    fn akg_mmr_v2_rejects_nodes_mmr_length_mismatch() {
        let mut wg = MmrWormGraph::new();
        wg.append(test_workload("w0"), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        wg.append(test_workload("w1"), b"evento-1".to_vec(), 2000)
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
        wg2.append(test_workload("w0"), b"evento-0".to_vec(), 1000)
            .expect("append 0");
        let extra = wg2.nodes[0].clone();
        wg2.nodes.push(extra);
        assert_ne!(wg2.nodes.len(), wg2.mmr.len());
        assert!(wg2.verify_chain().is_err());
    }

    #[test]
    fn akg_mmr_v2_binds_workload_id_into_record_hash() {
        let wid_a = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/mmr/sa/worker-a",
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-a"),
            None,
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"AKG:TEST:QUOTE", b"quote-a"),
        )
        .expect("workload A válida");
        let wid_b_digest = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/mmr/sa/worker-a",
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-b"),
            None,
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"AKG:TEST:QUOTE", b"quote-a"),
        )
        .expect("workload B digest válida");
        let wid_b_id = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/mmr/sa/worker-b",
            Digest32::blake3(b"AKG:TEST:WORKLOAD", b"binary-a"),
            None,
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"AKG:TEST:QUOTE", b"quote-a"),
        )
        .expect("workload B id válida");

        let mut wg_a = MmrWormGraph::new();
        let h_a = wg_a
            .append(wid_a.clone(), b"mesmo-payload".to_vec(), 4242)
            .expect("append com workload A");

        let mut wg_b_digest = MmrWormGraph::new();
        let h_b_digest = wg_b_digest
            .append(wid_b_digest, b"mesmo-payload".to_vec(), 4242)
            .expect("append com binary_digest divergente");

        let mut wg_b_id = MmrWormGraph::new();
        let h_b_id = wg_b_id
            .append(wid_b_id, b"mesmo-payload".to_vec(), 4242)
            .expect("append com workload_id divergente");

        assert_ne!(
            h_a, h_b_digest,
            "binary_digest distinto deve alterar record_hash BLAKE3"
        );
        assert_ne!(
            wg_a.root(),
            wg_b_digest.root(),
            "binary_digest distinto deve alterar a raiz AKG-MMR-v2"
        );
        assert_ne!(
            h_a, h_b_id,
            "workload_id distinto deve alterar record_hash BLAKE3"
        );
        assert_ne!(
            wg_a.root(),
            wg_b_id.root(),
            "workload_id distinto deve alterar a raiz AKG-MMR-v2"
        );

        // Adulterar binary_digest após inserção deve falhar fechado na verificação da cadeia.
        assert!(wg_a.verify_chain().is_ok());
        wg_a.nodes[0].workload_identity.binary_digest.0[0] ^= 0xFF;
        assert!(
            wg_a.verify_chain().is_err(),
            "adulteração de binary_digest deve invalidar verify_chain()"
        );

        let mut wg_tamper_quote = MmrWormGraph::new();
        wg_tamper_quote
            .append(wid_a, b"mesmo-payload".to_vec(), 4242)
            .expect("append válido");
        wg_tamper_quote.nodes[0]
            .workload_identity
            .attestation_quote_digest
            .0[0] ^= 0xFF;
        assert!(
            wg_tamper_quote.verify_chain().is_err(),
            "adulteração de attestation_quote_digest deve invalidar verify_chain()"
        );

        // Identidades inválidas devem ser rejeitadas fail-closed antes de mutar o MMR.
        let mut wg_invalid = MmrWormGraph::new();
        assert_eq!(
            wg_invalid.append(
                WorkloadIdentity {
                    workload_id: "spiffe://arkhe.local/ns/mmr/sa/zero-bin".into(),
                    binary_digest: Digest32::ZERO,
                    model_digest: None,
                    attestation_kind: WorkloadAttestationKind::Tee,
                    attestation_quote_digest: Digest32::blake3(b"Q", b"ok"),
                },
                b"payload".to_vec(),
                1
            ),
            Err(WorkloadIdentityError::ZeroBinaryDigest)
        );
        assert_eq!(
            wg_invalid.append(
                WorkloadIdentity {
                    workload_id: "spiffe://arkhe.local/ns/mmr/sa/zero-quote".into(),
                    binary_digest: Digest32::blake3(b"B", b"ok"),
                    model_digest: None,
                    attestation_kind: WorkloadAttestationKind::AfirMlDsa65,
                    attestation_quote_digest: Digest32::ZERO,
                },
                b"payload".to_vec(),
                2
            ),
            Err(WorkloadIdentityError::ZeroAttestationQuoteDigest)
        );
        assert!(
            wg_invalid.is_empty(),
            "rejeições fail-closed não podem inserir folhas no MMR"
        );
    }

    #[test]
    fn retraction_event_rejects_unknown_fields() {
        let mut wg = MmrWormGraph::new();
        let wi = WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/mmr/sa/retract-serde",
            Digest32::blake3(b"BIN", b"retract-serde"),
            None,
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"QUOTE", b"retract-serde"),
        )
        .expect("workload identity válida");
        let target_hash = wg
            .append(wi.clone(), b"payload-original".to_vec(), 1_000)
            .expect("append inicial válido");
        let event = wg
            .append_retraction(wi, target_hash, "retratação de teste serde", 2_000)
            .expect("append_retraction válido");

        let valid_val =
            serde_json::to_value(&event).expect("RetractionEvent válido deve serializar");
        let roundtrip: RetractionEvent = serde_json::from_value(valid_val.clone())
            .expect("RetractionEvent válido deve desserializar");
        assert_eq!(roundtrip, event);

        let mut tampered = valid_val;
        tampered
            .as_object_mut()
            .expect("RetractionEvent deve serializar como objeto JSON")
            .insert("unexpected_field".to_string(), serde_json::json!(true));
        let err = serde_json::from_value::<RetractionEvent>(tampered)
            .expect_err("RetractionEvent deve rejeitar campo desconhecido (fail-closed)");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado contendo 'unknown field', obtido: {err}"
        );
    }

    #[test]
    fn softspace2_scoped_manifest_tracks_akg_mmr_sha256() {
        use sha2::{Digest, Sha256};

        const TARGET_REL_PATH: &str = "evidence/arkhe-wormgraph/src/akg_mmr.rs";
        const RESEAL_CMD: &str = "python3 scripts/source_manifest.py --scope softspace2 --write";

        let source_path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/akg_mmr.rs");
        let manifest_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/SOFTSPACE2-MANIFEST.sha256"
        );

        let source_bytes = std::fs::read(source_path)
            .unwrap_or_else(|err| panic!("falha ao ler {source_path}: {err}"));
        let actual_digest = hex::encode(Sha256::digest(&source_bytes));

        let manifest_text = std::fs::read_to_string(manifest_path)
            .unwrap_or_else(|err| panic!("falha ao ler {manifest_path}: {err}"));

        let mut matching_digests = manifest_text.lines().filter_map(|line| {
            let (digest, rel_path) = line.split_once("  ")?;
            (rel_path == TARGET_REL_PATH).then_some(digest)
        });

        let sealed_digest = matching_digests.next().unwrap_or_else(|| {
            panic!("entrada '{TARGET_REL_PATH}' ausente em {manifest_path}; execute `{RESEAL_CMD}`")
        });
        assert!(
            matching_digests.next().is_none(),
            "entrada duplicada '{TARGET_REL_PATH}' em {manifest_path}; execute `{RESEAL_CMD}`"
        );

        assert_eq!(
            actual_digest, sealed_digest,
            "SHA-256 de {TARGET_REL_PATH} divergiu de docs/contracts/SOFTSPACE2-MANIFEST.sha256; \
             execute `{RESEAL_CMD}` antes do commit"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn kani_workload(tag: u8) -> WorkloadIdentity {
        let mut bin = [0x11u8; 32];
        bin[0] = tag.saturating_add(1);
        let mut quote = [0x22u8; 32];
        quote[0] = tag.saturating_add(1);
        WorkloadIdentity {
            workload_id: "spiffe://arkhe.local/ns/mmr/sa/w".into(),
            binary_digest: Digest32(bin),
            model_digest: None,
            attestation_kind: WorkloadAttestationKind::Tee,
            attestation_quote_digest: Digest32(quote),
        }
    }

    /// Contrato formal Kani (OD-23): `RetractionEvent` nunca muta ou remove folhas
    /// anteriores do `AKG-MMR-v2` (`len_after == len_before + 1` e prefixo preservado bit-a-bit).
    #[kani::proof]
    fn retraction_event_preserves_mmr_leaf_prefix_and_increments_len() {
        let initial_leaves: usize = kani::any();
        kani::assume((1..=3).contains(&initial_leaves));

        let mut wg = MmrWormGraph::new();
        let mut prev_ts: u64 = 1;
        let mut i = 0;
        while i < initial_leaves {
            let delta: u64 = kani::any();
            kani::assume(delta <= 100);
            let ts = prev_ts + delta;
            let b0: u8 = kani::any();
            let b1: u8 = kani::any();
            wg.append(kani_workload(i as u8), vec![b0, b1], ts)
                .expect("append inicial válido");
            prev_ts = ts;
            i += 1;
        }

        let target_idx: usize = kani::any();
        kani::assume(target_idx < initial_leaves);

        let len_before = wg.len();
        assert_eq!(len_before, initial_leaves);
        assert_eq!(wg.nodes().len(), len_before);

        let target_hash = wg.nodes()[target_idx].record_hash;
        let target_ts = wg.nodes()[target_idx].timestamp;
        let tip_before = wg.nodes()[len_before - 1].record_hash;

        // Snapshot bit-a-bit das folhas e metadados anteriores à retratação.
        let mut leaves_before = [[0u8; 32]; 3];
        let mut parents_before: [Option<[u8; 32]>; 3] = [None; 3];
        let mut timestamps_before = [0u64; 3];
        let mut payloads_before = [[0u8; 2]; 3];
        let mut j = 0;
        while j < len_before {
            leaves_before[j] = wg.mmr_leaves[j];
            assert_eq!(wg.nodes()[j].record_hash, leaves_before[j]);
            parents_before[j] = wg.nodes()[j].parent_hash;
            timestamps_before[j] = wg.nodes()[j].timestamp;
            payloads_before[j] = [wg.nodes()[j].payload[0], wg.nodes()[j].payload[1]];
            j += 1;
        }

        let retraction_ts: u64 = kani::any();
        kani::assume(retraction_ts >= target_ts);

        let event = wg
            .append_retraction(kani_workload(9), target_hash, "od23", retraction_ts)
            .expect("append_retraction válido deve anexar nova folha");

        let len_after = wg.len();
        assert_eq!(len_after, len_before + 1);
        assert_eq!(wg.nodes().len(), len_before + 1);
        assert_eq!(event.target_leaf_index, target_idx);
        assert_eq!(event.retraction_leaf_index, len_before);
        assert_eq!(event.parent_hash, tip_before);
        assert_eq!(wg.mmr_leaves[len_before], event.record_hash);
        assert_eq!(wg.nodes()[len_before].record_hash, event.record_hash);
        assert_eq!(wg.nodes()[len_before].parent_hash, Some(tip_before));

        // Prefixo de folhas anteriores preservado bit-a-bit sem mutação ou remoção.
        let mut k = 0;
        while k < len_before {
            assert_eq!(wg.mmr_leaves[k], leaves_before[k]);
            assert_eq!(wg.nodes()[k].record_hash, leaves_before[k]);
            assert_eq!(wg.nodes()[k].parent_hash, parents_before[k]);
            assert_eq!(wg.nodes()[k].timestamp, timestamps_before[k]);
            assert_eq!(wg.nodes()[k].payload.len(), 2);
            assert_eq!(wg.nodes()[k].payload[0], payloads_before[k][0]);
            assert_eq!(wg.nodes()[k].payload[1], payloads_before[k][1]);
            k += 1;
        }
    }

    /// Contrato formal Kani fail-closed: qualquer tentativa inválida de `append_retraction`
    /// falha sem alterar `len()` nem mutar qualquer folha histórica do `AKG-MMR-v2`.
    #[kani::proof]
    fn rejected_retraction_leaves_mmr_unchanged() {
        let mut wg = MmrWormGraph::new();
        let h0 = wg
            .append(kani_workload(0), vec![0xAA, 0xBB], 100)
            .expect("append 0");
        let len_before = wg.len();
        let leaf_before = wg.mmr_leaves[0];

        let failure_mode: u8 = kani::any();
        kani::assume(failure_mode < 5);

        let res = match failure_mode {
            0 => wg.append_retraction(kani_workload(1), [0u8; 32], "r", 200),
            1 => wg.append_retraction(kani_workload(1), [0xFFu8; 32], "r", 200),
            2 => wg.append_retraction(kani_workload(1), h0, "   ", 200),
            3 => wg.append_retraction(kani_workload(1), h0, "r", 99),
            _ => {
                let mut invalid_wi = kani_workload(1);
                invalid_wi.workload_id = String::new();
                wg.append_retraction(invalid_wi, h0, "r", 200)
            }
        };

        assert!(res.is_err());
        assert_eq!(wg.len(), len_before);
        assert_eq!(wg.nodes().len(), len_before);
        assert_eq!(wg.mmr_leaves[0], leaf_before);
        assert_eq!(wg.nodes()[0].record_hash, leaf_before);
        assert!(wg.retractions().is_empty());
    }
}
