use crate::episodic::OnChainAnchorRef;
pub use crate::episodic::{KIND_EVAL_RESULT, KIND_PREREG_MANIFEST};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    work::WorkIntent,
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_mmr::{verify_inclusion_proof_checked, InclusionProof, Mmr};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::fmt;
use tokio::sync::RwLock;

const WORMGRAPH_ENVELOPE_DOMAIN: &[u8] = b"AKG:WORMGRAPH:ENVELOPE:v1\0";

/// Erros tipados de admissão evidencial no `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WormGraphError {
    /// Envelope `KIND_EVAL_RESULT` rejeitado por não possuir ancestral
    /// `KIND_PREREG_MANIFEST` previamente admitido no `WormGraph`.
    MissingPreregManifestAncestor { record_hash: Digest32 },
}

impl fmt::Display for WormGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPreregManifestAncestor { record_hash } => write!(
                f,
                "envelope `{KIND_EVAL_RESULT}` ({}) exige ancestral prévio `{KIND_PREREG_MANIFEST}` no WormGraph",
                record_hash.to_hex()
            ),
        }
    }
}

impl std::error::Error for WormGraphError {}

impl From<WormGraphError> for String {
    fn from(err: WormGraphError) -> Self {
        err.to_string()
    }
}

/// Armazenamento evidencial em memória (`WormGraph`).
///
/// Mantém estritamente envelopes de evidência verificados, o acumulador `AKG-MMR-v2`
/// interno e referências de ancoragem on-chain comprovadas por prova de inclusão MMR.
/// Metadados episódicos operacionais vivem separadamente em `episodic::EpisodicReceiptIndex`.
pub struct WormGraph {
    records: RwLock<HashMap<Digest32, EvidenceEnvelope>>,
    insertion_order: RwLock<Vec<Digest32>>,
    mmr: RwLock<Mmr>,
    leaf_indices: RwLock<HashMap<Digest32, usize>>,
    onchain_anchors: RwLock<HashMap<Digest32, OnChainAnchorRef>>,
}

impl Default for WormGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl WormGraph {
    pub fn new() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            insertion_order: RwLock::new(Vec::new()),
            mmr: RwLock::new(Mmr::new()),
            leaf_indices: RwLock::new(HashMap::new()),
            onchain_anchors: RwLock::new(HashMap::new()),
        }
    }

    /// Recomputa o `record_hash` canônico (BLAKE3) a partir dos campos imutáveis do envelope
    /// (`kind`, `subject`, `payload_digest`, `policy_digest`, `causal_parents`).
    pub fn compute_record_hash(envelope: &EvidenceEnvelope) -> Digest32 {
        #[cfg(not(kani))]
        {
            let cap = 8
                + envelope.kind.len()
                + 32
                + 32
                + if envelope.policy_digest.is_some() {
                    33
                } else {
                    1
                }
                + 8
                + envelope.causal_parents.len() * 32;
            let mut buf = Vec::with_capacity(cap);
            buf.extend_from_slice(&(envelope.kind.len() as u64).to_le_bytes());
            buf.extend_from_slice(envelope.kind.as_bytes());
            buf.extend_from_slice(&envelope.subject.0);
            buf.extend_from_slice(&envelope.payload_digest.0);
            match envelope.policy_digest {
                Some(policy) => {
                    buf.push(1);
                    buf.extend_from_slice(&policy.0);
                }
                None => buf.push(0),
            }
            buf.extend_from_slice(&(envelope.causal_parents.len() as u64).to_le_bytes());
            for parent in &envelope.causal_parents {
                buf.extend_from_slice(&parent.0);
            }
            Digest32::blake3(WORMGRAPH_ENVELOPE_DOMAIN, &buf)
        }
        #[cfg(kani)]
        {
            let mut h = arkhe_core::digest::KaniHasher::new(WORMGRAPH_ENVELOPE_DOMAIN);
            h.update(&(envelope.kind.len() as u64).to_le_bytes());
            h.update(envelope.kind.as_bytes());
            h.update(&envelope.subject.0);
            h.update(&envelope.payload_digest.0);
            match envelope.policy_digest {
                Some(policy) => {
                    h.update(&[1]);
                    h.update(&policy.0);
                }
                None => h.update(&[0]),
            }
            h.update(&(envelope.causal_parents.len() as u64).to_le_bytes());
            assert!(envelope.causal_parents.len() <= 4);
            let mut i = 0;
            while i < 4 && i < envelope.causal_parents.len() {
                h.update(&envelope.causal_parents[i].0);
                i += 1;
            }
            h.finalize()
        }
    }

    /// Constrói um `EvidenceEnvelope` com `record_hash` canônico computado a partir dos campos.
    pub fn build_canonical_envelope(
        kind: impl Into<String>,
        subject: Digest32,
        payload_digest: Digest32,
        policy_digest: Option<Digest32>,
        causal_parents: Vec<Digest32>,
    ) -> EvidenceEnvelope {
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: kind.into(),
            subject,
            payload_digest,
            policy_digest,
            causal_parents,
        };
        env.record_hash = Self::compute_record_hash(&env);
        env
    }

    /// Retorna a raiz `AKG-MMR-v2` atual dos envelopes admitidos.
    pub async fn mmr_root(&self) -> Digest32 {
        Digest32(self.mmr.read().await.root())
    }

    /// Retorna o número de folhas comprometidas no MMR interno.
    pub async fn mmr_len(&self) -> usize {
        self.mmr.read().await.len()
    }

    /// Retorna `(leaf_count, peaks)` do acumulador `AKG-MMR-v2` sob um único lock de leitura.
    pub async fn mmr_peaks_snapshot(&self) -> (u64, Vec<Digest32>) {
        let mmr = self.mmr.read().await;
        let leaf_count = mmr.len() as u64;
        let peaks = mmr.peaks().into_iter().map(Digest32).collect();
        (leaf_count, peaks)
    }

    /// Retorna o índice da folha no MMR interno para `record_hash`, se admitido.
    pub async fn leaf_index(&self, record_hash: Digest32) -> Option<usize> {
        self.leaf_indices.read().await.get(&record_hash).copied()
    }

    /// Gera a prova de inclusão `AKG-MMR-v2` para um `record_hash` admitido.
    pub async fn generate_inclusion_proof(
        &self,
        record_hash: Digest32,
    ) -> Result<InclusionProof, String> {
        let idx = self
            .leaf_indices
            .read()
            .await
            .get(&record_hash)
            .copied()
            .ok_or_else(|| "cannot generate inclusion proof for unknown record_hash".to_string())?;
        self.mmr
            .read()
            .await
            .generate_proof(idx)
            .map_err(|e| format!("failed to generate MMR inclusion proof: {e:?}"))
    }

    /// Retorna a referência de ancoragem on-chain verificada para `record_hash`, se existir.
    pub async fn onchain_anchor(&self, record_hash: Digest32) -> Option<OnChainAnchorRef> {
        self.onchain_anchors.read().await.get(&record_hash).cloned()
    }

    /// Retorna os `record_hash` admitidos em ordem de inserção.
    pub async fn record_hashes(&self) -> Vec<Digest32> {
        self.insertion_order.read().await.clone()
    }

    /// Verifica se `prereg_manifest_hash` corresponde a um nó ancestral `KIND_PREREG_MANIFEST`
    /// previamente admitido no `WormGraph` e alcançável a partir de `causal_parents`.
    pub async fn has_prereg_manifest_ancestor(
        &self,
        causal_parents: &[Digest32],
        prereg_manifest_hash: Digest32,
    ) -> bool {
        if prereg_manifest_hash == Digest32::ZERO {
            return false;
        }
        let records = self.records.read().await;
        has_specific_ancestor_of_kind(
            &records,
            causal_parents,
            prereg_manifest_hash,
            KIND_PREREG_MANIFEST,
        )
    }

    /// Registra a referência de ancoragem on-chain (raiz MMR + hash de transação EVM)
    /// para um recibo somente após verificar a prova de inclusão MMR e os campos de transação.
    pub async fn mark_onchain_anchored(
        &self,
        record_hash: Digest32,
        anchor_ref: OnChainAnchorRef,
    ) -> Result<(), String> {
        let leaf_idx = self
            .leaf_indices
            .read()
            .await
            .get(&record_hash)
            .copied()
            .ok_or_else(|| "cannot anchor unknown record_hash".to_string())?;

        if anchor_ref.mmr_leaf_count == 0 || (anchor_ref.mmr_leaf_count as usize) <= leaf_idx {
            return Err("invalid OnChainAnchorRef mmr_leaf_count for record leaf index".into());
        }
        if anchor_ref.mmr_root == Digest32::ZERO {
            return Err("OnChainAnchorRef mmr_root cannot be zero".into());
        }
        validate_evm_tx_hash(&anchor_ref.evm_tx_hash)?;
        match anchor_ref.evm_block_number {
            Some(block) if block > 0 => {}
            _ => {
                return Err("OnChainAnchorRef requires a positive evm_block_number".into());
            }
        }

        let proof = anchor_ref
            .inclusion_proof
            .as_ref()
            .ok_or_else(|| "OnChainAnchorRef requires an MMR inclusion_proof".to_string())?;
        if proof.leaf_index != leaf_idx as u64 {
            return Err("MMR inclusion proof leaf_index does not match record leaf index".into());
        }
        if proof.total_leaves != anchor_ref.mmr_leaf_count {
            return Err("MMR inclusion proof total_leaves does not match mmr_leaf_count".into());
        }
        verify_inclusion_proof_checked(&record_hash.0, proof, &anchor_ref.mmr_root.0)
            .map_err(|e| format!("invalid MMR inclusion proof: {e:?}"))?;

        self.onchain_anchors
            .write()
            .await
            .insert(record_hash, anchor_ref);
        Ok(())
    }

    /// Constrói um snapshot determinístico e verificado do Evidence Graph (F0.4).
    pub async fn export_snapshot(
        &self,
    ) -> Result<export::EvidenceGraphSnapshot, export::GraphExportError> {
        export::EvidenceGraphSnapshot::from_wormgraph(self).await
    }

    /// Exporta o Evidence Graph (F0.4) no formato solicitado (`.og`, `.graphml`, `.dot` ou `.gai`).
    pub async fn export_graph(
        &self,
        format: export::GraphExportFormat,
    ) -> Result<export::ExportArtifact, export::GraphExportError> {
        let snapshot = self.export_snapshot().await?;
        export::export_snapshot_as(&snapshot, format)
    }

    /// Valida em modo fail-closed um artefato exportado em `.og`, `.graphml`, `.dot` ou `.gai`.
    pub fn validate_graph_export(
        format: export::GraphExportFormat,
        payload: &str,
    ) -> Result<export::ValidationReport, export::GraphExportError> {
        export::validate_export_payload(format, payload)
    }
}

fn has_ancestor_of_kind(
    records: &HashMap<Digest32, EvidenceEnvelope>,
    causal_parents: &[Digest32],
    target_kind: &str,
) -> bool {
    let mut visited = HashSet::new();
    let mut stack: Vec<Digest32> = causal_parents.to_vec();
    while let Some(parent_hash) = stack.pop() {
        if !visited.insert(parent_hash) {
            continue;
        }
        if let Some(parent_env) = records.get(&parent_hash) {
            if parent_env.kind == target_kind {
                return true;
            }
            stack.extend(parent_env.causal_parents.iter().copied());
        }
    }
    false
}

fn has_specific_ancestor_of_kind(
    records: &HashMap<Digest32, EvidenceEnvelope>,
    causal_parents: &[Digest32],
    target_hash: Digest32,
    target_kind: &str,
) -> bool {
    let mut visited = HashSet::new();
    let mut stack: Vec<Digest32> = causal_parents.to_vec();
    while let Some(parent_hash) = stack.pop() {
        if !visited.insert(parent_hash) {
            continue;
        }
        if let Some(parent_env) = records.get(&parent_hash) {
            if parent_hash == target_hash && parent_env.kind == target_kind {
                return true;
            }
            stack.extend(parent_env.causal_parents.iter().copied());
        }
    }
    false
}

fn validate_evm_tx_hash(tx_hash: &str) -> Result<(), String> {
    let hex_part = tx_hash
        .strip_prefix("0x")
        .ok_or_else(|| "OnChainAnchorRef evm_tx_hash must start with 0x".to_string())?;
    if hex_part.len() != 64 {
        return Err("OnChainAnchorRef evm_tx_hash must be 32 bytes (64 hex chars)".into());
    }
    let decoded = hex::decode(hex_part)
        .map_err(|_| "OnChainAnchorRef evm_tx_hash contains invalid hex".to_string())?;
    if decoded.iter().all(|&b| b == 0) {
        return Err("OnChainAnchorRef evm_tx_hash cannot be all zeros".into());
    }
    Ok(())
}

#[async_trait]
impl EvidenceReader for WormGraph {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.records.read().await.get(&record_hash).cloned())
    }

    async fn get_batch(
        &self,
        hashes: &[Digest32],
    ) -> Result<HashMap<Digest32, EvidenceEnvelope>, String> {
        if hashes.is_empty() {
            return Ok(HashMap::new());
        }
        let records = self.records.read().await;
        let mut results = HashMap::with_capacity(hashes.len());
        for &hash in hashes {
            if results.contains_key(&hash) {
                continue;
            }
            if let Some(envelope) = records.get(&hash) {
                results.insert(hash, envelope.clone());
            }
        }
        Ok(results)
    }
}

#[async_trait]
impl EvidenceCommitter for WormGraph {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        if evidence.kind.trim().is_empty() {
            return Err("envelope kind cannot be empty".into());
        }
        if evidence.record_hash == Digest32::ZERO {
            return Err("envelope record_hash cannot be zero".into());
        }
        if evidence.payload_digest == Digest32::ZERO {
            return Err("envelope payload_digest cannot be zero".into());
        }
        let expected_hash = Self::compute_record_hash(&evidence);
        if evidence.record_hash != expected_hash {
            return Err("envelope record_hash does not match canonical digest".into());
        }

        let mut seen_parents = HashSet::with_capacity(evidence.causal_parents.len());
        for parent in &evidence.causal_parents {
            if *parent == Digest32::ZERO {
                return Err("causal parent cannot be zero".into());
            }
            if *parent == evidence.record_hash {
                return Err("envelope cannot reference itself as causal parent".into());
            }
            if !seen_parents.insert(*parent) {
                return Err("duplicate causal parent in envelope".into());
            }
        }

        let id = evidence.record_hash;
        let mut records = self.records.write().await;
        if let Some(existing) = records.get(&id) {
            if existing != &evidence {
                return Err("same record_hash bound to different envelope".into());
            }
            return Ok(id);
        }
        for parent in &evidence.causal_parents {
            if !records.contains_key(parent) {
                return Err(format!(
                    "missing causal parent {} in WormGraph",
                    parent.to_hex()
                ));
            }
        }
        if evidence.kind == KIND_EVAL_RESULT
            && !has_ancestor_of_kind(&records, &evidence.causal_parents, KIND_PREREG_MANIFEST)
        {
            return Err(WormGraphError::MissingPreregManifestAncestor { record_hash: id }.into());
        }

        let mut mmr = self.mmr.write().await;
        let mut leaf_indices = self.leaf_indices.write().await;
        let mut order = self.insertion_order.write().await;
        let leaf_idx = mmr.len();
        mmr.append(id.0);
        leaf_indices.insert(id, leaf_idx);
        records.insert(id, evidence);
        order.push(id);
        Ok(id)
    }
}

#[async_trait]
impl WorkEvidenceCommitter for WormGraph {
    async fn commit_work(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        mut evidence: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        if worker.input_digest != intent.digest()
            || evidence.kind != "work-authorization"
            || evidence.subject != intent.digest()
            || evidence.payload_digest != worker.digest()
            || evidence.policy_digest.is_none()
            || evidence.causal_parents != worker.evidence_refs
        {
            return Err("inconsistent work admission".into());
        }
        evidence.record_hash = Self::compute_record_hash(&evidence);
        self.append_verified(evidence).await
    }
}

pub mod absence;
pub mod akg_mmr;
pub mod anchor;
pub mod binding;
pub mod cosmwasm_anchor;
pub mod custody;
pub mod decision;
pub mod detection;
pub mod episodic;
#[cfg(feature = "evm-anchor")]
pub mod evm_anchor;
pub mod export;
pub mod fencing;
pub mod identity;
pub mod postgres;
pub mod regenerate;
pub mod replica;
pub mod retention;
pub mod roster;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::episodic::{
        EpisodicReceiptIndex, EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader,
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn append_verified_rejects_mismatched_record_hash_and_invalid_parents() {
        let graph = WormGraph::new();

        // Mismatched record_hash rejeitado.
        let mut tampered = WormGraph::build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x10; 32]),
            Digest32([0x20; 32]),
            None,
            vec![],
        );
        tampered.record_hash = Digest32([0xFF; 32]);
        let err = graph
            .append_verified(tampered)
            .await
            .expect_err("mismatched record_hash must fail");
        assert!(err.contains("canonical digest"));
        assert_eq!(graph.mmr_len().await, 0);

        // Kind vazio rejeitado.
        let empty_kind = WormGraph::build_canonical_envelope(
            "   ",
            Digest32([0x10; 32]),
            Digest32([0x20; 32]),
            None,
            vec![],
        );
        assert!(graph.append_verified(empty_kind).await.is_err());

        // Pai causal inexistente rejeitado.
        let missing_parent = WormGraph::build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x11; 32]),
            Digest32([0x21; 32]),
            None,
            vec![Digest32([0xAA; 32])],
        );
        let err = graph
            .append_verified(missing_parent)
            .await
            .expect_err("missing causal parent must fail");
        assert!(err.contains("missing causal parent"));

        // Pai causal duplicado rejeitado.
        let root_env = WormGraph::build_canonical_envelope(
            "RootEvent",
            Digest32([0x01; 32]),
            Digest32([0x02; 32]),
            None,
            vec![],
        );
        let root_id = graph.append_verified(root_env).await.unwrap();
        let dup_parent = WormGraph::build_canonical_envelope(
            "ChildEvent",
            Digest32([0x03; 32]),
            Digest32([0x04; 32]),
            None,
            vec![root_id, root_id],
        );
        assert!(graph.append_verified(dup_parent).await.is_err());

        // Pai causal zerado rejeitado.
        let zero_parent = WormGraph::build_canonical_envelope(
            "ChildEvent",
            Digest32([0x05; 32]),
            Digest32([0x06; 32]),
            None,
            vec![Digest32::ZERO],
        );
        assert!(graph.append_verified(zero_parent).await.is_err());
    }

    #[tokio::test]
    async fn append_verified_commits_to_mmr_and_keeps_episodic_metadata_external() {
        let graph = Arc::new(WormGraph::new());
        let index = EpisodicReceiptIndex::new(Arc::clone(&graph));

        let parent = WormGraph::build_canonical_envelope(
            "WorkIntent",
            Digest32([0x10; 32]),
            Digest32([0x11; 32]),
            None,
            vec![],
        );
        let parent_id = graph.append_verified(parent.clone()).await.unwrap();
        // Replay idempotente não duplica folhas no MMR.
        assert_eq!(graph.append_verified(parent).await.unwrap(), parent_id);
        assert_eq!(graph.mmr_len().await, 1);

        let child = WormGraph::build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x20; 32]),
            Digest32([0x21; 32]),
            Some(Digest32([0x22; 32])),
            vec![parent_id],
        );
        let child_id = index
            .append_and_index(
                child,
                EpisodicReceiptMetadata {
                    goal: Some("VIABILITY".into()),
                    anchor_state: Some("NOMINAL".into()),
                    action: Some("MAINTAIN".into()),
                    outcome: Some("APPROVED".into()),
                    prereg_manifest_hash: None,
                },
            )
            .await
            .unwrap();

        assert_eq!(graph.mmr_len().await, 2);
        let mmr_root = graph.mmr_root().await;
        let proof = graph
            .generate_inclusion_proof(child_id)
            .await
            .expect("inclusion proof for admitted envelope");
        verify_inclusion_proof_checked(&child_id.0, &proof, &mmr_root.0)
            .expect("MMR inclusion proof must verify offline");

        // Metadados episódicos vivem no índice externo e não no armazenamento evidencial.
        assert!(index.get_metadata(child_id).await.is_some());
        assert!(index.get_metadata(parent_id).await.is_none());

        // Sem prova de inclusão -> rejeitado.
        let missing_proof_ref = OnChainAnchorRef {
            mmr_leaf_count: 2,
            mmr_root,
            action_gate_receipt_hash: Some(Digest32([0xDD; 32])),
            evm_tx_hash: format!("0x{:064x}", 7u64),
            evm_block_number: Some(42),
            inclusion_proof: None,
        };
        assert!(graph
            .mark_onchain_anchored(child_id, missing_proof_ref)
            .await
            .is_err());

        // Com raiz adulterada -> rejeitado.
        let mut wrong_root = mmr_root;
        wrong_root.0[0] ^= 0xFF;
        let bad_root_ref = OnChainAnchorRef {
            mmr_leaf_count: 2,
            mmr_root: wrong_root,
            action_gate_receipt_hash: Some(Digest32([0xDD; 32])),
            evm_tx_hash: format!("0x{:064x}", 7u64),
            evm_block_number: Some(42),
            inclusion_proof: Some(proof.clone()),
        };
        assert!(graph
            .mark_onchain_anchored(child_id, bad_root_ref)
            .await
            .is_err());

        // Com tx_hash inválido ou block_number ausente -> rejeitado.
        let bad_tx_ref = OnChainAnchorRef {
            mmr_leaf_count: 2,
            mmr_root,
            action_gate_receipt_hash: None,
            evm_tx_hash: "not-a-tx-hash".into(),
            evm_block_number: Some(42),
            inclusion_proof: Some(proof.clone()),
        };
        assert!(graph
            .mark_onchain_anchored(child_id, bad_tx_ref)
            .await
            .is_err());

        let no_block_ref = OnChainAnchorRef {
            mmr_leaf_count: 2,
            mmr_root,
            action_gate_receipt_hash: None,
            evm_tx_hash: format!("0x{:064x}", 7u64),
            evm_block_number: None,
            inclusion_proof: Some(proof.clone()),
        };
        assert!(graph
            .mark_onchain_anchored(child_id, no_block_ref)
            .await
            .is_err());

        // Com prova de inclusão válida e tx válida -> aceito.
        let valid_ref = OnChainAnchorRef {
            mmr_leaf_count: 2,
            mmr_root,
            action_gate_receipt_hash: Some(Digest32([0xDD; 32])),
            evm_tx_hash: format!("0x{:064x}", 7u64),
            evm_block_number: Some(42),
            inclusion_proof: Some(proof),
        };
        graph
            .mark_onchain_anchored(child_id, valid_ref)
            .await
            .expect("valid OnChainAnchorRef with MMR inclusion proof must be accepted");

        let receipts = index
            .query_receipts(&EpisodicReceiptQuery {
                goal: Some("VIABILITY".into()),
                anchor_state: Some("NOMINAL".into()),
                causal_parent: Some(parent_id),
                require_onchain_finality: true,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].record_hash, child_id.to_hex());
        assert!(receipts[0].is_onchain_finalized());
    }

    #[tokio::test]
    async fn mmr_peaks_snapshot_matches_live_mmr_and_advance_peaks() {
        let graph = WormGraph::new();
        assert_eq!(graph.mmr_peaks_snapshot().await, (0, Vec::new()));

        let mut prev_hash = None;
        for idx in 1..=33u64 {
            let parents = prev_hash.into_iter().collect();
            let env = WormGraph::build_canonical_envelope(
                "PeakSnapshotTest",
                Digest32::blake3(b"test:subject\0", &idx.to_le_bytes()),
                Digest32::blake3(b"test:payload\0", &idx.to_le_bytes()),
                None,
                parents,
            );
            let (leaf_count, peaks) = graph.mmr_peaks_snapshot().await;
            assert_eq!(leaf_count, idx - 1);
            let prospective = crate::regenerate::advance_peaks(leaf_count, &peaks, env.record_hash)
                .expect("advance_peaks deve aceitar snapshot de picos do WormGraph");

            let id = graph.append_verified(env).await.unwrap();
            assert_eq!(graph.mmr_len().await as u64, prospective.leaf_count);
            assert_eq!(graph.mmr_root().await, prospective.root);
            let (after_count, after_peaks) = graph.mmr_peaks_snapshot().await;
            assert_eq!(after_count, prospective.leaf_count);
            assert_eq!(after_peaks, prospective.peaks);
            prev_hash = Some(id);
        }
    }

    #[tokio::test]
    async fn get_batch_deduplicates_and_returns_only_present_records() {
        let graph = WormGraph::new();
        assert!(graph.get_batch(&[]).await.unwrap().is_empty());

        let env_a = WormGraph::build_canonical_envelope(
            "BatchTest",
            Digest32([1; 32]),
            Digest32([11; 32]),
            None,
            vec![],
        );
        let env_b = WormGraph::build_canonical_envelope(
            "BatchTest",
            Digest32([2; 32]),
            Digest32([22; 32]),
            None,
            vec![env_a.record_hash],
        );
        let hash_a = graph.append_verified(env_a.clone()).await.unwrap();
        let hash_b = graph.append_verified(env_b.clone()).await.unwrap();
        let missing = Digest32([99; 32]);

        let fetched = graph
            .get_batch(&[hash_a, hash_b, hash_a, missing, hash_b])
            .await
            .unwrap();
        assert_eq!(fetched.len(), 2);
        assert_eq!(fetched.get(&hash_a), Some(&env_a));
        assert_eq!(fetched.get(&hash_b), Some(&env_b));
        assert!(!fetched.contains_key(&missing));
    }
}
