use crate::akg_mmr::{
    compute_audit_node_hash, verify_inclusion_proof, verify_inclusion_proof_checked, AuditNode,
    ConsistencyProof, InclusionProof, Mmr, MmrError,
};
use crate::episodic::OnChainAnchorRef;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use async_trait::async_trait;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

const ENVELOPE_HASH_DOMAIN: &[u8] = b"AKG:WORMGRAPH:ENVELOPE:v1\0";

/// Optional signature or domain admission policy evaluated inside
/// [`WormGraph::append_verified`] before any envelope is admitted.
pub trait EnvelopeSignaturePolicy: Send + Sync {
    fn verify(&self, evidence: &EvidenceEnvelope) -> Result<(), String>;
}

/// Admission policy controlling core invariant enforcement in [`WormGraph::append_verified`].
#[derive(Clone, Default)]
pub struct AdmissionPolicy {
    /// When `true`, `evidence.record_hash` must strictly equal
    /// [`canonical_envelope_hash`]. When `false`, domain-object-addressed
    /// legacy envelopes (such as `CustodyTransfer`, `DecisionVerdict`,
    /// `ExecutionExpectation`, `AbsenceRecord`, `IdentityNode`, and
    /// `WorkerExecutionRecord` where `record_hash == payload_digest`) are also
    /// accepted alongside canonical envelope hashes.
    pub require_canonical_record_hash: bool,
    /// Optional cryptographic signature or domain policy verifier.
    pub signature_policy: Option<Arc<dyn EnvelopeSignaturePolicy>>,
}

impl std::fmt::Debug for AdmissionPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionPolicy")
            .field(
                "require_canonical_record_hash",
                &self.require_canonical_record_hash,
            )
            .field("has_signature_policy", &self.signature_policy.is_some())
            .finish()
    }
}

impl AdmissionPolicy {
    /// Strict admission policy requiring canonical envelope hash recomputation
    /// for every admitted envelope.
    pub fn strict() -> Self {
        Self {
            require_canonical_record_hash: true,
            signature_policy: None,
        }
    }

    /// Attach an optional signature/domain verification policy hook.
    pub fn with_signature_policy(mut self, policy: Arc<dyn EnvelopeSignaturePolicy>) -> Self {
        self.signature_policy = Some(policy);
        self
    }
}

/// Canonical byte serialization of an [`EvidenceEnvelope`]'s committed fields
/// `(kind, subject, payload_digest, policy_digest, causal_parents)`.
pub fn canonical_envelope_payload(evidence: &EvidenceEnvelope) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        ENVELOPE_HASH_DOMAIN.len()
            + 8
            + evidence.kind.len()
            + 32
            + 32
            + 33
            + 8
            + evidence.causal_parents.len() * 32,
    );
    buf.extend_from_slice(ENVELOPE_HASH_DOMAIN);
    buf.extend_from_slice(&(evidence.kind.len() as u64).to_le_bytes());
    buf.extend_from_slice(evidence.kind.as_bytes());
    buf.extend_from_slice(&evidence.subject.0);
    buf.extend_from_slice(&evidence.payload_digest.0);
    match evidence.policy_digest {
        Some(policy) => {
            buf.push(1);
            buf.extend_from_slice(&policy.0);
        }
        None => {
            buf.push(0);
        }
    }
    buf.extend_from_slice(&(evidence.causal_parents.len() as u64).to_le_bytes());
    for parent in &evidence.causal_parents {
        buf.extend_from_slice(&parent.0);
    }
    buf
}

/// Recompute the canonical BLAKE3 `record_hash` of an [`EvidenceEnvelope`].
pub fn canonical_envelope_hash(evidence: &EvidenceEnvelope) -> Digest32 {
    Digest32::blake3(ENVELOPE_HASH_DOMAIN, &canonical_envelope_payload(evidence))
}

/// Build an [`EvidenceEnvelope`] whose `record_hash` is set to [`canonical_envelope_hash`].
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
    env.record_hash = canonical_envelope_hash(&env);
    env
}

fn is_domain_object_addressed_envelope(evidence: &EvidenceEnvelope) -> bool {
    match evidence.kind.as_str() {
        "DecisionVerdict"
        | "ExecutionExpectation"
        | "AbsenceRecord"
        | "ArkheIdentityNode"
        | "WorkerExecutionRecord" => evidence.record_hash == evidence.payload_digest,
        "CustodyTransfer" => {
            evidence.record_hash != Digest32::ZERO && evidence.payload_digest != Digest32::ZERO
        }
        _ => false,
    }
}

#[derive(Debug, Default)]
struct WormGraphInner {
    records: HashMap<Digest32, EvidenceEnvelope>,
    order: Vec<Digest32>,
    leaf_index: HashMap<Digest32, usize>,
    nodes: Vec<AuditNode>,
    mmr: Mmr,
    mmr_roots_by_leaf_count: HashMap<u64, Digest32>,
    onchain_anchors: HashMap<Digest32, OnChainAnchorRef>,
}

/// Unified, append-only `AKG-MMR-v2` evidence store.
///
/// Guarantees:
/// - Single MMR-backed source of truth: every committed record appends
///   atomically to both `nodes` and `mmr`, maintaining `nodes.len() == mmr.len()`.
/// - Core admission validation (canonical `record_hash` verification, causal
///   parent checks, and optional signature policy verification) executes
///   directly inside [`EvidenceCommitter::append_verified`].
/// - On-chain anchor finalization requires and verifies an `AKG-MMR-v2`
///   [`InclusionProof`] against the committed MMR root and validates finality
///   fields before recording [`OnChainAnchorRef`].
/// - Operational episodic metadata lives outside `WormGraph` in
///   [`crate::episodic::EpisodicReceiptStore`].
#[derive(Debug)]
pub struct WormGraph {
    inner: RwLock<WormGraphInner>,
    policy: AdmissionPolicy,
}

impl Default for WormGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl WormGraph {
    /// Create a unified MMR-backed `WormGraph` with default admission checks.
    pub fn new() -> Self {
        Self::with_policy(AdmissionPolicy::default())
    }

    /// Create a unified MMR-backed `WormGraph` with strict canonical
    /// `record_hash` enforcement on every envelope.
    pub fn new_strict() -> Self {
        Self::with_policy(AdmissionPolicy::strict())
    }

    /// Create a unified MMR-backed `WormGraph` with a custom [`AdmissionPolicy`].
    pub fn with_policy(policy: AdmissionPolicy) -> Self {
        Self {
            inner: RwLock::new(WormGraphInner::default()),
            policy,
        }
    }

    /// Append a verified raw audit payload (e.g. hardware-signed MCU containment
    /// telemetry frame) atomically into both `nodes` and `AKG-MMR-v2`.
    pub fn append_audit_payload(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<[u8; 32], String> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        let parent = inner.nodes.last().map(|n| n.record_hash);
        let record_hash = compute_audit_node_hash(parent, &payload, timestamp);
        inner.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            payload,
            timestamp,
        });
        inner.mmr.append(record_hash);
        let leaf_count = inner.mmr.len() as u64;
        let root = Digest32(inner.mmr.root());
        inner.mmr_roots_by_leaf_count.insert(leaf_count, root);
        Ok(record_hash)
    }

    /// Current `AKG-MMR-v2` root (peak bagging).
    pub fn root(&self) -> Result<[u8; 32], String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.mmr.root())
    }

    /// Number of leaves committed in the unified MMR.
    pub fn len(&self) -> Result<usize, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.mmr.len())
    }

    /// Returns `true` if no leaves have been committed.
    pub fn is_empty(&self) -> Result<bool, String> {
        Ok(self.len()? == 0)
    }

    /// Returns a cloned snapshot of all committed [`AuditNode`]s.
    pub fn nodes(&self) -> Result<Vec<AuditNode>, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.nodes.clone())
    }

    /// Check whether an envelope with `record_hash` has been committed.
    pub fn contains_record(&self, record_hash: Digest32) -> Result<bool, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.records.contains_key(&record_hash))
    }

    /// Return the committed leaf index for a given `record_hash`.
    pub fn leaf_index_of(&self, record_hash: Digest32) -> Result<Option<usize>, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.leaf_index.get(&record_hash).copied())
    }

    /// Generate an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.mmr.generate_proof(leaf_index)
    }

    /// Generate an O(log N) `AKG-MMR-v2` inclusion proof plus `(mmr_root, leaf_count)`
    /// for a committed `record_hash`.
    pub fn generate_proof_for_record(
        &self,
        record_hash: Digest32,
    ) -> Result<(InclusionProof, Digest32, u64), String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        let leaf_idx = *inner
            .leaf_index
            .get(&record_hash)
            .ok_or_else(|| "cannot generate proof for unknown record_hash".to_string())?;
        let proof = inner
            .mmr
            .generate_proof(leaf_idx)
            .map_err(|e| format!("failed to generate inclusion proof: {e:?}"))?;
        let root = Digest32(inner.mmr.root());
        let leaf_count = inner.mmr.len() as u64;
        Ok((proof, root, leaf_count))
    }

    /// Generate an M-to-N `AKG-MMR-v2` consistency proof from `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.mmr.generate_consistency_proof(old_size)
    }

    /// Verify full causal chain integrity, MMR inclusion proofs for every node,
    /// and the strict `nodes.len() == mmr.len()` invariant.
    pub fn verify_chain(&self) -> Result<(), String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Self::verify_chain_inner(&inner)
    }

    fn verify_chain_inner(inner: &WormGraphInner) -> Result<(), String> {
        if inner.nodes.len() != inner.mmr.len() {
            return Err(format!(
                "wormgraph invariant violation: nodes.len() ({}) != mmr.len() ({})",
                inner.nodes.len(),
                inner.mmr.len()
            ));
        }
        let root = inner.mmr.root();
        let mut expected_parent: Option<[u8; 32]> = None;
        for (idx, node) in inner.nodes.iter().enumerate() {
            if node.parent_hash != expected_parent {
                return Err(format!("parent hash mismatch at node {idx}"));
            }
            let recomputed =
                compute_audit_node_hash(node.parent_hash, &node.payload, node.timestamp);
            if recomputed != node.record_hash {
                return Err(format!("record hash mismatch at node {idx}"));
            }
            let proof = inner
                .mmr
                .generate_proof(idx)
                .map_err(|e| format!("failed to generate proof at node {idx}: {e:?}"))?;
            if !verify_inclusion_proof(&node.record_hash, &proof, &root) {
                return Err(format!("MMR inclusion proof failed at node {idx}"));
            }
            expected_parent = Some(node.record_hash);
        }
        for (id, env) in &inner.records {
            let idx = *inner
                .leaf_index
                .get(id)
                .ok_or_else(|| format!("missing leaf_index for record {}", id.to_hex()))?;
            if idx >= inner.nodes.len() {
                return Err(format!(
                    "out-of-bounds leaf_index {idx} for record {}",
                    id.to_hex()
                ));
            }
            if env.record_hash != *id {
                return Err("record_hash key mismatch in wormgraph records".into());
            }
        }
        Ok(())
    }

    /// Read-only snapshot of committed envelopes and their verified on-chain
    /// anchors, consumed by [`crate::episodic::EpisodicReceiptStore`].
    pub(crate) fn committed_records_snapshot(
        &self,
    ) -> Result<Vec<(EvidenceEnvelope, Option<OnChainAnchorRef>)>, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        let mut out = Vec::with_capacity(inner.order.len());
        for hash in &inner.order {
            if let Some(env) = inner.records.get(hash) {
                out.push((env.clone(), inner.onchain_anchors.get(hash).cloned()));
            }
        }
        Ok(out)
    }

    /// Record an on-chain anchor reference for `record_hash` ONLY AFTER verifying:
    /// 1. `record_hash` is committed in this `WormGraph`.
    /// 2. `anchor_ref` passes fail-closed on-chain finality validation (`evm_tx_hash`, `evm_block_number > 0`).
    /// 3. `anchor_ref.mmr_root` matches the committed MMR root at `anchor_ref.mmr_leaf_count`.
    /// 4. `inclusion_proof` cryptographically proves inclusion of the record's MMR leaf
    ///    against `anchor_ref.mmr_root`.
    pub async fn mark_onchain_anchored(
        &self,
        record_hash: Digest32,
        anchor_ref: OnChainAnchorRef,
        inclusion_proof: &InclusionProof,
    ) -> Result<(), String> {
        anchor_ref.validate_finality()?;

        let mut inner = self
            .inner
            .write()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        let leaf_idx = *inner
            .leaf_index
            .get(&record_hash)
            .ok_or_else(|| "cannot anchor unknown record_hash".to_string())?;
        if leaf_idx >= inner.nodes.len() {
            return Err("wormgraph leaf index out of bounds".into());
        }
        if leaf_idx as u64 >= anchor_ref.mmr_leaf_count {
            return Err("anchor mmr_leaf_count does not cover record leaf_index".into());
        }
        let committed_root = inner
            .mmr_roots_by_leaf_count
            .get(&anchor_ref.mmr_leaf_count)
            .copied()
            .ok_or_else(|| {
                format!(
                    "no committed MMR root recorded for mmr_leaf_count {}",
                    anchor_ref.mmr_leaf_count
                )
            })?;
        if committed_root != anchor_ref.mmr_root {
            return Err("anchor mmr_root does not match committed MMR root".into());
        }
        if inclusion_proof.leaf_index != leaf_idx as u64 {
            return Err("inclusion proof leaf_index does not match committed record".into());
        }
        if inclusion_proof.total_leaves != anchor_ref.mmr_leaf_count {
            return Err("inclusion proof total_leaves does not match anchor mmr_leaf_count".into());
        }
        let leaf_hash = inner.nodes[leaf_idx].record_hash;
        verify_inclusion_proof_checked(&leaf_hash, inclusion_proof, &anchor_ref.mmr_root.0)
            .map_err(|e| format!("MMR inclusion proof rejected: {e:?}"))?;

        inner.onchain_anchors.insert(record_hash, anchor_ref);
        Ok(())
    }

    /// Return the verified on-chain anchor reference for `record_hash`, if any.
    pub fn get_onchain_anchor(
        &self,
        record_hash: Digest32,
    ) -> Result<Option<OnChainAnchorRef>, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.onchain_anchors.get(&record_hash).cloned())
    }
}

#[async_trait]
impl EvidenceReader for WormGraph {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        let inner = self
            .inner
            .read()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        Ok(inner.records.get(&record_hash).cloned())
    }
}

#[async_trait]
impl EvidenceCommitter for WormGraph {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        // 1. Structural & canonical record_hash validation.
        if evidence.kind.trim().is_empty() {
            return Err("evidence envelope kind must not be empty".into());
        }
        if evidence.record_hash == Digest32::ZERO {
            return Err("evidence envelope record_hash must not be zero".into());
        }
        if evidence.payload_digest == Digest32::ZERO {
            return Err("evidence envelope payload_digest must not be zero".into());
        }

        let canonical_hash = canonical_envelope_hash(&evidence);
        if evidence.record_hash != canonical_hash
            && (self.policy.require_canonical_record_hash
                || !is_domain_object_addressed_envelope(&evidence))
        {
            return Err(
                "forged evidence envelope: record_hash does not match canonical digest".into(),
            );
        }

        // 2. Causal parent structural checks (no zeros, no duplicates, no self-reference).
        let mut seen_parents = HashSet::with_capacity(evidence.causal_parents.len());
        for parent in &evidence.causal_parents {
            if *parent == Digest32::ZERO {
                return Err("causal parent digest must not be zero".into());
            }
            if *parent == evidence.record_hash {
                return Err("evidence envelope cannot reference itself as a causal parent".into());
            }
            if !seen_parents.insert(*parent) {
                return Err("duplicate causal parent in evidence envelope".into());
            }
        }

        // 3. Optional signature / domain policy check before taking write lock.
        if let Some(ref verifier) = self.policy.signature_policy {
            verifier.verify(&evidence)?;
        }

        // 4. Atomic admission into records + AuditNode chain + AKG-MMR-v2.
        let id = evidence.record_hash;
        let mut inner = self
            .inner
            .write()
            .map_err(|_| "wormgraph lock poisoned".to_string())?;
        if let Some(existing) = inner.records.get(&id) {
            if existing != &evidence {
                return Err("same record_hash bound to different envelope".into());
            }
            return Ok(id);
        }
        for parent in &evidence.causal_parents {
            if !inner.records.contains_key(parent) {
                return Err(format!(
                    "missing causal parent {} in wormgraph",
                    parent.to_hex()
                ));
            }
        }

        let leaf_idx = inner.nodes.len();
        let prev_node_hash = inner.nodes.last().map(|n| n.record_hash);
        let payload = canonical_envelope_payload(&evidence);
        let timestamp = leaf_idx as u64;
        let node_hash = compute_audit_node_hash(prev_node_hash, &payload, timestamp);

        inner.nodes.push(AuditNode {
            record_hash: node_hash,
            parent_hash: prev_node_hash,
            payload,
            timestamp,
        });
        inner.mmr.append(node_hash);
        let leaf_count = inner.mmr.len() as u64;
        let root = Digest32(inner.mmr.root());
        inner.mmr_roots_by_leaf_count.insert(leaf_count, root);

        inner.records.insert(id, evidence);
        inner.order.push(id);
        inner.leaf_index.insert(id, leaf_idx);
        Ok(id)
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
pub mod fencing;
pub mod identity;
pub mod mcu_audit;
pub mod postgres;
pub mod regenerate;
pub mod replica;
pub mod retention;
pub mod roster;

#[cfg(test)]
mod unified_tests {
    use super::*;
    use crate::episodic::{
        EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader, EpisodicReceiptStore,
    };

    struct RejectKindPolicy(&'static str);
    impl EnvelopeSignaturePolicy for RejectKindPolicy {
        fn verify(&self, evidence: &EvidenceEnvelope) -> Result<(), String> {
            if evidence.kind == self.0 {
                return Err("signature policy rejected envelope".into());
            }
            Ok(())
        }
    }

    #[test]
    fn unified_wormgraph_audit_append_inclusion_consistency_and_invariant() {
        let wg = WormGraph::new();
        assert!(wg.is_empty().unwrap());

        let h0 = wg.append_audit_payload(b"evento-0".to_vec(), 1000).unwrap();
        let h1 = wg.append_audit_payload(b"evento-1".to_vec(), 2000).unwrap();
        let root_2 = wg.root().unwrap();
        let h2 = wg.append_audit_payload(b"evento-2".to_vec(), 3000).unwrap();
        let root_3 = wg.root().unwrap();

        assert_eq!(wg.len().unwrap(), 3);
        assert_ne!(root_2, root_3);
        assert!(wg.verify_chain().is_ok());

        for (idx, hash) in [h0, h1, h2].iter().enumerate() {
            let proof = wg.generate_proof(idx).expect("inclusion proof");
            assert!(verify_inclusion_proof(hash, &proof, &root_3));
        }

        let consistency = wg.generate_consistency_proof(2).expect("consistency proof");
        assert!(crate::akg_mmr::verify_consistency_proof(
            &root_2,
            &root_3,
            &consistency
        ));

        // Corrupting internal invariant nodes.len() != mmr.len() must fail verify_chain().
        {
            let mut inner = wg.inner.write().unwrap();
            inner.nodes.pop();
        }
        let err = wg
            .verify_chain()
            .expect_err("nodes.len() != mmr.len() must fail verify_chain");
        assert!(err.contains("nodes.len()"));
    }

    #[tokio::test]
    async fn append_verified_rejects_forged_hash_bad_parents_and_policy_failure_directly() {
        let wg = WormGraph::with_policy(
            AdmissionPolicy::strict()
                .with_signature_policy(Arc::new(RejectKindPolicy("Forbidden"))),
        );

        // 1. Forged record_hash rejected directly without DetectionTrail.
        let forged = EvidenceEnvelope {
            record_hash: Digest32([0xDE; 32]),
            kind: "ActionGateReceipt".into(),
            subject: Digest32([0x01; 32]),
            payload_digest: Digest32([0x02; 32]),
            policy_digest: None,
            causal_parents: vec![],
        };
        assert!(wg.append_verified(forged).await.is_err());

        // 2. Valid canonical envelope admitted.
        let root_env = build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x01; 32]),
            Digest32([0x02; 32]),
            None,
            vec![],
        );
        let root_id = wg.append_verified(root_env).await.unwrap();
        assert_eq!(wg.len().unwrap(), 1);

        // 3. Unknown causal parent rejected.
        let unknown_parent = build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x01; 32]),
            Digest32([0x03; 32]),
            None,
            vec![Digest32([0xFF; 32])],
        );
        assert!(wg.append_verified(unknown_parent).await.is_err());

        // 4. Duplicate causal parent rejected.
        let dup_parent = build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x01; 32]),
            Digest32([0x04; 32]),
            None,
            vec![root_id, root_id],
        );
        assert!(wg.append_verified(dup_parent).await.is_err());

        // 5. Optional signature policy rejection enforced in append_verified.
        let policy_rejected = build_canonical_envelope(
            "Forbidden",
            Digest32([0x01; 32]),
            Digest32([0x05; 32]),
            None,
            vec![root_id],
        );
        assert!(wg.append_verified(policy_rejected).await.is_err());

        // 6. Valid child with committed parent succeeds and verifies in MMR.
        let child = build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x01; 32]),
            Digest32([0x06; 32]),
            None,
            vec![root_id],
        );
        wg.append_verified(child).await.unwrap();
        assert_eq!(wg.len().unwrap(), 2);
        assert!(wg.verify_chain().is_ok());
    }

    #[tokio::test]
    async fn mark_onchain_anchored_requires_valid_mmr_proof_and_finality() {
        let wg = Arc::new(WormGraph::new_strict());
        let env = build_canonical_envelope(
            "ActionGateReceipt",
            Digest32([0x10; 32]),
            Digest32([0x20; 32]),
            None,
            vec![],
        );
        let id = wg.append_verified(env).await.unwrap();
        let (proof, root, leaf_count) = wg.generate_proof_for_record(id).unwrap();

        let valid_anchor = OnChainAnchorRef {
            mmr_leaf_count: leaf_count,
            mmr_root: root,
            action_gate_receipt_hash: Some(Digest32([0xDD; 32])),
            evm_tx_hash: format!("0x{:064x}", 7u64),
            evm_block_number: Some(42),
        };

        // Missing block number rejected.
        let mut unfinalized = valid_anchor.clone();
        unfinalized.evm_block_number = None;
        assert!(wg
            .mark_onchain_anchored(id, unfinalized, &proof)
            .await
            .is_err());

        // Wrong MMR root rejected.
        let mut wrong_root = valid_anchor.clone();
        wrong_root.mmr_root.0[0] ^= 0xFF;
        assert!(wg
            .mark_onchain_anchored(id, wrong_root, &proof)
            .await
            .is_err());

        // Valid proof + finality accepted.
        wg.mark_onchain_anchored(id, valid_anchor, &proof)
            .await
            .expect("proof-verified on-chain anchor must succeed");

        // Operational EpisodicReceiptStore indexes metadata without mutating WormGraph.
        let root_before = wg.root().unwrap();
        let len_before = wg.len().unwrap();
        let episodic = EpisodicReceiptStore::new(Arc::clone(&wg));
        episodic
            .index_metadata(
                id,
                EpisodicReceiptMetadata {
                    goal: Some("VIABILITY".into()),
                    anchor_state: Some("NOMINAL".into()),
                    action: Some("HOLD".into()),
                    outcome: Some("APPROVED".into()),
                },
            )
            .unwrap();
        assert_eq!(wg.root().unwrap(), root_before);
        assert_eq!(wg.len().unwrap(), len_before);

        let rows = episodic
            .query_receipts(&EpisodicReceiptQuery {
                goal: Some("VIABILITY".into()),
                require_onchain_finality: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_onchain_finalized());
    }
}
