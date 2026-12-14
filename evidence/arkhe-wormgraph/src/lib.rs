use crate::episodic::{
    AnchoredReceiptRecord, EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader,
    OnChainAnchorRef,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use async_trait::async_trait;
use std::collections::HashMap;
use tokio::sync::RwLock;

pub struct WormGraph {
    records: RwLock<HashMap<Digest32, EvidenceEnvelope>>,
    insertion_order: RwLock<Vec<Digest32>>,
    episodic_meta: RwLock<HashMap<Digest32, EpisodicReceiptMetadata>>,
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
            episodic_meta: RwLock::new(HashMap::new()),
            onchain_anchors: RwLock::new(HashMap::new()),
        }
    }

    /// Anexa um envelope de evidência junto com metadados episódicos (objetivo, âncora, ação, desfecho).
    pub async fn append_episodic(
        &self,
        evidence: EvidenceEnvelope,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<Digest32, String> {
        let id = self.append_verified(evidence).await?;
        self.episodic_meta.write().await.insert(id, metadata);
        Ok(id)
    }

    /// Registra a referência de ancoragem on-chain (raiz MMR + hash de transação EVM) para um recibo.
    pub async fn mark_onchain_anchored(
        &self,
        record_hash: Digest32,
        anchor_ref: OnChainAnchorRef,
    ) -> Result<(), String> {
        if !self.records.read().await.contains_key(&record_hash) {
            return Err("cannot anchor unknown record_hash".into());
        }
        self.onchain_anchors
            .write()
            .await
            .insert(record_hash, anchor_ref);
        Ok(())
    }
}

#[async_trait]
impl EvidenceReader for WormGraph {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.records.read().await.get(&record_hash).cloned())
    }
}

#[async_trait]
impl EvidenceCommitter for WormGraph {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        let id = evidence.record_hash;
        let mut guard = self.records.write().await;
        if let Some(existing) = guard.get(&id) {
            if existing != &evidence {
                return Err("same record_hash bound to different envelope".into());
            }
            return Ok(id);
        }
        guard.insert(id, evidence);
        self.insertion_order.write().await.push(id);
        Ok(id)
    }
}

#[async_trait]
impl EpisodicReceiptReader for WormGraph {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String> {
        let records = self.records.read().await;
        let order = self.insertion_order.read().await;
        let metas = self.episodic_meta.read().await;
        let anchors = self.onchain_anchors.read().await;

        let mut results = Vec::new();
        for hash in order.iter().rev() {
            if results.len() >= query.limit {
                break;
            }
            let Some(env) = records.get(hash) else {
                continue;
            };
            let meta = metas.get(hash);
            let anchor = anchors.get(hash);
            let finalized_onchain = anchor.is_some();

            if query.require_onchain_finality && !finalized_onchain {
                continue;
            }
            if let Some(ref want_goal) = query.goal {
                if meta.and_then(|m| m.goal.as_deref()) != Some(want_goal.as_str()) {
                    continue;
                }
            }
            if let Some(ref want_anchor) = query.anchor_state {
                if meta.and_then(|m| m.anchor_state.as_deref()) != Some(want_anchor.as_str()) {
                    continue;
                }
            }
            if let Some(want_parent) = query.causal_parent {
                if !env.causal_parents.contains(&want_parent) {
                    continue;
                }
            }

            results.push(AnchoredReceiptRecord {
                record_hash: env.record_hash.to_hex(),
                kind: env.kind.clone(),
                goal: meta.and_then(|m| m.goal.clone()),
                anchor_state: meta.and_then(|m| m.anchor_state.clone()),
                action: meta.and_then(|m| m.action.clone()),
                outcome: meta.and_then(|m| m.outcome.clone()),
                causal_parents: env.causal_parents.iter().map(Digest32::to_hex).collect(),
                mmr_leaf_count: anchor.map(|a| a.mmr_leaf_count),
                mmr_root: anchor.map(|a| a.mmr_root.to_hex()),
                action_gate_receipt_hash: anchor
                    .and_then(|a| a.action_gate_receipt_hash)
                    .map(|d| d.to_hex()),
                evm_tx_hash: anchor.map(|a| a.evm_tx_hash.clone()),
                evm_block_number: anchor.and_then(|a| a.evm_block_number),
                finalized_onchain,
            });
        }
        Ok(results)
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
