//! API de leitura episódica do `arkhe-wormgraph` para consulta de recibos ancorados
//! por objetivo (`goal`), estado de âncora (`anchor_state`) ou hash de pai causal.

use crate::WormGraph;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_mmr::InclusionProof;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Critérios de filtro para consulta de recibos episódicos ancorados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodicReceiptQuery {
    pub goal: Option<String>,
    pub anchor_state: Option<String>,
    pub causal_parent: Option<Digest32>,
    /// Modo fail-closed por padrão: exige finalização on-chain (`evm_tx_hash` e `mmr_root`).
    #[serde(default = "default_require_onchain_finality")]
    pub require_onchain_finality: bool,
    #[serde(default = "default_query_limit")]
    pub limit: usize,
}

fn default_require_onchain_finality() -> bool {
    true
}

fn default_query_limit() -> usize {
    32
}

impl Default for EpisodicReceiptQuery {
    fn default() -> Self {
        Self {
            goal: None,
            anchor_state: None,
            causal_parent: None,
            require_onchain_finality: true,
            limit: default_query_limit(),
        }
    }
}

/// Metadados episódicos associados a um envelope de recibo no `WormGraph`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodicReceiptMetadata {
    pub goal: Option<String>,
    pub anchor_state: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
}

/// Vínculo de ancoragem on-chain associado a um checkpoint MMR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnChainAnchorRef {
    pub mmr_leaf_count: u64,
    pub mmr_root: Digest32,
    pub action_gate_receipt_hash: Option<Digest32>,
    pub evm_tx_hash: String,
    pub evm_block_number: Option<u64>,
    /// Prova de inclusão `AKG-MMR-v2` do `record_hash` contra `mmr_root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_proof: Option<InclusionProof>,
}

/// Recibo episódico retornado pela API de leitura do `arkhe-wormgraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredReceiptRecord {
    pub record_hash: String,
    pub kind: String,
    pub goal: Option<String>,
    pub anchor_state: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub causal_parents: Vec<String>,
    pub mmr_leaf_count: Option<u64>,
    pub mmr_root: Option<String>,
    pub action_gate_receipt_hash: Option<String>,
    pub evm_tx_hash: Option<String>,
    pub evm_block_number: Option<u64>,
    pub finalized_onchain: bool,
}

impl AnchoredReceiptRecord {
    /// Verifica de forma fail-closed se o recibo possui comprovação de finalização on-chain.
    pub fn is_onchain_finalized(&self) -> bool {
        self.finalized_onchain
            && self.evm_tx_hash.as_deref().is_some_and(|tx| !tx.is_empty())
            && self
                .mmr_root
                .as_deref()
                .is_some_and(|root| !root.is_empty())
    }
}

/// Contrato de leitura episódica consumido pelo `arkhe-runtime` antes do planejamento HTN.
#[async_trait]
pub trait EpisodicReceiptReader: Send + Sync {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String>;
}

/// Índice operacional externo de metadados episódicos, indexado por `record_hash`.
///
/// Mantém `EpisodicReceiptMetadata` fora do armazenamento evidencial (`WormGraph`),
/// garantindo que o `WormGraph` armazene apenas envelopes verificados, estado MMR
/// e referências de ancoragem on-chain verificadas.
pub struct EpisodicReceiptIndex {
    graph: Arc<WormGraph>,
    metadata: RwLock<HashMap<Digest32, EpisodicReceiptMetadata>>,
}

impl EpisodicReceiptIndex {
    pub fn new(graph: Arc<WormGraph>) -> Self {
        Self {
            graph,
            metadata: RwLock::new(HashMap::new()),
        }
    }

    /// Retorna referência ao armazenamento evidencial subjacente.
    pub fn graph(&self) -> &Arc<WormGraph> {
        &self.graph
    }

    /// Associa metadados episódicos operacionais a um `record_hash` já admitido no `WormGraph`.
    pub async fn index_metadata(
        &self,
        record_hash: Digest32,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<(), String> {
        if self.graph.get(record_hash).await?.is_none() {
            return Err("cannot index metadata for unknown record_hash".into());
        }
        self.metadata.write().await.insert(record_hash, metadata);
        Ok(())
    }

    /// Admite um envelope no `WormGraph` e indexa seus metadados episódicos no índice externo.
    pub async fn append_and_index(
        &self,
        evidence: EvidenceEnvelope,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<Digest32, String> {
        let id = self.graph.append_verified(evidence).await?;
        self.metadata.write().await.insert(id, metadata);
        Ok(id)
    }

    /// Retorna os metadados episódicos associados a `record_hash`, se existirem.
    pub async fn get_metadata(&self, record_hash: Digest32) -> Option<EpisodicReceiptMetadata> {
        self.metadata.read().await.get(&record_hash).cloned()
    }
}

#[async_trait]
impl EpisodicReceiptReader for EpisodicReceiptIndex {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String> {
        let order = self.graph.record_hashes().await;
        let metas = self.metadata.read().await;

        let mut results = Vec::new();
        for hash in order.iter().rev() {
            if results.len() >= query.limit {
                break;
            }
            let Some(env) = self.graph.get(*hash).await? else {
                continue;
            };
            let meta = metas.get(hash);
            let anchor = self.graph.onchain_anchor(*hash).await;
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
                mmr_leaf_count: anchor.as_ref().map(|a| a.mmr_leaf_count),
                mmr_root: anchor.as_ref().map(|a| a.mmr_root.to_hex()),
                action_gate_receipt_hash: anchor
                    .as_ref()
                    .and_then(|a| a.action_gate_receipt_hash)
                    .map(|d| d.to_hex()),
                evm_tx_hash: anchor.as_ref().map(|a| a.evm_tx_hash.clone()),
                evm_block_number: anchor.as_ref().and_then(|a| a.evm_block_number),
                finalized_onchain,
            });
        }
        Ok(results)
    }
}
