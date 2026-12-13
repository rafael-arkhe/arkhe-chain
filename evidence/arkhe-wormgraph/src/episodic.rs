//! API de leitura episódica do `arkhe-wormgraph` para consulta de recibos ancorados
//! por objetivo (`goal`), estado de âncora (`anchor_state`) ou hash de pai causal.

use arkhe_core::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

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
