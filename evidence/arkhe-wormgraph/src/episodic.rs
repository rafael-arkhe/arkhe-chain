//! API de leitura episódica do `arkhe-wormgraph` para consulta de recibos ancorados
//! por objetivo (`goal`), estado de âncora (`anchor_state`) ou hash de pai causal.
//!
//! O índice operacional [`EpisodicReceiptStore`] é separado do armazenamento
//! evidencial imutável [`crate::WormGraph`]: ele referencia digests imutáveis do
//! `WormGraph` sem mutar o grafo evidencial.

use crate::WormGraph;
use arkhe_core::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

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

impl OnChainAnchorRef {
    /// Valida os campos de prova de finalização on-chain de forma fail-closed.
    pub fn validate_finality(&self) -> Result<(), String> {
        if self.mmr_leaf_count == 0 {
            return Err("on-chain anchor requires mmr_leaf_count > 0".into());
        }
        if self.mmr_root == Digest32::ZERO {
            return Err("on-chain anchor requires non-zero mmr_root".into());
        }
        let block = self
            .evm_block_number
            .ok_or_else(|| "on-chain anchor requires finalized evm_block_number".to_string())?;
        if block == 0 {
            return Err("on-chain anchor evm_block_number must be > 0".into());
        }
        let tx = self.evm_tx_hash.trim();
        let hex_part = tx
            .strip_prefix("0x")
            .ok_or_else(|| "on-chain anchor evm_tx_hash must start with 0x".to_string())?;
        if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(
                "on-chain anchor evm_tx_hash must be a 32-byte 0x-prefixed hex digest".into(),
            );
        }
        if hex_part.bytes().all(|b| b == b'0') {
            return Err("on-chain anchor evm_tx_hash must not be all-zero".into());
        }
        Ok(())
    }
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

/// Índice operacional separado para metadados episódicos.
///
/// Mantém apenas uma referência imutável (`Arc<WormGraph>`) ao armazenamento
/// evidencial: indexar ou consultar metadados episódicos nunca muta o `WormGraph`.
pub struct EpisodicReceiptStore {
    graph: Arc<WormGraph>,
    metadata: RwLock<HashMap<Digest32, EpisodicReceiptMetadata>>,
}

impl EpisodicReceiptStore {
    /// Cria um índice operacional de metadados episódicos sobre um `WormGraph` existente.
    pub fn new(graph: Arc<WormGraph>) -> Self {
        Self {
            graph,
            metadata: RwLock::new(HashMap::new()),
        }
    }

    /// Retorna referência imutável ao `WormGraph` evidencial subjacente.
    pub fn graph(&self) -> &Arc<WormGraph> {
        &self.graph
    }

    /// Associa metadados operacionais episódicos a um `record_hash` já comprometido
    /// no `WormGraph`, sem mutar o armazenamento evidencial.
    pub fn index_metadata(
        &self,
        record_hash: Digest32,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<(), String> {
        if !self.graph.contains_record(record_hash)? {
            return Err("cannot index episodic metadata for unknown record_hash".into());
        }
        self.metadata
            .write()
            .map_err(|_| "episodic metadata lock poisoned".to_string())?
            .insert(record_hash, metadata);
        Ok(())
    }

    /// Lê os metadados operacionais associados a um `record_hash`.
    pub fn get_metadata(
        &self,
        record_hash: Digest32,
    ) -> Result<Option<EpisodicReceiptMetadata>, String> {
        Ok(self
            .metadata
            .read()
            .map_err(|_| "episodic metadata lock poisoned".to_string())?
            .get(&record_hash)
            .cloned())
    }
}

#[async_trait]
impl EpisodicReceiptReader for EpisodicReceiptStore {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String> {
        let snapshot = self.graph.committed_records_snapshot()?;
        let metas = self
            .metadata
            .read()
            .map_err(|_| "episodic metadata lock poisoned".to_string())?;

        let mut results = Vec::new();
        for (env, anchor) in snapshot.into_iter().rev() {
            if results.len() >= query.limit {
                break;
            }
            let meta = metas.get(&env.record_hash);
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
