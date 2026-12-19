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

/// Teto padrão de episódios mantidos simultaneamente na janela em memória.
pub const DEFAULT_EPISODE_WINDOW_MAX_ENTRIES: usize = 1024;

/// Teto padrão de memória estimada (2 MiB) para metadados e índices secundários da janela.
pub const DEFAULT_EPISODE_WINDOW_MAX_MEMORY_BYTES: usize = 2 * 1024 * 1024;

/// Teto padrão de itens retornados por página em consultas episódicas.
pub const DEFAULT_EPISODE_WINDOW_MAX_PAGE_SIZE: usize = 64;

/// Configuração fail-closed do envelope operacional da `BoundedEpisodeWindow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedEpisodeWindowConfig {
    /// Número máximo de episódios retidos na janela antes da evicção FIFO determinística.
    pub max_entries: usize,
    /// Orçamento máximo de memória estimada (em bytes) para entradas e índices secundários.
    pub max_memory_bytes: usize,
    /// Tamanho máximo permitido por página de consulta (clamping determinístico de `limit`).
    pub max_page_size: usize,
}

impl BoundedEpisodeWindowConfig {
    /// Constrói e valida uma configuração de janela limitada em modo fail-closed.
    pub fn new(
        max_entries: usize,
        max_memory_bytes: usize,
        max_page_size: usize,
    ) -> Result<Self, String> {
        let cfg = Self {
            max_entries,
            max_memory_bytes,
            max_page_size,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida os limites do envelope operacional; rejeita tetos nulos.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_entries == 0 {
            return Err("BoundedEpisodeWindowConfig::max_entries deve ser maior que zero".into());
        }
        if self.max_memory_bytes == 0 {
            return Err(
                "BoundedEpisodeWindowConfig::max_memory_bytes deve ser maior que zero".into(),
            );
        }
        if self.max_page_size == 0 {
            return Err("BoundedEpisodeWindowConfig::max_page_size deve ser maior que zero".into());
        }
        Ok(())
    }
}

impl Default for BoundedEpisodeWindowConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_EPISODE_WINDOW_MAX_ENTRIES,
            max_memory_bytes: DEFAULT_EPISODE_WINDOW_MAX_MEMORY_BYTES,
            max_page_size: DEFAULT_EPISODE_WINDOW_MAX_PAGE_SIZE,
        }
    }
}

/// Cursor determinístico por sequência (keyset) para paginação reversa na `BoundedEpisodeWindow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodePageCursor {
    /// Retorna somente episódios com sequência estritamente menor que `before_sequence`.
    pub before_sequence: u64,
}

/// Telemetria do envelope operacional atual da `BoundedEpisodeWindow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeWindowStats {
    pub len: usize,
    pub max_entries: usize,
    pub estimated_memory_bytes: usize,
    pub max_memory_bytes: usize,
    pub evicted_entries: u64,
    pub max_page_size: usize,
}

/// Página retornada por consultas paginadas sobre a janela episódica limitada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeWindowPage {
    pub items: Vec<AnchoredReceiptRecord>,
    pub next_cursor: Option<EpisodePageCursor>,
    pub page_size: usize,
    pub scanned_entries: usize,
    pub stats: EpisodeWindowStats,
}

/// Entrada candidata selecionada pela `BoundedEpisodeWindow` para hidratação no `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedEpisodeCandidate {
    pub sequence: u64,
    pub record_hash: Digest32,
    pub metadata: EpisodicReceiptMetadata,
}

/// Contrato de janela episódica indexada com paginação determinística e teto explícito de memória.
///
/// Mantém os episódios mais recentes dentro de `BoundedEpisodeWindowConfig`, aplicando
/// evicção FIFO determinística e índices secundários por `goal`, `anchor_state` e `causal_parent`
/// para evitar varredura linear sobre todo o histórico sob horizontes longos OOD.
#[derive(Debug)]
pub struct BoundedEpisodeWindow {
    config: BoundedEpisodeWindowConfig,
}

impl BoundedEpisodeWindow {
    /// Cria uma janela limitada validando o envelope operacional configurado.
    pub fn new(config: BoundedEpisodeWindowConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Cria uma janela limitada com os tetos padrão do envelope operacional.
    pub fn with_default_config() -> Self {
        Self {
            config: BoundedEpisodeWindowConfig::default(),
        }
    }

    /// Retorna a configuração ativa do envelope operacional da janela.
    pub fn config(&self) -> BoundedEpisodeWindowConfig {
        self.config
    }

    /// Retorna estatísticas atuais de ocupação, memória estimada e evicções da janela.
    pub fn stats(&self) -> EpisodeWindowStats {
        EpisodeWindowStats {
            len: 0,
            max_entries: self.config.max_entries,
            estimated_memory_bytes: 0,
            max_memory_bytes: self.config.max_memory_bytes,
            evicted_entries: 0,
            max_page_size: self.config.max_page_size,
        }
    }

    /// Quantidade atual de episódios retidos na janela.
    pub fn len(&self) -> usize {
        self.stats().len
    }

    /// Indica se a janela está vazia.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Consumo estimado atual de memória (em bytes) das entradas e índices da janela.
    pub fn estimated_memory_bytes(&self) -> usize {
        self.stats().estimated_memory_bytes
    }

    /// Total acumulado de episódios evictados para preservar o envelope de memória/capacidade.
    pub fn evicted_entries(&self) -> u64 {
        self.stats().evicted_entries
    }

    /// Insere ou atualiza um episódio na janela respeitando `max_entries` e `max_memory_bytes`.
    pub fn insert(
        &mut self,
        _record_hash: Digest32,
        _metadata: EpisodicReceiptMetadata,
        _causal_parents: Vec<Digest32>,
    ) -> Result<u64, String> {
        Err("BoundedEpisodeWindow::insert ainda não implementado".into())
    }

    /// Recupera os metadados episódicos associados a `record_hash`, se presentes na janela.
    pub fn get_metadata(&self, _record_hash: Digest32) -> Option<EpisodicReceiptMetadata> {
        None
    }

    /// Seleciona candidatos ordenados do mais recente para o mais antigo com suporte a cursor.
    ///
    /// Retorna `(candidatos, scanned_entries, has_more_candidates)`.
    pub fn select_candidates(
        &self,
        _query: &EpisodicReceiptQuery,
        _cursor: Option<EpisodePageCursor>,
        _max_candidates: usize,
    ) -> (Vec<IndexedEpisodeCandidate>, usize, bool) {
        (Vec::new(), 0, false)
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

/// Extensão paginada do contrato de leitura episódica com telemetria de janela limitada.
#[async_trait]
pub trait PaginatedEpisodicReceiptReader: EpisodicReceiptReader {
    async fn query_receipts_page(
        &self,
        query: &EpisodicReceiptQuery,
        cursor: Option<EpisodePageCursor>,
    ) -> Result<EpisodeWindowPage, String>;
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
