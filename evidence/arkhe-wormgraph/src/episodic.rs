//! API de leitura episódica do `arkhe-wormgraph` para consulta de recibos ancorados
//! por objetivo (`goal`), estado de âncora (`anchor_state`) ou hash de pai causal.

use crate::WormGraph;
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_mmr::InclusionProof;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Tipo canônico de envelope para manifesto de pré-registro de experimento/avaliação.
pub const KIND_PREREG_MANIFEST: &str = "prereg-manifest";

/// Tipo canônico de envelope para resultado de avaliação vinculado a um pré-registro.
pub const KIND_EVAL_RESULT: &str = "eval-result";

/// Contrato tipado para admissão de manifesto de pré-registro (`KIND_PREREG_MANIFEST`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreregManifestReceipt {
    pub subject: Digest32,
    pub payload_digest: Digest32,
    pub policy_digest: Option<Digest32>,
    pub causal_parents: Vec<Digest32>,
}

impl PreregManifestReceipt {
    /// Constrói o `EvidenceEnvelope` canônico de pré-registro (`KIND_PREREG_MANIFEST`).
    pub fn into_envelope(self) -> EvidenceEnvelope {
        WormGraph::build_canonical_envelope(
            KIND_PREREG_MANIFEST,
            self.subject,
            self.payload_digest,
            self.policy_digest,
            self.causal_parents,
        )
    }
}

/// Contrato tipado para admissão de resultado de avaliação (`KIND_EVAL_RESULT`).
///
/// Exige estruturalmente o `prereg_manifest_hash` do manifesto de pré-registro ancestral,
/// impedindo a construção de um recibo de avaliação desvinculado de pré-registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalResultReceipt {
    pub prereg_manifest_hash: Digest32,
    pub subject: Digest32,
    pub payload_digest: Digest32,
    pub policy_digest: Option<Digest32>,
    pub additional_causal_parents: Vec<Digest32>,
}

impl EvalResultReceipt {
    /// Constrói o `EvidenceEnvelope` canônico de resultado de avaliação (`KIND_EVAL_RESULT`),
    /// garantindo `prereg_manifest_hash` nos `causal_parents` sem duplicação.
    pub fn into_envelope(self) -> EvidenceEnvelope {
        let mut causal_parents = Vec::with_capacity(1 + self.additional_causal_parents.len());
        causal_parents.push(self.prereg_manifest_hash);
        for parent in self.additional_causal_parents {
            if parent != self.prereg_manifest_hash {
                causal_parents.push(parent);
            }
        }
        WormGraph::build_canonical_envelope(
            KIND_EVAL_RESULT,
            self.subject,
            self.payload_digest,
            self.policy_digest,
            causal_parents,
        )
    }
}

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
    /// Hash do manifesto de pré-registro (`KIND_PREREG_MANIFEST`) associado a avaliações (`KIND_EVAL_RESULT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prereg_manifest_hash: Option<Digest32>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prereg_manifest_hash: Option<String>,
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

/// Tipo canônico de envelope `WormGraph` para nós de pré-registro assinados.
pub const PREREG_MANIFEST_KIND: &str = "PreregManifest";

/// Tipo canônico de envelope `WormGraph` para registros episódicos de resultado de avaliação.
pub const EVAL_RESULT_KIND: &str = "EpisodicEvalResult";

const PREREG_MANIFEST_SIGNING_DOMAIN: &[u8] = b"AKG:WORMGRAPH:PREREG_MANIFEST:SIG:v1\0";
const PREREG_MANIFEST_PAYLOAD_DOMAIN: &[u8] = b"AKG:WORMGRAPH:PREREG_MANIFEST:PAYLOAD:v1\0";

/// Erros fail-closed de validação da cadeia ancestral de pré-registro episódico.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpisodicPreregError {
    /// `prereg_manifest_hash` ausente ou zerado.
    MissingPreregManifestHash,
    /// O nó ancestral referenciado por `prereg_manifest_hash` não existe no `WormGraph`.
    PreregParentNotFound { prereg_manifest_hash: Digest32 },
    /// O nó ancestral existe no `WormGraph`, mas não é um nó de pré-registro assinado.
    ParentNotSignedPrereg {
        prereg_manifest_hash: Digest32,
        actual_kind: String,
    },
    /// A assinatura Ed25519 ou integridade do manifesto de pré-registro é inválida.
    InvalidPreregSignature {
        prereg_manifest_hash: Digest32,
        reason: String,
    },
    /// O timestamp do pré-registro não é estritamente anterior ao `eval_timestamp`.
    NonPriorPreregTimestamp {
        prereg_manifest_hash: Digest32,
        prereg_timestamp: u64,
        eval_timestamp: u64,
    },
    /// Tentativa de inserir resultado de avaliação sem utilizar `EpisodicEvalRecord`.
    EvalResultRequiresPreregRecord { kind: String },
    /// Falha subjacente do armazenamento `WormGraph` ou da `BoundedEpisodeWindow`.
    StorageError(String),
}

impl fmt::Display for EpisodicPreregError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPreregManifestHash => {
                write!(
                    f,
                    "prereg_manifest_hash obrigatório não pode ser zerado em EpisodicEvalRecord"
                )
            }
            Self::PreregParentNotFound {
                prereg_manifest_hash,
            } => write!(
                f,
                "nó ancestral de pré-registro {} não encontrado no WormGraph",
                prereg_manifest_hash.to_hex()
            ),
            Self::ParentNotSignedPrereg {
                prereg_manifest_hash,
                actual_kind,
            } => write!(
                f,
                "nó ancestral {} não é um pré-registro assinado ({}): tipo encontrado '{}'",
                prereg_manifest_hash.to_hex(),
                PREREG_MANIFEST_KIND,
                actual_kind
            ),
            Self::InvalidPreregSignature {
                prereg_manifest_hash,
                reason,
            } => write!(
                f,
                "assinatura inválida no pré-registro {}: {}",
                prereg_manifest_hash.to_hex(),
                reason
            ),
            Self::NonPriorPreregTimestamp {
                prereg_manifest_hash,
                prereg_timestamp,
                eval_timestamp,
            } => write!(
                f,
                "pré-registro {} possui timestamp {} não estritamente anterior a eval_timestamp {}",
                prereg_manifest_hash.to_hex(),
                prereg_timestamp,
                eval_timestamp
            ),
            Self::EvalResultRequiresPreregRecord { kind } => write!(
                f,
                "resultado de avaliação '{}' exige EpisodicEvalRecord com prereg_manifest_hash ancestral válido",
                kind
            ),
            Self::StorageError(msg) => write!(f, "erro de armazenamento episódico: {msg}"),
        }
    }
}

impl std::error::Error for EpisodicPreregError {}

/// Manifesto de pré-registro assinado (Ed25519) ancorado como nó ancestral no `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPreregManifest {
    /// Digest criptográfico do manifesto de pré-registro (hipóteses, sementes e protocolo).
    pub manifest_digest: Digest32,
    /// Sujeito/escopo da avaliação pré-registrada.
    pub subject: Digest32,
    /// Digest opcional da política de governança aplicável.
    pub policy_digest: Option<Digest32>,
    /// Timestamp (segundos Unix) de emissão do pré-registro.
    pub timestamp: u64,
    /// Chave pública Ed25519 (32 bytes) do signatário do pré-registro.
    pub signer_public_key: [u8; 32],
    /// Assinatura Ed25519 (64 bytes) sobre `signing_bytes()`.
    #[serde(with = "crate::identity::sig64")]
    pub signature: [u8; 64],
}

impl SignedPreregManifest {
    /// Serialização canônica dos campos cobertos pela assinatura Ed25519.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(PREREG_MANIFEST_SIGNING_DOMAIN.len() + 32 + 32 + 33 + 8 + 32);
        buf.extend_from_slice(PREREG_MANIFEST_SIGNING_DOMAIN);
        buf.extend_from_slice(&self.manifest_digest.0);
        buf.extend_from_slice(&self.subject.0);
        match self.policy_digest {
            Some(policy) => {
                buf.push(1);
                buf.extend_from_slice(&policy.0);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.signer_public_key);
        buf
    }

    /// Constrói e assina um `SignedPreregManifest` usando a chave privada Ed25519 fornecida.
    pub fn sign(
        manifest_digest: Digest32,
        subject: Digest32,
        policy_digest: Option<Digest32>,
        timestamp: u64,
        signing_key: &SigningKey,
    ) -> Self {
        let mut manifest = Self {
            manifest_digest,
            subject,
            policy_digest,
            timestamp,
            signer_public_key: signing_key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        let sig = signing_key.sign(&manifest.signing_bytes());
        manifest.signature = sig.to_bytes();
        manifest
    }

    /// Verifica a integridade básica e a assinatura Ed25519 do manifesto de pré-registro.
    pub fn verify_signature(&self, record_hash: Digest32) -> Result<(), EpisodicPreregError> {
        if self.manifest_digest == Digest32::ZERO {
            return Err(EpisodicPreregError::InvalidPreregSignature {
                prereg_manifest_hash: record_hash,
                reason: "manifest_digest não pode ser zerado".into(),
            });
        }
        let verifying_key = VerifyingKey::from_bytes(&self.signer_public_key).map_err(|e| {
            EpisodicPreregError::InvalidPreregSignature {
                prereg_manifest_hash: record_hash,
                reason: format!("chave pública Ed25519 inválida: {e}"),
            }
        })?;
        let signature = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&self.signing_bytes(), &signature)
            .map_err(|e| EpisodicPreregError::InvalidPreregSignature {
                prereg_manifest_hash: record_hash,
                reason: format!("falha na verificação Ed25519: {e}"),
            })
    }

    /// Computa o `payload_digest` canônico (BLAKE3) comprometendo conteúdo e assinatura.
    pub fn payload_digest(&self) -> Digest32 {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(&self.signature);
        Digest32::blake3(PREREG_MANIFEST_PAYLOAD_DOMAIN, &bytes)
    }

    /// Constrói o `EvidenceEnvelope` canônico de tipo `PreregManifest` para o `WormGraph`.
    pub fn to_envelope(&self, causal_parents: Vec<Digest32>) -> EvidenceEnvelope {
        WormGraph::build_canonical_envelope(
            PREREG_MANIFEST_KIND,
            self.subject,
            self.payload_digest(),
            self.policy_digest,
            causal_parents,
        )
    }
}

/// Registro episódico de resultado de avaliação com vínculo criptográfico obrigatório
/// a um nó ancestral de pré-registro assinado (`prereg_manifest_hash`) de timestamp anterior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodicEvalRecord {
    /// Hash (`record_hash` no `WormGraph`) do nó ancestral de pré-registro assinado.
    pub prereg_manifest_hash: Digest32,
    /// Timestamp (segundos Unix) da avaliação; exige `prereg_timestamp < eval_timestamp`.
    pub eval_timestamp: u64,
    /// Sujeito avaliado.
    pub subject: Digest32,
    /// Digest criptográfico do payload de resultado da avaliação.
    pub payload_digest: Digest32,
    /// Digest opcional da política aplicada na avaliação.
    pub policy_digest: Option<Digest32>,
    /// Pais causais adicionais além de `prereg_manifest_hash`.
    #[serde(default)]
    pub extra_causal_parents: Vec<Digest32>,
    /// Metadados episódicos operacionais indexados na `BoundedEpisodeWindow`.
    #[serde(default)]
    pub metadata: EpisodicReceiptMetadata,
}

impl EpisodicEvalRecord {
    /// Lista de pais causais garantindo `prereg_manifest_hash` como ancestral primário sem duplicatas.
    pub fn causal_parents(&self) -> Vec<Digest32> {
        let mut parents = Vec::with_capacity(1 + self.extra_causal_parents.len());
        parents.push(self.prereg_manifest_hash);
        for &parent in &self.extra_causal_parents {
            if parent != self.prereg_manifest_hash && !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        parents
    }

    /// Constrói o `EvidenceEnvelope` canônico de tipo `EpisodicEvalResult` para o `WormGraph`.
    pub fn to_envelope(&self) -> EvidenceEnvelope {
        WormGraph::build_canonical_envelope(
            EVAL_RESULT_KIND,
            self.subject,
            self.payload_digest,
            self.policy_digest,
            self.causal_parents(),
        )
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

#[derive(Debug, Clone)]
struct WindowEntry {
    sequence: u64,
    record_hash: Digest32,
    metadata: EpisodicReceiptMetadata,
    causal_parents: Vec<Digest32>,
    estimated_bytes: usize,
}

fn estimate_entry_bytes(metadata: &EpisodicReceiptMetadata, causal_parents: &[Digest32]) -> usize {
    // Contabiliza a estrutura base, o índice primário (BTreeMap/HashMap) e o custo
    // das chaves nos índices secundários para manter o teto de memória determinístico.
    let base = std::mem::size_of::<WindowEntry>() + std::mem::size_of::<(u64, Digest32)>() + 64;
    let goal_bytes = metadata.goal.as_ref().map_or(0, |s| s.len() * 2 + 24);
    let anchor_bytes = metadata
        .anchor_state
        .as_ref()
        .map_or(0, |s| s.len() * 2 + 24);
    let action_bytes = metadata.action.as_ref().map_or(0, String::len);
    let outcome_bytes = metadata.outcome.as_ref().map_or(0, String::len);
    let parents_bytes =
        causal_parents.len() * (std::mem::size_of::<Digest32>() * 2 + std::mem::size_of::<u64>());
    base + goal_bytes + anchor_bytes + action_bytes + outcome_bytes + parents_bytes
}

fn remove_from_posting_map<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, BTreeSet<u64>>,
    key: &K,
    sequence: u64,
) {
    let should_prune = if let Some(seqs) = map.get_mut(key) {
        seqs.remove(&sequence);
        seqs.is_empty()
    } else {
        false
    };
    if should_prune {
        map.remove(key);
    }
}

/// Contrato de janela episódica indexada com paginação determinística e teto explícito de memória.
///
/// Mantém os episódios mais recentes dentro de `BoundedEpisodeWindowConfig`, aplicando
/// evicção FIFO determinística e índices secundários por `goal`, `anchor_state` e `causal_parent`
/// para evitar varredura linear sobre todo o histórico sob horizontes longos OOD.
#[derive(Debug)]
pub struct BoundedEpisodeWindow {
    config: BoundedEpisodeWindowConfig,
    next_sequence: u64,
    entries_by_seq: BTreeMap<u64, WindowEntry>,
    seq_by_hash: HashMap<Digest32, u64>,
    by_goal: HashMap<String, BTreeSet<u64>>,
    by_anchor_state: HashMap<String, BTreeSet<u64>>,
    by_causal_parent: HashMap<Digest32, BTreeSet<u64>>,
    estimated_memory_bytes: usize,
    evicted_entries: u64,
}

impl BoundedEpisodeWindow {
    /// Cria uma janela limitada validando o envelope operacional configurado.
    pub fn new(config: BoundedEpisodeWindowConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            next_sequence: 1,
            entries_by_seq: BTreeMap::new(),
            seq_by_hash: HashMap::new(),
            by_goal: HashMap::new(),
            by_anchor_state: HashMap::new(),
            by_causal_parent: HashMap::new(),
            estimated_memory_bytes: 0,
            evicted_entries: 0,
        })
    }

    /// Cria uma janela limitada com os tetos padrão do envelope operacional.
    pub fn with_default_config() -> Self {
        Self::new(BoundedEpisodeWindowConfig::default())
            .expect("configuração padrão de BoundedEpisodeWindow é sempre válida")
    }

    /// Retorna a configuração ativa do envelope operacional da janela.
    pub fn config(&self) -> BoundedEpisodeWindowConfig {
        self.config
    }

    /// Retorna estatísticas atuais de ocupação, memória estimada e evicções da janela.
    pub fn stats(&self) -> EpisodeWindowStats {
        EpisodeWindowStats {
            len: self.entries_by_seq.len(),
            max_entries: self.config.max_entries,
            estimated_memory_bytes: self.estimated_memory_bytes,
            max_memory_bytes: self.config.max_memory_bytes,
            evicted_entries: self.evicted_entries,
            max_page_size: self.config.max_page_size,
        }
    }

    /// Quantidade atual de episódios retidos na janela.
    pub fn len(&self) -> usize {
        self.entries_by_seq.len()
    }

    /// Indica se a janela está vazia.
    pub fn is_empty(&self) -> bool {
        self.entries_by_seq.is_empty()
    }

    /// Consumo estimado atual de memória (em bytes) das entradas e índices da janela.
    pub fn estimated_memory_bytes(&self) -> usize {
        self.estimated_memory_bytes
    }

    /// Total acumulado de episódios evictados para preservar o envelope de memória/capacidade.
    pub fn evicted_entries(&self) -> u64 {
        self.evicted_entries
    }

    fn detach_entry(&mut self, entry: &WindowEntry) {
        self.seq_by_hash.remove(&entry.record_hash);
        if let Some(ref goal) = entry.metadata.goal {
            remove_from_posting_map(&mut self.by_goal, goal, entry.sequence);
        }
        if let Some(ref anchor_state) = entry.metadata.anchor_state {
            remove_from_posting_map(&mut self.by_anchor_state, anchor_state, entry.sequence);
        }
        for parent in &entry.causal_parents {
            remove_from_posting_map(&mut self.by_causal_parent, parent, entry.sequence);
        }
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(entry.estimated_bytes);
    }

    fn evict_oldest(&mut self) -> bool {
        let Some((_, oldest)) = self.entries_by_seq.pop_first() else {
            return false;
        };
        self.detach_entry(&oldest);
        self.evicted_entries = self.evicted_entries.saturating_add(1);
        true
    }

    /// Insere ou atualiza um episódio na janela respeitando `max_entries` e `max_memory_bytes`.
    pub fn insert(
        &mut self,
        record_hash: Digest32,
        metadata: EpisodicReceiptMetadata,
        causal_parents: Vec<Digest32>,
    ) -> Result<u64, String> {
        let entry_bytes = estimate_entry_bytes(&metadata, &causal_parents);
        if entry_bytes > self.config.max_memory_bytes {
            return Err(format!(
                "episódio excede o teto max_memory_bytes da BoundedEpisodeWindow ({} > {})",
                entry_bytes, self.config.max_memory_bytes
            ));
        }

        if let Some(prev_seq) = self.seq_by_hash.remove(&record_hash) {
            if let Some(prev_entry) = self.entries_by_seq.remove(&prev_seq) {
                self.detach_entry(&prev_entry);
            }
        }

        while self.entries_by_seq.len() >= self.config.max_entries
            || self.estimated_memory_bytes.saturating_add(entry_bytes)
                > self.config.max_memory_bytes
        {
            if !self.evict_oldest() {
                break;
            }
        }

        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| "estouro de sequência na BoundedEpisodeWindow".to_string())?;

        if let Some(ref goal) = metadata.goal {
            self.by_goal
                .entry(goal.clone())
                .or_default()
                .insert(sequence);
        }
        if let Some(ref anchor_state) = metadata.anchor_state {
            self.by_anchor_state
                .entry(anchor_state.clone())
                .or_default()
                .insert(sequence);
        }
        for &parent in &causal_parents {
            self.by_causal_parent
                .entry(parent)
                .or_default()
                .insert(sequence);
        }

        let entry = WindowEntry {
            sequence,
            record_hash,
            metadata,
            causal_parents,
            estimated_bytes: entry_bytes,
        };
        self.entries_by_seq.insert(sequence, entry);
        self.seq_by_hash.insert(record_hash, sequence);
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_add(entry_bytes);
        Ok(sequence)
    }

    /// Recupera os metadados episódicos associados a `record_hash`, se presentes na janela.
    pub fn get_metadata(&self, record_hash: Digest32) -> Option<EpisodicReceiptMetadata> {
        let seq = self.seq_by_hash.get(&record_hash)?;
        self.entries_by_seq.get(seq).map(|e| e.metadata.clone())
    }

    fn matches_filters(entry: &WindowEntry, query: &EpisodicReceiptQuery) -> bool {
        if let Some(ref want_goal) = query.goal {
            if entry.metadata.goal.as_deref() != Some(want_goal.as_str()) {
                return false;
            }
        }
        if let Some(ref want_anchor) = query.anchor_state {
            if entry.metadata.anchor_state.as_deref() != Some(want_anchor.as_str()) {
                return false;
            }
        }
        if let Some(want_parent) = query.causal_parent {
            if !entry.causal_parents.contains(&want_parent) {
                return false;
            }
        }
        true
    }

    /// Seleciona candidatos ordenados do mais recente para o mais antigo com suporte a cursor.
    ///
    /// Retorna `(candidatos, scanned_entries, has_more_candidates)`.
    pub fn select_candidates(
        &self,
        query: &EpisodicReceiptQuery,
        cursor: Option<EpisodePageCursor>,
        max_candidates: usize,
    ) -> (Vec<IndexedEpisodeCandidate>, usize, bool) {
        if max_candidates == 0 || self.entries_by_seq.is_empty() {
            return (Vec::new(), 0, false);
        }
        if let Some(EpisodePageCursor { before_sequence: 0 }) = cursor {
            return (Vec::new(), 0, false);
        }

        // Seleciona a menor lista invertida aplicável aos filtros para evitar varredura linear.
        let mut smallest_posting: Option<&BTreeSet<u64>> = None;
        if let Some(ref want_goal) = query.goal {
            let Some(posting) = self.by_goal.get(want_goal) else {
                return (Vec::new(), 0, false);
            };
            smallest_posting = Some(posting);
        }
        if let Some(ref want_anchor) = query.anchor_state {
            let Some(posting) = self.by_anchor_state.get(want_anchor) else {
                return (Vec::new(), 0, false);
            };
            if smallest_posting.is_none_or(|cur| posting.len() < cur.len()) {
                smallest_posting = Some(posting);
            }
        }
        if let Some(want_parent) = query.causal_parent {
            let Some(posting) = self.by_causal_parent.get(&want_parent) else {
                return (Vec::new(), 0, false);
            };
            if smallest_posting.is_none_or(|cur| posting.len() < cur.len()) {
                smallest_posting = Some(posting);
            }
        }

        let mut candidates = Vec::with_capacity(max_candidates.min(self.entries_by_seq.len()));
        let mut scanned_entries = 0usize;
        let mut has_more = false;

        let mut visit_seq = |seq: u64| -> bool {
            scanned_entries += 1;
            let Some(entry) = self.entries_by_seq.get(&seq) else {
                return true;
            };
            if !Self::matches_filters(entry, query) {
                return true;
            }
            if candidates.len() >= max_candidates {
                has_more = true;
                return false;
            }
            candidates.push(IndexedEpisodeCandidate {
                sequence: entry.sequence,
                record_hash: entry.record_hash,
                metadata: entry.metadata.clone(),
            });
            true
        };

        match (smallest_posting, cursor) {
            (Some(posting), Some(EpisodePageCursor { before_sequence })) => {
                for &seq in posting.range(..before_sequence).rev() {
                    if !visit_seq(seq) {
                        break;
                    }
                }
            }
            (Some(posting), None) => {
                for &seq in posting.iter().rev() {
                    if !visit_seq(seq) {
                        break;
                    }
                }
            }
            (None, Some(EpisodePageCursor { before_sequence })) => {
                for &seq in self
                    .entries_by_seq
                    .range(..before_sequence)
                    .rev()
                    .map(|(k, _)| k)
                {
                    if !visit_seq(seq) {
                        break;
                    }
                }
            }
            (None, None) => {
                for &seq in self.entries_by_seq.keys().rev() {
                    if !visit_seq(seq) {
                        break;
                    }
                }
            }
        }

        (candidates, scanned_entries, has_more)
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

fn is_eval_result_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "episodicevalresult"
            | "episodic_eval_result"
            | "episodic-eval-result"
            | "evalresult"
            | "eval_result"
            | "eval-result"
    )
}

/// Índice operacional externo de metadados episódicos sustentado por `BoundedEpisodeWindow`.
///
/// Mantém `EpisodicReceiptMetadata` fora do armazenamento evidencial (`WormGraph`),
/// garantindo que o `WormGraph` armazene apenas envelopes verificados, estado MMR
/// e referências de ancoragem on-chain verificadas, enquanto consultas episódicas operam
/// sobre índice paginado com teto explícito de entradas e memória.
pub struct EpisodicReceiptIndex {
    graph: Arc<WormGraph>,
    window: RwLock<BoundedEpisodeWindow>,
    prereg_manifests: RwLock<HashMap<Digest32, SignedPreregManifest>>,
}

impl EpisodicReceiptIndex {
    /// Cria um índice episódico com a configuração padrão de `BoundedEpisodeWindow`.
    pub fn new(graph: Arc<WormGraph>) -> Self {
        Self {
            graph,
            window: RwLock::new(BoundedEpisodeWindow::with_default_config()),
            prereg_manifests: RwLock::new(HashMap::new()),
        }
    }

    /// Cria um índice episódico com envelope explícito de capacidade, memória e paginação.
    pub fn with_window_config(
        graph: Arc<WormGraph>,
        config: BoundedEpisodeWindowConfig,
    ) -> Result<Self, String> {
        let window = BoundedEpisodeWindow::new(config)?;
        Ok(Self {
            graph,
            window: RwLock::new(window),
            prereg_manifests: RwLock::new(HashMap::new()),
        })
    }

    /// Retorna referência ao armazenamento evidencial subjacente.
    pub fn graph(&self) -> &Arc<WormGraph> {
        &self.graph
    }

    /// Retorna telemetria instantânea do envelope operacional da `BoundedEpisodeWindow`.
    pub async fn window_stats(&self) -> EpisodeWindowStats {
        self.window.read().await.stats()
    }

    async fn validate_eval_result_metadata(
        &self,
        evidence: &EvidenceEnvelope,
        metadata: &EpisodicReceiptMetadata,
    ) -> Result<(), String> {
        if evidence.kind != KIND_EVAL_RESULT {
            return Ok(());
        }
        let prereg_hash = metadata.prereg_manifest_hash.ok_or_else(|| {
            format!(
                "metadados de `{KIND_EVAL_RESULT}` exigem `prereg_manifest_hash` vinculado a um ancestral `{KIND_PREREG_MANIFEST}`"
            )
        })?;
        if prereg_hash == Digest32::ZERO {
            return Err(format!(
                "`prereg_manifest_hash` de `{KIND_EVAL_RESULT}` não pode ser nulo"
            ));
        }
        if !self
            .graph
            .has_prereg_manifest_ancestor(&evidence.causal_parents, prereg_hash)
            .await
        {
            return Err(format!(
                "`prereg_manifest_hash` ({}) não corresponde a um ancestral `{KIND_PREREG_MANIFEST}` admitido no WormGraph para `{KIND_EVAL_RESULT}`",
                prereg_hash.to_hex()
            ));
        }
        Ok(())
    }

    /// Admite no `WormGraph` um nó de pré-registro assinado (Ed25519) e registra seu manifesto
    /// verificado para validação posterior de `EpisodicEvalRecord`.
    pub async fn append_signed_prereg_manifest(
        &self,
        manifest: SignedPreregManifest,
        causal_parents: Vec<Digest32>,
    ) -> Result<Digest32, EpisodicPreregError> {
        let envelope = manifest.to_envelope(causal_parents);
        manifest.verify_signature(envelope.record_hash)?;
        let record_hash = self
            .graph
            .append_verified(envelope)
            .await
            .map_err(EpisodicPreregError::StorageError)?;
        self.prereg_manifests
            .write()
            .await
            .insert(record_hash, manifest);
        Ok(record_hash)
    }

    /// Recupera o manifesto de pré-registro assinado associado a `record_hash`, se registrado.
    pub async fn get_signed_prereg_manifest(
        &self,
        record_hash: Digest32,
    ) -> Option<SignedPreregManifest> {
        self.prereg_manifests
            .read()
            .await
            .get(&record_hash)
            .cloned()
    }

    /// Valida a cadeia ancestral de pré-registro assinado com `timestamp < eval_timestamp`,
    /// admite o `EpisodicEvalRecord` no `WormGraph` e indexa seus metadados na janela limitada.
    pub async fn append_eval_result(
        &self,
        record: EpisodicEvalRecord,
    ) -> Result<Digest32, EpisodicPreregError> {
        let prereg_hash = record.prereg_manifest_hash;
        if prereg_hash == Digest32::ZERO {
            return Err(EpisodicPreregError::MissingPreregManifestHash);
        }

        let parent_env = self
            .graph
            .get(prereg_hash)
            .await
            .map_err(EpisodicPreregError::StorageError)?
            .ok_or(EpisodicPreregError::PreregParentNotFound {
                prereg_manifest_hash: prereg_hash,
            })?;

        if parent_env.kind != PREREG_MANIFEST_KIND {
            return Err(EpisodicPreregError::ParentNotSignedPrereg {
                prereg_manifest_hash: prereg_hash,
                actual_kind: parent_env.kind,
            });
        }

        let prereg_manifest = self
            .prereg_manifests
            .read()
            .await
            .get(&prereg_hash)
            .cloned()
            .ok_or_else(|| EpisodicPreregError::ParentNotSignedPrereg {
                prereg_manifest_hash: prereg_hash,
                actual_kind: format!("{} (sem assinatura verificada)", parent_env.kind),
            })?;

        prereg_manifest.verify_signature(prereg_hash)?;
        if parent_env.payload_digest != prereg_manifest.payload_digest() {
            return Err(EpisodicPreregError::InvalidPreregSignature {
                prereg_manifest_hash: prereg_hash,
                reason: "payload_digest do envelope no WormGraph diverge do manifesto assinado"
                    .into(),
            });
        }

        if prereg_manifest.timestamp >= record.eval_timestamp {
            return Err(EpisodicPreregError::NonPriorPreregTimestamp {
                prereg_manifest_hash: prereg_hash,
                prereg_timestamp: prereg_manifest.timestamp,
                eval_timestamp: record.eval_timestamp,
            });
        }

        let envelope = record.to_envelope();
        let causal_parents = envelope.causal_parents.clone();
        let record_hash = self
            .graph
            .append_verified(envelope)
            .await
            .map_err(EpisodicPreregError::StorageError)?;
        let mut metadata = record.metadata;
        if metadata.prereg_manifest_hash.is_none() {
            metadata.prereg_manifest_hash = Some(prereg_hash);
        }
        self.window
            .write()
            .await
            .insert(record_hash, metadata, causal_parents)
            .map_err(EpisodicPreregError::StorageError)?;
        Ok(record_hash)
    }

    /// Associa metadados episódicos operacionais a um `record_hash` já admitido no `WormGraph`.
    ///
    /// Rejeita em modo fail-closed envelopes de resultado de avaliação, que exigem
    /// `append_eval_result` com `EpisodicEvalRecord` e ancestral de pré-registro válido.
    pub async fn index_metadata(
        &self,
        record_hash: Digest32,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<(), String> {
        let Some(env) = self.graph.get(record_hash).await? else {
            return Err("cannot index metadata for unknown record_hash".into());
        };
        if env.kind == KIND_EVAL_RESULT {
            self.validate_eval_result_metadata(&env, &metadata).await?;
        } else if is_eval_result_kind(&env.kind) {
            return Err(
                EpisodicPreregError::EvalResultRequiresPreregRecord { kind: env.kind }.to_string(),
            );
        }
        self.window
            .write()
            .await
            .insert(record_hash, metadata, env.causal_parents)?;
        Ok(())
    }

    /// Admite um envelope no `WormGraph` e indexa seus metadados episódicos na janela limitada.
    ///
    /// Para envelopes `KIND_EVAL_RESULT`, exige fail-closed que `metadata.prereg_manifest_hash`
    /// esteja preenchido e corresponda a um nó ancestral `KIND_PREREG_MANIFEST` já admitido.
    /// Para os demais envelopes de resultado de avaliação (`EVAL_RESULT_KIND`), exige
    /// `append_eval_result` com `EpisodicEvalRecord` e `prereg_manifest_hash` ancestral válido.
    pub async fn append_and_index(
        &self,
        evidence: EvidenceEnvelope,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<Digest32, String> {
        if evidence.kind == KIND_EVAL_RESULT {
            self.validate_eval_result_metadata(&evidence, &metadata)
                .await?;
        } else if is_eval_result_kind(&evidence.kind) {
            return Err(EpisodicPreregError::EvalResultRequiresPreregRecord {
                kind: evidence.kind,
            }
            .to_string());
        }
        let causal_parents = evidence.causal_parents.clone();
        let id = self.graph.append_verified(evidence).await?;
        self.window
            .write()
            .await
            .insert(id, metadata, causal_parents)?;
        Ok(id)
    }

    /// Admite um manifesto de pré-registro (`KIND_PREREG_MANIFEST`) tipado e indexa seus metadados.
    pub async fn append_prereg_manifest(
        &self,
        manifest: PreregManifestReceipt,
        metadata: EpisodicReceiptMetadata,
    ) -> Result<Digest32, String> {
        self.append_and_index(manifest.into_envelope(), metadata)
            .await
    }

    /// Admite um resultado de avaliação (`KIND_EVAL_RESULT`) tipado com `prereg_manifest_hash`
    /// obrigatório e indexa seus metadados episódicos.
    pub async fn append_eval_result_receipt(
        &self,
        eval: EvalResultReceipt,
        mut metadata: EpisodicReceiptMetadata,
    ) -> Result<Digest32, String> {
        if let Some(existing_hash) = metadata.prereg_manifest_hash {
            if existing_hash != eval.prereg_manifest_hash {
                return Err(format!(
                    "`metadata.prereg_manifest_hash` ({}) diverge de `EvalResultReceipt::prereg_manifest_hash` ({})",
                    existing_hash.to_hex(),
                    eval.prereg_manifest_hash.to_hex()
                ));
            }
        }
        metadata.prereg_manifest_hash = Some(eval.prereg_manifest_hash);
        self.append_and_index(eval.into_envelope(), metadata).await
    }

    /// Retorna os metadados episódicos associados a `record_hash`, se ainda estiverem na janela.
    pub async fn get_metadata(&self, record_hash: Digest32) -> Option<EpisodicReceiptMetadata> {
        self.window.read().await.get_metadata(record_hash)
    }
}

#[async_trait]
impl PaginatedEpisodicReceiptReader for EpisodicReceiptIndex {
    async fn query_receipts_page(
        &self,
        query: &EpisodicReceiptQuery,
        cursor: Option<EpisodePageCursor>,
    ) -> Result<EpisodeWindowPage, String> {
        let stats_snapshot = self.window.read().await.stats();
        let effective_page_size = query.limit.min(stats_snapshot.max_page_size);
        if effective_page_size == 0 {
            return Ok(EpisodeWindowPage {
                items: Vec::new(),
                next_cursor: None,
                page_size: 0,
                scanned_entries: 0,
                stats: stats_snapshot,
            });
        }

        let mut matched: Vec<(IndexedEpisodeCandidate, Option<OnChainAnchorRef>)> =
            Vec::with_capacity(effective_page_size);
        let mut total_scanned = 0usize;
        let mut batch_cursor = cursor;
        let mut next_cursor = None;
        let batch_size = effective_page_size.max(16);

        loop {
            let (candidates, scanned, has_more) = {
                let window = self.window.read().await;
                window.select_candidates(query, batch_cursor, batch_size)
            };
            total_scanned = total_scanned.saturating_add(scanned);

            if candidates.is_empty() {
                next_cursor = None;
                break;
            }

            let mut last_seq_in_batch = None;
            let mut reached_page_limit = false;
            for (idx, candidate) in candidates.iter().enumerate() {
                last_seq_in_batch = Some(candidate.sequence);
                let anchor = self.graph.onchain_anchor(candidate.record_hash).await;
                if query.require_onchain_finality && anchor.is_none() {
                    continue;
                }
                matched.push((candidate.clone(), anchor));
                if matched.len() >= effective_page_size {
                    let remaining_in_batch = idx + 1 < candidates.len();
                    if remaining_in_batch || has_more {
                        next_cursor = Some(EpisodePageCursor {
                            before_sequence: candidate.sequence,
                        });
                    }
                    reached_page_limit = true;
                    break;
                }
            }

            if reached_page_limit || !has_more {
                break;
            }
            match last_seq_in_batch {
                Some(seq) if seq > 1 => {
                    batch_cursor = Some(EpisodePageCursor {
                        before_sequence: seq,
                    });
                }
                _ => break,
            }
        }

        let hashes: Vec<Digest32> = matched.iter().map(|(c, _)| c.record_hash).collect();
        let envelopes = self.graph.get_batch(&hashes).await?;

        let mut items = Vec::with_capacity(matched.len());
        for (candidate, anchor) in matched {
            let Some(env) = envelopes.get(&candidate.record_hash) else {
                continue;
            };
            let finalized_onchain = anchor.is_some();
            items.push(AnchoredReceiptRecord {
                record_hash: env.record_hash.to_hex(),
                kind: env.kind.clone(),
                goal: candidate.metadata.goal,
                anchor_state: candidate.metadata.anchor_state,
                action: candidate.metadata.action,
                outcome: candidate.metadata.outcome,
                prereg_manifest_hash: candidate.metadata.prereg_manifest_hash.map(|d| d.to_hex()),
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

        let final_stats = self.window.read().await.stats();
        Ok(EpisodeWindowPage {
            items,
            next_cursor,
            page_size: effective_page_size,
            scanned_entries: total_scanned,
            stats: final_stats,
        })
    }
}

#[async_trait]
impl EpisodicReceiptReader for EpisodicReceiptIndex {
    async fn query_receipts(
        &self,
        query: &EpisodicReceiptQuery,
    ) -> Result<Vec<AnchoredReceiptRecord>, String> {
        self.query_receipts_page(query, None)
            .await
            .map(|page| page.items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_config_rejects_zero_limits_fail_closed() {
        assert!(BoundedEpisodeWindowConfig::new(0, 1024, 16).is_err());
        assert!(BoundedEpisodeWindowConfig::new(16, 0, 16).is_err());
        assert!(BoundedEpisodeWindowConfig::new(16, 1024, 0).is_err());
        assert!(BoundedEpisodeWindowConfig::new(16, 1024, 8).is_ok());
    }

    #[test]
    fn window_rejects_single_entry_exceeding_memory_cap_and_evicts_fifo() {
        let cfg = BoundedEpisodeWindowConfig::new(4, 1024, 2).unwrap();
        let mut window = BoundedEpisodeWindow::new(cfg).unwrap();

        let oversized = EpisodicReceiptMetadata {
            goal: Some("G".repeat(2048)),
            anchor_state: None,
            action: None,
            outcome: None,
            prereg_manifest_hash: None,
        };
        assert!(window
            .insert(Digest32([0xAA; 32]), oversized, vec![])
            .is_err());
        assert!(window.is_empty());

        for idx in 1..=6u8 {
            let meta = EpisodicReceiptMetadata {
                goal: Some(format!("GOAL_{idx}")),
                anchor_state: Some("NOMINAL".into()),
                action: None,
                outcome: None,
                prereg_manifest_hash: None,
            };
            window.insert(Digest32([idx; 32]), meta, vec![]).unwrap();
            assert!(window.len() <= cfg.max_entries);
            assert!(window.estimated_memory_bytes() <= cfg.max_memory_bytes);
        }

        assert!(window.evicted_entries() >= 2);
        assert!(window.get_metadata(Digest32([1; 32])).is_none());
        assert!(window.get_metadata(Digest32([6; 32])).is_some());
    }

    #[test]
    fn window_reindexing_same_hash_updates_without_duplication() {
        let cfg = BoundedEpisodeWindowConfig::new(8, 16 * 1024, 4).unwrap();
        let mut window = BoundedEpisodeWindow::new(cfg).unwrap();
        let hash = Digest32([0x42; 32]);

        window
            .insert(
                hash,
                EpisodicReceiptMetadata {
                    goal: Some("OLD_GOAL".into()),
                    ..Default::default()
                },
                vec![],
            )
            .unwrap();
        window
            .insert(
                hash,
                EpisodicReceiptMetadata {
                    goal: Some("NEW_GOAL".into()),
                    ..Default::default()
                },
                vec![],
            )
            .unwrap();

        assert_eq!(window.len(), 1);
        assert_eq!(window.evicted_entries(), 0);
        assert_eq!(
            window.get_metadata(hash).and_then(|m| m.goal),
            Some("NEW_GOAL".into())
        );

        let old_query = EpisodicReceiptQuery {
            goal: Some("OLD_GOAL".into()),
            require_onchain_finality: false,
            ..Default::default()
        };
        let (old_candidates, _, _) = window.select_candidates(&old_query, None, 4);
        assert!(old_candidates.is_empty());
    }
}
