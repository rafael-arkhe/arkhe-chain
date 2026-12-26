use arkhe_core::{evidence::EvidenceReader, Digest32};
use arkhe_verify_core::mmr::{
    profile::{AKG_MMR_V2_PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_ID},
    verify_inclusion_proof_bytes_checked, InclusionProof, Mmr,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Episode {
    pub episode_hash: Digest32,
    pub content_digest: Digest32,
    pub trajectory_root: Digest32,
    pub evidence_ref: Digest32,
}

impl Episode {
    pub fn compute_hash(
        content_digest: Digest32,
        trajectory_root: Digest32,
        evidence_ref: Digest32,
    ) -> Digest32 {
        let mut payload = Vec::with_capacity(96);
        payload.extend_from_slice(&content_digest.0);
        payload.extend_from_slice(&trajectory_root.0);
        payload.extend_from_slice(&evidence_ref.0);
        Digest32::blake3(b"AKG:EPISODE:v0-REF\0", &payload)
    }
}

/// Pacote de prova de inclusão `AKG-MMR-v2` verificável offline para um `Episode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeProofBundle {
    pub profile_id: String,
    pub profile_digest_hex: String,
    pub episode: Episode,
    pub leaf_count: usize,
    pub leaf_index: usize,
    pub mmr_root: [u8; 32],
    pub proof: InclusionProof,
}

#[derive(Default)]
struct MemoryState {
    episodes: HashMap<Digest32, Episode>,
    ordered_hashes: Vec<Digest32>,
}

pub struct EpisodicMemory<R: EvidenceReader> {
    reader: Arc<R>,
    state: RwLock<MemoryState>,
}

impl<R: EvidenceReader> EpisodicMemory<R> {
    pub fn new(reader: Arc<R>) -> Self {
        Self {
            reader,
            state: RwLock::new(MemoryState::default()),
        }
    }

    pub async fn append_verified(
        &self,
        content_digest: Digest32,
        trajectory_root: Digest32,
        evidence_ref: Digest32,
    ) -> Result<Episode, String> {
        if evidence_ref == Digest32::ZERO {
            return Err("zero evidence_ref is not admissible".into());
        }
        if self.reader.get(evidence_ref).await?.is_none() {
            return Err("evidence_ref is not readable/verified".into());
        }
        let episode_hash = Episode::compute_hash(content_digest, trajectory_root, evidence_ref);
        let episode = Episode {
            episode_hash,
            content_digest,
            trajectory_root,
            evidence_ref,
        };
        let mut guard = self.state.write().await;
        if let Some(existing) = guard.episodes.get(&episode_hash) {
            return Ok(existing.clone());
        }
        guard.ordered_hashes.push(episode_hash);
        guard.episodes.insert(episode_hash, episode.clone());
        Ok(episode)
    }

    pub async fn retrieve(&self, id: Digest32) -> Option<Episode> {
        self.state.read().await.episodes.get(&id).cloned()
    }

    /// Produz um pacote de prova de inclusão `AKG-MMR-v2` sobre o log somente-anexação de episódios.
    pub async fn prove_episode(&self, id: Digest32) -> Result<EpisodeProofBundle, String> {
        let guard = self.state.read().await;
        let episode = guard
            .episodes
            .get(&id)
            .cloned()
            .ok_or_else(|| "episode not found".to_string())?;
        let leaf_index = guard
            .ordered_hashes
            .iter()
            .position(|h| *h == id)
            .ok_or_else(|| "episode missing from ordered log".to_string())?;
        let leaves: Vec<Vec<u8>> = guard.ordered_hashes.iter().map(|h| h.0.to_vec()).collect();
        let mmr = Mmr::from_raw_leaves(&leaves);
        let mmr_root = mmr.root();
        let proof = mmr.generate_proof(leaf_index).map_err(|e| e.to_string())?;
        Ok(EpisodeProofBundle {
            profile_id: AKG_MMR_V2_PROFILE_ID.into(),
            profile_digest_hex: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
            episode,
            leaf_count: leaves.len(),
            leaf_index,
            mmr_root,
            proof,
        })
    }
}

/// Verificação offline de um `EpisodeProofBundle` contra uma raiz confiável fornecida pelo chamador.
pub fn verify_episode_bundle(
    bundle: &EpisodeProofBundle,
    trusted_root: &[u8; 32],
) -> Result<(), String> {
    if trusted_root == &[0u8; 32] {
        return Err("unauthenticated zero MMR root".into());
    }
    if bundle.profile_id != AKG_MMR_V2_PROFILE_ID
        || bundle.profile_digest_hex != AKG_MMR_V2_PROFILE_DIGEST_HEX
    {
        return Err("unsupported MMR profile".into());
    }
    if bundle.episode.evidence_ref == Digest32::ZERO {
        return Err("zero evidence_ref".into());
    }
    let expected_hash = Episode::compute_hash(
        bundle.episode.content_digest,
        bundle.episode.trajectory_root,
        bundle.episode.evidence_ref,
    );
    if expected_hash != bundle.episode.episode_hash {
        return Err("episode_hash does not match content, trajectory, and evidence_ref".into());
    }
    if &bundle.mmr_root != trusted_root {
        return Err("bundle root does not match caller-pinned root".into());
    }
    if bundle.proof.total_leaves != bundle.leaf_count as u64
        || bundle.proof.leaf_index != bundle.leaf_index as u64
    {
        return Err("episode MMR inclusion proof metadata mismatch".into());
    }
    verify_inclusion_proof_bytes_checked(
        &bundle.episode.episode_hash.0,
        &bundle.proof,
        trusted_root,
    )
    .map_err(|e| format!("episode MMR inclusion proof failed: {e}"))?;
    Ok(())
}

// ============================================================================
// Contrato Canônico M1 BeliefState (`arkhe.belief-state.v1`)
// ============================================================================

/// Versão canônica do schema cross-language `arkhe.belief-state.v1`.
pub const BELIEF_STATE_SCHEMA_VERSION: &str = "arkhe.belief-state.v1";

/// Limite máximo fail-closed de incerteza em basis points (`0..=10_000`).
pub const BELIEF_UNCERTAINTY_MAX_BPS: u16 = 10_000;

/// Variantes epistêmicas fechadas do `BeliefState` (`M1`), alinhadas a `AacaEpistemicState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BeliefKind {
    Observation,
    Hypothesis,
    Inference,
    VerifiedFact,
    Unknown,
}

impl BeliefKind {
    /// Rótulo canônico alinhado a `AacaEpistemicState` sem redefinir enum paralelo divergente.
    pub fn aaca_epistemic_state_name(self) -> &'static str {
        match self {
            Self::Observation => "EMPIRICALLY_MEASURED",
            Self::Hypothesis => "HYPOTHESIS",
            Self::Inference => "EMPIRICALLY_TESTED",
            Self::VerifiedFact => "FORMALLY_VERIFIED",
            Self::Unknown => "UNVERIFIED",
        }
    }

    /// Indica se esta variante pode atuar como premissa de fato verificado em `M2`.
    pub fn can_be_verified_fact_premise(self) -> bool {
        matches!(self, Self::VerifiedFact)
    }
}

/// Erros determinísticos fail-closed do contrato `arkhe.belief-state.v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeliefStateError {
    EmptyField(&'static str),
    InvalidUncertaintyBps { field: &'static str, value: u16 },
    UnprovenancedVerifiedFact(String),
    InvalidProvenanceRef(String),
    DuplicateBeliefId(String),
    UnknownBeliefId(String),
    AlreadyTombstoned(String),
    SilentOverwriteForbidden(String),
    RetractionFailed(String),
    SnapshotIntegrityError(String),
}

impl std::fmt::Display for BeliefStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyField(field) => write!(f, "campo obrigatório '{field}' não pode ser vazio"),
            Self::InvalidUncertaintyBps { field, value } => write!(
                f,
                "campo '{field}' fora do intervalo fail-closed 0..={BELIEF_UNCERTAINTY_MAX_BPS}: {value}"
            ),
            Self::UnprovenancedVerifiedFact(id) => write!(
                f,
                "crença VERIFIED_FACT '{id}' exige provenance_refs não vazio vinculado a evidência"
            ),
            Self::InvalidProvenanceRef(reference) => {
                write!(f, "provenance_ref inválido ou zerado: '{reference}'")
            }
            Self::DuplicateBeliefId(id) => {
                write!(f, "belief_id '{id}' já existe; mutação append-only proíbe sobrescrita")
            }
            Self::UnknownBeliefId(id) => write!(f, "belief_id '{id}' inexistente no BeliefState"),
            Self::AlreadyTombstoned(id) => {
                write!(f, "belief_id '{id}' já possui tombstone_ref ativo")
            }
            Self::SilentOverwriteForbidden(id) => write!(
                f,
                "sobrescrita silenciosa proibida para belief_id '{id}'; use supersessão ou conflito"
            ),
            Self::RetractionFailed(reason) => {
                write!(f, "falha ao anexar RetractionEvent no MmrWormGraph: {reason}")
            }
            Self::SnapshotIntegrityError(reason) => {
                write!(f, "violação de integridade do BeliefStateSnapshot: {reason}")
            }
        }
    }
}

impl std::error::Error for BeliefStateError {}

/// Registro explícito de conflito entre duas crenças sem sobrescrita silenciosa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeliefConflictRecord {
    pub conflict_id: String,
    pub belief_id: String,
    pub conflicting_belief_id: String,
    pub reason: String,
    pub revision_epoch: u64,
}

/// Registro imutável de crença no contrato `arkhe.belief-state.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeliefRecord {
    pub belief_id: String,
    pub kind: BeliefKind,
    pub content_digest: String,
    pub provenance_refs: Vec<String>,
    pub epistemic_uncertainty_bps: u16,
    pub aleatoric_uncertainty_bps: u16,
    pub supersedes_belief_id: Option<String>,
    pub tombstone_ref: Option<String>,
    pub revision_epoch: u64,
}

/// Snapshot somente leitura de `M1` (`BeliefState`) consultado por `M2` antes do planejamento (`INT-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeliefStateSnapshot {
    pub schema_version: String,
    pub revision_epoch: u64,
    pub records: Vec<BeliefRecord>,
    pub conflicts: Vec<BeliefConflictRecord>,
    pub mmr_root: Option<String>,
    pub snapshot_digest: String,
}

/// Contrato canônico append-only para armazenamento e consulta de `BeliefState` (`M1`).
pub trait BeliefStateStore {
    fn assert_belief(&mut self, record: BeliefRecord) -> Result<BeliefRecord, BeliefStateError>;

    fn record_conflict(
        &mut self,
        belief_id: &str,
        conflicting_belief_id: &str,
        reason: impl Into<String>,
    ) -> Result<BeliefConflictRecord, BeliefStateError>;

    fn retract_belief(
        &mut self,
        belief_id: &str,
        tombstone_ref: impl Into<String>,
    ) -> Result<BeliefRecord, BeliefStateError>;

    fn get_belief(&self, belief_id: &str) -> Option<&BeliefRecord>;

    fn snapshot(&self) -> BeliefStateSnapshot;
}
