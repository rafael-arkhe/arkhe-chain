use arkhe_core::{evidence::EvidenceReader, Digest32, WorkloadIdentity};
use arkhe_verify_core::mmr::{
    profile::{AKG_MMR_V2_PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_ID},
    verify_inclusion_proof_bytes_checked, InclusionProof, Mmr,
};
use arkhe_wormgraph::akg_mmr::{MmrWormGraph, RetractionEvent};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use tokio::sync::RwLock;

pub use arkhe_core::belief_state::*;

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
// Armazenamento Append-Only M1 BeliefState (`arkhe.belief-state.v1`)
// ============================================================================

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

fn is_empty_or_zero_hex_ref(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let hex_body = lower.strip_prefix("0x").unwrap_or(&lower);
    !hex_body.is_empty() && hex_body.chars().all(|c| c == '0')
}

/// Implementação append-only em memória de `BeliefStateStore` (`M1`) integrada ao `MmrWormGraph`.
#[derive(Debug, Default, Clone)]
pub struct MemoryBeliefStateStore {
    records: BTreeMap<String, BeliefRecord>,
    history: Vec<BeliefRecord>,
    conflicts: Vec<BeliefConflictRecord>,
    revision_epoch: u64,
    mmr_root: Option<String>,
}

impl MemoryBeliefStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Retorna o histórico completo append-only de todas as revisões registradas.
    pub fn history(&self) -> &[BeliefRecord] {
        &self.history
    }

    /// Retorna todos os conflitos registrados sem sobrescrita silenciosa.
    pub fn conflicts(&self) -> &[BeliefConflictRecord] {
        &self.conflicts
    }

    /// Atualiza a raiz MMR associada ao store (ex.: após anexação em `MmrWormGraph`).
    pub fn set_mmr_root(&mut self, mmr_root: [u8; 32]) {
        self.mmr_root = Some(hex::encode(mmr_root));
    }

    /// Anexa um `RetractionEvent` no `MmrWormGraph` e grava o `tombstone_ref` append-only na crença,
    /// preservando integralmente as folhas históricas e consistência do MMR.
    pub fn retract_belief_with_wormgraph(
        &mut self,
        belief_id: &str,
        wormgraph: &mut MmrWormGraph,
        workload_identity: WorkloadIdentity,
        target_record_hash: [u8; 32],
        reason: impl Into<String>,
        timestamp: u64,
    ) -> Result<(BeliefRecord, RetractionEvent), BeliefStateError> {
        let existing = self
            .records
            .get(belief_id)
            .ok_or_else(|| BeliefStateError::UnknownBeliefId(belief_id.to_string()))?;
        if existing.is_tombstoned() {
            return Err(BeliefStateError::AlreadyTombstoned(belief_id.to_string()));
        }

        let event = wormgraph
            .append_retraction(workload_identity, target_record_hash, reason, timestamp)
            .map_err(|e| BeliefStateError::RetractionFailed(e.to_string()))?;
        self.mmr_root = Some(hex::encode(wormgraph.root()));
        let retracted = self.retract_belief(belief_id, hex::encode(event.record_hash))?;
        Ok((retracted, event))
    }
}

impl BeliefStateStore for MemoryBeliefStateStore {
    fn assert_belief(
        &mut self,
        mut record: BeliefRecord,
    ) -> Result<BeliefRecord, BeliefStateError> {
        record.validate()?;
        if self.records.contains_key(&record.belief_id) {
            return Err(BeliefStateError::SilentOverwriteForbidden(record.belief_id));
        }
        if let Some(ref supersedes) = record.supersedes_belief_id {
            if !self.records.contains_key(supersedes) {
                return Err(BeliefStateError::UnknownBeliefId(supersedes.clone()));
            }
        }
        self.revision_epoch += 1;
        record.revision_epoch = self.revision_epoch;
        self.history.push(record.clone());
        self.records
            .insert(record.belief_id.clone(), record.clone());
        Ok(record)
    }

    fn record_conflict(
        &mut self,
        belief_id: &str,
        conflicting_belief_id: &str,
        reason: impl Into<String>,
    ) -> Result<BeliefConflictRecord, BeliefStateError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(BeliefStateError::EmptyField("reason"));
        }
        if !self.records.contains_key(belief_id) {
            return Err(BeliefStateError::UnknownBeliefId(belief_id.to_string()));
        }
        if !self.records.contains_key(conflicting_belief_id) {
            return Err(BeliefStateError::UnknownBeliefId(
                conflicting_belief_id.to_string(),
            ));
        }
        self.revision_epoch += 1;
        let conflict = BeliefConflictRecord {
            conflict_id: format!("conflict-{:06}", self.conflicts.len() + 1),
            belief_id: belief_id.to_string(),
            conflicting_belief_id: conflicting_belief_id.to_string(),
            reason: reason.trim().to_string(),
            revision_epoch: self.revision_epoch,
        };
        self.conflicts.push(conflict.clone());
        Ok(conflict)
    }

    fn retract_belief(
        &mut self,
        belief_id: &str,
        tombstone_ref: impl Into<String>,
    ) -> Result<BeliefRecord, BeliefStateError> {
        let tombstone_ref = tombstone_ref.into();
        if is_empty_or_zero_hex_ref(&tombstone_ref) {
            return Err(BeliefStateError::EmptyField("tombstone_ref"));
        }
        let existing = self
            .records
            .get(belief_id)
            .ok_or_else(|| BeliefStateError::UnknownBeliefId(belief_id.to_string()))?;
        if existing.is_tombstoned() {
            return Err(BeliefStateError::AlreadyTombstoned(belief_id.to_string()));
        }
        self.revision_epoch += 1;
        let mut retracted = existing.clone();
        retracted.tombstone_ref = Some(tombstone_ref.trim().to_string());
        retracted.revision_epoch = self.revision_epoch;
        retracted.validate()?;
        self.history.push(retracted.clone());
        self.records
            .insert(retracted.belief_id.clone(), retracted.clone());
        Ok(retracted)
    }

    fn get_belief(&self, belief_id: &str) -> Option<&BeliefRecord> {
        self.records.get(belief_id)
    }

    fn snapshot(&self) -> BeliefStateSnapshot {
        let records: Vec<BeliefRecord> = self.records.values().cloned().collect();
        let mut snap = BeliefStateSnapshot {
            schema_version: BELIEF_STATE_SCHEMA_VERSION.to_string(),
            revision_epoch: self.revision_epoch,
            records,
            conflicts: self.conflicts.clone(),
            mmr_root: self.mmr_root.clone(),
            snapshot_digest: String::new(),
        };
        snap.snapshot_digest = snap
            .compute_snapshot_digest()
            .expect("BeliefStateSnapshot canonical serialization is infallible");
        snap
    }
}
