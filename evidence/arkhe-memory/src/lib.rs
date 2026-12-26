use arkhe_core::{evidence::EvidenceReader, Digest32, WorkloadIdentity};
use arkhe_verify_core::{
    hash::sha256 as verify_core_sha256,
    mmr::{
        profile::{AKG_MMR_V2_PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_ID},
        verify_inclusion_proof_bytes_checked, InclusionProof, Mmr,
    },
};
use arkhe_wormgraph::akg_mmr::{MmrWormGraph, RetractionEvent};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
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

fn is_empty_or_zero_hex_ref(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let hex_body = lower.strip_prefix("0x").unwrap_or(&lower);
    !hex_body.is_empty() && hex_body.chars().all(|c| c == '0')
}

fn canonicalize_json_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

impl BeliefRecord {
    /// Valida todos os campos obrigatórios fail-closed do registro `arkhe.belief-state.v1`.
    pub fn validate(&self) -> Result<(), BeliefStateError> {
        if self.belief_id.trim().is_empty() {
            return Err(BeliefStateError::EmptyField("belief_id"));
        }
        if is_empty_or_zero_hex_ref(&self.content_digest) {
            return Err(BeliefStateError::EmptyField("content_digest"));
        }
        if self.epistemic_uncertainty_bps > BELIEF_UNCERTAINTY_MAX_BPS {
            return Err(BeliefStateError::InvalidUncertaintyBps {
                field: "epistemic_uncertainty_bps",
                value: self.epistemic_uncertainty_bps,
            });
        }
        if self.aleatoric_uncertainty_bps > BELIEF_UNCERTAINTY_MAX_BPS {
            return Err(BeliefStateError::InvalidUncertaintyBps {
                field: "aleatoric_uncertainty_bps",
                value: self.aleatoric_uncertainty_bps,
            });
        }
        for provenance in &self.provenance_refs {
            if is_empty_or_zero_hex_ref(provenance) {
                return Err(BeliefStateError::InvalidProvenanceRef(provenance.clone()));
            }
        }
        if self.kind == BeliefKind::VerifiedFact && self.provenance_refs.is_empty() {
            return Err(BeliefStateError::UnprovenancedVerifiedFact(
                self.belief_id.clone(),
            ));
        }
        if let Some(ref supersedes) = self.supersedes_belief_id {
            if supersedes.trim().is_empty() {
                return Err(BeliefStateError::EmptyField("supersedes_belief_id"));
            }
        }
        if let Some(ref tombstone) = self.tombstone_ref {
            if is_empty_or_zero_hex_ref(tombstone) {
                return Err(BeliefStateError::EmptyField("tombstone_ref"));
            }
        }
        Ok(())
    }

    /// Indica se esta crença foi retratada via tombstone append-only.
    pub fn is_tombstoned(&self) -> bool {
        self.tombstone_ref.is_some()
    }

    /// Indica se esta crença pode ser promovida como premissa de fato verificado em `M2`.
    pub fn is_admissible_verified_fact_premise(&self) -> bool {
        !self.is_tombstoned()
            && self.kind.can_be_verified_fact_premise()
            && !self.provenance_refs.is_empty()
    }
}

#[derive(Serialize)]
struct BeliefStateSnapshotPayload<'a> {
    schema_version: &'a str,
    revision_epoch: u64,
    records: &'a [BeliefRecord],
    conflicts: &'a [BeliefConflictRecord],
    mmr_root: &'a Option<String>,
}

impl BeliefStateSnapshot {
    /// Serializa o payload canônico (chaves ordenadas) sem `snapshot_digest`.
    pub fn canonical_payload_json(&self) -> Result<String, BeliefStateError> {
        let payload = BeliefStateSnapshotPayload {
            schema_version: &self.schema_version,
            revision_epoch: self.revision_epoch,
            records: &self.records,
            conflicts: &self.conflicts,
            mmr_root: &self.mmr_root,
        };
        let value = serde_json::to_value(payload)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))?;
        let canonical = canonicalize_json_value(value);
        serde_json::to_string(&canonical)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))
    }

    /// Calcula o digest SHA-256 canônico via `arkhe-verify-core::hash::sha256`.
    pub fn compute_snapshot_digest(&self) -> Result<String, BeliefStateError> {
        let payload_json = self.canonical_payload_json()?;
        Ok(hex::encode(verify_core_sha256(payload_json.as_bytes())))
    }

    /// Serializa o snapshot completo em JSON canônico `arkhe.belief-state.v1`.
    pub fn to_canonical_json(&self) -> Result<String, BeliefStateError> {
        let value = serde_json::to_value(self)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))?;
        let canonical = canonicalize_json_value(value);
        serde_json::to_string(&canonical)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))
    }

    /// Valida schema, invariantes de cada registro e integridade SHA-256 via `arkhe-verify-core`.
    pub fn verify_canonical_integrity(&self) -> Result<(), BeliefStateError> {
        if self.schema_version != BELIEF_STATE_SCHEMA_VERSION {
            return Err(BeliefStateError::SnapshotIntegrityError(format!(
                "schema_version divergente: esperado '{BELIEF_STATE_SCHEMA_VERSION}', recebido '{}'",
                self.schema_version
            )));
        }
        for record in &self.records {
            record.validate()?;
        }
        let expected_digest = self.compute_snapshot_digest()?;
        if self.snapshot_digest != expected_digest {
            return Err(BeliefStateError::SnapshotIntegrityError(format!(
                "snapshot_digest divergente: esperado '{expected_digest}', recebido '{}'",
                self.snapshot_digest
            )));
        }
        Ok(())
    }

    /// Consulta somente leitura de uma crença por `belief_id`.
    pub fn get(&self, belief_id: &str) -> Option<&BeliefRecord> {
        self.records.iter().find(|r| r.belief_id == belief_id)
    }

    /// Indica se `belief_id` existe, não possui tombstone e é `VERIFIED_FACT` com proveniência.
    pub fn is_admissible_fact_premise(&self, belief_id: &str) -> bool {
        self.get(belief_id)
            .is_some_and(BeliefRecord::is_admissible_verified_fact_premise)
    }

    /// Retorna somente fatos verificados ativos (sem tombstone e com proveniência).
    pub fn verified_facts(&self) -> Vec<&BeliefRecord> {
        self.records
            .iter()
            .filter(|r| r.is_admissible_verified_fact_premise())
            .collect()
    }

    /// Converte `snapshot_digest` em `Digest32` para vinculação em `WorkerExecutionRecord`.
    pub fn snapshot_digest_32(&self) -> Digest32 {
        if let Ok(bytes) = hex::decode(&self.snapshot_digest) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return Digest32(arr);
            }
        }
        Digest32(verify_core_sha256(self.snapshot_digest.as_bytes()))
    }
}

/// Verifica offline um JSON `arkhe.belief-state.v1` usando `arkhe-verify-core::hash::sha256`.
pub fn verify_belief_state_snapshot_json(
    raw_json: &str,
) -> Result<BeliefStateSnapshot, BeliefStateError> {
    let snapshot: BeliefStateSnapshot = serde_json::from_str(raw_json)
        .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))?;
    snapshot.verify_canonical_integrity()?;
    Ok(snapshot)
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
