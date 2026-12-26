//! Contrato canônico puro (Level 0) somente leitura de `M1 BeliefState` (`arkhe.belief-state.v1`).
//!
//! Define exclusivamente tipos puros de dados, invariantes de validação fail-closed
//! e verificação de integridade SHA-256 canônica — sem autoridade de escrita,
//! persistência ou assinatura, permitindo que camadas `evidence/` e `cognition/`
//! compartilhem o mesmo contrato sem violar a fronteira `cognition-proposes`.

use crate::Digest32;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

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

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Verifica se uma referência textual ou hexadecimal está vazia ou zerada (fail-closed).
pub fn is_empty_or_zero_hex_ref(value: &str) -> bool {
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

    /// Calcula o digest SHA-256 canônico sobre o payload JSON ordenado.
    pub fn compute_snapshot_digest(&self) -> Result<String, BeliefStateError> {
        let payload_json = self.canonical_payload_json()?;
        Ok(Digest32::new(sha256_bytes(payload_json.as_bytes())).to_hex())
    }

    /// Serializa o snapshot completo em JSON canônico `arkhe.belief-state.v1`.
    pub fn to_canonical_json(&self) -> Result<String, BeliefStateError> {
        let value = serde_json::to_value(self)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))?;
        let canonical = canonicalize_json_value(value);
        serde_json::to_string(&canonical)
            .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))
    }

    /// Valida schema, invariantes de cada registro e integridade SHA-256 canônica.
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
        if let Ok(digest) = Digest32::from_hex(&self.snapshot_digest) {
            return digest;
        }
        Digest32::new(sha256_bytes(self.snapshot_digest.as_bytes()))
    }
}

/// Verifica offline um JSON `arkhe.belief-state.v1` usando SHA-256 canônico.
pub fn verify_belief_state_snapshot_json(
    raw_json: &str,
) -> Result<BeliefStateSnapshot, BeliefStateError> {
    let snapshot: BeliefStateSnapshot = serde_json::from_str(raw_json)
        .map_err(|e| BeliefStateError::SnapshotIntegrityError(e.to_string()))?;
    snapshot.verify_canonical_integrity()?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_verified_fact() -> BeliefRecord {
        BeliefRecord {
            belief_id: "fact-core-1".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "a".repeat(64),
            provenance_refs: vec!["1".repeat(64)],
            epistemic_uncertainty_bps: 100,
            aleatoric_uncertainty_bps: 50,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 1,
        }
    }

    #[test]
    fn snapshot_canonical_integrity_roundtrip_and_tamper_detection() {
        let mut snapshot = BeliefStateSnapshot {
            schema_version: BELIEF_STATE_SCHEMA_VERSION.to_string(),
            revision_epoch: 1,
            records: vec![sample_verified_fact()],
            conflicts: vec![],
            mmr_root: Some("f".repeat(64)),
            snapshot_digest: String::new(),
        };
        snapshot.snapshot_digest = snapshot.compute_snapshot_digest().expect("digest");
        snapshot.verify_canonical_integrity().expect("valid");
        assert!(snapshot.is_admissible_fact_premise("fact-core-1"));
        assert_eq!(snapshot.verified_facts().len(), 1);
        assert_ne!(snapshot.snapshot_digest_32(), Digest32::ZERO);
        assert_eq!(
            snapshot.snapshot_digest_32().to_hex(),
            snapshot.snapshot_digest
        );

        let json = snapshot.to_canonical_json().expect("json");
        let parsed = verify_belief_state_snapshot_json(&json).expect("verified");
        assert_eq!(parsed, snapshot);

        let tampered = json.replace("fact-core-1", "fact-tampered");
        assert!(matches!(
            verify_belief_state_snapshot_json(&tampered),
            Err(BeliefStateError::SnapshotIntegrityError(_))
        ));
    }

    #[test]
    fn record_validate_enforces_fail_closed_invariants() {
        let mut unprovenanced = sample_verified_fact();
        unprovenanced.provenance_refs.clear();
        assert_eq!(
            unprovenanced.validate().unwrap_err(),
            BeliefStateError::UnprovenancedVerifiedFact("fact-core-1".into())
        );

        let mut bad_bps = sample_verified_fact();
        bad_bps.epistemic_uncertainty_bps = BELIEF_UNCERTAINTY_MAX_BPS + 1;
        assert_eq!(
            bad_bps.validate().unwrap_err(),
            BeliefStateError::InvalidUncertaintyBps {
                field: "epistemic_uncertainty_bps",
                value: BELIEF_UNCERTAINTY_MAX_BPS + 1,
            }
        );
    }
}
