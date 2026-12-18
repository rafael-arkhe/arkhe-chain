//! Epistemic status discipline (`arkhe-tau`): τ-honesty labels, invariants, and audit chain.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical epistemic status label attached to every architectural or factual claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TauLabel {
    Confirmado,
    Reportado,
    Derivado,
    Hipotese,
    NaoEncontrado,
}

impl TauLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmado => "CONFIRMADO",
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPOTESE",
            Self::NaoEncontrado => "NAO_ENCONTRADO",
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Hipotese,
                Self::Confirmado | Self::Reportado | Self::Derivado | Self::NaoEncontrado
            ) | (
                Self::Reportado,
                Self::Confirmado | Self::Derivado | Self::NaoEncontrado
            ) | (
                Self::NaoEncontrado,
                Self::Hipotese | Self::Reportado | Self::Confirmado
            ) | (Self::Derivado, Self::Confirmado)
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TauError {
    #[error("claim id or statement cannot be empty")]
    EmptyField,
    #[error("CONFIRMADO claim '{0}' requires at least one non-empty EvidenceRef")]
    UngroundedConfirmation(String),
    #[error("DERIVADO claim '{0}' requires derived_from or supporting EvidenceRef")]
    UngroundedDerivation(String),
    #[error("REPORTADO claim '{0}' requires external evidence or search_sources")]
    UngroundedReport(String),
    #[error("NAO_ENCONTRADO claim '{0}' must declare searched sources")]
    MissingSearchSource(String),
    #[error("illegal τ transition from {from:?} to {to:?} for claim '{claim_id}'")]
    InvalidTransition {
        claim_id: String,
        from: TauLabel,
        to: TauLabel,
    },
    #[error("duplicate claim_id '{0}'")]
    DuplicateClaim(String),
    #[error("unknown claim_id '{0}'")]
    UnknownClaim(String),
    #[error("transition reason cannot be empty")]
    EmptyReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub kind: String,
    pub locator: String,
    #[serde(default)]
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub claim_id: String,
    pub statement: String,
    pub label: TauLabel,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default)]
    pub derived_from: Vec<String>,
    #[serde(default)]
    pub search_sources: Vec<String>,
}

impl Claim {
    pub fn content_hash(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        blake3::hash(&bytes).to_hex().to_string()
    }
}

/// Fail-closed audit of a single τ-labeled claim.
pub fn audit_claim(claim: &Claim) -> Result<(), TauError> {
    if claim.claim_id.trim().is_empty() || claim.statement.trim().is_empty() {
        return Err(TauError::EmptyField);
    }
    match claim.label {
        TauLabel::Confirmado => {
            let valid = claim
                .evidence
                .iter()
                .any(|ev| !ev.kind.trim().is_empty() && !ev.locator.trim().is_empty());
            if !valid {
                return Err(TauError::UngroundedConfirmation(claim.claim_id.clone()));
            }
        }
        TauLabel::Derivado => {
            if claim.derived_from.is_empty() && claim.evidence.is_empty() {
                return Err(TauError::UngroundedDerivation(claim.claim_id.clone()));
            }
        }
        TauLabel::Reportado => {
            if claim.evidence.is_empty() && claim.search_sources.is_empty() {
                return Err(TauError::UngroundedReport(claim.claim_id.clone()));
            }
        }
        TauLabel::NaoEncontrado => {
            let has_source = claim.search_sources.iter().any(|s| !s.trim().is_empty());
            if !has_source {
                return Err(TauError::MissingSearchSource(claim.claim_id.clone()));
            }
        }
        TauLabel::Hipotese => {}
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: usize,
    pub event_type: String,
    pub claim_id: String,
    pub from_label: Option<TauLabel>,
    pub to_label: TauLabel,
    pub reason: String,
    pub claim_hash: String,
    pub prev_entry_hash: String,
    pub entry_hash: String,
}

struct AuditHashInputs<'a> {
    seq: usize,
    event_type: &'a str,
    claim_id: &'a str,
    from_label: Option<TauLabel>,
    to_label: TauLabel,
    reason: &'a str,
    claim_hash: &'a str,
    prev_entry_hash: &'a str,
}

fn compute_entry_hash(input: &AuditHashInputs<'_>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ARKHE:TAU:AUDIT:v1:");
    hasher.update(&(input.seq as u64).to_le_bytes());
    hasher.update(input.event_type.as_bytes());
    hasher.update(input.claim_id.as_bytes());
    hasher.update(input.from_label.map_or("NONE", TauLabel::as_str).as_bytes());
    hasher.update(input.to_label.as_str().as_bytes());
    hasher.update(input.reason.as_bytes());
    hasher.update(input.claim_hash.as_bytes());
    hasher.update(input.prev_entry_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Append-only BLAKE3 hash-chained log + fail-closed registry for τ claims.
#[derive(Debug, Default, Clone)]
pub struct ClaimRegistry {
    claims: Vec<Claim>,
    entries: Vec<AuditEntry>,
}

impl ClaimRegistry {
    const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, claim: Claim, reason: &str) -> Result<(), TauError> {
        if reason.trim().is_empty() {
            return Err(TauError::EmptyReason);
        }
        if self.claims.iter().any(|c| c.claim_id == claim.claim_id) {
            return Err(TauError::DuplicateClaim(claim.claim_id));
        }
        audit_claim(&claim)?;
        for dep in &claim.derived_from {
            if !self.claims.iter().any(|c| &c.claim_id == dep) {
                return Err(TauError::UngroundedDerivation(claim.claim_id));
            }
        }
        self.append_entry("REGISTER", &claim, None, claim.label, reason);
        self.claims.push(claim);
        Ok(())
    }

    pub fn transition(
        &mut self,
        claim_id: &str,
        next_label: TauLabel,
        reason: &str,
        new_evidence: Vec<EvidenceRef>,
        new_sources: Vec<String>,
    ) -> Result<&Claim, TauError> {
        if reason.trim().is_empty() {
            return Err(TauError::EmptyReason);
        }
        let idx = self
            .claims
            .iter()
            .position(|c| c.claim_id == claim_id)
            .ok_or_else(|| TauError::UnknownClaim(claim_id.to_string()))?;

        let prev_label = self.claims[idx].label;
        if !prev_label.can_transition_to(next_label) {
            return Err(TauError::InvalidTransition {
                claim_id: claim_id.to_string(),
                from: prev_label,
                to: next_label,
            });
        }

        let mut candidate = self.claims[idx].clone();
        candidate.label = next_label;
        candidate.evidence.extend(new_evidence);
        candidate.search_sources.extend(new_sources);
        audit_claim(&candidate)?;

        self.append_entry(
            "TRANSITION",
            &candidate,
            Some(prev_label),
            next_label,
            reason,
        );
        self.claims[idx] = candidate;
        Ok(&self.claims[idx])
    }

    pub fn get(&self, claim_id: &str) -> Option<&Claim> {
        self.claims.iter().find(|c| c.claim_id == claim_id)
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = Self::GENESIS_HASH.to_string();
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.seq != idx || entry.prev_entry_hash != expected_prev {
                return false;
            }
            let recomputed = compute_entry_hash(&AuditHashInputs {
                seq: entry.seq,
                event_type: &entry.event_type,
                claim_id: &entry.claim_id,
                from_label: entry.from_label,
                to_label: entry.to_label,
                reason: &entry.reason,
                claim_hash: &entry.claim_hash,
                prev_entry_hash: &entry.prev_entry_hash,
            });
            if recomputed != entry.entry_hash {
                return false;
            }
            expected_prev = entry.entry_hash.clone();
        }
        true
    }

    fn append_entry(
        &mut self,
        event_type: &str,
        claim: &Claim,
        from_label: Option<TauLabel>,
        to_label: TauLabel,
        reason: &str,
    ) {
        let seq = self.entries.len();
        let prev_entry_hash = self
            .entries
            .last()
            .map_or_else(|| Self::GENESIS_HASH.to_string(), |e| e.entry_hash.clone());
        let claim_hash = claim.content_hash();
        let entry_hash = compute_entry_hash(&AuditHashInputs {
            seq,
            event_type,
            claim_id: &claim.claim_id,
            from_label,
            to_label,
            reason,
            claim_hash: &claim_hash,
            prev_entry_hash: &prev_entry_hash,
        });
        self.entries.push(AuditEntry {
            seq,
            event_type: event_type.to_string(),
            claim_id: claim.claim_id.clone(),
            from_label,
            to_label,
            reason: reason.to_string(),
            claim_hash,
            prev_entry_hash,
            entry_hash,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ungrounded_confirmado_and_missing_search_source() {
        let bad_confirmado = Claim {
            claim_id: "c1".into(),
            statement: "Determinism holds".into(),
            label: TauLabel::Confirmado,
            evidence: vec![],
            derived_from: vec![],
            search_sources: vec![],
        };
        assert_eq!(
            audit_claim(&bad_confirmado),
            Err(TauError::UngroundedConfirmation("c1".into()))
        );

        let bad_missing = Claim {
            claim_id: "c2".into(),
            statement: "No signed manifest exists".into(),
            label: TauLabel::NaoEncontrado,
            evidence: vec![],
            derived_from: vec![],
            search_sources: vec![],
        };
        assert_eq!(
            audit_claim(&bad_missing),
            Err(TauError::MissingSearchSource("c2".into()))
        );
    }

    #[test]
    fn enforces_transitions_and_verifies_hash_chain() {
        let mut reg = ClaimRegistry::new();
        reg.register(
            Claim {
                claim_id: "c3".into(),
                statement: "Sidecar binds TEE".into(),
                label: TauLabel::Hipotese,
                evidence: vec![],
                derived_from: vec![],
                search_sources: vec![],
            },
            "initial hypothesis",
        )
        .unwrap();

        let updated = reg
            .transition(
                "c3",
                TauLabel::Confirmado,
                "tested binding",
                vec![EvidenceRef {
                    kind: "command_output".into(),
                    locator: "pytest::test_tee_binding".into(),
                    digest: "abc123".into(),
                }],
                vec![],
            )
            .unwrap();
        assert_eq!(updated.label, TauLabel::Confirmado);
        assert!(reg.verify_chain());

        let illegal = reg.transition("c3", TauLabel::Hipotese, "downgrade", vec![], vec![]);
        assert!(matches!(illegal, Err(TauError::InvalidTransition { .. })));
    }
}
