//! Registro compartilhado de validadores (`ValidatorRegistry`) com onboarding
//! caucionado em baseline conservador (`2_000` bps), encarceramento imediato
//! (jailing) e slashing por provas verificadas de equivocação.

use std::collections::{BTreeMap, HashSet};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::quorum_cert::{ConsensusCoreError, ValidatorSet};

/// Pontuação máxima de reputação em basis points (100%).
pub const MAX_REPUTATION_BPS: u32 = 10_000;

/// Baseline conservador de reputação inicial para agentes/validadores recém-caucionados (20%).
pub const CONSERVATIVE_INITIAL_REPUTATION_BPS: u32 = 2_000;

const EQUIVOCATION_EVIDENCE_DOMAIN: &[u8] = b"ARKHE:CONSENSUS_CORE:EQUIVOCATION_EVIDENCE:v1";

/// Evidência canônica de equivocação emitida pelo DAG Mysticeti ou camada BFT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationEvidence {
    pub author: String,
    pub round: u64,
    pub block_a_hash: [u8; 32],
    pub block_b_hash: [u8; 32],
    pub evidence_hash: [u8; 32],
}

impl EquivocationEvidence {
    pub fn new(
        author: impl Into<String>,
        round: u64,
        block_a_hash: [u8; 32],
        block_b_hash: [u8; 32],
    ) -> Result<Self, ConsensusCoreError> {
        let author = author.into();
        if author.is_empty() {
            return Err(ConsensusCoreError::InvalidEquivocationEvidence(
                "author vazio".into(),
            ));
        }
        if block_a_hash == block_b_hash {
            return Err(ConsensusCoreError::InvalidEquivocationEvidence(
                "hashes conflitantes idênticos".into(),
            ));
        }
        let (a, b) = if block_a_hash <= block_b_hash {
            (block_a_hash, block_b_hash)
        } else {
            (block_b_hash, block_a_hash)
        };
        let evidence_hash = Self::compute_hash(&author, round, &a, &b);
        Ok(Self {
            author,
            round,
            block_a_hash: a,
            block_b_hash: b,
            evidence_hash,
        })
    }

    fn compute_hash(author: &str, round: u64, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(EQUIVOCATION_EVIDENCE_DOMAIN);
        hasher.update(&[0u8]);
        hasher.update(&(author.len() as u64).to_be_bytes());
        hasher.update(author.as_bytes());
        hasher.update(&round.to_be_bytes());
        hasher.update(a);
        hasher.update(b);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), ConsensusCoreError> {
        if self.author.is_empty() {
            return Err(ConsensusCoreError::InvalidEquivocationEvidence(
                "author vazio".into(),
            ));
        }
        if self.block_a_hash == self.block_b_hash {
            return Err(ConsensusCoreError::InvalidEquivocationEvidence(
                "hashes conflitantes idênticos".into(),
            ));
        }
        let expected = Self::compute_hash(
            &self.author,
            self.round,
            &self.block_a_hash,
            &self.block_b_hash,
        );
        if self.evidence_hash != expected {
            return Err(ConsensusCoreError::InvalidEquivocationEvidence(
                "evidence_hash divergente".into(),
            ));
        }
        Ok(())
    }
}

/// Registro de um evento de slashing aplicado a um validador equivocador.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlashRecord {
    pub validator_id: String,
    pub round: u64,
    pub evidence_hash: [u8; 32],
    pub previous_reputation_bps: u32,
    pub new_reputation_bps: u32,
    pub jailed: bool,
}

/// Estado de um validador caucionado no `ValidatorRegistry`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondedValidator {
    pub validator_id: String,
    pub ed25519_pubkey: Option<[u8; 32]>,
    pub bond_amount: u64,
    pub reputation_bps: u32,
    pub jailed: bool,
    pub slash_count: u32,
}

/// Registro determinístico de validadores com jailing imediato e rotação de época.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorRegistry {
    validators: BTreeMap<String, BondedValidator>,
    jailed: HashSet<String>,
    slashes: Vec<SlashRecord>,
    seen_evidence: HashSet<[u8; 32]>,
}

impl ValidatorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra um validador caucionado com chave Ed25519 verificada e baseline conservador (`2_000` bps).
    pub fn onboard_bonded(
        &mut self,
        validator_id: impl Into<String>,
        ed25519_pubkey: [u8; 32],
        bond_amount: u64,
    ) -> Result<&BondedValidator, ConsensusCoreError> {
        let validator_id = validator_id.into();
        if bond_amount == 0 {
            return Err(ConsensusCoreError::InvalidBond(validator_id));
        }
        if self.validators.contains_key(&validator_id) {
            return Err(ConsensusCoreError::DuplicateValidatorId(validator_id));
        }
        VerifyingKey::from_bytes(&ed25519_pubkey).map_err(|_| {
            ConsensusCoreError::InvalidVerifyingKey {
                voter_id: validator_id.clone(),
            }
        })?;
        self.validators.insert(
            validator_id.clone(),
            BondedValidator {
                validator_id: validator_id.clone(),
                ed25519_pubkey: Some(ed25519_pubkey),
                bond_amount,
                reputation_bps: CONSERVATIVE_INITIAL_REPUTATION_BPS,
                jailed: false,
                slash_count: 0,
            },
        );
        Ok(self.validators.get(&validator_id).expect("inserted"))
    }

    /// Registra um membro de comitê (ex.: DAG ML-DSA-65) com caução mínima e baseline conservador.
    pub fn register_committee_member(
        &mut self,
        validator_id: impl Into<String>,
        bond_amount: u64,
    ) -> Result<&BondedValidator, ConsensusCoreError> {
        let validator_id = validator_id.into();
        if bond_amount == 0 {
            return Err(ConsensusCoreError::InvalidBond(validator_id));
        }
        if self.validators.contains_key(&validator_id) {
            return Err(ConsensusCoreError::DuplicateValidatorId(validator_id));
        }
        self.validators.insert(
            validator_id.clone(),
            BondedValidator {
                validator_id: validator_id.clone(),
                ed25519_pubkey: None,
                bond_amount,
                reputation_bps: CONSERVATIVE_INITIAL_REPUTATION_BPS,
                jailed: false,
                slash_count: 0,
            },
        );
        Ok(self.validators.get(&validator_id).expect("inserted"))
    }

    /// Registra uma evidência verificada de equivocação:
    /// encarcera imediatamente o autor, zera sua reputação e marca exclusão para `next_epoch`.
    pub fn record_equivocation(
        &mut self,
        evidence: &EquivocationEvidence,
    ) -> Result<SlashRecord, ConsensusCoreError> {
        evidence.validate()?;
        let entry = self
            .validators
            .get_mut(&evidence.author)
            .ok_or_else(|| ConsensusCoreError::UnregisteredVoter(evidence.author.clone()))?;

        let previous_reputation_bps = entry.reputation_bps;
        entry.jailed = true;
        entry.reputation_bps = 0;
        if self.seen_evidence.insert(evidence.evidence_hash) {
            entry.slash_count = entry.slash_count.saturating_add(1);
        }
        self.jailed.insert(evidence.author.clone());

        let record = SlashRecord {
            validator_id: evidence.author.clone(),
            round: evidence.round,
            evidence_hash: evidence.evidence_hash,
            previous_reputation_bps,
            new_reputation_bps: entry.reputation_bps,
            jailed: true,
        };
        self.slashes.push(record.clone());
        Ok(record)
    }

    pub fn is_jailed(&self, validator_id: &str) -> bool {
        self.jailed.contains(validator_id)
    }

    pub fn jailed_validators(&self) -> &HashSet<String> {
        &self.jailed
    }

    pub fn get(&self, validator_id: &str) -> Option<&BondedValidator> {
        self.validators.get(validator_id)
    }

    /// Retorna identificadores de validadores ativos (não encarcerados) em ordem determinística.
    pub fn active_validator_ids(&self) -> Vec<String> {
        self.validators
            .iter()
            .filter(|(_, v)| !v.jailed)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn slash_records(&self) -> &[SlashRecord] {
        &self.slashes
    }

    /// Prepara o `ValidatorSet` da próxima época removendo todos os validadores encarcerados.
    pub fn prepare_next_epoch(
        &self,
        current: &ValidatorSet,
        next_byzantine_nodes: usize,
    ) -> Result<ValidatorSet, ConsensusCoreError> {
        current.next_epoch(&self.jailed, next_byzantine_nodes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn bonded_onboarding_starts_at_2000_bps_and_slashes_on_equivocation() {
        let mut reg = ValidatorRegistry::new();
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        assert!(matches!(
            reg.onboard_bonded("val-1", pk, 0),
            Err(ConsensusCoreError::InvalidBond(_))
        ));

        let v = reg.onboard_bonded("val-1", pk, 1_000).unwrap();
        assert_eq!(v.reputation_bps, CONSERVATIVE_INITIAL_REPUTATION_BPS);
        assert_eq!(v.reputation_bps, 2_000);
        assert!(!v.jailed);

        let ev = EquivocationEvidence::new("val-1", 3, [0xAA; 32], [0xBB; 32]).unwrap();
        let slash = reg.record_equivocation(&ev).unwrap();
        assert_eq!(slash.previous_reputation_bps, 2_000);
        assert_eq!(slash.new_reputation_bps, 0);
        assert!(slash.jailed);
        assert!(reg.is_jailed("val-1"));
        assert!(reg.active_validator_ids().is_empty());
    }
}
