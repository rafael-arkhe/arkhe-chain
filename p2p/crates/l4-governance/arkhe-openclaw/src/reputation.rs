use crate::bft::{EquivocationProof, ValidatorSet};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use thiserror::Error;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Limiar mínimo padrão de reputação (em bps) para elegibilidade de voto BFT.
pub const DEFAULT_MIN_VALIDATOR_REPUTATION_BPS: u32 = 5_000;
/// Garantia mínima padrão (bond) exigida para inscrição de validador em época.
pub const DEFAULT_MIN_VALIDATOR_BOND: u64 = 100_000;
/// Atraso probatório padrão (em épocas) antes de um novo validador poder votar em BFT.
pub const DEFAULT_PROBATION_EPOCHS: u64 = 1;
/// Tag de separação de domínio para o resumo canônico de snapshots de reputação.
pub const REPUTATION_SNAPSHOT_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_SNAPSHOT:v1";
/// Tag de separação de domínio para provas criptográficas de atualização de reputação anti-Sybil.
pub const REPUTATION_PROOF_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_PROOF:v1";

const DISPUTE_WEIGHT: u128 = 5;

/// Identificador criptográfico canônico de um validador (chave pública Ed25519 de 32 bytes).
pub type ValidatorPubkey = [u8; 32];

pub const REPUTATION_STATE_ROOT_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_STATE_ROOT:v1";
pub const JAILED_SET_ROOT_DOMAIN: &str = "ARKHE:OPENCLAW:JAILED_SET_ROOT:v1";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    #[error("Chave pública Ed25519 inválida para registro de reputação do validador")]
    InvalidValidatorPubkey,
    #[error(
        "Garantia (bond) insuficiente para o validador: fornecido {provided}, mínimo exigido {required}"
    )]
    InsufficientBond { provided: u64, required: u64 },
    #[error("Validador já inscrito no rastreador de reputação")]
    AlreadyEnrolled,
    #[error("Validador não inscrito no rastreador de reputação")]
    ValidatorNotEnrolled,
    #[error(
        "Resumo canônico do snapshot de reputação divergente: esperado {expected}, obtido {actual}"
    )]
    SnapshotDigestMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Chave pública do mapa diverge do registro de reputação para o validador no snapshot")]
    SnapshotKeyMismatch,
    #[error("Erro de serialização CBOR canônica do snapshot de reputação: {0}")]
    SerializationError(String),
    #[error("Chave pública Ed25519 inválida para o atestador da prova de reputação")]
    InvalidAttestorPubkey,
    #[error("Assinatura Ed25519 inválida ou corrompida na prova de reputação")]
    InvalidProofSignature,
    #[error(
        "Auto-atestação proibida: o validador não pode assinar a própria elevação de reputação"
    )]
    SelfAttestationForbidden,
    #[error("Contagem de eventos na prova de reputação deve ser estritamente maior que zero")]
    ZeroProofCount,
    #[error("Prova de equivocação rejeitada para atualização de reputação: {0}")]
    EquivocationProofRejected(String),
    #[error("Cadeia divergente na prova de reputação: esperado '{expected}', obtido '{actual}'")]
    ProofChainMismatch { expected: String, actual: String },
    #[error("Época divergente na prova de reputação: esperado {expected}, obtido {actual}")]
    ProofEpochMismatch { expected: u64, actual: u64 },
    #[error("Atestador não autorizado para assinar prova de reputação nesta época")]
    UnauthorizedAttestor,
    #[error("Prova de reputação {0} já foi aplicada anteriormente (replay bloqueado)")]
    ReplayedReputationProof(Digest32),
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationSnapshotError {
    #[error("chave pública de validador divergente no snapshot de reputação: chave '{key}', registro '{validator_pubkey}'")]
    ValidatorPubkeyKeyMismatch {
        key: String,
        validator_pubkey: String,
    },
    #[error(
        "reputation_bps inconsistente para '{validator_pubkey}': esperado {expected}, obtido {actual}"
    )]
    InconsistentReputationBps {
        validator_pubkey: String,
        expected: u32,
        actual: u32,
    },
    #[error("reputation_state_root divergente: esperado {expected}, obtido {actual}")]
    ReputationStateRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("jailed_set_root divergente: esperado {expected}, obtido {actual}")]
    JailedSetRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("erro de serialização CBOR canônica do snapshot de reputação: {0}")]
    SerializationError(String),
}

/// Recalcula deterministicamente `reputation_bps` a partir dos contadores e cortes de equivocação.
///
/// Validadores novos sem inferências bem-sucedidas iniciam estritamente em `0` bps (fail-closed).
pub fn compute_reputation_bps(
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocation_slashes: u64,
) -> u32 {
    if successful_inferences == 0 {
        return 0;
    }
    let successes = u128::from(successful_inferences);
    let weighted_disputes = u128::from(disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
    let total = successes.saturating_add(weighted_disputes);
    let scaled = successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
    let base_bps = scaled
        .checked_div(total)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
        .min(MAX_REPUTATION_BPS);
    let shift = u32::try_from(equivocation_slashes).unwrap_or(u32::MAX);
    if shift >= 32 {
        0
    } else {
        base_bps >> shift
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentReputation {
    validator_pubkey: ValidatorPubkey,
    bonded_stake: u64,
    enrolled_epoch: u64,
    probation_epochs: u64,
    successful_inferences: u64,
    disputed_inferences: u64,
    #[serde(default)]
    equivocation_slashes: u64,
    reputation_bps: u32, // bounded [0, 10_000], always recomputed from counters
}

#[derive(Deserialize)]
struct AgentReputationRaw {
    validator_pubkey: ValidatorPubkey,
    bonded_stake: u64,
    enrolled_epoch: u64,
    probation_epochs: u64,
    successful_inferences: u64,
    disputed_inferences: u64,
    #[serde(default)]
    equivocation_slashes: u64,
    reputation_bps: u32,
}

impl<'de> Deserialize<'de> for AgentReputation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = AgentReputationRaw::deserialize(deserializer)?;
        if VerifyingKey::from_bytes(&raw.validator_pubkey).is_err() {
            return Err(serde::de::Error::custom(
                "validator_pubkey não é uma chave pública Ed25519 válida",
            ));
        }
        if raw.reputation_bps > MAX_REPUTATION_BPS {
            return Err(serde::de::Error::custom(format!(
                "reputation_bps ({}) excede o limite máximo permitido ({})",
                raw.reputation_bps, MAX_REPUTATION_BPS
            )));
        }
        let recomputed = compute_reputation_bps(
            raw.successful_inferences,
            raw.disputed_inferences,
            raw.equivocation_slashes,
        );
        if raw.reputation_bps != recomputed {
            return Err(serde::de::Error::custom(format!(
                "reputation_bps adulterado na desserialização: declarado {}, recalculado {}",
                raw.reputation_bps, recomputed
            )));
        }
        Ok(Self {
            validator_pubkey: raw.validator_pubkey,
            bonded_stake: raw.bonded_stake,
            enrolled_epoch: raw.enrolled_epoch,
            probation_epochs: raw.probation_epochs,
            successful_inferences: raw.successful_inferences,
            disputed_inferences: raw.disputed_inferences,
            equivocation_slashes: raw.equivocation_slashes,
            reputation_bps: recomputed,
        })
    }
}

impl AgentReputation {
    /// Cria um registro de reputação vinculado a uma chave pública Ed25519 com bond e época de
    /// inscrição explícitos. Todo novo validador inicia estritamente em `0` bps.
    pub fn new_bonded(
        validator_pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
        probation_epochs: u64,
    ) -> Result<Self, ReputationError> {
        VerifyingKey::from_bytes(&validator_pubkey)
            .map_err(|_| ReputationError::InvalidValidatorPubkey)?;
        Ok(Self {
            validator_pubkey,
            bonded_stake,
            enrolled_epoch,
            probation_epochs,
            successful_inferences: 0,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: 0,
        })
    }

    pub fn validator_pubkey(&self) -> &ValidatorPubkey {
        &self.validator_pubkey
    }

    pub fn bonded_stake(&self) -> u64 {
        self.bonded_stake
    }

    pub fn enrolled_epoch(&self) -> u64 {
        self.enrolled_epoch
    }

    pub fn probation_epochs(&self) -> u64 {
        self.probation_epochs
    }

    /// Retorna a primeira época em que este validador conclui o período probatório.
    pub fn eligible_from_epoch(&self) -> u64 {
        self.enrolled_epoch.saturating_add(self.probation_epochs)
    }

    pub fn is_past_probation(&self, current_epoch: u64) -> bool {
        current_epoch >= self.eligible_from_epoch()
    }

    pub fn successful_inferences(&self) -> u64 {
        self.successful_inferences
    }

    pub fn disputed_inferences(&self) -> u64 {
        self.disputed_inferences
    }

    pub fn equivocation_slashes(&self) -> u64 {
        self.equivocation_slashes
    }

    pub fn reputation_bps(&self) -> u32 {
        self.reputation_bps
    }

    pub fn reputation_score(&self) -> f64 {
        f64::from(self.reputation_bps) / f64::from(MAX_REPUTATION_BPS)
    }

    pub fn record_success(&mut self) {
        self.record_successes(1);
    }

    pub fn record_successes(&mut self, count: u64) {
        self.successful_inferences = self.successful_inferences.saturating_add(count);
        self.update_score();
    }

    pub fn record_dispute(&mut self) {
        self.record_disputes(1);
    }

    pub fn record_disputes(&mut self, count: u64) {
        self.disputed_inferences = self.disputed_inferences.saturating_add(count);
        self.update_score();
    }

    /// Aplica penalidade severa de equivocação BFT: registra uma disputa, aplica corte
    /// cumulativo de pelo menos 50% sobre a reputação e reduz o bond em 50%.
    pub fn slash_equivocation(&mut self) {
        self.disputed_inferences = self.disputed_inferences.saturating_add(1);
        self.equivocation_slashes = self.equivocation_slashes.saturating_add(1);
        self.bonded_stake /= 2;
        self.update_score();
    }

    /// Calcula de forma determinística `reputation_bps` a partir dos contadores canônicos.
    pub fn compute_reputation_bps(
        successful_inferences: u64,
        disputed_inferences: u64,
        equivocation_slashes: u64,
    ) -> u32 {
        compute_reputation_bps(
            successful_inferences,
            disputed_inferences,
            equivocation_slashes,
        )
    }

    fn update_score(&mut self) {
        self.reputation_bps = compute_reputation_bps(
            self.successful_inferences,
            self.disputed_inferences,
            self.equivocation_slashes,
        );
    }
}

#[derive(Serialize)]
struct ReputationSnapshotDigestPayload<'a> {
    epoch: u64,
    min_bond: u64,
    probation_epochs: u64,
    records: &'a BTreeMap<ValidatorPubkey, AgentReputation>,
}

/// Snapshot serializável e autenticado por resumo CBOR canônico do estado de reputação de uma época.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationSnapshot {
    pub epoch: u64,
    pub min_bond: u64,
    pub probation_epochs: u64,
    pub records: BTreeMap<ValidatorPubkey, AgentReputation>,
    pub state_digest: Digest32,
}

impl ReputationSnapshot {
    /// Recalcula o resumo CBOR canônico com separação de domínio sobre o estado do snapshot.
    pub fn compute_digest(&self) -> Result<Digest32, ReputationError> {
        let payload = ReputationSnapshotDigestPayload {
            epoch: self.epoch,
            min_bond: self.min_bond,
            probation_epochs: self.probation_epochs,
            records: &self.records,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            REPUTATION_SNAPSHOT_DOMAIN,
            &encoded,
        ))
    }

    /// Verifica o resumo canônico, a correspondência de chaves Ed25519 e os scores recalculados,
    /// restaurando o `AgentReputationTracker` em caso de sucesso.
    pub fn verify_and_restore(&self) -> Result<AgentReputationTracker, ReputationError> {
        for (pubkey, record) in &self.records {
            if record.validator_pubkey() != pubkey {
                return Err(ReputationError::SnapshotKeyMismatch);
            }
            let expected_bps = compute_reputation_bps(
                record.successful_inferences(),
                record.disputed_inferences(),
                record.equivocation_slashes(),
            );
            if record.reputation_bps() != expected_bps {
                return Err(ReputationError::SerializationError(format!(
                    "reputation_bps inconsistente no snapshot: declarado {}, recalculado {}",
                    record.reputation_bps(),
                    expected_bps
                )));
            }
        }
        let expected_digest = self.compute_digest()?;
        if self.state_digest != expected_digest {
            return Err(ReputationError::SnapshotDigestMismatch {
                expected: expected_digest,
                actual: self.state_digest,
            });
        }
        Ok(AgentReputationTracker {
            reputations: self.records.clone(),
            min_bond: self.min_bond,
            probation_epochs: self.probation_epochs,
        })
    }

    /// Serializa o snapshot em CBOR canônico determinístico.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, ReputationError> {
        arkhe_core::to_canonical_cbor(self)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))
    }

    /// Desserializa e verifica integralmente um snapshot a partir de CBOR canônico.
    pub fn from_canonical_cbor_verified(bytes: &[u8]) -> Result<Self, ReputationError> {
        let snapshot: Self = arkhe_core::from_canonical_cbor(bytes)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))?;
        snapshot.verify_and_restore()?;
        Ok(snapshot)
    }
}

/// Rastreador de reputação de validadores indexado por chave pública Ed25519 (`[u8; 32]`).
///
/// Falha fechado para chaves desconhecidas, não caucionadas ou em período probatório:
/// não existe auto-registro em caminhos de votação.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentReputationTracker {
    reputations: BTreeMap<ValidatorPubkey, AgentReputation>,
    min_bond: u64,
    probation_epochs: u64,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self::with_policy(DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_PROBATION_EPOCHS)
    }

    pub fn with_policy(min_bond: u64, probation_epochs: u64) -> Self {
        Self {
            reputations: BTreeMap::new(),
            min_bond,
            probation_epochs,
        }
    }

    pub fn min_bond(&self) -> u64 {
        self.min_bond
    }

    pub fn probation_epochs(&self) -> u64 {
        self.probation_epochs
    }

    pub fn reputations(&self) -> &BTreeMap<ValidatorPubkey, AgentReputation> {
        &self.reputations
    }

    /// Inscreve explicitamente um validador caucionado para uma época específica.
    ///
    /// Rejeita chaves Ed25519 inválidas, garantias abaixo de `min_bond` e duplicatas.
    /// O validador inicia com `0` bps e só se torna elegível após `probation_epochs` épocas.
    pub fn enroll_validator(
        &mut self,
        validator_pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
    ) -> Result<&mut AgentReputation, ReputationError> {
        if bonded_stake < self.min_bond {
            return Err(ReputationError::InsufficientBond {
                provided: bonded_stake,
                required: self.min_bond,
            });
        }
        if self.reputations.contains_key(&validator_pubkey) {
            return Err(ReputationError::AlreadyEnrolled);
        }
        let record = AgentReputation::new_bonded(
            validator_pubkey,
            bonded_stake,
            enrolled_epoch,
            self.probation_epochs,
        )?;
        Ok(self.reputations.entry(validator_pubkey).or_insert(record))
    }

    pub fn get(&self, validator_pubkey: &ValidatorPubkey) -> Option<&AgentReputation> {
        self.reputations.get(validator_pubkey)
    }

    pub fn get_mut(&mut self, validator_pubkey: &ValidatorPubkey) -> Option<&mut AgentReputation> {
        self.reputations.get_mut(validator_pubkey)
    }

    /// Aplica uma [`VerifiedReputationProof`] criptograficamente verificada ao registro
    /// do validador inscrito, retornando referência imutável ao estado atualizado.
    ///
    /// Falha fechado se a prova falhar na revalidação ou se o validador não estiver inscrito.
    pub fn apply_verified_proof(
        &mut self,
        proof: &VerifiedReputationProof,
    ) -> Result<&AgentReputation, ReputationError> {
        proof.verify()?;
        let record = self
            .reputations
            .get_mut(proof.validator_pubkey())
            .ok_or(ReputationError::ValidatorNotEnrolled)?;
        match proof.kind() {
            ReputationProofKind::InferenceSuccess { count } => record.record_successes(count),
            ReputationProofKind::InferenceDispute { count } => record.record_disputes(count),
            ReputationProofKind::EquivocationSlash => record.slash_equivocation(),
        }
        Ok(&*record)
    }

    /// Retorna a reputação armazenada em bps ou `0` bps para chaves desconhecidas (fail-closed).
    pub fn reputation_bps_or_default(&self, validator_pubkey: &ValidatorPubkey) -> u32 {
        self.reputations
            .get(validator_pubkey)
            .map_or(0, AgentReputation::reputation_bps)
    }

    /// Retorna a reputação efetiva em bps para votação BFT na época `current_epoch`.
    ///
    /// Retorna `0` bps se a chave não estiver inscrita, se o `bonded_stake` estiver abaixo de
    /// `min_bond` ou se o validador ainda estiver em período probatório.
    pub fn effective_reputation_bps(
        &self,
        validator_pubkey: &ValidatorPubkey,
        current_epoch: u64,
    ) -> u32 {
        let Some(record) = self.reputations.get(validator_pubkey) else {
            return 0;
        };
        if record.bonded_stake() < self.min_bond || !record.is_past_probation(current_epoch) {
            return 0;
        }
        record.reputation_bps()
    }

    /// Verifica se o validador é elegível para votar em BFT na época `current_epoch`.
    pub fn is_eligible_at_epoch(
        &self,
        validator_pubkey: &ValidatorPubkey,
        current_epoch: u64,
        min_reputation_bps: u32,
    ) -> bool {
        let Some(record) = self.reputations.get(validator_pubkey) else {
            return false;
        };
        record.bonded_stake() >= self.min_bond
            && record.is_past_probation(current_epoch)
            && record.reputation_bps() >= min_reputation_bps
    }

    /// Produz um [`ReputationSnapshot`] canônico com resumo criptográfico do estado atual.
    pub fn snapshot(&self, epoch: u64) -> Result<ReputationSnapshot, ReputationError> {
        let mut snap = ReputationSnapshot {
            epoch,
            min_bond: self.min_bond,
            probation_epochs: self.probation_epochs,
            records: self.reputations.clone(),
            state_digest: Digest32::ZERO,
        };
        snap.state_digest = snap.compute_digest()?;
        Ok(snap)
    }
}

impl Default for AgentReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

fn default_min_validator_bond() -> u64 {
    DEFAULT_MIN_VALIDATOR_BOND
}

fn pubkey_hex(pk: &ValidatorPubkey) -> String {
    let mut out = String::with_capacity(64);
    for b in pk {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Instantâneo canônico e determinístico do estado de reputação e validadores bloqueados,
/// comprometido por raízes BLAKE3 separadas por domínio sobre CBOR canônico.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationStateSnapshot {
    reputations: BTreeMap<ValidatorPubkey, AgentReputation>,
    #[serde(default = "default_min_validator_bond")]
    min_bond: u64,
    jailed_validators: BTreeSet<String>,
    reputation_state_root: Digest32,
    jailed_set_root: Digest32,
}

impl ReputationStateSnapshot {
    /// Constrói um `ReputationStateSnapshot` canônico a partir de um `AgentReputationTracker`
    /// e do conjunto de validadores bloqueados (`jailed_validators`).
    pub fn from_tracker(
        tracker: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
    ) -> Result<Self, ReputationSnapshotError> {
        let reputations: BTreeMap<ValidatorPubkey, AgentReputation> = tracker.reputations().clone();
        let jailed: BTreeSet<String> = jailed_validators.iter().cloned().collect();
        Self::from_parts_with_min_bond(reputations, tracker.min_bond(), jailed)
    }

    /// Constrói um `ReputationStateSnapshot` canônico a partir de mapas/conjuntos ordenados.
    pub fn from_parts(
        reputations: BTreeMap<ValidatorPubkey, AgentReputation>,
        jailed_validators: BTreeSet<String>,
    ) -> Result<Self, ReputationSnapshotError> {
        Self::from_parts_with_min_bond(reputations, DEFAULT_MIN_VALIDATOR_BOND, jailed_validators)
    }

    /// Constrói um `ReputationStateSnapshot` canônico com `min_bond` explícito.
    pub fn from_parts_with_min_bond(
        reputations: BTreeMap<ValidatorPubkey, AgentReputation>,
        min_bond: u64,
        jailed_validators: BTreeSet<String>,
    ) -> Result<Self, ReputationSnapshotError> {
        for (key, rep) in &reputations {
            if key != rep.validator_pubkey() {
                return Err(ReputationSnapshotError::ValidatorPubkeyKeyMismatch {
                    key: pubkey_hex(key),
                    validator_pubkey: pubkey_hex(rep.validator_pubkey()),
                });
            }
            let expected_bps = AgentReputation::compute_reputation_bps(
                rep.successful_inferences(),
                rep.disputed_inferences(),
                rep.equivocation_slashes(),
            );
            if rep.reputation_bps() != expected_bps {
                return Err(ReputationSnapshotError::InconsistentReputationBps {
                    validator_pubkey: pubkey_hex(rep.validator_pubkey()),
                    expected: expected_bps,
                    actual: rep.reputation_bps(),
                });
            }
        }
        let reputation_state_root = Self::compute_reputation_root(&reputations, min_bond)?;
        let jailed_set_root = Self::compute_jailed_root(&jailed_validators)?;
        Ok(Self {
            reputations,
            min_bond,
            jailed_validators,
            reputation_state_root,
            jailed_set_root,
        })
    }

    /// Retorna um snapshot vazio canônico (nenhum validador inscrito nem bloqueado).
    pub fn empty() -> Result<Self, ReputationSnapshotError> {
        Self::from_parts(BTreeMap::new(), BTreeSet::new())
    }

    fn compute_reputation_root(
        reputations: &BTreeMap<ValidatorPubkey, AgentReputation>,
        min_bond: u64,
    ) -> Result<Digest32, ReputationSnapshotError> {
        #[derive(Serialize)]
        struct ReputationRootPayload<'a> {
            min_bond: u64,
            reputations: &'a BTreeMap<ValidatorPubkey, AgentReputation>,
        }
        let payload = ReputationRootPayload {
            min_bond,
            reputations,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| ReputationSnapshotError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            REPUTATION_STATE_ROOT_DOMAIN,
            &encoded,
        ))
    }

    fn compute_jailed_root(
        jailed_validators: &BTreeSet<String>,
    ) -> Result<Digest32, ReputationSnapshotError> {
        let encoded = arkhe_core::to_canonical_cbor(jailed_validators)
            .map_err(|e| ReputationSnapshotError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(JAILED_SET_ROOT_DOMAIN, &encoded))
    }

    /// Revalida todas as entradas de reputação e ambas as raízes criptográficas do snapshot.
    pub fn validate(&self) -> Result<(), ReputationSnapshotError> {
        for (key, rep) in &self.reputations {
            if key != rep.validator_pubkey() {
                return Err(ReputationSnapshotError::ValidatorPubkeyKeyMismatch {
                    key: pubkey_hex(key),
                    validator_pubkey: pubkey_hex(rep.validator_pubkey()),
                });
            }
            let expected_bps = AgentReputation::compute_reputation_bps(
                rep.successful_inferences(),
                rep.disputed_inferences(),
                rep.equivocation_slashes(),
            );
            if rep.reputation_bps() != expected_bps {
                return Err(ReputationSnapshotError::InconsistentReputationBps {
                    validator_pubkey: pubkey_hex(rep.validator_pubkey()),
                    expected: expected_bps,
                    actual: rep.reputation_bps(),
                });
            }
        }
        let expected_rep_root = Self::compute_reputation_root(&self.reputations, self.min_bond)?;
        if self.reputation_state_root != expected_rep_root {
            return Err(ReputationSnapshotError::ReputationStateRootMismatch {
                expected: expected_rep_root,
                actual: self.reputation_state_root,
            });
        }
        let expected_jailed_root = Self::compute_jailed_root(&self.jailed_validators)?;
        if self.jailed_set_root != expected_jailed_root {
            return Err(ReputationSnapshotError::JailedSetRootMismatch {
                expected: expected_jailed_root,
                actual: self.jailed_set_root,
            });
        }
        Ok(())
    }

    pub fn min_bond(&self) -> u64 {
        self.min_bond
    }

    pub fn reputation_state_root(&self) -> Digest32 {
        self.reputation_state_root
    }

    pub fn jailed_set_root(&self) -> Digest32 {
        self.jailed_set_root
    }

    pub fn reputations(&self) -> &BTreeMap<ValidatorPubkey, AgentReputation> {
        &self.reputations
    }

    pub fn jailed_validators(&self) -> &BTreeSet<String> {
        &self.jailed_validators
    }

    pub fn get(&self, validator_pubkey: &ValidatorPubkey) -> Option<&AgentReputation> {
        self.reputations.get(validator_pubkey)
    }

    pub fn reputation_bps_or_default(&self, validator_pubkey: &ValidatorPubkey) -> u32 {
        self.reputations
            .get(validator_pubkey)
            .map_or(0, AgentReputation::reputation_bps)
    }

    pub fn is_eligible_at_epoch(
        &self,
        validator_pubkey: &ValidatorPubkey,
        current_epoch: u64,
        min_reputation_bps: u32,
    ) -> bool {
        let Some(record) = self.reputations.get(validator_pubkey) else {
            return false;
        };
        record.bonded_stake() >= self.min_bond
            && record.is_past_probation(current_epoch)
            && record.reputation_bps() >= min_reputation_bps
    }

    pub fn is_jailed(&self, agent_id: &str) -> bool {
        self.jailed_validators.contains(agent_id)
    }

    pub fn equivocation_slashes(&self, validator_pubkey: &ValidatorPubkey) -> u64 {
        self.reputations
            .get(validator_pubkey)
            .map_or(0, AgentReputation::equivocation_slashes)
    }

    pub fn is_slashed(&self, validator_pubkey: &ValidatorPubkey) -> bool {
        self.equivocation_slashes(validator_pubkey) > 0
    }
}

/// Amostra observacional de telemetria de peer (não assinada / não confiável).
///
/// Tipo estritamente disjunto de [`VerifiedReputationProof`]: serve exclusivamente
/// para observabilidade operacional (latência, disponibilidade, contadores locais
/// reportados) e **jamais** concede acesso à mutação de `reputation_bps` ou à
/// elegibilidade anti-Sybil em votação BFT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTelemetrySample {
    pub peer_pubkey: ValidatorPubkey,
    pub epoch: u64,
    pub observed_latency_ms: u64,
    pub reported_successes: u64,
    pub reported_disputes: u64,
    pub observed_at_unix: u64,
}

/// Classe de evento de reputação autenticado criptograficamente.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReputationProofKind {
    /// Inferências bem-sucedidas atestadas criptograficamente (`count >= 1`).
    InferenceSuccess { count: u64 },
    /// Inferências contestadas atestadas criptograficamente (`count >= 1`).
    InferenceDispute { count: u64 },
    /// Corte por equivocação BFT respaldado por [`EquivocationProof`] verificado.
    EquivocationSlash,
}

#[derive(Serialize)]
struct ReputationClaimSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_pubkey: &'a ValidatorPubkey,
    attestor_pubkey: &'a ValidatorPubkey,
    kind: ReputationProofKind,
    evidence_digest: &'a Digest32,
    nonce: u64,
}

/// Declaração serializável de atualização de reputação assinada com Ed25519.
///
/// Por si só ainda representa entrada externa não verificada; deve ser validada
/// por [`VerifiedReputationProof::verify_signed`] antes de alterar o estado anti-Sybil.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReputationClaim {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_pubkey: ValidatorPubkey,
    pub attestor_pubkey: ValidatorPubkey,
    pub kind: ReputationProofKind,
    pub evidence_digest: Digest32,
    pub nonce: u64,
    pub signature: Vec<u8>,
}

impl SignedReputationClaim {
    /// Calcula o resumo canônico com separação de domínio [`REPUTATION_PROOF_DOMAIN`]
    /// assinado pelo atestador Ed25519.
    pub fn signing_digest(&self) -> Result<Digest32, ReputationError> {
        let payload = ReputationClaimSigningPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_pubkey: &self.validator_pubkey,
            attestor_pubkey: &self.attestor_pubkey,
            kind: self.kind,
            evidence_digest: &self.evidence_digest,
            nonce: self.nonce,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(REPUTATION_PROOF_DOMAIN, &encoded))
    }

    /// Constrói e assina uma declaração de reputação com a chave Ed25519 do atestador.
    pub fn sign(
        chain_id: impl Into<String>,
        epoch: u64,
        validator_pubkey: ValidatorPubkey,
        kind: ReputationProofKind,
        evidence_digest: Digest32,
        nonce: u64,
        attestor_key: &SigningKey,
    ) -> Result<Self, ReputationError> {
        let mut claim = Self {
            chain_id: chain_id.into(),
            epoch,
            validator_pubkey,
            attestor_pubkey: attestor_key.verifying_key().to_bytes(),
            kind,
            evidence_digest,
            nonce,
            signature: Vec::new(),
        };
        let digest = claim.signing_digest()?;
        let sig: Signature = attestor_key.sign(digest.as_bytes());
        claim.signature = sig.to_bytes().to_vec();
        Ok(claim)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VerifiedReputationProofSource {
    SignedClaim(SignedReputationClaim),
    Equivocation(Box<EquivocationProof>),
}

/// Prova criptograficamente verificada para atualização de reputação anti-Sybil.
///
/// Tipo estritamente disjunto de [`PeerTelemetrySample`] e com campos privados:
/// só pode ser instanciado após verificação estrita de assinatura Ed25519
/// ([`Self::verify_signed`] / [`Self::sign_and_verify`]) ou verificação de
/// [`EquivocationProof`] ([`Self::from_equivocation_proof`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReputationProof {
    chain_id: String,
    epoch: u64,
    validator_pubkey: ValidatorPubkey,
    attestor_pubkey: Option<ValidatorPubkey>,
    kind: ReputationProofKind,
    evidence_digest: Digest32,
    proof_digest: Digest32,
    source: VerifiedReputationProofSource,
}

impl VerifiedReputationProof {
    /// Verifica estritamente uma [`SignedReputationClaim`] Ed25519 e produz uma
    /// [`VerifiedReputationProof`] imutável.
    ///
    /// Falha fechado se a chave do validador ou do atestador for inválida, se a
    /// contagem for zero, se houver auto-atestação em [`ReputationProofKind::InferenceSuccess`],
    /// se o tipo for [`ReputationProofKind::EquivocationSlash`] sem [`EquivocationProof`],
    /// ou se `verify_strict` rejeitar a assinatura Ed25519.
    pub fn verify_signed(claim: SignedReputationClaim) -> Result<Self, ReputationError> {
        VerifyingKey::from_bytes(&claim.validator_pubkey)
            .map_err(|_| ReputationError::InvalidValidatorPubkey)?;
        let attestor_vk = VerifyingKey::from_bytes(&claim.attestor_pubkey)
            .map_err(|_| ReputationError::InvalidAttestorPubkey)?;

        match claim.kind {
            ReputationProofKind::InferenceSuccess { count } => {
                if count == 0 {
                    return Err(ReputationError::ZeroProofCount);
                }
                if claim.attestor_pubkey == claim.validator_pubkey {
                    return Err(ReputationError::SelfAttestationForbidden);
                }
            }
            ReputationProofKind::InferenceDispute { count } => {
                if count == 0 {
                    return Err(ReputationError::ZeroProofCount);
                }
            }
            ReputationProofKind::EquivocationSlash => {
                return Err(ReputationError::EquivocationProofRejected(
                    "corte por equivocação exige EquivocationProof verificado via from_equivocation_proof"
                        .into(),
                ));
            }
        }

        let sig_bytes: [u8; 64] = claim
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ReputationError::InvalidProofSignature)?;
        let signature = Signature::from_bytes(&sig_bytes);
        let digest = claim.signing_digest()?;
        attestor_vk
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| ReputationError::InvalidProofSignature)?;

        Ok(Self {
            chain_id: claim.chain_id.clone(),
            epoch: claim.epoch,
            validator_pubkey: claim.validator_pubkey,
            attestor_pubkey: Some(claim.attestor_pubkey),
            kind: claim.kind,
            evidence_digest: claim.evidence_digest,
            proof_digest: digest,
            source: VerifiedReputationProofSource::SignedClaim(claim),
        })
    }

    /// Assina e verifica imediatamente uma prova de reputação com a chave Ed25519 do atestador.
    pub fn sign_and_verify(
        chain_id: impl Into<String>,
        epoch: u64,
        validator_pubkey: ValidatorPubkey,
        kind: ReputationProofKind,
        evidence_digest: Digest32,
        nonce: u64,
        attestor_key: &SigningKey,
    ) -> Result<Self, ReputationError> {
        let claim = SignedReputationClaim::sign(
            chain_id,
            epoch,
            validator_pubkey,
            kind,
            evidence_digest,
            nonce,
            attestor_key,
        )?;
        Self::verify_signed(claim)
    }

    /// Constrói uma [`VerifiedReputationProof`] a partir de uma [`EquivocationProof`]
    /// validada contra `validator_set`.
    pub fn from_equivocation_proof(
        validator_set: &ValidatorSet,
        proof: EquivocationProof,
    ) -> Result<Self, ReputationError> {
        proof
            .verify(validator_set)
            .map_err(|e| ReputationError::EquivocationProofRejected(e.to_string()))?;
        let validator_pubkey =
            *validator_set
                .validators()
                .get(&proof.voter_id)
                .ok_or_else(|| {
                    ReputationError::EquivocationProofRejected(format!(
                        "validador '{}' ausente no ValidatorSet",
                        proof.voter_id
                    ))
                })?;
        Ok(Self {
            chain_id: proof.chain_id.clone(),
            epoch: proof.epoch,
            validator_pubkey,
            attestor_pubkey: None,
            kind: ReputationProofKind::EquivocationSlash,
            evidence_digest: proof.proof_hash,
            proof_digest: proof.proof_hash,
            source: VerifiedReputationProofSource::Equivocation(Box::new(proof)),
        })
    }

    /// Revalida as invariantes criptográficas da prova em profundidade.
    pub fn verify(&self) -> Result<(), ReputationError> {
        match &self.source {
            VerifiedReputationProofSource::SignedClaim(claim) => {
                let rechecked = Self::verify_signed(claim.clone())?;
                if rechecked.proof_digest != self.proof_digest {
                    return Err(ReputationError::InvalidProofSignature);
                }
                Ok(())
            }
            VerifiedReputationProofSource::Equivocation(eq_proof) => {
                if eq_proof.proof_hash != self.proof_digest {
                    return Err(ReputationError::EquivocationProofRejected(
                        "resumo da prova de equivocação divergente".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn validator_pubkey(&self) -> &ValidatorPubkey {
        &self.validator_pubkey
    }

    pub fn attestor_pubkey(&self) -> Option<&ValidatorPubkey> {
        self.attestor_pubkey.as_ref()
    }

    pub fn kind(&self) -> ReputationProofKind {
        self.kind
    }

    pub fn evidence_digest(&self) -> Digest32 {
        self.evidence_digest
    }

    pub fn proof_digest(&self) -> Digest32 {
        self.proof_digest
    }

    pub fn equivocation_proof(&self) -> Option<&EquivocationProof> {
        match &self.source {
            VerifiedReputationProofSource::Equivocation(proof) => Some(proof),
            VerifiedReputationProofSource::SignedClaim(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn gen_pubkey() -> ValidatorPubkey {
        SigningKey::generate(&mut OsRng).verifying_key().to_bytes()
    }

    #[test]
    fn test_bonded_enrollment_starts_at_zero_and_unknown_returns_zero() {
        let mut tracker = AgentReputationTracker::new();
        let unknown_pk = gen_pubkey();
        assert_eq!(tracker.reputation_bps_or_default(&unknown_pk), 0);
        assert_eq!(tracker.effective_reputation_bps(&unknown_pk, 10), 0);
        assert!(!tracker.is_eligible_at_epoch(
            &unknown_pk,
            10,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));

        // Under-bonded enrollment fails closed
        let pk = gen_pubkey();
        assert_eq!(
            tracker.enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND - 1, 1),
            Err(ReputationError::InsufficientBond {
                provided: DEFAULT_MIN_VALIDATOR_BOND - 1,
                required: DEFAULT_MIN_VALIDATOR_BOND,
            })
        );

        // Newly bonded validator starts at 0 bps and is in probation during epoch 1
        let rep = tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 1)
            .unwrap();
        assert_eq!(rep.validator_pubkey(), &pk);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);
        assert_eq!(rep.reputation_score(), 1.0);

        // Still in probation at epoch 1 -> effective reputation is 0
        assert_eq!(tracker.effective_reputation_bps(&pk, 1), 0);
        assert!(!tracker.is_eligible_at_epoch(&pk, 1, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS));
        // Eligible at epoch 2 after probation delay
        assert_eq!(tracker.effective_reputation_bps(&pk, 2), MAX_REPUTATION_BPS);
        assert!(tracker.is_eligible_at_epoch(&pk, 2, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS));

        tracker.get_mut(&pk).unwrap().record_dispute();
        let rep = tracker.get(&pk).unwrap();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 1_666);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);
    }

    #[test]
    fn test_reputation_canonical_cbor_roundtrip_and_snapshot_digest() {
        let mut tracker = AgentReputationTracker::new();
        let pk = gen_pubkey();
        let rep = tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        rep.record_success();
        rep.record_success();
        rep.record_dispute();
        let expected_rep = rep.clone();

        let encoded = arkhe_core::to_canonical_cbor(&expected_rep).unwrap();
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded).unwrap();
        assert_eq!(expected_rep, decoded);
        assert_eq!(decoded.reputation_bps(), 2_857);

        let snap = tracker.snapshot(1).unwrap();
        let snap_bytes = snap.to_canonical_cbor().unwrap();
        let verified_snap = ReputationSnapshot::from_canonical_cbor_verified(&snap_bytes).unwrap();
        let restored = verified_snap.verify_and_restore().unwrap();
        assert_eq!(restored, tracker);

        // Tampering with snapshot state_digest must fail verification
        let mut tampered_snap = snap.clone();
        tampered_snap.epoch += 1;
        assert!(matches!(
            tampered_snap.verify_and_restore(),
            Err(ReputationError::SnapshotDigestMismatch { .. })
        ));
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow_and_roundtrips_canonical_cbor() {
        let pk = gen_pubkey();
        let mut rep = AgentReputation::new_bonded(pk, DEFAULT_MIN_VALIDATOR_BOND, 0, 1).unwrap();
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        let encoded = arkhe_core::to_canonical_cbor(&rep)
            .expect("AgentReputation must serialize to canonical CBOR without floats");
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded)
            .expect("AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded, rep);

        // Also test u64::MAX successes + u64::MAX disputes
        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 1_666);

        let encoded_max = arkhe_core::to_canonical_cbor(&rep)
            .expect("maxed AgentReputation must serialize to canonical CBOR");
        let decoded_max: AgentReputation = arkhe_core::from_canonical_cbor(&encoded_max)
            .expect("maxed AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded_max, rep);
    }

    #[test]
    fn test_reputation_deserialization_rejects_out_of_bounds_and_forged_bps() {
        #[derive(Serialize)]
        struct ForgedReputation {
            validator_pubkey: ValidatorPubkey,
            bonded_stake: u64,
            enrolled_epoch: u64,
            probation_epochs: u64,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        let pk = gen_pubkey();
        let out_of_bounds = ForgedReputation {
            validator_pubkey: pk,
            bonded_stake: DEFAULT_MIN_VALIDATOR_BOND,
            enrolled_epoch: 0,
            probation_epochs: 1,
            successful_inferences: 100,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS + 1,
        };
        let encoded = arkhe_core::to_canonical_cbor(&out_of_bounds).unwrap();
        assert!(arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded).is_err());

        // Forged 10,000 bps on a slashed or zero-success validator must fail deserialization
        let forged_score = ForgedReputation {
            validator_pubkey: pk,
            bonded_stake: DEFAULT_MIN_VALIDATOR_BOND,
            enrolled_epoch: 0,
            probation_epochs: 1,
            successful_inferences: 100,
            disputed_inferences: 1,
            equivocation_slashes: 1,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        let encoded_forged = arkhe_core::to_canonical_cbor(&forged_score).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded_forged).is_err(),
            "Desserialização de AgentReputation com reputation_bps forjado deve falhar"
        );
    }

    #[test]
    fn test_equivocation_slash_drops_veteran_reputation_and_bond_by_at_least_50_percent() {
        let pk = gen_pubkey();
        let mut rep = AgentReputation::new_bonded(pk, DEFAULT_MIN_VALIDATOR_BOND, 0, 1).unwrap();
        rep.record_successes(10_000);
        let before = rep.reputation_bps();
        assert_eq!(before, MAX_REPUTATION_BPS);

        rep.slash_equivocation();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.equivocation_slashes(), 1);
        assert_eq!(rep.bonded_stake(), DEFAULT_MIN_VALIDATOR_BOND / 2);
        assert!(
            rep.reputation_bps() <= before / 2,
            "Corte de equivocação deve reduzir reputação em pelo menos 50% (antes={}, depois={})",
            before,
            rep.reputation_bps()
        );
    }

    #[test]
    fn test_reputation_deserialization_rejects_forged_reputation_bps() {
        #[derive(Serialize)]
        struct ForgedReputation {
            validator_pubkey: ValidatorPubkey,
            bonded_stake: u64,
            enrolled_epoch: u64,
            probation_epochs: u64,
            successful_inferences: u64,
            disputed_inferences: u64,
            equivocation_slashes: u64,
            reputation_bps: u32,
        }

        let pk = gen_pubkey();
        // Pontuação inflada apesar de disputas registradas
        let forged_disputed = ForgedReputation {
            validator_pubkey: pk,
            bonded_stake: DEFAULT_MIN_VALIDATOR_BOND,
            enrolled_epoch: 0,
            probation_epochs: 1,
            successful_inferences: 1,
            disputed_inferences: 10,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        let encoded_cbor = arkhe_core::to_canonical_cbor(&forged_disputed).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded_cbor).is_err(),
            "Desserialização CBOR de reputation_bps forjado deve falhar"
        );
        let encoded_json = serde_json::to_string(&forged_disputed).unwrap();
        assert!(
            serde_json::from_str::<AgentReputation>(&encoded_json).is_err(),
            "Desserialização JSON de reputation_bps forjado deve falhar"
        );

        // Pontuação inflada ignorando corte de equivocação
        let forged_slashed = ForgedReputation {
            validator_pubkey: pk,
            bonded_stake: DEFAULT_MIN_VALIDATOR_BOND,
            enrolled_epoch: 0,
            probation_epochs: 1,
            successful_inferences: 100,
            disputed_inferences: 1,
            equivocation_slashes: 1,
            reputation_bps: 9_523, // base_bps sem o deslocamento >> 1
        };
        let encoded_slashed = arkhe_core::to_canonical_cbor(&forged_slashed).unwrap();
        assert!(
            arkhe_core::from_canonical_cbor::<AgentReputation>(&encoded_slashed).is_err(),
            "Desserialização deve rejeitar reputation_bps que ignora equivocation_slashes"
        );
    }

    #[test]
    fn test_reputation_state_snapshot_root_covers_min_bond() {
        let mut tracker = AgentReputationTracker::new();
        let pk = gen_pubkey();
        let rep = tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        rep.record_success();

        let snap_a = ReputationStateSnapshot::from_parts_with_min_bond(
            tracker.reputations().clone(),
            DEFAULT_MIN_VALIDATOR_BOND,
            BTreeSet::new(),
        )
        .unwrap();
        let snap_b = ReputationStateSnapshot::from_parts_with_min_bond(
            tracker.reputations().clone(),
            DEFAULT_MIN_VALIDATOR_BOND + 1,
            BTreeSet::new(),
        )
        .unwrap();

        assert_ne!(
            snap_a.reputation_state_root(),
            snap_b.reputation_state_root(),
            "reputation_state_root deve cobrir min_bond para impedir adulteração de snapshot"
        );

        let mut tampered = snap_a.clone();
        tampered.min_bond = 0;
        assert!(matches!(
            tampered.validate(),
            Err(ReputationSnapshotError::ReputationStateRootMismatch { .. })
        ));
    }

    #[test]
    fn test_verified_reputation_proof_rejects_unsigned_forged_and_self_attested_claims() {
        let validator_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let validator_pk = validator_sk.verifying_key().to_bytes();
        let attestor_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let evidence = arkhe_core::hash_blake3(b"inference-evidence-1");

        // 1. Declaração sem assinatura (telemetria / assinatura vazia) falha fechado
        let unsigned_claim = SignedReputationClaim {
            chain_id: "arkhe-test".into(),
            epoch: 1,
            validator_pubkey: validator_pk,
            attestor_pubkey: attestor_sk.verifying_key().to_bytes(),
            kind: ReputationProofKind::InferenceSuccess { count: 1 },
            evidence_digest: evidence,
            nonce: 1,
            signature: Vec::new(),
        };
        assert_eq!(
            VerifiedReputationProof::verify_signed(unsigned_claim),
            Err(ReputationError::InvalidProofSignature)
        );

        // 2. Assinatura adulterada falha fechado
        let mut tampered = SignedReputationClaim::sign(
            "arkhe-test",
            1,
            validator_pk,
            ReputationProofKind::InferenceSuccess { count: 1 },
            evidence,
            2,
            &attestor_sk,
        )
        .unwrap();
        tampered.signature[0] ^= 0xFF;
        assert_eq!(
            VerifiedReputationProof::verify_signed(tampered),
            Err(ReputationError::InvalidProofSignature)
        );

        // 3. Auto-atestação do próprio validador para elevar reputação é bloqueada
        assert_eq!(
            VerifiedReputationProof::sign_and_verify(
                "arkhe-test",
                1,
                validator_pk,
                ReputationProofKind::InferenceSuccess { count: 5 },
                evidence,
                3,
                &validator_sk,
            ),
            Err(ReputationError::SelfAttestationForbidden)
        );

        // 4. Contagem zero é rejeitada
        assert_eq!(
            VerifiedReputationProof::sign_and_verify(
                "arkhe-test",
                1,
                validator_pk,
                ReputationProofKind::InferenceSuccess { count: 0 },
                evidence,
                4,
                &attestor_sk,
            ),
            Err(ReputationError::ZeroProofCount)
        );

        // 5. Prova válida assinada por atestador aplica corretamente no rastreador
        let valid_proof = VerifiedReputationProof::sign_and_verify(
            "arkhe-test",
            1,
            validator_pk,
            ReputationProofKind::InferenceSuccess { count: 2 },
            evidence,
            5,
            &attestor_sk,
        )
        .unwrap();

        let mut tracker = AgentReputationTracker::new();
        tracker
            .enroll_validator(validator_pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        let updated = tracker.apply_verified_proof(&valid_proof).unwrap();
        assert_eq!(updated.successful_inferences(), 2);
        assert_eq!(updated.reputation_bps(), MAX_REPUTATION_BPS);
    }
}
