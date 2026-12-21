use crate::gate::GovernanceExecutionPermit;
use crate::proposal::{ProposalScope, ProposalVerdict, SelfImprovementProposal};
#[cfg(test)]
use crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
use crate::reputation::{AgentReputationTracker, ReputationSnapshotError, ReputationStateSnapshot};
use arkhe_ann_spec::{
    compute_bundle_header_digest, RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy,
    WindingAccumulatorState,
};
use arkhe_consensus_core::{
    CertifiedVote as CoreCertifiedVote, ConsensusCoreError,
    QuorumCertificate as CoreQuorumCertificate, ValidatorSet as CoreValidatorSet,
};
use arkhe_core::Digest32;
use arkhe_crypto::{DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_rsi_verifier::{
    CanonicalRsiVerifier, RsiEvidenceVerifier, RsiVerificationPolicy as VerifierPolicy,
    RsiVerifierError, SignedRsiEvidenceEnvelope,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const VALIDATOR_SET_DOMAIN: &str = "ARKHE:OPENCLAW:VALIDATOR_SET:v1";
pub const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v2";
pub const QUORUM_CERTIFICATE_DOMAIN: &str = "ARKHE:OPENCLAW:QUORUM_CERTIFICATE:v1";
pub const EQUIVOCATION_PROOF_DOMAIN: &str = "ARKHE:OPENCLAW:EQUIVOCATION_PROOF:v1";
pub const BFT_APPROVAL_RECEIPT_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_APPROVAL_RECEIPT:v2";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    #[error("O simulador BFT requer pelo menos um validador registrado")]
    ZeroValidators,
    #[error("Limite bizantino excedido: byzantine_nodes ({byzantine_nodes}) * 3 >= total_nodes ({total_nodes})")]
    ByzantineThresholdExceeded {
        byzantine_nodes: usize,
        total_nodes: usize,
    },
    #[error("Identificador de validador duplicado no conjunto: {0}")]
    DuplicateVoterId(String),
    #[error("Chave pública Ed25519 duplicada para o validador '{voter_id}' (já registrada para '{existing_voter_id}')")]
    DuplicateVerifyingKey {
        voter_id: String,
        existing_voter_id: String,
    },
    #[error("Chave pública Ed25519 inválida para o validador: {voter_id}")]
    InvalidVerifyingKey { voter_id: String },
    #[error("Resumo do conjunto de validadores divergente: esperado {expected}, obtido {actual}")]
    ValidatorSetHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Estouro aritmético ao avançar a época do conjunto de validadores")]
    EpochOverflow,
    #[error("Identificador de cadeia divergente: esperado '{expected}', obtido '{actual}'")]
    ChainIdMismatch { expected: String, actual: String },
    #[error("Época divergente: esperado {expected}, obtido {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("Conjunto de validadores divergente: esperado {expected}, obtido {actual}")]
    ValidatorSetMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Validador não registrado: {0}")]
    UnregisteredVoter(String),
    #[error("Validador bloqueado por equivocação na época atual: {voter_id}")]
    ValidatorJailed { voter_id: String },
    #[error("Validador penalizado por equivocação (equivocation_slashes={equivocation_slashes} > 0): {voter_id}")]
    ValidatorSlashed {
        voter_id: String,
        equivocation_slashes: u64,
    },
    #[error("Snapshot de reputação inválido: {0}")]
    InvalidReputationSnapshot(#[from] ReputationSnapshotError),
    #[error("reputation_state_root do snapshot diverge do comprometido: esperado {expected}, obtido {actual}")]
    ReputationStateRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error(
        "jailed_set_root do snapshot diverge do comprometido: esperado {expected}, obtido {actual}"
    )]
    JailedSetRootMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Falha do portão de governança ao emitir envelope assinado v2: {0}")]
    GovernanceGate(String),
    #[error(
        "Reputação insuficiente para o validador '{voter_id}': {reputation_bps} bps < mínimo exigido {min_required_bps} bps"
    )]
    InsufficientReputation {
        voter_id: String,
        reputation_bps: u32,
        min_required_bps: u32,
    },
    #[error(
        "Segurança bizantina comprometida: validadores ativos elegíveis ({active_validators}) abaixo do mínimo seguro 3f+1 ({required_minimum}, f={byzantine_nodes})"
    )]
    InsufficientActiveValidators {
        active_validators: usize,
        required_minimum: usize,
        byzantine_nodes: usize,
    },
    #[error("O voto não está assinado (assinatura vazia)")]
    UnsignedVote,
    #[error("Assinatura Ed25519 malformada: esperado {expected} bytes, obtido {actual}")]
    MalformedSignature { expected: usize, actual: usize },
    #[error("Assinatura Ed25519 inválida para o validador: {voter_id}")]
    InvalidSignature { voter_id: String },
    #[error("Equivocação detectada para o validador '{voter_id}' na proposta {proposal_id} na rodada {round}")]
    EquivocationDetected {
        voter_id: String,
        proposal_id: Digest32,
        round: u64,
    },
    #[error("Quórum insuficiente no certificado: necessário {required}, obtido {actual}")]
    InsufficientQuorum { required: usize, actual: usize },
    #[error("Voto duplicado no certificado de quórum para o validador: {voter_id}")]
    DuplicateVoteInCertificate { voter_id: String },
    #[error("Voto incompatível com o certificado de quórum para o validador: {voter_id}")]
    InvalidCertificateVote { voter_id: String },
    #[error("Veredito conflitante no certificado de quórum para o validador: {voter_id}")]
    ConflictingVerdictInCertificate { voter_id: String },
    #[error("Resumo do certificado de quórum divergente: esperado {expected}, obtido {actual}")]
    CertificateHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Prova de equivocação inválida: {0}")]
    InvalidEquivocationProof(String),
    #[error("Resumo da prova de equivocação divergente: esperado {expected}, obtido {actual}")]
    EquivocationProofHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
    #[error("A política RSI exige pelo menos uma chave pública confiável de telemetria")]
    EmptyTrustedPubkeys,
    #[error("A governança RSI não está configurada neste simulador BFT")]
    GovernanceNotConfigured,
    #[error("O identificador proposal_id não corresponde ao resumo canônico da proposta")]
    ProposalIdMismatch,
    #[error("Resumo eval_verdict_hash divergente do acumulador RSI verificado: esperado {expected}, obtido {actual}")]
    EvalVerdictHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Evidência RSI inválida: {0}")]
    InvalidRsiEvidence(#[from] RsiEvidenceError),
    #[error("Verificação de envelope/política RSI rejeitada: {0}")]
    RsiVerification(RsiVerifierError),
    #[error("A proposta {0} não foi admitida com evidência RSI verificada antes da votação BFT")]
    ProposalNotAdmitted(Digest32),
    #[error("A proposta {proposal_id} na rodada {round} não atingiu FinalizedCommit")]
    ProposalNotCommitted { proposal_id: Digest32, round: u64 },
    #[error("Escopo divergente: esperado {expected:?}, obtido {actual:?}")]
    ScopeMismatch {
        expected: ProposalScope,
        actual: ProposalScope,
    },
    #[error(
        "Violação da Invariante I-07: a proposta {proposal_id} de escopo protegido {scope:?} exige GovernanceExecutionPermit verificado por quórum humano"
    )]
    HumanQuorumRequired {
        proposal_id: Digest32,
        scope: ProposalScope,
    },
    #[error(
        "Violação da Invariante I-07: a proposta {proposal_id} com escopo protegido {scope:?} exige um GovernanceExecutionPermit de quórum humano verificado"
    )]
    HumanQuorumPermitRequired {
        proposal_id: Digest32,
        scope: ProposalScope,
    },
    #[error("GovernanceExecutionPermit inválido ou incompatível com a proposta confirmada: {0}")]
    InvalidExecutionPermit(String),
    #[error("Assinatura híbrida do recibo de aprovação BFT inválida: {0}")]
    InvalidHybridReceiptSignature(String),
    #[error("Rodada BFT em estado HOLD para a proposta {proposal_id} na rodada {round}: {reason}")]
    RoundInHold {
        proposal_id: Digest32,
        round: u64,
        reason: String,
    },
    #[error("Envelope operacional BFT inválido: {0}")]
    InvalidOperationalEnvelope(String),
}

fn map_consensus_core_error(err: ConsensusCoreError) -> BftError {
    match err {
        ConsensusCoreError::ZeroValidators => BftError::ZeroValidators,
        ConsensusCoreError::ByzantineThresholdExceeded {
            byzantine_nodes,
            total_nodes,
        } => BftError::ByzantineThresholdExceeded {
            byzantine_nodes,
            total_nodes,
        },
        ConsensusCoreError::DuplicateValidatorId(id) => BftError::DuplicateVoterId(id),
        ConsensusCoreError::DuplicateVerifyingKey {
            voter_id,
            existing_voter_id,
        } => BftError::DuplicateVerifyingKey {
            voter_id,
            existing_voter_id,
        },
        ConsensusCoreError::InvalidVerifyingKey { voter_id } => {
            BftError::InvalidVerifyingKey { voter_id }
        }
        ConsensusCoreError::ValidatorSetHashMismatch => BftError::ValidatorSetHashMismatch {
            expected: Digest32::ZERO,
            actual: Digest32::ZERO,
        },
        ConsensusCoreError::EpochOverflow => BftError::EpochOverflow,
        ConsensusCoreError::ChainIdMismatch { expected, actual } => {
            BftError::ChainIdMismatch { expected, actual }
        }
        ConsensusCoreError::EpochMismatch { expected, actual } => {
            BftError::EpochMismatch { expected, actual }
        }
        ConsensusCoreError::ValidatorSetMismatch => BftError::ValidatorSetMismatch {
            expected: Digest32::ZERO,
            actual: Digest32::ZERO,
        },
        ConsensusCoreError::UnregisteredVoter(id) => BftError::UnregisteredVoter(id),
        ConsensusCoreError::UnsignedVote => BftError::UnsignedVote,
        ConsensusCoreError::MalformedSignature { expected, actual } => {
            BftError::MalformedSignature { expected, actual }
        }
        ConsensusCoreError::InvalidSignature { voter_id } => {
            BftError::InvalidSignature { voter_id }
        }
        ConsensusCoreError::InsufficientQuorum { required, actual } => {
            BftError::InsufficientQuorum { required, actual }
        }
        ConsensusCoreError::DuplicateVoteInCertificate { voter_id } => {
            BftError::DuplicateVoteInCertificate { voter_id }
        }
        ConsensusCoreError::InvalidCertificateVote { voter_id } => {
            BftError::InvalidCertificateVote { voter_id }
        }
        ConsensusCoreError::ConflictingVerdictInCertificate { voter_id } => {
            BftError::ConflictingVerdictInCertificate { voter_id }
        }
        ConsensusCoreError::CertificateHashMismatch => BftError::CertificateHashMismatch {
            expected: Digest32::ZERO,
            actual: Digest32::ZERO,
        },
        ConsensusCoreError::MaxRoundExceeded { .. }
        | ConsensusCoreError::InvalidBond(_)
        | ConsensusCoreError::InvalidEquivocationEvidence(_)
        | ConsensusCoreError::Serialization(_) => BftError::SerializationError(err.to_string()),
    }
}

#[derive(Serialize)]
struct ValidatorSetHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &'a BTreeMap<String, [u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSet {
    chain_id: String,
    epoch: u64,
    byzantine_nodes: usize,
    validators: BTreeMap<String, [u8; 32]>,
    validator_set_hash: Digest32,
}

impl ValidatorSet {
    /// Creates a validated, domain-bound `ValidatorSet`.
    ///
    /// Enforces ADR-017 (`docs/adr/ADR-017-bft-limits.md`) and BFT safety invariants:
    /// - `total_nodes > 0`
    /// - `3 * byzantine_nodes < total_nodes`
    /// - unique `voter_id` entries
    /// - unique 32-byte Ed25519 `VerifyingKey` entries
    pub fn new(
        chain_id: impl Into<String>,
        epoch: u64,
        validators: impl IntoIterator<Item = (String, VerifyingKey)>,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        let chain_id = chain_id.into();
        let mut canonical_validators = BTreeMap::new();
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::new();

        for (voter_id, verifying_key) in validators {
            if canonical_validators.contains_key(&voter_id) {
                return Err(BftError::DuplicateVoterId(voter_id));
            }
            let key_bytes = verifying_key.to_bytes();
            if let Some(existing_voter_id) = seen_keys.insert(key_bytes, voter_id.clone()) {
                return Err(BftError::DuplicateVerifyingKey {
                    voter_id,
                    existing_voter_id,
                });
            }
            canonical_validators.insert(voter_id, key_bytes);
        }

        let total_nodes = canonical_validators.len();
        if total_nodes == 0 {
            return Err(BftError::ZeroValidators);
        }
        if byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(BftError::ByzantineThresholdExceeded {
                byzantine_nodes,
                total_nodes,
            });
        }

        let validator_set_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            byzantine_nodes,
            &canonical_validators,
        )?;

        Ok(Self {
            chain_id,
            epoch,
            byzantine_nodes,
            validators: canonical_validators,
            validator_set_hash,
        })
    }

    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        byzantine_nodes: usize,
        validators: &BTreeMap<String, [u8; 32]>,
    ) -> Result<Digest32, BftError> {
        let payload = ValidatorSetHashPayload {
            chain_id,
            epoch,
            byzantine_nodes,
            validators,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(VALIDATOR_SET_DOMAIN, &encoded))
    }

    /// Re-validates all invariants and canonical hash (protects deserialized `ValidatorSet`s).
    pub fn validate(&self) -> Result<(), BftError> {
        let total_nodes = self.validators.len();
        if total_nodes == 0 {
            return Err(BftError::ZeroValidators);
        }
        if self
            .byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: self.byzantine_nodes,
                total_nodes,
            });
        }

        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::with_capacity(total_nodes);
        for (voter_id, key_bytes) in &self.validators {
            VerifyingKey::from_bytes(key_bytes).map_err(|_| BftError::InvalidVerifyingKey {
                voter_id: voter_id.clone(),
            })?;
            if let Some(existing_voter_id) = seen_keys.insert(*key_bytes, voter_id.clone()) {
                return Err(BftError::DuplicateVerifyingKey {
                    voter_id: voter_id.clone(),
                    existing_voter_id,
                });
            }
        }

        let expected_hash = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            self.byzantine_nodes,
            &self.validators,
        )?;
        if self.validator_set_hash != expected_hash {
            return Err(BftError::ValidatorSetHashMismatch {
                expected: expected_hash,
                actual: self.validator_set_hash,
            });
        }

        Ok(())
    }

    /// Produces a rotated `ValidatorSet` for `epoch + 1`, excluding any slashed/jailed voters.
    pub fn next_epoch(
        &self,
        excluded_voters: &HashSet<String>,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        self.validate()?;
        let next_epoch = self.epoch.checked_add(1).ok_or(BftError::EpochOverflow)?;
        let mut next_validators = Vec::with_capacity(self.validators.len());
        for (voter_id, key_bytes) in &self.validators {
            if !excluded_voters.contains(voter_id) {
                let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                    BftError::InvalidVerifyingKey {
                        voter_id: voter_id.clone(),
                    }
                })?;
                next_validators.push((voter_id.clone(), vk));
            }
        }
        Self::new(
            self.chain_id.clone(),
            next_epoch,
            next_validators,
            byzantine_nodes,
        )
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn byzantine_nodes(&self) -> usize {
        self.byzantine_nodes
    }

    pub fn total_nodes(&self) -> usize {
        self.validators.len()
    }

    pub fn quorum(&self) -> usize {
        let total = self.validators.len();
        total.saturating_mul(2) / 3 + 1
    }

    /// Constrói o [`CoreValidatorSet`] canônico de `arkhe-consensus-core` correspondente a este conjunto.
    pub fn to_consensus_core(&self) -> Result<CoreValidatorSet, BftError> {
        self.validate()?;
        CoreValidatorSet::from_raw_keys(
            self.chain_id.clone(),
            self.epoch,
            self.validators.iter().map(|(id, pk)| (id.clone(), *pk)),
            self.byzantine_nodes,
        )
        .map_err(map_consensus_core_error)
    }

    pub fn validator_set_hash(&self) -> Digest32 {
        self.validator_set_hash
    }

    pub fn contains_voter(&self, voter_id: &str) -> bool {
        self.validators.contains_key(voter_id)
    }

    pub fn verifying_key(&self, voter_id: &str) -> Result<VerifyingKey, BftError> {
        let key_bytes = self
            .validators
            .get(voter_id)
            .ok_or_else(|| BftError::UnregisteredVoter(voter_id.to_string()))?;
        VerifyingKey::from_bytes(key_bytes).map_err(|_| BftError::InvalidVerifyingKey {
            voter_id: voter_id.to_string(),
        })
    }

    pub fn validators(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.validators
    }

    /// Retorna os 32 bytes da chave pública Ed25519 registrada para `voter_id`, se existir.
    pub fn pubkey_bytes(&self, voter_id: &str) -> Option<[u8; 32]> {
        self.validators.get(voter_id).copied()
    }

    /// Conta quantos validadores deste conjunto não estão bloqueados, não sofreram corte
    /// por equivocação, possuem garantia mínima, concluíram o período probatório da época atual
    /// e atingem `min_reputation_bps`.
    pub fn eligible_validator_count(
        &self,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
    ) -> usize {
        self.validators
            .iter()
            .filter(|(voter_id, pubkey)| {
                !jailed_validators.contains(*voter_id)
                    && reputation
                        .get(pubkey)
                        .is_some_and(|rep| rep.equivocation_slashes() == 0)
                    && reputation.is_eligible_at_epoch(pubkey, self.epoch, min_reputation_bps)
            })
            .count()
    }

    /// Conta quantos validadores deste conjunto são elegíveis segundo um `ReputationStateSnapshot` canônico.
    pub fn eligible_validator_count_from_snapshot(
        &self,
        snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
    ) -> usize {
        self.validators
            .iter()
            .filter(|(voter_id, pubkey)| {
                !snapshot.is_jailed(voter_id)
                    && !snapshot.is_slashed(pubkey)
                    && snapshot.is_eligible_at_epoch(pubkey, self.epoch, min_reputation_bps)
            })
            .count()
    }

    /// Garante que o número de validadores ativos elegíveis preserva o limite bizantino `3f + 1`
    /// e ainda permite formar o quórum do conjunto.
    pub fn check_active_byzantine_safety(&self, active_validators: usize) -> Result<(), BftError> {
        let min_byzantine = self
            .byzantine_nodes
            .checked_mul(3)
            .and_then(|b3| b3.checked_add(1))
            .unwrap_or(usize::MAX);
        let required_minimum = min_byzantine.max(self.quorum());
        if active_validators < required_minimum {
            return Err(BftError::InsufficientActiveValidators {
                active_validators,
                required_minimum,
                byzantine_nodes: self.byzantine_nodes,
            });
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct VoteSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    voter_id: &'a str,
    proposal_id: &'a Digest32,
    approve: bool,
    round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub voter_id: String,
    pub proposal_id: Digest32,
    pub approve: bool,
    pub round: u64,
    pub signature: Vec<u8>,
    /// Assinatura Ed25519 canônica sobre [`CoreCertifiedVote`] para verificação offline
    /// direta via `arkhe-consensus-core`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consensus_core_signature: Vec<u8>,
}

impl BftVote {
    /// Computes the domain-separated canonical CBOR digest for signing/verifying a vote.
    pub fn signing_digest(&self) -> Result<Digest32, BftError> {
        let payload = VoteSigningPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            voter_id: &self.voter_id,
            proposal_id: &self.proposal_id,
            approve: self.approve,
            round: self.round,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(BFT_VOTE_DOMAIN, &encoded))
    }

    /// Creates a new Ed25519-signed `BftVote` bound to `validator_set` (producing both
    /// the OpenCLAW CBOR signature and the canonical `arkhe-consensus-core` signature).
    pub fn new_signed(
        validator_set: &ValidatorSet,
        voter_id: String,
        proposal_id: Digest32,
        approve: bool,
        round: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, BftError> {
        let core_vs = validator_set.to_consensus_core()?;
        let core_vote = CoreCertifiedVote::new_signed(
            &core_vs,
            voter_id.clone(),
            round,
            0,
            *proposal_id.as_bytes(),
            approve,
            signing_key,
        )
        .map_err(map_consensus_core_error)?;
        let mut vote = Self {
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
            voter_id,
            proposal_id,
            approve,
            round,
            signature: Vec::new(),
            consensus_core_signature: core_vote.signature,
        };
        let digest = vote.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        vote.signature = sig.to_bytes().to_vec();
        Ok(vote)
    }

    /// Converte este voto para o formato canônico [`CoreCertifiedVote`] de `arkhe-consensus-core`.
    pub fn to_consensus_core(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<CoreCertifiedVote, BftError> {
        let core_vs = validator_set.to_consensus_core()?;
        let core_vset_hash = if self.validator_set_hash == validator_set.validator_set_hash() {
            core_vs.validator_set_hash()
        } else {
            *self.validator_set_hash.as_bytes()
        };
        Ok(CoreCertifiedVote {
            chain_id: self.chain_id.clone(),
            epoch: self.epoch,
            validator_set_hash: core_vset_hash,
            voter_id: self.voter_id.clone(),
            height: self.round,
            round: 0,
            block_id: *self.proposal_id.as_bytes(),
            approve: self.approve,
            signature: self.consensus_core_signature.clone(),
        })
    }

    fn verify_cbor_signature(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        let verifying_key = validator_set.verifying_key(&self.voter_id)?;

        if self.signature.is_empty() {
            return Err(BftError::UnsignedVote);
        }
        if self.signature.len() != 64 {
            return Err(BftError::MalformedSignature {
                expected: 64,
                actual: self.signature.len(),
            });
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig_bytes);

        let digest = self.signing_digest()?;
        verifying_key
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| BftError::InvalidSignature {
                voter_id: self.voter_id.clone(),
            })
    }

    fn verify_consensus_core_signature(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<(), BftError> {
        let core_vs = validator_set.to_consensus_core()?;
        let core_vote = self.to_consensus_core(validator_set)?;
        core_vote.verify(&core_vs).map_err(map_consensus_core_error)
    }

    /// Verifica vínculo de domínio, pertencimento ao conjunto de validadores e ambas as
    /// assinaturas Ed25519 estritas (CBOR OpenCLAW e `consensus_core_signature` canônica).
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        self.verify_cbor_signature(validator_set)?;
        self.verify_consensus_core_signature(validator_set)
    }
}

#[derive(Serialize)]
struct ApprovalReceiptPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    proposal_id: &'a Digest32,
    round: u64,
    scope: ProposalScope,
    envelope_digest: &'a Digest32,
    final_accumulator_hash: &'a Digest32,
    envelope_hash: Option<&'a Digest32>,
    human_registry_hash: Option<&'a Digest32>,
}

/// Recibo híbrido pós-quântico ML-DSA-65 + Ed25519 emitido após commit BFT de supermaioria
/// de uma proposta RSI verificada, vinculado à cadeia, época, conjunto de validadores,
/// escopo e (para escopos protegidos I-07) ao envelope e registro de quórum humano.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftApprovalReceipt {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub proposal_id: Digest32,
    pub round: u64,
    pub scope: ProposalScope,
    pub envelope_digest: Digest32,
    pub final_accumulator_hash: Digest32,
    pub envelope_hash: Option<Digest32>,
    pub human_registry_hash: Option<Digest32>,
    pub hybrid_signature: DistributedHybridSignature,
}

impl BftApprovalReceipt {
    #[allow(clippy::too_many_arguments)]
    fn compute_signing_digest(
        chain_id: &str,
        epoch: u64,
        validator_set_hash: &Digest32,
        proposal_id: &Digest32,
        round: u64,
        scope: ProposalScope,
        envelope_digest: &Digest32,
        final_accumulator_hash: &Digest32,
        envelope_hash: Option<&Digest32>,
        human_registry_hash: Option<&Digest32>,
    ) -> Result<Digest32, BftError> {
        let payload = ApprovalReceiptPayload {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id,
            round,
            scope,
            envelope_digest,
            final_accumulator_hash,
            envelope_hash,
            human_registry_hash,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            BFT_APPROVAL_RECEIPT_DOMAIN,
            &encoded,
        ))
    }

    pub fn signing_digest(&self) -> Result<Digest32, BftError> {
        Self::compute_signing_digest(
            &self.chain_id,
            self.epoch,
            &self.validator_set_hash,
            &self.proposal_id,
            self.round,
            self.scope,
            &self.envelope_digest,
            &self.final_accumulator_hash,
            self.envelope_hash.as_ref(),
            self.human_registry_hash.as_ref(),
        )
    }

    /// Verifica o recibo contra `validator_set`, `expected_scope` e as chaves confiáveis
    /// ML-DSA-65 e Ed25519, garantindo vínculo de cadeia, época, conjunto de validadores,
    /// escopo e presença de vínculos de quórum humano para escopos protegidos (I-07).
    pub fn verify_against(
        &self,
        validator_set: &ValidatorSet,
        expected_scope: ProposalScope,
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }
        if self.scope != expected_scope {
            return Err(BftError::ScopeMismatch {
                expected: expected_scope,
                actual: self.scope,
            });
        }

        if self.scope.requires_human_quorum() {
            let has_valid_envelope = self.envelope_hash.is_some_and(|h| h != Digest32::ZERO);
            let has_valid_registry = self
                .human_registry_hash
                .is_some_and(|h| h != Digest32::ZERO);
            if !has_valid_envelope || !has_valid_registry {
                return Err(BftError::HumanQuorumPermitRequired {
                    proposal_id: self.proposal_id,
                    scope: self.scope,
                });
            }
        } else {
            if self.envelope_hash == Some(Digest32::ZERO)
                || self.human_registry_hash == Some(Digest32::ZERO)
            {
                return Err(BftError::InvalidExecutionPermit(
                    "envelope_hash ou human_registry_hash nulo em recibo de aprovação".into(),
                ));
            }
        }

        let digest = self.signing_digest()?;
        self.hybrid_signature
            .verify_against(digest.as_bytes(), trusted_pqc_keys, trusted_ed25519_keys)
            .map_err(|e| BftError::InvalidHybridReceiptSignature(e.to_string()))
    }
}

#[derive(Serialize)]
struct QuorumCertificateHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    proposal_id: &'a Digest32,
    round: u64,
    approve: bool,
    votes: &'a [BftVote],
}

/// Certificado de quórum BFT imutável e verificável offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub proposal_id: Digest32,
    pub round: u64,
    pub approve: bool,
    pub votes: Vec<BftVote>,
    pub certificate_hash: Digest32,
}

impl QuorumCertificate {
    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        validator_set_hash: &Digest32,
        proposal_id: &Digest32,
        round: u64,
        approve: bool,
        votes: &[BftVote],
    ) -> Result<Digest32, BftError> {
        let payload = QuorumCertificateHashPayload {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id,
            round,
            approve,
            votes,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(QUORUM_CERTIFICATE_DOMAIN, &encoded))
    }

    fn seal(
        validator_set: &ValidatorSet,
        proposal_id: Digest32,
        round: u64,
        approve: bool,
        mut votes: Vec<BftVote>,
    ) -> Result<Self, BftError> {
        votes.sort_by(|a, b| a.voter_id.cmp(&b.voter_id));
        let chain_id = validator_set.chain_id().to_string();
        let epoch = validator_set.epoch();
        let validator_set_hash = validator_set.validator_set_hash();
        let certificate_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            &validator_set_hash,
            &proposal_id,
            round,
            approve,
            &votes,
        )?;
        let cert = Self {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id,
            round,
            approve,
            votes,
            certificate_hash,
        };
        cert.verify(validator_set)?;
        Ok(cert)
    }

    pub fn verdict(&self) -> BftRoundState {
        if self.approve {
            BftRoundState::FinalizedCommit
        } else {
            BftRoundState::FinalizedReject
        }
    }

    /// Converte este certificado para o formato canônico [`CoreQuorumCertificate`] de
    /// `arkhe-consensus-core` e o valida integralmente contra o `CoreValidatorSet`.
    pub fn to_consensus_core(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<CoreQuorumCertificate, BftError> {
        let core_vs = validator_set.to_consensus_core()?;
        let core_votes: Vec<CoreCertifiedVote> = self
            .votes
            .iter()
            .map(|vote| vote.to_consensus_core(validator_set))
            .collect::<Result<_, _>>()?;
        CoreQuorumCertificate::seal(
            &core_vs,
            self.round,
            0,
            *self.proposal_id.as_bytes(),
            self.approve,
            core_votes,
        )
        .map_err(map_consensus_core_error)
    }

    /// Independently verifies this `QuorumCertificate` offline against `validator_set`,
    /// delegating quorum, membership, uniqueness, verdict consistency, and Ed25519
    /// verification to `arkhe_consensus_core::QuorumCertificate::verify`.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        // Delega toda a verificação estrutural, de quórum, unicidade e assinatura canônica
        // ao verificador canônico do workspace em `arkhe-consensus-core`.
        let core_vs = validator_set.to_consensus_core()?;
        let core_cert = self.to_consensus_core(validator_set)?;
        core_cert
            .verify(&core_vs)
            .map_err(map_consensus_core_error)?;

        // Garante também a integridade da assinatura CBOR OpenCLAW de cada voto e do hash do certificado.
        for vote in &self.votes {
            vote.verify(validator_set)?;
        }

        let expected_hash = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            &self.validator_set_hash,
            &self.proposal_id,
            self.round,
            self.approve,
            &self.votes,
        )?;
        if self.certificate_hash != expected_hash {
            return Err(BftError::CertificateHashMismatch {
                expected: expected_hash,
                actual: self.certificate_hash,
            });
        }

        Ok(())
    }

    /// Independently verifies this `QuorumCertificate` offline against `validator_set`
    /// and enforces per-validator jail/slashing status, reputation eligibility, and the `3f + 1` active safety bound.
    pub fn verify_with_reputation(
        &self,
        validator_set: &ValidatorSet,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
    ) -> Result<(), BftError> {
        self.verify(validator_set)?;

        let active_validators = validator_set.eligible_validator_count(
            reputation,
            jailed_validators,
            min_reputation_bps,
        );
        validator_set.check_active_byzantine_safety(active_validators)?;

        for vote in &self.votes {
            if jailed_validators.contains(&vote.voter_id) {
                return Err(BftError::ValidatorJailed {
                    voter_id: vote.voter_id.clone(),
                });
            }
            let pubkey = validator_set
                .pubkey_bytes(&vote.voter_id)
                .ok_or_else(|| BftError::UnregisteredVoter(vote.voter_id.clone()))?;
            if reputation
                .get(&pubkey)
                .is_some_and(|rep| rep.equivocation_slashes() > 0)
            {
                return Err(BftError::ValidatorJailed {
                    voter_id: vote.voter_id.clone(),
                });
            }
            let reputation_bps =
                reputation.effective_reputation_bps(&pubkey, validator_set.epoch());
            if !reputation.is_eligible_at_epoch(&pubkey, validator_set.epoch(), min_reputation_bps)
            {
                return Err(BftError::InsufficientReputation {
                    voter_id: vote.voter_id.clone(),
                    reputation_bps,
                    min_required_bps: min_reputation_bps,
                });
            }
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct EquivocationProofHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    voter_id: &'a str,
    proposal_id: &'a Digest32,
    round: u64,
    vote_a: &'a BftVote,
    vote_b: &'a BftVote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub voter_id: String,
    pub proposal_id: Digest32,
    pub round: u64,
    pub vote_a: BftVote,
    pub vote_b: BftVote,
    pub proof_hash: Digest32,
}

impl EquivocationProof {
    fn compute_hash_from_payload(
        payload: &EquivocationProofHashPayload<'_>,
    ) -> Result<Digest32, BftError> {
        let encoded = arkhe_core::to_canonical_cbor(payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(EQUIVOCATION_PROOF_DOMAIN, &encoded))
    }

    /// Constructs and verifies a canonical `EquivocationProof` from two conflicting signed votes.
    pub fn new(
        validator_set: &ValidatorSet,
        first: BftVote,
        second: BftVote,
    ) -> Result<Self, BftError> {
        let (vote_a, vote_b) = if first.approve && !second.approve {
            (first, second)
        } else if !first.approve && second.approve {
            (second, first)
        } else {
            return Err(BftError::InvalidEquivocationProof(
                "os dois votos não apresentam vereditos conflitantes".into(),
            ));
        };

        let chain_id = validator_set.chain_id().to_string();
        let epoch = validator_set.epoch();
        let validator_set_hash = validator_set.validator_set_hash();
        let voter_id = vote_a.voter_id.clone();
        let proposal_id = vote_a.proposal_id;
        let round = vote_a.round;

        let proof_hash = Self::compute_hash_from_payload(&EquivocationProofHashPayload {
            chain_id: &chain_id,
            epoch,
            validator_set_hash: &validator_set_hash,
            voter_id: &voter_id,
            proposal_id: &proposal_id,
            round,
            vote_a: &vote_a,
            vote_b: &vote_b,
        })?;

        let proof = Self {
            chain_id,
            epoch,
            validator_set_hash,
            voter_id,
            proposal_id,
            round,
            vote_a,
            vote_b,
            proof_hash,
        };
        proof.verify(validator_set)?;
        Ok(proof)
    }

    /// Independently verifies this `EquivocationProof` against `validator_set`.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        if self.vote_a.voter_id != self.voter_id || self.vote_b.voter_id != self.voter_id {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a validadores distintos".into(),
            ));
        }
        if self.vote_a.proposal_id != self.proposal_id
            || self.vote_b.proposal_id != self.proposal_id
        {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a propostas distintas".into(),
            ));
        }
        if self.vote_a.round != self.round || self.vote_b.round != self.round {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a rodadas distintas".into(),
            ));
        }
        if self.vote_a.approve == self.vote_b.approve {
            return Err(BftError::InvalidEquivocationProof(
                "os dois votos não apresentam vereditos conflitantes".into(),
            ));
        }

        self.vote_a.verify(validator_set)?;
        self.vote_b.verify(validator_set)?;

        let expected_hash = Self::compute_hash_from_payload(&EquivocationProofHashPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            voter_id: &self.voter_id,
            proposal_id: &self.proposal_id,
            round: self.round,
            vote_a: &self.vote_a,
            vote_b: &self.vote_b,
        })?;
        if self.proof_hash != expected_hash {
            return Err(BftError::EquivocationProofHashMismatch {
                expected: expected_hash,
                actual: self.proof_hash,
            });
        }

        Ok(())
    }
}

/// Orçamento padrão de latência máxima (em milissegundos) de uma rodada BFT
/// dentro do envelope operacional.
pub const DEFAULT_MAX_ROUND_LATENCY_MS: u64 = 5_000;

/// Envelope operacional que delimita as condições válidas de quórum, latência
/// e conectividade de rede para finalização de uma rodada BFT.
///
/// Qualquer violação (partição detectada, validadores ativos abaixo do mínimo
/// seguro `3f + 1` ou latência acima do orçamento) força transição determinística
/// para [`BftRoundState::Hold`] em modo fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftOperationalEnvelope {
    pub max_round_latency_ms: u64,
    pub min_active_validators: usize,
    pub partition_detected: bool,
}

impl BftOperationalEnvelope {
    /// Constrói o envelope operacional padrão derivado de um [`ValidatorSet`],
    /// impondo no mínimo `max(3f + 1, quorum)` validadores ativos elegíveis.
    pub fn for_validator_set(validator_set: &ValidatorSet) -> Self {
        let min_byzantine = validator_set
            .byzantine_nodes()
            .checked_mul(3)
            .and_then(|b3| b3.checked_add(1))
            .unwrap_or(usize::MAX);
        Self {
            max_round_latency_ms: DEFAULT_MAX_ROUND_LATENCY_MS,
            min_active_validators: min_byzantine.max(validator_set.quorum()),
            partition_detected: false,
        }
    }

    /// Valida as invariantes estruturais e de segurança bizantina do envelope operacional
    /// em relação ao [`ValidatorSet`] informado.
    pub fn validate(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        if self.max_round_latency_ms == 0 {
            return Err(BftError::InvalidOperationalEnvelope(
                "max_round_latency_ms deve ser maior que zero".into(),
            ));
        }

        let min_byzantine = validator_set
            .byzantine_nodes()
            .checked_mul(3)
            .and_then(|b3| b3.checked_add(1))
            .unwrap_or(usize::MAX);
        let required_floor = min_byzantine.max(validator_set.quorum());
        if self.min_active_validators < required_floor {
            return Err(BftError::InvalidOperationalEnvelope(format!(
                "min_active_validators ({}) não pode ser inferior ao piso seguro max(3f+1, quorum) ({required_floor})",
                self.min_active_validators
            )));
        }

        Ok(())
    }

    /// Avalia se o estado operacional atual viola o envelope e exige entrada
    /// determinística em [`BftRoundState::Hold`].
    pub fn check_hold(
        &self,
        validator_set: &ValidatorSet,
        eligible_count: usize,
        observed_latency_ms: u64,
    ) -> Option<String> {
        if self.max_round_latency_ms == 0 {
            return Some(
                "envelope operacional inválido: max_round_latency_ms deve ser maior que zero"
                    .to_string(),
            );
        }

        if self.partition_detected {
            return Some(format!(
                "partição de rede detectada fora do envelope operacional (validadores ativos elegíveis: {eligible_count})"
            ));
        }

        let min_byzantine = validator_set
            .byzantine_nodes()
            .checked_mul(3)
            .and_then(|b3| b3.checked_add(1))
            .unwrap_or(usize::MAX);
        let required_minimum = self
            .min_active_validators
            .max(min_byzantine)
            .max(validator_set.quorum());
        if eligible_count < required_minimum {
            return Some(format!(
                "sub-quórum operacional: validadores ativos elegíveis ({eligible_count}) abaixo do mínimo exigido ({required_minimum}, 3f+1 com f={})",
                validator_set.byzantine_nodes()
            ));
        }

        if observed_latency_ms > self.max_round_latency_ms {
            return Some(format!(
                "latência da rodada ({observed_latency_ms} ms) excedeu o orçamento operacional máximo ({} ms)",
                self.max_round_latency_ms
            ));
        }

        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BftRoundState {
    InProgress,
    FinalizedCommit,
    FinalizedReject,
    Timeout,
    Hold { reason: String },
}

type VoteKey = (Digest32, u64, String);
type RoundKey = (Digest32, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
struct AdmittedProposalRecord {
    proposal: SelfImprovementProposal,
    scope: ProposalScope,
    rsi_evidence_digest: Digest32,
    final_accumulator_hash: Digest32,
}

pub struct BftConsensusSimulator {
    validator_set: ValidatorSet,
    votes: HashMap<VoteKey, BftVote>,
    certificates: HashMap<RoundKey, QuorumCertificate>,
    jailed_validators: HashSet<String>,
    equivocation_proofs: HashMap<String, EquivocationProof>,
    reputation: AgentReputationTracker,
    min_reputation_bps: u32,
    rsi_verifier: Option<Box<dyn RsiEvidenceVerifier>>,
    require_rsi_admission: bool,
    admitted_proposals: HashMap<Digest32, AdmittedProposalRecord>,
    operational_envelope: BftOperationalEnvelope,
    round_latencies_ms: HashMap<RoundKey, u64>,
}

fn map_rsi_verifier_error(err: RsiVerifierError) -> BftError {
    match err {
        RsiVerifierError::CanonicalEvidence(inner) => BftError::InvalidRsiEvidence(inner),
        RsiVerifierError::EmptyTrustedNostrPubkeys => BftError::EmptyTrustedPubkeys,
        RsiVerifierError::EvalVerdictHashMismatch { expected, actual } => {
            BftError::EvalVerdictHashMismatch { expected, actual }
        }
        other => BftError::RsiVerification(other),
    }
}

impl BftConsensusSimulator {
    /// Initializes a fail-closed BFT consensus simulator with a validated `ValidatorSet`
    /// and the default minimum reputation eligibility threshold.
    #[cfg(test)]
    pub fn new(validator_set: ValidatorSet) -> Result<Self, BftError> {
        Self::with_min_reputation(validator_set, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS)
    }

    /// Initializes a fail-closed BFT consensus simulator with a custom minimum `reputation_bps`.
    ///
    /// Starts with an empty `AgentReputationTracker`: unbonded or unenrolled validator keys are
    /// rejected until explicitly enrolled with bond and past probation.
    #[cfg(test)]
    pub fn with_min_reputation(
        validator_set: ValidatorSet,
        min_reputation_bps: u32,
    ) -> Result<Self, BftError> {
        Self::with_reputation_tracker(
            validator_set,
            AgentReputationTracker::new(),
            min_reputation_bps,
        )
    }

    /// Initializes a fail-closed BFT consensus simulator with an explicit bonded
    /// `AgentReputationTracker` and minimum `reputation_bps`.
    #[cfg(test)]
    pub fn with_reputation_tracker(
        validator_set: ValidatorSet,
        reputation: AgentReputationTracker,
        min_reputation_bps: u32,
    ) -> Result<Self, BftError> {
        Self::new_for_pipeline(validator_set, reputation, min_reputation_bps)
    }

    /// Construtor interno utilizado exclusivamente por [`crate::L4GovernancePipeline`].
    pub(crate) fn new_for_pipeline(
        validator_set: ValidatorSet,
        reputation: AgentReputationTracker,
        min_reputation_bps: u32,
    ) -> Result<Self, BftError> {
        validator_set.validate()?;
        let operational_envelope = BftOperationalEnvelope::for_validator_set(&validator_set);
        Ok(Self {
            validator_set,
            votes: HashMap::new(),
            certificates: HashMap::new(),
            jailed_validators: HashSet::new(),
            equivocation_proofs: HashMap::new(),
            reputation,
            min_reputation_bps,
            rsi_verifier: None,
            require_rsi_admission: false,
            admitted_proposals: HashMap::new(),
            operational_envelope,
            round_latencies_ms: HashMap::new(),
        })
    }

    /// Alias canônico de [`Self::with_reputation_tracker`] para construir um simulador BFT
    /// fail-closed preservando um [`AgentReputationTracker`] explícito e o limiar mínimo de reputação.
    #[cfg(test)]
    pub fn new_with_reputation(
        validator_set: ValidatorSet,
        reputation: AgentReputationTracker,
        min_reputation_bps: u32,
    ) -> Result<Self, BftError> {
        Self::with_reputation_tracker(validator_set, reputation, min_reputation_bps)
    }

    /// Inicializa um simulador BFT fail-closed que exige admissão RSI verificada via
    /// [`CanonicalRsiVerifier`] (`arkhe-rsi-verifier`) antes que qualquer voto BFT seja aceito.
    #[cfg(test)]
    pub fn new_with_rsi_governance(
        validator_set: ValidatorSet,
        rsi_policy: RsiVerificationPolicy,
    ) -> Result<Self, BftError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(BftError::EmptyTrustedPubkeys);
        }
        let verifier_policy = VerifierPolicy::from_ann_spec_policy(&rsi_policy, Vec::new());
        Self::new_with_rsi_verifier(validator_set, CanonicalRsiVerifier::new(verifier_policy))
    }

    /// Inicializa um simulador BFT fail-closed com [`CanonicalRsiVerifier`] configurado com
    /// raízes Ed25519, chaves Nostr BIP-340, `ConvergenceBounds` e `max_grad_norm_fp`.
    #[cfg(test)]
    pub fn new_with_canonical_rsi_verifier(
        validator_set: ValidatorSet,
        policy: VerifierPolicy,
    ) -> Result<Self, BftError> {
        if policy.nostr_pubkeys.is_empty() {
            return Err(BftError::EmptyTrustedPubkeys);
        }
        Self::new_with_rsi_verifier(validator_set, CanonicalRsiVerifier::new(policy))
    }

    /// Inicializa um simulador BFT fail-closed injetando uma implementação customizada ou canônica
    /// do trait [`RsiEvidenceVerifier`].
    #[cfg(test)]
    pub fn new_with_rsi_verifier(
        validator_set: ValidatorSet,
        verifier: impl RsiEvidenceVerifier + 'static,
    ) -> Result<Self, BftError> {
        let mut sim = Self::new(validator_set)?;
        sim.rsi_verifier = Some(Box::new(verifier));
        sim.require_rsi_admission = true;
        Ok(sim)
    }

    pub(crate) fn configure_rsi_policy(
        &mut self,
        rsi_policy: RsiVerificationPolicy,
    ) -> Result<(), BftError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(BftError::EmptyTrustedPubkeys);
        }
        let verifier_policy = VerifierPolicy::from_ann_spec_policy(&rsi_policy, Vec::new());
        self.rsi_verifier = Some(Box::new(CanonicalRsiVerifier::new(verifier_policy)));
        self.require_rsi_admission = true;
        Ok(())
    }

    /// Rotaciona o `ValidatorSet` para `epoch + 1` delegando diretamente a
    /// [`Self::next_epoch_validator_set`], limpando votos, certificados, jails,
    /// provas de equivocação e `admitted_proposals`, enquanto preserva intacto o
    /// `AgentReputationTracker` (cauções, cortes por equivocação e prazos probatórios).
    ///
    /// No [`BftOperationalEnvelope`], `min_active_validators` preserva o piso mais
    /// restritivo entre o valor previamente configurado pelo operador e o piso mínimo
    /// da nova época (`prev_min.max(floor)`). Caso `total_nodes` da nova época encolha
    /// abaixo do piso exigido pelo operador, a nova época entra deterministamente em
    /// [`BftRoundState::Hold`] (fail-closed) até reconfiguração explícita via
    /// [`Self::try_set_operational_envelope`].
    pub(crate) fn rotate_epoch(
        &mut self,
        byzantine_nodes: usize,
    ) -> Result<&ValidatorSet, BftError> {
        let next_set = self.next_epoch_validator_set(byzantine_nodes)?;
        self.validator_set = next_set;
        self.votes.clear();
        self.certificates.clear();
        self.jailed_validators.clear();
        self.equivocation_proofs.clear();
        self.admitted_proposals.clear();
        self.round_latencies_ms.clear();
        let floor =
            BftOperationalEnvelope::for_validator_set(&self.validator_set).min_active_validators;
        self.operational_envelope.min_active_validators =
            self.operational_envelope.min_active_validators.max(floor);
        Ok(&self.validator_set)
    }

    /// Retorna o [`BftOperationalEnvelope`] atualmente configurado no simulador.
    pub fn operational_envelope(&self) -> &BftOperationalEnvelope {
        &self.operational_envelope
    }

    /// Valida e substitui o [`BftOperationalEnvelope`] utilizado nas avaliações de rodada,
    /// votação e emissão de recibos, falhando fechado com [`BftError::InvalidOperationalEnvelope`]
    /// caso alguma invariante do envelope seja violada.
    pub fn try_set_operational_envelope(
        &mut self,
        envelope: BftOperationalEnvelope,
    ) -> Result<(), BftError> {
        envelope.validate(&self.validator_set)?;
        self.operational_envelope = envelope;
        Ok(())
    }

    /// Registra a latência observada (em milissegundos) para `(proposal_id, round)`.
    pub fn record_round_latency(
        &mut self,
        proposal_id: Digest32,
        round: u64,
        observed_latency_ms: u64,
    ) {
        self.round_latencies_ms
            .insert((proposal_id, round), observed_latency_ms);
    }

    /// Retorna a latência observada (em milissegundos) registrada para `(proposal_id, round)`.
    pub fn observed_round_latency_ms(&self, proposal_id: &Digest32, round: u64) -> u64 {
        self.round_latencies_ms
            .get(&(*proposal_id, round))
            .copied()
            .unwrap_or(0)
    }

    /// Verifica e admite uma [`SelfImprovementProposal`] respaldada por um [`RsiEvidenceBundle`],
    /// delegando para o trait [`RsiEvidenceVerifier`] e falhando fechado em caso de verificador
    /// ausente, identificador divergente, evidência RSI inválida ou vínculo `eval_verdict_hash`
    /// inconsistente com `acc.accumulator_hash()`.
    pub fn admit_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        evidence_bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, BftError> {
        let verifier = self
            .rsi_verifier
            .as_deref()
            .ok_or(BftError::GovernanceNotConfigured)?;
        if !proposal.verify_id() {
            return Err(BftError::ProposalIdMismatch);
        }

        let acc = proposal
            .verify_rsi_bundle(verifier, evidence_bundle)
            .map_err(map_rsi_verifier_error)?;
        let final_accumulator_hash = acc.accumulator_hash();

        let rsi_evidence_digest = compute_bundle_header_digest(evidence_bundle)?;
        self.admitted_proposals.insert(
            proposal.proposal_id,
            AdmittedProposalRecord {
                proposal: proposal.clone(),
                scope: proposal.scope,
                rsi_evidence_digest,
                final_accumulator_hash,
            },
        );
        Ok(acc)
    }

    /// Verifica e admite uma [`SelfImprovementProposal`] respaldada por um
    /// [`SignedRsiEvidenceEnvelope`] assinado com Ed25519 via [`RsiEvidenceVerifier`].
    pub fn admit_signed_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        envelope: &SignedRsiEvidenceEnvelope,
    ) -> Result<WindingAccumulatorState, BftError> {
        let verifier = self
            .rsi_verifier
            .as_deref()
            .ok_or(BftError::GovernanceNotConfigured)?;
        if !proposal.verify_id() {
            return Err(BftError::ProposalIdMismatch);
        }

        let acc = proposal
            .verify_rsi_evidence(verifier, envelope)
            .map_err(map_rsi_verifier_error)?;
        let final_accumulator_hash = acc.accumulator_hash();

        let rsi_evidence_digest = compute_bundle_header_digest(&envelope.bundle)?;
        self.admitted_proposals.insert(
            proposal.proposal_id,
            AdmittedProposalRecord {
                proposal: proposal.clone(),
                scope: proposal.scope,
                rsi_evidence_digest,
                final_accumulator_hash,
            },
        );
        Ok(acc)
    }

    /// Retorna `true` se `proposal_id` foi admitida por verificação RSI neste simulador.
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals.contains_key(proposal_id)
    }

    /// Emite um recibo híbrido pós-quântico ML-DSA-65 + Ed25519 [`BftApprovalReceipt`] para uma
    /// proposta RSI admitida que atingiu [`BftRoundState::FinalizedCommit`].
    ///
    /// Para escopos protegidos (`ProtectedWeights` e `ConstitutionalAmendment`), falha fechado
    /// com [`BftError::HumanQuorumRequired`] a menos que seja fornecido um
    /// [`GovernanceExecutionPermit`] verificado cujos campos correspondam à proposta confirmada.
    pub fn issue_approval_receipt(
        &self,
        proposal_id: &Digest32,
        round: u64,
        execution_permit: Option<&GovernanceExecutionPermit>,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<BftApprovalReceipt, BftError> {
        if let BftRoundState::Hold { reason } = self.evaluate_proposal(proposal_id, round) {
            return Err(BftError::RoundInHold {
                proposal_id: *proposal_id,
                round,
                reason,
            });
        }
        let admitted = self
            .admitted_proposals
            .get(proposal_id)
            .ok_or(BftError::ProposalNotAdmitted(*proposal_id))?;
        let cert = self.certificates.get(&(*proposal_id, round)).ok_or(
            BftError::ProposalNotCommitted {
                proposal_id: *proposal_id,
                round,
            },
        )?;
        if cert.verdict() != BftRoundState::FinalizedCommit {
            return Err(BftError::ProposalNotCommitted {
                proposal_id: *proposal_id,
                round,
            });
        }
        cert.verify_with_reputation(
            &self.validator_set,
            &self.reputation,
            &self.jailed_validators,
            self.min_reputation_bps,
        )?;

        if admitted.scope.requires_human_quorum() {
            let permit = execution_permit.ok_or(BftError::HumanQuorumRequired {
                proposal_id: *proposal_id,
                scope: admitted.scope,
            })?;
            self.validate_execution_permit_for_receipt(proposal_id, admitted, permit)?;
        } else if let Some(permit) = execution_permit {
            self.validate_execution_permit_for_receipt(proposal_id, admitted, permit)?;
        }

        let chain_id = self.validator_set.chain_id().to_string();
        let epoch = self.validator_set.epoch();
        let validator_set_hash = self.validator_set.validator_set_hash();
        let envelope_hash = execution_permit.map(|p| p.envelope_hash);
        let human_registry_hash = execution_permit.map(|p| p.human_registry_hash);

        let digest = BftApprovalReceipt::compute_signing_digest(
            &chain_id,
            epoch,
            &validator_set_hash,
            proposal_id,
            round,
            admitted.scope,
            &admitted.rsi_evidence_digest,
            &admitted.final_accumulator_hash,
            envelope_hash.as_ref(),
            human_registry_hash.as_ref(),
        )?;
        let hybrid_signature = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(BftApprovalReceipt {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id: *proposal_id,
            round,
            scope: admitted.scope,
            envelope_digest: admitted.rsi_evidence_digest,
            final_accumulator_hash: admitted.final_accumulator_hash,
            envelope_hash,
            human_registry_hash,
            hybrid_signature,
        })
    }

    fn validate_execution_permit_for_receipt(
        &self,
        proposal_id: &Digest32,
        admitted: &AdmittedProposalRecord,
        permit: &GovernanceExecutionPermit,
    ) -> Result<(), BftError> {
        if permit.proposal_id != *proposal_id {
            return Err(BftError::InvalidExecutionPermit(
                "proposal_id da permissão diverge da proposta confirmada".into(),
            ));
        }
        if permit.eval_verdict_hash != admitted.final_accumulator_hash {
            return Err(BftError::InvalidExecutionPermit(
                "eval_verdict_hash da permissão diverge do acumulador RSI confirmado".into(),
            ));
        }
        if permit.scope != admitted.scope {
            return Err(BftError::InvalidExecutionPermit(
                "escopo da permissão diverge do escopo admitido da proposta".into(),
            ));
        }
        if permit.chain_id != self.validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: self.validator_set.chain_id().to_string(),
                actual: permit.chain_id.clone(),
            });
        }
        if permit.epoch != self.validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: self.validator_set.epoch(),
                actual: permit.epoch,
            });
        }
        if permit.validator_set_hash != self.validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: self.validator_set.validator_set_hash(),
                actual: permit.validator_set_hash,
            });
        }
        if admitted.scope.requires_human_quorum() {
            if permit.verdict != ProposalVerdict::RequiresHumanQuorum {
                return Err(BftError::InvalidExecutionPermit(
                    "veredito da permissão deve ser RequiresHumanQuorum para escopo protegido"
                        .into(),
                ));
            }
            if permit.human_registry_hash == Digest32::ZERO {
                return Err(BftError::InvalidExecutionPermit(
                    "human_registry_hash da permissão não pode ser nulo para escopo protegido"
                        .into(),
                ));
            }
            if permit.verified_human_signers.is_empty() {
                return Err(BftError::HumanQuorumRequired {
                    proposal_id: *proposal_id,
                    scope: admitted.scope,
                });
            }
        }
        Ok(())
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    pub fn min_reputation_bps(&self) -> u32 {
        self.min_reputation_bps
    }

    pub fn eligible_validator_count(&self) -> usize {
        self.validator_set.eligible_validator_count(
            &self.reputation,
            &self.jailed_validators,
            self.min_reputation_bps,
        )
    }

    fn is_voter_eligible(&self, voter_id: &str) -> bool {
        if self.jailed_validators.contains(voter_id) {
            return false;
        }
        let Some(pubkey) = self.validator_set.pubkey_bytes(voter_id) else {
            return false;
        };
        self.reputation
            .get(&pubkey)
            .is_some_and(|rep| rep.equivocation_slashes() == 0)
            && self.reputation.is_eligible_at_epoch(
                &pubkey,
                self.validator_set.epoch(),
                self.min_reputation_bps,
            )
    }

    pub fn total_nodes(&self) -> usize {
        self.validator_set.total_nodes()
    }

    pub fn byzantine_nodes(&self) -> usize {
        self.validator_set.byzantine_nodes()
    }

    pub fn quorum(&self) -> usize {
        self.validator_set.quorum()
    }

    pub fn reputation_tracker(&self) -> &AgentReputationTracker {
        &self.reputation
    }

    pub(crate) fn reputation_tracker_mut(&mut self) -> &mut AgentReputationTracker {
        &mut self.reputation
    }

    pub fn quorum_certificate(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Option<&QuorumCertificate> {
        self.certificates.get(&(*proposal_id, round))
    }

    pub fn equivocation_proof(&self, voter_id: &str) -> Option<&EquivocationProof> {
        self.equivocation_proofs.get(voter_id)
    }

    pub fn jailed_validators(&self) -> &HashSet<String> {
        &self.jailed_validators
    }

    pub fn is_jailed(&self, voter_id: &str) -> bool {
        self.jailed_validators.contains(voter_id)
    }

    /// Produz o `ValidatorSet` rotacionado para `epoch + 1`, excluindo validadores
    /// encarcerados, penalizados por equivocação ou inelegíveis na próxima época.
    pub fn next_epoch_validator_set(
        &self,
        byzantine_nodes: usize,
    ) -> Result<ValidatorSet, BftError> {
        let next_epoch = self
            .validator_set
            .epoch()
            .checked_add(1)
            .ok_or(BftError::EpochOverflow)?;
        let mut excluded = self.jailed_validators.clone();
        for (voter_id, pubkey) in self.validator_set.validators() {
            let is_slashed = self
                .reputation
                .get(pubkey)
                .is_some_and(|rep| rep.equivocation_slashes() > 0);
            if is_slashed
                || !self.reputation.is_eligible_at_epoch(
                    pubkey,
                    next_epoch,
                    self.min_reputation_bps,
                )
            {
                excluded.insert(voter_id.clone());
            }
        }
        self.validator_set.next_epoch(&excluded, byzantine_nodes)
    }

    /// Rotaciona o simulador BFT para `epoch + 1`, excluindo validadores bloqueados,
    /// penalizados ou inelegíveis do novo `ValidatorSet`, enquanto preserva integralmente
    /// o `AgentReputationTracker` (bonds e histórico de slashing), o verificador RSI
    /// (`rsi_verifier` / `require_rsi_admission`) e `min_reputation_bps`.
    ///
    /// No [`BftOperationalEnvelope`], `min_active_validators` preserva o piso mais
    /// restritivo (`prev_min.max(floor)`), entrando deterministamente em
    /// [`BftRoundState::Hold`] (fail-closed) caso o novo `total_nodes` fique abaixo do
    /// piso configurado pelo operador até reconfiguração explícita via
    /// [`Self::try_set_operational_envelope`].
    #[cfg(test)]
    pub fn advance_epoch(self, byzantine_nodes: usize) -> Result<Self, BftError> {
        let next_validator_set = self.next_epoch_validator_set(byzantine_nodes)?;
        let mut operational_envelope = self.operational_envelope;
        let floor =
            BftOperationalEnvelope::for_validator_set(&next_validator_set).min_active_validators;
        operational_envelope.min_active_validators =
            operational_envelope.min_active_validators.max(floor);
        Ok(Self {
            validator_set: next_validator_set,
            votes: HashMap::new(),
            certificates: HashMap::new(),
            jailed_validators: HashSet::new(),
            equivocation_proofs: HashMap::new(),
            reputation: self.reputation,
            min_reputation_bps: self.min_reputation_bps,
            rsi_verifier: self.rsi_verifier,
            require_rsi_admission: self.require_rsi_admission,
            admitted_proposals: HashMap::new(),
            operational_envelope,
            round_latencies_ms: HashMap::new(),
        })
    }

    /// Verifica e aplica evidência externa de equivocação, encarcerando permanentemente o
    /// validador infrator na época atual, aplicando slashing na reputação e invalidando
    /// imediatamente qualquer certificado em cache que dependa do validador punido (ou
    /// re-selando-o sem votos punidos/inelegíveis apenas se o envelope operacional não estiver
    /// em `Hold` para a rodada afetada e o subconjunto remanescente atingir `validator_set.quorum()`).
    pub fn apply_equivocation_proof(&mut self, proof: EquivocationProof) -> Result<(), BftError> {
        proof.verify(&self.validator_set)?;
        self.jail_validator(proof);
        Ok(())
    }

    fn invalidate_certificates_for_punished_validator(&mut self, voter_id: &str) {
        let quorum = self.validator_set.quorum();
        let eligible_count = self.eligible_validator_count();
        let affected_keys: Vec<(Digest32, u64)> = self
            .certificates
            .iter()
            .filter(|(_, cert)| cert.votes.iter().any(|v| v.voter_id == voter_id))
            .map(|(k, _)| *k)
            .collect();

        for key in affected_keys {
            let Some(cert) = self.certificates.remove(&key) else {
                continue;
            };
            let observed_latency_ms = self.observed_round_latency_ms(&key.0, key.1);
            if self
                .operational_envelope
                .check_hold(&self.validator_set, eligible_count, observed_latency_ms)
                .is_some()
            {
                continue;
            }
            let remaining_votes: Vec<BftVote> = self
                .votes
                .iter()
                .filter(|((pid, r, vid), v)| {
                    *pid == cert.proposal_id
                        && *r == cert.round
                        && v.approve == cert.approve
                        && vid != voter_id
                        && self.is_voter_eligible(vid)
                })
                .map(|(_, v)| v.clone())
                .collect();
            if remaining_votes.len() >= quorum {
                if let Ok(resealed) = QuorumCertificate::seal(
                    &self.validator_set,
                    cert.proposal_id,
                    cert.round,
                    cert.approve,
                    remaining_votes,
                ) {
                    if resealed
                        .verify_with_reputation(
                            &self.validator_set,
                            &self.reputation,
                            &self.jailed_validators,
                            self.min_reputation_bps,
                        )
                        .is_ok()
                    {
                        self.certificates.insert(key, resealed);
                    }
                }
            }
        }
    }

    fn punish_validator(&mut self, voter_id: &str) -> bool {
        if self.jailed_validators.insert(voter_id.to_string()) {
            self.votes.retain(|(_, _, vid), _| vid != voter_id);
            if let Some(pubkey) = self.validator_set.pubkey_bytes(voter_id) {
                if let Some(rep) = self.reputation.get_mut(&pubkey) {
                    rep.slash_equivocation();
                }
            }
            self.invalidate_certificates_for_punished_validator(voter_id);
            true
        } else {
            false
        }
    }

    fn jail_validator(&mut self, proof: EquivocationProof) {
        let voter_id = proof.voter_id.clone();
        if self.punish_validator(&voter_id) {
            self.equivocation_proofs.insert(voter_id, proof);
        }
    }

    /// Validates RSI admission (when enabled), domain binding, validator membership, and Ed25519
    /// signature, rejects jailed validators, deduplicates identical replays, detects/slashes
    /// equivocation via `EquivocationProof`, and seals an immutable `QuorumCertificate` once
    /// `quorum` is reached.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        if self.require_rsi_admission && !self.admitted_proposals.contains_key(&vote.proposal_id) {
            return Err(BftError::ProposalNotAdmitted(vote.proposal_id));
        }

        vote.verify(&self.validator_set)?;

        if self.jailed_validators.contains(&vote.voter_id) {
            return Err(BftError::ValidatorJailed {
                voter_id: vote.voter_id,
            });
        }

        let pubkey = self
            .validator_set
            .pubkey_bytes(&vote.voter_id)
            .ok_or_else(|| BftError::UnregisteredVoter(vote.voter_id.clone()))?;
        if let Some(rep) = self.reputation.get(&pubkey) {
            if rep.equivocation_slashes() > 0 {
                return Err(BftError::ValidatorSlashed {
                    voter_id: vote.voter_id,
                    equivocation_slashes: rep.equivocation_slashes(),
                });
            }
        }
        let reputation_bps = self
            .reputation
            .effective_reputation_bps(&pubkey, self.validator_set.epoch());
        if !self.reputation.is_eligible_at_epoch(
            &pubkey,
            self.validator_set.epoch(),
            self.min_reputation_bps,
        ) {
            return Err(BftError::InsufficientReputation {
                voter_id: vote.voter_id,
                reputation_bps,
                min_required_bps: self.min_reputation_bps,
            });
        }

        let key: VoteKey = (vote.proposal_id, vote.round, vote.voter_id.clone());

        if let Some(existing) = self.votes.get(&key) {
            if existing.approve == vote.approve {
                // Identical replay: idempotent no-op.
                return Ok(());
            }

            // Conflicting vote in the same (proposal_id, round): equivocation!
            let voter_id = vote.voter_id.clone();
            let proposal_id = vote.proposal_id;
            let round = vote.round;
            let proof = EquivocationProof::new(&self.validator_set, existing.clone(), vote)?;
            self.jail_validator(proof);

            return Err(BftError::EquivocationDetected {
                voter_id,
                proposal_id,
                round,
            });
        }

        let proposal_id = vote.proposal_id;
        let round = vote.round;
        let approve = vote.approve;

        let active_validators = self.eligible_validator_count();
        let observed_latency_ms = self.observed_round_latency_ms(&proposal_id, round);
        if let Some(reason) = self.operational_envelope.check_hold(
            &self.validator_set,
            active_validators,
            observed_latency_ms,
        ) {
            return Err(BftError::RoundInHold {
                proposal_id,
                round,
                reason,
            });
        }

        self.votes.insert(key, vote);

        let round_key = (proposal_id, round);
        if !self.certificates.contains_key(&round_key) {
            let matching_votes: Vec<BftVote> = self
                .votes
                .iter()
                .filter(|((pid, r, vid), v)| {
                    *pid == proposal_id
                        && *r == round
                        && v.approve == approve
                        && self.is_voter_eligible(vid)
                })
                .map(|(_, v)| v.clone())
                .collect();

            if matching_votes.len() >= self.validator_set.quorum() {
                let cert = QuorumCertificate::seal(
                    &self.validator_set,
                    proposal_id,
                    round,
                    approve,
                    matching_votes,
                )?;
                cert.verify_with_reputation(
                    &self.validator_set,
                    &self.reputation,
                    &self.jailed_validators,
                    self.min_reputation_bps,
                )?;
                self.certificates.insert(round_key, cert);
            }
        }

        Ok(())
    }

    /// Avalia o quórum BFT de 2/3+ para `(proposal_id, round)` sob o
    /// [`BftOperationalEnvelope`] configurado e a latência observada da rodada.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        let observed_latency_ms = self.observed_round_latency_ms(proposal_id, round);
        self.evaluate_proposal_in_envelope(
            proposal_id,
            round,
            &self.operational_envelope,
            observed_latency_ms,
        )
    }

    /// Avalia a rodada `(proposal_id, round)` sob um [`BftOperationalEnvelope`] explícito
    /// e a latência observada `observed_latency_ms`.
    ///
    /// Se o envelope operacional for violado (partição detectada, validadores ativos
    /// elegíveis abaixo de `max(min_active_validators, 3f + 1, quorum)` ou
    /// `observed_latency_ms > max_round_latency_ms`), retorna determinístico
    /// [`BftRoundState::Hold`] em modo fail-closed.
    pub fn evaluate_proposal_in_envelope(
        &self,
        proposal_id: &Digest32,
        round: u64,
        envelope: &BftOperationalEnvelope,
        observed_latency_ms: u64,
    ) -> BftRoundState {
        let eligible_count = self.eligible_validator_count();
        if let Some(reason) =
            envelope.check_hold(&self.validator_set, eligible_count, observed_latency_ms)
        {
            return BftRoundState::Hold { reason };
        }

        if let Some(cert) = self.certificates.get(&(*proposal_id, round)) {
            if cert
                .verify_with_reputation(
                    &self.validator_set,
                    &self.reputation,
                    &self.jailed_validators,
                    self.min_reputation_bps,
                )
                .is_ok()
            {
                return cert.verdict();
            }
        }

        let mut approves = 0usize;
        let mut rejects = 0usize;

        for ((pid, r, vid), vote) in &self.votes {
            if pid == proposal_id && *r == round && self.is_voter_eligible(vid) {
                if vote.approve {
                    approves += 1;
                } else {
                    rejects += 1;
                }
            }
        }

        let quorum = self.validator_set.quorum();
        let remaining = eligible_count.saturating_sub(approves + rejects);

        if approves + remaining < quorum && rejects + remaining < quorum {
            BftRoundState::Timeout
        } else {
            BftRoundState::InProgress
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::reputation::MAX_REPUTATION_BPS;

    fn make_validator_swarm(
        chain_id: &str,
        epoch: u64,
        count: usize,
        byzantine_nodes: usize,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut registry = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let voter_id = format!("node_{}", i);
            registry.push((voter_id.clone(), signing_key.verifying_key()));
            keys.push((voter_id, signing_key));
        }
        let validator_set = ValidatorSet::new(chain_id, epoch, registry, byzantine_nodes).unwrap();
        (validator_set, keys)
    }

    fn make_enrolled_tracker(vset: &ValidatorSet) -> AgentReputationTracker {
        let mut tracker = AgentReputationTracker::new();
        let enroll_epoch = vset.epoch().saturating_sub(1);
        for pubkey in vset.validators().values() {
            tracker
                .enroll_validator(
                    *pubkey,
                    crate::reputation::DEFAULT_MIN_VALIDATOR_BOND,
                    enroll_epoch,
                )
                .expect("bonded validator enrollment must succeed");
            tracker
                .get_mut(pubkey)
                .expect("enrolled validator exists")
                .record_success();
        }
        tracker
    }

    fn make_enrolled_sim(vset: &ValidatorSet) -> BftConsensusSimulator {
        let tracker = make_enrolled_tracker(vset);
        BftConsensusSimulator::with_reputation_tracker(
            vset.clone(),
            tracker,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        )
        .unwrap()
    }

    #[test]
    fn test_bft_20_nodes_20_percent_byzantine() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_weights_update");

        assert_eq!(sim.quorum(), 14);

        // 14 honest nodes vote approve (reaching 2/3 quorum = 14)
        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        // 4 byzantine nodes vote reject
        for (voter_id, signing_key) in &keys[14..18] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        let state = sim.evaluate_proposal(&prop, 1);
        assert_eq!(state, BftRoundState::FinalizedCommit);

        let cert = sim
            .quorum_certificate(&prop, 1)
            .expect("quorum certificate must be sealed");
        assert!(cert.approve);
        assert_eq!(cert.votes.len(), 14);
        cert.verify(&vset).unwrap();
    }

    #[test]
    fn test_ballot_stuffing_deduplicated() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_ballot_stuffing");

        let (voter_id, signing_key) = &keys[0];
        let vote =
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();

        // Single validator replays 14 identical signed approval votes
        for _ in 0..14 {
            sim.cast_vote(vote.clone()).unwrap();
        }

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
        assert!(sim.quorum_certificate(&prop, 1).is_none());
    }

    #[test]
    fn test_rejects_unsigned_malformed_corrupted_and_unregistered_votes() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_forgery");

        let (voter_id, signing_key) = &keys[0];

        // 1. Unsigned vote
        let unsigned = BftVote {
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
            voter_id: voter_id.clone(),
            proposal_id: prop,
            approve: true,
            round: 1,
            signature: Vec::new(),
            consensus_core_signature: Vec::new(),
        };
        assert_eq!(sim.cast_vote(unsigned), Err(BftError::UnsignedVote));

        // 2. Malformed signature (wrong length)
        let malformed = BftVote {
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
            voter_id: voter_id.clone(),
            proposal_id: prop,
            approve: true,
            round: 1,
            signature: vec![0xAA; 16],
            consensus_core_signature: Vec::new(),
        };
        assert_eq!(
            sim.cast_vote(malformed),
            Err(BftError::MalformedSignature {
                expected: 64,
                actual: 16
            })
        );

        // 3. Corrupted signature (flipped byte)
        let mut corrupted =
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
        corrupted.signature[0] ^= 0xFF;
        assert_eq!(
            sim.cast_vote(corrupted),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 4. Signed with wrong validator's key
        let wrong_key_vote =
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, &keys[1].1).unwrap();
        assert_eq!(
            sim.cast_vote(wrong_key_vote),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 5. Unregistered voter
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let unregistered =
            BftVote::new_signed(&vset, "rogue_node".into(), prop, true, 1, &rogue_key).unwrap();
        assert_eq!(
            sim.cast_vote(unregistered),
            Err(BftError::UnregisteredVoter("rogue_node".into()))
        );

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
    }

    #[test]
    fn test_cross_round_isolation() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_rounds");

        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert_eq!(sim.evaluate_proposal(&prop, 2), BftRoundState::InProgress);
    }

    #[test]
    fn test_quorum_certificate_immutable_after_late_equivocation() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_immutable_qc");

        // 14 validators approve -> seals QuorumCertificate
        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        let sealed_cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        sealed_cert.verify(&vset).unwrap();

        // Validator 14 (not a signer of the sealed 14-vote QC) equivocates late in the same round
        let (equivocator_id, equivocator_key) = &keys[14];
        let initial_vote = BftVote::new_signed(
            &vset,
            equivocator_id.clone(),
            prop,
            true,
            1,
            equivocator_key,
        )
        .unwrap();
        sim.cast_vote(initial_vote).unwrap();
        let conflicting_vote = BftVote::new_signed(
            &vset,
            equivocator_id.clone(),
            prop,
            false,
            1,
            equivocator_key,
        )
        .unwrap();
        assert_eq!(
            sim.cast_vote(conflicting_vote.clone()),
            Err(BftError::EquivocationDetected {
                voter_id: equivocator_id.clone(),
                proposal_id: prop,
                round: 1,
            })
        );

        // Finality MUST NOT roll back: sealed QuorumCertificate remains immutable
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert_eq!(sim.quorum_certificate(&prop, 1), Some(&sealed_cert));

        // Equivocator is permanently jailed and slashed
        assert!(sim.is_jailed(equivocator_id));
        let proof = sim
            .equivocation_proof(equivocator_id)
            .expect("equivocation proof must be recorded");
        proof.verify(&vset).unwrap();

        let equivocator_pk = vset.pubkey_bytes(equivocator_id).unwrap();
        let rep = sim
            .reputation_tracker()
            .get(&equivocator_pk)
            .expect("equivocator must be recorded in reputation tracker");
        assert_eq!(rep.disputed_inferences(), 1);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);

        // Replaying the conflicting vote or voting in another round/proposal is rejected without double-slashing
        assert_eq!(
            sim.cast_vote(conflicting_vote),
            Err(BftError::ValidatorJailed {
                voter_id: equivocator_id.clone(),
            })
        );
        let next_round_vote = BftVote::new_signed(
            &vset,
            equivocator_id.clone(),
            prop,
            true,
            2,
            equivocator_key,
        )
        .unwrap();
        assert_eq!(
            sim.cast_vote(next_round_vote),
            Err(BftError::ValidatorJailed {
                voter_id: equivocator_id.clone(),
            })
        );
        assert_eq!(
            sim.reputation_tracker()
                .get(&equivocator_pk)
                .unwrap()
                .disputed_inferences(),
            1
        );
    }

    #[test]
    fn test_portable_equivocation_proof_jails_across_peers_and_rotates_epoch() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 7, 2);
        let mut node_a = make_enrolled_sim(&vset);
        let mut node_b = make_enrolled_sim(&vset);
        let prop_1 = arkhe_core::hash_blake3(b"proposal_1");
        let prop_2 = arkhe_core::hash_blake3(b"proposal_2");

        let (bad_id, bad_key) = &keys[0];
        let v_yes = BftVote::new_signed(&vset, bad_id.clone(), prop_1, true, 1, bad_key).unwrap();
        let v_no = BftVote::new_signed(&vset, bad_id.clone(), prop_1, false, 1, bad_key).unwrap();

        node_a.cast_vote(v_yes).unwrap();
        assert_eq!(
            node_a.cast_vote(v_no),
            Err(BftError::EquivocationDetected {
                voter_id: bad_id.clone(),
                proposal_id: prop_1,
                round: 1,
            })
        );

        let proof = node_a.equivocation_proof(bad_id).unwrap().clone();
        // Gossip proof via canonical CBOR to Node B
        let proof_bytes = arkhe_core::to_canonical_cbor(&proof).unwrap();
        let received_proof: EquivocationProof =
            arkhe_core::from_canonical_cbor(&proof_bytes).unwrap();

        node_b.apply_equivocation_proof(received_proof).unwrap();
        assert!(node_b.is_jailed(bad_id));
        let bad_pk = vset.pubkey_bytes(bad_id).unwrap();
        assert_eq!(
            node_b
                .reputation_tracker()
                .get(&bad_pk)
                .unwrap()
                .disputed_inferences(),
            1
        );

        // Jailed validator is rejected on Node B in round 2 and in a different proposal
        let r2_vote = BftVote::new_signed(&vset, bad_id.clone(), prop_1, true, 2, bad_key).unwrap();
        assert_eq!(
            node_b.cast_vote(r2_vote),
            Err(BftError::ValidatorJailed {
                voter_id: bad_id.clone(),
            })
        );
        let p2_vote = BftVote::new_signed(&vset, bad_id.clone(), prop_2, true, 1, bad_key).unwrap();
        assert_eq!(
            node_b.cast_vote(p2_vote),
            Err(BftError::ValidatorJailed {
                voter_id: bad_id.clone(),
            })
        );

        // Epoch rotation excludes the jailed validator
        let next_vset = node_b.next_epoch_validator_set(1).unwrap();
        assert_eq!(next_vset.epoch(), 2);
        assert_eq!(next_vset.total_nodes(), 6);
        assert!(!next_vset.contains_voter(bad_id));
    }

    #[test]
    fn test_cross_chain_and_cross_epoch_replay_rejected() {
        let (vset_chain_a_e1, keys) = make_validator_swarm("chain-a", 1, 4, 1);
        let (vset_chain_b_e1, _) = make_validator_swarm("chain-b", 1, 4, 1);
        let (vset_chain_a_e2, _) = make_validator_swarm("chain-a", 2, 4, 1);

        let mut sim_chain_b = BftConsensusSimulator::new(vset_chain_b_e1.clone()).unwrap();
        let mut sim_epoch_2 = BftConsensusSimulator::new(vset_chain_a_e2.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_replay");

        let vote_a_e1 = BftVote::new_signed(
            &vset_chain_a_e1,
            keys[0].0.clone(),
            prop,
            true,
            1,
            &keys[0].1,
        )
        .unwrap();

        assert_eq!(
            sim_chain_b.cast_vote(vote_a_e1.clone()),
            Err(BftError::ChainIdMismatch {
                expected: "chain-b".into(),
                actual: "chain-a".into(),
            })
        );
        assert_eq!(
            sim_epoch_2.cast_vote(vote_a_e1.clone()),
            Err(BftError::EpochMismatch {
                expected: 2,
                actual: 1,
            })
        );

        // Even if attacker rewrites vote metadata to match chain-b, signature verification fails
        let mut tampered = vote_a_e1;
        tampered.chain_id = "chain-b".into();
        tampered.validator_set_hash = vset_chain_b_e1.validator_set_hash();
        assert_eq!(
            sim_chain_b.cast_vote(tampered),
            Err(BftError::InvalidSignature {
                voter_id: keys[0].0.clone(),
            })
        );
    }

    #[test]
    fn test_timeout_when_quorum_becomes_mathematically_unreachable() {
        // n = 4, f = 1, quorum = 3
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_timeout");

        // 1 approve, 1 reject -> remaining = 2 -> still reachable (1+2=3)
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap(),
        )
        .unwrap();
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[1].0.clone(), prop, false, 1, &keys[1].1).unwrap(),
        )
        .unwrap();
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // 2 approves, 2 rejects com todos os 4 validadores elegíveis (>= 3f+1):
        // max approves = 2 < 3, max rejects = 2 < 3 -> Timeout dentro do envelope!
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, true, 1, &keys[2].1).unwrap(),
        )
        .unwrap();
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[3].0.clone(), prop, false, 1, &keys[3].1).unwrap(),
        )
        .unwrap();
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::Timeout);
    }

    #[test]
    fn test_evaluate_proposal_enters_hold_when_active_validators_below_3f_plus_1() {
        // n = 4, f = 1 -> 3f + 1 = 4
        let (vset, keys) = make_validator_swarm("arkhe-hold-subquorum", 1, 4, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_hold_subquorum");

        sim.cast_vote(
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap(),
        )
        .unwrap();
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // Equivocação de keys[2] reduz validadores elegíveis de 4 para 3 (< 3f + 1 = 4) -> Hold!
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, true, 1, &keys[2].1).unwrap(),
        )
        .unwrap();
        let _ = sim.cast_vote(
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, false, 1, &keys[2].1).unwrap(),
        );
        assert!(matches!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::Hold { .. }
        ));
    }

    #[test]
    fn test_evaluate_proposal_enters_hold_on_latency_and_partition_and_blocks_receipt() {
        let trusted_privkey = [0x61u8; 32];
        let (valid_bundle, acc_hash) = make_signed_test_rsi_bundle(&trusted_privkey);
        let policy = RsiVerificationPolicy::with_training_defaults(vec![valid_bundle
            .nostr_event
            .pubkey
            .clone()]);
        let prop = SelfImprovementProposal::new(
            "agent-hold-envelope".into(),
            "test operational envelope hold".into(),
            "bafk2-hold-envelope".into(),
            acc_hash,
            1_770_000_500,
            ProposalScope::Standard,
        );
        let pqc_key = MlDsa65KeyPair::generate();
        let ed_key = SigningKey::from_bytes(&[0x72u8; 32]);

        let (vset, keys) = make_validator_swarm("arkhe-hold-latency", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy).unwrap();
        *sim.reputation_tracker_mut() = make_enrolled_tracker(&vset);
        sim.admit_proposal(&prop, &valid_bundle).unwrap();

        for (voter_id, signing_key) in &keys[0..3] {
            let vote = BftVote::new_signed(
                &vset,
                voter_id.clone(),
                prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        // Latência acima do orçamento operacional -> Hold determinístico e bloqueio de recibo.
        let max_latency = sim.operational_envelope().max_round_latency_ms;
        sim.record_round_latency(prop.proposal_id, 1, max_latency + 1);
        assert!(matches!(
            sim.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));
        assert!(matches!(
            sim.issue_approval_receipt(&prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::RoundInHold { .. })
        ));

        // Latência restaurada dentro do envelope, mas partição detectada -> permanece em Hold.
        sim.record_round_latency(prop.proposal_id, 1, max_latency);
        let mut partitioned_envelope = sim.operational_envelope().clone();
        partitioned_envelope.partition_detected = true;
        sim.try_set_operational_envelope(partitioned_envelope)
            .unwrap();
        assert!(matches!(
            sim.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));
        assert!(matches!(
            sim.issue_approval_receipt(&prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::RoundInHold { .. })
        ));
    }

    #[test]
    fn test_validator_set_rejects_empty_byzantine_and_duplicate_keys() {
        // Zero validators rejected
        let empty: Vec<(String, VerifyingKey)> = Vec::new();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, empty, 0).err(),
            Some(BftError::ZeroValidators)
        );

        // byzantine_nodes * 3 >= total_nodes rejected
        let (_, keys_20) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let entries_20: Vec<_> = keys_20
            .iter()
            .map(|(id, sk)| (id.clone(), sk.verifying_key()))
            .collect();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, entries_20, 7).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 7,
                total_nodes: 20,
            })
        );

        let entries_3: Vec<_> = keys_20[0..3]
            .iter()
            .map(|(id, sk)| (id.clone(), sk.verifying_key()))
            .collect();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, entries_3, 1).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 1,
                total_nodes: 3,
            })
        );

        // Duplicate VerifyingKey under two distinct voter IDs rejected (Sybil defense)
        let dup_vk = keys_20[0].1.verifying_key();
        let sybil_entries = vec![
            ("node_a".to_string(), dup_vk),
            ("node_b".to_string(), dup_vk),
            ("node_c".to_string(), keys_20[1].1.verifying_key()),
            ("node_d".to_string(), keys_20[2].1.verifying_key()),
        ];
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, sybil_entries, 1).err(),
            Some(BftError::DuplicateVerifyingKey {
                voter_id: "node_b".into(),
                existing_voter_id: "node_a".into(),
            })
        );

        // Valid minimal configs produce quorum >= 1
        let (vset_1, _) = make_validator_swarm("arkhe-mainnet", 1, 1, 0);
        assert_eq!(vset_1.quorum(), 1);
        let (vset_4, _) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        assert_eq!(vset_4.quorum(), 3);
    }

    #[test]
    fn test_quorum_certificate_verify_rejects_tampering() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_qc_tamper");

        for (voter_id, signing_key) in &keys[0..3] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        let cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        cert.verify(&vset).unwrap();

        // Insufficient votes
        let mut short_cert = cert.clone();
        short_cert.votes.pop();
        assert_eq!(
            short_cert.verify(&vset),
            Err(BftError::InsufficientQuorum {
                required: 3,
                actual: 2
            })
        );

        // Duplicate signer
        let mut dup_cert = cert.clone();
        dup_cert.votes[2] = dup_cert.votes[0].clone();
        assert_eq!(
            dup_cert.verify(&vset),
            Err(BftError::DuplicateVoteInCertificate {
                voter_id: dup_cert.votes[0].voter_id.clone()
            })
        );

        // Conflicting verdict inside certificate
        let mut mixed_cert = cert.clone();
        mixed_cert.votes[2] =
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, false, 1, &keys[2].1).unwrap();
        assert_eq!(
            mixed_cert.verify(&vset),
            Err(BftError::ConflictingVerdictInCertificate {
                voter_id: keys[2].0.clone()
            })
        );

        // Tampered certificate hash
        let mut bad_hash = cert;
        bad_hash.certificate_hash = Digest32::ZERO;
        assert!(matches!(
            bad_hash.verify(&vset),
            Err(BftError::CertificateHashMismatch { .. })
        ));
    }

    #[test]
    fn test_canonical_cbor_roundtrip_all_bft_artifacts() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_cbor");

        // ValidatorSet round-trip
        let vset_bytes = arkhe_core::to_canonical_cbor(&vset).unwrap();
        let vset_back: ValidatorSet = arkhe_core::from_canonical_cbor(&vset_bytes).unwrap();
        assert_eq!(vset, vset_back);
        vset_back.validate().unwrap();

        // BftVote round-trip
        let vote0 =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let vote_bytes = arkhe_core::to_canonical_cbor(&vote0).unwrap();
        let vote_back: BftVote = arkhe_core::from_canonical_cbor(&vote_bytes).unwrap();
        assert_eq!(vote0, vote_back);
        vote_back.verify(&vset).unwrap();

        // Seal QuorumCertificate and round-trip
        sim.cast_vote(vote0).unwrap();
        for (voter_id, signing_key) in &keys[1..3] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        let cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        let cert_bytes = arkhe_core::to_canonical_cbor(&cert).unwrap();
        let cert_back: QuorumCertificate = arkhe_core::from_canonical_cbor(&cert_bytes).unwrap();
        assert_eq!(cert, cert_back);
        cert_back.verify(&vset).unwrap();

        // Generate EquivocationProof and round-trip
        let conflict =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        let _ = sim.cast_vote(conflict);
        let proof = sim.equivocation_proof(&keys[0].0).unwrap().clone();
        let proof_bytes = arkhe_core::to_canonical_cbor(&proof).unwrap();
        let proof_back: EquivocationProof = arkhe_core::from_canonical_cbor(&proof_bytes).unwrap();
        assert_eq!(proof, proof_back);
        proof_back.verify(&vset).unwrap();
    }

    pub(crate) fn make_signed_test_rsi_bundle(
        privkey_bytes: &[u8; 32],
    ) -> (RsiEvidenceBundle, Digest32) {
        use arkhe_ann_spec::FIXED_POINT_SCALE;

        make_signed_test_rsi_bundle_with_metrics(
            privkey_bytes,
            (10 * FIXED_POINT_SCALE) as i64,
            -50_000,
            (5 * FIXED_POINT_SCALE) as i64,
        )
    }

    fn make_signed_test_rsi_bundle_with_metrics(
        privkey_bytes: &[u8; 32],
        weight_norm_e6: i64,
        loss_delta_e6: i64,
        grad_norm_e6: i64,
    ) -> (RsiEvidenceBundle, Digest32) {
        use arkhe_ann_spec::{
            compute_nostr_state_digest, compute_policy_digest, ConvergenceBounds, RsiNostrContent,
            RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord, FIXED_POINT_SCALE,
            RSI_STEP_DELTA_SCHEMA_VERSION,
        };

        let bounds = ConvergenceBounds::default();
        let modulus = 1000u64;
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: (4 * FIXED_POINT_SCALE) as i64,
            entropy_e6: (2 * FIXED_POINT_SCALE) as i64,
            grad_norm_e6,
            loss_delta_e6,
            loss_e6: FIXED_POINT_SCALE as i64,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: arkhe_core::hash_blake3(b"param-delta-1").to_hex(),
            purity_e6: 500_000,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 500_000,
            weight_norm_e6,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();

        let canonical_delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&canonical_delta);
        let winding_index = 1u64;
        let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
        transition_input.extend_from_slice(Digest32::ZERO.as_bytes());
        transition_input.extend_from_slice(&winding_index.to_be_bytes());
        transition_input.extend_from_slice(&canonical_delta);
        let final_acc_hash = arkhe_core::hash_blake3(&transition_input);

        let record = RsiStepDeltaRecord {
            accumulator_hash: final_acc_hash.to_hex(),
            delta_digest: delta_digest.to_hex(),
            payload,
            previous_accumulator_hash: Digest32::ZERO.to_hex(),
            winding_index,
        };

        let mut bundle = RsiEvidenceBundle {
            alignment_metrics: None,
            convergence_bounds: bounds,
            coupled_trajectory: None,
            dim: 8,
            final_accumulator_hash: final_acc_hash.to_hex(),
            mode: "sharp".into(),
            n_samples: 64,
            nostr_event: RsiNostrEvent {
                content: String::new(),
                created_at: 1_770_000_000,
                id: String::new(),
                kind: arkhe_ann_spec::NOSTR_KIND_RSI_EVIDENCE,
                pubkey: String::new(),
                sig: String::new(),
                tags: Vec::new(),
            },
            optimizer: "adam".into(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            seed: 42,
            steps: vec![record],
        };

        let bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();

        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_acc_hash.to_hex()),
            bundle_header_digest,
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 8,
            effective_rank: 4.0,
            lambda_ratio: None,
            mode: "sharp".into(),
            policy_digest: Some(policy_digest),
            purity: 0.5,
            s_measure: 2.0,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-13T00:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.5,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        bundle.nostr_event =
            RsiNostrEvent::sign_nip01(&content, privkey_bytes, 1_770_000_000, Vec::new()).unwrap();
        (bundle, final_acc_hash)
    }

    #[test]
    fn test_rsi_admission_gate_and_hybrid_approval_receipt() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);

        // 1. Empty trusted pubkeys must fail closed.
        let empty_policy = RsiVerificationPolicy::with_training_defaults(Vec::new());
        assert!(matches!(
            BftConsensusSimulator::new_with_rsi_governance(vset.clone(), empty_policy),
            Err(BftError::EmptyTrustedPubkeys)
        ));

        let trusted_privkey = [0x11u8; 32];
        let rogue_privkey = [0x22u8; 32];
        let (valid_bundle, acc_hash) = make_signed_test_rsi_bundle(&trusted_privkey);
        let (rogue_bundle, rogue_acc_hash) = make_signed_test_rsi_bundle(&rogue_privkey);

        let policy = RsiVerificationPolicy::with_training_defaults(vec![valid_bundle
            .nostr_event
            .pubkey
            .clone()]);
        let mut sim = BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy).unwrap();
        *sim.reputation_tracker_mut() = make_enrolled_tracker(&vset);

        // 2. Untrusted RSI telemetry publisher is rejected.
        let rogue_prop = SelfImprovementProposal::new(
            "agent-rogue".into(),
            "untrusted rsi run".into(),
            "bafk2-rogue".into(),
            rogue_acc_hash,
            1_770_000_001,
            crate::proposal::ProposalScope::ProtectedWeights,
        );
        assert!(matches!(
            sim.admit_proposal(&rogue_prop, &rogue_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
            ))
        ));
        assert!(!sim.is_proposal_admitted(&rogue_prop.proposal_id));

        // 3. Mismatched eval_verdict_hash is rejected.
        let mismatched_prop = SelfImprovementProposal::new(
            "agent-honest".into(),
            "wrong verdict hash".into(),
            "bafk2-mismatch".into(),
            arkhe_core::hash_blake3(b"different-accumulator"),
            1_770_000_002,
            crate::proposal::ProposalScope::ProtectedWeights,
        );
        assert_eq!(
            sim.admit_proposal(&mismatched_prop, &valid_bundle),
            Err(BftError::EvalVerdictHashMismatch {
                expected: acc_hash,
                actual: mismatched_prop.eval_verdict_hash,
            })
        );

        // 4. Tampered proposal_id is rejected.
        let mut tampered_prop = SelfImprovementProposal::new(
            "agent-honest".into(),
            "tampered id".into(),
            "bafk2-tampered".into(),
            acc_hash,
            1_770_000_003,
            crate::proposal::ProposalScope::ProtectedWeights,
        );
        tampered_prop.proposal_id = Digest32::ZERO;
        assert_eq!(
            sim.admit_proposal(&tampered_prop, &valid_bundle),
            Err(BftError::ProposalIdMismatch)
        );

        // 5. Votes for unadmitted proposals are blocked BEFORE signature verification.
        let unadmitted_vote = BftVote {
            chain_id: "wrong-chain".into(),
            epoch: 999,
            validator_set_hash: Digest32::ZERO,
            voter_id: "unregistered".into(),
            proposal_id: rogue_prop.proposal_id,
            approve: true,
            round: 1,
            signature: Vec::new(),
            consensus_core_signature: Vec::new(),
        };
        assert_eq!(
            sim.cast_vote(unadmitted_vote),
            Err(BftError::ProposalNotAdmitted(rogue_prop.proposal_id))
        );

        // 6. Valid RSI proposal is admitted, reaches BFT commit, and emits a verifiable hybrid receipt.
        let valid_prop = SelfImprovementProposal::new(
            "agent-honest".into(),
            "verified rsi run".into(),
            "bafk2-verified".into(),
            acc_hash,
            1_770_000_004,
            crate::proposal::ProposalScope::ProtectedWeights,
        );
        let verified_acc = sim.admit_proposal(&valid_prop, &valid_bundle).unwrap();
        assert_eq!(verified_acc.accumulator_hash(), acc_hash);
        assert!(sim.is_proposal_admitted(&valid_prop.proposal_id));

        let pqc_key = MlDsa65KeyPair::generate();
        let ed_key = SigningKey::from_bytes(&[0x77u8; 32]);
        // Receipt issuance must fail closed before quorum commit.
        assert_eq!(
            sim.issue_approval_receipt(&valid_prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::ProposalNotCommitted {
                proposal_id: valid_prop.proposal_id,
                round: 1,
            })
        );

        for (voter_id, signing_key) in &keys[0..3] {
            let vote = BftVote::new_signed(
                &vset,
                voter_id.clone(),
                valid_prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&valid_prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        // Protected proposal MUST fail closed without a verified GovernanceExecutionPermit (I-07).
        assert_eq!(
            sim.issue_approval_receipt(&valid_prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::HumanQuorumRequired {
                proposal_id: valid_prop.proposal_id,
                scope: ProposalScope::ProtectedWeights,
            })
        );

        // Mismatched permit must also fail closed.
        let mismatched_permit = GovernanceExecutionPermit {
            proposal_id: Digest32::ZERO,
            eval_verdict_hash: acc_hash,
            verdict: ProposalVerdict::RequiresHumanQuorum,
            scope: ProposalScope::ProtectedWeights,
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
            human_registry_hash: arkhe_core::hash_blake3(b"human-registry"),
            reputation_state_root: arkhe_core::hash_blake3(b"rep-root"),
            jailed_set_root: arkhe_core::hash_blake3(b"jailed-root"),
            rsi_evidence_digest: arkhe_core::hash_blake3(b"rsi-digest"),
            envelope_hash: Digest32::ZERO,
            verified_human_signers: vec!["human_0".into(), "human_1".into()],
        };
        assert!(matches!(
            sim.issue_approval_receipt(
                &valid_prop.proposal_id,
                1,
                Some(&mismatched_permit),
                &pqc_key,
                &ed_key
            ),
            Err(BftError::InvalidExecutionPermit(_))
        ));

        // Valid verified GovernanceExecutionPermit authorizes protected receipt issuance.
        let valid_permit = GovernanceExecutionPermit {
            proposal_id: valid_prop.proposal_id,
            eval_verdict_hash: acc_hash,
            verdict: ProposalVerdict::RequiresHumanQuorum,
            scope: ProposalScope::ProtectedWeights,
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
            human_registry_hash: arkhe_core::hash_blake3(b"human-registry"),
            reputation_state_root: arkhe_core::hash_blake3(b"rep-root"),
            jailed_set_root: arkhe_core::hash_blake3(b"jailed-root"),
            rsi_evidence_digest: arkhe_core::hash_blake3(b"rsi-digest"),
            envelope_hash: arkhe_core::hash_blake3(b"test-governance-envelope"),
            verified_human_signers: vec!["human_0".into(), "human_1".into()],
        };
        let receipt = sim
            .issue_approval_receipt(
                &valid_prop.proposal_id,
                1,
                Some(&valid_permit),
                &pqc_key,
                &ed_key,
            )
            .unwrap();
        assert_eq!(receipt.chain_id, vset.chain_id());
        assert_eq!(receipt.epoch, vset.epoch());
        assert_eq!(receipt.validator_set_hash, vset.validator_set_hash());
        assert_eq!(receipt.scope, ProposalScope::ProtectedWeights);
        assert_eq!(receipt.proposal_id, valid_prop.proposal_id);
        assert_eq!(receipt.final_accumulator_hash, acc_hash);
        assert_eq!(receipt.envelope_hash, Some(valid_permit.envelope_hash));
        assert_eq!(
            receipt.human_registry_hash,
            Some(valid_permit.human_registry_hash)
        );
        receipt
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                std::slice::from_ref(&pqc_key.public),
                &[ed_key.verifying_key().to_bytes()],
            )
            .unwrap();

        // Untrusted key or tampered receipt fields (including chain_id, epoch, scope, validator_set_hash) must fail verification.
        let other_pqc = MlDsa65KeyPair::generate();
        assert!(receipt
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                &[other_pqc.public],
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());

        let mut tampered_round = receipt.clone();
        tampered_round.round = 2;
        assert!(tampered_round
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                std::slice::from_ref(&pqc_key.public),
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());

        let mut tampered_chain = receipt.clone();
        tampered_chain.chain_id = "other-chain".into();
        assert!(tampered_chain
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                std::slice::from_ref(&pqc_key.public),
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());

        let mut tampered_epoch = receipt.clone();
        tampered_epoch.epoch = vset.epoch() + 1;
        assert!(tampered_epoch
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                std::slice::from_ref(&pqc_key.public),
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());

        let mut tampered_scope = receipt.clone();
        tampered_scope.scope = ProposalScope::Standard;
        assert!(tampered_scope
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                std::slice::from_ref(&pqc_key.public),
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());

        let mut tampered_vset = receipt;
        tampered_vset.validator_set_hash = Digest32::ZERO;
        assert!(tampered_vset
            .verify_against(
                &vset,
                ProposalScope::ProtectedWeights,
                &[pqc_key.public],
                &[ed_key.verifying_key().to_bytes()],
            )
            .is_err());
    }

    /// Adversarial Probe 9 (`openclaw_reputation_sybil_whitewashing`):
    /// - Chaves Ed25519 desconhecidas ou não vinculadas começam com `0` bps e falham fechado no `cast_vote`.
    /// - Validadores recém-inscritos exigem caução mínima e período probatório antes de votar.
    /// - Um validador penalizado por equivocação não consegue branquear sua reputação gerando
    ///   uma nova identidade na mesma época.
    /// - Tentativa de desserializar `AgentReputation` com `reputation_bps` adulterado é rejeitada.
    #[test]
    fn test_adversarial_probe9_openclaw_reputation_sybil_whitewashing() {
        use crate::reputation::{AgentReputation, ReputationError, DEFAULT_MIN_VALIDATOR_BOND};

        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 5, 4, 1);
        let prop = arkhe_core::hash_blake3(b"probe9-proposal");

        // 1. Sem inscrição com caução, nenhum validador consegue votar (reputação 0 bps).
        let mut unbonded_sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let pk0 = vset.pubkey_bytes(&keys[0].0).unwrap();
        assert_eq!(
            unbonded_sim
                .reputation_tracker()
                .reputation_bps_or_default(&pk0),
            0
        );
        let vote0 =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        assert_eq!(
            unbonded_sim.cast_vote(vote0.clone()),
            Err(BftError::InsufficientReputation {
                voter_id: keys[0].0.clone(),
                reputation_bps: 0,
                min_required_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            })
        );

        // 2. Caução insuficiente é rejeitada na inscrição.
        assert_eq!(
            unbonded_sim
                .reputation_tracker_mut()
                .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND - 1, 5)
                .unwrap_err(),
            ReputationError::InsufficientBond {
                provided: DEFAULT_MIN_VALIDATOR_BOND - 1,
                required: DEFAULT_MIN_VALIDATOR_BOND,
            }
        );

        // 3. Inscrição na época atual (época 5 com probation_epochs = 1) inicia em 0 bps e
        // permanece inelegível durante a carência probatória mesmo após inferência verificada.
        unbonded_sim
            .reputation_tracker_mut()
            .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND, 5)
            .unwrap();
        assert_eq!(
            unbonded_sim
                .reputation_tracker()
                .reputation_bps_or_default(&pk0),
            0
        );
        unbonded_sim
            .reputation_tracker_mut()
            .get_mut(&pk0)
            .unwrap()
            .record_success();
        assert_eq!(
            unbonded_sim
                .reputation_tracker()
                .effective_reputation_bps(&pk0, 5),
            0
        );
        assert_eq!(
            unbonded_sim.cast_vote(vote0),
            Err(BftError::InsufficientReputation {
                voter_id: keys[0].0.clone(),
                reputation_bps: 0,
                min_required_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            })
        );

        // 4. Whitewashing Sybil após slashing: nova chave inserida na mesma época começa em 0 bps.
        let mut sim = make_enrolled_sim(&vset);
        let yes_vote =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let no_vote =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        sim.cast_vote(yes_vote).unwrap();
        assert!(matches!(
            sim.cast_vote(no_vote),
            Err(BftError::EquivocationDetected { .. })
        ));
        assert!(sim.is_jailed(&keys[0].0));

        // Atacante tenta criar uma nova identidade Sybil e inscrevê-la na época 5:
        // fica bloqueada em 0 bps durante a época 5 (sem whitewashing instantâneo).
        let sybil_sk = SigningKey::from_bytes(&[0xEEu8; 32]);
        let sybil_pk = sybil_sk.verifying_key().to_bytes();
        sim.reputation_tracker_mut()
            .enroll_validator(sybil_pk, DEFAULT_MIN_VALIDATOR_BOND, 5)
            .unwrap();
        assert!(!sim.reputation_tracker().is_eligible_at_epoch(
            &sybil_pk,
            5,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));

        // 5. Desserialização de AgentReputation rejeita `reputation_bps` forjado.
        let slashed_rep = sim.reputation_tracker().get(&pk0).unwrap();
        let mut val = serde_json::to_value(slashed_rep).unwrap();
        val["reputation_bps"] = serde_json::json!(10_000);
        assert!(serde_json::from_value::<AgentReputation>(val).is_err());

        // 6. Snapshot canônico CBOR rejeita adulteração de estado.
        let snapshot = sim.reputation_tracker().snapshot(5).unwrap();
        assert!(snapshot.verify_and_restore().is_ok());
        let mut tampered_snapshot = snapshot;
        tampered_snapshot.epoch = 6;
        assert!(tampered_snapshot.verify_and_restore().is_err());
    }

    #[test]
    fn test_quorum_certificate_verify_with_reputation_rejects_jailed_and_slashed_validators() {
        // 5 validadores com f=1 (3f+1 = 4) para que a exclusão de 1 validador mantenha a segurança ativa
        // e exercite especificamente a rejeição por voto de validador bloqueado ou punido.
        let mut registry = Vec::new();
        let mut keys = Vec::new();
        for i in 0..5u64 {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 50).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("val_{i}");
            registry.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vset = ValidatorSet::new("arkhe-jail-test", 1, registry, 1).unwrap();
        let mut sim = make_enrolled_sim(&vset);
        let prop_id = arkhe_core::hash_blake3(b"jail-test-proposal");

        // 4 votos formam quórum (2*5/3 ceil = 4)
        for (vid, sk) in &keys[0..4] {
            let vote = BftVote::new_signed(&vset, vid.clone(), prop_id, true, 1, sk).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        let cert = sim.quorum_certificate(&prop_id, 1).unwrap().clone();

        // Sem bloqueios nem cortes -> passa
        let rep_clean = sim.reputation_tracker().clone();
        let empty_jailed = HashSet::new();
        cert.verify_with_reputation(
            &vset,
            &rep_clean,
            &empty_jailed,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        )
        .unwrap();

        // 1. Validador presente em jailed_validators -> rejeitado com ValidatorJailed
        let mut jailed = HashSet::new();
        jailed.insert("val_0".to_string());
        assert_eq!(
            cert.verify_with_reputation(
                &vset,
                &rep_clean,
                &jailed,
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            ),
            Err(BftError::ValidatorJailed {
                voter_id: "val_0".to_string(),
            })
        );

        // 2. Validador com equivocation_slashes() > 0 mesmo sem constar em jailed_validators
        //    e mesmo com min_reputation_bps = 0 -> rejeitado com ValidatorJailed
        let mut rep_slashed = rep_clean;
        let pk1 = vset.pubkey_bytes("val_1").unwrap();
        let slashed = rep_slashed.get_mut(&pk1).unwrap();
        slashed.record_successes(10_000);
        slashed.slash_equivocation();
        assert!(slashed.equivocation_slashes() > 0);
        assert_eq!(
            cert.verify_with_reputation(&vset, &rep_slashed, &empty_jailed, 0),
            Err(BftError::ValidatorJailed {
                voter_id: "val_1".to_string(),
            })
        );
    }

    fn make_custom_test_rsi_bundle(
        privkey_bytes: &[u8; 32],
        bounds: arkhe_ann_spec::ConvergenceBounds,
        weight_norm_e6: i64,
        loss_delta_e6: i64,
        grad_norm_e6: i64,
    ) -> (RsiEvidenceBundle, Digest32) {
        use arkhe_ann_spec::{
            compute_nostr_state_digest, compute_policy_digest, RsiNostrContent, RsiNostrEvent,
            RsiStepDeltaPayload, RsiStepDeltaRecord, FIXED_POINT_SCALE,
            RSI_STEP_DELTA_SCHEMA_VERSION,
        };

        let modulus = 1000u64;
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: (4 * FIXED_POINT_SCALE) as i64,
            entropy_e6: (2 * FIXED_POINT_SCALE) as i64,
            grad_norm_e6,
            loss_delta_e6,
            loss_e6: FIXED_POINT_SCALE as i64,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: arkhe_core::hash_blake3(b"param-delta-custom").to_hex(),
            purity_e6: 500_000,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 500_000,
            weight_norm_e6,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();

        let canonical_delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&canonical_delta);
        let winding_index = 1u64;
        let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
        transition_input.extend_from_slice(Digest32::ZERO.as_bytes());
        transition_input.extend_from_slice(&winding_index.to_be_bytes());
        transition_input.extend_from_slice(&canonical_delta);
        let final_acc_hash = arkhe_core::hash_blake3(&transition_input);

        let record = RsiStepDeltaRecord {
            accumulator_hash: final_acc_hash.to_hex(),
            delta_digest: delta_digest.to_hex(),
            payload,
            previous_accumulator_hash: Digest32::ZERO.to_hex(),
            winding_index,
        };

        let mut bundle = RsiEvidenceBundle {
            alignment_metrics: None,
            convergence_bounds: bounds,
            coupled_trajectory: None,
            dim: 8,
            final_accumulator_hash: final_acc_hash.to_hex(),
            mode: "sharp".into(),
            n_samples: 64,
            nostr_event: RsiNostrEvent {
                content: String::new(),
                created_at: 1_770_000_000,
                id: String::new(),
                kind: arkhe_ann_spec::NOSTR_KIND_RSI_EVIDENCE,
                pubkey: String::new(),
                sig: String::new(),
                tags: Vec::new(),
            },
            optimizer: "adam".into(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            seed: 42,
            steps: vec![record],
        };

        let bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();

        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_acc_hash.to_hex()),
            bundle_header_digest,
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 8,
            effective_rank: 4.0,
            lambda_ratio: None,
            mode: "sharp".into(),
            policy_digest: Some(policy_digest),
            purity: 0.5,
            s_measure: 2.0,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-13T00:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.5,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        bundle.nostr_event =
            RsiNostrEvent::sign_nip01(&content, privkey_bytes, 1_770_000_000, Vec::new()).unwrap();
        (bundle, final_acc_hash)
    }

    #[test]
    fn test_bft_admit_signed_proposal_via_canonical_rsi_verifier_and_negative_gates() {
        use arkhe_ann_spec::{ConvergenceBounds, FIXED_POINT_SCALE};

        let (vset, _keys) = make_validator_swarm("arkhe-verifier-gate", 1, 4, 1);
        let nostr_sk = [0x33u8; 32];
        let rogue_nostr_sk = [0x44u8; 32];
        let ed_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let rogue_ed_sk = SigningKey::from_bytes(&[0x66u8; 32]);

        let bounds = ConvergenceBounds::default();
        let (valid_bundle, acc_hash) = make_custom_test_rsi_bundle(
            &nostr_sk,
            bounds,
            (10 * FIXED_POINT_SCALE) as i64,
            -50_000,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let trusted_nostr_pk = valid_bundle.nostr_event.pubkey.clone();
        let valid_envelope = SignedRsiEvidenceEnvelope::sign(valid_bundle.clone(), &ed_sk).unwrap();

        let policy = VerifierPolicy::new(
            vec![ed_sk.verifying_key().to_bytes()],
            vec![trusted_nostr_pk.clone()],
            bounds,
        )
        .with_max_grad_norm(10 * FIXED_POINT_SCALE);

        let mut sim =
            BftConsensusSimulator::new_with_canonical_rsi_verifier(vset.clone(), policy).unwrap();

        let valid_prop = SelfImprovementProposal::new(
            "agent-verifier".into(),
            "signed v2 envelope".into(),
            "bafk2-signed-v2".into(),
            acc_hash,
            1_770_000_010,
            ProposalScope::ProtectedWeights,
        );

        // 1. Valid signed envelope admitted via RsiEvidenceVerifier trait
        let acc = sim
            .admit_signed_proposal(&valid_prop, &valid_envelope)
            .unwrap();
        assert_eq!(acc.accumulator_hash(), acc_hash);
        assert!(sim.is_proposal_admitted(&valid_prop.proposal_id));

        // 2. Rejects weight_norm_e6 exceeding policy ceiling
        let loose_weight_bounds = ConvergenceBounds {
            max_weight_norm_fp: 200 * FIXED_POINT_SCALE,
            ..bounds
        };
        let (bad_weight_bundle, bad_weight_acc) = make_custom_test_rsi_bundle(
            &nostr_sk,
            loose_weight_bounds,
            (150 * FIXED_POINT_SCALE) as i64,
            0,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let bad_weight_env = SignedRsiEvidenceEnvelope::sign(bad_weight_bundle, &ed_sk).unwrap();
        let bad_weight_prop = SelfImprovementProposal::new(
            "agent-bad-weight".into(),
            "bad weight_norm_e6".into(),
            "bafk2-bad-weight".into(),
            bad_weight_acc,
            1_770_000_011,
            ProposalScope::Standard,
        );
        assert!(matches!(
            sim.admit_signed_proposal(&bad_weight_prop, &bad_weight_env),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::PolicyCeilingExceeded { .. }
            ))
        ));

        // 3. Rejects loss_delta_e6 exceeding policy ceiling
        let loose_loss_bounds = ConvergenceBounds {
            max_loss_delta_fp: 500_000,
            ..bounds
        };
        let (bad_loss_bundle, bad_loss_acc) = make_custom_test_rsi_bundle(
            &nostr_sk,
            loose_loss_bounds,
            (10 * FIXED_POINT_SCALE) as i64,
            250_000,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let bad_loss_env = SignedRsiEvidenceEnvelope::sign(bad_loss_bundle, &ed_sk).unwrap();
        let bad_loss_prop = SelfImprovementProposal::new(
            "agent-bad-loss".into(),
            "bad loss_delta_e6".into(),
            "bafk2-bad-loss".into(),
            bad_loss_acc,
            1_770_000_012,
            ProposalScope::Standard,
        );
        assert!(matches!(
            sim.admit_signed_proposal(&bad_loss_prop, &bad_loss_env),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::PolicyCeilingExceeded { .. }
            ))
        ));

        // 4. Rejects grad_norm_e6 exceeding max_grad_norm_fp
        let (bad_grad_bundle, bad_grad_acc) = make_custom_test_rsi_bundle(
            &nostr_sk,
            bounds,
            (10 * FIXED_POINT_SCALE) as i64,
            0,
            (25 * FIXED_POINT_SCALE) as i64,
        );
        let bad_grad_env = SignedRsiEvidenceEnvelope::sign(bad_grad_bundle, &ed_sk).unwrap();
        let bad_grad_prop = SelfImprovementProposal::new(
            "agent-bad-grad".into(),
            "bad grad_norm_e6".into(),
            "bafk2-bad-grad".into(),
            bad_grad_acc,
            1_770_000_013,
            ProposalScope::Standard,
        );
        assert!(matches!(
            sim.admit_signed_proposal(&bad_grad_prop, &bad_grad_env),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::ConvergenceViolation {
                    step: 1,
                    ref reason,
                }
            )) if reason == "grad_norm_exceeds_max"
        ));

        // 5. Rejects invalid BIP-340 signature
        let mut bad_bip340_bundle = valid_bundle.clone();
        bad_bip340_bundle.nostr_event.sig = "00".repeat(64);
        let bad_bip340_env = SignedRsiEvidenceEnvelope::sign(bad_bip340_bundle, &ed_sk).unwrap();
        assert!(matches!(
            sim.admit_signed_proposal(&valid_prop, &bad_bip340_env),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(ref reason)
            )) if reason == "invalid_nostr_signature"
        ));

        // 6. Rejects unauthorized Nostr pubkey
        let (rogue_nostr_bundle, rogue_nostr_acc) = make_custom_test_rsi_bundle(
            &rogue_nostr_sk,
            bounds,
            (10 * FIXED_POINT_SCALE) as i64,
            0,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let rogue_nostr_env = SignedRsiEvidenceEnvelope::sign(rogue_nostr_bundle, &ed_sk).unwrap();
        let rogue_nostr_prop = SelfImprovementProposal::new(
            "agent-rogue-nostr".into(),
            "rogue nostr".into(),
            "bafk2-rogue-nostr".into(),
            rogue_nostr_acc,
            1_770_000_014,
            ProposalScope::Standard,
        );
        assert!(matches!(
            sim.admit_signed_proposal(&rogue_nostr_prop, &rogue_nostr_env),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(ref reason)
            )) if reason == "untrusted_nostr_pubkey"
        ));

        // 7. Rejects unknown schema version fail-closed
        let mut bad_schema_env = valid_envelope.clone();
        bad_schema_env.schema_version = "arkhe.rsi.evidence_envelope.v99".into();
        assert!(matches!(
            sim.admit_signed_proposal(&valid_prop, &bad_schema_env),
            Err(BftError::RsiVerification(
                RsiVerifierError::UnsupportedEnvelopeSchemaVersion { .. }
            ))
        ));

        // 8. Rejects untrusted Ed25519 envelope trust root
        let rogue_ed_env = SignedRsiEvidenceEnvelope::sign(valid_bundle, &rogue_ed_sk).unwrap();
        assert!(matches!(
            sim.admit_signed_proposal(&valid_prop, &rogue_ed_env),
            Err(BftError::RsiVerification(
                RsiVerifierError::UntrustedAttestationKey { .. }
            ))
        ));
    }

    #[test]
    fn test_advance_epoch_preserves_slashing_history_bonds_and_rsi_policy() {
        let mut registry = Vec::new();
        let mut keys = Vec::new();
        for i in 0..5u64 {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 70).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("val_{i}");
            registry.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vset = ValidatorSet::new("arkhe-epoch-continuity", 1, registry, 1).unwrap();
        let policy = RsiVerificationPolicy::new(
            vec!["00".repeat(32)],
            arkhe_ann_spec::ConvergenceBounds::default(),
        );
        let mut sim = BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy).unwrap();
        for (idx, (_, sk)) in keys.iter().enumerate() {
            let pk = sk.verifying_key().to_bytes();
            let bond = crate::reputation::DEFAULT_MIN_VALIDATOR_BOND * (idx as u64 + 2);
            sim.reputation_tracker_mut()
                .enroll_validator(pk, bond, 0)
                .unwrap();
            sim.reputation_tracker_mut()
                .get_mut(&pk)
                .unwrap()
                .record_successes(10);
        }

        // Penaliza val_0 por equivocação na época 1
        let pk0 = keys[0].1.verifying_key().to_bytes();
        let pk1 = keys[1].1.verifying_key().to_bytes();
        let bond0_before = sim.reputation_tracker().get(&pk0).unwrap().bonded_stake();
        let bond1_before = sim.reputation_tracker().get(&pk1).unwrap().bonded_stake();
        let prop = arkhe_core::hash_blake3(b"epoch-continuity-prop");
        let v_yes =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let v_no =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        let proof = EquivocationProof::new(&vset, v_yes, v_no).unwrap();
        sim.apply_equivocation_proof(proof).unwrap();

        let bond0_slashed = sim.reputation_tracker().get(&pk0).unwrap().bonded_stake();
        assert!(bond0_slashed < bond0_before);
        assert_eq!(
            sim.reputation_tracker()
                .get(&pk0)
                .unwrap()
                .equivocation_slashes(),
            1
        );

        // Avança para a época 2 preservando reputação, slashing, bonds e política RSI
        let min_rep_before = sim.min_reputation_bps();
        let mut next_sim = sim.advance_epoch(1).unwrap();
        assert_eq!(next_sim.validator_set().epoch(), 2);
        assert!(!next_sim.validator_set().contains_voter("val_0"));
        assert_eq!(next_sim.validator_set().total_nodes(), 4);
        assert_eq!(next_sim.min_reputation_bps(), min_rep_before);

        // Histórico de slashing e saldo de bond permanecem preservados na época 2
        let rep0_next = next_sim.reputation_tracker().get(&pk0).unwrap();
        assert_eq!(rep0_next.equivocation_slashes(), 1);
        assert_eq!(rep0_next.bonded_stake(), bond0_slashed);
        assert_eq!(
            next_sim
                .reputation_tracker()
                .get(&pk1)
                .unwrap()
                .bonded_stake(),
            bond1_before
        );

        // Política RSI continua ativa na época 2 (voto sem admissão RSI é rejeitado)
        let un_admitted = BftVote::new_signed(
            next_sim.validator_set(),
            keys[1].0.clone(),
            prop,
            true,
            1,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(
            next_sim.cast_vote(un_admitted),
            Err(BftError::ProposalNotAdmitted(prop))
        );

        // Mesmo se um novo ValidatorSet reincluir a chave penalizada com new_with_reputation,
        // cast_vote rejeita fail-closed com ValidatorSlashed.
        let vset_reinclude = ValidatorSet::new(
            "arkhe-epoch-continuity",
            2,
            keys.iter().map(|(id, sk)| (id.clone(), sk.verifying_key())),
            1,
        )
        .unwrap();
        let mut sim_reinclude = BftConsensusSimulator::new_with_reputation(
            vset_reinclude.clone(),
            next_sim.reputation_tracker().clone(),
            next_sim.min_reputation_bps(),
        )
        .unwrap();
        let slashed_vote = BftVote::new_signed(
            &vset_reinclude,
            keys[0].0.clone(),
            prop,
            true,
            1,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(
            sim_reinclude.cast_vote(slashed_vote),
            Err(BftError::ValidatorSlashed {
                voter_id: keys[0].0.clone(),
                equivocation_slashes: 1,
            })
        );
    }

    #[test]
    fn test_admit_proposal_rejects_convergence_bounds_grad_norm_bip340_and_untrusted_pubkey() {
        use arkhe_ann_spec::{ConvergenceBounds, DEFAULT_MAX_GRAD_NORM_FP, FIXED_POINT_SCALE};

        let (vset, _keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let trusted_privkey = [0x33u8; 32];
        let rogue_privkey = [0x44u8; 32];
        let bounds = ConvergenceBounds::default();

        let (baseline_bundle, _baseline_acc) = make_signed_test_rsi_bundle(&trusted_privkey);
        let trusted_pubkey = baseline_bundle.nostr_event.pubkey.clone();
        let policy = RsiVerificationPolicy::new(vec![trusted_pubkey], bounds);
        assert_eq!(policy.max_grad_norm_fp, DEFAULT_MAX_GRAD_NORM_FP);

        let mut sim = BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy).unwrap();
        *sim.reputation_tracker_mut() = make_enrolled_tracker(&vset);

        let make_prop = |tag: &str, acc_hash: Digest32, ts: u64| {
            SelfImprovementProposal::new(
                "agent-adversary".into(),
                format!("proposta negativa {tag}"),
                format!("bafk2-{tag}"),
                acc_hash,
                ts,
                crate::proposal::ProposalScope::ProtectedWeights,
            )
        };

        // 1. weight_norm_e6 acima de max_weight_norm_fp -> falha fechada
        let (over_weight_bundle, over_weight_acc) = make_signed_test_rsi_bundle_with_metrics(
            &trusted_privkey,
            (bounds.max_weight_norm_fp + 1) as i64,
            -50_000,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let over_weight_prop = make_prop("over-weight", over_weight_acc, 1_770_000_101);
        assert!(matches!(
            sim.admit_proposal(&over_weight_prop, &over_weight_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::ConvergenceViolation { step: 1, .. }
            ))
        ));
        assert!(!sim.is_proposal_admitted(&over_weight_prop.proposal_id));

        // 2. loss_delta_e6 acima de max_loss_delta_fp -> falha fechada
        let (over_loss_bundle, over_loss_acc) = make_signed_test_rsi_bundle_with_metrics(
            &trusted_privkey,
            (10 * FIXED_POINT_SCALE) as i64,
            bounds.max_loss_delta_fp + 1,
            (5 * FIXED_POINT_SCALE) as i64,
        );
        let over_loss_prop = make_prop("over-loss-delta", over_loss_acc, 1_770_000_102);
        assert!(matches!(
            sim.admit_proposal(&over_loss_prop, &over_loss_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::ConvergenceViolation { step: 1, .. }
            ))
        ));
        assert!(!sim.is_proposal_admitted(&over_loss_prop.proposal_id));

        // 3. grad_norm_e6 acima de max_grad_norm_fp -> falha fechada
        let (over_grad_bundle, over_grad_acc) = make_signed_test_rsi_bundle_with_metrics(
            &trusted_privkey,
            (10 * FIXED_POINT_SCALE) as i64,
            -50_000,
            (DEFAULT_MAX_GRAD_NORM_FP + 1) as i64,
        );
        let over_grad_prop = make_prop("over-grad-norm", over_grad_acc, 1_770_000_103);
        assert!(matches!(
            sim.admit_proposal(&over_grad_prop, &over_grad_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::ConvergenceViolation { step: 1, .. }
            ))
        ));
        assert!(!sim.is_proposal_admitted(&over_grad_prop.proposal_id));

        // 4. Assinatura BIP-340 corrompida (hex válido de 128 caracteres) -> falha fechada
        let (mut bad_sig_bundle, bad_sig_acc) = make_signed_test_rsi_bundle(&trusted_privkey);
        let mut sig_bytes = bad_sig_bundle.nostr_event.sig.into_bytes();
        sig_bytes[0] = if sig_bytes[0] == b'0' { b'1' } else { b'0' };
        bad_sig_bundle.nostr_event.sig = String::from_utf8(sig_bytes).unwrap();
        let bad_sig_prop = make_prop("corrupted-bip340", bad_sig_acc, 1_770_000_104);
        assert!(matches!(
            sim.admit_proposal(&bad_sig_prop, &bad_sig_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
            ))
        ));
        assert!(!sim.is_proposal_admitted(&bad_sig_prop.proposal_id));

        // 5. nostr_event.pubkey ausente de trusted_pubkeys -> falha fechada
        let (untrusted_bundle, untrusted_acc) = make_signed_test_rsi_bundle(&rogue_privkey);
        let untrusted_prop = make_prop("untrusted-pubkey", untrusted_acc, 1_770_000_105);
        assert!(matches!(
            sim.admit_proposal(&untrusted_prop, &untrusted_bundle),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
            ))
        ));
        assert!(!sim.is_proposal_admitted(&untrusted_prop.proposal_id));
    }

    #[test]
    fn admit_signed_proposal_accepts_real_python_v2_envelope() {
        const REAL_PYTHON_V2_ENVELOPE_JSON: &str =
            include_str!("../../../../tests/fixtures/rsi_v3_3_v2_envelope_with_ext_digest.json");

        let envelope: SignedRsiEvidenceEnvelope = serde_json::from_str(REAL_PYTHON_V2_ENVELOPE_JSON)
            .expect(
                "envelope v2 real gerado por arkhe_rsi_v3_3.py deve desserializar em SignedRsiEvidenceEnvelope estrito",
            );
        assert_eq!(envelope.schema_version, "arkhe.rsi.evidence_envelope.v2");

        let ext_digest_tag = envelope
            .bundle
            .nostr_event
            .tags
            .iter()
            .find(|tag| tag.len() == 2 && tag[0] == "ext_digest")
            .expect("nostr_event.tags deve conter a tag ext_digest ancorando rsi_extensions.v1");
        assert_eq!(ext_digest_tag[1].len(), 64);

        let trust_root_bytes: [u8; 32] = *Digest32::from_hex(&envelope.attestation.public_key_hex)
            .expect("public_key_hex Ed25519 válido (32 bytes)")
            .as_bytes();
        let trusted_nostr_pk = envelope.bundle.nostr_event.pubkey.clone();
        let expected_acc_hash = Digest32::from_hex(&envelope.bundle.final_accumulator_hash)
            .expect("final_accumulator_hash válido");

        let policy = VerifierPolicy::new(
            vec![trust_root_bytes],
            vec![trusted_nostr_pk],
            envelope.bundle.convergence_bounds,
        );
        let (vset, _keys) = make_validator_swarm("arkhe-real-py-v2", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new_with_canonical_rsi_verifier(vset, policy).unwrap();

        let proposal = SelfImprovementProposal::new(
            "agent-rsi-v3-3".into(),
            "envelope v2 real com anexo rsi_extensions.v1 ancorado via ext_digest".into(),
            "bafk2-real-python-v3-3-v2".into(),
            expected_acc_hash,
            1_770_000_200,
            ProposalScope::ProtectedWeights,
        );

        let acc = sim
            .admit_signed_proposal(&proposal, &envelope)
            .expect("admit_signed_proposal deve admitir envelope v2 real gerado pelo Python");
        assert_eq!(acc.accumulator_hash(), expected_acc_hash);
        assert!(sim.is_proposal_admitted(&proposal.proposal_id));
    }

    #[test]
    fn admit_signed_proposal_accepts_real_python_v3_envelope() {
        use arkhe_rsi_verifier::{
            RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION, RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION,
        };

        const REAL_V3_3_ENVELOPE_JSON: &str =
            include_str!("../tests/fixtures/real_v3_3_signed_envelope.json");

        let envelope: SignedRsiEvidenceEnvelope = serde_json::from_str(REAL_V3_3_ENVELOPE_JSON)
            .expect("envelope v3 real gerado por arkhe_rsi_v3_3.py deve desserializar em Rust");
        assert_eq!(
            envelope.schema_version,
            RSI_EVIDENCE_ENVELOPE_CERTIFIED_SCHEMA_VERSION
        );
        assert!(envelope.bundle.alignment_metrics.is_some());
        assert!(envelope.bundle.coupled_trajectory.is_some());
        assert!(envelope.neural_abstraction_certificate.is_some());

        let ed_pubkey_bytes: [u8; 32] = *Digest32::from_hex(&envelope.attestation.public_key_hex)
            .expect("ed25519 pubkey hex")
            .as_bytes();
        let nostr_pubkey = envelope.bundle.nostr_event.pubkey.clone();
        let expected_acc_hash =
            Digest32::from_hex(&envelope.bundle.final_accumulator_hash).expect("final acc hash");

        let (vset, _keys) = make_validator_swarm("arkhe-real-v3-3", 1, 4, 1);
        let policy = VerifierPolicy::new(
            vec![ed_pubkey_bytes],
            vec![nostr_pubkey],
            envelope.bundle.convergence_bounds,
        );
        let mut sim = BftConsensusSimulator::new_with_canonical_rsi_verifier(vset, policy).unwrap();

        let prop = SelfImprovementProposal::new(
            "agent-rsi-v3-3".into(),
            "Real Python arkhe_rsi_v3_3.py v3 certified envelope".into(),
            "bafk2-real-v3-3-cert".into(),
            expected_acc_hash,
            1_770_000_200,
            ProposalScope::ProtectedWeights,
        );

        // 1. Envelope v3 real admitido na rodada BFT
        let acc = sim
            .admit_signed_proposal(&prop, &envelope)
            .expect("admit_signed_proposal deve aceitar envelope v3 real de arkhe_rsi_v3_3.py");
        assert_eq!(acc.accumulator_hash(), expected_acc_hash);
        assert!(sim.is_proposal_admitted(&prop.proposal_id));

        // 2. Adulteração em alignment_metrics falha fechado com EnvelopeDigestMismatch
        let mut tampered_am = envelope.clone();
        tampered_am
            .bundle
            .alignment_metrics
            .as_mut()
            .unwrap()
            .goal_drift_e6 += 1;
        assert!(matches!(
            sim.admit_signed_proposal(&prop, &tampered_am),
            Err(BftError::RsiVerification(
                RsiVerifierError::EnvelopeDigestMismatch { .. }
            ))
        ));

        // 3. Adulteração em coupled_trajectory falha fechado com EnvelopeDigestMismatch
        let mut tampered_ct = envelope.clone();
        tampered_ct
            .bundle
            .coupled_trajectory
            .as_mut()
            .unwrap()
            .regret_budget_e6 += 1;
        assert!(matches!(
            sim.admit_signed_proposal(&prop, &tampered_ct),
            Err(BftError::RsiVerification(
                RsiVerifierError::EnvelopeDigestMismatch { .. }
            ))
        ));

        // 4. Adulteração no certificado neural falha fechado com EnvelopeDigestMismatch
        let mut tampered_cert = envelope.clone();
        tampered_cert
            .neural_abstraction_certificate
            .as_mut()
            .unwrap()
            .bounds_e6
            .ibp_radius_e6 += 1;
        assert!(matches!(
            sim.admit_signed_proposal(&prop, &tampered_cert),
            Err(BftError::RsiVerification(
                RsiVerifierError::EnvelopeDigestMismatch { .. }
            ))
        ));

        // 5. Envelope v3 sem certificado neural falha fechado
        let mut missing_cert = envelope.clone();
        missing_cert.neural_abstraction_certificate = None;
        assert!(matches!(
            sim.admit_signed_proposal(&prop, &missing_cert),
            Err(BftError::RsiVerification(
                RsiVerifierError::MissingNeuralCertificateInV3
            ))
        ));

        // 6. Envelope v2 contendo certificado neural falha fechado
        let mut v2_with_cert = envelope.clone();
        v2_with_cert.schema_version = RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string();
        assert!(matches!(
            sim.admit_signed_proposal(&prop, &v2_with_cert),
            Err(BftError::RsiVerification(
                RsiVerifierError::UnexpectedNeuralCertificateInV2
            ))
        ));
    }

    #[test]
    fn byzantine_vote_with_corrupt_core_sig_cannot_stall_qc_seal() {
        // Enxame n=5, f=1 -> quórum=4, piso bizantino ativo 3f+1=4.
        // 1 validador bizantino envia voto com signature CBOR válida, porém
        // consensus_core_signature corrompida. Sem a correção, cast_vote persiste
        // o voto envenenado em self.votes sem punir o remetente e trava permanentemente
        // QuorumCertificate::seal enquanto evaluate_proposal retorna FinalizedCommit.
        let (vset, keys) = make_validator_swarm("arkhe-core-sig-poison", 1, 5, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_corrupt_core_sig");

        let (byz_id, byz_key) = &keys[0];
        let byz_pk = byz_key.verifying_key().to_bytes();
        let bond_before = sim
            .reputation_tracker()
            .get(&byz_pk)
            .unwrap()
            .bonded_stake();

        let mut poisoned =
            BftVote::new_signed(&vset, byz_id.clone(), prop, true, 1, byz_key).unwrap();
        poisoned.consensus_core_signature[0] ^= 0xFF;

        // BftVote::verify deve falhar fechado quando consensus_core_signature estiver corrompida.
        assert_eq!(
            poisoned.verify(&vset),
            Err(BftError::InvalidSignature {
                voter_id: byz_id.clone(),
            })
        );

        // Voto com consensus_core_signature vazia também deve falhar fechado em BftVote::verify.
        let mut empty_core_sig =
            BftVote::new_signed(&vset, byz_id.clone(), prop, true, 1, byz_key).unwrap();
        empty_core_sig.consensus_core_signature.clear();
        assert_eq!(empty_core_sig.verify(&vset), Err(BftError::UnsignedVote));

        // cast_vote deve rejeitar o voto envenenado ANTES de inseri-lo em self.votes,
        // sem aplicar jail nem slashing (slashing exige EquivocationProof verificado).
        assert_eq!(
            sim.cast_vote(poisoned.clone()),
            Err(BftError::InvalidSignature {
                voter_id: byz_id.clone(),
            })
        );
        assert!(
            !sim.is_jailed(byz_id),
            "rejeição de consensus_core_signature inválida não deve aplicar jail sem EquivocationProof"
        );
        let rep = sim.reputation_tracker().get(&byz_pk).unwrap();
        assert_eq!(rep.equivocation_slashes(), 0);
        assert_eq!(rep.bonded_stake(), bond_before);

        // Replay do voto envenenado continua sendo rejeitado sem aplicar slashing.
        assert!(sim.cast_vote(poisoned).is_err());
        assert_eq!(
            sim.reputation_tracker()
                .get(&byz_pk)
                .unwrap()
                .equivocation_slashes(),
            0
        );

        // Os 4 validadores honestos restantes devem selar o QuorumCertificate normalmente sem travamento.
        for (voter_id, signing_key) in &keys[1..5] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        let cert = sim
            .quorum_certificate(&prop, 1)
            .expect("QuorumCertificate deve ser selado pelos validadores honestos");
        assert_eq!(cert.votes.len(), 4);
        assert!(cert.votes.iter().all(|v| v.voter_id != *byz_id));
        cert.verify_with_reputation(
            &vset,
            sim.reputation_tracker(),
            sim.jailed_validators(),
            sim.min_reputation_bps(),
        )
        .unwrap();
    }

    #[test]
    fn issue_approval_receipt_rejects_cached_qc_after_signer_slashed() {
        let trusted_privkey = [0x33u8; 32];
        let (valid_bundle, acc_hash) = make_signed_test_rsi_bundle(&trusted_privkey);
        let policy = RsiVerificationPolicy::with_training_defaults(vec![valid_bundle
            .nostr_event
            .pubkey
            .clone()]);
        let prop = SelfImprovementProposal::new(
            "agent-qc-invalidation".into(),
            "test qc invalidation after slashing".into(),
            "bafk2-qc-invalidation".into(),
            acc_hash,
            1_770_000_100,
            ProposalScope::Standard,
        );
        let pqc_key = MlDsa65KeyPair::generate();
        let ed_key = SigningKey::from_bytes(&[0x55u8; 32]);

        // Cenário A: n=4, f=1 (quórum=3, 2f+1=3).
        // Após punição de 1 signatário, o subconjunto remanescente cai para 2 < 2f+1 (3),
        // invalidando imediatamente o QC em self.certificates e bloqueando issue_approval_receipt.
        let (vset_4, keys_4) = make_validator_swarm("arkhe-qc-invalidate-4", 1, 4, 1);
        let mut sim_4 =
            BftConsensusSimulator::new_with_rsi_governance(vset_4.clone(), policy.clone()).unwrap();
        *sim_4.reputation_tracker_mut() = make_enrolled_tracker(&vset_4);
        sim_4.admit_proposal(&prop, &valid_bundle).unwrap();

        for (voter_id, signing_key) in &keys_4[0..3] {
            let vote = BftVote::new_signed(
                &vset_4,
                voter_id.clone(),
                prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim_4.cast_vote(vote).unwrap();
        }
        assert!(sim_4.quorum_certificate(&prop.proposal_id, 1).is_some());

        let eq_prop = arkhe_core::hash_blake3(b"equivocation-invalidation-4");
        let v_yes =
            BftVote::new_signed(&vset_4, keys_4[0].0.clone(), eq_prop, true, 2, &keys_4[0].1)
                .unwrap();
        let v_no = BftVote::new_signed(
            &vset_4,
            keys_4[0].0.clone(),
            eq_prop,
            false,
            2,
            &keys_4[0].1,
        )
        .unwrap();
        let proof_4 = EquivocationProof::new(&vset_4, v_yes, v_no).unwrap();
        sim_4.apply_equivocation_proof(proof_4).unwrap();

        assert!(
            sim_4.quorum_certificate(&prop.proposal_id, 1).is_none(),
            "QC com subconjunto remanescente abaixo de 2f+1 deve ser invalidado imediatamente"
        );
        assert!(
            sim_4
                .issue_approval_receipt(&prop.proposal_id, 1, None, &pqc_key, &ed_key)
                .is_err(),
            "issue_approval_receipt deve rejeitar proposta cujo QC foi invalidado por slashing"
        );

        // Cenário B: n=20, f=4 (quórum=14, 2f+1=9).
        // Após punição de 1 dos 14 signatários, o subconjunto remanescente (13) cai abaixo de
        // validator_set.quorum() (14), mesmo permanecendo >= 2f+1 (9). O QC em cache deve ser
        // invalidado imediatamente e issue_approval_receipt deve falhar fechado com ProposalNotCommitted.
        let (vset_20, keys_20) = make_validator_swarm("arkhe-qc-invalidate-20", 1, 20, 4);
        let mut sim_20 =
            BftConsensusSimulator::new_with_rsi_governance(vset_20.clone(), policy).unwrap();
        *sim_20.reputation_tracker_mut() = make_enrolled_tracker(&vset_20);
        sim_20.admit_proposal(&prop, &valid_bundle).unwrap();

        for (voter_id, signing_key) in &keys_20[0..14] {
            let vote = BftVote::new_signed(
                &vset_20,
                voter_id.clone(),
                prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim_20.cast_vote(vote).unwrap();
        }
        assert!(sim_20.quorum_certificate(&prop.proposal_id, 1).is_some());

        let v_yes_20 = BftVote::new_signed(
            &vset_20,
            keys_20[0].0.clone(),
            eq_prop,
            true,
            2,
            &keys_20[0].1,
        )
        .unwrap();
        let v_no_20 = BftVote::new_signed(
            &vset_20,
            keys_20[0].0.clone(),
            eq_prop,
            false,
            2,
            &keys_20[0].1,
        )
        .unwrap();
        let proof_20 = EquivocationProof::new(&vset_20, v_yes_20, v_no_20).unwrap();
        sim_20.apply_equivocation_proof(proof_20).unwrap();

        assert!(
            sim_20.quorum_certificate(&prop.proposal_id, 1).is_none(),
            "QC sub-quórum (13 < quorum=14) deve ser invalidado imediatamente"
        );
        assert_eq!(
            sim_20.issue_approval_receipt(&prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::ProposalNotCommitted {
                proposal_id: prop.proposal_id,
                round: 1,
            })
        );
    }

    #[test]
    fn tampered_consensus_core_signature_does_not_slash_honest_validator() {
        let (vset, keys) = make_validator_swarm("arkhe-no-slash-on-tamper", 1, 5, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_tampered_core_sig_no_slash");

        let (honest_id, honest_key) = &keys[0];
        let honest_pk = honest_key.verifying_key().to_bytes();
        let bond_before = sim
            .reputation_tracker()
            .get(&honest_pk)
            .unwrap()
            .bonded_stake();

        let valid_vote =
            BftVote::new_signed(&vset, honest_id.clone(), prop, true, 1, honest_key).unwrap();

        // Atacante passivo adultera 1 byte de consensus_core_signature (não coberto por VoteSigningPayload).
        let mut tampered = valid_vote.clone();
        tampered.consensus_core_signature[0] ^= 0x01;

        assert_eq!(
            sim.cast_vote(tampered),
            Err(BftError::InvalidSignature {
                voter_id: honest_id.clone(),
            })
        );

        // Sem EquivocationProof verificado, o validador honesto NÃO pode sofrer jail nem slashing.
        assert!(
            !sim.is_jailed(honest_id),
            "adulteração de consensus_core_signature sem EquivocationProof não pode aplicar jail"
        );
        assert!(sim.equivocation_proof(honest_id).is_none());
        let rep = sim.reputation_tracker().get(&honest_pk).unwrap();
        assert_eq!(
            rep.equivocation_slashes(),
            0,
            "validador honesto não pode sofrer slashing sem EquivocationProof"
        );
        assert_eq!(
            rep.bonded_stake(),
            bond_before,
            "bond do validador honesto deve permanecer intacto"
        );

        // O validador honesto continua apto a votar legitimamente e selar o QuorumCertificate.
        sim.cast_vote(valid_vote).unwrap();
        for (voter_id, signing_key) in &keys[1..4] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert!(sim.quorum_certificate(&prop, 1).is_some());
    }

    #[test]
    fn punishing_validator_invalidates_sub_quorum_certificate_when_n_gt_3f_plus_1() {
        let trusted_privkey = [0x44u8; 32];
        let (valid_bundle, acc_hash) = make_signed_test_rsi_bundle(&trusted_privkey);
        let policy = RsiVerificationPolicy::with_training_defaults(vec![valid_bundle
            .nostr_event
            .pubkey
            .clone()]);
        let prop = SelfImprovementProposal::new(
            "agent-sub-quorum-qc".into(),
            "test sub-quorum qc invalidation when n > 3f + 1".into(),
            "bafk2-sub-quorum-qc".into(),
            acc_hash,
            1_770_000_300,
            ProposalScope::Standard,
        );
        let pqc_key = MlDsa65KeyPair::generate();
        let ed_key = SigningKey::from_bytes(&[0x66u8; 32]);

        // n=10, f=1 -> 3f+1=4, 2f+1=3, mas validator_set.quorum() = floor(20/3)+1 = 7.
        let (vset, keys) = make_validator_swarm("arkhe-sub-quorum-n10-f1", 1, 10, 1);
        assert_eq!(vset.byzantine_nodes(), 1);
        assert_eq!(vset.quorum(), 7);

        let mut sim = BftConsensusSimulator::new_with_rsi_governance(vset.clone(), policy).unwrap();
        *sim.reputation_tracker_mut() = make_enrolled_tracker(&vset);
        sim.admit_proposal(&prop, &valid_bundle).unwrap();

        for (voter_id, signing_key) in &keys[0..7] {
            let vote = BftVote::new_signed(
                &vset,
                voter_id.clone(),
                prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert!(sim.quorum_certificate(&prop.proposal_id, 1).is_some());
        assert_eq!(
            sim.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        // Punição de keys[0] via EquivocationProof reduz os votos elegíveis do QC de 7 para 6 (< quorum=7, embora >= 2f+1=3).
        let eq_prop = arkhe_core::hash_blake3(b"equivocation-n10-f1");
        let v_yes =
            BftVote::new_signed(&vset, keys[0].0.clone(), eq_prop, true, 2, &keys[0].1).unwrap();
        let v_no =
            BftVote::new_signed(&vset, keys[0].0.clone(), eq_prop, false, 2, &keys[0].1).unwrap();
        let proof = EquivocationProof::new(&vset, v_yes, v_no).unwrap();
        sim.apply_equivocation_proof(proof).unwrap();

        assert!(
            sim.quorum_certificate(&prop.proposal_id, 1).is_none(),
            "QC sub-quórum (6 < quorum=7) deve ser invalidado imediatamente mesmo quando 6 >= 2f+1 (3)"
        );
        assert_eq!(
            sim.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::InProgress,
            "evaluate_proposal não pode retornar FinalizedCommit após invalidação de QC sub-quórum"
        );
        assert_eq!(
            sim.issue_approval_receipt(&prop.proposal_id, 1, None, &pqc_key, &ed_key),
            Err(BftError::ProposalNotCommitted {
                proposal_id: prop.proposal_id,
                round: 1,
            })
        );
    }

    #[test]
    fn cast_vote_during_hold_never_produces_finalized_commit_without_qc() {
        // n = 4, f = 1 -> 3f + 1 = 4, quorum = 3
        let (vset, keys) = make_validator_swarm("arkhe-hold-cast-vote", 1, 4, 1);
        let mut sim = make_enrolled_sim(&vset);
        let prop = arkhe_core::hash_blake3(b"proposal_cast_vote_during_hold");

        // Envelope inválido com max_round_latency_ms == 0 deve ser rejeitado em try_set_operational_envelope
        // e falhar fechado em Hold se passado diretamente a evaluate_proposal_in_envelope.
        let zero_latency_envelope = BftOperationalEnvelope {
            max_round_latency_ms: 0,
            min_active_validators: 4,
            partition_detected: false,
        };
        assert!(matches!(
            sim.try_set_operational_envelope(zero_latency_envelope.clone()),
            Err(BftError::InvalidOperationalEnvelope(_))
        ));
        assert!(matches!(
            sim.evaluate_proposal_in_envelope(&prop, 1, &zero_latency_envelope, 0),
            BftRoundState::Hold { .. }
        ));

        // Ativa partição via try_set_operational_envelope -> rodada entra em Hold.
        let mut partitioned = sim.operational_envelope().clone();
        partitioned.partition_detected = true;
        sim.try_set_operational_envelope(partitioned).unwrap();

        // Todos os votos enviados durante Hold devem falhar fechado com RoundInHold,
        // sem persistir votos nem selar QuorumCertificate.
        for (voter_id, signing_key) in &keys[0..3] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            assert!(matches!(
                sim.cast_vote(vote),
                Err(BftError::RoundInHold {
                    proposal_id,
                    round: 1,
                    ..
                }) if proposal_id == prop
            ));
        }
        assert!(sim.quorum_certificate(&prop, 1).is_none());

        // Após saída de Hold, evaluate_proposal nunca retorna FinalizedCommit sem QC selado.
        let mut recovered = sim.operational_envelope().clone();
        recovered.partition_detected = false;
        sim.try_set_operational_envelope(recovered).unwrap();

        assert!(sim.quorum_certificate(&prop, 1).is_none());
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
    }
}
