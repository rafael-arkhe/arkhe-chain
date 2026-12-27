//! Verificador canônico de `QuorumCertificate` e `ValidatorSet` com transição
//! atômica de época (`next_epoch`).

use std::collections::{BTreeMap, HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const VALIDATOR_SET_DOMAIN: &[u8] = b"ARKHE:CONSENSUS_CORE:VALIDATOR_SET:v1";
const CERTIFIED_VOTE_DOMAIN: &[u8] = b"ARKHE:CONSENSUS_CORE:CERTIFIED_VOTE:v1";
const QUORUM_CERT_DOMAIN: &[u8] = b"ARKHE:CONSENSUS_CORE:QUORUM_CERTIFICATE:v1";

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusCoreError {
    #[error("conjunto de validadores vazio")]
    ZeroValidators,
    #[error(
        "limite bizantino excedido: byzantine_nodes ({byzantine_nodes}) * 3 >= total_nodes ({total_nodes})"
    )]
    ByzantineThresholdExceeded {
        byzantine_nodes: usize,
        total_nodes: usize,
    },
    #[error("identificador de validador duplicado: {0}")]
    DuplicateValidatorId(String),
    #[error(
        "chave pública Ed25519 duplicada para '{voter_id}' (já usada por '{existing_voter_id}')"
    )]
    DuplicateVerifyingKey {
        voter_id: String,
        existing_voter_id: String,
    },
    #[error("chave pública Ed25519 inválida para validador: {voter_id}")]
    InvalidVerifyingKey { voter_id: String },
    #[error("hash do conjunto de validadores divergente")]
    ValidatorSetHashMismatch,
    #[error("estouro aritmético ao avançar época")]
    EpochOverflow,
    #[error("chain_id divergente: esperado '{expected}', obtido '{actual}'")]
    ChainIdMismatch { expected: String, actual: String },
    #[error("época divergente: esperado {expected}, obtido {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("validator_set_hash divergente")]
    ValidatorSetMismatch,
    #[error("validador não registrado: {0}")]
    UnregisteredVoter(String),
    #[error("voto sem assinatura")]
    UnsignedVote,
    #[error("assinatura Ed25519 malformada: esperado {expected} bytes, obtido {actual}")]
    MalformedSignature { expected: usize, actual: usize },
    #[error("assinatura Ed25519 inválida para validador: {voter_id}")]
    InvalidSignature { voter_id: String },
    #[error("quórum insuficiente: necessário {required}, obtido {actual}")]
    InsufficientQuorum { required: usize, actual: usize },
    #[error("voto duplicado no certificado para validador: {voter_id}")]
    DuplicateVoteInCertificate { voter_id: String },
    #[error("voto incompatível com o certificado para validador: {voter_id}")]
    InvalidCertificateVote { voter_id: String },
    #[error("veredito conflitante no certificado para validador: {voter_id}")]
    ConflictingVerdictInCertificate { voter_id: String },
    #[error("hash do certificado de quórum divergente")]
    CertificateHashMismatch,
    #[error("limite máximo de rodadas ({max_round}) atingido na altura {height}")]
    MaxRoundExceeded { height: u64, max_round: u32 },
    #[error("caução inválida (deve ser maior que zero) para validador: {0}")]
    InvalidBond(String),
    #[error("prova de equivocação inválida: {0}")]
    InvalidEquivocationEvidence(String),
    #[error("erro de serialização canônica: {0}")]
    Serialization(String),
}

fn domain_hash(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0u8]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

#[derive(Serialize)]
struct ValidatorSetHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &'a BTreeMap<String, [u8; 32]>,
}

/// Conjunto determinístico de validadores vinculado a `(chain_id, epoch)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSet {
    chain_id: String,
    epoch: u64,
    byzantine_nodes: usize,
    validators: BTreeMap<String, [u8; 32]>,
    validator_set_hash: [u8; 32],
}

impl ValidatorSet {
    pub fn new(
        chain_id: impl Into<String>,
        epoch: u64,
        validators: impl IntoIterator<Item = (String, VerifyingKey)>,
        byzantine_nodes: usize,
    ) -> Result<Self, ConsensusCoreError> {
        let chain_id = chain_id.into();
        let mut canonical_validators = BTreeMap::new();
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::new();

        for (voter_id, vk) in validators {
            if canonical_validators.contains_key(&voter_id) {
                return Err(ConsensusCoreError::DuplicateValidatorId(voter_id));
            }
            let key_bytes = vk.to_bytes();
            if let Some(existing_voter_id) = seen_keys.insert(key_bytes, voter_id.clone()) {
                return Err(ConsensusCoreError::DuplicateVerifyingKey {
                    voter_id,
                    existing_voter_id,
                });
            }
            canonical_validators.insert(voter_id, key_bytes);
        }

        let total_nodes = canonical_validators.len();
        if total_nodes == 0 {
            return Err(ConsensusCoreError::ZeroValidators);
        }
        if byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(ConsensusCoreError::ByzantineThresholdExceeded {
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

    pub fn from_raw_keys(
        chain_id: impl Into<String>,
        epoch: u64,
        validators: impl IntoIterator<Item = (String, [u8; 32])>,
        byzantine_nodes: usize,
    ) -> Result<Self, ConsensusCoreError> {
        let mut parsed = Vec::new();
        for (voter_id, key_bytes) in validators {
            let vk = VerifyingKey::from_bytes(&key_bytes).map_err(|_| {
                ConsensusCoreError::InvalidVerifyingKey {
                    voter_id: voter_id.clone(),
                }
            })?;
            parsed.push((voter_id, vk));
        }
        Self::new(chain_id, epoch, parsed, byzantine_nodes)
    }

    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        byzantine_nodes: usize,
        validators: &BTreeMap<String, [u8; 32]>,
    ) -> Result<[u8; 32], ConsensusCoreError> {
        let payload = ValidatorSetHashPayload {
            chain_id,
            epoch,
            byzantine_nodes,
            validators,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| ConsensusCoreError::Serialization(e.to_string()))?;
        Ok(domain_hash(VALIDATOR_SET_DOMAIN, &encoded))
    }

    pub fn validate(&self) -> Result<(), ConsensusCoreError> {
        let total_nodes = self.validators.len();
        if total_nodes == 0 {
            return Err(ConsensusCoreError::ZeroValidators);
        }
        if self
            .byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(ConsensusCoreError::ByzantineThresholdExceeded {
                byzantine_nodes: self.byzantine_nodes,
                total_nodes,
            });
        }
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::with_capacity(total_nodes);
        for (voter_id, key_bytes) in &self.validators {
            VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                ConsensusCoreError::InvalidVerifyingKey {
                    voter_id: voter_id.clone(),
                }
            })?;
            if let Some(existing_voter_id) = seen_keys.insert(*key_bytes, voter_id.clone()) {
                return Err(ConsensusCoreError::DuplicateVerifyingKey {
                    voter_id: voter_id.clone(),
                    existing_voter_id,
                });
            }
        }
        let expected = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            self.byzantine_nodes,
            &self.validators,
        )?;
        if self.validator_set_hash != expected {
            return Err(ConsensusCoreError::ValidatorSetHashMismatch);
        }
        Ok(())
    }

    /// Transição determinística e atômica para `epoch + 1`, removendo validadores
    /// penalizados ou encarcerados (`excluded_voters`).
    pub fn next_epoch(
        &self,
        excluded_voters: &HashSet<String>,
        byzantine_nodes: usize,
    ) -> Result<Self, ConsensusCoreError> {
        self.validate()?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(ConsensusCoreError::EpochOverflow)?;
        let mut next_validators = Vec::with_capacity(self.validators.len());
        for (voter_id, key_bytes) in &self.validators {
            if !excluded_voters.contains(voter_id) {
                let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                    ConsensusCoreError::InvalidVerifyingKey {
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

    /// Limiar estrito de quórum BFT: menor inteiro estritamente maior que `2/3 * total_nodes`.
    pub fn quorum(&self) -> usize {
        let total = self.validators.len();
        total.saturating_mul(2) / 3 + 1
    }

    pub fn validator_set_hash(&self) -> [u8; 32] {
        self.validator_set_hash
    }

    pub fn contains_voter(&self, voter_id: &str) -> bool {
        self.validators.contains_key(voter_id)
    }

    pub fn verifying_key(&self, voter_id: &str) -> Result<VerifyingKey, ConsensusCoreError> {
        let key_bytes = self
            .validators
            .get(voter_id)
            .ok_or_else(|| ConsensusCoreError::UnregisteredVoter(voter_id.to_string()))?;
        VerifyingKey::from_bytes(key_bytes).map_err(|_| ConsensusCoreError::InvalidVerifyingKey {
            voter_id: voter_id.to_string(),
        })
    }

    pub fn validators(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.validators
    }
}

/// Calcula o limiar estrito de quórum BFT: menor inteiro estritamente maior que
/// `2/3 * total_nodes` (`floor(2 * total_nodes / 3) + 1`), preservando a interseção
/// bizantina `2q - N >= f + 1` (com `f = (N - 1) / 3`) para qualquer `total_nodes >= 1`.
///
/// Retorna `0` para `total_nodes == 0`.
pub const fn bft_quorum_threshold(total_nodes: usize) -> usize {
    if total_nodes == 0 {
        return 0;
    }
    total_nodes.saturating_mul(2) / 3 + 1
}

#[derive(Serialize)]
struct CertifiedVoteSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    voter_id: &'a str,
    height: u64,
    round: u32,
    block_id: &'a [u8; 32],
    approve: bool,
}

/// Voto Ed25519 assinado e vinculado a `(chain_id, epoch, validator_set_hash, height, round, block_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub voter_id: String,
    pub height: u64,
    pub round: u32,
    pub block_id: [u8; 32],
    pub approve: bool,
    pub signature: Vec<u8>,
}

impl CertifiedVote {
    pub fn signing_digest(&self) -> Result<[u8; 32], ConsensusCoreError> {
        let payload = CertifiedVoteSigningPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            voter_id: &self.voter_id,
            height: self.height,
            round: self.round,
            block_id: &self.block_id,
            approve: self.approve,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| ConsensusCoreError::Serialization(e.to_string()))?;
        Ok(domain_hash(CERTIFIED_VOTE_DOMAIN, &encoded))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        validator_set: &ValidatorSet,
        voter_id: String,
        height: u64,
        round: u32,
        block_id: [u8; 32],
        approve: bool,
        signing_key: &SigningKey,
    ) -> Result<Self, ConsensusCoreError> {
        let mut vote = Self {
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
            voter_id,
            height,
            round,
            block_id,
            approve,
            signature: Vec::new(),
        };
        let digest = vote.signing_digest()?;
        let sig = signing_key.sign(&digest);
        vote.signature = sig.to_bytes().to_vec();
        Ok(vote)
    }

    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusCoreError> {
        if self.chain_id != validator_set.chain_id() {
            return Err(ConsensusCoreError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(ConsensusCoreError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(ConsensusCoreError::ValidatorSetMismatch);
        }
        let vk = validator_set.verifying_key(&self.voter_id)?;
        if self.signature.is_empty() {
            return Err(ConsensusCoreError::UnsignedVote);
        }
        if self.signature.len() != 64 {
            return Err(ConsensusCoreError::MalformedSignature {
                expected: 64,
                actual: self.signature.len(),
            });
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig_bytes);
        let digest = self.signing_digest()?;
        vk.verify_strict(&digest, &signature)
            .map_err(|_| ConsensusCoreError::InvalidSignature {
                voter_id: self.voter_id.clone(),
            })
    }
}

#[derive(Serialize)]
struct QuorumCertificateHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a [u8; 32],
    height: u64,
    round: u32,
    block_id: &'a [u8; 32],
    approve: bool,
    votes: &'a [CertifiedVote],
}

/// Certificado canônico de quórum indexado por `(height, round, block_id)`,
/// verificável offline tanto em `arkhe-chain` quanto em `arkhe-openclaw`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: [u8; 32],
    pub height: u64,
    pub round: u32,
    pub block_id: [u8; 32],
    pub approve: bool,
    pub votes: Vec<CertifiedVote>,
    pub certificate_hash: [u8; 32],
}

impl QuorumCertificate {
    #[allow(clippy::too_many_arguments)]
    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        validator_set_hash: &[u8; 32],
        height: u64,
        round: u32,
        block_id: &[u8; 32],
        approve: bool,
        votes: &[CertifiedVote],
    ) -> Result<[u8; 32], ConsensusCoreError> {
        let payload = QuorumCertificateHashPayload {
            chain_id,
            epoch,
            validator_set_hash,
            height,
            round,
            block_id,
            approve,
            votes,
        };
        let encoded = serde_json::to_vec(&payload)
            .map_err(|e| ConsensusCoreError::Serialization(e.to_string()))?;
        Ok(domain_hash(QUORUM_CERT_DOMAIN, &encoded))
    }

    pub fn seal(
        validator_set: &ValidatorSet,
        height: u64,
        round: u32,
        block_id: [u8; 32],
        approve: bool,
        mut votes: Vec<CertifiedVote>,
    ) -> Result<Self, ConsensusCoreError> {
        votes.sort_by(|a, b| a.voter_id.cmp(&b.voter_id));
        let chain_id = validator_set.chain_id().to_string();
        let epoch = validator_set.epoch();
        let validator_set_hash = validator_set.validator_set_hash();
        let certificate_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            &validator_set_hash,
            height,
            round,
            &block_id,
            approve,
            &votes,
        )?;
        let cert = Self {
            chain_id,
            epoch,
            validator_set_hash,
            height,
            round,
            block_id,
            approve,
            votes,
            certificate_hash,
        };
        cert.verify(validator_set)?;
        Ok(cert)
    }

    /// Verifica integralmente o `QuorumCertificate` contra `validator_set`.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), ConsensusCoreError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(ConsensusCoreError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(ConsensusCoreError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(ConsensusCoreError::ValidatorSetMismatch);
        }

        let required = validator_set.quorum();
        if self.votes.len() < required {
            return Err(ConsensusCoreError::InsufficientQuorum {
                required,
                actual: self.votes.len(),
            });
        }

        let mut seen = HashSet::with_capacity(self.votes.len());
        for vote in &self.votes {
            if vote.height != self.height
                || vote.round != self.round
                || vote.block_id != self.block_id
            {
                return Err(ConsensusCoreError::InvalidCertificateVote {
                    voter_id: vote.voter_id.clone(),
                });
            }
            if vote.approve != self.approve {
                return Err(ConsensusCoreError::ConflictingVerdictInCertificate {
                    voter_id: vote.voter_id.clone(),
                });
            }
            if !seen.insert(vote.voter_id.as_str()) {
                return Err(ConsensusCoreError::DuplicateVoteInCertificate {
                    voter_id: vote.voter_id.clone(),
                });
            }
            vote.verify(validator_set)?;
        }

        let expected = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            &self.validator_set_hash,
            self.height,
            self.round,
            &self.block_id,
            self.approve,
            &self.votes,
        )?;
        if self.certificate_hash != expected {
            return Err(ConsensusCoreError::CertificateHashMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_validators(n: usize) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut keys = Vec::new();
        let mut pubkeys = Vec::new();
        for i in 0..n {
            let mut seed = [0u8; 32];
            seed[0] = (i + 1) as u8;
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("val-{i}");
            pubkeys.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vs = ValidatorSet::new("arkhe-chain", 0, pubkeys, (n - 1) / 3).unwrap();
        (vs, keys)
    }

    #[test]
    fn quorum_certificate_seals_verifies_and_rejects_tampering() {
        let (vs, keys) = make_validators(4);
        let block_id = [0x42; 32];
        let votes: Vec<CertifiedVote> = keys[..3]
            .iter()
            .map(|(id, sk)| {
                CertifiedVote::new_signed(&vs, id.clone(), 7, 1, block_id, true, sk).unwrap()
            })
            .collect();
        let mut cert = QuorumCertificate::seal(&vs, 7, 1, block_id, true, votes).unwrap();
        assert_eq!(cert.verify(&vs), Ok(()));

        // Tampering with round invalidates certificate
        cert.round = 2;
        assert!(cert.verify(&vs).is_err());
    }

    #[test]
    fn validator_set_next_epoch_excludes_jailed_validators_atomically() {
        let (vs, _) = make_validators(4);
        let mut excluded = HashSet::new();
        excluded.insert("val-0".to_string());
        let next = vs.next_epoch(&excluded, 0).unwrap();
        assert_eq!(next.epoch(), 1);
        assert_eq!(next.total_nodes(), 3);
        assert!(!next.contains_voter("val-0"));
        assert!(next.contains_voter("val-1"));
    }

    #[test]
    fn bft_quorum_threshold_enforces_strict_byzantine_intersection() {
        assert_eq!(bft_quorum_threshold(0), 0);

        let expected = [
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 3),
            (5, 4),
            (6, 5),
            (7, 5),
            (8, 6),
            (9, 7),
            (10, 7),
            (11, 8),
            (12, 9),
        ];

        for (n, expected_q) in expected {
            let q = bft_quorum_threshold(n);
            assert_eq!(q, expected_q, "limiar BFT incorreto para N={n}");
            assert!(q <= n, "quórum não pode exceder N={n}");
            let f = (n - 1) / 3;
            assert!(
                2 * q - n >= f + 1,
                "interseção bizantina violada para N={n}: q={q}, f={f}"
            );
        }

        // Garante ausência de overflow para limite superior de usize.
        assert!(bft_quorum_threshold(usize::MAX) > 0);
    }
}
