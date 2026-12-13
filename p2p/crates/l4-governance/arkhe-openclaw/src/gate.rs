use crate::bft::{BftError, QuorumCertificate, ValidatorSet};
pub use crate::proposal::ProposalScope;
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::AgentReputationTracker;
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const HUMAN_QUORUM_REGISTRY_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_REGISTRY:v1";
pub const HUMAN_QUORUM_ATTESTATION_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";
pub const HUMAN_QUORUM_DOMAIN: &str = HUMAN_QUORUM_ATTESTATION_DOMAIN;
pub const SIGNED_GOVERNANCE_ENVELOPE_DOMAIN: &str = "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE:v1";
pub const SIGNED_GOVERNANCE_ENVELOPE_VERSION: u16 = 1;
pub const DEFAULT_MAX_ATTESTATION_AGE_SECS: u64 = 3_600;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("O registro de quórum humano requer pelo menos um signatário registrado")]
    ZeroHumanSigners,
    #[error(
        "Limiar de quórum humano inválido: threshold ({threshold}) deve estar entre 1 e total_signers ({total_signers})"
    )]
    InvalidQuorumThreshold {
        threshold: usize,
        total_signers: usize,
    },
    #[error("Identificador de signatário humano duplicado no registro: {0}")]
    DuplicateSignerId(String),
    #[error(
        "Chave pública Ed25519 duplicada para o signatário humano '{signer_id}' (já registrada para '{existing_signer_id}')"
    )]
    DuplicateVerifyingKey {
        signer_id: String,
        existing_signer_id: String,
    },
    #[error("Chave pública Ed25519 inválida para o signatário humano: {signer_id}")]
    InvalidVerifyingKey { signer_id: String },
    #[error(
        "Resumo do registro de quórum humano divergente: esperado {expected}, obtido {actual}"
    )]
    HumanRegistryHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Estouro aritmético ao avançar a época do registro de quórum humano")]
    EpochOverflow,
    #[error(
        "Versão de envelope de governança não suportada: esperado {expected}, obtido {actual}"
    )]
    UnsupportedEnvelopeVersion { expected: u16, actual: u16 },
    #[error("Identificador de cadeia divergente: esperado '{expected}', obtido '{actual}'")]
    ChainIdMismatch { expected: String, actual: String },
    #[error("Época divergente: esperado {expected}, obtido {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("Resumo do conjunto de validadores divergente: esperado {expected}, obtido {actual}")]
    ValidatorSetHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Resumo do envelope de governança divergente: esperado {expected}, obtido {actual}")]
    EnvelopeHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error(
        "proposal_id adulterado ou incompatível com os campos canônicos (incluindo ProposalScope): esperado {expected}, obtido {actual}"
    )]
    ProposalIdTampered {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("A proposta deve vincular um eval_verdict_hash canônico não nulo")]
    ZeroEvalVerdictHash,
    #[error(
        "QuorumCertificate referencia proposal_id divergente: esperado {expected}, obtido {actual}"
    )]
    QuorumCertificateProposalMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Falha na verificação BFT: {0}")]
    Bft(#[from] BftError),
    #[error("Execução bloqueada: veredito da proposta é {verdict:?}")]
    ProposalNotApproved { verdict: ProposalVerdict },
    #[error(
        "Quórum humano insuficiente ({verified}/{required} assinaturas válidas); veredito: {verdict:?}"
    )]
    HumanQuorumRequired {
        verdict: ProposalVerdict,
        verified: usize,
        required: usize,
    },
    #[error("Signatário humano não registrado: {0}")]
    UnregisteredHumanSigner(String),
    #[error("Atestado humano não assinado para signatário: {signer_id}")]
    UnsignedAttestation { signer_id: String },
    #[error(
        "Assinatura Ed25519 malformada do signatário '{signer_id}': esperado {expected} bytes, obtido {actual}"
    )]
    MalformedSignature {
        signer_id: String,
        expected: usize,
        actual: usize,
    },
    #[error("Assinatura Ed25519 inválida para signatário humano: {signer_id}")]
    InvalidSignature { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia proposal_id divergente")]
    ProposalIdMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia eval_verdict_hash divergente")]
    EvalVerdictHashMismatch { signer_id: String },
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia escopo divergente: esperado {expected:?}, obtido {actual:?}"
    )]
    ScopeMismatch {
        signer_id: String,
        expected: ProposalScope,
        actual: ProposalScope,
    },
    #[error("Signatário humano '{signer_id}' não aprovou a proposta")]
    AttestationNotApproved { signer_id: String },
    #[error(
        "Atestado humano expirado para '{signer_id}' (signed_at={signed_at}, now={now}, max_age_secs={max_age_secs})"
    )]
    AttestationExpired {
        signer_id: String,
        signed_at: u64,
        now: u64,
        max_age_secs: u64,
    },
    #[error(
        "Timestamp inválido no atestado humano de '{signer_id}' (signed_at={signed_at}, now={now})"
    )]
    AttestationTimestampInvalid {
        signer_id: String,
        signed_at: u64,
        now: u64,
    },
    #[error("Atestado humano duplicado para o signatário: {0}")]
    DuplicateHumanSigner(String),
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
}

#[derive(Serialize)]
struct HumanQuorumRegistryHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    threshold: usize,
    signers: &'a BTreeMap<String, [u8; 32]>,
}

/// Registro canônico vinculado à cadeia e à época para operadores humanos do quórum I-07.
///
/// Espelha `ValidatorSet`, garantindo chaves Ed25519 únicas, resumo canônico em CBOR e
/// rotação determinística de época via `next_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumRegistry {
    chain_id: String,
    epoch: u64,
    threshold: usize,
    signers: BTreeMap<String, [u8; 32]>,
    human_registry_hash: Digest32,
}

impl HumanQuorumRegistry {
    pub fn new(
        chain_id: impl Into<String>,
        epoch: u64,
        signers: impl IntoIterator<Item = (String, VerifyingKey)>,
        threshold: usize,
    ) -> Result<Self, GovernanceGateError> {
        let chain_id = chain_id.into();
        let mut canonical_signers = BTreeMap::new();
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::new();

        for (signer_id, verifying_key) in signers {
            if canonical_signers.contains_key(&signer_id) {
                return Err(GovernanceGateError::DuplicateSignerId(signer_id));
            }
            let key_bytes = verifying_key.to_bytes();
            if let Some(existing_signer_id) = seen_keys.insert(key_bytes, signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateVerifyingKey {
                    signer_id,
                    existing_signer_id,
                });
            }
            canonical_signers.insert(signer_id, key_bytes);
        }

        let total_signers = canonical_signers.len();
        if total_signers == 0 {
            return Err(GovernanceGateError::ZeroHumanSigners);
        }
        if threshold == 0 || threshold > total_signers {
            return Err(GovernanceGateError::InvalidQuorumThreshold {
                threshold,
                total_signers,
            });
        }

        let human_registry_hash =
            Self::compute_hash_from_parts(&chain_id, epoch, threshold, &canonical_signers)?;

        Ok(Self {
            chain_id,
            epoch,
            threshold,
            signers: canonical_signers,
            human_registry_hash,
        })
    }

    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        threshold: usize,
        signers: &BTreeMap<String, [u8; 32]>,
    ) -> Result<Digest32, GovernanceGateError> {
        let payload = HumanQuorumRegistryHashPayload {
            chain_id,
            epoch,
            threshold,
            signers,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            HUMAN_QUORUM_REGISTRY_DOMAIN,
            &encoded,
        ))
    }

    /// Revalida todas as invariantes e o resumo canônico (protege registros desserializados).
    pub fn validate(&self) -> Result<(), GovernanceGateError> {
        let total_signers = self.signers.len();
        if total_signers == 0 {
            return Err(GovernanceGateError::ZeroHumanSigners);
        }
        if self.threshold == 0 || self.threshold > total_signers {
            return Err(GovernanceGateError::InvalidQuorumThreshold {
                threshold: self.threshold,
                total_signers,
            });
        }

        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::with_capacity(total_signers);
        for (signer_id, key_bytes) in &self.signers {
            VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                GovernanceGateError::InvalidVerifyingKey {
                    signer_id: signer_id.clone(),
                }
            })?;
            if let Some(existing_signer_id) = seen_keys.insert(*key_bytes, signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateVerifyingKey {
                    signer_id: signer_id.clone(),
                    existing_signer_id,
                });
            }
        }

        let expected_hash = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            self.threshold,
            &self.signers,
        )?;
        if self.human_registry_hash != expected_hash {
            return Err(GovernanceGateError::HumanRegistryHashMismatch {
                expected: expected_hash,
                actual: self.human_registry_hash,
            });
        }

        Ok(())
    }

    /// Produz um `HumanQuorumRegistry` rotacionado para `epoch + 1`, removendo `excluded_signers`.
    pub fn next_epoch(
        &self,
        excluded_signers: &HashSet<String>,
        threshold: usize,
    ) -> Result<Self, GovernanceGateError> {
        self.validate()?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(GovernanceGateError::EpochOverflow)?;
        let mut next_signers = Vec::with_capacity(self.signers.len());
        for (signer_id, key_bytes) in &self.signers {
            if !excluded_signers.contains(signer_id) {
                let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                    GovernanceGateError::InvalidVerifyingKey {
                        signer_id: signer_id.clone(),
                    }
                })?;
                next_signers.push((signer_id.clone(), vk));
            }
        }
        Self::new(self.chain_id.clone(), next_epoch, next_signers, threshold)
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn signer_count(&self) -> usize {
        self.signers.len()
    }

    pub fn human_registry_hash(&self) -> Digest32 {
        self.human_registry_hash
    }

    pub fn contains_signer(&self, signer_id: &str) -> bool {
        self.signers.contains_key(signer_id)
    }

    pub fn verifying_key(&self, signer_id: &str) -> Result<VerifyingKey, GovernanceGateError> {
        let key_bytes = self
            .signers
            .get(signer_id)
            .ok_or_else(|| GovernanceGateError::UnregisteredHumanSigner(signer_id.to_string()))?;
        VerifyingKey::from_bytes(key_bytes).map_err(|_| GovernanceGateError::InvalidVerifyingKey {
            signer_id: signer_id.to_string(),
        })
    }

    pub fn signers(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.signers
    }
}

#[derive(Serialize)]
struct HumanAttestationSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    human_registry_hash: &'a Digest32,
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    scope: ProposalScope,
    approved: bool,
    signed_at: u64,
}

/// Atestado humano Ed25519 vinculado a cadeia, época, `HumanQuorumRegistry`, proposta e escopo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub chain_id: String,
    pub epoch: u64,
    pub human_registry_hash: Digest32,
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub scope: ProposalScope,
    pub approved: bool,
    pub signed_at: u64,
    pub signature: Vec<u8>,
}

impl HumanQuorumAttestation {
    /// Computa o resumo canônico em CBOR com separação de domínio para assinatura/verificação.
    pub fn signing_digest(&self) -> Result<Digest32, GovernanceGateError> {
        let payload = HumanAttestationSigningPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            human_registry_hash: &self.human_registry_hash,
            signer_id: &self.signer_id,
            proposal_id: &self.proposal_id,
            eval_verdict_hash: &self.eval_verdict_hash,
            scope: self.scope,
            approved: self.approved,
            signed_at: self.signed_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            HUMAN_QUORUM_ATTESTATION_DOMAIN,
            &encoded,
        ))
    }

    /// Cria um atestado humano assinado em Ed25519 vinculado ao `HumanQuorumRegistry` ativo.
    pub fn new_signed(
        registry: &HumanQuorumRegistry,
        signer_id: String,
        proposal: &SelfImprovementProposal,
        approved: bool,
        signed_at: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, GovernanceGateError> {
        registry.validate()?;
        if !proposal.verify_id() {
            return Err(GovernanceGateError::ProposalIdTampered {
                expected: proposal.compute_id(),
                actual: proposal.proposal_id,
            });
        }
        let mut att = Self {
            chain_id: registry.chain_id().to_string(),
            epoch: registry.epoch(),
            human_registry_hash: registry.human_registry_hash(),
            signer_id,
            proposal_id: proposal.proposal_id,
            eval_verdict_hash: proposal.eval_verdict_hash,
            scope: proposal.scope,
            approved,
            signed_at,
            signature: Vec::new(),
        };
        let digest = att.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        att.signature = sig.to_bytes().to_vec();
        Ok(att)
    }
}

#[derive(Serialize)]
struct SignedGovernanceEnvelopeHashPayload<'a> {
    version: u16,
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    human_registry_hash: &'a Digest32,
    proposal: &'a SelfImprovementProposal,
    quorum_certificate: &'a QuorumCertificate,
    human_attestations: &'a [HumanQuorumAttestation],
}

/// Artefato unificado e verificável offline que vincula proposta com escopo,
/// `QuorumCertificate` BFT, atestados humanos e raízes de época em CBOR canônico.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGovernanceEnvelope {
    pub version: u16,
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub human_registry_hash: Digest32,
    pub proposal: SelfImprovementProposal,
    pub quorum_certificate: QuorumCertificate,
    pub human_attestations: Vec<HumanQuorumAttestation>,
    pub envelope_hash: Digest32,
}

impl SignedGovernanceEnvelope {
    pub fn compute_hash(&self) -> Result<Digest32, GovernanceGateError> {
        let payload = SignedGovernanceEnvelopeHashPayload {
            version: self.version,
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            human_registry_hash: &self.human_registry_hash,
            proposal: &self.proposal,
            quorum_certificate: &self.quorum_certificate,
            human_attestations: &self.human_attestations,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            SIGNED_GOVERNANCE_ENVELOPE_DOMAIN,
            &encoded,
        ))
    }

    /// Sela um `SignedGovernanceEnvelope` canônico e o valida integralmente antes de retorná-lo.
    pub fn seal(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        proposal: SelfImprovementProposal,
        quorum_certificate: QuorumCertificate,
        mut human_attestations: Vec<HumanQuorumAttestation>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        human_attestations.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        let mut envelope = Self {
            version: SIGNED_GOVERNANCE_ENVELOPE_VERSION,
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
            human_registry_hash: human_registry.human_registry_hash(),
            proposal,
            quorum_certificate,
            human_attestations,
            envelope_hash: Digest32::ZERO,
        };
        envelope.envelope_hash = envelope.compute_hash()?;
        GovernanceExecutionGate::verify_envelope(
            &envelope,
            validator_set,
            human_registry,
            now,
            max_attestation_age_secs,
        )?;
        Ok(envelope)
    }

    /// Serializa o envelope em CBOR canônico determinístico (compatível com Rust e Python).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, GovernanceGateError> {
        arkhe_core::to_canonical_cbor(self)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))
    }

    /// Desserializa um envelope a partir de bytes CBOR canônicos.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, GovernanceGateError> {
        arkhe_core::from_canonical_cbor(bytes)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))
    }
}

/// Recibo de autorização emitido somente quando todas as invariantes BFT e I-07 são verificadas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub human_registry_hash: Digest32,
    pub envelope_hash: Digest32,
    pub verified_human_signers: Vec<String>,
}

/// Verificador L4 sem estado (stateless) e fail-closed para `SignedGovernanceEnvelope`.
///
/// Valida ponta a ponta a integridade da proposta (`proposal_id` + `ProposalScope`),
/// o `QuorumCertificate` BFT e o quórum humano Ed25519 (Invariante I-07) offline contra
/// as raízes fixadas `ValidatorSet` e `HumanQuorumRegistry`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GovernanceExecutionGate;

impl GovernanceExecutionGate {
    /// Verifica offline um `SignedGovernanceEnvelope` sem exigir estado de reputação externo.
    pub fn verify_envelope(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            None,
            now,
            max_attestation_age_secs,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` aplicando também o piso de reputação BFT
    /// e a segurança ativa `3f + 1` sobre o `QuorumCertificate`.
    pub fn verify_envelope_with_reputation(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation: &AgentReputationTracker,
        min_reputation_bps: u32,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            Some((reputation, min_reputation_bps)),
            now,
            max_attestation_age_secs,
        )
    }

    fn verify_envelope_inner(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_policy: Option<(&AgentReputationTracker, u32)>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if envelope.version != SIGNED_GOVERNANCE_ENVELOPE_VERSION {
            return Err(GovernanceGateError::UnsupportedEnvelopeVersion {
                expected: SIGNED_GOVERNANCE_ENVELOPE_VERSION,
                actual: envelope.version,
            });
        }

        validator_set.validate()?;
        human_registry.validate()?;

        // Garante alinhamento entre ValidatorSet e HumanQuorumRegistry
        if validator_set.chain_id() != human_registry.chain_id() {
            return Err(GovernanceGateError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: human_registry.chain_id().to_string(),
            });
        }
        if validator_set.epoch() != human_registry.epoch() {
            return Err(GovernanceGateError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: human_registry.epoch(),
            });
        }

        // Verifica vínculos de raiz do envelope
        if envelope.chain_id != validator_set.chain_id() {
            return Err(GovernanceGateError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: envelope.chain_id.clone(),
            });
        }
        if envelope.epoch != validator_set.epoch() {
            return Err(GovernanceGateError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: envelope.epoch,
            });
        }
        if envelope.validator_set_hash != validator_set.validator_set_hash() {
            return Err(GovernanceGateError::ValidatorSetHashMismatch {
                expected: validator_set.validator_set_hash(),
                actual: envelope.validator_set_hash,
            });
        }
        if envelope.human_registry_hash != human_registry.human_registry_hash() {
            return Err(GovernanceGateError::HumanRegistryHashMismatch {
                expected: human_registry.human_registry_hash(),
                actual: envelope.human_registry_hash,
            });
        }

        // Recomputa e verifica envelope_hash canônico
        let expected_envelope_hash = envelope.compute_hash()?;
        if envelope.envelope_hash != expected_envelope_hash {
            return Err(GovernanceGateError::EnvelopeHashMismatch {
                expected: expected_envelope_hash,
                actual: envelope.envelope_hash,
            });
        }

        // Recomputa e verifica proposal_id (inclui ProposalScope)
        let expected_proposal_id = envelope.proposal.compute_id();
        if envelope.proposal.proposal_id != expected_proposal_id {
            return Err(GovernanceGateError::ProposalIdTampered {
                expected: expected_proposal_id,
                actual: envelope.proposal.proposal_id,
            });
        }

        if envelope.proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        // Verifica o QuorumCertificate BFT
        match reputation_policy {
            Some((reputation, min_reputation_bps)) => {
                envelope.quorum_certificate.verify_with_reputation(
                    validator_set,
                    reputation,
                    min_reputation_bps,
                )?;
            }
            None => {
                envelope.quorum_certificate.verify(validator_set)?;
            }
        }

        if envelope.quorum_certificate.proposal_id != envelope.proposal.proposal_id {
            return Err(GovernanceGateError::QuorumCertificateProposalMismatch {
                expected: envelope.proposal.proposal_id,
                actual: envelope.quorum_certificate.proposal_id,
            });
        }

        if !envelope.quorum_certificate.approve {
            return Err(GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            });
        }

        // Aplica Invariante I-07 de acordo com o ProposalScope vinculado à proposta
        let scope = envelope.proposal.scope;
        if scope.requires_human_quorum() {
            let verified_human_signers = Self::verify_human_quorum(
                &envelope.proposal,
                human_registry,
                &envelope.human_attestations,
                now,
                max_attestation_age_secs,
            )?;
            Ok(GovernanceExecutionPermit {
                proposal_id: envelope.proposal.proposal_id,
                eval_verdict_hash: envelope.proposal.eval_verdict_hash,
                verdict: ProposalVerdict::RequiresHumanQuorum,
                scope,
                chain_id: envelope.chain_id.clone(),
                epoch: envelope.epoch,
                validator_set_hash: envelope.validator_set_hash,
                human_registry_hash: envelope.human_registry_hash,
                envelope_hash: envelope.envelope_hash,
                verified_human_signers,
            })
        } else {
            // Mesmo em escopo Standard, valida quaisquer atestados presentes para evitar anexos forjados
            let verified_human_signers = if envelope.human_attestations.is_empty() {
                Vec::new()
            } else {
                Self::verify_human_attestations_list(
                    &envelope.proposal,
                    human_registry,
                    &envelope.human_attestations,
                    now,
                    max_attestation_age_secs,
                )?
            };
            Ok(GovernanceExecutionPermit {
                proposal_id: envelope.proposal.proposal_id,
                eval_verdict_hash: envelope.proposal.eval_verdict_hash,
                verdict: ProposalVerdict::ApprovedByBft,
                scope,
                chain_id: envelope.chain_id.clone(),
                epoch: envelope.epoch,
                validator_set_hash: envelope.validator_set_hash,
                human_registry_hash: envelope.human_registry_hash,
                envelope_hash: envelope.envelope_hash,
                verified_human_signers,
            })
        }
    }

    fn verify_human_quorum(
        proposal: &SelfImprovementProposal,
        registry: &HumanQuorumRegistry,
        attestations: &[HumanQuorumAttestation],
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let verified_signers = Self::verify_human_attestations_list(
            proposal,
            registry,
            attestations,
            now,
            max_attestation_age_secs,
        )?;

        if verified_signers.len() < registry.threshold() {
            return Err(GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: verified_signers.len(),
                required: registry.threshold(),
            });
        }

        Ok(verified_signers)
    }

    fn verify_human_attestations_list(
        proposal: &SelfImprovementProposal,
        registry: &HumanQuorumRegistry,
        attestations: &[HumanQuorumAttestation],
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let mut seen_signers: HashSet<String> = HashSet::new();
        let mut verified_signers: Vec<String> = Vec::new();

        for att in attestations {
            if att.chain_id != registry.chain_id() {
                return Err(GovernanceGateError::ChainIdMismatch {
                    expected: registry.chain_id().to_string(),
                    actual: att.chain_id.clone(),
                });
            }
            if att.epoch != registry.epoch() {
                return Err(GovernanceGateError::EpochMismatch {
                    expected: registry.epoch(),
                    actual: att.epoch,
                });
            }
            if att.human_registry_hash != registry.human_registry_hash() {
                return Err(GovernanceGateError::HumanRegistryHashMismatch {
                    expected: registry.human_registry_hash(),
                    actual: att.human_registry_hash,
                });
            }

            let verifying_key = registry.verifying_key(&att.signer_id)?;

            if !seen_signers.insert(att.signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateHumanSigner(
                    att.signer_id.clone(),
                ));
            }

            if att.proposal_id != proposal.proposal_id {
                return Err(GovernanceGateError::ProposalIdMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.eval_verdict_hash != proposal.eval_verdict_hash {
                return Err(GovernanceGateError::EvalVerdictHashMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.scope != proposal.scope {
                return Err(GovernanceGateError::ScopeMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: proposal.scope,
                    actual: att.scope,
                });
            }

            if !att.approved {
                return Err(GovernanceGateError::AttestationNotApproved {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.signed_at == 0 || att.signed_at > now {
                return Err(GovernanceGateError::AttestationTimestampInvalid {
                    signer_id: att.signer_id.clone(),
                    signed_at: att.signed_at,
                    now,
                });
            }

            if now.saturating_sub(att.signed_at) > max_attestation_age_secs {
                return Err(GovernanceGateError::AttestationExpired {
                    signer_id: att.signer_id.clone(),
                    signed_at: att.signed_at,
                    now,
                    max_age_secs: max_attestation_age_secs,
                });
            }

            if att.signature.is_empty() {
                return Err(GovernanceGateError::UnsignedAttestation {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.signature.len() != 64 {
                return Err(GovernanceGateError::MalformedSignature {
                    signer_id: att.signer_id.clone(),
                    expected: 64,
                    actual: att.signature.len(),
                });
            }

            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&att.signature);
            let signature = Signature::from_bytes(&sig_bytes);

            let digest = att.signing_digest()?;
            verifying_key
                .verify_strict(digest.as_bytes(), &signature)
                .map_err(|_| GovernanceGateError::InvalidSignature {
                    signer_id: att.signer_id.clone(),
                })?;

            verified_signers.push(att.signer_id.clone());
        }

        verified_signers.sort();
        Ok(verified_signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft::{BftConsensusSimulator, BftVote};

    fn make_validator_swarm(
        chain_id: &str,
        epoch: u64,
        count: usize,
        byzantine_nodes: usize,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut entries = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("val_{i}");
            entries.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vset = ValidatorSet::new(chain_id, epoch, entries, byzantine_nodes).unwrap();
        (vset, keys)
    }

    fn make_human_registry(
        chain_id: &str,
        epoch: u64,
        count: usize,
        threshold: usize,
    ) -> (HumanQuorumRegistry, Vec<(String, SigningKey)>) {
        let mut entries = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("human_{i}");
            entries.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let registry = HumanQuorumRegistry::new(chain_id, epoch, entries, threshold).unwrap();
        (registry, keys)
    }

    fn seal_qc(
        vset: &ValidatorSet,
        val_keys: &[(String, SigningKey)],
        proposal_id: Digest32,
        approve: bool,
    ) -> QuorumCertificate {
        let mut bft = BftConsensusSimulator::new(vset.clone()).unwrap();
        for (vid, sk) in val_keys.iter().take(vset.quorum()) {
            let vote = BftVote::new_signed(vset, vid.clone(), proposal_id, approve, 1, sk).unwrap();
            bft.cast_vote(vote).unwrap();
        }
        bft.quorum_certificate(&proposal_id, 1).unwrap().clone()
    }

    #[test]
    fn test_human_quorum_registry_validation_and_rotation() {
        let empty: Vec<(String, VerifyingKey)> = Vec::new();
        assert_eq!(
            HumanQuorumRegistry::new("arkhe-mainnet", 1, empty, 1).unwrap_err(),
            GovernanceGateError::ZeroHumanSigners
        );

        let (reg, keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        assert_eq!(reg.epoch(), 1);
        assert_eq!(reg.threshold(), 2);
        assert_eq!(reg.signer_count(), 3);
        reg.validate().unwrap();

        // Duplicate VerifyingKey rejected (Sybil defense)
        let dup_entries = vec![
            ("human_a".to_string(), keys[0].1.verifying_key()),
            ("human_b".to_string(), keys[0].1.verifying_key()),
        ];
        assert_eq!(
            HumanQuorumRegistry::new("arkhe-mainnet", 1, dup_entries, 2).unwrap_err(),
            GovernanceGateError::DuplicateVerifyingKey {
                signer_id: "human_b".into(),
                existing_signer_id: "human_a".into(),
            }
        );

        // Epoch rotation excluding human_0
        let mut excluded = HashSet::new();
        excluded.insert("human_0".to_string());
        let next = reg.next_epoch(&excluded, 2).unwrap();
        assert_eq!(next.epoch(), 2);
        assert_eq!(next.signer_count(), 2);
        assert!(!next.contains_signer("human_0"));
        assert_ne!(next.human_registry_hash(), reg.human_registry_hash());
    }

    #[test]
    fn test_signed_governance_envelope_standard_and_protected_offline_verification() {
        let (vset, val_keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let (hreg, human_keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        let now = 1_770_000_100;

        // 1. Standard scope passes with BFT QuorumCertificate alone
        let std_prop = SelfImprovementProposal::new_with_scope(
            "agent-std".into(),
            "Ajuste de hiperparâmetro padrão".into(),
            "bafk2-std".into(),
            arkhe_core::hash_blake3(b"std-evidence"),
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_qc = seal_qc(&vset, &val_keys, std_prop.proposal_id, true);
        let std_env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            std_prop.clone(),
            std_qc,
            Vec::new(),
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();

        // Canonical CBOR roundtrip + offline verify
        let cbor = std_env.to_canonical_cbor().unwrap();
        let decoded = SignedGovernanceEnvelope::from_canonical_cbor(&cbor).unwrap();
        let permit = GovernanceExecutionGate::verify_envelope(
            &decoded,
            &vset,
            &hreg,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert!(permit.verified_human_signers.is_empty());

        // 2. Protected ConstitutionalAmendment requires 2-of-3 human attestations
        let prot_prop = SelfImprovementProposal::new_with_scope(
            "agent-prot".into(),
            "Emenda constitucional I-07".into(),
            "bafk2-prot".into(),
            arkhe_core::hash_blake3(b"prot-evidence"),
            1_770_000_000,
            ProposalScope::ConstitutionalAmendment,
        );
        let prot_qc = seal_qc(&vset, &val_keys, prot_prop.proposal_id, true);

        // Without human attestations -> fails closed
        assert_eq!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                prot_prop.clone(),
                prot_qc.clone(),
                Vec::new(),
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 0,
                required: 2,
            }
        );

        let att0 = HumanQuorumAttestation::new_signed(
            &hreg,
            human_keys[0].0.clone(),
            &prot_prop,
            true,
            now - 30,
            &human_keys[0].1,
        )
        .unwrap();
        let att1 = HumanQuorumAttestation::new_signed(
            &hreg,
            human_keys[1].0.clone(),
            &prot_prop,
            true,
            now - 10,
            &human_keys[1].1,
        )
        .unwrap();

        let prot_env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            prot_prop,
            prot_qc,
            vec![att1, att0],
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        let permit = GovernanceExecutionGate::verify_envelope(
            &prot_env,
            &vset,
            &hreg,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );
    }

    #[test]
    fn test_envelope_rejects_scope_tampering_epoch_mismatch_expired_and_forged_qc() {
        let (vset, val_keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let (hreg, human_keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        let now = 1_770_000_500;

        let prop = SelfImprovementProposal::new_with_scope(
            "agent-alpha".into(),
            "Atualização de pesos protegidos".into(),
            "bafk2-weights".into(),
            arkhe_core::hash_blake3(b"evidence"),
            1_770_000_000,
            ProposalScope::ProtectedWeights,
        );
        let qc = seal_qc(&vset, &val_keys, prop.proposal_id, true);
        let att0 = HumanQuorumAttestation::new_signed(
            &hreg,
            human_keys[0].0.clone(),
            &prop,
            true,
            now - 100,
            &human_keys[0].1,
        )
        .unwrap();
        let att1 = HumanQuorumAttestation::new_signed(
            &hreg,
            human_keys[1].0.clone(),
            &prop,
            true,
            now - 50,
            &human_keys[1].1,
        )
        .unwrap();

        let env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            prop,
            qc,
            vec![att0.clone(), att1],
            now,
            300,
        )
        .unwrap();

        // 1. Scope tampering (downgrade ProtectedWeights -> Standard and recompute envelope_hash)
        let mut scope_tampered = env.clone();
        scope_tampered.proposal.scope = ProposalScope::Standard;
        scope_tampered.human_attestations.clear();
        scope_tampered.envelope_hash = scope_tampered.compute_hash().unwrap();
        assert!(matches!(
            GovernanceExecutionGate::verify_envelope(&scope_tampered, &vset, &hreg, now, 300),
            Err(GovernanceGateError::ProposalIdTampered { .. })
        ));

        // 2. Epoch mismatch against rotated roots
        let vset_e2 = vset.next_epoch(&HashSet::new(), 1).unwrap();
        let hreg_e2 = hreg.next_epoch(&HashSet::new(), 2).unwrap();
        assert_eq!(
            GovernanceExecutionGate::verify_envelope(&env, &vset_e2, &hreg_e2, now, 300)
                .unwrap_err(),
            GovernanceGateError::EpochMismatch {
                expected: 2,
                actual: 1,
            }
        );

        // 3. Expired human attestation (now advances beyond max_age_secs = 300)
        assert!(matches!(
            GovernanceExecutionGate::verify_envelope(&env, &vset, &hreg, now + 250, 300),
            Err(GovernanceGateError::AttestationExpired { .. })
        ));

        // 4. Duplicate human signer replay
        let mut dup_env = env.clone();
        dup_env.human_attestations = vec![att0.clone(), att0];
        dup_env.envelope_hash = dup_env.compute_hash().unwrap();
        assert_eq!(
            GovernanceExecutionGate::verify_envelope(&dup_env, &vset, &hreg, now, 300).unwrap_err(),
            GovernanceGateError::DuplicateHumanSigner("human_0".into())
        );

        // 5. Forged QuorumCertificate (corrupted vote signature)
        let mut forged_qc_env = env;
        forged_qc_env.quorum_certificate.votes[0].signature[0] ^= 0xFF;
        forged_qc_env.envelope_hash = forged_qc_env.compute_hash().unwrap();
        assert!(matches!(
            GovernanceExecutionGate::verify_envelope(&forged_qc_env, &vset, &hreg, now, 300),
            Err(GovernanceGateError::Bft(BftError::InvalidSignature { .. }))
        ));
    }
}
