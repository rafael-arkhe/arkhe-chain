use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::AgentReputationTracker;
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle, RsiEvidenceError,
    RsiVerificationPolicy,
};
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub use crate::proposal::ProposalScope;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";
pub const HUMAN_QUORUM_REGISTRY_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_REGISTRY:v1";
pub const HUMAN_QUORUM_ATTESTATION_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";
pub const SIGNED_GOVERNANCE_ENVELOPE_DOMAIN: &str = "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE:v2";
pub const SIGNED_GOVERNANCE_ENVELOPE_RECEIPT_DOMAIN: &str =
    "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE_RECEIPT:v2";
pub const SIGNED_GOVERNANCE_ENVELOPE_VERSION: u16 = 2;
pub const DEFAULT_MAX_ATTESTATION_AGE_SECS: u64 = 3_600;

/// Janela padrão máxima de idade (em segundos) para um atestado de quórum humano.
pub const DEFAULT_ATTESTATION_MAX_AGE_SECS: u64 = 3_600;

/// Tolerância padrão máxima de desvio futuro (em segundos) para `signed_at`.
pub const DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS: u64 = 60;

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
    #[error(
        "Identificador de proposta adulterado ou inválido: esperado {expected}, obtido {actual}"
    )]
    InvalidProposalId {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("A proposta deve vincular um eval_verdict_hash canônico não nulo")]
    ZeroEvalVerdictHash,
    #[error("O envelope deve vincular um human_registry_hash canônico não nulo")]
    ZeroHumanRegistryHash,
    #[error("O envelope deve vincular um envelope_hash canônico não nulo")]
    ZeroEnvelopeHash,
    #[error("O envelope deve vincular um rsi_evidence_digest canônico não nulo")]
    ZeroRsiEvidenceDigest,
    #[error("O envelope deve vincular um reputation_state_root canônico não nulo")]
    ZeroReputationStateRoot,
    #[error("O envelope deve vincular um jailed_set_root canônico não nulo")]
    ZeroJailedSetRoot,
    #[error(
        "Escopo do envelope ({envelope_scope:?}) diverge do escopo da proposta ({proposal_scope:?})"
    )]
    EnvelopeScopeMismatch {
        envelope_scope: ProposalScope,
        proposal_scope: ProposalScope,
    },
    #[error("A política RSI exige pelo menos uma chave pública confiável de telemetria")]
    EmptyTrustedRsiPubkeys,
    #[error("Evidência RSI inválida: {0}")]
    InvalidRsiEvidence(#[from] RsiEvidenceError),
    #[error(
        "Resumo eval_verdict_hash da proposta diverge do acumulador RSI verificado: esperado {expected}, obtido {actual}"
    )]
    RsiEvalVerdictHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error(
        "Resumo rsi_evidence_digest do envelope diverge do pacote de evidência RSI: esperado {expected}, obtido {actual}"
    )]
    RsiEvidenceDigestMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Snapshot de reputação inválido: {0}")]
    InvalidReputationSnapshot(#[from] ReputationSnapshotError),
    #[error("Assinatura híbrida de recibo ausente no envelope v2")]
    MissingReceiptSignature,
    #[error("Assinatura híbrida de recibo inválida: {0}")]
    InvalidReceiptSignature(String),
    #[error("Certificado de quórum BFT inválido: {0}")]
    InvalidQuorumCertificate(#[from] BftError),
    #[error(
        "Certificado de quórum BFT referencia proposta divergente: esperado {expected}, obtido {actual}"
    )]
    QuorumCertificateProposalMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Execução bloqueada: veredito da proposta é {verdict:?}")]
    ProposalNotApproved { verdict: ProposalVerdict },
    #[error(
        "Violação da Invariante I-07: ApprovedByBft é insuficiente para escopo protegido {scope:?}; veredito exigido: {verdict:?}"
    )]
    BftApprovalInsufficientForProtectedScope {
        scope: ProposalScope,
        verdict: ProposalVerdict,
    },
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
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia chain_id divergente: esperado '{expected}', obtido '{actual}'"
    )]
    ChainIdMismatch {
        signer_id: String,
        expected: String,
        actual: String,
    },
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia época divergente: esperado {expected}, obtido {actual}"
    )]
    EpochMismatch {
        signer_id: String,
        expected: u64,
        actual: u64,
    },
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia escopo divergente: esperado {expected:?}, obtido {actual:?}"
    )]
    ScopeMismatch {
        signer_id: String,
        expected: ProposalScope,
        actual: ProposalScope,
    },
    #[error("Atestado humano do signatário '{signer_id}' referencia proposal_id divergente")]
    ProposalIdMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia eval_verdict_hash divergente")]
    EvalVerdictHashMismatch { signer_id: String },
    #[error("Signatário humano '{signer_id}' não aprovou a proposta")]
    AttestationNotApproved { signer_id: String },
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
    #[error(
        "Atestado humano expirado para '{signer_id}': signed_at={signed_at}, now_unix={now_unix}, max_age_secs={max_age_secs}"
    )]
    AttestationExpired {
        signer_id: String,
        signed_at: u64,
        now_unix: u64,
        max_age_secs: u64,
    },
    #[error(
        "Atestado humano com carimbo de tempo futuro fora da janela para '{signer_id}': signed_at={signed_at}, now_unix={now_unix}, max_future_skew_secs={max_future_skew_secs}"
    )]
    AttestationTimestampInFuture {
        signer_id: String,
        signed_at: u64,
        now_unix: u64,
        max_future_skew_secs: u64,
    },
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
    #[error("Proposta já consumida por este portão de execução (replay bloqueado): {0}")]
    ProposalAlreadyConsumed(Digest32),
    #[error(
        "Envelope de governança já consumido por este portão de execução (replay bloqueado): {0}"
    )]
    EnvelopeAlreadyConsumed(Digest32),
    #[error("Evidência RSI inválida: {0}")]
    InvalidRsiEvidence(#[from] RsiEvidenceError),
    #[error("A política RSI exige pelo menos uma chave pública confiável de telemetria")]
    EmptyTrustedPubkeys,
    #[error(
        "Resumo eval_verdict_hash da proposta diverge do acumulador RSI verificado: esperado {expected}, obtido {actual}"
    )]
    RsiEvalVerdictHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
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
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    scope: ProposalScope,
    approved: bool,
    signed_at: u64,
}

/// Atestado humano Ed25519 criptograficamente assinado e vinculado a cadeia, época,
/// escopo, proposta e resumo canônico de evidência de avaliação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub chain_id: String,
    pub epoch: u64,
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub scope: ProposalScope,
    pub approved: bool,
    pub signed_at: u64,
    pub signature: Vec<u8>,
}

impl HumanQuorumAttestation {
    /// Calcula o resumo CBOR canônico com separação de domínio v2 para assinatura e verificação.
    pub fn signing_digest(&self) -> Result<Digest32, GovernanceGateError> {
        let payload = HumanAttestationSigningPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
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

    /// Cria um novo atestado de quórum humano assinado em Ed25519 vinculado à cadeia, época e escopo.
    pub fn new_signed(
        chain_id: impl Into<String>,
        epoch: u64,
        signer_id: String,
        proposal: &SelfImprovementProposal,
        approved: bool,
        signed_at: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, GovernanceGateError> {
        if !proposal.verify_id() {
            return Err(GovernanceGateError::ProposalIdTampered {
                expected: proposal.compute_id(),
                actual: proposal.proposal_id,
            });
        }
        let mut att = Self {
            chain_id: chain_id.into(),
            epoch,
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
    reputation_state_root: &'a Digest32,
    jailed_set_root: &'a Digest32,
    rsi_evidence_digest: &'a Digest32,
    scope: ProposalScope,
    proposal: &'a SelfImprovementProposal,
    quorum_certificate: &'a QuorumCertificate,
    human_attestations: &'a [HumanQuorumAttestation],
}

#[derive(Serialize)]
struct SignedGovernanceEnvelopeReceiptPayload<'a> {
    version: u16,
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    human_registry_hash: &'a Digest32,
    reputation_state_root: &'a Digest32,
    jailed_set_root: &'a Digest32,
    rsi_evidence_digest: &'a Digest32,
    scope: ProposalScope,
    envelope_hash: &'a Digest32,
}

/// Artefato unificado v2 e verificável offline que vincula proposta com escopo,
/// `QuorumCertificate` BFT, raízes de reputação e validadores bloqueados, resumo de
/// evidência RSI, atestados humanos e assinatura híbrida ML-DSA-65 + Ed25519 opcional.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGovernanceEnvelope {
    pub version: u16,
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub human_registry_hash: Digest32,
    pub reputation_state_root: Digest32,
    pub jailed_set_root: Digest32,
    pub rsi_evidence_digest: Digest32,
    pub scope: ProposalScope,
    pub proposal: SelfImprovementProposal,
    pub quorum_certificate: QuorumCertificate,
    pub human_attestations: Vec<HumanQuorumAttestation>,
    pub envelope_hash: Digest32,
    pub receipt_signature: Option<DistributedHybridSignature>,
}

impl SignedGovernanceEnvelope {
    pub fn compute_hash(&self) -> Result<Digest32, GovernanceGateError> {
        let payload = SignedGovernanceEnvelopeHashPayload {
            version: self.version,
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            human_registry_hash: &self.human_registry_hash,
            reputation_state_root: &self.reputation_state_root,
            jailed_set_root: &self.jailed_set_root,
            rsi_evidence_digest: &self.rsi_evidence_digest,
            scope: self.scope,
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

    /// Sela um `SignedGovernanceEnvelope` canônico e o valida integralmente (incluindo reputação,
    /// bloqueio de validadores e evidência RSI quando fornecida) antes de retorná-lo.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_policy: &RsiVerificationPolicy,
        evidence_bundle: &RsiEvidenceBundle,
        proposal: SelfImprovementProposal,
        quorum_certificate: QuorumCertificate,
        human_attestations: Vec<HumanQuorumAttestation>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(GovernanceGateError::EmptyTrustedRsiPubkeys);
        }
        let acc = verify_rsi_evidence_bundle_with_policy(
            evidence_bundle,
            rsi_policy.policy_ceiling,
            rsi_policy.max_grad_norm_fp,
            Some(&rsi_policy.trusted_pubkeys),
        )?;
        let expected_verdict_hash = acc.accumulator_hash();
        if proposal.eval_verdict_hash != expected_verdict_hash {
            return Err(GovernanceGateError::RsiEvalVerdictHashMismatch {
                expected: expected_verdict_hash,
                actual: proposal.eval_verdict_hash,
            });
        }
        let rsi_evidence_digest = compute_bundle_header_digest(evidence_bundle)?;
        Self::seal_preverified(
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            rsi_evidence_digest,
            proposal,
            quorum_certificate,
            human_attestations,
            now,
            max_attestation_age_secs,
        )
    }

    /// Sela um `SignedGovernanceEnvelope` v2 a partir de um `rsi_evidence_digest` já verificado
    /// (usado internamente por `BftConsensusSimulator::issue_approval_receipt` após `admit_proposal`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_preverified(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_evidence_digest: Digest32,
        proposal: SelfImprovementProposal,
        quorum_certificate: QuorumCertificate,
        mut human_attestations: Vec<HumanQuorumAttestation>,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
        rsi_evidence: Option<(&RsiEvidenceBundle, &RsiVerificationPolicy)>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        reputation_snapshot.validate()?;
        if rsi_evidence_digest == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroRsiEvidenceDigest);
        }
        let human_registry_hash = human_registry.human_registry_hash();
        if human_registry_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroHumanRegistryHash);
        }
        let reputation_state_root = reputation_snapshot.reputation_state_root();
        let jailed_set_root = reputation_snapshot.jailed_set_root();
        if reputation_state_root == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroReputationStateRoot);
        }
        if jailed_set_root == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroJailedSetRoot);
        }

        human_attestations.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        let scope = proposal.scope;
        let mut envelope = Self {
            version: SIGNED_GOVERNANCE_ENVELOPE_VERSION,
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
            human_registry_hash,
            reputation_state_root,
            jailed_set_root,
            rsi_evidence_digest,
            scope,
            proposal,
            quorum_certificate,
            human_attestations,
            envelope_hash: Digest32::ZERO,
            receipt_signature: None,
        };
        envelope.envelope_hash = envelope.compute_hash()?;
        GovernanceExecutionGate::verify_envelope_with_reputation(
            &envelope,
            validator_set,
            human_registry,
            reputation,
            jailed_validators,
            min_reputation_bps,
            rsi_evidence,
            now,
            max_attestation_age_secs,
            max_future_skew_secs,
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

/// Recibo de autorização verificado emitido apenas quando todas as invariantes BFT,
/// de reputação/bloqueados, evidência RSI e quórum humano (I-07) são satisfeitas.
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
    pub reputation_state_root: Digest32,
    pub jailed_set_root: Digest32,
    pub rsi_evidence_digest: Digest32,
    pub envelope_hash: Digest32,
    pub verified_human_signers: Vec<String>,
}

/// Portão de execução de governança L4 fail-closed que exige `QuorumCertificate` BFT
/// verificado, evidência RSI verificada, canonificação por quórum humano Ed25519 para
/// propostas protegidas (Invariante I-07) e proteção contra replay de uso único.
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate<S: ReplayProtectionStore = InMemoryReplayStore> {
    human_signers: BTreeMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    max_future_skew_secs: u64,
    consumed_proposals: HashSet<Digest32>,
    consumed_envelopes: HashSet<Digest32>,
}

impl GovernanceExecutionGate<InMemoryReplayStore> {
    /// Constrói um `GovernanceExecutionGate` fail-closed com `InMemoryReplayStore`.
    ///
    /// Rejeita registros vazios, limiares fora da faixa e chaves públicas Ed25519 duplicadas
    /// entre `signer_id` distintos.
    pub fn new(
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
    ) -> Result<Self, GovernanceGateError> {
        Self::with_replay_store(
            human_signers,
            human_quorum_threshold,
            InMemoryReplayStore::new(),
        )
    }
}

impl<S: ReplayProtectionStore> GovernanceExecutionGate<S> {
    /// Constrói um `GovernanceExecutionGate` fail-closed com um `ReplayProtectionStore` plugável.
    pub fn with_replay_store(
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
        replay_store: S,
    ) -> Result<Self, GovernanceGateError> {
        if human_signers.is_empty() {
            return Err(GovernanceGateError::ZeroHumanSigners);
        }
        if human_quorum_threshold == 0 || human_quorum_threshold > human_signers.len() {
            return Err(GovernanceGateError::InvalidQuorumThreshold {
                threshold: human_quorum_threshold,
                total_signers: human_signers.len(),
            });
        }

        let ordered_signers: BTreeMap<String, VerifyingKey> = human_signers.into_iter().collect();
        let mut seen_keys: HashMap<[u8; 32], String> =
            HashMap::with_capacity(ordered_signers.len());
        for (signer_id, verifying_key) in &ordered_signers {
            let key_bytes = verifying_key.to_bytes();
            if let Some(existing_signer_id) = seen_keys.insert(key_bytes, signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateVerifyingKey {
                    signer_id: signer_id.clone(),
                    existing_signer_id,
                });
            }
        }

        Ok(Self {
            human_signers: ordered_signers,
            human_quorum_threshold,
            max_attestation_age_secs: DEFAULT_ATTESTATION_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
            consumed_proposals: HashSet::new(),
            consumed_envelopes: HashSet::new(),
        })
    }

    /// Retorna `true` se `proposal_id` já foi consumido por esta instância do portão.
    pub fn is_proposal_consumed(&self, proposal_id: &Digest32) -> bool {
        self.consumed_proposals.contains(proposal_id)
    }

    /// Retorna `true` se `envelope_hash` já foi consumido por esta instância do portão.
    pub fn is_envelope_consumed(&self, envelope_hash: &Digest32) -> bool {
        self.consumed_envelopes.contains(envelope_hash)
    }

    fn human_registry_hash_for(
        &self,
        chain_id: &str,
        epoch: u64,
    ) -> Result<Digest32, GovernanceGateError> {
        let signers: BTreeMap<String, [u8; 32]> = self
            .human_signers
            .iter()
            .map(|(id, vk)| (id.clone(), vk.to_bytes()))
            .collect();
        HumanQuorumRegistry::compute_hash_from_parts(
            chain_id,
            epoch,
            self.human_quorum_threshold,
            &signers,
        )
    }

    fn verify_rsi_evidence_for_proposal(
        proposal: &SelfImprovementProposal,
        evidence_bundle: &RsiEvidenceBundle,
        rsi_policy: &RsiVerificationPolicy,
    ) -> Result<(), GovernanceGateError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(GovernanceGateError::EmptyTrustedPubkeys);
        }
        let acc = verify_rsi_evidence_bundle_with_policy(
            evidence_bundle,
            rsi_policy.policy_ceiling,
            rsi_policy.max_grad_norm_fp,
            Some(&rsi_policy.trusted_pubkeys),
        )?;
        let expected = acc.accumulator_hash();
        if proposal.eval_verdict_hash != expected {
            return Err(GovernanceGateError::RsiEvalVerdictHashMismatch {
                expected,
                actual: proposal.eval_verdict_hash,
            });
        }
        Ok(())
    }

    /// Configura a janela de frescor de `signed_at` para atestados humanos.
    pub fn with_freshness_window(
        mut self,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Self {
        self.max_attestation_age_secs = max_attestation_age_secs;
        self.max_future_skew_secs = max_future_skew_secs;
        self
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    /// Verifica offline um `SignedGovernanceEnvelope` v2 contra `validator_set`, `human_registry`
    /// e o `ReputationStateSnapshot` comprometido pelas raízes `reputation_state_root` e
    /// `jailed_set_root`, rejeitando validadores bloqueados, penalizados por equivocação ou
    /// abaixo de `min_reputation_bps`.
    #[allow(clippy::too_many_arguments)]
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
            None,
            now,
            max_attestation_age_secs,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` aplicando também o piso de reputação BFT,
    /// bloqueio de validadores, segurança ativa `3f + 1` e evidência RSI opcional.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_with_reputation(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
        rsi_evidence: Option<(&RsiEvidenceBundle, &RsiVerificationPolicy)>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_stateless_with_window(
            envelope,
            validator_set,
            human_registry,
            Some((reputation, jailed_validators, min_reputation_bps)),
            rsi_evidence,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Verifica um `SignedGovernanceEnvelope` com reputação, bloqueio de validadores e evidência RSI,
    /// bloqueando replays em memória por `envelope_hash` e `proposal_id` nesta instância do portão.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
        rsi_evidence: Option<(&RsiEvidenceBundle, &RsiVerificationPolicy)>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if self.consumed_envelopes.contains(&envelope.envelope_hash) {
            return Err(GovernanceGateError::EnvelopeAlreadyConsumed(
                envelope.envelope_hash,
            ));
        }
        if self
            .consumed_proposals
            .contains(&envelope.proposal.proposal_id)
        {
            return Err(GovernanceGateError::ProposalAlreadyConsumed(
                envelope.proposal.proposal_id,
            ));
        }

        let permit = Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            Some((reputation, jailed_validators, min_reputation_bps)),
            rsi_evidence,
            now,
            max_attestation_age_secs,
        )?;

        self.consumed_envelopes.insert(envelope.envelope_hash);
        self.consumed_proposals
            .insert(envelope.proposal.proposal_id);
        Ok(permit)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_envelope_inner(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_policy: Option<(&AgentReputationTracker, &HashSet<String>, u32)>,
        rsi_evidence: Option<(&RsiEvidenceBundle, &RsiVerificationPolicy)>,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if envelope.version != SIGNED_GOVERNANCE_ENVELOPE_VERSION {
            return Err(GovernanceGateError::UnsupportedEnvelopeVersion {
                expected: SIGNED_GOVERNANCE_ENVELOPE_VERSION,
                actual: envelope.version,
            });
        }

        if envelope.human_registry_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroHumanRegistryHash);
        }
        if envelope.envelope_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEnvelopeHash);
        }
        if envelope.rsi_evidence_digest == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroRsiEvidenceDigest);
        }
        if envelope.reputation_state_root == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroReputationStateRoot);
        }
        if envelope.jailed_set_root == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroJailedSetRoot);
        }

        validator_set.validate()?;
        human_registry.validate()?;
        reputation_snapshot.validate()?;

        if validator_set.chain_id() != human_registry.chain_id() {
            return Err(GovernanceGateError::ChainIdMismatch {
                signer_id: "human_registry".to_string(),
                expected: validator_set.chain_id().to_string(),
                actual: human_registry.chain_id().to_string(),
            });
        }
        if validator_set.epoch() != human_registry.epoch() {
            return Err(GovernanceGateError::EpochMismatch {
                signer_id: "human_registry".to_string(),
                expected: validator_set.epoch(),
                actual: human_registry.epoch(),
            });
        }

        if envelope.chain_id != validator_set.chain_id() {
            return Err(GovernanceGateError::ChainIdMismatch {
                signer_id: "envelope".to_string(),
                expected: validator_set.chain_id().to_string(),
                actual: envelope.chain_id.clone(),
            });
        }
        if envelope.epoch != validator_set.epoch() {
            return Err(GovernanceGateError::EpochMismatch {
                signer_id: "envelope".to_string(),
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
        if envelope.human_registry_hash != human_registry.human_registry_hash()
            || envelope.human_registry_hash == Digest32::ZERO
        {
            return Err(GovernanceGateError::HumanRegistryHashMismatch {
                expected: human_registry.human_registry_hash(),
                actual: envelope.human_registry_hash,
            });
        }

        let expected_envelope_hash = envelope.compute_hash()?;
        if envelope.envelope_hash != expected_envelope_hash
            || envelope.envelope_hash == Digest32::ZERO
        {
            return Err(GovernanceGateError::EnvelopeHashMismatch {
                expected: expected_envelope_hash,
                actual: envelope.envelope_hash,
            });
        }

        if envelope.scope != envelope.proposal.scope {
            return Err(GovernanceGateError::EnvelopeScopeMismatch {
                envelope_scope: envelope.scope,
                proposal_scope: envelope.proposal.scope,
            });
        }

        let expected_proposal_id = envelope.proposal.compute_id();
        if envelope.proposal.proposal_id != expected_proposal_id {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: expected_proposal_id,
                actual: envelope.proposal.proposal_id,
            });
        }

        if envelope.proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        if let Some((evidence_bundle, rsi_policy)) = rsi_evidence {
            Self::verify_rsi_evidence_for_proposal(
                &envelope.proposal,
                evidence_bundle,
                rsi_policy,
            )?;
        }

        match reputation_policy {
            Some((reputation, jailed_validators, min_reputation_bps)) => {
                envelope.quorum_certificate.verify_with_reputation(
                    validator_set,
                    reputation,
                    jailed_validators,
                    min_reputation_bps,
                )?;
            }
            None => {
                envelope.quorum_certificate.verify(validator_set)?;
            }
        }
        let verified_acc = verify_rsi_evidence_bundle_with_policy(
            ctx.evidence_bundle,
            ctx.rsi_policy.policy_ceiling,
            ctx.rsi_policy.max_grad_norm_fp,
            Some(&ctx.rsi_policy.trusted_pubkeys),
        )?;
        let expected_eval_verdict_hash = verified_acc.accumulator_hash();
        if envelope.proposal.eval_verdict_hash != expected_eval_verdict_hash {
            return Err(GovernanceGateError::RsiEvidenceHashMismatch {
                expected: expected_eval_verdict_hash,
                actual: envelope.proposal.eval_verdict_hash,
            });
        }

        envelope.quorum_certificate.verify_with_reputation(
            validator_set,
            ctx.reputation,
            ctx.jailed_validators,
            ctx.min_reputation_bps,
        )?;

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

        let scope = envelope.proposal.scope;
        if scope.requires_human_quorum() {
            let verified_human_signers = Self::verify_registry_human_quorum(
                &envelope.proposal,
                human_registry,
                &envelope.human_attestations,
                now,
                max_attestation_age_secs,
                max_future_skew_secs,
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
                reputation_state_root: envelope.reputation_state_root,
                jailed_set_root: envelope.jailed_set_root,
                rsi_evidence_digest: envelope.rsi_evidence_digest,
                envelope_hash: envelope.envelope_hash,
                verified_human_signers,
            })
        } else {
            let verified_human_signers = if envelope.human_attestations.is_empty() {
                Vec::new()
            } else {
                Self::verify_human_attestations_list(
                    &envelope.proposal,
                    human_registry,
                    &envelope.human_attestations,
                    now,
                    max_attestation_age_secs,
                    max_future_skew_secs,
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
                reputation_state_root: envelope.reputation_state_root,
                jailed_set_root: envelope.jailed_set_root,
                rsi_evidence_digest: envelope.rsi_evidence_digest,
                envelope_hash: envelope.envelope_hash,
                verified_human_signers,
            })
        }
    }

    /// Verifica um `SignedGovernanceEnvelope` pelo pipeline compartilhado e registra
    /// atomicamente `(chain_id, proposal_id)` e `envelope_hash` no `ReplayProtectionStore`.
    pub fn consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let permit = Self::verify_envelope_stateless_with_window(
            envelope,
            validator_set,
            human_registry,
            ctx,
            now,
            self.max_attestation_age_secs,
            self.max_future_skew_secs,
        )?;
        self.replay_store.check_and_record(
            &permit.chain_id,
            permit.proposal_id,
            permit.envelope_hash,
        )?;
        Ok(permit)
    }

    fn verify_registry_human_quorum(
        proposal: &SelfImprovementProposal,
        registry: &HumanQuorumRegistry,
        attestations: &[HumanQuorumAttestation],
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let verified_signers = Self::verify_human_attestations_list(
            proposal,
            registry,
            attestations,
            now,
            max_attestation_age_secs,
            max_future_skew_secs,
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
        max_future_skew_secs: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let mut seen_signers: HashSet<String> = HashSet::new();
        let mut verified_signers: Vec<String> = Vec::new();
        for att in attestations {
            if att.chain_id != registry.chain_id() {
                return Err(GovernanceGateError::ChainIdMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: registry.chain_id().to_string(),
                    actual: att.chain_id.clone(),
                });
            }
            if att.epoch != registry.epoch() {
                return Err(GovernanceGateError::EpochMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: registry.epoch(),
                    actual: att.epoch,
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
            if att.signed_at == 0 {
                return Err(GovernanceGateError::AttestationTimestampInvalid {
                    signer_id: att.signer_id.clone(),
                    signed_at: att.signed_at,
                    now,
                });
            }
            if att.signed_at > now.saturating_add(max_future_skew_secs) {
                return Err(GovernanceGateError::AttestationTimestampInFuture {
                    signer_id: att.signer_id.clone(),
                    signed_at: att.signed_at,
                    now_unix: now,
                    max_future_skew_secs,
                });
            }
            if now.saturating_sub(att.signed_at) > max_attestation_age_secs {
                return Err(GovernanceGateError::AttestationExpired {
                    signer_id: att.signer_id.clone(),
                    signed_at: att.signed_at,
                    now_unix: now,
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
            let sig_bytes: [u8; 64] = att.signature.as_slice().try_into().map_err(|_| {
                GovernanceGateError::MalformedSignature {
                    signer_id: att.signer_id.clone(),
                    expected: 64,
                    actual: att.signature.len(),
                }
            })?;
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

    pub fn max_attestation_age_secs(&self) -> u64 {
        self.max_attestation_age_secs
    }

    pub fn max_future_skew_secs(&self) -> u64 {
        self.max_future_skew_secs
    }

    /// Mapeia o estado de rodada BFT e o escopo da proposta para um `ProposalVerdict`.
    ///
    /// Pesos protegidos e emendas constitucionais sempre mapeiam `FinalizedCommit`
    /// para `ProposalVerdict::RequiresHumanQuorum`, nunca `ApprovedByBft`.
    pub fn evaluate_verdict(
        &self,
        bft_state: &BftRoundState,
        scope: ProposalScope,
    ) -> ProposalVerdict {
        match bft_state {
            BftRoundState::InProgress | BftRoundState::Timeout => ProposalVerdict::Pending,
            BftRoundState::FinalizedReject => ProposalVerdict::Rejected,
            BftRoundState::FinalizedCommit => {
                if scope.requires_human_quorum() {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::ApprovedByBft
                }
            }
        }
    }

    /// Auxiliar de conveniência para avaliar o consenso BFT diretamente no `BftConsensusSimulator`.
    pub fn evaluate_from_bft(
        &self,
        bft: &BftConsensusSimulator,
        proposal_id: &Digest32,
        round: u64,
        scope: ProposalScope,
    ) -> ProposalVerdict {
        let state = bft.evaluate_proposal(proposal_id, round);
        self.evaluate_verdict(&state, scope)
    }

    /// Valida um único `HumanQuorumAttestation` contra a proposta, conjunto de validadores
    /// (cadeia e época), janela de frescor e assinatura Ed25519 estrita.
    pub fn verify_attestation(
        &self,
        proposal: &SelfImprovementProposal,
        validator_set: &ValidatorSet,
        att: &HumanQuorumAttestation,
        now_unix: u64,
    ) -> Result<(), GovernanceGateError> {
        let verifying_key = self
            .human_signers
            .get(&att.signer_id)
            .ok_or_else(|| GovernanceGateError::UnregisteredHumanSigner(att.signer_id.clone()))?;

        if att.chain_id != validator_set.chain_id() {
            return Err(GovernanceGateError::ChainIdMismatch {
                signer_id: att.signer_id.clone(),
                expected: validator_set.chain_id().to_string(),
                actual: att.chain_id.clone(),
            });
        }

        if att.epoch != validator_set.epoch() {
            return Err(GovernanceGateError::EpochMismatch {
                signer_id: att.signer_id.clone(),
                expected: validator_set.epoch(),
                actual: att.epoch,
            });
        }

        if att.scope != proposal.scope {
            return Err(GovernanceGateError::ScopeMismatch {
                signer_id: att.signer_id.clone(),
                expected: proposal.scope,
                actual: att.scope,
            });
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

        if !att.approved {
            return Err(GovernanceGateError::AttestationNotApproved {
                signer_id: att.signer_id.clone(),
            });
        }

        if att.signed_at > now_unix.saturating_add(self.max_future_skew_secs) {
            return Err(GovernanceGateError::AttestationTimestampInFuture {
                signer_id: att.signer_id.clone(),
                signed_at: att.signed_at,
                now_unix,
                max_future_skew_secs: self.max_future_skew_secs,
            });
        }

        if now_unix.saturating_sub(att.signed_at) > self.max_attestation_age_secs {
            return Err(GovernanceGateError::AttestationExpired {
                signer_id: att.signer_id.clone(),
                signed_at: att.signed_at,
                now_unix,
                max_age_secs: self.max_attestation_age_secs,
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

        Ok(())
    }

    /// Autoriza a execução de uma proposta verificando:
    /// 1. Ausência de replay em memória (`consumed_proposals`).
    /// 2. Integridade do `proposal_id` (`proposal.verify_id()`, vinculando `proposal.scope`).
    /// 3. Presença de `eval_verdict_hash` não nulo e verificação de `RsiEvidenceBundle` quando fornecido.
    /// 4. Validade criptográfica, reputação e ausência de validadores bloqueados/punidos no `QuorumCertificate`.
    /// 5. Quórum humano Ed25519 fresco e vinculado a cadeia/época/escopo para propostas protegidas (I-07).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_execution(
        &mut self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        reputation: &AgentReputationTracker,
        jailed_validators: &HashSet<String>,
        min_reputation_bps: u32,
        rsi_evidence: Option<(&RsiEvidenceBundle, &RsiVerificationPolicy)>,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if self.consumed_proposals.contains(&proposal.proposal_id) {
            return Err(GovernanceGateError::ProposalAlreadyConsumed(
                proposal.proposal_id,
            ));
        }

        if !proposal.verify_id() {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: proposal.compute_id(),
                actual: proposal.proposal_id,
            });
        }

        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        if let Some((evidence_bundle, rsi_policy)) = rsi_evidence {
            Self::verify_rsi_evidence_for_proposal(proposal, evidence_bundle, rsi_policy)?;
        }

        quorum_cert.verify_with_reputation(
            validator_set,
            reputation,
            jailed_validators,
            min_reputation_bps,
        )?;

        if quorum_cert.proposal_id != proposal.proposal_id {
            return Err(GovernanceGateError::QuorumCertificateProposalMismatch {
                expected: proposal.proposal_id,
                actual: quorum_cert.proposal_id,
            });
        }

        let human_registry_hash =
            self.human_registry_hash_for(validator_set.chain_id(), validator_set.epoch())?;

        let bft_state = quorum_cert.verdict();
        let verdict = self.evaluate_verdict(&bft_state, proposal.scope);

        let permit = match verdict {
            ProposalVerdict::Pending | ProposalVerdict::Rejected => {
                return Err(GovernanceGateError::ProposalNotApproved { verdict });
            }
            ProposalVerdict::ApprovedByBft => {
                if proposal.scope.requires_human_quorum() {
                    return Err(
                        GovernanceGateError::BftApprovalInsufficientForProtectedScope {
                            scope: proposal.scope,
                            verdict: ProposalVerdict::RequiresHumanQuorum,
                        },
                    );
                }
                GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope: proposal.scope,
                    chain_id: validator_set.chain_id().to_string(),
                    epoch: validator_set.epoch(),
                    validator_set_hash: validator_set.validator_set_hash(),
                    human_registry_hash,
                    envelope_hash: Digest32::ZERO,
                    verified_human_signers: Vec::new(),
                }
            }
            ProposalVerdict::RequiresHumanQuorum => {
                let verified_human_signers =
                    self.verify_human_quorum(proposal, validator_set, attestations, now_unix)?;
                if verified_human_signers.len() < self.human_quorum_threshold {
                    return Err(GovernanceGateError::HumanQuorumRequired {
                        verdict,
                        verified: verified_human_signers.len(),
                        required: self.human_quorum_threshold,
                    });
                }
                GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope: proposal.scope,
                    chain_id: validator_set.chain_id().to_string(),
                    epoch: validator_set.epoch(),
                    validator_set_hash: validator_set.validator_set_hash(),
                    human_registry_hash,
                    envelope_hash: Digest32::ZERO,
                    verified_human_signers,
                }
            }
        };

        self.consumed_proposals.insert(proposal.proposal_id);
        Ok(permit)
    }

    /// Autoriza a execução de uma proposta através do pipeline unificado de
    /// `SignedGovernanceEnvelope` e registra o consumo no `ReplayProtectionStore`.
    pub fn authorize_execution(
        &mut self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        self.authorize_execution_with_envelope(
            proposal,
            quorum_cert,
            validator_set,
            attestations,
            ctx,
            now_unix,
        )
        .map(|(_, permit)| permit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft::{tests::make_signed_test_rsi_bundle, BftVote};
    use crate::reputation::{AgentReputationTracker, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS};

    const TEST_CHAIN_ID: &str = "arkhe-openclaw-test";
    const TEST_EPOCH: u64 = 7;
    const TEST_NOW: u64 = 1_770_000_100;

    fn make_test_rsi_fixture() -> (RsiEvidenceBundle, RsiVerificationPolicy, Digest32) {
        let privkey = [0x11u8; 32];
        let (bundle, acc_hash) = make_signed_test_rsi_bundle(&privkey);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        (bundle, policy, acc_hash)
    }

    fn make_human_signers(
        count: usize,
    ) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
        let mut map = HashMap::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("human_{i}");
            map.insert(id.clone(), sk.verifying_key());
            keys.push((id, sk));
        }
        (map, keys)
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

    fn make_validator_swarm(
        chain_id: &str,
        epoch: u64,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut registry = Vec::with_capacity(4);
        let mut keys = Vec::with_capacity(4);
        for i in 0..4u64 {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 1).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("val_{i}");
            registry.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vset = ValidatorSet::new(chain_id, epoch, registry, 1).unwrap();
        (vset, keys)
    }

    fn make_quorum_cert(
        vset: &ValidatorSet,
        keys: &[(String, SigningKey)],
        proposal_id: Digest32,
        approve: bool,
    ) -> QuorumCertificate {
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        for (vid, sk) in &keys[0..3] {
            let vote = BftVote::new_signed(vset, vid.clone(), proposal_id, approve, 1, sk).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        sim.quorum_certificate(&proposal_id, 1).unwrap().clone()
    }

    fn make_test_rsi_context() -> (
        RsiEvidenceBundle,
        RsiVerificationPolicy,
        Digest32,
        AgentReputationTracker,
        HashSet<String>,
    ) {
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&[0x55u8; 32]);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        (
            bundle,
            policy,
            acc_hash,
            AgentReputationTracker::new(),
            HashSet::new(),
        )
    }

    fn make_proposal_with_verdict(
        scope: ProposalScope,
        eval_verdict_hash: Digest32,
    ) -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos após RLVR".into(),
            "bafk2-protected-weights".into(),
            eval_verdict_hash,
            1_770_000_000,
            scope,
        )
    }

    #[test]
    fn test_gate_constructor_fail_closed_validation_and_duplicate_keys() {
        let empty: Vec<(String, VerifyingKey)> = Vec::new();
        assert_eq!(
            HumanQuorumRegistry::new("arkhe-mainnet", 1, empty, 1).unwrap_err(),
            GovernanceGateError::ZeroHumanSigners
        );

        let (signers, keys) = make_human_signers(3);
        assert_eq!(
            GovernanceExecutionGate::new(signers.clone(), 0).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 0,
                total_signers: 3,
            }
        );
        let dup_vk = keys[0].1.verifying_key();
        let dup_entries = vec![
            ("human_a".to_string(), dup_vk),
            ("human_b".to_string(), dup_vk),
            ("human_c".to_string(), keys[1].1.verifying_key()),
        ];
        assert_eq!(
            HumanQuorumRegistry::new("arkhe-mainnet", 1, dup_entries, 2).unwrap_err(),
            GovernanceGateError::DuplicateVerifyingKey {
                signer_id: "human_b".into(),
                existing_signer_id: "human_a".into(),
            }
        );

        let mut sybil_signers = HashMap::new();
        sybil_signers.insert("human_a".to_string(), dup_vk);
        sybil_signers.insert("human_b".to_string(), dup_vk);
        sybil_signers.insert("human_c".to_string(), keys[1].1.verifying_key());
        assert_eq!(
            GovernanceExecutionGate::new(sybil_signers, 2).unwrap_err(),
            GovernanceGateError::DuplicateVerifyingKey {
                signer_id: "human_b".into(),
                existing_signer_id: "human_a".into(),
            }
        );
    }

    #[test]
    fn test_signed_governance_envelope_v2_standard_and_protected_offline_verification() {
        let (vset, val_keys) = make_validator_swarm("arkhe-mainnet", 1);
        let (hreg, human_keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        let (bundle, policy, acc_hash, rep, jailed) = make_test_rsi_context();
        let ctx = GovernanceVerificationContext {
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let now = 1_770_000_100;

        // 1. Standard scope passes with BFT QuorumCertificate alone
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
        let std_prop = SelfImprovementProposal::new_with_scope(
            "agent-std".into(),
            "Ajuste de hiperparâmetro padrão".into(),
            "bafk2-std".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_qc = make_quorum_cert(&vset, &val_keys, std_prop.proposal_id, true);
        let std_env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            &snapshot,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            &policy,
            &bundle,
            std_prop.clone(),
            std_qc,
            Vec::new(),
            &rep,
            &jailed,
            min_rep,
            None,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        let permit = GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_stateless(
            &std_env,
            &vset,
            &hreg,
            &ctx,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.proposal_id, std_prop.proposal_id);
        assert_ne!(permit.human_registry_hash, Digest32::ZERO);
        assert_ne!(permit.envelope_hash, Digest32::ZERO);
        let _ = human_keys;
    }

    #[test]
    fn test_rejects_tampered_proposal_id_and_scope_downgrade() {
        let (signers, _) = make_human_signers(3);
        let mut gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
        let proposal = make_proposal(ProposalScope::ProtectedWeights);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Tentativa de rebaixamento de escopo sem alterar proposal_id
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        let err = gate
            .authorize_execution(
                &downgraded,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW,
            )
            .unwrap_err();
        assert_eq!(
            prot_permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Adulteração de descrição com proposal_id original
        let mut tampered = proposal.clone();
        tampered.description = "Descrição adulterada".into();
        let err = gate
            .authorize_execution(
                &tampered,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW,
            )
            .unwrap_err();
        assert!(matches!(err, GovernanceGateError::InvalidProposalId { .. }));
    }

    #[test]
    fn test_rejects_forged_mismatched_and_rejected_quorum_certificate() {
        let (signers, _) = make_human_signers(3);
        let expected_registry_hash =
            HumanQuorumRegistry::new(TEST_CHAIN_ID, TEST_EPOCH, signers.clone(), 2)
                .unwrap()
                .human_registry_hash();
        let mut gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
        let proposal = make_proposal(ProposalScope::Standard);
        let other_proposal = SelfImprovementProposal::new(
            "agent-beta".into(),
            "Outra proposta".into(),
            "bafk2-other".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );

        // 1. Tampered RSI evidence fails inside seal
        let mut tampered_bundle = bundle.clone();
        tampered_bundle.optimizer = "sgd".into();
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                &forged_qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::ReputationStateRootMismatch { .. }
            ))
        ));

        // Certificado válido, porém de outra proposta
        let other_qc = make_quorum_cert(&vset, &val_keys, other_proposal.proposal_id, true);
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &other_qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::QuorumCertificateProposalMismatch {
                expected: proposal.proposal_id,
                actual: other_proposal.proposal_id,
            }
        );

        // Certificado BFT de rejeição
        let reject_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, false);
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &reject_qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );

        // Proposta Standard com QC válido -> autorizada sem atestados humanos e com hashes não nulos
        let valid_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        let permit = gate
            .authorize_execution(
                &proposal,
                &valid_qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW,
            )
            .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert_eq!(permit.human_registry_hash, expected_registry_hash);
        assert!(permit.verified_human_signers.is_empty());

        // Replay imediato da mesma proposta Standard -> ProposalAlreadyConsumed
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &valid_qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed(proposal.proposal_id)
        );
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_blocks_replays() {
        let (signers, keys) = make_human_signers(3);
        let expected_registry_hash =
            HumanQuorumRegistry::new(TEST_CHAIN_ID, TEST_EPOCH, signers.clone(), 2)
                .unwrap()
                .human_registry_hash();
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_freshness_window(300, 30);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Scope downgrade without recomputing proposal_id fails closed
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                &snapshot,
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
                &policy,
                &bundle,
                downgraded,
                qc.clone(),
                Vec::new(),
                TEST_NOW,
                300,
            ),
            Err(GovernanceGateError::ProposalIdTampered { .. })
        ));

        // 0 human attestations for ConstitutionalAmendment -> blocked
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 0,
                required: 2,
            }
        );

        // Cross-epoch human attestation -> rejected
        let att0 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[0].0.clone(),
            &proposal,
            true,
            TEST_NOW - 10,
            &human_keys[0].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                std::slice::from_ref(&att0),
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 1,
                required: 2,
            }
        );

        // Repetição de signatário -> rejeitada
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), att0.clone()],
                &ctx,
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::DuplicateHumanSigner(keys[0].0.clone())
        );

        // Replay entre épocas -> rejeitado
        let old_epoch_att = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH - 1,
            human_keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 5,
            &human_keys[1].1,
        )
        .unwrap();
        assert_eq!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), old_epoch_att],
                &ctx,
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::EpochMismatch {
                signer_id: human_keys[1].0.clone(),
                expected: TEST_EPOCH,
                actual: TEST_EPOCH - 1,
            }
        );

        // Replay entre cadeias -> rejeitado
        let wrong_chain_att = HumanQuorumAttestation::new_signed(
            "outra-cadeia",
            TEST_EPOCH,
            keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 5,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), wrong_chain_att],
                &ctx,
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ChainIdMismatch {
                signer_id: keys[1].0.clone(),
                expected: TEST_CHAIN_ID.to_string(),
                actual: "outra-cadeia".to_string(),
            }
        );

        // Atestado expirado -> rejeitado
        let expired_att = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 301,
            &human_keys[1].1,
        )
        .unwrap();
        assert_eq!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), expired_att],
                &ctx,
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::AttestationExpired {
                signer_id: human_keys[1].0.clone(),
                signed_at: TEST_NOW - 301,
                now_unix: TEST_NOW,
                max_age_secs: 300,
            }
        );

        // Atestado com carimbo futuro fora da tolerância -> rejeitado
        let future_att = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW + 31,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), future_att],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::AttestationTimestampInFuture {
                signer_id: keys[1].0.clone(),
                signed_at: TEST_NOW + 31,
                now_unix: TEST_NOW,
                max_future_skew_secs: 30,
            }
        );

        // Assinatura forjada -> rejeitada
        let mut forged = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 5,
            &keys[1].1,
        )
        .unwrap();
        forged.signature[0] ^= 0xFF;
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), forged],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );

        // 2 assinaturas humanas distintas, frescas e válidas -> autorizado com hashes não nulos!
        let att1 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 2,
            &keys[1].1,
        )
        .unwrap();
        let permit = gate
            .authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0.clone(), att1.clone()],
                TEST_NOW,
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(permit.human_registry_hash, expected_registry_hash);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Replay imediato da mesma proposta protegida -> ProposalAlreadyConsumed
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[att0, att1],
                TEST_NOW,
            )
            .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed(proposal.proposal_id)
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash() {
        let (signers, _) = make_human_signers(2);
        let mut gate = GovernanceExecutionGate::new(signers, 1).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;

        let zero_prop = SelfImprovementProposal::new(
            "agent-zero".into(),
            "Proposta sem resumo de evidência".into(),
            "cid".into(),
            Digest32::ZERO,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let qc = make_quorum_cert(&vset, &val_keys, zero_prop.proposal_id, true);
        assert_eq!(
            gate.authorize_execution(
                &zero_prop,
                &qc,
                &vset,
                &rep,
                &jailed,
                min_rep,
                None,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }

    #[test]
    fn test_verify_and_consume_envelope_blocks_envelope_and_proposal_replay() {
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (hreg, human_keys) = make_human_registry(TEST_CHAIN_ID, TEST_EPOCH, 3, 2);
        let (signers, _) = make_human_signers(3);
        let mut gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let rep = AgentReputationTracker::new();
        let jailed = HashSet::new();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;

        let proposal = make_proposal(ProposalScope::ProtectedWeights);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        let att0 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[0].0.clone(),
            &proposal,
            true,
            TEST_NOW - 10,
            &human_keys[0].1,
        )
        .unwrap();
        let att1 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 9,
            &human_keys[1].1,
        )
        .unwrap();

        let env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            proposal.clone(),
            qc.clone(),
            vec![att0.clone(), att1],
            &rep,
            &jailed,
            min_rep,
            None,
            TEST_NOW,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();

        let permit = gate
            .verify_and_consume_envelope(
                &env,
                &vset,
                &hreg,
                &rep,
                &jailed,
                min_rep,
                None,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert!(gate.is_envelope_consumed(&env.envelope_hash));
        assert!(gate.is_proposal_consumed(&proposal.proposal_id));

        // 1. Replay do mesmo envelope -> EnvelopeAlreadyConsumed
        assert_eq!(
            gate.verify_and_consume_envelope(
                &env,
                &vset,
                &hreg,
                &rep,
                &jailed,
                min_rep,
                None,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap_err(),
            GovernanceGateError::EnvelopeAlreadyConsumed(env.envelope_hash)
        );

        // 2. Envelope distinto para a mesma proposta -> ProposalAlreadyConsumed
        let att2 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[2].0.clone(),
            &proposal,
            true,
            TEST_NOW - 8,
            &human_keys[2].1,
        )
        .unwrap();
        let env2 = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            proposal.clone(),
            qc,
            vec![att0, att2],
            &rep,
            &jailed,
            min_rep,
            None,
            TEST_NOW,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_ne!(env.envelope_hash, env2.envelope_hash);
        assert_eq!(
            gate.verify_and_consume_envelope(
                &env2,
                &vset,
                &hreg,
                &rep,
                &jailed,
                min_rep,
                None,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed(proposal.proposal_id)
        );
    }

    #[test]
    fn test_seal_and_authorize_reject_low_reputation_and_unverified_rsi_evidence() {
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (hreg, _) = make_human_registry(TEST_CHAIN_ID, TEST_EPOCH, 3, 2);
        let (signers, _) = make_human_signers(3);
        let mut gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let min_rep = crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS;
        let jailed = HashSet::new();

        let trusted_privkey = [0x33u8; 32];
        let rogue_privkey = [0x44u8; 32];
        let (valid_bundle, acc_hash) =
            crate::bft::tests::make_signed_test_rsi_bundle(&trusted_privkey);
        let (rogue_bundle, _) = crate::bft::tests::make_signed_test_rsi_bundle(&rogue_privkey);
        let rsi_policy = RsiVerificationPolicy::with_training_defaults(vec![valid_bundle
            .nostr_event
            .pubkey
            .clone()]);

        let proposal = SelfImprovementProposal::new(
            "agent-rsi".into(),
            "Ajuste padrão com evidência RSI".into(),
            "bafk2-rsi".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // 1. Evidência RSI não confiável / forjada deve falhar em seal e authorize_execution
        let rep_clean = AgentReputationTracker::new();
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                proposal.clone(),
                qc.clone(),
                Vec::new(),
                &rep_clean,
                &jailed,
                min_rep,
                Some((&rogue_bundle, &rsi_policy)),
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::InvalidRsiEvidence(_))
        ));
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep_clean,
                &jailed,
                min_rep,
                Some((&rogue_bundle, &rsi_policy)),
                &[],
                TEST_NOW,
            ),
            Err(GovernanceGateError::InvalidRsiEvidence(_))
        ));

        // 2. Validador com reputação abaixo do limiar deve falhar em seal e authorize_execution
        let mut rep_low = AgentReputationTracker::new();
        rep_low.get_or_register("val_0").record_disputes(10);
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                proposal.clone(),
                qc.clone(),
                Vec::new(),
                &rep_low,
                &jailed,
                min_rep,
                Some((&valid_bundle, &rsi_policy)),
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientReputation { .. }
                    | BftError::InsufficientActiveValidators { .. }
            ))
        ));
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep_low,
                &jailed,
                min_rep,
                Some((&valid_bundle, &rsi_policy)),
                &[],
                TEST_NOW,
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientReputation { .. }
                    | BftError::InsufficientActiveValidators { .. }
            ))
        ));

        // 3. Evidência RSI válida + reputação íntegra -> seal e authorize_execution passam
        let sealed = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            proposal.clone(),
            qc.clone(),
            Vec::new(),
            &rep_clean,
            &jailed,
            min_rep,
            Some((&valid_bundle, &rsi_policy)),
            TEST_NOW,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(sealed.proposal.proposal_id, proposal.proposal_id);

        let permit = gate
            .authorize_execution(
                &proposal,
                &qc,
                &vset,
                &rep_clean,
                &jailed,
                min_rep,
                Some((&valid_bundle, &rsi_policy)),
                &[],
                TEST_NOW,
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.eval_verdict_hash, acc_hash);
    }
}
