use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::{
    AgentReputationTracker, ReputationSnapshotError, ReputationStateSnapshot,
};
use arkhe_ann_spec::{
    compute_bundle_header_digest, verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle,
    RsiEvidenceError, RsiVerificationPolicy,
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
    #[error("Replay detectado: a proposta {proposal_id} já foi consumida na cadeia '{chain_id}'")]
    ProposalAlreadyConsumed {
        chain_id: String,
        proposal_id: Digest32,
    },
    #[error("Replay detectado: o envelope {envelope_hash} já foi consumido")]
    EnvelopeAlreadyConsumed { envelope_hash: Digest32 },
    #[error("Erro no repositório de proteção contra replay: {0}")]
    ReplayStoreError(String),
}

/// Contexto obrigatório de verificação BFT, reputação, validadores bloqueados e evidência RSI
/// exigido na selagem e na autorização de `SignedGovernanceEnvelope`.
pub struct GovernanceVerificationContext<'a> {
    pub reputation: &'a AgentReputationTracker,
    pub jailed_validators: &'a HashSet<String>,
    pub min_reputation_bps: u32,
    pub evidence_bundle: &'a RsiEvidenceBundle,
    pub rsi_policy: &'a RsiVerificationPolicy,
}

/// Repositório plugável de proteção contra replay para idempotência de uso único
/// de `(chain_id, proposal_id)` e `envelope_hash`.
pub trait ReplayProtectionStore: Send + Sync {
    /// Verifica atomicamente se `(chain_id, proposal_id)` ou `envelope_hash` já foram
    /// consumidos e, em caso negativo, registra ambos como consumidos.
    fn check_and_record(
        &mut self,
        chain_id: &str,
        proposal_id: Digest32,
        envelope_hash: Digest32,
    ) -> Result<(), GovernanceGateError>;

    /// Consulta somente leitura se `(chain_id, proposal_id)` ou `envelope_hash` já foi consumido.
    fn is_consumed(&self, chain_id: &str, proposal_id: &Digest32, envelope_hash: &Digest32)
        -> bool;
}

/// Implementação padrão em memória de [`ReplayProtectionStore`] para uso puro em biblioteca.
#[derive(Clone, Debug, Default)]
pub struct InMemoryReplayStore {
    consumed_proposals: HashSet<(String, Digest32)>,
    consumed_envelopes: HashSet<Digest32>,
}

impl InMemoryReplayStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ReplayProtectionStore for InMemoryReplayStore {
    fn check_and_record(
        &mut self,
        chain_id: &str,
        proposal_id: Digest32,
        envelope_hash: Digest32,
    ) -> Result<(), GovernanceGateError> {
        let proposal_key = (chain_id.to_string(), proposal_id);
        if self.consumed_proposals.contains(&proposal_key) {
            return Err(GovernanceGateError::ProposalAlreadyConsumed {
                chain_id: proposal_key.0,
                proposal_id,
            });
        }
        if self.consumed_envelopes.contains(&envelope_hash) {
            return Err(GovernanceGateError::EnvelopeAlreadyConsumed { envelope_hash });
        }
        self.consumed_proposals.insert(proposal_key);
        self.consumed_envelopes.insert(envelope_hash);
        Ok(())
    }

    fn is_consumed(
        &self,
        chain_id: &str,
        proposal_id: &Digest32,
        envelope_hash: &Digest32,
    ) -> bool {
        self.consumed_proposals
            .contains(&(chain_id.to_string(), *proposal_id))
            || self.consumed_envelopes.contains(envelope_hash)
    }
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

    /// Calcula o resumo CBOR canônico separado por domínio para assinatura híbrida ML-DSA-65 + Ed25519.
    pub fn receipt_signing_digest(&self) -> Result<Digest32, GovernanceGateError> {
        let recomputed_envelope_hash = self.compute_hash()?;
        let payload = SignedGovernanceEnvelopeReceiptPayload {
            version: self.version,
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            human_registry_hash: &self.human_registry_hash,
            reputation_state_root: &self.reputation_state_root,
            jailed_set_root: &self.jailed_set_root,
            rsi_evidence_digest: &self.rsi_evidence_digest,
            scope: self.scope,
            envelope_hash: &recomputed_envelope_hash,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            SIGNED_GOVERNANCE_ENVELOPE_RECEIPT_DOMAIN,
            &encoded,
        ))
    }

    /// Anexa uma assinatura híbrida ML-DSA-65 + Ed25519 vinculada a todos os campos do envelope v2.
    pub fn sign_receipt(
        &mut self,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<(), GovernanceGateError> {
        let expected_hash = self.compute_hash()?;
        if self.envelope_hash != expected_hash || self.envelope_hash == Digest32::ZERO {
            return Err(GovernanceGateError::EnvelopeHashMismatch {
                expected: expected_hash,
                actual: self.envelope_hash,
            });
        }
        let digest = self.receipt_signing_digest()?;
        let sig = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        self.receipt_signature = Some(sig);
        Ok(())
    }

    /// Verifica a assinatura híbrida ML-DSA-65 + Ed25519 contra chaves confiáveis fixadas.
    pub fn verify_receipt_signature(
        &self,
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        let Some(sig) = &self.receipt_signature else {
            return Err(CryptoError::InvalidPqcSignature);
        };
        let Ok(expected_hash) = self.compute_hash() else {
            return Err(CryptoError::InvalidPqcSignature);
        };
        if self.envelope_hash != expected_hash {
            return Err(CryptoError::InvalidPqcSignature);
        }
        let Ok(digest) = self.receipt_signing_digest() else {
            return Err(CryptoError::InvalidPqcSignature);
        };
        sig.verify_against(digest.as_bytes(), trusted_pqc_keys, trusted_ed25519_keys)
    }

    /// Sela um `SignedGovernanceEnvelope` v2 canônico sob a política padrão fail-closed
    /// (onde qualquer proposta não explicitamente classificada exige quórum humano I-07).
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
        let default_policy = ScopeClassificationPolicy::fail_closed_all_protected();
        Self::seal_with_policy(
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            rsi_policy,
            evidence_bundle,
            proposal,
            quorum_certificate,
            human_attestations,
            &default_policy,
            now,
            max_attestation_age_secs,
        )
    }

    /// Sela um `SignedGovernanceEnvelope` v2 canônico aplicando uma `ScopeClassificationPolicy` explícita.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_policy(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_policy: &RsiVerificationPolicy,
        evidence_bundle: &RsiEvidenceBundle,
        proposal: SelfImprovementProposal,
        quorum_certificate: QuorumCertificate,
        human_attestations: Vec<HumanQuorumAttestation>,
        scope_policy: &ScopeClassificationPolicy,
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
        Self::seal_preverified_with_policy(
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            rsi_evidence_digest,
            proposal,
            quorum_certificate,
            human_attestations,
            scope_policy,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Sela um `SignedGovernanceEnvelope` v2 a partir de um `rsi_evidence_digest` já verificado.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_preverified_with_policy(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_evidence_digest: Digest32,
        proposal: SelfImprovementProposal,
        quorum_certificate: QuorumCertificate,
        mut human_attestations: Vec<HumanQuorumAttestation>,
        scope_policy: &ScopeClassificationPolicy,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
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
        if envelope.envelope_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEnvelopeHash);
        }
        GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_inner(
            &envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            scope_policy,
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

/// Política fail-closed de classificação de escopo de propostas para o `GovernanceExecutionGate`.
///
/// Apenas propostas `ProposalScope::Standard` cujo `new_weights_cid` e/ou `target_class`
/// correspondam explicitamente a uma regra não protegida configurada (e não correspondam a
/// nenhuma regra protegida) podem obter aprovação apenas por BFT (`ApprovedByBft`).
/// Qualquer alvo protegido, ausente ou não classificado é escalado para
/// `ProposalScope::ProtectedWeights`, exigindo assinaturas de quórum humano (Invariante I-07).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeClassificationPolicy {
    /// Prefixos de `new_weights_cid` explicitamente permitidos como não protegidos (`Standard`).
    #[serde(default)]
    pub standard_cid_prefixes: Vec<String>,
    /// Classes de alvo (`target_class`) explicitamente permitidas como não protegidas (`Standard`).
    #[serde(default)]
    pub standard_target_classes: Vec<String>,
    /// Prefixos de `new_weights_cid` sempre protegidos (precedência sobre regras `Standard`).
    #[serde(default)]
    pub protected_cid_prefixes: Vec<String>,
    /// Classes de alvo (`target_class`) sempre protegidas (precedência sobre regras `Standard`).
    #[serde(default)]
    pub protected_target_classes: Vec<String>,
}

impl ScopeClassificationPolicy {
    /// Política estrita padrão (fail-closed): nenhum alvo é permitido como `Standard`.
    pub fn fail_closed_all_protected() -> Self {
        Self::default()
    }

    /// Política que permite `ProposalScope::Standard` apenas para alvos cujos prefixos de
    /// `new_weights_cid` e/ou `target_class` constem explicitamente nas listas não protegidas.
    pub fn with_standard_rules(
        standard_cid_prefixes: Vec<String>,
        standard_target_classes: Vec<String>,
    ) -> Self {
        Self {
            standard_cid_prefixes,
            standard_target_classes,
            protected_cid_prefixes: Vec::new(),
            protected_target_classes: Vec::new(),
        }
    }

    /// Adiciona prefixos de `new_weights_cid` sempre tratados como protegidos.
    pub fn with_protected_cid_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.protected_cid_prefixes = prefixes;
        self
    }

    /// Adiciona classes de alvo (`target_class`) sempre tratadas como protegidas.
    pub fn with_protected_target_classes(mut self, classes: Vec<String>) -> Self {
        self.protected_target_classes = classes;
        self
    }

    /// Classifica o escopo efetivo de uma proposta em modo fail-closed.
    pub fn classify(&self, proposal: &SelfImprovementProposal) -> ProposalScope {
        match proposal.scope {
            ProposalScope::ConstitutionalAmendment => ProposalScope::ConstitutionalAmendment,
            ProposalScope::ProtectedWeights => ProposalScope::ProtectedWeights,
            ProposalScope::Standard => {
                let cid = proposal.new_weights_cid.trim();
                let target_class = proposal.target_class.trim();

                if cid.is_empty() {
                    return ProposalScope::ProtectedWeights;
                }

                let matches_protected_cid = self
                    .protected_cid_prefixes
                    .iter()
                    .any(|prefix| !prefix.is_empty() && cid.starts_with(prefix.as_str()));
                let matches_protected_class = !target_class.is_empty()
                    && self
                        .protected_target_classes
                        .iter()
                        .any(|cls| !cls.is_empty() && target_class == cls.as_str());
                if matches_protected_cid || matches_protected_class {
                    return ProposalScope::ProtectedWeights;
                }

                let has_cid_rules = self.standard_cid_prefixes.iter().any(|p| !p.is_empty());
                let has_class_rules = self.standard_target_classes.iter().any(|c| !c.is_empty());
                if !has_cid_rules && !has_class_rules {
                    return ProposalScope::ProtectedWeights;
                }

                let cid_allowed = !has_cid_rules
                    || self
                        .standard_cid_prefixes
                        .iter()
                        .any(|prefix| !prefix.is_empty() && cid.starts_with(prefix.as_str()));
                let class_allowed = !has_class_rules
                    || (!target_class.is_empty()
                        && self
                            .standard_target_classes
                            .iter()
                            .any(|cls| !cls.is_empty() && target_class == cls.as_str()));

                if cid_allowed && class_allowed {
                    ProposalScope::Standard
                } else {
                    ProposalScope::ProtectedWeights
                }
            }
        }
    }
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
    scope_policy: ScopeClassificationPolicy,
    replay_store: S,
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
            scope_policy: ScopeClassificationPolicy::fail_closed_all_protected(),
            replay_store,
        })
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

    /// Configura a política de classificação de escopo fail-closed do portão.
    pub fn with_scope_policy(mut self, scope_policy: ScopeClassificationPolicy) -> Self {
        self.scope_policy = scope_policy;
        self
    }

    pub fn scope_policy(&self) -> &ScopeClassificationPolicy {
        &self.scope_policy
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    pub fn replay_store(&self) -> &S {
        &self.replay_store
    }

    pub fn max_attestation_age_secs(&self) -> u64 {
        self.max_attestation_age_secs
    }

    pub fn max_future_skew_secs(&self) -> u64 {
        self.max_future_skew_secs
    }

    /// Verifica offline um `SignedGovernanceEnvelope` v2 contra `validator_set`, `human_registry`
    /// e o `ReputationStateSnapshot` comprometido pelas raízes `reputation_state_root` e
    /// `jailed_set_root`, aplicando a política de escopo padrão fail-closed.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let default_policy = ScopeClassificationPolicy::fail_closed_all_protected();
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            &default_policy,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` v2 aplicando uma `ScopeClassificationPolicy` explícita.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_with_policy(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        scope_policy: &ScopeClassificationPolicy,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            scope_policy,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` v2 incluindo a revalidação integral
    /// do `RsiEvidenceBundle` contra `rsi_policy` e correspondência de `rsi_evidence_digest`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_with_evidence(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_policy: &RsiVerificationPolicy,
        evidence_bundle: &RsiEvidenceBundle,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let default_policy = ScopeClassificationPolicy::fail_closed_all_protected();
        Self::verify_envelope_with_evidence_and_policy(
            envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            rsi_policy,
            evidence_bundle,
            &default_policy,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_with_evidence_and_policy(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        rsi_policy: &RsiVerificationPolicy,
        evidence_bundle: &RsiEvidenceBundle,
        scope_policy: &ScopeClassificationPolicy,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(GovernanceGateError::EmptyTrustedRsiPubkeys);
        }
        let acc = verify_rsi_evidence_bundle_with_policy(
            evidence_bundle,
            rsi_policy.policy_ceiling,
            rsi_policy.max_grad_norm_fp,
            Some(&rsi_policy.trusted_pubkeys),
        )?;
        let expected_verdict = acc.accumulator_hash();
        if envelope.proposal.eval_verdict_hash != expected_verdict {
            return Err(GovernanceGateError::RsiEvalVerdictHashMismatch {
                expected: expected_verdict,
                actual: envelope.proposal.eval_verdict_hash,
            });
        }
        let expected_evidence_digest = compute_bundle_header_digest(evidence_bundle)?;
        if envelope.rsi_evidence_digest != expected_evidence_digest {
            return Err(GovernanceGateError::RsiEvidenceDigestMismatch {
                expected: expected_evidence_digest,
                actual: envelope.rsi_evidence_digest,
            });
        }
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            scope_policy,
            now,
            max_attestation_age_secs,
            max_future_skew_secs,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` usando `GovernanceVerificationContext`
    /// e a política de escopo padrão fail-closed.
    pub fn verify_envelope_stateless(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let default_policy = ScopeClassificationPolicy::fail_closed_all_protected();
        Self::verify_envelope_stateless_with_policy(
            envelope,
            validator_set,
            human_registry,
            ctx,
            &default_policy,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_stateless_with_policy(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        scope_policy: &ScopeClassificationPolicy,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let snapshot =
            ReputationStateSnapshot::from_tracker(ctx.reputation, ctx.jailed_validators)?;
        Self::verify_envelope_with_evidence_and_policy(
            envelope,
            validator_set,
            human_registry,
            &snapshot,
            ctx.min_reputation_bps,
            ctx.rsi_policy,
            ctx.evidence_bundle,
            scope_policy,
            now,
            max_attestation_age_secs,
            max_future_skew_secs,
        )
    }

    /// Verifica um `SignedGovernanceEnvelope` pelo pipeline compartilhado (com `self.scope_policy`)
    /// e registra atomicamente `(chain_id, proposal_id)` e `envelope_hash` no `ReplayProtectionStore`.
    pub fn consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let permit = Self::verify_envelope_stateless_with_policy(
            envelope,
            validator_set,
            human_registry,
            ctx,
            &self.scope_policy,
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

    /// Verifica um `SignedGovernanceEnvelope` contra `reputation_snapshot` e registra consumo no `ReplayProtectionStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let permit = Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            reputation_snapshot,
            min_reputation_bps,
            &self.scope_policy,
            now,
            max_attestation_age_secs,
            self.max_future_skew_secs,
        )?;
        self.replay_store.check_and_record(
            &permit.chain_id,
            permit.proposal_id,
            permit.envelope_hash,
        )?;
        Ok(permit)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_envelope_inner(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        min_reputation_bps: u32,
        scope_policy: &ScopeClassificationPolicy,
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
        if envelope.human_registry_hash != human_registry.human_registry_hash() {
            return Err(GovernanceGateError::HumanRegistryHashMismatch {
                expected: human_registry.human_registry_hash(),
                actual: envelope.human_registry_hash,
            });
        }

        let expected_envelope_hash = envelope.compute_hash()?;
        if envelope.envelope_hash != expected_envelope_hash {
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
            return Err(GovernanceGateError::ProposalIdTampered {
                expected: expected_proposal_id,
                actual: envelope.proposal.proposal_id,
            });
        }

        if envelope.proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        envelope.quorum_certificate.verify_with_reputation_snapshot(
            validator_set,
            reputation_snapshot,
            &envelope.reputation_state_root,
            &envelope.jailed_set_root,
            min_reputation_bps,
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

        // Fail-closed: classifica o escopo efetivo com base na política independente de auto-declaração.
        let effective_scope = scope_policy.classify(&envelope.proposal);
        if effective_scope.requires_human_quorum() {
            let verified_human_signers = Self::verify_registry_human_quorum(
                &envelope.proposal,
                effective_scope,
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
                scope: effective_scope,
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
                    effective_scope,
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
                scope: effective_scope,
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

    fn verify_registry_human_quorum(
        proposal: &SelfImprovementProposal,
        effective_scope: ProposalScope,
        registry: &HumanQuorumRegistry,
        attestations: &[HumanQuorumAttestation],
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let verified_signers = Self::verify_human_attestations_list(
            proposal,
            effective_scope,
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
        effective_scope: ProposalScope,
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
            if att.scope != effective_scope {
                return Err(GovernanceGateError::ScopeMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: effective_scope,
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
    /// (cadeia e época), política fail-closed de escopo, janela de frescor e assinatura Ed25519 estrita.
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

        let effective_scope = self.scope_policy.classify(proposal);
        if att.scope != effective_scope {
            return Err(GovernanceGateError::ScopeMismatch {
                signer_id: att.signer_id.clone(),
                expected: effective_scope,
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

    fn human_registry_for(
        &self,
        chain_id: &str,
        epoch: u64,
    ) -> Result<HumanQuorumRegistry, GovernanceGateError> {
        let signers: Vec<(String, VerifyingKey)> = self
            .human_signers
            .iter()
            .map(|(id, vk)| (id.clone(), *vk))
            .collect();
        HumanQuorumRegistry::new(chain_id, epoch, signers, self.human_quorum_threshold)
    }

    /// Sela, verifica e consome um `SignedGovernanceEnvelope` v2 a partir dos componentes
    /// da proposta, retornando tanto o envelope selado quanto o `GovernanceExecutionPermit`.
    pub fn authorize_execution_with_envelope(
        &mut self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<(SignedGovernanceEnvelope, GovernanceExecutionPermit), GovernanceGateError> {
        let human_registry =
            self.human_registry_for(validator_set.chain_id(), validator_set.epoch())?;
        let snapshot =
            ReputationStateSnapshot::from_tracker(ctx.reputation, ctx.jailed_validators)?;

        if ctx.rsi_policy.trusted_pubkeys.is_empty() {
            return Err(GovernanceGateError::EmptyTrustedRsiPubkeys);
        }
        let acc = verify_rsi_evidence_bundle_with_policy(
            ctx.evidence_bundle,
            ctx.rsi_policy.policy_ceiling,
            ctx.rsi_policy.max_grad_norm_fp,
            Some(&ctx.rsi_policy.trusted_pubkeys),
        )?;
        let expected_verdict = acc.accumulator_hash();
        if proposal.eval_verdict_hash != expected_verdict {
            return Err(GovernanceGateError::RsiEvalVerdictHashMismatch {
                expected: expected_verdict,
                actual: proposal.eval_verdict_hash,
            });
        }
        let rsi_evidence_digest = compute_bundle_header_digest(ctx.evidence_bundle)?;

        let envelope = SignedGovernanceEnvelope::seal_preverified_with_policy(
            validator_set,
            &human_registry,
            &snapshot,
            ctx.min_reputation_bps,
            rsi_evidence_digest,
            proposal.clone(),
            quorum_cert.clone(),
            attestations.to_vec(),
            &self.scope_policy,
            now_unix,
            self.max_attestation_age_secs,
            self.max_future_skew_secs,
        )?;
        let permit = self.consume_envelope(&envelope, validator_set, &human_registry, ctx, now_unix)?;
        Ok((envelope, permit))
    }

    /// Autoriza a execução de uma proposta através do pipeline unificado de
    /// `SignedGovernanceEnvelope` v2 e registra o consumo no `ReplayProtectionStore`.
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

    fn make_genesis_reputation(vset: &ValidatorSet) -> AgentReputationTracker {
        let mut rep = AgentReputationTracker::new();
        let ids: Vec<&str> = vset.validators().keys().map(String::as_str).collect();
        rep.bootstrap_genesis_validators(ids);
        rep
    }

    fn make_quorum_cert(
        vset: &ValidatorSet,
        keys: &[(String, SigningKey)],
        proposal_id: Digest32,
        approve: bool,
    ) -> QuorumCertificate {
        let mut sim = BftConsensusSimulator::new_with_genesis_reputation(vset.clone()).unwrap();
        for (vid, sk) in &keys[0..3] {
            let vote = BftVote::new_signed(vset, vid.clone(), proposal_id, approve, 1, sk).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        sim.quorum_certificate(&proposal_id, 1).unwrap().clone()
    }

    fn make_test_rsi_context(
        vset: &ValidatorSet,
    ) -> (
        RsiEvidenceBundle,
        RsiVerificationPolicy,
        Digest32,
        AgentReputationTracker,
        HashSet<String>,
    ) {
        let (bundle, acc_hash) = make_signed_test_rsi_bundle(&[0x55u8; 32]);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let rep = make_genesis_reputation(vset);
        (bundle, policy, acc_hash, rep, HashSet::new())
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
    fn test_signed_governance_envelope_v2_fail_closed_scope_classification() {
        let (vset, val_keys) = make_validator_swarm("arkhe-mainnet", 1);
        let (hreg, _human_keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        let (bundle, policy, acc_hash, rep, jailed) = make_test_rsi_context(&vset);
        let snapshot = ReputationStateSnapshot::from_tracker(&rep, &jailed).unwrap();
        let now = 1_770_000_100;

        let std_policy = ScopeClassificationPolicy::with_standard_rules(
            vec!["bafk2-std-".into()],
            vec!["runtime-heuristic".into()],
        )
        .with_protected_cid_prefixes(vec!["bafk2-protected-".into()]);

        // 1. Standard scope targeting explicitly allowlisted non-protected heuristic passes with BFT alone
        let std_prop = SelfImprovementProposal::new_with_target(
            "agent-std".into(),
            "Ajuste de hiperparâmetro padrão".into(),
            "bafk2-std-heuristic".into(),
            "runtime-heuristic".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_qc = make_quorum_cert(&vset, &val_keys, std_prop.proposal_id, true);
        let std_env = SignedGovernanceEnvelope::seal_with_policy(
            &vset,
            &hreg,
            &snapshot,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            &policy,
            &bundle,
            std_prop.clone(),
            std_qc,
            Vec::new(),
            &std_policy,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();

        // Sem política explícita (fail-closed), mesmo Standard exige quórum humano
        assert!(matches!(
            GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope(
                &std_env,
                &vset,
                &hreg,
                &snapshot,
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::HumanQuorumRequired { .. })
        ));

        // Com política explícita permitindo o prefixo/classe não protegido, BFT basta
        let permit = GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_with_policy(
            &std_env,
            &vset,
            &hreg,
            &snapshot,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            &std_policy,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.proposal_id, std_prop.proposal_id);
        assert_ne!(permit.human_registry_hash, Digest32::ZERO);
        assert_ne!(permit.envelope_hash, Digest32::ZERO);

        // 2. Adversarial Standard proposal targeting protected CID fails closed without human attestations
        let spoofed_protected = SelfImprovementProposal::new_with_target(
            "adversary".into(),
            "Tentativa de rebaixamento de pesos protegidos para Standard".into(),
            "bafk2-protected-weights-v9".into(),
            "runtime-heuristic".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let spoofed_qc = make_quorum_cert(&vset, &val_keys, spoofed_protected.proposal_id, true);
        assert!(matches!(
            SignedGovernanceEnvelope::seal_with_policy(
                &vset,
                &hreg,
                &snapshot,
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
                &policy,
                &bundle,
                spoofed_protected,
                spoofed_qc,
                Vec::new(),
                &std_policy,
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::HumanQuorumRequired { .. })
        ));

        // 3. Unclassified target self-declared as Standard also fails closed
        let unknown_target = SelfImprovementProposal::new(
            "adversary".into(),
            "Alvo não classificado declarado como Standard".into(),
            "bafk2-unclassified-weights".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let unknown_qc = make_quorum_cert(&vset, &val_keys, unknown_target.proposal_id, true);
        assert!(matches!(
            SignedGovernanceEnvelope::seal_with_policy(
                &vset,
                &hreg,
                &snapshot,
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
                &policy,
                &bundle,
                unknown_target,
                unknown_qc,
                Vec::new(),
                &std_policy,
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::HumanQuorumRequired { .. })
        ));
    }

    #[test]
    fn test_authorize_execution_enforces_scope_policy_and_blocks_replays() {
        let (signers, human_keys) = make_human_signers(3);
        let std_policy = ScopeClassificationPolicy::with_standard_rules(
            vec!["bafk2-heuristic-".into()],
            vec!["runtime-heuristic".into()],
        )
        .with_protected_cid_prefixes(vec!["bafk2-protected-".into()]);
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_scope_policy(std_policy);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, acc_hash, rep, jailed) = make_test_rsi_context(&vset);
        let ctx = GovernanceVerificationContext {
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };

        let std_prop = SelfImprovementProposal::new_with_target(
            "agent-alpha".into(),
            "Ajuste heurístico não protegido".into(),
            "bafk2-heuristic-v1".into(),
            "runtime-heuristic".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_qc = make_quorum_cert(&vset, &val_keys, std_prop.proposal_id, true);
        let permit = gate
            .authorize_execution(&std_prop, &std_qc, &vset, &[], &ctx, TEST_NOW)
            .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);

        // Immediate replay blocked
        assert_eq!(
            gate.authorize_execution(&std_prop, &std_qc, &vset, &[], &ctx, TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed {
                chain_id: TEST_CHAIN_ID.to_string(),
                proposal_id: std_prop.proposal_id,
            }
        );

        // ProtectedWeights requires 2-of-3 Ed25519 human attestations
        let prot_prop = make_proposal_with_verdict(ProposalScope::ProtectedWeights, acc_hash);
        let prot_qc = make_quorum_cert(&vset, &val_keys, prot_prop.proposal_id, true);
        assert!(matches!(
            gate.authorize_execution(&prot_prop, &prot_qc, &vset, &[], &ctx, TEST_NOW),
            Err(GovernanceGateError::HumanQuorumRequired {
                verified: 0,
                required: 2,
                ..
            })
        ));

        let att0 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[0].0.clone(),
            &prot_prop,
            true,
            TEST_NOW - 10,
            &human_keys[0].1,
        )
        .unwrap();
        let att1 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[1].0.clone(),
            &prot_prop,
            true,
            TEST_NOW - 5,
            &human_keys[1].1,
        )
        .unwrap();
        let prot_permit = gate
            .authorize_execution(&prot_prop, &prot_qc, &vset, &[att0, att1], &ctx, TEST_NOW)
            .unwrap();
        assert_eq!(prot_permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(prot_permit.scope, ProposalScope::ProtectedWeights);
        assert_eq!(
            prot_permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Spoofed Standard targeting protected CID fails closed without human attestations
        let spoof = make_proposal_with_verdict(ProposalScope::Standard, acc_hash);
        let spoof_qc = make_quorum_cert(&vset, &val_keys, spoof.proposal_id, true);
        assert!(matches!(
            gate.authorize_execution(&spoof, &spoof_qc, &vset, &[], &ctx, TEST_NOW),
            Err(GovernanceGateError::HumanQuorumRequired {
                verified: 0,
                required: 2,
                ..
            })
        ));
    }

    #[test]
    fn test_rejects_tampered_proposal_id_and_scope_downgrade() {
        let (signers, _) = make_human_signers(3);
        let mut gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, acc_hash, rep, jailed) = make_test_rsi_context(&vset);
        let ctx = GovernanceVerificationContext {
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let proposal = make_proposal_with_verdict(ProposalScope::ProtectedWeights, acc_hash);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        assert!(matches!(
            gate.authorize_execution(&downgraded, &qc, &vset, &[], &ctx, TEST_NOW),
            Err(GovernanceGateError::ProposalIdTampered { .. })
        ));

        let mut tampered = proposal.clone();
        tampered.description = "Descrição adulterada".into();
        assert!(matches!(
            gate.authorize_execution(&tampered, &qc, &vset, &[], &ctx, TEST_NOW),
            Err(GovernanceGateError::ProposalIdTampered { .. })
        ));
    }
}
