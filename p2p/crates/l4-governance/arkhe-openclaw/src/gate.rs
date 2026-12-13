use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::AgentReputationTracker;
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustPolicy, RsiAdmissionCertificate};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub use crate::proposal::ProposalScope;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";
pub const HUMAN_QUORUM_REGISTRY_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_REGISTRY:v1";
pub const HUMAN_QUORUM_ATTESTATION_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";
pub const SIGNED_GOVERNANCE_ENVELOPE_DOMAIN: &str = "ARKHE:OPENCLAW:SIGNED_GOVERNANCE_ENVELOPE:v2";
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
    #[error("Política de confiança do L4 Governance Gateway não configurada (fail-closed)")]
    GatewayTrustUnconfigured,
    #[error("Certificado de admissão RSI do L4 Governance Gateway ausente")]
    MissingAdmissionCertificate,
    #[error("Certificado de admissão RSI do L4 Governance Gateway inválido: {0}")]
    InvalidAdmissionCertificate(#[from] CryptoError),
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
    proposal: &'a SelfImprovementProposal,
    admission_certificates: &'a [RsiAdmissionCertificate],
    quorum_certificate: &'a QuorumCertificate,
    human_attestations: &'a [HumanQuorumAttestation],
}

/// Artefato unificado e verificável offline que vincula proposta com escopo certificado pelo
/// gateway (`RsiAdmissionCertificate`), `QuorumCertificate` BFT, atestados humanos e raízes de
/// época em CBOR canônico.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGovernanceEnvelope {
    pub version: u16,
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub human_registry_hash: Digest32,
    pub proposal: SelfImprovementProposal,
    pub admission_certificates: Vec<RsiAdmissionCertificate>,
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
            admission_certificates: &self.admission_certificates,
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

    /// Sela um `SignedGovernanceEnvelope` canônico e o valida integralmente contra
    /// `validator_set`, `human_registry` e `gateway_policy` antes de retorná-lo.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        gateway_policy: &GatewayTrustPolicy,
        proposal: SelfImprovementProposal,
        mut admission_certificates: Vec<RsiAdmissionCertificate>,
        quorum_certificate: QuorumCertificate,
        mut human_attestations: Vec<HumanQuorumAttestation>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        admission_certificates.sort_by(|a, b| a.gateway_id.cmp(&b.gateway_id));
        human_attestations.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        let mut envelope = Self {
            version: SIGNED_GOVERNANCE_ENVELOPE_VERSION,
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
            human_registry_hash: human_registry.human_registry_hash(),
            proposal,
            admission_certificates,
            quorum_certificate,
            human_attestations,
            envelope_hash: Digest32::ZERO,
        };
        envelope.envelope_hash = envelope.compute_hash()?;
        GovernanceExecutionGate::verify_envelope(
            &envelope,
            validator_set,
            human_registry,
            gateway_policy,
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

/// Recibo de autorização verificado emitido apenas quando todas as invariantes BFT
/// e de quórum humano (I-07) são satisfeitas.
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

/// Portão de execução de governança L4 fail-closed que exige `RsiAdmissionCertificate`
/// assinado pelo gateway, `QuorumCertificate` BFT verificado e canonificação por quórum humano
/// Ed25519 para propostas protegidas (Invariante I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    human_signers: BTreeMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
    gateway_policy: GatewayTrustPolicy,
    max_attestation_age_secs: u64,
    max_future_skew_secs: u64,
}

impl GovernanceExecutionGate {
    /// Constrói um `GovernanceExecutionGate` fail-closed.
    ///
    /// Rejeita registros vazios, limiares fora da faixa e chaves públicas Ed25519 duplicadas
    /// entre `signer_id` distintos. A política de gateway inicia vazia (fail-closed) até que
    /// [`Self::with_gateway_policy`] seja configurada.
    pub fn new(
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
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
            gateway_policy: GatewayTrustPolicy::default(),
            max_attestation_age_secs: DEFAULT_ATTESTATION_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        })
    }

    /// Configura as raízes de confiança fixadas (`GatewayTrustRoot`) do L4 Governance Gateway.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    pub fn gateway_policy(&self) -> &GatewayTrustPolicy {
        &self.gateway_policy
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

    /// Verifica offline um `SignedGovernanceEnvelope` exigindo `RsiAdmissionCertificate` válido
    /// contra `gateway_policy`, sem exigir estado de reputação externo.
    pub fn verify_envelope(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        gateway_policy: &GatewayTrustPolicy,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            gateway_policy,
            None,
            now,
            max_attestation_age_secs,
        )
    }

    /// Verifica offline um `SignedGovernanceEnvelope` aplicando verificação de certificado do
    /// gateway, piso de reputação BFT e segurança ativa `3f + 1` sobre o `QuorumCertificate`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_envelope_with_reputation(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        gateway_policy: &GatewayTrustPolicy,
        reputation: &AgentReputationTracker,
        min_reputation_bps: u32,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_inner(
            envelope,
            validator_set,
            human_registry,
            gateway_policy,
            Some((reputation, min_reputation_bps)),
            now,
            max_attestation_age_secs,
        )
    }

    fn verify_gateway_certificates(
        gateway_policy: &GatewayTrustPolicy,
        proposal: &SelfImprovementProposal,
        admission_certificates: &[RsiAdmissionCertificate],
    ) -> Result<(), GovernanceGateError> {
        if gateway_policy.trusted_gateways.is_empty() || gateway_policy.required_quorum == 0 {
            return Err(GovernanceGateError::GatewayTrustUnconfigured);
        }
        if admission_certificates.is_empty() {
            return Err(GovernanceGateError::MissingAdmissionCertificate);
        }
        gateway_policy.verify_proposal_certificates(
            admission_certificates,
            &proposal.proposal_id,
            &proposal.eval_verdict_hash,
            proposal.scope,
        )?;
        Ok(())
    }

    fn verify_envelope_inner(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        gateway_policy: &GatewayTrustPolicy,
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

        Self::verify_gateway_certificates(
            gateway_policy,
            &envelope.proposal,
            &envelope.admission_certificates,
        )?;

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

        let scope = envelope.proposal.scope;
        if scope.requires_human_quorum() {
            let verified_human_signers = Self::verify_registry_human_quorum(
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

    fn verify_registry_human_quorum(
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
    /// 1. Integridade do `proposal_id` (`proposal.verify_id()`, vinculando `proposal.scope`).
    /// 2. Presença de `eval_verdict_hash` não nulo.
    /// 3. Validade criptográfica do(s) `RsiAdmissionCertificate`(s) contra o `GatewayTrustPolicy` fixado,
    ///    assegurando que o `certified_scope` derivado pelo gateway coincide com `proposal.scope`.
    /// 4. Validade criptográfica do `QuorumCertificate` contra `validator_set` e correspondência de `proposal_id`.
    /// 5. Quórum humano Ed25519 fresco e vinculado a cadeia/época/escopo para propostas protegidas (I-07).
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        admission_certificates: &[RsiAdmissionCertificate],
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if !proposal.verify_id() {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: proposal.compute_id(),
                actual: proposal.proposal_id,
            });
        }

        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        Self::verify_gateway_certificates(&self.gateway_policy, proposal, admission_certificates)?;

        quorum_cert.verify(validator_set)?;

        if quorum_cert.proposal_id != proposal.proposal_id {
            return Err(GovernanceGateError::QuorumCertificateProposalMismatch {
                expected: proposal.proposal_id,
                actual: quorum_cert.proposal_id,
            });
        }

        let bft_state = quorum_cert.verdict();
        let verdict = self.evaluate_verdict(&bft_state, proposal.scope);

        match verdict {
            ProposalVerdict::Pending | ProposalVerdict::Rejected => {
                Err(GovernanceGateError::ProposalNotApproved { verdict })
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
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope: proposal.scope,
                    chain_id: validator_set.chain_id().to_string(),
                    epoch: validator_set.epoch(),
                    validator_set_hash: validator_set.validator_set_hash(),
                    human_registry_hash: Digest32::ZERO,
                    envelope_hash: Digest32::ZERO,
                    verified_human_signers: Vec::new(),
                })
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
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope: proposal.scope,
                    chain_id: validator_set.chain_id().to_string(),
                    epoch: validator_set.epoch(),
                    validator_set_hash: validator_set.validator_set_hash(),
                    human_registry_hash: Digest32::ZERO,
                    envelope_hash: Digest32::ZERO,
                    verified_human_signers,
                })
            }
        }
    }

    fn verify_human_quorum(
        &self,
        proposal: &SelfImprovementProposal,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        now_unix: u64,
    ) -> Result<Vec<String>, GovernanceGateError> {
        let mut seen_signers: HashSet<String> = HashSet::new();
        let mut verified_signers: Vec<String> = Vec::new();

        for att in attestations {
            if !seen_signers.insert(att.signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateHumanSigner(
                    att.signer_id.clone(),
                ));
            }
            self.verify_attestation(proposal, validator_set, att, now_unix)?;
            verified_signers.push(att.signer_id.clone());
        }

        verified_signers.sort();
        Ok(verified_signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft::BftVote;
    use crate::reputation::{AgentReputationTracker, DEFAULT_MIN_VALIDATOR_BOND};
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};

    const TEST_CHAIN_ID: &str = "arkhe-openclaw-test";
    const TEST_EPOCH: u64 = 7;
    const TEST_NOW: u64 = 1_770_000_100;

    fn make_test_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustPolicy) {
        let pqc = MlDsa65KeyPair::generate();
        let ed = SigningKey::from_bytes(&[0x55u8; 32]);
        let root = GatewayTrustRoot {
            gateway_id: "gw-openclaw-test".to_string(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, GatewayTrustPolicy::single(root))
    }

    fn issue_test_cert(
        proposal: &SelfImprovementProposal,
        certified_scope: ProposalScope,
        pqc: &MlDsa65KeyPair,
        ed: &SigningKey,
    ) -> RsiAdmissionCertificate {
        RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            proposal.eval_verdict_hash,
            arkhe_core::hash_blake3(b"test-delta-bundle"),
            arkhe_core::hash_blake3(b"test-nostr-event"),
            certified_scope,
            arkhe_core::hash_blake3(b"test-weight-manifest"),
            TEST_NOW - 10,
            "gw-openclaw-test".to_string(),
            pqc,
            ed,
        )
        .unwrap()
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
        let mut tracker = AgentReputationTracker::new();
        let enroll_epoch = vset.epoch().saturating_sub(1);
        for (_, pubkey) in vset.validators() {
            tracker
                .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, enroll_epoch)
                .unwrap();
            tracker.get_mut(pubkey).unwrap().record_success();
        }
        let mut sim = BftConsensusSimulator::with_reputation_tracker(
            vset.clone(),
            tracker,
            crate::reputation::DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        )
        .unwrap();
        for (vid, sk) in &keys[0..3] {
            let vote = BftVote::new_signed(vset, vid.clone(), proposal_id, approve, 1, sk).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        sim.quorum_certificate(&proposal_id, 1).unwrap().clone()
    }

    fn make_proposal(scope: ProposalScope) -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos após RLVR".into(),
            "bafk2-protected-weights".into(),
            arkhe_core::hash_blake3(b"canonical_rsi_evidence_digest"),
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

        // Duplicação de chave pública Ed25519 sob signer_id distintos deve ser rejeitada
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
    fn test_signed_governance_envelope_standard_and_protected_offline_verification() {
        let (vset, val_keys) = make_validator_swarm("arkhe-mainnet", 1);
        let (hreg, human_keys) = make_human_registry("arkhe-mainnet", 1, 3, 2);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        let now = 1_770_000_100;

        // 1. Standard scope passes with BFT QuorumCertificate + valid gateway certificate
        let std_prop = SelfImprovementProposal::new_with_scope(
            "agent-std".into(),
            "Ajuste de hiperparâmetro padrão".into(),
            "bafk2-std".into(),
            arkhe_core::hash_blake3(b"std-evidence"),
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_cert = issue_test_cert(&std_prop, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let std_qc = make_quorum_cert(&vset, &val_keys, std_prop.proposal_id, true);
        let std_env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            &gw_policy,
            std_prop.clone(),
            vec![std_cert],
            std_qc,
            Vec::new(),
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        let permit = GovernanceExecutionGate::verify_envelope(
            &std_env,
            &vset,
            &hreg,
            &gw_policy,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.proposal_id, std_prop.proposal_id);

        // 2. Missing gateway certificate or unconfigured gateway policy fails closed
        let mut missing_cert_env = std_env.clone();
        missing_cert_env.admission_certificates.clear();
        assert!(GovernanceExecutionGate::verify_envelope(
            &missing_cert_env,
            &vset,
            &hreg,
            &gw_policy,
            now,
            DEFAULT_MAX_ATTESTATION_AGE_SECS,
        )
        .is_err());
        assert_eq!(
            GovernanceExecutionGate::verify_envelope(
                &std_env,
                &vset,
                &hreg,
                &GatewayTrustPolicy::default(),
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap_err(),
            GovernanceGateError::GatewayTrustUnconfigured
        );
        let _ = human_keys;
    }

    #[test]
    fn test_rejects_tampered_proposal_id_and_scope_downgrade() {
        let (signers, _) = make_human_signers(3);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        let gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::ProtectedWeights);
        let cert = issue_test_cert(&proposal, ProposalScope::ProtectedWeights, &gw_pqc, &gw_ed);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Tentativa de rebaixamento de escopo sem alterar proposal_id
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        let err = gate
            .authorize_execution(&downgraded, std::slice::from_ref(&cert), &qc, &vset, &[], TEST_NOW)
            .unwrap_err();
        assert_eq!(
            err,
            GovernanceGateError::InvalidProposalId {
                expected: downgraded.compute_id(),
                actual: proposal.proposal_id,
            }
        );

        // Tentativa de rebaixamento de escopo COM proposal_id recalculado, mas certificado
        // atestando ProtectedWeights -> bloqueado pelo GatewayTrustPolicy!
        let downgraded_recomputed = make_proposal(ProposalScope::Standard);
        let downgraded_qc =
            make_quorum_cert(&vset, &val_keys, downgraded_recomputed.proposal_id, true);
        let protected_cert_for_downgraded = issue_test_cert(
            &downgraded_recomputed,
            ProposalScope::ProtectedWeights,
            &gw_pqc,
            &gw_ed,
        );
        assert_eq!(
            gate.authorize_execution(
                &downgraded_recomputed,
                &[protected_cert_for_downgraded],
                &downgraded_qc,
                &vset,
                &[],
                TEST_NOW,
            )
            .unwrap_err(),
            GovernanceGateError::InvalidAdmissionCertificate(
                arkhe_crypto::CryptoError::CertificateBindingMismatch("certified_scope")
            )
        );

        // Adulteração de descrição com proposal_id original
        let mut tampered = proposal.clone();
        tampered.description = "Descrição adulterada".into();
        let err = gate
            .authorize_execution(&tampered, &[cert], &qc, &vset, &[], TEST_NOW)
            .unwrap_err();
        assert!(matches!(err, GovernanceGateError::InvalidProposalId { .. }));
    }

    #[test]
    fn test_rejects_forged_mismatched_and_rejected_quorum_certificate() {
        let (signers, _) = make_human_signers(3);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        let unconfigured_gate = GovernanceExecutionGate::new(signers.clone(), 2).unwrap();
        let gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::Standard);
        let cert = issue_test_cert(&proposal, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let other_proposal = SelfImprovementProposal::new(
            "agent-beta".into(),
            "Outra proposta".into(),
            "bafk2-other".into(),
            arkhe_core::hash_blake3(b"other_verdict"),
            1_770_000_000,
            ProposalScope::Standard,
        );

        // Gate sem política de gateway configurada falha fechado
        let valid_qc_preview = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        assert_eq!(
            unconfigured_gate
                .authorize_execution(
                    &proposal,
                    std::slice::from_ref(&cert),
                    &valid_qc_preview,
                    &vset,
                    &[],
                    TEST_NOW
                )
                .unwrap_err(),
            GovernanceGateError::GatewayTrustUnconfigured
        );

        // Certificado de admissão ausente falha fechado
        assert_eq!(
            gate.authorize_execution(&proposal, &[], &valid_qc_preview, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::MissingAdmissionCertificate
        );

        // Certificado forjado (hash corrompido)
        let mut forged_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        forged_qc.certificate_hash = Digest32::ZERO;
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &forged_qc,
                &vset,
                &[],
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::CertificateHashMismatch { .. }
            ))
        ));

        // Certificado válido, porém de outra proposta
        let other_qc = make_quorum_cert(&vset, &val_keys, other_proposal.proposal_id, true);
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &other_qc,
                &vset,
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
                std::slice::from_ref(&cert),
                &reject_qc,
                &vset,
                &[],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );

        // Proposta Standard com QC válido + certificado de gateway válido -> autorizada sem atestados humanos
        let valid_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        let permit = gate
            .authorize_execution(&proposal, &[cert], &valid_qc, &vset, &[], TEST_NOW)
            .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert!(permit.verified_human_signers.is_empty());
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_blocks_replays() {
        let (signers, keys) = make_human_signers(3);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        let gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy)
            .with_freshness_window(300, 30);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);
        let cert = issue_test_cert(
            &proposal,
            ProposalScope::ConstitutionalAmendment,
            &gw_pqc,
            &gw_ed,
        );
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // 0 assinaturas -> bloqueado
        assert_eq!(
            gate.authorize_execution(&proposal, std::slice::from_ref(&cert), &qc, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 0,
                required: 2,
            }
        );

        // 1 assinatura válida -> ainda bloqueado
        let att0 = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            keys[0].0.clone(),
            &proposal,
            true,
            TEST_NOW - 10,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), att0.clone()],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::DuplicateHumanSigner(keys[0].0.clone())
        );

        // Replay entre épocas -> rejeitado
        let old_epoch_att = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH - 1,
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), old_epoch_att],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::EpochMismatch {
                signer_id: keys[1].0.clone(),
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), wrong_chain_att],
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
            keys[1].0.clone(),
            &proposal,
            true,
            TEST_NOW - 301,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), expired_att],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::AttestationExpired {
                signer_id: keys[1].0.clone(),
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), forged],
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );

        // 2 assinaturas humanas distintas, frescas e válidas -> autorizado!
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
            .authorize_execution(&proposal, &[cert], &qc, &vset, &[att0, att1], TEST_NOW)
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash() {
        let (signers, _) = make_human_signers(2);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        let gate = GovernanceExecutionGate::new(signers, 1)
            .unwrap()
            .with_gateway_policy(gw_policy);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);

        let zero_prop = SelfImprovementProposal::new(
            "agent-zero".into(),
            "Proposta sem resumo de evidência".into(),
            "cid".into(),
            Digest32::ZERO,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let cert = issue_test_cert(&zero_prop, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let qc = make_quorum_cert(&vset, &val_keys, zero_prop.proposal_id, true);
        assert_eq!(
            gate.authorize_execution(&zero_prop, &[cert], &qc, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }
}
