#[cfg(test)]
use crate::bft::{BftConsensusSimulator, BftRoundState};
use crate::bft::{BftError, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::{AgentReputationTracker, ReputationSnapshotError, ReputationStateSnapshot};
use arkhe_ann_spec::{
    compute_bundle_header_digest, RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy,
};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, DistributedHybridSignature, GatewayTrustPolicy, RsiAdmissionCertificate,
};
use arkhe_rsi_verifier::{
    CanonicalRsiVerifier, RsiEvidenceVerifier, RsiVerificationPolicy as VerifierPolicy,
    RsiVerifierError,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub use crate::proposal::ProposalScope;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v3";
pub const HUMAN_QUORUM_REGISTRY_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_REGISTRY:v1";
pub const HUMAN_QUORUM_ATTESTATION_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v3";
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
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia new_weights_cid divergente: esperado '{expected}', obtido '{actual}'"
    )]
    NewWeightsCidMismatch {
        signer_id: String,
        expected: String,
        actual: String,
    },
    #[error("Atestado humano do signatário '{signer_id}' referencia descrição divergente")]
    DescriptionMismatch { signer_id: String },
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
    #[error("Replay detectado: a proposta {proposal_id} já foi consumida na cadeia '{chain_id}'")]
    ProposalAlreadyConsumed {
        chain_id: String,
        proposal_id: Digest32,
    },
    #[error("Replay detectado: o envelope {envelope_hash} já foi consumido")]
    EnvelopeAlreadyConsumed { envelope_hash: Digest32 },
    #[error("Erro no repositório de proteção contra replay: {0}")]
    ReplayStoreError(String),
    #[error("A política RSI exige pelo menos uma chave pública confiável de telemetria")]
    EmptyTrustedTelemetryPubkeys,
    #[error(
        "Resumo eval_verdict_hash da proposta diverge do acumulador RSI verificado: esperado {expected}, obtido {actual}"
    )]
    RsiEvidenceHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
}

/// Contexto obrigatório de verificação do gateway, BFT, reputação, validadores bloqueados e
/// evidência RSI exigido na selagem e na autorização de `SignedGovernanceEnvelope`.
pub struct GovernanceVerificationContext<'a> {
    pub gateway_policy: &'a GatewayTrustPolicy,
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
    new_weights_cid: &'a str,
    description: &'a str,
    scope: ProposalScope,
    approved: bool,
    signed_at: u64,
}

/// Atestado humano Ed25519 criptograficamente assinado e vinculado a cadeia, época,
/// escopo, proposta, CID de pesos, descrição e resumo canônico de evidência de avaliação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanQuorumAttestation {
    pub chain_id: String,
    pub epoch: u64,
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub new_weights_cid: String,
    pub description: String,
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
            new_weights_cid: &self.new_weights_cid,
            description: &self.description,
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
            new_weights_cid: proposal.new_weights_cid.clone(),
            description: proposal.description.clone(),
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
    admission_certificates: &'a [RsiAdmissionCertificate],
    quorum_certificate: &'a QuorumCertificate,
    human_attestations: &'a [HumanQuorumAttestation],
}

/// Artefato unificado v2 e verificável offline que vincula proposta com escopo certificado pelo
/// gateway (`RsiAdmissionCertificate`), `QuorumCertificate` BFT, raízes de reputação e validadores
/// bloqueados, resumo de evidência RSI, atestados humanos e assinatura híbrida opcional.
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
    pub admission_certificates: Vec<RsiAdmissionCertificate>,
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

    #[allow(clippy::too_many_arguments)]
    fn build_unverified(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        rsi_evidence_digest: Digest32,
        proposal: SelfImprovementProposal,
        admission_certificates: Vec<RsiAdmissionCertificate>,
        quorum_certificate: QuorumCertificate,
        human_attestations: Vec<HumanQuorumAttestation>,
    ) -> Result<Self, GovernanceGateError> {
        Self::seal_preverified(
            validator_set,
            human_registry,
            reputation_snapshot,
            rsi_evidence_digest,
            proposal,
            admission_certificates,
            quorum_certificate,
            human_attestations,
        )
    }

    /// Sela um `SignedGovernanceEnvelope` v2 a partir de um `rsi_evidence_digest` já verificado
    /// (usado internamente por `BftConsensusSimulator::issue_approval_receipt` após `admit_proposal`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal_preverified(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        reputation_snapshot: &ReputationStateSnapshot,
        rsi_evidence_digest: Digest32,
        proposal: SelfImprovementProposal,
        mut admission_certificates: Vec<RsiAdmissionCertificate>,
        quorum_certificate: QuorumCertificate,
        mut human_attestations: Vec<HumanQuorumAttestation>,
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

        admission_certificates.sort_by(|a, b| a.gateway_id.cmp(&b.gateway_id));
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
            admission_certificates,
            quorum_certificate,
            human_attestations,
            envelope_hash: Digest32::ZERO,
            receipt_signature: None,
        };
        envelope.envelope_hash = envelope.compute_hash()?;
        Ok(envelope)
    }

    /// Sela um `SignedGovernanceEnvelope` canônico e o valida integralmente (certificados do
    /// gateway, reputação BFT, `jailed_validators`, segurança ativa `3f + 1`, evidência RSI e
    /// quórum humano I-07) antes de retorná-lo.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        proposal: SelfImprovementProposal,
        admission_certificates: Vec<RsiAdmissionCertificate>,
        quorum_certificate: QuorumCertificate,
        human_attestations: Vec<HumanQuorumAttestation>,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        Self::seal_with_freshness_window(
            validator_set,
            human_registry,
            proposal,
            admission_certificates,
            quorum_certificate,
            human_attestations,
            ctx,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Sela um `SignedGovernanceEnvelope` canônico aplicando janelas explícitas de frescor
    /// e desvio futuro para os atestados humanos.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_freshness_window(
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        proposal: SelfImprovementProposal,
        admission_certificates: Vec<RsiAdmissionCertificate>,
        quorum_certificate: QuorumCertificate,
        human_attestations: Vec<HumanQuorumAttestation>,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<Self, GovernanceGateError> {
        let reputation_snapshot =
            ReputationStateSnapshot::from_tracker(ctx.reputation, ctx.jailed_validators)?;
        let rsi_evidence_digest = compute_bundle_header_digest(ctx.evidence_bundle)?;
        let envelope = Self::build_unverified(
            validator_set,
            human_registry,
            &reputation_snapshot,
            rsi_evidence_digest,
            proposal,
            admission_certificates,
            quorum_certificate,
            human_attestations,
        )?;
        GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_stateless_internal(
            &envelope,
            validator_set,
            human_registry,
            ctx,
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
    gateway_policy: GatewayTrustPolicy,
    max_attestation_age_secs: u64,
    max_future_skew_secs: u64,
    replay_store: S,
}

#[cfg(test)]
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
    #[cfg(test)]
    pub fn with_replay_store(
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
        replay_store: S,
    ) -> Result<Self, GovernanceGateError> {
        Self::new_for_pipeline(human_signers, human_quorum_threshold, replay_store)
    }

    /// Construtor interno utilizado exclusivamente por [`crate::L4GovernancePipeline`].
    pub(crate) fn new_for_pipeline(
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
            gateway_policy: GatewayTrustPolicy::default(),
            max_attestation_age_secs: DEFAULT_ATTESTATION_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
            replay_store,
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

    pub fn replay_store(&self) -> &S {
        &self.replay_store
    }

    /// Verificação somente leitura (sem estado de replay) de um `SignedGovernanceEnvelope`
    /// para auditores offline, aplicando reputação BFT, `jailed_validators`, segurança ativa
    /// `3f + 1`, evidência RSI e quórum humano I-07.
    #[cfg(test)]
    pub fn verify_envelope_stateless(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_stateless_internal(
            envelope,
            validator_set,
            human_registry,
            ctx,
            now,
            max_attestation_age_secs,
            DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
        )
    }

    /// Pipeline único e compartilhado de verificação sem estado com controle explícito de
    /// idade máxima e tolerância de desvio futuro para atestados humanos.
    #[cfg(test)]
    pub fn verify_envelope_stateless_with_window(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        Self::verify_envelope_stateless_internal(
            envelope,
            validator_set,
            human_registry,
            ctx,
            now,
            max_attestation_age_secs,
            max_future_skew_secs,
        )
    }

    /// Verifica um [`SignedRsiEvidenceEnvelope`] completo (v2 ou v3 com certificado neural)
    /// em modo fail-closed usando [`CanonicalRsiVerifier`] e valida o vínculo com `eval_verdict_hash`.
    pub fn verify_signed_rsi_envelope(
        envelope: &crate::SignedRsiEvidenceEnvelope,
        policy: &VerifierPolicy,
        expected_eval_verdict_hash: Digest32,
    ) -> Result<arkhe_ann_spec::WindingAccumulatorState, GovernanceGateError> {
        let verifier = CanonicalRsiVerifier::new(policy.clone());
        let verified_acc = verifier
            .verify_envelope(envelope)
            .map_err(|err| match err {
                RsiVerifierError::CanonicalEvidence(inner) => {
                    GovernanceGateError::InvalidRsiEvidence(inner)
                }
                RsiVerifierError::EmptyTrustedNostrPubkeys => {
                    GovernanceGateError::EmptyTrustedTelemetryPubkeys
                }
                RsiVerifierError::UnsupportedBundleSchemaVersion { expected, actual } => {
                    GovernanceGateError::InvalidRsiEvidence(
                        RsiEvidenceError::UnsupportedSchemaVersion { expected, actual },
                    )
                }
                other => GovernanceGateError::InvalidRsiEvidence(
                    RsiEvidenceError::UnsignedOrUnboundTelemetry(other.to_string()),
                ),
            })?;
        let actual = verified_acc.accumulator_hash();
        if expected_eval_verdict_hash != actual {
            return Err(GovernanceGateError::RsiEvidenceHashMismatch {
                expected: actual,
                actual: expected_eval_verdict_hash,
            });
        }
        Ok(verified_acc)
    }

    pub(crate) fn verify_envelope_stateless_internal(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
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
        let reputation_snapshot =
            ReputationStateSnapshot::from_tracker(ctx.reputation, ctx.jailed_validators)?;
        reputation_snapshot.validate()?;
        if envelope.reputation_state_root != reputation_snapshot.reputation_state_root() {
            return Err(GovernanceGateError::InvalidReputationSnapshot(
                ReputationSnapshotError::ReputationStateRootMismatch {
                    expected: reputation_snapshot.reputation_state_root(),
                    actual: envelope.reputation_state_root,
                },
            ));
        }
        if envelope.jailed_set_root != reputation_snapshot.jailed_set_root() {
            return Err(GovernanceGateError::InvalidReputationSnapshot(
                ReputationSnapshotError::JailedSetRootMismatch {
                    expected: reputation_snapshot.jailed_set_root(),
                    actual: envelope.jailed_set_root,
                },
            ));
        }
        let expected_rsi_digest = compute_bundle_header_digest(ctx.evidence_bundle)?;
        if envelope.rsi_evidence_digest != expected_rsi_digest {
            return Err(GovernanceGateError::RsiEvidenceDigestMismatch {
                expected: expected_rsi_digest,
                actual: envelope.rsi_evidence_digest,
            });
        }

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

        if !envelope.proposal.verify_id() {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: envelope.proposal.compute_id(),
                actual: envelope.proposal.proposal_id,
            });
        }

        if envelope.proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        Self::verify_gateway_certificates(
            ctx.gateway_policy,
            &envelope.proposal,
            &envelope.admission_certificates,
        )?;

        if ctx.rsi_policy.trusted_pubkeys.is_empty() {
            return Err(GovernanceGateError::EmptyTrustedTelemetryPubkeys);
        }
        let verifier = CanonicalRsiVerifier::new(VerifierPolicy::from_ann_spec_policy(
            ctx.rsi_policy,
            Vec::new(),
        ));
        let verified_acc =
            verifier
                .verify_bundle(ctx.evidence_bundle)
                .map_err(|err| match err {
                    RsiVerifierError::CanonicalEvidence(inner) => {
                        GovernanceGateError::InvalidRsiEvidence(inner)
                    }
                    RsiVerifierError::EmptyTrustedNostrPubkeys => {
                        GovernanceGateError::EmptyTrustedTelemetryPubkeys
                    }
                    RsiVerifierError::UnsupportedBundleSchemaVersion { expected, actual } => {
                        GovernanceGateError::InvalidRsiEvidence(
                            RsiEvidenceError::UnsupportedSchemaVersion { expected, actual },
                        )
                    }
                    other => GovernanceGateError::InvalidRsiEvidence(
                        RsiEvidenceError::UnsignedOrUnboundTelemetry(other.to_string()),
                    ),
                })?;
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

    pub(crate) fn consume_envelope_internal(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let permit = Self::verify_envelope_stateless_internal(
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

    /// Verifica um `SignedGovernanceEnvelope` pelo pipeline compartilhado e registra
    /// atomicamente `(chain_id, proposal_id)` e `envelope_hash` no `ReplayProtectionStore`.
    #[cfg(test)]
    pub fn consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        self.consume_envelope_internal(envelope, validator_set, human_registry, ctx, now)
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
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::new();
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
            if let Some(existing_signer_id) =
                seen_keys.insert(verifying_key.to_bytes(), att.signer_id.clone())
            {
                return Err(GovernanceGateError::DuplicateVerifyingKey {
                    signer_id: att.signer_id.clone(),
                    existing_signer_id,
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
            if att.new_weights_cid != proposal.new_weights_cid {
                return Err(GovernanceGateError::NewWeightsCidMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: proposal.new_weights_cid.clone(),
                    actual: att.new_weights_cid.clone(),
                });
            }
            if att.description != proposal.description {
                return Err(GovernanceGateError::DescriptionMismatch {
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
    #[cfg(test)]
    pub fn evaluate_verdict(
        &self,
        bft_state: &BftRoundState,
        scope: ProposalScope,
    ) -> ProposalVerdict {
        match bft_state {
            BftRoundState::InProgress | BftRoundState::Timeout | BftRoundState::Hold { .. } => {
                ProposalVerdict::Pending
            }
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
    #[cfg(test)]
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
        if !proposal.verify_id() {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: proposal.compute_id(),
                actual: proposal.proposal_id,
            });
        }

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

        if att.new_weights_cid != proposal.new_weights_cid {
            return Err(GovernanceGateError::NewWeightsCidMismatch {
                signer_id: att.signer_id.clone(),
                expected: proposal.new_weights_cid.clone(),
                actual: att.new_weights_cid.clone(),
            });
        }

        if att.description != proposal.description {
            return Err(GovernanceGateError::DescriptionMismatch {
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize_execution_with_envelope_internal(
        &mut self,
        proposal: &SelfImprovementProposal,
        admission_certificates: &[RsiAdmissionCertificate],
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<(SignedGovernanceEnvelope, GovernanceExecutionPermit), GovernanceGateError> {
        let human_registry = HumanQuorumRegistry::new(
            validator_set.chain_id(),
            validator_set.epoch(),
            self.human_signers.iter().map(|(id, vk)| (id.clone(), *vk)),
            self.human_quorum_threshold,
        )?;
        let reputation_snapshot =
            ReputationStateSnapshot::from_tracker(ctx.reputation, ctx.jailed_validators)?;
        let rsi_evidence_digest = compute_bundle_header_digest(ctx.evidence_bundle)?;
        let envelope = SignedGovernanceEnvelope::build_unverified(
            validator_set,
            &human_registry,
            &reputation_snapshot,
            rsi_evidence_digest,
            proposal.clone(),
            admission_certificates.to_vec(),
            quorum_cert.clone(),
            attestations.to_vec(),
        )?;
        let permit = self.consume_envelope_internal(
            &envelope,
            validator_set,
            &human_registry,
            ctx,
            now_unix,
        )?;
        Ok((envelope, permit))
    }

    /// Sela um `SignedGovernanceEnvelope` canônico, executa o pipeline compartilhado de
    /// verificação (integridade do `proposal_id`, certificados de admissão do gateway,
    /// evidência RSI, reputação BFT, `jailed_validators`, segurança ativa `3f + 1` e
    /// quórum humano Ed25519 I-07), registra o consumo contra replay e retorna
    /// `(SignedGovernanceEnvelope, GovernanceExecutionPermit)`.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_execution_with_envelope(
        &mut self,
        proposal: &SelfImprovementProposal,
        admission_certificates: &[RsiAdmissionCertificate],
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<(SignedGovernanceEnvelope, GovernanceExecutionPermit), GovernanceGateError> {
        self.authorize_execution_with_envelope_internal(
            proposal,
            admission_certificates,
            quorum_cert,
            validator_set,
            attestations,
            ctx,
            now_unix,
        )
    }

    /// Autoriza a execução de uma proposta através do pipeline unificado de
    /// `SignedGovernanceEnvelope` e registra o consumo no `ReplayProtectionStore`.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_execution(
        &mut self,
        proposal: &SelfImprovementProposal,
        admission_certificates: &[RsiAdmissionCertificate],
        quorum_cert: &QuorumCertificate,
        validator_set: &ValidatorSet,
        attestations: &[HumanQuorumAttestation],
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        self.authorize_execution_with_envelope_internal(
            proposal,
            admission_certificates,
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
    use crate::bft::BftVote;
    use crate::reputation::{
        AgentReputationTracker, DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
    };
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
            arkhe_core::hash_blake3(b"delta-bundle"),
            arkhe_core::hash_blake3(b"nostr-event"),
            certified_scope,
            arkhe_core::hash_blake3(b"weight-manifest"),
            TEST_NOW - 10,
            "gw-openclaw-test".to_string(),
            pqc,
            ed,
        )
        .unwrap()
    }

    fn make_enrolled_tracker(vset: &ValidatorSet) -> AgentReputationTracker {
        let mut tracker = AgentReputationTracker::new();
        let enroll_epoch = vset.epoch().saturating_sub(1);
        for pubkey in vset.validators().values() {
            tracker
                .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, enroll_epoch)
                .unwrap();
            tracker.get_mut(pubkey).unwrap().record_success();
        }
        tracker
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
        let tracker = make_enrolled_tracker(vset);
        let mut sim = BftConsensusSimulator::with_reputation_tracker(
            vset.clone(),
            tracker,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
        )
        .unwrap();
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
        MlDsa65KeyPair,
        SigningKey,
        GatewayTrustPolicy,
    ) {
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&[0x55u8; 32]);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let rep = make_enrolled_tracker(vset);
        let (gw_pqc, gw_ed, gw_policy) = make_test_gateway();
        (
            bundle,
            policy,
            acc_hash,
            rep,
            HashSet::new(),
            gw_pqc,
            gw_ed,
            gw_policy,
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
        let (bundle, policy, acc_hash, rep, jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let now = 1_770_000_100;

        // 1. Standard scope passes with BFT QuorumCertificate + valid gateway certificate
        let std_prop = SelfImprovementProposal::new_with_scope(
            "agent-std".into(),
            "Ajuste de hiperparâmetro padrão".into(),
            "bafk2-std".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );
        let std_cert = issue_test_cert(&std_prop, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let std_qc = make_quorum_cert(&vset, &val_keys, std_prop.proposal_id, true);
        let std_env = SignedGovernanceEnvelope::seal(
            &vset,
            &hreg,
            std_prop.clone(),
            vec![std_cert],
            std_qc,
            Vec::new(),
            &ctx,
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

        // Missing gateway certificate fails closed
        let mut missing_cert_env = std_env.clone();
        missing_cert_env.admission_certificates.clear();
        missing_cert_env.envelope_hash = missing_cert_env.compute_hash().unwrap();
        assert_eq!(
            GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_stateless(
                &missing_cert_env,
                &vset,
                &hreg,
                &ctx,
                now,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            )
            .unwrap_err(),
            GovernanceGateError::MissingAdmissionCertificate
        );

        // Unconfigured gateway policy fails closed
        let empty_policy = GatewayTrustPolicy::default();
        let unconfigured_ctx = GovernanceVerificationContext {
            gateway_policy: &empty_policy,
            ..ctx
        };
        assert_eq!(
            GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_stateless(
                &std_env,
                &vset,
                &hreg,
                &unconfigured_ctx,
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
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, acc_hash, rep, jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy.clone());
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let proposal = make_proposal_with_verdict(ProposalScope::ProtectedWeights, acc_hash);
        let cert = issue_test_cert(&proposal, ProposalScope::ProtectedWeights, &gw_pqc, &gw_ed);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Tentativa de rebaixamento de escopo sem alterar proposal_id
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        let err = gate
            .authorize_execution(
                &downgraded,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &ctx,
                TEST_NOW,
            )
            .unwrap_err();
        assert!(matches!(err, GovernanceGateError::InvalidProposalId { .. }));

        // Tentativa de rebaixamento de escopo COM proposal_id recalculado, mas certificado
        // atestando ProtectedWeights -> bloqueado pelo GatewayTrustPolicy!
        let downgraded_recomputed = make_proposal_with_verdict(ProposalScope::Standard, acc_hash);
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
                &ctx,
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
            .authorize_execution(&tampered, &[cert], &qc, &vset, &[], &ctx, TEST_NOW)
            .unwrap_err();
        assert!(matches!(err, GovernanceGateError::InvalidProposalId { .. }));
    }

    #[test]
    fn test_rejects_forged_mismatched_and_rejected_quorum_certificate() {
        let (signers, _) = make_human_signers(3);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, acc_hash, rep, jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy.clone());
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let proposal = make_proposal_with_verdict(ProposalScope::Standard, acc_hash);
        let cert = issue_test_cert(&proposal, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let other_proposal = SelfImprovementProposal::new(
            "agent-beta".into(),
            "Outra proposta".into(),
            "bafk2-other".into(),
            acc_hash,
            1_770_000_000,
            ProposalScope::Standard,
        );

        // 1. Tampered RSI evidence fails closed
        let mut tampered_bundle = bundle.clone();
        tampered_bundle.optimizer = "sgd".into();
        let tampered_ctx = GovernanceVerificationContext {
            evidence_bundle: &tampered_bundle,
            ..ctx
        };
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &tampered_ctx,
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidRsiEvidence(_))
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
                &ctx,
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
                &ctx,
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
                std::slice::from_ref(&cert),
                &valid_qc,
                &vset,
                &[],
                &ctx,
                TEST_NOW,
            )
            .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert!(permit.verified_human_signers.is_empty());
        assert_ne!(permit.human_registry_hash, Digest32::ZERO);
        assert_ne!(permit.envelope_hash, Digest32::ZERO);

        // Submeter a mesma proposta Standard pela segunda vez -> erro de replay
        assert_eq!(
            gate.authorize_execution(&proposal, &[cert], &valid_qc, &vset, &[], &ctx, TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed {
                chain_id: TEST_CHAIN_ID.to_string(),
                proposal_id: proposal.proposal_id,
            }
        );
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_blocks_replays() {
        let (signers, keys) = make_human_signers(3);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, acc_hash, rep, jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy.clone())
            .with_freshness_window(300, 30);
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        let proposal = make_proposal_with_verdict(ProposalScope::ConstitutionalAmendment, acc_hash);
        let cert = issue_test_cert(
            &proposal,
            ProposalScope::ConstitutionalAmendment,
            &gw_pqc,
            &gw_ed,
        );
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Scope downgrade without recomputing proposal_id fails closed
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        assert!(matches!(
            gate.authorize_execution(
                &downgraded,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &ctx,
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));

        // 0 human attestations for ConstitutionalAmendment -> blocked
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &ctx,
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
                &ctx,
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
                &ctx,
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
                &ctx,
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
                &ctx,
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
                &ctx,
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
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[att0.clone(), att1.clone()],
                &ctx,
                TEST_NOW,
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_ne!(permit.human_registry_hash, Digest32::ZERO);
        assert_ne!(permit.envelope_hash, Digest32::ZERO);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Replay da mesma proposta protegida -> rejeitado!
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &[cert],
                &qc,
                &vset,
                &[att0, att1],
                &ctx,
                TEST_NOW
            )
            .unwrap_err(),
            GovernanceGateError::ProposalAlreadyConsumed {
                chain_id: TEST_CHAIN_ID.to_string(),
                proposal_id: proposal.proposal_id,
            }
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash() {
        let (signers, _) = make_human_signers(2);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (bundle, policy, _, rep, jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let mut gate = GovernanceExecutionGate::new(signers, 1)
            .unwrap()
            .with_gateway_policy(gw_policy.clone());
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &rep,
            jailed_validators: &jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };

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
            gate.authorize_execution(&zero_prop, &[cert], &qc, &vset, &[], &ctx, TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }

    #[test]
    fn test_seal_and_authorize_enforce_rsi_reputation_and_active_byzantine_safety() {
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (hreg, _) = make_human_registry(TEST_CHAIN_ID, TEST_EPOCH, 3, 2);
        let (signers, _) = make_human_signers(3);
        let (bundle, policy, acc_hash, clean_rep, empty_jailed, gw_pqc, gw_ed, gw_policy) =
            make_test_rsi_context(&vset);
        let mut gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_gateway_policy(gw_policy.clone());
        let proposal = make_proposal_with_verdict(ProposalScope::Standard, acc_hash);
        let cert = issue_test_cert(&proposal, ProposalScope::Standard, &gw_pqc, &gw_ed);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // 1. Evidência RSI não confiável (chave divergente) -> rejeitada em seal e authorize_execution
        let (rogue_bundle, _) = crate::bft::tests::make_signed_test_rsi_bundle(&[0x99u8; 32]);
        let rogue_ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &clean_rep,
            jailed_validators: &empty_jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &rogue_bundle,
            rsi_policy: &policy,
        };
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                proposal.clone(),
                vec![cert.clone()],
                qc.clone(),
                Vec::new(),
                &rogue_ctx,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::InvalidRsiEvidence(_))
        ));
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &rogue_ctx,
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidRsiEvidence(_))
        ));

        // 2. Reputação insuficiente + conjunto ativo abaixo de 3f+1 (4 validadores, f=1 -> mínimo 4)
        let mut degraded_rep = clean_rep;
        let pk0 = vset.pubkey_bytes(&val_keys[0].0).unwrap();
        degraded_rep.get_mut(&pk0).unwrap().record_disputes(5);
        let degraded_ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &degraded_rep,
            jailed_validators: &empty_jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset,
                &hreg,
                proposal.clone(),
                vec![cert.clone()],
                qc.clone(),
                Vec::new(),
                &degraded_ctx,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientActiveValidators { .. }
            ))
        ));
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                std::slice::from_ref(&cert),
                &qc,
                &vset,
                &[],
                &degraded_ctx,
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientActiveValidators { .. }
            ))
        ));

        // 3. Conjunto com 5 validadores (f=1, 3f+1=4): 1 votante com reputação baixa ainda mantém 4 ativos,
        // mas voto desse votante deve falhar por InsufficientReputation em seal e authorize_execution.
        let mut reg5 = Vec::new();
        let mut keys5 = Vec::new();
        for i in 0..5u64 {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 50).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("v5_{i}");
            reg5.push((id.clone(), sk.verifying_key()));
            keys5.push((id, sk));
        }
        let vset5 = ValidatorSet::new(TEST_CHAIN_ID, TEST_EPOCH, reg5, 1).unwrap();
        let tracker5 = make_enrolled_tracker(&vset5);
        let qc5 = {
            let mut sim = BftConsensusSimulator::with_reputation_tracker(
                vset5.clone(),
                tracker5.clone(),
                DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            )
            .unwrap();
            for (vid, sk) in &keys5[0..4] {
                let vote =
                    BftVote::new_signed(&vset5, vid.clone(), proposal.proposal_id, true, 1, sk)
                        .unwrap();
                sim.cast_vote(vote).unwrap();
            }
            sim.quorum_certificate(&proposal.proposal_id, 1)
                .unwrap()
                .clone()
        };
        let mut low_rep5 = tracker5;
        let pk5_0 = vset5.pubkey_bytes(&keys5[0].0).unwrap();
        low_rep5.get_mut(&pk5_0).unwrap().record_disputes(5);
        let low_rep_ctx = GovernanceVerificationContext {
            gateway_policy: &gw_policy,
            reputation: &low_rep5,
            jailed_validators: &empty_jailed,
            min_reputation_bps: DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            evidence_bundle: &bundle,
            rsi_policy: &policy,
        };
        assert!(matches!(
            SignedGovernanceEnvelope::seal(
                &vset5,
                &hreg,
                proposal.clone(),
                vec![cert.clone()],
                qc5.clone(),
                Vec::new(),
                &low_rep_ctx,
                TEST_NOW,
                DEFAULT_MAX_ATTESTATION_AGE_SECS,
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientReputation { .. }
            ))
        ));
        assert!(matches!(
            gate.authorize_execution(
                &proposal,
                &[cert],
                &qc5,
                &vset5,
                &[],
                &low_rep_ctx,
                TEST_NOW
            ),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::InsufficientReputation { .. }
            ))
        ));
    }

    #[test]
    fn test_human_attestation_binds_new_weights_cid_description_and_verify_id() {
        let (vset, _keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let (human_signers, human_keys) = make_human_signers(2);
        let gate = GovernanceExecutionGate::new(human_signers, 2).unwrap();
        let eval_hash = arkhe_core::hash_blake3(b"eval-verdict-cid-binding");

        let proposal = SelfImprovementProposal::new(
            "agent-1".to_string(),
            "Atualização segura de pesos LoRA".to_string(),
            "bafk2-weights-safe-v1".to_string(),
            eval_hash,
            TEST_NOW,
            ProposalScope::ProtectedWeights,
        );

        let att = HumanQuorumAttestation::new_signed(
            TEST_CHAIN_ID,
            TEST_EPOCH,
            human_keys[0].0.clone(),
            &proposal,
            true,
            TEST_NOW,
            &human_keys[0].1,
        )
        .unwrap();
        assert_eq!(att.new_weights_cid, proposal.new_weights_cid);
        assert_eq!(att.description, proposal.description);
        assert!(gate
            .verify_attestation(&proposal, &vset, &att, TEST_NOW)
            .is_ok());

        // Adulterar new_weights_cid no atestado deve alterar o digest e falhar fechado.
        let mut tampered_cid = att.clone();
        tampered_cid.new_weights_cid = "bafk2-weights-malicious-v2".to_string();
        assert_ne!(
            tampered_cid.signing_digest().unwrap(),
            att.signing_digest().unwrap()
        );
        assert!(matches!(
            gate.verify_attestation(&proposal, &vset, &tampered_cid, TEST_NOW),
            Err(GovernanceGateError::NewWeightsCidMismatch { .. })
        ));

        // Adulterar description no atestado deve alterar o digest e falhar fechado.
        let mut tampered_desc = att.clone();
        tampered_desc.description = "Descrição adulterada".to_string();
        assert_ne!(
            tampered_desc.signing_digest().unwrap(),
            att.signing_digest().unwrap()
        );
        assert!(matches!(
            gate.verify_attestation(&proposal, &vset, &tampered_desc, TEST_NOW),
            Err(GovernanceGateError::DescriptionMismatch { .. })
        ));

        // Adulterar a proposta sem recomputar proposal_id deve ser rejeitado por proposal.verify_id().
        let mut tampered_proposal = proposal.clone();
        tampered_proposal.new_weights_cid = "bafk2-weights-tampered".to_string();
        assert!(!tampered_proposal.verify_id());
        assert!(matches!(
            gate.verify_attestation(&tampered_proposal, &vset, &att, TEST_NOW),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));
    }

    #[test]
    fn test_gate_verify_signed_rsi_envelope_accepts_real_python_v3_and_rejects_tampering() {
        const REAL_V3_3_ENVELOPE_JSON: &str =
            include_str!("../tests/fixtures/real_v3_3_signed_envelope.json");

        let envelope: crate::SignedRsiEvidenceEnvelope =
            serde_json::from_str(REAL_V3_3_ENVELOPE_JSON)
                .expect("envelope v3 real deve desserializar");
        let ed_pubkey_bytes: [u8; 32] = *Digest32::from_hex(&envelope.attestation.public_key_hex)
            .unwrap()
            .as_bytes();
        let expected_hash = Digest32::from_hex(&envelope.bundle.final_accumulator_hash).unwrap();
        let policy = VerifierPolicy::new(
            vec![ed_pubkey_bytes],
            vec![envelope.bundle.nostr_event.pubkey.clone()],
            envelope.bundle.convergence_bounds,
        );

        let acc = GovernanceExecutionGate::<InMemoryReplayStore>::verify_signed_rsi_envelope(
            &envelope,
            &policy,
            expected_hash,
        )
        .expect("gate deve aceitar envelope v3 real completo");
        assert_eq!(acc.accumulator_hash(), expected_hash);

        let mut tampered = envelope;
        tampered
            .neural_abstraction_certificate
            .as_mut()
            .unwrap()
            .bounds_e6
            .meta_drift_e6 += 1;
        assert!(
            GovernanceExecutionGate::<InMemoryReplayStore>::verify_signed_rsi_envelope(
                &tampered,
                &policy,
                expected_hash,
            )
            .is_err()
        );
    }
}
