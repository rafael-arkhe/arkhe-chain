use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub use crate::proposal::ProposalScope;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";

/// Janela padrão máxima de idade (em segundos) para um atestado de quórum humano.
pub const DEFAULT_ATTESTATION_MAX_AGE_SECS: u64 = 3_600;

/// Tolerância padrão máxima de desvio futuro (em segundos) para `signed_at`.
pub const DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS: u64 = 60;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("O portão de governança requer pelo menos um signatário humano registrado")]
    ZeroHumanSigners,
    #[error(
        "Limiar de quórum humano inválido: threshold ({threshold}) deve estar entre 1 e total_signers ({total_signers})"
    )]
    InvalidQuorumThreshold {
        threshold: usize,
        total_signers: usize,
    },
    #[error(
        "Chave pública Ed25519 duplicada para o signatário humano '{signer_id}' (já registrada para '{existing_signer_id}')"
    )]
    DuplicateVerifyingKey {
        signer_id: String,
        existing_signer_id: String,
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
}

#[derive(Serialize)]
struct HumanAttestationSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    scope: ProposalScope,
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    approved: bool,
    signed_at: u64,
}

/// Atestado humano Ed25519 criptograficamente assinado e vinculado a cadeia, época,
/// escopo, proposta e resumo canônico de evidência de avaliação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub chain_id: String,
    pub epoch: u64,
    pub scope: ProposalScope,
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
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
            scope: self.scope,
            signer_id: &self.signer_id,
            proposal_id: &self.proposal_id,
            eval_verdict_hash: &self.eval_verdict_hash,
            approved: self.approved,
            signed_at: self.signed_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(HUMAN_QUORUM_DOMAIN, &encoded))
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
        let mut att = Self {
            chain_id: chain_id.into(),
            epoch,
            scope: proposal.scope,
            signer_id,
            proposal_id: proposal.proposal_id,
            eval_verdict_hash: proposal.eval_verdict_hash,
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

/// Recibo de autorização verificado emitido apenas quando todas as invariantes BFT
/// e de quórum humano (I-07) são satisfeitas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub verified_human_signers: Vec<String>,
}

/// Portão de execução de governança L4 fail-closed que exige `QuorumCertificate` BFT
/// verificado e canonificação por quórum humano Ed25519 para propostas protegidas (Invariante I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    human_signers: BTreeMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    max_future_skew_secs: u64,
}

impl GovernanceExecutionGate {
    /// Constrói um `GovernanceExecutionGate` fail-closed.
    ///
    /// Rejeita registros vazios, limiares fora da faixa e chaves públicas Ed25519 duplicadas
    /// entre `signer_id` distintos.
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
            max_attestation_age_secs: DEFAULT_ATTESTATION_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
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

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    pub fn human_signer_count(&self) -> usize {
        self.human_signers.len()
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
    /// 3. Validade criptográfica do `QuorumCertificate` contra `validator_set` e correspondência de `proposal_id`.
    /// 4. Quórum humano Ed25519 fresco e vinculado a cadeia/época/escopo para propostas protegidas (I-07).
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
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
                    verified_human_signers: Vec::new(),
                })
            }
            ProposalVerdict::RequiresHumanQuorum => {
                let verified_human_signers =
                    self.verify_human_quorum(proposal, validator_set, attestations, now_unix)?;
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope: proposal.scope,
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

        if verified_signers.len() < self.human_quorum_threshold {
            return Err(GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: verified_signers.len(),
                required: self.human_quorum_threshold,
            });
        }

        verified_signers.sort();
        Ok(verified_signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bft::BftVote;

    const TEST_CHAIN_ID: &str = "arkhe-openclaw-test";
    const TEST_EPOCH: u64 = 7;
    const TEST_NOW: u64 = 1_770_000_100;

    fn make_human_signers(
        count: usize,
    ) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
        let mut registry = HashMap::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let signer_id = format!("human_{}", i);
            registry.insert(signer_id.clone(), signing_key.verifying_key());
            keys.push((signer_id, signing_key));
        }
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
        assert_eq!(
            GovernanceExecutionGate::new(HashMap::new(), 1).unwrap_err(),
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
        assert_eq!(
            GovernanceExecutionGate::new(signers, 4).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 4,
                total_signers: 3,
            }
        );

        // Duplicação de chave pública Ed25519 sob signer_id distintos deve ser rejeitada
        let dup_vk = keys[0].1.verifying_key();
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
    fn test_evaluate_verdict_maps_bft_state_and_scope() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();

        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::InProgress, ProposalScope::Standard),
            ProposalVerdict::Pending
        );
        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::Timeout, ProposalScope::ProtectedWeights),
            ProposalVerdict::Pending
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedReject,
                ProposalScope::ConstitutionalAmendment
            ),
            ProposalVerdict::Rejected
        );
        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::FinalizedCommit, ProposalScope::Standard),
            ProposalVerdict::ApprovedByBft
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedCommit,
                ProposalScope::ProtectedWeights
            ),
            ProposalVerdict::RequiresHumanQuorum
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedCommit,
                ProposalScope::ConstitutionalAmendment
            ),
            ProposalVerdict::RequiresHumanQuorum
        );
    }

    #[test]
    fn test_rejects_tampered_proposal_id_and_scope_downgrade() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::ProtectedWeights);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // Tentativa de rebaixamento de escopo sem alterar proposal_id
        let mut downgraded = proposal.clone();
        downgraded.scope = ProposalScope::Standard;
        let err = gate
            .authorize_execution(&downgraded, &qc, &vset, &[], TEST_NOW)
            .unwrap_err();
        assert_eq!(
            err,
            GovernanceGateError::InvalidProposalId {
                expected: downgraded.compute_id(),
                actual: proposal.proposal_id,
            }
        );

        // Adulteração de descrição com proposal_id original
        let mut tampered = proposal.clone();
        tampered.description = "Descrição adulterada".into();
        let err = gate
            .authorize_execution(&tampered, &qc, &vset, &[], TEST_NOW)
            .unwrap_err();
        assert!(matches!(err, GovernanceGateError::InvalidProposalId { .. }));
    }

    #[test]
    fn test_rejects_forged_mismatched_and_rejected_quorum_certificate() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::Standard);
        let other_proposal = SelfImprovementProposal::new(
            "agent-beta".into(),
            "Outra proposta".into(),
            "bafk2-other".into(),
            arkhe_core::hash_blake3(b"other_verdict"),
            1_770_000_000,
            ProposalScope::Standard,
        );

        // Certificado forjado (hash corrompido)
        let mut forged_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        forged_qc.certificate_hash = Digest32::ZERO;
        assert!(matches!(
            gate.authorize_execution(&proposal, &forged_qc, &vset, &[], TEST_NOW),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::CertificateHashMismatch { .. }
            ))
        ));

        // Certificado válido, porém de outra proposta
        let other_qc = make_quorum_cert(&vset, &val_keys, other_proposal.proposal_id, true);
        assert_eq!(
            gate.authorize_execution(&proposal, &other_qc, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::QuorumCertificateProposalMismatch {
                expected: proposal.proposal_id,
                actual: other_proposal.proposal_id,
            }
        );

        // Certificado BFT de rejeição
        let reject_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, false);
        assert_eq!(
            gate.authorize_execution(&proposal, &reject_qc, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );

        // Proposta Standard com QC válido -> autorizada sem atestados humanos
        let valid_qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);
        let permit = gate
            .authorize_execution(&proposal, &valid_qc, &vset, &[], TEST_NOW)
            .unwrap();
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert!(permit.verified_human_signers.is_empty());
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_blocks_replays() {
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2)
            .unwrap()
            .with_freshness_window(300, 30);
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);
        let qc = make_quorum_cert(&vset, &val_keys, proposal.proposal_id, true);

        // 0 assinaturas -> bloqueado
        assert_eq!(
            gate.authorize_execution(&proposal, &qc, &vset, &[], TEST_NOW)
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
            gate.authorize_execution(&proposal, &qc, &vset, std::slice::from_ref(&att0), TEST_NOW)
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
            gate.authorize_execution(&proposal, &qc, &vset, &[att0.clone(), future_att], TEST_NOW)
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
            gate.authorize_execution(&proposal, &qc, &vset, &[att0.clone(), forged], TEST_NOW)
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
            .authorize_execution(&proposal, &qc, &vset, &[att0, att1], TEST_NOW)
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
        let gate = GovernanceExecutionGate::new(signers, 1).unwrap();
        let (vset, val_keys) = make_validator_swarm(TEST_CHAIN_ID, TEST_EPOCH);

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
            gate.authorize_execution(&zero_prop, &qc, &vset, &[], TEST_NOW)
                .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }
}
