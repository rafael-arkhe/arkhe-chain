//! Pipeline unificado de governança L4 (`L4GovernancePipeline`).
//!
//! Encapsula admissão de evidências RSI (via `arkhe-ann-spec`), votação BFT com
//! reputação caucionada e certificados de quórum canônicos (via `arkhe-consensus-core`),
//! rotação de época com preservação de reputação e canonificação por quórum humano (I-07).

use crate::bft::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftOperationalEnvelope, BftRoundState,
    BftVote, EquivocationProof, QuorumCertificate, ValidatorSet,
};
use crate::gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError,
    GovernanceVerificationContext, HumanQuorumAttestation, HumanQuorumRegistry,
    InMemoryReplayStore, ReplayProtectionStore, SignedGovernanceEnvelope,
};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::{
    AgentReputation, AgentReputationTracker, PeerTelemetrySample, ReputationError,
    ReputationProofKind, ValidatorPubkey, VerifiedReputationProof,
};
use arkhe_ann_spec::{
    ConvergenceBounds, RsiEvidenceBundle, RsiVerificationPolicy, WindingAccumulatorState,
};
use arkhe_core::Digest32;
use arkhe_crypto::{GatewayTrustPolicy, MlDsa65KeyPair, RsiAdmissionCertificate};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Capacidade padrão de amostras no ring buffer observacional `peer_telemetry`.
pub const DEFAULT_MAX_PEER_TELEMETRY_SAMPLES: usize = 4_096;
/// Limite máximo permitido para a capacidade do ring buffer de telemetria
/// observacional de peers em [`L4GovernancePipeline`].
pub const MAX_PEER_TELEMETRY_SAMPLES: usize = 65_536;
/// Teto absoluto permitido para `max_peer_telemetry_samples` (alias canônico de [`MAX_PEER_TELEMETRY_SAMPLES`]).
pub const MAX_ALLOWED_PEER_TELEMETRY_SAMPLES: usize = MAX_PEER_TELEMETRY_SAMPLES;

/// Capacidade padrão intra-época de digests de provas de reputação em `applied_reputation_proofs`.
pub const DEFAULT_MAX_APPLIED_REPUTATION_PROOFS_PER_EPOCH: usize = 16_384;
/// Teto absoluto permitido para `max_applied_reputation_proofs_per_epoch`.
pub const MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH: usize = 262_144;

/// Capacidade padrão intra-época de propostas em `admitted_proposals`.
pub const DEFAULT_MAX_ADMITTED_PROPOSALS_PER_EPOCH: usize = 1_024;
/// Teto absoluto permitido para `max_admitted_proposals_per_epoch`.
pub const MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH: usize = 16_384;

/// Contrato explícito e fail-closed de limites de memória do [`L4GovernancePipeline`].
///
/// Rejeita campos desconhecidos na desserialização (`#[serde(deny_unknown_fields)]`) e
/// qualquer limite nulo (`0`) ou acima dos tetos absolutos configurados pelo protocolo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineMemoryLimits {
    /// Capacidade máxima do ring buffer FIFO `peer_telemetry` (`O(K_tel)`).
    pub max_peer_telemetry_samples: usize,
    /// Capacidade máxima intra-época de digests em `applied_reputation_proofs` (`O(K_proof)`).
    /// Nunca evicta digests na mesma época para preservar proteção anti-replay; limpa em `advance_epoch()`.
    pub max_applied_reputation_proofs_per_epoch: usize,
    /// Capacidade máxima intra-época de propostas em `admitted_proposals` (`O(K_prop)`).
    pub max_admitted_proposals_per_epoch: usize,
}

impl Default for PipelineMemoryLimits {
    fn default() -> Self {
        Self {
            max_peer_telemetry_samples: DEFAULT_MAX_PEER_TELEMETRY_SAMPLES,
            max_applied_reputation_proofs_per_epoch:
                DEFAULT_MAX_APPLIED_REPUTATION_PROOFS_PER_EPOCH,
            max_admitted_proposals_per_epoch: DEFAULT_MAX_ADMITTED_PROPOSALS_PER_EPOCH,
        }
    }
}

impl PipelineMemoryLimits {
    /// Valida fail-closed os limites de memória, rejeitando qualquer campo `0` ou acima dos tetos absolutos.
    pub fn validate(&self) -> Result<(), L4PipelineError> {
        if self.max_peer_telemetry_samples == 0
            || self.max_peer_telemetry_samples > MAX_ALLOWED_PEER_TELEMETRY_SAMPLES
        {
            return Err(L4PipelineError::InvalidMemoryLimits(format!(
                "max_peer_telemetry_samples={} fora do intervalo permitido [1..={}]",
                self.max_peer_telemetry_samples, MAX_ALLOWED_PEER_TELEMETRY_SAMPLES
            )));
        }
        if self.max_applied_reputation_proofs_per_epoch == 0
            || self.max_applied_reputation_proofs_per_epoch
                > MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH
        {
            return Err(L4PipelineError::InvalidMemoryLimits(format!(
                "max_applied_reputation_proofs_per_epoch={} fora do intervalo permitido [1..={}]",
                self.max_applied_reputation_proofs_per_epoch,
                MAX_ALLOWED_APPLIED_REPUTATION_PROOFS_PER_EPOCH
            )));
        }
        if self.max_admitted_proposals_per_epoch == 0
            || self.max_admitted_proposals_per_epoch > MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH
        {
            return Err(L4PipelineError::InvalidMemoryLimits(format!(
                "max_admitted_proposals_per_epoch={} fora do intervalo permitido [1..={}]",
                self.max_admitted_proposals_per_epoch, MAX_ALLOWED_ADMITTED_PROPOSALS_PER_EPOCH
            )));
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum L4PipelineError {
    #[error("erro de consenso BFT no pipeline L4: {0}")]
    Bft(#[from] BftError),
    #[error("erro do portão de governança no pipeline L4: {0}")]
    Gate(#[from] GovernanceGateError),
    #[error("erro de reputação no pipeline L4: {0}")]
    Reputation(#[from] ReputationError),
    #[error("proposta {0} não foi admitida neste pipeline L4")]
    ProposalNotAdmitted(Digest32),
    #[error("certificado de quórum BFT ausente para a proposta {proposal_id} na rodada {round}")]
    MissingQuorumCertificate { proposal_id: Digest32, round: u64 },
    #[error("limites de memória do pipeline L4 inválidos: {0}")]
    InvalidMemoryLimits(String),
    #[error("capacidade de provas de reputação aplicadas na época excedida (limite: {limit})")]
    ReputationProofCapacityExceeded { limit: usize },
    #[error("capacidade de propostas admitidas na época excedida (limite: {limit})")]
    AdmittedProposalCapacityExceeded { limit: usize },
    #[error("capacidade de telemetria de peers inválida ({capacity}): deve estar em 1..={max}")]
    InvalidTelemetryCapacity { capacity: usize, max: usize },
}

/// Pipeline unificado e stateful de governança L4.
///
/// É o único ponto de entrada público não-teste em `arkhe-openclaw` para emitir
/// [`GovernanceExecutionPermit`], impedindo que chamadores forjem estados BFT
/// intermediários, substituam `ProposalScope` ou contornem verificações RSI,
/// de reputação caucionada ou de quórum humano.
pub struct L4GovernancePipeline<S: ReplayProtectionStore = InMemoryReplayStore> {
    bft: BftConsensusSimulator,
    gate: GovernanceExecutionGate<S>,
    human_registry: HumanQuorumRegistry,
    rsi_policy: RsiVerificationPolicy,
    admitted_proposals: HashMap<Digest32, (SelfImprovementProposal, RsiEvidenceBundle)>,
    applied_reputation_proofs: HashSet<Digest32>,
    peer_telemetry: VecDeque<PeerTelemetrySample>,
    memory_limits: PipelineMemoryLimits,
    dropped_peer_telemetry_samples: u64,
}

impl L4GovernancePipeline<InMemoryReplayStore> {
    /// Constrói um [`L4GovernancePipeline`] com [`InMemoryReplayStore`].
    ///
    /// Rejeita conjuntos de validadores inválidos, raízes RSI vazias, chaves humanas
    /// Ed25519 duplicadas e limiares de quórum humano inválidos.
    pub fn new(
        validator_set: ValidatorSet,
        reputation: AgentReputationTracker,
        rsi_policy: RsiVerificationPolicy,
        min_reputation_bps: u32,
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
    ) -> Result<Self, L4PipelineError> {
        Self::with_replay_store(
            validator_set,
            reputation,
            rsi_policy,
            min_reputation_bps,
            human_signers,
            human_quorum_threshold,
            InMemoryReplayStore::new(),
        )
    }
}

impl<S: ReplayProtectionStore> L4GovernancePipeline<S> {
    /// Constrói um [`L4GovernancePipeline`] com um [`ReplayProtectionStore`] plugável.
    pub fn with_replay_store(
        validator_set: ValidatorSet,
        reputation: AgentReputationTracker,
        rsi_policy: RsiVerificationPolicy,
        min_reputation_bps: u32,
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
        replay_store: S,
    ) -> Result<Self, L4PipelineError> {
        if rsi_policy.trusted_pubkeys.is_empty() {
            return Err(L4PipelineError::Bft(BftError::EmptyTrustedPubkeys));
        }
        let human_registry = HumanQuorumRegistry::new(
            validator_set.chain_id(),
            validator_set.epoch(),
            human_signers.iter().map(|(id, vk)| (id.clone(), *vk)),
            human_quorum_threshold,
        )?;
        let gate = GovernanceExecutionGate::new_for_pipeline(
            human_signers,
            human_quorum_threshold,
            replay_store,
        )?;
        let mut bft =
            BftConsensusSimulator::new_for_pipeline(validator_set, reputation, min_reputation_bps)?;
        bft.configure_rsi_policy(rsi_policy.clone())?;
        Ok(Self {
            bft,
            gate,
            human_registry,
            rsi_policy,
            admitted_proposals: HashMap::new(),
            applied_reputation_proofs: HashSet::new(),
            peer_telemetry: VecDeque::new(),
            memory_limits: PipelineMemoryLimits::default(),
            dropped_peer_telemetry_samples: 0,
        })
    }

    /// Valida e configura [`PipelineMemoryLimits`] no pipeline, falhando fechado com
    /// [`L4PipelineError::InvalidMemoryLimits`] caso algum campo seja `0` ou exceda o teto absoluto.
    ///
    /// Caso já existam entradas registradas na época atual acima do novo limite de
    /// `applied_reputation_proofs` ou `admitted_proposals`, falha fechado sem evictar registros;
    /// para `peer_telemetry`, aplica evicção FIFO mantendo apenas as amostras mais recentes.
    pub fn try_with_memory_limits(
        mut self,
        limits: PipelineMemoryLimits,
    ) -> Result<Self, L4PipelineError> {
        limits.validate()?;
        if self.applied_reputation_proofs.len() > limits.max_applied_reputation_proofs_per_epoch {
            return Err(L4PipelineError::ReputationProofCapacityExceeded {
                limit: limits.max_applied_reputation_proofs_per_epoch,
            });
        }
        if self.admitted_proposals.len() > limits.max_admitted_proposals_per_epoch {
            return Err(L4PipelineError::AdmittedProposalCapacityExceeded {
                limit: limits.max_admitted_proposals_per_epoch,
            });
        }
        while self.peer_telemetry.len() > limits.max_peer_telemetry_samples {
            self.peer_telemetry.pop_front();
            self.dropped_peer_telemetry_samples =
                self.dropped_peer_telemetry_samples.saturating_add(1);
        }
        self.memory_limits = limits;
        Ok(self)
    }

    /// Retorna o contrato ativo de [`PipelineMemoryLimits`] do pipeline.
    pub fn memory_limits(&self) -> PipelineMemoryLimits {
        self.memory_limits
    }

    /// Retorna a quantidade de propostas admitidas na época atual.
    pub fn admitted_proposals_len(&self) -> usize {
        self.admitted_proposals.len()
    }

    /// Configura a política de confiança do L4 Governance Gateway para certificados de admissão.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gate = self.gate.with_gateway_policy(gateway_policy);
        self
    }

    /// Configura a janela de frescor (`max_attestation_age_secs`, `max_future_skew_secs`)
    /// para atestados de quórum humano.
    pub fn with_freshness_window(
        mut self,
        max_attestation_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Self {
        self.gate = self
            .gate
            .with_freshness_window(max_attestation_age_secs, max_future_skew_secs);
        self
    }

    /// Valida e configura a capacidade máxima do ring buffer de telemetria observacional
    /// de peers, falhando fechado com [`L4PipelineError::InvalidTelemetryCapacity`] caso
    /// `max_samples == 0` ou `max_samples > MAX_PEER_TELEMETRY_SAMPLES`.
    pub fn try_with_max_peer_telemetry_samples(
        mut self,
        max_samples: usize,
    ) -> Result<Self, L4PipelineError> {
        if max_samples == 0 || max_samples > MAX_PEER_TELEMETRY_SAMPLES {
            return Err(L4PipelineError::InvalidTelemetryCapacity {
                capacity: max_samples,
                max: MAX_PEER_TELEMETRY_SAMPLES,
            });
        }
        self.memory_limits.max_peer_telemetry_samples = max_samples;
        while self.peer_telemetry.len() > max_samples {
            self.peer_telemetry.pop_front();
            self.dropped_peer_telemetry_samples =
                self.dropped_peer_telemetry_samples.saturating_add(1);
        }
        Ok(self)
    }

    /// Retorna a capacidade máxima configurada para o buffer de telemetria observacional.
    pub fn max_peer_telemetry_samples(&self) -> usize {
        self.memory_limits.max_peer_telemetry_samples
    }

    /// Retorna o contador monotônico de amostras de telemetria descartadas por evicção FIFO.
    pub fn dropped_peer_telemetry_samples(&self) -> u64 {
        self.dropped_peer_telemetry_samples
    }

    /// Retorna a quantidade de digests de [`VerifiedReputationProof`] retidos para
    /// proteção anti-replay na época corrente.
    pub fn applied_reputation_proofs_len(&self) -> usize {
        self.applied_reputation_proofs.len()
    }

    /// Valida e configura o [`BftOperationalEnvelope`] utilizado pelo consenso BFT no pipeline,
    /// falhando fechado com [`BftError::InvalidOperationalEnvelope`] caso alguma invariante
    /// do envelope seja violada.
    pub fn try_with_operational_envelope(
        mut self,
        envelope: BftOperationalEnvelope,
    ) -> Result<Self, L4PipelineError> {
        self.bft.try_set_operational_envelope(envelope)?;
        Ok(self)
    }

    pub fn operational_envelope(&self) -> &BftOperationalEnvelope {
        self.bft.operational_envelope()
    }

    /// Valida e substitui o [`BftOperationalEnvelope`] utilizado pelo consenso BFT no pipeline.
    pub fn try_set_operational_envelope(
        &mut self,
        envelope: BftOperationalEnvelope,
    ) -> Result<(), L4PipelineError> {
        Ok(self.bft.try_set_operational_envelope(envelope)?)
    }

    pub fn record_round_latency(
        &mut self,
        proposal_id: Digest32,
        round: u64,
        observed_latency_ms: u64,
    ) {
        self.bft
            .record_round_latency(proposal_id, round, observed_latency_ms);
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        self.bft.validator_set()
    }

    pub fn human_registry(&self) -> &HumanQuorumRegistry {
        &self.human_registry
    }

    pub fn reputation_tracker(&self) -> &AgentReputationTracker {
        self.bft.reputation_tracker()
    }

    /// Registra telemetria observacional de peer (não assinada) apenas para
    /// observabilidade operacional em um ring buffer FIFO `O(1)` limitado por
    /// [`PipelineMemoryLimits::max_peer_telemetry_samples`].
    ///
    /// Este caminho é estritamente isolado de [`AgentReputationTracker`] e **jamais**
    /// altera `reputation_bps` ou a elegibilidade anti-Sybil de validadores.
    pub fn observe_peer_telemetry(&mut self, sample: PeerTelemetrySample) {
        while self.peer_telemetry.len() >= self.memory_limits.max_peer_telemetry_samples {
            self.peer_telemetry.pop_front();
            self.dropped_peer_telemetry_samples =
                self.dropped_peer_telemetry_samples.saturating_add(1);
        }
        self.peer_telemetry.push_back(sample);
    }

    /// Retorna as amostras observacionais de telemetria retidas no ring buffer do pipeline.
    pub fn peer_telemetry(&self) -> &VecDeque<PeerTelemetrySample> {
        &self.peer_telemetry
    }

    /// Aplica uma [`VerifiedReputationProof`] criptograficamente verificada para mutar
    /// o estado anti-Sybil em [`AgentReputationTracker`].
    ///
    /// Valida vínculo de `chain_id` e `epoch`, bloqueia replay por `proof_digest`,
    /// exige atestador autorizado (signatário humano registrado ou validador ativo,
    /// não encarcerado e elegível na época atual) para declarações assinadas Ed25519
    /// e aplica [`EquivocationProof`] completo para cortes por equivocação.
    pub fn apply_verified_reputation_proof(
        &mut self,
        proof: &VerifiedReputationProof,
    ) -> Result<&AgentReputation, L4PipelineError> {
        proof.verify()?;

        let expected_chain = self.bft.validator_set().chain_id();
        if proof.chain_id() != expected_chain {
            return Err(L4PipelineError::Reputation(
                ReputationError::ProofChainMismatch {
                    expected: expected_chain.to_string(),
                    actual: proof.chain_id().to_string(),
                },
            ));
        }

        let current_epoch = self.bft.validator_set().epoch();
        if proof.epoch() != current_epoch {
            return Err(L4PipelineError::Reputation(
                ReputationError::ProofEpochMismatch {
                    expected: current_epoch,
                    actual: proof.epoch(),
                },
            ));
        }

        let proof_digest = proof.proof_digest();
        if self.applied_reputation_proofs.contains(&proof_digest) {
            return Err(L4PipelineError::Reputation(
                ReputationError::ReplayedReputationProof(proof_digest),
            ));
        }

        if self.applied_reputation_proofs.len()
            >= self.memory_limits.max_applied_reputation_proofs_per_epoch
        {
            return Err(L4PipelineError::ReputationProofCapacityExceeded {
                limit: self.memory_limits.max_applied_reputation_proofs_per_epoch,
            });
        }

        match proof.kind() {
            ReputationProofKind::InferenceSuccess { .. }
            | ReputationProofKind::InferenceDispute { .. } => {
                let attestor = proof.attestor_pubkey().ok_or(L4PipelineError::Reputation(
                    ReputationError::UnauthorizedAttestor,
                ))?;
                if !self.is_authorized_reputation_attestor(attestor, current_epoch) {
                    return Err(L4PipelineError::Reputation(
                        ReputationError::UnauthorizedAttestor,
                    ));
                }
                self.bft
                    .reputation_tracker_mut()
                    .apply_verified_proof(proof)?;
            }
            ReputationProofKind::EquivocationSlash => {
                let eq_proof = proof
                    .equivocation_proof()
                    .ok_or_else(|| {
                        L4PipelineError::Reputation(ReputationError::EquivocationProofRejected(
                            "prova de equivocação ausente".into(),
                        ))
                    })?
                    .clone();
                if self
                    .bft
                    .reputation_tracker()
                    .get(proof.validator_pubkey())
                    .is_none()
                {
                    return Err(L4PipelineError::Reputation(
                        ReputationError::ValidatorNotEnrolled,
                    ));
                }
                self.bft.apply_equivocation_proof(eq_proof)?;
            }
        }

        self.applied_reputation_proofs.insert(proof_digest);
        self.bft
            .reputation_tracker()
            .get(proof.validator_pubkey())
            .ok_or(L4PipelineError::Reputation(
                ReputationError::ValidatorNotEnrolled,
            ))
    }

    fn is_authorized_reputation_attestor(
        &self,
        attestor_pubkey: &ValidatorPubkey,
        current_epoch: u64,
    ) -> bool {
        let is_human_signer = self
            .human_registry
            .signers()
            .values()
            .any(|pk| pk == attestor_pubkey);
        if is_human_signer {
            return true;
        }
        self.bft
            .validator_set()
            .validators()
            .iter()
            .any(|(voter_id, pk)| {
                pk == attestor_pubkey
                    && !self.bft.is_jailed(voter_id)
                    && self.bft.reputation_tracker().is_eligible_at_epoch(
                        pk,
                        current_epoch,
                        self.bft.min_reputation_bps(),
                    )
            })
    }

    pub fn min_reputation_bps(&self) -> u32 {
        self.bft.min_reputation_bps()
    }

    pub fn rsi_policy(&self) -> &RsiVerificationPolicy {
        &self.rsi_policy
    }

    pub fn convergence_bounds(&self) -> ConvergenceBounds {
        self.rsi_policy.policy_ceiling
    }

    pub fn gateway_policy(&self) -> &GatewayTrustPolicy {
        self.gate.gateway_policy()
    }

    pub fn replay_store(&self) -> &S {
        self.gate.replay_store()
    }

    pub fn jailed_validators(&self) -> &HashSet<String> {
        self.bft.jailed_validators()
    }

    pub fn is_jailed(&self, voter_id: &str) -> bool {
        self.bft.is_jailed(voter_id)
    }

    pub fn equivocation_proof(&self, voter_id: &str) -> Option<&EquivocationProof> {
        self.bft.equivocation_proof(voter_id)
    }

    pub fn quorum_certificate(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Option<&QuorumCertificate> {
        self.bft.quorum_certificate(proposal_id, round)
    }

    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals.contains_key(proposal_id)
    }

    /// Inscreve explicitamente um validador caucionado no rastreador interno de reputação.
    ///
    /// Retorna referência somente leitura: qualquer mutação posterior de reputação exige
    /// [`Self::apply_verified_reputation_proof`].
    pub fn enroll_validator(
        &mut self,
        validator_pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
    ) -> Result<&AgentReputation, L4PipelineError> {
        let record = self.bft.reputation_tracker_mut().enroll_validator(
            validator_pubkey,
            bonded_stake,
            enrolled_epoch,
        )?;
        Ok(&*record)
    }

    /// Verifica e admite uma proposta respaldada por [`RsiEvidenceBundle`] via `arkhe-ann-spec`.
    pub fn admit_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        evidence_bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, L4PipelineError> {
        if !self.admitted_proposals.contains_key(&proposal.proposal_id)
            && self.admitted_proposals.len() >= self.memory_limits.max_admitted_proposals_per_epoch
        {
            return Err(L4PipelineError::AdmittedProposalCapacityExceeded {
                limit: self.memory_limits.max_admitted_proposals_per_epoch,
            });
        }
        let acc = self.bft.admit_proposal(proposal, evidence_bundle)?;
        self.admitted_proposals.insert(
            proposal.proposal_id,
            (proposal.clone(), evidence_bundle.clone()),
        );
        Ok(acc)
    }

    /// Registra um voto BFT assinado, aplicando admissão RSI, elegibilidade de reputação
    /// (`AgentReputationTracker::is_eligible_at_epoch`), detecção de equivocação e selagem
    /// de [`QuorumCertificate`] verificável por `arkhe-consensus-core`.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), L4PipelineError> {
        Ok(self.bft.cast_vote(vote)?)
    }

    /// Aplica prova externa de equivocação, encarcerando e penalizando o validador infrator.
    pub fn apply_equivocation_proof(
        &mut self,
        proof: EquivocationProof,
    ) -> Result<(), L4PipelineError> {
        Ok(self.bft.apply_equivocation_proof(proof)?)
    }

    /// Avalia o estado da rodada BFT para `(proposal_id, round)`.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        self.bft.evaluate_proposal(proposal_id, round)
    }

    /// Avalia o estado da rodada BFT sob um [`BftOperationalEnvelope`] explícito
    /// e a latência observada `observed_latency_ms`.
    pub fn evaluate_proposal_in_envelope(
        &self,
        proposal_id: &Digest32,
        round: u64,
        envelope: &BftOperationalEnvelope,
        observed_latency_ms: u64,
    ) -> BftRoundState {
        self.bft
            .evaluate_proposal_in_envelope(proposal_id, round, envelope, observed_latency_ms)
    }

    /// Avalia o veredito de governança usando exclusivamente o estado BFT e o escopo
    /// vinculados internamente à proposta admitida.
    pub fn proposal_verdict(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Result<ProposalVerdict, L4PipelineError> {
        let (proposal, _) = self
            .admitted_proposals
            .get(proposal_id)
            .ok_or(L4PipelineError::ProposalNotAdmitted(*proposal_id))?;
        let state = self.bft.evaluate_proposal(proposal_id, round);
        Ok(match state {
            BftRoundState::InProgress | BftRoundState::Timeout | BftRoundState::Hold { .. } => {
                ProposalVerdict::Pending
            }
            BftRoundState::FinalizedReject => ProposalVerdict::Rejected,
            BftRoundState::FinalizedCommit => {
                if proposal.scope.requires_human_quorum() {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::ApprovedByBft
                }
            }
        })
    }

    /// Avança o pipeline para `epoch + 1`, rotacionando `ValidatorSet` (via
    /// `next_epoch_validator_set`) e `HumanQuorumRegistry`, limpando `admitted_proposals` e
    /// `applied_reputation_proofs` da época encerrada sem redefinir o estado de
    /// [`AgentReputationTracker`] (preservando cauções, cortes por equivocação e prazos
    /// probatórios).
    ///
    /// Preserva o piso mais restritivo de `min_active_validators` no
    /// [`BftOperationalEnvelope`] (`prev_min.max(floor)`), entrando deterministamente em
    /// [`BftRoundState::Hold`] (fail-closed) caso o novo `total_nodes` fique abaixo do piso
    /// configurado pelo operador até reconfiguração explícita via
    /// [`Self::try_set_operational_envelope`].
    pub fn advance_epoch(
        &mut self,
        byzantine_nodes: usize,
    ) -> Result<&ValidatorSet, L4PipelineError> {
        let next_registry = self
            .human_registry
            .next_epoch(&HashSet::new(), self.human_registry.threshold())?;
        self.bft.rotate_epoch(byzantine_nodes)?;
        self.human_registry = next_registry;
        self.admitted_proposals.clear();
        self.applied_reputation_proofs.clear();
        Ok(self.bft.validator_set())
    }

    /// Valida um único [`HumanQuorumAttestation`] contra uma proposta já admitida no pipeline.
    pub fn verify_attestation(
        &self,
        proposal_id: &Digest32,
        att: &HumanQuorumAttestation,
        now_unix: u64,
    ) -> Result<(), L4PipelineError> {
        let (proposal, _) = self
            .admitted_proposals
            .get(proposal_id)
            .ok_or(L4PipelineError::ProposalNotAdmitted(*proposal_id))?;
        Ok(self
            .gate
            .verify_attestation(proposal, self.bft.validator_set(), att, now_unix)?)
    }

    /// Autoriza a execução a partir do estado interno verificado do pipeline (proposta admitida,
    /// evidência RSI e `QuorumCertificate` selado internamente), retornando
    /// `(SignedGovernanceEnvelope, GovernanceExecutionPermit)`.
    pub fn authorize_execution_with_envelope(
        &mut self,
        proposal_id: &Digest32,
        round: u64,
        admission_certificates: &[RsiAdmissionCertificate],
        attestations: &[HumanQuorumAttestation],
        now_unix: u64,
    ) -> Result<(SignedGovernanceEnvelope, GovernanceExecutionPermit), L4PipelineError> {
        if let BftRoundState::Hold { reason } = self.evaluate_proposal(proposal_id, round) {
            return Err(L4PipelineError::Bft(BftError::RoundInHold {
                proposal_id: *proposal_id,
                round,
                reason,
            }));
        }
        let (proposal, bundle) = self
            .admitted_proposals
            .get(proposal_id)
            .ok_or(L4PipelineError::ProposalNotAdmitted(*proposal_id))?
            .clone();
        let qc = self
            .bft
            .quorum_certificate(proposal_id, round)
            .ok_or(L4PipelineError::MissingQuorumCertificate {
                proposal_id: *proposal_id,
                round,
            })?
            .clone();
        let gateway_policy = self.gate.gateway_policy().clone();
        let ctx = GovernanceVerificationContext {
            gateway_policy: &gateway_policy,
            reputation: self.bft.reputation_tracker(),
            jailed_validators: self.bft.jailed_validators(),
            min_reputation_bps: self.bft.min_reputation_bps(),
            evidence_bundle: &bundle,
            rsi_policy: &self.rsi_policy,
        };
        Ok(self.gate.authorize_execution_with_envelope_internal(
            &proposal,
            admission_certificates,
            &qc,
            self.bft.validator_set(),
            attestations,
            &ctx,
            now_unix,
        )?)
    }

    /// Autoriza a execução e emite [`GovernanceExecutionPermit`] exclusivamente a partir dos
    /// registros internos verificados do pipeline.
    pub fn authorize_execution(
        &mut self,
        proposal_id: &Digest32,
        round: u64,
        admission_certificates: &[RsiAdmissionCertificate],
        attestations: &[HumanQuorumAttestation],
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, L4PipelineError> {
        self.authorize_execution_with_envelope(
            proposal_id,
            round,
            admission_certificates,
            attestations,
            now_unix,
        )
        .map(|(_, permit)| permit)
    }

    /// Emite um recibo híbrido pós-quântico [`BftApprovalReceipt`] para uma proposta
    /// confirmada no pipeline.
    pub fn issue_approval_receipt(
        &self,
        proposal_id: &Digest32,
        round: u64,
        execution_permit: Option<&GovernanceExecutionPermit>,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<BftApprovalReceipt, L4PipelineError> {
        Ok(self.bft.issue_approval_receipt(
            proposal_id,
            round,
            execution_permit,
            pqc_key,
            ed_key,
        )?)
    }

    /// Consome um [`SignedGovernanceEnvelope`] já selado contra o estado do pipeline e
    /// o registra no [`ReplayProtectionStore`] (falha fechado em replay).
    pub fn consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, L4PipelineError> {
        if let BftRoundState::Hold { reason } = self.evaluate_proposal(
            &envelope.proposal.proposal_id,
            envelope.quorum_certificate.round,
        ) {
            return Err(L4PipelineError::Bft(BftError::RoundInHold {
                proposal_id: envelope.proposal.proposal_id,
                round: envelope.quorum_certificate.round,
                reason,
            }));
        }
        Ok(self.gate.consume_envelope_internal(
            envelope,
            self.bft.validator_set(),
            &self.human_registry,
            ctx,
            now_unix,
        )?)
    }

    /// Verificação offline (somente leitura) de um [`SignedGovernanceEnvelope`] para auditores.
    pub fn verify_envelope_offline(
        envelope: &SignedGovernanceEnvelope,
        validator_set: &ValidatorSet,
        human_registry: &HumanQuorumRegistry,
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
        max_attestation_age_secs: u64,
    ) -> Result<GovernanceExecutionPermit, L4PipelineError> {
        Ok(
            GovernanceExecutionGate::<InMemoryReplayStore>::verify_envelope_stateless_internal(
                envelope,
                validator_set,
                human_registry,
                ctx,
                now_unix,
                max_attestation_age_secs,
                crate::gate::DEFAULT_ATTESTATION_MAX_FUTURE_SKEW_SECS,
            )?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reputation::{
        DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_MIN_VALIDATOR_REPUTATION_BPS, DEFAULT_PROBATION_EPOCHS,
    };

    fn make_validators(
        chain_id: &str,
        epoch: u64,
        count: usize,
        byzantine: usize,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut keys = Vec::with_capacity(count);
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let sk = SigningKey::from_bytes(&[(i as u8) + 1; 32]);
            let id = format!("val_{i}");
            entries.push((id.clone(), sk.verifying_key()));
            keys.push((id, sk));
        }
        let vset = ValidatorSet::new(chain_id, epoch, entries, byzantine).unwrap();
        (vset, keys)
    }

    #[test]
    fn pipeline_rejects_duplicate_human_verifying_keys_at_construction() {
        let (vset, _) = make_validators("arkhe-pipeline-test", 1, 4, 1);
        let tracker = AgentReputationTracker::new();
        let policy =
            RsiVerificationPolicy::new(vec!["00".repeat(32)], ConvergenceBounds::default());

        let dup_sk = SigningKey::from_bytes(&[77u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_a".to_string(), dup_sk.verifying_key());
        humans.insert("human_b".to_string(), dup_sk.verifying_key());

        let err = L4GovernancePipeline::new(
            vset,
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .err()
        .expect("chaves humanas duplicadas devem falhar na construção");
        assert!(matches!(
            err,
            L4PipelineError::Gate(GovernanceGateError::DuplicateVerifyingKey { .. })
        ));
    }

    #[test]
    fn pipeline_advance_epoch_preserves_reputation_slashing_and_probation() {
        let (vset, keys) = make_validators("arkhe-pipeline-epoch", 1, 4, 1);
        let mut tracker = AgentReputationTracker::new();
        // Enrolled at epoch 0 -> eligible at epoch 1
        for (_, sk) in &keys[0..3] {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }
        // Enrolled at epoch 1 with probation=1 -> ineligible at epoch 1, eligible at epoch 2
        let pk3 = keys[3].1.verifying_key().to_bytes();
        tracker
            .enroll_validator(pk3, DEFAULT_MIN_VALIDATOR_BOND, 1)
            .unwrap();
        tracker.get_mut(&pk3).unwrap().record_success();

        let policy =
            RsiVerificationPolicy::new(vec!["11".repeat(32)], ConvergenceBounds::default());
        let human_sk = SigningKey::from_bytes(&[88u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let mut pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap();

        // Slash validator 0 via equivocation proof in epoch 1
        let prop_id = arkhe_core::hash_blake3(b"equivocation-epoch-test");
        let vote_yes =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, true, 1, &keys[0].1).unwrap();
        let vote_no =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop_id, false, 1, &keys[0].1).unwrap();
        let proof = EquivocationProof::new(&vset, vote_yes, vote_no).unwrap();
        pipeline.apply_equivocation_proof(proof).unwrap();

        let pk0 = keys[0].1.verifying_key().to_bytes();
        assert_eq!(
            pipeline
                .reputation_tracker()
                .get(&pk0)
                .unwrap()
                .equivocation_slashes(),
            1
        );
        let slashed_bond = pipeline
            .reputation_tracker()
            .get(&pk0)
            .unwrap()
            .bonded_stake();
        assert_eq!(slashed_bond, DEFAULT_MIN_VALIDATOR_BOND / 2);

        // Advance to epoch 2 (3 remaining validators -> byzantine_nodes = 0)
        let next_vset = pipeline.advance_epoch(0).unwrap().clone();
        assert_eq!(next_vset.epoch(), 2);
        assert_eq!(pipeline.human_registry().epoch(), 2);
        assert!(!next_vset.contains_voter(&keys[0].0));
        assert!(next_vset.contains_voter(&keys[3].0));

        // Slashed validator state is preserved across epoch rotation (no reset!)
        let rep0 = pipeline.reputation_tracker().get(&pk0).unwrap();
        assert_eq!(rep0.equivocation_slashes(), 1);
        assert_eq!(rep0.bonded_stake(), DEFAULT_MIN_VALIDATOR_BOND / 2);
        assert!(!pipeline.reputation_tracker().is_eligible_at_epoch(
            &pk0,
            2,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));

        // Probationary validator 3 matured at epoch 1 + DEFAULT_PROBATION_EPOCHS == 2
        assert!(pipeline.reputation_tracker().is_eligible_at_epoch(
            &pk3,
            1 + DEFAULT_PROBATION_EPOCHS,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));
    }

    #[test]
    fn pipeline_advance_epoch_excludes_low_reputation_and_clears_admitted_proposals() {
        let (vset, keys) = make_validators("arkhe-pipeline-rotate-sync", 1, 5, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }
        // Degrada a reputação de val_0 abaixo de DEFAULT_MIN_VALIDATOR_REPUTATION_BPS (sem equivocação):
        // 1 sucesso e 1 disputa (peso 5) -> 1 / (1 + 5) = 1666 bps < 5000 bps.
        let low_rep_pk = keys[0].1.verifying_key().to_bytes();
        tracker.get_mut(&low_rep_pk).unwrap().record_dispute();
        assert!(
            tracker.get(&low_rep_pk).unwrap().reputation_bps()
                < DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        );

        let trusted_privkey = [0x44u8; 32];
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&trusted_privkey);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let human_sk = SigningKey::from_bytes(&[89u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let mut pipeline = L4GovernancePipeline::new(
            vset,
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap();

        let prop = SelfImprovementProposal::new(
            "agent-epoch-clear".into(),
            "proposal admitted in epoch 1".into(),
            "bafk2-epoch-clear".into(),
            acc_hash,
            1_770_000_200,
            crate::proposal::ProposalScope::Standard,
        );
        pipeline.admit_proposal(&prop, &bundle).unwrap();
        assert!(pipeline.is_proposal_admitted(&prop.proposal_id));

        // Avança para a época 2 (4 validadores elegíveis restantes -> f=1)
        let next_vset = pipeline.advance_epoch(1).unwrap().clone();
        assert_eq!(next_vset.epoch(), 2);
        assert!(
            !next_vset.contains_voter(&keys[0].0),
            "rotate_epoch deve excluir validadores abaixo do limiar de reputação, alinhado a next_epoch_validator_set"
        );
        assert_eq!(next_vset.total_nodes(), 4);
        assert!(
            !pipeline.is_proposal_admitted(&prop.proposal_id),
            "advance_epoch deve limpar admitted_proposals ao rotacionar de época"
        );

        // Voto na época 2 sobre proposta antiga deve falhar fechado com ProposalNotAdmitted
        let stale_vote = BftVote::new_signed(
            &next_vset,
            keys[1].0.clone(),
            prop.proposal_id,
            true,
            1,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(
            pipeline.cast_vote(stale_vote),
            Err(L4PipelineError::Bft(BftError::ProposalNotAdmitted(
                prop.proposal_id
            )))
        );
    }

    #[test]
    fn unsigned_peer_telemetry_cannot_modify_anti_sybil_reputation_or_eligibility() {
        let (vset, keys) = make_validators("arkhe-pipeline-telemetry-isolation", 1, 4, 1);
        let mut tracker = AgentReputationTracker::new();
        // Validadores 0..3 já possuem reputação verificada; val_3 começa inscrito com 0 bps.
        for (_, sk) in &keys[0..3] {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }

        let trusted_privkey = [0x55u8; 32];
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&trusted_privkey);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let human_sk = SigningKey::from_bytes(&[91u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let mut pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap();

        let val3_id = keys[3].0.clone();
        let val3_sk = &keys[3].1;
        let val3_pk = val3_sk.verifying_key().to_bytes();

        // Inscreve val_3 caucionado na época 0 (já passou do período probatório na época 1,
        // mas inicia estritamente em 0 bps e portanto inelegível para votar BFT).
        let enrolled = pipeline
            .enroll_validator(val3_pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
            .unwrap();
        assert_eq!(enrolled.reputation_bps(), 0);

        let prop = SelfImprovementProposal::new(
            "agent-telemetry-isolation".into(),
            "proposal for anti-sybil reputation separation test".into(),
            "bafk2-telemetry-isolation".into(),
            acc_hash,
            1_770_000_300,
            crate::proposal::ProposalScope::Standard,
        );
        pipeline.admit_proposal(&prop, &bundle).unwrap();

        // 1. Telemetria observacional não assinada com 1000 sucessos reportados NÃO altera
        //    reputation_bps nem elegibilidade anti-Sybil em votação BFT.
        pipeline.observe_peer_telemetry(PeerTelemetrySample {
            peer_pubkey: val3_pk,
            epoch: 1,
            observed_latency_ms: 14,
            reported_successes: 1_000,
            reported_disputes: 0,
            observed_at_unix: 1_770_000_301,
        });
        assert_eq!(pipeline.peer_telemetry().len(), 1);
        assert_eq!(
            pipeline
                .reputation_tracker()
                .get(&val3_pk)
                .unwrap()
                .reputation_bps(),
            0
        );
        assert!(!pipeline.reputation_tracker().is_eligible_at_epoch(
            &val3_pk,
            1,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));

        let vote_before_proof =
            BftVote::new_signed(&vset, val3_id.clone(), prop.proposal_id, true, 1, val3_sk)
                .unwrap();
        assert!(matches!(
            pipeline.cast_vote(vote_before_proof),
            Err(L4PipelineError::Bft(
                BftError::InsufficientReputation { .. }
            ))
        ));

        // 2. Atestador não autorizado (chave desconhecida) não consegue elevar reputação.
        let rogue_sk = SigningKey::from_bytes(&[0xEEu8; 32]);
        let rogue_proof = VerifiedReputationProof::sign_and_verify(
            vset.chain_id(),
            vset.epoch(),
            val3_pk,
            ReputationProofKind::InferenceSuccess { count: 10 },
            arkhe_core::hash_blake3(b"rogue-evidence"),
            1,
            &rogue_sk,
        )
        .unwrap();
        assert_eq!(
            pipeline.apply_verified_reputation_proof(&rogue_proof),
            Err(L4PipelineError::Reputation(
                ReputationError::UnauthorizedAttestor
            ))
        );
        assert_eq!(
            pipeline
                .reputation_tracker()
                .get(&val3_pk)
                .unwrap()
                .reputation_bps(),
            0
        );

        // 3. Apenas prova criptograficamente verificada por atestador autorizado eleva
        //    reputation_bps e libera a elegibilidade de voto BFT.
        let valid_proof = VerifiedReputationProof::sign_and_verify(
            vset.chain_id(),
            vset.epoch(),
            val3_pk,
            ReputationProofKind::InferenceSuccess { count: 1 },
            arkhe_core::hash_blake3(b"verified-inference-receipt-1"),
            2,
            &human_sk,
        )
        .unwrap();
        let updated = pipeline
            .apply_verified_reputation_proof(&valid_proof)
            .unwrap();
        assert_eq!(
            updated.reputation_bps(),
            crate::reputation::MAX_REPUTATION_BPS
        );
        assert!(pipeline.reputation_tracker().is_eligible_at_epoch(
            &val3_pk,
            1,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS
        ));

        // Replay da mesma prova verificada deve falhar fechado.
        assert_eq!(
            pipeline.apply_verified_reputation_proof(&valid_proof),
            Err(L4PipelineError::Reputation(
                ReputationError::ReplayedReputationProof(valid_proof.proof_digest())
            ))
        );

        // Com reputação atualizada exclusivamente por prova verificada, o voto BFT é aceito.
        let vote_after_proof =
            BftVote::new_signed(&vset, val3_id, prop.proposal_id, true, 1, val3_sk).unwrap();
        pipeline.cast_vote(vote_after_proof).unwrap();
    }

    #[test]
    fn pipeline_enters_hold_and_blocks_permit_under_partition_subquorum() {
        use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};

        let now_unix = 1_770_000_600u64;
        // n = 4, f = 1 -> 3f + 1 = 4, quorum = 3
        let (vset, keys) = make_validators("arkhe-pipeline-hold-envelope", 1, 4, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }

        let trusted_privkey = [0x52u8; 32];
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&trusted_privkey);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let human_sk = SigningKey::from_bytes(&[91u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let gw_pqc = MlDsa65KeyPair::generate();
        let gw_ed = SigningKey::from_bytes(&[0x53u8; 32]);
        let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
            gateway_id: "gw-hold-test".to_string(),
            pqc_pubkey: gw_pqc.public.clone(),
            ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
        });

        let mut pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap()
        .with_gateway_policy(gw_policy)
        .try_with_operational_envelope(BftOperationalEnvelope {
            max_round_latency_ms: 1_500,
            min_active_validators: 4,
            partition_detected: false,
        })
        .unwrap();

        let prop = SelfImprovementProposal::new(
            "agent-hold-consumer".into(),
            "proposal guarded by operational envelope".into(),
            "bafk2-hold-consumer".into(),
            acc_hash,
            now_unix,
            crate::proposal::ProposalScope::Standard,
        );
        pipeline.admit_proposal(&prop, &bundle).unwrap();

        let admission_cert = RsiAdmissionCertificate::issue(
            prop.proposal_id,
            prop.eval_verdict_hash,
            arkhe_core::hash_blake3(b"delta-hold-consumer"),
            arkhe_core::hash_blake3(b"nostr-hold-consumer"),
            crate::proposal::ProposalScope::Standard,
            arkhe_core::hash_blake3(b"manifest-hold-consumer"),
            now_unix - 5,
            "gw-hold-test".to_string(),
            &gw_pqc,
            &gw_ed,
        )
        .unwrap();

        // 3 de 4 validadores aprovam dentro do envelope -> QC selado e FinalizedCommit.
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
            pipeline.cast_vote(vote).unwrap();
        }
        assert_eq!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        let receipt_pqc = MlDsa65KeyPair::generate();
        let receipt_ed = SigningKey::from_bytes(&[0x54u8; 32]);

        // 1) Partição de rede detectada -> Hold determinístico e bloqueio fail-closed de permit e recibo.
        let mut partitioned = pipeline.operational_envelope().clone();
        partitioned.partition_detected = true;
        pipeline.try_set_operational_envelope(partitioned).unwrap();

        assert!(matches!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));
        assert!(matches!(
            pipeline.authorize_execution(
                &prop.proposal_id,
                1,
                std::slice::from_ref(&admission_cert),
                &[],
                now_unix,
            ),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));
        assert!(matches!(
            pipeline.issue_approval_receipt(&prop.proposal_id, 1, None, &receipt_pqc, &receipt_ed,),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));

        // 2) Partição sanada, mas latência observada acima do orçamento -> permanece em Hold e bloqueia permit/recibo.
        let mut healthy = pipeline.operational_envelope().clone();
        healthy.partition_detected = false;
        pipeline.try_set_operational_envelope(healthy).unwrap();
        pipeline.record_round_latency(prop.proposal_id, 1, 1_501);

        assert!(matches!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));
        assert!(matches!(
            pipeline.authorize_execution(
                &prop.proposal_id,
                1,
                std::slice::from_ref(&admission_cert),
                &[],
                now_unix,
            ),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));
        assert!(matches!(
            pipeline.issue_approval_receipt(&prop.proposal_id, 1, None, &receipt_pqc, &receipt_ed,),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));

        // 3) Latência restaurada, mas equivocação reduz validadores ativos de 4 para 3 (< 3f + 1 = 4) -> Hold e bloqueio!
        pipeline.record_round_latency(prop.proposal_id, 1, 200);
        let eq_prop = arkhe_core::hash_blake3(b"equivocation-subquorum-hold");
        let v_yes =
            BftVote::new_signed(&vset, keys[3].0.clone(), eq_prop, true, 2, &keys[3].1).unwrap();
        let v_no =
            BftVote::new_signed(&vset, keys[3].0.clone(), eq_prop, false, 2, &keys[3].1).unwrap();
        let proof = EquivocationProof::new(&vset, v_yes, v_no).unwrap();
        pipeline.apply_equivocation_proof(proof).unwrap();

        assert!(matches!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));
        assert!(matches!(
            pipeline.authorize_execution(
                &prop.proposal_id,
                1,
                std::slice::from_ref(&admission_cert),
                &[],
                now_unix,
            ),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));
        assert!(matches!(
            pipeline.issue_approval_receipt(&prop.proposal_id, 1, None, &receipt_pqc, &receipt_ed,),
            Err(L4PipelineError::Bft(BftError::RoundInHold { .. }))
        ));
    }

    #[test]
    fn hold_blocks_qc_reseal_and_prevents_commit_without_certificate() {
        use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};

        let now_unix = 1_770_000_700u64;
        // n = 5, f = 1 -> 3f + 1 = 4, quorum = 4.
        // Com 5 votos de aprovação, a punição de 1 validador ainda deixa 4 validadores elegíveis
        // (>= 3f + 1 e >= quorum), permitindo re-selagem fora de Hold — mas sob partition_detected = true
        // a re-selagem deve ser bloqueada e, após recuperação, evaluate_proposal não pode retornar
        // FinalizedCommit sem QuorumCertificate selado.
        let (vset, keys) = make_validators("arkhe-pipeline-hold-reseal", 1, 5, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }

        let trusted_privkey = [0x62u8; 32];
        let (bundle, acc_hash) = crate::bft::tests::make_signed_test_rsi_bundle(&trusted_privkey);
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![bundle.nostr_event.pubkey.clone()]);
        let human_sk = SigningKey::from_bytes(&[92u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let gw_pqc = MlDsa65KeyPair::generate();
        let gw_ed = SigningKey::from_bytes(&[0x63u8; 32]);
        let gw_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
            gateway_id: "gw-hold-reseal".to_string(),
            pqc_pubkey: gw_pqc.public.clone(),
            ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
        });

        let mut pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap()
        .with_gateway_policy(gw_policy);

        // Envelope inválido com max_round_latency_ms == 0 deve falhar fechado em try_set_operational_envelope.
        assert!(matches!(
            pipeline.try_set_operational_envelope(BftOperationalEnvelope {
                max_round_latency_ms: 0,
                min_active_validators: 4,
                partition_detected: false,
            }),
            Err(L4PipelineError::Bft(BftError::InvalidOperationalEnvelope(
                _
            )))
        ));

        let prop = SelfImprovementProposal::new(
            "agent-hold-reseal".into(),
            "proposal testing hold blocking qc reseal".into(),
            "bafk2-hold-reseal".into(),
            acc_hash,
            now_unix,
            crate::proposal::ProposalScope::Standard,
        );
        pipeline.admit_proposal(&prop, &bundle).unwrap();

        let admission_cert = RsiAdmissionCertificate::issue(
            prop.proposal_id,
            prop.eval_verdict_hash,
            arkhe_core::hash_blake3(b"delta-hold-reseal"),
            arkhe_core::hash_blake3(b"nostr-hold-reseal"),
            crate::proposal::ProposalScope::Standard,
            arkhe_core::hash_blake3(b"manifest-hold-reseal"),
            now_unix - 5,
            "gw-hold-reseal".to_string(),
            &gw_pqc,
            &gw_ed,
        )
        .unwrap();

        // Todos os 5 validadores votam a favor dentro do envelope saudável:
        // os 4 primeiros selam o QC e o 5º fica registrado em self.votes.
        for (voter_id, signing_key) in &keys {
            let vote = BftVote::new_signed(
                &vset,
                voter_id.clone(),
                prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            pipeline.cast_vote(vote).unwrap();
        }
        assert!(pipeline.quorum_certificate(&prop.proposal_id, 1).is_some());
        assert_eq!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        // 1) Entra em Hold por partição de rede.
        let mut partitioned = pipeline.operational_envelope().clone();
        partitioned.partition_detected = true;
        pipeline.try_set_operational_envelope(partitioned).unwrap();
        assert!(matches!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::Hold { .. }
        ));

        // 2) Equivocação de um signatário do QC durante Hold:
        // deve remover o QC afetado e NÃO re-selar novo QC enquanto partition_detected == true.
        let eq_prop = arkhe_core::hash_blake3(b"equivocation-during-partition");
        let v_yes =
            BftVote::new_signed(&vset, keys[0].0.clone(), eq_prop, true, 2, &keys[0].1).unwrap();
        let v_no =
            BftVote::new_signed(&vset, keys[0].0.clone(), eq_prop, false, 2, &keys[0].1).unwrap();
        let proof = EquivocationProof::new(&vset, v_yes, v_no).unwrap();
        pipeline.apply_equivocation_proof(proof).unwrap();

        assert!(
            pipeline.quorum_certificate(&prop.proposal_id, 1).is_none(),
            "sob partition_detected = true, apply_equivocation_proof deve remover o QC sem re-selar"
        );

        // 3) Recuperação da partição (saída de Hold):
        // mesmo havendo 4 votos brutos elegíveis remanescentes (>= quorum = 4),
        // evaluate_proposal NÃO pode retornar FinalizedCommit sem QC selado e
        // authorize_execution deve falhar fechado com MissingQuorumCertificate.
        let mut recovered = pipeline.operational_envelope().clone();
        recovered.partition_detected = false;
        pipeline.try_set_operational_envelope(recovered).unwrap();

        assert!(pipeline.quorum_certificate(&prop.proposal_id, 1).is_none());
        assert_eq!(
            pipeline.evaluate_proposal(&prop.proposal_id, 1),
            BftRoundState::InProgress,
            "evaluate_proposal nunca pode retornar FinalizedCommit quando quorum_certificate for None"
        );
        assert_eq!(
            pipeline.authorize_execution(
                &prop.proposal_id,
                1,
                std::slice::from_ref(&admission_cert),
                &[],
                now_unix,
            ),
            Err(L4PipelineError::MissingQuorumCertificate {
                proposal_id: prop.proposal_id,
                round: 1,
            })
        );
    }

    #[test]
    fn pipeline_rejects_invalid_envelope_on_builder_and_preserves_stricter_floor_across_epoch_rotation(
    ) {
        let (vset, keys) = make_validators("arkhe-envelope-floor-test", 1, 7, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec!["trusted-pubkey".to_string()]);
        let human_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human-1".to_string(), human_sk.verifying_key());

        // 1a) Builder deve falhar fechado quando max_round_latency_ms == 0.
        let err_zero_latency = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap()
        .try_with_operational_envelope(BftOperationalEnvelope {
            max_round_latency_ms: 0,
            min_active_validators: 6,
            partition_detected: false,
        })
        .err();
        assert!(matches!(
            err_zero_latency,
            Some(L4PipelineError::Bft(BftError::InvalidOperationalEnvelope(
                _
            )))
        ));

        // 1b) Builder deve falhar fechado quando min_active_validators < 3f + 1 (f = 1 -> 3f + 1 = 4).
        let err_below_floor = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap()
        .try_with_operational_envelope(BftOperationalEnvelope {
            max_round_latency_ms: 2_000,
            min_active_validators: 3,
            partition_detected: false,
        })
        .err();
        assert!(matches!(
            err_below_floor,
            Some(L4PipelineError::Bft(BftError::InvalidOperationalEnvelope(
                _
            )))
        ));

        // 2) Piso mais restritivo configurado pelo operador (6 em 7 nós, f = 1, piso base = 5)
        //    deve ser preservado após advance_epoch(1) (não rebaixado silenciosamente para o piso base).
        let mut pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap()
        .try_with_operational_envelope(BftOperationalEnvelope {
            max_round_latency_ms: 2_000,
            min_active_validators: 6,
            partition_detected: false,
        })
        .unwrap();

        assert_eq!(pipeline.operational_envelope().min_active_validators, 6);
        pipeline.advance_epoch(1).unwrap();
        assert!(
            pipeline.operational_envelope().min_active_validators >= 6,
            "advance_epoch não pode rebaixar silenciosamente o piso restritivo do operador"
        );
        assert_eq!(pipeline.operational_envelope().min_active_validators, 6);

        // 3) Se o conjunto encolher abaixo do piso do operador (2 validadores punidos -> 5 nós < 6),
        //    o piso 6 permanece preservado após advance_epoch(1) e a rodada entra deterministamente em Hold
        //    até reconfiguração explícita via try_set_operational_envelope.
        let epoch2_vset = pipeline.validator_set().clone();
        for (voter_id, signing_key) in &keys[5..7] {
            let eq_prop = arkhe_core::hash_blake3(voter_id.as_bytes());
            let v_yes = BftVote::new_signed(
                &epoch2_vset,
                voter_id.clone(),
                eq_prop,
                true,
                1,
                signing_key,
            )
            .unwrap();
            let v_no = BftVote::new_signed(
                &epoch2_vset,
                voter_id.clone(),
                eq_prop,
                false,
                1,
                signing_key,
            )
            .unwrap();
            let proof = EquivocationProof::new(&epoch2_vset, v_yes, v_no).unwrap();
            pipeline.apply_equivocation_proof(proof).unwrap();
        }

        let epoch3_vset = pipeline.advance_epoch(1).unwrap();
        assert_eq!(epoch3_vset.total_nodes(), 5);
        assert_eq!(pipeline.operational_envelope().min_active_validators, 6);

        let dummy_proposal = arkhe_core::hash_blake3(b"epoch3-hold-check");
        assert!(
            matches!(
                pipeline.evaluate_proposal(&dummy_proposal, 1),
                BftRoundState::Hold { .. }
            ),
            "quando total_nodes encolhe abaixo do piso do operador, a nova época deve entrar em Hold fail-closed"
        );

        // Reconfiguração explícita pelo operador para o piso compatível (5) libera o Hold.
        let mut reconfigured = pipeline.operational_envelope().clone();
        reconfigured.min_active_validators = 5;
        pipeline.try_set_operational_envelope(reconfigured).unwrap();
        assert_eq!(
            pipeline.evaluate_proposal(&dummy_proposal, 1),
            BftRoundState::InProgress
        );
    }

    #[test]
    fn pipeline_memory_limits_builder_rejects_invalid_and_enforces_fifo_truncation() {
        let (vset, keys) = make_validators("arkhe-pipeline-mem-builder", 1, 4, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }
        let policy =
            RsiVerificationPolicy::new(vec!["11".repeat(32)], ConvergenceBounds::default());
        let human_sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        let err_zero = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap()
        .try_with_memory_limits(PipelineMemoryLimits {
            max_peer_telemetry_samples: 0,
            ..PipelineMemoryLimits::default()
        })
        .err();
        assert!(matches!(
            err_zero,
            Some(L4PipelineError::InvalidMemoryLimits(_))
        ));

        let mut pipeline = L4GovernancePipeline::new(
            vset,
            tracker,
            policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans,
            1,
        )
        .unwrap();
        let target_pk = keys[0].1.verifying_key().to_bytes();
        for ts in 1..=4u64 {
            pipeline.observe_peer_telemetry(PeerTelemetrySample {
                peer_pubkey: target_pk,
                epoch: 1,
                observed_latency_ms: 10,
                reported_successes: ts,
                reported_disputes: 0,
                observed_at_unix: ts,
            });
        }
        let pipeline = pipeline
            .try_with_memory_limits(PipelineMemoryLimits {
                max_peer_telemetry_samples: 2,
                ..PipelineMemoryLimits::default()
            })
            .unwrap();
        let kept: Vec<u64> = pipeline
            .peer_telemetry()
            .iter()
            .map(|s| s.observed_at_unix)
            .collect();
        assert_eq!(kept, vec![3, 4]);
        assert_eq!(pipeline.dropped_peer_telemetry_samples(), 2);
    }

    #[test]
    fn pipeline_telemetry_capacity_bounds_and_epoch_proof_clear_on_rotation_only() {
        let (vset, keys) = make_validators("arkhe-pipeline-bounds-unit", 1, 4, 1);
        let mut tracker = AgentReputationTracker::new();
        for (_, sk) in &keys {
            let pk = sk.verifying_key().to_bytes();
            tracker
                .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .unwrap();
            tracker.get_mut(&pk).unwrap().record_success();
        }
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec!["trusted-pubkey".to_string()]);
        let human_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let mut humans = HashMap::new();
        humans.insert("human_0".to_string(), human_sk.verifying_key());

        // Capacidade 0 e acima de MAX_PEER_TELEMETRY_SAMPLES devem falhar fechado.
        let err_zero = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap()
        .try_with_max_peer_telemetry_samples(0)
        .err();
        assert_eq!(
            err_zero,
            Some(L4PipelineError::InvalidTelemetryCapacity {
                capacity: 0,
                max: MAX_PEER_TELEMETRY_SAMPLES,
            })
        );

        let err_over_max = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap()
        .try_with_max_peer_telemetry_samples(MAX_PEER_TELEMETRY_SAMPLES + 1)
        .err();
        assert_eq!(
            err_over_max,
            Some(L4PipelineError::InvalidTelemetryCapacity {
                capacity: MAX_PEER_TELEMETRY_SAMPLES + 1,
                max: MAX_PEER_TELEMETRY_SAMPLES,
            })
        );

        // Capacidade padrão deve ser DEFAULT_MAX_PEER_TELEMETRY_SAMPLES.
        let default_pipeline = L4GovernancePipeline::new(
            vset.clone(),
            tracker.clone(),
            policy.clone(),
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            humans.clone(),
            1,
        )
        .unwrap();
        assert_eq!(
            default_pipeline.max_peer_telemetry_samples(),
            DEFAULT_MAX_PEER_TELEMETRY_SAMPLES
        );
        assert_eq!(default_pipeline.dropped_peer_telemetry_samples(), 0);
        assert_eq!(default_pipeline.applied_reputation_proofs_len(), 0);

        // Ring buffer limitado com capacidade 4 descarta em FIFO e contabiliza drops.
        let mut pipeline = default_pipeline
            .try_with_max_peer_telemetry_samples(4)
            .unwrap();
        let peer_pk = keys[0].1.verifying_key().to_bytes();
        for i in 0..10u64 {
            pipeline.observe_peer_telemetry(PeerTelemetrySample {
                peer_pubkey: peer_pk,
                epoch: 1,
                observed_latency_ms: i,
                reported_successes: i,
                reported_disputes: 0,
                observed_at_unix: 1_770_000_000 + i,
            });
        }
        assert_eq!(pipeline.peer_telemetry().len(), 4);
        assert_eq!(pipeline.dropped_peer_telemetry_samples(), 6);
        assert_eq!(pipeline.peer_telemetry()[0].observed_latency_ms, 6);
        assert_eq!(pipeline.peer_telemetry()[3].observed_latency_ms, 9);

        // Aplica prova na época 1 e garante que advance_epoch falhando NÃO limpa applied_reputation_proofs.
        let proof = VerifiedReputationProof::sign_and_verify(
            vset.chain_id(),
            1,
            peer_pk,
            ReputationProofKind::InferenceSuccess { count: 1 },
            arkhe_core::hash_blake3(b"unit-epoch-proof"),
            1,
            &human_sk,
        )
        .unwrap();
        pipeline.apply_verified_reputation_proof(&proof).unwrap();
        assert_eq!(pipeline.applied_reputation_proofs_len(), 1);

        // byzantine_nodes = 2 exige 3*2 + 1 = 7 nós (temos 4) -> rotate_epoch falha fechado.
        assert!(pipeline.advance_epoch(2).is_err());
        assert_eq!(
            pipeline.applied_reputation_proofs_len(),
            1,
            "falha em rotate_epoch não pode limpar applied_reputation_proofs da época corrente"
        );
        assert_eq!(
            pipeline.apply_verified_reputation_proof(&proof),
            Err(L4PipelineError::Reputation(
                ReputationError::ReplayedReputationProof(proof.proof_digest())
            ))
        );

        // Rotação válida limpa applied_reputation_proofs; replay antigo segue bloqueado por ProofEpochMismatch.
        pipeline.advance_epoch(1).unwrap();
        assert_eq!(pipeline.applied_reputation_proofs_len(), 0);
        assert_eq!(
            pipeline.apply_verified_reputation_proof(&proof),
            Err(L4PipelineError::Reputation(
                ReputationError::ProofEpochMismatch {
                    expected: 2,
                    actual: 1,
                }
            ))
        );
    }
}
