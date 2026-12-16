//! Pipeline unificado de governança L4 (`L4GovernancePipeline`).
//!
//! Encapsula admissão de evidências RSI (via `arkhe-ann-spec`), votação BFT com
//! reputação caucionada e certificados de quórum canônicos (via `arkhe-consensus-core`),
//! rotação de época com preservação de reputação e canonificação por quórum humano (I-07).

use crate::bft::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote, EquivocationProof,
    QuorumCertificate, ValidatorSet,
};
use crate::gate::{
    GovernanceExecutionGate, GovernanceExecutionPermit, GovernanceGateError,
    GovernanceVerificationContext, HumanQuorumAttestation, HumanQuorumRegistry,
    InMemoryReplayStore, ReplayProtectionStore, SignedGovernanceEnvelope,
};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use crate::reputation::{
    AgentReputation, AgentReputationTracker, ReputationError, ValidatorPubkey,
};
use arkhe_ann_spec::{
    ConvergenceBounds, RsiEvidenceBundle, RsiVerificationPolicy, WindingAccumulatorState,
};
use arkhe_core::Digest32;
use arkhe_crypto::{GatewayTrustPolicy, MlDsa65KeyPair, RsiAdmissionCertificate};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::{HashMap, HashSet};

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
        let gate = GovernanceExecutionGate::with_replay_store(
            human_signers,
            human_quorum_threshold,
            replay_store,
        )?;
        let mut bft = BftConsensusSimulator::with_reputation_tracker(
            validator_set,
            reputation,
            min_reputation_bps,
        )?;
        bft.configure_rsi_policy(rsi_policy.clone())?;
        Ok(Self {
            bft,
            gate,
            human_registry,
            rsi_policy,
            admitted_proposals: HashMap::new(),
        })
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

    pub fn validator_set(&self) -> &ValidatorSet {
        self.bft.validator_set()
    }

    pub fn human_registry(&self) -> &HumanQuorumRegistry {
        &self.human_registry
    }

    pub fn reputation_tracker(&self) -> &AgentReputationTracker {
        self.bft.reputation_tracker()
    }

    pub fn reputation_tracker_mut(&mut self) -> &mut AgentReputationTracker {
        self.bft.reputation_tracker_mut()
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
    pub fn enroll_validator(
        &mut self,
        validator_pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
    ) -> Result<&mut AgentReputation, L4PipelineError> {
        Ok(self.bft.reputation_tracker_mut().enroll_validator(
            validator_pubkey,
            bonded_stake,
            enrolled_epoch,
        )?)
    }

    /// Verifica e admite uma proposta respaldada por [`RsiEvidenceBundle`] via `arkhe-ann-spec`.
    pub fn admit_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        evidence_bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, L4PipelineError> {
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
            BftRoundState::InProgress | BftRoundState::Timeout => ProposalVerdict::Pending,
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

    /// Avança o pipeline para `epoch + 1`, rotacionando `ValidatorSet` e `HumanQuorumRegistry`
    /// sem redefinir o estado de [`AgentReputationTracker`] (preservando cauções, cortes por
    /// equivocação e prazos probatórios).
    pub fn advance_epoch(
        &mut self,
        byzantine_nodes: usize,
    ) -> Result<&ValidatorSet, L4PipelineError> {
        let next_registry = self
            .human_registry
            .next_epoch(&HashSet::new(), self.human_registry.threshold())?;
        self.bft.rotate_epoch(byzantine_nodes)?;
        self.human_registry = next_registry;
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
