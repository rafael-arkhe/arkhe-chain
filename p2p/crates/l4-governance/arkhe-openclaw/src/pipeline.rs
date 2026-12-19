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
    /// `next_epoch_validator_set`) e `HumanQuorumRegistry`, limpando `admitted_proposals`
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
        self.admitted_proposals.clear();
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

    /// Consome um [`SignedGovernanceEnvelope`] já selado contra o estado do pipeline e
    /// o registra no [`ReplayProtectionStore`] (falha fechado em replay).
    pub fn consume_envelope(
        &mut self,
        envelope: &SignedGovernanceEnvelope,
        ctx: &GovernanceVerificationContext<'_>,
        now_unix: u64,
    ) -> Result<GovernanceExecutionPermit, L4PipelineError> {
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
}
