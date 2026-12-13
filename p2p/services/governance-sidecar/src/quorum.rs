use crate::gate::{
    GateAction, GateDecision, MetacognitiveGate, MetacognitiveProfile, VerificationOutcome,
};
use crate::lease::{
    verify_ed25519_hex, GateDecisionLease, HumanQuorumCertificate, HumanQuorumSignature,
    LeaseError, SidecarVerifier,
};
use crate::ledger::{AuditEventType, AuditLedger, LedgerError};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
};
use arkhe_core::Digest32;
use arkhe_openclaw::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, GovernanceExecutionGate,
    GovernanceExecutionPermit, GovernanceGateError, HumanQuorumAttestation, HumanQuorumRegistry,
    ProposalVerdict, SelfImprovementProposal, SignedGovernanceEnvelope, ValidatorSet,
    DEFAULT_MAX_ATTESTATION_AGE_SECS,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum GovernanceError {
    #[error("Erro BFT: {0}")]
    Bft(#[from] BftError),
    #[error("Erro do portão de governança: {0}")]
    Gate(#[from] GovernanceGateError),
    #[error("Erro de lease ou quórum: {0}")]
    Lease(#[from] LeaseError),
    #[error("Erro de ledger de auditoria: {0}")]
    Ledger(#[from] LedgerError),
    #[error("Proposta não encontrada: {0}")]
    ProposalNotFound(String),
    #[error("Proposta inválida: {0}")]
    InvalidProposal(String),
    #[error("Configuração de quórum humano inválida: {0}")]
    InvalidHumanQuorumConfig(String),
    #[error("Falha na verificação do RsiEvidenceBundle: {0}")]
    InvalidEvidence(String),
}

/// Configuration for initializing the unified `GovernanceEngine`.
pub struct GovernanceConfig {
    pub sidecar_signing_key: SigningKey,
    pub validators: HashMap<String, VerifyingKey>,
    pub byzantine_nodes: usize,
    pub human_operators: HashMap<String, VerifyingKey>,
    pub human_quorum_threshold: usize,
    pub lease_ttl_secs: u64,
    pub ledger_path: Option<PathBuf>,
    pub trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal: SelfImprovementProposal,
    pub evidence_hash: String,
    pub is_protected: bool,
    pub round: u64,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_signatures: Vec<HumanQuorumSignature>,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
    #[serde(default)]
    pub human_attestations: Vec<HumanQuorumAttestation>,
    #[serde(default)]
    pub governance_envelope: Option<SignedGovernanceEnvelope>,
}

/// Outcome of submitting or updating a `SelfImprovementProposal`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalEvaluationResult {
    pub proposal_id: String,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_signatures_collected: usize,
    pub human_quorum_threshold: usize,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
    pub lease: Option<GateDecisionLease>,
    #[serde(default)]
    pub governance_envelope: Option<SignedGovernanceEnvelope>,
}

/// Unified Rust governance authority embedding:
/// - `MetacognitiveGate` (L4 metacognitive & teleological enforcement)
/// - `BftConsensusSimulator` (`arkhe-openclaw`)
/// - `HumanQuorumRegistry` & `GovernanceExecutionGate` (`arkhe-openclaw`)
/// - `verify_rsi_evidence_bundle` (`arkhe-ann-spec`)
/// - Invariant I-07 human Ed25519 quorum enforcement
/// - Append-only hash-chained `AuditLedger`
pub struct GovernanceEngine {
    signing_key: SigningKey,
    gate: MetacognitiveGate,
    bft: BftConsensusSimulator,
    human_operators: HashMap<String, VerifyingKey>,
    human_registry: HumanQuorumRegistry,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    lease_ttl_secs: u64,
    ledger: AuditLedger,
    proposals: HashMap<Digest32, ProposalRecord>,
    lease_counter: u64,
    convergence_bounds: ConvergenceBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

impl GovernanceEngine {
    pub fn new(config: GovernanceConfig) -> Result<Self, GovernanceError> {
        let human_registry = HumanQuorumRegistry::new(
            "arkhe-governance-sidecar",
            1,
            config.human_operators.clone(),
            config.human_quorum_threshold,
        )
        .map_err(|e| GovernanceError::InvalidHumanQuorumConfig(e.to_string()))?;
        let trusted_telemetry_pubkeys = if config.trusted_telemetry_pubkeys.is_empty() {
            let mut keys: Vec<[u8; 32]> =
                config.validators.values().map(|vk| vk.to_bytes()).collect();
            let sidecar_pk = config.sidecar_signing_key.verifying_key().to_bytes();
            if !keys.contains(&sidecar_pk) {
                keys.push(sidecar_pk);
            }
            keys
        } else {
            config.trusted_telemetry_pubkeys
        };
        let convergence_bounds = ConvergenceBounds::default();
        let validator_set = ValidatorSet::new(
            "arkhe-governance-sidecar",
            1,
            config.validators,
            config.byzantine_nodes,
        )?;
        let bft = BftConsensusSimulator::new(validator_set)?;
        let ledger = match config.ledger_path {
            Some(path) => AuditLedger::open(path)?,
            None => AuditLedger::in_memory(),
        };

        Ok(Self {
            signing_key: config.sidecar_signing_key,
            gate: MetacognitiveGate::with_telemetry_policy(
                convergence_bounds,
                trusted_telemetry_pubkeys.clone(),
            ),
            bft,
            human_operators: config.human_operators,
            human_registry,
            human_quorum_threshold: config.human_quorum_threshold,
            max_attestation_age_secs: DEFAULT_MAX_ATTESTATION_AGE_SECS,
            lease_ttl_secs: config.lease_ttl_secs.max(1),
            ledger,
            proposals: HashMap::new(),
            lease_counter: 0,
            convergence_bounds,
            trusted_telemetry_pubkeys,
        })
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        self.bft.validator_set()
    }

    pub fn human_registry(&self) -> &HumanQuorumRegistry {
        &self.human_registry
    }

    pub fn max_attestation_age_secs(&self) -> u64 {
        self.max_attestation_age_secs
    }

    pub fn sidecar_verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn sidecar_pubkey_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn verifier(&self) -> SidecarVerifier {
        SidecarVerifier::new(
            self.signing_key.verifying_key(),
            self.human_operators.clone(),
            self.human_quorum_threshold,
        )
    }

    pub fn validator_count(&self) -> usize {
        self.bft.total_nodes()
    }

    pub fn human_operator_count(&self) -> usize {
        self.human_operators.len()
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    pub fn ledger(&self) -> &AuditLedger {
        &self.ledger
    }

    fn next_lease_id(&mut self, runtime_id: &str, now: u64) -> String {
        self.lease_counter += 1;
        format!("lease-{runtime_id}-{now}-{}", self.lease_counter)
    }

    /// Evaluates L4 metacognitive profile, teleological constraints, and optional
    /// canonical `RsiEvidenceBundle`, records the decision in the hash-chained ledger,
    /// and returns a signed `GateDecisionLease`.
    pub fn evaluate_gate(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = self
            .gate
            .enforce(profile, constraint_outcomes, evidence_bundle);
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());

        let ledger_entry = self.ledger.append(
            AuditEventType::GateDecision,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "allowed": decision.allowed,
                "action": decision.action.as_str(),
                "reason": decision.reason,
                "error": decision.error,
            }),
            now,
        )?;

        let lease_id = self.next_lease_id(runtime_id, now);
        let lease = GateDecisionLease::new_signed(
            lease_id,
            runtime_id.to_string(),
            checkpoint_digest.to_string(),
            evidence_hash,
            decision,
            now,
            now + self.lease_ttl_secs,
            ledger_entry.entry_hash,
            &self.signing_key,
        )?;
        Ok(lease)
    }

    /// Records a runtime rollback event in the canonical hash-chained audit ledger.
    pub fn record_rollback(
        &mut self,
        runtime_id: &str,
        checkpoint_id: &str,
        checkpoint_digest: &str,
        reason: &str,
    ) -> Result<String, GovernanceError> {
        let now = current_unix_timestamp();
        let entry = self.ledger.append(
            AuditEventType::Rollback,
            runtime_id,
            json!({
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": checkpoint_digest,
                "reason": reason,
            }),
            now,
        )?;
        Ok(entry.entry_hash)
    }

    /// Submits a scope-bound `SelfImprovementProposal` with optional `RsiEvidenceBundle` and BFT votes.
    ///
    /// - Verifies `proposal.verify_id()` so `ProposalScope` cannot be tampered with.
    /// - If `evidence_bundle` is supplied, verifies it via `verify_rsi_evidence_bundle_with_policy`
    ///   and requires its `final_accumulator_hash` to match `proposal.eval_verdict_hash`.
    /// - Casts any supplied `BftVote`s into `BftConsensusSimulator`.
    /// - Derives protection strictly from `proposal.scope.requires_human_quorum()` (never caller overrides).
    /// - Emits a verified `SignedGovernanceEnvelope` when a non-protected (`Standard`) proposal reaches
    ///   `FinalizedCommit`.
    pub fn submit_proposal(
        &mut self,
        runtime_id: &str,
        proposal: SelfImprovementProposal,
        round: u64,
        evidence_bundle: Option<&RsiEvidenceBundle>,
        bft_votes: Vec<BftVote>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        let now = current_unix_timestamp();

        if !proposal.verify_id() {
            return Err(GovernanceError::InvalidProposal(
                "proposal_id divergente dos campos canônicos (possível adulteração de escopo)"
                    .to_string(),
            ));
        }
        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceError::Gate(
                GovernanceGateError::ZeroEvalVerdictHash,
            ));
        }

        let evidence_hash = if let Some(bundle) = evidence_bundle {
            let trusted_hex: Vec<String> = self
                .trusted_telemetry_pubkeys
                .iter()
                .map(|pk| pk.iter().map(|b| format!("{b:02x}")).collect())
                .collect();
            let max_grad_norm_fp =
                arkhe_ann_spec::RsiVerificationPolicy::new(Vec::new(), self.convergence_bounds)
                    .max_grad_norm_fp;
            let acc = verify_rsi_evidence_bundle_with_policy(
                bundle,
                self.convergence_bounds,
                max_grad_norm_fp,
                Some(&trusted_hex),
            )
            .map_err(|e| GovernanceError::InvalidEvidence(e.to_string()))?;
            if acc.accumulator_hash() != proposal.eval_verdict_hash {
                return Err(GovernanceError::InvalidEvidence(
                    "final_accumulator_hash do RsiEvidenceBundle diverge de proposal.eval_verdict_hash"
                        .to_string(),
                ));
            }
            acc.accumulator_hash().to_hex()
        } else {
            proposal.eval_verdict_hash.to_hex()
        };

        let is_protected = proposal.scope.requires_human_quorum();

        for vote in bft_votes {
            self.bft.cast_vote(vote.clone())?;
            self.ledger.append(
                AuditEventType::BftVoteCast,
                &vote.voter_id,
                json!({
                    "proposal_id": vote.proposal_id.to_hex(),
                    "approve": vote.approve,
                    "round": vote.round,
                }),
                now,
            )?;
        }

        let bft_state = self.bft.evaluate_proposal(&proposal.proposal_id, round);
        let verdict = match bft_state {
            BftRoundState::FinalizedReject => ProposalVerdict::Rejected,
            BftRoundState::FinalizedCommit => {
                if is_protected {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::ApprovedByBft
                }
            }
            BftRoundState::InProgress | BftRoundState::Timeout => {
                if is_protected {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::Pending
                }
            }
        };

        let ledger_entry = self.ledger.append(
            AuditEventType::ProposalSubmitted,
            runtime_id,
            json!({
                "proposal_id": proposal.proposal_id.to_hex(),
                "proposer_id": proposal.proposer_id,
                "new_weights_cid": proposal.new_weights_cid,
                "evidence_hash": evidence_hash,
                "scope": format!("{:?}", proposal.scope),
                "is_protected": is_protected,
                "round": round,
                "bft_state": format!("{bft_state:?}"),
                "verdict": format!("{verdict:?}"),
            }),
            now,
        )?;

        let (governance_envelope, lease) =
            if verdict == ProposalVerdict::ApprovedByBft && !is_protected {
                let qc = self
                    .bft
                    .quorum_certificate(&proposal.proposal_id, round)
                    .cloned()
                    .ok_or_else(|| {
                        GovernanceError::InvalidProposal(
                            "QuorumCertificate ausente apesar de FinalizedCommit".to_string(),
                        )
                    })?;
                let envelope = SignedGovernanceEnvelope::seal(
                    self.bft.validator_set(),
                    &self.human_registry,
                    proposal.clone(),
                    qc,
                    Vec::new(),
                    now,
                    self.max_attestation_age_secs,
                )?;
                GovernanceExecutionGate::verify_envelope_with_reputation(
                    &envelope,
                    self.bft.validator_set(),
                    &self.human_registry,
                    self.bft.reputation_tracker(),
                    self.bft.min_reputation_bps(),
                    now,
                    self.max_attestation_age_secs,
                )?;

                let lease_id = self.next_lease_id(runtime_id, now);
                let issued_lease = GateDecisionLease::new_signed(
                    lease_id,
                    runtime_id.to_string(),
                    proposal.proposal_id.to_hex(),
                    evidence_hash.clone(),
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason: "Proposta padrão aprovada por quórum BFT e envelope verificado."
                            .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(evidence_hash.clone()),
                        error: None,
                    },
                    now,
                    now + self.lease_ttl_secs,
                    ledger_entry.entry_hash,
                    &self.signing_key,
                )?;
                (Some(envelope), Some(issued_lease))
            } else {
                (None, None)
            };

        let record = ProposalRecord {
            proposal: proposal.clone(),
            evidence_hash,
            is_protected,
            round,
            verdict: verdict.clone(),
            bft_state: bft_state.clone(),
            human_signatures: Vec::new(),
            human_quorum_certificate: None,
            human_attestations: Vec::new(),
            governance_envelope: governance_envelope.clone(),
        };
        self.proposals.insert(proposal.proposal_id, record);

        Ok(ProposalEvaluationResult {
            proposal_id: proposal.proposal_id.to_hex(),
            verdict,
            bft_state,
            human_signatures_collected: 0,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: None,
            lease,
            governance_envelope,
        })
    }

    /// Submits canonical `HumanQuorumAttestation`s from `arkhe-openclaw` for a pending proposal
    /// and seals a verified `SignedGovernanceEnvelope` once threshold + BFT commit are satisfied.
    pub fn submit_human_quorum_attestations(
        &mut self,
        runtime_id: &str,
        proposal_id_hex: &str,
        attestations: Vec<HumanQuorumAttestation>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        let now = current_unix_timestamp();
        let proposal_id = Digest32::from_hex(proposal_id_hex)
            .map_err(|_| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        let record = self
            .proposals
            .get(&proposal_id)
            .cloned()
            .ok_or_else(|| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        if record.verdict == ProposalVerdict::Rejected {
            return Err(GovernanceError::Lease(LeaseError::LeaseDenied {
                action: GateAction::Halt,
                reason: "Não é possível certificar proposta rejeitada por BFT.".to_string(),
            }));
        }

        let mut existing_signers: HashSet<String> = record
            .human_attestations
            .iter()
            .map(|a| a.signer_id.clone())
            .collect();
        let mut updated_attestations = record.human_attestations.clone();

        for att in attestations {
            if att.chain_id != self.human_registry.chain_id() {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::ChainIdMismatch {
                        expected: self.human_registry.chain_id().to_string(),
                        actual: att.chain_id,
                    },
                ));
            }
            if att.epoch != self.human_registry.epoch() {
                return Err(GovernanceError::Gate(GovernanceGateError::EpochMismatch {
                    expected: self.human_registry.epoch(),
                    actual: att.epoch,
                }));
            }
            if att.human_registry_hash != self.human_registry.human_registry_hash() {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::HumanRegistryHashMismatch {
                        expected: self.human_registry.human_registry_hash(),
                        actual: att.human_registry_hash,
                    },
                ));
            }
            if att.proposal_id != record.proposal.proposal_id {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::ProposalIdMismatch {
                        signer_id: att.signer_id,
                    },
                ));
            }
            if att.eval_verdict_hash != record.proposal.eval_verdict_hash {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::EvalVerdictHashMismatch {
                        signer_id: att.signer_id,
                    },
                ));
            }
            if att.scope != record.proposal.scope {
                return Err(GovernanceError::Gate(GovernanceGateError::ScopeMismatch {
                    signer_id: att.signer_id,
                    expected: record.proposal.scope,
                    actual: att.scope,
                }));
            }
            if !att.approved {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::AttestationNotApproved {
                        signer_id: att.signer_id,
                    },
                ));
            }
            if att.signed_at == 0 || att.signed_at > now {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::AttestationTimestampInvalid {
                        signer_id: att.signer_id,
                        signed_at: att.signed_at,
                        now,
                    },
                ));
            }
            if now.saturating_sub(att.signed_at) > self.max_attestation_age_secs {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::AttestationExpired {
                        signer_id: att.signer_id,
                        signed_at: att.signed_at,
                        now,
                        max_age_secs: self.max_attestation_age_secs,
                    },
                ));
            }

            let vk = self.human_registry.verifying_key(&att.signer_id)?;
            if att.signature.len() != 64 {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::MalformedSignature {
                        signer_id: att.signer_id,
                        expected: 64,
                        actual: att.signature.len(),
                    },
                ));
            }
            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&att.signature);
            let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            let digest = att.signing_digest()?;
            vk.verify_strict(digest.as_bytes(), &signature)
                .map_err(|_| {
                    GovernanceError::Gate(GovernanceGateError::InvalidSignature {
                        signer_id: att.signer_id.clone(),
                    })
                })?;

            if existing_signers.insert(att.signer_id.clone()) {
                self.ledger.append(
                    AuditEventType::HumanQuorumSignature,
                    &att.signer_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "signer_id": att.signer_id,
                        "signed_at": att.signed_at,
                    }),
                    now,
                )?;
                updated_attestations.push(att);
            }
        }

        let mut envelope = record.governance_envelope.clone();
        let mut lease = None;

        if updated_attestations.len() >= self.human_registry.threshold()
            && record.bft_state == BftRoundState::FinalizedCommit
        {
            if let Some(qc) = self
                .bft
                .quorum_certificate(&proposal_id, record.round)
                .cloned()
            {
                let sealed = SignedGovernanceEnvelope::seal(
                    self.bft.validator_set(),
                    &self.human_registry,
                    record.proposal.clone(),
                    qc,
                    updated_attestations.clone(),
                    now,
                    self.max_attestation_age_secs,
                )?;
                GovernanceExecutionGate::verify_envelope_with_reputation(
                    &sealed,
                    self.bft.validator_set(),
                    &self.human_registry,
                    self.bft.reputation_tracker(),
                    self.bft.min_reputation_bps(),
                    now,
                    self.max_attestation_age_secs,
                )?;

                let cert_entry = self.ledger.append(
                    AuditEventType::HumanQuorumCertified,
                    runtime_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "new_weights_cid": record.proposal.new_weights_cid,
                        "evidence_hash": record.evidence_hash,
                        "envelope_hash": sealed.envelope_hash.to_hex(),
                        "signers_count": updated_attestations.len(),
                        "threshold": self.human_registry.threshold(),
                    }),
                    now,
                )?;

                let lease_id = self.next_lease_id(runtime_id, now);
                let issued_lease = GateDecisionLease::new_signed(
                    lease_id,
                    runtime_id.to_string(),
                    proposal_id_hex.to_string(),
                    record.evidence_hash.clone(),
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason: "SignedGovernanceEnvelope verificado sob Invariante I-07."
                            .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(record.evidence_hash.clone()),
                        error: None,
                    },
                    now,
                    now + self.lease_ttl_secs,
                    cert_entry.entry_hash,
                    &self.signing_key,
                )?;

                envelope = Some(sealed);
                lease = Some(issued_lease);
            }
        }

        let collected = updated_attestations.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_attestations = updated_attestations;
        stored.governance_envelope = envelope.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_registry.threshold(),
            human_quorum_certificate: stored.human_quorum_certificate.clone(),
            lease,
            governance_envelope: envelope,
        })
    }

    /// Verifies a self-contained `SignedGovernanceEnvelope` offline via `GovernanceExecutionGate`
    /// against this engine's pinned `ValidatorSet`, `HumanQuorumRegistry`, and BFT reputation floor.
    pub fn verify_governance_envelope(
        &mut self,
        runtime_id: &str,
        envelope: &SignedGovernanceEnvelope,
        now_override: Option<u64>,
    ) -> Result<GovernanceExecutionPermit, GovernanceError> {
        let now = now_override.unwrap_or_else(current_unix_timestamp);
        let permit = GovernanceExecutionGate::verify_envelope_with_reputation(
            envelope,
            self.bft.validator_set(),
            &self.human_registry,
            self.bft.reputation_tracker(),
            self.bft.min_reputation_bps(),
            now,
            self.max_attestation_age_secs,
        )?;
        self.ledger.append(
            AuditEventType::HumanQuorumCertified,
            runtime_id,
            json!({
                "proposal_id": permit.proposal_id.to_hex(),
                "envelope_hash": permit.envelope_hash.to_hex(),
                "scope": format!("{:?}", permit.scope),
                "verdict": format!("{:?}", permit.verdict),
                "verified_human_signers": permit.verified_human_signers,
            }),
            now,
        )?;
        Ok(permit)
    }

    /// Submits human operator Ed25519 signatures for a pending `RequiresHumanQuorum` proposal.
    ///
    /// Once `>= human_quorum_threshold` distinct registered human operators provide valid
    /// Ed25519 signatures (and BFT has reached `FinalizedCommit`), the sidecar issues a
    /// signed `HumanQuorumCertificate` and a signed `GateDecisionLease`.
    pub fn submit_human_quorum_signatures(
        &mut self,
        runtime_id: &str,
        proposal_id_hex: &str,
        signatures: Vec<HumanQuorumSignature>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        let now = current_unix_timestamp();
        let proposal_id = Digest32::from_hex(proposal_id_hex)
            .map_err(|_| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        let record = self
            .proposals
            .get(&proposal_id)
            .cloned()
            .ok_or_else(|| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        if record.verdict == ProposalVerdict::Rejected {
            return Err(GovernanceError::Lease(LeaseError::LeaseDenied {
                action: GateAction::Halt,
                reason: "Não é possível certificar proposta rejeitada por BFT.".to_string(),
            }));
        }

        let mut existing_signers: HashSet<String> = record
            .human_signatures
            .iter()
            .map(|s| s.operator_id.clone())
            .collect();
        let mut updated_signatures = record.human_signatures.clone();

        for sig in signatures {
            let operator_key = self.human_operators.get(&sig.operator_id).ok_or_else(|| {
                GovernanceError::Lease(LeaseError::UnregisteredHumanOperator(
                    sig.operator_id.clone(),
                ))
            })?;

            let digest = HumanQuorumSignature::signing_digest(
                &sig.operator_id,
                &record.proposal,
                &record.evidence_hash,
            )?;
            verify_ed25519_hex(operator_key, digest.as_bytes(), &sig.signature_hex)?;

            if existing_signers.insert(sig.operator_id.clone()) {
                self.ledger.append(
                    AuditEventType::HumanQuorumSignature,
                    &sig.operator_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "operator_id": sig.operator_id,
                    }),
                    now,
                )?;
                updated_signatures.push(sig);
            }
        }

        let mut cert = record.human_quorum_certificate.clone();
        let mut lease = None;

        if updated_signatures.len() >= self.human_quorum_threshold
            && record.bft_state == BftRoundState::FinalizedCommit
        {
            let cert_entry = self.ledger.append(
                AuditEventType::HumanQuorumCertified,
                runtime_id,
                json!({
                    "proposal_id": proposal_id_hex,
                    "new_weights_cid": record.proposal.new_weights_cid,
                    "evidence_hash": record.evidence_hash,
                    "signers_count": updated_signatures.len(),
                    "threshold": self.human_quorum_threshold,
                }),
                now,
            )?;

            let issued_cert = HumanQuorumCertificate::new_signed(
                &record.proposal,
                record.evidence_hash.clone(),
                self.human_quorum_threshold,
                updated_signatures.clone(),
                now,
                cert_entry.entry_hash.clone(),
                &self.signing_key,
            )?;

            let lease_id = self.next_lease_id(runtime_id, now);
            let issued_lease = GateDecisionLease::new_signed(
                lease_id,
                runtime_id.to_string(),
                proposal_id_hex.to_string(),
                record.evidence_hash.clone(),
                GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "Quórum humano Ed25519 e BFT verificados sob Invariante I-07."
                        .to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(record.evidence_hash.clone()),
                    error: None,
                },
                now,
                now + self.lease_ttl_secs,
                cert_entry.entry_hash,
                &self.signing_key,
            )?;

            cert = Some(issued_cert);
            lease = Some(issued_lease);
        }

        let collected = updated_signatures.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_signatures = updated_signatures;
        stored.human_quorum_certificate = cert.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: cert,
            lease,
            governance_envelope: stored.governance_envelope.clone(),
        })
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
