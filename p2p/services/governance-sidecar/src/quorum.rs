use crate::constitutional::{ConstitutionalUpdatePackage, ConstitutionalVerifier};
use crate::gate::{
    GateAction, GateDecision, MetacognitiveGate, MetacognitiveProfile, VerificationOutcome,
};
use crate::lease::{GateDecisionLease, HumanQuorumCertificate, LeaseError, SidecarVerifier};
use crate::ledger::{AuditEventType, AuditLedger, LedgerError};
use crate::policy::AuthorityPolicyManifest;
use crate::promotion::{
    resolve_weight_payload, PromotionMetrics, PromotionRequest, PromotionTracker, WeightChunkStore,
};
use arkhe_agi_lean_bridge::{default_library_path, AgiKernelValidator, AuthorityStepDeltaBounds};
use arkhe_ann_spec::RsiEvidenceBundle;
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

pub const SIDECAR_CHAIN_ID: &str = "arkhe-governance-sidecar";
pub const SIDECAR_INITIAL_EPOCH: u64 = 1;

#[derive(Error, Debug)]
pub enum GovernanceError {
    #[error("Erro BFT: {0}")]
    Bft(#[from] BftError),
    #[error("Erro do portão de execução OpenClaw: {0}")]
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
    #[error("Política da autoridade inválida: {0}")]
    InvalidPolicy(String),
    #[error("Erro no upload de pesos: {0}")]
    WeightUpload(String),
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
    pub policy_manifest: Option<AuthorityPolicyManifest>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal: SelfImprovementProposal,
    pub evidence_hash: String,
    pub round: u64,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_attestations: Vec<HumanQuorumAttestation>,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
    pub execution_permit: Option<GovernanceExecutionPermit>,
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
    pub execution_permit: Option<GovernanceExecutionPermit>,
    pub lease: Option<GateDecisionLease>,
    #[serde(default)]
    pub governance_envelope: Option<SignedGovernanceEnvelope>,
}

/// Unified Rust governance authority embedding:
/// - `MetacognitiveGate` (L4 metacognitive & teleological enforcement)
/// - `BftConsensusSimulator` (`arkhe-openclaw`)
/// - `GovernanceExecutionGate` (`arkhe-openclaw`, fail-closed Invariant I-07)
/// - `verify_rsi_evidence_bundle` (`arkhe-ann-spec`)
/// - Append-only hash-chained `AuditLedger`
pub struct GovernanceEngine {
    signing_key: SigningKey,
    gate: MetacognitiveGate,
    execution_gate: GovernanceExecutionGate,
    validator_set: ValidatorSet,
    bft: BftConsensusSimulator,
    human_operators: HashMap<String, VerifyingKey>,
    human_registry: HumanQuorumRegistry,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    lease_ttl_secs: u64,
    ledger: AuditLedger,
    proposals: HashMap<Digest32, ProposalRecord>,
    lease_counter: u64,
    policy: AuthorityPolicyManifest,
    constitutional_verifier: ConstitutionalVerifier,
    promotion_tracker: PromotionTracker,
    chunk_store: WeightChunkStore,
    lean_kernel: Option<AgiKernelValidator>,
}

impl GovernanceEngine {
    pub fn new(config: GovernanceConfig) -> Result<Self, GovernanceError> {
        let execution_gate = GovernanceExecutionGate::new(
            config.human_operators.clone(),
            config.human_quorum_threshold,
        )?;
        let human_registry = HumanQuorumRegistry::new(
            SIDECAR_CHAIN_ID,
            SIDECAR_INITIAL_EPOCH,
            config.human_operators.clone(),
            config.human_quorum_threshold,
        )?;
        let policy = match config.policy_manifest {
            Some(manifest) => manifest,
            None => AuthorityPolicyManifest::with_trusted_pubkeys(config.trusted_telemetry_pubkeys),
        };
        policy.validate().map_err(GovernanceError::InvalidPolicy)?;

        let lean_kernel = if policy.require_lean_kernel {
            let expected_sha = policy.agi_kernel_sha256.as_deref().ok_or_else(|| {
                GovernanceError::InvalidPolicy(
                    "ARKHE_AGI_KERNEL_SHA256 obrigatório quando require_lean_kernel=true"
                        .to_string(),
                )
            })?;
            let lib_path = policy
                .agi_kernel_lib_path
                .clone()
                .unwrap_or_else(default_library_path);
            let validator = AgiKernelValidator::load_from_path_with_sha256(&lib_path, expected_sha)
                .map_err(|e| {
                    GovernanceError::InvalidPolicy(format!(
                        "Falha ao carregar kernel Lean 4 verificado por SHA-256: {e}"
                    ))
                })?;
            Some(validator)
        } else if let (Some(expected_sha), Some(lib_path)) = (
            policy.agi_kernel_sha256.as_deref().filter(|s| !s.trim().is_empty()),
            policy.agi_kernel_lib_path.as_ref(),
        ) {
            let validator = AgiKernelValidator::load_from_path_with_sha256(lib_path, expected_sha)
                .map_err(|e| {
                    GovernanceError::InvalidPolicy(format!(
                        "Falha ao carregar kernel Lean 4 verificado por SHA-256: {e}"
                    ))
                })?;
            Some(validator)
        } else {
            None
        };

        let constitutional_verifier = ConstitutionalVerifier::new(
            policy.current_epoch,
            policy.constitutional_quorum,
            &policy.authorized_constitutional_verifiers,
        )
        .map_err(GovernanceError::InvalidPolicy)?;

        let validator_set = ValidatorSet::new(
            SIDECAR_CHAIN_ID,
            SIDECAR_INITIAL_EPOCH,
            config.validators,
            config.byzantine_nodes,
        )?;
        let bft = BftConsensusSimulator::new(validator_set.clone())?;
        let ledger = match config.ledger_path {
            Some(path) => AuditLedger::open(path)?,
            None => AuditLedger::in_memory(),
        };

        let gate = MetacognitiveGate::with_full_policy(
            policy.convergence_bounds,
            policy.max_grad_norm_fp,
            AuthorityStepDeltaBounds::from(policy.step_delta_bounds),
            policy.trusted_telemetry_pubkeys.clone(),
        );

        Ok(Self {
            signing_key: config.sidecar_signing_key,
            gate,
            execution_gate,
            validator_set,
            bft,
            human_operators: config.human_operators,
            human_registry,
            human_quorum_threshold: config.human_quorum_threshold,
            max_attestation_age_secs: DEFAULT_MAX_ATTESTATION_AGE_SECS,
            lease_ttl_secs: config.lease_ttl_secs.max(1),
            ledger,
            proposals: HashMap::new(),
            lease_counter: 0,
            policy,
            constitutional_verifier,
            promotion_tracker: PromotionTracker::default(),
            chunk_store: WeightChunkStore::default(),
            lean_kernel,
        })
    }

    pub fn policy_manifest(&self) -> &AuthorityPolicyManifest {
        &self.policy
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

    pub fn execution_gate(&self) -> &GovernanceExecutionGate {
        &self.execution_gate
    }

    pub fn verifier(&self) -> SidecarVerifier {
        SidecarVerifier::new(
            self.signing_key.verifying_key(),
            self.human_operators.clone(),
            self.human_quorum_threshold,
        )
        .with_chain_context(self.validator_set.chain_id(), self.validator_set.epoch())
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
        let decision = self.gate.enforce_with_lean_kernel(
            profile,
            constraint_outcomes,
            evidence_bundle,
            self.lean_kernel.as_ref(),
        );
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
                "policy_digest": self.policy.digest_hex(),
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

    /// Ingests a chunk of a large weight tensor payload so transfers stay within `MAX_IPC_FRAME_BYTES`.
    pub fn upload_weight_chunk(
        &mut self,
        upload_id: &str,
        chunk_index: usize,
        total_chunks: usize,
        chunk_hex: &str,
        expected_sha256: &str,
    ) -> Result<bool, GovernanceError> {
        self.chunk_store
            .ingest_chunk(upload_id, chunk_index, total_chunks, chunk_hex, expected_sha256)
            .map_err(GovernanceError::WeightUpload)
    }

    /// Verifies an `RsiEvidenceBundle` directly under the canonical authority policy manifest
    /// and returns a signed `GateDecisionLease` recorded in the audit ledger.
    pub fn verify_evidence_bundle_lease(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = match evidence_bundle {
            None => GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: "RsiEvidenceBundle obrigatório ausente.".to_string(),
                interrupt_signal: None,
                verdict: None,
                evidence_accumulator_hash: None,
                error: Some("missing_evidence_bundle".to_string()),
            },
            Some(bundle) => match self
                .gate
                .verify_evidence_bundle(bundle, self.lean_kernel.as_ref())
            {
                Ok(hash) => GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "RsiEvidenceBundle verificado pela autoridade Rust.".to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(hash),
                    error: None,
                },
                Err(err) => GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: None,
                    error: Some(err),
                },
            },
        };
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());
        let ledger_entry = self.ledger.append(
            AuditEventType::EvidenceVerification,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": self.policy.digest_hex(),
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

    /// Verifies a `ConstitutionalUpdatePackage` (with `GuardrailPolicyDelta` and
    /// `ConstitutionalEnvelope` bound into `update_hash`) and issues a signed `GateDecisionLease`.
    pub fn verify_constitutional_update_lease(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        package: &ConstitutionalUpdatePackage,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = match self.constitutional_verifier.verify_package(package) {
            Ok(update_hash) => {
                let hash_hex = hex::encode(update_hash);
                GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "Atualização constitucional verificada (INV-ARKHE-07/09/10/14/15/17)."
                        .to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(hash_hex),
                    error: None,
                }
            }
            Err(err) => GateDecision {
                allowed: false,
                action: GateAction::Rollback,
                reason: format!("Falha na verificação constitucional: {err}"),
                interrupt_signal: None,
                verdict: None,
                evidence_accumulator_hash: None,
                error: Some(err),
            },
        };
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());
        let ledger_entry = self.ledger.append(
            AuditEventType::ConstitutionalVerification,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": self.policy.digest_hex(),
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

    /// Unified RSI promotion verification: resolves weights (inline/content-addressed/chunked),
    /// recomputes `delta_norm`, `budget_ratio`, and reference-probe `forgetting_estimate` in Rust,
    /// verifies mandatory `RsiEvidenceBundle`, optional `ConstitutionalUpdatePackage`, and
    /// authority-owned Lean step-delta bounds, logs to `AuditLedger`, and returns a signed lease.
    pub fn evaluate_promotion(
        &mut self,
        req: PromotionRequest,
    ) -> Result<(GateDecisionLease, PromotionMetrics), GovernanceError> {
        let now = current_unix_timestamp();

        let before = match resolve_weight_payload(&req.weights_before, &mut self.chunk_store) {
            Ok(t) => t,
            Err(err) => {
                let metrics = PromotionMetrics {
                    status: "REJECTED_INVALID_METRICS".to_string(),
                    recomputed_delta_norm: None,
                    computed_budget_ratio: None,
                    computed_forgetting_estimate: None,
                    model_hash_before: Some(req.model_hash_before.clone()),
                    model_hash_after: None,
                    cumulative_delta_norm_after: 0.0,
                };
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    GateAction::Rollback,
                    format!("Falha ao resolver weights_before: {err}"),
                    Some(err),
                    metrics,
                    now,
                );
            }
        };

        let after = match resolve_weight_payload(&req.weights_after, &mut self.chunk_store) {
            Ok(t) => t,
            Err(err) => {
                let metrics = PromotionMetrics {
                    status: "REJECTED_INVALID_METRICS".to_string(),
                    recomputed_delta_norm: None,
                    computed_budget_ratio: None,
                    computed_forgetting_estimate: None,
                    model_hash_before: Some(req.model_hash_before.clone()),
                    model_hash_after: None,
                    cumulative_delta_norm_after: 0.0,
                };
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    GateAction::Rollback,
                    format!("Falha ao resolver weights_after: {err}"),
                    Some(err),
                    metrics,
                    now,
                );
            }
        };

        let metrics = match self.promotion_tracker.evaluate_weights_and_probes(
            &req,
            &before,
            &after,
            &self.policy,
        ) {
            Ok(m) => m,
            Err(rejected_metrics) => {
                let reason = format!("Promoção rejeitada: {}", rejected_metrics.status);
                let err_code = rejected_metrics.status.clone();
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    GateAction::Rollback,
                    reason,
                    Some(err_code),
                    rejected_metrics,
                    now,
                );
            }
        };

        // Mandatory RsiEvidenceBundle + optional profile/constraints verification.
        let evidence_hash = if let (Some(profile), Some(constraints)) =
            (&req.profile, &req.constraint_outcomes)
        {
            let gate_decision = self.gate.enforce_with_lean_kernel(
                profile,
                constraints,
                req.evidence_bundle.as_ref(),
                self.lean_kernel.as_ref(),
            );
            if !gate_decision.allowed {
                let mut rejected = metrics;
                rejected.status = "REJECTED_GATE_DENIED".to_string();
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    gate_decision.action,
                    gate_decision.reason,
                    gate_decision.error,
                    rejected,
                    now,
                );
            }
            gate_decision
                .evidence_accumulator_hash
                .unwrap_or_else(|| Digest32::ZERO.to_hex())
        } else {
            let Some(bundle) = req.evidence_bundle.as_ref() else {
                let mut rejected = metrics;
                rejected.status = "REJECTED_MISSING_EVIDENCE_BUNDLE".to_string();
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    GateAction::Rollback,
                    "RsiEvidenceBundle obrigatório ausente na promoção.".to_string(),
                    Some("missing_evidence_bundle".to_string()),
                    rejected,
                    now,
                );
            };
            match self
                .gate
                .verify_evidence_bundle(bundle, self.lean_kernel.as_ref())
            {
                Ok(h) => h,
                Err(err) => {
                    let mut rejected = metrics;
                    rejected.status = "REJECTED_INVALID_EVIDENCE_BUNDLE".to_string();
                    return self.finalize_promotion_decision(
                        &req.runtime_id,
                        &req.proposal_id,
                        &req.model_hash_before,
                        Digest32::ZERO.to_hex(),
                        false,
                        GateAction::Rollback,
                        format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                        Some(err),
                        rejected,
                        now,
                    );
                }
            }
        };

        if let Some(const_pkg) = &req.constitutional_update {
            if let Err(err) = self.constitutional_verifier.verify_package(const_pkg) {
                let mut rejected = metrics;
                rejected.status = "REJECTED_CONSTITUTIONAL_VIOLATION".to_string();
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    evidence_hash,
                    false,
                    GateAction::Rollback,
                    format!("Falha constitucional na promoção: {err}"),
                    Some(err),
                    rejected,
                    now,
                );
            }
        }

        self.promotion_tracker
            .commit_approval(&req.runtime_id, &req.proposal_id, &metrics);
        let checkpoint_digest = metrics
            .model_hash_after
            .clone()
            .unwrap_or_else(|| req.model_hash_before.clone());

        self.finalize_promotion_decision(
            &req.runtime_id,
            &req.proposal_id,
            &checkpoint_digest,
            evidence_hash,
            true,
            GateAction::Continue,
            "Promoção RSI autorizada pela autoridade Rust.".to_string(),
            None,
            metrics,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_promotion_decision(
        &mut self,
        runtime_id: &str,
        proposal_id: &str,
        checkpoint_digest: &str,
        evidence_hash: String,
        allowed: bool,
        action: GateAction,
        reason: String,
        error: Option<String>,
        metrics: PromotionMetrics,
        now: u64,
    ) -> Result<(GateDecisionLease, PromotionMetrics), GovernanceError> {
        let ledger_entry = self.ledger.append(
            AuditEventType::PromotionDecision,
            runtime_id,
            json!({
                "proposal_id": proposal_id,
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": self.policy.digest_hex(),
                "allowed": allowed,
                "action": action.as_str(),
                "status": metrics.status,
                "recomputed_delta_norm": metrics.recomputed_delta_norm,
                "computed_budget_ratio": metrics.computed_budget_ratio,
                "computed_forgetting_estimate": metrics.computed_forgetting_estimate,
                "reason": reason,
                "error": error,
            }),
            now,
        )?;
        let lease_id = self.next_lease_id(runtime_id, now);
        let decision = GateDecision {
            allowed,
            action,
            reason,
            interrupt_signal: None,
            verdict: None,
            evidence_accumulator_hash: if allowed {
                Some(evidence_hash.clone())
            } else {
                None
            },
            error,
        };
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
        Ok((lease, metrics))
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

    /// Submete uma `SelfImprovementProposal` com `RsiEvidenceBundle` opcional e votos BFT,
    /// delegando toda autorização de execução ao `GovernanceExecutionGate` (`arkhe-openclaw`).
    ///
    /// - Rejeita imediatamente propostas com `proposal_id` adulterado (`!proposal.verify_id()`)
    ///   ou `eval_verdict_hash == Digest32::ZERO`, registrando a rejeição no `AuditLedger`.
    /// - Deriva o escopo estritamente de `proposal.scope` (autenticado pelo `proposal_id`).
    /// - Para propostas `ProposalScope::Standard` com `QuorumCertificate` BFT válido, delega a
    ///   `GovernanceExecutionGate::authorize_execution` antes de emitir `GateDecisionLease`.
    /// - Para escopos protegidos (`ProtectedWeights`, `ConstitutionalAmendment`), nunca emite
    ///   lease apenas com BFT; exige atestados humanos Ed25519 via `submit_human_quorum_signatures`.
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
            let expected = proposal.compute_id();
            let err = GovernanceGateError::InvalidProposalId {
                expected,
                actual: proposal.proposal_id,
            };
            self.ledger.append(
                AuditEventType::ProposalSubmitted,
                runtime_id,
                json!({
                    "proposal_id": proposal.proposal_id.to_hex(),
                    "scope": format!("{:?}", proposal.scope),
                    "rejected_reason": err.to_string(),
                }),
                now,
            )?;
            return Err(GovernanceError::Gate(err));
        }

        if proposal.eval_verdict_hash == Digest32::ZERO {
            let err = GovernanceGateError::ZeroEvalVerdictHash;
            self.ledger.append(
                AuditEventType::ProposalSubmitted,
                runtime_id,
                json!({
                    "proposal_id": proposal.proposal_id.to_hex(),
                    "scope": format!("{:?}", proposal.scope),
                    "rejected_reason": err.to_string(),
                }),
                now,
            )?;
            return Err(GovernanceError::Gate(err));
        }

        let Some(bundle) = evidence_bundle else {
            let err = GovernanceError::InvalidEvidence(
                "RsiEvidenceBundle obrigatório ausente na submissão de proposta.".to_string(),
            );
            self.ledger.append(
                AuditEventType::ProposalSubmitted,
                runtime_id,
                json!({
                    "proposal_id": proposal.proposal_id.to_hex(),
                    "scope": format!("{:?}", proposal.scope),
                    "rejected_reason": err.to_string(),
                }),
                now,
            )?;
            return Err(err);
        };
        let evidence_hash = self
            .gate
            .verify_evidence_bundle(bundle, self.lean_kernel.as_ref())
            .map_err(GovernanceError::InvalidEvidence)?;
        if evidence_hash != proposal.eval_verdict_hash.to_hex() {
            return Err(GovernanceError::InvalidEvidence(
                "final_accumulator_hash do RsiEvidenceBundle diverge de proposal.eval_verdict_hash"
                    .to_string(),
            ));
        }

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
        let verdict = self
            .execution_gate
            .evaluate_verdict(&bft_state, proposal.scope);

        let ledger_entry = self.ledger.append(
            AuditEventType::ProposalSubmitted,
            runtime_id,
            json!({
                "proposal_id": proposal.proposal_id.to_hex(),
                "proposer_id": proposal.proposer_id,
                "new_weights_cid": proposal.new_weights_cid,
                "evidence_hash": evidence_hash,
                "scope": format!("{:?}", proposal.scope),
                "round": round,
                "bft_state": format!("{bft_state:?}"),
                "verdict": format!("{verdict:?}"),
            }),
            now,
        )?;

        let mut execution_permit = None;
        let mut lease = None;

        if !proposal.scope.requires_human_quorum() {
            if let Some(qc) = self.bft.quorum_certificate(&proposal.proposal_id, round) {
                if qc.approve {
                    let permit = self.execution_gate.authorize_execution(
                        &proposal,
                        qc,
                        &self.validator_set,
                        &[],
                        now,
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
                            reason:
                                "Proposta padrão autorizada por QuorumCertificate via GovernanceExecutionGate."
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
                    execution_permit = Some(permit);
                    lease = Some(issued_lease);
                }
            }
        }

        let record = ProposalRecord {
            proposal: proposal.clone(),
            evidence_hash,
            round,
            verdict: verdict.clone(),
            bft_state: bft_state.clone(),
            human_attestations: Vec::new(),
            human_quorum_certificate: None,
            execution_permit: execution_permit.clone(),
            governance_envelope: None,
        };
        self.proposals.insert(proposal.proposal_id, record);

        Ok(ProposalEvaluationResult {
            proposal_id: proposal.proposal_id.to_hex(),
            verdict,
            bft_state,
            human_signatures_collected: 0,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: None,
            execution_permit,
            lease,
            governance_envelope: None,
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
                        signer_id: att.signer_id,
                        expected: self.human_registry.chain_id().to_string(),
                        actual: att.chain_id,
                    },
                ));
            }
            if att.epoch != self.human_registry.epoch() {
                return Err(GovernanceError::Gate(GovernanceGateError::EpochMismatch {
                    signer_id: att.signer_id,
                    expected: self.human_registry.epoch(),
                    actual: att.epoch,
                }));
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
                        now_unix: now,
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
            execution_permit: stored.execution_permit.clone(),
            lease,
            governance_envelope: envelope,
        })
    }

    /// Submete atestados humanos Ed25519 (`HumanQuorumAttestation`) para uma proposta protegida.
    ///
    /// Valida cada atestado via `GovernanceExecutionGate::verify_attestation` e só emite
    /// `HumanQuorumCertificate` e `GateDecisionLease` após autorização bem-sucedida de
    /// `GovernanceExecutionGate::authorize_execution` com um `QuorumCertificate` BFT verificado.
    pub fn submit_human_quorum_signatures(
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
            if let Err(err) = self.execution_gate.verify_attestation(
                &record.proposal,
                &self.validator_set,
                &att,
                now,
            ) {
                self.ledger.append(
                    AuditEventType::HumanQuorumSignature,
                    &att.signer_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "signer_id": att.signer_id,
                        "rejected_reason": err.to_string(),
                    }),
                    now,
                )?;
                return Err(GovernanceError::Gate(err));
            }

            if existing_signers.insert(att.signer_id.clone()) {
                self.ledger.append(
                    AuditEventType::HumanQuorumSignature,
                    &att.signer_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "signer_id": att.signer_id,
                        "chain_id": att.chain_id,
                        "epoch": att.epoch,
                        "scope": format!("{:?}", att.scope),
                    }),
                    now,
                )?;
                updated_attestations.push(att);
            }
        }

        let mut cert = record.human_quorum_certificate.clone();
        let mut execution_permit = record.execution_permit.clone();
        let mut lease = None;

        if updated_attestations.len() >= self.human_quorum_threshold {
            if let Some(qc) = self
                .bft
                .quorum_certificate(&record.proposal.proposal_id, record.round)
            {
                let permit = match self.execution_gate.authorize_execution(
                    &record.proposal,
                    qc,
                    &self.validator_set,
                    &updated_attestations,
                    now,
                ) {
                    Ok(permit) => permit,
                    Err(err) => {
                        self.ledger.append(
                            AuditEventType::HumanQuorumCertified,
                            runtime_id,
                            json!({
                                "proposal_id": proposal_id_hex,
                                "rejected_reason": err.to_string(),
                            }),
                            now,
                        )?;
                        return Err(GovernanceError::Gate(err));
                    }
                };

                let cert_entry = self.ledger.append(
                    AuditEventType::HumanQuorumCertified,
                    runtime_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "new_weights_cid": record.proposal.new_weights_cid,
                        "evidence_hash": record.evidence_hash,
                        "scope": format!("{:?}", record.proposal.scope),
                        "signers_count": permit.verified_human_signers.len(),
                        "threshold": self.human_quorum_threshold,
                    }),
                    now,
                )?;

                let issued_cert = HumanQuorumCertificate::new_signed(
                    self.validator_set.chain_id().to_string(),
                    self.validator_set.epoch(),
                    &record.proposal,
                    record.evidence_hash.clone(),
                    self.human_quorum_threshold,
                    updated_attestations.clone(),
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
                        reason:
                            "Quórum humano Ed25519 e QuorumCertificate BFT verificados via GovernanceExecutionGate (I-07)."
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
                execution_permit = Some(permit);
                lease = Some(issued_lease);
            }
        }

        let collected = updated_attestations.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_attestations = updated_attestations;
        stored.human_quorum_certificate = cert.clone();
        stored.execution_permit = execution_permit.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: cert,
            execution_permit,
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
