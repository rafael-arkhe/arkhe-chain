use crate::gate::{
    GateAction, GateDecision, L4GovernanceGate, MetacognitiveProfile, VerificationOutcome,
};
use crate::lease::{GateDecisionLease, HumanQuorumCertificate, LeaseError, SidecarVerifier};
use crate::ledger::{AuditEventType, AuditLedger, LedgerError};
use crate::receipt::{EvaluationReceipt, EvaluatorKeyRegistry, ReceiptError};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    RsiVerificationPolicy,
};
use arkhe_core::Digest32;
use arkhe_metacognition::{
    GateDecision as WeightGateDecision, GateLedgerEntry as WeightGateLedgerEntry,
    GatePolicy as WeightGatePolicy, GateProposal as WeightGateProposal,
    MetacognitiveGate as WeightMetacognitiveGate, WeightPayload,
};
use arkhe_openclaw::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, GovernanceExecutionGate,
    GovernanceExecutionPermit, GovernanceGateError, GovernanceVerificationContext,
    HumanQuorumAttestation, HumanQuorumRegistry, ProposalVerdict, ReplayProtectionStore,
    SelfImprovementProposal, SignedGovernanceEnvelope, ValidatorSet,
    DEFAULT_MAX_ATTESTATION_AGE_SECS,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const SIDECAR_CHAIN_ID: &str = "arkhe-governance-sidecar";
pub const SIDECAR_INITIAL_EPOCH: u64 = 1;
pub const DEFAULT_WEIGHT_GATE_ID: &str = "default";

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
    #[error("Falha na verificação do recibo do avaliador: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("Erro no portão metacognitivo de pesos (MG-1..MG-7): {0}")]
    WeightGate(String),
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
    pub replay_journal_path: Option<PathBuf>,
    pub trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal: SelfImprovementProposal,
    pub evidence_hash: String,
    #[serde(default)]
    pub evidence_bundle: Option<RsiEvidenceBundle>,
    pub round: u64,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_attestations: Vec<HumanQuorumAttestation>,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
    pub execution_permit: Option<GovernanceExecutionPermit>,
    #[serde(default)]
    pub governance_envelope: Option<SignedGovernanceEnvelope>,
    #[serde(default)]
    pub evidence_bundle: Option<RsiEvidenceBundle>,
}

/// Repositório durável de proteção contra replay respaldado pelo `AuditLedger`
/// encadeado por hashes do `governance-sidecar`.
///
/// Reidrata todos os `(chain_id, proposal_id)` e `envelope_hash` consumidos na inicialização
/// a partir das entradas `AuditEventType::PermitConsumed` e persiste cada novo consumo de forma
/// atômica antes de atualizar os conjuntos em memória.
pub struct AuditLedgerReplayStore {
    ledger: Arc<Mutex<AuditLedger>>,
    consumed_proposals: HashSet<(String, Digest32)>,
    consumed_envelopes: HashSet<Digest32>,
}

impl AuditLedgerReplayStore {
    pub fn from_ledger(ledger: Arc<Mutex<AuditLedger>>) -> Result<Self, GovernanceError> {
        let mut consumed_proposals = HashSet::new();
        let mut consumed_envelopes = HashSet::new();

        {
            let guard = ledger.lock().map_err(|_| {
                GovernanceError::InvalidProposal(
                    "Falha ao adquirir bloqueio do AuditLedger durante reidratação de replay"
                        .to_string(),
                )
            })?;
            for entry in guard.entries() {
                if entry.event_type != AuditEventType::PermitConsumed {
                    continue;
                }
                let chain_id = entry
                    .payload
                    .get("chain_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        GovernanceError::Ledger(LedgerError::ChainIntegrityViolation {
                            sequence: entry.sequence,
                            reason: "entrada permit_consumed sem chain_id".to_string(),
                        })
                    })?;
                let proposal_id_hex = entry
                    .payload
                    .get("proposal_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        GovernanceError::Ledger(LedgerError::ChainIntegrityViolation {
                            sequence: entry.sequence,
                            reason: "entrada permit_consumed sem proposal_id".to_string(),
                        })
                    })?;
                let envelope_hash_hex = entry
                    .payload
                    .get("envelope_hash")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        GovernanceError::Ledger(LedgerError::ChainIntegrityViolation {
                            sequence: entry.sequence,
                            reason: "entrada permit_consumed sem envelope_hash".to_string(),
                        })
                    })?;
                let proposal_id = Digest32::from_hex(proposal_id_hex).map_err(|e| {
                    GovernanceError::Ledger(LedgerError::ChainIntegrityViolation {
                        sequence: entry.sequence,
                        reason: format!("proposal_id inválido em permit_consumed: {e}"),
                    })
                })?;
                let envelope_hash = Digest32::from_hex(envelope_hash_hex).map_err(|e| {
                    GovernanceError::Ledger(LedgerError::ChainIntegrityViolation {
                        sequence: entry.sequence,
                        reason: format!("envelope_hash inválido em permit_consumed: {e}"),
                    })
                })?;
                consumed_proposals.insert((chain_id.to_string(), proposal_id));
                consumed_envelopes.insert(envelope_hash);
            }
        }

        Ok(Self {
            ledger,
            consumed_proposals,
            consumed_envelopes,
        })
    }
}

impl ReplayProtectionStore for AuditLedgerReplayStore {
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

        {
            let mut guard = self.ledger.lock().map_err(|_| {
                GovernanceGateError::ReplayStoreError(
                    "bloqueio do AuditLedger corrompido ao registrar consumo".to_string(),
                )
            })?;
            guard
                .append(
                    AuditEventType::PermitConsumed,
                    "governance-sidecar",
                    json!({
                        "chain_id": chain_id,
                        "proposal_id": proposal_id.to_hex(),
                        "envelope_hash": envelope_hash.to_hex(),
                    }),
                    current_unix_timestamp(),
                )
                .map_err(|e| GovernanceGateError::ReplayStoreError(e.to_string()))?;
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

/// Resultado da avaliação de uma proposta de atualização de pesos (MG-1..MG-7).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WeightGateEvaluationResult {
    pub gate_id: String,
    pub decision: WeightGateDecision,
    pub active_model_hash: Option<String>,
    pub cumulative_delta_norm: f64,
    pub ledger_entry_hash: String,
}

/// Instantâneo somente leitura do estado de um portão de pesos hospedado no sidecar.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WeightGateStateSnapshot {
    pub gate_id: String,
    pub active_model_hash: Option<String>,
    pub cumulative_delta_norm: f64,
    pub policy: WeightGatePolicy,
    pub ledger: Vec<WeightGateLedgerEntry>,
}

/// Unified Rust governance authority embedding:
/// - `L4GovernanceGate` (L4 metacognitive & teleological enforcement)
/// - `BftConsensusSimulator` (`arkhe-openclaw`)
/// - `GovernanceExecutionGate` (`arkhe-openclaw`, fail-closed Invariant I-07)
/// - `verify_rsi_evidence_bundle` (`arkhe-ann-spec`)
/// - Append-only hash-chained `AuditLedger`
pub struct GovernanceEngine {
    signing_key: SigningKey,
    gate: L4GovernanceGate,
    execution_gate: GovernanceExecutionGate,
    validator_set: ValidatorSet,
    bft: BftConsensusSimulator,
    human_operators: HashMap<String, VerifyingKey>,
    human_registry: HumanQuorumRegistry,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    lease_ttl_secs: u64,
    ledger: Arc<Mutex<AuditLedger>>,
    proposals: HashMap<Digest32, ProposalRecord>,
    lease_counter: u64,
    convergence_bounds: ConvergenceBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

impl GovernanceEngine {
    pub fn new(config: GovernanceConfig) -> Result<Self, GovernanceError> {
        let ledger = match config.ledger_path {
            Some(path) => AuditLedger::open(path)?,
            None => AuditLedger::in_memory(),
        };
        let ledger = Arc::new(Mutex::new(ledger));
        let replay_store = AuditLedgerReplayStore::from_ledger(Arc::clone(&ledger))?;
        let execution_gate = GovernanceExecutionGate::with_replay_store(
            config.human_operators.clone(),
            config.human_quorum_threshold,
            replay_store,
        )?;
        let human_registry = HumanQuorumRegistry::new(
            SIDECAR_CHAIN_ID,
            SIDECAR_INITIAL_EPOCH,
            config.human_operators.clone(),
            config.human_quorum_threshold,
        )?;
        if config.trusted_telemetry_pubkeys.is_empty() {
            return Err(GovernanceError::InvalidEvidence(
                "Lista trusted_telemetry_pubkeys não pode ser vazia (fail-closed).".to_string(),
            ));
        }
        let trusted_telemetry_pubkeys = config.trusted_telemetry_pubkeys;
        let convergence_bounds = ConvergenceBounds::default();
        let validator_set = ValidatorSet::new(
            SIDECAR_CHAIN_ID,
            SIDECAR_INITIAL_EPOCH,
            config.validators,
            config.byzantine_nodes,
        )?;
        let bft = BftConsensusSimulator::new(validator_set.clone())?;

        Ok(Self {
            signing_key: config.sidecar_signing_key,
            gate: L4GovernanceGate::with_telemetry_policy(
                convergence_bounds,
                trusted_telemetry_pubkeys.clone(),
            ),
            weight_gates: HashMap::new(),
            execution_gate,
            validator_set,
            bft,
            human_operators: config.human_operators,
            human_registry,
            human_quorum_threshold: config.human_quorum_threshold,
            max_attestation_age_secs: DEFAULT_MAX_ATTESTATION_AGE_SECS,
            lease_ttl_secs: config.lease_ttl_secs.max(1),
            ledger,
            replay_journal,
            proposals: HashMap::new(),
            lease_counter: 0,
            convergence_bounds,
            trusted_telemetry_pubkeys,
        })
    }

    fn rsi_verification_policy(&self) -> RsiVerificationPolicy {
        let trusted_hex: Vec<String> = self
            .trusted_telemetry_pubkeys
            .iter()
            .map(|pk| pk.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        RsiVerificationPolicy::new(trusted_hex, self.convergence_bounds)
    }

    fn append_ledger(
        &self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<crate::ledger::AuditLedgerEntry, GovernanceError> {
        let mut guard = self.ledger.lock().map_err(|_| {
            GovernanceError::InvalidProposal(
                "Falha ao adquirir bloqueio do AuditLedger".to_string(),
            )
        })?;
        Ok(guard.append(event_type, runtime_id, payload, timestamp_unix)?)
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

    pub fn execution_gate(&self) -> &GovernanceExecutionGate<AuditLedgerReplayStore> {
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

    pub fn ledger(&self) -> MutexGuard<'_, AuditLedger> {
        self.ledger
            .lock()
            .expect("bloqueio do AuditLedger não deve estar envenenado")
    }

    pub fn replay_journal(&self) -> &GovernanceReplayJournal {
        &self.replay_journal
    }

    /// Constrói o snapshot canônico atual de reputação e validadores encarcerados.
    pub fn reputation_state_snapshot(&self) -> Result<ReputationStateSnapshot, GovernanceError> {
        Ok(self.bft.reputation_state_snapshot()?)
    }

    /// Constrói a política de verificação RSI vinculada às chaves de telemetria confiáveis.
    pub fn rsi_verification_policy(&self) -> RsiVerificationPolicy {
        let trusted_hex: Vec<String> = self
            .trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect();
        RsiVerificationPolicy::new(trusted_hex, self.convergence_bounds)
    }

    /// Verifica offline um `SignedGovernanceEnvelope` v2 contra o conjunto de validadores,
    /// registro humano e snapshot de reputação atuais do sidecar.
    pub fn verify_governance_envelope(
        &self,
        envelope: &SignedGovernanceEnvelope,
        now: u64,
    ) -> Result<GovernanceExecutionPermit, GovernanceError> {
        let snapshot = self.reputation_state_snapshot()?;
        Ok(GovernanceExecutionGate::verify_envelope(
            envelope,
            self.bft.validator_set(),
            &self.human_registry,
            &snapshot,
            self.bft.min_reputation_bps(),
            now,
            self.max_attestation_age_secs,
        )?)
    }

    /// Sela um envelope v2, verifica-o completamente contra o snapshot de reputação e
    /// registra `(chain_id, proposal_id, envelope_hash)` no diário SQLite WAL antes de
    /// emitir qualquer permissão ou lease.
    fn seal_verify_and_record_replay(
        &mut self,
        runtime_id: &str,
        proposal: &SelfImprovementProposal,
        qc: QuorumCertificate,
        attestations: Vec<HumanQuorumAttestation>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
        now: u64,
    ) -> Result<(SignedGovernanceEnvelope, GovernanceExecutionPermit), GovernanceError> {
        let bundle = evidence_bundle.ok_or(GovernanceError::MissingEvidenceBundle)?;
        let snapshot = self.bft.reputation_state_snapshot()?;
        let policy = self.rsi_verification_policy();

        let sealed = SignedGovernanceEnvelope::seal(
            self.bft.validator_set(),
            &self.human_registry,
            &snapshot,
            self.bft.min_reputation_bps(),
            &policy,
            bundle,
            proposal.clone(),
            qc,
            attestations,
            now,
            self.max_attestation_age_secs,
        )?;
        let permit = GovernanceExecutionGate::verify_envelope(
            &sealed,
            self.bft.validator_set(),
            &self.human_registry,
            &snapshot,
            self.bft.min_reputation_bps(),
            now,
            self.max_attestation_age_secs,
        )?;

        self.replay_journal.record_execution_permit(
            &sealed.chain_id,
            &sealed.proposal.proposal_id.to_hex(),
            &sealed.envelope_hash.to_hex(),
            sealed.epoch,
            now,
            runtime_id,
        )?;

        Ok((sealed, permit))
    }

    /// Configura o registro de chaves públicas confiáveis/revogadas do avaliador isolado.
    pub fn with_evaluator_keys(mut self, evaluator_keys: EvaluatorKeyRegistry) -> Self {
        *self.gate.evaluator_keys_mut() = evaluator_keys;
        self
    }

    /// Rotaciona chaves públicas do avaliador em tempo de execução sem recompilação.
    pub fn rotate_evaluator_keys(
        &mut self,
        new_trusted: Vec<[u8; 32]>,
        revoke: Vec<[u8; 32]>,
    ) -> Result<(), GovernanceError> {
        self.gate
            .evaluator_keys_mut()
            .rotate_keys(new_trusted, revoke)?;
        Ok(())
    }

    /// Revoga uma chave pública de avaliador imediatamente sem recompilação.
    pub fn revoke_evaluator_key(&mut self, pubkey: [u8; 32]) {
        self.gate.evaluator_keys_mut().revoke_key(pubkey);
    }

    fn next_lease_id(&mut self, runtime_id: &str, now: u64) -> String {
        self.lease_counter += 1;
        format!("lease-{runtime_id}-{now}-{}", self.lease_counter)
    }

    /// Evaluates an independently signed `EvaluationReceipt` bound to `checkpoint_digest`,
    /// records the decision together with `evaluator_receipt_hash` and `benchmark_suite_digest`
    /// in the hash-chained audit ledger, and returns a signed `GateDecisionLease`.
    pub fn evaluate_gate_attested(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        receipt: &EvaluationReceipt,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = self
            .gate
            .enforce_attested(checkpoint_digest, receipt, evidence_bundle);
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());

        let ledger_entry = self.append_ledger(
            AuditEventType::GateDecision,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "evaluator_receipt_hash": decision.evaluator_receipt_hash,
                "benchmark_suite_digest": decision.benchmark_suite_digest,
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
            .l4_gate
            .enforce(profile, constraint_outcomes, evidence_bundle);
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());

        let ledger_entry = self.append_ledger(
            AuditEventType::GateDecision,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "evaluator_receipt_hash": decision.evaluator_receipt_hash,
                "benchmark_suite_digest": decision.benchmark_suite_digest,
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

    /// Inicializa uma instância isolada e imutável de `arkhe_metacognition::MetacognitiveGate`
    /// para o `gate_id` informado. Falha em modo fail-closed se `gate_id` já existir (MG-6).
    pub fn init_weight_gate(
        &mut self,
        gate_id: &str,
        policy: WeightGatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
    ) -> Result<WeightGateStateSnapshot, GovernanceError> {
        let id = gate_id.trim();
        if id.is_empty() {
            return Err(GovernanceError::WeightGate(
                "gate_id não pode ser vazio".to_string(),
            ));
        }
        if self.weight_gates.contains_key(id) {
            return Err(GovernanceError::WeightGate(format!(
                "portão '{id}' já inicializado; política é imutável (MG-6)"
            )));
        }
        let gate =
            WeightMetacognitiveGate::with_policy(policy, initial_weights, initial_model_hash)
                .map_err(|e| GovernanceError::WeightGate(e.to_string()))?;
        let snapshot = WeightGateStateSnapshot {
            gate_id: id.to_string(),
            active_model_hash: gate.active_model_hash().map(ToString::to_string),
            cumulative_delta_norm: gate.cumulative_delta_norm(),
            policy: gate.policy().clone(),
            ledger: gate.ledger().to_vec(),
        };
        self.weight_gates.insert(id.to_string(), gate);
        Ok(snapshot)
    }

    /// Avalia uma proposta de atualização de pesos aplicando MG-1 a MG-7 no portão
    /// isolado do sidecar e persiste a decisão no `AuditLedger` encadeado por hash.
    pub fn evaluate_weight_proposal(
        &mut self,
        runtime_id: &str,
        gate_id: &str,
        proposal: &WeightGateProposal,
    ) -> Result<WeightGateEvaluationResult, GovernanceError> {
        let id = gate_id.trim();
        if id.is_empty() {
            return Err(GovernanceError::WeightGate(
                "gate_id não pode ser vazio".to_string(),
            ));
        }
        if id == DEFAULT_WEIGHT_GATE_ID && !self.weight_gates.contains_key(id) {
            self.weight_gates
                .insert(id.to_string(), WeightMetacognitiveGate::default());
        }
        let gate = self
            .weight_gates
            .get_mut(id)
            .ok_or_else(|| GovernanceError::WeightGate(format!("portão '{id}' não encontrado")))?;

        let decision = gate.evaluate_proposal(proposal);
        let active_model_hash = gate.active_model_hash().map(ToString::to_string);
        let cumulative_delta_norm = gate.cumulative_delta_norm();

        let now = current_unix_timestamp();
        let ledger_entry = self.ledger.append(
            AuditEventType::WeightGateDecision,
            runtime_id,
            json!({
                "gate_id": id,
                "proposal_id": proposal.proposal_id,
                "target_scope": proposal.target_scope,
                "approved": decision.approved,
                "status": decision.status,
                "recomputed_delta_norm": decision.recomputed_delta_norm,
                "model_hash_after": decision.model_hash_after,
                "cumulative_delta_norm": cumulative_delta_norm,
                "proof_hash": decision.proof_hash,
            }),
            now,
        )?;

        Ok(WeightGateEvaluationResult {
            gate_id: id.to_string(),
            decision,
            active_model_hash,
            cumulative_delta_norm,
            ledger_entry_hash: ledger_entry.entry_hash,
        })
    }

    /// Retorna o estado somente leitura e o ledger do portão de pesos `gate_id`.
    pub fn weight_gate_state(
        &self,
        gate_id: &str,
    ) -> Result<WeightGateStateSnapshot, GovernanceError> {
        let id = gate_id.trim();
        let gate = self
            .weight_gates
            .get(id)
            .ok_or_else(|| GovernanceError::WeightGate(format!("portão '{id}' não encontrado")))?;
        Ok(WeightGateStateSnapshot {
            gate_id: id.to_string(),
            active_model_hash: gate.active_model_hash().map(ToString::to_string),
            cumulative_delta_norm: gate.cumulative_delta_norm(),
            policy: gate.policy().clone(),
            ledger: gate.ledger().to_vec(),
        })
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
        let entry = self.append_ledger(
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
    /// - Para propostas `ProposalScope::Standard` com `QuorumCertificate` BFT válido, sela e
    ///   verifica um `SignedGovernanceEnvelope` v2, registra no diário SQLite WAL e só então emite `GateDecisionLease`.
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
            self.append_ledger(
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
            self.append_ledger(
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

        let evidence_hash = if let Some(bundle) = evidence_bundle {
            let rsi_policy = self.rsi_verification_policy();
            let acc = verify_rsi_evidence_bundle_with_policy(
                bundle,
                rsi_policy.policy_ceiling,
                rsi_policy.max_grad_norm_fp,
                Some(&rsi_policy.trusted_pubkeys),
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

        for vote in bft_votes {
            self.bft.cast_vote(vote.clone())?;
            self.append_ledger(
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

        let ledger_entry = self.append_ledger(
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
        let mut governance_envelope = None;
        let mut lease = None;
        let mut governance_envelope = None;

        if !proposal.scope.requires_human_quorum() {
            if let Some(qc) = self
                .bft
                .quorum_certificate(&proposal.proposal_id, round)
                .cloned()
            {
                if qc.approve {
                    let rsi_policy = self.rsi_verification_policy();
                    let rsi_evidence = evidence_bundle.map(|bundle| (bundle, &rsi_policy));
                    let permit = self.execution_gate.authorize_execution(
                        &proposal,
                        &qc,
                        &self.validator_set,
                        self.bft.reputation_tracker(),
                        self.bft.jailed_validators(),
                        self.bft.min_reputation_bps(),
                        rsi_evidence,
                        &[],
                        &ctx,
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
                                "Proposta padrão autorizada por SignedGovernanceEnvelope v2 e registrada no diário WAL."
                                    .to_string(),
                            interrupt_signal: None,
                            verdict: None,
                            evidence_accumulator_hash: Some(evidence_hash.clone()),
                            evaluator_receipt_hash: None,
                            benchmark_suite_digest: None,
                            error: None,
                        },
                        now,
                        now + self.lease_ttl_secs,
                        ledger_entry.entry_hash,
                        &self.signing_key,
                    )?;
                    execution_permit = Some(permit);
                    governance_envelope = Some(sealed);
                    lease = Some(issued_lease);
                    governance_envelope = Some(sealed);
                }
            }
        }

        let record = ProposalRecord {
            proposal: proposal.clone(),
            evidence_hash,
            evidence_bundle: evidence_bundle.cloned(),
            round,
            verdict: verdict.clone(),
            bft_state: bft_state.clone(),
            human_attestations: Vec::new(),
            human_quorum_certificate: None,
            execution_permit: execution_permit.clone(),
            governance_envelope: None,
            evidence_bundle: evidence_bundle.cloned(),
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
            governance_envelope,
        })
    }

    /// Submete atestados canônicos `HumanQuorumAttestation` do `arkhe-openclaw` para uma
    /// proposta pendente, sela e verifica um `SignedGovernanceEnvelope` v2 e registra o
    /// consumo no diário SQLite WAL antes de emitir `GovernanceExecutionPermit`,
    /// `HumanQuorumCertificate` e `GateDecisionLease`.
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
                self.append_ledger(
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
        let mut execution_permit = record.execution_permit.clone();
        let mut lease = None;

        if updated_attestations.len() >= self.human_registry.threshold()
            && record.bft_state == BftRoundState::FinalizedCommit
        {
            if let Some(qc) = self
                .bft
                .quorum_certificate(&proposal_id, record.round)
                .cloned()
            {
                let rsi_policy = self.rsi_verification_policy();
                let rsi_evidence = record
                    .evidence_bundle
                    .as_ref()
                    .map(|bundle| (bundle, &rsi_policy));
                let sealed = SignedGovernanceEnvelope::seal(
                    self.bft.validator_set(),
                    &self.human_registry,
                    record.proposal.clone(),
                    qc,
                    updated_attestations.clone(),
                    self.bft.reputation_tracker(),
                    self.bft.jailed_validators(),
                    self.bft.min_reputation_bps(),
                    rsi_evidence,
                    now,
                    self.max_attestation_age_secs,
                )?;
                self.execution_gate.verify_and_consume_envelope(
                    &sealed,
                    self.bft.validator_set(),
                    &self.human_registry,
                    self.bft.reputation_tracker(),
                    self.bft.jailed_validators(),
                    self.bft.min_reputation_bps(),
                    rsi_evidence,
                    now,
                )?;

                let cert_entry = self.append_ledger(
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
                        evaluator_receipt_hash: None,
                        benchmark_suite_digest: None,
                        error: None,
                    },
                    now,
                    now + self.lease_ttl_secs,
                    cert_entry.entry_hash,
                    &self.signing_key,
                )?;

                envelope = Some(sealed);
                execution_permit = Some(permit);
                lease = Some(issued_lease);
            }
        }

        let collected = updated_attestations.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_attestations = updated_attestations;
        stored.execution_permit = execution_permit.clone();
        stored.governance_envelope = envelope.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_registry.threshold(),
            human_quorum_certificate: stored.human_quorum_certificate.clone(),
            execution_permit,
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
                self.append_ledger(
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
                self.append_ledger(
                    AuditEventType::HumanQuorumSignature,
                    &att.signer_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "signer_id": att.signer_id,
                        "chain_id": att.chain_id,
                        "epoch": att.epoch,
                        "scope": format!("{:?}", att.scope),
                        "signed_at": att.signed_at,
                    }),
                    now,
                )?;
                updated_attestations.push(att);
            }
        }

        let mut envelope = record.governance_envelope.clone();
        let mut cert = record.human_quorum_certificate.clone();
        let mut execution_permit = record.execution_permit.clone();
        let mut governance_envelope = record.governance_envelope.clone();
        let mut lease = None;

        if updated_attestations.len() >= self.human_registry.threshold()
            && record.bft_state == BftRoundState::FinalizedCommit
        {
            if let Some(qc) = self
                .bft
                .quorum_certificate(&record.proposal.proposal_id, record.round)
                .cloned()
            {
                let rsi_policy = self.rsi_verification_policy();
                let rsi_evidence = record
                    .evidence_bundle
                    .as_ref()
                    .map(|bundle| (bundle, &rsi_policy));
                let permit = match self.execution_gate.authorize_execution(
                    &record.proposal,
                    &qc,
                    &self.validator_set,
                    self.bft.reputation_tracker(),
                    self.bft.jailed_validators(),
                    self.bft.min_reputation_bps(),
                    rsi_evidence,
                    &updated_attestations,
                    &ctx,
                    now,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        self.append_ledger(
                            AuditEventType::HumanQuorumCertified,
                            runtime_id,
                            json!({
                                "proposal_id": proposal_id_hex,
                                "rejected_reason": err.to_string(),
                            }),
                            now,
                        )?;
                        return Err(err);
                    }
                };

                let cert_entry = self.append_ledger(
                    AuditEventType::HumanQuorumCertified,
                    runtime_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "new_weights_cid": record.proposal.new_weights_cid,
                        "evidence_hash": record.evidence_hash,
                        "envelope_hash": sealed.envelope_hash.to_hex(),
                        "scope": format!("{:?}", record.proposal.scope),
                        "signers_count": permit.verified_human_signers.len(),
                        "threshold": self.human_registry.threshold(),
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
                            "SignedGovernanceEnvelope v2 verificado sob Invariante I-07 e registrado no diário WAL."
                                .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(record.evidence_hash.clone()),
                        evaluator_receipt_hash: None,
                        benchmark_suite_digest: None,
                        error: None,
                    },
                    now,
                    now + self.lease_ttl_secs,
                    cert_entry.entry_hash,
                    &self.signing_key,
                )?;

                cert = Some(issued_cert);
                execution_permit = Some(permit);
                governance_envelope = Some(sealed);
                lease = Some(issued_lease);
            }
        }

        let collected = updated_attestations.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_attestations = updated_attestations;
        stored.human_quorum_certificate = cert.clone();
        stored.execution_permit = execution_permit.clone();
        stored.governance_envelope = governance_envelope.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_registry.threshold(),
            human_quorum_certificate: cert,
            execution_permit,
            lease,
            governance_envelope,
        })
    }

    /// Alias compatível para `submit_human_quorum_attestations`.
    pub fn submit_human_quorum_signatures(
        &mut self,
        runtime_id: &str,
        proposal_id_hex: &str,
        attestations: Vec<HumanQuorumAttestation>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        self.submit_human_quorum_attestations(runtime_id, proposal_id_hex, attestations)
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
