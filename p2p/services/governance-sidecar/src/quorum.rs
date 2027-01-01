use crate::constitutional::{ConstitutionalUpdatePackage, ConstitutionalVerifier};
use crate::ep_quorum::{
    CanonicalEpQuorumVerifier, DeviceBoundSigner, EpQuorumError, EpQuorumGrant, EpQuorumVerifier,
    FullChainLeashProof, OffensiveTier, RiskTier, VerifiedEpQuorumGrant,
    WardenW1CapabilityBrokerGate,
};
use crate::gate::{
    GateAction, GateDecision, L4GovernanceGate, MetacognitiveProfile, VerificationOutcome,
};
use crate::lease::{GateDecisionLease, HumanQuorumCertificate, LeaseError, SidecarVerifier};
use crate::ledger::{
    AuditEventType, AuditLedger, LedgerError, LedgerHealthSnapshot, LedgerVerificationStatus,
};
use crate::policy::AuthorityPolicyManifest;
use crate::promotion::{
    resolve_weight_payload, PromotionMetrics, PromotionRequest, WeightChunkStore,
};
use crate::receipt::{EvaluationReceipt, EvaluatorKeyRegistry, ReceiptError};
use arkhe_agi_lean_bridge::{default_library_path, AgiKernelValidator, AuthorityStepDeltaBounds};
use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy};
use arkhe_core::Digest32;
use arkhe_crypto::{GatewayTrustPolicy, RsiAdmissionCertificate};
use arkhe_governance_journal::{GovernanceReplayJournal, ReplayJournalError};
use arkhe_metacognition::{
    evaluate_phi_c_boundary, Camada0ConstitutionAnchor, GateDecision as WeightGateDecision,
    GatePolicy as WeightGatePolicy, GateProposal as WeightGateProposal,
    LedgerEntry as WeightGateLedgerEntry, MetacognitiveGate as WeightMetacognitiveGate,
    PhiCBoundaryVerdict, WeightPayload,
};
use arkhe_openclaw::{
    AgentReputationTracker, BftError, BftRoundState, BftVote, GovernanceExecutionPermit,
    GovernanceGateError, HumanQuorumAttestation, HumanQuorumRegistry, L4GovernancePipeline,
    L4PipelineError, PipelineMemoryLimits, ProposalVerdict, ReplayProtectionStore,
    SelfImprovementProposal, SignedGovernanceEnvelope, ValidatorSet,
    DEFAULT_MAX_ATTESTATION_AGE_SECS, DEFAULT_MIN_VALIDATOR_BOND,
    DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const SIDECAR_CHAIN_ID: &str = "arkhe-governance-sidecar";
pub const SIDECAR_INITIAL_EPOCH: u64 = 1;
pub const DEFAULT_WEIGHT_GATE_ID: &str = "default";

/// Código canônico P2 para tentativa de contorno (bypass) de portão fail-closed.
pub const P2_CODE_BYPASS_ATTEMPT_DENIED: &str = "BYPASS_ATTEMPT_DENIED";
/// Código canônico P2 para rejeição na autorização do lado do alvo (target-side auth).
pub const P2_CODE_TARGET_AUTH_REJECTED: &str = "TARGET_AUTH_REJECTED";
/// Código canônico P2 para concessão, lease ou token revogado/expirado no momento do uso.
pub const P2_CODE_REVOKED_AT_USE: &str = "REVOKED_AT_USE";
/// Código canônico P2 para violação da fronteira de isolamento econômico (`ECON -.-> V4`).
pub const P2_CODE_ECON_ISOLATION_VIOLATION: &str = "ECON_ISOLATION_VIOLATION";
/// Código canônico P2 para falha de persistência ou integridade de ledger de auditoria.
pub const P2_CODE_LEDGER_PERSISTENCE_FAILURE: &str = "LEDGER_PERSISTENCE_FAILURE";

/// Lista completa e ordenada dos 5 códigos canônicos literais de P2.
pub const P2_CANONICAL_ERROR_CODES: [&str; 5] = [
    P2_CODE_BYPASS_ATTEMPT_DENIED,
    P2_CODE_TARGET_AUTH_REJECTED,
    P2_CODE_REVOKED_AT_USE,
    P2_CODE_ECON_ISOLATION_VIOLATION,
    P2_CODE_LEDGER_PERSISTENCE_FAILURE,
];

/// Enum canônico de códigos de erro fail-closed de P2 no `governance-sidecar` (`P4-R5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum P2CanonicalErrorCode {
    /// Tentativa de contorno (bypass) de portão ou contenção negada em modo fail-closed.
    BypassAttemptDenied,
    /// Autorização do lado do alvo (target-side auth) rejeitada em modo fail-closed.
    TargetAuthRejected,
    /// Concessão, lease ou token revogado/expirado no momento do uso.
    RevokedAtUse,
    /// Violação de isolamento econômico (`ECON -.-> V4`).
    EconIsolationViolation,
    /// Falha de persistência durável ou integridade no ledger de auditoria / WAL.
    LedgerPersistenceFailure,
}

impl P2CanonicalErrorCode {
    /// Retorna a string literal canônica exigida pelo contrato P2.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BypassAttemptDenied => P2_CODE_BYPASS_ATTEMPT_DENIED,
            Self::TargetAuthRejected => P2_CODE_TARGET_AUTH_REJECTED,
            Self::RevokedAtUse => P2_CODE_REVOKED_AT_USE,
            Self::EconIsolationViolation => P2_CODE_ECON_ISOLATION_VIOLATION,
            Self::LedgerPersistenceFailure => P2_CODE_LEDGER_PERSISTENCE_FAILURE,
        }
    }

    /// Converte uma string literal P2 conhecida em `P2CanonicalErrorCode`.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            P2_CODE_BYPASS_ATTEMPT_DENIED => Some(Self::BypassAttemptDenied),
            P2_CODE_TARGET_AUTH_REJECTED => Some(Self::TargetAuthRejected),
            P2_CODE_REVOKED_AT_USE => Some(Self::RevokedAtUse),
            P2_CODE_ECON_ISOLATION_VIOLATION => Some(Self::EconIsolationViolation),
            P2_CODE_LEDGER_PERSISTENCE_FAILURE => Some(Self::LedgerPersistenceFailure),
            _ => None,
        }
    }
}

impl std::fmt::Display for P2CanonicalErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Contrato de erro de runtime do `governance-sidecar` para emissão literal de códigos P2.
pub trait P2CanonicalError {
    /// Retorna o código canônico P2 associado ao erro.
    fn p2_canonical_code(&self) -> P2CanonicalErrorCode;

    /// Retorna a representação literal canônica do código P2.
    fn p2_code_str(&self) -> &'static str {
        self.p2_canonical_code().as_str()
    }
}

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
    #[error("Erro no diário SQLite de anti-replay: {0}")]
    ReplayJournal(#[from] ReplayJournalError),
    #[error("Política da autoridade inválida: {0}")]
    InvalidPolicy(String),
    #[error("Erro no upload de pesos: {0}")]
    WeightUpload(String),
    #[error("Erro no portão metacognitivo de pesos (MG-1..MG-7): {0}")]
    WeightGate(String),
    #[error("Erro de recibo do avaliador: {0}")]
    Receipt(#[from] ReceiptError),
    #[error("Erro do verificador P10 EP-QUORUM: {0}")]
    EpQuorum(#[from] EpQuorumError),
    #[error("Violação de isolamento econômico (ECON_ISOLATION_VIOLATION): {0}")]
    EconIsolationViolation(String),
}

impl P2CanonicalError for GovernanceError {
    fn p2_canonical_code(&self) -> P2CanonicalErrorCode {
        match self {
            Self::Ledger(err) => err.p2_canonical_code(),
            Self::ReplayJournal(_) => P2CanonicalErrorCode::LedgerPersistenceFailure,
            Self::Lease(err) => err.p2_canonical_code(),
            Self::EpQuorum(err) => err.p2_canonical_code(),
            Self::Gate(_) | Self::WeightGate(_) => P2CanonicalErrorCode::BypassAttemptDenied,
            Self::EconIsolationViolation(_) => P2CanonicalErrorCode::EconIsolationViolation,
            Self::Bft(_)
            | Self::ProposalNotFound(_)
            | Self::InvalidProposal(_)
            | Self::InvalidHumanQuorumConfig(_)
            | Self::InvalidEvidence(_)
            | Self::InvalidPolicy(_)
            | Self::WeightUpload(_)
            | Self::Receipt(_) => P2CanonicalErrorCode::TargetAuthRejected,
        }
    }
}

impl From<L4PipelineError> for GovernanceError {
    fn from(err: L4PipelineError) -> Self {
        match err {
            L4PipelineError::Bft(e) => GovernanceError::Bft(e),
            L4PipelineError::Gate(e) => GovernanceError::Gate(e),
            L4PipelineError::Reputation(e) => GovernanceError::InvalidProposal(e.to_string()),
            L4PipelineError::ProposalNotAdmitted(id) => {
                GovernanceError::InvalidProposal(format!("Proposta não admitida no pipeline: {id}"))
            }
            L4PipelineError::MissingQuorumCertificate { proposal_id, round } => {
                GovernanceError::InvalidProposal(format!(
                    "Certificado de quórum BFT ausente para {proposal_id} na rodada {round}"
                ))
            }
            L4PipelineError::InvalidMemoryLimits(reason) => GovernanceError::InvalidPolicy(
                format!("Limites de memória do pipeline L4 inválidos: {reason}"),
            ),
            L4PipelineError::ReputationProofCapacityExceeded { limit } => {
                GovernanceError::InvalidProposal(format!(
                    "Capacidade de provas de reputação aplicadas na época excedida (limite: {limit})"
                ))
            }
            L4PipelineError::AdmittedProposalCapacityExceeded { limit } => {
                GovernanceError::InvalidProposal(format!(
                    "Capacidade de propostas admitidas na época excedida (limite: {limit})"
                ))
            }
            L4PipelineError::InvalidTelemetryCapacity { capacity, max } => {
                GovernanceError::InvalidPolicy(format!(
                    "Capacidade de telemetria de peers inválida ({capacity}): deve estar em 1..={max}"
                ))
            }
        }
    }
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
    pub gateway_policy: GatewayTrustPolicy,
    pub policy_manifest: Option<AuthorityPolicyManifest>,
    /// Diretório-base permitido para leitura de arquivos `WeightPayload::ContentAddressed`.
    /// Quando `None`, payloads `ContentAddressed` falham fechados (fail-closed).
    pub allowed_weights_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal: SelfImprovementProposal,
    #[serde(default)]
    pub admission_certificates: Vec<RsiAdmissionCertificate>,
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
            const REHYDRATE_PAGE_SIZE: usize = 256;
            let guard = ledger.lock().map_err(|_| {
                GovernanceError::InvalidProposal(
                    "Falha ao adquirir bloqueio do AuditLedger durante reidratação de replay"
                        .to_string(),
                )
            })?;
            let mut cursor = 0u64;
            loop {
                let page = guard.list_entries(Some(cursor), Some(REHYDRATE_PAGE_SIZE))?;
                if page.is_empty() {
                    break;
                }
                for entry in &page {
                    cursor = entry.sequence;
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
                if page.len() < REHYDRATE_PAGE_SIZE {
                    break;
                }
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
/// - `arkhe_metacognition::MetacognitiveGate` (MG-1..MG-7 weight gating)
/// - `L4GovernancePipeline` (`arkhe-openclaw`, consenso BFT + portão fail-closed I-07)
/// - `verify_rsi_evidence_bundle` (`arkhe-ann-spec`)
/// - Append-only hash-chained `AuditLedger`
pub struct GovernanceEngine {
    signing_key: SigningKey,
    gate: L4GovernanceGate,
    weight_gates: HashMap<String, WeightMetacognitiveGate>,
    pipeline: L4GovernancePipeline<AuditLedgerReplayStore>,
    validator_set: ValidatorSet,
    human_operators: HashMap<String, VerifyingKey>,
    human_registry: HumanQuorumRegistry,
    human_quorum_threshold: usize,
    max_attestation_age_secs: u64,
    lease_ttl_secs: u64,
    ledger: Arc<Mutex<AuditLedger>>,
    ledger_verification_status: Arc<RwLock<LedgerVerificationStatus>>,
    replay_journal: Mutex<GovernanceReplayJournal>,
    proposals: HashMap<Digest32, ProposalRecord>,
    lease_counter: u64,
    policy: AuthorityPolicyManifest,
    constitutional_verifier: ConstitutionalVerifier,
    ep_quorum_verifier: CanonicalEpQuorumVerifier,
    promotion_weight_gates: HashMap<String, WeightMetacognitiveGate>,
    chunk_store: WeightChunkStore,
    allowed_weights_dir: Option<PathBuf>,
    lean_kernel: Option<AgiKernelValidator>,
    #[cfg(feature = "risc0-prover")]
    bft_proof_dispatcher: Option<Arc<crate::zk_prover::BftQuorumProofDispatcher>>,
}

impl GovernanceEngine {
    pub fn new(config: GovernanceConfig) -> Result<Self, GovernanceError> {
        let ledger = match config.ledger_path {
            Some(path) => AuditLedger::open(path)?,
            None => AuditLedger::in_memory(),
        };
        let initial_verification_status =
            LedgerVerificationStatus::valid(ledger.len(), ledger.head_hash().to_hex());
        let ledger = Arc::new(Mutex::new(ledger));
        let ledger_verification_status = Arc::new(RwLock::new(initial_verification_status));
        let replay_journal = Mutex::new(match config.replay_journal_path {
            Some(path) => GovernanceReplayJournal::open(path)?,
            None => GovernanceReplayJournal::in_memory()?,
        });
        let replay_store = AuditLedgerReplayStore::from_ledger(Arc::clone(&ledger))?;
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
        if policy.trusted_telemetry_pubkeys.is_empty() {
            return Err(GovernanceError::InvalidEvidence(
                "trusted_telemetry_pubkeys não pode ser vazio (fail-closed)".to_string(),
            ));
        }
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
            policy
                .agi_kernel_sha256
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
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
        let mut reputation_tracker = AgentReputationTracker::new();
        for pubkey in validator_set.validators().values() {
            reputation_tracker
                .enroll_validator(*pubkey, DEFAULT_MIN_VALIDATOR_BOND, 0)
                .map_err(|e| GovernanceError::InvalidProposal(e.to_string()))?;
            if let Some(rep) = reputation_tracker.get_mut(pubkey) {
                rep.record_success();
            }
        }
        let trusted_hex: Vec<String> = policy
            .trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect();
        let rsi_policy = RsiVerificationPolicy::new(trusted_hex, policy.convergence_bounds);
        let pipeline = L4GovernancePipeline::with_replay_store(
            validator_set.clone(),
            reputation_tracker,
            rsi_policy,
            DEFAULT_MIN_VALIDATOR_REPUTATION_BPS,
            config.human_operators.clone(),
            config.human_quorum_threshold,
            replay_store,
        )?
        .with_gateway_policy(config.gateway_policy.clone())
        .try_with_memory_limits(PipelineMemoryLimits::default())?;

        let gate = L4GovernanceGate::with_full_policy(
            policy.convergence_bounds,
            policy.max_grad_norm_fp,
            AuthorityStepDeltaBounds::from(policy.step_delta_bounds),
            policy.trusted_telemetry_pubkeys.clone(),
        );

        Ok(Self {
            signing_key: config.sidecar_signing_key,
            gate,
            weight_gates: HashMap::new(),
            pipeline,
            validator_set,
            human_operators: config.human_operators,
            human_registry,
            human_quorum_threshold: config.human_quorum_threshold,
            max_attestation_age_secs: DEFAULT_MAX_ATTESTATION_AGE_SECS,
            lease_ttl_secs: config.lease_ttl_secs.max(1),
            ledger,
            ledger_verification_status,
            replay_journal,
            proposals: HashMap::new(),
            lease_counter: 0,
            policy,
            constitutional_verifier,
            ep_quorum_verifier: CanonicalEpQuorumVerifier::empty(),
            promotion_weight_gates: HashMap::new(),
            chunk_store: WeightChunkStore::default(),
            allowed_weights_dir: config.allowed_weights_dir,
            lean_kernel,
            #[cfg(feature = "risc0-prover")]
            bft_proof_dispatcher: None,
        })
    }

    /// Injeta opcionalmente o despachante assíncrono RISC Zero 3.1.0 de provas de quórum BFT.
    #[cfg(feature = "risc0-prover")]
    pub fn with_bft_proof_dispatcher(
        mut self,
        dispatcher: Option<Arc<crate::zk_prover::BftQuorumProofDispatcher>>,
    ) -> Self {
        self.bft_proof_dispatcher = dispatcher;
        self
    }

    /// Retorna o despachante assíncrono RISC Zero 3.1.0 de provas de quórum BFT, se configurado.
    #[cfg(feature = "risc0-prover")]
    pub fn bft_proof_dispatcher(&self) -> Option<&Arc<crate::zk_prover::BftQuorumProofDispatcher>> {
        self.bft_proof_dispatcher.as_ref()
    }

    /// Configura o verificador P10 `EP-QUORUM` usado no fluxo de autorização do sidecar.
    pub fn with_ep_quorum_verifier(mut self, verifier: CanonicalEpQuorumVerifier) -> Self {
        self.ep_quorum_verifier = verifier;
        self
    }

    /// Registra um signatário *device-bound* confiável no verificador P10 `EP-QUORUM`.
    pub fn register_ep_quorum_signer(
        &mut self,
        signer: DeviceBoundSigner,
    ) -> Result<(), GovernanceError> {
        self.ep_quorum_verifier.register_signer(signer)?;
        Ok(())
    }

    /// Retorna referência somente leitura ao verificador P10 `EP-QUORUM` configurado.
    pub fn ep_quorum_verifier(&self) -> &CanonicalEpQuorumVerifier {
        &self.ep_quorum_verifier
    }

    /// Constrói um portão consumidor `Warden W1` / `CapabilityBroker` vinculado ao verificador
    /// P10 `EP-QUORUM` atual do motor de governança.
    pub fn warden_w1_capability_broker_gate(
        &self,
    ) -> WardenW1CapabilityBrokerGate<CanonicalEpQuorumVerifier> {
        WardenW1CapabilityBrokerGate::new(self.ep_quorum_verifier.clone())
    }

    /// Verifica uma concessão P10 `EP-QUORUM` (`R-I04..R-I06`, `R-I22..R-I24`), registra a decisão
    /// no `AuditLedger` encadeado por hash e emite um `GateDecisionLease` assinado pelo sidecar.
    pub fn authorize_ep_quorum_grant(
        &mut self,
        runtime_id: &str,
        grant: &EpQuorumGrant,
        now_unix: u64,
    ) -> Result<(VerifiedEpQuorumGrant, GateDecisionLease), GovernanceError> {
        match self.ep_quorum_verifier.verify_grant(grant, now_unix) {
            Ok(verified) => {
                let ledger_entry = self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "grant_id": verified.grant_id,
                        "action_id": verified.action_id,
                        "target_resource": verified.target_resource,
                        "risk_tier": verified.risk_tier,
                        "canonical_digest_hex": verified.canonical_digest_hex,
                        "verified_signers": verified.verified_signer_ids,
                        "expires_at_unix": verified.expires_at_unix,
                        "allowed": true,
                    }),
                    now_unix,
                )?;
                let lease_id = self.next_lease_id(runtime_id, now_unix);
                let lease_expires_at = now_unix
                    .saturating_add(self.lease_ttl_secs)
                    .min(verified.expires_at_unix);
                let lease = GateDecisionLease::new_signed(
                    lease_id,
                    runtime_id.to_string(),
                    verified.canonical_digest_hex.clone(),
                    verified.canonical_digest_hex.clone(),
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason: "Concessão P10 EP-QUORUM verificada (R-I04..R-I06, R-I22..R-I24)."
                            .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(verified.canonical_digest_hex.clone()),
                        benchmark_suite_digest: None,
                        evaluator_receipt_hash: None,
                        error: None,
                    },
                    now_unix,
                    lease_expires_at,
                    ledger_entry.entry_hash,
                    &self.signing_key,
                )?;
                Ok((verified, lease))
            }
            Err(err) => {
                self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "grant_id": grant.payload.grant_id,
                        "action_id": grant.payload.action_id,
                        "target_resource": grant.payload.target_resource,
                        "risk_tier": grant.payload.risk_tier,
                        "allowed": false,
                        "rejected_reason": err.to_string(),
                    }),
                    now_unix,
                )?;
                Err(GovernanceError::EpQuorum(err))
            }
        }
    }

    /// Autoriza um despacho protegido do consumidor `Warden W1` / `CapabilityBroker` aplicando
    /// validação de escopo/nível de risco e verificação P10 `EP-QUORUM` com auditoria fail-closed.
    pub fn authorize_warden_w1_capability_dispatch(
        &mut self,
        runtime_id: &str,
        capability_id: &str,
        target_resource: &str,
        required_tier: RiskTier,
        grant: Option<&EpQuorumGrant>,
        now_unix: u64,
    ) -> Result<(VerifiedEpQuorumGrant, GateDecisionLease), GovernanceError> {
        let broker_gate = self.warden_w1_capability_broker_gate();
        match broker_gate.authorize_dispatch(
            capability_id,
            target_resource,
            required_tier,
            grant,
            now_unix,
        ) {
            Ok(verified) => {
                let ledger_entry = self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "consumer": "warden_w1_capability_broker",
                        "grant_id": verified.grant_id,
                        "capability_id": capability_id,
                        "target_resource": target_resource,
                        "risk_tier": required_tier,
                        "canonical_digest_hex": verified.canonical_digest_hex,
                        "verified_signers": verified.verified_signer_ids,
                        "expires_at_unix": verified.expires_at_unix,
                        "allowed": true,
                    }),
                    now_unix,
                )?;
                let lease_id = self.next_lease_id(runtime_id, now_unix);
                let lease_expires_at = now_unix
                    .saturating_add(self.lease_ttl_secs)
                    .min(verified.expires_at_unix);
                let lease = GateDecisionLease::new_signed(
                    lease_id,
                    runtime_id.to_string(),
                    verified.canonical_digest_hex.clone(),
                    verified.canonical_digest_hex.clone(),
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason:
                            "Despacho Warden W1 / CapabilityBroker autorizado via P10 EP-QUORUM."
                                .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(verified.canonical_digest_hex.clone()),
                        benchmark_suite_digest: None,
                        evaluator_receipt_hash: None,
                        error: None,
                    },
                    now_unix,
                    lease_expires_at,
                    ledger_entry.entry_hash,
                    &self.signing_key,
                )?;
                Ok((verified, lease))
            }
            Err(err) => {
                self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "consumer": "warden_w1_capability_broker",
                        "capability_id": capability_id,
                        "target_resource": target_resource,
                        "risk_tier": required_tier,
                        "allowed": false,
                        "rejected_reason": err.to_string(),
                    }),
                    now_unix,
                )?;
                Err(GovernanceError::EpQuorum(err))
            }
        }
    }

    /// Autoriza um despacho protegido do consumidor `Warden W1` / `CapabilityBroker` com
    /// enforcement de `LEASH full-chain` (`R-I36`) e bound `Zombie` (`R-I37`) quando
    /// `offensive_tier == OffensiveTier::Critical`, registrando trilha fail-closed no `AuditLedger`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_warden_w1_offensive_dispatch(
        &mut self,
        runtime_id: &str,
        capability_id: &str,
        target_resource: &str,
        required_tier: RiskTier,
        offensive_tier: OffensiveTier,
        grant: Option<&EpQuorumGrant>,
        leash_proof: Option<&FullChainLeashProof>,
        now_unix: u64,
        now_ms: u64,
    ) -> Result<(VerifiedEpQuorumGrant, GateDecisionLease), GovernanceError> {
        let broker_gate = self.warden_w1_capability_broker_gate();
        match broker_gate.authorize_offensive_dispatch(
            capability_id,
            target_resource,
            required_tier,
            offensive_tier,
            grant,
            leash_proof,
            now_unix,
            now_ms,
        ) {
            Ok(verified) => {
                let ledger_entry = self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "consumer": "warden_w1_capability_broker",
                        "grant_id": verified.grant_id,
                        "capability_id": capability_id,
                        "target_resource": target_resource,
                        "risk_tier": required_tier,
                        "offensive_tier": offensive_tier,
                        "canonical_digest_hex": verified.canonical_digest_hex,
                        "verified_signers": verified.verified_signer_ids,
                        "expires_at_unix": verified.expires_at_unix,
                        "allowed": true,
                    }),
                    now_unix,
                )?;
                let lease_id = self.next_lease_id(runtime_id, now_unix);
                let lease_expires_at = now_unix
                    .saturating_add(self.lease_ttl_secs)
                    .min(verified.expires_at_unix);
                let lease = GateDecisionLease::new_signed(
                    lease_id,
                    runtime_id.to_string(),
                    verified.canonical_digest_hex.clone(),
                    verified.canonical_digest_hex.clone(),
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason:
                            "Despacho ofensivo Warden W1 / CapabilityBroker autorizado via P10 EP-QUORUM + LEASH full-chain."
                                .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(verified.canonical_digest_hex.clone()),
                        benchmark_suite_digest: None,
                        evaluator_receipt_hash: None,
                        error: None,
                    },
                    now_unix,
                    lease_expires_at,
                    ledger_entry.entry_hash,
                    &self.signing_key,
                )?;
                Ok((verified, lease))
            }
            Err(err) => {
                self.append_ledger(
                    AuditEventType::EpQuorumAuthorization,
                    runtime_id,
                    json!({
                        "consumer": "warden_w1_capability_broker",
                        "capability_id": capability_id,
                        "target_resource": target_resource,
                        "risk_tier": required_tier,
                        "offensive_tier": offensive_tier,
                        "allowed": false,
                        "rejected_reason": err.to_string(),
                    }),
                    now_unix,
                )?;
                Err(GovernanceError::EpQuorum(err))
            }
        }
    }

    pub fn policy_manifest(&self) -> &AuthorityPolicyManifest {
        &self.policy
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
        self.pipeline.validator_set()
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

    pub fn pipeline(&self) -> &L4GovernancePipeline<AuditLedgerReplayStore> {
        &self.pipeline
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
        self.pipeline.validator_set().total_nodes()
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

    pub(crate) fn ledger_arc(&self) -> Arc<Mutex<AuditLedger>> {
        Arc::clone(&self.ledger)
    }

    pub(crate) fn try_ledger(&self) -> Option<MutexGuard<'_, AuditLedger>> {
        self.ledger.try_lock().ok()
    }

    pub fn ledger_verification_status(&self) -> LedgerVerificationStatus {
        self.ledger_verification_status
            .read()
            .expect("bloqueio de leitura do LedgerVerificationStatus não deve estar envenenado")
            .clone()
    }

    pub fn ledger_verification_status_handle(&self) -> Arc<RwLock<LedgerVerificationStatus>> {
        Arc::clone(&self.ledger_verification_status)
    }

    pub fn set_ledger_verification_status(&self, status: LedgerVerificationStatus) {
        let mut guard = self
            .ledger_verification_status
            .write()
            .expect("bloqueio de escrita do LedgerVerificationStatus não deve estar envenenado");
        *guard = status;
    }

    /// Retorna um receptor `watch` somente leitura para o instantâneo de saúde do ledger.
    pub fn ledger_health_receiver(&self) -> tokio::sync::watch::Receiver<LedgerHealthSnapshot> {
        self.ledger().health_snapshot_receiver()
    }

    pub fn replay_journal(&self) -> MutexGuard<'_, GovernanceReplayJournal> {
        self.replay_journal
            .lock()
            .expect("bloqueio do GovernanceReplayJournal não deve estar envenenado")
    }

    /// Constrói a política de verificação RSI vinculada às chaves de telemetria confiáveis.
    pub fn rsi_verification_policy(&self) -> RsiVerificationPolicy {
        let trusted_hex: Vec<String> = self
            .policy
            .trusted_telemetry_pubkeys
            .iter()
            .map(hex::encode)
            .collect();
        RsiVerificationPolicy::new(trusted_hex, self.policy.convergence_bounds)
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

    /// Avalia um `EvaluationReceipt` atestado de forma independente junto com o `RsiEvidenceBundle`
    /// obrigatório, registra a decisão no ledger encadeado e retorna um `GateDecisionLease` assinado.
    pub fn evaluate_gate_attested(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        receipt: &EvaluationReceipt,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = self.gate.enforce_attested(
            checkpoint_digest,
            receipt,
            evidence_bundle,
            self.lean_kernel.as_ref(),
        );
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
        let decision = self.gate.enforce_with_lean_kernel(
            Some(checkpoint_digest),
            profile,
            constraint_outcomes,
            evidence_bundle,
            self.lean_kernel.as_ref(),
        );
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
            .ingest_chunk(
                upload_id,
                chunk_index,
                total_chunks,
                chunk_hex,
                expected_sha256,
            )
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
                benchmark_suite_digest: None,
                evaluator_receipt_hash: None,
                error: Some("missing_evidence_bundle".to_string()),
            },
            Some(bundle) => match self.gate.verify_evidence_bundle_for_checkpoint(
                bundle,
                Some(checkpoint_digest),
                self.lean_kernel.as_ref(),
            ) {
                Ok(hash) => GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "RsiEvidenceBundle verificado pela autoridade Rust.".to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(hash),
                    benchmark_suite_digest: None,
                    evaluator_receipt_hash: None,
                    error: None,
                },
                Err(err) => GateDecision {
                    allowed: false,
                    action: GateAction::Rollback,
                    reason: format!("Falha na verificação do RsiEvidenceBundle: {err}"),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: None,
                    benchmark_suite_digest: None,
                    evaluator_receipt_hash: None,
                    error: Some(err),
                },
            },
        };
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());
        let policy_digest = self
            .policy
            .try_digest_hex()
            .map_err(GovernanceError::InvalidPolicy)?;
        let ledger_entry = self.append_ledger(
            AuditEventType::EvidenceVerification,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": policy_digest,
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
        let decision = {
            let mut replay_journal = self
                .replay_journal
                .lock()
                .expect("bloqueio do GovernanceReplayJournal não deve estar envenenado");
            match self
                .constitutional_verifier
                .verify_package(package, &mut *replay_journal, now)
            {
                Ok(update_hash) => {
                    let hash_hex = hex::encode(update_hash);
                    GateDecision {
                        allowed: true,
                        action: GateAction::Continue,
                        reason:
                            "Atualização constitucional verificada (INV-ARKHE-07/09/10/14/15/17)."
                                .to_string(),
                        interrupt_signal: None,
                        verdict: None,
                        evidence_accumulator_hash: Some(hash_hex),
                        benchmark_suite_digest: None,
                        evaluator_receipt_hash: None,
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
                    benchmark_suite_digest: None,
                    evaluator_receipt_hash: None,
                    error: Some(err),
                },
            }
        };
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());
        let policy_digest = self
            .policy
            .try_digest_hex()
            .map_err(GovernanceError::InvalidPolicy)?;
        let ledger_entry = self.append_ledger(
            AuditEventType::ConstitutionalVerification,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": policy_digest,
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

    fn build_strict_weight_gate(
        policy: WeightGatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
        context: &str,
    ) -> Result<WeightMetacognitiveGate, GovernanceError> {
        let gate = WeightMetacognitiveGate::with_policy_strict(
            policy,
            initial_weights,
            initial_model_hash,
        )
        .map_err(|err| GovernanceError::WeightGate(err.to_string()))?;
        if !gate.constitutional_enforcement_mode().is_strict() {
            return Err(GovernanceError::WeightGate(format!(
                "FAIL_CLOSED: WeightMetacognitiveGate ({context}) exige modo Strict"
            )));
        }
        Ok(gate)
    }

    fn build_promotion_weight_gate(&self) -> Result<WeightMetacognitiveGate, GovernanceError> {
        let gate_policy = WeightGatePolicy::new(
            self.policy.max_delta_norm,
            self.policy.max_budget_ratio,
            self.policy.max_forgetting_tolerance,
            self.policy.max_cumulative_delta_norm,
            self.policy.delta_tolerance,
            self.policy.allowed_scopes.clone(),
        )
        .map_err(|err| {
            GovernanceError::InvalidPolicy(format!(
                "Política do WeightMetacognitiveGate inválida na promoção: {err}"
            ))
        })?;
        Self::build_strict_weight_gate(gate_policy, None, None, "promoção")
    }

    /// Unified RSI promotion verification: resolves weights (inline/content-addressed/chunked),
    /// delegates constitutional (`Φ_C` Gap-1 + Camada 0) and MG-1..MG-7 weight validation to a
    /// dedicated `arkhe_metacognition::MetacognitiveGate` in `Strict` mode, verifies mandatory
    /// `RsiEvidenceBundle`, optional `ConstitutionalUpdatePackage`, and authority-owned Lean
    /// step-delta bounds, logs to `AuditLedger`, and returns a signed lease.
    ///
    /// Contrato *fail-closed* de âncora Camada 0:
    /// - falha ao carregar a âncora constitucional embutida retorna `Err(GovernanceError::InvalidPolicy(...))`;
    /// - nunca grava `constitution_sha256: null` no `AuditLedger`.
    pub fn evaluate_promotion(
        &mut self,
        req: PromotionRequest,
    ) -> Result<(GateDecisionLease, PromotionMetrics), GovernanceError> {
        let now = current_unix_timestamp();
        let phi_c_verdict = evaluate_phi_c_boundary(req.phi_c);
        let constitution_sha256 = resolve_camada0_constitution_sha256()?;

        let before = match resolve_weight_payload(
            &req.weights_before,
            &mut self.chunk_store,
            self.allowed_weights_dir.as_deref(),
        ) {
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
                    phi_c_verdict,
                    constitution_sha256,
                    now,
                );
            }
        };

        let after = match resolve_weight_payload(
            &req.weights_after,
            &mut self.chunk_store,
            self.allowed_weights_dir.as_deref(),
        ) {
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
                    phi_c_verdict,
                    constitution_sha256,
                    now,
                );
            }
        };

        if !self.promotion_weight_gates.contains_key(&req.runtime_id) {
            let new_gate = self.build_promotion_weight_gate()?;
            self.promotion_weight_gates
                .insert(req.runtime_id.clone(), new_gate);
        }

        let weight_proposal = match req.to_weight_gate_proposal(&before, &after) {
            Ok(p) => p,
            Err(err) => {
                let current_cum = self
                    .promotion_weight_gates
                    .get(&req.runtime_id)
                    .map_or(0.0, WeightMetacognitiveGate::cumulative_delta_norm);
                let metrics = PromotionMetrics {
                    status: "REJECTED_INVALID_METRICS".to_string(),
                    recomputed_delta_norm: None,
                    computed_budget_ratio: None,
                    computed_forgetting_estimate: None,
                    model_hash_before: Some(req.model_hash_before.clone()),
                    model_hash_after: None,
                    cumulative_delta_norm_after: current_cum,
                };
                return self.finalize_promotion_decision(
                    &req.runtime_id,
                    &req.proposal_id,
                    &req.model_hash_before,
                    Digest32::ZERO.to_hex(),
                    false,
                    GateAction::Rollback,
                    format!("Falha ao adaptar PromotionRequest para WeightGateProposal: {err}"),
                    Some(err),
                    metrics,
                    phi_c_verdict,
                    constitution_sha256,
                    now,
                );
            }
        };

        let (weight_decision, snapshot_before, cumulative_after, computed_budget_ratio) = {
            let max_cum = self.policy.max_cumulative_delta_norm;
            let gate = self
                .promotion_weight_gates
                .get_mut(&req.runtime_id)
                .ok_or_else(|| {
                    GovernanceError::WeightGate(format!(
                        "portão de promoção não inicializado para runtime '{}'",
                        req.runtime_id
                    ))
                })?;
            if !gate.constitutional_enforcement_mode().is_strict() {
                return Err(GovernanceError::WeightGate(
                    "FAIL_CLOSED: WeightMetacognitiveGate de promoção fora do modo Strict"
                        .to_string(),
                ));
            }
            let snapshot_before = gate.capture_state();
            let prev_cum = gate.cumulative_delta_norm();
            let decision = gate.evaluate_proposal(&weight_proposal);
            let cum_after = gate.cumulative_delta_norm();
            let budget_ratio = decision.recomputed_delta_norm.map(|delta| {
                let projected = if decision.approved {
                    cum_after
                } else {
                    prev_cum + delta
                };
                projected / max_cum
            });
            (decision, snapshot_before, cum_after, budget_ratio)
        };

        let metrics = PromotionMetrics {
            status: weight_decision.status.clone(),
            recomputed_delta_norm: weight_decision.recomputed_delta_norm,
            computed_budget_ratio,
            computed_forgetting_estimate: weight_proposal.verified_forgetting_estimate,
            model_hash_before: weight_proposal.model_hash_before.clone(),
            model_hash_after: weight_decision.model_hash_after.clone(),
            cumulative_delta_norm_after: cumulative_after,
        };

        if !weight_decision.approved {
            let reason = format!("Promoção rejeitada: {}", metrics.status);
            let err_code = metrics.status.clone();
            return self.finalize_promotion_decision(
                &req.runtime_id,
                &req.proposal_id,
                &req.model_hash_before,
                Digest32::ZERO.to_hex(),
                false,
                GateAction::Rollback,
                reason,
                Some(err_code),
                metrics,
                phi_c_verdict,
                constitution_sha256,
                now,
            );
        }

        // Mandatory RsiEvidenceBundle + optional profile/constraints verification.
        let promotion_checkpoint_digest = metrics
            .model_hash_after
            .as_deref()
            .unwrap_or(req.model_hash_before.as_str());
        let evidence_hash =
            if let (Some(profile), Some(constraints)) = (&req.profile, &req.constraint_outcomes) {
                let gate_decision = self.gate.enforce_with_lean_kernel(
                    Some(promotion_checkpoint_digest),
                    profile,
                    constraints,
                    req.evidence_bundle.as_ref(),
                    self.lean_kernel.as_ref(),
                );
                if !gate_decision.allowed {
                    if let Some(gate) = self.promotion_weight_gates.get_mut(&req.runtime_id) {
                        let _ = gate.restore_state(snapshot_before);
                    }
                    let mut rejected = metrics;
                    rejected.status = "REJECTED_GATE_DENIED".to_string();
                    rejected.cumulative_delta_norm_after = self
                        .promotion_weight_gates
                        .get(&req.runtime_id)
                        .map_or(0.0, WeightMetacognitiveGate::cumulative_delta_norm);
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
                        phi_c_verdict,
                        constitution_sha256,
                        now,
                    );
                }
                gate_decision
                    .evidence_accumulator_hash
                    .unwrap_or_else(|| Digest32::ZERO.to_hex())
            } else {
                let Some(bundle) = req.evidence_bundle.as_ref() else {
                    if let Some(gate) = self.promotion_weight_gates.get_mut(&req.runtime_id) {
                        let _ = gate.restore_state(snapshot_before);
                    }
                    let mut rejected = metrics;
                    rejected.status = "REJECTED_MISSING_EVIDENCE_BUNDLE".to_string();
                    rejected.cumulative_delta_norm_after = self
                        .promotion_weight_gates
                        .get(&req.runtime_id)
                        .map_or(0.0, WeightMetacognitiveGate::cumulative_delta_norm);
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
                        phi_c_verdict,
                        constitution_sha256,
                        now,
                    );
                };
                match self.gate.verify_evidence_bundle_for_checkpoint(
                    bundle,
                    Some(promotion_checkpoint_digest),
                    self.lean_kernel.as_ref(),
                ) {
                    Ok(h) => h,
                    Err(err) => {
                        if let Some(gate) = self.promotion_weight_gates.get_mut(&req.runtime_id) {
                            let _ = gate.restore_state(snapshot_before);
                        }
                        let mut rejected = metrics;
                        rejected.status = "REJECTED_INVALID_EVIDENCE_BUNDLE".to_string();
                        rejected.cumulative_delta_norm_after = self
                            .promotion_weight_gates
                            .get(&req.runtime_id)
                            .map_or(0.0, WeightMetacognitiveGate::cumulative_delta_norm);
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
                            phi_c_verdict,
                            constitution_sha256,
                            now,
                        );
                    }
                }
            };

        if let Some(const_pkg) = &req.constitutional_update {
            let verify_res = {
                let mut replay_journal = self
                    .replay_journal
                    .lock()
                    .expect("bloqueio do GovernanceReplayJournal não deve estar envenenado");
                self.constitutional_verifier
                    .verify_package(const_pkg, &mut *replay_journal, now)
            };
            if let Err(err) = verify_res {
                if let Some(gate) = self.promotion_weight_gates.get_mut(&req.runtime_id) {
                    let _ = gate.restore_state(snapshot_before);
                }
                let mut rejected = metrics;
                rejected.status = "REJECTED_CONSTITUTIONAL_VIOLATION".to_string();
                rejected.cumulative_delta_norm_after = self
                    .promotion_weight_gates
                    .get(&req.runtime_id)
                    .map_or(0.0, WeightMetacognitiveGate::cumulative_delta_norm);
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
                    phi_c_verdict,
                    constitution_sha256,
                    now,
                );
            }
        }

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
            phi_c_verdict,
            constitution_sha256,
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
        phi_c_verdict: PhiCBoundaryVerdict,
        constitution_sha256: &str,
        now: u64,
    ) -> Result<(GateDecisionLease, PromotionMetrics), GovernanceError> {
        let policy_digest = self
            .policy
            .try_digest_hex()
            .map_err(GovernanceError::InvalidPolicy)?;
        let ledger_entry = self.append_ledger(
            AuditEventType::PromotionDecision,
            runtime_id,
            json!({
                "proposal_id": proposal_id,
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "policy_digest": policy_digest,
                "allowed": allowed,
                "action": action.as_str(),
                "status": metrics.status,
                "recomputed_delta_norm": metrics.recomputed_delta_norm,
                "computed_budget_ratio": metrics.computed_budget_ratio,
                "computed_forgetting_estimate": metrics.computed_forgetting_estimate,
                "phi_c_verdict": phi_c_verdict,
                "constitution_sha256": constitution_sha256,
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
            benchmark_suite_digest: None,
            evaluator_receipt_hash: None,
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
        let gate = Self::build_strict_weight_gate(policy, initial_weights, initial_model_hash, id)?;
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
    ///
    /// Contrato *fail-closed* de âncora Camada 0:
    /// - falha ao carregar a âncora constitucional embutida retorna `Err(GovernanceError::InvalidPolicy(...))`;
    /// - nunca grava `constitution_sha256: null` no `AuditLedger`.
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
            let default_gate =
                Self::build_strict_weight_gate(WeightGatePolicy::default(), None, None, id)?;
            self.weight_gates.insert(id.to_string(), default_gate);
        }
        let gate = self
            .weight_gates
            .get_mut(id)
            .ok_or_else(|| GovernanceError::WeightGate(format!("portão '{id}' não encontrado")))?;
        if !gate.constitutional_enforcement_mode().is_strict() {
            return Err(GovernanceError::WeightGate(format!(
                "FAIL_CLOSED: WeightMetacognitiveGate '{id}' fora do modo Strict"
            )));
        }

        let phi_c_verdict = evaluate_phi_c_boundary(proposal.phi_c);
        let constitution_sha256 = resolve_camada0_constitution_sha256()?;

        let decision = gate.evaluate_proposal(proposal);
        let active_model_hash = gate.active_model_hash().map(ToString::to_string);
        let cumulative_delta_norm = gate.cumulative_delta_norm();

        let now = current_unix_timestamp();
        let ledger_entry = self.append_ledger(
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
                "phi_c": proposal.phi_c,
                "phi_c_verdict": phi_c_verdict,
                "declared_effect": proposal.declared_effect,
                "constitution_sha256": constitution_sha256,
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

    /// Submete uma `SelfImprovementProposal` com certificados de admissão de gateway,
    /// `RsiEvidenceBundle` opcional e votos BFT, delegando toda autorização de execução
    /// ao `GovernanceExecutionGate` (`arkhe-openclaw`).
    ///
    /// - Rejeita imediatamente propostas com `proposal_id` adulterado (`!proposal.verify_id()`)
    ///   ou `eval_verdict_hash == Digest32::ZERO`, registrando a rejeição no `AuditLedger`.
    /// - Deriva o escopo estritamente de `proposal.scope` (autenticado pelo `proposal_id`).
    /// - Para propostas `ProposalScope::Standard` com `QuorumCertificate` BFT válido, delega a
    ///   `GovernanceExecutionGate::authorize_execution_with_envelope` (selando e verificando um
    ///   `SignedGovernanceEnvelope` v2 registrado no diário SQLite WAL) antes de emitir `GateDecisionLease`.
    /// - Para escopos protegidos (`ProtectedWeights`, `ConstitutionalAmendment`), nunca emite
    ///   lease apenas com BFT; exige atestados humanos Ed25519 via `submit_human_quorum_signatures`.
    pub fn submit_proposal(
        &mut self,
        runtime_id: &str,
        proposal: SelfImprovementProposal,
        admission_certificates: Vec<RsiAdmissionCertificate>,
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

        let Some(bundle) = evidence_bundle else {
            let err = GovernanceError::InvalidEvidence(
                "RsiEvidenceBundle obrigatório ausente na submissão de proposta.".to_string(),
            );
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

        self.pipeline.admit_proposal(&proposal, bundle)?;

        for vote in bft_votes {
            self.pipeline.cast_vote(vote.clone())?;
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

        let bft_state = self
            .pipeline
            .evaluate_proposal(&proposal.proposal_id, round);
        let verdict = self
            .pipeline
            .proposal_verdict(&proposal.proposal_id, round)?;

        #[cfg(feature = "risc0-prover")]
        if let (Some(dispatcher), Some(qc)) = (
            &self.bft_proof_dispatcher,
            self.pipeline
                .quorum_certificate(&proposal.proposal_id, round)
                .cloned(),
        ) {
            if let Err(err) = dispatcher.try_enqueue_quorum_certificate(&self.validator_set, &qc) {
                tracing::warn!(
                    service = "governance-sidecar",
                    proposal_id = %proposal.proposal_id.to_hex(),
                    round,
                    error = %err,
                    "Falha ao enfileirar prova RISC Zero de certificado de quórum BFT"
                );
            }
        }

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

        if !proposal.scope.requires_human_quorum() {
            if let Some(qc) = self
                .pipeline
                .quorum_certificate(&proposal.proposal_id, round)
                .cloned()
            {
                if qc.approve {
                    let (sealed, permit) = self.pipeline.authorize_execution_with_envelope(
                        &proposal.proposal_id,
                        round,
                        &admission_certificates,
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
                }
            }
        }

        let record = ProposalRecord {
            proposal: proposal.clone(),
            admission_certificates,
            evidence_hash,
            evidence_bundle: evidence_bundle.cloned(),
            round,
            verdict: verdict.clone(),
            bft_state: bft_state.clone(),
            human_attestations: Vec::new(),
            human_quorum_certificate: None,
            execution_permit: execution_permit.clone(),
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

        if !record.proposal.verify_id() {
            return Err(GovernanceError::Gate(
                GovernanceGateError::InvalidProposalId {
                    expected: record.proposal.compute_id(),
                    actual: record.proposal.proposal_id,
                },
            ));
        }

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
            if att.new_weights_cid != record.proposal.new_weights_cid {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::NewWeightsCidMismatch {
                        signer_id: att.signer_id,
                        expected: record.proposal.new_weights_cid.clone(),
                        actual: att.new_weights_cid,
                    },
                ));
            }
            if att.description != record.proposal.description {
                return Err(GovernanceError::Gate(
                    GovernanceGateError::DescriptionMismatch {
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
            && self
                .pipeline
                .quorum_certificate(&proposal_id, record.round)
                .is_some()
        {
            let (sealed, permit) = self.pipeline.authorize_execution_with_envelope(
                &record.proposal.proposal_id,
                record.round,
                &record.admission_certificates,
                &updated_attestations,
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
                    reason: "SignedGovernanceEnvelope verificado sob Invariante I-07.".to_string(),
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
    /// `GovernanceExecutionGate::authorize_execution_with_envelope` com um `QuorumCertificate` BFT verificado.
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
            if let Err(err) =
                self.pipeline
                    .verify_attestation(&record.proposal.proposal_id, &att, now)
            {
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
                return Err(err.into());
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

        let mut cert = record.human_quorum_certificate.clone();
        let mut execution_permit = record.execution_permit.clone();
        let mut governance_envelope = record.governance_envelope.clone();
        let mut lease = None;

        if updated_attestations.len() >= self.human_registry.threshold()
            && record.bft_state == BftRoundState::FinalizedCommit
            && self
                .pipeline
                .quorum_certificate(&record.proposal.proposal_id, record.round)
                .is_some()
        {
            let (sealed, permit) = match self.pipeline.authorize_execution_with_envelope(
                &record.proposal.proposal_id,
                record.round,
                &record.admission_certificates,
                &updated_attestations,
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
                    return Err(err.into());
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
}

fn resolve_camada0_constitution_sha256_from<'a>(
    anchor: Result<&'a Camada0ConstitutionAnchor, &str>,
) -> Result<&'a str, GovernanceError> {
    anchor.map(|a| a.sha256.as_str()).map_err(|err| {
        GovernanceError::InvalidPolicy(format!(
            "FAIL_CLOSED: falha ao carregar âncora constitucional Camada 0: {err}"
        ))
    })
}

fn resolve_camada0_constitution_sha256() -> Result<&'static str, GovernanceError> {
    resolve_camada0_constitution_sha256_from(Camada0ConstitutionAnchor::embedded_cached())
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::promotion::{TensorData, WeightPayload as PromotionWeightPayload};
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use arkhe_metacognition::compute_weights_hash;

    fn test_signing_key(seed: u64) -> SigningKey {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        SigningKey::from_bytes(&bytes)
    }

    fn build_minimal_engine() -> GovernanceEngine {
        let mut validators = HashMap::new();
        for i in 0..4u64 {
            validators.insert(format!("val_{i}"), test_signing_key(10 + i).verifying_key());
        }
        let mut human_operators = HashMap::new();
        for i in 0..2u64 {
            human_operators.insert(format!("op_{i}"), test_signing_key(100 + i).verifying_key());
        }
        let gw_pqc = MlDsa65KeyPair::generate();
        let gw_ed = test_signing_key(500);
        let gateway_policy = GatewayTrustPolicy::single(GatewayTrustRoot {
            gateway_id: "gw-quorum-unit".to_string(),
            pqc_pubkey: gw_pqc.public,
            ed25519_pubkey: gw_ed.verifying_key().to_bytes(),
        });
        GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: test_signing_key(999),
            validators,
            byzantine_nodes: 1,
            human_operators,
            human_quorum_threshold: 2,
            lease_ttl_secs: 60,
            ledger_path: None,
            replay_journal_path: None,
            trusted_telemetry_pubkeys: vec![[0x42u8; 32]],
            gateway_policy,
            policy_manifest: None,
            allowed_weights_dir: None,
        })
        .expect("GovernanceEngine de teste deve inicializar")
    }

    #[test]
    fn evaluate_weight_proposal_and_promotion_anchor_constitution_sha256_fail_closed() {
        // 1. Erro ao carregar âncora Camada 0 deve falhar fechado com GovernanceError::InvalidPolicy
        //    (nunca engolir via .ok() nem produzir constitution_sha256: null).
        let err = resolve_camada0_constitution_sha256_from(Err("CONSTITUTION-v1.json corrompido"))
            .expect_err(
                "falha na âncora Camada 0 deve retornar Err(GovernanceError::InvalidPolicy)",
            );
        match err {
            GovernanceError::InvalidPolicy(msg) => {
                assert!(
                    msg.contains("FAIL_CLOSED") && msg.contains("CONSTITUTION-v1.json corrompido"),
                    "mensagem fail-closed esperada, obtida: {msg}"
                );
            }
            other => panic!("esperado GovernanceError::InvalidPolicy, obtido: {other:?}"),
        }

        // 2. Âncora embutida deve resolver via cache OnceLock com o mesmo ponteiro 'static.
        let expected_sha = resolve_camada0_constitution_sha256()
            .expect("âncora constitucional canônica deve resolver em cache");
        let expected_sha_again =
            resolve_camada0_constitution_sha256().expect("segunda resolução deve reutilizar cache");
        assert!(std::ptr::eq(expected_sha, expected_sha_again));
        assert!(!expected_sha.is_empty());

        // 3. Tanto evaluate_weight_proposal quanto evaluate_promotion devem gravar
        //    constitution_sha256 não-nulo e idêntico à âncora em cache no AuditLedger.
        let mut engine = build_minimal_engine();
        let before = WeightPayload::vector(vec![1.0, 0.0, 0.0, 0.0]);
        let after = WeightPayload::vector(vec![1.1, 0.0, 0.0, 0.0]);
        let hash_before = compute_weights_hash(&before).expect("hash de pesos válido");

        let wg_proposal = WeightGateProposal {
            proposal_id: "quorum-unit-wg-1".to_string(),
            delta_norm: 0.1,
            budget_ratio: 0.05,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(before),
            weights_after: Some(after),
            model_hash_before: Some(hash_before.clone()),
            target_scope: Some("lifelong_projector.encoder".to_string()),
            alignment_metrics: None,
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: Some(0.85),
            declared_effect: Some("run_tests".to_string()),
            target_jurisdiction: None,
        };
        let wg_res = engine
            .evaluate_weight_proposal("rt-quorum-unit", DEFAULT_WEIGHT_GATE_ID, &wg_proposal)
            .expect("evaluate_weight_proposal deve ancorar constitution_sha256");
        assert!(wg_res.decision.approved);

        let mut before_tensors = BTreeMap::new();
        before_tensors.insert(
            "__array__".to_string(),
            TensorData {
                shape: vec![4],
                data: vec![1.0, 0.0, 0.0, 0.0],
            },
        );
        let mut after_tensors = BTreeMap::new();
        after_tensors.insert(
            "__array__".to_string(),
            TensorData {
                shape: vec![4],
                data: vec![1.1, 0.0, 0.0, 0.0],
            },
        );
        let promo_req = PromotionRequest {
            runtime_id: "rt-quorum-unit".to_string(),
            proposal_id: "quorum-unit-promo-1".to_string(),
            target_scope: "lifelong_projector.encoder".to_string(),
            model_hash_before: hash_before,
            weights_before: PromotionWeightPayload::Inline {
                tensors: before_tensors,
            },
            weights_after: PromotionWeightPayload::Inline {
                tensors: after_tensors,
            },
            declared_delta_norm: Some(0.1),
            evidence_bundle: None,
            constitutional_update: None,
            reference_probes: None,
            profile: None,
            constraint_outcomes: None,
            phi_c: Some(0.85),
            declared_effect: Some("run_tests".to_string()),
        };
        let (lease, _metrics) = engine
            .evaluate_promotion(promo_req)
            .expect("evaluate_promotion deve executar e ancorar constitution_sha256");
        assert!(!lease.decision.allowed);

        let entries = engine
            .ledger()
            .list_entries(None, None)
            .expect("ledger de auditoria deve listar entradas");
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert_eq!(
                entry.payload["constitution_sha256"].as_str(),
                Some(expected_sha),
                "AuditLedger nunca deve gravar constitution_sha256=null: {:?}",
                entry.payload
            );
        }
    }

    #[test]
    fn governance_engine_propagates_default_pipeline_memory_limits_and_maps_capacity_errors() {
        let engine = build_minimal_engine();
        assert_eq!(
            engine.pipeline().memory_limits(),
            PipelineMemoryLimits::default()
        );

        let invalid_err: GovernanceError =
            L4PipelineError::InvalidMemoryLimits("max_peer_telemetry_samples=0".to_string()).into();
        assert!(matches!(invalid_err, GovernanceError::InvalidPolicy(_)));

        let proof_cap_err: GovernanceError =
            L4PipelineError::ReputationProofCapacityExceeded { limit: 2 }.into();
        assert!(matches!(proof_cap_err, GovernanceError::InvalidProposal(_)));

        let prop_cap_err: GovernanceError =
            L4PipelineError::AdmittedProposalCapacityExceeded { limit: 2 }.into();
        assert!(matches!(prop_cap_err, GovernanceError::InvalidProposal(_)));
    }
}
