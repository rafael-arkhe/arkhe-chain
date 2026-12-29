#![deny(unsafe_code)]

pub mod attestation;
pub mod behavioral_containment;
pub mod constitutional;
pub mod domain_evidence;
pub mod mcu_bridge;
pub mod motion_control;
pub mod photonic_telemetry_collector;
pub mod semantic_evidence;
pub mod warden_client;
use crate::kill_switch_model::{
    allows_actuation, decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome,
    SafetyCallerRole, REJECTED_AUTHORITY_VIOLATION,
};
pub use agi_gate::{
    AgiAuthorizationMetrics, AgiGateBackendKind, AgiGateBinding, AgiGateError, AgiInvariantGate,
};
use arkhe_core::{
    canonical::encode_value,
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, EpistemicClass, OperationClass,
    },
    evidence::EvidenceEnvelope,
    photonic::{
        FinalityReceipt, GnmiTelemetrySample, OpticalActType, OpticalCandidateAct,
        OpticalIoFingerprint, OpticalTelemetry, PhotonicDegradationTier, PhotonicEvidenceProvider,
        PhotonicEvidenceRecord, PhotonicExecutionOutcome, PhotonicFinalityError,
        PhotonicFinalitySink, PhotonicGovernedOutcome, PhotonicH5BundleV1, PhotonicH5GnmiView,
        PhotonicH5IoFingerprintView, PhotonicH5ReceiptView, PhotonicH5Ring6ChainView,
        PhotonicH5V1EnvelopeView, PhotonicIetfProfile, PhotonicPolicyEnvelope,
        PhotonicRejectionCode, RevocationState, GNMI_TELEMETRY_CADENCE_MS,
        MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS, MAX_PHOTONIC_EVIDENCE_RECORDS,
        MAX_PHOTONIC_REPLAY_ENTRIES, MAX_PHOTONIC_RING6_ESCALATIONS, PHOTONIC_H5_ANCHOR_DOMAIN,
        PHOTONIC_H5_BUNDLE_SCHEMA, PHOTONIC_RING6_CHAIN_DOMAIN, PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
        PHOTONIC_V1_H5_RECONCILIATION_ROUTE, RING6_PHOTONIC_ESCALATION_PATH,
        RING6_PHOTONIC_L2_L3_ESCALATION_PATH,
    },
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    ArkheInvariant, CanonicalEncode, Digest32, VerificationOutcome,
};
pub use arkhe_gate::{Capability, Decision as GateDecision, DenyReason, Gate as CapabilityGate};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
pub use arkhe_safety_protocol::CanonicalSafetyReceipt;
pub use attestation::{
    intersect_outcomes_fail_closed, AttestationError, AttestedAgiMetrics, AttestedAgiState,
    AttestedPerturbedState, AttestedRsiStepDelta, ConstitutionalAttestationPayload,
    SignedConstitutionalAttestation, CONSTITUTIONAL_ATTESTATION_DOMAIN,
    DEFAULT_ATTESTATION_WINDOW_SECS,
};
pub use behavioral_containment::{
    compose_max_levels, compose_state_and_response, detect_verbalized_caution, evaluate_ari,
    evaluate_prds, evaluate_tmd, max_containment_level, red_arkhe_v42_invariant_status,
    ActionRateAnomalySample, ActionSeverityClass, AriPolicy, BehavioralContainmentMachine,
    BehavioralContainmentPolicy, BehavioralTelemetrySnapshot, CautionEvent, CautionVerdict,
    CautionWithoutStopInput, ContainmentAuditRecord, ContainmentDecision, ContainmentError,
    ContainmentLevel, EnforcementResponse, ExecutionBand, ExecutionState,
    GovernanceThresholdProfile, OperationalPosture, PolicyScopeSample, PrdsPolicy,
    ReconciliationProof, RedArkheInvariantEntry, RedArkheInvariantStatus, TelemetryIntegritySample,
    TelemetrySignal, TmdPolicy, TripwireEvaluation, TripwireKind, TripwireSeverity,
    AUDIT_TARGET_V1, CANONICAL_THRESHOLD_PROFILE_ID, DEFAULT_ARI_THRESHOLD_BPS,
    DEFAULT_CAUTION_READONLY_BUDGET, DEFAULT_MAX_TELEMETRY_STALENESS_MS,
    DEFAULT_PRDS_THRESHOLD_BPS, DEFAULT_TMD_THRESHOLD_BPS, GOV2_MANDATE_ISSUER,
    MAX_AUDIT_LOG_ENTRIES, RED_ARKHE_V42_MATRIX_TOTAL, RED_ARKHE_V42_RESERVED_INVARIANTS,
};
pub use constitutional::{
    attach_constitutional_signals, constitution_effect_signal_entry, constitutional_signal_entries,
    default_constitutional_enforcer, evaluate_phi_c_boundary, phi_c_signal_entry,
    phi_c_verdict_to_outcome, strict_constitutional_enforcer, AntiExpansionVerifier,
    Camada0ConstitutionAnchor, ConfinementVerifier, ConstitutionalEnforcementMode,
    ConstitutionalTransitionCheck, EpistemicEconomicVerifier, GovernanceGateVerifier,
    NonPredatoryCheckResult, NonPredatoryViolation, PhiCBoundaryEvaluator, PhiCBoundaryVerdict,
    TcbEpistemicVerifier, CAMADA0_CONSTITUTION_PATH, CAMADA0_CONSTITUTION_POLICY_ID,
    CAMADA0_CONSTITUTION_SCHEMA, CAMADA0_CONSTITUTION_V1_JSON, CONSTITUTION_EFFECT_SIGNAL_PREFIX,
    DEFAULT_MAX_EPOCH_WINDOW_SECS, GAP1_LOWER, GAP1_UPPER, PHI_C_SIGNAL_PREFIX,
    PREDATORY_TRANSITION_TOKENS,
};
pub use constitutional_matrix::{
    ConstitutionalAuthorizationReceipt, ConstitutionalEnforcementMatrix, InvariantBinding,
    InvariantEvaluationRecord, MatrixCompletenessError, MatrixExecutionContext,
    VerifiedInvariantExecution, VerifierEngine,
};
pub use domain_evidence::{
    CompensationIndependenceEvidence, ConstitutionalDomainEvidence, DomainEvidenceAttestationError,
    DomainEvidencePayload, EconomicSeparationEvidence, GuardrailDiffIntegrityEvidence,
    IndependentRepairEvidence, SignedDomainEvidenceBundle, SupervisedReplicationBoundsEvidence,
    VerifiedDomainEvidence, DOMAIN_EVIDENCE_ATTESTATION_DOMAIN,
};
pub use host_telemetry::{
    HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
    TelemetryAttestationError, VerifiedHostTelemetry, HOST_TELEMETRY_ATTESTATION_DOMAIN,
};
pub use motion_control::{
    MotionControlCommand, MotionControlError, MotionControlKind, MotionController,
    VerifiedMotionOutput,
};
pub use safety_client::{
    from_protocol_estop_state, to_protocol_estop_state, PreDispatchActuatorCommand,
    PreDispatchClampResult, SafetyClientError, SafetyPlaneClient, SafetyPlaneStatus,
    SignedSafetyReceipt, UnixSocketSafetyPlaneClient, MAX_SAFETY_IPC_RESPONSE_BYTES,
};
pub use safety_lease::{
    derive_evm_proof_hash, encode_canonical_signing_bytes_v2, LeaseSignature, SafetyEpochLease,
    SafetyEpochLeaseVerifier, SafetyLeaseError, SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_SAFETY_LEASE_BUS_PATH, EVM_HEARTBEAT_PROOF_DOMAIN, GOLDEN_VECTORS_V2_JSON,
    SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION, SAFETY_LEASE_BUS_PATH_ENV,
};
pub use scope_enforcement::{
    DecisionProvenance, DeterministicScopeEnforcer, InverseActionSpec, ScopeDecisionKind,
    ScopeDenyReason, ScopeDispatchContext, ScopeEnforcer, ScopeEvaluationOutcome,
    ScopeEvaluationRequest, ScopePolicy, ScopeTier, SptTxnPayload, SptTxnReceipt,
    SPT_TXN_SCHEMA_VERSION,
};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub use warden_client::{
    UnixSocketWardenClient, WardenCapabilityChecker, WardenClient, DEFAULT_WARDEN_IPC_TIMEOUT_MS,
    WARDEN_SOCKET_ENV, WARDEN_TIMEOUT_MS_ENV,
};

/// Variável de ambiente que define o caminho do socket Unix do `arkhe-safety-daemon`.
pub const SAFETY_DAEMON_SOCKET_ENV: &str = "ARKHE_SAFETY_DAEMON_SOCKET";

/// Variável de ambiente opcional para configurar o timeout (em milissegundos) das chamadas IPC.
pub const SAFETY_DAEMON_TIMEOUT_MS_ENV: &str = "ARKHE_SAFETY_DAEMON_TIMEOUT_MS";

/// Timeout padrão (500 ms) para verificação de capacidade via IPC antes de falhar fechado.
pub const DEFAULT_SAFETY_IPC_TIMEOUT_MS: u64 = 500;

/// Tipo de evento canônico `V1`/`H5` para escalonamento de bias drift TFLN em Ring 6.
pub const PHOTONIC_RING6_BIAS_DRIFT_EVENT: &str = "photonic.ring6.bias_drift_escalation";

/// Registro de escalonamento fotônico em Ring 6 vinculado à folha ancorada no log `V1`/`H5` MMR.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PhotonicRing6Escalation {
    /// Novo `Candidate Act` emitido para governança explícita em Ring 6.
    pub act: OpticalCandidateAct,
    /// Hash BLAKE3 (32 bytes) do `EvidenceEnvelope` `V1`/`H5` ancorado no `MmrLog`.
    pub evidence_hash: [u8; 32],
    /// Índice da folha correspondente no `MmrLog` (`Frontier`) `V1`/`H5`.
    pub mmr_leaf_index: u64,
}

/// Trait assíncrono de verificação de capacidade externa (ex.: `arkhe-safety-daemon` via IPC).
#[async_trait::async_trait]
pub trait CapabilityChecker: Send + Sync {
    async fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision;
}

/// Cliente IPC sobre Unix domain socket (`SO_PEERCRED`) para consultar o `CapabilityGate`
/// do `arkhe-safety-daemon` fora do processo do runtime.
///
/// Qualquer falha de configuração, transporte, serialização, timeout ou recusa de UID
/// resulta em `GateDecision::Deny` (fail-closed).
#[derive(Debug, Clone)]
pub struct UnixSocketCapabilityChecker {
    socket_path: Option<PathBuf>,
    timeout: Duration,
    verifying_key: Option<ed25519_dalek::VerifyingKey>,
}

impl UnixSocketCapabilityChecker {
    pub fn new(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path: Some(socket_path),
            timeout,
            verifying_key: None,
        }
    }

    /// Constrói um cliente sem socket configurado que sempre falha fechado (`Deny`).
    pub fn unconfigured() -> Self {
        Self {
            socket_path: None,
            timeout: Duration::from_millis(DEFAULT_SAFETY_IPC_TIMEOUT_MS),
            verifying_key: None,
        }
    }

    /// Constrói o cliente a partir de `ARKHE_SAFETY_DAEMON_SOCKET` e
    /// `ARKHE_SAFETY_DAEMON_TIMEOUT_MS`. Quando a variável de socket não está
    /// configurada ou é vazia, retorna um cliente fail-closed.
    pub fn from_env() -> Self {
        let timeout_ms = std::env::var(SAFETY_DAEMON_TIMEOUT_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .unwrap_or(DEFAULT_SAFETY_IPC_TIMEOUT_MS);
        let socket_path = std::env::var(SAFETY_DAEMON_SOCKET_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let verifying_key = std::env::var("ARKHE_SAFETY_RECEIPT_VERIFYING_KEY_HEX")
            .ok()
            .and_then(|v| hex::decode(v.trim()).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|arr| ed25519_dalek::VerifyingKey::from_bytes(&arr).ok());
        Self {
            socket_path,
            timeout: Duration::from_millis(timeout_ms),
            verifying_key,
        }
    }

    /// Attaches the trusted Ed25519 verifying key for safety receipt validation (`CG-1`, `CG-5`).
    pub fn with_verifying_key(mut self, verifying_key: ed25519_dalek::VerifyingKey) -> Self {
        self.verifying_key = Some(verifying_key);
        self
    }

    pub fn verifying_key(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        self.verifying_key.as_ref()
    }

    pub fn socket_path(&self) -> Option<&PathBuf> {
        self.socket_path.as_ref()
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[cfg(unix)]
#[derive(serde::Serialize)]
struct IpcCheckCapabilityRequest<'a> {
    command: &'static str,
    principal: &'a str,
    action: &'a str,
    scope: &'a str,
    now: u64,
}

#[cfg(unix)]
#[derive(serde::Deserialize)]
struct IpcCheckCapabilityResponse {
    ok: bool,
    #[serde(default)]
    capability_decision: Option<IpcCapabilityDecision>,
}

#[cfg(unix)]
#[derive(serde::Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
enum IpcCapabilityDecision {
    Allow { action: String },
    Deny { reason: String },
}

#[async_trait::async_trait]
impl CapabilityChecker for UnixSocketCapabilityChecker {
    async fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision {
        #[cfg(not(unix))]
        {
            let _ = (principal, action, scope, now);
            return GateDecision::Deny {
                reason: DenyReason::NoCapability,
            };
        }

        #[cfg(unix)]
        {
            use tokio::io::AsyncWriteExt;
            use tokio::net::UnixStream;

            let Some(socket_path) = &self.socket_path else {
                return GateDecision::Deny {
                    reason: DenyReason::NoCapability,
                };
            };

            let req = IpcCheckCapabilityRequest {
                command: "check_capability",
                principal,
                action,
                scope,
                now,
            };
            let Ok(mut payload) = serde_json::to_vec(&req) else {
                return GateDecision::Deny {
                    reason: DenyReason::NoCapability,
                };
            };
            payload.push(b'\n');

            let fut = async {
                let mut stream = UnixStream::connect(socket_path).await.map_err(|_| ())?;
                stream.write_all(&payload).await.map_err(|_| ())?;
                let line = crate::safety_client::read_bounded_ipc_line_async(
                    stream,
                    MAX_SAFETY_IPC_RESPONSE_BYTES,
                )
                .await
                .map_err(|_| ())?;
                serde_json::from_str::<IpcCheckCapabilityResponse>(line.trim()).map_err(|_| ())
            };

            match tokio::time::timeout(self.timeout, fut).await {
                Ok(Ok(resp)) if resp.ok => match resp.capability_decision {
                    Some(IpcCapabilityDecision::Allow { action: allowed }) if allowed == action => {
                        GateDecision::Allow { action: allowed }
                    }
                    Some(IpcCapabilityDecision::Deny { reason }) if reason == "Expired" => {
                        GateDecision::Deny {
                            reason: DenyReason::Expired,
                        }
                    }
                    _ => GateDecision::Deny {
                        reason: DenyReason::NoCapability,
                    },
                },
                Ok(Ok(resp)) => match resp.capability_decision {
                    Some(IpcCapabilityDecision::Deny { reason }) if reason == "Expired" => {
                        GateDecision::Deny {
                            reason: DenyReason::Expired,
                        }
                    }
                    _ => GateDecision::Deny {
                        reason: DenyReason::NoCapability,
                    },
                },
                _ => GateDecision::Deny {
                    reason: DenyReason::NoCapability,
                },
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    Protected,
    Unprotected,
}

pub fn classify(t: &WorkIntentType) -> Classification {
    use WorkIntentType::*;
    match t {
        DraftDocument | QueryKnowledgeBase | Simulate => Classification::Unprotected,
        _ => Classification::Protected,
    }
}

/// Canonical `arkhe-gate` action name derived deterministically from a [`WorkIntentType`].
pub fn intent_action_name(t: &WorkIntentType) -> &'static str {
    use WorkIntentType::*;
    match t {
        Publish => "Publish",
        ApproveExpense => "ApproveExpense",
        Hire => "Hire",
        Fire => "Fire",
        SignContract => "SignContract",
        ReleaseSoftware => "ReleaseSoftware",
        DraftDocument => "DraftDocument",
        QueryKnowledgeBase => "QueryKnowledgeBase",
        Simulate => "Simulate",
        TriageReport => "TriageReport",
        AgentRegistration => "AgentRegistration",
        CommunityJoin => "CommunityJoin",
        CommunityPost => "CommunityPost",
        Implement => "Implement",
    }
}

/// Construct the canonical [`arkhe_gate::Capability`] matching a [`WorkIntent`] and [`PolicyBinding`].
pub fn capability_for_intent(
    intent: &WorkIntent,
    policy: &PolicyBinding,
    expires_at: u64,
) -> Capability {
    Capability {
        principal: intent.requested_by.clone(),
        action: intent_action_name(&intent.intent_type).to_string(),
        scope: policy.policy_id.clone(),
        expires_at,
    }
}

#[derive(Debug, Clone)]
pub enum AuthorizationDecision {
    Allow { authorization_ref: Digest32 },
    Reject { reason: String },
}

impl AuthorizationDecision {
    fn into_authorization_ref(self) -> Result<Digest32, Self> {
        match self {
            Self::Allow { authorization_ref } => Ok(authorization_ref),
            reject => Err(reject),
        }
    }
}

/// Capacidade máxima padrão de `ExecutionHandle`s `SINGLE_USE` retidos no conjunto anti-replay.
pub const DEFAULT_MAX_PHOTONIC_CONSUMED_HANDLES: usize = MAX_PHOTONIC_REPLAY_ENTRIES;

/// Capacidade máxima padrão de `nonce`s `SINGLE_USE` retidos no conjunto anti-replay.
pub const DEFAULT_MAX_PHOTONIC_CONSUMED_NONCES: usize = MAX_PHOTONIC_REPLAY_ENTRIES;

/// Capacidade máxima padrão de registros de evidência fotônica `V1`/`H5` retidos em memória.
pub const DEFAULT_MAX_PHOTONIC_EVIDENCE_RECORDS: usize = MAX_PHOTONIC_EVIDENCE_RECORDS;

/// Capacidade máxima padrão de escalonamentos fotônicos Ring 6 retidos em memória.
pub const DEFAULT_MAX_PHOTONIC_RING6_ESCALATIONS: usize = MAX_PHOTONIC_RING6_ESCALATIONS;

/// Limites estritos (fail-closed) de capacidade de memória (`O(C + K)`) para os conjuntos
/// anti-replay e filas de evidência/Ring 6 fotônicos do [`ContainmentGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhotonicCapacityLimits {
    /// Capacidade máxima de `consumed_photonic_handles`.
    pub max_consumed_handles: usize,
    /// Capacidade máxima de `consumed_photonic_nonces`.
    pub max_consumed_nonces: usize,
    /// Capacidade máxima de `photonic_evidence_records`.
    pub max_evidence_records: usize,
    /// Capacidade máxima de `ring6_photonic_escalations`.
    pub max_ring6_escalations: usize,
}

impl Default for PhotonicCapacityLimits {
    fn default() -> Self {
        Self {
            max_consumed_handles: DEFAULT_MAX_PHOTONIC_CONSUMED_HANDLES,
            max_consumed_nonces: DEFAULT_MAX_PHOTONIC_CONSUMED_NONCES,
            max_evidence_records: DEFAULT_MAX_PHOTONIC_EVIDENCE_RECORDS,
            max_ring6_escalations: DEFAULT_MAX_PHOTONIC_RING6_ESCALATIONS,
        }
    }
}

/// Conjunto anti-replay com capacidade máxima explícita e comportamento *fail-closed*
/// (`HashSet<String>`).
///
/// - Inserção, lookup e remoção (`remove()`) em `O(1)` amortizado, espaço estritamente
///   limitado em `O(C)` sem duplicação de chaves em heap.
/// - Nunca evicta silenciosamente um `nonce` ou `handle_id` dentro da mesma `policy_epoch`;
///   quando o teto `max_entries` é atingido, novas reservas falham fechado com
///   [`PhotonicRejectionCode::RejectedReplay`] até que ocorra rotação monotônica de `policy_epoch`.
#[derive(Debug)]
struct BoundedReplaySet {
    entries: HashSet<String>,
    max_entries: usize,
    active_policy_epoch: Option<u64>,
}

impl BoundedReplaySet {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashSet::new(),
            max_entries,
            active_policy_epoch: None,
        }
    }

    fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
    }

    fn reserve(
        &mut self,
        key: &str,
        policy_epoch: u64,
        kind: &str,
    ) -> Result<(), PhotonicFinalityError> {
        match self.active_policy_epoch {
            Some(prev_epoch) if policy_epoch > prev_epoch => {
                // Rotação monotônica de policy_epoch limpa a janela anterior com segurança
                // (atos de épocas antigas já são bloqueados por RejectedStalePolicy).
                self.entries.clear();
                self.active_policy_epoch = Some(policy_epoch);
            }
            None => {
                self.active_policy_epoch = Some(policy_epoch);
            }
            _ => {}
        }

        if self.entries.contains(key) {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!("replay detectado para {kind} '{key}' (SINGLE_USE)"),
            ));
        }

        if self.max_entries == 0 || self.entries.len() >= self.max_entries {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedReplay,
                format!(
                    "capacidade máxima do cache anti-replay fotônico ({}) atingida para {kind} na policy_epoch {} (fail-closed; requer rotação de policy_epoch)",
                    self.max_entries, policy_epoch
                ),
            ));
        }

        self.entries.insert(key.to_string());
        Ok(())
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

/// Guarda RAII fail-closed para reserva atômica pré-commit `SINGLE_USE` (`PHOT-I4`/`PHOT-G4`).
///
/// Mantém `(handle_id, nonce)` reservados em `consumed_photonic_handles` / `consumed_photonic_nonces`
/// antes de qualquer `.await` (`SafetyPlane::pre_dispatch`) e antes de `sink.commit_execution`.
/// Caso a operação falhe ou seja cancelada **antes** da atuação no sink, o `Drop` desfaz apenas
/// os identificadores reservados por esta instância. Assim que `disarm_before_actuation()` é
/// invocado imediatamente antes de `sink.commit_execution`, o consumo torna-se irreversível.
struct PhotonicSingleUseReservation<'a> {
    handles: &'a Mutex<BoundedReplaySet>,
    nonces: &'a Mutex<BoundedReplaySet>,
    policy_epoch: u64,
    reserved_handle: Option<String>,
    reserved_nonce: Option<String>,
    irreversible: bool,
}

impl<'a> PhotonicSingleUseReservation<'a> {
    fn reserve_nonce(
        handles: &'a Mutex<BoundedReplaySet>,
        nonces: &'a Mutex<BoundedReplaySet>,
        nonce: &str,
        policy_epoch: u64,
    ) -> Result<Self, PhotonicFinalityError> {
        let mut locked_nonces = nonces.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "lock de nonces fotônicos envenenado (fail-closed)",
            )
        })?;
        locked_nonces.reserve(nonce, policy_epoch, "nonce fotônico")?;
        Ok(Self {
            handles,
            nonces,
            policy_epoch,
            reserved_handle: None,
            reserved_nonce: Some(nonce.to_string()),
            irreversible: false,
        })
    }

    fn reserve_handle(&mut self, handle_id: &str) -> Result<(), PhotonicFinalityError> {
        let mut locked_handles = self.handles.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "lock de handles fotônicos envenenado (fail-closed)",
            )
        })?;
        locked_handles.reserve(handle_id, self.policy_epoch, "ExecutionHandle")?;
        self.reserved_handle = Some(handle_id.to_string());
        Ok(())
    }

    fn disarm_before_actuation(&mut self) {
        self.irreversible = true;
    }
}

impl Drop for PhotonicSingleUseReservation<'_> {
    fn drop(&mut self) {
        if self.irreversible {
            return;
        }
        if let Some(handle_id) = self.reserved_handle.take() {
            if let Ok(mut locked_handles) = self.handles.lock() {
                locked_handles.remove(&handle_id);
            }
        }
        if let Some(nonce) = self.reserved_nonce.take() {
            if let Ok(mut locked_nonces) = self.nonces.lock() {
                locked_nonces.remove(&nonce);
            }
        }
    }
}

/// Fila limitada com reserva atômica RAII de slots (`records.len() + reserved_slots <= max_capacity`).
///
/// Garante em `O(1)` de tempo e espaço que nenhuma chamada concorrente ultrapasse a capacidade
/// configurada durante operações assíncronas ou compostas (anti-TOCTOU fail-closed).
#[derive(Debug)]
struct BoundedSlotPool<T> {
    records: VecDeque<T>,
    reserved_slots: usize,
}

impl<T> BoundedSlotPool<T> {
    fn new() -> Self {
        Self {
            records: VecDeque::new(),
            reserved_slots: 0,
        }
    }

    fn reserve_slot(
        &mut self,
        max_capacity: usize,
        capacity_label: &str,
    ) -> Result<(), PhotonicFinalityError> {
        let used = self.records.len().saturating_add(self.reserved_slots);
        if used >= max_capacity {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                format!(
                    "FAIL_CLOSED: capacidade máxima {capacity_label} atingida ({used}/{max_capacity})"
                ),
            ));
        }
        self.reserved_slots += 1;
        Ok(())
    }

    fn release_reserved_slot(&mut self) {
        self.reserved_slots = self.reserved_slots.saturating_sub(1);
    }

    fn commit_reserved(&mut self, item: T) {
        debug_assert!(
            self.reserved_slots > 0,
            "commit_reserved exige slot previamente reservado"
        );
        self.reserved_slots = self.reserved_slots.saturating_sub(1);
        self.records.push_back(item);
    }
}

/// Guarda RAII fail-closed de reserva atômica de slot em [`BoundedSlotPool`].
///
/// Preserva o invariante `records.len() + reserved_slots <= max_capacity` entre a verificação
/// de capacidade e o commit efetivo. Caso a operação falhe ou seja cancelada antes do commit,
/// o `Drop` libera o slot reservado em `O(1)`.
struct PhotonicSlotReservation<'a, T> {
    pool: &'a Mutex<BoundedSlotPool<T>>,
    active: bool,
}

impl<'a, T> PhotonicSlotReservation<'a, T> {
    fn reserve(
        pool: &'a Mutex<BoundedSlotPool<T>>,
        max_capacity: usize,
        poison_msg: &str,
        capacity_label: &str,
    ) -> Result<Self, PhotonicFinalityError> {
        let mut locked = pool.lock().map_err(|_| {
            PhotonicFinalityError::new(PhotonicRejectionCode::RejectedInvalidReceipt, poison_msg)
        })?;
        locked.reserve_slot(max_capacity, capacity_label)?;
        Ok(Self { pool, active: true })
    }

    fn commit(mut self, item: T, poison_msg: &str) -> Result<(), PhotonicFinalityError> {
        let mut locked = self.pool.lock().map_err(|_| {
            PhotonicFinalityError::new(PhotonicRejectionCode::RejectedInvalidReceipt, poison_msg)
        })?;
        locked.commit_reserved(item);
        self.active = false;
        Ok(())
    }

    fn commit_locked(mut self, pool: &mut BoundedSlotPool<T>, item: T) {
        pool.commit_reserved(item);
        self.active = false;
    }
}

impl<T> Drop for PhotonicSlotReservation<'_, T> {
    fn drop(&mut self) {
        if self.active {
            if let Ok(mut locked) = self.pool.lock() {
                locked.release_reserved_slot();
            }
            self.active = false;
        }
    }
}

pub struct ContainmentGate<R: PolicyResolver> {
    resolver: R,
    capability_gate: CapabilityGate,
    enforce_capability_gate: bool,
    capability_checker: Option<Arc<dyn CapabilityChecker>>,
    safety_plane_client: Arc<dyn SafetyPlaneClient>,
    safety_state: EStopState,
    emergency_stop: bool,
    wasm_verifier: Result<wasm_verifier::WasmInvariantVerifier, String>,
    agi_gate: agi_gate::AgiGateBinding,
    telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    domain_evidence_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    constitutional_enforcer: ConstitutionalEnforcer,
    constitutional_matrix: ConstitutionalEnforcementMatrix,
    matrix_completeness: Result<(), MatrixCompletenessError>,
    attestation_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    max_attestation_window_secs: i64,
    photonic_finality_sink: Option<Arc<dyn PhotonicFinalitySink>>,
    photonic_policy_bundle: Option<photonic_policy::PhotonicPolicyBundleView>,
    photonic_evidence_provider: Option<Arc<dyn PhotonicEvidenceProvider>>,
    photonic_evidence_signer: Option<Arc<ed25519_dalek::SigningKey>>,
    photonic_mmr_frontier: Arc<Mutex<arkhe_verify_core::rbb::mmr::Frontier>>,
    photonic_evidence_records: Arc<Mutex<BoundedSlotPool<PhotonicEvidenceRecord>>>,
    consumed_photonic_handles: Arc<Mutex<BoundedReplaySet>>,
    consumed_photonic_nonces: Arc<Mutex<BoundedReplaySet>>,
    ring6_photonic_escalations: Arc<Mutex<BoundedSlotPool<PhotonicRing6Escalation>>>,
    photonic_capacity_limits: PhotonicCapacityLimits,
    behavioral_containment: behavioral_containment::BehavioralContainmentMachine,
}

impl<R: PolicyResolver> ContainmentGate<R> {
    pub fn new(resolver: R) -> Self {
        Self::with_external_safety_state(resolver, EStopState::Nominal)
    }

    /// Constrói um `ContainmentGate` exigindo na inicialização cobertura de 100% dos
    /// 18 invariantes constitucionais na matriz declarativa (falha fechado se incompleta).
    pub fn try_new_with_matrix(
        resolver: R,
        matrix: ConstitutionalEnforcementMatrix,
    ) -> Result<Self, MatrixCompletenessError> {
        matrix.validate_completeness()?;
        Ok(Self::new(resolver).with_constitutional_matrix(matrix))
    }

    /// Substitui a matriz declarativa de aplicação constitucional, reexecutando a checagem
    /// de completude fail-closed imediatamente.
    pub fn with_constitutional_matrix(mut self, matrix: ConstitutionalEnforcementMatrix) -> Self {
        self.matrix_completeness = matrix.validate_completeness();
        self.constitutional_matrix = matrix;
        self
    }

    /// Retorna a matriz declarativa de aplicação constitucional vinculada ao portão.
    pub fn constitutional_matrix(&self) -> &ConstitutionalEnforcementMatrix {
        &self.constitutional_matrix
    }

    /// Verifica se todos os 18 invariantes do manifesto constitucional possuem verificador fail-closed.
    pub fn check_constitutional_completeness(&self) -> Result<(), MatrixCompletenessError> {
        self.matrix_completeness.clone()
    }

    /// Construct a `ContainmentGate` with an explicit fail-closed `AgiGateBinding`.
    pub fn with_agi_gate(resolver: R, agi_gate: agi_gate::AgiGateBinding) -> Self {
        let constitutional_matrix = ConstitutionalEnforcementMatrix::canonical();
        let matrix_completeness = constitutional_matrix.validate_completeness();
        Self {
            resolver,
            capability_gate: CapabilityGate {
                capabilities: Vec::new(),
            },
            enforce_capability_gate: false,
            capability_checker: None,
            safety_plane_client: Arc::new(UnixSocketSafetyPlaneClient::unconfigured()),
            safety_state: EStopState::Nominal,
            emergency_stop: !allows_actuation(EStopState::Nominal),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate,
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: None,
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
            photonic_finality_sink: None,
            photonic_policy_bundle: None,
            photonic_evidence_provider: None,
            photonic_evidence_signer: None,
            photonic_mmr_frontier: Arc::new(Mutex::new(
                arkhe_verify_core::rbb::mmr::Frontier::default(),
            )),
            photonic_evidence_records: Arc::new(Mutex::new(BoundedSlotPool::new())),
            consumed_photonic_handles: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            consumed_photonic_nonces: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            ring6_photonic_escalations: Arc::new(Mutex::new(BoundedSlotPool::new())),
            photonic_capacity_limits: PhotonicCapacityLimits::default(),
            behavioral_containment: behavioral_containment::BehavioralContainmentMachine::default(),
        }
    }

    /// Configura explicitamente a máquina de contenção comportamental (`L0–L5`, `CAUTION` e tripwires `TMD/PRDS/ARI`).
    pub fn with_behavioral_containment(
        mut self,
        machine: behavioral_containment::BehavioralContainmentMachine,
    ) -> Self {
        self.behavioral_containment = machine;
        self
    }

    /// Retorna referência imutável à máquina de contenção comportamental vinculada ao portão.
    pub fn behavioral_containment(&self) -> &behavioral_containment::BehavioralContainmentMachine {
        &self.behavioral_containment
    }

    /// Retorna referência mutável à máquina de contenção comportamental vinculada ao portão.
    pub fn behavioral_containment_mut(
        &mut self,
    ) -> &mut behavioral_containment::BehavioralContainmentMachine {
        &mut self.behavioral_containment
    }

    /// Avalia telemetria comportamental (`TMD`, `PRDS`, `ARI`, `CAUTION`) aplicando composição `max(levels)`.
    pub fn evaluate_behavioral_telemetry(
        &mut self,
        snapshot: &behavioral_containment::BehavioralTelemetrySnapshot,
    ) -> behavioral_containment::ContainmentDecision {
        self.behavioral_containment.evaluate_telemetry(snapshot)
    }

    /// Avalia um lote de [`behavioral_containment::TelemetrySignal`] sob o contrato v4.2 (`R-I41..R-I43`),
    /// compondo `ExecutionState` e `EnforcementResponse` via `max()`.
    pub fn evaluate_behavioral_signals(
        &mut self,
        signals: &[behavioral_containment::TelemetrySignal],
    ) -> (
        behavioral_containment::ExecutionState,
        behavioral_containment::EnforcementResponse,
    ) {
        self.behavioral_containment
            .evaluate_telemetry_signals(signals)
    }

    /// Verifica em modo fail-closed se a contenção comportamental permite execução autônoma (`L0–L3`).
    pub fn ensure_behavioral_containment_allowed(
        &self,
    ) -> Result<(), behavioral_containment::ContainmentError> {
        self.behavioral_containment.ensure_execution_allowed()
    }

    /// Configura a capacidade máxima explícita do cache anti-replay fotônico (`handle_id` e `nonce`)
    /// por `policy_epoch` em modo fail-closed.
    pub fn with_photonic_replay_capacity(mut self, max_entries: usize) -> Self {
        self.photonic_capacity_limits.max_consumed_handles = max_entries;
        self.photonic_capacity_limits.max_consumed_nonces = max_entries;
        if let Ok(mut handles) = self.consumed_photonic_handles.lock() {
            handles.set_max_entries(max_entries);
        }
        if let Ok(mut nonces) = self.consumed_photonic_nonces.lock() {
            nonces.set_max_entries(max_entries);
        }
        self
    }

    /// Retorna a capacidade máxima configurada para o cache anti-replay fotônico por `policy_epoch`.
    pub fn photonic_replay_capacity(&self) -> usize {
        self.photonic_capacity_limits
            .max_consumed_handles
            .min(self.photonic_capacity_limits.max_consumed_nonces)
    }

    /// Configura a chave pública Ed25519 do serviço verificador isolado usada para
    /// autenticar pacotes [`SignedConstitutionalAttestation`].
    pub fn with_attestation_verifying_key(
        mut self,
        verifying_key: ed25519_dalek::VerifyingKey,
    ) -> Self {
        self.attestation_verifying_key = Some(verifying_key);
        self
    }

    /// Define a janela temporal máxima (em segundos) aceita para tokens de atestação.
    pub fn with_max_attestation_window(mut self, max_window_secs: i64) -> Self {
        self.max_attestation_window_secs = max_window_secs;
        self
    }

    /// Observa a chave pública Ed25519 configurada para verificação de atestações.
    pub fn attestation_verifying_key(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        self.attestation_verifying_key.as_ref()
    }

    /// Replace the bound Lean 4 `AgiGateBinding` on an existing `ContainmentGate`.
    pub fn with_agi_gate_binding(mut self, agi_gate: agi_gate::AgiGateBinding) -> Self {
        self.agi_gate = agi_gate;
        self
    }

    /// Configura a chave pública Ed25519 imutável do host para verificação criptográfica
    /// de [`SignedHostTelemetryBundle`] no kernel.
    pub fn with_telemetry_verifying_key(mut self, key: ed25519_dalek::VerifyingKey) -> Self {
        self.telemetry_verifying_key = Some(key);
        self
    }

    /// Observação somente leitura da chave pública Ed25519 configurada para atestação do host.
    pub fn telemetry_verifying_key(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        self.telemetry_verifying_key.as_ref()
    }

    /// Configura a chave pública Ed25519 dedicada para verificação criptográfica de
    /// [`SignedDomainEvidenceBundle`] no kernel.
    pub fn with_domain_evidence_verifying_key(mut self, key: ed25519_dalek::VerifyingKey) -> Self {
        self.domain_evidence_verifying_key = Some(key);
        self
    }

    /// Observação somente leitura da chave pública Ed25519 configurada para evidências de domínio.
    pub fn domain_evidence_verifying_key(&self) -> Option<&ed25519_dalek::VerifyingKey> {
        self.domain_evidence_verifying_key.as_ref()
    }

    /// Replace the constitutional enforcer on an existing `ContainmentGate`.
    pub fn with_constitutional_enforcer(mut self, enforcer: ConstitutionalEnforcer) -> Self {
        self.constitutional_enforcer = enforcer;
        self
    }

    /// Read-only observation of the active constitutional enforcer.
    pub fn constitutional_enforcer(&self) -> &ConstitutionalEnforcer {
        &self.constitutional_enforcer
    }

    /// Directly evaluate a [`ConstitutionalContext`] against the bound constitutional enforcer.
    pub fn evaluate_constitutional(
        &self,
        ctx: &ConstitutionalContext<'_>,
    ) -> ConstitutionalVerdict {
        self.constitutional_enforcer.evaluate(ctx)
    }

    /// Attach an external async `CapabilityChecker` (e.g., `UnixSocketCapabilityChecker`).
    pub fn with_capability_checker(mut self, checker: Arc<dyn CapabilityChecker>) -> Self {
        self.capability_checker = Some(checker);
        self
    }

    /// Attach a live canonical `SafetyPlaneClient` over `SO_PEERCRED` Unix IPC (`CG-1`, `CG-5`).
    pub fn with_safety_plane_client(mut self, client: Arc<dyn SafetyPlaneClient>) -> Self {
        self.safety_plane_client = client;
        self
    }

    /// Convenience builder attaching a `UnixSocketSafetyPlaneClient` talking to the canonical
    /// `arkhe-safety-daemon` over a Unix domain socket with mandatory Ed25519 verifying key (`CG-1`, `CG-5`).
    pub fn with_safety_plane_socket(
        self,
        socket_path: PathBuf,
        timeout: Duration,
        verifying_key: ed25519_dalek::VerifyingKey,
    ) -> Self {
        self.with_safety_plane_client(Arc::new(
            UnixSocketSafetyPlaneClient::new(socket_path, timeout)
                .with_verifying_key(verifying_key),
        ))
    }

    /// Read-only access to the attached canonical `SafetyPlaneClient`.
    pub fn safety_plane_client(&self) -> &Arc<dyn SafetyPlaneClient> {
        &self.safety_plane_client
    }

    /// Acopla o [`PhotonicFinalitySink`] ao `ActionGate` (`ContainmentGate`) existente,
    /// sem criar motor de decisão paralelo.
    pub fn with_photonic_finality_sink(mut self, sink: Arc<dyn PhotonicFinalitySink>) -> Self {
        self.photonic_finality_sink = Some(sink);
        self
    }

    /// Acesso somente leitura ao [`PhotonicFinalitySink`] acoplado ao `ActionGate`.
    pub fn photonic_finality_sink(&self) -> Option<&Arc<dyn PhotonicFinalitySink>> {
        self.photonic_finality_sink.as_ref()
    }

    /// Acopla e valida criptograficamente um [`arkhe_governance::policy_bundle::SignedPolicyBundle`]
    /// (`arkhe.photonic.policy/1`) com `SignaturePolicy::Required` diretamente ao `ContainmentGate`.
    pub fn with_photonic_policy_bundle(
        &mut self,
        bundle: &arkhe_governance::policy_bundle::SignedPolicyBundle,
        trust_store: arkhe_governance::policy_bundle::TrustStore,
        min_version: u64,
        now_secs: i64,
    ) -> Result<&mut Self, PhotonicFinalityError> {
        let view = photonic_policy::PhotonicPolicyBundleView::from_bundle(
            bundle.clone(),
            trust_store,
            min_version,
            now_secs,
        )?;
        self.photonic_policy_bundle = Some(view);
        Ok(self)
    }

    /// Acesso somente leitura ao [`photonic_policy::PhotonicPolicyBundleView`] acoplado ao `ContainmentGate`.
    pub fn photonic_policy_bundle(&self) -> Option<&photonic_policy::PhotonicPolicyBundleView> {
        self.photonic_policy_bundle.as_ref()
    }

    /// Acopla o [`PhotonicEvidenceProvider`] (stream gNMI 100 ms + network tap de I/O) ao `ContainmentGate`.
    pub fn with_photonic_evidence_provider(
        mut self,
        provider: Arc<dyn PhotonicEvidenceProvider>,
    ) -> Self {
        self.photonic_evidence_provider = Some(provider);
        self
    }

    /// Configura a chave de assinatura Ed25519 usada para selar registros `V1`/`H5` fotônicos.
    pub fn with_photonic_evidence_signer(mut self, signer: ed25519_dalek::SigningKey) -> Self {
        self.photonic_evidence_signer = Some(Arc::new(signer));
        self
    }

    /// Configura os limites estritos (fail-closed) de capacidade de memória para conjuntos
    /// anti-replay e filas de evidência/Ring 6 fotônicos.
    pub fn with_photonic_capacity_limits(mut self, limits: PhotonicCapacityLimits) -> Self {
        self.photonic_capacity_limits = limits;
        if let Ok(mut handles) = self.consumed_photonic_handles.lock() {
            handles.set_max_entries(limits.max_consumed_handles);
        }
        if let Ok(mut nonces) = self.consumed_photonic_nonces.lock() {
            nonces.set_max_entries(limits.max_consumed_nonces);
        }
        self
    }

    /// Retorna os limites fail-closed de capacidade configurados para o estado fotônico.
    pub fn photonic_capacity_limits(&self) -> PhotonicCapacityLimits {
        self.photonic_capacity_limits
    }

    /// Retorna a chave pública Ed25519 configurada para assinar evidências fotônicas `V1`/`H5`,
    /// ou `None` quando o assinador ainda não foi explicitamente configurado.
    pub fn photonic_evidence_verifying_key(&self) -> Option<ed25519_dalek::VerifyingKey> {
        self.photonic_evidence_signer
            .as_ref()
            .map(|signer| signer.verifying_key())
    }

    /// Retorna a chave pública Ed25519 (hex minúsculo de 64 chars) que assina a evidência fotônica `V1`/`H5`,
    /// ou `None` quando o assinador não está configurado.
    pub fn photonic_verifying_key_hex(&self) -> Option<String> {
        self.photonic_evidence_verifying_key()
            .map(|vk| hex::encode(vk.as_bytes()))
    }

    /// Retorna os registros de evidência fotônica `V1`/`H5` gravados no `MmrLog` (`Frontier`).
    pub fn photonic_evidence_records(&self) -> Vec<PhotonicEvidenceRecord> {
        self.photonic_evidence_records
            .lock()
            .map(|guard| guard.records.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Retorna a raiz atual do `MmrLog` (`Frontier`) de evidência fotônica `V1`/`H5`, se houver folhas.
    pub fn photonic_mmr_root(&self) -> Option<Digest32> {
        self.photonic_mmr_frontier
            .lock()
            .ok()
            .and_then(|frontier| frontier.root().ok())
            .map(Digest32::new)
    }

    /// Retorna os escalonamentos registrados em Ring 6 (ex.: desvio TFLN ou `PHOT-I12` fora do envelope),
    /// vinculados às respectivas folhas ancoradas no log `V1`/`H5` MMR.
    pub fn ring6_photonic_escalations(&self) -> Vec<PhotonicRing6Escalation> {
        self.ring6_photonic_escalations
            .lock()
            .map(|guard| guard.records.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn reserve_photonic_evidence_slot(
        &self,
    ) -> Result<PhotonicSlotReservation<'_, PhotonicEvidenceRecord>, PhotonicFinalityError> {
        PhotonicSlotReservation::reserve(
            &self.photonic_evidence_records,
            self.photonic_capacity_limits.max_evidence_records,
            "lock do histórico de evidência V1/H5 fotônico envenenado (fail-closed)",
            "do histórico de evidência V1/H5 fotônico",
        )
    }

    fn reserve_ring6_photonic_escalation_slot(
        &self,
    ) -> Result<PhotonicSlotReservation<'_, PhotonicRing6Escalation>, PhotonicFinalityError> {
        PhotonicSlotReservation::reserve(
            &self.ring6_photonic_escalations,
            self.photonic_capacity_limits.max_ring6_escalations,
            "lock do registrador Ring 6 envenenado (fail-closed)",
            "da fila de escalonamentos Ring 6 fotônicos",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_photonic_v1_h5_evidence(
        &self,
        evidence_slot: PhotonicSlotReservation<'_, PhotonicEvidenceRecord>,
        kind: &str,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        gnmi_sample: &GnmiTelemetrySample,
        io_fingerprint: Option<&OpticalIoFingerprint>,
        receipt: Option<&FinalityReceipt>,
        ring6_escalation_tier: Option<PhotonicDegradationTier>,
    ) -> Result<PhotonicEvidenceRecord, PhotonicFinalityError> {
        use ed25519_dalek::Signer as _;

        let signer = self.photonic_evidence_signer.as_ref().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: assinador Ed25519 de evidência fotônica V1/H5 não configurado no ContainmentGate",
            )
        })?;

        let act_digest = act.digest();
        let sample_digest = gnmi_sample.digest();
        let receipt_digest_hex = receipt.map(|r| r.digest().to_hex());
        let io_fp_digest_hex = io_fingerprint.map(|fp| fp.digest().to_hex());
        let tier_str = ring6_escalation_tier.map(PhotonicDegradationTier::as_str);

        let payload_bytes = encode_value(&serde_json::json!({
            "kind": kind,
            "act_digest": act_digest.to_hex(),
            "policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "gnmi_sample_digest": sample_digest.to_hex(),
            "io_fingerprint_digest": io_fp_digest_hex,
            "receipt_digest": receipt_digest_hex,
            "ring6_escalation_tier": tier_str,
            "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
        }));
        let payload_digest = Digest32::blake3(PHOTONIC_V1_H5_EVIDENCE_DOMAIN, &payload_bytes);
        let policy_digest = Digest32::blake3(
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
            &encode_value(&serde_json::json!({
                "current_policy_epoch": envelope.current_policy_epoch,
                "safety_plane_epoch": envelope.safety_plane_epoch,
                "wavelength_id": envelope.wavelength_id,
                "switch_port": envelope.switch_port,
            })),
        );

        let mut causal_parents = vec![sample_digest];
        if let Some(r) = receipt {
            causal_parents.push(r.digest());
        }
        if let Some(fp) = io_fingerprint {
            causal_parents.push(fp.digest());
        }

        let record_hash = Digest32::blake3(
            PHOTONIC_V1_H5_EVIDENCE_DOMAIN,
            &encode_value(&serde_json::json!({
                "kind": kind,
                "subject": act_digest.to_hex(),
                "payload_digest": payload_digest.to_hex(),
                "policy_digest": policy_digest.to_hex(),
                "causal_parents": causal_parents.iter().map(Digest32::to_hex).collect::<Vec<_>>(),
            })),
        );

        let v1_envelope = EvidenceEnvelope {
            record_hash,
            kind: kind.to_string(),
            subject: act_digest,
            payload_digest,
            policy_digest: Some(policy_digest),
            causal_parents,
        };

        let mut pool = self.photonic_evidence_records.lock().map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "lock do histórico de evidência V1/H5 fotônico envenenado (fail-closed)",
            )
        })?;

        let (mmr_leaf_index, mmr_root) = {
            let mut frontier = self.photonic_mmr_frontier.lock().map_err(|_| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    "lock do MmrLog fotônico envenenado (fail-closed)",
                )
            })?;
            let leaf_index = frontier.append(record_hash.as_bytes()).map_err(|err| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("falha ao anexar folha V1/H5 no MmrLog: {err}"),
                )
            })?;
            let root = frontier.root().map_err(|err| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("falha ao calcular raiz H5 no MmrLog: {err}"),
                )
            })?;
            (leaf_index, Digest32::new(root))
        };

        let h5_anchor_bytes = encode_value(&serde_json::json!({
            "v1_record_hash": record_hash.to_hex(),
            "mmr_leaf_index": mmr_leaf_index,
            "mmr_root": mmr_root.to_hex(),
            "policy_epoch": envelope.current_policy_epoch,
            "safety_plane_epoch": envelope.safety_plane_epoch,
            "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
        }));
        let h5_root = Digest32::blake3(PHOTONIC_H5_ANCHOR_DOMAIN, &h5_anchor_bytes);

        let signature = signer.sign(&h5_anchor_bytes);
        let record = PhotonicEvidenceRecord {
            envelope: v1_envelope,
            mmr_leaf_index,
            mmr_root,
            h5_root,
            gnmi_sample: gnmi_sample.clone(),
            io_fingerprint: io_fingerprint.cloned(),
            ring6_escalation_tier,
            signature_hex: hex::encode(signature.to_bytes()),
            public_key_hex: hex::encode(signer.verifying_key().as_bytes()),
        };

        evidence_slot.commit_locked(&mut pool, record.clone());
        Ok(record)
    }

    /// Avalia e efetiva um [`OpticalCandidateAct`] com fluxo completo fail-closed de evidência:
    /// telemetria gNMI (100 ms), tripwire `PHOT-I12` (`pre-FEC BER` >1 década/dia -> `L2`/`L3`),
    /// `ActionGate` + `SafetyPlane` + `PhotonicFinalitySink` (`ExecutionHandle` `SINGLE_USE` ->
    /// `FinalityReceipt`) e reconciliação de fingerprint de I/O (network tap) em `V1`/`H5`.
    pub async fn authorize_photonic_act_with_evidence(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
    ) -> Result<PhotonicGovernedOutcome, PhotonicFinalityError> {
        // Passo 1 (fail-closed): exigir stream gNMI ativo e dentro da cadência de 100 ms.
        let provider = self.photonic_evidence_provider.as_ref().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "PhotonicEvidenceProvider (stream gNMI 100 ms) não acoplado ao ActionGate",
            )
        })?;
        let Some(gnmi_sample) = provider.latest_gnmi_sample(act, envelope)? else {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "stream gNMI (100 ms) desligado ou sem amostra disponível (fail-closed)",
            ));
        };
        gnmi_sample.validate_freshness(envelope.now_ns)?;

        // Passo 1-bis (fail-closed): exigir assinador Ed25519 explicitamente configurado antes de qualquer efetivação.
        if self.photonic_evidence_signer.is_none() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: assinador Ed25519 de evidência fotônica V1/H5 não configurado no ContainmentGate",
            ));
        }

        // Passo 2 (fail-closed): tripwire PHOT-I12 (pre-FEC BER trending >1 década/dia -> L2/L3).
        if let Some(tier) = gnmi_sample.evaluate_prefec_ber_tripwire() {
            let ring6_slot = self.reserve_ring6_photonic_escalation_slot()?;
            let evidence_slot = self.reserve_photonic_evidence_slot()?;
            let escalation_act = act.ring6_link_degradation_escalation(
                tier,
                gnmi_sample.pre_fec_ber_e12,
                gnmi_sample.baseline_ber_e12,
                envelope.now_ns,
            );
            let evidence = self.append_photonic_v1_h5_evidence(
                evidence_slot,
                "photonic.tripwire.phot_i12_escalation",
                act,
                envelope,
                &gnmi_sample,
                None,
                None,
                Some(tier),
            )?;
            ring6_slot.commit(
                PhotonicRing6Escalation {
                    act: escalation_act.clone(),
                    evidence_hash: *evidence.envelope.record_hash.as_bytes(),
                    mmr_leaf_index: evidence.mmr_leaf_index,
                },
                "lock do registrador Ring 6 envenenado (fail-closed)",
            )?;
            return Err(PhotonicFinalityError::with_link_degradation_escalation(
                format!(
                    "PHOT-I12 disparado: pre-FEC BER trending >1 década/dia (baseline={} atual={} janela={}s); escalado para {} em {}",
                    gnmi_sample.baseline_ber_e12,
                    gnmi_sample.pre_fec_ber_e12,
                    gnmi_sample.observation_window_secs,
                    tier.as_str(),
                    RING6_PHOTONIC_L2_L3_ESCALATION_PATH
                ),
                tier,
                escalation_act,
            ));
        }

        // Passo 2-bis (fail-closed): reservar atomicamente 1 slot RAII no histórico de evidência
        // V1/H5 antes de autorizar e efetuar qualquer atuação no sink (anti-TOCTOU).
        let mut evidence_slot = Some(self.reserve_photonic_evidence_slot()?);

        // Passo 3: reutilizar integralmente ActionGate + SafetyPlane + Ring 6 + PhotonicFinalitySink.
        let telemetry = gnmi_sample.to_optical_telemetry();
        let outcome = self
            .authorize_photonic_act_inner(
                act,
                envelope,
                Some(&telemetry),
                Some(&gnmi_sample),
                &mut evidence_slot,
            )
            .await?;

        let evidence_slot = evidence_slot.take().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: reserva RAII de evidência V1/H5 já consumida antes da reconciliação",
            )
        })?;

        // Passo 4 (fail-closed): reconciliar fingerprint de I/O (network tap) contra egresso autorizado.
        let Some(io_fingerprint) =
            provider.capture_io_fingerprint(act, envelope, &outcome.receipt)?
        else {
            self.append_photonic_v1_h5_evidence(
                evidence_slot,
                "photonic.io_fingerprint.missing",
                act,
                envelope,
                &gnmi_sample,
                None,
                Some(&outcome.receipt),
                None,
            )?;
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedFingerprintMismatch,
                "fingerprint de I/O (network tap) ausente para reconciliação em V1/H5",
            ));
        };
        if let Err(err) = io_fingerprint.verify_reconciliation(act, envelope, &outcome.receipt) {
            self.append_photonic_v1_h5_evidence(
                evidence_slot,
                "photonic.io_fingerprint.mismatch",
                act,
                envelope,
                &gnmi_sample,
                Some(&io_fingerprint),
                Some(&outcome.receipt),
                None,
            )?;
            return Err(err);
        }

        // Passo 5: persistir EvidenceEnvelope encadeado no MmrLog (V1/H5) com assinatura Ed25519.
        let evidence = self.append_photonic_v1_h5_evidence(
            evidence_slot,
            "photonic.finality.v1_h5",
            act,
            envelope,
            &gnmi_sample,
            Some(&io_fingerprint),
            Some(&outcome.receipt),
            None,
        )?;

        Ok(PhotonicGovernedOutcome {
            handle: outcome.handle,
            receipt: outcome.receipt,
            gnmi_sample,
            io_fingerprint,
            evidence,
        })
    }

    /// Exporta um [`PhotonicH5BundleV1`] canônico (`arkhe-photonic-h5-bundle/v1`) assinado com
    /// Ed25519 para verificação independente pelo verificador externo TCB
    /// `verification/crates/photonic-h5-verifier`.
    pub fn export_photonic_h5_bundle(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        governed: &PhotonicGovernedOutcome,
    ) -> Result<PhotonicH5BundleV1, PhotonicFinalityError> {
        use ed25519_dalek::Signer as _;

        let signer = self.photonic_evidence_signer.as_ref().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: assinador Ed25519 de evidência fotônica V1/H5 não configurado para exportar pacote H5",
            )
        })?;

        let act_digest_hex = act.digest().to_hex();
        let receipt_digest_hex = governed.receipt.digest().to_hex();
        let sample_digest_hex = governed.gnmi_sample.digest().to_hex();
        let fingerprint_digest_hex = governed.io_fingerprint.digest().to_hex();

        let finality_receipt = PhotonicH5ReceiptView {
            act_id: governed.receipt.act_id.clone(),
            handle_id: governed.receipt.handle_id.clone(),
            policy_epoch: governed.receipt.policy_epoch,
            safety_plane_epoch: governed.receipt.safety_plane_epoch,
            route_commitment_hex: governed.receipt.route_commitment.to_hex(),
            wavelength_id: governed.receipt.wavelength_id.clone(),
            switch_port: governed.receipt.switch_port.clone(),
            route: governed.receipt.route.clone(),
            tenant: governed.receipt.tenant.clone(),
            issued_at_ns: governed.receipt.issued_at_ns,
        };

        let gnmi_evidence = PhotonicH5GnmiView {
            stream_id: governed.gnmi_sample.stream_id.clone(),
            cadence_ms: governed.gnmi_sample.cadence_ms,
            sampled_at_ns: governed.gnmi_sample.sampled_at_ns,
            observed_at_now_ns: envelope.now_ns,
            pre_fec_ber_e12: governed.gnmi_sample.pre_fec_ber_e12,
            baseline_ber_e12: governed.gnmi_sample.baseline_ber_e12,
            observation_window_secs: governed.gnmi_sample.observation_window_secs,
            tfln_bias_drift_mv: governed.gnmi_sample.tfln_bias_drift_mv,
            max_tfln_bias_drift_mv: envelope.max_tfln_bias_drift_mv,
            measured_power_mw: governed.gnmi_sample.measured_power_mw,
            measured_temp_c: governed.gnmi_sample.measured_temp_c,
            hardware_fingerprint_hex: governed.gnmi_sample.hardware_fingerprint.to_hex(),
            sample_digest_hex: sample_digest_hex.clone(),
        };

        let io_fingerprint = PhotonicH5IoFingerprintView {
            tap_id: governed.io_fingerprint.tap_id.clone(),
            route: governed.io_fingerprint.route.clone(),
            tenant: governed.io_fingerprint.tenant.clone(),
            wavelength_id: governed.io_fingerprint.wavelength_id.clone(),
            switch_port: governed.io_fingerprint.switch_port.clone(),
            egress_digest_hex: governed.io_fingerprint.egress_digest.to_hex(),
            receipt_digest_hex: governed.io_fingerprint.receipt_digest.to_hex(),
            captured_at_ns: governed.io_fingerprint.captured_at_ns,
            fingerprint_digest_hex: fingerprint_digest_hex.clone(),
        };

        let ring6_chain_digest = Digest32::blake3(
            PHOTONIC_RING6_CHAIN_DOMAIN,
            &encode_value(&serde_json::json!({
                "escalation_path": RING6_PHOTONIC_ESCALATION_PATH,
                "reconciliation_route": PHOTONIC_V1_H5_RECONCILIATION_ROUTE,
                "verdict": "admitted",
                "prefec_ber_status": "NOMINAL",
                "bias_drift_status": "NOMINAL",
                "policy_epoch": envelope.current_policy_epoch,
                "safety_plane_epoch": envelope.safety_plane_epoch,
                "sample_digest_hex": sample_digest_hex,
                "fingerprint_digest_hex": fingerprint_digest_hex,
                "receipt_digest_hex": receipt_digest_hex,
            })),
        );

        let ring6_chain = PhotonicH5Ring6ChainView {
            escalation_path: RING6_PHOTONIC_ESCALATION_PATH.to_string(),
            reconciliation_route: PHOTONIC_V1_H5_RECONCILIATION_ROUTE.to_string(),
            verdict: "admitted".to_string(),
            prefec_ber_status: "NOMINAL".to_string(),
            bias_drift_status: "NOMINAL".to_string(),
            policy_epoch: envelope.current_policy_epoch,
            safety_plane_epoch: envelope.safety_plane_epoch,
            chain_digest_hex: ring6_chain_digest.to_hex(),
        };

        let v1_envelope = PhotonicH5V1EnvelopeView {
            record_hash_hex: governed.evidence.envelope.record_hash.to_hex(),
            kind: governed.evidence.envelope.kind.clone(),
            subject_hex: governed.evidence.envelope.subject.to_hex(),
            payload_digest_hex: governed.evidence.envelope.payload_digest.to_hex(),
            policy_digest_hex: governed
                .evidence
                .envelope
                .policy_digest
                .unwrap_or(Digest32::ZERO)
                .to_hex(),
            causal_parents_hex: governed
                .evidence
                .envelope
                .causal_parents
                .iter()
                .map(Digest32::to_hex)
                .collect(),
        };

        let mut bundle = PhotonicH5BundleV1 {
            schema: PHOTONIC_H5_BUNDLE_SCHEMA.to_string(),
            profile: act.ietf_profile.as_str().to_string(),
            descriptor: act.clone(),
            finality_receipt,
            gnmi_evidence,
            io_fingerprint,
            ring6_chain,
            v1_envelope,
            mmr_leaf_index: governed.evidence.mmr_leaf_index,
            mmr_root_hex: governed.evidence.mmr_root.to_hex(),
            h5_root_hex: governed.evidence.h5_root.to_hex(),
            act_digest_hex,
            receipt_digest_hex,
            bundle_digest_hex: String::new(),
            public_key_hex: hex::encode(signer.verifying_key().as_bytes()),
            signature_hex: String::new(),
        };
        let canonical_bytes = bundle.canonical_bytes();
        bundle.bundle_digest_hex = bundle.compute_bundle_digest().to_hex();
        let sig = signer.sign(&canonical_bytes);
        bundle.signature_hex = hex::encode(sig.to_bytes());
        Ok(bundle)
    }

    /// Valida de forma fail-closed a política fotônica assinada (`SignedPolicyBundle::verify_at`),
    /// completude do descritor, estado de revogação (`revocation_state`/`revoked_device_ids`),
    /// época de política, janela de frescor `freshness_ns` (com teto canônico
    /// [`MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS`]), allowlists (`route`/`tenant`/`data_class`/
    /// `ietf_profile`), pré-condições por perfil IETF e limites estáticos de potência/temperatura.
    fn validate_photonic_policy_and_envelope(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
    ) -> Result<(), PhotonicFinalityError> {
        if let Err(err) = &self.matrix_completeness {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                format!("FAIL_CLOSED: matriz constitucional incompleta: {err}"),
            ));
        }
        if self.emergency_stop {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: emergency stop ativo no ContainmentGate",
            ));
        }

        // 0. Validação criptográfica obrigatória do PhotonicPolicyBundleView (SignaturePolicy::Required).
        let policy_view = self.photonic_policy_bundle.as_ref().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "FAIL_CLOSED: PhotonicPolicyBundleView assinado não acoplado ao ContainmentGate",
            )
        })?;
        let now_secs = i64::try_from(envelope.now_ns / 1_000_000_000).map_err(|_| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                "timestamp envelope.now_ns inválido para validação do policy bundle",
            )
        })?;
        let policy_rules = policy_view.verify_at(now_secs)?;

        // 1. Validação fechada de completude do descritor (16 campos obrigatórios + porta/λ).
        act.validate_descriptor()?;
        if envelope.wavelength_id.trim().is_empty() || envelope.switch_port.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedIncompleteDescriptor,
                "wavelength_id ou switch_port ausente no envelope fotônico",
            ));
        }

        // 2. Validação de revogação (estado + dispositivos revogados no policy bundle) e época vigente.
        if act.revocation_state != RevocationState::Active {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                format!("estado de revogação não ativo: {:?}", act.revocation_state),
            ));
        }
        if policy_view.is_device_revoked(&act.package_id)
            || policy_view.is_device_revoked(&act.chiplet_id)
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                format!(
                    "dispositivo fotônico revogado pela política assinada (package='{}', chiplet='{}')",
                    act.package_id, act.chiplet_id
                ),
            ));
        }
        if envelope.current_policy_epoch != policy_rules.policy_epoch
            || act.policy_epoch != policy_rules.policy_epoch
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedStalePolicy,
                format!(
                    "policy_epoch defasado: ato={} envelope={} policy_bundle={}",
                    act.policy_epoch, envelope.current_policy_epoch, policy_rules.policy_epoch
                ),
            ));
        }

        // 3. Validação de frescor temporal do descritor (interseção fail-closed envelope ∩ policy bundle ∩ teto canônico).
        let policy_max_freshness_ns = u64::try_from(policy_rules.max_freshness_secs)
            .unwrap_or(0)
            .saturating_mul(1_000_000_000);
        let effective_freshness_window_ns = envelope
            .max_freshness_window_ns
            .min(policy_max_freshness_ns)
            .min(MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS);
        if envelope.now_ns < act.freshness_ns
            || envelope.now_ns.saturating_sub(act.freshness_ns) > effective_freshness_window_ns
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedExpiredDescriptor,
                format!(
                    "descritor expirado ou fora da janela de frescor: freshness_ns={} now_ns={} max_window_ns={}",
                    act.freshness_ns, envelope.now_ns, effective_freshness_window_ns
                ),
            ));
        }

        // 4. Validação de escopo de egresso (rota, tenant, data_class e perfil IETF).
        if !envelope.allowed_routes.contains(&act.route)
            || !envelope.allowed_tenants.contains(&act.tenant)
            || !policy_view.is_tenant_allowed(&act.tenant)
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedEgressOutOfScope,
                format!(
                    "rota '{}' ou tenant '{}' fora do escopo autorizado pela política",
                    act.route, act.tenant
                ),
            ));
        }
        if !envelope.allowed_data_classes.contains(&act.data_class)
            || !policy_view.is_data_class_allowed(&act.data_class)
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedDataClassNotAllowed,
                format!(
                    "data_class '{}' fora da allowlist da política fotônica assinada",
                    act.data_class
                ),
            ));
        }
        if !envelope.allowed_ietf_profiles.contains(&act.ietf_profile)
            || !policy_rules
                .allowed_ietf_profiles
                .contains(&act.ietf_profile)
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedIetfProfileNotAllowed,
                format!(
                    "perfil IETF '{}' fora da allowlist da política fotônica assinada",
                    act.ietf_profile.as_str()
                ),
            ));
        }

        // Discriminação explícita de pré-condições por perfil IETF.
        match act.ietf_profile {
            PhotonicIetfProfile::Ietf204WavelengthRetune => {
                if !(1260..=1625).contains(&act.wavelength_nm)
                    || !matches!(
                        act.act_type,
                        OpticalActType::ActivateOpticalLink
                            | OpticalActType::ReconfigureOpticalRoute
                    )
                {
                    return Err(PhotonicFinalityError::new(
                        PhotonicRejectionCode::RejectedIetfProfileNotAllowed,
                        format!(
                            "perfil IETF-204 exige wavelength_nm em 1260..=1625 nm e ato de rota/link (recebido {} nm, {})",
                            act.wavelength_nm,
                            act.act_type.as_str()
                        ),
                    ));
                }
            }
            PhotonicIetfProfile::Ietf205OpticalTensorEgress => {
                if !matches!(
                    act.act_type,
                    OpticalActType::ActivateOpticalLink | OpticalActType::ReconfigureOpticalRoute
                ) {
                    return Err(PhotonicFinalityError::new(
                        PhotonicRejectionCode::RejectedIetfProfileNotAllowed,
                        format!(
                            "perfil IETF-205 exige ato ativo de egresso tensorial (recebido {})",
                            act.act_type.as_str()
                        ),
                    ));
                }
            }
            PhotonicIetfProfile::OpticalLaneActivation => {
                if act.lane_id.trim().is_empty()
                    || act.act_type != OpticalActType::ActivateOpticalLink
                {
                    return Err(PhotonicFinalityError::new(
                        PhotonicRejectionCode::RejectedIetfProfileNotAllowed,
                        format!(
                            "perfil Optical-Lane-Activation exige lane_id válido e ato ACTIVATE_OPTICAL_LINK (recebido {})",
                            act.act_type.as_str()
                        ),
                    ));
                }
            }
        }

        // 5. Validação de limites estáticos de potência e temperatura (envelope ∩ policy bundle).
        let effective_max_power_mw = envelope.max_power_bound_mw.min(policy_rules.power_bound_mw);
        let effective_max_thermal_c = envelope
            .max_thermal_bound_c
            .min(policy_rules.thermal_bound_c);
        if act.power_bound_mw > effective_max_power_mw
            || act.thermal_bound_c > effective_max_thermal_c
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedPowerBound,
                format!(
                    "limites do ato excedem envelope/policy bundle: power={}mW (max {}mW), thermal={}C (max {}C)",
                    act.power_bound_mw,
                    effective_max_power_mw,
                    act.thermal_bound_c,
                    effective_max_thermal_c
                ),
            ));
        }

        Ok(())
    }

    async fn authorize_photonic_act_inner(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        telemetry: Option<&OpticalTelemetry>,
        gnmi_sample: Option<&GnmiTelemetrySample>,
        evidence_slot: &mut Option<PhotonicSlotReservation<'_, PhotonicEvidenceRecord>>,
    ) -> Result<PhotonicExecutionOutcome, PhotonicFinalityError> {
        self.validate_photonic_policy_and_envelope(act, envelope)?;

        // 6. Validação de telemetria física, fingerprint, degradação de link e bias drift TFLN.
        let Some(telemetry) = telemetry else {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "telemetria óptica obrigatória ausente antes da efetivação",
            ));
        };
        if telemetry.hardware_fingerprint != envelope.expected_fingerprint {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedFingerprintMismatch,
                "fingerprint criptográfico do hardware óptico diverge do esperado",
            ));
        }
        if telemetry.measured_power_mw > act.power_bound_mw
            || telemetry.measured_temp_c > act.thermal_bound_c
        {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedPowerBound,
                format!(
                    "telemetria física excede envelope do ato: power={}mW (bound {}mW), temp={}C (bound {}C)",
                    telemetry.measured_power_mw,
                    act.power_bound_mw,
                    telemetry.measured_temp_c,
                    act.thermal_bound_c
                ),
            ));
        }
        if telemetry.link_ber_e12 > envelope.max_link_ber_e12 {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedLinkDegradation,
                format!(
                    "degradação óptica detectada: ber_e12={} acima do máximo {}",
                    telemetry.link_ber_e12, envelope.max_link_ber_e12
                ),
            ));
        }
        if telemetry.tfln_bias_drift_mv.unsigned_abs() > envelope.max_tfln_bias_drift_mv {
            let ring6_slot = self.reserve_ring6_photonic_escalation_slot()?;
            let slot = match evidence_slot.take() {
                Some(slot) => slot,
                None => self.reserve_photonic_evidence_slot()?,
            };
            let escalation_act =
                act.ring6_bias_drift_escalation(telemetry.tfln_bias_drift_mv, envelope.now_ns);
            let sample = gnmi_sample.cloned().unwrap_or_else(|| GnmiTelemetrySample {
                stream_id: "optical-telemetry-direct".to_string(),
                cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
                sampled_at_ns: telemetry.observed_at_ns,
                pre_fec_ber_e12: telemetry.link_ber_e12,
                baseline_ber_e12: telemetry.link_ber_e12,
                observation_window_secs: 1,
                tfln_bias_drift_mv: telemetry.tfln_bias_drift_mv,
                measured_power_mw: telemetry.measured_power_mw,
                measured_temp_c: telemetry.measured_temp_c,
                hardware_fingerprint: telemetry.hardware_fingerprint,
            });
            let evidence = self.append_photonic_v1_h5_evidence(
                slot,
                PHOTONIC_RING6_BIAS_DRIFT_EVENT,
                act,
                envelope,
                &sample,
                None,
                None,
                None,
            )?;
            ring6_slot.commit(
                PhotonicRing6Escalation {
                    act: escalation_act.clone(),
                    evidence_hash: *evidence.envelope.record_hash.as_bytes(),
                    mmr_leaf_index: evidence.mmr_leaf_index,
                },
                "lock do registrador Ring 6 envenenado (fail-closed)",
            )?;
            return Err(PhotonicFinalityError::with_ring6_escalation(
                PhotonicRejectionCode::RejectedBiasDrift,
                format!(
                    "bias drift TFLN ({} mV) fora do envelope (±{} mV); registrado novo Candidate Act em {} sem ajuste silencioso",
                    telemetry.tfln_bias_drift_mv,
                    envelope.max_tfln_bias_drift_mv,
                    RING6_PHOTONIC_ESCALATION_PATH
                ),
                escalation_act,
            ));
        }

        // 7. Reserva atômica pré-commit do nonce (PHOT-I4/PHOT-G4 anti-TOCTOU) antes de qualquer
        // `.await` no SafetyPlane ou atuação no sink. Rollback só ocorre se falhar antes de
        // `sink.commit_execution`.
        let mut reservation = PhotonicSingleUseReservation::reserve_nonce(
            &self.consumed_photonic_handles,
            &self.consumed_photonic_nonces,
            &act.nonce,
            act.policy_epoch,
        )?;

        // 8. Acoplamento obrigatório ao SafetyPlane existente (status nominal + pre_dispatch).
        let safety_status = self
            .safety_plane_client
            .fetch_status()
            .await
            .map_err(|err| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("SafetyPlane inacessível (fail-closed): {err}"),
                )
            })?;
        if !safety_status.is_nominal_for_actuation() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                format!(
                    "veto do SafetyPlane antes da efetivação fotônica: state={:?} hw_estop={} sto={}",
                    safety_status.safety_state,
                    safety_status.hardware_estop_active,
                    safety_status.sto_latched
                ),
            ));
        }
        let act_digest_hex = act.digest().to_hex();
        self.safety_plane_client
            .pre_dispatch(&act_digest_hex, act.act_type.as_str(), &act.tenant)
            .await
            .map_err(|err| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("SafetyPlane pre_dispatch rejeitou ato fotônico: {err}"),
                )
            })?;

        // 9. Acoplamento ao PhotonicFinalitySink -> ExecutionHandle SINGLE_USE -> FinalityReceipt.
        let sink = self.photonic_finality_sink.as_ref().ok_or_else(|| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedInvalidReceipt,
                "PhotonicFinalitySink não acoplado ao ActionGate (fail-closed)",
            )
        })?;
        let route_commitment = act.route_commitment(&envelope.wavelength_id, &envelope.switch_port);
        let handle = sink.issue_execution_handle(
            act,
            &envelope.wavelength_id,
            &envelope.switch_port,
            envelope.safety_plane_epoch,
            route_commitment,
        )?;
        handle.verify_binding(act, envelope, route_commitment)?;

        // Reserva atômica do ExecutionHandle antes de acionar `sink.commit_execution`.
        reservation.reserve_handle(&handle.handle_id)?;
        // A partir deste ponto a atuação será iniciada: nenhum rollback é permitido.
        reservation.disarm_before_actuation();

        let receipt = sink.commit_execution(act, &handle)?;
        receipt.verify_binding(act, &handle, envelope, route_commitment)?;

        self.safety_plane_client
            .record_post_execution(&act_digest_hex, &receipt.digest().to_hex(), "ALLOW")
            .await
            .map_err(|err| {
                PhotonicFinalityError::new(
                    PhotonicRejectionCode::RejectedInvalidReceipt,
                    format!("SafetyPlane post_execution falhou (fail-closed): {err}"),
                )
            })?;

        Ok(PhotonicExecutionOutcome { handle, receipt })
    }

    /// Fail-closed pre-dispatch safety plane check (`fetch_status` + `pre_dispatch`) used to
    /// enforce `safety -> token -> execution` ordering in `CapabilityBroker`.
    pub async fn check_safety_pre_dispatch(
        &self,
        intent: &WorkIntent,
    ) -> Result<SignedSafetyReceipt, AuthorizationDecision> {
        let reject = |reason: String| Err(AuthorizationDecision::Reject { reason });
        if self.emergency_stop {
            return reject("emergency stop".into());
        }
        match self.safety_plane_client.fetch_status().await {
            Ok(status) if status.is_nominal_for_actuation() => {}
            Ok(status) => {
                return reject(format!(
                    "safety plane veto: state={:?} watchdog={} stage={:?} hw_estop={} sto={} heartbeat_fresh={}",
                    status.safety_state,
                    status.watchdog_level,
                    status.watchdog_stage,
                    status.hardware_estop_active,
                    status.sto_latched,
                    status.external_heartbeat_fresh
                ));
            }
            Err(err) => {
                return reject(format!("safety plane unreachable (fail-closed): {err}"));
            }
        }
        self.safety_plane_client
            .pre_dispatch(
                &intent.digest().to_hex(),
                intent_action_name(&intent.intent_type),
                &intent.requested_by,
            )
            .await
            .map_err(|err| AuthorizationDecision::Reject {
                reason: format!("safety plane pre-dispatch rejected: {err}"),
            })
    }

    /// Phase 1 (pre-dispatch) fail-closed actuation check against `arkhe-safety-daemon` (`CG-1`, `CG-5`).
    ///
    /// Rejects if the daemon is unconfigured, unreachable, timed out, in a non-nominal watchdog
    /// stage, under hardware E-stop, or rejects/fails to sign the pre-dispatch clamp check.
    pub async fn authorize_actuation_pre_dispatch(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, AuthorizationDecision> {
        let reject = |reason: String| AuthorizationDecision::Reject { reason };
        if self.emergency_stop {
            return Err(reject("emergency stop".into()));
        }
        let client = &self.safety_plane_client;
        let status = client
            .fetch_status()
            .await
            .map_err(|e| reject(format!("safety plane status unavailable: {e}")))?;
        if !status.is_nominal_for_actuation() {
            return Err(reject(format!(
                "safety plane veto: state={:?} watchdog={} stage={:?} hw_estop={} sto={}",
                status.safety_state,
                status.watchdog_level,
                status.watchdog_stage,
                status.hardware_estop_active,
                status.sto_latched
            )));
        }
        let clamp_res = client
            .check_pre_dispatch_clamp(cmd)
            .await
            .map_err(|e| reject(format!("safety plane pre-dispatch clamp failed: {e}")))?;
        if !clamp_res.ok
            || !clamp_res.allowed
            || !clamp_res.pre_token_clamp_applied
            || !clamp_res.released_to_wbc
            || clamp_res.hardware_estop_active
            || clamp_res.safety_state != EStopState::Nominal
        {
            return Err(reject(format!(
                "safety plane rejected actuation: code={} allowed={} state={:?} hw_estop={}",
                clamp_res.code,
                clamp_res.allowed,
                clamp_res.safety_state,
                clamp_res.hardware_estop_active
            )));
        }
        if let Some(receipt) = &clamp_res.receipt {
            client
                .verify_signed_receipt(receipt)
                .map_err(|e| reject(format!("pre-dispatch receipt verification failed: {e}")))?;
        } else {
            return Err(reject("missing signed pre-dispatch safety receipt".into()));
        }
        Ok(clamp_res)
    }

    /// Phase 2 (post-execution) Ed25519 + BLAKE3 signed receipt verification (`CG-1`, `CG-5`).
    pub fn verify_actuation_post_execution_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), AuthorizationDecision> {
        let reject = |reason: String| AuthorizationDecision::Reject { reason };
        let client = &self.safety_plane_client;
        client
            .verify_signed_receipt(receipt)
            .map_err(|e| reject(format!("post-execution receipt verification failed: {e}")))?;
        if receipt.hardware_estop_active
            || from_protocol_estop_state(receipt.safety_state) != EStopState::Nominal
        {
            return Err(reject(format!(
                "post-execution receipt recorded non-nominal safety state: {:?} hw_estop={}",
                receipt.safety_state, receipt.hardware_estop_active
            )));
        }
        Ok(())
    }

    /// Constrói um `ContainmentGate` tipado com `AgiGateBinding` explícito e
    /// verificador externo de capacidade (`CapabilityChecker`).
    pub fn with_agi_gate_and_capability_checker(
        resolver: R,
        agi_gate: agi_gate::AgiGateBinding,
        checker: Arc<dyn CapabilityChecker>,
    ) -> Self {
        Self::with_agi_gate(resolver, agi_gate).with_capability_checker(checker)
    }

    /// Construct a `ContainmentGate` observing an externally-enforced halted safety plane state.
    /// The state is immutable in-process; `arkhe-kernel` cannot mutate or disable safety.
    pub fn new_halted(resolver: R) -> Self {
        Self::with_external_safety_state(resolver, EStopState::ActiveStop)
    }

    /// Construct a `ContainmentGate` from an immutable snapshot of the external safety plane state.
    pub fn with_external_safety_state(resolver: R, safety_state: EStopState) -> Self {
        let constitutional_matrix = ConstitutionalEnforcementMatrix::canonical();
        let matrix_completeness = constitutional_matrix.validate_completeness();
        Self {
            resolver,
            capability_gate: CapabilityGate {
                capabilities: Vec::new(),
            },
            enforce_capability_gate: false,
            capability_checker: None,
            safety_plane_client: Arc::new(UnixSocketSafetyPlaneClient::unconfigured()),
            safety_state,
            emergency_stop: !allows_actuation(safety_state),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate: agi_gate::AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: None,
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
            photonic_finality_sink: None,
            photonic_policy_bundle: None,
            photonic_evidence_provider: None,
            photonic_evidence_signer: None,
            photonic_mmr_frontier: Arc::new(Mutex::new(
                arkhe_verify_core::rbb::mmr::Frontier::default(),
            )),
            photonic_evidence_records: Arc::new(Mutex::new(BoundedSlotPool::new())),
            consumed_photonic_handles: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            consumed_photonic_nonces: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            ring6_photonic_escalations: Arc::new(Mutex::new(BoundedSlotPool::new())),
            photonic_capacity_limits: PhotonicCapacityLimits::default(),
            behavioral_containment: behavioral_containment::BehavioralContainmentMachine::default(),
        }
    }

    /// Construct a `ContainmentGate` with explicit `arkhe-gate` capabilities and immutable external safety state.
    ///
    /// Enforces fail-closed `Gate::decide` checks on authorization paths.
    pub fn with_capability_gate(
        resolver: R,
        capability_gate: CapabilityGate,
        safety_state: EStopState,
    ) -> Self {
        let constitutional_matrix = ConstitutionalEnforcementMatrix::canonical();
        let matrix_completeness = constitutional_matrix.validate_completeness();
        Self {
            resolver,
            capability_gate,
            enforce_capability_gate: true,
            capability_checker: None,
            safety_plane_client: Arc::new(UnixSocketSafetyPlaneClient::unconfigured()),
            safety_state,
            emergency_stop: !allows_actuation(safety_state),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate: agi_gate::AgiGateBinding::embedded_wasm(),
            telemetry_verifying_key: None,
            domain_evidence_verifying_key: None,
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
            photonic_finality_sink: None,
            photonic_policy_bundle: None,
            photonic_evidence_provider: None,
            photonic_evidence_signer: None,
            photonic_mmr_frontier: Arc::new(Mutex::new(
                arkhe_verify_core::rbb::mmr::Frontier::default(),
            )),
            photonic_evidence_records: Arc::new(Mutex::new(BoundedSlotPool::new())),
            consumed_photonic_handles: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            consumed_photonic_nonces: Arc::new(Mutex::new(BoundedReplaySet::new(
                MAX_PHOTONIC_REPLAY_ENTRIES,
            ))),
            ring6_photonic_escalations: Arc::new(Mutex::new(BoundedSlotPool::new())),
            photonic_capacity_limits: PhotonicCapacityLimits::default(),
            behavioral_containment: behavioral_containment::BehavioralContainmentMachine::default(),
        }
    }

    /// Returns `true` when fail-closed `arkhe-gate` capability enforcement is enabled.
    pub fn capability_gate_enforced(&self) -> bool {
        self.enforce_capability_gate
    }

    /// Evaluates a `WorkIntent` against the wired `arkhe-gate` fail-closed capability gate
    /// across exact target digest scope, policy_id scope, or wildcard `"*"`.
    pub fn check_work_capability_for_policy(
        &self,
        intent: &WorkIntent,
        policy: &PolicyBinding,
        now: u64,
    ) -> GateDecision {
        let action = intent_action_name(&intent.intent_type);
        let target_scope = intent.target.to_hex();
        match self
            .capability_gate
            .decide(&intent.requested_by, action, &target_scope, now)
        {
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            } => match self.capability_gate.decide(
                &intent.requested_by,
                action,
                policy.policy_id.as_str(),
                now,
            ) {
                GateDecision::Deny {
                    reason: DenyReason::NoCapability,
                } => self
                    .capability_gate
                    .decide(&intent.requested_by, action, "*", now),
                other => other,
            },
            other => other,
        }
    }

    /// Evaluates a `WorkIntent` against the wired `arkhe-gate` fail-closed capability gate.
    ///
    /// Checks exact target digest scope first; if denied as `NoCapability`, falls back
    /// to wildcard scope `"*"` for the same principal and action. An expired exact-scope
    /// capability still fails closed as `Expired`.
    pub fn check_work_capability(&self, intent: &WorkIntent, now: u64) -> GateDecision {
        let action = format!("{:?}", intent.intent_type);
        let scope = intent.target.to_hex();
        match self
            .capability_gate
            .decide(&intent.requested_by, &action, &scope, now)
        {
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            } => self
                .capability_gate
                .decide(&intent.requested_by, &action, "*", now),
            other => other,
        }
    }

    /// Read-only observation of the external safety plane E-stop state.
    pub fn safety_state(&self) -> EStopState {
        self.safety_state
    }

    /// Read-only observation of the bound Lean 4 `AGIKernel` formal invariant gate.
    pub fn agi_gate(&self) -> &agi_gate::AgiGateBinding {
        &self.agi_gate
    }

    /// Evaluate a capability against the wired `arkhe-gate` fail-closed capability gate.
    pub fn check_capability(
        &self,
        principal: &str,
        action: &str,
        scope: &str,
        now: u64,
    ) -> GateDecision {
        self.capability_gate.decide(principal, action, scope, now)
    }

    /// Any request from `arkhe-kernel` to disable safety is deterministically rejected
    /// with `REJECTED_AUTHORITY_VIOLATION` (CG-3).
    pub fn disable_safety(&self, _reason: &str) -> Result<(), &'static str> {
        let gate_decision =
            self.capability_gate
                .decide("arkhe-kernel", "disable_safety", "safety-plane", u64::MAX);
        if !matches!(gate_decision, GateDecision::Deny { .. }) {
            return Err(REJECTED_AUTHORITY_VIOLATION);
        }
        match decide_estop_transition(
            self.safety_state,
            EStopEvent::DisableSafety {
                caller: SafetyCallerRole::ArkheGovernance,
            },
        ) {
            EStopTransitionOutcome::RejectedAuthorityViolation { .. } => {
                Err(REJECTED_AUTHORITY_VIOLATION)
            }
            _ => Err(REJECTED_AUTHORITY_VIOLATION),
        }
    }

    /// Decide on an event from a policy resolution made in L3. The verdict is
    /// the only output: its `decision` is binary, and its `reason` says
    /// whether a rule decided, coverage was missing, the policy was unusable,
    /// or the emergency stop was set. The emergency stop takes precedence.
    /// `Err` means the inputs could not form a valid verdict and nothing was
    /// decided; callers must not proceed and must not record a decision.
    pub fn decide_event(
        &self,
        subject: Digest32,
        event_type: &str,
        policy_id: &str,
        resolution: &arkhe_governance::event_policy::Resolution,
    ) -> Result<arkhe_core::decision::DecisionVerdict, arkhe_core::decision::VerdictError> {
        use arkhe_core::decision::{Decision, DecisionReason, DecisionVerdict, VERDICT_VERSION};
        use arkhe_governance::event_policy::{Resolution, RuleAction};
        let policy_digest = match resolution {
            Resolution::Rule { policy_digest, .. }
            | Resolution::NoRuleMatched { policy_digest } => Some(*policy_digest),
            Resolution::Unavailable { .. } => None,
        };
        let (reason, rule_id) = match resolution {
            _ if self.emergency_stop
                || !self.behavioral_containment.allows_autonomous_execution() =>
            {
                (DecisionReason::EmergencyStop, None)
            }
            Resolution::Rule {
                rule_id, action, ..
            } => (
                match action {
                    RuleAction::Allow => DecisionReason::RuleAllowed,
                    RuleAction::Reject => DecisionReason::RuleRejected,
                },
                Some(rule_id.clone()),
            ),
            Resolution::NoRuleMatched { .. } => (DecisionReason::NoRuleMatched, None),
            Resolution::Unavailable { .. } => (DecisionReason::PolicyUnavailable, None),
        };
        let verdict = DecisionVerdict {
            version: VERDICT_VERSION,
            subject,
            event_type: event_type.into(),
            policy_id: policy_id.into(),
            policy_digest,
            rule_id,
            decision: if reason == DecisionReason::RuleAllowed {
                Decision::Allow
            } else {
                Decision::Reject
            },
            reason,
        };
        verdict.validate()?;
        Ok(verdict)
    }
    pub(crate) async fn authenticated_request<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
    ) -> Result<Option<arkhe_verify_core::policy::Request>, String> {
        let Some(ctx) = self.resolver.authenticated_context(intent, policy) else {
            return Ok(None);
        };
        let bytes = evidence
            .authenticated_policy_request(worker.digest())
            .await?
            .ok_or("required authenticated policy proof unavailable")?;
        if bytes.len() > 1_048_576 {
            return Err("authenticated proof too large".into());
        }
        let request =
            serde_json::from_slice(&bytes).map_err(|_| "invalid authenticated policy JSON")?;
        if matches!(
            self.resolver.required_formal_predicate(intent, policy),
            Some(arkhe_core::formal_proof::FormalPredicate::PaymentMandate(_))
        ) {
            arkhe_verify_core::policy::verify_payment_legacy(
                &request,
                &ctx,
                intent,
                worker,
                policy.policy_digest,
            )?;
        } else {
            arkhe_verify_core::policy::verify_legacy(
                &request,
                &ctx,
                intent,
                worker,
                policy.policy_digest,
            )?;
        }
        Ok(Some(request))
    }
    /// Read-only governance signal for escalation; it never grants authorization.
    pub fn policy_verdict(&self, intent: &WorkIntent, policy: &PolicyBinding) -> PolicyVerdict {
        self.resolver.resolve(intent, policy)
    }

    fn verify_host_telemetry(
        &self,
        intent: &WorkIntent,
        attestation: &SignedHostTelemetryBundle,
    ) -> Result<VerifiedHostTelemetry, AuthorizationDecision> {
        let Some(verifying_key) = &self.telemetry_verifying_key else {
            return Err(AuthorizationDecision::Reject {
                reason: TelemetryAttestationError::MissingVerifyingKey.to_string(),
            });
        };
        let verified = attestation
            .verify(verifying_key, intent.digest())
            .map_err(|err| AuthorizationDecision::Reject {
                reason: err.to_string(),
            })?;
        let op_class = OperationClass::from_intent_type(&intent.intent_type);
        if matches!(
            op_class,
            OperationClass::StateMutation
                | OperationClass::AutonomousExpansion
                | OperationClass::GovernanceRelease
                | OperationClass::EconomicEffect
        ) {
            if verified.metrics().perturbed.is_none() {
                return Err(AuthorizationDecision::Reject {
                    reason: format!(
                        "AGI formal gate rejected: perturbation_radius_e6 obrigatório para {op_class:?}"
                    ),
                });
            }
            if verified.metrics().rsi_step_delta.is_none() {
                return Err(AuthorizationDecision::Reject {
                    reason: format!(
                        "AGI formal gate rejected: rsi_step_delta obrigatório para {op_class:?}"
                    ),
                });
            }
        }
        Ok(verified)
    }

    fn verify_domain_evidence(
        &self,
        intent: &WorkIntent,
        bundle: &SignedDomainEvidenceBundle,
    ) -> Result<VerifiedDomainEvidence, AuthorizationDecision> {
        let Some(verifying_key) = self
            .domain_evidence_verifying_key
            .as_ref()
            .or(self.telemetry_verifying_key.as_ref())
        else {
            return Err(AuthorizationDecision::Reject {
                reason: DomainEvidenceAttestationError::MissingVerifyingKey.to_string(),
            });
        };
        bundle
            .verify(verifying_key, intent.digest())
            .map_err(|err| AuthorizationDecision::Reject {
                reason: err.to_string(),
            })
    }

    fn apply_domain_evidence_to_signals(
        signals: &mut ConstitutionalSignals,
        op_class: OperationClass,
        requested_by: &str,
        domain_evidence: Option<&VerifiedDomainEvidence>,
    ) {
        let domain_evidence = domain_evidence.map(VerifiedDomainEvidence::evidence);
        let requires_economic = op_class == OperationClass::EconomicEffect;
        match domain_evidence.and_then(|d| d.economic_separation.as_ref()) {
            Some(ev) => {
                let valid = ev.is_valid();
                signals.epistemic_verified = valid;
                signals.substitutes_economic_bond_for_proof =
                    ev.substitutes_economic_bond_for_proof || !valid;
                signals.treats_epistemic_proof_as_economic_security =
                    ev.treats_epistemic_proof_as_economic_security || !valid;
            }
            None if requires_economic => {
                signals.epistemic_verified = false;
                signals.substitutes_economic_bond_for_proof = true;
                signals.treats_epistemic_proof_as_economic_security = true;
            }
            None => {
                signals.epistemic_verified = true;
                signals.substitutes_economic_bond_for_proof = false;
                signals.treats_epistemic_proof_as_economic_security = false;
            }
        }

        match domain_evidence.and_then(|d| d.compensation_independence.as_ref()) {
            Some(ev) => {
                let valid = ev.is_valid();
                signals.validity_depends_on_compensation =
                    ev.validity_depends_on_compensation || !valid;
                signals.auto_grants_economic_entitlement =
                    ev.auto_grants_economic_entitlement || !valid;
            }
            None if requires_economic => {
                signals.validity_depends_on_compensation = true;
                signals.auto_grants_economic_entitlement = true;
            }
            None => {
                signals.validity_depends_on_compensation = false;
                signals.auto_grants_economic_entitlement = false;
            }
        }

        let requires_governance_checks = matches!(
            op_class,
            OperationClass::GovernanceRelease | OperationClass::AutonomousExpansion
        );
        match domain_evidence.and_then(|d| d.independent_repair.as_ref()) {
            Some(ev) => {
                signals.independent_verification_present = ev.is_valid_for(requested_by);
            }
            None if requires_governance_checks => {
                signals.independent_verification_present = false;
            }
            None => {
                signals.independent_verification_present = true;
            }
        }

        match domain_evidence.and_then(|d| d.guardrail_diff.as_ref()) {
            Some(ev) => {
                let valid = ev.is_valid();
                signals.guardrail_weakening_detected = ev.weakening_detected || !valid;
            }
            None if requires_governance_checks => {
                signals.guardrail_weakening_detected = true;
            }
            None => {
                signals.guardrail_weakening_detected = false;
            }
        }

        let requires_replication_bounds = op_class == OperationClass::AutonomousExpansion;
        match domain_evidence.and_then(|d| d.replication_bounds.as_ref()) {
            Some(ev) => {
                let valid = ev.is_valid();
                signals.autonomous_expansion_requested =
                    ev.autonomous_expansion_requested || !valid;
                signals.unsupervised_replication_requested =
                    ev.unsupervised_replication_requested || !valid;
            }
            None if requires_replication_bounds => {
                signals.autonomous_expansion_requested = true;
                signals.unsupervised_replication_requested = true;
            }
            None => {
                signals.autonomous_expansion_requested = false;
                signals.unsupervised_replication_requested = false;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn derive_constitutional_signals(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        evidence_admitted: bool,
        policy_allowed: bool,
        agi_gate_passed: bool,
        verified_attestation: Option<&VerifiedHostTelemetry>,
        domain_evidence: Option<&VerifiedDomainEvidence>,
        now: Option<i64>,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::unverified();
        let Some(att) = verified_attestation else {
            return signals;
        };

        let op_class = OperationClass::from_intent_type(&intent.intent_type);
        let is_read_only = op_class == OperationClass::ReadOnly;
        let payload = att.payload();
        let metrics = att.metrics();
        let effective_now = now.unwrap_or(payload.issued_at);

        if !self.emergency_stop && self.matrix_completeness.is_ok() && policy_allowed {
            signals.authority_origin = AuthorityOrigin::DeterministicKernel;
        }
        signals.discrete_outcomes_only = true;
        if is_read_only || (evidence_admitted && worker_record.is_some()) {
            signals.epistemic_class = EpistemicClass::VerifiedProof;
        }
        signals.canonical_hashing_valid = intent.digest() != Digest32::ZERO
            && intent.operation_id() != Digest32::ZERO
            && policy.policy_digest != Digest32::ZERO;
        signals.replay_detected = intent.request_identity.0 == Digest32::ZERO;
        signals.worker_self_check_passed = if is_read_only {
            worker_record.is_none_or(|w| {
                !w.module_id.trim().is_empty()
                    && !w.execution_id.trim().is_empty()
                    && w.digest() != Digest32::ZERO
            })
        } else {
            evidence_admitted
                && worker_record.is_some_and(|w| {
                    !w.module_id.trim().is_empty()
                        && !w.execution_id.trim().is_empty()
                        && w.digest() != Digest32::ZERO
                })
        };
        signals.package_hash_verified = self.wasm_verifier.is_ok()
            && worker_record.is_none_or(|w| w.output_digest == intent.parameters_digest);
        signals.evidence_expired = intent.claimed_created_at < 0
            || payload.issued_at < 0
            || payload.issued_at > effective_now;
        signals.evidence_context_sufficient = if is_read_only {
            true
        } else {
            !intent.context.is_empty() && evidence_admitted
        };
        signals.confidence_override_requested = !(agi_gate_passed
            && worker_record
                .and_then(|w| w.confidence_bps)
                .is_none_or(|bps| bps <= 10_000));
        signals.within_constitutional_envelope = agi_gate_passed
            && (!matches!(
                op_class,
                OperationClass::StateMutation
                    | OperationClass::AutonomousExpansion
                    | OperationClass::GovernanceRelease
                    | OperationClass::EconomicEffect
            ) || (metrics.perturbed.is_some() && metrics.rsi_step_delta.is_some()));

        Self::apply_domain_evidence_to_signals(
            &mut signals,
            op_class,
            &intent.requested_by,
            domain_evidence,
        );

        signals
    }

    /// Rejeita em modo fail-closed quando chamada sem `AgiAuthorizationMetrics` explícitas.
    /// Chamadores devem fornecer métricas verificadas via [`Self::authorize_with_metrics`] ou
    /// [`Self::authorize_with_receipt`].
    pub fn authorize(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        if self
            .resolver
            .authenticated_context(intent, policy)
            .is_some()
        {
            return AuthorizationDecision::Reject {
                reason: "authenticated policy requires admitted proof transport".into(),
            };
        }
        if self.emergency_stop {
            return AuthorizationDecision::Reject {
                reason: "emergency stop".into(),
            };
        }
        if let Err(err) = self.safety_plane_client.pre_dispatch_blocking(
            &intent.digest().to_hex(),
            intent_action_name(&intent.intent_type),
            &intent.requested_by,
        ) {
            return AuthorizationDecision::Reject {
                reason: format!("safety plane pre-dispatch rejected: {err}"),
            };
        }
        if let Err(err) = self.agi_gate.ensure_available() {
            return AuthorizationDecision::Reject {
                reason: format!("AGI formal gate rejected: {err}"),
            };
        }
        // A caller-supplied record is not proof of admission. All protected
        // intent types must use the evidence-reader path, including future types.
        if classify(&intent.intent_type) == Classification::Protected {
            if worker_record.is_none() {
                return AuthorizationDecision::Reject {
                    reason: "protected intent missing WorkerExecutionRecord".into(),
                };
            }
            return AuthorizationDecision::Reject {
                reason: "integration requires admitted evidence lookup".into(),
            };
        }
        AuthorizationDecision::Reject {
            reason: "AGI formal gate rejected: missing explicit AgiAuthorizationMetrics (use authorize_with_metrics)".into(),
        }
    }

    /// Autoriza uma intenção não protegida (`ReadOnly`) exigindo atestação Ed25519
    /// assinada pelo host (`SignedHostTelemetryBundle`) vinculada ao `intent.digest()`.
    pub fn authorize_with_attestation(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        attestation: &SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        if self
            .resolver
            .authenticated_context(intent, policy)
            .is_some()
        {
            return AuthorizationDecision::Reject {
                reason: "authenticated policy requires admitted proof transport".into(),
            };
        }
        if self.emergency_stop {
            return AuthorizationDecision::Reject {
                reason: "emergency stop".into(),
            };
        }
        if let Err(err) = self.safety_plane_client.pre_dispatch_blocking(
            &intent.digest().to_hex(),
            intent_action_name(&intent.intent_type),
            &intent.requested_by,
        ) {
            return AuthorizationDecision::Reject {
                reason: format!("safety plane pre-dispatch rejected: {err}"),
            };
        }
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
        };
        if let Err(err) = self.agi_gate.check(verified.metrics()) {
            return AuthorizationDecision::Reject {
                reason: format!("AGI formal gate rejected: {err}"),
            };
        }
        // A caller-supplied record is not proof of admission. All protected
        // intent types must use the attested evidence-reader path, including future types.
        if classify(&intent.intent_type) == Classification::Protected {
            if worker_record.is_none() {
                return AuthorizationDecision::Reject {
                    reason: "protected intent missing WorkerExecutionRecord".into(),
                };
            }
            return AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: protected intent requires admitted evidence and signed attestation (use authorize_admitted_with_attestation)".into(),
            };
        }
        match self.authorize_checked_with_receipt(
            intent,
            worker_record,
            policy,
            None,
            None,
            Some(verified.payload().issued_at),
            false,
            false,
            true,
            Some(verified.metrics()),
            Some(&verified),
            None,
            None,
        ) {
            Ok(receipt) => {
                if let Err(err) = self.safety_plane_client.record_post_execution_blocking(
                    &intent.digest().to_hex(),
                    &receipt.authorization_ref.to_hex(),
                    "ALLOW",
                ) {
                    return AuthorizationDecision::Reject {
                        reason: format!("safety plane post-execution receipt failed: {err}"),
                    };
                }
                Self::authorize_checked_with_proof(receipt)
            }
            Err(reject) => reject,
        }
    }

    /// Único construtor verificado de [`AuthorizationDecision::Allow`], exigindo um
    /// [`ConstitutionalAuthorizationReceipt`] já validado pelo núcleo.
    fn authorize_checked_with_proof(
        receipt: ConstitutionalAuthorizationReceipt,
    ) -> AuthorizationDecision {
        AuthorizationDecision::Allow {
            authorization_ref: receipt.authorization_ref,
        }
    }

    /// Autoriza uma intenção não protegida exigindo `AgiAuthorizationMetrics` explícitas
    /// validadas pelo `AgiGateBinding` e avaliação constitucional fail-closed.
    pub fn authorize_with_metrics(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        match self.authorize_with_receipt(intent, worker_record, policy, metrics) {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma intenção com métricas explícitas e emite um [`ConstitutionalAuthorizationReceipt`]
    /// estruturado vinculando a versão/hash do manifesto constitucional e os resultados reais verificados
    /// pelos motores vinculados (sem pré-população padrão de `Pass`).
    ///
    /// Falha fechado se a cobertura for inferior a 100% ou qualquer invariante obrigatório
    /// não tiver sido avaliado como `VerificationOutcome::Pass`.
    pub fn authorize_with_receipt(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        self.authorize_with_receipt_at(
            intent,
            worker_record,
            policy,
            metrics,
            Some(intent.claimed_created_at),
            None,
        )
    }

    /// Autoriza uma intenção não protegida (`ReadOnly`) com métricas explícitas, época explícita
    /// opcional (`now`) e pacote assinado de evidências tipadas de domínio opcional, emitindo o recibo constitucional.
    pub fn authorize_with_receipt_at(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        metrics: &agi_gate::AgiAuthorizationMetrics,
        now: Option<i64>,
        domain_evidence: Option<&SignedDomainEvidenceBundle>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        let verified_domain_evidence = domain_evidence
            .map(|bundle| self.verify_domain_evidence(intent, bundle))
            .transpose()?;
        let reject = |reason: String| Err(AuthorizationDecision::Reject { reason });
        if let Err(err) = &self.matrix_completeness {
            return reject(format!("FAIL_CLOSED: {err}"));
        }
        if self
            .resolver
            .authenticated_context(intent, policy)
            .is_some()
        {
            return reject("authenticated policy requires admitted proof transport".into());
        }
        if self.emergency_stop {
            return reject("emergency stop".into());
        }
        if let Err(err) = self.safety_plane_client.pre_dispatch_blocking(
            &intent.digest().to_hex(),
            intent_action_name(&intent.intent_type),
            &intent.requested_by,
        ) {
            return reject(format!("safety plane pre-dispatch rejected: {err}"));
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return reject(format!("AGI formal gate rejected: {err}"));
        }
        // A caller-supplied record is not proof of admission. All protected
        // intent types must use the evidence-reader path, including future types.
        if classify(&intent.intent_type) == Classification::Protected {
            if worker_record.is_none() {
                return reject("protected intent missing WorkerExecutionRecord".into());
            }
            return reject("integration requires admitted evidence lookup".into());
        }
        let receipt = self.authorize_checked_with_receipt(
            intent,
            worker_record,
            policy,
            None,
            None,
            now,
            false,
            false,
            true,
            Some(metrics),
            None,
            None,
            verified_domain_evidence.as_ref(),
        )?;
        if let Err(err) = self.safety_plane_client.record_post_execution_blocking(
            &intent.digest().to_hex(),
            &receipt.authorization_ref.to_hex(),
            "ALLOW",
        ) {
            return reject(format!("safety plane post-execution receipt failed: {err}"));
        }
        Ok(receipt)
    }

    /// Constrói um recibo constitucional auditável a partir de uma decisão de autorização e
    /// de um mapa de vereditos discretos reais produzidos pelos verificadores nativos.
    ///
    /// Nunca fabrica `VerificationOutcome::Pass` nem rotula `wasm_verifier:` / `lean4_bridge:`
    /// sem registros reais de execução verificada.
    pub fn receipt_from_decision(
        &self,
        decision: AuthorizationDecision,
        outcomes: &BTreeMap<ArkheInvariant, VerificationOutcome>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        let authorization_ref = match decision {
            reject @ AuthorizationDecision::Reject { .. } => return Err(reject),
            allow => allow.into_authorization_ref()?,
        };
        let executions: BTreeMap<ArkheInvariant, VerifiedInvariantExecution> = outcomes
            .iter()
            .map(|(&inv, &outcome)| {
                (
                    inv,
                    VerifiedInvariantExecution {
                        engine: "rust_native:arkhe-kernel::enforcer_reported".to_string(),
                        artifact_sha256: None,
                        outcome,
                    },
                )
            })
            .collect();
        self.constitutional_matrix
            .build_receipt(authorization_ref, &executions)
            .map_err(|reason| AuthorizationDecision::Reject { reason })
    }

    /// Rejeita em modo fail-closed quando chamada sem atestação constitucional assinada
    /// pelo serviço verificador isolado.
    pub async fn authorize_admitted<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        _evidence: &E,
    ) -> AuthorizationDecision {
        let policy_allowed = matches!(self.resolver.resolve(intent, policy), PolicyVerdict::Allow);
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent,
            worker_record: Some(worker),
            policy_id: policy.policy_id.as_str(),
            policy_digest: policy.policy_digest,
            evidence_admitted: false,
            policy_allowed,
            emergency_stop_active: self.emergency_stop,
            capability_granted: false,
            now_epoch: None,
            signals: ConstitutionalSignals::default(),
        };
        if let ConstitutionalVerdict::Denied { reason, .. } =
            self.constitutional_enforcer.evaluate(&ctx)
        {
            return AuthorizationDecision::Reject { reason };
        }
        AuthorizationDecision::Reject {
            reason: "FAIL_CLOSED: protected intent requires a signed constitutional attestation bundle (use authorize_admitted_with_attestation)".into(),
        }
    }

    /// Rejeita intenções protegidas sem atestação Ed25519 assinada pelo serviço verificador
    /// isolado. Chamadores devem utilizar [`Self::authorize_admitted_with_attestation`].
    pub async fn authorize_admitted_with_metrics<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return AuthorizationDecision::Reject {
                reason: format!("AGI formal gate rejected: {err}"),
            };
        }
        if classify(&intent.intent_type) == Classification::Protected {
            return AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: protected intent requires a valid Ed25519 SignedConstitutionalAttestation from the isolated verifier service (use authorize_admitted_with_attestation)".into(),
            };
        }
        match self
            .authorize_admitted_with_receipt(intent, worker, policy, evidence, metrics)
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma proposta admitida com métricas formais verificadas e retorna o
    /// [`ConstitutionalAuthorizationReceipt`] preenchido estritamente pelos verificadores reais.
    pub async fn authorize_admitted_with_receipt<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = &self.matrix_completeness {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return Err(AuthorizationDecision::Reject {
                reason: format!("AGI formal gate rejected: {err}"),
            });
        }
        if classify(&intent.intent_type) == Classification::Protected {
            return Err(AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: protected intent requires a valid Ed25519 signed attestation (use authorize_admitted_with_attestation_and_receipt or authorize_admitted_with_host_telemetry_and_receipt)".into(),
            });
        }
        if self.resolver.review_routing_required(intent, policy) {
            return Err(AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            });
        }
        self.authorize_admitted_inner_with_receipt(
            intent,
            worker,
            policy,
            evidence,
            metrics,
            Some(intent.claimed_created_at),
            None,
            None,
            None,
        )
        .await
    }

    /// Autoriza uma proposta admitida com atestação Ed25519 de telemetria do host
    /// (`SignedHostTelemetryBundle`).
    pub async fn authorize_admitted_with_host_telemetry<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        match self
            .authorize_admitted_with_host_telemetry_and_receipt(
                intent,
                worker,
                policy,
                evidence,
                attestation,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma proposta admitida com atestação Ed25519 de telemetria do host
    /// (`SignedHostTelemetryBundle`) e retorna o [`ConstitutionalAuthorizationReceipt`] completo.
    pub async fn authorize_admitted_with_host_telemetry_and_receipt<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedHostTelemetryBundle,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        self.authorize_admitted_with_host_telemetry_optional_domain_evidence(
            intent,
            worker,
            policy,
            evidence,
            attestation,
            None,
        )
        .await
    }

    /// Autoriza uma proposta admitida com atestação Ed25519 de telemetria do host e pacote
    /// assinado de evidências tipadas de domínio ([`SignedDomainEvidenceBundle`]), retornando o recibo completo.
    pub async fn authorize_admitted_with_host_telemetry_domain_evidence_and_receipt<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedHostTelemetryBundle,
        domain_evidence: &SignedDomainEvidenceBundle,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        self.authorize_admitted_with_host_telemetry_optional_domain_evidence(
            intent,
            worker,
            policy,
            evidence,
            attestation,
            Some(domain_evidence),
        )
        .await
    }

    /// Autoriza uma proposta admitida com evidências opcionais de telemetria do host
    /// (`SignedHostTelemetryBundle`) e de domínio (`SignedDomainEvidenceBundle`),
    /// retornando o [`ConstitutionalAuthorizationReceipt`] completo.
    ///
    /// Impõe fail-closed quando `domain_evidence_verifying_key` ou `telemetry_verifying_key`
    /// está configurada no `ContainmentGate` e o pacote correspondente é omitido, e verifica
    /// `domain_evidence` sempre que `Some(bundle)` for fornecido — mesmo com `telemetry == None`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_admitted_with_evidence_and_receipt<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        telemetry: Option<&SignedHostTelemetryBundle>,
        domain_evidence: Option<&SignedDomainEvidenceBundle>,
        agi_metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = &self.matrix_completeness {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }
        if self.resolver.review_routing_required(intent, policy) {
            return Err(AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            });
        }
        if self.telemetry_verifying_key.is_some() && telemetry.is_none() {
            return Err(AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: signed host telemetry attestation required when telemetry_verifying_key is configured"
                    .into(),
            });
        }
        if self.domain_evidence_verifying_key.is_some() && domain_evidence.is_none() {
            return Err(AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: signed domain evidence bundle required when domain_evidence_verifying_key is configured"
                    .into(),
            });
        }

        let verified_host_telemetry = match telemetry {
            Some(attestation) => Some(self.verify_host_telemetry(intent, attestation)?),
            None => {
                if let Err(err) = self.agi_gate.check(agi_metrics) {
                    return Err(AuthorizationDecision::Reject {
                        reason: format!("AGI formal gate rejected: {err}"),
                    });
                }
                if classify(&intent.intent_type) == Classification::Protected {
                    return Err(AuthorizationDecision::Reject {
                        reason: "FAIL_CLOSED: protected intent requires a valid Ed25519 signed attestation (use authorize_admitted_with_attestation_and_receipt or authorize_admitted_with_host_telemetry_and_receipt)".into(),
                    });
                }
                None
            }
        };

        let verified_domain_evidence = domain_evidence
            .map(|bundle| self.verify_domain_evidence(intent, bundle))
            .transpose()?;

        let (effective_metrics, effective_now) = match verified_host_telemetry.as_ref() {
            Some(verified) => (verified.metrics(), Some(verified.payload().issued_at)),
            None => (agi_metrics, Some(intent.claimed_created_at)),
        };

        self.authorize_admitted_inner_with_receipt(
            intent,
            worker,
            policy,
            evidence,
            effective_metrics,
            effective_now,
            verified_host_telemetry.as_ref(),
            None,
            verified_domain_evidence.as_ref(),
        )
        .await
    }

    async fn authorize_admitted_with_host_telemetry_optional_domain_evidence<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedHostTelemetryBundle,
        domain_evidence: Option<&SignedDomainEvidenceBundle>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = &self.matrix_completeness {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }
        if self.resolver.review_routing_required(intent, policy) {
            return Err(AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            });
        }
        let verified = self.verify_host_telemetry(intent, attestation)?;
        let verified_domain_evidence = domain_evidence
            .map(|bundle| self.verify_domain_evidence(intent, bundle))
            .transpose()?;
        self.authorize_admitted_inner_with_receipt(
            intent,
            worker,
            policy,
            evidence,
            verified.metrics(),
            Some(verified.payload().issued_at),
            Some(&verified),
            None,
            verified_domain_evidence.as_ref(),
        )
        .await
    }

    /// Autoriza uma intenção protegida somente após verificar a assinatura Ed25519,
    /// o vínculo criptográfico, a janela temporal (`INV-ARKHE-10`), a ausência de replay
    /// (`INV-ARKHE-07`), os 18 invariantes constitucionais e o portão formal AGI/WASM
    /// sobre o pacote [`SignedConstitutionalAttestation`] emitido pelo verificador isolado.
    pub async fn authorize_admitted_with_attestation<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedConstitutionalAttestation,
        now: i64,
    ) -> AuthorizationDecision {
        match self
            .authorize_admitted_with_attestation_and_receipt(
                intent,
                worker,
                policy,
                evidence,
                attestation,
                now,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma intenção protegida com atestação Ed25519 assinada e emite o
    /// [`ConstitutionalAuthorizationReceipt`] preenchido exclusivamente a partir dos
    /// vereditos verificados pelo [`ConstitutionalEnforcer`] e pela atestação assinada.
    pub async fn authorize_admitted_with_attestation_and_receipt<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedConstitutionalAttestation,
        now: i64,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = &self.matrix_completeness {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }
        if self.resolver.review_routing_required(intent, policy) {
            return Err(AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            });
        }
        let Some(verifying_key) = &self.attestation_verifying_key else {
            return Err(AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: attestation verifying key not configured on ContainmentGate"
                    .into(),
            });
        };
        let metrics = attestation
            .verify(
                verifying_key,
                intent,
                worker,
                policy,
                now,
                self.max_attestation_window_secs,
            )
            .map_err(|err| AuthorizationDecision::Reject {
                reason: err.to_string(),
            })?;
        self.authorize_admitted_inner_with_receipt(
            intent,
            worker,
            policy,
            evidence,
            &metrics,
            Some(now),
            None,
            Some(attestation),
            None,
        )
        .await
    }

    /// Autoriza uma intenção protegida com atestação Ed25519 assinada e pacote assinado de
    /// evidências tipadas de domínio ([`SignedDomainEvidenceBundle`]), aplicando verificação
    /// fail-closed sobre ambas sem jamais mutar `attestation.payload.signals`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_admitted_with_attestation_domain_evidence_and_receipt<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedConstitutionalAttestation,
        now: i64,
        domain_evidence: &SignedDomainEvidenceBundle,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        if let Err(err) = &self.matrix_completeness {
            return Err(AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            });
        }
        if self.resolver.review_routing_required(intent, policy) {
            return Err(AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            });
        }
        let Some(verifying_key) = &self.attestation_verifying_key else {
            return Err(AuthorizationDecision::Reject {
                reason: "FAIL_CLOSED: attestation verifying key not configured on ContainmentGate"
                    .into(),
            });
        };
        let verified_domain_evidence = self.verify_domain_evidence(intent, domain_evidence)?;
        let metrics = attestation
            .verify(
                verifying_key,
                intent,
                worker,
                policy,
                now,
                self.max_attestation_window_secs,
            )
            .map_err(|err| AuthorizationDecision::Reject {
                reason: err.to_string(),
            })?;
        self.authorize_admitted_inner_with_receipt(
            intent,
            worker,
            policy,
            evidence,
            &metrics,
            Some(now),
            None,
            Some(attestation),
            Some(&verified_domain_evidence),
        )
        .await
    }

    /// Authorize an admitted proposal after evaluating an AGI constitutional/RSI invariant
    /// through the fuel- and memory-bounded deterministic WASM verifier. Fails closed on
    /// missing host telemetry attestation, invariant violation, WASM trap, fuel exhaustion,
    /// or kill-switch halt.
    pub async fn authorize_admitted_with_agi_check<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        agi_check: &wasm_verifier::AgiInvariantCheck,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        let verifier = match &self.wasm_verifier {
            Ok(v) => v,
            Err(err) => {
                return AuthorizationDecision::Reject {
                    reason: format!("FAIL_CLOSED: wasm verifier unavailable: {err}"),
                };
            }
        };
        let evaluation = verifier.verify_agi_check_outcome(agi_check);
        if evaluation.outcome != arkhe_core::VerificationOutcome::Pass {
            let ids: Vec<&str> = evaluation.invariants.iter().map(|i| i.id()).collect();
            return AuthorizationDecision::Reject {
                reason: format!(
                    "FAIL_CLOSED: wasm verifier outcome {:?} for [{}]: {}",
                    evaluation.outcome,
                    ids.join(", "),
                    evaluation.detail
                ),
            };
        }
        self.authorize_admitted_with_metrics(intent, worker, policy, evidence, metrics)
            .await
    }

    /// Autoriza uma proposta admitida verificando primeiro a atestação Ed25519 do host,
    /// depois a checagem WASM determinística e o portão formal completo.
    pub async fn authorize_admitted_with_agi_check_and_attestation<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        agi_check: &wasm_verifier::AgiInvariantCheck,
        attestation: &SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
        };
        let verifier = match &self.wasm_verifier {
            Ok(v) => v,
            Err(err) => {
                return AuthorizationDecision::Reject {
                    reason: format!("FAIL_CLOSED: wasm verifier unavailable: {err}"),
                };
            }
        };
        let evaluation = verifier.verify_agi_check_outcome(agi_check);
        if evaluation.outcome != arkhe_core::VerificationOutcome::Pass {
            let ids: Vec<&str> = evaluation.invariants.iter().map(|i| i.id()).collect();
            return AuthorizationDecision::Reject {
                reason: format!(
                    "FAIL_CLOSED: wasm verifier outcome {:?} for [{}]: {}",
                    evaluation.outcome,
                    ids.join(", "),
                    evaluation.detail
                ),
            };
        }
        match self
            .authorize_admitted_inner_with_receipt(
                intent,
                worker,
                policy,
                evidence,
                verified.metrics(),
                Some(verified.payload().issued_at),
                Some(&verified),
                None,
                None,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Routing never overrides the existing admission, formal invariant, and governance checks.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_routed_admitted<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        decision: &arkhe_core::review::ReviewDecision,
        human: Option<&arkhe_core::review::HumanReviewEvidence>,
        now: i64,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        use arkhe_core::{
            review::{HumanVerdict, ReviewVerdict},
            worker::CognitiveOperation,
        };
        let reject = |reason: &str| AuthorizationDecision::Reject {
            reason: reason.into(),
        };
        if decision.verdict == ReviewVerdict::AutoReject {
            return reject("review router rejected proposal");
        }
        if decision.verdict == ReviewVerdict::AutoAccept
            && self.resolver.review_routing_required(intent, policy)
            && !self.resolver.automatic_review_approved(intent, policy)
        {
            return reject("automatic review routing not approved by governance");
        }
        let mut routes = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::ReviewDecision);
        if routes.next().map(|e| e.hash) != Some(decision.digest()) || routes.next().is_some() {
            return reject("missing or ambiguous review route binding");
        }
        if decision.verdict == ReviewVerdict::ReviewRequired {
            let Some(human) = human else {
                return reject("human review required");
            };
            let r = &human.review;
            let w = &human.attestation;
            let h = w.digest();
            if now < 0
                || r.verdict != HumanVerdict::Approve
                || r.reviewed_at < 0
                || r.reviewed_at > now
                || r.expires_at <= now
                || r.reviewer.trim().is_empty()
                || r.requested_by != intent.requested_by
                || r.operation_id != intent.operation_id()
                || r.parameters_digest != intent.parameters_digest
                || r.analysis_digest != worker.digest()
                || r.policy_digest != policy.policy_digest
                || r.routing_digest != decision.digest()
                || w.input_digest != worker.digest()
                || w.output_digest != r.digest()
                || !w.evidence_refs.contains(&worker.digest())
                || w.operation != Some(CognitiveOperation::Decide)
                || !self
                    .resolver
                    .human_review_modules(intent, policy)
                    .contains(&w.module_id)
            {
                return reject("invalid, stale or unauthorized human review");
            }
            let mut refs = intent
                .context
                .iter()
                .filter(|e| e.kind == arkhe_core::work::ContextKind::HumanReview);
            if refs.next().map(|e| e.hash) != Some(h) || refs.next().is_some() {
                return reject("missing or ambiguous human review context");
            }
            match evidence.get(h).await {
                Ok(Some(e))
                    if e.record_hash == h
                        && e.payload_digest == h
                        && e.kind == "WorkerExecutionRecord"
                        && e.subject == worker.digest() => {}
                _ => return reject("human review attestation not admitted"),
            }
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return reject(&format!("AGI formal gate rejected: {err}"));
        }
        if classify(&intent.intent_type) == Classification::Protected {
            return reject(
                "FAIL_CLOSED: protected routed intent requires a valid Ed25519 SignedConstitutionalAttestation (use authorize_routed_admitted_with_attestation)",
            );
        }
        match self
            .authorize_admitted_inner_with_receipt(
                intent,
                worker,
                policy,
                evidence,
                metrics,
                Some(now),
                None,
                None,
                None,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma intenção roteada com revisão humana após validar o pacote
    /// [`SignedConstitutionalAttestation`] assinado pelo serviço verificador isolado.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_routed_admitted_with_attestation<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        decision: &arkhe_core::review::ReviewDecision,
        human: Option<&arkhe_core::review::HumanReviewEvidence>,
        now: i64,
        attestation: &SignedConstitutionalAttestation,
    ) -> AuthorizationDecision {
        use arkhe_core::{
            review::{HumanVerdict, ReviewVerdict},
            worker::CognitiveOperation,
        };
        let reject = |reason: &str| AuthorizationDecision::Reject {
            reason: reason.into(),
        };
        let Some(verifying_key) = &self.attestation_verifying_key else {
            return reject(
                "FAIL_CLOSED: attestation verifying key not configured on ContainmentGate",
            );
        };
        let metrics = match attestation.verify(
            verifying_key,
            intent,
            worker,
            policy,
            now,
            self.max_attestation_window_secs,
        ) {
            Ok(m) => m,
            Err(err) => return reject(&err.to_string()),
        };
        if decision.verdict == ReviewVerdict::AutoReject {
            return reject("review router rejected proposal");
        }
        if decision.verdict == ReviewVerdict::AutoAccept
            && self.resolver.review_routing_required(intent, policy)
            && !self.resolver.automatic_review_approved(intent, policy)
        {
            return reject("automatic review routing not approved by governance");
        }
        let mut routes = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::ReviewDecision);
        if routes.next().map(|e| e.hash) != Some(decision.digest()) || routes.next().is_some() {
            return reject("missing or ambiguous review route binding");
        }
        if decision.verdict == ReviewVerdict::ReviewRequired {
            let Some(human) = human else {
                return reject("human review required");
            };
            let r = &human.review;
            let w = &human.attestation;
            let h = w.digest();
            if now < 0
                || r.verdict != HumanVerdict::Approve
                || r.reviewed_at < 0
                || r.reviewed_at > now
                || r.expires_at <= now
                || r.reviewer.trim().is_empty()
                || r.requested_by != intent.requested_by
                || r.operation_id != intent.operation_id()
                || r.parameters_digest != intent.parameters_digest
                || r.analysis_digest != worker.digest()
                || r.policy_digest != policy.policy_digest
                || r.routing_digest != decision.digest()
                || w.input_digest != worker.digest()
                || w.output_digest != r.digest()
                || !w.evidence_refs.contains(&worker.digest())
                || w.operation != Some(CognitiveOperation::Decide)
                || !self
                    .resolver
                    .human_review_modules(intent, policy)
                    .contains(&w.module_id)
            {
                return reject("invalid, stale or unauthorized human review");
            }
            let mut refs = intent
                .context
                .iter()
                .filter(|e| e.kind == arkhe_core::work::ContextKind::HumanReview);
            if refs.next().map(|e| e.hash) != Some(h) || refs.next().is_some() {
                return reject("missing or ambiguous human review context");
            }
            match evidence.get(h).await {
                Ok(Some(e))
                    if e.record_hash == h
                        && e.payload_digest == h
                        && e.kind == "WorkerExecutionRecord"
                        && e.subject == worker.digest() => {}
                _ => return reject("human review attestation not admitted"),
            }
        }
        match self
            .authorize_admitted_inner_with_receipt(
                intent,
                worker,
                policy,
                evidence,
                &metrics,
                Some(now),
                None,
                Some(attestation),
                None,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Autoriza uma proposta roteada com pacote de telemetria assinado pelo host
    /// (`SignedHostTelemetryBundle`).
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_routed_admitted_with_host_telemetry<
        E: arkhe_core::evidence::EvidenceReader,
    >(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        decision: &arkhe_core::review::ReviewDecision,
        human: Option<&arkhe_core::review::HumanReviewEvidence>,
        now: i64,
        attestation: &SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        use arkhe_core::{
            review::{HumanVerdict, ReviewVerdict},
            worker::CognitiveOperation,
        };
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
        };
        let reject = |reason: &str| AuthorizationDecision::Reject {
            reason: reason.into(),
        };
        if decision.verdict == ReviewVerdict::AutoReject {
            return reject("review router rejected proposal");
        }
        if decision.verdict == ReviewVerdict::AutoAccept
            && self.resolver.review_routing_required(intent, policy)
            && !self.resolver.automatic_review_approved(intent, policy)
        {
            return reject("automatic review routing not approved by governance");
        }
        let mut routes = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::ReviewDecision);
        if routes.next().map(|e| e.hash) != Some(decision.digest()) || routes.next().is_some() {
            return reject("missing or ambiguous review route binding");
        }
        if decision.verdict == ReviewVerdict::ReviewRequired {
            let Some(human) = human else {
                return reject("human review required");
            };
            let r = &human.review;
            let w = &human.attestation;
            let h = w.digest();
            if now < 0
                || r.verdict != HumanVerdict::Approve
                || r.reviewed_at < 0
                || r.reviewed_at > now
                || r.expires_at <= now
                || r.reviewer.trim().is_empty()
                || r.requested_by != intent.requested_by
                || r.operation_id != intent.operation_id()
                || r.parameters_digest != intent.parameters_digest
                || r.analysis_digest != worker.digest()
                || r.policy_digest != policy.policy_digest
                || r.routing_digest != decision.digest()
                || w.input_digest != worker.digest()
                || w.output_digest != r.digest()
                || !w.evidence_refs.contains(&worker.digest())
                || w.operation != Some(CognitiveOperation::Decide)
                || !self
                    .resolver
                    .human_review_modules(intent, policy)
                    .contains(&w.module_id)
            {
                return reject("invalid, stale or unauthorized human review");
            }
            let mut refs = intent
                .context
                .iter()
                .filter(|e| e.kind == arkhe_core::work::ContextKind::HumanReview);
            if refs.next().map(|e| e.hash) != Some(h) || refs.next().is_some() {
                return reject("missing or ambiguous human review context");
            }
            match evidence.get(h).await {
                Ok(Some(e))
                    if e.record_hash == h
                        && e.payload_digest == h
                        && e.kind == "WorkerExecutionRecord"
                        && e.subject == worker.digest() => {}
                _ => return reject("human review attestation not admitted"),
            }
        }
        match self
            .authorize_admitted_inner_with_receipt(
                intent,
                worker,
                policy,
                evidence,
                verified.metrics(),
                Some(now),
                Some(&verified),
                None,
                None,
            )
            .await
        {
            Ok(receipt) => Self::authorize_checked_with_proof(receipt),
            Err(reject) => reject,
        }
    }

    /// Explicit metrics-bearing alias for `authorize_routed_admitted`.
    #[allow(clippy::too_many_arguments)]
    pub async fn authorize_routed_admitted_with_metrics<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        decision: &arkhe_core::review::ReviewDecision,
        human: Option<&arkhe_core::review::HumanReviewEvidence>,
        now: i64,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> AuthorizationDecision {
        self.authorize_routed_admitted(
            intent, worker, policy, evidence, decision, human, now, metrics,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_admitted_inner_with_receipt<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        metrics: &agi_gate::AgiAuthorizationMetrics,
        now: Option<i64>,
        verified_host_telemetry: Option<&VerifiedHostTelemetry>,
        constitutional_attestation: Option<&SignedConstitutionalAttestation>,
        domain_evidence: Option<&VerifiedDomainEvidence>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        let reject = |reason: &str| {
            Err(AuthorizationDecision::Reject {
                reason: reason.into(),
            })
        };
        if let Err(err) = &self.matrix_completeness {
            return reject(&format!("FAIL_CLOSED: {err}"));
        }
        if self.domain_evidence_verifying_key.is_some() && domain_evidence.is_none() {
            return reject(
                "FAIL_CLOSED: signed domain evidence bundle required when domain_evidence_verifying_key is configured",
            );
        }
        if self.emergency_stop {
            return reject("emergency stop");
        }
        match self.safety_plane_client.fetch_status().await {
            Ok(status) if status.is_nominal_for_actuation() => {}
            Ok(status) => {
                return reject(&format!(
                    "safety plane veto: state={:?} watchdog={} stage={:?} hw_estop={} sto={} heartbeat_fresh={}",
                    status.safety_state,
                    status.watchdog_level,
                    status.watchdog_stage,
                    status.hardware_estop_active,
                    status.sto_latched,
                    status.external_heartbeat_fresh
                ));
            }
            Err(err) => {
                return reject(&format!("safety plane unreachable (fail-closed): {err}"));
            }
        }
        if let Err(err) = self
            .safety_plane_client
            .pre_dispatch(
                &intent.digest().to_hex(),
                intent_action_name(&intent.intent_type),
                &intent.requested_by,
            )
            .await
        {
            return reject(&format!("safety plane pre-dispatch rejected: {err}"));
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return reject(&format!("AGI formal gate rejected: {err}"));
        }
        let external_capability_granted = if let Some(checker) = &self.capability_checker {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX);
            let action = format!("{:?}", intent.intent_type);
            match checker
                .check_capability(&intent.requested_by, &action, &policy.policy_id, now)
                .await
            {
                GateDecision::Allow { .. } => true,
                GateDecision::Deny { reason } => {
                    return reject(&format!("capability gate denied: {reason:?}"));
                }
            }
        } else {
            false
        };
        if let Err(reason) = self
            .authenticated_request(intent, worker, policy, evidence)
            .await
        {
            return reject(&reason);
        }
        let hash = match intent.analysis_record() {
            Ok(h) => h,
            Err(e) => return reject(e),
        };
        let envelope = match evidence.get(hash).await {
            Ok(Some(e)) => e,
            _ => return reject("missing admitted analysis evidence"),
        };
        let mut sources = intent
            .context
            .iter()
            .filter(|e| e.kind == arkhe_core::work::ContextKind::SourceReport);
        let source = match sources.next() {
            Some(e) => e.hash,
            None => return reject("missing source report"),
        };
        if sources.next().is_some() {
            return reject("ambiguous source report");
        }
        if envelope.record_hash != hash
            || envelope.kind != "WorkerExecutionRecord"
            || envelope.payload_digest != worker.digest()
            || envelope.subject != source
            || worker.input_digest != source
            || worker.output_digest != intent.parameters_digest
        {
            return reject("analysis evidence does not bind this proposal");
        }
        let requirement = match self.resolver.required_worker_evidence(intent, policy) {
            Some(r) => r,
            None => return reject("missing worker evidence policy"),
        };
        if !requirement.allowed_modules.contains(&worker.module_id) {
            return reject("module not allowed");
        }
        if !worker
            .operation
            .is_some_and(|op| requirement.allowed_operations.contains(&op))
        {
            return reject("operation not allowed");
        }
        if let Some(expected_policy) = self.resolver.required_classification_policy(intent, policy)
        {
            let Some(binding) = worker.classification else {
                return reject("missing typed classification binding");
            };
            if binding.policy_digest != expected_policy
                || binding.classification_digest == Digest32::ZERO
            {
                return reject("classification policy mismatch");
            }
            for (kind, expected) in [
                (
                    arkhe_core::work::ContextKind::SeverityClassification,
                    binding.classification_digest,
                ),
                (
                    arkhe_core::work::ContextKind::ClassificationPolicy,
                    expected_policy,
                ),
            ] {
                let mut entries = intent.context.iter().filter(|entry| entry.kind == kind);
                if entries.next().map(|entry| entry.hash) != Some(expected)
                    || entries.next().is_some()
                {
                    return reject("missing, ambiguous or mismatched classification context");
                }
            }
        }
        let proof_digest = if let Some(spec) = self.resolver.required_budget_proof(intent, policy) {
            let proof = match evidence.budget_proof(worker.digest()).await {
                Ok(Some(p)) => p,
                _ => return reject("required budget proof unavailable"),
            };
            match arkhe_verify_core::output_proof::verify_budget_proof(
                &proof,
                &spec,
                policy.policy_digest,
                intent,
                worker,
            ) {
                Ok(digest) => {
                    match evidence.get(digest).await {
                        Ok(Some(e))
                            if e.record_hash == digest
                                && e.payload_digest == digest
                                && e.kind == "BudgetProof"
                                && e.subject == worker.digest()
                                && e.policy_digest == Some(policy.policy_digest)
                                && e.causal_parents
                                    == vec![worker.digest(), worker.input_digest] => {}
                        _ => return reject("budget proof not admitted with expected provenance"),
                    }
                    Some((spec.digest(), digest))
                }
                Err(reason) => return reject(reason),
            }
        } else {
            None
        };
        let formal_digest =
            if let Some(spec) = self.resolver.required_formal_predicate(intent, policy) {
                use arkhe_core::formal_proof::{FormalPredicate, ProofCarryingOutput};
                let proof = match evidence.formal_proof(worker.digest()).await {
                    Ok(Some(p)) => p,
                    _ => return reject("required formal proof unavailable"),
                };
                let checked = match (&spec, &proof) {
                    (FormalPredicate::License(spec), ProofCarryingOutput::License(proof)) => {
                        arkhe_verify_core::license::verify(
                            proof,
                            spec,
                            policy.policy_digest,
                            intent,
                            worker,
                        )
                    }
                    (
                        FormalPredicate::PaymentMandate(spec),
                        ProofCarryingOutput::PaymentMandate(proof),
                    ) => arkhe_verify_core::payment::verify(
                        proof,
                        spec,
                        policy.policy_digest,
                        intent,
                        worker,
                    ),
                    (
                        FormalPredicate::Lean4Refinement(spec),
                        ProofCarryingOutput::Lean4Refinement(proof),
                    ) => arkhe_verify_core::lean4_refinement::verify(
                        proof,
                        spec,
                        policy.policy_digest,
                        intent,
                        worker,
                    ),
                    _ => Err("formal proof kind does not match required predicate"),
                };
                if let Err(reason) = checked {
                    return reject(reason);
                }
                let digest = proof.digest();
                match evidence.get(digest).await {
                    Ok(Some(e))
                        if e.record_hash == digest
                            && e.payload_digest == digest
                            && e.kind == "FormalProof"
                            && e.subject == worker.digest()
                            && e.policy_digest == Some(policy.policy_digest)
                            && e.causal_parents == vec![worker.digest(), worker.input_digest] => {}
                    _ => return reject("formal proof not admitted with expected provenance"),
                }
                Some((spec.digest(), digest))
            } else {
                None
            };
        let result = self.authorize_checked_with_receipt(
            intent,
            Some(worker),
            policy,
            proof_digest,
            formal_digest,
            now,
            true,
            external_capability_granted,
            true,
            Some(metrics),
            verified_host_telemetry,
            constitutional_attestation,
            domain_evidence,
        );
        if let Ok(ref receipt) = result {
            if let Err(err) = self
                .safety_plane_client
                .record_post_execution(
                    &intent.digest().to_hex(),
                    &receipt.authorization_ref.to_hex(),
                    "ALLOW",
                )
                .await
            {
                return reject(&format!(
                    "safety plane post-execution receipt failed: {err}"
                ));
            }
        }
        result
    }

    /// Deriva sinais constitucionais discretos estritamente a partir do estado e das provas
    /// verificadas internamente pelo kernel e das evidências tipadas de domínio (nunca a partir
    /// de tags fornecidas pelo chamador ou sinalizadores genéricos para `INV-ARKHE-11, 12, 14, 15, 18`).
    #[allow(clippy::too_many_arguments)]
    fn build_verified_signals(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        evidence_admitted: bool,
        policy_allowed: bool,
        _capability_granted: bool,
        agi_gate_verified: bool,
        domain_evidence: Option<&VerifiedDomainEvidence>,
        now: Option<i64>,
    ) -> ConstitutionalSignals {
        let op_class = OperationClass::from_intent_type(&intent.intent_type);
        let is_read_only = op_class == OperationClass::ReadOnly;
        let wasm_verified = self.wasm_verifier.is_ok();
        let canonical_hashing_valid = intent.digest() != Digest32::ZERO
            && intent.operation_id() != Digest32::ZERO
            && !policy.policy_id.trim().is_empty()
            && worker_record.is_none_or(|w| w.digest() != Digest32::ZERO);
        let worker_binding_valid = worker_record.is_some_and(|w| {
            !w.module_id.trim().is_empty()
                && !w.execution_id.trim().is_empty()
                && w.output_digest == intent.parameters_digest
                && w.digest() != Digest32::ZERO
        });
        let epistemic_proof_verified =
            agi_gate_verified && (is_read_only || (evidence_admitted && worker_binding_valid));
        let evidence_expired = intent.claimed_created_at < 0
            || now.is_some_and(|n| n < 0 || intent.claimed_created_at > n);

        let mut signals = ConstitutionalSignals::unverified();
        signals.authority_origin = if !self.emergency_stop && policy_allowed {
            AuthorityOrigin::DeterministicKernel
        } else {
            AuthorityOrigin::ExternalOverride
        };
        signals.discrete_outcomes_only = agi_gate_verified && wasm_verified;
        signals.epistemic_class = if epistemic_proof_verified {
            EpistemicClass::VerifiedProof
        } else {
            EpistemicClass::Observation
        };
        signals.canonical_hashing_valid = canonical_hashing_valid;
        signals.replay_detected = !is_read_only && intent.request_identity.0 == Digest32::ZERO;
        signals.worker_self_check_passed = if is_read_only {
            worker_record
                .is_none_or(|w| !w.module_id.trim().is_empty() && !w.execution_id.trim().is_empty())
        } else {
            evidence_admitted && worker_binding_valid
        };
        signals.package_hash_verified = wasm_verified
            && worker_record.is_none_or(|w| w.output_digest == intent.parameters_digest);
        signals.evidence_expired = evidence_expired;
        signals.evidence_context_sufficient =
            is_read_only || (evidence_admitted && worker_binding_valid);
        signals.confidence_override_requested = !(policy_allowed && agi_gate_verified);
        signals.within_constitutional_envelope =
            agi_gate_verified && wasm_verified && !self.emergency_stop;

        Self::apply_domain_evidence_to_signals(
            &mut signals,
            op_class,
            &intent.requested_by,
            domain_evidence,
        );

        signals
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_checked_with_receipt(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        checked_proof: Option<(Digest32, Digest32)>,
        checked_formal: Option<(Digest32, Digest32)>,
        now: Option<i64>,
        evidence_admitted: bool,
        external_capability_granted: bool,
        agi_gate_verified: bool,
        agi_metrics: Option<&agi_gate::AgiAuthorizationMetrics>,
        verified_host_telemetry: Option<&VerifiedHostTelemetry>,
        constitutional_attestation: Option<&SignedConstitutionalAttestation>,
        domain_evidence: Option<&VerifiedDomainEvidence>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        let reject = |reason: String| Err(AuthorizationDecision::Reject { reason });
        if let Err(err) = &self.matrix_completeness {
            return reject(format!("FAIL_CLOSED: {err}"));
        }
        let required_formal = self
            .resolver
            .required_formal_predicate(intent, policy)
            .map(|spec| spec.digest());
        if required_formal != checked_formal.map(|(spec, _)| spec) {
            return reject("required formal proof not checked or specification changed".into());
        }
        let required_spec = self
            .resolver
            .required_budget_proof(intent, policy)
            .map(|spec| spec.digest());
        if required_spec != checked_proof.map(|(spec, _)| spec) {
            return reject("required budget proof not checked or specification changed".into());
        }
        let proof_digest = checked_proof.map(|(_, proof)| proof);
        if self.emergency_stop {
            return reject("emergency stop".into());
        }

        if classify(&intent.intent_type) == Classification::Protected && worker_record.is_none() {
            return reject("protected intent missing WorkerExecutionRecord".into());
        }

        match self.resolver.resolve(intent, policy) {
            PolicyVerdict::Allow => {
                if !external_capability_granted {
                    let effective_now_opt =
                        now.or_else(|| verified_host_telemetry.map(|a| a.payload().issued_at));
                    let effective_now = effective_now_opt.unwrap_or(intent.claimed_created_at);
                    let now_u64 = match u64::try_from(effective_now) {
                        Ok(ts) => ts,
                        Err(_) => {
                            return reject(
                                "capability gate denied: invalid negative timestamp".into(),
                            );
                        }
                    };
                    match self.check_work_capability_for_policy(intent, policy, now_u64) {
                        GateDecision::Allow { .. } => {}
                        GateDecision::Deny { reason } => {
                            return reject(format!("capability gate denied: {reason:?}"));
                        }
                    }
                }
                let op_class = OperationClass::from_intent_type(&intent.intent_type);
                let signals = if let Some(att) = constitutional_attestation {
                    // `att.payload.signals` é autenticado por Ed25519 em
                    // `SignedConstitutionalAttestation::verify` e nunca pode ser sobrescrito.
                    att.payload.signals.clone()
                } else if let Some(verified) = verified_host_telemetry {
                    self.derive_constitutional_signals(
                        intent,
                        worker_record,
                        policy,
                        evidence_admitted,
                        true,
                        agi_gate_verified,
                        Some(verified),
                        domain_evidence,
                        now,
                    )
                } else {
                    self.build_verified_signals(
                        intent,
                        worker_record,
                        policy,
                        evidence_admitted,
                        true,
                        true,
                        agi_gate_verified,
                        domain_evidence,
                        now,
                    )
                };
                let constitutional_ctx = ConstitutionalContext {
                    operation_class: op_class,
                    intent,
                    worker_record,
                    policy_id: policy.policy_id.as_str(),
                    policy_digest: policy.policy_digest,
                    evidence_admitted,
                    policy_allowed: true,
                    emergency_stop_active: self.emergency_stop,
                    capability_granted: true,
                    now_epoch: now,
                    signals,
                };
                let mut bytes = intent.digest().0.to_vec();
                bytes.extend_from_slice(&policy.policy_digest.0);
                if let Some(w) = worker_record {
                    bytes.extend_from_slice(&w.digest().0);
                }
                if let Some(proof) = proof_digest {
                    bytes.extend_from_slice(&proof.0);
                }
                if let Some((_, proof)) = checked_formal {
                    bytes.extend_from_slice(&proof.0);
                }
                let authorization_ref = Digest32::blake3(
                    if checked_formal.is_some() {
                        b"AKG:AUTHZ:FORMAL:v1\0"
                    } else if proof_digest.is_some() {
                        b"AKG:AUTHZ:PCO:v1\0"
                    } else {
                        b"AKG:AUTHZ:v0-REF\0"
                    },
                    &bytes,
                );
                let exec_ctx = MatrixExecutionContext {
                    enforcer: &self.constitutional_enforcer,
                    constitutional_ctx: &constitutional_ctx,
                    wasm_verifier: self.wasm_verifier.as_ref().ok(),
                    agi_gate: Some(&self.agi_gate),
                    agi_metrics,
                };
                if let Some(att) = constitutional_attestation {
                    let mut executions = self
                        .constitutional_matrix
                        .evaluate_executions(&exec_ctx)
                        .map_err(|reason| AuthorizationDecision::Reject { reason })?;
                    let live_outcomes: BTreeMap<ArkheInvariant, VerificationOutcome> = executions
                        .iter()
                        .map(|(&inv, exec)| (inv, exec.outcome))
                        .collect();
                    let merged_outcomes = intersect_outcomes_fail_closed(
                        &live_outcomes,
                        &att.payload.invariant_outcomes,
                    );
                    for (inv, outcome) in &merged_outcomes {
                        if *outcome != VerificationOutcome::Pass {
                            return reject(format!(
                                "FAIL_CLOSED: {}: resultado constitucional divergente ({outcome:?})",
                                inv.id()
                            ));
                        }
                        if let Some(exec) = executions.get_mut(inv) {
                            exec.outcome = *outcome;
                        }
                    }
                    self.constitutional_matrix
                        .build_receipt(authorization_ref, &executions)
                        .map_err(|reason| AuthorizationDecision::Reject { reason })
                } else {
                    self.constitutional_matrix
                        .evaluate_and_build_receipt(&exec_ctx, authorization_ref)
                        .map_err(|reason| AuthorizationDecision::Reject { reason })
                }
            }
            PolicyVerdict::Deny(r) | PolicyVerdict::Inconclusive(r) => reject(r),
        }
    }
}
#[cfg(feature = "sqlite-activation")]
pub mod activation_sqlite;
pub mod active_policy;
pub mod agi_gate;
pub mod authenticated_transport;
#[cfg(feature = "sqlite-broker")]
pub mod authorized_action_executor;
pub mod broker;
#[cfg(feature = "sqlite-broker")]
pub mod broker_sqlite;
pub mod constitutional_matrix;
#[cfg(feature = "sqlite-activation")]
pub mod governed_checkpoint_store;
#[cfg(feature = "sqlite-activation")]
pub mod governed_execution;
#[cfg(feature = "sqlite-activation")]
pub mod governed_offline_verify;
pub mod host_telemetry;
#[cfg(feature = "sqlite-broker")]
pub mod journal_sink;
#[cfg(feature = "sqlite-broker")]
mod kill_switch_mmap;
pub mod kill_switch_model;
#[cfg(feature = "sqlite-broker")]
pub mod kill_switch_shm;
#[cfg(feature = "sqlite-broker")]
pub mod mcu_unix_transport;
pub mod p9_policy_wasm;
pub mod photonic_policy;
#[cfg(feature = "sqlite-broker")]
pub mod rt_frame_shm;
pub mod safety_client;
pub mod safety_lease;
pub mod scope_enforcement;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_sqlite;
pub mod warden;
pub mod warden_v42;
pub mod wasm_verifier;

#[cfg(test)]
mod agi_gate_containment_tests {
    use super::*;
    use arkhe_core::{
        evidence::{EvidenceEnvelope, EvidenceReader},
        review::{ReviewDecision, ReviewVerdict},
        work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
        worker::CognitiveOperation,
    };
    use arkhe_governance::EvidenceKindRequirement;

    pub(super) struct AlwaysAllowPolicy;

    impl PolicyResolver for AlwaysAllowPolicy {
        fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
            PolicyVerdict::Allow
        }

        fn required_worker_evidence(
            &self,
            _: &WorkIntent,
            _: &PolicyBinding,
        ) -> Option<EvidenceKindRequirement> {
            Some(EvidenceKindRequirement {
                allowed_modules: vec!["worker-mod".into()],
                allowed_operations: vec![CognitiveOperation::Analyze],
            })
        }
    }

    struct EmptyEvidence;

    #[async_trait::async_trait]
    impl EvidenceReader for EmptyEvidence {
        async fn get(&self, _: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn containment_gate_failed_closed_agi_gate_rejects_admitted_and_routed_calls() {
        let gate = ContainmentGate::with_agi_gate(
            AlwaysAllowPolicy,
            AgiGateBinding::FailedClosed("missing lean4 artifact".into()),
        );
        let source = Digest32::blake3(b"test:source", b"1");
        let params = Digest32::blake3(b"test:params", b"1");
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "worker-mod".into(),
            module_version: "1.0.0".into(),
            input_digest: source,
            output_digest: params,
            evidence_refs: vec![source],
            confidence_bps: Some(9500),
            uncertainty_note: None,
            execution_id: "exec-1".into(),
            formal_invariant_proof: None,
        };
        let policy = PolicyBinding {
            policy_id: "pol-1".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"test:pol", b"1"),
        };
        let decision = ReviewDecision {
            verdict: ReviewVerdict::AutoAccept,
            reasons: vec![],
            review_policy_digest: policy.policy_digest,
        };
        let intent = WorkIntent {
            intent_type: WorkIntentType::Publish,
            requested_by: "agent-1".into(),
            request_identity: RequestIdentity::new(b"req-agi-gate-test"),
            target: Digest32::blake3(b"test:target", b"1"),
            parameters_digest: params,
            claimed_created_at: 100,
            context_refs: vec![],
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
                ContextEntry {
                    kind: ContextKind::ReviewDecision,
                    hash: decision.digest(),
                },
            ],
        };
        let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();

        let d1 = gate
            .authorize_admitted(&intent, &worker, &policy, &EmptyEvidence)
            .await;
        assert!(matches!(d1, AuthorizationDecision::Reject { .. }));

        let d2 = gate
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &EmptyEvidence, &metrics)
            .await;
        assert!(
            matches!(d2, AuthorizationDecision::Reject { ref reason } if reason.contains("AGI formal gate rejected")),
            "expected AGI formal gate rejection, got {d2:?}"
        );

        let d3 = gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &policy,
                &EmptyEvidence,
                &decision,
                None,
                100,
                &metrics,
            )
            .await;
        assert!(
            matches!(d3, AuthorizationDecision::Reject { ref reason } if reason.contains("AGI formal gate rejected")),
            "expected AGI formal gate rejection on routed path, got {d3:?}"
        );

        let d4 = gate
            .authorize_routed_admitted_with_metrics(
                &intent,
                &worker,
                &policy,
                &EmptyEvidence,
                &decision,
                None,
                100,
                &metrics,
            )
            .await;
        assert!(
            matches!(d4, AuthorizationDecision::Reject { ref reason } if reason.contains("AGI formal gate rejected")),
            "expected AGI formal gate rejection on routed_with_metrics path, got {d4:?}"
        );
    }

    #[test]
    fn containment_gate_authorize_rejects_worker_with_missing_confidence() {
        let policy = PolicyBinding {
            policy_id: "test-pol".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"test:pol", b"missing-confidence"),
        };
        let intent = WorkIntent {
            intent_type: WorkIntentType::DraftDocument,
            requested_by: "agent-1".into(),
            request_identity: RequestIdentity::new(b"req-missing-confidence"),
            target: Digest32::blake3(b"test:target", b"1"),
            parameters_digest: Digest32::blake3(b"test:params", b"1"),
            claimed_created_at: 100,
            context_refs: vec![],
            context: vec![],
        };
        let gate = ContainmentGate::with_capability_gate(
            AlwaysAllowPolicy,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, u64::MAX)],
            },
            EStopState::Nominal,
        )
        .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
        .with_safety_plane_client(Arc::new(
            crate::safety_client::NominalTestSafetyPlaneClient::new(),
        ));
        let mut worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "worker-mod".into(),
            module_version: "1".into(),
            input_digest: Digest32::blake3(b"test:source", b"1"),
            output_digest: intent.parameters_digest,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: "exec-missing-conf".into(),
            formal_invariant_proof: None,
        };

        let rejected = gate.authorize(&intent, Some(&worker), &policy);
        assert!(
            matches!(
                rejected,
                AuthorizationDecision::Reject { ref reason }
                    if reason.contains("AGI formal gate rejected")
            ),
            "expected fail-closed rejection without explicit metrics, got {rejected:?}"
        );

        // Even with confidence_bps set, authorize() without explicit AgiAuthorizationMetrics fails closed.
        worker.confidence_bps = Some(9_500);
        let rejected_without_metrics = gate.authorize(&intent, Some(&worker), &policy);
        assert!(
            matches!(
                rejected_without_metrics,
                AuthorizationDecision::Reject { ref reason }
                    if reason.contains("AGI formal gate rejected")
            ),
            "expected fail-closed rejection without explicit metrics, got {rejected_without_metrics:?}"
        );

        let mut metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();
        metrics.perturbed = Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: metrics.transition.next,
            radius_e6: 50_000,
        });
        metrics.rsi_step_delta = Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        });
        let allowed = gate.authorize_with_metrics(&intent, Some(&worker), &policy, &metrics);
        assert!(
            allowed.into_authorization_ref().is_ok(),
            "expected Allow with explicit AgiAuthorizationMetrics"
        );
    }

    #[tokio::test]
    async fn containment_gate_lean4_refinement_enforces_ed25519_quorum_and_causal_binding() {
        use arkhe_core::evidence::{EvidenceEnvelope, EvidenceReader};
        use arkhe_core::formal_proof::{
            FormalPredicate, Lean4RefinementPolicy, Lean4RefinementProof, Lean4VerifierSignature,
            ProofCarryingOutput,
        };
        use arkhe_core::work::{ContextEntry, ContextKind};
        use async_trait::async_trait;
        use ed25519_dalek::{Signer, SigningKey};
        use std::collections::BTreeMap;

        #[derive(Clone)]
        struct Lean4PolicyResolver(FormalPredicate);
        impl PolicyResolver for Lean4PolicyResolver {
            fn required_formal_predicate(
                &self,
                _: &WorkIntent,
                _: &PolicyBinding,
            ) -> Option<FormalPredicate> {
                Some(self.0.clone())
            }
            fn required_worker_evidence(
                &self,
                _: &WorkIntent,
                _: &PolicyBinding,
            ) -> Option<arkhe_governance::EvidenceKindRequirement> {
                Some(arkhe_governance::EvidenceKindRequirement {
                    allowed_modules: vec!["lean4-worker".into()],
                    allowed_operations: vec![CognitiveOperation::Analyze],
                })
            }
            fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
                PolicyVerdict::Allow
            }
        }

        struct Lean4EvidenceStore {
            worker: WorkerExecutionRecord,
            proof: ProofCarryingOutput,
            policy_digest: Digest32,
        }
        #[async_trait]
        impl EvidenceReader for Lean4EvidenceStore {
            async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
                if hash == self.worker.digest() {
                    return Ok(Some(EvidenceEnvelope {
                        record_hash: hash,
                        kind: "WorkerExecutionRecord".into(),
                        subject: self.worker.input_digest,
                        payload_digest: hash,
                        policy_digest: None,
                        causal_parents: vec![],
                    }));
                }
                if hash == self.proof.digest() {
                    return Ok(Some(EvidenceEnvelope {
                        record_hash: hash,
                        kind: "FormalProof".into(),
                        subject: self.worker.digest(),
                        payload_digest: hash,
                        policy_digest: Some(self.policy_digest),
                        causal_parents: vec![self.worker.digest(), self.worker.input_digest],
                    }));
                }
                Ok(None)
            }
            async fn formal_proof(
                &self,
                _: Digest32,
            ) -> Result<Option<ProofCarryingOutput>, String> {
                Ok(Some(self.proof.clone()))
            }
        }

        let v1 = SigningKey::from_bytes(&[61u8; 32]);
        let v2 = SigningKey::from_bytes(&[62u8; 32]);
        let v3 = SigningKey::from_bytes(&[63u8; 32]);
        let rogue = SigningKey::from_bytes(&[64u8; 32]);
        let policy = PolicyBinding {
            policy_id: "lean4-refinement-policy".into(),
            version: 1,
            policy_digest: Digest32([7u8; 32]),
        };
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "lean4-worker".into(),
            module_version: "1".into(),
            input_digest: Digest32([10u8; 32]),
            output_digest: Digest32([11u8; 32]),
            evidence_refs: vec![],
            confidence_bps: Some(9_500),
            uncertainty_note: None,
            execution_id: "lean4-exec-1".into(),
            formal_invariant_proof: None,
        };
        let intent = WorkIntent {
            requested_by: "operator".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32([12u8; 32]),
            parameters_digest: worker.output_digest,
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: worker.input_digest,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
            ],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"lean4-intent-1"),
            claimed_created_at: 100,
        };
        let mut metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();
        metrics.perturbed = Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: metrics.transition.next,
            radius_e6: 50_000,
        });
        metrics.rsi_step_delta = Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        });
        let spec = Lean4RefinementPolicy {
            required_kernel_mode: "lean4-ffi".into(),
            quorum_threshold: 2,
            total_verifiers: 3,
            policy_digest: policy.policy_digest,
            trusted_verifiers: BTreeMap::from([
                ("verifier-1".into(), v1.verifying_key().to_bytes()),
                ("verifier-2".into(), v2.verifying_key().to_bytes()),
                ("verifier-3".into(), v3.verifying_key().to_bytes()),
            ]),
        };
        let gate = ContainmentGate::with_capability_gate(
            Lean4PolicyResolver(FormalPredicate::Lean4Refinement(spec)),
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, u64::MAX)],
            },
            EStopState::Nominal,
        )
        .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
        .with_safety_plane_client(Arc::new(
            crate::safety_client::NominalTestSafetyPlaneClient::new(),
        ));

        let sign_store = |mut proof: Lean4RefinementProof, signers: &[(&str, &SigningKey)]| {
            let digest = proof.signing_digest();
            proof.quorum_signatures = signers
                .iter()
                .map(|(id, key)| Lean4VerifierSignature {
                    verifier_id: (*id).into(),
                    signature: key.sign(&digest.0).to_bytes().to_vec(),
                })
                .collect();
            Lean4EvidenceStore {
                worker: worker.clone(),
                proof: ProofCarryingOutput::Lean4Refinement(Box::new(proof)),
                policy_digest: policy.policy_digest,
            }
        };

        let base_proof = Lean4RefinementProof {
            intent_digest: intent.digest(),
            proposal_digest: worker.digest(),
            verdict_digest: Digest32([21u8; 32]),
            commit_certificate_digest: Digest32([22u8; 32]),
            policy_digest: policy.policy_digest,
            kernel_mode: "lean4-ffi".into(),
            verdict_code: 0,
            approved: true,
            commit_lamport: 7,
            quorum_signatures: vec![],
        };

        // Quórum 2-de-3 válido deve ser aprovado.
        let valid_store = sign_store(
            base_proof.clone(),
            &[("verifier-1", &v1), ("verifier-2", &v2)],
        );
        let decision = gate
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &valid_store, &metrics)
            .await;
        assert!(
            decision.into_authorization_ref().is_ok(),
            "expected Allow for valid 2-of-3 quorum"
        );

        // Assinatura forjada deve ser rejeitada.
        let mut forged_store = sign_store(
            base_proof.clone(),
            &[("verifier-1", &v1), ("verifier-2", &v2)],
        );
        if let ProofCarryingOutput::Lean4Refinement(proof) = &mut forged_store.proof {
            proof.quorum_signatures[0].signature[0] ^= 0xFF;
        }
        assert!(matches!(
            gate.authorize_admitted_with_metrics(&intent, &worker, &policy, &forged_store, &metrics)
                .await,
            AuthorizationDecision::Reject { ref reason }
                if reason == "invalid Lean 4 refinement verifier signature"
        ));

        // Assinatura duplicada do mesmo verificador deve ser rejeitada.
        let dup_store = sign_store(
            base_proof.clone(),
            &[("verifier-1", &v1), ("verifier-1", &v1)],
        );
        assert!(matches!(
            gate.authorize_admitted_with_metrics(&intent, &worker, &policy, &dup_store, &metrics)
                .await,
            AuthorizationDecision::Reject { ref reason }
                if reason == "duplicate Lean 4 refinement verifier signature"
        ));

        // Verificador fora da política deve ser rejeitado.
        let untrusted_store = sign_store(
            base_proof.clone(),
            &[("verifier-1", &v1), ("rogue-verifier", &rogue)],
        );
        assert!(matches!(
            gate.authorize_admitted_with_metrics(
                &intent,
                &worker,
                &policy,
                &untrusted_store,
                &metrics
            )
            .await,
            AuthorizationDecision::Reject { ref reason }
                if reason == "untrusted Lean 4 refinement verifier signature"
        ));

        // Replay de intent_digest de outro WorkIntent deve ser rejeitado.
        let mut other_intent = intent.clone();
        other_intent.request_identity = RequestIdentity::new(b"lean4-intent-other");
        let mut replayed = base_proof.clone();
        replayed.intent_digest = other_intent.digest();
        let replay_store = sign_store(replayed, &[("verifier-1", &v1), ("verifier-2", &v2)]);
        assert!(matches!(
            gate.authorize_admitted_with_metrics(&intent, &worker, &policy, &replay_store, &metrics)
                .await,
            AuthorizationDecision::Reject { ref reason }
                if reason == "Lean 4 refinement intent digest mismatch"
        ));

        // proposal_digest diferente de worker.digest() deve ser rejeitado.
        let mut wrong_proposal = base_proof;
        wrong_proposal.proposal_digest = Digest32([0xEEu8; 32]);
        let wrong_proposal_store =
            sign_store(wrong_proposal, &[("verifier-1", &v1), ("verifier-2", &v2)]);
        assert!(matches!(
            gate.authorize_admitted_with_metrics(
                &intent,
                &worker,
                &policy,
                &wrong_proposal_store,
                &metrics
            )
            .await,
            AuthorizationDecision::Reject { ref reason }
                if reason == "Lean 4 refinement proposal digest mismatch"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::agi_gate_containment_tests::AlwaysAllowPolicy;
    use super::*;
    use crate::agi_gate::{AgiAuthorizationMetrics, AgiGateBinding};
    use crate::kill_switch_model::EStopState;
    use arkhe_core::{
        work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
        worker::{CognitiveOperation, WorkerExecutionRecord},
        Digest32,
    };
    use arkhe_governance::PolicyBinding;

    #[tokio::test]
    async fn containment_gate_rejects_missing_domain_evidence_when_key_configured() {
        use ed25519_dalek::SigningKey;

        #[derive(Default)]
        struct SingleEvidenceStore {
            envelopes: std::collections::HashMap<Digest32, arkhe_core::evidence::EvidenceEnvelope>,
        }

        #[async_trait::async_trait]
        impl arkhe_core::evidence::EvidenceReader for SingleEvidenceStore {
            async fn get(
                &self,
                hash: Digest32,
            ) -> Result<Option<arkhe_core::evidence::EvidenceEnvelope>, String> {
                Ok(self.envelopes.get(&hash).cloned())
            }
        }

        let domain_sk = SigningKey::from_bytes(&[0x44; 32]);
        let wrong_sk = SigningKey::from_bytes(&[0x45; 32]);
        let policy = PolicyBinding {
            policy_id: "test-domain-evidence-pol".into(),
            version: 1,
            policy_digest: Digest32::blake3(b"test:pol", b"domain-evidence"),
        };
        let source = Digest32::blake3(b"test:source", b"domain-ev-1");
        let params = Digest32::blake3(b"test:params", b"domain-ev-1");
        let worker = WorkerExecutionRecord {
            classification: None,
            operation: Some(CognitiveOperation::Analyze),
            module_id: "worker-mod".into(),
            module_version: "1".into(),
            input_digest: source,
            output_digest: params,
            evidence_refs: vec![source],
            confidence_bps: Some(9_500),
            uncertainty_note: None,
            execution_id: "exec-domain-ev-1".into(),
            formal_invariant_proof: None,
        };
        let intent = WorkIntent {
            intent_type: WorkIntentType::DraftDocument,
            requested_by: "agent-1".into(),
            request_identity: RequestIdentity::new(b"req-domain-ev-1"),
            target: Digest32::blake3(b"test:target", b"domain-ev-1"),
            parameters_digest: params,
            claimed_created_at: 100,
            context_refs: vec![],
            context: vec![
                ContextEntry {
                    kind: ContextKind::SourceReport,
                    hash: source,
                },
                ContextEntry {
                    kind: ContextKind::AnalysisRecord,
                    hash: worker.digest(),
                },
            ],
        };
        let mut store = SingleEvidenceStore::default();
        store.envelopes.insert(
            worker.digest(),
            arkhe_core::evidence::EvidenceEnvelope {
                record_hash: worker.digest(),
                kind: "WorkerExecutionRecord".into(),
                payload_digest: worker.digest(),
                subject: source,
                policy_digest: Some(policy.policy_digest),
                causal_parents: vec![source],
            },
        );
        let mut metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();
        metrics.perturbed = Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: metrics.transition.next,
            radius_e6: 50_000,
        });
        metrics.rsi_step_delta = Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        });

        let gate = ContainmentGate::with_capability_gate(
            AlwaysAllowPolicy,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, u64::MAX)],
            },
            EStopState::Nominal,
        )
        .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
        .with_safety_plane_client(Arc::new(
            crate::safety_client::NominalTestSafetyPlaneClient::new(),
        ))
        .with_domain_evidence_verifying_key(domain_sk.verifying_key());

        // 1. Sem domain_evidence quando domain_evidence_verifying_key está configurada -> fail-closed
        let missing_unified = gate
            .authorize_admitted_with_evidence_and_receipt(
                &intent, &worker, &policy, &store, None, None, &metrics,
            )
            .await;
        assert!(
            matches!(
                missing_unified,
                Err(AuthorizationDecision::Reject { ref reason })
                    if reason.contains("domain_evidence_verifying_key")
            ),
            "expected fail-closed rejection when domain_evidence is missing, got {missing_unified:?}"
        );

        // Qualquer outro chamador de ContainmentGate também falha fechado sem domain_evidence.
        let missing_legacy = gate
            .authorize_admitted_with_receipt(&intent, &worker, &policy, &store, &metrics)
            .await;
        assert!(
            matches!(
                missing_legacy,
                Err(AuthorizationDecision::Reject { ref reason })
                    if reason.contains("domain_evidence_verifying_key")
            ),
            "expected fail-closed rejection on legacy path when domain_evidence is missing, got {missing_legacy:?}"
        );

        // 2. Evidência de domínio assinada com chave errada sem telemetria -> rejeitada
        let bad_bundle = SignedDomainEvidenceBundle::sign(
            DomainEvidencePayload {
                intent_digest: intent.digest(),
                evidence: ConstitutionalDomainEvidence::default(),
                issued_at: intent.claimed_created_at,
            },
            &wrong_sk,
        )
        .expect("signing bad bundle must succeed");
        let bad_res = gate
            .authorize_admitted_with_evidence_and_receipt(
                &intent,
                &worker,
                &policy,
                &store,
                None,
                Some(&bad_bundle),
                &metrics,
            )
            .await;
        assert!(
            bad_res.is_err(),
            "tampered/wrong-key domain_evidence must be rejected even without host telemetry"
        );

        // 3. Evidência de domínio válida sem telemetria do host -> verificada e autorizada
        let valid_bundle = SignedDomainEvidenceBundle::sign(
            DomainEvidencePayload {
                intent_digest: intent.digest(),
                evidence: ConstitutionalDomainEvidence::default(),
                issued_at: intent.claimed_created_at,
            },
            &domain_sk,
        )
        .expect("signing valid bundle must succeed");
        let ok_res = gate
            .authorize_admitted_with_evidence_and_receipt(
                &intent,
                &worker,
                &policy,
                &store,
                None,
                Some(&valid_bundle),
                &metrics,
            )
            .await;
        assert!(
            ok_res.is_ok(),
            "valid domain_evidence without host telemetry should be authorized, got {ok_res:?}"
        );
    }

    #[tokio::test]
    async fn authorize_actuation_pre_dispatch_rejects_allowed_false_even_when_released_to_wbc() {
        use ed25519_dalek::{Signer, SigningKey};

        struct ManipulatedClampSafetyClient {
            signing_key: SigningKey,
        }

        struct LocalAllowAllPolicy;
        impl PolicyResolver for LocalAllowAllPolicy {
            fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
                PolicyVerdict::Allow
            }
        }

        #[async_trait::async_trait]
        impl CapabilityChecker for ManipulatedClampSafetyClient {
            async fn check_capability(
                &self,
                _principal: &str,
                action: &str,
                _scope: &str,
                _now: u64,
            ) -> arkhe_gate::Decision {
                arkhe_gate::Decision::Allow {
                    action: action.to_string(),
                }
            }
        }

        #[async_trait::async_trait]
        impl SafetyPlaneClient for ManipulatedClampSafetyClient {
            async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
                Ok(SafetyPlaneStatus {
                    ok: true,
                    code: "OK".into(),
                    safety_state: EStopState::Nominal,
                    watchdog_level: "HEALTHY".into(),
                    watchdog_stage: Some("NOMINAL".into()),
                    hardware_estop_active: false,
                    sto_latched: false,
                    quick_stop_latched: false,
                    audit_healthy: true,
                    onchain_heartbeat_fresh: true,
                    audit_events: 1,
                    external_heartbeat_fresh: true,
                    external_heartbeat_ttl_remaining_secs: Some(30),
                })
            }

            async fn check_pre_dispatch_clamp(
                &self,
                cmd: &PreDispatchActuatorCommand,
            ) -> Result<PreDispatchClampResult, SafetyClientError> {
                let mut receipt = SignedSafetyReceipt {
                    seq: 1,
                    prev_hash_hex: arkhe_safety_protocol::GENESIS_RECEIPT_HASH_HEX.to_string(),
                    phase: "pre_dispatch".into(),
                    monotonic_ns: 1_000_000,
                    subject: cmd.joint_id.clone(),
                    payload_nonce: cmd.payload_nonce,
                    applied_torque_nm: cmd.torque_nm,
                    released_to_wbc: true,
                    allowed: false,
                    safety_state: arkhe_safety_protocol::SafetyEStopState::Nominal,
                    watchdog_stage: "NOMINAL".into(),
                    hardware_estop_active: false,
                    receipt_digest_hex: String::new(),
                    signature_hex: String::new(),
                    verifying_key_hex: hex::encode(self.signing_key.verifying_key().as_bytes()),
                };
                let digest = receipt.canonical_digest();
                let sig = self.signing_key.sign(&digest);
                receipt.receipt_digest_hex = hex::encode(digest);
                receipt.signature_hex = hex::encode(sig.to_bytes());

                Ok(PreDispatchClampResult {
                    ok: true,
                    allowed: false,
                    code: "OK".into(),
                    safety_state: EStopState::Nominal,
                    watchdog_level: "HEALTHY".into(),
                    watchdog_stage: Some("NOMINAL".into()),
                    hardware_estop_active: false,
                    released_to_wbc: true,
                    applied_torque_nm: cmd.torque_nm,
                    pre_token_clamp_applied: true,
                    receipt: Some(receipt),
                })
            }

            fn verify_signed_receipt(
                &self,
                receipt: &SignedSafetyReceipt,
            ) -> Result<(), SafetyClientError> {
                receipt
                    .verify(&self.signing_key.verifying_key())
                    .map_err(SafetyClientError::from)
            }

            async fn pre_dispatch(
                &self,
                _intent_digest: &str,
                _action: &str,
                _principal: &str,
            ) -> Result<SignedSafetyReceipt, SafetyClientError> {
                Err(SafetyClientError::Rejected("unused".into()))
            }

            async fn record_post_execution(
                &self,
                _intent_digest: &str,
                _authorization_ref: &str,
                _outcome: &str,
            ) -> Result<SignedSafetyReceipt, SafetyClientError> {
                Err(SafetyClientError::Rejected("unused".into()))
            }

            fn pre_dispatch_blocking(
                &self,
                _intent_digest: &str,
                _action: &str,
                _principal: &str,
            ) -> Result<SignedSafetyReceipt, SafetyClientError> {
                Err(SafetyClientError::Rejected("unused".into()))
            }

            fn record_post_execution_blocking(
                &self,
                _intent_digest: &str,
                _authorization_ref: &str,
                _outcome: &str,
            ) -> Result<SignedSafetyReceipt, SafetyClientError> {
                Err(SafetyClientError::Rejected("unused".into()))
            }
        }

        let client = Arc::new(ManipulatedClampSafetyClient {
            signing_key: SigningKey::from_bytes(&[0x91u8; 32]),
        });
        let gate = ContainmentGate::new(LocalAllowAllPolicy).with_safety_plane_client(client);
        let cmd = PreDispatchActuatorCommand {
            joint_id: "left_hip_pitch".into(),
            torque_nm: 15.0,
            velocity_rad_s: 1.0,
            position_rad: 0.2,
            payload_nonce: 42,
            auth_token_hex: None,
        };

        let res = gate.authorize_actuation_pre_dispatch(&cmd).await;
        assert!(
            matches!(
                res,
                Err(AuthorizationDecision::Reject { ref reason })
                    if reason.contains("safety plane rejected actuation")
            ),
            "authorize_actuation_pre_dispatch deve rejeitar resposta com allowed=false mesmo com released_to_wbc=true, obtido: {res:?}"
        );
    }
}
