#![deny(unsafe_code)]

pub mod attestation;
pub mod constitutional;
pub mod mcu_bridge;
use std::collections::BTreeMap;
pub use host_telemetry::{
    HostRsiStepDeltaPayload, HostTelemetryPayload, SignedHostTelemetryBundle,
    TelemetryAttestationError, VerifiedHostTelemetry,
};
use crate::kill_switch_model::{
    allows_actuation, decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome,
    SafetyCallerRole, REJECTED_AUTHORITY_VIOLATION,
};
pub use agi_gate::{AgiAuthorizationMetrics, AgiGateBinding, AgiGateError, AgiInvariantGate};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, EpistemicClass, OperationClass,
    },
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
pub use arkhe_gate::{Capability, Decision as GateDecision, DenyReason, Gate as CapabilityGate};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
pub use attestation::{
    intersect_outcomes_fail_closed, AttestationError, AttestedAgiMetrics, AttestedAgiState,
    AttestedPerturbedState, AttestedRsiStepDelta, ConstitutionalAttestationPayload,
    SignedConstitutionalAttestation, CONSTITUTIONAL_ATTESTATION_DOMAIN,
    DEFAULT_ATTESTATION_WINDOW_SECS,
};
pub use constitutional::{
    default_constitutional_enforcer, AntiExpansionVerifier, ConfinementVerifier,
    EpistemicEconomicVerifier, GovernanceGateVerifier, TcbEpistemicVerifier,
    DEFAULT_MAX_EPOCH_WINDOW_SECS,
};
pub use constitutional_matrix::{
    ConstitutionalAuthorizationReceipt, ConstitutionalEnforcementMatrix, InvariantBinding,
    InvariantEvaluationRecord, MatrixCompletenessError, VerifierEngine,
};
pub use safety_client::{
    PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError, SafetyPlaneClient,
    SafetyPlaneStatus, SignedSafetyReceipt, UnixSocketSafetyPlaneClient,
};
pub use safety_plane_client::{
    SafetyPlaneIpcClient, SafetyPlaneReceipt, SafetyPlaneStatus as SafetyPlaneIpcStatus,
    DEFAULT_SAFETY_PLANE_TIMEOUT_MS, SAFETY_PLANE_SOCKET_ENV, SAFETY_PLANE_TIMEOUT_MS_ENV,
};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Variável de ambiente que define o caminho do socket Unix do `arkhe-safety-daemon`.
pub const SAFETY_DAEMON_SOCKET_ENV: &str = "ARKHE_SAFETY_DAEMON_SOCKET";

/// Variável de ambiente opcional para configurar o timeout (em milissegundos) das chamadas IPC.
pub const SAFETY_DAEMON_TIMEOUT_MS_ENV: &str = "ARKHE_SAFETY_DAEMON_TIMEOUT_MS";

/// Timeout padrão (500 ms) para verificação de capacidade via IPC antes de falhar fechado.
pub const DEFAULT_SAFETY_IPC_TIMEOUT_MS: u64 = 500;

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

#[derive(serde::Serialize)]
struct IpcCheckCapabilityRequest<'a> {
    command: &'static str,
    principal: &'a str,
    action: &'a str,
    scope: &'a str,
    now: u64,
}

#[derive(serde::Deserialize)]
struct IpcCheckCapabilityResponse {
    ok: bool,
    #[serde(default)]
    capability_decision: Option<IpcCapabilityDecision>,
}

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
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let read = reader.read_line(&mut line).await.map_err(|_| ())?;
                if read == 0 {
                    return Err(());
                }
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

pub struct ContainmentGate<R: PolicyResolver> {
    resolver: R,
    capability_gate: CapabilityGate,
    enforce_capability_gate: bool,
    capability_checker: Option<Arc<dyn CapabilityChecker>>,
    safety_plane_client: Option<Arc<dyn SafetyPlaneClient>>,
    safety_plane_ipc_client: Option<Arc<SafetyPlaneIpcClient>>,
    safety_state: EStopState,
    emergency_stop: bool,
    wasm_verifier: Result<wasm_verifier::WasmInvariantVerifier, String>,
    agi_gate: agi_gate::AgiGateBinding,
    telemetry_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    constitutional_enforcer: ConstitutionalEnforcer,
    constitutional_matrix: ConstitutionalEnforcementMatrix,
    matrix_completeness: Result<(), MatrixCompletenessError>,
    attestation_verifying_key: Option<ed25519_dalek::VerifyingKey>,
    max_attestation_window_secs: i64,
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
            safety_plane_client: None,
            safety_plane_ipc_client: None,
            safety_state: EStopState::Nominal,
            emergency_stop: !allows_actuation(EStopState::Nominal),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate,
            telemetry_verifying_key: None,
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
        }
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

    /// Attach a live `SafetyPlaneClient` over `SO_PEERCRED` Unix IPC (`CG-1`, `CG-5`).
    pub fn with_safety_plane_client(mut self, client: Arc<dyn SafetyPlaneClient>) -> Self {
        self.safety_plane_client = Some(client);
        self
    }

    /// Attach a live fail-closed `SafetyPlaneIpcClient` talking to `safety_plane_daemon`
    /// over a Unix domain socket (`CG-1`, `CG-5`).
    pub fn with_safety_plane_ipc_client(mut self, client: Arc<SafetyPlaneIpcClient>) -> Self {
        self.safety_plane_ipc_client = Some(client);
        self
    }

    /// Convenience builder attaching a `SafetyPlaneIpcClient` for the given Unix socket path.
    pub fn with_safety_plane_socket(self, socket_path: PathBuf, timeout: Duration) -> Self {
        self.with_safety_plane_ipc_client(Arc::new(SafetyPlaneIpcClient::new(socket_path, timeout)))
    }

    /// Read-only access to the attached `SafetyPlaneIpcClient`, if configured.
    pub fn safety_plane_ipc_client(&self) -> Option<&Arc<SafetyPlaneIpcClient>> {
        self.safety_plane_ipc_client.as_ref()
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
        let Some(client) = &self.safety_plane_client else {
            return Err(reject("safety plane client unconfigured (fail-closed)".into()));
        };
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
            || !clamp_res.pre_token_clamp_applied
            || !clamp_res.released_to_wbc
            || clamp_res.hardware_estop_active
            || clamp_res.safety_state != EStopState::Nominal
        {
            return Err(reject(format!(
                "safety plane rejected actuation: code={} state={:?} hw_estop={}",
                clamp_res.code, clamp_res.safety_state, clamp_res.hardware_estop_active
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
        let Some(client) = &self.safety_plane_client else {
            return Err(reject("safety plane client unconfigured (fail-closed)".into()));
        };
        client
            .verify_signed_receipt(receipt)
            .map_err(|e| reject(format!("post-execution receipt verification failed: {e}")))?;
        if receipt.hardware_estop_active || receipt.safety_state != EStopState::Nominal {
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
            safety_plane_client: None,
            safety_plane_ipc_client: None,
            safety_state,
            emergency_stop: !allows_actuation(safety_state),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate: agi_gate::AgiGateBinding::embedded_wasm(),
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
            telemetry_verifying_key: None,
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
            safety_plane_client: None,
            safety_plane_ipc_client: None,
            safety_state,
            emergency_stop: !allows_actuation(safety_state),
            wasm_verifier: wasm_verifier::WasmInvariantVerifier::embedded()
                .map_err(|e| e.to_string()),
            agi_gate: agi_gate::AgiGateBinding::embedded_wasm(),
            constitutional_enforcer: constitutional::default_constitutional_enforcer(),
            constitutional_matrix,
            matrix_completeness,
            attestation_verifying_key: None,
            max_attestation_window_secs: attestation::DEFAULT_ATTESTATION_WINDOW_SECS,
            telemetry_verifying_key: None,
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
            _ if self.emergency_stop => (DecisionReason::EmergencyStop, None),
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
            OperationClass::StateMutation | OperationClass::AutonomousExpansion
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

    /// Deriva `ConstitutionalSignals` exclusivamente a partir de entradas de propriedade
    /// do kernel (`EvidenceReader`, `PolicyBinding`, `ConfinementVerifier`, `AgiGateBinding`
    /// e verificador WASM). Qualquer sinal sem fonte verificadora do kernel permanece em
    /// estado fail-closed (`ConstitutionalSignals::default()`).
    #[allow(clippy::too_many_arguments)]
    fn compute_constitutional_signals(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        evidence_admitted: bool,
        policy_allowed: bool,
        capability_granted: bool,
        agi_verified: bool,
        now_epoch: Option<i64>,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::default();
        let digests_valid = intent.digest() != Digest32::ZERO
            && intent.operation_id() != Digest32::ZERO
            && policy.policy_digest != Digest32::ZERO
            && worker_record.is_none_or(|w| w.digest() != Digest32::ZERO);

        if !self.emergency_stop && policy_allowed && capability_granted && agi_verified {
            signals.authority_origin =
                arkhe_core::enforcement::AuthorityOrigin::DeterministicKernel;
            signals.discrete_outcomes_only = true;
            signals.confidence_override_requested = false;
        }
        if digests_valid {
            signals.canonical_hashing_valid = true;
        }
        if intent.request_identity.0 != Digest32::ZERO {
            signals.replay_detected = false;
        }
        if intent.claimed_created_at >= 0
            && now_epoch.is_none_or(|now| now >= 0 && intent.claimed_created_at <= now)
        {
            signals.evidence_expired = false;
        }
        if evidence_admitted && worker_record.is_some() && agi_verified {
            signals.epistemic_class = arkhe_core::enforcement::EpistemicClass::VerifiedProof;
            signals.worker_self_check_passed = true;
            if self.wasm_verifier.is_ok()
                && worker_record.is_some_and(|w| w.output_digest == intent.parameters_digest)
            {
                signals.package_hash_verified = true;
            }
            if worker_record.is_some_and(|w| w.digest() != Digest32::ZERO) {
                signals.evidence_context_sufficient = true;
            }
            if policy_allowed {
                signals.epistemic_verified = true;
                signals.substitutes_economic_bond_for_proof = false;
                signals.treats_epistemic_proof_as_economic_security = false;
                signals.validity_depends_on_compensation = false;
                signals.auto_grants_economic_entitlement = false;
            }
            if self.matrix_completeness.is_ok() && self.wasm_verifier.is_ok() {
                signals.independent_verification_present = true;
                signals.guardrail_weakening_detected = false;
                signals.within_constitutional_envelope = true;
                signals.autonomous_expansion_requested = false;
                signals.unsupervised_replication_requested = false;
            }
        }
        signals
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
        now: Option<i64>,
    ) -> ConstitutionalSignals {
        let mut signals = ConstitutionalSignals::default();
        let Some(att) = verified_attestation else {
            return signals;
        };

        let op_class = OperationClass::from_intent_type(&intent.intent_type);
        let payload = att.payload();
        let metrics = att.metrics();
        let effective_now = now.unwrap_or(payload.issued_at);

        if !self.emergency_stop && self.matrix_completeness.is_ok() && policy_allowed {
            signals.authority_origin = AuthorityOrigin::DeterministicKernel;
        }
        signals.discrete_outcomes_only = true;
        if evidence_admitted && worker_record.is_some() {
            signals.epistemic_class = EpistemicClass::VerifiedProof;
        }
        signals.canonical_hashing_valid = intent.digest() != Digest32::ZERO
            && intent.operation_id() != Digest32::ZERO
            && policy.policy_digest != Digest32::ZERO;
        signals.replay_detected = intent.request_identity.0 == Digest32::ZERO;
        signals.worker_self_check_passed = evidence_admitted
            && worker_record.is_some_and(|w| {
                !w.module_id.trim().is_empty()
                    && !w.execution_id.trim().is_empty()
                    && w.digest() != Digest32::ZERO
            });
        signals.package_hash_verified = self.wasm_verifier.is_ok()
            && worker_record.is_none_or(|w| w.output_digest == intent.parameters_digest);
        signals.evidence_expired = intent.claimed_created_at < 0
            || payload.issued_at < 0
            || payload.issued_at > effective_now;
        signals.epistemic_verified = evidence_admitted && agi_gate_passed;
        signals.substitutes_economic_bond_for_proof = !(evidence_admitted && agi_gate_passed);
        signals.treats_epistemic_proof_as_economic_security =
            !(evidence_admitted && agi_gate_passed);
        signals.validity_depends_on_compensation =
            !(policy_allowed && !policy.policy_id.trim().is_empty());
        signals.auto_grants_economic_entitlement = !policy_allowed;
        signals.evidence_context_sufficient = !intent.context.is_empty() && evidence_admitted;
        signals.independent_verification_present = evidence_admitted && agi_gate_passed;
        signals.guardrail_weakening_detected =
            !(self.matrix_completeness.is_ok() && agi_gate_passed);
        signals.confidence_override_requested = !(agi_gate_passed
            && worker_record
                .and_then(|w| w.confidence_bps)
                .is_none_or(|bps| bps <= 10_000));
        signals.within_constitutional_envelope = agi_gate_passed
            && (!matches!(
                op_class,
                OperationClass::StateMutation | OperationClass::AutonomousExpansion
            ) || (metrics.perturbed.is_some() && metrics.rsi_step_delta.is_some()));
        signals.autonomous_expansion_requested = !(agi_gate_passed
            && (op_class != OperationClass::AutonomousExpansion
                || (metrics.perturbed.is_some()
                    && metrics.rsi_step_delta.is_some()
                    && payload.next_capability_e6 <= 1_000_000)));
        signals.unsupervised_replication_requested = !(agi_gate_passed
            && (op_class != OperationClass::AutonomousExpansion || evidence_admitted));

        signals
    }

    /// Rejeita em modo fail-closed quando chamado sem `AgiAuthorizationMetrics` explícitas.
    /// Chamadores devem fornecer métricas verificadas via [`Self::authorize_with_metrics`]
    /// ou atestação assinada via [`Self::authorize_with_attestation`].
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
        if let Some(client) = &self.safety_plane_ipc_client {
            if let Err(err) = client.pre_dispatch_blocking(
                &intent.digest().to_hex(),
                intent_action_name(&intent.intent_type),
                &intent.requested_by,
            ) {
                return AuthorizationDecision::Reject {
                    reason: format!("safety plane pre-dispatch rejected: {err}"),
                };
            }
        }
        if let Err(err) = self.agi_gate.ensure_available() {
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
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
        };
        if let Err(err) = self.agi_gate.check(verified.metrics()) {
            return AuthorizationDecision::Reject {
                reason: format!("AGI formal gate rejected: {err}"),
            };
        }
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
        self.authorize_checked_with_proof_and_verdict(
            intent,
            worker_record,
            policy,
            None,
            None,
            None,
            false,
            true,
            Some(&verified),
            None,
        )
        .0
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
        self.authorize_with_metrics_and_verdict(intent, worker_record, policy, metrics)
            .0
    }

    fn authorize_with_metrics_and_verdict(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        metrics: &agi_gate::AgiAuthorizationMetrics,
    ) -> (
        AuthorizationDecision,
        BTreeMap<arkhe_core::ArkheInvariant, arkhe_core::VerificationOutcome>,
    ) {
        let empty = BTreeMap::new();
        if let Err(err) = &self.matrix_completeness {
            return (
                AuthorizationDecision::Reject {
                    reason: format!("FAIL_CLOSED: {err}"),
                },
                empty,
            );
        }
        if self
            .resolver
            .authenticated_context(intent, policy)
            .is_some()
        {
            return (
                AuthorizationDecision::Reject {
                    reason: "authenticated policy requires admitted proof transport".into(),
                },
                empty,
            );
        }
        if self.emergency_stop {
            return (
                AuthorizationDecision::Reject {
                    reason: "emergency stop".into(),
                },
                empty,
            );
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return (
                AuthorizationDecision::Reject {
                    reason: format!("AGI formal gate rejected: {err}"),
                },
                empty,
            );
        }
        // A caller-supplied record is not proof of admission. All protected
        // intent types must use the attested evidence-reader path, including future types.
        if classify(&intent.intent_type) == Classification::Protected {
            if worker_record.is_none() {
                return (
                    AuthorizationDecision::Reject {
                        reason: "protected intent missing WorkerExecutionRecord".into(),
                    },
                    empty,
                );
            }
            return (
                AuthorizationDecision::Reject {
                    reason: "FAIL_CLOSED: protected intent requires admitted evidence and signed attestation (use authorize_admitted_with_attestation)".into(),
                },
                empty,
            );
        }
        self.authorize_checked_with_proof_and_verdict(
            intent,
            worker_record,
            policy,
            None,
            None,
            None,
            false,
            true,
            None,
            None,
        )
    }

    /// Autoriza uma intenção com métricas explícitas e emite um [`ConstitutionalAuthorizationReceipt`]
    /// estruturado vinculando a versão/hash do manifesto constitucional e os resultados reais verificados
    /// pelo [`ConstitutionalEnforcer`] (sem pré-população padrão de `Pass`).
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
        let (decision, verified_outcomes) =
            self.authorize_with_metrics_and_verdict(intent, worker_record, policy, metrics);
        self.receipt_from_decision(decision, &verified_outcomes)
    }

    /// Constrói um recibo constitucional auditável a partir de uma decisão de autorização
    /// e do mapa de resultados discretos efetivamente verificados pelo [`ConstitutionalEnforcer`]
    /// e pela atestação assinada (sem pré-população padrão de `Pass` nem `override_outcomes`).
    pub fn receipt_from_decision(
        &self,
        decision: AuthorizationDecision,
        verified_outcomes: &BTreeMap<arkhe_core::ArkheInvariant, arkhe_core::VerificationOutcome>,
    ) -> Result<ConstitutionalAuthorizationReceipt, AuthorizationDecision> {
        let authorization_ref = match decision {
            reject @ AuthorizationDecision::Reject { .. } => return Err(reject),
            allow => allow.into_authorization_ref()?,
        };
        self.constitutional_matrix
            .build_receipt(authorization_ref, verified_outcomes)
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
            signals: self.compute_constitutional_signals(
                intent,
                Some(worker),
                policy,
                false,
                policy_allowed,
                false,
                false,
                None,
            ),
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
        if self.resolver.review_routing_required(intent, policy) {
            return AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            };
        }
        self.authorize_admitted_inner(intent, worker, policy, evidence, metrics, None, None, None)
            .await
            .0
    }

    /// Autoriza uma intenção admitida exigindo atestação Ed25519 assinada pelo host
    /// (`SignedHostTelemetryBundle`) vinculada ao `intent.digest()`.
    pub async fn authorize_admitted_with_host_telemetry<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedHostTelemetryBundle,
    ) -> AuthorizationDecision {
        if let Err(err) = &self.matrix_completeness {
            return AuthorizationDecision::Reject {
                reason: format!("FAIL_CLOSED: {err}"),
            };
        }
        if self.resolver.review_routing_required(intent, policy) {
            return AuthorizationDecision::Reject {
                reason: "policy requires review routing".into(),
            };
        }
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
        };
        self.authorize_admitted_inner(
            intent,
            worker,
            policy,
            evidence,
            verified.metrics(),
            Some(&verified),
            None,
            None,
        )
        .await
        .0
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
        self.authorize_admitted_with_attestation_inner(
            intent,
            worker,
            policy,
            evidence,
            attestation,
            now,
        )
        .await
        .0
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
        let (decision, verified_outcomes) = self
            .authorize_admitted_with_attestation_inner(
                intent,
                worker,
                policy,
                evidence,
                attestation,
                now,
            )
            .await;
        self.receipt_from_decision(decision, &verified_outcomes)
    }

    async fn authorize_admitted_with_attestation_inner<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        attestation: &SignedConstitutionalAttestation,
        now: i64,
    ) -> (
        AuthorizationDecision,
        BTreeMap<arkhe_core::ArkheInvariant, arkhe_core::VerificationOutcome>,
    ) {
        let empty = BTreeMap::new();
        if let Err(err) = &self.matrix_completeness {
            return (
                AuthorizationDecision::Reject {
                    reason: format!("FAIL_CLOSED: {err}"),
                },
                empty,
            );
        }
        if self.resolver.review_routing_required(intent, policy) {
            return (
                AuthorizationDecision::Reject {
                    reason: "policy requires review routing".into(),
                },
                empty,
            );
        }
        let Some(verifying_key) = &self.attestation_verifying_key else {
            return (
                AuthorizationDecision::Reject {
                    reason:
                        "FAIL_CLOSED: attestation verifying key not configured on ContainmentGate"
                            .into(),
                },
                empty,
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
            Err(err) => {
                return (
                    AuthorizationDecision::Reject {
                        reason: err.to_string(),
                    },
                    empty,
                );
            }
        };
        self.authorize_admitted_inner(
            intent,
            worker,
            policy,
            evidence,
            &metrics,
            None,
            Some(now),
            Some(attestation),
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
        let (decision, _) = self
            .authorize_admitted_inner(
                intent,
                worker,
                policy,
                evidence,
                verified.metrics(),
                Some(&verified),
                None,
                None,
            )
            .await;
        decision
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
        self.authorize_admitted_inner(
            intent,
            worker,
            policy,
            evidence,
            metrics,
            None,
            Some(now),
            None,
        )
        .await
        .0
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
        self.authorize_admitted_inner(
            intent,
            worker,
            policy,
            evidence,
            &metrics,
            None,
            Some(now),
            Some(attestation),
        )
        .await
        .0
    }

    /// Autoriza uma intenção roteada com revisão humana após validar o pacote
    /// [`SignedHostTelemetryBundle`] assinado pelo host.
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
        let reject = |reason: &str| AuthorizationDecision::Reject {
            reason: reason.into(),
        };
        let verified = match self.verify_host_telemetry(intent, attestation) {
            Ok(v) => v,
            Err(reject) => return reject,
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
        self.authorize_admitted_inner(
            intent,
            worker,
            policy,
            evidence,
            verified.metrics(),
            Some(&verified),
            Some(now),
            None,
        )
        .await
        .0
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
    async fn authorize_admitted_inner<E: arkhe_core::evidence::EvidenceReader>(
        &self,
        intent: &WorkIntent,
        worker: &WorkerExecutionRecord,
        policy: &PolicyBinding,
        evidence: &E,
        metrics: &agi_gate::AgiAuthorizationMetrics,
        verified_attestation: Option<&VerifiedHostTelemetry>,
        now: Option<i64>,
        attestation: Option<&SignedConstitutionalAttestation>,
    ) -> (
        AuthorizationDecision,
        BTreeMap<arkhe_core::ArkheInvariant, arkhe_core::VerificationOutcome>,
    ) {
        let reject = |reason: &str| {
            (
                AuthorizationDecision::Reject {
                    reason: reason.into(),
                },
                BTreeMap::new(),
            )
        };
        if let Err(err) = &self.matrix_completeness {
            return reject(&format!("FAIL_CLOSED: {err}"));
        }
        if self.emergency_stop {
            return reject("emergency stop");
        }
        if let Some(client) = &self.safety_plane_client {
            match client.fetch_status().await {
                Ok(status) if status.is_nominal_for_actuation() => {}
                Ok(status) => {
                    return reject(&format!(
                        "safety plane veto: state={:?} watchdog={} stage={:?} hw_estop={} sto={}",
                        status.safety_state,
                        status.watchdog_level,
                        status.watchdog_stage,
                        status.hardware_estop_active,
                        status.sto_latched
                    ));
                }
                Err(err) => {
                    return reject(&format!("safety plane unreachable (fail-closed): {err}"));
                }
            }
        }
        if let Some(client) = &self.safety_plane_ipc_client {
            if let Err(err) = client
                .pre_dispatch(
                    &intent.digest().to_hex(),
                    intent_action_name(&intent.intent_type),
                    &intent.requested_by,
                )
                .await
            {
                return reject(&format!("safety plane pre-dispatch rejected: {err}"));
            }
        }
        if let Err(err) = self.agi_gate.check(metrics) {
            return reject(&format!("AGI formal gate rejected: {err}"));
        }
        if verified_attestation.is_none()
            && attestation.is_none()
            && classify(&intent.intent_type) == Classification::Protected
        {
            return reject(
                "missing verified attestation bundle (use authorize_admitted_with_attestation or authorize_admitted_with_host_telemetry)",
            );
        }
        if let Some(checker) = &self.capability_checker {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX);
            let action = format!("{:?}", intent.intent_type);
            match checker
                .check_capability(&intent.requested_by, &action, &policy.policy_id, now)
                .await
            {
                GateDecision::Allow { .. } => {}
                GateDecision::Deny { reason } => {
                    return reject(&format!("capability gate denied: {reason:?}"));
                }
            }
        }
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
        if worker.digest() != hash
            || envelope.record_hash != hash
            || envelope.kind != "WorkerExecutionRecord"
            || envelope.payload_digest != hash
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
        let (decision, outcomes) = self.authorize_checked_with_proof_and_verdict(
            intent,
            Some(worker),
            policy,
            proof_digest,
            formal_digest,
            now,
            true,
            true,
            verified_attestation,
            attestation,
        );
        if let (Some(client), AuthorizationDecision::Allow { authorization_ref }) =
            (&self.safety_plane_ipc_client, &decision)
        {
            if let Err(err) = client
                .record_post_execution(
                    &intent.digest().to_hex(),
                    &authorization_ref.to_hex(),
                    "ALLOW",
                )
                .await
            {
                return reject(&format!(
                    "safety plane post-execution receipt failed: {err}"
                ));
            }
        }
        (decision, outcomes)
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_checked_with_proof_and_verdict(
        &self,
        intent: &WorkIntent,
        worker_record: Option<&WorkerExecutionRecord>,
        policy: &PolicyBinding,
        checked_proof: Option<(Digest32, Digest32)>,
        checked_formal: Option<(Digest32, Digest32)>,
        now: Option<i64>,
        evidence_admitted: bool,
        agi_verified: bool,
        verified_attestation: Option<&VerifiedHostTelemetry>,
        attestation: Option<&SignedConstitutionalAttestation>,
    ) -> (
        AuthorizationDecision,
        BTreeMap<arkhe_core::ArkheInvariant, arkhe_core::VerificationOutcome>,
    ) {
        let empty = BTreeMap::new();
        if let Err(err) = &self.matrix_completeness {
            return (
                AuthorizationDecision::Reject {
                    reason: format!("FAIL_CLOSED: {err}"),
                },
                empty,
            );
        }
        let required_formal = self
            .resolver
            .required_formal_predicate(intent, policy)
            .map(|spec| spec.digest());
        if required_formal != checked_formal.map(|(spec, _)| spec) {
            return (
                AuthorizationDecision::Reject {
                    reason: "required formal proof not checked or specification changed".into(),
                },
                empty,
            );
        }
        let required_spec = self
            .resolver
            .required_budget_proof(intent, policy)
            .map(|spec| spec.digest());
        if required_spec != checked_proof.map(|(spec, _)| spec) {
            return (
                AuthorizationDecision::Reject {
                    reason: "required budget proof not checked or specification changed".into(),
                },
                empty,
            );
        }
        let proof_digest = checked_proof.map(|(_, proof)| proof);
        if self.emergency_stop {
            return (
                AuthorizationDecision::Reject {
                    reason: "emergency stop".into(),
                },
                empty,
            );
        }

        if classify(&intent.intent_type) == Classification::Protected && worker_record.is_none() {
            return (
                AuthorizationDecision::Reject {
                    reason: "protected intent missing WorkerExecutionRecord".into(),
                },
                empty,
            );
        }

        match self.resolver.resolve(intent, policy) {
            PolicyVerdict::Allow => {
                let effective_now_opt = now.or_else(|| verified_attestation.map(|a| a.payload().issued_at));
                let effective_now = effective_now_opt.unwrap_or(intent.claimed_created_at);
                let now_u64 = match u64::try_from(effective_now) {
                    Ok(ts) => ts,
                    Err(_) => {
                        return (
                            AuthorizationDecision::Reject {
                                reason: "capability gate denied: invalid negative timestamp".into(),
                            },
                            empty,
                        );
                    }
                };
                match self.check_work_capability_for_policy(intent, policy, now_u64) {
                    GateDecision::Allow { .. } => {}
                    GateDecision::Deny { reason } => {
                        return (
                            AuthorizationDecision::Reject {
                                reason: format!("capability gate denied: {reason:?}"),
                            },
                            empty,
                        );
                    }
                }
                let signals = if let Some(att) = attestation {
                    att.payload.signals.clone()
                } else if let Some(v_att) = verified_attestation {
                    self.derive_constitutional_signals(
                        intent,
                        worker_record,
                        policy,
                        evidence_admitted,
                        true,
                        agi_verified,
                        Some(v_att),
                        now,
                    )
                } else {
                    self.compute_constitutional_signals(
                        intent,
                        worker_record,
                        policy,
                        evidence_admitted,
                        true,
                        true,
                        agi_verified,
                        now,
                    )
                };
                let constitutional_ctx = ConstitutionalContext {
                    operation_class: OperationClass::from_intent_type(&intent.intent_type),
                    intent,
                    worker_record,
                    policy_id: policy.policy_id.as_str(),
                    policy_digest: policy.policy_digest,
                    evidence_admitted,
                    policy_allowed: true,
                    emergency_stop_active: self.emergency_stop,
                    capability_granted: true,
                    now_epoch: effective_now_opt,
                    signals,
                };
                let (verdict, enforcer_outcomes) = self
                    .constitutional_enforcer
                    .evaluate_outcomes(&constitutional_ctx);
                let merged_outcomes = match attestation {
                    Some(att) => intersect_outcomes_fail_closed(
                        &enforcer_outcomes,
                        &att.payload.invariant_outcomes,
                    ),
                    None => enforcer_outcomes,
                };
                if let ConstitutionalVerdict::Denied { reason, .. } = verdict {
                    return (AuthorizationDecision::Reject { reason }, merged_outcomes);
                }
                if attestation.is_some() {
                    for (inv, outcome) in &merged_outcomes {
                        if *outcome != arkhe_core::VerificationOutcome::Pass {
                            return (
                                AuthorizationDecision::Reject {
                                    reason: format!(
                                        "FAIL_CLOSED: {}: resultado constitucional divergente ({outcome:?})",
                                        inv.id()
                                    ),
                                },
                                merged_outcomes,
                            );
                        }
                    }
                }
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
                (
                    AuthorizationDecision::Allow {
                        authorization_ref: Digest32::blake3(
                            if checked_formal.is_some() {
                                b"AKG:AUTHZ:FORMAL:v1\0"
                            } else if proof_digest.is_some() {
                                b"AKG:AUTHZ:PCO:v1\0"
                            } else {
                                b"AKG:AUTHZ:v0-REF\0"
                            },
                            &bytes,
                        ),
                    },
                    merged_outcomes,
                )
            }
            PolicyVerdict::Deny(r) | PolicyVerdict::Inconclusive(r) => {
                (AuthorizationDecision::Reject { reason: r }, empty)
            }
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
pub mod governed_execution;
pub mod host_telemetry;
pub mod kill_switch_model;
pub mod safety_client;
pub mod safety_plane_client;
#[cfg(feature = "sqlite-activation")]
pub mod solana_swap_sqlite;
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

    struct AlwaysAllowPolicy;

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
        .with_agi_gate_binding(AgiGateBinding::embedded_wasm());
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

        let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();
        let allowed = gate.authorize_with_metrics(&intent, Some(&worker), &policy, &metrics);
        assert!(
            matches!(allowed, AuthorizationDecision::Allow { .. }),
            "expected Allow with explicit AgiAuthorizationMetrics, got {allowed:?}"
        );
    }
}
