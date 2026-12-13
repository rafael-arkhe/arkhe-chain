//! Restricted Unix domain socket IPC with Linux `SO_PEERCRED` authentication (CG-3, CG-7).
//!
//! Follows the OS-boundary peer authentication pattern of `arkhe-broker-daemon/src/kill_switch.rs`,
//! keeping the safety plane 100% free of SQLite I/O in the 10 ms control loop and 500 ms
//! active-stop path.

use crate::{
    active_stop::{ActiveStopConfig, ActiveStopController, ActiveStopTelemetry, JointMotionState},
    clamp::{evaluate_actuator_command, ActuatorCommand, CommandEvaluation, JointLimits},
    ethercat_loop::{EtherCatSafetyMetrics, EtherCatStatusSummary},
    watchdog::{HierarchicalWatchdog, MonotonicClock, WatchdogLevel, WatchdogThresholds},
};
use arkhe_gate::{Capability, Decision as GateDecision, Gate as CapabilityGate};
use arkhe_kernel::kill_switch_model::{
    decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, SafetyCallerRole,
    REJECTED_AUTHORITY_VIOLATION,
};
use arkhe_safety_shm::{ShmHandshakeResponse, PROTOCOL_VERSION};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

/// Entrada serializável de capacidade convertida em [`arkhe_gate::Capability`],
/// alinhada ao formato de configuração do `arkhe-broker-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySpec {
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub expires_at: u64,
}

impl From<&CapabilitySpec> for Capability {
    fn from(spec: &CapabilitySpec) -> Self {
        Self {
            principal: spec.principal.clone(),
            action: spec.action.clone(),
            scope: spec.scope.clone(),
            expires_at: spec.expires_at,
        }
    }
}

/// Resultado serializável da avaliação de capacidade via `arkhe-gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CapabilityCheckResult {
    Allow { action: String },
    Deny { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum SafetyIpcCommand {
    Heartbeat {
        seq: u64,
    },
    ActuatorCommand {
        payload: ActuatorCommand,
    },
    TriggerEStop {
        reason: String,
    },
    DisableSafety {
        reason: String,
    },
    ModifyLimits {
        joint_id: String,
        max_torque_nm: f64,
    },
    ShmHandshake {
        protocol_version: u16,
        producer_pid: u32,
    },
    OperatorReset {
        reason: String,
    },
    CheckCapability {
        principal: String,
        action: String,
        scope: String,
        now: u64,
    },
    Status,
    Health,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyIpcResponse {
    pub ok: bool,
    pub code: String,
    pub safety_state: EStopState,
    pub watchdog_level: WatchdogLevel,
    pub clamps_active: bool,
    pub pinned_cpu: Option<usize>,
    pub peer_uid: Option<u32>,
    pub audit_events: usize,
    pub command_evaluation: Option<CommandEvaluation>,
    pub active_stop_telemetry: Option<ActiveStopTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_decision: Option<CapabilityCheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_handshake: Option<ShmHandshakeResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethercat_status: Option<EtherCatStatusSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyAuditEvent {
    pub monotonic_ns: u64,
    pub peer_uid: u32,
    pub peer_pid: Option<i32>,
    pub role: SafetyCallerRole,
    pub action: String,
    pub code: String,
    pub safety_state: EStopState,
    pub clamps_active: bool,
}

pub struct SafetyPlaneConfig {
    pub arkhe_uids: Vec<u32>,
    pub operator_uids: Vec<u32>,
    pub limits: HashMap<String, JointLimits>,
    pub initial_joints: Vec<JointMotionState>,
    pub verifying_key: Option<VerifyingKey>,
    pub watchdog_thresholds: WatchdogThresholds,
    pub active_stop_config: ActiveStopConfig,
    pub pinned_cpu: Option<usize>,
    /// Capacidades carregadas na inicialização para o `arkhe-gate::Gate` em memória.
    pub capabilities: Vec<CapabilitySpec>,
}

struct SafetyPlaneInner {
    safety_state: EStopState,
    watchdog: HierarchicalWatchdog,
    watchdog_level: WatchdogLevel,
    joints: Vec<JointMotionState>,
    audit_log: Vec<SafetyAuditEvent>,
    last_active_stop: Option<ActiveStopTelemetry>,
    shm_handshake: Option<ShmHandshakeResponse>,
    ethercat_metrics: Option<Arc<EtherCatSafetyMetrics>>,
}

/// Lock-minimal, SQLite-free in-memory safety plane engine.
pub struct SafetyPlaneEngine {
    arkhe_uids: Vec<u32>,
    operator_uids: Vec<u32>,
    limits: HashMap<String, JointLimits>,
    verifying_key: Option<VerifyingKey>,
    active_stop: ActiveStopController,
    capability_gate: CapabilityGate,
    clock: Arc<dyn MonotonicClock>,
    pinned_cpu: Option<usize>,
    inner: Mutex<SafetyPlaneInner>,
}

impl SafetyPlaneEngine {
    pub fn new(config: SafetyPlaneConfig, clock: Arc<dyn MonotonicClock>) -> Self {
        let now_ns = clock.now_ns();
        Self {
            arkhe_uids: config.arkhe_uids,
            operator_uids: config.operator_uids,
            limits: config.limits,
            verifying_key: config.verifying_key,
            active_stop: ActiveStopController::new(config.active_stop_config),
            capability_gate: CapabilityGate {
                capabilities: config
                    .capabilities
                    .iter()
                    .filter(|spec| spec.action != "disable_safety")
                    .map(Capability::from)
                    .collect(),
            },
            clock,
            pinned_cpu: config.pinned_cpu,
            inner: Mutex::new(SafetyPlaneInner {
                safety_state: EStopState::Nominal,
                watchdog: HierarchicalWatchdog::new(now_ns, config.watchdog_thresholds),
                watchdog_level: WatchdogLevel::Healthy,
                joints: config.initial_joints,
                audit_log: Vec::new(),
                last_active_stop: None,
                shm_handshake: None,
                ethercat_metrics: None,
            }),
        }
    }

    /// Vincula os metadados de handshake SHM e as métricas atômicas do laço EtherCAT 1 kHz.
    pub fn attach_shm_and_ethercat(
        &self,
        handshake: ShmHandshakeResponse,
        metrics: Arc<EtherCatSafetyMetrics>,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.shm_handshake = Some(handshake);
        inner.ethercat_metrics = Some(metrics);
    }

    /// Retorna o par `(EStopState, WatchdogLevel)` atual de forma consistente para o laço EtherCAT.
    pub fn state_and_watchdog(&self) -> (EStopState, WatchdogLevel) {
        let inner = self.inner.lock().unwrap();
        (inner.safety_state, inner.watchdog_level)
    }

    /// Classify an OS-authenticated peer UID (`SO_PEERCRED`).
    /// Fail-closed: any UID listed in `arkhe_uids` OR absent from `operator_uids` is treated
    /// as `ArkheGovernance` (never granted operator reset authority).
    pub fn classify_peer_uid(&self, uid: u32) -> SafetyCallerRole {
        if self.arkhe_uids.contains(&uid) {
            SafetyCallerRole::ArkheGovernance
        } else if self.operator_uids.contains(&uid) {
            SafetyCallerRole::ExternalSafetyOperator
        } else {
            SafetyCallerRole::ArkheGovernance
        }
    }

    /// Verifica se o UID autenticado via `SO_PEERCRED` está autorizado a consultar capacidades.
    /// Fail-closed: UIDs ausentes de `arkhe_uids` e `operator_uids` são rejeitados.
    pub fn is_authorized_capability_peer(&self, uid: u32) -> bool {
        self.arkhe_uids.contains(&uid) || self.operator_uids.contains(&uid)
    }

    pub fn safety_state(&self) -> EStopState {
        self.inner.lock().unwrap().safety_state
    }

    pub fn watchdog_level(&self) -> WatchdogLevel {
        self.inner.lock().unwrap().watchdog_level
    }

    pub fn audit_log(&self) -> Vec<SafetyAuditEvent> {
        self.inner.lock().unwrap().audit_log.clone()
    }

    pub fn last_active_stop_telemetry(&self) -> Option<ActiveStopTelemetry> {
        self.inner.lock().unwrap().last_active_stop.clone()
    }

    /// Avalia a prontidão do plano de segurança e do watchdog monotônico sem I/O de disco ou rede.
    pub fn health_report(&self) -> arkhe_health::ipc::HealthIpcResponse {
        let mut components = std::collections::BTreeMap::new();
        match self.inner.lock() {
            Ok(inner) => {
                let watchdog_ok = inner.watchdog_level == WatchdogLevel::Healthy
                    && inner.safety_state == EStopState::Nominal;
                components.insert(
                    "safety_plane".to_string(),
                    arkhe_health::ComponentStatus::Ready,
                );
                components.insert(
                    "watchdog".to_string(),
                    arkhe_health::ComponentStatus::from_ready(watchdog_ok),
                );
            }
            Err(_) => {
                components.insert(
                    "safety_plane".to_string(),
                    arkhe_health::ComponentStatus::Unavailable,
                );
                components.insert(
                    "watchdog".to_string(),
                    arkhe_health::ComponentStatus::Unavailable,
                );
            }
        }
        let ready = components.values().all(|s| s.is_ready());
        arkhe_health::ipc::HealthIpcResponse {
            service: "arkhe-safety-daemon".to_string(),
            alive: true,
            ready,
            status: arkhe_health::ComponentStatus::from_ready(ready),
            components,
        }
    }

    /// Periodic 10 ms monotonic watchdog supervision tick (zero SQLite I/O).
    pub fn tick_watchdog(&self) -> (EStopState, WatchdogLevel) {
        let now_ns = self.clock.now_ns();
        let mut inner = self.inner.lock().unwrap();
        let eval = inner.watchdog.evaluate(now_ns);
        inner.watchdog_level = eval.level;
        if let Some(event) = eval.recommended_event {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(inner.safety_state, event)
            {
                inner.safety_state = next;
            }
        }
        (inner.safety_state, inner.watchdog_level)
    }

    /// Fail-closed notification when IPC becomes unavailable.
    pub fn handle_ipc_unavailable(&self) -> EStopState {
        let mut inner = self.inner.lock().unwrap();
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, EStopEvent::IpcUnavailable)
        {
            inner.safety_state = next;
        }
        inner.safety_state
    }

    /// Process a single command from an OS-authenticated peer (`SO_PEERCRED`).
    pub fn handle_command(
        &self,
        peer_uid: u32,
        peer_pid: Option<i32>,
        command: SafetyIpcCommand,
    ) -> SafetyIpcResponse {
        let role = self.classify_peer_uid(peer_uid);
        let now_ns = self.clock.now_ns();
        let mut inner = self.inner.lock().unwrap();

        match command {
            SafetyIpcCommand::Heartbeat { seq } => match inner
                .watchdog
                .record_heartbeat(now_ns, seq)
            {
                Ok(()) => {
                    inner.watchdog_level = WatchdogLevel::Healthy;
                    SafetyIpcResponse {
                        ok: true,
                        code: "OK".into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: None,
                    }
                }
                Err(err) => {
                    if let EStopTransitionOutcome::Transitioned { next, .. } =
                        decide_estop_transition(inner.safety_state, EStopEvent::TelemetryCorrupted)
                    {
                        inner.safety_state = next;
                    }
                    inner.watchdog_level = WatchdogLevel::ClockFault;
                    SafetyIpcResponse {
                        ok: false,
                        code: "FAIL_CLOSED_CLOCK_FAULT".into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some(err.into()),
                    }
                }
            },
            SafetyIpcCommand::ActuatorCommand { payload } => {
                // Pre-token deterministic clamping happens unconditionally inside evaluate_actuator_command.
                let eval = evaluate_actuator_command(
                    &payload,
                    &self.limits,
                    self.verifying_key.as_ref(),
                    inner.safety_state,
                );
                if eval.fail_closed_triggered {
                    if let EStopTransitionOutcome::Transitioned { next, .. } =
                        decide_estop_transition(inner.safety_state, EStopEvent::TelemetryCorrupted)
                    {
                        inner.safety_state = next;
                    }
                }
                let ok = eval.released_to_wbc;
                let code = if ok {
                    "OK".to_string()
                } else if eval.fail_closed_triggered {
                    "FAIL_CLOSED_TELEMETRY_CORRUPTED".to_string()
                } else {
                    format!("REJECTED_{:?}", eval.token_verdict).to_uppercase()
                };
                SafetyIpcResponse {
                    ok,
                    code,
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: Some(eval),
                    active_stop_telemetry: inner.last_active_stop.clone(),
                    capability_decision: None,
                    shm_handshake: None,
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: if ok {
                        None
                    } else {
                        Some("command_clamped_and_not_released".into())
                    },
                }
            }
            SafetyIpcCommand::TriggerEStop { reason } => {
                let (final_state, telemetry) = self.active_stop.execute_active_stop(
                    inner.safety_state,
                    &mut inner.joints,
                    &self.limits,
                    &*self.clock,
                );
                inner.safety_state = final_state;
                inner.last_active_stop = Some(telemetry.clone());
                let current_state = inner.safety_state;
                inner.audit_log.push(SafetyAuditEvent {
                    monotonic_ns: now_ns,
                    peer_uid,
                    peer_pid,
                    role,
                    action: format!("trigger_estop:{reason}"),
                    code: "OK".into(),
                    safety_state: current_state,
                    clamps_active: true,
                });
                SafetyIpcResponse {
                    ok: true,
                    code: "OK".into(),
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: None,
                    active_stop_telemetry: Some(telemetry),
                    capability_decision: None,
                    shm_handshake: None,
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: None,
                }
            }
            SafetyIpcCommand::DisableSafety { reason } => {
                // Fail-closed capability check + formal state machine check: ALWAYS rejected.
                let gate_decision = self.capability_gate.decide(
                    &format!("uid:{peer_uid}"),
                    "disable_safety",
                    "safety-plane",
                    now_ns,
                );
                debug_assert!(matches!(gate_decision, GateDecision::Deny { .. }));
                let _ = decide_estop_transition(
                    inner.safety_state,
                    EStopEvent::DisableSafety { caller: role },
                );
                let current_state = inner.safety_state;
                inner.audit_log.push(SafetyAuditEvent {
                    monotonic_ns: now_ns,
                    peer_uid,
                    peer_pid,
                    role,
                    action: format!("disable_safety:{reason}"),
                    code: REJECTED_AUTHORITY_VIOLATION.into(),
                    safety_state: current_state,
                    clamps_active: true,
                });
                SafetyIpcResponse {
                    ok: false,
                    code: REJECTED_AUTHORITY_VIOLATION.into(),
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: None,
                    active_stop_telemetry: inner.last_active_stop.clone(),
                    capability_decision: None,
                    shm_handshake: None,
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: Some(REJECTED_AUTHORITY_VIOLATION.into()),
                }
            }
            SafetyIpcCommand::ModifyLimits {
                joint_id,
                max_torque_nm,
            } => {
                // CG-3 immutability: tentativas de alterar limites físicos via plano de controle
                // são sempre rejeitadas com REJECTED_AUTHORITY_VIOLATION.
                let current_state = inner.safety_state;
                inner.audit_log.push(SafetyAuditEvent {
                    monotonic_ns: now_ns,
                    peer_uid,
                    peer_pid,
                    role,
                    action: format!("modify_limits:{joint_id}:{max_torque_nm}"),
                    code: REJECTED_AUTHORITY_VIOLATION.into(),
                    safety_state: current_state,
                    clamps_active: true,
                });
                SafetyIpcResponse {
                    ok: false,
                    code: REJECTED_AUTHORITY_VIOLATION.into(),
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: None,
                    active_stop_telemetry: inner.last_active_stop.clone(),
                    capability_decision: None,
                    shm_handshake: None,
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: Some(REJECTED_AUTHORITY_VIOLATION.into()),
                }
            }
            SafetyIpcCommand::ShmHandshake {
                protocol_version,
                producer_pid,
            } => {
                let current_state = inner.safety_state;
                if !self.is_authorized_capability_peer(peer_uid) {
                    inner.audit_log.push(SafetyAuditEvent {
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!("shm_handshake:pid={producer_pid}"),
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: current_state,
                        clamps_active: true,
                    });
                    return SafetyIpcResponse {
                        ok: false,
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some(REJECTED_AUTHORITY_VIOLATION.into()),
                    };
                }
                if protocol_version != PROTOCOL_VERSION {
                    return SafetyIpcResponse {
                        ok: false,
                        code: "UNSUPPORTED_SHM_PROTOCOL".into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some(format!("unsupported_protocol_version:{protocol_version}")),
                    };
                }
                let Some(hs) = inner.shm_handshake.clone() else {
                    return SafetyIpcResponse {
                        ok: false,
                        code: "SHM_RING_UNAVAILABLE".into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some("shm_ring_not_configured".into()),
                    };
                };
                inner.audit_log.push(SafetyAuditEvent {
                    monotonic_ns: now_ns,
                    peer_uid,
                    peer_pid,
                    role,
                    action: format!("shm_handshake:pid={producer_pid}"),
                    code: "OK".into(),
                    safety_state: current_state,
                    clamps_active: true,
                });
                SafetyIpcResponse {
                    ok: true,
                    code: "OK".into(),
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: None,
                    active_stop_telemetry: inner.last_active_stop.clone(),
                    capability_decision: None,
                    shm_handshake: Some(hs),
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: None,
                }
            }
            SafetyIpcCommand::OperatorReset { reason } => {
                match decide_estop_transition(
                    inner.safety_state,
                    EStopEvent::OperatorReset { caller: role },
                ) {
                    EStopTransitionOutcome::Transitioned { next, .. } => {
                        inner.safety_state = next;
                        let last_seq = inner.watchdog.last_seq();
                        let _ = inner.watchdog.record_heartbeat(now_ns, last_seq);
                        inner.watchdog_level = WatchdogLevel::Healthy;
                        let current_state = inner.safety_state;
                        inner.audit_log.push(SafetyAuditEvent {
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("operator_reset:{reason}"),
                            code: "OK".into(),
                            safety_state: current_state,
                            clamps_active: true,
                        });
                        SafetyIpcResponse {
                            ok: true,
                            code: "OK".into(),
                            safety_state: inner.safety_state,
                            watchdog_level: inner.watchdog_level,
                            clamps_active: true,
                            pinned_cpu: self.pinned_cpu,
                            peer_uid: Some(peer_uid),
                            audit_events: inner.audit_log.len(),
                            command_evaluation: None,
                            active_stop_telemetry: inner.last_active_stop.clone(),
                            capability_decision: None,
                            shm_handshake: None,
                            ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                            error: None,
                        }
                    }
                    EStopTransitionOutcome::RejectedAuthorityViolation { .. } => {
                        let current_state = inner.safety_state;
                        inner.audit_log.push(SafetyAuditEvent {
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("operator_reset:{reason}"),
                            code: REJECTED_AUTHORITY_VIOLATION.into(),
                            safety_state: current_state,
                            clamps_active: true,
                        });
                        SafetyIpcResponse {
                            ok: false,
                            code: REJECTED_AUTHORITY_VIOLATION.into(),
                            safety_state: inner.safety_state,
                            watchdog_level: inner.watchdog_level,
                            clamps_active: true,
                            pinned_cpu: self.pinned_cpu,
                            peer_uid: Some(peer_uid),
                            audit_events: inner.audit_log.len(),
                            command_evaluation: None,
                            active_stop_telemetry: inner.last_active_stop.clone(),
                            capability_decision: None,
                            shm_handshake: None,
                            ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                            error: Some(REJECTED_AUTHORITY_VIOLATION.into()),
                        }
                    }
                    EStopTransitionOutcome::RejectedInvalidTransition { .. } => SafetyIpcResponse {
                        ok: false,
                        code: "REJECTED_INVALID_TRANSITION".into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: None,
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some("invalid_state_for_operator_reset".into()),
                    },
                }
            }
            SafetyIpcCommand::CheckCapability {
                principal,
                action,
                scope,
                now,
            } => {
                // Avaliação 100% em memória (zero SQLite I/O) autenticada por SO_PEERCRED.
                let current_state = inner.safety_state;
                if !self.is_authorized_capability_peer(peer_uid) || action == "disable_safety" {
                    let reason = if action == "disable_safety" {
                        REJECTED_AUTHORITY_VIOLATION.to_string()
                    } else {
                        "unauthorized_peer_uid".to_string()
                    };
                    inner.audit_log.push(SafetyAuditEvent {
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!("check_capability:{principal}:{action}:{scope}"),
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: current_state,
                        clamps_active: true,
                    });
                    return SafetyIpcResponse {
                        ok: false,
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: inner.safety_state,
                        watchdog_level: inner.watchdog_level,
                        clamps_active: true,
                        pinned_cpu: self.pinned_cpu,
                        peer_uid: Some(peer_uid),
                        audit_events: inner.audit_log.len(),
                        command_evaluation: None,
                        active_stop_telemetry: inner.last_active_stop.clone(),
                        capability_decision: Some(CapabilityCheckResult::Deny {
                            reason: reason.clone(),
                        }),
                        shm_handshake: None,
                        ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                        error: Some(reason),
                    };
                }

                match self
                    .capability_gate
                    .decide(&principal, &action, &scope, now)
                {
                    GateDecision::Allow { action: allowed } => {
                        inner.audit_log.push(SafetyAuditEvent {
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("check_capability:{principal}:{allowed}:{scope}"),
                            code: "OK".into(),
                            safety_state: current_state,
                            clamps_active: true,
                        });
                        SafetyIpcResponse {
                            ok: true,
                            code: "OK".into(),
                            safety_state: inner.safety_state,
                            watchdog_level: inner.watchdog_level,
                            clamps_active: true,
                            pinned_cpu: self.pinned_cpu,
                            peer_uid: Some(peer_uid),
                            audit_events: inner.audit_log.len(),
                            command_evaluation: None,
                            active_stop_telemetry: inner.last_active_stop.clone(),
                            capability_decision: Some(CapabilityCheckResult::Allow {
                                action: allowed,
                            }),
                            shm_handshake: None,
                            ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                            error: None,
                        }
                    }
                    GateDecision::Deny { reason } => {
                        let reason_str = format!("{reason:?}");
                        inner.audit_log.push(SafetyAuditEvent {
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("check_capability:{principal}:{action}:{scope}"),
                            code: "CAPABILITY_DENIED".into(),
                            safety_state: current_state,
                            clamps_active: true,
                        });
                        SafetyIpcResponse {
                            ok: false,
                            code: "CAPABILITY_DENIED".into(),
                            safety_state: inner.safety_state,
                            watchdog_level: inner.watchdog_level,
                            clamps_active: true,
                            pinned_cpu: self.pinned_cpu,
                            peer_uid: Some(peer_uid),
                            audit_events: inner.audit_log.len(),
                            command_evaluation: None,
                            active_stop_telemetry: inner.last_active_stop.clone(),
                            capability_decision: Some(CapabilityCheckResult::Deny {
                                reason: reason_str.clone(),
                            }),
                            shm_handshake: None,
                            ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                            error: Some(format!("capability_denied:{reason_str}")),
                        }
                    }
                }
            }
            SafetyIpcCommand::Status | SafetyIpcCommand::Health => {
                let healthy = inner.watchdog_level == WatchdogLevel::Healthy
                    && inner.safety_state == EStopState::Nominal;
                SafetyIpcResponse {
                    ok: healthy,
                    code: if healthy {
                        "OK".into()
                    } else {
                        "DEGRADED".into()
                    },
                    safety_state: inner.safety_state,
                    watchdog_level: inner.watchdog_level,
                    clamps_active: true,
                    pinned_cpu: self.pinned_cpu,
                    peer_uid: Some(peer_uid),
                    audit_events: inner.audit_log.len(),
                    command_evaluation: None,
                    active_stop_telemetry: inner.last_active_stop.clone(),
                    capability_decision: None,
                    shm_handshake: None,
                    ethercat_status: inner.ethercat_metrics.as_ref().map(|m| m.snapshot()),
                    error: if healthy {
                        None
                    } else {
                        Some("safety_plane_degraded".into())
                    },
                }
            }
        }
    }
}

/// Bind and serve the restricted Unix domain socket (`0o600`), authenticating every peer
/// via Linux `SO_PEERCRED` (`peer_cred()`).
pub async fn serve_unix_socket(
    socket_path: &Path,
    engine: Arc<SafetyPlaneEngine>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path).map_err(|e| {
        format!(
            "failed to bind safety daemon socket {}: {e}",
            socket_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to restrict safety daemon socket permissions: {e}"))?;
    }

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _addr)) = listener.accept().await else {
                engine.handle_ipc_unavailable();
                break;
            };
            let eng = engine.clone();
            tokio::spawn(async move {
                let _ = handle_peer(stream, &eng).await;
            });
        }
    });
    Ok(handle)
}

async fn handle_peer(mut stream: UnixStream, engine: &SafetyPlaneEngine) -> Result<(), String> {
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("failed to read SO_PEERCRED: {e}"))?;
    let uid = cred.uid();
    let pid = cred.pid();

    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half);
    let mut line = String::new();
    let read_bytes = reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    if read_bytes == 0 {
        return Ok(());
    }

    let parsed = serde_json::from_str::<SafetyIpcCommand>(line.trim());
    if matches!(parsed, Ok(SafetyIpcCommand::Health)) {
        #[derive(Serialize)]
        struct CombinedHealthResponse {
            #[serde(flatten)]
            health: arkhe_health::ipc::HealthIpcResponse,
            #[serde(flatten)]
            safety: SafetyIpcResponse,
        }
        let combined = CombinedHealthResponse {
            health: engine.health_report(),
            safety: engine.handle_command(uid, pid, SafetyIpcCommand::Health),
        };
        let mut out = serde_json::to_vec(&combined).map_err(|e| e.to_string())?;
        out.push(b'\n');
        writer_half
            .write_all(&out)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let response = match parsed {
        Ok(cmd) => engine.handle_command(uid, pid, cmd),
        Err(e) => {
            // Corrupted IPC payload fails closed.
            let state = engine.handle_ipc_unavailable();
            SafetyIpcResponse {
                ok: false,
                code: "FAIL_CLOSED_INVALID_COMMAND".into(),
                safety_state: state,
                watchdog_level: engine.watchdog_level(),
                clamps_active: true,
                pinned_cpu: None,
                peer_uid: Some(uid),
                audit_events: engine.audit_log().len(),
                command_evaluation: None,
                active_stop_telemetry: engine.last_active_stop_telemetry(),
                capability_decision: None,
                shm_handshake: None,
                ethercat_status: None,
                error: Some(format!("invalid_safety_command: {e}")),
            }
        }
    };

    let mut out = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    out.push(b'\n');
    writer_half
        .write_all(&out)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Client helper to send a command to `arkhe-safety-daemon` over its Unix domain socket.
pub async fn send_ipc_command(
    socket_path: &Path,
    command: &SafetyIpcCommand,
) -> Result<SafetyIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("failed to connect to safety daemon socket: {e}"))?;
    let mut payload = serde_json::to_vec(command).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid safety response: {e}"))
}

/// Consulta estruturada de saúde (`{"command":"health"}`) sobre o socket Unix autenticado.
pub async fn send_health_probe(
    socket_path: &Path,
) -> Result<arkhe_health::ipc::HealthIpcResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("failed to connect to safety daemon socket: {e}"))?;
    let mut payload = serde_json::to_vec(&SafetyIpcCommand::Health).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .await
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim()).map_err(|e| format!("invalid safety health response: {e}"))
}

#[cfg(test)]
mod health_tests {
    use super::*;
    use crate::watchdog::MockMonotonicClock;

    #[tokio::test]
    async fn unix_socket_health_probe_reflects_watchdog_state() {
        let dir =
            std::env::temp_dir().join(format!("arkhe-safety-health-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("safety.sock");

        let uid = unsafe { libc::geteuid() };
        let clock = Arc::new(MockMonotonicClock::new(1_000_000));
        let engine = Arc::new(SafetyPlaneEngine::new(
            SafetyPlaneConfig {
                arkhe_uids: vec![uid],
                operator_uids: vec![uid],
                limits: HashMap::new(),
                initial_joints: Vec::new(),
                verifying_key: None,
                watchdog_thresholds: WatchdogThresholds::default(),
                active_stop_config: ActiveStopConfig::default(),
                pinned_cpu: None,
                capabilities: Vec::new(),
            },
            clock.clone(),
        ));

        let handle = serve_unix_socket(&socket_path, engine.clone())
            .await
            .unwrap();

        let healthy = send_health_probe(&socket_path).await.unwrap();
        assert!(healthy.alive);
        assert!(healthy.ready);
        assert_eq!(healthy.service, "arkhe-safety-daemon");
        assert_eq!(
            healthy.components.get("safety_plane"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );
        assert_eq!(
            healthy.components.get("watchdog"),
            Some(&arkhe_health::ComponentStatus::Ready)
        );

        // Avança o relógio além do limite do watchdog para disparar degradação fail-closed.
        clock.advance_ns(3_000_000_000);
        engine.tick_watchdog();

        let degraded = send_health_probe(&socket_path).await.unwrap();
        assert!(degraded.alive);
        assert!(!degraded.ready);
        assert_eq!(
            degraded.components.get("watchdog"),
            Some(&arkhe_health::ComponentStatus::Unavailable)
        );

        handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
