//! Restricted Unix domain socket IPC with Linux `SO_PEERCRED` authentication (CG-1..CG-7).
//!
//! Follows the OS-boundary peer authentication pattern of `arkhe-broker-daemon/src/kill_switch.rs`,
//! keeping the safety plane 100% free of synchronous disk or SQLite I/O in the 1 kHz control loop
//! and 10 ms monotonic watchdog path.

use crate::{
    active_stop::{
        ActiveStopConfig, ActiveStopController, ActiveStopError, ActiveStopTelemetry,
        JointMotionState,
    },
    audit::{sign_safety_receipt, AuditJournalHandle},
    clamp::{evaluate_actuator_command, ActuatorCommand, CommandEvaluation, JointLimits},
    hardware::{
        CustodianAction, CustodianQuorumCertificate, EtherCatHardwareEStopAdapter,
        HardwareEStopDriver, HardwareStopCommand, PhysicalCustodianQuorum,
        QuorumVerificationReceipt,
    },
    watchdog::{
        HierarchicalWatchdog, LeashBeaconConfig, LeashBeaconError, LeashBeaconFrame,
        LeashBeaconState, MonotonicClock, WatchdogLevel, WatchdogThresholds,
    },
};
use arkhe_gate::{Capability, Decision as GateDecision, Gate as CapabilityGate, WatchdogStage};
use arkhe_kernel::{
    kill_switch_model::{
        decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome, SafetyCallerRole,
        REJECTED_AUTHORITY_VIOLATION,
    },
    safety_client::SignedSafetyReceipt,
    safety_lease::{SafetyEpochLeaseVerifier, SafetyLeaseError, SharedMemoryLeaseBus},
};
use arkhe_safety_protocol::{
    decode_json_line, read_bounded_file_to_string, SafetyReceiptInput, SignedHeartbeatUpdate,
    GENESIS_RECEIPT_HASH_HEX, MAX_CANONICAL_LINE_BYTES,
};
use arkhe_safety_transport::{
    bind_restricted_unix_listener, read_peer_credentials, PeerRole, PeerUidPolicy,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use opentelemetry::{metrics::Counter, KeyValue};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

/// Entrada serializável de capacidade convertida em [`arkhe_gate::Capability`],
/// alinhada ao formato de configuração do `arkhe-broker-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Contrato de entrada do arquivo JSON de capacidades (`Vec<CapabilitySpec>` ou `{"capabilities": [...]}`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CapabilitiesFile {
    List(Vec<CapabilitySpec>),
    Wrapped { capabilities: Vec<CapabilitySpec> },
}

/// Interpreta o JSON de capacidades em modo fail-closed (rejeitando chaves JSON duplicadas
/// e campos desconhecidos) e retorna a lista tipada de [`CapabilitySpec`].
pub fn parse_capabilities_json(raw: &str) -> Result<Vec<CapabilitySpec>, String> {
    let parsed: CapabilitiesFile = decode_json_line(raw)
        .map_err(|e| format!("falha ao interpretar JSON de capacidades: {e}"))?;
    Ok(match parsed {
        CapabilitiesFile::List(caps) => caps,
        CapabilitiesFile::Wrapped { capabilities } => capabilities,
    })
}

/// Limite máximo de bytes aceitos ao carregar o arquivo JSON de capacidades em disco.
pub const MAX_CAPABILITIES_FILE_BYTES: u64 = MAX_CANONICAL_LINE_BYTES as u64;

/// Carrega e interpreta o arquivo JSON de capacidades a partir de um caminho em disco.
pub fn load_capabilities_from_path(path: &Path) -> Result<Vec<CapabilitySpec>, String> {
    let raw = read_bounded_file_to_string(path, MAX_CAPABILITIES_FILE_BYTES).map_err(|e| {
        format!(
            "falha ao ler arquivo de capacidades {}: {e}",
            path.display()
        )
    })?;
    parse_capabilities_json(&raw).map_err(|e| {
        format!(
            "falha ao interpretar JSON de capacidades {}: {e}",
            path.display()
        )
    })
}

/// Resultado serializável da avaliação de capacidade via `arkhe-gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CapabilityCheckResult {
    Allow { action: String },
    Deny { reason: String },
}

/// Limite máximo de bytes aceitos em uma única linha NDJSON na fronteira Unix IPC.
pub const MAX_SAFETY_IPC_LINE_BYTES: usize = 64 * 1024;

/// Tempo máximo permitido para um peer Unix IPC concluir o envio de uma linha delimitada por `\n`.
pub const SAFETY_IPC_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Código de rejeição fail-closed emitido quando o mutex interno de [`SafetyPlaneEngine`] é envenenado.
pub const FAIL_CLOSED_INTERNAL_LOCK_POISONED: &str = "FAIL_CLOSED_INTERNAL_LOCK_POISONED";

const fn max_watchdog_stage(a: WatchdogStage, b: WatchdogStage) -> WatchdogStage {
    if a.as_u8() >= b.as_u8() {
        a
    } else {
        b
    }
}

/// Motivo canônico de recusa fail-closed do portão unificado de frescor de heartbeat e watchdog
/// compartilhado por `PreDispatch` e `ActuatorCommand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActuationHeartbeatRejection {
    ExternalHeartbeatExpired,
    OnchainHeartbeatExpired,
    WatchdogUnhealthy,
}

impl ActuationHeartbeatRejection {
    /// Retorna o código de motivo (`ReasonCode`) canônico para auditoria e resposta IPC.
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::ExternalHeartbeatExpired => "REJECTED_HEARTBEAT_TTL_EXPIRED",
            Self::OnchainHeartbeatExpired => "FAIL_CLOSED_ONCHAIN_HEARTBEAT_EXPIRED",
            Self::WatchdogUnhealthy => "REJECTED_WATCHDOG_FAULT",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum SafetyIpcCommand {
    Heartbeat {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        onchain_update: Option<SignedHeartbeatUpdate>,
    },
    PreDispatch {
        intent_digest: String,
        action: String,
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semantic_payload: Option<serde_json::Value>,
    },
    PostExecution {
        intent_digest: String,
        authorization_ref: String,
        outcome: String,
    },
    ActuatorCommand {
        payload: ActuatorCommand,
    },
    #[serde(alias = "trigger_estop")]
    TriggerEStop {
        reason: String,
    },
    DisableSafety {
        reason: String,
    },
    ModifyLimits {
        #[serde(default)]
        joint_id: Option<String>,
        max_torque_nm: f64,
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
    SyncExternalHeartbeat {
        juno_height: u64,
        juno_timestamp: u64,
        ttl_secs: u64,
        proof_hash: String,
    },
    Status,
    Health,
}

/// Representação wire estrita de [`SafetyIpcCommand`] com `deny_unknown_fields`.
///
/// Usa variantes struct vazias para `Status {}` e `Health {}` para contornar a
/// limitação do `serde` em variantes unitárias de enums com tag interna
/// (`#[serde(tag = "command")]`), preservando a API pública de [`SafetyIpcCommand`].
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum SafetyIpcCommandWire {
    Heartbeat {
        seq: u64,
        #[serde(default)]
        onchain_update: Option<SignedHeartbeatUpdate>,
    },
    PreDispatch {
        intent_digest: String,
        action: String,
        principal: String,
        #[serde(default)]
        policy_digest: Option<String>,
        #[serde(default)]
        semantic_payload: Option<serde_json::Value>,
    },
    PostExecution {
        intent_digest: String,
        authorization_ref: String,
        outcome: String,
    },
    ActuatorCommand {
        payload: ActuatorCommand,
    },
    #[serde(alias = "trigger_estop")]
    TriggerEStop {
        reason: String,
    },
    DisableSafety {
        reason: String,
    },
    ModifyLimits {
        #[serde(default)]
        joint_id: Option<String>,
        max_torque_nm: f64,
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
    SyncExternalHeartbeat {
        juno_height: u64,
        juno_timestamp: u64,
        ttl_secs: u64,
        proof_hash: String,
    },
    Status {},
    Health {},
}

impl From<SafetyIpcCommandWire> for SafetyIpcCommand {
    fn from(wire: SafetyIpcCommandWire) -> Self {
        match wire {
            SafetyIpcCommandWire::Heartbeat {
                seq,
                onchain_update,
            } => Self::Heartbeat {
                seq,
                onchain_update,
            },
            SafetyIpcCommandWire::PreDispatch {
                intent_digest,
                action,
                principal,
                policy_digest,
                semantic_payload,
            } => Self::PreDispatch {
                intent_digest,
                action,
                principal,
                policy_digest,
                semantic_payload,
            },
            SafetyIpcCommandWire::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            } => Self::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            },
            SafetyIpcCommandWire::ActuatorCommand { payload } => Self::ActuatorCommand { payload },
            SafetyIpcCommandWire::TriggerEStop { reason } => Self::TriggerEStop { reason },
            SafetyIpcCommandWire::DisableSafety { reason } => Self::DisableSafety { reason },
            SafetyIpcCommandWire::ModifyLimits {
                joint_id,
                max_torque_nm,
            } => Self::ModifyLimits {
                joint_id,
                max_torque_nm,
            },
            SafetyIpcCommandWire::OperatorReset { reason } => Self::OperatorReset { reason },
            SafetyIpcCommandWire::CheckCapability {
                principal,
                action,
                scope,
                now,
            } => Self::CheckCapability {
                principal,
                action,
                scope,
                now,
            },
            SafetyIpcCommandWire::SyncExternalHeartbeat {
                juno_height,
                juno_timestamp,
                ttl_secs,
                proof_hash,
            } => Self::SyncExternalHeartbeat {
                juno_height,
                juno_timestamp,
                ttl_secs,
                proof_hash,
            },
            SafetyIpcCommandWire::Status {} => Self::Status,
            SafetyIpcCommandWire::Health {} => Self::Health,
        }
    }
}

impl<'de> Deserialize<'de> for SafetyIpcCommand {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        SafetyIpcCommandWire::deserialize(deserializer).map(Into::into)
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyIpcResponse {
    pub ok: bool,
    #[serde(default)]
    pub allowed: bool,
    pub code: String,
    pub safety_state: EStopState,
    pub watchdog_level: WatchdogLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog_stage: Option<String>,
    #[serde(default)]
    pub hardware_estop_active: bool,
    #[serde(default)]
    pub sto_latched: bool,
    #[serde(default)]
    pub quick_stop_latched: bool,
    #[serde(default = "default_true")]
    pub audit_healthy: bool,
    pub clamps_active: bool,
    #[serde(default = "default_true")]
    pub onchain_heartbeat_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onchain_heartbeat_ttl_remaining_ms: Option<u64>,
    pub pinned_cpu: Option<usize>,
    pub peer_uid: Option<u32>,
    pub audit_events: usize,
    #[serde(default = "default_true")]
    pub external_heartbeat_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_heartbeat_ttl_remaining_secs: Option<u64>,
    pub command_evaluation: Option<CommandEvaluation>,
    pub active_stop_telemetry: Option<ActiveStopTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_decision: Option<CapabilityCheckResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<SignedSafetyReceipt>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyAuditEvent {
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub region_id: String,
    #[serde(default)]
    pub correlation_id: String,
    #[serde(default)]
    pub logical_clock: u64,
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
    watchdog_stage: WatchdogStage,
    audit_log: Vec<SafetyAuditEvent>,
    logical_clock: u64,
    last_active_stop: Option<ActiveStopTelemetry>,
    hardware_estop_observed: bool,
    audit_overflow_escalated: bool,
    receipt_seq: u64,
    last_receipt_hash: String,
    last_onchain_height: u64,
    onchain_ttl_deadline_ns: Option<u64>,
    onchain_heartbeat_fresh: bool,
    onchain_expiry_escalated: bool,
    external_heartbeat_enforced: bool,
    external_heartbeat_last_height: u64,
    external_heartbeat_deadline_ns: Option<u64>,
}

/// Instrumentos OpenTelemetry cacheados uma única vez na construção de [`SafetyPlaneEngine`]
/// para evitar reconstrução por tick de watchdog ou por comando IPC.
struct SafetyPlaneMetrics {
    watchdog_ticks_counter: Counter<u64>,
    commands_counter: Counter<u64>,
}

impl SafetyPlaneMetrics {
    fn new() -> Self {
        let meter = arkhe_telemetry::meter("arkhe-safety-daemon");
        Self {
            watchdog_ticks_counter: meter
                .u64_counter("safety.watchdog.ticks")
                .with_description("Total monotonic watchdog ticks evaluated by arkhe-safety-daemon")
                .build(),
            commands_counter: meter
                .u64_counter("safety.commands")
                .with_description("Total safety-plane IPC commands evaluated")
                .build(),
        }
    }
}

/// Lock-minimal, zero-blocking-disk-I/O unified safety plane engine.
pub struct SafetyPlaneEngine {
    instance_id: String,
    region_id: String,
    uid_policy: PeerUidPolicy,
    heartbeat_bridge_uids: Vec<u32>,
    heartbeat_bridge_verifying_key: Option<VerifyingKey>,
    onchain_heartbeat_enforced: bool,
    limits: HashMap<String, JointLimits>,
    verifying_key: Option<VerifyingKey>,
    receipt_signing_key: SigningKey,
    active_stop: ActiveStopController,
    capability_gate: CapabilityGate,
    clock: Arc<dyn MonotonicClock>,
    pinned_cpu: Option<usize>,
    hardware_driver: Arc<dyn HardwareEStopDriver>,
    audit_journal: AuditJournalHandle,
    lease_verifier: Option<Arc<SafetyEpochLeaseVerifier>>,
    lease_bus: Option<Arc<SharedMemoryLeaseBus>>,
    lease_revocation_signer: Option<(String, SigningKey)>,
    metrics: SafetyPlaneMetrics,
    inner: Mutex<SafetyPlaneInner>,
}

impl SafetyPlaneEngine {
    /// Constrói o motor do plano de segurança único exigindo política explícita de UIDs
    /// (`SO_PEERCRED`), chave privada Ed25519 obrigatória e journal de auditoria ativo (`CG-3`, `CG-6`).
    pub fn new(
        config: SafetyPlaneConfig,
        clock: Arc<dyn MonotonicClock>,
        receipt_signing_key: SigningKey,
        audit_journal: AuditJournalHandle,
    ) -> Result<Self, String> {
        let uid_policy = PeerUidPolicy::new(config.arkhe_uids, config.operator_uids)
            .map_err(|e| e.to_string())?;
        if audit_journal.has_failed() {
            return Err("audit journal already in failed state (fail-closed)".into());
        }
        let now_ns = clock.now_ns();
        Ok(Self {
            instance_id: std::env::var("ARKHE_INSTANCE_ID")
                .unwrap_or_else(|_| "arkhe-safety-daemon".into()),
            region_id: std::env::var("ARKHE_REGION_ID").unwrap_or_else(|_| "region-local".into()),
            uid_policy,
            heartbeat_bridge_uids: Vec::new(),
            heartbeat_bridge_verifying_key: None,
            onchain_heartbeat_enforced: false,
            limits: config.limits,
            verifying_key: config.verifying_key,
            receipt_signing_key,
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
            hardware_driver: Arc::new(EtherCatHardwareEStopAdapter::new()),
            audit_journal,
            lease_verifier: None,
            lease_bus: None,
            lease_revocation_signer: None,
            metrics: SafetyPlaneMetrics::new(),
            inner: Mutex::new(SafetyPlaneInner {
                safety_state: EStopState::Nominal,
                watchdog: HierarchicalWatchdog::new(now_ns, config.watchdog_thresholds),
                watchdog_level: WatchdogLevel::Healthy,
                watchdog_stage: WatchdogStage::Nominal,
                audit_log: Vec::new(),
                logical_clock: 0,
                last_active_stop: None,
                hardware_estop_observed: false,
                audit_overflow_escalated: false,
                receipt_seq: 0,
                last_receipt_hash: GENESIS_RECEIPT_HASH_HEX.to_string(),
                last_onchain_height: 0,
                onchain_ttl_deadline_ns: None,
                onchain_heartbeat_fresh: true,
                onchain_expiry_escalated: false,
                external_heartbeat_enforced: false,
                external_heartbeat_last_height: 0,
                external_heartbeat_deadline_ns: None,
            }),
        })
    }

    /// Attaches fleet identity metadata (`instance_id`, `region_id`) propagated in every
    /// correlated [`SafetyAuditEvent`] and [`crate::audit::SignedAuditRecord`].
    pub fn with_fleet_identity(
        mut self,
        instance_id: impl Into<String>,
        region_id: impl Into<String>,
    ) -> Self {
        self.instance_id = instance_id.into();
        self.region_id = region_id.into();
        self
    }

    /// Attaches a hardware E-stop driver (e.g., [`EtherCatHardwareEStopAdapter`]) (`CG-2`, `CG-4`, `CG-5`).
    pub fn with_hardware_driver(mut self, driver: Arc<dyn HardwareEStopDriver>) -> Self {
        self.hardware_driver = driver;
        self
    }

    /// Embute a supervisão fail-closed do beacon `LEASH` no watchdog monotônico do motor.
    pub fn with_leash_beacon(self, config: LeashBeaconConfig) -> Self {
        let now_ns = self.clock.now_ns();
        if let Ok(mut inner) = self.inner.lock() {
            inner.watchdog.attach_leash_beacon(now_ns, config);
        } else {
            self.escalate_poisoned_lock();
        }
        self
    }

    /// Processa um quadro assinado do beacon `LEASH` no watchdog embutido.
    ///
    /// Caso o quadro revogue o beacon (`revoke = true`), comanda imediatamente `SafeTorqueOff`
    /// no driver FSoE e invalida o `SafetyEpochLease` local (fail-closed).
    pub fn record_leash_beacon(
        &self,
        frame: &LeashBeaconFrame,
    ) -> Result<LeashBeaconState, LeashBeaconError> {
        let now_ns = self.clock.now_ns();
        let Ok(mut inner) = self.inner.lock() else {
            self.escalate_poisoned_lock();
            return Err(LeashBeaconError::MonotonicClockRegression);
        };
        let state = inner.watchdog.record_leash_beacon(now_ns, frame)?;
        if state == LeashBeaconState::Revoked {
            inner.watchdog_level = WatchdogLevel::CertifiedDeEnergized;
            inner.watchdog_stage = WatchdogStage::DeEnergized;
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(inner.safety_state, EStopEvent::WatchdogTimeout2s)
            {
                inner.safety_state = next;
            }
            let stop_res = self
                .hardware_driver
                .command_stop(HardwareStopCommand::SafeTorqueOff, "leash_beacon_revoked");
            self.invalidate_local_lease("leash_beacon_revoked");
            let safety_state = inner.safety_state;
            let (action, code) = match stop_res {
                Ok(()) => (
                    format!(
                        "leash_beacon:revoked:epoch={}:seq={}",
                        frame.epoch, frame.seq
                    ),
                    "LEASH_BEACON_REVOKED".to_string(),
                ),
                Err(stop_err) => (
                    format!(
                        "leash_beacon:revoked:epoch={}:seq={}:stop_err={stop_err}",
                        frame.epoch, frame.seq
                    ),
                    "FAIL_CLOSED_LEASH_REVOKED_STOP_ERROR".to_string(),
                ),
            };
            self.emit_audit(
                &mut inner,
                SafetyAuditEvent {
                    instance_id: String::new(),
                    region_id: String::new(),
                    correlation_id: String::new(),
                    logical_clock: 0,
                    monotonic_ns: now_ns,
                    peer_uid: 0,
                    peer_pid: None,
                    role: SafetyCallerRole::ExternalSafetyOperator,
                    action,
                    code,
                    safety_state,
                    clamps_active: true,
                },
            );
        }
        Ok(state)
    }

    /// Consulta o estado monotônico efetivo do beacon `LEASH` embutido no watchdog.
    pub fn leash_state(&self) -> LeashBeaconState {
        let now_ns = self.clock.now_ns();
        match self.inner.lock() {
            Ok(inner) => inner.watchdog.leash_state_at(now_ns),
            Err(_) => {
                self.escalate_poisoned_lock();
                LeashBeaconState::ClockFault
            }
        }
    }

    /// Re-arma o beacon `LEASH` embutido após verificação fail-closed de certificado `3/5`
    /// (`CustodianAction::RenewLeash`) com época estritamente monotônica.
    pub fn reset_leash_with_quorum(
        &self,
        quorum: &PhysicalCustodianQuorum,
        cert: &CustodianQuorumCertificate,
        initial_ttl_ns: u64,
    ) -> Result<QuorumVerificationReceipt, String> {
        let receipt = quorum
            .prepare_certificate(cert, CustodianAction::RenewLeash)
            .map_err(|e| format!("FAIL_CLOSED_QUORUM_REJECTED:{e}"))?;
        let now_ns = self.clock.now_ns();
        let Ok(mut inner) = self.inner.lock() else {
            self.escalate_poisoned_lock();
            return Err(FAIL_CLOSED_INTERNAL_LOCK_POISONED.to_string());
        };
        inner
            .watchdog
            .reset_leash_with_quorum(now_ns, receipt.epoch, initial_ttl_ns)
            .map_err(|e| format!("FAIL_CLOSED_LEASH_RESET_REJECTED:{e}"))?;
        quorum
            .commit_epoch(receipt.epoch)
            .map_err(|e| format!("FAIL_CLOSED_QUORUM_REJECTED:{e}"))?;
        let safety_state = inner.safety_state;
        self.emit_audit(
            &mut inner,
            SafetyAuditEvent {
                instance_id: String::new(),
                region_id: String::new(),
                correlation_id: String::new(),
                logical_clock: 0,
                monotonic_ns: now_ns,
                peer_uid: 0,
                peer_pid: None,
                role: SafetyCallerRole::ExternalSafetyOperator,
                action: format!(
                    "leash_beacon:quorum_rearmed:epoch={}:ttl_ns={initial_ttl_ns}",
                    receipt.epoch
                ),
                code: "LEASH_BEACON_REARMED".into(),
                safety_state,
                clamps_active: true,
            },
        );
        Ok(receipt)
    }

    /// Configures restricted `SO_PEERCRED` credentials and Ed25519 verifying key for
    /// `arkhe-heartbeat-bridge` on-chain TTL supervision (fail-closed on TTL expiry).
    pub fn with_heartbeat_bridge(
        self,
        bridge_uids: Vec<u32>,
        verifying_key: VerifyingKey,
        initial_ttl_ms: Option<u64>,
    ) -> Self {
        self.with_onchain_heartbeat_bridge(bridge_uids, verifying_key, initial_ttl_ms)
    }

    /// Attaches a fail-closed [`SafetyEpochLeaseVerifier`] (and its bound shared-memory bus, if any)
    /// so every actuation, receipt, capability check, and readiness query requires a valid nominal
    /// `SafetyEpochLease` from local shared memory without network I/O.
    pub fn with_lease_verifier(mut self, verifier: Arc<SafetyEpochLeaseVerifier>) -> Self {
        if self.lease_bus.is_none() {
            if let Some(bus) = verifier.bus() {
                self.lease_bus = Some(Arc::new(bus.clone()));
            }
        }
        self.lease_verifier = Some(verifier);
        self
    }

    /// Attaches a [`SharedMemoryLeaseBus`] for immediate host-local lease invalidation on local E-stop.
    pub fn with_lease_bus(mut self, bus: Arc<SharedMemoryLeaseBus>) -> Self {
        self.lease_bus = Some(bus);
        self
    }

    /// Configura a credencial Ed25519 (`key_id`, `signing_key`) usada para assinar registros
    /// de revogação local no [`SharedMemoryLeaseBus`], preservando o erro semântico
    /// `SafetyLeaseError::LocalEStopRevoked` para processos co-localizados.
    pub fn with_lease_revocation_signer(
        mut self,
        key_id: impl Into<String>,
        signing_key: SigningKey,
    ) -> Self {
        self.lease_revocation_signer = Some((key_id.into(), signing_key));
        self
    }

    /// Configura a validação fail-closed de heartbeats on-chain assinados pelo bridge (`SO_PEERCRED` + Ed25519).
    pub fn with_onchain_heartbeat_bridge(
        mut self,
        bridge_uids: Vec<u32>,
        verifying_key: VerifyingKey,
        initial_ttl_ms: Option<u64>,
    ) -> Self {
        self.heartbeat_bridge_uids = bridge_uids;
        self.heartbeat_bridge_verifying_key = Some(verifying_key);
        self.onchain_heartbeat_enforced = true;
        let now_ns = self.clock.now_ns();
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(ttl_ms) = initial_ttl_ms {
                inner.onchain_ttl_deadline_ns =
                    Some(now_ns.saturating_add(ttl_ms.saturating_mul(1_000_000)));
                inner.onchain_heartbeat_fresh = true;
                inner.onchain_expiry_escalated = false;
            } else {
                inner.onchain_ttl_deadline_ns = None;
                inner.onchain_heartbeat_fresh = false;
            }
        }
        self
    }

    /// Retorna `true` somente se `uid` estiver autorizado a submeter atualizações de heartbeat on-chain.
    pub fn is_authorized_heartbeat_bridge(&self, uid: u32) -> bool {
        self.uid_policy.is_authorized(uid)
            && (self.heartbeat_bridge_uids.is_empty() || self.heartbeat_bridge_uids.contains(&uid))
    }

    /// Evaluates the local shared-memory `SafetyEpochLease` in O(1) without network I/O.
    fn check_safety_lease(&self) -> Result<(), SafetyLeaseError> {
        if let Some(verifier) = &self.lease_verifier {
            verifier.verify_from_bus()?;
        }
        Ok(())
    }

    /// Revoga imediatamente o `SafetyEpochLease` local em memória compartilhada para que
    /// todos os runtimes co-localizados falhem fechado sem aguardar o próximo bloco on-chain.
    ///
    /// Quando configurado via [`Self::with_lease_revocation_signer`], lê o lease atual do
    /// barramento, marca `local_estop_revoked = true` e `global_estop = true`, registra
    /// `revocation_reason`, limpa `signatures`, re-assina com Ed25519 e grava atomicamente via
    /// [`SharedMemoryLeaseBus::write_lease`], preservando o erro semântico
    /// [`SafetyLeaseError::LocalEStopRevoked`]. Sem chave configurada (ou em caso de falha na
    /// leitura/gravação), cai no fallback fail-closed [`SharedMemoryLeaseBus::invalidate_local`],
    /// forçando os peers co-localizados a rejeitarem o registro com
    /// [`SafetyLeaseError::InvalidSignature`] (já que `verify_lease_at` valida assinaturas
    /// Ed25519 antes de inspecionar `local_estop_revoked`).
    fn invalidate_local_lease(&self, reason: &str) {
        let Some(bus) = &self.lease_bus else {
            return;
        };
        if let Some((key_id, signing_key)) = &self.lease_revocation_signer {
            if let Ok(mut revoked) = bus.read_lease() {
                revoked.local_estop_revoked = true;
                revoked.global_estop = true;
                revoked.revocation_reason = Some(reason.to_string());
                revoked.signatures.clear();
                revoked.sign_with(key_id, signing_key);
                if bus.write_lease(&revoked).is_ok() {
                    return;
                }
            }
        }
        let _ = bus.invalidate_local(reason);
    }
    /// Public verifying key corresponding to the engine's signed safety receipts.
    pub fn receipt_verifying_key(&self) -> VerifyingKey {
        self.receipt_signing_key.verifying_key()
    }

    /// Accessor for the bound hardware E-stop driver.
    pub fn hardware_driver(&self) -> &Arc<dyn HardwareEStopDriver> {
        &self.hardware_driver
    }

    /// Classify an OS-authenticated peer UID (`SO_PEERCRED`).
    /// Fail-closed: any UID absent from both `arkhe_uids` and `operator_uids` is rejected.
    pub fn classify_peer_uid(&self, uid: u32) -> Result<SafetyCallerRole, String> {
        match self.uid_policy.classify(uid) {
            Ok(PeerRole::ArkheGovernance) => Ok(SafetyCallerRole::ArkheGovernance),
            Ok(PeerRole::ExternalSafetyOperator) => Ok(SafetyCallerRole::ExternalSafetyOperator),
            Err(err) => Err(err.to_string()),
        }
    }

    /// Verifica se o UID autenticado via `SO_PEERCRED` está autorizado a consultar capacidades.
    /// Fail-closed: UIDs ausentes de `arkhe_uids` e `operator_uids` são rejeitados.
    pub fn is_authorized_capability_peer(&self, uid: u32) -> bool {
        self.uid_policy.is_authorized(uid)
    }

    /// Escala fail-closed em O(1) quando o mutex interno do motor de segurança é envenenado:
    /// comanda `HardwareStopCommand::SafeTorqueOff` e invalida imediatamente o `SafetyEpochLease` local.
    fn escalate_poisoned_lock(&self) {
        let _ = self
            .hardware_driver
            .command_stop(HardwareStopCommand::SafeTorqueOff, "mutex_poisoned");
        self.invalidate_local_lease("mutex_poisoned");
    }

    pub fn safety_state(&self) -> EStopState {
        match self.inner.lock() {
            Ok(inner) => inner.safety_state,
            Err(_) => {
                self.escalate_poisoned_lock();
                EStopState::DeEnergized
            }
        }
    }

    pub fn watchdog_level(&self) -> WatchdogLevel {
        match self.inner.lock() {
            Ok(inner) => inner.watchdog_level,
            Err(_) => {
                self.escalate_poisoned_lock();
                WatchdogLevel::CertifiedDeEnergized
            }
        }
    }

    pub fn watchdog_stage(&self) -> WatchdogStage {
        match self.inner.lock() {
            Ok(inner) => inner.watchdog_stage,
            Err(_) => {
                self.escalate_poisoned_lock();
                WatchdogStage::DeEnergized
            }
        }
    }

    pub fn audit_log(&self) -> Vec<SafetyAuditEvent> {
        match self.inner.lock() {
            Ok(inner) => inner.audit_log.clone(),
            Err(_) => {
                self.escalate_poisoned_lock();
                Vec::new()
            }
        }
    }

    pub fn last_active_stop_telemetry(&self) -> Option<ActiveStopTelemetry> {
        match self.inner.lock() {
            Ok(inner) => inner.last_active_stop.clone(),
            Err(_) => {
                self.escalate_poisoned_lock();
                None
            }
        }
    }

    /// Non-blocking audit emission. Stamps fleet correlation metadata (`instance_id`, `region_id`,
    /// `correlation_id`, `logical_clock`) in O(1) without disk/network I/O. Any queue overflow or
    /// writer I/O failure immediately triggers fail-closed escalation to `EStopState::ActiveStop`.
    fn emit_audit(&self, inner: &mut SafetyPlaneInner, mut event: SafetyAuditEvent) {
        inner.logical_clock = inner.logical_clock.saturating_add(1);
        if event.instance_id.is_empty() {
            event.instance_id = self.instance_id.clone();
        }
        if event.region_id.is_empty() {
            event.region_id = self.region_id.clone();
        }
        event.logical_clock = inner.logical_clock;
        if event.correlation_id.is_empty() {
            event.correlation_id = format!(
                "{}:{}:{}",
                event.instance_id, event.region_id, event.logical_clock
            );
        }
        inner.audit_log.push(event.clone());
        if self.audit_journal.try_emit(event).is_err() {
            self.escalate_audit_failure(inner);
        }
    }

    fn escalate_audit_failure(&self, inner: &mut SafetyPlaneInner) {
        inner.audit_overflow_escalated = true;
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, EStopEvent::TelemetryCorrupted)
        {
            inner.safety_state = next;
        }
        let _ = self
            .hardware_driver
            .command_stop(HardwareStopCommand::QuickStop, "audit_journal_failure");
        self.invalidate_local_lease("audit_journal_failure");
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_receipt(
        &self,
        inner: &mut SafetyPlaneInner,
        phase: &str,
        monotonic_ns: u64,
        subject: &str,
        payload_nonce: u64,
        applied_torque_nm: f64,
        released_to_wbc: bool,
        allowed: bool,
        hw_estop: bool,
    ) -> SignedSafetyReceipt {
        let next_seq = inner.receipt_seq.saturating_add(1);
        let receipt = sign_safety_receipt(
            &self.receipt_signing_key,
            SafetyReceiptInput {
                seq: next_seq,
                prev_hash_hex: inner.last_receipt_hash.clone(),
                phase: phase.to_string(),
                monotonic_ns,
                subject: subject.to_string(),
                payload_nonce,
                applied_torque_nm,
                released_to_wbc,
                allowed,
                safety_state: arkhe_kernel::to_protocol_estop_state(inner.safety_state),
                watchdog_stage: inner.watchdog_stage.as_str().to_string(),
                hardware_estop_active: hw_estop,
            },
        );
        inner.receipt_seq = next_seq;
        inner.last_receipt_hash = receipt.receipt_digest_hex.clone();
        receipt
    }

    fn onchain_ttl_remaining_ms(&self, inner: &SafetyPlaneInner, now_ns: u64) -> Option<u64> {
        if !self.onchain_heartbeat_enforced {
            return None;
        }
        inner
            .onchain_ttl_deadline_ns
            .map(|deadline| deadline.saturating_sub(now_ns) / 1_000_000)
    }

    fn external_heartbeat_snapshot(
        &self,
        inner: &SafetyPlaneInner,
        now_ns: u64,
    ) -> (bool, Option<u64>) {
        if !inner.external_heartbeat_enforced {
            return (true, None);
        }
        match inner.external_heartbeat_deadline_ns {
            Some(deadline_ns) if now_ns <= deadline_ns => {
                let remaining_secs = deadline_ns.saturating_sub(now_ns) / 1_000_000_000;
                (true, Some(remaining_secs))
            }
            _ => (false, Some(0)),
        }
    }

    fn is_onchain_heartbeat_fresh(&self, inner: &SafetyPlaneInner, now_ns: u64) -> bool {
        if !self.onchain_heartbeat_enforced {
            return true;
        }
        inner.onchain_heartbeat_fresh
            && inner
                .onchain_ttl_deadline_ns
                .is_some_and(|deadline_ns| now_ns < deadline_ns)
    }

    fn escalate_onchain_expiry(&self, inner: &mut SafetyPlaneInner, now_ns: u64) {
        inner.onchain_heartbeat_fresh = false;
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, EStopEvent::TriggerEStop)
        {
            inner.safety_state = next;
        }
        let _ = self.hardware_driver.command_stop(
            HardwareStopCommand::QuickStop,
            "onchain_heartbeat_ttl_expired",
        );
        self.invalidate_local_lease("onchain_heartbeat_ttl_expired");
        if !inner.onchain_expiry_escalated {
            inner.onchain_expiry_escalated = true;
            let state = inner.safety_state;
            self.emit_audit(
                inner,
                SafetyAuditEvent {
                    instance_id: String::new(),
                    region_id: String::new(),
                    correlation_id: String::new(),
                    logical_clock: 0,
                    monotonic_ns: now_ns,
                    peer_uid: 0,
                    peer_pid: None,
                    role: SafetyCallerRole::ArkheGovernance,
                    action: "onchain_heartbeat:ttl_expired".into(),
                    code: "FAIL_CLOSED_ONCHAIN_HEARTBEAT_EXPIRED".into(),
                    safety_state: state,
                    clamps_active: true,
                },
            );
        }
    }

    fn escalate_external_heartbeat_expiry(&self, inner: &mut SafetyPlaneInner) {
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, EStopEvent::TriggerEStop)
        {
            inner.safety_state = next;
        }
        let _ = self.hardware_driver.command_stop(
            HardwareStopCommand::QuickStop,
            "external_heartbeat_ttl_expired",
        );
        self.invalidate_local_lease("external_heartbeat_ttl_expired");
    }

    fn escalate_leash_fault(
        &self,
        inner: &mut SafetyPlaneInner,
        leash_state: LeashBeaconState,
        now_ns: u64,
    ) {
        let prev_stage = inner.watchdog_stage;
        let prev_state = inner.safety_state;
        let (event, reason, code) = match leash_state {
            LeashBeaconState::ClockFault => {
                inner.watchdog_level = WatchdogLevel::ClockFault;
                inner.watchdog_stage =
                    max_watchdog_stage(inner.watchdog_stage, WatchdogStage::ActiveStop);
                (
                    EStopEvent::TelemetryCorrupted,
                    "leash_beacon_clock_fault",
                    "FAIL_CLOSED_LEASH_CLOCK_FAULT",
                )
            }
            LeashBeaconState::Revoked => {
                inner.watchdog_level = WatchdogLevel::CertifiedDeEnergized;
                inner.watchdog_stage = WatchdogStage::DeEnergized;
                (
                    EStopEvent::WatchdogTimeout2s,
                    "leash_beacon_revoked",
                    "FAIL_CLOSED_LEASH_REVOKED",
                )
            }
            LeashBeaconState::Expired => {
                inner.watchdog_level = WatchdogLevel::CertifiedDeEnergized;
                inner.watchdog_stage = WatchdogStage::DeEnergized;
                (
                    EStopEvent::WatchdogTimeout2s,
                    "leash_beacon_ttl_expired",
                    "FAIL_CLOSED_LEASH_EXPIRED",
                )
            }
            LeashBeaconState::Unconfigured | LeashBeaconState::Armed => return,
        };
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, event)
        {
            inner.safety_state = next;
        }
        if let Err(stop_err) = self
            .hardware_driver
            .command_stop(HardwareStopCommand::SafeTorqueOff, reason)
        {
            let safety_state = inner.safety_state;
            self.emit_audit(
                inner,
                SafetyAuditEvent {
                    instance_id: String::new(),
                    region_id: String::new(),
                    correlation_id: String::new(),
                    logical_clock: 0,
                    monotonic_ns: now_ns,
                    peer_uid: 0,
                    peer_pid: None,
                    role: SafetyCallerRole::ExternalSafetyOperator,
                    action: format!("leash_beacon:{reason}:stop_err={stop_err}"),
                    code: "FAIL_CLOSED_LEASH_STOP_ERROR".into(),
                    safety_state,
                    clamps_active: true,
                },
            );
        }
        self.invalidate_local_lease(reason);
        if inner.watchdog_stage != prev_stage || inner.safety_state != prev_state {
            let state = inner.safety_state;
            self.emit_audit(
                inner,
                SafetyAuditEvent {
                    instance_id: String::new(),
                    region_id: String::new(),
                    correlation_id: String::new(),
                    logical_clock: 0,
                    monotonic_ns: now_ns,
                    peer_uid: 0,
                    peer_pid: None,
                    role: SafetyCallerRole::ExternalSafetyOperator,
                    action: format!("leash_beacon:{reason}"),
                    code: code.into(),
                    safety_state: state,
                    clamps_active: true,
                },
            );
        }
    }

    /// Portão unificado fail-closed de frescor de heartbeat (on-chain e externo) e de estado
    /// nominal do watchdog compartilhado por `PreDispatch` e `ActuatorCommand`.
    fn check_actuation_heartbeat_gate(
        &self,
        inner: &mut SafetyPlaneInner,
        now_ns: u64,
    ) -> Result<(), ActuationHeartbeatRejection> {
        let onchain_fresh = self.is_onchain_heartbeat_fresh(inner, now_ns);
        if !onchain_fresh {
            self.escalate_onchain_expiry(inner, now_ns);
            inner.watchdog_stage =
                max_watchdog_stage(inner.watchdog_stage, WatchdogStage::ActiveStop);
        }
        let (ext_hb_fresh, _) = self.external_heartbeat_snapshot(inner, now_ns);
        if !ext_hb_fresh {
            self.escalate_external_heartbeat_expiry(inner);
            inner.watchdog_stage =
                max_watchdog_stage(inner.watchdog_stage, WatchdogStage::ActiveStop);
        }
        if !ext_hb_fresh {
            return Err(ActuationHeartbeatRejection::ExternalHeartbeatExpired);
        }
        if !onchain_fresh {
            return Err(ActuationHeartbeatRejection::OnchainHeartbeatExpired);
        }
        let leash_state = inner.watchdog.evaluate_leash(now_ns);
        if matches!(
            leash_state,
            LeashBeaconState::Expired | LeashBeaconState::Revoked | LeashBeaconState::ClockFault
        ) {
            self.escalate_leash_fault(inner, leash_state, now_ns);
            return Err(ActuationHeartbeatRejection::WatchdogUnhealthy);
        }
        if inner.watchdog_level != WatchdogLevel::Healthy
            || inner.watchdog_stage != WatchdogStage::Nominal
        {
            return Err(ActuationHeartbeatRejection::WatchdogUnhealthy);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_response(
        &self,
        inner: &SafetyPlaneInner,
        ok: bool,
        code: String,
        peer_uid: Option<u32>,
        command_evaluation: Option<CommandEvaluation>,
        active_stop_telemetry: Option<ActiveStopTelemetry>,
        capability_decision: Option<CapabilityCheckResult>,
        receipt: Option<SignedSafetyReceipt>,
        error: Option<String>,
    ) -> SafetyIpcResponse {
        let now_ns = self.clock.now_ns();
        let audit_healthy = !inner.audit_overflow_escalated && !self.audit_journal.has_failed();
        let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
        let sto_latched = self.hardware_driver.is_sto_latched();
        let onchain_fresh = self.is_onchain_heartbeat_fresh(inner, now_ns);
        let (external_heartbeat_fresh, external_heartbeat_ttl_remaining_secs) =
            self.external_heartbeat_snapshot(inner, now_ns);
        let leash_ok = matches!(
            inner.watchdog.leash_state_at(now_ns),
            LeashBeaconState::Unconfigured | LeashBeaconState::Armed
        );
        let allowed = ok
            && inner.safety_state == EStopState::Nominal
            && inner.watchdog_level == WatchdogLevel::Healthy
            && inner.watchdog_stage == WatchdogStage::Nominal
            && !hw_estop
            && !sto_latched
            && audit_healthy
            && onchain_fresh
            && external_heartbeat_fresh
            && leash_ok;
        SafetyIpcResponse {
            ok,
            allowed,
            code,
            safety_state: inner.safety_state,
            watchdog_level: inner.watchdog_level,
            watchdog_stage: Some(inner.watchdog_stage.as_str().to_string()),
            hardware_estop_active: hw_estop,
            sto_latched,
            quick_stop_latched: self.hardware_driver.is_quick_stop_latched(),
            audit_healthy,
            clamps_active: true,
            onchain_heartbeat_fresh: onchain_fresh,
            onchain_heartbeat_ttl_remaining_ms: self.onchain_ttl_remaining_ms(inner, now_ns),
            pinned_cpu: self.pinned_cpu,
            peer_uid,
            audit_events: inner.audit_log.len(),
            external_heartbeat_fresh,
            external_heartbeat_ttl_remaining_secs,
            command_evaluation,
            active_stop_telemetry,
            capability_decision,
            receipt,
            error,
        }
    }

    /// Avalia a prontidão do plano de segurança e do watchdog monotônico sem I/O de disco ou rede.
    pub fn health_report(&self) -> arkhe_health::ipc::HealthIpcResponse {
        let mut components = std::collections::BTreeMap::new();
        let now_ns = self.clock.now_ns();
        let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
        let sto = self.hardware_driver.is_sto_latched();
        let audit_failed = self.audit_journal.has_failed();
        let lease_ok = self.check_safety_lease().is_ok();
        match self.inner.lock() {
            Ok(inner) => {
                let leash_ok = matches!(
                    inner.watchdog.leash_state_at(now_ns),
                    LeashBeaconState::Unconfigured | LeashBeaconState::Armed
                );
                let watchdog_ok = inner.watchdog_level == WatchdogLevel::Healthy
                    && inner.safety_state == EStopState::Nominal
                    && !hw_estop
                    && !sto
                    && !audit_failed
                    && lease_ok
                    && leash_ok;
                components.insert(
                    "safety_plane".to_string(),
                    arkhe_health::ComponentStatus::from_ready(
                        !hw_estop && !audit_failed && lease_ok && leash_ok,
                    ),
                );
                components.insert(
                    "watchdog".to_string(),
                    arkhe_health::ComponentStatus::from_ready(watchdog_ok),
                );
                if self.lease_verifier.is_some() {
                    components.insert(
                        "safety_lease".to_string(),
                        arkhe_health::ComponentStatus::from_ready(lease_ok),
                    );
                }
            }
            Err(_) => {
                self.escalate_poisoned_lock();
                components.insert(
                    "safety_plane".to_string(),
                    arkhe_health::ComponentStatus::Unavailable,
                );
                components.insert(
                    "watchdog".to_string(),
                    arkhe_health::ComponentStatus::Unavailable,
                );
                if self.lease_verifier.is_some() {
                    components.insert(
                        "safety_lease".to_string(),
                        arkhe_health::ComponentStatus::Unavailable,
                    );
                }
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

    /// Periodic 10 ms monotonic watchdog supervision tick (zero synchronous disk or SQLite I/O).
    pub fn tick_watchdog(&self) -> (EStopState, WatchdogLevel) {
        let now_ns = self.clock.now_ns();
        let Ok(mut inner) = self.inner.lock() else {
            self.escalate_poisoned_lock();
            return (EStopState::DeEnergized, WatchdogLevel::CertifiedDeEnergized);
        };
        let prev_stage = inner.watchdog_stage;

        // Fail-closed if background audit writer encountered an I/O failure.
        if self.audit_journal.has_failed() && !inner.audit_overflow_escalated {
            self.escalate_audit_failure(&mut inner);
        }

        // Poll physical hardware E-stop input line (irrevocable precedence, CG-5).
        if self.hardware_driver.is_hardware_estop_asserted() {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(inner.safety_state, EStopEvent::TriggerEStop)
            {
                inner.safety_state = next;
            }
            let _ = self.hardware_driver.command_stop(
                HardwareStopCommand::SafeTorqueOff,
                "hardware_estop_input_line",
            );
            self.invalidate_local_lease("hardware_estop_input_line");
            if !inner.hardware_estop_observed {
                inner.hardware_estop_observed = true;
                let state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid: 0,
                        peer_pid: None,
                        role: SafetyCallerRole::ExternalSafetyOperator,
                        action: "hardware_estop:asserted".into(),
                        code: "HARDWARE_ESTOP_ASSERTED".into(),
                        safety_state: state,
                        clamps_active: true,
                    },
                );
            }
        } else {
            inner.hardware_estop_observed = false;
        }

        // Fail-closed if on-chain heartbeat TTL expired (zero network/disk I/O in hot path).
        let onchain_fresh = self.is_onchain_heartbeat_fresh(&inner, now_ns);
        if !onchain_fresh {
            self.escalate_onchain_expiry(&mut inner, now_ns);
        }

        let eval = inner.watchdog.evaluate(now_ns);
        let (ext_hb_fresh, _) = self.external_heartbeat_snapshot(&inner, now_ns);
        if !ext_hb_fresh {
            self.escalate_external_heartbeat_expiry(&mut inner);
        }
        inner.watchdog_level = eval.level;
        if let Some(event) = eval.recommended_event {
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(inner.safety_state, event)
            {
                inner.safety_state = next;
            }
        }
        let local_stage = if eval.level == WatchdogLevel::ClockFault {
            WatchdogStage::ActiveStop
        } else if eval.level == WatchdogLevel::CertifiedDeEnergized {
            WatchdogStage::DeEnergized
        } else {
            WatchdogStage::from_elapsed_ms(eval.elapsed_ns / 1_000_000)
        };
        let onchain_stage = if !onchain_fresh || !ext_hb_fresh {
            WatchdogStage::ActiveStop
        } else {
            WatchdogStage::Nominal
        };
        let estop_stage = if self.hardware_driver.is_hardware_estop_asserted()
            || self.hardware_driver.is_sto_latched()
            || inner.safety_state == EStopState::DeEnergized
        {
            WatchdogStage::DeEnergized
        } else if inner.safety_state != EStopState::Nominal || inner.audit_overflow_escalated {
            WatchdogStage::ActiveStop
        } else {
            WatchdogStage::Nominal
        };
        let next_stage = max_watchdog_stage(
            prev_stage,
            max_watchdog_stage(local_stage, max_watchdog_stage(onchain_stage, estop_stage)),
        );
        inner.watchdog_stage = next_stage;
        if next_stage != prev_stage {
            match next_stage {
                WatchdogStage::ActiveStop | WatchdogStage::GuidedFalling => {
                    let _ = self
                        .hardware_driver
                        .command_stop(HardwareStopCommand::QuickStop, next_stage.as_str());
                    self.invalidate_local_lease("watchdog_escalation_active_stop");
                }
                WatchdogStage::DeEnergized => {
                    let _ = self
                        .hardware_driver
                        .command_stop(HardwareStopCommand::SafeTorqueOff, next_stage.as_str());
                    self.invalidate_local_lease("watchdog_escalation_de_energized");
                }
                WatchdogStage::Nominal => {}
            }
            let state = inner.safety_state;
            self.emit_audit(
                &mut inner,
                SafetyAuditEvent {
                    instance_id: String::new(),
                    region_id: String::new(),
                    correlation_id: String::new(),
                    logical_clock: 0,
                    monotonic_ns: now_ns,
                    peer_uid: 0,
                    peer_pid: None,
                    role: SafetyCallerRole::ExternalSafetyOperator,
                    action: format!(
                        "watchdog_stage_transition:{}->{}",
                        prev_stage.as_str(),
                        next_stage.as_str()
                    ),
                    code: next_stage.as_str().to_string(),
                    safety_state: state,
                    clamps_active: true,
                },
            );
        }
        let safety_state = inner.safety_state;
        let watchdog_level = inner.watchdog_level;
        drop(inner);
        let state_label = match safety_state {
            EStopState::Nominal => "nominal",
            EStopState::ActiveStop => "active_stop",
            EStopState::StablePosture => "stable_posture",
            EStopState::DeEnergized => "de_energized",
        };
        let level_label = match watchdog_level {
            WatchdogLevel::Healthy => "healthy",
            WatchdogLevel::TickWarning => "tick_warning",
            WatchdogLevel::ActiveStopEscalated => "active_stop_escalated",
            WatchdogLevel::CertifiedDeEnergized => "certified_de_energized",
            WatchdogLevel::ClockFault => "clock_fault",
        };
        self.metrics.watchdog_ticks_counter.add(
            1,
            &[
                KeyValue::new("state", state_label),
                KeyValue::new("level", level_label),
            ],
        );
        (safety_state, watchdog_level)
    }

    /// Fail-closed notification when IPC becomes unavailable.
    pub fn handle_ipc_unavailable(&self) -> EStopState {
        let now_ns = self.clock.now_ns();
        let Ok(mut inner) = self.inner.lock() else {
            self.escalate_poisoned_lock();
            return EStopState::DeEnergized;
        };
        if let EStopTransitionOutcome::Transitioned { next, .. } =
            decide_estop_transition(inner.safety_state, EStopEvent::IpcUnavailable)
        {
            inner.safety_state = next;
        }
        let _ = self
            .hardware_driver
            .command_stop(HardwareStopCommand::QuickStop, "ipc_unavailable");
        self.invalidate_local_lease("ipc_unavailable");
        let state = inner.safety_state;
        self.emit_audit(
            &mut inner,
            SafetyAuditEvent {
                instance_id: String::new(),
                region_id: String::new(),
                correlation_id: String::new(),
                logical_clock: 0,
                monotonic_ns: now_ns,
                peer_uid: 0,
                peer_pid: None,
                role: SafetyCallerRole::ArkheGovernance,
                action: "ipc_unavailable".into(),
                code: "FAIL_CLOSED_IPC_UNAVAILABLE".into(),
                safety_state: state,
                clamps_active: true,
            },
        );
        inner.safety_state
    }

    /// Process a single command from an OS-authenticated peer (`SO_PEERCRED`).
    pub fn handle_command(
        &self,
        peer_uid: u32,
        peer_pid: Option<i32>,
        command: SafetyIpcCommand,
    ) -> SafetyIpcResponse {
        let start = Instant::now();
        let rpc_method = match &command {
            SafetyIpcCommand::Heartbeat { .. } => "heartbeat",
            SafetyIpcCommand::PreDispatch { .. } => "pre_dispatch",
            SafetyIpcCommand::PostExecution { .. } => "post_execution",
            SafetyIpcCommand::ActuatorCommand { .. } => "actuator_command",
            SafetyIpcCommand::TriggerEStop { .. } => "trigger_e_stop",
            SafetyIpcCommand::DisableSafety { .. } => "disable_safety",
            SafetyIpcCommand::ModifyLimits { .. } => "modify_limits",
            SafetyIpcCommand::OperatorReset { .. } => "operator_reset",
            SafetyIpcCommand::CheckCapability { .. } => "check_capability",
            SafetyIpcCommand::SyncExternalHeartbeat { .. } => "sync_external_heartbeat",
            SafetyIpcCommand::Status => "status",
            SafetyIpcCommand::Health => "health",
        };
        let response = self.handle_command_inner(peer_uid, peer_pid, command);
        let elapsed = start.elapsed();
        let status = arkhe_telemetry::rpc_status(response.ok);
        arkhe_telemetry::record_rpc_duration(rpc_method, status, elapsed);
        arkhe_observability::record_rpc_request("arkhe-safety-daemon", rpc_method, status, elapsed);
        self.metrics.commands_counter.add(
            1,
            &[
                KeyValue::new("rpc.method", rpc_method),
                KeyValue::new("rpc.status", status),
            ],
        );
        response
    }

    fn handle_command_inner(
        &self,
        peer_uid: u32,
        peer_pid: Option<i32>,
        command: SafetyIpcCommand,
    ) -> SafetyIpcResponse {
        let now_ns = self.clock.now_ns();
        let Ok(mut inner) = self.inner.lock() else {
            self.escalate_poisoned_lock();
            return SafetyIpcResponse {
                ok: false,
                allowed: false,
                code: FAIL_CLOSED_INTERNAL_LOCK_POISONED.into(),
                safety_state: EStopState::DeEnergized,
                watchdog_level: WatchdogLevel::CertifiedDeEnergized,
                watchdog_stage: Some(WatchdogStage::DeEnergized.as_str().to_string()),
                hardware_estop_active: self.hardware_driver.is_hardware_estop_asserted(),
                sto_latched: self.hardware_driver.is_sto_latched(),
                quick_stop_latched: self.hardware_driver.is_quick_stop_latched(),
                audit_healthy: false,
                clamps_active: true,
                onchain_heartbeat_fresh: false,
                onchain_heartbeat_ttl_remaining_ms: None,
                pinned_cpu: self.pinned_cpu,
                peer_uid: Some(peer_uid),
                audit_events: 0,
                external_heartbeat_fresh: false,
                external_heartbeat_ttl_remaining_secs: None,
                command_evaluation: None,
                active_stop_telemetry: None,
                capability_decision: None,
                receipt: None,
                error: Some("internal_safety_mutex_poisoned".into()),
            };
        };

        if self.audit_journal.has_failed() && !inner.audit_overflow_escalated {
            self.escalate_audit_failure(&mut inner);
        }

        let role = match self.classify_peer_uid(peer_uid) {
            Ok(role) => role,
            Err(reason) => {
                let state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role: SafetyCallerRole::ArkheGovernance,
                        action: "unauthorized_peer_command".into(),
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: state,
                        clamps_active: true,
                    },
                );
                let telemetry = inner.last_active_stop.clone();
                return self.build_response(
                    &inner,
                    false,
                    REJECTED_AUTHORITY_VIOLATION.into(),
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    Some(reason),
                );
            }
        };

        match command {
            SafetyIpcCommand::Heartbeat {
                seq,
                onchain_update,
            } => {
                if let Some(update) = onchain_update {
                    if !self.is_authorized_heartbeat_bridge(peer_uid) {
                        let current_state = inner.safety_state;
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: "onchain_heartbeat:unauthorized_uid".into(),
                                code: REJECTED_AUTHORITY_VIOLATION.into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        return self.build_response(
                            &inner,
                            false,
                            REJECTED_AUTHORITY_VIOLATION.into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some("unauthorized_heartbeat_bridge_uid".into()),
                        );
                    }
                    let Some(bridge_vk) = self.heartbeat_bridge_verifying_key.as_ref() else {
                        let telemetry = inner.last_active_stop.clone();
                        return self.build_response(
                            &inner,
                            false,
                            "FAIL_CLOSED_BRIDGE_VERIFIER_UNCONFIGURED".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some("heartbeat_bridge_verifying_key_unconfigured".into()),
                        );
                    };
                    if let Err(err) = update.verify(bridge_vk) {
                        let current_state = inner.safety_state;
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("onchain_heartbeat:invalid_signature:{err}"),
                                code: "FAIL_CLOSED_INVALID_HEARTBEAT_SIGNATURE".into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        return self.build_response(
                            &inner,
                            false,
                            "FAIL_CLOSED_INVALID_HEARTBEAT_SIGNATURE".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some(err.to_string()),
                        );
                    }
                    if update.juno_height <= inner.last_onchain_height {
                        let telemetry = inner.last_active_stop.clone();
                        return self.build_response(
                            &inner,
                            false,
                            "FAIL_CLOSED_STALE_ONCHAIN_HEIGHT".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some(format!(
                                "stale juno_height {} <= {}",
                                update.juno_height, inner.last_onchain_height
                            )),
                        );
                    }
                    inner.last_onchain_height = update.juno_height;
                    inner.onchain_ttl_deadline_ns =
                        Some(now_ns.saturating_add(update.ttl_ms.saturating_mul(1_000_000)));
                    inner.onchain_heartbeat_fresh = true;
                    inner.onchain_expiry_escalated = false;
                }

                match inner.watchdog.record_heartbeat(now_ns, seq) {
                    Ok(()) => {
                        let onchain_fresh = self.is_onchain_heartbeat_fresh(&inner, now_ns);
                        if !onchain_fresh {
                            inner.onchain_heartbeat_fresh = false;
                        }
                        let (external_heartbeat_fresh, _) =
                            self.external_heartbeat_snapshot(&inner, now_ns);
                        let leash_ok = matches!(
                            inner.watchdog.leash_state_at(now_ns),
                            LeashBeaconState::Unconfigured | LeashBeaconState::Armed
                        );
                        if inner.safety_state == EStopState::Nominal
                            && onchain_fresh
                            && external_heartbeat_fresh
                            && leash_ok
                            && !self.hardware_driver.is_hardware_estop_asserted()
                            && !self.hardware_driver.is_sto_latched()
                        {
                            inner.watchdog_level = WatchdogLevel::Healthy;
                            inner.watchdog_stage = WatchdogStage::Nominal;
                        }
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            true,
                            "OK".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            None,
                        )
                    }
                    Err(err) => {
                        if let EStopTransitionOutcome::Transitioned { next, .. } =
                            decide_estop_transition(
                                inner.safety_state,
                                EStopEvent::TelemetryCorrupted,
                            )
                        {
                            inner.safety_state = next;
                        }
                        inner.watchdog_level = WatchdogLevel::ClockFault;
                        inner.watchdog_stage = WatchdogStage::ActiveStop;
                        let _ = self
                            .hardware_driver
                            .command_stop(HardwareStopCommand::QuickStop, "monotonic_clock_fault");
                        let state = inner.safety_state;
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("heartbeat_clock_fault:{err}"),
                                code: "FAIL_CLOSED_CLOCK_FAULT".into(),
                                safety_state: state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            false,
                            "FAIL_CLOSED_CLOCK_FAULT".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some(err.into()),
                        )
                    }
                }
            }
            SafetyIpcCommand::PreDispatch {
                intent_digest,
                action,
                principal,
                policy_digest: _,
                semantic_payload: _,
            } => {
                let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
                let sto_latched = self.hardware_driver.is_sto_latched();
                let audit_healthy =
                    !inner.audit_overflow_escalated && !self.audit_journal.has_failed();
                let heartbeat_gate_err = self
                    .check_actuation_heartbeat_gate(&mut inner, now_ns)
                    .err();
                let lease_err = self.check_safety_lease().err();
                let override_attempt = action.eq_ignore_ascii_case("disable_safety");

                let allowed = !override_attempt
                    && !hw_estop
                    && !sto_latched
                    && audit_healthy
                    && heartbeat_gate_err.is_none()
                    && lease_err.is_none()
                    && inner.safety_state == EStopState::Nominal;

                let code = if allowed {
                    "OK".to_string()
                } else if override_attempt {
                    REJECTED_AUTHORITY_VIOLATION.to_string()
                } else if matches!(
                    heartbeat_gate_err,
                    Some(
                        ActuationHeartbeatRejection::ExternalHeartbeatExpired
                            | ActuationHeartbeatRejection::OnchainHeartbeatExpired
                    )
                ) {
                    heartbeat_gate_err.unwrap().reason_code().to_string()
                } else if lease_err.is_some() {
                    "REJECTED_SAFETY_LEASE".to_string()
                } else if hw_estop || sto_latched || inner.safety_state != EStopState::Nominal {
                    "REJECTED_ESTOP_ACTIVE".to_string()
                } else if !audit_healthy {
                    "FAIL_CLOSED_AUDIT_UNHEALTHY".to_string()
                } else if let Some(reason) = heartbeat_gate_err {
                    reason.reason_code().to_string()
                } else {
                    "REJECTED_WATCHDOG_FAULT".to_string()
                };

                let state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!(
                            "pre_dispatch:{principal}:{action}:{intent_digest}:allowed={allowed}"
                        ),
                        code: code.clone(),
                        safety_state: state,
                        clamps_active: true,
                    },
                );
                let receipt = self.issue_receipt(
                    &mut inner,
                    "pre_dispatch",
                    now_ns,
                    &intent_digest,
                    0,
                    0.0,
                    false,
                    allowed,
                    hw_estop,
                );
                let telemetry = inner.last_active_stop.clone();
                let err_msg = if allowed {
                    None
                } else if let Some(err) = lease_err {
                    Some(format!("safety_epoch_lease_rejected:{err}"))
                } else {
                    Some(code.clone())
                };
                self.build_response(
                    &inner,
                    allowed,
                    code,
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    Some(receipt),
                    err_msg,
                )
            }
            SafetyIpcCommand::PostExecution {
                intent_digest,
                authorization_ref,
                outcome,
            } => {
                let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
                let audit_healthy =
                    !inner.audit_overflow_escalated && !self.audit_journal.has_failed();
                let ok = audit_healthy;
                let code = if ok {
                    "OK".to_string()
                } else {
                    "FAIL_CLOSED_AUDIT_UNHEALTHY".to_string()
                };
                let state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!(
                            "post_execution:{intent_digest}:{authorization_ref}:{outcome}"
                        ),
                        code: code.clone(),
                        safety_state: state,
                        clamps_active: true,
                    },
                );
                let receipt = self.issue_receipt(
                    &mut inner,
                    "post_execution",
                    now_ns,
                    &intent_digest,
                    0,
                    0.0,
                    false,
                    ok,
                    hw_estop,
                );
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    ok,
                    code.clone(),
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    Some(receipt),
                    if ok { None } else { Some(code) },
                )
            }
            SafetyIpcCommand::ActuatorCommand { payload } => {
                let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
                let sto_latched = self.hardware_driver.is_sto_latched();
                if hw_estop {
                    if let EStopTransitionOutcome::Transitioned { next, .. } =
                        decide_estop_transition(inner.safety_state, EStopEvent::TriggerEStop)
                    {
                        inner.safety_state = next;
                    }
                    let _ = self
                        .hardware_driver
                        .command_stop(HardwareStopCommand::SafeTorqueOff, "hardware_estop_veto");
                    self.invalidate_local_lease("hardware_estop_veto");
                }
                let heartbeat_gate_err = self
                    .check_actuation_heartbeat_gate(&mut inner, now_ns)
                    .err();
                let lease_err = self.check_safety_lease().err();

                // Pre-token deterministic clamping happens unconditionally inside evaluate_actuator_command.
                let mut eval = evaluate_actuator_command(
                    &payload,
                    &self.limits,
                    self.verifying_key.as_ref(),
                    inner.safety_state,
                );
                if hw_estop || sto_latched || heartbeat_gate_err.is_some() || lease_err.is_some() {
                    eval.released_to_wbc = false;
                    eval.applied_torque_nm = 0.0;
                }
                if eval.fail_closed_triggered {
                    if let EStopTransitionOutcome::Transitioned { next, .. } =
                        decide_estop_transition(inner.safety_state, EStopEvent::TelemetryCorrupted)
                    {
                        inner.safety_state = next;
                    }
                    let _ = self
                        .hardware_driver
                        .command_stop(HardwareStopCommand::QuickStop, "telemetry_corrupted");
                }
                let ok = eval.released_to_wbc;
                let code = if ok {
                    "OK".to_string()
                } else if hw_estop || sto_latched {
                    "REJECTED_HARDWARE_ESTOP".to_string()
                } else if let Some(reason) = heartbeat_gate_err {
                    reason.reason_code().to_string()
                } else if lease_err.is_some() {
                    "REJECTED_SAFETY_LEASE".to_string()
                } else if eval.fail_closed_triggered {
                    "FAIL_CLOSED_TELEMETRY_CORRUPTED".to_string()
                } else {
                    format!("REJECTED_{:?}", eval.token_verdict).to_uppercase()
                };

                let clamp_triggered = eval.clamped.torque_clamped
                    || eval.clamped.velocity_clamped
                    || eval.clamped.position_clamped
                    || eval.fail_closed_triggered;
                if clamp_triggered || !ok {
                    let state = inner.safety_state;
                    self.emit_audit(
                        &mut inner,
                        SafetyAuditEvent {
                            instance_id: String::new(),
                            region_id: String::new(),
                            correlation_id: String::new(),
                            logical_clock: 0,
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!(
                                "actuator_command:{}:clamped={clamp_triggered}:released={ok}",
                                payload.joint_id
                            ),
                            code: code.clone(),
                            safety_state: state,
                            clamps_active: true,
                        },
                    );
                }

                // Never emit a signed receipt when the global SafetyEpochLease or heartbeat/watchdog gate fails.
                let receipt = if lease_err.is_some() || heartbeat_gate_err.is_some() {
                    None
                } else {
                    Some(self.issue_receipt(
                        &mut inner,
                        "pre_dispatch",
                        now_ns,
                        &payload.joint_id,
                        payload.payload_nonce,
                        eval.applied_torque_nm,
                        eval.released_to_wbc,
                        ok,
                        hw_estop,
                    ))
                };

                let telemetry = inner.last_active_stop.clone();
                let err_msg = if ok {
                    None
                } else if let Some(reason) = heartbeat_gate_err {
                    Some(reason.reason_code().to_string())
                } else if let Some(err) = lease_err {
                    Some(format!("safety_epoch_lease_rejected:{err}"))
                } else {
                    Some("command_clamped_and_not_released".into())
                };
                self.build_response(
                    &inner,
                    ok,
                    code,
                    Some(peer_uid),
                    Some(eval),
                    telemetry,
                    None,
                    receipt,
                    err_msg,
                )
            }
            SafetyIpcCommand::TriggerEStop { reason } => {
                // Immediately invalidate host-local shared-memory lease before active-stop ramp
                // so co-located processes fail closed without waiting for the next block.
                self.invalidate_local_lease(&format!("local_estop:{reason}"));
                let quick_stop_hw_err = self
                    .hardware_driver
                    .command_stop(HardwareStopCommand::QuickStop, &reason)
                    .err();
                let active_stop_result = if let Some(hw_err) = quick_stop_hw_err {
                    Err(ActiveStopError::CommandAckFailed {
                        command: arkhe_safety_core::FsoeCommand::QuickStop,
                        reason: hw_err,
                    })
                } else {
                    match (
                        self.hardware_driver.fsoe_bridge(),
                        self.hardware_driver.safety_layer(),
                    ) {
                        (Some(bridge), Some(safety_layer)) => self.active_stop.monitor_active_stop(
                            inner.safety_state,
                            bridge.as_ref(),
                            safety_layer,
                            &*self.clock,
                        ),
                        _ => Err(ActiveStopError::SafetyLayerUnavailable),
                    }
                };

                let (ok, audit_code, response_telemetry, err_msg) = match active_stop_result {
                    Ok((final_state, telemetry)) => {
                        if final_state == EStopState::DeEnergized {
                            match self
                                .hardware_driver
                                .command_stop(HardwareStopCommand::SafeTorqueOff, &reason)
                            {
                                Ok(()) => {
                                    inner.safety_state = final_state;
                                    inner.watchdog_stage = WatchdogStage::DeEnergized;
                                    inner.last_active_stop = Some(telemetry.clone());
                                    (true, "OK".to_string(), Some(telemetry), None)
                                }
                                Err(hw_err) => {
                                    inner.safety_state = EStopState::StablePosture;
                                    let err = ActiveStopError::CommandAckFailed {
                                        command: arkhe_safety_core::FsoeCommand::SafeTorqueOff,
                                        reason: hw_err,
                                    };
                                    let code = err.audit_code().to_string();
                                    (false, code, Some(telemetry), Some(err.to_string()))
                                }
                            }
                        } else {
                            inner.safety_state = final_state;
                            inner.last_active_stop = Some(telemetry.clone());
                            (true, "OK".to_string(), Some(telemetry), None)
                        }
                    }
                    Err(err) => {
                        inner.safety_state = match decide_estop_transition(
                            inner.safety_state,
                            EStopEvent::TriggerEStop,
                        ) {
                            EStopTransitionOutcome::Transitioned { next, .. } => next,
                            _ if inner.safety_state == EStopState::Nominal => {
                                EStopState::ActiveStop
                            }
                            _ => inner.safety_state,
                        };
                        let code = err.audit_code().to_string();
                        (
                            false,
                            code,
                            inner.last_active_stop.clone(),
                            Some(err.to_string()),
                        )
                    }
                };
                let current_state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!("trigger_estop:{reason}"),
                        code: audit_code.clone(),
                        safety_state: current_state,
                        clamps_active: true,
                    },
                );
                let hw_estop = self.hardware_driver.is_hardware_estop_asserted();
                let receipt = self.issue_receipt(
                    &mut inner,
                    "trigger_e_stop",
                    now_ns,
                    &reason,
                    0,
                    0.0,
                    false,
                    false,
                    hw_estop,
                );
                self.build_response(
                    &inner,
                    ok,
                    audit_code,
                    Some(peer_uid),
                    None,
                    response_telemetry,
                    None,
                    Some(receipt),
                    err_msg,
                )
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
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!("disable_safety:{reason}"),
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: current_state,
                        clamps_active: true,
                    },
                );
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    false,
                    REJECTED_AUTHORITY_VIOLATION.into(),
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    Some(REJECTED_AUTHORITY_VIOLATION.into()),
                )
            }
            SafetyIpcCommand::ModifyLimits {
                joint_id,
                max_torque_nm,
            } => {
                // Physical safety limits are immutable at runtime (CG-3).
                let current_state = inner.safety_state;
                let target = joint_id.as_deref().unwrap_or("all");
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!("modify_limits:{target}:{max_torque_nm}"),
                        code: REJECTED_AUTHORITY_VIOLATION.into(),
                        safety_state: current_state,
                        clamps_active: true,
                    },
                );
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    false,
                    REJECTED_AUTHORITY_VIOLATION.into(),
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    Some(REJECTED_AUTHORITY_VIOLATION.into()),
                )
            }
            SafetyIpcCommand::OperatorReset { reason } => {
                if self.hardware_driver.is_hardware_estop_asserted() {
                    let current_state = inner.safety_state;
                    self.emit_audit(
                        &mut inner,
                        SafetyAuditEvent {
                            instance_id: String::new(),
                            region_id: String::new(),
                            correlation_id: String::new(),
                            logical_clock: 0,
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("operator_reset_blocked_hw_estop:{reason}"),
                            code: "REJECTED_HARDWARE_ESTOP_ACTIVE".into(),
                            safety_state: current_state,
                            clamps_active: true,
                        },
                    );
                    let telemetry = inner.last_active_stop.clone();
                    return self.build_response(
                        &inner,
                        false,
                        "REJECTED_HARDWARE_ESTOP_ACTIVE".into(),
                        Some(peer_uid),
                        None,
                        telemetry,
                        None,
                        None,
                        Some("hardware_estop_input_still_asserted".into()),
                    );
                }

                match decide_estop_transition(
                    inner.safety_state,
                    EStopEvent::OperatorReset { caller: role },
                ) {
                    EStopTransitionOutcome::Transitioned { next, .. } => {
                        if let Err(err) = self.hardware_driver.clear_latches() {
                            let telemetry = inner.last_active_stop.clone();
                            return self.build_response(
                                &inner,
                                false,
                                "REJECTED_HARDWARE_ESTOP_ACTIVE".into(),
                                Some(peer_uid),
                                None,
                                telemetry,
                                None,
                                None,
                                Some(err),
                            );
                        }
                        inner.safety_state = next;
                        let last_seq = inner.watchdog.last_seq();
                        let _ = inner.watchdog.record_heartbeat(now_ns, last_seq);
                        inner.watchdog_level = WatchdogLevel::Healthy;
                        inner.watchdog_stage = WatchdogStage::Nominal;
                        inner.audit_overflow_escalated = false;
                        let current_state = inner.safety_state;
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("operator_reset:{reason}"),
                                code: "OK".into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            true,
                            "OK".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            None,
                        )
                    }
                    EStopTransitionOutcome::RejectedAuthorityViolation { .. } => {
                        let current_state = inner.safety_state;
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("operator_reset:{reason}"),
                                code: REJECTED_AUTHORITY_VIOLATION.into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            false,
                            REJECTED_AUTHORITY_VIOLATION.into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some(REJECTED_AUTHORITY_VIOLATION.into()),
                        )
                    }
                    EStopTransitionOutcome::RejectedInvalidTransition { .. } => {
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            false,
                            "REJECTED_INVALID_TRANSITION".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            None,
                            None,
                            Some("invalid_state_for_operator_reset".into()),
                        )
                    }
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
                    self.emit_audit(
                        &mut inner,
                        SafetyAuditEvent {
                            instance_id: String::new(),
                            region_id: String::new(),
                            correlation_id: String::new(),
                            logical_clock: 0,
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("check_capability:{principal}:{action}:{scope}"),
                            code: REJECTED_AUTHORITY_VIOLATION.into(),
                            safety_state: current_state,
                            clamps_active: true,
                        },
                    );
                    let telemetry = inner.last_active_stop.clone();
                    return self.build_response(
                        &inner,
                        false,
                        REJECTED_AUTHORITY_VIOLATION.into(),
                        Some(peer_uid),
                        None,
                        telemetry,
                        Some(CapabilityCheckResult::Deny {
                            reason: reason.clone(),
                        }),
                        None,
                        Some(reason),
                    );
                }

                if let Err(lease_err) = self.check_safety_lease() {
                    let reason = format!("safety_epoch_lease_rejected:{lease_err}");
                    self.emit_audit(
                        &mut inner,
                        SafetyAuditEvent {
                            instance_id: String::new(),
                            region_id: String::new(),
                            correlation_id: String::new(),
                            logical_clock: 0,
                            monotonic_ns: now_ns,
                            peer_uid,
                            peer_pid,
                            role,
                            action: format!("check_capability:{principal}:{action}:{scope}"),
                            code: "REJECTED_SAFETY_LEASE".into(),
                            safety_state: current_state,
                            clamps_active: true,
                        },
                    );
                    let telemetry = inner.last_active_stop.clone();
                    return self.build_response(
                        &inner,
                        false,
                        "REJECTED_SAFETY_LEASE".into(),
                        Some(peer_uid),
                        None,
                        telemetry,
                        Some(CapabilityCheckResult::Deny {
                            reason: reason.clone(),
                        }),
                        None,
                        Some(reason),
                    );
                }

                match self
                    .capability_gate
                    .decide(&principal, &action, &scope, now)
                {
                    GateDecision::Allow { action: allowed } => {
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("check_capability:{principal}:{allowed}:{scope}"),
                                code: "OK".into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            true,
                            "OK".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            Some(CapabilityCheckResult::Allow { action: allowed }),
                            None,
                            None,
                        )
                    }
                    GateDecision::Deny { reason } => {
                        let reason_str = format!("{reason:?}");
                        self.emit_audit(
                            &mut inner,
                            SafetyAuditEvent {
                                instance_id: String::new(),
                                region_id: String::new(),
                                correlation_id: String::new(),
                                logical_clock: 0,
                                monotonic_ns: now_ns,
                                peer_uid,
                                peer_pid,
                                role,
                                action: format!("check_capability:{principal}:{action}:{scope}"),
                                code: "CAPABILITY_DENIED".into(),
                                safety_state: current_state,
                                clamps_active: true,
                            },
                        );
                        let telemetry = inner.last_active_stop.clone();
                        self.build_response(
                            &inner,
                            false,
                            "CAPABILITY_DENIED".into(),
                            Some(peer_uid),
                            None,
                            telemetry,
                            Some(CapabilityCheckResult::Deny {
                                reason: reason_str.clone(),
                            }),
                            None,
                            Some(format!("capability_denied:{reason_str}")),
                        )
                    }
                }
            }
            SafetyIpcCommand::SyncExternalHeartbeat {
                juno_height,
                juno_timestamp,
                ttl_secs,
                proof_hash,
            } => {
                if juno_height == 0 || juno_timestamp == 0 || ttl_secs == 0 || proof_hash.is_empty()
                {
                    inner.external_heartbeat_enforced = true;
                    inner.external_heartbeat_deadline_ns = Some(0);
                    if let EStopTransitionOutcome::Transitioned { next, .. } =
                        decide_estop_transition(inner.safety_state, EStopEvent::TriggerEStop)
                    {
                        inner.safety_state = next;
                    }
                    let _ = self
                        .hardware_driver
                        .command_stop(HardwareStopCommand::QuickStop, "invalid_external_heartbeat");
                    self.invalidate_local_lease("invalid_external_heartbeat");
                    let telemetry = inner.last_active_stop.clone();
                    return self.build_response(
                        &inner,
                        false,
                        "REJECTED_INVALID_EXTERNAL_HEARTBEAT".into(),
                        Some(peer_uid),
                        None,
                        telemetry,
                        None,
                        None,
                        Some("invalid_external_heartbeat_parameters".into()),
                    );
                }
                if juno_height < inner.external_heartbeat_last_height {
                    let telemetry = inner.last_active_stop.clone();
                    return self.build_response(
                        &inner,
                        false,
                        "REJECTED_STALE_HEARTBEAT_HEIGHT".into(),
                        Some(peer_uid),
                        None,
                        telemetry,
                        None,
                        None,
                        Some(format!(
                            "stale_juno_height:{juno_height}<{}",
                            inner.external_heartbeat_last_height
                        )),
                    );
                }
                inner.external_heartbeat_enforced = true;
                inner.external_heartbeat_last_height = juno_height;
                inner.external_heartbeat_deadline_ns =
                    Some(now_ns.saturating_add(ttl_secs.saturating_mul(1_000_000_000)));
                let state = inner.safety_state;
                self.emit_audit(
                    &mut inner,
                    SafetyAuditEvent {
                        instance_id: String::new(),
                        region_id: String::new(),
                        correlation_id: String::new(),
                        logical_clock: 0,
                        monotonic_ns: now_ns,
                        peer_uid,
                        peer_pid,
                        role,
                        action: format!(
                            "sync_external_heartbeat:height={juno_height}:ttl_secs={ttl_secs}"
                        ),
                        code: "OK".into(),
                        safety_state: state,
                        clamps_active: true,
                    },
                );
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    true,
                    "OK".into(),
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    None,
                )
            }
            SafetyIpcCommand::Status => {
                let onchain_fresh = self.is_onchain_heartbeat_fresh(&inner, now_ns);
                if !onchain_fresh {
                    self.escalate_onchain_expiry(&mut inner, now_ns);
                    inner.watchdog_stage =
                        max_watchdog_stage(inner.watchdog_stage, WatchdogStage::ActiveStop);
                }
                let (ext_hb_fresh, _) = self.external_heartbeat_snapshot(&inner, now_ns);
                if !ext_hb_fresh {
                    self.escalate_external_heartbeat_expiry(&mut inner);
                    inner.watchdog_stage =
                        max_watchdog_stage(inner.watchdog_stage, WatchdogStage::ActiveStop);
                }
                let leash_ok = matches!(
                    inner.watchdog.leash_state_at(now_ns),
                    LeashBeaconState::Unconfigured | LeashBeaconState::Armed
                );
                let lease_err = self.check_safety_lease().err();
                let nominal = inner.watchdog_level == WatchdogLevel::Healthy
                    && inner.safety_state == EStopState::Nominal
                    && onchain_fresh
                    && ext_hb_fresh
                    && leash_ok
                    && lease_err.is_none();
                let code = if !ext_hb_fresh {
                    "REJECTED_HEARTBEAT_TTL_EXPIRED".into()
                } else if !onchain_fresh {
                    "FAIL_CLOSED_ONCHAIN_HEARTBEAT_EXPIRED".into()
                } else if !leash_ok {
                    "REJECTED_LEASH_EXPIRED".into()
                } else if lease_err.is_some() {
                    "REJECTED_SAFETY_LEASE".into()
                } else {
                    "OK".into()
                };
                let error = lease_err.map(|e| format!("safety_epoch_lease_rejected:{e}"));
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    nominal,
                    code,
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    error,
                )
            }
            SafetyIpcCommand::Health => {
                let onchain_fresh = self.is_onchain_heartbeat_fresh(&inner, now_ns);
                let (ext_hb_fresh, _) = self.external_heartbeat_snapshot(&inner, now_ns);
                let leash_ok = matches!(
                    inner.watchdog.leash_state_at(now_ns),
                    LeashBeaconState::Unconfigured | LeashBeaconState::Armed
                );
                let lease_ok = self.check_safety_lease().is_ok();
                let healthy = inner.safety_state == EStopState::Nominal
                    && inner.watchdog_level == WatchdogLevel::Healthy
                    && onchain_fresh
                    && ext_hb_fresh
                    && leash_ok
                    && lease_ok;
                let telemetry = inner.last_active_stop.clone();
                self.build_response(
                    &inner,
                    healthy,
                    if healthy {
                        "OK".into()
                    } else {
                        "DEGRADED".into()
                    },
                    Some(peer_uid),
                    None,
                    telemetry,
                    None,
                    None,
                    if healthy {
                        None
                    } else {
                        Some("safety_plane_degraded".into())
                    },
                )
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
    let listener = bind_restricted_unix_listener(socket_path).map_err(|e| e.to_string())?;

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

fn fail_closed_ipc_response(
    engine: &SafetyPlaneEngine,
    uid: u32,
    code: &str,
    error: String,
) -> SafetyIpcResponse {
    let state = engine.handle_ipc_unavailable();
    SafetyIpcResponse {
        ok: false,
        allowed: false,
        code: code.into(),
        safety_state: state,
        watchdog_level: engine.watchdog_level(),
        watchdog_stage: Some(engine.watchdog_stage().as_str().to_string()),
        hardware_estop_active: engine.hardware_driver().is_hardware_estop_asserted(),
        sto_latched: engine.hardware_driver().is_sto_latched(),
        quick_stop_latched: engine.hardware_driver().is_quick_stop_latched(),
        audit_healthy: false,
        clamps_active: true,
        onchain_heartbeat_fresh: false,
        onchain_heartbeat_ttl_remaining_ms: None,
        pinned_cpu: None,
        peer_uid: Some(uid),
        audit_events: engine.audit_log().len(),
        external_heartbeat_fresh: false,
        external_heartbeat_ttl_remaining_secs: None,
        command_evaluation: None,
        active_stop_telemetry: engine.last_active_stop_telemetry(),
        capability_decision: None,
        receipt: None,
        error: Some(error),
    }
}

async fn write_ipc_response(
    writer_half: &mut tokio::net::unix::WriteHalf<'_>,
    response: &SafetyIpcResponse,
) -> Result<(), String> {
    let mut out = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    out.push(b'\n');
    writer_half.write_all(&out).await.map_err(|e| e.to_string())
}

async fn handle_peer(mut stream: UnixStream, engine: &SafetyPlaneEngine) -> Result<(), String> {
    let cred = read_peer_credentials(&stream).map_err(|e| e.to_string())?;
    let uid = cred.uid;
    let pid = cred.pid;

    let (reader_half, mut writer_half) = stream.split();
    let mut reader = BufReader::new(reader_half.take(MAX_SAFETY_IPC_LINE_BYTES as u64 + 1));
    let mut line = String::new();
    let read_bytes =
        match tokio::time::timeout(SAFETY_IPC_READ_TIMEOUT, reader.read_line(&mut line)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => {
                let response = fail_closed_ipc_response(
                    engine,
                    uid,
                    "FAIL_CLOSED_INVALID_COMMAND",
                    format!("ipc_read_error: {e}"),
                );
                let _ = write_ipc_response(&mut writer_half, &response).await;
                return Err(e.to_string());
            }
            Err(_) => {
                let response = fail_closed_ipc_response(
                    engine,
                    uid,
                    "FAIL_CLOSED_IPC_READ_TIMEOUT",
                    format!(
                        "ipc_read_timeout_exceeded: {}ms",
                        SAFETY_IPC_READ_TIMEOUT.as_millis()
                    ),
                );
                let _ = write_ipc_response(&mut writer_half, &response).await;
                return Ok(());
            }
        };

    if read_bytes > MAX_SAFETY_IPC_LINE_BYTES {
        let response = fail_closed_ipc_response(
            engine,
            uid,
            "FAIL_CLOSED_PAYLOAD_TOO_LARGE",
            format!("ipc_payload_too_large: max={MAX_SAFETY_IPC_LINE_BYTES}"),
        );
        let _ = write_ipc_response(&mut writer_half, &response).await;
        return Ok(());
    }

    let parsed = decode_json_line::<SafetyIpcCommand>(&line);
    if matches!(parsed, Ok(SafetyIpcCommand::Health)) {
        let report = engine.health_report();
        let safety_resp = engine.handle_command(uid, pid, SafetyIpcCommand::Health);
        let mut combined = serde_json::to_value(&safety_resp).map_err(|e| e.to_string())?;
        let health_val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
        if let (Some(dst), Some(src)) = (combined.as_object_mut(), health_val.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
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
        Err(e) => fail_closed_ipc_response(
            engine,
            uid,
            "FAIL_CLOSED_INVALID_COMMAND",
            format!("invalid_safety_command: {e}"),
        ),
    };

    write_ipc_response(&mut writer_half, &response).await
}

/// Lê uma linha NDJSON de resposta Unix IPC respeitando o limite máximo
/// [`MAX_SAFETY_IPC_LINE_BYTES`] e o timeout fail-closed [`SAFETY_IPC_READ_TIMEOUT`].
async fn read_bounded_ipc_response_line(stream: UnixStream) -> Result<String, String> {
    let mut reader = BufReader::new(stream.take(MAX_SAFETY_IPC_LINE_BYTES as u64 + 1));
    let mut line = String::new();
    let read_bytes =
        match tokio::time::timeout(SAFETY_IPC_READ_TIMEOUT, reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                return Err(
                    "FAIL_CLOSED_IPC_EOF: safety daemon closed connection without response"
                        .to_string(),
                );
            }
            Ok(Ok(bytes)) => bytes,
            Ok(Err(e)) => return Err(format!("FAIL_CLOSED_IPC_READ_ERROR: {e}")),
            Err(_) => {
                return Err(format!(
                    "FAIL_CLOSED_IPC_READ_TIMEOUT: ipc_read_timeout_exceeded: {}ms",
                    SAFETY_IPC_READ_TIMEOUT.as_millis()
                ));
            }
        };
    if read_bytes > MAX_SAFETY_IPC_LINE_BYTES {
        return Err(format!(
            "FAIL_CLOSED_PAYLOAD_TOO_LARGE: ipc_response_too_large: max={MAX_SAFETY_IPC_LINE_BYTES}"
        ));
    }
    Ok(line)
}

/// Client helper to send a command to `arkhe-safety-daemon` over its Unix domain socket.
///
/// A leitura da resposta é estritamente fail-closed via [`read_bounded_ipc_response_line`]
/// (teto de [`MAX_SAFETY_IPC_LINE_BYTES`] bytes e timeout de [`SAFETY_IPC_READ_TIMEOUT`]).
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

    let line = read_bounded_ipc_response_line(stream).await?;
    decode_json_line(&line).map_err(|e| format!("invalid safety response: {e}"))
}

/// Consulta estruturada de saúde (`{"command":"health"}`) sobre o socket Unix autenticado.
///
/// A leitura da resposta é estritamente fail-closed via [`read_bounded_ipc_response_line`]
/// (teto de [`MAX_SAFETY_IPC_LINE_BYTES`] bytes e timeout de [`SAFETY_IPC_READ_TIMEOUT`]).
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

    let line = read_bounded_ipc_response_line(stream).await?;
    decode_json_line(&line).map_err(|e| format!("invalid safety health response: {e}"))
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
        let receipt_key = SigningKey::from_bytes(&[0x31u8; 32]);
        let (journal, _writer) = crate::audit::AuditJournalHandle::spawn(
            dir.join("audit.ndjson"),
            receipt_key.clone(),
            crate::audit::DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
        .unwrap();
        let engine = Arc::new(
            SafetyPlaneEngine::new(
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
                receipt_key,
                journal,
            )
            .unwrap(),
        );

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
