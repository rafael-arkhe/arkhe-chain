//! Daemon RT desacoplado (`arkhe-ethercat-daemon`) com laço PDO de 1 kHz em thread
//! dedicada (`clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` e `SCHED_FIFO` fail-closed),
//! servidor IPC sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`),
//! verificação externa de `BarrierQualification`, e supervisão hierárquica de watchdog
//! (`10 ms ActiveStop -> 500 ms GuidedFalling -> 2000 ms DeEnergized`) delegada ao
//! [`SafetyMcuEtherCatBridge`].

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
use crate::ipc::{
    AuthorizationRequest, IpcRequest, IpcResponse, PreemptionSummary, MAX_IPC_FRAME_BYTES,
};
use crate::master::{EtherCatMaster, MasterError, RtTelemetryState, NOMINAL_CYCLE_PERIOD_US};
#[cfg(any(test, feature = "sim-test-only"))]
use crate::ring::InMemoryRedundantRing;
#[cfg(feature = "sim-test-only")]
use crate::ring::RingDomain;
use crate::ring::{
    EtherCrabDualRing, EtherCrabDualRingConfig, EtherCrabHardwareConfig, EtherCrabRedundantRing,
    EtherCrabTransportError, RedundantRingTransport, DEFAULT_PDU_TIMEOUT_US,
};
use crate::safety_mcu::{SafetyMcuBusError, SafetyMcuEtherCatBridge};
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::Channel;
use arkhe_safety_mcu::CanFdIntentFrame;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use thiserror::Error;

/// Erros de inicialização ou operação do `arkhe-ethercat-daemon`.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("chave verificadora Ed25519 inválida (esperados 32 bytes válidos não nulos)")]
    InvalidVerifyingKey,
    #[error(
        "modo de simulação indisponível em build de produção (habilite feature `sim-test-only`)"
    )]
    SimulationDisabled,
    #[error("falha no transporte EtherCrab: {0}")]
    Transport(#[from] EtherCrabTransportError),
    #[error("falha ao habilitar escalonamento RT SCHED_FIFO (sched_setscheduler): {0}")]
    RealtimeScheduling(std::io::Error),
    #[error("falha ao vincular socket Unix '{path}': {source}")]
    SocketBind {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao iniciar thread RT do daemon: {0}")]
    ThreadSpawn(std::io::Error),
    #[error("falha ao configurar escalonamento SCHED_FIFO na thread '{thread}': {source}")]
    RealtimeSchedulingFailed {
        thread: String,
        #[source]
        source: std::io::Error,
    },
}

/// Identificador canônico de transporte de hardware em anel duplo.
pub const HARDWARE_TRANSPORT_KIND: &str = "ethercrab-dual-ring";

/// Configuração operacional do `arkhe-ethercat-daemon`.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub expected_peer_uid: Option<u32>,
    pub verifying_key: [u8; 32],
    pub watchdog_timeout_ms: u64,
    pub watchdog_active_stop_ms: u64,
    pub watchdog_guided_falling_ms: u64,
    pub watchdog_de_energized_ms: u64,
    pub cycle_period_us: u64,
    pub pdu_timeout_us: u64,
    pub simulate: bool,
    pub upper_primary_interface: String,
    pub upper_secondary_interface: String,
    pub lower_primary_interface: String,
    pub lower_secondary_interface: String,
    pub realtime: bool,
}

impl DaemonConfig {
    /// Cria configuração padrão de produção (hardware real EtherCrab em grupos duplos 18 + 15 DOF, fail-closed).
    pub fn hardware(
        socket_path: PathBuf,
        upper_primary_interface: String,
        upper_secondary_interface: String,
        lower_primary_interface: String,
        lower_secondary_interface: String,
        verifying_key: [u8; 32],
    ) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
            verifying_key,
            watchdog_timeout_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: arkhe_safety_core::WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            simulate: false,
            upper_primary_interface,
            upper_secondary_interface,
            lower_primary_interface,
            lower_secondary_interface,
            realtime: true,
        }
    }

    /// Cria configuração explícita de simulação (`--simulate`, inicia desenergizada).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn simulation(socket_path: PathBuf, verifying_key: [u8; 32]) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
            verifying_key,
            watchdog_timeout_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: arkhe_safety_core::WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: arkhe_safety_core::WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: arkhe_safety_core::WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
            simulate: true,
            upper_primary_interface: String::new(),
            upper_secondary_interface: String::new(),
            lower_primary_interface: String::new(),
            lower_secondary_interface: String::new(),
            realtime: false,
        }
    }
}

/// Limite máximo de comandos IPC drenados por ciclo de 1 kHz na thread RT.
pub const MAX_IPC_COMMANDS_PER_TICK: usize = 4;

/// Resposta de tamanho fixo (`Copy`, zero alocação no heap) retornada pela thread RT
/// para materialização em [`IpcResponse`] na thread IPC não-RT.
#[derive(Debug, Clone, Copy)]
enum RtReply {
    Authorized(RtTelemetryState),
    Telemetry(RtTelemetryState),
    Preempted {
        uncertain: bool,
        requires_reconciliation: bool,
        all_drives_safe: bool,
    },
    Reconciled,
    #[cfg(feature = "sim-test-only")]
    Ok,
    Error {
        code: &'static str,
        message: &'static str,
    },
}

impl RtReply {
    fn into_ipc_response(self, preemption_cause: Option<&str>) -> IpcResponse {
        match self {
            Self::Authorized(state) => IpcResponse::Authorized {
                telemetry: Box::new(state.into_snapshot()),
            },
            Self::Telemetry(state) => IpcResponse::Telemetry {
                telemetry: Box::new(state.into_snapshot()),
            },
            Self::Preempted {
                uncertain,
                requires_reconciliation,
                all_drives_safe,
            } => IpcResponse::Preempted {
                summary: PreemptionSummary {
                    status: if uncertain {
                        "PreemptedUncertain".to_string()
                    } else {
                        "Other".to_string()
                    },
                    requires_reconciliation,
                    all_drives_safe,
                    target_id: "ipc-client-preempt".to_string(),
                    reason: preemption_cause
                        .unwrap_or("preempção solicitada via IPC")
                        .to_string(),
                },
            },
            Self::Reconciled => IpcResponse::Reconciled,
            #[cfg(feature = "sim-test-only")]
            Self::Ok => IpcResponse::Ok,
            Self::Error { code, message } => IpcResponse::Error {
                code: code.to_string(),
                message: message.to_string(),
            },
        }
    }
}

fn master_error_static_message(err: &MasterError) -> &'static str {
    match err {
        MasterError::Barrier(_) => "barreira bloqueou autorização ou energização dos drives",
        MasterError::Safety(_) => "violação de limite físico bloqueada antes da transmissão",
        MasterError::DoubleLinkLoss { .. } => "perda dupla de enlace no anel redundante EtherCAT",
        MasterError::Sdo(_) => "erro no canal SDO EtherCAT",
    }
}

fn safety_mcu_error_static_message(err: &SafetyMcuBusError) -> &'static str {
    match err {
        SafetyMcuBusError::McuRejected(_) => "MCU de segurança rejeitou comando de atuação",
        SafetyMcuBusError::InvalidStepRequest(_) => "requisição de atuação autorizada inválida",
        SafetyMcuBusError::Master(master_err) => master_error_static_message(master_err),
    }
}

/// Comandos internos enviados pela thread IPC para o laço RT de 1 kHz.
/// `StepAction` permanece inline (sem `Box`) para evitar alocação/desalocação no heap na thread RT.
#[allow(clippy::large_enum_variant)]
enum ControlCommand {
    Authorize {
        payload: Box<AuthorizationRequest>,
        reply: SyncSender<RtReply>,
    },
    StepAction {
        frame: CanFdIntentFrame,
        commands: [JointCommand; DOF_COUNT],
        reply: SyncSender<RtReply>,
    },
    Heartbeat {
        reply: SyncSender<RtReply>,
    },
    GetSnapshot {
        reply: SyncSender<RtReply>,
    },
    TriggerPreemption {
        cause: String,
        mode: SafeStopMode,
        reply: SyncSender<RtReply>,
    },
    AcknowledgeReconciliation {
        reply: SyncSender<RtReply>,
    },
    #[cfg(feature = "sim-test-only")]
    InjectCableBreak {
        domain: Option<RingDomain>,
        segment: usize,
        reply: SyncSender<RtReply>,
    },
    #[cfg(feature = "sim-test-only")]
    RepairCable {
        domain: Option<RingDomain>,
        segment: usize,
        reply: SyncSender<RtReply>,
    },
}

struct ClientLinkState {
    client_active: AtomicBool,
    client_disconnected: AtomicBool,
}

impl ClientLinkState {
    fn new() -> Self {
        Self {
            client_active: AtomicBool::new(false),
            client_disconnected: AtomicBool::new(false),
        }
    }

    fn mark_active(&self) {
        self.client_active.store(true, Ordering::Release);
        self.client_disconnected.store(false, Ordering::Release);
    }

    fn mark_disconnected(&self) {
        if self.client_active.swap(false, Ordering::AcqRel) {
            self.client_disconnected.store(true, Ordering::Release);
        }
    }
}

/// Trait interno de suporte a injeção de falha no anel simulado (`sim-test-only` apenas).
trait DaemonTransportOps: RedundantRingTransport + Send + 'static {
    #[cfg(feature = "sim-test-only")]
    fn try_inject_cable_break(
        &mut self,
        _domain: Option<RingDomain>,
        _segment: usize,
    ) -> Result<(), &'static str> {
        Err("injeção de falha de cabo indisponível em transporte de hardware real")
    }

    #[cfg(feature = "sim-test-only")]
    fn try_repair_cable(
        &mut self,
        _domain: Option<RingDomain>,
        _segment: usize,
    ) -> Result<(), &'static str> {
        Err("reparo simulado de cabo indisponível em transporte de hardware real")
    }
}

impl DaemonTransportOps for EtherCrabRedundantRing {}
impl DaemonTransportOps for EtherCrabDualRing {}

#[cfg(any(test, feature = "sim-test-only"))]
impl DaemonTransportOps for InMemoryRedundantRing {
    #[cfg(feature = "sim-test-only")]
    fn try_inject_cable_break(
        &mut self,
        domain: Option<RingDomain>,
        segment: usize,
    ) -> Result<(), &'static str> {
        match domain {
            Some(d) => self.inject_domain_cable_break(d, segment),
            None => self.inject_cable_break(segment),
        }
        Ok(())
    }

    #[cfg(feature = "sim-test-only")]
    fn try_repair_cable(
        &mut self,
        domain: Option<RingDomain>,
        segment: usize,
    ) -> Result<(), &'static str> {
        match domain {
            Some(d) => self.repair_domain_cable(d, segment),
            None => self.repair_cable(segment),
        }
        Ok(())
    }
}

/// Handle de controle de uma instância em execução do `arkhe-ethercat-daemon`.
pub struct EtherCatDaemonHandle {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    rt_thread_id: Arc<AtomicU64>,
    rt_upper_thread: Option<JoinHandle<()>>,
    rt_lower_thread: Option<JoinHandle<()>>,
    ipc_thread: Option<JoinHandle<()>>,
}

impl EtherCatDaemonHandle {
    /// Inicia o daemon com a configuração especificada (hardware real ou simulação explícita em `sim-test-only`).
    pub fn spawn(config: DaemonConfig) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }
        let governance_vk = VerifyingKey::from_bytes(&config.verifying_key)
            .map_err(|_| DaemonError::InvalidVerifyingKey)?;

        if config.simulate {
            #[cfg(any(test, feature = "sim-test-only"))]
            {
                let master = EtherCatMaster::new(InMemoryRedundantRing::new());
                Self::spawn_with_master(config, master, governance_vk)
            }
            #[cfg(not(any(test, feature = "sim-test-only")))]
            {
                let _ = governance_vk;
                Err(DaemonError::SimulationDisabled)
            }
        } else {
            let dual_cfg = EtherCrabDualRingConfig {
                upper: EtherCrabHardwareConfig {
                    primary_interface: config.upper_primary_interface.clone(),
                    secondary_interface: config.upper_secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: config.pdu_timeout_us,
                },
                lower: EtherCrabHardwareConfig {
                    primary_interface: config.lower_primary_interface.clone(),
                    secondary_interface: config.lower_secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: config.pdu_timeout_us,
                },
            };
            let ring = EtherCrabDualRing::connect(dual_cfg)?;
            let master = EtherCatMaster::with_transport_metadata(
                ring,
                EtherCatMaster::<EtherCrabDualRing>::HARDWARE_TRANSPORT_KIND,
                true,
            );
            Self::spawn_with_master(config, master, governance_vk)
        }
    }

    /// Inicia o daemon com um transporte injetado e metadados explícitos (seam para testes).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn spawn_with_hardware_seam(
        config: DaemonConfig,
        ring: InMemoryRedundantRing,
    ) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }
        let governance_vk = VerifyingKey::from_bytes(&config.verifying_key)
            .map_err(|_| DaemonError::InvalidVerifyingKey)?;
        let master = EtherCatMaster::with_transport_metadata(ring, HARDWARE_TRANSPORT_KIND, true);
        Self::spawn_with_master(config, master, governance_vk)
    }

    fn spawn_with_master<T: DaemonTransportOps>(
        config: DaemonConfig,
        master: EtherCatMaster<T>,
        governance_vk: VerifyingKey,
    ) -> Result<Self, DaemonError> {
        let socket_path = config.socket_path.clone();
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| DaemonError::SocketBind {
                    path: socket_path.clone(),
                    source,
                })?;
            }
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener =
            UnixListener::bind(&socket_path).map_err(|source| DaemonError::SocketBind {
                path: socket_path.clone(),
                source,
            })?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| DaemonError::SocketBind {
                path: socket_path.clone(),
                source,
            },
        )?;
        listener
            .set_nonblocking(true)
            .map_err(|source| DaemonError::SocketBind {
                path: socket_path.clone(),
                source,
            })?;

        let mcu_seed = *blake3::hash(b"AKG:ETHERCAT:DAEMON:SAFETY_MCU_KEY:v1").as_bytes();
        let mcu_signing_key = SigningKey::from_bytes(&mcu_seed);
        let bridge = SafetyMcuEtherCatBridge::new(master, mcu_signing_key, governance_vk);

        let shutdown = Arc::new(AtomicBool::new(false));
        let rt_thread_id = Arc::new(AtomicU64::new(0));
        let client_link = Arc::new(ClientLinkState::new());
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<ControlCommand>(64);

        let rt_upper_shutdown = Arc::clone(&shutdown);
        let rt_lower_shutdown = Arc::clone(&shutdown);
        let rt_tid_slot = Arc::clone(&rt_thread_id);
        let rt_client_link = Arc::clone(&client_link);
        let verifying_key = config.verifying_key;
        let cycle_period_ns = config.cycle_period_us.max(50).saturating_mul(1_000);
        let realtime = config.realtime;

        let (upper_ready_tx, upper_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let rt_upper_thread = thread::Builder::new()
            .name("arkhe-ethercat-rt-upper".into())
            .spawn(move || {
                rt_tid_slot.store(current_os_thread_id(), Ordering::Release);
                if realtime {
                    if let Err(err) = enable_realtime_scheduling("arkhe-ethercat-rt-upper") {
                        let _ = upper_ready_tx.send(Err(err));
                        return;
                    }
                }
                let _ = upper_ready_tx.send(Ok(()));
                run_rt_loop(
                    bridge,
                    cmd_rx,
                    rt_client_link,
                    rt_upper_shutdown,
                    verifying_key,
                    cycle_period_ns,
                );
            })
            .map_err(DaemonError::ThreadSpawn)?;

        let (lower_ready_tx, lower_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let rt_lower_thread = match thread::Builder::new()
            .name("arkhe-ethercat-rt-lower".into())
            .spawn(move || {
                if realtime {
                    if let Err(err) = enable_realtime_scheduling("arkhe-ethercat-rt-lower") {
                        let _ = lower_ready_tx.send(Err(err));
                        return;
                    }
                }
                let _ = lower_ready_tx.send(Ok(()));
                run_rt_lower_companion_loop(
                    rt_lower_shutdown,
                    Duration::from_nanos(cycle_period_ns),
                );
            }) {
            Ok(handle) => handle,
            Err(err) => {
                shutdown.store(true, Ordering::SeqCst);
                let _ = rt_upper_thread.join();
                let _ = std::fs::remove_file(&socket_path);
                return Err(DaemonError::ThreadSpawn(err));
            }
        };

        for (label, rx) in [
            ("arkhe-ethercat-rt-upper", upper_ready_rx),
            ("arkhe-ethercat-rt-lower", lower_ready_rx),
        ] {
            match rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    shutdown.store(true, Ordering::SeqCst);
                    let _ = rt_upper_thread.join();
                    let _ = rt_lower_thread.join();
                    let _ = std::fs::remove_file(&socket_path);
                    return Err(err);
                }
                Err(_) => {
                    shutdown.store(true, Ordering::SeqCst);
                    let _ = rt_upper_thread.join();
                    let _ = rt_lower_thread.join();
                    let _ = std::fs::remove_file(&socket_path);
                    return Err(DaemonError::ThreadSpawn(std::io::Error::other(format!(
                        "thread RT '{label}' encerrou antes do handshake de inicialização"
                    ))));
                }
            }
        }

        let ipc_shutdown = Arc::clone(&shutdown);
        let ipc_client_link = Arc::clone(&client_link);
        let expected_peer_uid = config.expected_peer_uid;
        let ipc_thread = thread::Builder::new()
            .name("arkhe-ethercat-ipc".into())
            .spawn(move || {
                run_ipc_accept_loop(
                    listener,
                    cmd_tx,
                    ipc_client_link,
                    ipc_shutdown,
                    expected_peer_uid,
                );
            })
            .map_err(DaemonError::ThreadSpawn)?;

        Ok(Self {
            socket_path,
            shutdown,
            rt_thread_id,
            rt_upper_thread: Some(rt_upper_thread),
            rt_lower_thread: Some(rt_lower_thread),
            ipc_thread: Some(ipc_thread),
        })
    }

    /// Caminho do socket Unix servido por esta instância.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Identificador nativo da thread RT (`pthread_self` no Unix) para auditoria de alocações.
    pub fn rt_thread_id(&self) -> u64 {
        self.rt_thread_id.load(Ordering::Acquire)
    }

    /// Encerra o daemon de forma ordenada, garantindo parada segura dos drives e remoção do socket.
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.ipc_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.rt_upper_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.rt_lower_thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for EtherCatDaemonHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(target_os = "linux")]
fn enable_realtime_scheduling(_thread_name: &str) -> Result<(), DaemonError> {
    // Exige SCHED_FIFO prioridade 80 de forma fail-closed quando `realtime = true`.
    let param = libc::sched_param { sched_priority: 80 };
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc != 0 {
        return Err(DaemonError::RealtimeScheduling(
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn enable_realtime_scheduling(_thread_name: &str) -> Result<(), DaemonError> {
    Err(DaemonError::RealtimeScheduling(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SCHED_FIFO disponível apenas no Linux",
    )))
}

#[cfg(target_os = "linux")]
fn monotonic_now() -> libc::timespec {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts
}

#[cfg(target_os = "linux")]
fn add_ns(mut ts: libc::timespec, delta_ns: u64) -> libc::timespec {
    let add_sec = (delta_ns / 1_000_000_000) as libc::time_t;
    let add_nsec = (delta_ns % 1_000_000_000) as libc::c_long;
    ts.tv_sec += add_sec;
    ts.tv_nsec += add_nsec;
    if ts.tv_nsec >= 1_000_000_000 {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1_000_000_000;
    }
    ts
}

#[cfg(target_os = "linux")]
fn timespec_gt(a: libc::timespec, b: libc::timespec) -> bool {
    a.tv_sec > b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec)
}

#[cfg(target_os = "linux")]
fn sleep_until_monotonic_abstime(target: libc::timespec) {
    loop {
        let rc = unsafe {
            libc::clock_nanosleep(
                libc::CLOCK_MONOTONIC,
                libc::TIMER_ABSTIME,
                &target,
                std::ptr::null_mut(),
            )
        };
        if rc == 0 || rc != libc::EINTR {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred.uid)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_stream: &UnixStream) -> Option<u32> {
    None
}

#[cfg(unix)]
fn current_os_thread_id() -> u64 {
    unsafe { libc::pthread_self() as u64 }
}

#[cfg(not(unix))]
fn current_os_thread_id() -> u64 {
    0
}

#[cfg(target_os = "linux")]
struct MonotonicClockPacer {
    next_deadline: libc::timespec,
    period_ns: i64,
}

#[cfg(target_os = "linux")]
impl MonotonicClockPacer {
    fn new(period: Duration) -> Self {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now);
        }
        let period_ns = period.as_nanos().min(i64::MAX as u128) as i64;
        let mut pacer = Self {
            next_deadline: now,
            period_ns,
        };
        pacer.advance();
        pacer
    }

    fn advance(&mut self) {
        let total_ns = self.next_deadline.tv_nsec + self.period_ns;
        self.next_deadline.tv_sec += total_ns / 1_000_000_000;
        self.next_deadline.tv_nsec = total_ns % 1_000_000_000;
    }

    fn wait_next_tick(&mut self) {
        loop {
            let rc = unsafe {
                libc::clock_nanosleep(
                    libc::CLOCK_MONOTONIC,
                    libc::TIMER_ABSTIME,
                    &self.next_deadline,
                    std::ptr::null_mut(),
                )
            };
            if rc != libc::EINTR {
                break;
            }
        }
        self.advance();
    }
}

#[cfg(not(target_os = "linux"))]
struct MonotonicClockPacer {
    next_deadline: Instant,
    period: Duration,
}

#[cfg(not(target_os = "linux"))]
impl MonotonicClockPacer {
    fn new(period: Duration) -> Self {
        Self {
            next_deadline: Instant::now() + period,
            period,
        }
    }

    fn wait_next_tick(&mut self) {
        let now = Instant::now();
        if self.next_deadline > now {
            thread::sleep(self.next_deadline - now);
            self.next_deadline += self.period;
        } else {
            self.next_deadline = now + self.period;
        }
    }
}

fn run_rt_lower_companion_loop(shutdown: Arc<AtomicBool>, cycle_period: Duration) {
    let mut pacer = MonotonicClockPacer::new(cycle_period);
    while !shutdown.load(Ordering::Acquire) {
        pacer.wait_next_tick();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_rt_loop<T: DaemonTransportOps>(
    mut bridge: SafetyMcuEtherCatBridge<T>,
    cmd_rx: Receiver<ControlCommand>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
    verifying_key: [u8; 32],
    cycle_period_ns: u64,
) {
    #[cfg(target_os = "linux")]
    let mut next_deadline = add_ns(monotonic_now(), cycle_period_ns);
    #[cfg(not(target_os = "linux"))]
    let cycle_period = Duration::from_nanos(cycle_period_ns);
    #[cfg(not(target_os = "linux"))]
    let mut next_deadline = std::time::Instant::now() + cycle_period;

    let mut deferred_command: Option<ControlCommand> = None;

    while !shutdown.load(Ordering::Acquire) {
        let mut cycle_executed_this_tick = false;
        let mut commands_processed = 0usize;
        let mut step_actions_this_tick = 0usize;

        // 1. Drena no máximo MAX_IPC_COMMANDS_PER_TICK comandos (e no máximo 1 StepAction)
        //    por ciclo de 1 kHz sem alocações no heap, deixando o excedente na fila para o próximo ciclo.
        while commands_processed < MAX_IPC_COMMANDS_PER_TICK {
            let cmd = if let Some(pending) = deferred_command.take() {
                pending
            } else {
                match cmd_rx.try_recv() {
                    Ok(cmd) => cmd,
                    Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
                }
            };

            if matches!(cmd, ControlCommand::StepAction { .. }) && step_actions_this_tick >= 1 {
                deferred_command = Some(cmd);
                break;
            }

            commands_processed += 1;
            match cmd {
                ControlCommand::Authorize { payload, reply } => {
                    client_link.mark_active();
                    let resp = match bridge.master_mut().authorize_with_barrier(
                        &payload.effect_id,
                        Channel::LocalIpc,
                        Some(&payload.binding),
                        Some(&payload.qualification),
                        &verifying_key,
                        payload.observed_engine,
                        payload.observed_binary,
                        payload.now,
                    ) {
                        Ok(_) => match bridge.master_mut().request_energize() {
                            Ok(()) => {
                                bridge.reset_after_operator_reconciliation();
                                let _ = bridge.record_client_heartbeat();
                                RtReply::Authorized(bridge.master().rt_telemetry_state())
                            }
                            Err(err) => RtReply::Error {
                                code: "energize_denied",
                                message: master_error_static_message(&err),
                            },
                        },
                        Err(err) => RtReply::Error {
                            code: "authorization_denied",
                            message: master_error_static_message(&err),
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                ControlCommand::StepAction {
                    frame,
                    commands,
                    reply,
                } => {
                    step_actions_this_tick += 1;
                    client_link.mark_active();
                    let resp = match bridge.execute_decoded_step(&frame, &commands) {
                        Ok(_) => {
                            cycle_executed_this_tick = true;
                            RtReply::Telemetry(bridge.master().rt_telemetry_state())
                        }
                        Err(err) => RtReply::Error {
                            code: "unauthorized_step_action",
                            message: safety_mcu_error_static_message(&err),
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                ControlCommand::Heartbeat { reply } => {
                    client_link.mark_active();
                    let _ = bridge.record_client_heartbeat();
                    let _ =
                        reply.try_send(RtReply::Telemetry(bridge.master().rt_telemetry_state()));
                }
                ControlCommand::GetSnapshot { reply } => {
                    let _ =
                        reply.try_send(RtReply::Telemetry(bridge.master().rt_telemetry_state()));
                }
                ControlCommand::TriggerPreemption { cause, mode, reply } => {
                    let outcome = bridge.master_mut().trigger_barrier_preemption(
                        "ipc-client-preempt",
                        mode,
                        &cause,
                    );
                    let resp = RtReply::Preempted {
                        uncertain: matches!(outcome, Preemption::PreemptedUncertain { .. }),
                        requires_reconciliation: outcome.requires_reconciliation(),
                        all_drives_safe: bridge.master().all_drives_safe(),
                    };
                    let _ = reply.try_send(resp);
                }
                ControlCommand::AcknowledgeReconciliation { reply } => {
                    bridge.master_mut().acknowledge_reconciliation();
                    bridge.reset_after_operator_reconciliation();
                    let _ = reply.try_send(RtReply::Reconciled);
                }
                #[cfg(feature = "sim-test-only")]
                ControlCommand::InjectCableBreak {
                    domain,
                    segment,
                    reply,
                } => {
                    let resp = match bridge
                        .master_mut()
                        .transport_mut()
                        .try_inject_cable_break(domain, segment)
                    {
                        Ok(()) => RtReply::Ok,
                        Err(msg) => RtReply::Error {
                            code: "fault_injection_unsupported",
                            message: msg,
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                #[cfg(feature = "sim-test-only")]
                ControlCommand::RepairCable {
                    domain,
                    segment,
                    reply,
                } => {
                    let resp = match bridge
                        .master_mut()
                        .transport_mut()
                        .try_repair_cable(domain, segment)
                    {
                        Ok(()) => RtReply::Ok,
                        Err(msg) => RtReply::Error {
                            code: "fault_injection_unsupported",
                            message: msg,
                        },
                    };
                    let _ = reply.try_send(resp);
                }
            }
        }

        // 2. Ciclo PDO + supervisão hierárquica de watchdog (10 ms ActiveStop / 500 ms GuidedFalling / 2000 ms DeEnergized)
        //    delegada ao SafetyMcuEtherCatBridge sem saltos diretos para SafeTorqueOff.
        if !cycle_executed_this_tick {
            if bridge.master().barrier().is_energize_permitted() {
                let _ = client_link
                    .client_disconnected
                    .swap(false, Ordering::AcqRel);
                let _ = bridge.step_autonomous_1khz_cycle();
            } else {
                let _ = bridge.master_mut().run_pdo_cycle();
            }
        }

        // 3. Espera determinística absoluta via clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME).
        #[cfg(target_os = "linux")]
        {
            let now = monotonic_now();
            if timespec_gt(next_deadline, now) {
                sleep_until_monotonic_abstime(next_deadline);
                next_deadline = add_ns(next_deadline, cycle_period_ns);
            } else {
                next_deadline = add_ns(now, cycle_period_ns);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let now = std::time::Instant::now();
            if next_deadline > now {
                thread::sleep(next_deadline - now);
                next_deadline += cycle_period;
            } else {
                next_deadline = now + cycle_period;
            }
        }
    }

    // Parada segura obrigatória ao encerrar o daemon.
    if bridge.master().barrier().is_energize_permitted() {
        bridge.master_mut().trigger_barrier_preemption(
            "daemon-shutdown",
            SafeStopMode::SafeTorqueOff,
            "encerramento do daemon EtherCAT",
        );
    }
}

fn run_ipc_accept_loop(
    listener: UnixListener,
    cmd_tx: SyncSender<ControlCommand>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
    expected_peer_uid: Option<u32>,
) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Some(expected_uid) = expected_peer_uid {
                    if peer_uid(&stream) != Some(expected_uid) {
                        continue;
                    }
                }
                let tx = cmd_tx.clone();
                let link = Arc::clone(&client_link);
                let sd = Arc::clone(&shutdown);
                let _ = thread::Builder::new()
                    .name("arkhe-ethercat-client".into())
                    .spawn(move || handle_ipc_client(stream, tx, link, sd));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_ipc_client(
    stream: UnixStream,
    cmd_tx: SyncSender<ControlCommand>,
    client_link: Arc<ClientLinkState>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut client_authorized_or_stepped = false;

    while !shutdown.load(Ordering::Acquire) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                // Cliente fechou a conexão ou caiu (EOF).
                break;
            }
            Ok(n) if n > MAX_IPC_FRAME_BYTES => {
                let err = IpcResponse::Error {
                    code: "frame_too_large".into(),
                    message: format!("quadro IPC excede {MAX_IPC_FRAME_BYTES} bytes"),
                };
                if write_response(&mut writer, &err).is_err() {
                    break;
                }
                continue;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let response = match serde_json::from_str::<IpcRequest>(trimmed) {
                    Ok(req) => {
                        if matches!(
                            req,
                            IpcRequest::Authorize { .. }
                                | IpcRequest::StepAction { .. }
                                | IpcRequest::Heartbeat
                        ) {
                            client_authorized_or_stepped = true;
                        }
                        dispatch_request(&cmd_tx, req)
                    }
                    Err(err) => IpcResponse::Error {
                        code: "invalid_request".into(),
                        message: format!("requisição IPC inválida: {err}"),
                    },
                };
                if write_response(&mut writer, &response).is_err() {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    if client_authorized_or_stepped {
        client_link.mark_disconnected();
    }
}

fn dispatch_request(cmd_tx: &SyncSender<ControlCommand>, req: IpcRequest) -> IpcResponse {
    let (reply_tx, reply_rx) = mpsc::sync_channel::<RtReply>(1);
    let mut preemption_cause: Option<String> = None;
    let cmd = match req {
        IpcRequest::Authorize { payload } => ControlCommand::Authorize {
            payload,
            reply: reply_tx,
        },
        IpcRequest::StepAction { request } => {
            // Decodifica assinatura hex e valida 33 comandos na thread IPC não-RT (fail-closed)
            // para que hex::decode e alocações nunca ocorram na thread RT.
            let (frame, commands) = match request.into_mcu_frame_and_commands() {
                Ok(decoded) => decoded,
                Err(err) => {
                    return IpcResponse::Error {
                        code: "unauthorized_step_action".into(),
                        message: err,
                    };
                }
            };
            ControlCommand::StepAction {
                frame,
                commands,
                reply: reply_tx,
            }
        }
        IpcRequest::Heartbeat => ControlCommand::Heartbeat { reply: reply_tx },
        IpcRequest::GetSnapshot => ControlCommand::GetSnapshot { reply: reply_tx },
        IpcRequest::TriggerPreemption { cause, mode } => {
            preemption_cause = Some(cause.clone());
            ControlCommand::TriggerPreemption {
                cause,
                mode: mode.unwrap_or(SafeStopMode::QuickStop),
                reply: reply_tx,
            }
        }
        IpcRequest::AcknowledgeReconciliation => {
            ControlCommand::AcknowledgeReconciliation { reply: reply_tx }
        }
        #[cfg(feature = "sim-test-only")]
        IpcRequest::InjectCableBreak { domain, segment } => ControlCommand::InjectCableBreak {
            domain,
            segment,
            reply: reply_tx,
        },
        #[cfg(feature = "sim-test-only")]
        IpcRequest::RepairCable { domain, segment } => ControlCommand::RepairCable {
            domain,
            segment,
            reply: reply_tx,
        },
    };

    if cmd_tx.send(cmd).is_err() {
        return IpcResponse::Error {
            code: "daemon_unavailable".into(),
            message: "laço RT do daemon encerrado".into(),
        };
    }

    match reply_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(resp) => resp.into_ipc_response(preemption_cause.as_deref()),
        Err(_) => IpcResponse::Error {
            code: "rt_timeout".into(),
            message: "tempo esgotado aguardando resposta do laço RT".into(),
        },
    }
}

fn write_response(writer: &mut UnixStream, response: &IpcResponse) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    writer.write_all(&bytes)?;
    writer.flush()
}
