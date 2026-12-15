//! Daemon RT desacoplado (`arkhe-ethercat-daemon`) com laço PDO de 1 kHz em thread
//! dedicada, servidor IPC sobre socket Unix restrito (`IpcMediation::RestrictedUnixSocket`),
//! verificação externa de `BarrierQualification` e watchdog de heartbeat/desconexão
//! que comanda `SafeStopMode::SafeTorqueOff` em caso de travamento ou queda do cliente.

use crate::actuators::{JointCommand, DOF_COUNT};
use crate::barrier::SafeStopMode;
use crate::ipc::{
    AuthorizationRequest, IpcRequest, IpcResponse, PreemptionSummary, SignedStepActionRequest,
    MAX_IPC_FRAME_BYTES,
};
use crate::master::{EtherCatMaster, NOMINAL_CYCLE_PERIOD_US};
#[cfg(any(test, feature = "dev-sim"))]
use crate::ring::InMemoryRedundantRing;
#[cfg(feature = "dev-sim")]
use crate::ring::RingDomain;
use crate::ring::{
    EtherCrabDualRing, EtherCrabDualRingConfig, EtherCrabHardwareConfig, EtherCrabRedundantRing,
    EtherCrabTransportError, RedundantRingTransport, DEFAULT_PDU_TIMEOUT_US,
};
use crate::safety_mcu::SafetyMcuEtherCatBridge;
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::Channel;
use arkhe_safety_core::{
    ClampedJointCommand, JointActuationCommand, WATCHDOG_ACTIVE_STOP_MS, WATCHDOG_DE_ENERGIZED_MS,
    WATCHDOG_GUIDED_FALLING_MS,
};
use arkhe_safety_mcu::{CanFdCommandKind, CanFdIntentFrame};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Erros de inicialização ou operação do `arkhe-ethercat-daemon`.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("chave verificadora Ed25519 inválida (esperados 32 bytes não nulos)")]
    InvalidVerifyingKey,
    #[error("falha no transporte EtherCrab: {0}")]
    Transport(#[from] EtherCrabTransportError),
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
    #[error(
        "modo de simulação desabilitado em build de produção (recompile com feature `dev-sim`)"
    )]
    SimulationDisabled,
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
    pub simulate: bool,
    pub primary_interface: String,
    pub secondary_interface: String,
    pub lower_primary_interface: String,
    pub lower_secondary_interface: String,
    pub realtime: bool,
}

impl DaemonConfig {
    /// Cria configuração padrão de produção (hardware real EtherCrab em anel duplo com 4 NICs, fail-closed).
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
            watchdog_timeout_ms: WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            simulate: false,
            primary_interface: upper_primary_interface,
            secondary_interface: upper_secondary_interface,
            lower_primary_interface,
            lower_secondary_interface,
            realtime: true,
        }
    }

    /// Cria configuração explícita de simulação (`--simulate`, inicia desenergizada).
    #[cfg(any(test, feature = "dev-sim"))]
    pub fn simulation(socket_path: PathBuf, verifying_key: [u8; 32]) -> Self {
        Self {
            socket_path,
            expected_peer_uid: None,
            verifying_key,
            watchdog_timeout_ms: WATCHDOG_DE_ENERGIZED_MS,
            watchdog_active_stop_ms: WATCHDOG_ACTIVE_STOP_MS,
            watchdog_guided_falling_ms: WATCHDOG_GUIDED_FALLING_MS,
            watchdog_de_energized_ms: WATCHDOG_DE_ENERGIZED_MS,
            cycle_period_us: NOMINAL_CYCLE_PERIOD_US,
            simulate: true,
            primary_interface: String::new(),
            secondary_interface: String::new(),
            lower_primary_interface: String::new(),
            lower_secondary_interface: String::new(),
            realtime: false,
        }
    }
}

enum ControlCommand {
    Authorize {
        payload: Box<AuthorizationRequest>,
        reply: SyncSender<IpcResponse>,
    },
    StepAction {
        payload: Box<SignedStepActionRequest>,
        reply: SyncSender<IpcResponse>,
    },
    Heartbeat {
        reply: SyncSender<IpcResponse>,
    },
    GetSnapshot {
        reply: SyncSender<IpcResponse>,
    },
    TriggerPreemption {
        cause: String,
        mode: SafeStopMode,
        reply: SyncSender<IpcResponse>,
    },
    AcknowledgeReconciliation {
        reply: SyncSender<IpcResponse>,
    },
    #[cfg(feature = "dev-sim")]
    InjectCableBreak {
        domain: Option<RingDomain>,
        segment: usize,
        reply: SyncSender<IpcResponse>,
    },
    #[cfg(feature = "dev-sim")]
    RepairCable {
        domain: Option<RingDomain>,
        segment: usize,
        reply: SyncSender<IpcResponse>,
    },
}

struct WatchdogState {
    epoch: Instant,
    last_heartbeat_ns: AtomicU64,
    client_active: AtomicBool,
    client_disconnected: AtomicBool,
}

impl WatchdogState {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_heartbeat_ns: AtomicU64::new(0),
            client_active: AtomicBool::new(false),
            client_disconnected: AtomicBool::new(false),
        }
    }

    fn now_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }

    fn record_heartbeat(&self) {
        self.last_heartbeat_ns
            .store(self.now_ns(), Ordering::Release);
        self.client_active.store(true, Ordering::Release);
        self.client_disconnected.store(false, Ordering::Release);
    }

    fn mark_disconnected(&self) {
        if self.client_active.swap(false, Ordering::AcqRel) {
            self.client_disconnected.store(true, Ordering::Release);
        }
    }
}

/// Trait interno de suporte a injeção de falha no anel simulado (`dev-sim` apenas).
trait DaemonTransportOps: RedundantRingTransport + Send + 'static {
    #[cfg(feature = "dev-sim")]
    fn try_inject_cable_break(
        &mut self,
        _domain: Option<RingDomain>,
        _segment: usize,
    ) -> Result<(), &'static str> {
        Err("injeção de falha de cabo indisponível em transporte de hardware real")
    }

    #[cfg(feature = "dev-sim")]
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

#[cfg(any(test, feature = "dev-sim"))]
impl DaemonTransportOps for InMemoryRedundantRing {
    #[cfg(feature = "dev-sim")]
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

    #[cfg(feature = "dev-sim")]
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
    rt_upper_thread: Option<JoinHandle<()>>,
    rt_lower_thread: Option<JoinHandle<()>>,
    ipc_thread: Option<JoinHandle<()>>,
}

impl EtherCatDaemonHandle {
    /// Inicia o daemon com a configuração especificada (hardware real ou simulação explícita).
    pub fn spawn(config: DaemonConfig) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }

        if config.simulate {
            #[cfg(any(test, feature = "dev-sim"))]
            {
                let master = EtherCatMaster::new(InMemoryRedundantRing::new());
                Self::spawn_with_master(config, master)
            }
            #[cfg(not(any(test, feature = "dev-sim")))]
            {
                Err(DaemonError::SimulationDisabled)
            }
        } else {
            let dual_cfg = EtherCrabDualRingConfig {
                upper: EtherCrabHardwareConfig {
                    primary_interface: config.primary_interface.clone(),
                    secondary_interface: config.secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
                },
                lower: EtherCrabHardwareConfig {
                    primary_interface: config.lower_primary_interface.clone(),
                    secondary_interface: config.lower_secondary_interface.clone(),
                    cycle_period_us: config.cycle_period_us,
                    max_jitter_us: 100,
                    pdu_timeout_us: DEFAULT_PDU_TIMEOUT_US,
                },
            };
            let ring = EtherCrabDualRing::connect(dual_cfg)?;
            let master =
                EtherCatMaster::with_transport_metadata(ring, HARDWARE_TRANSPORT_KIND, true);
            Self::spawn_with_master(config, master)
        }
    }

    /// Inicia o daemon com um transporte injetado e metadados explícitos (seam para testes).
    #[cfg(any(test, feature = "dev-sim"))]
    pub fn spawn_with_hardware_seam(
        config: DaemonConfig,
        ring: InMemoryRedundantRing,
    ) -> Result<Self, DaemonError> {
        if config.verifying_key == [0u8; 32] {
            return Err(DaemonError::InvalidVerifyingKey);
        }
        let master = EtherCatMaster::with_transport_metadata(ring, HARDWARE_TRANSPORT_KIND, true);
        Self::spawn_with_master(config, master)
    }

    fn spawn_with_master<T: DaemonTransportOps>(
        config: DaemonConfig,
        master: EtherCatMaster<T>,
    ) -> Result<Self, DaemonError> {
        let governance_verifying_key = VerifyingKey::from_bytes(&config.verifying_key)
            .map_err(|_| DaemonError::InvalidVerifyingKey)?;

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

        let shutdown = Arc::new(AtomicBool::new(false));
        let watchdog = Arc::new(WatchdogState::new());
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<ControlCommand>(64);

        let rt_upper_shutdown = Arc::clone(&shutdown);
        let rt_lower_shutdown = Arc::clone(&shutdown);
        let rt_watchdog = Arc::clone(&watchdog);
        let verifying_key = config.verifying_key;
        let cycle_period = Duration::from_micros(config.cycle_period_us.max(100));
        let wd_active_stop_ms = config.watchdog_active_stop_ms.max(1);
        let wd_guided_falling_ms = config.watchdog_guided_falling_ms.max(wd_active_stop_ms);
        let wd_de_energized_ms = config.watchdog_de_energized_ms.max(wd_guided_falling_ms);
        let realtime = config.realtime;

        let (upper_ready_tx, upper_ready_rx) = mpsc::sync_channel::<Result<(), DaemonError>>(1);
        let rt_upper_thread = thread::Builder::new()
            .name("arkhe-ethercat-rt-upper".into())
            .spawn(move || {
                if realtime {
                    if let Err(err) = enable_realtime_scheduling("arkhe-ethercat-rt-upper") {
                        let _ = upper_ready_tx.send(Err(err));
                        return;
                    }
                }
                let _ = upper_ready_tx.send(Ok(()));
                run_rt_loop(
                    master,
                    governance_verifying_key,
                    cmd_rx,
                    rt_watchdog,
                    rt_upper_shutdown,
                    verifying_key,
                    cycle_period,
                    (wd_active_stop_ms, wd_guided_falling_ms, wd_de_energized_ms),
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
                run_rt_lower_companion_loop(rt_lower_shutdown, cycle_period);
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
                        "thread RT '{label}' encerrou antes de confirmar inicialização"
                    ))));
                }
            }
        }

        let ipc_shutdown = Arc::clone(&shutdown);
        let ipc_watchdog = Arc::clone(&watchdog);
        let expected_peer_uid = config.expected_peer_uid;
        let ipc_thread = thread::Builder::new()
            .name("arkhe-ethercat-ipc".into())
            .spawn(move || {
                run_ipc_accept_loop(
                    listener,
                    cmd_tx,
                    ipc_watchdog,
                    ipc_shutdown,
                    expected_peer_uid,
                );
            })
            .map_err(DaemonError::ThreadSpawn)?;

        Ok(Self {
            socket_path,
            shutdown,
            rt_upper_thread: Some(rt_upper_thread),
            rt_lower_thread: Some(rt_lower_thread),
            ipc_thread: Some(ipc_thread),
        })
    }

    /// Caminho do socket Unix servido por esta instância.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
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
fn enable_realtime_scheduling(thread_name: &str) -> Result<(), DaemonError> {
    let param = libc::sched_param { sched_priority: 80 };
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc == 0 {
        Ok(())
    } else {
        Err(DaemonError::RealtimeSchedulingFailed {
            thread: thread_name.to_string(),
            source: std::io::Error::last_os_error(),
        })
    }
}

#[cfg(not(target_os = "linux"))]
fn enable_realtime_scheduling(thread_name: &str) -> Result<(), DaemonError> {
    Err(DaemonError::RealtimeSchedulingFailed {
        thread: thread_name.to_string(),
        source: std::io::Error::new(std::io::ErrorKind::Unsupported, "SCHED_FIFO requer Linux"),
    })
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

fn summarize_preemption(
    outcome: &Preemption,
    all_drives_safe: bool,
    fallback_target: &str,
) -> PreemptionSummary {
    let (status, target_id, reason) = match outcome {
        Preemption::PreemptedUncertain { target_id, reason } => (
            "PreemptedUncertain".to_string(),
            target_id.clone(),
            reason.clone(),
        ),
        other => (
            "Other".to_string(),
            fallback_target.to_string(),
            format!("{other:?}"),
        ),
    };
    PreemptionSummary {
        status,
        requires_reconciliation: outcome.requires_reconciliation(),
        all_drives_safe,
        target_id,
        reason,
    }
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
    master: EtherCatMaster<T>,
    governance_verifying_key: VerifyingKey,
    cmd_rx: Receiver<ControlCommand>,
    watchdog: Arc<WatchdogState>,
    shutdown: Arc<AtomicBool>,
    verifying_key: [u8; 32],
    cycle_period: Duration,
    watchdog_thresholds_ms: (u64, u64, u64),
) {
    let (wd_active_stop_ms, wd_guided_falling_ms, wd_de_energized_ms) = watchdog_thresholds_ms;
    let mcu_signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let mut bridge =
        SafetyMcuEtherCatBridge::new(master, mcu_signing_key, governance_verifying_key);
    let mut clamped_scratch = [ClampedJointCommand::default(); DOF_COUNT];
    let mut pacer = MonotonicClockPacer::new(cycle_period);
    let mut pending_step_replies: Vec<SyncSender<IpcResponse>> = Vec::with_capacity(8);
    let mut heartbeat_seq: u64 = 0;

    while !shutdown.load(Ordering::Acquire) {
        // 1. Drena comandos de controle sem bloquear o laço RT.
        loop {
            match cmd_rx.try_recv() {
                Ok(ControlCommand::Authorize { payload, reply }) => {
                    watchdog.record_heartbeat();
                    heartbeat_seq = heartbeat_seq.saturating_add(1);
                    let hb_frame = CanFdIntentFrame {
                        kind: CanFdCommandKind::Heartbeat,
                        sequence: heartbeat_seq,
                        intent_digest: [0u8; 32],
                        proceed_token: None,
                    };
                    let _ = bridge.mcu_mut().handle_can_fd_frame(&hb_frame);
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
                            Ok(()) => IpcResponse::Authorized {
                                telemetry: Box::new(bridge.master().telemetry_snapshot()),
                            },
                            Err(err) => IpcResponse::Error {
                                code: "energize_denied".into(),
                                message: err.to_string(),
                            },
                        },
                        Err(err) => IpcResponse::Error {
                            code: "authorization_denied".into(),
                            message: err.to_string(),
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                Ok(ControlCommand::StepAction { payload, reply }) => {
                    match payload.into_mcu_frame_and_commands() {
                        Ok((frame, requested)) => {
                            let mut mcu_req = [JointActuationCommand::default(); DOF_COUNT];
                            for i in 0..DOF_COUNT {
                                mcu_req[i] = JointActuationCommand {
                                    joint_index: i as u8,
                                    torque_nm: f64::from(requested[i].target_torque_nm),
                                    velocity_radps: f64::from(requested[i].target_velocity_rad_s),
                                    position_rad: f64::from(requested[i].target_position_rad),
                                };
                            }

                            // Ordem canônica obrigatória: safety -> token -> execution.
                            match bridge.mcu_mut().execute_33dof_cycle(
                                Some(&frame),
                                &mcu_req,
                                &mut clamped_scratch,
                            ) {
                                Ok(_) => {
                                    let mut clamped_ethercat = [JointCommand::default(); DOF_COUNT];
                                    for i in 0..DOF_COUNT {
                                        clamped_ethercat[i] = JointCommand {
                                            target_position_rad: clamped_scratch[i].position_rad
                                                as f32,
                                            target_velocity_rad_s: clamped_scratch[i].velocity_radps
                                                as f32,
                                            target_torque_nm: clamped_scratch[i].torque_nm as f32,
                                            mode: requested[i].mode,
                                        };
                                    }
                                    watchdog.record_heartbeat();
                                    bridge.master_mut().reset_watchdog();
                                    let _ = bridge
                                        .master()
                                        .mailbox()
                                        .try_publish_commands(&clamped_ethercat);
                                    pending_step_replies.push(reply);
                                }
                                Err(err) => {
                                    let _ = reply.try_send(IpcResponse::Error {
                                        code: "step_action_rejected".into(),
                                        message: format!(
                                            "SafetyMcuEtherCatBridge rejeitou StepAction: {err:?}"
                                        ),
                                    });
                                }
                            }
                        }
                        Err(msg) => {
                            let _ = reply.try_send(IpcResponse::Error {
                                code: "invalid_step_action".into(),
                                message: msg.into(),
                            });
                        }
                    }
                }
                Ok(ControlCommand::Heartbeat { reply }) => {
                    watchdog.record_heartbeat();
                    heartbeat_seq = heartbeat_seq.saturating_add(1);
                    let hb_frame = CanFdIntentFrame {
                        kind: CanFdCommandKind::Heartbeat,
                        sequence: heartbeat_seq,
                        intent_digest: [0u8; 32],
                        proceed_token: None,
                    };
                    let _ = bridge.mcu_mut().handle_can_fd_frame(&hb_frame);
                    bridge.master_mut().reset_watchdog();
                    let _ = reply.try_send(IpcResponse::Telemetry {
                        telemetry: Box::new(bridge.master().telemetry_snapshot()),
                    });
                }
                Ok(ControlCommand::GetSnapshot { reply }) => {
                    let _ = reply.try_send(IpcResponse::Telemetry {
                        telemetry: Box::new(bridge.master().telemetry_snapshot()),
                    });
                }
                Ok(ControlCommand::TriggerPreemption { cause, mode, reply }) => {
                    let outcome = bridge.master_mut().trigger_barrier_preemption(
                        "ipc-client-preempt",
                        mode,
                        &cause,
                    );
                    let summary = summarize_preemption(
                        &outcome,
                        bridge.master().all_drives_safe(),
                        "ipc-client-preempt",
                    );
                    let _ = reply.try_send(IpcResponse::Preempted { summary });
                }
                Ok(ControlCommand::AcknowledgeReconciliation { reply }) => {
                    bridge.master_mut().acknowledge_reconciliation();
                    bridge.mcu_mut().physical_key_reset_estop();
                    let _ = reply.try_send(IpcResponse::Reconciled);
                }
                #[cfg(feature = "dev-sim")]
                Ok(ControlCommand::InjectCableBreak {
                    domain,
                    segment,
                    reply,
                }) => {
                    let resp = match bridge
                        .master_mut()
                        .transport_mut()
                        .try_inject_cable_break(domain, segment)
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(msg) => IpcResponse::Error {
                            code: "fault_injection_unsupported".into(),
                            message: msg.into(),
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                #[cfg(feature = "dev-sim")]
                Ok(ControlCommand::RepairCable {
                    domain,
                    segment,
                    reply,
                }) => {
                    let resp = match bridge
                        .master_mut()
                        .transport_mut()
                        .try_repair_cable(domain, segment)
                    {
                        Ok(()) => IpcResponse::Ok,
                        Err(msg) => IpcResponse::Error {
                            code: "fault_injection_unsupported".into(),
                            message: msg.into(),
                        },
                    };
                    let _ = reply.try_send(resp);
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }

        // 2. Watchdog hierárquico de heartbeat (`10 ms` ActiveStop -> `500 ms` GuidedFalling -> `2000 ms` DeEnergized)
        //    e STO imediato em caso de queda abrupta do cliente.
        if bridge.master().barrier().is_energize_permitted() {
            let disconnected = watchdog.client_disconnected.swap(false, Ordering::AcqRel);
            if disconnected {
                bridge.master_mut().trigger_barrier_preemption(
                    "client-watchdog-timeout",
                    SafeStopMode::SafeTorqueOff,
                    "cliente desconectou durante energização; acionando STO",
                );
            } else {
                let now_ns = watchdog.now_ns();
                let last_hb = watchdog.last_heartbeat_ns.load(Ordering::Acquire);
                if last_hb > 0 {
                    let elapsed_ms = now_ns.saturating_sub(last_hb) / 1_000_000;
                    bridge.master_mut().evaluate_watchdog_with_thresholds(
                        elapsed_ms,
                        false,
                        wd_active_stop_ms,
                        wd_guided_falling_ms,
                        wd_de_energized_ms,
                    );
                }
            }
        }

        // 3. Executa um ciclo PDO determinístico de 1 kHz (zero alocação no caminho crítico).
        let cycle_res = bridge.master_mut().run_pdo_cycle();

        // 4. Responde aos chamadores de `StepAction` com o snapshot atualizado pós-ciclo.
        if !pending_step_replies.is_empty() {
            let response = match cycle_res {
                Ok(_) => IpcResponse::Telemetry {
                    telemetry: Box::new(bridge.master().telemetry_snapshot()),
                },
                Err(err) => IpcResponse::Error {
                    code: "pdo_cycle_error".into(),
                    message: err.to_string(),
                },
            };
            for reply in pending_step_replies.drain(..) {
                let _ = reply.try_send(response.clone());
            }
        }

        // 5. Espera determinística via `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)`.
        pacer.wait_next_tick();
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
    watchdog: Arc<WatchdogState>,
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
                let wd = Arc::clone(&watchdog);
                let sd = Arc::clone(&shutdown);
                let _ = thread::Builder::new()
                    .name("arkhe-ethercat-client".into())
                    .spawn(move || handle_ipc_client(stream, tx, wd, sd));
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
    watchdog: Arc<WatchdogState>,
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
        watchdog.mark_disconnected();
    }
}

fn dispatch_request(cmd_tx: &SyncSender<ControlCommand>, req: IpcRequest) -> IpcResponse {
    let (reply_tx, reply_rx) = mpsc::sync_channel::<IpcResponse>(1);
    let cmd = match req {
        IpcRequest::Authorize { payload } => ControlCommand::Authorize {
            payload,
            reply: reply_tx,
        },
        IpcRequest::StepAction { payload } => ControlCommand::StepAction {
            payload,
            reply: reply_tx,
        },
        IpcRequest::Heartbeat => ControlCommand::Heartbeat { reply: reply_tx },
        IpcRequest::GetSnapshot => ControlCommand::GetSnapshot { reply: reply_tx },
        IpcRequest::TriggerPreemption { cause, mode } => ControlCommand::TriggerPreemption {
            cause,
            mode: mode.unwrap_or(SafeStopMode::QuickStop),
            reply: reply_tx,
        },
        IpcRequest::AcknowledgeReconciliation => {
            ControlCommand::AcknowledgeReconciliation { reply: reply_tx }
        }
        #[cfg(feature = "dev-sim")]
        IpcRequest::InjectCableBreak { domain, segment } => ControlCommand::InjectCableBreak {
            domain,
            segment,
            reply: reply_tx,
        },
        #[cfg(feature = "dev-sim")]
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
        Ok(resp) => resp,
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
