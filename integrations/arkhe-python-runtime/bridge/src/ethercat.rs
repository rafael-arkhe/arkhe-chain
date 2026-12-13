//! Ponte sem bloqueio entre o mestre EtherCAT nativo em Rust (`arkhe-ethercat-bus`)
//! e o runtime cognitivo Python (`embodiment.py` / `orchestrator.py`).
//!
//! O código Python nunca acessa sockets brutos de rede; toda comunicação ocorre
//! por meio de buffers pré-alocados sem bloqueio (`NonBlockingBusMailbox`) e
//! serialização JSON de tamanho limitado pela ABI C. No modo hardware, o laço
//! cíclico PDO de 1 kHz executa em uma thread dedicada Rust (`arkhe-ethercat-rt`)
//! com watchdog configurável que comanda `SafeStopMode::SafeTorqueOff` em caso
//! de inatividade do chamador Python.

#[cfg(feature = "dev-auth")]
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::preempt::Preemption;
#[cfg(feature = "dev-auth")]
use arkhe_barrier::QUALIFICATION_VECTORS;
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding};
#[cfg(feature = "simulation")]
use arkhe_ethercat_bus::InMemoryRedundantRing;
use arkhe_ethercat_bus::{
    BusTelemetrySnapshot, EtherCatMaster, EtherCrabError, EtherCrabHardwareConfig,
    EtherCrabRedundantRing, JointCommand, JointId, MasterError, NonBlockingBusMailbox,
    OperationMode, RedundantRingTransport, SafeStopMode, DOF_COUNT, NOMINAL_CYCLE_PERIOD_US,
};
#[cfg(feature = "dev-auth")]
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
#[cfg(feature = "dev-auth")]
use std::collections::BTreeMap;
#[cfg(feature = "dev-auth")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Código de erro retornado pela ABI C quando operações de injeção de falha
/// simulada (`inject_cable_break` / `repair_cable`) são invocadas em sessão de hardware.
pub const ERR_UNSUPPORTED_ON_HARDWARE: i32 = -10;
/// Timeout padrão do watchdog RT (em ms) antes de acionar STO por ausência de comandos Python.
pub const DEFAULT_WATCHDOG_TIMEOUT_MS: u64 = 100;

/// Resumo serializável de uma preempção executada pela `arkhe-barrier`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreemptionSummary {
    pub status: String,
    pub requires_reconciliation: bool,
    pub all_drives_safe: bool,
    pub target_id: String,
    pub reason: String,
}

/// Configuração JSON para criação de sessão de hardware via `arkhe_ethercat_session_new_hardware_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSessionConfig {
    pub primary_interface: String,
    pub secondary_interface: String,
    #[serde(default = "default_cycle_period_us")]
    pub cycle_period_us: u64,
    #[serde(default = "default_max_jitter_us")]
    pub max_jitter_us: u64,
    #[serde(default = "default_pdu_timeout_ms")]
    pub pdu_timeout_ms: u64,
    #[serde(default = "default_watchdog_timeout_ms")]
    pub watchdog_timeout_ms: u64,
}

const fn default_cycle_period_us() -> u64 {
    NOMINAL_CYCLE_PERIOD_US
}

const fn default_max_jitter_us() -> u64 {
    100
}

const fn default_pdu_timeout_ms() -> u64 {
    5
}

const fn default_watchdog_timeout_ms() -> u64 {
    DEFAULT_WATCHDOG_TIMEOUT_MS
}

impl HardwareSessionConfig {
    /// Converte para [`EtherCrabHardwareConfig`].
    pub fn to_ethercrab_config(&self) -> EtherCrabHardwareConfig {
        EtherCrabHardwareConfig {
            primary_interface: self.primary_interface.clone(),
            secondary_interface: self.secondary_interface.clone(),
            cycle_period_us: self.cycle_period_us.max(100),
            max_jitter_us: self.max_jitter_us,
            pdu_timeout_ms: self.pdu_timeout_ms.max(1),
        }
    }
}

/// Payload JSON de autorização externa via `arkhe-barrier` para `arkhe_ethercat_authorize_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeRequest {
    pub effect_id: String,
    pub channel: Channel,
    pub binding: Option<ChannelPolicyBinding>,
    pub qualification: Option<BarrierQualification>,
    pub qualification_key: [u8; 32],
    pub observed_engine: [u8; 32],
    pub observed_binary: [u8; 32],
    pub now: i64,
}

fn cognitive_action_to_commands(action: &str) -> [JointCommand; DOF_COUNT] {
    let mut commands = [JointCommand::default(); DOF_COUNT];
    match action {
        "TRIGGER_AGRESSIVE_PURGE" | "EMERGENCY_SAFE_STOP" => {
            // Reduz esforço motor para postura de contenção de baixa energia
            for cmd in &mut commands {
                cmd.target_position_rad = 0.0;
                cmd.target_torque_nm = 0.0;
                cmd.mode = OperationMode::CyclicSynchronousPosition;
            }
        }
        "SCALE_UP_RESOURCES" => {
            // Estabilização postural coordenada nos 18 DOF superiores e 15 inferiores
            commands[JointId::TorsoPitch.index()].target_position_rad = 0.05;
            commands[JointId::LeftKneePitch.index()].target_position_rad = 0.25;
            commands[JointId::RightKneePitch.index()].target_position_rad = 0.25;
            commands[JointId::LeftHipPitch.index()].target_position_rad = -0.15;
            commands[JointId::RightHipPitch.index()].target_position_rad = -0.15;
        }
        "SHED_LIGHT_LOAD" => {
            // Redução de carga em membros superiores mantendo equilíbrio da pelve/pernas
            commands[JointId::LeftShoulderPitch.index()].target_position_rad = 0.1;
            commands[JointId::RightShoulderPitch.index()].target_position_rad = 0.1;
            commands[JointId::LeftElbowPitch.index()].target_position_rad = -0.2;
            commands[JointId::RightElbowPitch.index()].target_position_rad = -0.2;
        }
        "OPTIMIZE_CONGESTION" | "MAINTAIN_STEADY_STATE" | "COLLECT_METRICS" => {
            // Postura nominal equilibrada com micro-ajuste de tronco e tornozelos
            commands[JointId::TorsoYaw.index()].target_position_rad = 0.02;
            commands[JointId::LeftAnklePitch.index()].target_position_rad = 0.04;
            commands[JointId::RightAnklePitch.index()].target_position_rad = 0.04;
        }
        _ => {}
    }
    commands
}

fn summarize_preemption(outcome: Preemption, all_drives_safe: bool) -> PreemptionSummary {
    let (status, target_id, reason) = match &outcome {
        Preemption::PreemptedUncertain { target_id, reason } => (
            "PreemptedUncertain".to_string(),
            target_id.clone(),
            reason.clone(),
        ),
        other => (
            "Other".to_string(),
            "python-runtime-preempt".into(),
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

fn authorize_master<T: RedundantRingTransport>(
    master: &mut EtherCatMaster<T>,
    req: &AuthorizeRequest,
    run_startup_cycles: bool,
) -> Result<(), MasterError> {
    master.authorize_with_barrier(
        req.effect_id.as_bytes(),
        req.channel,
        req.binding.as_ref(),
        req.qualification.as_ref(),
        &req.qualification_key,
        req.observed_engine,
        req.observed_binary,
        req.now,
    )?;
    master.request_energize()?;
    if run_startup_cycles {
        for _ in 0..4 {
            master.run_pdo_cycle()?;
        }
    }
    Ok(())
}

#[cfg(feature = "dev-auth")]
fn authorize_master_dev<T: RedundantRingTransport>(
    master: &mut EtherCatMaster<T>,
    run_startup_cycles: bool,
) -> Result<(), MasterError> {
    let signer = SigningKey::from_bytes(&[31u8; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [11u8; 32];
    let binary = [12u8; 32];
    let image = format!("sha256:{}", "c".repeat(64));

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-broker/ethercat-bridge.sock"),
        expected_peer_uid: 10001,
    };

    let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
        .iter()
        .map(|v| ((*v).to_string(), "PASS".to_string()))
        .collect();

    let mut qual = BarrierQualification {
        version: 1,
        image: image.clone(),
        runtime_profile: spec.profile_digest(),
        engine_identity: engine,
        executor_digest: binary,
        issued_at: 1_000,
        expires_at: 86_000,
        evidence_digest: [13u8; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [14u8; 32],
        image,
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    let req = AuthorizeRequest {
        effect_id: "arkhe-python-ethercat-bridge-v1".into(),
        channel: Channel::LocalIpc,
        binding: Some(binding),
        qualification: Some(qual),
        qualification_key: pubkey,
        observed_engine: engine,
        observed_binary: binary,
        now: 5_000,
    };
    authorize_master(master, &req, run_startup_cycles)
}

enum RtControlCommand {
    Authorize {
        request: Box<AuthorizeRequest>,
        reply: mpsc::SyncSender<Result<(), MasterError>>,
    },
    #[cfg(feature = "dev-auth")]
    AuthorizeDev {
        reply: mpsc::SyncSender<Result<(), MasterError>>,
    },
    Preempt {
        cause: String,
        reply: mpsc::SyncSender<PreemptionSummary>,
    },
}

/// Sessão RT executando o laço PDO de 1 kHz em uma thread Rust dedicada,
/// desacoplada do chamador Python via `NonBlockingBusMailbox`.
struct RtWorkerSession {
    mailbox: NonBlockingBusMailbox,
    latest_snapshot: Arc<Mutex<BusTelemetrySnapshot>>,
    epoch: Instant,
    last_command_at_ns: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    control_tx: mpsc::Sender<RtControlCommand>,
    worker: Option<JoinHandle<()>>,
}

impl RtWorkerSession {
    fn spawn<T: RedundantRingTransport + Send + 'static>(
        master: EtherCatMaster<T>,
        cycle_period: Duration,
        watchdog_timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        let mailbox = master.mailbox();
        let initial_snapshot = master.telemetry_snapshot();
        let latest_snapshot = Arc::new(Mutex::new(initial_snapshot));
        let epoch = Instant::now();
        let last_command_at_ns = Arc::new(AtomicU64::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (control_tx, control_rx) = mpsc::channel::<RtControlCommand>();

        let snapshot_writer = Arc::clone(&latest_snapshot);
        let stop_reader = Arc::clone(&stop_flag);
        let last_cmd_reader = Arc::clone(&last_command_at_ns);
        let watchdog_ns = watchdog_timeout.as_nanos() as u64;

        let worker = thread::Builder::new()
            .name("arkhe-ethercat-rt".into())
            .spawn(move || {
                // Todos os buffers PDO já estão pré-alocados em `master` antes de entrar no laço RT.
                let mut master = master;
                let mut next_tick = Instant::now() + cycle_period;

                while !stop_reader.load(Ordering::Acquire) {
                    // 1. Drena comandos de controle não-RT pendentes (autorização, preempção).
                    while let Ok(cmd) = control_rx.try_recv() {
                        match cmd {
                            RtControlCommand::Authorize { request, reply } => {
                                let res = authorize_master(&mut master, &request, false);
                                if res.is_ok() {
                                    let now_ns = epoch.elapsed().as_nanos() as u64;
                                    last_cmd_reader.store(now_ns, Ordering::Release);
                                    if let Ok(mut guard) = snapshot_writer.lock() {
                                        *guard = master.telemetry_snapshot();
                                    }
                                }
                                let _ = reply.send(res);
                            }
                            #[cfg(feature = "dev-auth")]
                            RtControlCommand::AuthorizeDev { reply } => {
                                let res = authorize_master_dev(&mut master, false);
                                if res.is_ok() {
                                    let now_ns = epoch.elapsed().as_nanos() as u64;
                                    last_cmd_reader.store(now_ns, Ordering::Release);
                                    if let Ok(mut guard) = snapshot_writer.lock() {
                                        *guard = master.telemetry_snapshot();
                                    }
                                }
                                let _ = reply.send(res);
                            }
                            RtControlCommand::Preempt { cause, reply } => {
                                let outcome = master.trigger_barrier_preemption(
                                    "python-runtime-preempt",
                                    SafeStopMode::QuickStop,
                                    &cause,
                                );
                                let summary =
                                    summarize_preemption(outcome, master.all_drives_safe());
                                if let Ok(mut guard) = snapshot_writer.try_lock() {
                                    *guard = master.telemetry_snapshot();
                                }
                                let _ = reply.send(summary);
                            }
                        }
                    }

                    // 2. Supervisão de watchdog: se o chamador Python parar de atualizar
                    // comandos dentro do prazo configurado enquanto energizado, aciona STO.
                    if master.is_energized() && watchdog_ns > 0 {
                        let now_ns = epoch.elapsed().as_nanos() as u64;
                        let last_ns = last_cmd_reader.load(Ordering::Acquire);
                        if now_ns.saturating_sub(last_ns) > watchdog_ns {
                            let _ = master.trigger_barrier_preemption(
                                "rt-watchdog-timeout",
                                SafeStopMode::SafeTorqueOff,
                                "watchdog RT expirado: chamador Python parou de enviar comandos",
                            );
                        }
                    }

                    // 3. Executa um ciclo PDO determinístico de 1 kHz.
                    let _ = master.run_pdo_cycle();

                    // 4. Publica snapshot sem bloquear o laço RT caso Python esteja lendo.
                    if let Ok(mut guard) = snapshot_writer.try_lock() {
                        *guard = master.telemetry_snapshot();
                    }

                    // 5. Aguarda próximo deadline de 1 kHz.
                    let now = Instant::now();
                    if next_tick > now {
                        thread::sleep(next_tick - now);
                        next_tick += cycle_period;
                    } else {
                        next_tick = now + cycle_period;
                    }
                }

                // Encerramento limpo: envia quadro STO antes de liberar handles das NICs.
                master.send_safe_stop_frame(SafeStopMode::SafeTorqueOff);
                if let Ok(mut guard) = snapshot_writer.lock() {
                    *guard = master.telemetry_snapshot();
                }
            })?;

        Ok(Self {
            mailbox,
            latest_snapshot,
            epoch,
            last_command_at_ns,
            stop_flag,
            control_tx,
            worker: Some(worker),
        })
    }

    fn publish_action_and_read_snapshot(&self, action: &str) -> BusTelemetrySnapshot {
        let commands = cognitive_action_to_commands(action);
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        self.last_command_at_ns.store(now_ns, Ordering::Release);
        let _ = self.mailbox.try_publish_commands(&commands);
        self.snapshot()
    }

    fn authorize(&self, request: AuthorizeRequest) -> Result<(), MasterError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.control_tx
            .send(RtControlCommand::Authorize {
                request: Box::new(request),
                reply: reply_tx,
            })
            .map_err(|_| {
                MasterError::Barrier(arkhe_ethercat_bus::BarrierError::Held {
                    reason: arkhe_barrier::HoldReason::Unmediated,
                })
            })?;
        reply_rx.recv_timeout(Duration::from_secs(2)).map_err(|_| {
            MasterError::Barrier(arkhe_ethercat_bus::BarrierError::Held {
                reason: arkhe_barrier::HoldReason::Unmediated,
            })
        })?
    }

    #[cfg(feature = "dev-auth")]
    fn authorize_dev(&self) -> Result<(), MasterError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.control_tx
            .send(RtControlCommand::AuthorizeDev { reply: reply_tx })
            .map_err(|_| {
                MasterError::Barrier(arkhe_ethercat_bus::BarrierError::Held {
                    reason: arkhe_barrier::HoldReason::Unmediated,
                })
            })?;
        reply_rx.recv_timeout(Duration::from_secs(2)).map_err(|_| {
            MasterError::Barrier(arkhe_ethercat_bus::BarrierError::Held {
                reason: arkhe_barrier::HoldReason::Unmediated,
            })
        })?
    }

    fn trigger_preemption(&self, cause: &str) -> PreemptionSummary {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .control_tx
            .send(RtControlCommand::Preempt {
                cause: cause.to_string(),
                reply: reply_tx,
            })
            .is_ok()
        {
            if let Ok(summary) = reply_rx.recv_timeout(Duration::from_secs(2)) {
                return summary;
            }
        }
        PreemptionSummary {
            status: "PreemptedUncertain".into(),
            requires_reconciliation: true,
            all_drives_safe: true,
            target_id: "python-runtime-preempt".into(),
            reason: cause.to_string(),
        }
    }

    fn snapshot(&self) -> BusTelemetrySnapshot {
        self.latest_snapshot
            .lock()
            .expect("trava de telemetria RT não envenenada")
            .clone()
    }
}

impl Drop for RtWorkerSession {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

enum SessionTransport {
    Hardware(RtWorkerSession),
    #[cfg(feature = "simulation")]
    Simulation(Box<EtherCatMaster<InMemoryRedundantRing>>),
}

/// Sessão gerenciada do barramento EtherCAT de 33 DOF para o runtime Python,
/// suportando hardware real (`EtherCrabRedundantRing` em thread RT dedicada)
/// e simulação em memória (`InMemoryRedundantRing`, controlada por feature).
pub struct EtherCatBridgeSession {
    transport: SessionTransport,
}

#[cfg(feature = "simulation")]
impl Default for EtherCatBridgeSession {
    fn default() -> Self {
        Self::new()
    }
}

impl EtherCatBridgeSession {
    /// Cria uma nova sessão em modo de simulação de anel em memória (fail-closed).
    #[cfg(feature = "simulation")]
    pub fn new() -> Self {
        Self {
            transport: SessionTransport::Simulation(Box::new(EtherCatMaster::new(
                InMemoryRedundantRing::new(),
            ))),
        }
    }

    /// Abre uma sessão de hardware real via `EtherCrabRedundantRing` em duas NICs
    /// e inicia a thread dedicada RT de 1 kHz com watchdog STO.
    pub fn new_hardware(config: HardwareSessionConfig) -> Result<Self, EtherCrabError> {
        let cycle_period = Duration::from_micros(config.cycle_period_us.max(100));
        let watchdog_timeout = Duration::from_millis(config.watchdog_timeout_ms);
        let ring = EtherCrabRedundantRing::connect(config.to_ethercrab_config())?;
        let master = EtherCatMaster::new(ring);
        let rt = RtWorkerSession::spawn(master, cycle_period, watchdog_timeout).map_err(|e| {
            EtherCrabError::RuntimeInit(format!("falha ao criar thread RT EtherCAT: {e}"))
        })?;
        Ok(Self {
            transport: SessionTransport::Hardware(rt),
        })
    }

    /// Autoriza e energiza os 33 drives usando credenciais assinadas externas `arkhe-barrier`.
    pub fn authorize_with_credentials(
        &mut self,
        request: AuthorizeRequest,
    ) -> Result<(), MasterError> {
        match &mut self.transport {
            SessionTransport::Hardware(rt) => rt.authorize(request),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => authorize_master(master, &request, true),
        }
    }

    /// Concede qualificação mediada de desenvolvimento via `arkhe-barrier` e leva
    /// todos os 33 drives ao estado `OperationEnabled` (exclusivo da feature `dev-auth`).
    #[cfg(feature = "dev-auth")]
    pub fn authorize_and_energize_dev(&mut self) -> Result<(), MasterError> {
        match &mut self.transport {
            SessionTransport::Hardware(rt) => rt.authorize_dev(),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => authorize_master_dev(master, true),
        }
    }

    /// Publica um perfil de comando de 33 DOF derivado de uma ação cognitiva na
    /// caixa postal sem bloqueio e retorna o snapshot de telemetria.
    ///
    /// No modo hardware, apenas lê/escreve `NonBlockingBusMailbox` sem bloquear o laço de 1 kHz.
    pub fn step_cognitive_action(
        &mut self,
        action: &str,
    ) -> Result<BusTelemetrySnapshot, MasterError> {
        match &mut self.transport {
            SessionTransport::Hardware(rt) => Ok(rt.publish_action_and_read_snapshot(action)),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => {
                let commands = cognitive_action_to_commands(action);
                let mailbox = master.mailbox();
                let _ = mailbox.try_publish_commands(&commands);
                master.run_pdo_cycle()?;
                Ok(master.telemetry_snapshot())
            }
        }
    }

    /// Injeta ruptura física de cabo em um segmento do anel simulado (`0..=33`).
    /// Retorna `Err(ERR_UNSUPPORTED_ON_HARDWARE)` em sessões de hardware.
    pub fn inject_cable_break(
        &mut self,
        #[allow(unused_variables)] segment: usize,
    ) -> Result<(), i32> {
        match &mut self.transport {
            SessionTransport::Hardware(_) => Err(ERR_UNSUPPORTED_ON_HARDWARE),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => {
                master.transport_mut().inject_cable_break(segment);
                Ok(())
            }
        }
    }

    /// Repara um segmento de cabo rompido no anel simulado.
    /// Retorna `Err(ERR_UNSUPPORTED_ON_HARDWARE)` em sessões de hardware.
    pub fn repair_cable(&mut self, #[allow(unused_variables)] segment: usize) -> Result<(), i32> {
        match &mut self.transport {
            SessionTransport::Hardware(_) => Err(ERR_UNSUPPORTED_ON_HARDWARE),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => {
                master.transport_mut().repair_cable(segment);
                Ok(())
            }
        }
    }

    /// Aciona preempção obrigatória da `arkhe-barrier` e retorna o resumo para reconciliação.
    pub fn trigger_preemption(&mut self, cause: &str) -> PreemptionSummary {
        match &mut self.transport {
            SessionTransport::Hardware(rt) => rt.trigger_preemption(cause),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => {
                let outcome = master.trigger_barrier_preemption(
                    "python-runtime-preempt",
                    SafeStopMode::QuickStop,
                    cause,
                );
                summarize_preemption(outcome, master.all_drives_safe())
            }
        }
    }

    /// Retorna o snapshot atual de telemetria de 33 DOF.
    pub fn snapshot(&self) -> BusTelemetrySnapshot {
        match &self.transport {
            SessionTransport::Hardware(rt) => rt.snapshot(),
            #[cfg(feature = "simulation")]
            SessionTransport::Simulation(master) => master.telemetry_snapshot(),
        }
    }
}

fn write_json_to_buffer<T: Serialize>(value: &T, out_buf: *mut u8, out_cap: usize) -> i32 {
    if out_buf.is_null() || out_cap == 0 {
        return -1;
    }
    let Ok(bytes) = serde_json::to_vec(value) else {
        return -2;
    };
    if bytes.len() > out_cap {
        return -3;
    }
    // SAFETY: `out_buf` foi validado como não nulo e `bytes.len() <= out_cap`.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
    }
    bytes.len() as i32
}

/// Cria uma sessão EtherCAT gerenciada em modo de simulação para uso via `ctypes` no Python.
/// Retorna nulo se a feature `simulation` não estiver habilitada no build.
#[no_mangle]
pub extern "C" fn arkhe_ethercat_session_new() -> *mut EtherCatBridgeSession {
    #[cfg(feature = "simulation")]
    {
        Box::into_raw(Box::new(EtherCatBridgeSession::new()))
    }
    #[cfg(not(feature = "simulation"))]
    {
        std::ptr::null_mut()
    }
}

/// Cria uma sessão EtherCAT de hardware real (`EtherCrabRedundantRing` + thread RT 1 kHz)
/// a partir de uma configuração JSON (`HardwareSessionConfig`).
///
/// # Safety
/// `config_ptr` deve apontar para `config_len` bytes válidos de JSON UTF-8.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_session_new_hardware_json(
    config_ptr: *const u8,
    config_len: usize,
) -> *mut EtherCatBridgeSession {
    if config_ptr.is_null() || config_len == 0 {
        return std::ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(config_ptr, config_len) };
    let Ok(config) = serde_json::from_slice::<HardwareSessionConfig>(slice) else {
        return std::ptr::null_mut();
    };
    match EtherCatBridgeSession::new_hardware(config) {
        Ok(session) => Box::into_raw(Box::new(session)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Libera a memória de uma sessão EtherCAT, encerra a thread RT (se ativa) e
/// envia um quadro de parada segura antes de liberar os handles das NICs.
///
/// # Safety
/// O ponteiro `ptr` deve ser nulo ou ter sido retornado por [`arkhe_ethercat_session_new`]
/// ou [`arkhe_ethercat_session_new_hardware_json`] e ainda não liberado.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_session_free(ptr: *mut EtherCatBridgeSession) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// Autoriza e energiza os 33 drives via credenciais assinadas externas `arkhe-barrier`
/// serializadas em JSON (`AuthorizeRequest`).
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida e `payload_ptr` para `payload_len` bytes válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_authorize_json(
    ptr: *mut EtherCatBridgeSession,
    payload_ptr: *const u8,
    payload_len: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    if payload_ptr.is_null() || payload_len == 0 {
        return -1;
    }
    let slice = unsafe { std::slice::from_raw_parts(payload_ptr, payload_len) };
    let Ok(request) = serde_json::from_slice::<AuthorizeRequest>(slice) else {
        return -3;
    };
    match session.authorize_with_credentials(request) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Autoriza e energiza os 33 drives via `arkhe-barrier` em modo de desenvolvimento.
/// Disponível apenas quando compilado explicitamente com a feature não-padrão `dev-auth`.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida criada por [`arkhe_ethercat_session_new`].
#[cfg(feature = "dev-auth")]
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_authorize_dev(ptr: *mut EtherCatBridgeSession) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.authorize_and_energize_dev() {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// Executa um passo cognitivo no barramento de 33 DOF e escreve o snapshot JSON em `out_buf`.
///
/// # Safety
/// `ptr`, `action_ptr` e `out_buf` devem ser válidos pelos respectivos tamanhos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_step_action_json(
    ptr: *mut EtherCatBridgeSession,
    action_ptr: *const u8,
    action_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    let action = if action_ptr.is_null() || action_len == 0 {
        ""
    } else {
        let slice = unsafe { std::slice::from_raw_parts(action_ptr, action_len) };
        std::str::from_utf8(slice).unwrap_or("")
    };
    match session.step_cognitive_action(action) {
        Ok(snapshot) => write_json_to_buffer(&snapshot, out_buf, out_cap),
        Err(_) => -4,
    }
}

/// Lê o snapshot atual de telemetria de 33 DOF sem alterar comandos e escreve em `out_buf`.
///
/// # Safety
/// `ptr` e `out_buf` devem ser ponteiros válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_snapshot_json(
    ptr: *mut EtherCatBridgeSession,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_ref() }) else {
        return -1;
    };
    let snapshot = session.snapshot();
    write_json_to_buffer(&snapshot, out_buf, out_cap)
}

/// Injeta quebra de cabo em um segmento do anel simulado (`0..=33`).
/// Retorna `ERR_UNSUPPORTED_ON_HARDWARE` (-10) em sessões de hardware.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_inject_cable_break(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.inject_cable_break(segment) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

/// Repara um segmento de cabo no anel simulado (`0..=33`).
/// Retorna `ERR_UNSUPPORTED_ON_HARDWARE` (-10) em sessões de hardware.
///
/// # Safety
/// `ptr` deve apontar para uma sessão válida.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_repair_cable(
    ptr: *mut EtherCatBridgeSession,
    segment: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    match session.repair_cable(segment) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

/// Dispara preempção da `arkhe-barrier` e escreve o resumo JSON em `out_buf`.
///
/// # Safety
/// `ptr` e `out_buf` devem ser ponteiros válidos.
#[no_mangle]
pub unsafe extern "C" fn arkhe_ethercat_trigger_preempt_json(
    ptr: *mut EtherCatBridgeSession,
    out_buf: *mut u8,
    out_cap: usize,
) -> i32 {
    let Some(session) = (unsafe { ptr.as_mut() }) else {
        return -1;
    };
    let summary = session.trigger_preemption("preempção solicitada pela ponte Python");
    write_json_to_buffer(&summary, out_buf, out_cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
    use arkhe_barrier::QUALIFICATION_VECTORS;
    use arkhe_ethercat_bus::{RingHealth, TransportMode, EXPECTED_RING_WKC};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_signed_authorize_request() -> AuthorizeRequest {
        let signer = SigningKey::from_bytes(&[77u8; 32]);
        let pubkey = signer.verifying_key().to_bytes();
        let engine = [21u8; 32];
        let binary = [22u8; 32];
        let image = format!("sha256:{}", "a".repeat(64));

        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.local_ipc = IpcMediation::RestrictedUnixSocket {
            socket_path: PathBuf::from("/run/arkhe-broker/ethercat-bridge-test.sock"),
            expected_peer_uid: 10001,
        };

        let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
            .iter()
            .map(|v| ((*v).to_string(), "PASS".to_string()))
            .collect();

        let mut qual = BarrierQualification {
            version: 1,
            image: image.clone(),
            runtime_profile: spec.profile_digest(),
            engine_identity: engine,
            executor_digest: binary,
            issued_at: 1_000,
            expires_at: 86_000,
            evidence_digest: [23u8; 32],
            vectors,
            signature: String::new(),
        };
        qual.sign(&signer);

        let binding = ChannelPolicyBinding {
            policy_digest: [24u8; 32],
            image,
            allowed_channels: vec![Channel::LocalIpc],
            isolation: spec,
        };

        AuthorizeRequest {
            effect_id: "arkhe-python-ethercat-bridge-test".into(),
            channel: Channel::LocalIpc,
            binding: Some(binding),
            qualification: Some(qual),
            qualification_key: pubkey,
            observed_engine: engine,
            observed_binary: binary,
            now: 5_000,
        }
    }

    #[cfg(feature = "simulation")]
    #[test]
    fn bridge_session_starts_deenergized_and_requires_valid_barrier_credentials() {
        let mut session = EtherCatBridgeSession::new();
        let initial = session
            .step_cognitive_action("MAINTAIN_STEADY_STATE")
            .unwrap();
        assert!(!initial.energized);
        assert!(!initial.barrier_permitted);
        assert_eq!(initial.transport_mode, TransportMode::Simulation);

        // Credencial com chave pública inválida deve ser rejeitada
        let mut bad_req = make_signed_authorize_request();
        bad_req.qualification_key = [99u8; 32];
        assert!(session.authorize_with_credentials(bad_req).is_err());

        // Credencial assinada válida autoriza e energiza os 33 drives
        session
            .authorize_with_credentials(make_signed_authorize_request())
            .unwrap();
        let snap = session.step_cognitive_action("SCALE_UP_RESOURCES").unwrap();
        assert!(snap.energized);
        assert!(snap.barrier_permitted);
        assert_eq!(snap.transport_mode, TransportMode::Simulation);
        assert_eq!(snap.upper_dof_count, 18);
        assert_eq!(snap.lower_dof_count, 15);
        assert_eq!(snap.joints.len(), 33);
        assert_eq!(snap.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(snap.ring.health, RingHealth::Healthy);

        session.inject_cable_break(18).unwrap();
        let degraded = session.step_cognitive_action("SHED_LIGHT_LOAD").unwrap();
        assert_eq!(degraded.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert!(degraded.ring.bidirectional_active);

        let preempt = session.trigger_preemption("teste de parada segura");
        assert_eq!(preempt.status, "PreemptedUncertain");
        assert!(preempt.requires_reconciliation);
        assert!(preempt.all_drives_safe);
    }

    #[cfg(feature = "simulation")]
    #[test]
    fn c_abi_authorize_json_energizes_session_without_dev_key() {
        let ptr = arkhe_ethercat_session_new();
        assert!(!ptr.is_null());

        let payload = serde_json::to_vec(&make_signed_authorize_request()).unwrap();
        let rc = unsafe { arkhe_ethercat_authorize_json(ptr, payload.as_ptr(), payload.len()) };
        assert_eq!(rc, 0);

        let mut buf = vec![0u8; 262_144];
        let action = b"SCALE_UP_RESOURCES";
        let written = unsafe {
            arkhe_ethercat_step_action_json(
                ptr,
                action.as_ptr(),
                action.len(),
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert!(written > 0);
        let snap: BusTelemetrySnapshot = serde_json::from_slice(&buf[..written as usize]).unwrap();
        assert!(snap.energized);
        assert!(snap.barrier_permitted);
        assert_eq!(snap.transport_mode, TransportMode::Simulation);

        unsafe { arkhe_ethercat_session_free(ptr) };
    }

    #[cfg(feature = "simulation")]
    #[test]
    fn rt_worker_thread_enforces_watchdog_sto_and_clean_shutdown() {
        let master = EtherCatMaster::new(InMemoryRedundantRing::new());
        let rt =
            RtWorkerSession::spawn(master, Duration::from_millis(2), Duration::from_millis(25))
                .unwrap();

        let mut session = EtherCatBridgeSession {
            transport: SessionTransport::Hardware(rt),
        };

        // Injeção/reparo de cabo deve retornar erro explícito em sessão RT/hardware
        assert_eq!(
            session.inject_cable_break(10),
            Err(ERR_UNSUPPORTED_ON_HARDWARE)
        );
        assert_eq!(session.repair_cable(10), Err(ERR_UNSUPPORTED_ON_HARDWARE));

        // Autoriza e energiza na thread RT
        session
            .authorize_with_credentials(make_signed_authorize_request())
            .unwrap();
        let active = session.step_cognitive_action("SCALE_UP_RESOURCES").unwrap();
        assert!(active.energized);

        // Para de enviar comandos -> watchdog deve comandar STO automaticamente
        thread::sleep(Duration::from_millis(80));
        let stopped = session.snapshot();
        assert!(
            !stopped.energized,
            "watchdog RT deve desenergizar os drives via STO após timeout"
        );
        assert!(stopped.pending_reconciliations >= 1);

        // Drop encerra a thread RT limpa sem deadlock
        drop(session);
    }
}
