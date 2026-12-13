//! Laço EtherCAT co-localizado de 1 kHz dentro do `arkhe-safety-daemon` com alocação zero
//! por ciclo nominal, drenagem lock-free do `ShmActuatorRing`, clamp pré-token incondicional,
//! verificação Ed25519 antes de PWM/PDO e preempção autônoma via `arkhe-barrier` (`CG-1..CG-7`,
//! `AAE-1`, `AAE-4`).

use crate::{
    affinity::pin_current_thread_to_cpu,
    clamp::{evaluate_shm_envelope, JointLimitsFixed},
    watchdog::{HierarchicalWatchdog, MonotonicClock, WatchdogLevel, WatchdogThresholds},
};
use arkhe_barrier::container::{ContainerIsolationSpec, IpcMediation};
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, QUALIFICATION_VECTORS};
use arkhe_ethercat_bus::{
    EtherCatMaster, InMemoryRedundantRing, JointCommand, OperationMode, RedundantRingTransport,
    SafeStopMode, DOF_COUNT,
};
use arkhe_kernel::kill_switch_model::{
    allows_actuation, decide_estop_transition, EStopEvent, EStopState, EStopTransitionOutcome,
};
use arkhe_safety_shm::{ActuatorCommandEnvelope, ShmRingConsumer};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Capacidade do buffer estático de drenagem SHM por ciclo de 1 kHz (zero alocação).
pub const SHM_DRAIN_BATCH: usize = 64;

fn encode_estop_state(state: EStopState) -> u8 {
    match state {
        EStopState::Nominal => 0,
        EStopState::ActiveStop => 1,
        EStopState::StablePosture => 2,
        EStopState::DeEnergized => 3,
    }
}

fn decode_estop_state(raw: u8) -> EStopState {
    match raw {
        0 => EStopState::Nominal,
        1 => EStopState::ActiveStop,
        2 => EStopState::StablePosture,
        _ => EStopState::DeEnergized,
    }
}

fn encode_watchdog_level(level: WatchdogLevel) -> u8 {
    match level {
        WatchdogLevel::Healthy => 0,
        WatchdogLevel::TickWarning => 1,
        WatchdogLevel::ActiveStopEscalated => 2,
        WatchdogLevel::CertifiedDeEnergized => 3,
        WatchdogLevel::ClockFault => 4,
    }
}

/// Métricas atômicas lock-free publicadas pelo laço EtherCAT de 1 kHz para leitura via IPC.
#[derive(Debug, Default)]
pub struct EtherCatSafetyMetrics {
    pub cycles_executed: AtomicU64,
    pub envelopes_received: AtomicU64,
    pub envelopes_approved: AtomicU64,
    pub envelopes_rejected: AtomicU64,
    pub envelopes_clamped: AtomicU64,
    pub corrupt_envelopes: AtomicU64,
    pub preemptions_triggered: AtomicU64,
    pub all_drives_operational: AtomicBool,
    pub all_drives_safe: AtomicBool,
    pub last_safety_state: AtomicU8,
    pub last_watchdog_level: AtomicU8,
    pub last_wkc: AtomicU16,
    pub pinned_cpu: AtomicU64,
}

impl EtherCatSafetyMetrics {
    pub fn new(pinned_cpu: usize) -> Self {
        Self {
            pinned_cpu: AtomicU64::new(pinned_cpu as u64),
            all_drives_safe: AtomicBool::new(true),
            ..Self::default()
        }
    }

    /// Produz um snapshot serializável sem bloquear o laço de 1 kHz.
    pub fn snapshot(&self) -> EtherCatStatusSummary {
        EtherCatStatusSummary {
            cycles_executed: self.cycles_executed.load(Ordering::Acquire),
            envelopes_received: self.envelopes_received.load(Ordering::Acquire),
            envelopes_approved: self.envelopes_approved.load(Ordering::Acquire),
            envelopes_rejected: self.envelopes_rejected.load(Ordering::Acquire),
            envelopes_clamped: self.envelopes_clamped.load(Ordering::Acquire),
            corrupt_envelopes: self.corrupt_envelopes.load(Ordering::Acquire),
            preemptions_triggered: self.preemptions_triggered.load(Ordering::Acquire),
            all_drives_operational: self.all_drives_operational.load(Ordering::Acquire),
            all_drives_safe: self.all_drives_safe.load(Ordering::Acquire),
            safety_state: decode_estop_state(self.last_safety_state.load(Ordering::Acquire)),
            last_wkc: self.last_wkc.load(Ordering::Acquire),
            pinned_cpu: self.pinned_cpu.load(Ordering::Acquire) as usize,
        }
    }
}

/// Resumo serializável do mestre EtherCAT incluído nas respostas IPC do `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtherCatStatusSummary {
    pub cycles_executed: u64,
    pub envelopes_received: u64,
    pub envelopes_approved: u64,
    pub envelopes_rejected: u64,
    pub envelopes_clamped: u64,
    pub corrupt_envelopes: u64,
    pub preemptions_triggered: u64,
    pub all_drives_operational: bool,
    pub all_drives_safe: bool,
    pub safety_state: EStopState,
    pub last_wkc: u16,
    pub pinned_cpu: usize,
}

/// Autoriza e energiza um `EtherCatMaster<InMemoryRedundantRing>` com concessão mediada
/// `arkhe-barrier` para operação em bancada / simulação de CI (33 drives em `OperationEnabled`).
pub fn authorize_and_energize_in_memory_master(
    master: &mut EtherCatMaster<InMemoryRedundantRing>,
) -> Result<(), String> {
    let signer = SigningKey::from_bytes(&[0x21; 32]);
    let pubkey = signer.verifying_key().to_bytes();
    let engine = [0x04; 32];
    let binary = [0x05; 32];
    let image = format!("sha256:{}", "b".repeat(64));

    let mut spec = ContainerIsolationSpec::hardened_default();
    spec.local_ipc = IpcMediation::RestrictedUnixSocket {
        socket_path: PathBuf::from("/run/arkhe-safety/ethercat.sock"),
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
        expires_at: 10_000,
        evidence_digest: [0x08; 32],
        vectors,
        signature: String::new(),
    };
    qual.sign(&signer);

    let binding = ChannelPolicyBinding {
        policy_digest: [0x09; 32],
        image,
        allowed_channels: vec![Channel::LocalIpc],
        isolation: spec,
    };

    master
        .authorize_with_barrier(
            b"arkhe-safety-daemon-ethercat-33dof",
            Channel::LocalIpc,
            Some(&binding),
            Some(&qual),
            &pubkey,
            engine,
            binary,
            5_000,
        )
        .map_err(|e| format!("falha na concessão arkhe-barrier: {e}"))?;

    master
        .request_energize()
        .map_err(|e| format!("falha ao energizar EtherCatMaster: {e}"))?;

    // 4 ciclos CiA 402 para conduzir os 33 drives até OperationEnabled.
    for _ in 0..4 {
        master
            .run_pdo_cycle()
            .map_err(|e| format!("falha no ciclo de partida PDO: {e}"))?;
    }
    Ok(())
}

/// Controlador de tempo real que co-localiza o `EtherCatMaster` e o consumidor lock-free
/// `ShmRingConsumer` dentro do `arkhe-safety-daemon`.
///
/// Projetado para **zero alocações no heap** em cada ciclo nominal de 1 kHz (`step_cycle`).
pub struct EtherCatSafetyLoop<T: RedundantRingTransport> {
    master: EtherCatMaster<T>,
    shm_consumer: ShmRingConsumer,
    limits: [JointLimitsFixed; DOF_COUNT],
    verifying_key: Option<VerifyingKey>,
    watchdog: HierarchicalWatchdog,
    clock: Arc<dyn MonotonicClock>,
    safety_state: EStopState,
    watchdog_level: WatchdogLevel,
    drain_buf: [ActuatorCommandEnvelope; SHM_DRAIN_BATCH],
    pending_commands: [JointCommand; DOF_COUNT],
    preempted_active_stop: bool,
    preempted_deenergize: bool,
    metrics: Arc<EtherCatSafetyMetrics>,
}

impl<T: RedundantRingTransport> EtherCatSafetyLoop<T> {
    pub fn new(
        master: EtherCatMaster<T>,
        shm_consumer: ShmRingConsumer,
        verifying_key: Option<VerifyingKey>,
        watchdog_thresholds: WatchdogThresholds,
        clock: Arc<dyn MonotonicClock>,
        metrics: Arc<EtherCatSafetyMetrics>,
    ) -> Self {
        let now_ns = clock.now_ns();
        Self {
            master,
            shm_consumer,
            limits: JointLimitsFixed::from_humanoid_33dof(),
            verifying_key,
            watchdog: HierarchicalWatchdog::new(now_ns, watchdog_thresholds),
            clock,
            safety_state: EStopState::Nominal,
            watchdog_level: WatchdogLevel::Healthy,
            drain_buf: [ActuatorCommandEnvelope::default(); SHM_DRAIN_BATCH],
            pending_commands: [JointCommand::default(); DOF_COUNT],
            preempted_active_stop: false,
            preempted_deenergize: false,
            metrics,
        }
    }

    pub fn master(&self) -> &EtherCatMaster<T> {
        &self.master
    }

    pub fn master_mut(&mut self) -> &mut EtherCatMaster<T> {
        &mut self.master
    }

    pub fn safety_state(&self) -> EStopState {
        self.safety_state
    }

    pub fn watchdog_level(&self) -> WatchdogLevel {
        self.watchdog_level
    }

    pub fn metrics(&self) -> &Arc<EtherCatSafetyMetrics> {
        &self.metrics
    }

    pub fn record_heartbeat(&mut self, seq: u64) -> Result<(), &'static str> {
        let now_ns = self.clock.now_ns();
        self.watchdog.record_heartbeat(now_ns, seq)?;
        self.watchdog_level = WatchdogLevel::Healthy;
        Ok(())
    }

    /// Executa um ciclo determinístico de 1 kHz com **zero alocações no heap** no caminho nominal:
    /// 1. Avalia o watchdog hierárquico (ou sincroniza estado externo de E-stop).
    /// 2. Drena o `ShmActuatorRing` para `self.drain_buf`.
    /// 3. Aplica clamp pré-token incondicional seguido de verificação Ed25519.
    /// 4. Dispara preempção `QuickStop` / `SafeTorqueOff` em caso de watchdog ou telemetria corrompida.
    /// 5. Executa `EtherCatMaster::run_pdo_cycle()` sobre os 33 drives.
    pub fn step_cycle(
        &mut self,
        external_override: Option<(EStopState, WatchdogLevel)>,
        wall_now_ns: i64,
    ) {
        // 1. Watchdog monotônico ou estado sincronizado do SafetyPlaneEngine.
        if let Some((ext_state, ext_wd)) = external_override {
            self.safety_state = ext_state;
            self.watchdog_level = ext_wd;
        } else {
            let now_ns = self.clock.now_ns();
            let eval = self.watchdog.evaluate(now_ns);
            self.watchdog_level = eval.level;
            if let Some(event) = eval.recommended_event {
                if let EStopTransitionOutcome::Transitioned { next, .. } =
                    decide_estop_transition(self.safety_state, event)
                {
                    self.safety_state = next;
                }
            }
        }

        // 2. Drenagem lock-free sem alocação do anel SHM.
        let (drained, corrupt) = self.shm_consumer.drain_into(&mut self.drain_buf);
        if corrupt > 0 {
            self.metrics
                .corrupt_envelopes
                .fetch_add(corrupt as u64, Ordering::Relaxed);
            if let EStopTransitionOutcome::Transitioned { next, .. } =
                decide_estop_transition(self.safety_state, EStopEvent::TelemetryCorrupted)
            {
                self.safety_state = next;
            }
        }

        // 3. Clamp pré-token incondicional -> verificação Ed25519 -> portão de liberação.
        let mut command_updated = false;
        for i in 0..drained {
            let env = self.drain_buf[i];
            self.metrics
                .envelopes_received
                .fetch_add(1, Ordering::Relaxed);

            let eval = evaluate_shm_envelope(
                &env,
                &self.limits,
                self.verifying_key.as_ref(),
                self.safety_state,
                wall_now_ns,
            );
            if eval.any_clamped {
                self.metrics
                    .envelopes_clamped
                    .fetch_add(1, Ordering::Relaxed);
            }
            if eval.fail_closed_triggered {
                self.metrics
                    .envelopes_rejected
                    .fetch_add(1, Ordering::Relaxed);
                if let EStopTransitionOutcome::Transitioned { next, .. } =
                    decide_estop_transition(self.safety_state, EStopEvent::TelemetryCorrupted)
                {
                    self.safety_state = next;
                }
                continue;
            }
            if eval.released_to_ethercat {
                let idx = eval.joint_id as usize;
                self.pending_commands[idx] = JointCommand {
                    target_position_rad: eval.clamped_position_rad as f32,
                    target_velocity_rad_s: eval.clamped_velocity_rad_s as f32,
                    target_torque_nm: eval.clamped_torque_nm as f32,
                    mode: OperationMode::from_i8(env.operation_mode),
                };
                command_updated = true;
                self.metrics
                    .envelopes_approved
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics
                    .envelopes_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        // 4. Preempção autônoma da barreira EtherCAT quando em ActiveStop ou DeEnergized.
        match self.safety_state {
            EStopState::Nominal => {}
            EStopState::ActiveStop | EStopState::StablePosture => {
                if !self.preempted_active_stop {
                    for cmd in &mut self.pending_commands {
                        cmd.target_torque_nm = 0.0;
                        cmd.target_velocity_rad_s = 0.0;
                    }
                    self.master.trigger_barrier_preemption(
                        "safety-daemon-active-stop",
                        SafeStopMode::QuickStop,
                        "ActiveStop/watchdog -> QuickStop em todos os 33 drives",
                    );
                    self.preempted_active_stop = true;
                    self.metrics
                        .preemptions_triggered
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            EStopState::DeEnergized => {
                if !self.preempted_deenergize {
                    for cmd in &mut self.pending_commands {
                        cmd.target_torque_nm = 0.0;
                        cmd.target_velocity_rad_s = 0.0;
                    }
                    self.master.trigger_barrier_preemption(
                        "safety-daemon-deenergized",
                        SafeStopMode::SafeTorqueOff,
                        "DeEnergized certificado -> SafeTorqueOff em todos os 33 drives",
                    );
                    self.preempted_active_stop = true;
                    self.preempted_deenergize = true;
                    self.metrics
                        .preemptions_triggered
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // 5. Encaminha comandos aprovados e clamped para o EtherCatMaster e executa ciclo PDO 1 kHz.
        if command_updated
            && allows_actuation(self.safety_state)
            && self.master.barrier().is_energize_permitted()
        {
            let _ = self.master.set_commands(self.pending_commands);
        }

        let wkc = match self.master.run_pdo_cycle() {
            Ok(report) => report.reconciled_wkc,
            Err(_) => {
                self.metrics
                    .preemptions_triggered
                    .fetch_add(1, Ordering::Relaxed);
                self.master.last_ring_report().reconciled_wkc
            }
        };

        // 6. Publica telemetria atômica lock-free.
        self.metrics.cycles_executed.fetch_add(1, Ordering::Release);
        self.metrics
            .all_drives_operational
            .store(self.master.all_drives_operational(), Ordering::Release);
        self.metrics
            .all_drives_safe
            .store(self.master.all_drives_safe(), Ordering::Release);
        self.metrics
            .last_safety_state
            .store(encode_estop_state(self.safety_state), Ordering::Release);
        self.metrics.last_watchdog_level.store(
            encode_watchdog_level(self.watchdog_level),
            Ordering::Release,
        );
        self.metrics.last_wkc.store(wkc, Ordering::Release);
    }
}

/// Inicia a thread dedicada de 1 kHz fixada no núcleo de CPU isolado (`affinity.rs`)
/// executando o `EtherCatSafetyLoop<InMemoryRedundantRing>`.
pub fn spawn_pinned_ethercat_thread(
    target_core: usize,
    mut loop_runner: EtherCatSafetyLoop<InMemoryRedundantRing>,
    state_provider: Arc<dyn Fn() -> (EStopState, WatchdogLevel) + Send + Sync>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("arkhe-ethercat-rt".into())
        .spawn(move || {
            let _ = pin_current_thread_to_cpu(target_core);
            while !shutdown.load(Ordering::Acquire) {
                let wall_now_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
                    .unwrap_or(0);
                let (state, wd) = state_provider();
                loop_runner.step_cycle(Some((state, wd)), wall_now_ns);
                thread::sleep(Duration::from_millis(1));
            }
        })
        .expect("falha ao iniciar thread RT EtherCAT no arkhe-safety-daemon")
}
