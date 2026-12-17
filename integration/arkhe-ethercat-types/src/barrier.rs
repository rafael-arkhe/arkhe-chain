//! Integração obrigatória com `arkhe-barrier` para concessão mediada antes de
//! energizar servo-drives e preempção imediata com transição para estado seguro
//! e registro `PreemptedUncertain` para reconciliação.

use crate::actuators::DOF_COUNT;
use crate::cia402::{control_bits, Cia402State, RxPdo, TxPdo};
use crate::ring::{RedundantRingTransport, RingCycleReport};
use arkhe_barrier::preempt::{
    preempt_target, Preemption, PreemptionDriver, PreemptionPhase, PreemptionTarget,
    TerminationResult,
};
use arkhe_barrier::{
    admit_mediated, BarrierQualification, Channel, ChannelPolicyBinding, HoldReason, MediatedGrant,
    Release,
};
#[cfg(any(test, feature = "sim-test-only"))]
use arkhe_safety_core::{DualChannelJointSample, UPPER_DOF_COUNT};
use arkhe_safety_core::{
    FsoeAck, FsoeBridgeError, FsoeCommand, FsoePlcBridge, FsoeSafetyFrame, HardwareEStopState,
    SafetyAdmitReceipt, SafetyLayer, SafetyLimits, SafetyVerifyError, SbcBrakeState,
    WATCHDOG_ACTIVE_STOP_MS, WATCHDOG_DE_ENERGIZED_MS, WATCHDOG_GUIDED_FALLING_MS,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Estágios hierárquicos do watchdog de bípede conforme especificação canônica (`CG-4`):
/// - `< 10 ms`: `Nominal`
/// - `>= 10 ms`: `ActiveStop` (parada ativa mantendo equilíbrio, sem corte abrupto de torque)
/// - `>= 500 ms`: `GuidedFalling` (queda controlada amortecida)
/// - `>= 2000 ms` ou postura estável confirmada: `DeEnergized` (STO / desenergização certificada)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogEscalationStage {
    Nominal,
    ActiveStop,
    GuidedFalling,
    DeEnergized,
}

impl WatchdogEscalationStage {
    /// Calcula o estágio hierárquico a partir do tempo sem heartbeat (em ms) e confirmação de postura estável.
    pub const fn from_elapsed_ms(elapsed_ms: u64, stable_posture_confirmed: bool) -> Self {
        Self::from_elapsed_with_thresholds(
            elapsed_ms,
            stable_posture_confirmed,
            WATCHDOG_ACTIVE_STOP_MS,
            WATCHDOG_GUIDED_FALLING_MS,
            WATCHDOG_DE_ENERGIZED_MS,
        )
    }

    /// Calcula o estágio hierárquico usando limiares explícitos (em ms).
    pub const fn from_elapsed_with_thresholds(
        elapsed_ms: u64,
        stable_posture_confirmed: bool,
        active_stop_ms: u64,
        guided_falling_ms: u64,
        de_energized_ms: u64,
    ) -> Self {
        if elapsed_ms >= de_energized_ms
            || (stable_posture_confirmed && elapsed_ms >= active_stop_ms)
        {
            Self::DeEnergized
        } else if elapsed_ms >= guided_falling_ms {
            Self::GuidedFalling
        } else if elapsed_ms >= active_stop_ms {
            Self::ActiveStop
        } else {
            Self::Nominal
        }
    }

    /// Fator multiplicativo determinístico de torque permitido neste estágio.
    pub const fn torque_scale(self) -> f32 {
        match self {
            Self::Nominal => 1.0,
            Self::ActiveStop => 0.5,
            Self::GuidedFalling => 0.25,
            Self::DeEnergized => 0.0,
        }
    }

    /// Fator multiplicativo determinístico de velocidade permitido neste estágio.
    pub const fn velocity_scale(self) -> f32 {
        match self {
            Self::Nominal => 1.0,
            Self::ActiveStop => 0.0,
            Self::GuidedFalling => 0.25,
            Self::DeEnergized => 0.0,
        }
    }
}

/// Modo de parada segura comandado aos 33 drives em caso de preempção ou violação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SafeStopMode {
    /// Parada rápida controlada CiA 402 (`Controlword = 0x0002`).
    QuickStop,
    /// Corte imediato de torque/potência STO (`Controlword = 0x0000`).
    SafeTorqueOff,
}

impl SafeStopMode {
    /// Palavra de controle CiA 402 correspondente ao modo de parada segura.
    pub const fn controlword(self) -> u16 {
        match self {
            Self::QuickStop => control_bits::CMD_QUICK_STOP,
            Self::SafeTorqueOff => control_bits::CMD_DISABLE_VOLTAGE_STO,
        }
    }

    /// Estado CiA 402 esperado após aplicação do comando de parada segura.
    pub const fn expected_state(self) -> Cia402State {
        match self {
            Self::QuickStop => Cia402State::QuickStopActive,
            Self::SafeTorqueOff => Cia402State::SwitchOnDisabled,
        }
    }
}

/// Registro de reconciliação gerado quando efeitos motores em voo são preemptados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationRecord {
    pub cycle_seq: u64,
    pub target_id: String,
    pub stop_mode: SafeStopMode,
    pub reason: String,
    pub requires_reconciliation: bool,
    pub affected_drives: usize,
    pub evidence_digest: [u8; 32],
}

/// Erro de supervisão da barreira ao tentar energizar ou comandar o barramento.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum BarrierError {
    #[error("energização bloqueada pela arkhe-barrier: {reason:?}")]
    Held { reason: HoldReason },
    #[error("barramento em estado preemptado; reconciliação obrigatória antes de reenergizar")]
    PreemptedPendingReconciliation,
    #[error("falha no enlace FSoE com o Safety PLC: {0}")]
    FsoeLinkFault(String),
    #[error("verificação dual-channel ADR-001 falhou: {0}")]
    SafetyVerificationFailed(String),
}

/// Transporte físico de preempção EtherCAT CiA 402 em anéis redundantes.
///
/// Substitui latches simulados em memória por transmissão real de quadros `RxPdo`
/// com `Controlword = 0x0002` (`QuickStop`) ou `Controlword = 0x0000` (`SafeTorqueOff`).
pub trait EtherCatPreemptionTransport: Send + Sync {
    /// Transmite imediatamente um quadro CiA 402 de parada segura para todos os 33 drives
    /// no anel redundante EtherCAT e retorna o relatório reconciliado do ciclo.
    fn transmit_safe_stop(&self, mode: SafeStopMode) -> Result<RingCycleReport, String>;

    /// Consulta a linha física de entrada de E-stop (fail-closed: `true` = acionado).
    fn is_hardware_estop_asserted(&self) -> bool {
        false
    }
}

/// Transporte de preempção real acoplado a um [`RedundantRingTransport`] (ex.: `EtherCrabRedundantRing`).
pub struct RedundantRingPreemptionTransport<T: RedundantRingTransport + Send> {
    ring: Mutex<T>,
    tx_buf: Mutex<[TxPdo; DOF_COUNT]>,
    cycle_seq: AtomicU64,
    last_controlword: AtomicU16,
    frames_transmitted: AtomicU64,
    hw_estop_asserted: AtomicBool,
}

impl<T: RedundantRingTransport + Send> RedundantRingPreemptionTransport<T> {
    /// Cria um transporte de preempção real sobre o anel redundante EtherCAT fornecido.
    pub fn new(ring: T) -> Self {
        Self {
            ring: Mutex::new(ring),
            tx_buf: Mutex::new([TxPdo::default(); DOF_COUNT]),
            cycle_seq: AtomicU64::new(0),
            last_controlword: AtomicU16::new(control_bits::CMD_DISABLE_VOLTAGE_STO),
            frames_transmitted: AtomicU64::new(0),
            hw_estop_asserted: AtomicBool::new(false),
        }
    }

    /// Última `Controlword` CiA 402 transmitida ao barramento físico.
    pub fn last_controlword(&self) -> u16 {
        self.last_controlword.load(Ordering::Acquire)
    }

    /// Quantidade total de quadros CiA 402 de parada segura transmitidos ao barramento.
    pub fn frames_transmitted(&self) -> u64 {
        self.frames_transmitted.load(Ordering::Acquire)
    }

    /// Atualiza o estado observado da linha física de E-stop.
    pub fn set_hardware_estop_asserted(&self, asserted: bool) {
        self.hw_estop_asserted.store(asserted, Ordering::SeqCst);
    }
}

impl<T: RedundantRingTransport + Send> EtherCatPreemptionTransport
    for RedundantRingPreemptionTransport<T>
{
    fn transmit_safe_stop(&self, mode: SafeStopMode) -> Result<RingCycleReport, String> {
        let cw = mode.controlword();
        let rx_stop_frame = [RxPdo {
            controlword: cw,
            target_position_rad: 0.0,
            target_velocity_rad_s: 0.0,
            target_torque_nm: 0.0,
            mode_of_operation: 0,
        }; DOF_COUNT];

        let seq = self.cycle_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let mut ring = self
            .ring
            .lock()
            .map_err(|_| "mutex do anel redundante EtherCAT envenenado".to_string())?;
        let mut tx_buf = self
            .tx_buf
            .lock()
            .map_err(|_| "mutex do buffer TxPdo EtherCAT envenenado".to_string())?;
        let report = ring.exchange_pdo_ring(seq, &rx_stop_frame, &mut tx_buf);
        self.last_controlword.store(cw, Ordering::Release);
        self.frames_transmitted.fetch_add(1, Ordering::AcqRel);
        Ok(report)
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.hw_estop_asserted.load(Ordering::Acquire)
    }
}

/// Transporte fail-closed utilizado quando nenhuma interface física EtherCAT está anexada.
///
/// Recusa confirmar parada silenciosamente em RAM: retorna erro explícito para forçar
/// reconciliação e bloqueio de reenergização.
#[derive(Debug, Default)]
pub struct FailClosedDisconnectedTransport {
    hw_estop_asserted: AtomicBool,
}

impl FailClosedDisconnectedTransport {
    pub fn new() -> Self {
        Self {
            hw_estop_asserted: AtomicBool::new(false),
        }
    }

    pub fn assert_hardware_estop(&self) {
        self.hw_estop_asserted.store(true, Ordering::SeqCst);
    }
}

impl EtherCatPreemptionTransport for FailClosedDisconnectedTransport {
    fn transmit_safe_stop(&self, mode: SafeStopMode) -> Result<RingCycleReport, String> {
        Err(format!(
            "nenhum transporte físico EtherCAT conectado para transmitir Controlword=0x{:04X} ({mode:?})",
            mode.controlword()
        ))
    }

    fn is_hardware_estop_asserted(&self) -> bool {
        self.hw_estop_asserted.load(Ordering::Acquire)
    }
}

/// Ponte FSoE fail-closed padrão quando nenhum Safety PLC físico foi anexado.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedFsoePlcBridge;

impl FsoePlcBridge for FailClosedFsoePlcBridge {
    fn send_safety_command(
        &self,
        _command: FsoeCommand,
        _reason_code: u16,
    ) -> Result<FsoeAck, FsoeBridgeError> {
        Err(FsoeBridgeError::LinkLost)
    }

    fn poll_fsoe_frame(&self) -> Result<FsoeSafetyFrame, FsoeBridgeError> {
        Err(FsoeBridgeError::LinkLost)
    }

    fn last_plc_ack(&self) -> Option<FsoeAck> {
        None
    }

    fn is_sto_confirmed(&self) -> bool {
        true
    }

    fn is_quick_stop_confirmed(&self) -> bool {
        true
    }

    fn hardware_estop_state(&self) -> HardwareEStopState {
        HardwareEStopState::Tripped
    }

    fn sbc_brake_state(&self) -> SbcBrakeState {
        SbcBrakeState::Engaged
    }

    fn request_operator_reset(&self) -> Result<FsoeAck, FsoeBridgeError> {
        Err(FsoeBridgeError::LinkLost)
    }
}

/// Estado interno da ponte FSoE simulada para testes determinísticos e HIL.
#[cfg(any(test, feature = "sim-test-only"))]
#[derive(Debug)]
struct SimulatedFsoeState {
    plc_auth_key: [u8; 32],
    link_alive: bool,
    reject_acks: bool,
    estop: HardwareEStopState,
    sbc_brake: SbcBrakeState,
    quick_stop_active: bool,
    sto_active: bool,
    seq: u64,
    last_ack: Option<FsoeAck>,
    next_frame: FsoeSafetyFrame,
}

/// Ponte FSoE simulada em memória para testes de contrato, costura e HIL.
#[cfg(any(test, feature = "sim-test-only"))]
#[derive(Debug, Clone)]
pub struct SimulatedFsoePlcBridge {
    state: Arc<Mutex<SimulatedFsoeState>>,
}

#[cfg(any(test, feature = "sim-test-only"))]
impl SimulatedFsoePlcBridge {
    pub fn new(plc_auth_key: [u8; 32], now_us: u64) -> Self {
        let mut joints =
            [DualChannelJointSample::nominal_qdd(0, 0.0, 0.0, 0.0, 0.0, now_us); DOF_COUNT];
        for (i, slot) in joints.iter_mut().enumerate() {
            *slot = if i < UPPER_DOF_COUNT {
                DualChannelJointSample::nominal_qdd(i as u8, 8.0, 8.1, 0.05, 0.2, now_us)
            } else {
                DualChannelJointSample::nominal_sea(i as u8, 12.0, 12.2, -0.05, 0.2, now_us)
            };
        }
        let mut frame = FsoeSafetyFrame {
            frame_seq: 1,
            plc_timestamp_us: now_us,
            estop_state: HardwareEStopState::Released,
            sbc_brake: SbcBrakeState::Released,
            joints,
            plc_mac: [0u8; 32],
        };
        frame.authenticate_in_place(&plc_auth_key);
        Self {
            state: Arc::new(Mutex::new(SimulatedFsoeState {
                plc_auth_key,
                link_alive: true,
                reject_acks: false,
                estop: HardwareEStopState::Released,
                sbc_brake: SbcBrakeState::Released,
                quick_stop_active: false,
                sto_active: false,
                seq: 0,
                last_ack: None,
                next_frame: frame,
            })),
        }
    }

    pub fn set_link_alive(&self, alive: bool) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        guard.link_alive = alive;
    }

    pub fn set_reject_acks(&self, reject: bool) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        guard.reject_acks = reject;
    }

    pub fn trip_hardware_estop(&self) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        guard.estop = HardwareEStopState::Tripped;
        guard.sto_active = true;
        guard.sbc_brake = SbcBrakeState::Engaged;
        guard.next_frame.estop_state = HardwareEStopState::Tripped;
        guard.next_frame.sbc_brake = SbcBrakeState::Engaged;
        let key = guard.plc_auth_key;
        guard.next_frame.authenticate_in_place(&key);
    }

    pub fn release_hardware_estop(&self) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        guard.estop = HardwareEStopState::Released;
        guard.next_frame.estop_state = HardwareEStopState::Released;
        let key = guard.plc_auth_key;
        guard.next_frame.authenticate_in_place(&key);
    }

    pub fn set_frame(&self, frame: FsoeSafetyFrame) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        guard.estop = frame.estop_state;
        guard.sbc_brake = frame.sbc_brake;
        guard.next_frame = frame;
    }

    pub fn update_frame_with<F: FnOnce(&mut FsoeSafetyFrame)>(&self, reauthenticate: bool, f: F) {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        f(&mut guard.next_frame);
        guard.estop = guard.next_frame.estop_state;
        guard.sbc_brake = guard.next_frame.sbc_brake;
        if reauthenticate {
            let key = guard.plc_auth_key;
            guard.next_frame.authenticate_in_place(&key);
        }
    }
}

#[cfg(any(test, feature = "sim-test-only"))]
impl FsoePlcBridge for SimulatedFsoePlcBridge {
    fn send_safety_command(
        &self,
        command: FsoeCommand,
        _reason_code: u16,
    ) -> Result<FsoeAck, FsoeBridgeError> {
        let mut guard = self.state.lock().expect("fsoe sim lock");
        if !guard.link_alive {
            return Err(FsoeBridgeError::LinkLost);
        }
        guard.seq = guard.seq.saturating_add(1);
        let confirmed = !guard.reject_acks;
        if confirmed {
            match command {
                FsoeCommand::QuickStop => {
                    guard.quick_stop_active = true;
                    guard.sbc_brake = SbcBrakeState::Engaged;
                }
                FsoeCommand::SafeTorqueOff => {
                    guard.sto_active = true;
                    guard.sbc_brake = SbcBrakeState::Engaged;
                }
                FsoeCommand::NominalEnable => {
                    if guard.estop == HardwareEStopState::Tripped {
                        return Err(FsoeBridgeError::HardwareEStopActive);
                    }
                    guard.quick_stop_active = false;
                    guard.sto_active = false;
                    guard.sbc_brake = SbcBrakeState::Released;
                }
                FsoeCommand::ResetFault => {
                    if guard.estop == HardwareEStopState::Tripped {
                        return Err(FsoeBridgeError::HardwareEStopActive);
                    }
                    guard.quick_stop_active = false;
                    guard.sto_active = false;
                    guard.sbc_brake = SbcBrakeState::Released;
                }
            }
        }
        let ack = FsoeAck {
            plc_seq: guard.seq,
            command,
            confirmed,
            sbc_brake: guard.sbc_brake,
            estop: guard.estop,
            timestamp_us: guard.next_frame.plc_timestamp_us,
            frame_mac: guard.next_frame.plc_mac,
        };
        guard.last_ack = Some(ack);
        Ok(ack)
    }

    fn poll_fsoe_frame(&self) -> Result<FsoeSafetyFrame, FsoeBridgeError> {
        let guard = self.state.lock().expect("fsoe sim lock");
        if !guard.link_alive {
            return Err(FsoeBridgeError::LinkLost);
        }
        Ok(guard.next_frame)
    }

    fn last_plc_ack(&self) -> Option<FsoeAck> {
        self.state.lock().expect("fsoe sim lock").last_ack
    }

    fn is_sto_confirmed(&self) -> bool {
        let guard = self.state.lock().expect("fsoe sim lock");
        !guard.link_alive || guard.sto_active || guard.estop == HardwareEStopState::Tripped
    }

    fn is_quick_stop_confirmed(&self) -> bool {
        let guard = self.state.lock().expect("fsoe sim lock");
        !guard.link_alive || guard.quick_stop_active
    }

    fn hardware_estop_state(&self) -> HardwareEStopState {
        let guard = self.state.lock().expect("fsoe sim lock");
        if !guard.link_alive {
            HardwareEStopState::Tripped
        } else {
            guard.estop
        }
    }

    fn sbc_brake_state(&self) -> SbcBrakeState {
        let guard = self.state.lock().expect("fsoe sim lock");
        if !guard.link_alive {
            SbcBrakeState::Engaged
        } else {
            guard.sbc_brake
        }
    }

    fn request_operator_reset(&self) -> Result<FsoeAck, FsoeBridgeError> {
        self.send_safety_command(FsoeCommand::ResetFault, 0x0080)
    }
}

/// Driver de preempção EtherCAT conectado à `arkhe-barrier` e à ponte FSoE do Safety PLC.
#[derive(Clone)]
pub struct EtherCatPreemptionDriver {
    sto_mode: bool,
    fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
}

impl std::fmt::Debug for EtherCatPreemptionDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtherCatPreemptionDriver")
            .field("sto_mode", &self.sto_mode)
            .field("latched", &self.is_latched())
            .finish()
    }
}

impl EtherCatPreemptionDriver {
    /// Cria um driver de preempção acoplado à ponte FSoE do Safety PLC.
    pub fn new(fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>, mode: SafeStopMode) -> Self {
        Self {
            sto_mode: matches!(mode, SafeStopMode::SafeTorqueOff),
            fsoe_bridge,
        }
    }

    /// Alias explícito para construção com ponte FSoE do Safety PLC.
    pub fn with_fsoe_bridge(
        fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
        mode: SafeStopMode,
    ) -> Self {
        Self::new(fsoe_bridge, mode)
    }

    /// Indica se o comando de parada segura (`QuickStop` ou `SafeTorqueOff`) está confirmado pelo PLC.
    pub fn is_latched(&self) -> bool {
        if self.sto_mode {
            self.fsoe_bridge.is_sto_confirmed()
        } else {
            self.fsoe_bridge.is_quick_stop_confirmed()
        }
    }

    /// Modo de parada configurado para este driver.
    pub fn mode(&self) -> SafeStopMode {
        if self.sto_mode {
            SafeStopMode::SafeTorqueOff
        } else {
            SafeStopMode::QuickStop
        }
    }
}

impl PreemptionDriver for EtherCatPreemptionDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        let cmd = if self.sto_mode {
            FsoeCommand::SafeTorqueOff
        } else {
            FsoeCommand::QuickStop
        };
        match self.fsoe_bridge.send_safety_command(cmd, cmd.controlword()) {
            Ok(ack) if ack.confirmed && ack.command == cmd => TerminationResult::Terminated,
            _ => TerminationResult::Failed(format!("FSoE Safety PLC did not confirm {cmd:?}")),
        }
    }
}

/// Capacidade fixa do buffer circular de registros de reconciliação (evita crescimento ilimitado no heap).
pub const RECONCILIATION_RING_CAPACITY: usize = 64;

/// Buffer circular estático de registros de reconciliação de preempção da barreira.
struct FixedReconciliationRing {
    entries: [Option<ReconciliationRecord>; RECONCILIATION_RING_CAPACITY],
    write_pos: usize,
    total_recorded: usize,
}

impl FixedReconciliationRing {
    fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| None),
            write_pos: 0,
            total_recorded: 0,
        }
    }

    fn push(&mut self, record: ReconciliationRecord) {
        self.entries[self.write_pos] = Some(record);
        self.write_pos = (self.write_pos + 1) % RECONCILIATION_RING_CAPACITY;
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    fn total_recorded(&self) -> usize {
        self.total_recorded
    }

    fn len(&self) -> usize {
        self.total_recorded.min(RECONCILIATION_RING_CAPACITY)
    }

    fn records(&self) -> Vec<ReconciliationRecord> {
        let mut out = Vec::with_capacity(self.len());
        if self.total_recorded < RECONCILIATION_RING_CAPACITY {
            for rec in self.entries[..self.write_pos].iter().flatten() {
                out.push(rec.clone());
            }
        } else {
            for rec in self.entries[self.write_pos..]
                .iter()
                .chain(self.entries[..self.write_pos].iter())
                .flatten()
            {
                out.push(rec.clone());
            }
        }
        out
    }
}

/// Supervisor de barreira que governa a energização e a preempção dos 33 atuadores via FSoE/PLC.
pub struct BarrierSupervisor {
    active_grant: Option<MediatedGrant>,
    fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
    safety_layer: SafetyLayer,
    watchdog_stage: WatchdogEscalationStage,
    last_preemption: Option<Preemption>,
    reconciliation_ring: FixedReconciliationRing,
    pending_reconciliations: usize,
}

impl std::fmt::Debug for BarrierSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BarrierSupervisor")
            .field("has_active_grant", &self.active_grant.is_some())
            .field("watchdog_stage", &self.watchdog_stage)
            .field("sto_confirmed", &self.fsoe_bridge.is_sto_confirmed())
            .field(
                "quick_stop_confirmed",
                &self.fsoe_bridge.is_quick_stop_confirmed(),
            )
            .field(
                "reconciliation_count",
                &self.reconciliation_ring.total_recorded(),
            )
            .field("pending_reconciliations", &self.pending_reconciliations)
            .finish()
    }
}

impl Default for BarrierSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl BarrierSupervisor {
    /// Cria um supervisor fail-closed (sem concessão ativa até mediação explícita).
    ///
    /// Em builds de produção (`--no-default-features`), utiliza [`FailClosedFsoePlcBridge`]
    /// até que uma ponte FSoE física certificada seja injetada via [`Self::with_fsoe_bridge`].
    pub fn new() -> Self {
        let plc_key = [0x42u8; 32];
        #[cfg(any(test, feature = "sim-test-only"))]
        let bridge: Arc<dyn FsoePlcBridge + Send + Sync> =
            Arc::new(SimulatedFsoePlcBridge::new(plc_key, 0));
        #[cfg(not(any(test, feature = "sim-test-only")))]
        let bridge: Arc<dyn FsoePlcBridge + Send + Sync> = Arc::new(FailClosedFsoePlcBridge);
        Self::with_fsoe_bridge(
            bridge,
            SafetyLayer::with_uniform_limits(SafetyLimits::default(), plc_key),
        )
    }

    /// Cria um supervisor conectado diretamente à ponte FSoE do Safety PLC e ao `SafetyLayer`.
    pub fn with_fsoe_bridge(
        fsoe_bridge: Arc<dyn FsoePlcBridge + Send + Sync>,
        safety_layer: SafetyLayer,
    ) -> Self {
        Self {
            active_grant: None,
            fsoe_bridge,
            safety_layer,
            watchdog_stage: WatchdogEscalationStage::Nominal,
            last_preemption: None,
            reconciliation_ring: FixedReconciliationRing::new(),
            pending_reconciliations: 0,
        }
    }

    /// Valida o último quadro FSoE do Safety PLC via `SafetyLayer::verify` antes de liberar atuação.
    pub fn verify_fsoe_actuation(&self, now_us: u64) -> Result<SafetyAdmitReceipt, BarrierError> {
        let frame = self
            .fsoe_bridge
            .poll_fsoe_frame()
            .map_err(|e| BarrierError::FsoeLinkFault(format!("{e:?}")))?;
        self.safety_layer
            .verify(&frame, now_us)
            .map_err(|e: SafetyVerifyError| {
                BarrierError::SafetyVerificationFailed(format!("{e:?}"))
            })
    }

    /// Referência compartilhada à ponte FSoE do Safety PLC.
    pub fn fsoe_bridge(&self) -> Arc<dyn FsoePlcBridge + Send + Sync> {
        Arc::clone(&self.fsoe_bridge)
    }

    /// Retorna o estágio atual do watchdog hierárquico supervisionado pela barreira.
    pub fn watchdog_stage(&self) -> WatchdogEscalationStage {
        self.watchdog_stage
    }

    /// Atualiza monotonicamente o estágio do watchdog hierárquico.
    pub fn update_watchdog_stage(&mut self, stage: WatchdogEscalationStage) {
        if stage > self.watchdog_stage {
            self.watchdog_stage = stage;
        }
    }

    /// Restaura o watchdog para `Nominal` quando ainda não atingiu `DeEnergized`.
    pub fn reset_watchdog_stage(&mut self) {
        if self.watchdog_stage != WatchdogEscalationStage::DeEnergized {
            self.watchdog_stage = WatchdogEscalationStage::Nominal;
        }
    }

    /// Retorna `true` somente quando há concessão mediada válida e nenhuma parada FSoE ativa.
    pub fn is_energize_permitted(&self) -> bool {
        self.active_grant.is_some()
            && !self.fsoe_bridge.is_sto_confirmed()
            && !self.fsoe_bridge.is_quick_stop_confirmed()
            && self.fsoe_bridge.hardware_estop_state() == HardwareEStopState::Released
    }

    /// Retorna a concessão mediada ativa, se houver.
    pub fn active_grant(&self) -> Option<&MediatedGrant> {
        self.active_grant.as_ref()
    }

    /// Retorna o último resultado de preempção da barreira.
    pub fn last_preemption(&self) -> Option<&Preemption> {
        self.last_preemption.as_ref()
    }

    /// Retorna em O(1) o número de preempções pendentes de reconciliação.
    pub fn pending_reconciliations(&self) -> usize {
        self.pending_reconciliations
    }

    /// Retorna em O(1) o total acumulado de preempções registradas desde o início.
    pub fn total_reconciliations(&self) -> usize {
        self.reconciliation_ring.total_recorded()
    }

    /// Histórico limitado (até [`RECONCILIATION_RING_CAPACITY`]) de registros de reconciliação.
    pub fn reconciliation_log(&self) -> Vec<ReconciliationRecord> {
        self.reconciliation_ring.records()
    }

    /// Contagem em O(1) de preempções pendentes de reconciliação explícita de operador.
    pub fn pending_reconciliations_count(&self) -> usize {
        self.pending_reconciliations
    }

    /// Solicita concessão mediada junto à `arkhe-barrier` para energizar os 33 drives.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_energize(
        &mut self,
        effect_id: &[u8],
        channel: Channel,
        binding: Option<&ChannelPolicyBinding>,
        qualification: Option<&BarrierQualification>,
        qualification_key: &[u8; 32],
        observed_engine: [u8; 32],
        observed_binary: [u8; 32],
        now: i64,
    ) -> Result<&MediatedGrant, BarrierError> {
        if self.fsoe_bridge.is_sto_confirmed()
            || self.fsoe_bridge.is_quick_stop_confirmed()
            || self.fsoe_bridge.hardware_estop_state() == HardwareEStopState::Tripped
        {
            return Err(BarrierError::PreemptedPendingReconciliation);
        }

        match admit_mediated(
            effect_id,
            channel,
            binding,
            qualification,
            qualification_key,
            observed_engine,
            observed_binary,
            now,
        ) {
            Release::Mediated(grant) => {
                self.active_grant = Some(*grant);
                self.watchdog_stage = WatchdogEscalationStage::Nominal;
                Ok(self
                    .active_grant
                    .as_ref()
                    .expect("concessão recém-armazenada"))
            }
            Release::Held(reason) => {
                self.active_grant = None;
                Err(BarrierError::Held { reason })
            }
        }
    }

    /// Preempta efeitos motores em voo via `arkhe-barrier`, comanda parada segura FSoE
    /// (`QuickStop = 0x0002` ou `SafeTorqueOff = 0x0000`) confirmada pelo Safety PLC
    /// e registra `PreemptedUncertain` para reconciliação.
    pub fn preempt_in_flight(
        &mut self,
        cycle_seq: u64,
        target_id: impl Into<String>,
        mode: SafeStopMode,
        cause: &str,
    ) -> Preemption {
        let target_id_str = target_id.into();
        let target = PreemptionTarget::Custom(target_id_str.clone());
        let driver =
            EtherCatPreemptionDriver::with_fsoe_bridge(Arc::clone(&self.fsoe_bridge), mode);
        let outcome = preempt_target(&target, PreemptionPhase::PostDispatch, &driver);

        // Revoga imediatamente a concessão ativa ao entrar em preempção.
        self.active_grant = None;
        if mode == SafeStopMode::SafeTorqueOff {
            self.watchdog_stage = WatchdogEscalationStage::DeEnergized;
        }
        self.last_preemption = Some(outcome.clone());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:ETHERCAT:PREEMPT:v1\0");
        hasher.update(&cycle_seq.to_le_bytes());
        hasher.update(target_id_str.as_bytes());
        hasher.update(cause.as_bytes());
        let evidence_digest = *hasher.finalize().as_bytes();

        let requires_reconciliation = outcome.requires_reconciliation();
        if requires_reconciliation {
            self.pending_reconciliations = self.pending_reconciliations.saturating_add(1);
        }

        self.reconciliation_ring.push(ReconciliationRecord {
            cycle_seq,
            target_id: target_id_str,
            stop_mode: mode,
            reason: format!("{cause} | {outcome:?}"),
            requires_reconciliation,
            affected_drives: DOF_COUNT,
            evidence_digest,
        });

        outcome
    }

    /// Conclui a reconciliação explícita de operador após inspeção dos 33 drives,
    /// solicitando reset supervisionado ao Safety PLC via FSoE.
    pub fn acknowledge_reconciliation(&mut self) {
        let _ = self.fsoe_bridge.request_operator_reset();
        self.active_grant = None;
        self.watchdog_stage = WatchdogEscalationStage::Nominal;
        self.pending_reconciliations = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_safety_core::TorqueChannelKind;

    #[test]
    fn watchdog_escalation_uses_canonical_safety_core_thresholds() {
        assert_eq!(
            WatchdogEscalationStage::from_elapsed_ms(0, false),
            WatchdogEscalationStage::Nominal
        );
        assert_eq!(
            WatchdogEscalationStage::from_elapsed_ms(WATCHDOG_ACTIVE_STOP_MS, false),
            WatchdogEscalationStage::ActiveStop
        );
        assert_eq!(
            WatchdogEscalationStage::from_elapsed_ms(WATCHDOG_GUIDED_FALLING_MS, false),
            WatchdogEscalationStage::GuidedFalling
        );
        assert_eq!(
            WatchdogEscalationStage::from_elapsed_ms(WATCHDOG_DE_ENERGIZED_MS, false),
            WatchdogEscalationStage::DeEnergized
        );
        assert_eq!(
            WatchdogEscalationStage::from_elapsed_ms(WATCHDOG_ACTIVE_STOP_MS, true),
            WatchdogEscalationStage::DeEnergized
        );
    }

    #[test]
    fn barrier_supervisor_requires_fsoe_ack_and_safety_layer_verify() {
        let key = [0x31u8; 32];
        let now_us = 100_000;
        let bridge = Arc::new(SimulatedFsoePlcBridge::new(key, now_us));
        let layer = SafetyLayer::with_uniform_limits(SafetyLimits::default(), key);
        let mut supervisor = BarrierSupervisor::with_fsoe_bridge(bridge.clone(), layer);

        let receipt = supervisor
            .verify_fsoe_actuation(now_us + 100)
            .expect("valid FSoE frame must verify");
        assert_eq!(receipt.verified_joints, DOF_COUNT);

        bridge.update_frame_with(true, |frame| {
            frame.joints[4].secondary.kind = TorqueChannelKind::PositionEncoder;
        });
        assert!(supervisor.verify_fsoe_actuation(now_us + 100).is_err());

        let _ = supervisor.preempt_in_flight(1, "arm-0", SafeStopMode::QuickStop, "seam_test");
        let ack = bridge
            .last_plc_ack()
            .expect("PLC must record QuickStop ACK");
        assert_eq!(ack.command, FsoeCommand::QuickStop);
        assert_eq!(ack.command.controlword(), 0x0002);
        assert!(ack.confirmed);
        assert!(bridge.is_quick_stop_confirmed());

        let _ = supervisor.preempt_in_flight(2, "arm-0", SafeStopMode::SafeTorqueOff, "seam_sto");
        let sto_ack = bridge.last_plc_ack().expect("PLC must record STO ACK");
        assert_eq!(sto_ack.command, FsoeCommand::SafeTorqueOff);
        assert_eq!(sto_ack.command.controlword(), 0x0000);
        assert!(bridge.is_sto_confirmed());

        bridge.set_link_alive(false);
        assert!(matches!(
            supervisor.verify_fsoe_actuation(now_us + 100),
            Err(BarrierError::FsoeLinkFault(_))
        ));
    }

    #[test]
    fn fail_closed_fsoe_bridge_never_permits_actuation() {
        let bridge = FailClosedFsoePlcBridge;
        assert!(bridge.is_sto_confirmed());
        assert!(bridge.is_quick_stop_confirmed());
        assert_eq!(bridge.hardware_estop_state(), HardwareEStopState::Tripped);
        assert_eq!(bridge.sbc_brake_state(), SbcBrakeState::Engaged);
        assert!(bridge
            .send_safety_command(FsoeCommand::NominalEnable, 0)
            .is_err());
        assert!(bridge.poll_fsoe_frame().is_err());
        assert!(bridge.request_operator_reset().is_err());
    }

    #[test]
    fn reconciliation_ring_caps_capacity_and_tracks_pending_count_o1() {
        let mut supervisor = BarrierSupervisor::new();
        assert_eq!(supervisor.pending_reconciliations(), 0);
        assert_eq!(supervisor.total_reconciliations(), 0);
        assert!(supervisor.reconciliation_log().is_empty());

        for i in 1..=1_000u64 {
            let outcome = supervisor.preempt_in_flight(
                i,
                "stress-preempt",
                SafeStopMode::QuickStop,
                "teste-ring-capacidade",
            );
            assert!(outcome.requires_reconciliation());
        }

        assert_eq!(supervisor.total_reconciliations(), 1_000);
        assert_eq!(supervisor.pending_reconciliations(), 1_000);
        let records = supervisor.reconciliation_log();
        assert_eq!(records.len(), RECONCILIATION_RING_CAPACITY);
        assert_eq!(
            records.first().unwrap().cycle_seq,
            1_000 - (RECONCILIATION_RING_CAPACITY as u64) + 1
        );
        assert_eq!(records.last().unwrap().cycle_seq, 1_000);

        supervisor.acknowledge_reconciliation();
        assert_eq!(supervisor.pending_reconciliations(), 0);
        assert_eq!(supervisor.total_reconciliations(), 1_000);
    }
}
