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
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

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

/// Driver de preempção EtherCAT conectado à `arkhe-barrier`.
///
/// Ao ser invocado por [`preempt_target`], transmite efetivamente `Controlword = 0x0002`
/// (`QuickStop`) ou `Controlword = 0x0000` (`SafeTorqueOff`) para todos os 33 drives
/// através do transporte físico redundante EtherCAT.
#[derive(Clone)]
pub struct EtherCatPreemptionDriver {
    transport: Arc<dyn EtherCatPreemptionTransport>,
    stop_latched: Arc<AtomicBool>,
    last_controlword: Arc<AtomicU16>,
    transmitted_frames: Arc<AtomicU64>,
    sto_mode: bool,
}

impl fmt::Debug for EtherCatPreemptionDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EtherCatPreemptionDriver")
            .field("latched", &self.is_latched())
            .field("mode", &self.mode())
            .field("last_controlword", &self.last_transmitted_controlword())
            .field("transmitted_frames", &self.transmitted_stop_frames())
            .finish()
    }
}

impl EtherCatPreemptionDriver {
    /// Cria um driver de preempção real vinculado a um transporte físico EtherCAT em anel redundante.
    pub fn with_transport(
        transport: Arc<dyn EtherCatPreemptionTransport>,
        stop_latched: Arc<AtomicBool>,
        mode: SafeStopMode,
    ) -> Self {
        Self {
            transport,
            stop_latched,
            last_controlword: Arc::new(AtomicU16::new(mode.controlword())),
            transmitted_frames: Arc::new(AtomicU64::new(0)),
            sto_mode: matches!(mode, SafeStopMode::SafeTorqueOff),
        }
    }

    /// Cria um driver acoplado a um latch atômico sem transporte físico (apenas testes/simulação).
    #[cfg(any(test, feature = "sim-test-only"))]
    pub fn new(stop_latched: Arc<AtomicBool>, mode: SafeStopMode) -> Self {
        Self::with_transport(
            Arc::new(FailClosedDisconnectedTransport::new()),
            stop_latched,
            mode,
        )
    }

    /// Indica se o latch de parada segura foi disparado pela barreira.
    pub fn is_latched(&self) -> bool {
        self.stop_latched.load(Ordering::SeqCst)
    }

    /// Modo de parada configurado para este driver.
    pub fn mode(&self) -> SafeStopMode {
        if self.sto_mode {
            SafeStopMode::SafeTorqueOff
        } else {
            SafeStopMode::QuickStop
        }
    }

    /// Última `Controlword` CiA 402 enviada ao barramento físico.
    pub fn last_transmitted_controlword(&self) -> u16 {
        self.last_controlword.load(Ordering::Acquire)
    }

    /// Quantidade de quadros CiA 402 efetivamente transmitidos ao barramento físico.
    pub fn transmitted_stop_frames(&self) -> u64 {
        self.transmitted_frames.load(Ordering::Acquire)
    }
}

impl PreemptionDriver for EtherCatPreemptionDriver {
    fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
        let mode = self.mode();
        self.stop_latched.store(true, Ordering::SeqCst);
        match self.transport.transmit_safe_stop(mode) {
            Ok(_) => {
                self.last_controlword
                    .store(mode.controlword(), Ordering::Release);
                self.transmitted_frames.fetch_add(1, Ordering::AcqRel);
                TerminationResult::Terminated
            }
            Err(err) => TerminationResult::Failed(err),
        }
    }
}

/// Supervisor de barreira que governa a energização e a preempção dos 33 atuadores.
pub struct BarrierSupervisor {
    active_grant: Option<MediatedGrant>,
    transport: Arc<dyn EtherCatPreemptionTransport>,
    stop_latched: Arc<AtomicBool>,
    last_preemption: Option<Preemption>,
    reconciliation_log: Vec<ReconciliationRecord>,
}

impl fmt::Debug for BarrierSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BarrierSupervisor")
            .field("energize_permitted", &self.is_energize_permitted())
            .field("stop_latched", &self.stop_latched.load(Ordering::Acquire))
            .field("reconciliation_records", &self.reconciliation_log.len())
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
    pub fn new() -> Self {
        Self::with_transport(Arc::new(FailClosedDisconnectedTransport::new()))
    }

    /// Cria um supervisor conectado diretamente a um transporte físico EtherCAT em anel redundante.
    pub fn with_transport(transport: Arc<dyn EtherCatPreemptionTransport>) -> Self {
        Self {
            active_grant: None,
            transport,
            stop_latched: Arc::new(AtomicBool::new(false)),
            last_preemption: None,
            reconciliation_log: Vec::new(),
        }
    }

    /// Referência compartilhada ao latch atômico de parada segura para leitura no laço RT.
    pub fn stop_latch(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_latched)
    }

    /// Retorna `true` somente quando há concessão mediada válida e nenhuma preempção pendente.
    pub fn is_energize_permitted(&self) -> bool {
        self.active_grant.is_some()
            && !self.stop_latched.load(Ordering::Acquire)
            && !self.transport.is_hardware_estop_asserted()
    }

    /// Retorna a concessão mediada ativa, se houver.
    pub fn active_grant(&self) -> Option<&MediatedGrant> {
        self.active_grant.as_ref()
    }

    /// Retorna o último resultado de preempção da barreira.
    pub fn last_preemption(&self) -> Option<&Preemption> {
        self.last_preemption.as_ref()
    }

    /// Histórico de registros de reconciliação gerados após preempções.
    pub fn reconciliation_log(&self) -> &[ReconciliationRecord] {
        &self.reconciliation_log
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
        if self.stop_latched.load(Ordering::SeqCst) || self.transport.is_hardware_estop_asserted() {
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

    /// Preempta efeitos motores em voo via `arkhe-barrier`, comanda parada segura
    /// (Quick Stop ou STO) no transporte EtherCAT e registra `PreemptedUncertain` para reconciliação.
    pub fn preempt_in_flight(
        &mut self,
        cycle_seq: u64,
        target_id: impl Into<String>,
        mode: SafeStopMode,
        cause: &str,
    ) -> Preemption {
        let target_id_str = target_id.into();
        let target = PreemptionTarget::Custom(target_id_str.clone());
        let driver = EtherCatPreemptionDriver::with_transport(
            Arc::clone(&self.transport),
            Arc::clone(&self.stop_latched),
            mode,
        );
        let outcome = preempt_target(&target, PreemptionPhase::PostDispatch, &driver);

        // Revoga imediatamente a concessão ativa ao entrar em preempção.
        self.active_grant = None;
        self.last_preemption = Some(outcome.clone());

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:ETHERCAT:PREEMPT:v1\0");
        hasher.update(&cycle_seq.to_le_bytes());
        hasher.update(target_id_str.as_bytes());
        hasher.update(cause.as_bytes());
        let evidence_digest = *hasher.finalize().as_bytes();

        self.reconciliation_log.push(ReconciliationRecord {
            cycle_seq,
            target_id: target_id_str,
            stop_mode: mode,
            reason: format!("{cause} | {outcome:?}"),
            requires_reconciliation: outcome.requires_reconciliation(),
            affected_drives: DOF_COUNT,
            evidence_digest,
        });

        outcome
    }

    /// Conclui a reconciliação explícita de operador após inspeção dos 33 drives,
    /// liberando o latch para que uma nova concessão mediada possa ser solicitada.
    pub fn acknowledge_reconciliation(&mut self) {
        if !self.transport.is_hardware_estop_asserted() {
            self.stop_latched.store(false, Ordering::SeqCst);
        }
        self.active_grant = None;
    }
}

#[cfg(test)]
mod seam_tests {
    use super::*;
    use crate::ring::InMemoryRedundantRing;

    #[test]
    fn barrier_supervisor_preemption_enforces_safe_stop_controlword_and_reconciliation() {
        let transport = Arc::new(RedundantRingPreemptionTransport::new(
            InMemoryRedundantRing::new(),
        ));
        let mut supervisor = BarrierSupervisor::with_transport(transport.clone());
        assert!(!supervisor.is_energize_permitted());

        assert_eq!(SafeStopMode::QuickStop.controlword(), 0x0002);
        assert_eq!(SafeStopMode::SafeTorqueOff.controlword(), 0x0000);

        let preemption = supervisor.preempt_in_flight(
            42,
            "seam-dual-channel-fault",
            SafeStopMode::SafeTorqueOff,
            "falha de verificação de torque em canal duplo",
        );
        assert!(preemption.requires_reconciliation());
        assert!(!supervisor.is_energize_permitted());
        assert_eq!(transport.frames_transmitted(), 1);
        assert_eq!(transport.last_controlword(), 0x0000);
        assert_eq!(supervisor.reconciliation_log().len(), 1);
        assert_eq!(
            supervisor.reconciliation_log()[0].stop_mode,
            SafeStopMode::SafeTorqueOff
        );
        assert_eq!(supervisor.reconciliation_log()[0].affected_drives, DOF_COUNT);

        // QuickStop deve transmitir Controlword = 0x0002 ao anel redundante.
        let _ = supervisor.preempt_in_flight(
            43,
            "seam-quick-stop",
            SafeStopMode::QuickStop,
            "parada rápida controlada",
        );
        assert_eq!(transport.frames_transmitted(), 2);
        assert_eq!(transport.last_controlword(), 0x0002);
    }
}
