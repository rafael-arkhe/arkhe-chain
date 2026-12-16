//! Mestre EtherCAT em tempo real com escalonador cíclico PDO de 1 kHz,
//! alocação zero no caminho crítico, supervisão obrigatória `arkhe-barrier`,
//! canal SDO assíncrono e caixa postal sem bloqueio para o runtime cognitivo.

use crate::actuators::{
    ActuatorMap, JointCommand, JointFeedback, JointId, SafetyViolation, DOF_COUNT, LOWER_DOF_COUNT,
    UPPER_DOF_COUNT,
};
use crate::barrier::{
    BarrierError, BarrierSupervisor, ReconciliationRecord, SafeStopMode, WatchdogEscalationStage,
};
use crate::cia402::{control_bits, Cia402State, RxPdo, TxPdo};
use crate::ring::{
    GroupRingCycleReport, RedundantRingTransport, RingCycleReport, RingFaultEvent, RingHealth,
    TransportMode, LOWER_RING_WKC, UPPER_RING_WKC,
};
use crate::sdo::{SdoChannel, SdoError, SdoRequest, SdoResponse};
use arkhe_barrier::preempt::Preemption;
use arkhe_barrier::{BarrierQualification, Channel, ChannelPolicyBinding, MediatedGrant};
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;

/// Capacidade fixa do buffer circular de evidências de falha de anel (zero alocação no laço RT).
pub const EVIDENCE_RING_CAPACITY: usize = 64;
/// Período nominal de 1 kHz em microssegundos.
pub const NOMINAL_CYCLE_PERIOD_US: u64 = 1_000;
/// Orçamento máximo de jitter em nanossegundos (100 µs).
pub const MAX_JITTER_BUDGET_NS: u64 = 100_000;
/// Tamanho máximo em bytes para o identificador de transporte em [`RtTelemetryState`].
pub const MAX_TRANSPORT_KIND_BYTES: usize = 64;

/// Erros retornados pelo mestre EtherCAT.
#[derive(Debug, Clone, PartialEq, Error, Serialize, Deserialize)]
pub enum MasterError {
    #[error("barreira bloqueou energização: {0}")]
    Barrier(#[from] BarrierError),
    #[error("violação de limite físico bloqueada antes da transmissão: {0}")]
    Safety(#[from] SafetyViolation),
    #[error("perda dupla de enlace no anel redundante (WKC reconciliado {reconciled}/{expected})")]
    DoubleLinkLoss { reconciled: u16, expected: u16 },
    #[error("erro no canal SDO: {0}")]
    Sdo(#[from] SdoError),
}

/// Snapshot serializável da telemetria de 33 DOF publicado para o runtime cognitivo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusTelemetrySnapshot {
    pub cycle_seq: u64,
    pub transport_mode: TransportMode,
    pub upper_dof_count: usize,
    pub lower_dof_count: usize,
    pub energized: bool,
    pub barrier_permitted: bool,
    /// Identificador explícito do tipo de transporte (ex.: `"ethercrab-dual-group"`).
    pub transport_kind: String,
    /// Indica se a telemetria provém de hardware físico EtherCAT conectado (sempre `false` em simulação).
    pub hardware_connected: bool,
    /// Estágio atual do watchdog hierárquico (`NOMINAL`, `ACTIVE_STOP`, `GUIDED_FALLING`, `DE_ENERGIZED`).
    pub watchdog_stage: String,
    pub ring: RingCycleReport,
    /// Relatório isolado do anel superior (`UpperBody`, 18 DOF, WKC 54).
    pub upper_ring: RingCycleReport,
    /// Relatório isolado do anel inferior (`LowerBody`, 15 DOF, WKC 45).
    pub lower_ring: RingCycleReport,
    pub last_cycle_duration_ns: u64,
    pub max_jitter_ns: u64,
    pub joints: Vec<JointFeedback>,
    pub fault_events_recorded: usize,
    pub pending_reconciliations: usize,
}

/// Estado de telemetria de tamanho fixo (`Copy`, zero alocação no heap) produzido
/// pela thread RT de 1 kHz e materializado em [`BusTelemetrySnapshot`] fora do caminho crítico.
#[derive(Debug, Clone, Copy)]
pub struct RtTelemetryState {
    pub cycle_seq: u64,
    pub transport_mode: TransportMode,
    pub upper_dof_count: usize,
    pub lower_dof_count: usize,
    pub energized: bool,
    pub barrier_permitted: bool,
    transport_kind_bytes: [u8; MAX_TRANSPORT_KIND_BYTES],
    transport_kind_len: u8,
    pub hardware_connected: bool,
    pub watchdog_stage: WatchdogStage,
    pub ring: RingCycleReport,
    /// Relatório isolado do anel superior (`UpperBody`, 18 DOF, WKC 54).
    pub upper_ring: RingCycleReport,
    /// Relatório isolado do anel inferior (`LowerBody`, 15 DOF, WKC 45).
    pub lower_ring: RingCycleReport,
    pub last_cycle_duration_ns: u64,
    pub max_jitter_ns: u64,
    pub joints: [JointFeedback; DOF_COUNT],
    pub fault_events_recorded: usize,
    pub pending_reconciliations: usize,
}

impl RtTelemetryState {
    /// Retorna o identificador textual do tipo de transporte sem alocação.
    pub fn transport_kind(&self) -> &str {
        let len = (self.transport_kind_len as usize).min(MAX_TRANSPORT_KIND_BYTES);
        std::str::from_utf8(&self.transport_kind_bytes[..len]).unwrap_or("")
    }

    /// Materializa [`BusTelemetrySnapshot`] alocando `Vec`/`String` fora da thread RT.
    pub fn into_snapshot(self) -> BusTelemetrySnapshot {
        BusTelemetrySnapshot {
            cycle_seq: self.cycle_seq,
            transport_mode: self.transport_mode,
            upper_dof_count: self.upper_dof_count,
            lower_dof_count: self.lower_dof_count,
            energized: self.energized,
            barrier_permitted: self.barrier_permitted,
            transport_kind: self.transport_kind().to_string(),
            hardware_connected: self.hardware_connected,
            watchdog_stage: self.watchdog_stage.as_str().to_string(),
            ring: self.ring,
            upper_ring: self.upper_ring,
            lower_ring: self.lower_ring,
            last_cycle_duration_ns: self.last_cycle_duration_ns,
            max_jitter_ns: self.max_jitter_ns,
            joints: self.joints.to_vec(),
            fault_events_recorded: self.fault_events_recorded,
            pending_reconciliations: self.pending_reconciliations,
        }
    }
}

impl From<RtTelemetryState> for BusTelemetrySnapshot {
    fn from(state: RtTelemetryState) -> Self {
        state.into_snapshot()
    }
}

fn encode_transport_kind(kind: &str) -> ([u8; MAX_TRANSPORT_KIND_BYTES], u8) {
    let mut buf = [0u8; MAX_TRANSPORT_KIND_BYTES];
    let mut len = kind.len().min(MAX_TRANSPORT_KIND_BYTES);
    while len > 0 && !kind.is_char_boundary(len) {
        len -= 1;
    }
    buf[..len].copy_from_slice(&kind.as_bytes()[..len]);
    (buf, len as u8)
}

/// Buffer sem bloqueio para troca de comandos e telemetria entre o mestre RT Rust
/// e o runtime cognitivo Python (sem acesso direto a sockets brutos no Python).
#[derive(Debug, Clone)]
pub struct NonBlockingBusMailbox {
    pending_commands: Arc<Mutex<[JointCommand; DOF_COUNT]>>,
    latest_telemetry: Arc<Mutex<[JointFeedback; DOF_COUNT]>>,
    command_dirty: Arc<AtomicBool>,
}

impl Default for NonBlockingBusMailbox {
    fn default() -> Self {
        Self::new()
    }
}

impl NonBlockingBusMailbox {
    /// Cria uma caixa postal pré-alocada com buffers de tamanho fixo para 33 juntas.
    pub fn new() -> Self {
        let initial_feedback = core::array::from_fn(|i| JointFeedback::initial(JointId::ALL[i]));
        Self {
            pending_commands: Arc::new(Mutex::new([JointCommand::default(); DOF_COUNT])),
            latest_telemetry: Arc::new(Mutex::new(initial_feedback)),
            command_dirty: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Publica um conjunto de 33 comandos articulares de forma não bloqueante.
    pub fn try_publish_commands(&self, commands: &[JointCommand; DOF_COUNT]) -> bool {
        let Ok(mut guard) = self.pending_commands.try_lock() else {
            return false;
        };
        *guard = *commands;
        self.command_dirty.store(true, Ordering::Release);
        true
    }

    /// Lê os comandos mais recentes no laço RT sem bloquear nem alocar.
    pub fn try_consume_commands(&self, out: &mut [JointCommand; DOF_COUNT]) -> bool {
        if !self.command_dirty.load(Ordering::Acquire) {
            return false;
        }
        let Ok(guard) = self.pending_commands.try_lock() else {
            return false;
        };
        *out = *guard;
        self.command_dirty.store(false, Ordering::Release);
        true
    }

    /// Publica a telemetria mais recente de 33 DOF produzida pelo laço RT sem bloquear.
    pub fn try_publish_telemetry(&self, feedback: &[JointFeedback; DOF_COUNT]) -> bool {
        let Ok(mut guard) = self.latest_telemetry.try_lock() else {
            return false;
        };
        *guard = *feedback;
        true
    }

    /// Lê o último snapshot de telemetria de 33 DOF sem bloquear o laço RT.
    pub fn try_read_telemetry(&self) -> Option<[JointFeedback; DOF_COUNT]> {
        self.latest_telemetry.try_lock().ok().map(|g| *g)
    }
}

/// Buffer circular estático de eventos de falha do anel (zero alocação no laço RT).
struct FixedEvidenceRing {
    entries: [Option<RingFaultEvent>; EVIDENCE_RING_CAPACITY],
    write_pos: usize,
    total_recorded: usize,
}

impl FixedEvidenceRing {
    const fn new() -> Self {
        Self {
            entries: [None; EVIDENCE_RING_CAPACITY],
            write_pos: 0,
            total_recorded: 0,
        }
    }

    fn push(&mut self, event: RingFaultEvent) {
        self.entries[self.write_pos] = Some(event);
        self.write_pos = (self.write_pos + 1) % EVIDENCE_RING_CAPACITY;
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    fn total_recorded(&self) -> usize {
        self.total_recorded
    }

    fn iter_events(&self) -> Vec<RingFaultEvent> {
        self.entries.iter().flatten().copied().collect()
    }
}

/// Mestre EtherCAT nativo em Rust com anel redundante, supervisão `arkhe-barrier`
/// e escalonador cíclico PDO de 1 kHz livre de alocações dinâmicas.
pub struct EtherCatMaster<T: RedundantRingTransport> {
    transport: T,
    actuator_map: ActuatorMap,
    barrier: BarrierSupervisor,
    sdo_channel: SdoChannel,
    mailbox: NonBlockingBusMailbox,

    // Buffers pré-alocados do laço de tempo real (zero heap allocation por ciclo)
    target_commands: [JointCommand; DOF_COUNT],
    rx_pdo_frame: [RxPdo; DOF_COUNT],
    tx_pdo_frame: [TxPdo; DOF_COUNT],
    feedback: [JointFeedback; DOF_COUNT],
    evidence_ring: FixedEvidenceRing,

    cycle_seq: u64,
    energized: bool,
    safe_stop_mode: SafeStopMode,
    transport_kind_bytes: [u8; MAX_TRANSPORT_KIND_BYTES],
    transport_kind_len: u8,
    hardware_connected: bool,
    watchdog_stage: WatchdogStage,
    external_watchdog_managed: bool,
    last_ring_report: RingCycleReport,
    last_upper_report: RingCycleReport,
    last_lower_report: RingCycleReport,
    last_cycle_duration_ns: u64,
    max_jitter_ns: u64,
    previous_ring_health: RingHealth,
}

impl<T: RedundantRingTransport> EtherCatMaster<T> {
    /// Identificador padrão do transporte simulado em memória.
    pub const SIMULATED_TRANSPORT_KIND: &'static str = "in-memory-simulation";
    /// Identificador canônico do transporte de hardware real em grupos duplos (18 + 15 DOF).
    pub const HARDWARE_TRANSPORT_KIND: &'static str = "ethercrab-dual-group";

    /// Cria um novo mestre EtherCAT em estado seguro (drives desenergizados e fail-closed),
    /// rotulando o transporte como simulação em memória (`hardware_connected = false`).
    pub fn new(transport: T) -> Self {
        Self::with_transport_metadata(transport, Self::SIMULATED_TRANSPORT_KIND, false)
    }

    /// Cria um mestre EtherCAT declarando explicitamente o tipo de transporte e se há hardware físico.
    ///
    /// Por segurança (fail-closed), transportes identificados como simulação nunca podem reportar
    /// `hardware_connected = true`.
    pub fn with_transport_metadata(
        transport: T,
        transport_kind: impl Into<String>,
        hardware_connected: bool,
    ) -> Self {
        let transport_kind = transport_kind.into();
        let hardware_connected = if transport_kind.contains("simulation") {
            false
        } else {
            hardware_connected
        };
        let (transport_kind_bytes, transport_kind_len) = encode_transport_kind(&transport_kind);
        let initial_feedback = core::array::from_fn(|i| JointFeedback::initial(JointId::ALL[i]));
        Self {
            transport,
            actuator_map: ActuatorMap::humanoid_33dof(),
            barrier: BarrierSupervisor::new(),
            sdo_channel: SdoChannel::new(64),
            mailbox: NonBlockingBusMailbox::new(),
            target_commands: [JointCommand::default(); DOF_COUNT],
            rx_pdo_frame: [RxPdo::default(); DOF_COUNT],
            tx_pdo_frame: [TxPdo::default(); DOF_COUNT],
            feedback: initial_feedback,
            evidence_ring: FixedEvidenceRing::new(),
            cycle_seq: 0,
            energized: false,
            safe_stop_mode: SafeStopMode::QuickStop,
            transport_kind_bytes,
            transport_kind_len,
            hardware_connected,
            watchdog_stage: WatchdogStage::Nominal,
            external_watchdog_managed: false,
            last_ring_report: RingCycleReport {
                cycle_seq: 0,
                primary_wkc: 0,
                secondary_wkc: 0,
                reconciled_wkc: 0,
                expected_wkc: crate::ring::EXPECTED_RING_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                upper: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::UpperBody),
                lower: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::LowerBody),
            },
            last_upper_report: RingCycleReport {
                cycle_seq: 0,
                primary_wkc: 0,
                secondary_wkc: 0,
                reconciled_wkc: 0,
                expected_wkc: UPPER_RING_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                upper: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::UpperBody),
                lower: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::LowerBody),
            },
            last_lower_report: RingCycleReport {
                cycle_seq: 0,
                primary_wkc: 0,
                secondary_wkc: 0,
                reconciled_wkc: 0,
                expected_wkc: LOWER_RING_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: false,
                dc_offset_ns: 0,
                upper: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::UpperBody),
                lower: GroupRingCycleReport::initial(crate::actuators::ActuatorGroup::LowerBody),
            },
            last_cycle_duration_ns: 0,
            max_jitter_ns: 0,
            previous_ring_health: RingHealth::Healthy,
        }
    }

    /// Habilita delegação do watchdog hierárquico ao `SafetyMcuEtherCatBridge`,
    /// evitando saltos diretos para `SafeTorqueOff` em falhas transitórias de enlace.
    pub fn set_external_watchdog_managed(&mut self, managed: bool) {
        self.external_watchdog_managed = managed;
    }

    /// Atualiza o estágio atual do watchdog hierárquico reportado na telemetria.
    pub fn set_watchdog_stage(&mut self, stage: WatchdogStage) {
        self.watchdog_stage = stage;
    }

    /// Retorna o estágio atual do watchdog hierárquico.
    pub fn watchdog_stage(&self) -> WatchdogStage {
        self.watchdog_stage
    }

    /// Acesso somente leitura ao mapa de atuadores de 33 DOF.
    pub fn actuator_map(&self) -> &ActuatorMap {
        &self.actuator_map
    }

    /// Acesso ao transporte de anel subjacente (útil para injeção de falhas em testes).
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Acesso ao transporte de anel somente leitura.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Retorna a caixa postal sem bloqueio para integração com a ponte Python/cognitiva.
    pub fn mailbox(&self) -> NonBlockingBusMailbox {
        self.mailbox.clone()
    }

    /// Retorna o supervisor de barreira `arkhe-barrier`.
    pub fn barrier(&self) -> &BarrierSupervisor {
        &self.barrier
    }

    /// Retorna a telemetria mais recente de todas as 33 juntas.
    pub fn feedback(&self) -> &[JointFeedback; DOF_COUNT] {
        &self.feedback
    }

    /// Retorna os 33 comandos articulares alvo atualmente carregados no mestre.
    pub fn target_commands(&self) -> &[JointCommand; DOF_COUNT] {
        &self.target_commands
    }

    /// Retorna o último relatório de ciclo do anel redundante.
    pub fn last_ring_report(&self) -> RingCycleReport {
        self.last_ring_report
    }

    /// Retorna o último relatório isolado do anel superior (`UpperBody`, 18 DOF).
    pub fn last_upper_ring_report(&self) -> RingCycleReport {
        self.last_upper_report
    }

    /// Retorna o último relatório isolado do anel inferior (`LowerBody`, 15 DOF).
    pub fn last_lower_ring_report(&self) -> RingCycleReport {
        self.last_lower_report
    }

    /// Retorna o estágio atual de escalonamento do watchdog hierárquico na barreira.
    pub fn watchdog_escalation_stage(&self) -> WatchdogEscalationStage {
        self.barrier.watchdog_stage()
    }

    /// Restaura o watchdog para `Nominal` ao receber heartbeat válido antes de `DeEnergized`.
    pub fn reset_watchdog(&mut self) {
        self.barrier.reset_watchdog_stage();
    }

    /// Avalia a escalada hierárquica do watchdog (`10 ms` -> `ActiveStop`,
    /// `500 ms` -> `GuidedFalling`, `2000 ms` ou postura estável -> `DeEnergized`).
    pub fn evaluate_watchdog_escalation(
        &mut self,
        elapsed_ms: u64,
        stable_posture_confirmed: bool,
    ) -> WatchdogEscalationStage {
        let stage = WatchdogEscalationStage::from_elapsed_ms(elapsed_ms, stable_posture_confirmed);
        self.apply_watchdog_stage(stage)
    }

    /// Avalia a escalada hierárquica do watchdog com limiares explícitos (em ms).
    pub fn evaluate_watchdog_with_thresholds(
        &mut self,
        elapsed_ms: u64,
        stable_posture_confirmed: bool,
        active_stop_ms: u64,
        guided_falling_ms: u64,
        de_energized_ms: u64,
    ) -> WatchdogEscalationStage {
        let stage = WatchdogEscalationStage::from_elapsed_with_thresholds(
            elapsed_ms,
            stable_posture_confirmed,
            active_stop_ms,
            guided_falling_ms,
            de_energized_ms,
        );
        self.apply_watchdog_stage(stage)
    }

    fn apply_watchdog_stage(&mut self, stage: WatchdogEscalationStage) -> WatchdogEscalationStage {
        self.barrier.update_watchdog_stage(stage);
        let effective = self.barrier.watchdog_stage();
        if effective == WatchdogEscalationStage::DeEnergized && self.barrier.is_energize_permitted()
        {
            self.trigger_barrier_preemption(
                "client-watchdog-timeout",
                SafeStopMode::SafeTorqueOff,
                "watchdog hierárquico atingiu DeEnergized (2000 ms ou postura estável); acionando STO",
            );
        }
        effective
    }
    /// Retorna o maior jitter medido no laço PDO em nanossegundos.
    pub fn max_jitter_ns(&self) -> u64 {
        self.max_jitter_ns
    }

    /// Retorna se todos os 33 drives estão atualmente no estado `OperationEnabled`.
    pub fn all_drives_operational(&self) -> bool {
        self.feedback
            .iter()
            .all(|fb| fb.state == Cia402State::OperationEnabled)
    }

    /// Retorna se todos os 33 drives estão em estado seguro (Quick Stop ou STO/desligado).
    pub fn all_drives_safe(&self) -> bool {
        self.feedback.iter().all(|fb| fb.state.is_safe_state())
    }

    /// Retorna os eventos de falha do anel registrados no buffer de evidências.
    pub fn ring_fault_events(&self) -> Vec<RingFaultEvent> {
        self.evidence_ring.iter_events()
    }

    /// Retorna o log de reconciliações de preempção da barreira.
    pub fn reconciliation_log(&self) -> &[ReconciliationRecord] {
        self.barrier.reconciliation_log()
    }

    /// Conclui a reconciliação explícita de operador após inspeção dos 33 drives.
    pub fn acknowledge_reconciliation(&mut self) {
        self.barrier.acknowledge_reconciliation();
    }

    /// Solicita concessão mediada da `arkhe-barrier` para autorizar a energização dos drives.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_with_barrier(
        &mut self,
        effect_id: &[u8],
        channel: Channel,
        binding: Option<&ChannelPolicyBinding>,
        qualification: Option<&BarrierQualification>,
        qualification_key: &[u8; 32],
        observed_engine: [u8; 32],
        observed_binary: [u8; 32],
        now: i64,
    ) -> Result<&MediatedGrant, MasterError> {
        let grant = self.barrier.authorize_energize(
            effect_id,
            channel,
            binding,
            qualification,
            qualification_key,
            observed_engine,
            observed_binary,
            now,
        )?;
        Ok(grant)
    }

    /// Habilita a sequência CiA 402 até `OperationEnabled` somente se houver concessão
    /// mediada válida da `arkhe-barrier`.
    pub fn request_energize(&mut self) -> Result<(), MasterError> {
        if !self.barrier.is_energize_permitted() {
            return Err(MasterError::Barrier(BarrierError::Held {
                reason: arkhe_barrier::HoldReason::Unmediated,
            }));
        }
        self.energized = true;
        Ok(())
    }

    /// Define os 33 comandos articulares validando limites físicos antes de aceitar no buffer RT.
    pub fn set_commands(&mut self, commands: [JointCommand; DOF_COUNT]) -> Result<(), MasterError> {
        if let Err(violation) = self.actuator_map.validate_all_commands(&commands) {
            self.trigger_barrier_preemption(
                "safety-limit-violation",
                SafeStopMode::QuickStop,
                "comando bloqueado por violação de limite físico",
            );
            return Err(MasterError::Safety(violation));
        }
        self.target_commands = commands;
        Ok(())
    }

    /// Dispara preempção obrigatória via `arkhe-barrier`, comanda Quick Stop ou STO em todos
    /// os 33 drives no próximo ciclo (e imediatamente no estado interno) e registra
    /// `PreemptedUncertain` para reconciliação.
    pub fn trigger_barrier_preemption(
        &mut self,
        target_id: impl Into<String>,
        mode: SafeStopMode,
        cause: &str,
    ) -> Preemption {
        self.energized = false;
        self.safe_stop_mode = mode;
        let outcome = self
            .barrier
            .preempt_in_flight(self.cycle_seq, target_id, mode, cause);

        // Aplica imediatamente o quadro de parada segura nos 33 drives via anel redundante.
        self.apply_safe_stop_frame(mode);
        outcome
    }

    /// Executa um único ciclo PDO determinístico (alvo: 1 kHz, zero alocação no heap).
    pub fn run_pdo_cycle(&mut self) -> Result<RingCycleReport, MasterError> {
        let started = Instant::now();
        self.cycle_seq = self.cycle_seq.saturating_add(1);

        // Consome comandos assíncronos da caixa postal sem bloqueio, se houver.
        let mut incoming = self.target_commands;
        if self.mailbox.try_consume_commands(&mut incoming) {
            if let Err(violation) = self.actuator_map.validate_all_commands(&incoming) {
                self.energized = false;
                self.safe_stop_mode = SafeStopMode::QuickStop;
                self.barrier.preempt_in_flight(
                    self.cycle_seq,
                    "mailbox-command-limit-violation",
                    SafeStopMode::QuickStop,
                    "comando da caixa postal excedeu limite físico",
                );
                self.apply_safe_stop_frame(SafeStopMode::QuickStop);
                return Err(MasterError::Safety(violation));
            }
            self.target_commands = incoming;
        }

        let permitted = self.energized && self.barrier.is_energize_permitted();

        // Monta os 33 quadros RxPDO no buffer pré-alocado.
        for i in 0..DOF_COUNT {
            let cmd = self.target_commands[i];
            let current_state = self.feedback[i].state;
            let controlword = if permitted {
                current_state.next_controlword_toward_operational()
            } else if current_state == Cia402State::OperationEnabled {
                self.safe_stop_mode.controlword()
            } else {
                control_bits::CMD_DISABLE_VOLTAGE_STO
            };

            self.rx_pdo_frame[i] = if permitted && current_state == Cia402State::OperationEnabled {
                RxPdo {
                    controlword,
                    target_position_rad: cmd.target_position_rad,
                    target_velocity_rad_s: cmd.target_velocity_rad_s,
                    target_torque_nm: cmd.target_torque_nm,
                    mode_of_operation: cmd.mode as i8,
                }
            } else {
                RxPdo {
                    controlword,
                    target_position_rad: self.feedback[i].position_rad,
                    target_velocity_rad_s: 0.0,
                    target_torque_nm: 0.0,
                    mode_of_operation: cmd.mode as i8,
                }
            };
        }

        // Troca simultânea nos dois anéis redundantes independentes (`UpperBody` 18 DOF + `LowerBody` 15 DOF).
        let dual_report = self.transport.exchange_dual_ring_report(
            self.cycle_seq,
            &self.rx_pdo_frame,
            &mut self.tx_pdo_frame,
        );
        self.last_upper_report = dual_report.upper;
        self.last_lower_report = dual_report.lower;
        let report = dual_report.aggregate();

        // Decodifica telemetria nos buffers pré-alocados e valida limites térmicos/torque.
        let mut thermal_or_torque_violation: Option<SafetyViolation> = None;
        for i in 0..DOF_COUNT {
            let tx = self.tx_pdo_frame[i];
            let fb = JointFeedback {
                joint: JointId::ALL[i],
                state: tx.state(),
                position_rad: tx.actual_position_rad,
                velocity_rad_s: tx.actual_velocity_rad_s,
                torque_nm: tx.actual_torque_nm,
                temperature_c: tx.temperature_c,
                error_code: tx.error_code,
            };
            self.feedback[i] = fb;
            if thermal_or_torque_violation.is_none() {
                if let Err(v) = self.actuator_map.validate_feedback(&fb) {
                    thermal_or_torque_violation = Some(v);
                }
            }
        }

        // Registra transição de falha de anel no buffer circular fixo (sem alocação).
        if report.health != self.previous_ring_health && report.health != RingHealth::Healthy {
            self.evidence_ring
                .push(RingFaultEvent::from_report(&report));
        }
        self.previous_ring_health = report.health;
        self.last_ring_report = report;

        // Publica telemetria na caixa postal sem bloqueio para o runtime cognitivo.
        let _ = self.mailbox.try_publish_telemetry(&self.feedback);

        // Atualiza métricas de duração e jitter DC.
        let elapsed_ns = started.elapsed().as_nanos() as u64;
        self.last_cycle_duration_ns = elapsed_ns;
        let dc_abs_ns = report.dc_offset_ns.unsigned_abs();
        let cycle_jitter = elapsed_ns.max(dc_abs_ns);
        if cycle_jitter > self.max_jitter_ns {
            self.max_jitter_ns = cycle_jitter;
        }

        // Perda dupla de enlace -> delega ao watchdog hierárquico (SafetyMcuEtherCatBridge)
        // quando gerenciado externamente, ou comanda QuickStop (parada ativa) sem salto abrupto a STO.
        if let RingHealth::DoubleBreakFault {
            reconciled_wkc,
            expected_wkc,
        } = report.health
        {
            if !self.external_watchdog_managed {
                self.energized = false;
                self.safe_stop_mode = SafeStopMode::QuickStop;
                self.barrier.preempt_in_flight(
                    self.cycle_seq,
                    "ring-double-link-loss",
                    SafeStopMode::QuickStop,
                    "perda dupla de enlace no anel redundante EtherCAT (parada ativa)",
                );
                self.apply_safe_stop_frame(SafeStopMode::QuickStop);
            }
            return Err(MasterError::DoubleLinkLoss {
                reconciled: reconciled_wkc,
                expected: expected_wkc,
            });
        }

        // Violação térmica ou de torque observada na telemetria -> parada segura imediata.
        if let Some(violation) = thermal_or_torque_violation {
            self.energized = false;
            self.safe_stop_mode = SafeStopMode::QuickStop;
            self.barrier.preempt_in_flight(
                self.cycle_seq,
                "telemetry-safety-violation",
                SafeStopMode::QuickStop,
                "violação térmica ou de torque detectada na telemetria PDO",
            );
            self.apply_safe_stop_frame(SafeStopMode::QuickStop);
            return Err(MasterError::Safety(violation));
        }

        Ok(report)
    }

    /// Enfileira uma requisição assíncrona SDO para parametrização ou diagnóstico.
    pub fn enqueue_sdo(&self, request: SdoRequest) -> Result<(), MasterError> {
        self.sdo_channel.enqueue(request).map_err(MasterError::Sdo)
    }

    /// Processa até `max_items` requisições SDO pendentes fora do caminho crítico RT.
    pub fn poll_sdo_channel(&mut self, max_items: usize) -> usize {
        let mut processed = 0;
        while processed < max_items {
            let Some(req) = self.sdo_channel.try_pop_request() else {
                break;
            };
            let resp = self.transport.execute_sdo(&req);
            self.sdo_channel.push_response(resp);
            processed += 1;
        }
        processed
    }

    /// Retira a próxima resposta SDO pronta, se disponível.
    pub fn try_pop_sdo_response(&self) -> Option<SdoResponse> {
        self.sdo_channel.try_pop_response()
    }

    /// Retorna se o mestre está atualmente autorizado e com energização solicitada.
    pub fn is_energized(&self) -> bool {
        self.energized
    }

    /// Captura o estado de telemetria de 33 DOF em estrutura `Copy` sem alocações no heap
    /// e com leitura O(1) de `pending_reconciliations`.
    pub fn rt_telemetry_state(&self) -> RtTelemetryState {
        RtTelemetryState {
            cycle_seq: self.cycle_seq,
            transport_mode: self.transport.transport_mode(),
            upper_dof_count: UPPER_DOF_COUNT,
            lower_dof_count: LOWER_DOF_COUNT,
            energized: self.energized,
            barrier_permitted: self.barrier.is_energize_permitted(),
            transport_kind_bytes: self.transport_kind_bytes,
            transport_kind_len: self.transport_kind_len,
            hardware_connected: self.hardware_connected,
            watchdog_stage: self.watchdog_stage,
            ring: self.last_ring_report,
            upper_ring: self.last_upper_report,
            lower_ring: self.last_lower_report,
            last_cycle_duration_ns: self.last_cycle_duration_ns,
            max_jitter_ns: self.max_jitter_ns,
            joints: self.feedback,
            fault_events_recorded: self.evidence_ring.total_recorded(),
            pending_reconciliations: self.barrier.pending_reconciliations_count(),
        }
    }

    /// Produz um snapshot serializável da telemetria de 33 DOF para o runtime cognitivo.
    pub fn telemetry_snapshot(&self) -> BusTelemetrySnapshot {
        self.rt_telemetry_state().into_snapshot()
    }

    /// Envia imediatamente um quadro de parada segura (Quick Stop ou STO) nos 33 drives.
    pub fn send_safe_stop_frame(&mut self, mode: SafeStopMode) {
        self.energized = false;
        self.safe_stop_mode = mode;
        self.apply_safe_stop_frame(mode);
    }

    fn apply_safe_stop_frame(&mut self, mode: SafeStopMode) {
        let cw = mode.controlword();
        for i in 0..DOF_COUNT {
            self.rx_pdo_frame[i] = RxPdo {
                controlword: cw,
                target_position_rad: self.feedback[i].position_rad,
                target_velocity_rad_s: 0.0,
                target_torque_nm: 0.0,
                mode_of_operation: self.target_commands[i].mode as i8,
            };
        }
        let report = self.transport.exchange_pdo_ring(
            self.cycle_seq,
            &self.rx_pdo_frame,
            &mut self.tx_pdo_frame,
        );
        for i in 0..DOF_COUNT {
            let tx = self.tx_pdo_frame[i];
            self.feedback[i] = JointFeedback {
                joint: JointId::ALL[i],
                state: tx.state(),
                position_rad: tx.actual_position_rad,
                velocity_rad_s: tx.actual_velocity_rad_s,
                torque_nm: tx.actual_torque_nm,
                temperature_c: tx.temperature_c,
                error_code: tx.error_code,
            };
        }
        self.last_ring_report = report;
        let _ = self.mailbox.try_publish_telemetry(&self.feedback);
    }
}
