//! Snapshots de telemetria de 33 DOF e caixa postal sem bloqueio (`NonBlockingBusMailbox`)
//! para troca de comandos e telemetria entre o mestre RT e consumidores (kernel / Python).

use crate::actuators::{JointCommand, JointFeedback, JointId, DOF_COUNT};
use crate::ring::{RingCycleReport, TransportMode};
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Capacidade fixa do buffer circular de evidências de falha de anel (zero alocação no laço RT).
pub const EVIDENCE_RING_CAPACITY: usize = 64;
/// Período nominal de 1 kHz em microssegundos.
pub const NOMINAL_CYCLE_PERIOD_US: u64 = 1_000;
/// Orçamento máximo de jitter em nanossegundos (100 µs).
pub const MAX_JITTER_BUDGET_NS: u64 = 100_000;
/// Tamanho máximo em bytes para o identificador de transporte em [`RtTelemetryState`].
pub const MAX_TRANSPORT_KIND_BYTES: usize = 64;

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
    pub transport_kind_bytes: [u8; MAX_TRANSPORT_KIND_BYTES],
    pub transport_kind_len: u8,
    pub hardware_connected: bool,
    pub watchdog_stage: WatchdogStage,
    pub ring: RingCycleReport,
    pub upper_ring: RingCycleReport,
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

/// Codifica o identificador textual de transporte em buffer de tamanho fixo para uso sem alocação no laço RT.
pub fn encode_transport_kind(kind: &str) -> ([u8; MAX_TRANSPORT_KIND_BYTES], u8) {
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
