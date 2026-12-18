//! Snapshots de telemetria de 33 DOF e caixa postal sem bloqueio (`NonBlockingBusMailbox`)
//! para troca de comandos e telemetria entre o mestre RT e consumidores (kernel / Python).

use crate::actuators::{JointCommand, JointFeedback, JointId, DOF_COUNT};
use crate::ring::{RingCycleReport, TransportMode};
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
#[derive(Debug, Clone, Copy, PartialEq)]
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

const TELEMETRY_STATE_WORDS: usize =
    std::mem::size_of::<RtTelemetryState>().div_ceil(std::mem::size_of::<u64>());

const _: () = assert!(
    std::mem::align_of::<RtTelemetryState>() <= std::mem::align_of::<u64>(),
    "RtTelemetryState alignment must fit in u64 words for TelemetrySeqlock"
);

#[inline]
fn pack_rt_telemetry_words(state: RtTelemetryState) -> [u64; TELEMETRY_STATE_WORDS] {
    let mut raw = [0u64; TELEMETRY_STATE_WORDS];
    // SAFETY: `raw` tem alinhamento >= align_of::<RtTelemetryState>() (8 bytes) e
    // tamanho >= size_of::<RtTelemetryState>() em bytes.
    unsafe {
        std::ptr::write(raw.as_mut_ptr().cast::<RtTelemetryState>(), state);
    }
    raw
}

#[inline]
unsafe fn unpack_rt_telemetry_words(raw: &[u64; TELEMETRY_STATE_WORDS]) -> RtTelemetryState {
    // SAFETY: O chamador garante que `raw` contém os bytes consistentes gravados por
    // `pack_rt_telemetry_words` após validação de sequência par do seqlock com `fence(Acquire)`.
    std::ptr::read(raw.as_ptr().cast::<RtTelemetryState>())
}

/// Publicador lock-free baseado em seqlock para [`RtTelemetryState`].
///
/// - Escritor único (thread RT de 1 kHz): incrementa `seq` para ímpar, aplica `fence(Release)`,
///   grava todas as palavras em `AtomicU64` (`Relaxed`) e publica `seq` par com `Ordering::Release`.
/// - Leitores concorrentes (threads IPC não-RT): leem `seq` par com `Ordering::Acquire`,
///   copiam as palavras em `AtomicU64` (`Relaxed`), aplicam `fence(Acquire)` e validam
///   `s1 == s2` antes de materializar [`RtTelemetryState`].
pub struct TelemetrySeqlock {
    seq: AtomicU64,
    words: [AtomicU64; TELEMETRY_STATE_WORDS],
}

impl TelemetrySeqlock {
    /// Cria um novo seqlock inicializado com o estado de telemetria fornecido.
    pub fn new(initial: RtTelemetryState) -> Self {
        let raw = pack_rt_telemetry_words(initial);
        Self {
            seq: AtomicU64::new(0),
            words: core::array::from_fn(|i| AtomicU64::new(raw[i])),
        }
    }

    /// Publica um novo [`RtTelemetryState`] em O(1) sem bloquear nem alocar (chamador único RT).
    #[inline]
    pub fn publish(&self, state: RtTelemetryState) {
        let raw = pack_rt_telemetry_words(state);
        let s = self.seq.load(Ordering::Relaxed);
        self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
        std::sync::atomic::fence(Ordering::Release);
        for (slot, word) in self.words.iter().zip(raw.iter()) {
            slot.store(*word, Ordering::Relaxed);
        }
        self.seq.store(s.wrapping_add(2), Ordering::Release);
    }

    /// Lê um [`RtTelemetryState`] consistente sem bloquear o escritor RT nem alocar no heap.
    #[inline]
    pub fn read(&self) -> RtTelemetryState {
        let mut raw = [0u64; TELEMETRY_STATE_WORDS];
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            for (dst, slot) in raw.iter_mut().zip(self.words.iter()) {
                *dst = slot.load(Ordering::Relaxed);
            }
            std::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                // SAFETY: `s1 == s2` e par após `fence(Acquire)` garante ausência de torn read.
                return unsafe { unpack_rt_telemetry_words(&raw) };
            }
            std::hint::spin_loop();
        }
    }

    /// Retorna o contador atual de sequência do seqlock (sempre par quando estável).
    #[inline]
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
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
