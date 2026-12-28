//! Snapshots de telemetria de 33 DOF e caixa postal sem bloqueio (`NonBlockingBusMailbox`)
//! para troca de comandos e telemetria entre o mestre RT e consumidores (kernel / Python).

use crate::actuators::{JointCommand, JointFeedback, JointId, DOF_COUNT};
use crate::ring::{RingCycleReport, TransportMode};
use arkhe_safety_core::WatchdogStage;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;

/// Capacidade fixa do buffer circular de evidências de falha de anel (zero alocação no laço RT).
pub const EVIDENCE_RING_CAPACITY: usize = 64;
/// Período nominal de 1 kHz em microssegundos.
pub const NOMINAL_CYCLE_PERIOD_US: u64 = 1_000;
/// Orçamento máximo de jitter em nanossegundos (100 µs).
pub const MAX_JITTER_BUDGET_NS: u64 = 100_000;
/// Tamanho máximo em bytes para o identificador de transporte em [`RtTelemetryState`].
pub const MAX_TRANSPORT_KIND_BYTES: usize = 64;

/// Snapshot serializável da telemetria de 33 DOF publicado para o runtime cognitivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

/// Assinatura mágica canônica do container MCAP v0 (`\x89MCAP0\r\n`).
pub const MCAP_MAGIC: [u8; 8] = [0x89, b'M', b'C', b'A', b'P', 0x30, 0x0d, 0x0a];
/// Perfil canônico MCAP gravado no cabeçalho para episódios robóticos determinísticos.
pub const MCAP_PROFILE_ROBOTICS: &str = "arkhe-robotics-mcap-v1";
/// Tópico canônico MCAP/Foxglove e ROS 2 somente-leitura para quadros de telemetria robótica.
pub const DEFAULT_FOXGLOVE_TELEMETRY_TOPIC: &str = "/arkhe/robotics/telemetry_frame";
/// Nome canônico do schema Foxglove/MCAP para [`RoboticsTelemetryFrame`].
pub const DEFAULT_FOXGLOVE_SCHEMA_NAME: &str = "arkhe.robotics.TelemetryFrame.v1";
/// Tópico canônico de estado das 33 juntas (`foxglove.JointStates`).
pub const TOPIC_JOINT_STATES: &str = "/joint_states";
/// Tópico canônico de telemetria inercial/proprioceptiva (`foxglove.Imu`).
pub const TOPIC_IMU: &str = "/imu";
/// Tópico canônico do estado do plano de segurança (`/arkhe/safety_state`).
pub const TOPIC_SAFETY_STATE: &str = "/arkhe/safety_state";
/// Nome do schema Foxglove para estados articulares.
pub const SCHEMA_FOXGLOVE_JOINT_STATES: &str = "foxglove.JointStates";
/// Nome do schema Foxglove para telemetria IMU.
pub const SCHEMA_FOXGLOVE_IMU: &str = "foxglove.Imu";
/// Nome do schema Arkhe para o estado do plano de segurança de 33 DOF.
pub const SCHEMA_ARKHE_SAFETY_STATE: &str = "arkhe.SafetyPlaneState";
/// Codificação de schema utilizada nos registros `Schema` MCAP v0.
pub const MCAP_SCHEMA_ENCODING_JSONSCHEMA: &str = "jsonschema";
/// Codificação de mensagem utilizada nos registros `Channel` MCAP v0.
pub const MCAP_MESSAGE_ENCODING_JSON: &str = "json";
/// Limite máximo padrão de tamanho (64 MiB) para leitura fail-closed de arquivos MCAP v0.
pub const MAX_MCAP_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Política de verificação de integridade CRC-32 na leitura de containers MCAP v0.
///
/// O padrão canônico é [`McapReadPolicy::Strict`] (fail-closed): qualquer campo CRC-32
/// zerado (`0x00000000`) em `DataEnd` ou `Footer` é rejeitado.
/// [`McapReadPolicy::LegacyOptionalCrc`] destina-se exclusivamente à auditoria explícita
/// de gravações MCAP geradas por gravadores externos de terceiros que emitem CRC=0,
/// sinalizando `unverified_crc: true` em [`McapReplaySummary`] e mantendo todas as demais
/// proteções (JSON F0.1, arquivo regular e limite [`MAX_MCAP_FILE_BYTES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum McapReadPolicy {
    /// Política padrão fail-closed: exige CRC-32 IEEE-802.3 diferente de zero e válido.
    #[default]
    Strict,
    /// Política explícita de auditoria legada: permite CRC-32 = 0 emitindo `unverified_crc: true`.
    LegacyOptionalCrc,
}

impl BusTelemetrySnapshot {
    /// Valida fail-closed que todos os campos contínuos de telemetria articular são finitos (sem NaN/Inf).
    pub fn validate_finite(&self) -> Result<(), McapReplayError> {
        for joint in &self.joints {
            if !joint.position_rad.is_finite() {
                return Err(McapReplayError::NonFiniteTelemetry {
                    field: "joints[].position_rad",
                });
            }
            if !joint.velocity_rad_s.is_finite() {
                return Err(McapReplayError::NonFiniteTelemetry {
                    field: "joints[].velocity_rad_s",
                });
            }
            if !joint.torque_nm.is_finite() {
                return Err(McapReplayError::NonFiniteTelemetry {
                    field: "joints[].torque_nm",
                });
            }
            if !joint.temperature_c.is_finite() {
                return Err(McapReplayError::NonFiniteTelemetry {
                    field: "joints[].temperature_c",
                });
            }
        }
        Ok(())
    }
}

/// Quadro canônico de telemetria robótica determinística gravado em MCAP/Foxglove
/// e exposto em modo estritamente somente-leitura pela ponte ROS 2.
///
/// Todos os timestamps são expressos em nanossegundos monotônicos, garantindo
/// reprodutibilidade offline independente de relógio de parede.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoboticsTelemetryFrame {
    /// Identificador determinístico do episódio gravado.
    pub episode_id: String,
    /// Sequência monotônica de ciclo do mestre EtherCAT (1 kHz).
    pub cycle_seq: u64,
    /// Timestamp monotônico de registro do quadro em nanossegundos (`log_time`).
    pub log_time_ns: u64,
    /// Timestamp monotônico de publicação na origem em nanossegundos (`publish_time`).
    pub publish_time_ns: u64,
    /// Snapshot completo de telemetria de 33 DOF, anéis redundantes e estágio do watchdog.
    pub snapshot: BusTelemetrySnapshot,
}

impl RoboticsTelemetryFrame {
    /// Constrói um quadro determinístico a partir de [`BusTelemetrySnapshot`].
    pub fn from_snapshot(
        episode_id: impl Into<String>,
        log_time_ns: u64,
        publish_time_ns: u64,
        snapshot: BusTelemetrySnapshot,
    ) -> Self {
        Self {
            episode_id: episode_id.into(),
            cycle_seq: snapshot.cycle_seq,
            log_time_ns,
            publish_time_ns,
            snapshot,
        }
    }

    /// Materializa um quadro determinístico a partir de [`RtTelemetryState`] fora da thread RT.
    pub fn from_rt_state(
        episode_id: impl Into<String>,
        log_time_ns: u64,
        publish_time_ns: u64,
        state: RtTelemetryState,
    ) -> Self {
        Self::from_snapshot(
            episode_id,
            log_time_ns,
            publish_time_ns,
            state.into_snapshot(),
        )
    }
}

/// Definição canônica de schema e canal MCAP/Foxglove para gravação e replay determinístico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McapChannelSchema {
    /// Identificador numérico do schema MCAP (`>= 1`).
    pub schema_id: u16,
    /// Identificador numérico do canal MCAP (`>= 1`).
    pub channel_id: u16,
    /// Nome do tópico MCAP/Foxglove (deve iniciar com `/`).
    pub topic: String,
    /// Nome qualificado do schema (ex.: `arkhe.robotics.TelemetryFrame.v1`).
    pub schema_name: String,
    /// Codificação da definição de schema (ex.: `jsonschema`).
    pub schema_encoding: String,
    /// Codificação das mensagens do canal (ex.: `json`).
    pub message_encoding: String,
    /// Definição serializada do schema (JSON Schema compatível com Foxglove Studio).
    pub schema_data: String,
}

impl McapChannelSchema {
    /// Retorna o esquema canônico MCAP/Foxglove para [`RoboticsTelemetryFrame`].
    pub fn canonical_robotics_telemetry() -> Self {
        Self {
            schema_id: 1,
            channel_id: 1,
            topic: DEFAULT_FOXGLOVE_TELEMETRY_TOPIC.to_string(),
            schema_name: DEFAULT_FOXGLOVE_SCHEMA_NAME.to_string(),
            schema_encoding: MCAP_SCHEMA_ENCODING_JSONSCHEMA.to_string(),
            message_encoding: MCAP_MESSAGE_ENCODING_JSON.to_string(),
            schema_data: concat!(
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","#,
                r#""title":"RoboticsTelemetryFrame","type":"object","#,
                r#""required":["episode_id","cycle_seq","log_time_ns","publish_time_ns","snapshot"],"#,
                r#""additionalProperties":false,"#,
                r#""properties":{"#,
                r#""episode_id":{"type":"string"},"#,
                r#""cycle_seq":{"type":"integer","minimum":0},"#,
                r#""log_time_ns":{"type":"integer","minimum":0},"#,
                r#""publish_time_ns":{"type":"integer","minimum":0},"#,
                r#""snapshot":{"type":"object"}"#,
                r#"}}"#
            )
            .to_string(),
        }
    }

    /// Retorna o esquema canônico Foxglove para o tópico `/joint_states`.
    pub fn canonical_joint_states() -> Self {
        Self {
            schema_id: 2,
            channel_id: 2,
            topic: TOPIC_JOINT_STATES.to_string(),
            schema_name: SCHEMA_FOXGLOVE_JOINT_STATES.to_string(),
            schema_encoding: MCAP_SCHEMA_ENCODING_JSONSCHEMA.to_string(),
            message_encoding: MCAP_MESSAGE_ENCODING_JSON.to_string(),
            schema_data: concat!(
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","#,
                r#""title":"foxglove.JointStates","type":"object","#,
                r#""required":["timestamp","cycle_seq","names","positions","velocities","efforts"],"#,
                r#""properties":{"#,
                r#""timestamp":{"type":"object"},"#,
                r#""cycle_seq":{"type":"integer"},"#,
                r#""names":{"type":"array","items":{"type":"string"}},"#,
                r#""positions":{"type":"array","items":{"type":"number"}},"#,
                r#""velocities":{"type":"array","items":{"type":"number"}},"#,
                r#""efforts":{"type":"array","items":{"type":"number"}},"#,
                r#""temperatures_c":{"type":"array","items":{"type":"number"}},"#,
                r#""error_codes":{"type":"array","items":{"type":"integer"}}"#,
                r#"}}"#
            )
            .to_string(),
        }
    }

    /// Retorna o esquema canônico Foxglove para o tópico `/imu`.
    pub fn canonical_imu() -> Self {
        Self {
            schema_id: 3,
            channel_id: 3,
            topic: TOPIC_IMU.to_string(),
            schema_name: SCHEMA_FOXGLOVE_IMU.to_string(),
            schema_encoding: MCAP_SCHEMA_ENCODING_JSONSCHEMA.to_string(),
            message_encoding: MCAP_MESSAGE_ENCODING_JSON.to_string(),
            schema_data: concat!(
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","#,
                r#""title":"foxglove.Imu","type":"object","#,
                r#""required":["timestamp","frame_id","sequence","orientation","linear_velocity_mps","accel_norm_mps2"],"#,
                r#""properties":{"#,
                r#""timestamp":{"type":"object"},"#,
                r#""frame_id":{"type":"string"},"#,
                r#""sequence":{"type":"integer"},"#,
                r#""orientation":{"type":"object"},"#,
                r#""linear_velocity_mps":{"type":"object"},"#,
                r#""accel_norm_mps2":{"type":"number"},"#,
                r#""roll_rad":{"type":"number"},"#,
                r#""pitch_rad":{"type":"number"},"#,
                r#""yaw_rad":{"type":"number"},"#,
                r#""covariance_trace":{"type":"number"},"#,
                r#""flags":{"type":"integer"}"#,
                r#"}}"#
            )
            .to_string(),
        }
    }

    /// Retorna o esquema canônico Arkhe para o tópico `/arkhe/safety_state`.
    pub fn canonical_safety_state() -> Self {
        Self {
            schema_id: 4,
            channel_id: 4,
            topic: TOPIC_SAFETY_STATE.to_string(),
            schema_name: SCHEMA_ARKHE_SAFETY_STATE.to_string(),
            schema_encoding: MCAP_SCHEMA_ENCODING_JSONSCHEMA.to_string(),
            message_encoding: MCAP_MESSAGE_ENCODING_JSON.to_string(),
            schema_data: concat!(
                r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","#,
                r#""title":"arkhe.SafetyPlaneState","type":"object","#,
                r#""required":["timestamp","cycle_seq","watchdog_stage","estop_active","wkc_errors"],"#,
                r#""properties":{"#,
                r#""timestamp":{"type":"object"},"#,
                r#""cycle_seq":{"type":"integer"},"#,
                r#""watchdog_stage":{"type":"string"},"#,
                r#""estop_active":{"type":"boolean"},"#,
                r#""de_energized_latched":{"type":"boolean"},"#,
                r#""audit_ring_full_latched":{"type":"boolean"},"#,
                r#""authority_violations":{"type":"integer"},"#,
                r#""clamp_activations":{"type":"integer"},"#,
                r#""wkc_errors":{"type":"integer"},"#,
                r#""reconciled_wkc":{"type":"integer"},"#,
                r#""expected_wkc":{"type":"integer"},"#,
                r#""energized":{"type":"boolean"},"#,
                r#""barrier_permitted":{"type":"boolean"}"#,
                r#"}}"#
            )
            .to_string(),
        }
    }

    /// Retorna os 3 schemas Foxglove/Arkhe canônicos (`/joint_states`, `/imu`, `/arkhe/safety_state`).
    pub fn canonical_foxglove_schemas() -> [Self; 3] {
        [
            Self::canonical_joint_states(),
            Self::canonical_imu(),
            Self::canonical_safety_state(),
        ]
    }
}

/// Resumo determinístico verificável offline de um episódio MCAP gravado ou reproduzido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McapReplaySummary {
    pub episode_id: String,
    pub topic: String,
    pub frame_count: u64,
    pub first_timestamp_ns: u64,
    pub last_timestamp_ns: u64,
    pub first_cycle_seq: u64,
    pub last_cycle_seq: u64,
    /// Digest BLAKE3 determinístico sobre a sequência canônica de quadros gravados/reproduzidos.
    pub frames_digest_blake3: [u8; 32],
    /// Digest BLAKE3 determinístico sobre o fluxo completo de bytes do container MCAP.
    pub container_digest_blake3: [u8; 32],
    /// Indica integridade CRC-32 degradada: `true` somente quando o replay sob
    /// [`McapReadPolicy::LegacyOptionalCrc`] encontrou ao menos um campo CRC-32 zerado (`0`).
    #[serde(default)]
    pub unverified_crc: bool,
}

/// Erros fail-closed de gravação e replay determinístico MCAP/Foxglove.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McapReplayError {
    #[error("assinatura mágica MCAP0 ausente ou inválida")]
    InvalidMagic,
    #[error("registro MCAP truncado ou fora dos limites do buffer")]
    TruncatedRecord,
    #[error("timestamp não monotônico no episódio MCAP: anterior={previous_ns} ns, atual={current_ns} ns")]
    NonMonotonicTimestamp { previous_ns: u64, current_ns: u64 },
    #[error("sequência de ciclo não monotônica no episódio MCAP: anterior={previous_seq}, atual={current_seq}")]
    NonMonotonicCycleSeq { previous_seq: u64, current_seq: u64 },
    #[error("canal MCAP desconhecido ou não registrado: channel_id={channel_id}")]
    UnknownChannel { channel_id: u16 },
    #[error("inconsistência de integridade CRC32 na seção de dados MCAP: esperado=0x{expected:08x}, calculado=0x{actual:08x}")]
    ChecksumMismatch { expected: u32, actual: u32 },
    #[error("contagem de mensagens divergente nas estatísticas MCAP: esperado={expected}, reproduzido={actual}")]
    MessageCountMismatch { expected: u64, actual: u64 },
    #[error("falha de serialização/desserialização de quadro MCAP: {0}")]
    Serialization(String),
    #[error("falha de E/S ao manipular container MCAP: {0}")]
    Io(String),
    #[error(
        "episódio MCAP vazio: ao menos um quadro é obrigatório para finalização determinística"
    )]
    EmptyEpisode,
    #[error("schema/canal MCAP inválido: {0}")]
    InvalidSchema(String),
    #[error("telemetria não finita (NaN/Inf) rejeitada fail-closed no campo {field}")]
    NonFiniteTelemetry { field: &'static str },
    #[error("CRC-32 IEEE-802.3 ausente ou zerado na seção MCAP {section} (fail-closed)")]
    MissingChecksum { section: &'static str },
    #[error("chave JSON duplicada detectada no payload MCAP (violação AACA F0.1): {0}")]
    DuplicateJsonKey(String),
    #[error("arquivo MCAP excede o limite máximo de {max} bytes (observado >= {actual} bytes)")]
    FileTooLarge { actual: u64, max: u64 },
    #[error("caminho MCAP não aponta para um arquivo regular (fail-closed)")]
    NonRegularFile,
    #[error("registro MCAP fora de ordem ou duplicado (opcode=0x{opcode:02x}) na seção esperada '{expected_section}' (fail-closed)")]
    OutOfOrderRecord {
        opcode: u8,
        expected_section: &'static str,
    },
}

/// Contrato de gravador determinístico de episódios robóticos em formato MCAP/Foxglove.
pub trait DeterministicMcapWriter {
    /// Retorna o esquema de canal/tópico associado ao gravador.
    fn channel_schema(&self) -> &McapChannelSchema;

    /// Grava um quadro de telemetria validando monotonicidade de timestamps e `cycle_seq`.
    fn record_frame(&mut self, frame: &RoboticsTelemetryFrame) -> Result<(), McapReplayError>;

    /// Finaliza o container MCAP v0 e retorna os bytes válidos junto ao resumo determinístico.
    fn finish(self) -> Result<(Vec<u8>, McapReplaySummary), McapReplayError>;
}

/// Contrato de leitor/reprodutor offline determinístico de episódios em formato MCAP/Foxglove.
///
/// Invariante estrutural de sequência de seções (fail-closed):
/// `Header` (0x01) -> seção `Data` (`Schema`/`Channel`/`Message`) -> `DataEnd` (0x0F) ->
/// seção `Summary` (`Statistics`) -> `Footer` (0x02) -> magic final (`EOF`).
/// Qualquer registro fora de ordem, duplicado ou injetado após `DataEnd`/`Footer` deve ser
/// rejeitado com [`McapReplayError::OutOfOrderRecord`].
pub trait DeterministicMcapReader {
    /// Valida integridade estrutural, ordem de seções, CRC32 e monotonicidade, reproduzindo todos os quadros e o resumo.
    fn replay_frames(
        &self,
    ) -> Result<(Vec<RoboticsTelemetryFrame>, McapReplaySummary), McapReplayError>;
}

/// Direção estrutural da ponte ROS 2 DDS.
///
/// Por construção existe apenas a variante `ReadOnlyObservability`, impedindo qualquer
/// configuração bidirecional ou canal de escrita de volta aos atuadores e ao laço de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ros2BridgeDirection {
    /// Fluxo estritamente unidirecional de observabilidade (EtherCAT/seqlock -> ROS 2 DDS).
    ReadOnlyObservability,
}

/// Erros fail-closed da ponte ROS 2 estritamente somente-leitura.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Ros2BridgeError {
    #[error("caminho de escrita/comando bloqueado fail-closed na ponte ROS 2 somente-leitura (tópico={topic}): {reason}")]
    WritePathForbidden { topic: String, reason: String },
    #[error("tópico ROS 2 inválido: {topic}")]
    InvalidTopic { topic: String },
    #[error("capacidade da fila bounded da ponte ROS 2 deve ser maior que zero")]
    InvalidQueueCapacity,
    #[error("ponte ROS 2 encerrada")]
    BridgeClosed,
}

/// Métricas operacionais da ponte ROS 2 somente-leitura isolada do laço de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ros2BridgeMetrics {
    /// Quantidade total de quadros aceitos na fila bounded sem bloqueio.
    pub enqueued_frames: u64,
    /// Quantidade total de quadros drenados e publicados pelo worker isolado.
    pub published_frames: u64,
    /// Quantidade total de quadros descartados sob saturação ou contenção para preservar 1 kHz.
    pub dropped_frames: u64,
    /// Quantidade total de tentativas de comando/escrita rejeitadas fail-closed.
    pub rejected_write_attempts: u64,
    /// Capacidade máxima fixa da fila bounded de observabilidade.
    pub queue_capacity: usize,
}

/// Mensagem publicada pela ponte ROS 2 somente-leitura para consumidores de observabilidade.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ros2PublishedMessage {
    pub topic: String,
    pub dds_domain_id: u32,
    pub frame: RoboticsTelemetryFrame,
}

/// Coletor de saída estritamente somente-leitura invocado pelo worker isolado da ponte ROS 2.
pub trait Ros2ReadOnlySink: Send + Sync {
    /// Publica uma mensagem de telemetria já fora da thread RT de 1 kHz.
    fn publish_readonly(&self, message: Ros2PublishedMessage);
}

/// Contrato da ponte opcional ROS 2 DDS estritamente somente-leitura.
///
/// Invariantes estruturais:
/// 1. `direction()` retorna sempre [`Ros2BridgeDirection::ReadOnlyObservability`].
/// 2. `try_enqueue_telemetry()` nunca bloqueia o produtor de 1 kHz: sob saturação descarta
///    o quadro e contabiliza `dropped_frames`.
/// 3. Qualquer tentativa de comando/escrita (`reject_actuator_write`) falha de forma
///    fail-closed com [`Ros2BridgeError::WritePathForbidden`], sem jamais atingir o caminho
///    crítico EtherCAT/MCU.
pub trait ReadOnlyRos2Bridge: Send + Sync {
    /// Direção imutável da ponte (sempre somente-leitura).
    fn direction(&self) -> Ros2BridgeDirection {
        Ros2BridgeDirection::ReadOnlyObservability
    }

    /// Tópico ROS 2 de observabilidade configurado.
    fn topic(&self) -> &str;

    /// Identificador do domínio DDS ROS 2 configurado.
    fn dds_domain_id(&self) -> u32;

    /// Enfileira um quadro de telemetria de forma estritamente não-bloqueante.
    ///
    /// Retorna `true` se o quadro foi aceito na fila bounded ou `false` se foi descartado
    /// por saturação/contenção (incrementando `dropped_frames`).
    fn try_enqueue_telemetry(&self, frame: RoboticsTelemetryFrame) -> bool;

    /// Retorna snapshot atômico das métricas da ponte (`dropped_frames`, etc.).
    fn metrics(&self) -> Ros2BridgeMetrics;

    /// Rejeita fail-closed qualquer tentativa de publicar comando/escrita de volta aos atuadores.
    fn reject_actuator_write(&self, topic: &str, payload: &[u8]) -> Result<(), Ros2BridgeError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::ActuatorGroup;
    use crate::ring::{GroupRingCycleReport, RingHealth};

    fn sample_snapshot() -> BusTelemetrySnapshot {
        let ring = RingCycleReport {
            cycle_seq: 1,
            primary_wkc: 99,
            secondary_wkc: 99,
            reconciled_wkc: 99,
            expected_wkc: 99,
            health: RingHealth::Healthy,
            bidirectional_active: false,
            dc_offset_ns: 0,
            upper: GroupRingCycleReport::initial(ActuatorGroup::UpperBody),
            lower: GroupRingCycleReport::initial(ActuatorGroup::LowerBody),
        };
        BusTelemetrySnapshot {
            cycle_seq: 1,
            transport_mode: TransportMode::InMemorySimulation,
            upper_dof_count: 18,
            lower_dof_count: 15,
            energized: true,
            barrier_permitted: true,
            transport_kind: "in-memory-simulation".to_string(),
            hardware_connected: false,
            watchdog_stage: "NOMINAL".to_string(),
            ring,
            upper_ring: ring,
            lower_ring: ring,
            last_cycle_duration_ns: 10_000,
            max_jitter_ns: 1_000,
            joints: JointId::ALL
                .iter()
                .map(|&id| JointFeedback::initial(id))
                .collect(),
            fault_events_recorded: 0,
            pending_reconciliations: 0,
        }
    }

    #[test]
    fn canonical_foxglove_topics_and_schemas_match_contract() {
        let schemas = McapChannelSchema::canonical_foxglove_schemas();
        assert_eq!(schemas[0].topic, TOPIC_JOINT_STATES);
        assert_eq!(schemas[0].schema_name, SCHEMA_FOXGLOVE_JOINT_STATES);
        assert_eq!(schemas[1].topic, TOPIC_IMU);
        assert_eq!(schemas[1].schema_name, SCHEMA_FOXGLOVE_IMU);
        assert_eq!(schemas[2].topic, TOPIC_SAFETY_STATE);
        assert_eq!(schemas[2].schema_name, SCHEMA_ARKHE_SAFETY_STATE);
    }

    #[test]
    fn bus_telemetry_snapshot_validate_finite_rejects_nan_and_inf() {
        let mut snap = sample_snapshot();
        assert!(snap.validate_finite().is_ok());

        snap.joints[0].position_rad = f32::NAN;
        assert_eq!(
            snap.validate_finite(),
            Err(McapReplayError::NonFiniteTelemetry {
                field: "joints[].position_rad"
            })
        );

        let mut snap_inf = sample_snapshot();
        snap_inf.joints[3].torque_nm = f32::INFINITY;
        assert_eq!(
            snap_inf.validate_finite(),
            Err(McapReplayError::NonFiniteTelemetry {
                field: "joints[].torque_nm"
            })
        );
    }
}
