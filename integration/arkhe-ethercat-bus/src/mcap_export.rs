//! Contratos de gravação e exportação determinística de telemetria robótica em MCAP v0
//! com schemas Foxglove (`foxglove.JointStates`, `foxglove.Imu` e `/arkhe/safety_state`),
//! executando fora do caminho crítico RT de 1 kHz via snapshots lock-free (`TelemetrySeqlock`).

use crate::actuators::DOF_COUNT;
use crate::telemetry::{BusTelemetrySnapshot, TelemetrySeqlock};
use arkhe_safety_core::{HardwareEStopState, SafetyPlane33Dof};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Bytes mágicos canônicos do contêiner MCAP v0 (`\x89MCAP0\r\n`), presentes no início e no fim.
pub const MCAP_MAGIC: [u8; 8] = [0x89, b'M', b'C', b'A', b'P', 0x30, b'\r', b'\n'];

/// Perfil MCAP gravado no cabeçalho do contêiner.
pub const MCAP_PROFILE: &str = "ros2";

/// Identificador da biblioteca gravadora no cabeçalho MCAP.
pub const MCAP_LIBRARY: &str = "arkhe-ethercat-bus/0.1.0";

/// Tópico canônico de estado das 33 juntas (`foxglove.JointStates`).
pub const TOPIC_JOINT_STATES: &str = "/joint_states";

/// Tópico canônico de telemetria inercial/proprioceptiva (`foxglove.Imu`).
pub const TOPIC_IMU: &str = "/imu";

/// Tópico canônico do estado do `SafetyPlane33Dof` (`/arkhe/safety_state`).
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

/// Espelho serializável e sem alocação de `FusedProprioceptiveState` (`arkhe-perception`)
/// para exportação determinística de telemetria IMU fora do laço RT de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ProprioceptiveImuSnapshot {
    pub sequence: u64,
    pub imu_timestamp_ns: u64,
    pub capture_to_timestamp_ns: u64,
    pub fused_at_ns: u64,
    pub cycle_latency_ns: u64,
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub vz_mps: f64,
    pub accel_norm_mps2: f64,
    pub covariance_trace: f64,
    pub vision_timestamp_ns: u64,
    pub vision_obstacle_count: u32,
    pub nearest_obstacle_distance_m: f64,
    pub flags: u64,
}

impl ProprioceptiveImuSnapshot {
    /// Valida se todos os campos contínuos essenciais da IMU são finitos.
    pub fn is_finite(&self) -> bool {
        self.roll_rad.is_finite()
            && self.pitch_rad.is_finite()
            && self.yaw_rad.is_finite()
            && self.vx_mps.is_finite()
            && self.vy_mps.is_finite()
            && self.vz_mps.is_finite()
            && self.accel_norm_mps2.is_finite()
            && self.covariance_trace.is_finite()
    }
}

/// Snapshot serializável do estado do [`SafetyPlane33Dof`] e erros de WKC do barramento.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPlaneTelemetryState {
    pub watchdog_stage: String,
    pub estop_active: bool,
    pub de_energized_latched: bool,
    pub audit_ring_full_latched: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub wkc_errors: u64,
}

impl SafetyPlaneTelemetryState {
    /// Captura o estado observável atual de um [`SafetyPlane33Dof`] somado ao contador de erros WKC.
    pub fn from_safety_plane(plane: &SafetyPlane33Dof, wkc_errors: u64) -> Self {
        let core = plane.core();
        Self {
            watchdog_stage: core.stage().as_str().to_string(),
            estop_active: core.estop_state() == HardwareEStopState::Tripped,
            de_energized_latched: core.is_de_energized_latched(),
            audit_ring_full_latched: core.audit_ring_full_latched(),
            authority_violations: core.authority_violations(),
            clamp_activations: core.clamp_activations(),
            wkc_errors,
        }
    }
}

/// Pacote completo de telemetria capturado fora do hot-path RT de 1 kHz para gravação MCAP
/// ou publicação read-only na ponte ROS 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySampleBundle {
    pub log_time_ns: u64,
    pub publish_time_ns: u64,
    pub bus: BusTelemetrySnapshot,
    pub imu: Option<ProprioceptiveImuSnapshot>,
    pub safety: SafetyPlaneTelemetryState,
}

impl TelemetrySampleBundle {
    /// Materializa um [`TelemetrySampleBundle`] a partir de um [`TelemetrySeqlock`] lock-free
    /// fora da thread RT de 1 kHz, combinando o snapshot do barramento, IMU e `SafetyPlane33Dof`.
    pub fn from_seqlock(
        seqlock: &TelemetrySeqlock,
        imu: Option<ProprioceptiveImuSnapshot>,
        safety_plane: &SafetyPlane33Dof,
        wkc_errors: u64,
        log_time_ns: u64,
    ) -> Self {
        let bus = seqlock.read().into_snapshot();
        let safety = SafetyPlaneTelemetryState::from_safety_plane(safety_plane, wkc_errors);
        Self {
            log_time_ns,
            publish_time_ns: log_time_ns,
            bus,
            imu,
            safety,
        }
    }
}

/// Carimbo temporal compatível com schemas Foxglove (`sec` + `nsec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoxgloveTimestamp {
    pub sec: u32,
    pub nsec: u32,
}

impl FoxgloveTimestamp {
    /// Converte um timestamp monotônico em nanossegundos para `(sec, nsec)`.
    pub fn from_nanos(timestamp_ns: u64) -> Self {
        Self {
            sec: (timestamp_ns / 1_000_000_000) as u32,
            nsec: (timestamp_ns % 1_000_000_000) as u32,
        }
    }
}

/// Quatérnio unitário compatível com `foxglove.Quaternion`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveQuaternion {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub w: f64,
}

/// Vetor tridimensional compatível com `foxglove.Vector3`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveVector3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

/// Mensagem serializada no canal `foxglove.JointStates` (`/joint_states`) para os 33 DOF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveJointStatesMessage {
    pub timestamp: FoxgloveTimestamp,
    pub cycle_seq: u64,
    pub names: Vec<String>,
    pub positions: Vec<f64>,
    pub velocities: Vec<f64>,
    pub efforts: Vec<f64>,
    pub temperatures_c: Vec<f64>,
    pub error_codes: Vec<u16>,
}

/// Mensagem serializada no canal `foxglove.Imu` (`/imu`) a partir do estado proprioceptivo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoxgloveImuMessage {
    pub timestamp: FoxgloveTimestamp,
    pub frame_id: String,
    pub sequence: u64,
    pub orientation: FoxgloveQuaternion,
    pub linear_velocity_mps: FoxgloveVector3,
    pub accel_norm_mps2: f64,
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub covariance_trace: f64,
    pub flags: u64,
}

/// Mensagem serializada no canal `/arkhe/safety_state` (`arkhe.SafetyPlaneState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPlaneStateMessage {
    pub timestamp: FoxgloveTimestamp,
    pub cycle_seq: u64,
    pub watchdog_stage: String,
    pub estop_active: bool,
    pub de_energized_latched: bool,
    pub audit_ring_full_latched: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub wkc_errors: u64,
    pub reconciled_wkc: u16,
    pub expected_wkc: u16,
    pub energized: bool,
    pub barrier_permitted: bool,
}

/// Resumo determinístico retornado ao finalizar uma gravação MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McapFinalizeSummary {
    pub bytes_written: u64,
    pub message_count: u64,
    pub schema_count: u16,
    pub channel_count: u32,
    pub data_section_crc: u32,
    pub summary_crc: u32,
}

/// Erros fail-closed de gravação ou leitura round-trip do contêiner MCAP v0.
#[derive(Debug, Error)]
pub enum McapExportError {
    #[error("esperadas exatamente {expected} juntas no snapshot, recebidas {actual}")]
    InvalidJointCount { expected: usize, actual: usize },
    #[error("telemetria contém valor não finito (NaN/Inf) em {field}")]
    NonFiniteTelemetry { field: &'static str },
    #[error("falha de serialização JSON de payload MCAP: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("falha de E/S ao gravar contêiner MCAP: {0}")]
    Io(#[from] std::io::Error),
    #[error("contêiner MCAP inválido: {0}")]
    InvalidContainer(String),
    #[error("divergência de CRC-32 na seção {section}: esperado {expected:#010x}, obtido {actual:#010x}")]
    CrcMismatch {
        section: &'static str,
        expected: u32,
        actual: u32,
    },
}

/// Valida que o snapshot de barramento possui exatamente `DOF_COUNT` (33) juntas com valores finitos.
pub fn validate_bus_snapshot_for_export(bus: &BusTelemetrySnapshot) -> Result<(), McapExportError> {
    if bus.joints.len() != DOF_COUNT {
        return Err(McapExportError::InvalidJointCount {
            expected: DOF_COUNT,
            actual: bus.joints.len(),
        });
    }
    for joint in &bus.joints {
        if !joint.position_rad.is_finite()
            || !joint.velocity_rad_s.is_finite()
            || !joint.torque_nm.is_finite()
            || !joint.temperature_c.is_finite()
        {
            return Err(McapExportError::NonFiniteTelemetry {
                field: joint.joint.name(),
            });
        }
    }
    Ok(())
}

/// Contrato de gravação determinística de telemetria fora do caminho crítico RT de 1 kHz.
pub trait TelemetryRecorder {
    /// Registra um snapshot completo (33 juntas, IMU opcional e estado do `SafetyPlane33Dof`).
    fn record_snapshot(&mut self, sample: &TelemetrySampleBundle) -> Result<(), McapExportError>;

    /// Finaliza o contêiner escrevendo índices/resumo, checksums CRC-32 e rodapé canônico.
    fn finalize(self) -> Result<McapFinalizeSummary, McapExportError>;
}
