//! Contrato de gravação offline MCAP v0 compatível com Foxglove Studio para telemetria
//! de 33 DOF (`BusTelemetrySnapshot`), estado proprioceptivo fundido
//! (`FusedProprioceptiveState`) e estado do plano de segurança (`SafetyPlane33Dof`).
//!
//! Este módulo define a interface [`TelemetryRecorder`] e os schemas JSON Schema
//! canônicos consumidos pelo Foxglove Studio, mantendo a ponte ROS 2/DDS adiada
//! até existir nó consumidor real.

use crate::actuators::DOF_COUNT;
use crate::telemetry::BusTelemetrySnapshot;
use arkhe_perception::proprioceptive::FusedProprioceptiveState;
use arkhe_safety_core::{
    canonical_joint_actuator_id, HardwareEStopState, SafetyLimits, SafetyPlane33Dof,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use thiserror::Error;

/// Bytes mágicos oficiais da especificação MCAP v0 (`\x89MCAP0\r\n`).
pub use crate::telemetry::MCAP_MAGIC;
/// Perfil MCAP padrão para mensagens JSON com schemas JSON Schema no Foxglove Studio.
pub const MCAP_PROFILE: &str = "";
/// Identificador da biblioteca gravadora gravado no registro `Header` MCAP v0.
pub const MCAP_LIBRARY: &str = concat!("arkhe-ethercat-bus/", env!("CARGO_PKG_VERSION"));

const OPCODE_HEADER: u8 = 0x01;
const OPCODE_FOOTER: u8 = 0x02;
const OPCODE_SCHEMA: u8 = 0x03;
const OPCODE_CHANNEL: u8 = 0x04;
const OPCODE_MESSAGE: u8 = 0x05;
const OPCODE_STATISTICS: u8 = 0x0B;
const OPCODE_SUMMARY_OFFSET: u8 = 0x0E;
const OPCODE_DATA_END: u8 = 0x0F;

/// Codificação de schema JSON Schema reconhecida nativamente pelo Foxglove Studio.
pub const FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA: &str = "jsonschema";
/// Codificação de payload JSON reconhecida nativamente pelo Foxglove Studio.
pub const FOXGLOVE_MESSAGE_ENCODING_JSON: &str = "json";

/// Tópico canônico do snapshot de telemetria EtherCAT de 33 juntas.
pub const TOPIC_BUS_TELEMETRY: &str = "/arkhe/ethercat/bus_telemetry";
/// Tópico canônico do estado proprioceptivo fundido (`FusedProprioceptiveState`).
pub const TOPIC_PROPRIOCEPTIVE_STATE: &str = "/arkhe/perception/proprioceptive";
/// Tópico canônico do estado do plano de segurança de 33 DOF (`SafetyPlane33Dof`).
pub const TOPIC_SAFETY_PLANE_33DOF: &str = "/arkhe/safety/plane_33dof";

/// Nome canônico do schema Foxglove para [`BusTelemetrySnapshot`].
pub const SCHEMA_NAME_BUS_TELEMETRY: &str = "arkhe.ethercat.BusTelemetrySnapshot";
/// Nome canônico do schema Foxglove para [`ProprioceptiveTelemetryRecord`].
pub const SCHEMA_NAME_PROPRIOCEPTIVE: &str = "arkhe.perception.FusedProprioceptiveState";
/// Nome canônico do schema Foxglove para [`SafetyPlane33DofSnapshot`].
pub const SCHEMA_NAME_SAFETY_PLANE: &str = "arkhe.safety.SafetyPlane33DofState";

/// Identificador de schema MCAP para telemetria de barramento (33 DOF).
pub const SCHEMA_ID_BUS_TELEMETRY: u16 = 1;
/// Identificador de schema MCAP para estado proprioceptivo fundido.
pub const SCHEMA_ID_PROPRIOCEPTIVE: u16 = 2;
/// Identificador de schema MCAP para estado do plano de segurança de 33 DOF.
pub const SCHEMA_ID_SAFETY_PLANE: u16 = 3;

/// Identificador de canal MCAP para telemetria de barramento (33 DOF).
pub const CHANNEL_ID_BUS_TELEMETRY: u16 = 1;
/// Identificador de canal MCAP para estado proprioceptivo fundido.
pub const CHANNEL_ID_PROPRIOCEPTIVE: u16 = 2;
/// Identificador de canal MCAP para estado do plano de segurança de 33 DOF.
pub const CHANNEL_ID_SAFETY_PLANE: u16 = 3;

/// Schema JSON Schema (Draft 7) compatível com Foxglove Studio para [`BusTelemetrySnapshot`].
pub const BUS_TELEMETRY_SCHEMA_JSON: &str = r#"{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "arkhe.ethercat.BusTelemetrySnapshot",
  "type": "object",
  "required": [
    "cycle_seq",
    "transport_mode",
    "upper_dof_count",
    "lower_dof_count",
    "energized",
    "barrier_permitted",
    "transport_kind",
    "hardware_connected",
    "watchdog_stage",
    "ring",
    "upper_ring",
    "lower_ring",
    "last_cycle_duration_ns",
    "max_jitter_ns",
    "joints",
    "fault_events_recorded",
    "pending_reconciliations"
  ],
  "properties": {
    "cycle_seq": { "type": "integer", "minimum": 0 },
    "transport_mode": { "type": "string" },
    "upper_dof_count": { "type": "integer", "const": 18 },
    "lower_dof_count": { "type": "integer", "const": 15 },
    "energized": { "type": "boolean" },
    "barrier_permitted": { "type": "boolean" },
    "transport_kind": { "type": "string" },
    "hardware_connected": { "type": "boolean" },
    "watchdog_stage": { "type": "string" },
    "ring": { "type": "object" },
    "upper_ring": { "type": "object" },
    "lower_ring": { "type": "object" },
    "last_cycle_duration_ns": { "type": "integer", "minimum": 0 },
    "max_jitter_ns": { "type": "integer", "minimum": 0 },
    "joints": {
      "type": "array",
      "minItems": 33,
      "maxItems": 33,
      "items": {
        "type": "object",
        "required": [
          "joint",
          "state",
          "position_rad",
          "velocity_rad_s",
          "torque_nm",
          "temperature_c",
          "error_code"
        ],
        "properties": {
          "joint": { "type": "string" },
          "state": { "type": "string" },
          "position_rad": { "type": "number" },
          "velocity_rad_s": { "type": "number" },
          "torque_nm": { "type": "number" },
          "temperature_c": { "type": "number" },
          "error_code": { "type": "integer", "minimum": 0 }
        }
      }
    },
    "fault_events_recorded": { "type": "integer", "minimum": 0 },
    "pending_reconciliations": { "type": "integer", "minimum": 0 }
  }
}"#;

/// Schema JSON Schema (Draft 7) compatível com Foxglove Studio para [`ProprioceptiveTelemetryRecord`].
pub const PROPRIOCEPTIVE_SCHEMA_JSON: &str = r#"{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "arkhe.perception.FusedProprioceptiveState",
  "type": "object",
  "required": [
    "sequence",
    "imu_timestamp_ns",
    "capture_to_timestamp_ns",
    "fused_at_ns",
    "cycle_latency_ns",
    "roll_rad",
    "pitch_rad",
    "yaw_rad",
    "vx_mps",
    "vy_mps",
    "vz_mps",
    "accel_norm_mps2",
    "covariance_trace",
    "encoder_timestamp_ns",
    "encoder_covariance_trace",
    "vision_timestamp_ns",
    "vision_obstacle_count",
    "nearest_obstacle_distance_m",
    "flags",
    "joint_feedback_timestamp_ns",
    "joint_valid_mask",
    "joint_positions_rad",
    "joint_velocities_rad_s",
    "vision_available",
    "vision_stale",
    "skew_rejected",
    "imu_invalid",
    "joints_available",
    "joints_stale",
    "joints_invalid"
  ],
  "properties": {
    "sequence": { "type": "integer", "minimum": 0 },
    "imu_timestamp_ns": { "type": "integer", "minimum": 0 },
    "capture_to_timestamp_ns": { "type": "integer", "minimum": 0 },
    "fused_at_ns": { "type": "integer", "minimum": 0 },
    "cycle_latency_ns": { "type": "integer", "minimum": 0 },
    "roll_rad": { "type": "number" },
    "pitch_rad": { "type": "number" },
    "yaw_rad": { "type": "number" },
    "vx_mps": { "type": "number" },
    "vy_mps": { "type": "number" },
    "vz_mps": { "type": "number" },
    "accel_norm_mps2": { "type": "number" },
    "covariance_trace": { "type": "number" },
    "encoder_timestamp_ns": { "type": "integer", "minimum": 0 },
    "encoder_covariance_trace": { "type": "number" },
    "vision_timestamp_ns": { "type": "integer", "minimum": 0 },
    "vision_obstacle_count": { "type": "integer", "minimum": 0 },
    "nearest_obstacle_distance_m": { "type": ["number", "null"] },
    "flags": { "type": "integer", "minimum": 0 },
    "joint_feedback_timestamp_ns": { "type": "integer", "minimum": 0 },
    "joint_valid_mask": { "type": "integer", "minimum": 0 },
    "joint_positions_rad": {
      "type": "array",
      "minItems": 33,
      "maxItems": 33,
      "items": { "type": "number" }
    },
    "joint_velocities_rad_s": {
      "type": "array",
      "minItems": 33,
      "maxItems": 33,
      "items": { "type": "number" }
    },
    "vision_available": { "type": "boolean" },
    "vision_stale": { "type": "boolean" },
    "skew_rejected": { "type": "boolean" },
    "imu_invalid": { "type": "boolean" },
    "joints_available": { "type": "boolean" },
    "joints_stale": { "type": "boolean" },
    "joints_invalid": { "type": "boolean" }
  }
}"#;

/// Schema JSON Schema (Draft 7) compatível com Foxglove Studio para [`SafetyPlane33DofSnapshot`].
pub const SAFETY_PLANE_SCHEMA_JSON: &str = r#"{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "arkhe.safety.SafetyPlane33DofState",
  "type": "object",
  "required": [
    "watchdog_stage",
    "watchdog_stage_code",
    "estop_tripped",
    "de_energized_latched",
    "audit_ring_full_latched",
    "authority_violations",
    "clamp_activations",
    "joint_limits"
  ],
  "properties": {
    "watchdog_stage": { "type": "string" },
    "watchdog_stage_code": { "type": "integer", "minimum": 0, "maximum": 3 },
    "estop_tripped": { "type": "boolean" },
    "de_energized_latched": { "type": "boolean" },
    "audit_ring_full_latched": { "type": "boolean" },
    "authority_violations": { "type": "integer", "minimum": 0 },
    "clamp_activations": { "type": "integer", "minimum": 0 },
    "joint_limits": {
      "type": "array",
      "minItems": 33,
      "maxItems": 33,
      "items": {
        "type": "object",
        "required": [
          "joint_index",
          "actuator_id",
          "max_torque_nm",
          "max_velocity_radps",
          "min_position_rad",
          "max_position_rad"
        ],
        "properties": {
          "joint_index": { "type": "integer", "minimum": 0, "maximum": 32 },
          "actuator_id": { "type": "string" },
          "max_torque_nm": { "type": "number" },
          "max_velocity_radps": { "type": "number" },
          "min_position_rad": { "type": "number" },
          "max_position_rad": { "type": "number" }
        }
      }
    }
  }
}"#;

/// Especificação imutável de um canal e schema Foxglove JSON registrados no arquivo MCAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoxgloveSchemaSpec {
    pub schema_id: u16,
    pub channel_id: u16,
    pub topic: &'static str,
    pub schema_name: &'static str,
    pub schema_encoding: &'static str,
    pub message_encoding: &'static str,
    pub schema_json: &'static str,
}

/// Retorna os três schemas canônicos Foxglove JSON registrados pelo exportador MCAP.
pub const fn canonical_foxglove_schemas() -> [FoxgloveSchemaSpec; 3] {
    [
        FoxgloveSchemaSpec {
            schema_id: SCHEMA_ID_BUS_TELEMETRY,
            channel_id: CHANNEL_ID_BUS_TELEMETRY,
            topic: TOPIC_BUS_TELEMETRY,
            schema_name: SCHEMA_NAME_BUS_TELEMETRY,
            schema_encoding: FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA,
            message_encoding: FOXGLOVE_MESSAGE_ENCODING_JSON,
            schema_json: BUS_TELEMETRY_SCHEMA_JSON,
        },
        FoxgloveSchemaSpec {
            schema_id: SCHEMA_ID_PROPRIOCEPTIVE,
            channel_id: CHANNEL_ID_PROPRIOCEPTIVE,
            topic: TOPIC_PROPRIOCEPTIVE_STATE,
            schema_name: SCHEMA_NAME_PROPRIOCEPTIVE,
            schema_encoding: FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA,
            message_encoding: FOXGLOVE_MESSAGE_ENCODING_JSON,
            schema_json: PROPRIOCEPTIVE_SCHEMA_JSON,
        },
        FoxgloveSchemaSpec {
            schema_id: SCHEMA_ID_SAFETY_PLANE,
            channel_id: CHANNEL_ID_SAFETY_PLANE,
            topic: TOPIC_SAFETY_PLANE_33DOF,
            schema_name: SCHEMA_NAME_SAFETY_PLANE,
            schema_encoding: FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA,
            message_encoding: FOXGLOVE_MESSAGE_ENCODING_JSON,
            schema_json: SAFETY_PLANE_SCHEMA_JSON,
        },
    ]
}

/// Erros fail-closed de gravação e validação do exportador offline MCAP v0.
#[derive(Debug, Error)]
pub enum McapExportError {
    /// Falha de entrada/saída ao gravar ou ler o fluxo MCAP.
    #[error("erro de E/S no fluxo MCAP: {0}")]
    Io(#[from] std::io::Error),
    /// Falha de serialização ou desserialização JSON de payload de telemetria.
    #[error("erro de serialização JSON na telemetria MCAP: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Valor de ponto flutuante não finito (`NaN` ou `±∞`) detectado em campo cinemático.
    #[error("telemetria contém valor não finito no campo '{field}'")]
    NonFiniteTelemetry { field: &'static str },
    /// Quantidade de juntas divergente do contrato canônico de 33 DOF.
    #[error("contagem de juntas inválida: esperado {expected}, recebido {actual}")]
    InvalidJointCount { expected: usize, actual: usize },
    /// Tentativa de gravar novos registros após o encerramento do fluxo MCAP.
    #[error("gravador MCAP já foi finalizado; não é permitido gravar novos registros")]
    AlreadyFinished,
    /// Estrutura binária MCAP v0 inválida ou corrompida durante leitura de verificação.
    #[error("formato MCAP v0 inválido: {0}")]
    InvalidMcapFormat(String),
    /// Divergência de CRC-32 na seção de dados ou no rodapé de resumo MCAP.
    #[error("divergência de CRC-32 na seção '{section}': esperado 0x{expected:08x}, calculado 0x{actual:08x}")]
    CrcMismatch {
        section: &'static str,
        expected: u32,
        actual: u32,
    },
}

mod serde_dof33_f32 {
    use super::DOF_COUNT;
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(arr: &[f32; DOF_COUNT], s: S) -> Result<S::Ok, S::Error> {
        arr.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[f32; DOF_COUNT], D::Error> {
        let vec = Vec::<f32>::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<f32>| de::Error::invalid_length(v.len(), &"exatamente 33 elementos"))
    }
}

/// Representação JSON estrita de [`FusedProprioceptiveState`] para gravação MCAP/Foxglove.
///
/// Quando não há obstáculo visível (`nearest_obstacle_distance_m == f64::INFINITY`),
/// o campo é serializado como `null` (`None`) para manter compatibilidade estrita com
/// JSON Schema e reconstruído de volta para `f64::INFINITY` em [`Self::to_fused_state`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProprioceptiveTelemetryRecord {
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
    #[serde(default)]
    pub encoder_timestamp_ns: u64,
    #[serde(default)]
    pub encoder_covariance_trace: f64,
    pub vision_timestamp_ns: u64,
    pub vision_obstacle_count: u32,
    pub nearest_obstacle_distance_m: Option<f64>,
    pub flags: u64,
    pub joint_feedback_timestamp_ns: u64,
    pub joint_valid_mask: u64,
    #[serde(with = "serde_dof33_f32")]
    pub joint_positions_rad: [f32; DOF_COUNT],
    #[serde(with = "serde_dof33_f32")]
    pub joint_velocities_rad_s: [f32; DOF_COUNT],
    pub vision_available: bool,
    pub vision_stale: bool,
    pub skew_rejected: bool,
    pub imu_invalid: bool,
    pub joints_available: bool,
    pub joints_stale: bool,
    pub joints_invalid: bool,
}

impl ProprioceptiveTelemetryRecord {
    /// Constrói um registro JSON válido a partir de [`FusedProprioceptiveState`],
    /// rejeitando fail-closed qualquer campo cinemático não finito.
    pub fn try_from_fused(state: &FusedProprioceptiveState) -> Result<Self, McapExportError> {
        let kinematic_fields = [
            ("roll_rad", state.roll_rad),
            ("pitch_rad", state.pitch_rad),
            ("yaw_rad", state.yaw_rad),
            ("vx_mps", state.vx_mps),
            ("vy_mps", state.vy_mps),
            ("vz_mps", state.vz_mps),
            ("accel_norm_mps2", state.accel_norm_mps2),
            ("covariance_trace", state.covariance_trace),
            ("encoder_covariance_trace", state.encoder_covariance_trace),
        ];
        for (field, value) in kinematic_fields {
            if !value.is_finite() {
                return Err(McapExportError::NonFiniteTelemetry { field });
            }
        }
        if state.joint_positions_rad.iter().any(|v| !v.is_finite()) {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joint_positions_rad",
            });
        }
        if state.joint_velocities_rad_s.iter().any(|v| !v.is_finite()) {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joint_velocities_rad_s",
            });
        }
        let nearest_obstacle_distance_m = if state.nearest_obstacle_distance_m.is_finite() {
            Some(state.nearest_obstacle_distance_m)
        } else if state.nearest_obstacle_distance_m.is_infinite()
            && state.nearest_obstacle_distance_m.is_sign_positive()
        {
            None
        } else {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "nearest_obstacle_distance_m",
            });
        };

        Ok(Self {
            sequence: state.sequence,
            imu_timestamp_ns: state.imu_timestamp_ns,
            capture_to_timestamp_ns: state.capture_to_timestamp_ns,
            fused_at_ns: state.fused_at_ns,
            cycle_latency_ns: state.cycle_latency_ns,
            roll_rad: state.roll_rad,
            pitch_rad: state.pitch_rad,
            yaw_rad: state.yaw_rad,
            vx_mps: state.vx_mps,
            vy_mps: state.vy_mps,
            vz_mps: state.vz_mps,
            accel_norm_mps2: state.accel_norm_mps2,
            covariance_trace: state.covariance_trace,
            encoder_timestamp_ns: state.encoder_timestamp_ns,
            encoder_covariance_trace: state.encoder_covariance_trace,
            vision_timestamp_ns: state.vision_timestamp_ns,
            vision_obstacle_count: state.vision_obstacle_count,
            nearest_obstacle_distance_m,
            flags: state.flags,
            joint_feedback_timestamp_ns: state.joint_feedback_timestamp_ns,
            joint_valid_mask: state.joint_valid_mask,
            joint_positions_rad: state.joint_positions_rad,
            joint_velocities_rad_s: state.joint_velocities_rad_s,
            vision_available: state.vision_available(),
            vision_stale: state.vision_stale(),
            skew_rejected: state.skew_rejected(),
            imu_invalid: state.imu_invalid(),
            joints_available: state.joints_available(),
            joints_stale: state.joints_stale(),
            joints_invalid: state.joints_invalid(),
        })
    }

    /// Reconstrói o [`FusedProprioceptiveState`] canônico a partir do registro exportado.
    pub fn to_fused_state(&self) -> FusedProprioceptiveState {
        FusedProprioceptiveState {
            sequence: self.sequence,
            imu_timestamp_ns: self.imu_timestamp_ns,
            capture_to_timestamp_ns: self.capture_to_timestamp_ns,
            fused_at_ns: self.fused_at_ns,
            cycle_latency_ns: self.cycle_latency_ns,
            roll_rad: self.roll_rad,
            pitch_rad: self.pitch_rad,
            yaw_rad: self.yaw_rad,
            vx_mps: self.vx_mps,
            vy_mps: self.vy_mps,
            vz_mps: self.vz_mps,
            accel_norm_mps2: self.accel_norm_mps2,
            covariance_trace: self.covariance_trace,
            encoder_timestamp_ns: self.encoder_timestamp_ns,
            encoder_covariance_trace: self.encoder_covariance_trace,
            vision_timestamp_ns: self.vision_timestamp_ns,
            vision_obstacle_count: self.vision_obstacle_count,
            nearest_obstacle_distance_m: self.nearest_obstacle_distance_m.unwrap_or(f64::INFINITY),
            flags: self.flags,
            joint_feedback_timestamp_ns: self.joint_feedback_timestamp_ns,
            joint_valid_mask: self.joint_valid_mask,
            joint_positions_rad: self.joint_positions_rad,
            joint_velocities_rad_s: self.joint_velocities_rad_s,
        }
    }
}

/// Snapshot serializável dos limites físicos imutáveis de uma junta no [`SafetyPlane33Dof`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyJointLimitSnapshot {
    pub joint_index: u8,
    pub actuator_id: String,
    pub max_torque_nm: f64,
    pub max_velocity_radps: f64,
    pub min_position_rad: f64,
    pub max_position_rad: f64,
}

impl SafetyJointLimitSnapshot {
    fn from_limits(joint_index: usize, limits: &SafetyLimits) -> Self {
        let idx_u8 = joint_index as u8;
        let actuator_id = canonical_joint_actuator_id(idx_u8)
            .unwrap_or("unknown_joint")
            .to_string();
        Self {
            joint_index: idx_u8,
            actuator_id,
            max_torque_nm: limits.max_torque_nm(),
            max_velocity_radps: limits.max_velocity_radps(),
            min_position_rad: limits.min_position_rad(),
            max_position_rad: limits.max_position_rad(),
        }
    }
}

/// Snapshot serializável do estado completo de [`SafetyPlane33Dof`] para auditoria em Foxglove.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyPlane33DofSnapshot {
    pub watchdog_stage: String,
    pub watchdog_stage_code: u8,
    pub estop_tripped: bool,
    pub de_energized_latched: bool,
    pub audit_ring_full_latched: bool,
    pub authority_violations: u64,
    pub clamp_activations: u64,
    pub joint_limits: Vec<SafetyJointLimitSnapshot>,
}

impl SafetyPlane33DofSnapshot {
    /// Captura o estado instantâneo do [`SafetyPlane33Dof`] com todos os 33 limites articulares.
    pub fn from_plane(plane: &SafetyPlane33Dof) -> Self {
        let core = plane.core();
        let joint_limits = plane
            .joint_limits()
            .iter()
            .enumerate()
            .map(|(idx, lim)| SafetyJointLimitSnapshot::from_limits(idx, lim))
            .collect();
        Self {
            watchdog_stage: core.stage().as_str().to_string(),
            watchdog_stage_code: core.stage().as_u8(),
            estop_tripped: core.estop_state() == HardwareEStopState::Tripped,
            de_energized_latched: core.is_de_energized_latched(),
            audit_ring_full_latched: core.audit_ring_full_latched(),
            authority_violations: core.authority_violations(),
            clamp_activations: core.clamp_activations(),
            joint_limits,
        }
    }
}

impl From<&SafetyPlane33Dof> for SafetyPlane33DofSnapshot {
    fn from(plane: &SafetyPlane33Dof) -> Self {
        Self::from_plane(plane)
    }
}

/// Resumo final produzido ao encerrar uma gravação de telemetria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordingStats {
    pub total_messages: u64,
    pub bus_telemetry_messages: u64,
    pub proprioceptive_messages: u64,
    pub safety_plane_messages: u64,
    pub bytes_written: u64,
}

/// Contrato abstrato para gravadores offline de telemetria do barramento EtherCAT de 33 DOF.
///
/// Permite acoplar o gravador MCAP v0 compatível com Foxglove Studio (e, no futuro,
/// transportes de telemetria adicionais) sem acoplar o laço RT ao formato de arquivo.
pub trait TelemetryRecorder {
    /// Registra um [`BusTelemetrySnapshot`] completo de 33 juntas com carimbo temporal em nanossegundos.
    fn record_bus_telemetry(
        &mut self,
        log_time_ns: u64,
        snapshot: &BusTelemetrySnapshot,
    ) -> Result<(), McapExportError>;

    /// Registra um [`FusedProprioceptiveState`] com carimbo temporal em nanossegundos.
    fn record_proprioceptive(
        &mut self,
        log_time_ns: u64,
        state: &FusedProprioceptiveState,
    ) -> Result<(), McapExportError>;

    /// Registra o estado atual do [`SafetyPlane33Dof`] com carimbo temporal em nanossegundos.
    fn record_safety_plane(
        &mut self,
        log_time_ns: u64,
        safety_plane: &SafetyPlane33Dof,
    ) -> Result<(), McapExportError>;

    /// Finaliza o fluxo gravado (seção de resumo, índices e CRC) e retorna as estatísticas finais.
    fn finish(&mut self) -> Result<RecordingStats, McapExportError>;
}

/// Valida fail-closed a contagem de 33 juntas e finitude dos campos de [`BusTelemetrySnapshot`].
pub fn validate_bus_telemetry_snapshot(
    snapshot: &BusTelemetrySnapshot,
) -> Result<(), McapExportError> {
    if snapshot.joints.len() != DOF_COUNT {
        return Err(McapExportError::InvalidJointCount {
            expected: DOF_COUNT,
            actual: snapshot.joints.len(),
        });
    }
    for joint in &snapshot.joints {
        if !joint.position_rad.is_finite() {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joints[].position_rad",
            });
        }
        if !joint.velocity_rad_s.is_finite() {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joints[].velocity_rad_s",
            });
        }
        if !joint.torque_nm.is_finite() {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joints[].torque_nm",
            });
        }
        if !joint.temperature_c.is_finite() {
            return Err(McapExportError::NonFiniteTelemetry {
                field: "joints[].temperature_c",
            });
        }
    }
    Ok(())
}

/// Valida fail-closed a finitude e a contagem de 33 limites articulares em [`SafetyPlane33DofSnapshot`].
fn validate_safety_plane_snapshot(
    snapshot: &SafetyPlane33DofSnapshot,
) -> Result<(), McapExportError> {
    if snapshot.joint_limits.len() != DOF_COUNT {
        return Err(McapExportError::InvalidJointCount {
            expected: DOF_COUNT,
            actual: snapshot.joint_limits.len(),
        });
    }
    for limit in &snapshot.joint_limits {
        let fields = [
            ("joint_limits[].max_torque_nm", limit.max_torque_nm),
            (
                "joint_limits[].max_velocity_radps",
                limit.max_velocity_radps,
            ),
            ("joint_limits[].min_position_rad", limit.min_position_rad),
            ("joint_limits[].max_position_rad", limit.max_position_rad),
        ];
        for (field, value) in fields {
            if !value.is_finite() {
                return Err(McapExportError::NonFiniteTelemetry { field });
            }
        }
    }
    Ok(())
}

/// Calculador incremental de CRC-32 IEEE 802.3 (polinômio refletido `0xEDB88320`),
/// exigido pela especificação MCAP v0 para `DataEnd` e `Footer`.
#[derive(Debug, Clone)]
struct Crc32 {
    state: u32,
}

impl Crc32 {
    const POLY: u32 = 0xEDB8_8320;

    fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (self.state & 1).wrapping_neg();
                self.state = (self.state >> 1) ^ (Self::POLY & mask);
            }
        }
    }

    fn finalize(&self) -> u32 {
        !self.state
    }
}

fn encode_string(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn encode_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn encode_string_map(buf: &mut Vec<u8>, entries: &[(&str, &str)]) {
    let mut inner = Vec::new();
    for &(key, value) in entries {
        encode_string(&mut inner, key);
        encode_string(&mut inner, value);
    }
    buf.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    buf.extend_from_slice(&inner);
}

fn encode_record(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(9 + payload.len());
    record.push(opcode);
    record.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    record.extend_from_slice(payload);
    record
}

fn encode_header_record(profile: &str, library: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    encode_string(&mut payload, profile);
    encode_string(&mut payload, library);
    encode_record(OPCODE_HEADER, &payload)
}

fn encode_schema_record(spec: &FoxgloveSchemaSpec) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&spec.schema_id.to_le_bytes());
    encode_string(&mut payload, spec.schema_name);
    encode_string(&mut payload, spec.schema_encoding);
    encode_bytes(&mut payload, spec.schema_json.as_bytes());
    encode_record(OPCODE_SCHEMA, &payload)
}

fn channel_metadata_for(spec: &FoxgloveSchemaSpec) -> [(&'static str, &'static str); 2] {
    let component = match spec.channel_id {
        CHANNEL_ID_BUS_TELEMETRY => "ethercat-bus",
        CHANNEL_ID_PROPRIOCEPTIVE => "perception",
        CHANNEL_ID_SAFETY_PLANE => "safety-plane",
        _ => "unknown",
    };
    [("arkhe.component", component), ("arkhe.dof_count", "33")]
}

fn encode_channel_record(spec: &FoxgloveSchemaSpec) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&spec.channel_id.to_le_bytes());
    payload.extend_from_slice(&spec.schema_id.to_le_bytes());
    encode_string(&mut payload, spec.topic);
    encode_string(&mut payload, spec.message_encoding);
    let metadata = channel_metadata_for(spec);
    encode_string_map(&mut payload, &metadata);
    encode_record(OPCODE_CHANNEL, &payload)
}

fn encode_message_record(
    channel_id: u16,
    sequence: u32,
    log_time_ns: u64,
    publish_time_ns: u64,
    data: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(22 + data.len());
    payload.extend_from_slice(&channel_id.to_le_bytes());
    payload.extend_from_slice(&sequence.to_le_bytes());
    payload.extend_from_slice(&log_time_ns.to_le_bytes());
    payload.extend_from_slice(&publish_time_ns.to_le_bytes());
    payload.extend_from_slice(data);
    encode_record(OPCODE_MESSAGE, &payload)
}

fn encode_data_end_record(data_section_crc: u32) -> Vec<u8> {
    encode_record(OPCODE_DATA_END, &data_section_crc.to_le_bytes())
}

fn encode_statistics_record(
    message_count: u64,
    schema_count: u16,
    channel_count: u32,
    message_start_time: u64,
    message_end_time: u64,
    channel_counts: &[(u16, u64)],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48 + channel_counts.len() * 10);
    payload.extend_from_slice(&message_count.to_le_bytes());
    payload.extend_from_slice(&schema_count.to_le_bytes());
    payload.extend_from_slice(&channel_count.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // attachment_count
    payload.extend_from_slice(&0u32.to_le_bytes()); // metadata_count
    payload.extend_from_slice(&0u32.to_le_bytes()); // chunk_count
    payload.extend_from_slice(&message_start_time.to_le_bytes());
    payload.extend_from_slice(&message_end_time.to_le_bytes());
    let map_bytes_len = (channel_counts.len() * 10) as u32;
    payload.extend_from_slice(&map_bytes_len.to_le_bytes());
    for &(channel_id, count) in channel_counts {
        payload.extend_from_slice(&channel_id.to_le_bytes());
        payload.extend_from_slice(&count.to_le_bytes());
    }
    encode_record(OPCODE_STATISTICS, &payload)
}

fn encode_summary_offset_record(group_opcode: u8, group_start: u64, group_length: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(17);
    payload.push(group_opcode);
    payload.extend_from_slice(&group_start.to_le_bytes());
    payload.extend_from_slice(&group_length.to_le_bytes());
    encode_record(OPCODE_SUMMARY_OFFSET, &payload)
}

/// Gravador offline de arquivos MCAP v0 compatível com Foxglove Studio.
///
/// Emite cabeçalho mágico `\x89MCAP0\r\n`, `Header`, os três registros `Schema`
/// (`jsonschema`) e `Channel` (`json`), os registros `Message` serializados,
/// `DataEnd` com CRC-32 da seção de dados, seção `Summary` (`Schema`, `Channel`,
/// `Statistics`), `SummaryOffset`, `Footer` com `summary_crc` e magic final.
pub struct McapTelemetryWriter<W: Write> {
    writer: W,
    data_crc: Crc32,
    bytes_written: u64,
    bus_messages: u64,
    proprioceptive_messages: u64,
    safety_plane_messages: u64,
    message_start_time: Option<u64>,
    message_end_time: Option<u64>,
    finished: bool,
}

impl<W: Write> McapTelemetryWriter<W> {
    /// Inicializa o fluxo MCAP v0 escrevendo o magic inicial, `Header`, schemas e canais Foxglove.
    pub fn new(writer: W) -> Result<Self, McapExportError> {
        let mut this = Self {
            writer,
            data_crc: Crc32::new(),
            bytes_written: 0,
            bus_messages: 0,
            proprioceptive_messages: 0,
            safety_plane_messages: 0,
            message_start_time: None,
            message_end_time: None,
            finished: false,
        };

        this.write_raw(&MCAP_MAGIC)?;
        let header = encode_header_record(MCAP_PROFILE, MCAP_LIBRARY);
        this.write_data_record(&header)?;

        for spec in canonical_foxglove_schemas() {
            let schema_record = encode_schema_record(&spec);
            this.write_data_record(&schema_record)?;
        }
        for spec in canonical_foxglove_schemas() {
            let channel_record = encode_channel_record(&spec);
            this.write_data_record(&channel_record)?;
        }

        Ok(this)
    }

    /// Indica se o gravador já emitiu `DataEnd`, `Summary`, `Footer` e magic final.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Consome o gravador e devolve o destino subjacente (`Vec<u8>`, `File`, etc.).
    pub fn into_inner(self) -> W {
        self.writer
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), McapExportError> {
        self.writer.write_all(bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(bytes.len() as u64);
        Ok(())
    }

    fn write_data_record(&mut self, record_bytes: &[u8]) -> Result<(), McapExportError> {
        self.data_crc.update(record_bytes);
        self.write_raw(record_bytes)
    }

    fn write_summary_record(
        &mut self,
        summary_crc: &mut Crc32,
        record_bytes: &[u8],
    ) -> Result<(), McapExportError> {
        summary_crc.update(record_bytes);
        self.write_raw(record_bytes)
    }

    fn observe_timestamp(&mut self, log_time_ns: u64) {
        self.message_start_time = Some(match self.message_start_time {
            Some(prev) => prev.min(log_time_ns),
            None => log_time_ns,
        });
        self.message_end_time = Some(match self.message_end_time {
            Some(prev) => prev.max(log_time_ns),
            None => log_time_ns,
        });
    }
}

impl<W: Write> TelemetryRecorder for McapTelemetryWriter<W> {
    fn record_bus_telemetry(
        &mut self,
        log_time_ns: u64,
        snapshot: &BusTelemetrySnapshot,
    ) -> Result<(), McapExportError> {
        if self.finished {
            return Err(McapExportError::AlreadyFinished);
        }
        validate_bus_telemetry_snapshot(snapshot)?;
        let payload = serde_json::to_vec(snapshot)?;
        let sequence = (self.bus_messages.saturating_add(1)).min(u64::from(u32::MAX)) as u32;
        let record = encode_message_record(
            CHANNEL_ID_BUS_TELEMETRY,
            sequence,
            log_time_ns,
            log_time_ns,
            &payload,
        );
        self.write_data_record(&record)?;
        self.bus_messages = self.bus_messages.saturating_add(1);
        self.observe_timestamp(log_time_ns);
        Ok(())
    }

    fn record_proprioceptive(
        &mut self,
        log_time_ns: u64,
        state: &FusedProprioceptiveState,
    ) -> Result<(), McapExportError> {
        if self.finished {
            return Err(McapExportError::AlreadyFinished);
        }
        let record_dto = ProprioceptiveTelemetryRecord::try_from_fused(state)?;
        let payload = serde_json::to_vec(&record_dto)?;
        let sequence =
            (self.proprioceptive_messages.saturating_add(1)).min(u64::from(u32::MAX)) as u32;
        let publish_time_ns = if state.fused_at_ns > 0 {
            state.fused_at_ns
        } else {
            log_time_ns
        };
        let record = encode_message_record(
            CHANNEL_ID_PROPRIOCEPTIVE,
            sequence,
            log_time_ns,
            publish_time_ns,
            &payload,
        );
        self.write_data_record(&record)?;
        self.proprioceptive_messages = self.proprioceptive_messages.saturating_add(1);
        self.observe_timestamp(log_time_ns);
        Ok(())
    }

    fn record_safety_plane(
        &mut self,
        log_time_ns: u64,
        safety_plane: &SafetyPlane33Dof,
    ) -> Result<(), McapExportError> {
        if self.finished {
            return Err(McapExportError::AlreadyFinished);
        }
        let snapshot = SafetyPlane33DofSnapshot::from_plane(safety_plane);
        validate_safety_plane_snapshot(&snapshot)?;
        let payload = serde_json::to_vec(&snapshot)?;
        let sequence =
            (self.safety_plane_messages.saturating_add(1)).min(u64::from(u32::MAX)) as u32;
        let record = encode_message_record(
            CHANNEL_ID_SAFETY_PLANE,
            sequence,
            log_time_ns,
            log_time_ns,
            &payload,
        );
        self.write_data_record(&record)?;
        self.safety_plane_messages = self.safety_plane_messages.saturating_add(1);
        self.observe_timestamp(log_time_ns);
        Ok(())
    }

    fn finish(&mut self) -> Result<RecordingStats, McapExportError> {
        if self.finished {
            return Err(McapExportError::AlreadyFinished);
        }

        let data_end = encode_data_end_record(self.data_crc.finalize());
        self.write_raw(&data_end)?;

        let summary_start = self.bytes_written;
        let mut summary_crc = Crc32::new();
        let schemas = canonical_foxglove_schemas();

        let schema_group_start = self.bytes_written;
        for spec in &schemas {
            let rec = encode_schema_record(spec);
            self.write_summary_record(&mut summary_crc, &rec)?;
        }
        let schema_group_length = self.bytes_written - schema_group_start;

        let channel_group_start = self.bytes_written;
        for spec in &schemas {
            let rec = encode_channel_record(spec);
            self.write_summary_record(&mut summary_crc, &rec)?;
        }
        let channel_group_length = self.bytes_written - channel_group_start;

        let total_messages = self
            .bus_messages
            .saturating_add(self.proprioceptive_messages)
            .saturating_add(self.safety_plane_messages);
        let channel_counts = [
            (CHANNEL_ID_BUS_TELEMETRY, self.bus_messages),
            (CHANNEL_ID_PROPRIOCEPTIVE, self.proprioceptive_messages),
            (CHANNEL_ID_SAFETY_PLANE, self.safety_plane_messages),
        ];

        let stats_group_start = self.bytes_written;
        let stats_record = encode_statistics_record(
            total_messages,
            schemas.len() as u16,
            schemas.len() as u32,
            self.message_start_time.unwrap_or(0),
            self.message_end_time.unwrap_or(0),
            &channel_counts,
        );
        self.write_summary_record(&mut summary_crc, &stats_record)?;
        let stats_group_length = self.bytes_written - stats_group_start;

        let summary_offset_start = self.bytes_written;
        for (opcode, start, len) in [
            (OPCODE_SCHEMA, schema_group_start, schema_group_length),
            (OPCODE_CHANNEL, channel_group_start, channel_group_length),
            (OPCODE_STATISTICS, stats_group_start, stats_group_length),
        ] {
            let offset_rec = encode_summary_offset_record(opcode, start, len);
            self.write_summary_record(&mut summary_crc, &offset_rec)?;
        }

        // O `summary_crc` cobre do início da seção `Summary` até imediatamente antes do campo
        // `summary_crc` no registro `Footer` (opcode + length + summary_start + summary_offset_start).
        let mut footer_prefix = Vec::with_capacity(25);
        footer_prefix.push(OPCODE_FOOTER);
        footer_prefix.extend_from_slice(&20u64.to_le_bytes());
        footer_prefix.extend_from_slice(&summary_start.to_le_bytes());
        footer_prefix.extend_from_slice(&summary_offset_start.to_le_bytes());
        self.write_summary_record(&mut summary_crc, &footer_prefix)?;

        let final_summary_crc = summary_crc.finalize();
        self.write_raw(&final_summary_crc.to_le_bytes())?;
        self.write_raw(&MCAP_MAGIC)?;
        self.writer.flush()?;
        self.finished = true;

        Ok(RecordingStats {
            total_messages,
            bus_telemetry_messages: self.bus_messages,
            proprioceptive_messages: self.proprioceptive_messages,
            safety_plane_messages: self.safety_plane_messages,
            bytes_written: self.bytes_written,
        })
    }
}

/// Cabeçalho decodificado de um arquivo MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapHeaderInfo {
    pub profile: String,
    pub library: String,
}

/// Registro `Schema` decodificado de um arquivo MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapSchemaRecord {
    pub id: u16,
    pub name: String,
    pub encoding: String,
    pub data: Vec<u8>,
}

/// Registro `Channel` decodificado de um arquivo MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapChannelRecord {
    pub id: u16,
    pub schema_id: u16,
    pub topic: String,
    pub message_encoding: String,
    pub metadata: Vec<(String, String)>,
}

/// Registro `Statistics` decodificado da seção `Summary` MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McapStatisticsRecord {
    pub message_count: u64,
    pub schema_count: u16,
    pub channel_count: u32,
    pub message_start_time: u64,
    pub message_end_time: u64,
    pub channel_message_counts: Vec<(u16, u64)>,
}

/// Mensagem decodificada de um canal MCAP v0 com seus carimbos temporais e sequência.
#[derive(Debug, Clone)]
pub struct DecodedMcapMessage<T> {
    pub channel_id: u16,
    pub sequence: u32,
    pub log_time_ns: u64,
    pub publish_time_ns: u64,
    pub payload: T,
}

/// Conteúdo completo verificado e decodificado de uma gravação MCAP v0.
#[derive(Debug, Clone)]
pub struct McapRecording {
    pub header: McapHeaderInfo,
    pub schemas: Vec<McapSchemaRecord>,
    pub channels: Vec<McapChannelRecord>,
    pub statistics: McapStatisticsRecord,
    pub bus_telemetry: Vec<DecodedMcapMessage<BusTelemetrySnapshot>>,
    pub proprioceptive: Vec<DecodedMcapMessage<ProprioceptiveTelemetryRecord>>,
    pub safety_plane: Vec<DecodedMcapMessage<SafetyPlane33DofSnapshot>>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], McapExportError> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            McapExportError::InvalidMcapFormat("estouro de deslocamento ao ler MCAP".to_string())
        })?;
        if end > self.bytes.len() {
            return Err(McapExportError::InvalidMcapFormat(format!(
                "fim inesperado de arquivo MCAP na posição {}",
                self.pos
            )));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, McapExportError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, McapExportError> {
        let raw: [u8; 2] = self.take(2)?.try_into().expect("slice de 2 bytes");
        Ok(u16::from_le_bytes(raw))
    }

    fn read_u32(&mut self) -> Result<u32, McapExportError> {
        let raw: [u8; 4] = self.take(4)?.try_into().expect("slice de 4 bytes");
        Ok(u32::from_le_bytes(raw))
    }

    fn read_u64(&mut self) -> Result<u64, McapExportError> {
        let raw: [u8; 8] = self.take(8)?.try_into().expect("slice de 8 bytes");
        Ok(u64::from_le_bytes(raw))
    }

    fn read_string(&mut self) -> Result<String, McapExportError> {
        let len = self.read_u32()? as usize;
        let slice = self.take(len)?;
        String::from_utf8(slice.to_vec()).map_err(|err| {
            McapExportError::InvalidMcapFormat(format!("string UTF-8 inválida no MCAP: {err}"))
        })
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, McapExportError> {
        let len = self.read_u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn read_string_map(&mut self) -> Result<Vec<(String, String)>, McapExportError> {
        let map_len = self.read_u32()? as usize;
        let map_slice = self.take(map_len)?;
        let mut sub = Cursor::new(map_slice);
        let mut entries = Vec::new();
        while sub.pos < sub.bytes.len() {
            let key = sub.read_string()?;
            let value = sub.read_string()?;
            entries.push((key, value));
        }
        Ok(entries)
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
}

/// Lê e valida integralmente um buffer MCAP v0 (magic inicial/final, `DataEnd` CRC-32,
/// `Footer` `summary_crc`, schemas Foxglove, canais, estatísticas e mensagens decodificadas).
pub fn read_mcap_recording(bytes: &[u8]) -> Result<McapRecording, McapExportError> {
    if bytes.len() < MCAP_MAGIC.len() * 2 {
        return Err(McapExportError::InvalidMcapFormat(
            "arquivo MCAP menor que os bytes mágicos de abertura e fechamento".to_string(),
        ));
    }
    if bytes[..8] != MCAP_MAGIC {
        return Err(McapExportError::InvalidMcapFormat(
            "magic inicial MCAP v0 inválido".to_string(),
        ));
    }
    if bytes[bytes.len() - 8..] != MCAP_MAGIC {
        return Err(McapExportError::InvalidMcapFormat(
            "magic final MCAP v0 inválido".to_string(),
        ));
    }

    let mut cursor = Cursor::new(&bytes[..bytes.len() - 8]);
    cursor.pos = 8;

    let mut header: Option<McapHeaderInfo> = None;
    let mut schemas = Vec::new();
    let mut channels = Vec::new();
    let mut bus_telemetry = Vec::new();
    let mut proprioceptive = Vec::new();
    let mut safety_plane = Vec::new();
    let mut data_crc = Crc32::new();
    let mut data_ended = false;

    while cursor.pos < cursor.bytes.len() {
        let record_start = cursor.pos;
        let opcode = cursor.read_u8()?;
        let length = cursor.read_u64()? as usize;
        let payload = cursor.take(length)?;
        let record_end = cursor.pos;

        if opcode == OPCODE_DATA_END {
            if payload.len() != 4 {
                return Err(McapExportError::InvalidMcapFormat(
                    "registro DataEnd deve ter exatamente 4 bytes".to_string(),
                ));
            }
            let expected_crc = u32::from_le_bytes(payload.try_into().expect("4 bytes"));
            let actual_crc = data_crc.finalize();
            if expected_crc != actual_crc {
                return Err(McapExportError::CrcMismatch {
                    section: "data",
                    expected: expected_crc,
                    actual: actual_crc,
                });
            }
            data_ended = true;
            break;
        }

        data_crc.update(&cursor.bytes[record_start..record_end]);

        let mut rec = Cursor::new(payload);
        match opcode {
            OPCODE_HEADER => {
                let profile = rec.read_string()?;
                let library = rec.read_string()?;
                header = Some(McapHeaderInfo { profile, library });
            }
            OPCODE_SCHEMA => {
                let id = rec.read_u16()?;
                let name = rec.read_string()?;
                let encoding = rec.read_string()?;
                let data = rec.read_bytes()?;
                schemas.push(McapSchemaRecord {
                    id,
                    name,
                    encoding,
                    data,
                });
            }
            OPCODE_CHANNEL => {
                let id = rec.read_u16()?;
                let schema_id = rec.read_u16()?;
                let topic = rec.read_string()?;
                let message_encoding = rec.read_string()?;
                let metadata = rec.read_string_map()?;
                channels.push(McapChannelRecord {
                    id,
                    schema_id,
                    topic,
                    message_encoding,
                    metadata,
                });
            }
            OPCODE_MESSAGE => {
                let channel_id = rec.read_u16()?;
                let sequence = rec.read_u32()?;
                let log_time_ns = rec.read_u64()?;
                let publish_time_ns = rec.read_u64()?;
                let body = rec.remaining();
                match channel_id {
                    CHANNEL_ID_BUS_TELEMETRY => {
                        let parsed: BusTelemetrySnapshot = serde_json::from_slice(body)?;
                        bus_telemetry.push(DecodedMcapMessage {
                            channel_id,
                            sequence,
                            log_time_ns,
                            publish_time_ns,
                            payload: parsed,
                        });
                    }
                    CHANNEL_ID_PROPRIOCEPTIVE => {
                        let parsed: ProprioceptiveTelemetryRecord = serde_json::from_slice(body)?;
                        proprioceptive.push(DecodedMcapMessage {
                            channel_id,
                            sequence,
                            log_time_ns,
                            publish_time_ns,
                            payload: parsed,
                        });
                    }
                    CHANNEL_ID_SAFETY_PLANE => {
                        let parsed: SafetyPlane33DofSnapshot = serde_json::from_slice(body)?;
                        safety_plane.push(DecodedMcapMessage {
                            channel_id,
                            sequence,
                            log_time_ns,
                            publish_time_ns,
                            payload: parsed,
                        });
                    }
                    other => {
                        return Err(McapExportError::InvalidMcapFormat(format!(
                            "canal MCAP desconhecido: {other}"
                        )));
                    }
                }
            }
            other => {
                return Err(McapExportError::InvalidMcapFormat(format!(
                    "opcode MCAP inesperado na seção de dados: 0x{other:02x}"
                )));
            }
        }
    }

    if !data_ended {
        return Err(McapExportError::InvalidMcapFormat(
            "registro DataEnd ausente no arquivo MCAP".to_string(),
        ));
    }

    let summary_start_actual = cursor.pos as u64;
    let mut statistics: Option<McapStatisticsRecord> = None;
    let mut footer_seen = false;

    while cursor.pos < cursor.bytes.len() {
        let record_start = cursor.pos;
        let opcode = cursor.read_u8()?;
        let length = cursor.read_u64()? as usize;
        let payload = cursor.take(length)?;

        let mut rec = Cursor::new(payload);
        match opcode {
            OPCODE_SCHEMA | OPCODE_CHANNEL | OPCODE_SUMMARY_OFFSET => {}
            OPCODE_STATISTICS => {
                let message_count = rec.read_u64()?;
                let schema_count = rec.read_u16()?;
                let channel_count = rec.read_u32()?;
                let _attachment_count = rec.read_u32()?;
                let _metadata_count = rec.read_u32()?;
                let _chunk_count = rec.read_u32()?;
                let message_start_time = rec.read_u64()?;
                let message_end_time = rec.read_u64()?;
                let map_len = rec.read_u32()? as usize;
                let map_slice = rec.take(map_len)?;
                let mut map_cursor = Cursor::new(map_slice);
                let mut channel_message_counts = Vec::new();
                while map_cursor.pos < map_cursor.bytes.len() {
                    let ch_id = map_cursor.read_u16()?;
                    let count = map_cursor.read_u64()?;
                    channel_message_counts.push((ch_id, count));
                }
                statistics = Some(McapStatisticsRecord {
                    message_count,
                    schema_count,
                    channel_count,
                    message_start_time,
                    message_end_time,
                    channel_message_counts,
                });
            }
            OPCODE_FOOTER => {
                if payload.len() != 20 {
                    return Err(McapExportError::InvalidMcapFormat(
                        "registro Footer deve ter exatamente 20 bytes".to_string(),
                    ));
                }
                let summary_start = rec.read_u64()?;
                let summary_offset_start = rec.read_u64()?;
                let expected_crc = rec.read_u32()?;
                if summary_start != summary_start_actual {
                    return Err(McapExportError::InvalidMcapFormat(format!(
                        "summary_start divergente: esperado {summary_start_actual}, encontrado {summary_start}"
                    )));
                }
                if summary_offset_start < summary_start
                    || summary_offset_start > record_start as u64
                {
                    return Err(McapExportError::InvalidMcapFormat(
                        "summary_offset_start fora dos limites da seção de resumo".to_string(),
                    ));
                }
                let crc_end = cursor.pos - 4;
                let mut summary_crc = Crc32::new();
                summary_crc.update(&bytes[summary_start as usize..crc_end]);
                let actual_crc = summary_crc.finalize();
                if expected_crc != actual_crc {
                    return Err(McapExportError::CrcMismatch {
                        section: "summary",
                        expected: expected_crc,
                        actual: actual_crc,
                    });
                }
                footer_seen = true;
                break;
            }
            other => {
                return Err(McapExportError::InvalidMcapFormat(format!(
                    "opcode MCAP inesperado na seção de resumo: 0x{other:02x}"
                )));
            }
        }
    }

    if !footer_seen {
        return Err(McapExportError::InvalidMcapFormat(
            "registro Footer ausente no arquivo MCAP".to_string(),
        ));
    }
    if cursor.pos != cursor.bytes.len() {
        return Err(McapExportError::InvalidMcapFormat(
            "bytes extras encontrados entre Footer e magic final MCAP".to_string(),
        ));
    }

    Ok(McapRecording {
        header: header.ok_or_else(|| {
            McapExportError::InvalidMcapFormat("registro Header ausente no MCAP".to_string())
        })?,
        schemas,
        channels,
        statistics: statistics.ok_or_else(|| {
            McapExportError::InvalidMcapFormat(
                "registro Statistics ausente na seção Summary MCAP".to_string(),
            )
        })?,
        bus_telemetry,
        proprioceptive,
        safety_plane,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::{
        ActuatorGroup, ActuatorMap, JointFeedback, JointId, LOWER_DOF_COUNT, UPPER_DOF_COUNT,
    };
    use crate::cia402::Cia402State;
    use crate::ring::{
        GroupRingCycleReport, RingCycleReport, RingHealth, TransportMode, EXPECTED_LOWER_WKC,
        EXPECTED_RING_WKC, EXPECTED_UPPER_WKC,
    };
    use crate::safety_mcu::safety_limits_from_actuator_map;
    use arkhe_perception::proprioceptive::{FLAG_VISION_AVAILABLE, FLAG_VISION_STALE};
    use arkhe_safety_core::{ClampedJointCommand, JointActuationCommand, SafetyCommand};

    fn sample_ring_report(cycle_seq: u64, expected_wkc: u16) -> RingCycleReport {
        RingCycleReport {
            cycle_seq,
            primary_wkc: expected_wkc,
            secondary_wkc: expected_wkc,
            reconciled_wkc: expected_wkc,
            expected_wkc,
            health: RingHealth::Healthy,
            bidirectional_active: true,
            dc_offset_ns: 120,
            upper: GroupRingCycleReport {
                group: ActuatorGroup::UpperBody,
                primary_wkc: EXPECTED_UPPER_WKC,
                secondary_wkc: EXPECTED_UPPER_WKC,
                reconciled_wkc: EXPECTED_UPPER_WKC,
                expected_wkc: EXPECTED_UPPER_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: true,
                dc_offset_ns: 80,
                timed_out_ports: 0,
            },
            lower: GroupRingCycleReport {
                group: ActuatorGroup::LowerBody,
                primary_wkc: EXPECTED_LOWER_WKC,
                secondary_wkc: EXPECTED_LOWER_WKC,
                reconciled_wkc: EXPECTED_LOWER_WKC,
                expected_wkc: EXPECTED_LOWER_WKC,
                health: RingHealth::Healthy,
                bidirectional_active: true,
                dc_offset_ns: 40,
                timed_out_ports: 0,
            },
        }
    }

    fn sample_bus_telemetry_33dof(cycle_seq: u64) -> BusTelemetrySnapshot {
        let joints: Vec<JointFeedback> = JointId::ALL
            .iter()
            .enumerate()
            .map(|(idx, &joint)| JointFeedback {
                joint,
                state: Cia402State::OperationEnabled,
                position_rad: (idx as f32) * 0.05 - 0.8,
                velocity_rad_s: (idx as f32) * 0.02,
                torque_nm: (idx as f32) * 0.75,
                temperature_c: 31.5 + (idx as f32) * 0.25,
                error_code: if idx == 24 { 0x2310 } else { 0 },
            })
            .collect();

        BusTelemetrySnapshot {
            cycle_seq,
            transport_mode: TransportMode::EtherCrabHardware,
            upper_dof_count: UPPER_DOF_COUNT,
            lower_dof_count: LOWER_DOF_COUNT,
            energized: true,
            barrier_permitted: true,
            transport_kind: "ethercrab-dual-group".to_string(),
            hardware_connected: true,
            watchdog_stage: "NOMINAL".to_string(),
            ring: sample_ring_report(cycle_seq, EXPECTED_RING_WKC),
            upper_ring: sample_ring_report(cycle_seq, EXPECTED_UPPER_WKC),
            lower_ring: sample_ring_report(cycle_seq, EXPECTED_LOWER_WKC),
            last_cycle_duration_ns: 340_000,
            max_jitter_ns: 14_250,
            joints,
            fault_events_recorded: 1,
            pending_reconciliations: 0,
        }
    }

    #[test]
    fn canonical_foxglove_schemas_are_valid_json_schema_documents() {
        let schemas = canonical_foxglove_schemas();
        assert_eq!(schemas.len(), 3);
        for spec in schemas {
            let parsed: serde_json::Value = serde_json::from_str(spec.schema_json)
                .expect("schema Foxglove JSON deve ser JSON válido");
            assert_eq!(parsed["title"].as_str(), Some(spec.schema_name));
            assert_eq!(spec.schema_encoding, FOXGLOVE_SCHEMA_ENCODING_JSONSCHEMA);
            assert_eq!(spec.message_encoding, FOXGLOVE_MESSAGE_ENCODING_JSON);
            assert!(spec.topic.starts_with("/arkhe/"));
        }
    }

    #[test]
    fn crc32_matches_ieee_standard_check_value() {
        let mut crc = Crc32::new();
        crc.update(b"123456789");
        assert_eq!(crc.finalize(), 0xCBF4_3926);
    }

    #[test]
    fn mcap_roundtrip_preserves_33dof_joint_states_and_safety_plane_state() {
        let bus_snapshot = sample_bus_telemetry_33dof(42);
        let proprio_with_vision = FusedProprioceptiveState {
            sequence: 101,
            imu_timestamp_ns: 1_700_000_000_000_000_000,
            capture_to_timestamp_ns: 12_500,
            fused_at_ns: 1_700_000_000_000_120_000,
            cycle_latency_ns: 85_000,
            roll_rad: 0.042,
            pitch_rad: -0.018,
            yaw_rad: 1.234,
            vx_mps: 0.35,
            vy_mps: -0.08,
            vz_mps: 0.01,
            accel_norm_mps2: 9.812,
            covariance_trace: 0.0042,
            vision_timestamp_ns: 1_700_000_000_000_050_000,
            vision_obstacle_count: 2,
            nearest_obstacle_distance_m: 1.45,
            flags: FLAG_VISION_AVAILABLE,
            ..FusedProprioceptiveState::default()
        };
        let proprio_no_obstacle = FusedProprioceptiveState {
            sequence: 102,
            fused_at_ns: 1_700_000_000_001_120_000,
            vision_obstacle_count: 0,
            nearest_obstacle_distance_m: f64::INFINITY,
            flags: FLAG_VISION_STALE,
            ..proprio_with_vision
        };

        let limits = safety_limits_from_actuator_map(&ActuatorMap::humanoid_33dof());
        let mut safety_plane = SafetyPlane33Dof::new(limits);

        // Exercita clamp em uma junta e uma violação de autoridade no SafetyPlane33Dof.
        let mut commands = [JointActuationCommand::default(); DOF_COUNT];
        commands[6] = JointActuationCommand {
            joint_index: 6,
            torque_nm: 9_999.0,
            velocity_radps: 0.5,
            position_rad: 0.25,
        };
        let mut clamped_out = [ClampedJointCommand::default(); DOF_COUNT];
        let clamped_count = safety_plane
            .clamp_all_joints(&commands, 2, &mut clamped_out)
            .expect("clamp nominal deve suceder");
        assert_eq!(clamped_count, 1);
        let _ = safety_plane
            .core_mut()
            .evaluate_command(SafetyCommand::DisableSafetyPlane, 2);

        let mut writer =
            McapTelemetryWriter::new(Vec::new()).expect("criação do writer MCAP v0 deve suceder");
        writer
            .record_bus_telemetry(1_700_000_000_000_000_000, &bus_snapshot)
            .expect("gravação de BusTelemetrySnapshot de 33 DOF deve suceder");
        writer
            .record_proprioceptive(1_700_000_000_000_100_000, &proprio_with_vision)
            .expect("gravação de FusedProprioceptiveState com visão deve suceder");
        writer
            .record_safety_plane(1_700_000_000_000_200_000, &safety_plane)
            .expect("gravação de SafetyPlane33Dof nominal deve suceder");

        // Aciona E-stop físico e grava segundo snapshot para confirmar preservação do latch fail-closed.
        safety_plane.core_mut().trip_hardware_estop();
        writer
            .record_proprioceptive(1_700_000_000_001_100_000, &proprio_no_obstacle)
            .expect("gravação de FusedProprioceptiveState sem obstáculo deve suceder");
        writer
            .record_safety_plane(1_700_000_000_001_200_000, &safety_plane)
            .expect("gravação de SafetyPlane33Dof em E-stop deve suceder");

        let stats = writer.finish().expect("finalização MCAP v0 deve suceder");
        assert_eq!(stats.total_messages, 5);
        assert_eq!(stats.bus_telemetry_messages, 1);
        assert_eq!(stats.proprioceptive_messages, 2);
        assert_eq!(stats.safety_plane_messages, 2);

        let mcap_bytes = writer.into_inner();
        assert_eq!(mcap_bytes.len() as u64, stats.bytes_written);

        // Persiste também em arquivo temporário para validar escrita em disco offline.
        let tmp_file = tempfile::NamedTempFile::new().expect("tempfile deve abrir");
        std::fs::write(tmp_file.path(), &mcap_bytes).expect("escrita em disco deve suceder");
        let persisted = std::fs::read(tmp_file.path()).expect("leitura de disco deve suceder");

        let decoded = read_mcap_recording(&persisted)
            .expect("leitura e validação CRC-32 do MCAP v0 deve suceder");

        assert_eq!(decoded.header.profile, MCAP_PROFILE);
        assert_eq!(decoded.header.library, MCAP_LIBRARY);
        assert_eq!(decoded.schemas.len(), 3);
        assert_eq!(decoded.channels.len(), 3);
        assert_eq!(decoded.statistics.message_count, 5);
        assert_eq!(decoded.statistics.schema_count, 3);
        assert_eq!(decoded.statistics.channel_count, 3);
        assert_eq!(
            decoded.statistics.message_start_time,
            1_700_000_000_000_000_000
        );
        assert_eq!(
            decoded.statistics.message_end_time,
            1_700_000_000_001_200_000
        );

        // Verifica preservação integral das 33 juntas e metadados do barramento.
        assert_eq!(decoded.bus_telemetry.len(), 1);
        let recovered_bus = &decoded.bus_telemetry[0].payload;
        assert_eq!(recovered_bus.cycle_seq, bus_snapshot.cycle_seq);
        assert_eq!(recovered_bus.upper_dof_count, UPPER_DOF_COUNT);
        assert_eq!(recovered_bus.lower_dof_count, LOWER_DOF_COUNT);
        assert_eq!(recovered_bus.ring.reconciled_wkc, EXPECTED_RING_WKC);
        assert_eq!(recovered_bus.upper_ring.reconciled_wkc, EXPECTED_UPPER_WKC);
        assert_eq!(recovered_bus.lower_ring.reconciled_wkc, EXPECTED_LOWER_WKC);
        assert_eq!(recovered_bus.max_jitter_ns, bus_snapshot.max_jitter_ns);
        assert_eq!(recovered_bus.watchdog_stage, "NOMINAL");
        assert_eq!(recovered_bus.joints.len(), DOF_COUNT);
        for (expected, actual) in bus_snapshot.joints.iter().zip(recovered_bus.joints.iter()) {
            assert_eq!(actual, expected);
        }

        // Verifica preservação de FusedProprioceptiveState (com obstáculo finito e +Inf -> null -> +Inf).
        assert_eq!(decoded.proprioceptive.len(), 2);
        assert_eq!(
            decoded.proprioceptive[0].payload.to_fused_state(),
            proprio_with_vision
        );
        assert!(decoded.proprioceptive[0].payload.vision_available);
        assert_eq!(
            decoded.proprioceptive[1]
                .payload
                .nearest_obstacle_distance_m,
            None
        );
        assert_eq!(
            decoded.proprioceptive[1].payload.to_fused_state(),
            proprio_no_obstacle
        );
        assert!(decoded.proprioceptive[1].payload.vision_stale);

        // Verifica preservação do SafetyPlane33Dof antes e depois do E-stop físico.
        assert_eq!(decoded.safety_plane.len(), 2);
        let sp_nominal = &decoded.safety_plane[0].payload;
        assert_eq!(sp_nominal.watchdog_stage, "NOMINAL");
        assert!(!sp_nominal.estop_tripped);
        assert!(!sp_nominal.de_energized_latched);
        assert_eq!(sp_nominal.clamp_activations, 1);
        assert_eq!(sp_nominal.authority_violations, 1);
        assert_eq!(sp_nominal.joint_limits.len(), DOF_COUNT);
        for (idx, lim) in sp_nominal.joint_limits.iter().enumerate() {
            assert_eq!(lim.joint_index, idx as u8);
            assert_eq!(
                lim.actuator_id,
                canonical_joint_actuator_id(idx as u8).unwrap()
            );
            assert_eq!(lim.max_torque_nm, limits[idx].max_torque_nm());
            assert_eq!(lim.max_velocity_radps, limits[idx].max_velocity_radps());
            assert_eq!(lim.min_position_rad, limits[idx].min_position_rad());
            assert_eq!(lim.max_position_rad, limits[idx].max_position_rad());
        }

        let sp_estop = &decoded.safety_plane[1].payload;
        assert_eq!(sp_estop.watchdog_stage, "DE_ENERGIZED");
        assert!(sp_estop.estop_tripped);
        assert!(sp_estop.de_energized_latched);
        assert_eq!(sp_estop.clamp_activations, 1);
        assert_eq!(sp_estop.authority_violations, 1);
    }

    #[test]
    fn mcap_reader_rejects_corrupted_data_and_summary_crc() {
        let mut writer = McapTelemetryWriter::new(Vec::new()).unwrap();
        writer
            .record_bus_telemetry(1_000, &sample_bus_telemetry_33dof(1))
            .unwrap();
        writer.finish().unwrap();
        let valid_bytes = writer.into_inner();

        // Corrompe um byte no início da seção de dados (Header).
        let mut bad_data = valid_bytes.clone();
        bad_data[20] ^= 0xFF;
        assert!(matches!(
            read_mcap_recording(&bad_data),
            Err(McapExportError::CrcMismatch {
                section: "data",
                ..
            }) | Err(McapExportError::InvalidMcapFormat(_))
        ));

        // Corrompe o byte do summary_crc no Footer (imediatamente antes do magic final de 8 bytes).
        let mut bad_summary = valid_bytes;
        let crc_idx = bad_summary.len() - 9;
        bad_summary[crc_idx] ^= 0x01;
        assert!(matches!(
            read_mcap_recording(&bad_summary),
            Err(McapExportError::CrcMismatch {
                section: "summary",
                ..
            })
        ));
    }

    #[test]
    fn mcap_writer_fails_closed_on_invalid_joint_count_non_finite_and_after_finish() {
        let mut writer = McapTelemetryWriter::new(Vec::new()).unwrap();

        let mut short_snapshot = sample_bus_telemetry_33dof(1);
        short_snapshot.joints.pop();
        assert!(matches!(
            writer.record_bus_telemetry(1_000, &short_snapshot),
            Err(McapExportError::InvalidJointCount {
                expected: 33,
                actual: 32
            })
        ));

        let mut nan_snapshot = sample_bus_telemetry_33dof(2);
        nan_snapshot.joints[0].torque_nm = f32::NAN;
        assert!(matches!(
            writer.record_bus_telemetry(2_000, &nan_snapshot),
            Err(McapExportError::NonFiniteTelemetry {
                field: "joints[].torque_nm"
            })
        ));

        let bad_proprio = FusedProprioceptiveState {
            roll_rad: f64::NAN,
            ..FusedProprioceptiveState::default()
        };
        assert!(matches!(
            writer.record_proprioceptive(3_000, &bad_proprio),
            Err(McapExportError::NonFiniteTelemetry { field: "roll_rad" })
        ));

        let stats = writer.finish().unwrap();
        assert_eq!(stats.total_messages, 0);
        assert!(writer.is_finished());

        assert!(matches!(
            writer.record_bus_telemetry(4_000, &sample_bus_telemetry_33dof(3)),
            Err(McapExportError::AlreadyFinished)
        ));
        assert!(matches!(
            writer.finish(),
            Err(McapExportError::AlreadyFinished)
        ));
    }
}
