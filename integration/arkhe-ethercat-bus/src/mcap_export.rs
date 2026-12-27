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
use thiserror::Error;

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
    "vision_timestamp_ns",
    "vision_obstacle_count",
    "nearest_obstacle_distance_m",
    "flags",
    "vision_available",
    "vision_stale",
    "skew_rejected",
    "imu_invalid"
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
    "vision_timestamp_ns": { "type": "integer", "minimum": 0 },
    "vision_obstacle_count": { "type": "integer", "minimum": 0 },
    "nearest_obstacle_distance_m": { "type": ["number", "null"] },
    "flags": { "type": "integer", "minimum": 0 },
    "vision_available": { "type": "boolean" },
    "vision_stale": { "type": "boolean" },
    "skew_rejected": { "type": "boolean" },
    "imu_invalid": { "type": "boolean" }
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
    pub vision_timestamp_ns: u64,
    pub vision_obstacle_count: u32,
    pub nearest_obstacle_distance_m: Option<f64>,
    pub flags: u64,
    pub vision_available: bool,
    pub vision_stale: bool,
    pub skew_rejected: bool,
    pub imu_invalid: bool,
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
        ];
        for (field, value) in kinematic_fields {
            if !value.is_finite() {
                return Err(McapExportError::NonFiniteTelemetry { field });
            }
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
            vision_timestamp_ns: state.vision_timestamp_ns,
            vision_obstacle_count: state.vision_obstacle_count,
            nearest_obstacle_distance_m,
            flags: state.flags,
            vision_available: state.vision_available(),
            vision_stale: state.vision_stale(),
            skew_rejected: state.skew_rejected(),
            imu_invalid: state.imu_invalid(),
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
            vision_timestamp_ns: self.vision_timestamp_ns,
            vision_obstacle_count: self.vision_obstacle_count,
            nearest_obstacle_distance_m: self.nearest_obstacle_distance_m.unwrap_or(f64::INFINITY),
            flags: self.flags,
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
