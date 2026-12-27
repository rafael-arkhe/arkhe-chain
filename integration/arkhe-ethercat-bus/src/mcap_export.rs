//! Gravador, exportador e leitor round-trip determinístico de telemetria robótica em MCAP v0
//! com schemas Foxglove (`foxglove.JointStates`, `foxglove.Imu` e `/arkhe/safety_state`),
//! executando fora do caminho crítico RT de 1 kHz via snapshots lock-free (`TelemetrySeqlock`).

use crate::actuators::DOF_COUNT;
use crate::telemetry::{BusTelemetrySnapshot, TelemetrySeqlock};
use arkhe_safety_core::{HardwareEStopState, SafetyPlane33Dof};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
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

const OP_HEADER: u8 = 0x01;
const OP_FOOTER: u8 = 0x02;
const OP_SCHEMA: u8 = 0x03;
const OP_CHANNEL: u8 = 0x04;
const OP_MESSAGE: u8 = 0x05;
const OP_STATISTICS: u8 = 0x0B;
const OP_DATA_END: u8 = 0x0F;

const SCHEMA_ID_JOINT_STATES: u16 = 1;
const SCHEMA_ID_IMU: u16 = 2;
const SCHEMA_ID_SAFETY_STATE: u16 = 3;

const CHANNEL_ID_JOINT_STATES: u16 = 1;
const CHANNEL_ID_IMU: u16 = 2;
const CHANNEL_ID_SAFETY_STATE: u16 = 3;

const JOINT_STATES_JSON_SCHEMA: &[u8] = br#"{"title":"foxglove.JointStates","type":"object","required":["timestamp","cycle_seq","names","positions","velocities","efforts"],"properties":{"timestamp":{"type":"object"},"cycle_seq":{"type":"integer"},"names":{"type":"array","items":{"type":"string"}},"positions":{"type":"array","items":{"type":"number"}},"velocities":{"type":"array","items":{"type":"number"}},"efforts":{"type":"array","items":{"type":"number"}},"temperatures_c":{"type":"array","items":{"type":"number"}},"error_codes":{"type":"array","items":{"type":"integer"}}}}"#;

const IMU_JSON_SCHEMA: &[u8] = br#"{"title":"foxglove.Imu","type":"object","required":["timestamp","frame_id","sequence","orientation","linear_velocity_mps","accel_norm_mps2"],"properties":{"timestamp":{"type":"object"},"frame_id":{"type":"string"},"sequence":{"type":"integer"},"orientation":{"type":"object"},"linear_velocity_mps":{"type":"object"},"accel_norm_mps2":{"type":"number"},"roll_rad":{"type":"number"},"pitch_rad":{"type":"number"},"yaw_rad":{"type":"number"},"covariance_trace":{"type":"number"},"flags":{"type":"integer"}}}"#;

const SAFETY_STATE_JSON_SCHEMA: &[u8] = br#"{"title":"arkhe.SafetyPlaneState","type":"object","required":["timestamp","cycle_seq","watchdog_stage","estop_active","wkc_errors"],"properties":{"timestamp":{"type":"object"},"cycle_seq":{"type":"integer"},"watchdog_stage":{"type":"string"},"estop_active":{"type":"boolean"},"de_energized_latched":{"type":"boolean"},"audit_ring_full_latched":{"type":"boolean"},"authority_violations":{"type":"integer"},"clamp_activations":{"type":"integer"},"wkc_errors":{"type":"integer"},"reconciled_wkc":{"type":"integer"},"expected_wkc":{"type":"integer"},"energized":{"type":"boolean"},"barrier_permitted":{"type":"boolean"}}}"#;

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

impl FoxgloveQuaternion {
    /// Quatérnio identidade `(0, 0, 0, 1)`.
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    /// Converte ângulos de Euler intrínsecos ZYX (`roll`, `pitch`, `yaw`) para quatérnio unitário.
    pub fn from_euler_zyx(roll_rad: f64, pitch_rad: f64, yaw_rad: f64) -> Self {
        let (sr, cr) = (roll_rad * 0.5).sin_cos();
        let (sp, cp) = (pitch_rad * 0.5).sin_cos();
        let (sy, cy) = (yaw_rad * 0.5).sin_cos();
        Self {
            x: sr * cp * cy - cr * sp * sy,
            y: cr * sp * cy + sr * cp * sy,
            z: cr * cp * sy - sr * sp * cy,
            w: cr * cp * cy + sr * sp * sy,
        }
    }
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

/// Constrói a mensagem canônica `foxglove.JointStates` a partir de um [`TelemetrySampleBundle`].
pub fn build_joint_states_message(
    sample: &TelemetrySampleBundle,
) -> Result<FoxgloveJointStatesMessage, McapExportError> {
    validate_bus_snapshot_for_export(&sample.bus)?;
    let mut names = Vec::with_capacity(DOF_COUNT);
    let mut positions = Vec::with_capacity(DOF_COUNT);
    let mut velocities = Vec::with_capacity(DOF_COUNT);
    let mut efforts = Vec::with_capacity(DOF_COUNT);
    let mut temperatures_c = Vec::with_capacity(DOF_COUNT);
    let mut error_codes = Vec::with_capacity(DOF_COUNT);

    for joint in &sample.bus.joints {
        names.push(joint.joint.name().to_string());
        positions.push(f64::from(joint.position_rad));
        velocities.push(f64::from(joint.velocity_rad_s));
        efforts.push(f64::from(joint.torque_nm));
        temperatures_c.push(f64::from(joint.temperature_c));
        error_codes.push(joint.error_code);
    }

    Ok(FoxgloveJointStatesMessage {
        timestamp: FoxgloveTimestamp::from_nanos(sample.publish_time_ns),
        cycle_seq: sample.bus.cycle_seq,
        names,
        positions,
        velocities,
        efforts,
        temperatures_c,
        error_codes,
    })
}

/// Constrói a mensagem canônica `foxglove.Imu` a partir de um [`ProprioceptiveImuSnapshot`].
pub fn build_imu_message(
    imu: &ProprioceptiveImuSnapshot,
    publish_time_ns: u64,
) -> Result<FoxgloveImuMessage, McapExportError> {
    if !imu.is_finite() {
        return Err(McapExportError::NonFiniteTelemetry { field: "imu" });
    }
    let ts_ns = if imu.imu_timestamp_ns != 0 {
        imu.imu_timestamp_ns
    } else {
        publish_time_ns
    };
    Ok(FoxgloveImuMessage {
        timestamp: FoxgloveTimestamp::from_nanos(ts_ns),
        frame_id: "imu_link".to_string(),
        sequence: imu.sequence,
        orientation: FoxgloveQuaternion::from_euler_zyx(imu.roll_rad, imu.pitch_rad, imu.yaw_rad),
        linear_velocity_mps: FoxgloveVector3 {
            x: imu.vx_mps,
            y: imu.vy_mps,
            z: imu.vz_mps,
        },
        accel_norm_mps2: imu.accel_norm_mps2,
        roll_rad: imu.roll_rad,
        pitch_rad: imu.pitch_rad,
        yaw_rad: imu.yaw_rad,
        covariance_trace: imu.covariance_trace,
        flags: imu.flags,
    })
}

/// Constrói a mensagem canônica `/arkhe/safety_state` a partir de um [`TelemetrySampleBundle`].
pub fn build_safety_state_message(sample: &TelemetrySampleBundle) -> SafetyPlaneStateMessage {
    SafetyPlaneStateMessage {
        timestamp: FoxgloveTimestamp::from_nanos(sample.publish_time_ns),
        cycle_seq: sample.bus.cycle_seq,
        watchdog_stage: sample.safety.watchdog_stage.clone(),
        estop_active: sample.safety.estop_active,
        de_energized_latched: sample.safety.de_energized_latched,
        audit_ring_full_latched: sample.safety.audit_ring_full_latched,
        authority_violations: sample.safety.authority_violations,
        clamp_activations: sample.safety.clamp_activations,
        wkc_errors: sample.safety.wkc_errors,
        reconciled_wkc: sample.bus.ring.reconciled_wkc,
        expected_wkc: sample.bus.ring.expected_wkc,
        energized: sample.bus.energized,
        barrier_permitted: sample.bus.barrier_permitted,
    }
}

/// Contrato de gravação determinística de telemetria fora do caminho crítico RT de 1 kHz.
pub trait TelemetryRecorder {
    /// Registra um snapshot completo (33 juntas, IMU opcional e estado do `SafetyPlane33Dof`).
    fn record_snapshot(&mut self, sample: &TelemetrySampleBundle) -> Result<(), McapExportError>;

    /// Finaliza o contêiner escrevendo índices/resumo, checksums CRC-32 e rodapé canônico.
    fn finalize(self) -> Result<McapFinalizeSummary, McapExportError>;
}

/// Acumulador determinístico CRC-32 IEEE 802.3 (polinômio refletido `0xEDB8_8320`) conforme spec MCAP v0.
#[derive(Debug, Clone, Copy)]
struct Crc32Hasher {
    state: u32,
}

impl Crc32Hasher {
    const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    fn update(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (self.state & 1).wrapping_neg();
                self.state = (self.state >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
    }

    const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Calcula o CRC-32 IEEE 802.3 de um slice de bytes.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

fn push_string(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_string_map(buf: &mut Vec<u8>, map: &BTreeMap<String, String>) {
    let mut entries = Vec::new();
    for (k, v) in map {
        push_string(&mut entries, k);
        push_string(&mut entries, v);
    }
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    buf.extend_from_slice(&entries);
}

fn encode_record(opcode: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + body.len());
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Gravador determinístico de contêiner MCAP v0 com schemas Foxglove e CRC-32 de dados e resumo.
pub struct McapTelemetryRecorder<W: Write> {
    writer: W,
    bytes_written: u64,
    data_crc: Crc32Hasher,
    message_count: u64,
    message_start_time: u64,
    message_end_time: u64,
    channel_message_counts: BTreeMap<u16, u64>,
    channel_sequences: BTreeMap<u16, u32>,
}

impl<W: Write> McapTelemetryRecorder<W> {
    /// Inicializa um gravador MCAP v0 escrevendo magic bytes, cabeçalho, schemas Foxglove e canais.
    pub fn new(mut writer: W) -> Result<Self, McapExportError> {
        writer.write_all(&MCAP_MAGIC)?;
        let mut recorder = Self {
            writer,
            bytes_written: MCAP_MAGIC.len() as u64,
            data_crc: Crc32Hasher::new(),
            message_count: 0,
            message_start_time: 0,
            message_end_time: 0,
            channel_message_counts: BTreeMap::new(),
            channel_sequences: BTreeMap::new(),
        };

        // 1. Header record (0x01)
        let mut header_body = Vec::new();
        push_string(&mut header_body, MCAP_PROFILE);
        push_string(&mut header_body, MCAP_LIBRARY);
        recorder.write_data_record(OP_HEADER, &header_body)?;

        // 2. Schema records (0x03)
        recorder.write_schema(
            SCHEMA_ID_JOINT_STATES,
            SCHEMA_FOXGLOVE_JOINT_STATES,
            JOINT_STATES_JSON_SCHEMA,
        )?;
        recorder.write_schema(SCHEMA_ID_IMU, SCHEMA_FOXGLOVE_IMU, IMU_JSON_SCHEMA)?;
        recorder.write_schema(
            SCHEMA_ID_SAFETY_STATE,
            SCHEMA_ARKHE_SAFETY_STATE,
            SAFETY_STATE_JSON_SCHEMA,
        )?;

        // 3. Channel records (0x04)
        recorder.write_channel(
            CHANNEL_ID_JOINT_STATES,
            SCHEMA_ID_JOINT_STATES,
            TOPIC_JOINT_STATES,
            "foxglove.schema",
            SCHEMA_FOXGLOVE_JOINT_STATES,
        )?;
        recorder.write_channel(
            CHANNEL_ID_IMU,
            SCHEMA_ID_IMU,
            TOPIC_IMU,
            "foxglove.schema",
            SCHEMA_FOXGLOVE_IMU,
        )?;
        recorder.write_channel(
            CHANNEL_ID_SAFETY_STATE,
            SCHEMA_ID_SAFETY_STATE,
            TOPIC_SAFETY_STATE,
            "arkhe.plane",
            "SafetyPlane33Dof",
        )?;

        Ok(recorder)
    }

    fn write_data_record(&mut self, opcode: u8, body: &[u8]) -> Result<(), McapExportError> {
        let encoded = encode_record(opcode, body);
        self.data_crc.update(&encoded);
        self.writer.write_all(&encoded)?;
        self.bytes_written += encoded.len() as u64;
        Ok(())
    }

    fn write_schema(&mut self, id: u16, name: &str, data: &[u8]) -> Result<(), McapExportError> {
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_le_bytes());
        push_string(&mut body, name);
        push_string(&mut body, MCAP_SCHEMA_ENCODING_JSONSCHEMA);
        push_bytes(&mut body, data);
        self.write_data_record(OP_SCHEMA, &body)
    }

    fn write_channel(
        &mut self,
        id: u16,
        schema_id: u16,
        topic: &str,
        meta_key: &str,
        meta_val: &str,
    ) -> Result<(), McapExportError> {
        let mut metadata = BTreeMap::new();
        metadata.insert(meta_key.to_string(), meta_val.to_string());
        let mut body = Vec::new();
        body.extend_from_slice(&id.to_le_bytes());
        body.extend_from_slice(&schema_id.to_le_bytes());
        push_string(&mut body, topic);
        push_string(&mut body, MCAP_MESSAGE_ENCODING_JSON);
        push_string_map(&mut body, &metadata);
        self.write_data_record(OP_CHANNEL, &body)
    }

    fn write_message(
        &mut self,
        channel_id: u16,
        log_time_ns: u64,
        publish_time_ns: u64,
        payload: &[u8],
    ) -> Result<(), McapExportError> {
        let seq = self.channel_sequences.entry(channel_id).or_insert(0);
        *seq = seq.wrapping_add(1);
        let sequence = *seq;

        let mut body = Vec::with_capacity(22 + payload.len());
        body.extend_from_slice(&channel_id.to_le_bytes());
        body.extend_from_slice(&sequence.to_le_bytes());
        body.extend_from_slice(&log_time_ns.to_le_bytes());
        body.extend_from_slice(&publish_time_ns.to_le_bytes());
        body.extend_from_slice(payload);

        self.write_data_record(OP_MESSAGE, &body)?;

        if self.message_count == 0 {
            self.message_start_time = log_time_ns;
            self.message_end_time = log_time_ns;
        } else {
            self.message_start_time = self.message_start_time.min(log_time_ns);
            self.message_end_time = self.message_end_time.max(log_time_ns);
        }
        self.message_count = self.message_count.saturating_add(1);
        *self.channel_message_counts.entry(channel_id).or_insert(0) += 1;
        Ok(())
    }

    /// Consome o gravador e devolve o writer interno após `finalize` não ser necessário (uso avançado).
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: Write> TelemetryRecorder for McapTelemetryRecorder<W> {
    fn record_snapshot(&mut self, sample: &TelemetrySampleBundle) -> Result<(), McapExportError> {
        let joint_msg = build_joint_states_message(sample)?;
        let imu_msg = match sample.imu.as_ref() {
            Some(imu) => Some(build_imu_message(imu, sample.publish_time_ns)?),
            None => None,
        };
        let safety_msg = build_safety_state_message(sample);

        let joint_json = serde_json::to_vec(&joint_msg)?;
        self.write_message(
            CHANNEL_ID_JOINT_STATES,
            sample.log_time_ns,
            sample.publish_time_ns,
            &joint_json,
        )?;

        if let Some(imu) = imu_msg {
            let imu_json = serde_json::to_vec(&imu)?;
            self.write_message(
                CHANNEL_ID_IMU,
                sample.log_time_ns,
                sample.publish_time_ns,
                &imu_json,
            )?;
        }

        let safety_json = serde_json::to_vec(&safety_msg)?;
        self.write_message(
            CHANNEL_ID_SAFETY_STATE,
            sample.log_time_ns,
            sample.publish_time_ns,
            &safety_json,
        )?;

        Ok(())
    }

    fn finalize(mut self) -> Result<McapFinalizeSummary, McapExportError> {
        let data_section_crc = self.data_crc.finalize();
        let data_end_record = encode_record(OP_DATA_END, &data_section_crc.to_le_bytes());
        self.writer.write_all(&data_end_record)?;
        self.bytes_written += data_end_record.len() as u64;

        let summary_start = self.bytes_written;
        let summary_offset_start = 0u64;

        // Statistics record (0x0B) na seção Summary
        let mut stats_body = Vec::new();
        stats_body.extend_from_slice(&self.message_count.to_le_bytes());
        stats_body.extend_from_slice(&3u16.to_le_bytes()); // schema_count
        stats_body.extend_from_slice(&3u32.to_le_bytes()); // channel_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // attachment_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // metadata_count
        stats_body.extend_from_slice(&0u32.to_le_bytes()); // chunk_count
        stats_body.extend_from_slice(&self.message_start_time.to_le_bytes());
        stats_body.extend_from_slice(&self.message_end_time.to_le_bytes());

        let mut counts_bytes = Vec::with_capacity(self.channel_message_counts.len() * 10);
        for (&ch_id, &count) in &self.channel_message_counts {
            counts_bytes.extend_from_slice(&ch_id.to_le_bytes());
            counts_bytes.extend_from_slice(&count.to_le_bytes());
        }
        stats_body.extend_from_slice(&(counts_bytes.len() as u32).to_le_bytes());
        stats_body.extend_from_slice(&counts_bytes);

        let stats_record = encode_record(OP_STATISTICS, &stats_body);

        // Conforme especificação MCAP v0, summary_crc cobre de summary_start até o campo
        // summary_offset_start do Footer (inclusive opcode + length + summary_start + summary_offset_start).
        let mut footer_prefix = Vec::with_capacity(25);
        footer_prefix.push(OP_FOOTER);
        footer_prefix.extend_from_slice(&20u64.to_le_bytes());
        footer_prefix.extend_from_slice(&summary_start.to_le_bytes());
        footer_prefix.extend_from_slice(&summary_offset_start.to_le_bytes());

        let mut summary_hasher = Crc32Hasher::new();
        summary_hasher.update(&stats_record);
        summary_hasher.update(&footer_prefix);
        let summary_crc = summary_hasher.finalize();

        self.writer.write_all(&stats_record)?;
        self.writer.write_all(&footer_prefix)?;
        self.writer.write_all(&summary_crc.to_le_bytes())?;
        self.writer.write_all(&MCAP_MAGIC)?;
        self.writer.flush()?;

        self.bytes_written +=
            (stats_record.len() + footer_prefix.len() + 4 + MCAP_MAGIC.len()) as u64;

        Ok(McapFinalizeSummary {
            bytes_written: self.bytes_written,
            message_count: self.message_count,
            schema_count: 3,
            channel_count: 3,
            data_section_crc,
            summary_crc,
        })
    }
}

/// Metadados de schema recuperados na leitura round-trip de um contêiner MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMcapSchema {
    pub id: u16,
    pub name: String,
    pub encoding: String,
    pub data: Vec<u8>,
}

/// Metadados de canal recuperados na leitura round-trip de um contêiner MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMcapChannel {
    pub id: u16,
    pub schema_id: u16,
    pub topic: String,
    pub message_encoding: String,
    pub metadata: BTreeMap<String, String>,
}

/// Registro de mensagem bruto recuperado na leitura round-trip de um contêiner MCAP v0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMcapMessage {
    pub channel_id: u16,
    pub sequence: u32,
    pub log_time_ns: u64,
    pub publish_time_ns: u64,
    pub data: Vec<u8>,
}

/// Representação completa e verificada de um contêiner MCAP v0 lido em round-trip.
#[derive(Debug, Clone)]
pub struct DecodedMcapRecording {
    pub profile: String,
    pub library: String,
    pub schemas: BTreeMap<u16, DecodedMcapSchema>,
    pub channels: BTreeMap<u16, DecodedMcapChannel>,
    pub messages: Vec<DecodedMcapMessage>,
    pub data_section_crc: u32,
    pub summary_crc: u32,
    pub statistics_message_count: u64,
}

impl DecodedMcapRecording {
    /// Decodifica todas as mensagens do tópico `/joint_states` (`foxglove.JointStates`).
    pub fn joint_states_messages(
        &self,
    ) -> Result<Vec<FoxgloveJointStatesMessage>, McapExportError> {
        let mut out = Vec::new();
        for msg in &self.messages {
            if let Some(ch) = self.channels.get(&msg.channel_id) {
                if ch.topic == TOPIC_JOINT_STATES {
                    out.push(serde_json::from_slice(&msg.data)?);
                }
            }
        }
        Ok(out)
    }

    /// Decodifica todas as mensagens do tópico `/imu` (`foxglove.Imu`).
    pub fn imu_messages(&self) -> Result<Vec<FoxgloveImuMessage>, McapExportError> {
        let mut out = Vec::new();
        for msg in &self.messages {
            if let Some(ch) = self.channels.get(&msg.channel_id) {
                if ch.topic == TOPIC_IMU {
                    out.push(serde_json::from_slice(&msg.data)?);
                }
            }
        }
        Ok(out)
    }

    /// Decodifica todas as mensagens do tópico `/arkhe/safety_state` (`arkhe.SafetyPlaneState`).
    pub fn safety_state_messages(&self) -> Result<Vec<SafetyPlaneStateMessage>, McapExportError> {
        let mut out = Vec::new();
        for msg in &self.messages {
            if let Some(ch) = self.channels.get(&msg.channel_id) {
                if ch.topic == TOPIC_SAFETY_STATE {
                    out.push(serde_json::from_slice(&msg.data)?);
                }
            }
        }
        Ok(out)
    }
}

fn read_u16_le(slice: &[u8], cursor: &mut usize) -> Result<u16, McapExportError> {
    if *cursor + 2 > slice.len() {
        return Err(McapExportError::InvalidContainer(
            "fim inesperado ao ler u16".into(),
        ));
    }
    let val = u16::from_le_bytes(slice[*cursor..*cursor + 2].try_into().unwrap());
    *cursor += 2;
    Ok(val)
}

fn read_u32_le(slice: &[u8], cursor: &mut usize) -> Result<u32, McapExportError> {
    if *cursor + 4 > slice.len() {
        return Err(McapExportError::InvalidContainer(
            "fim inesperado ao ler u32".into(),
        ));
    }
    let val = u32::from_le_bytes(slice[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(val)
}

fn read_u64_le(slice: &[u8], cursor: &mut usize) -> Result<u64, McapExportError> {
    if *cursor + 8 > slice.len() {
        return Err(McapExportError::InvalidContainer(
            "fim inesperado ao ler u64".into(),
        ));
    }
    let val = u64::from_le_bytes(slice[*cursor..*cursor + 8].try_into().unwrap());
    *cursor += 8;
    Ok(val)
}

fn read_bytes<'a>(slice: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], McapExportError> {
    let len = read_u32_le(slice, cursor)? as usize;
    if *cursor + len > slice.len() {
        return Err(McapExportError::InvalidContainer(
            "comprimento de vetor excede o limite do registro".into(),
        ));
    }
    let out = &slice[*cursor..*cursor + len];
    *cursor += len;
    Ok(out)
}

fn read_string(slice: &[u8], cursor: &mut usize) -> Result<String, McapExportError> {
    let bytes = read_bytes(slice, cursor)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| McapExportError::InvalidContainer("string UTF-8 inválida".into()))
}

/// Decodifica e verifica integralmente um contêiner MCAP v0 (magic bytes, CRC de dados e CRC de rodapé).
pub fn decode_mcap_v0(bytes: &[u8]) -> Result<DecodedMcapRecording, McapExportError> {
    if bytes.len() < MCAP_MAGIC.len() * 2 {
        return Err(McapExportError::InvalidContainer(
            "contêiner menor que os bytes mágicos de início e fim".into(),
        ));
    }
    if bytes[..MCAP_MAGIC.len()] != MCAP_MAGIC {
        return Err(McapExportError::InvalidContainer(
            "bytes mágicos iniciais MCAP v0 inválidos".into(),
        ));
    }
    if bytes[bytes.len() - MCAP_MAGIC.len()..] != MCAP_MAGIC {
        return Err(McapExportError::InvalidContainer(
            "bytes mágicos finais MCAP v0 inválidos".into(),
        ));
    }

    let end_limit = bytes.len() - MCAP_MAGIC.len();
    let mut cursor = MCAP_MAGIC.len();
    let mut profile = None;
    let mut library = None;
    let mut schemas = BTreeMap::new();
    let mut channels = BTreeMap::new();
    let mut messages = Vec::new();
    let mut data_section_crc = None;
    let mut summary_crc = None;
    let mut statistics_message_count = 0u64;
    let mut in_data_section = true;
    let mut data_end_offset = MCAP_MAGIC.len();

    while cursor < end_limit {
        let record_start = cursor;
        if cursor + 9 > end_limit {
            return Err(McapExportError::InvalidContainer(
                "cabeçalho de registro truncado".into(),
            ));
        }
        let opcode = bytes[cursor];
        cursor += 1;
        let body_len = read_u64_le(bytes, &mut cursor)? as usize;
        if cursor + body_len > end_limit {
            return Err(McapExportError::InvalidContainer(
                "corpo de registro truncado".into(),
            ));
        }
        let body = &bytes[cursor..cursor + body_len];
        cursor += body_len;

        match opcode {
            OP_HEADER => {
                let mut c = 0;
                profile = Some(read_string(body, &mut c)?);
                library = Some(read_string(body, &mut c)?);
            }
            OP_SCHEMA => {
                let mut c = 0;
                let id = read_u16_le(body, &mut c)?;
                let name = read_string(body, &mut c)?;
                let encoding = read_string(body, &mut c)?;
                let data = read_bytes(body, &mut c)?.to_vec();
                schemas.insert(
                    id,
                    DecodedMcapSchema {
                        id,
                        name,
                        encoding,
                        data,
                    },
                );
            }
            OP_CHANNEL => {
                let mut c = 0;
                let id = read_u16_le(body, &mut c)?;
                let schema_id = read_u16_le(body, &mut c)?;
                let topic = read_string(body, &mut c)?;
                let message_encoding = read_string(body, &mut c)?;
                let map_bytes = read_bytes(body, &mut c)?;
                let mut mc = 0;
                let mut metadata = BTreeMap::new();
                while mc < map_bytes.len() {
                    let k = read_string(map_bytes, &mut mc)?;
                    let v = read_string(map_bytes, &mut mc)?;
                    metadata.insert(k, v);
                }
                channels.insert(
                    id,
                    DecodedMcapChannel {
                        id,
                        schema_id,
                        topic,
                        message_encoding,
                        metadata,
                    },
                );
            }
            OP_MESSAGE => {
                let mut c = 0;
                let channel_id = read_u16_le(body, &mut c)?;
                let sequence = read_u32_le(body, &mut c)?;
                let log_time_ns = read_u64_le(body, &mut c)?;
                let publish_time_ns = read_u64_le(body, &mut c)?;
                let data = body[c..].to_vec();
                messages.push(DecodedMcapMessage {
                    channel_id,
                    sequence,
                    log_time_ns,
                    publish_time_ns,
                    data,
                });
            }
            OP_DATA_END => {
                let mut c = 0;
                let expected_crc = read_u32_le(body, &mut c)?;
                let actual_crc = crc32_ieee(&bytes[MCAP_MAGIC.len()..record_start]);
                if expected_crc != 0 && expected_crc != actual_crc {
                    return Err(McapExportError::CrcMismatch {
                        section: "data",
                        expected: expected_crc,
                        actual: actual_crc,
                    });
                }
                data_section_crc = Some(expected_crc);
                in_data_section = false;
                data_end_offset = cursor;
            }
            OP_STATISTICS => {
                let mut c = 0;
                statistics_message_count = read_u64_le(body, &mut c)?;
            }
            OP_FOOTER => {
                let mut c = 0;
                let summary_start = read_u64_le(body, &mut c)? as usize;
                let _summary_offset_start = read_u64_le(body, &mut c)?;
                let expected_crc = read_u32_le(body, &mut c)?;
                if summary_start != 0 {
                    if summary_start < data_end_offset || summary_start > record_start {
                        return Err(McapExportError::InvalidContainer(
                            "summary_start fora dos limites esperados".into(),
                        ));
                    }
                    // CRC cobre de summary_start até o fim do campo summary_offset_start do Footer.
                    let crc_end = cursor - 4;
                    let actual_crc = crc32_ieee(&bytes[summary_start..crc_end]);
                    if expected_crc != 0 && expected_crc != actual_crc {
                        return Err(McapExportError::CrcMismatch {
                            section: "summary_footer",
                            expected: expected_crc,
                            actual: actual_crc,
                        });
                    }
                }
                summary_crc = Some(expected_crc);
                break;
            }
            _ => {}
        }
    }

    if in_data_section {
        return Err(McapExportError::InvalidContainer(
            "registro DataEnd ausente no contêiner MCAP".into(),
        ));
    }

    let profile = profile
        .ok_or_else(|| McapExportError::InvalidContainer("registro Header ausente".into()))?;
    let library =
        library.ok_or_else(|| McapExportError::InvalidContainer("campo library ausente".into()))?;
    let data_section_crc = data_section_crc
        .ok_or_else(|| McapExportError::InvalidContainer("CRC de seção de dados ausente".into()))?;
    let summary_crc = summary_crc
        .ok_or_else(|| McapExportError::InvalidContainer("registro Footer ausente".into()))?;

    Ok(DecodedMcapRecording {
        profile,
        library,
        schemas,
        channels,
        messages,
        data_section_crc,
        summary_crc,
        statistics_message_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actuators::{ActuatorMap, JointFeedback, JointId};
    use crate::cia402::Cia402State;
    use crate::ring::{reconcile_ring_cycle, TransportMode, EXPECTED_RING_WKC};
    use crate::safety_mcu::safety_limits_from_actuator_map;
    use crate::telemetry::{encode_transport_kind, RtTelemetryState};
    use arkhe_safety_core::{ClampedJointCommand, JointActuationCommand, WatchdogStage};

    fn make_rt_state(cycle_seq: u64, energized: bool, stage: WatchdogStage) -> RtTelemetryState {
        let (kind_bytes, kind_len) = encode_transport_kind("ethercrab-dual-group");
        let ring = reconcile_ring_cycle(
            cycle_seq,
            EXPECTED_RING_WKC,
            EXPECTED_RING_WKC,
            DOF_COUNT,
            DOF_COUNT,
            1_250,
        );
        let joints = core::array::from_fn(|i| {
            let id = JointId::ALL[i];
            JointFeedback {
                joint: id,
                state: Cia402State::OperationEnabled,
                position_rad: (i as f32) * 0.025 - 0.3,
                velocity_rad_s: (i as f32) * 0.01,
                torque_nm: (i as f32) * 0.5,
                temperature_c: 32.0 + (i as f32) * 0.25,
                error_code: if i == 17 { 0x2310 } else { 0 },
            }
        });
        RtTelemetryState {
            cycle_seq,
            transport_mode: TransportMode::EtherCrabHardware,
            upper_dof_count: 18,
            lower_dof_count: 15,
            energized,
            barrier_permitted: energized,
            transport_kind_bytes: kind_bytes,
            transport_kind_len: kind_len,
            hardware_connected: true,
            watchdog_stage: stage,
            ring,
            upper_ring: ring,
            lower_ring: ring,
            last_cycle_duration_ns: 42_000,
            max_jitter_ns: 9_500,
            joints,
            fault_events_recorded: 0,
            pending_reconciliations: 0,
        }
    }

    #[test]
    fn crc32_ieee_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn mcap_roundtrip_preserves_33dof_joint_states_and_safety_plane_state() {
        let map = ActuatorMap::humanoid_33dof();
        let limits = safety_limits_from_actuator_map(&map);
        let mut safety_plane = SafetyPlane33Dof::new(limits);

        // Aciona clamp determinístico em uma junta para verificar preservação dos contadores.
        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        req[0] = JointActuationCommand {
            joint_index: 0,
            torque_nm: 999.0,
            velocity_radps: 0.2,
            position_rad: 0.1,
        };
        let mut clamped = [ClampedJointCommand::default(); DOF_COUNT];
        let clamped_count = safety_plane
            .clamp_all_joints(&req, 2, &mut clamped)
            .expect("clamp nominal deve aprovar");
        assert_eq!(clamped_count, 1);

        let seqlock = TelemetrySeqlock::new(make_rt_state(101, true, WatchdogStage::Nominal));
        let imu_nominal = ProprioceptiveImuSnapshot {
            sequence: 101,
            imu_timestamp_ns: 1_000_000_000,
            capture_to_timestamp_ns: 8_500,
            fused_at_ns: 1_000_020_000,
            cycle_latency_ns: 18_000,
            roll_rad: 0.05,
            pitch_rad: -0.03,
            yaw_rad: 0.12,
            vx_mps: 0.15,
            vy_mps: -0.02,
            vz_mps: 0.01,
            accel_norm_mps2: 9.81,
            covariance_trace: 0.0042,
            vision_timestamp_ns: 999_000_000,
            vision_obstacle_count: 1,
            nearest_obstacle_distance_m: 1.8,
            flags: 1,
        };

        let bundle_nominal = TelemetrySampleBundle::from_seqlock(
            &seqlock,
            Some(imu_nominal),
            &safety_plane,
            2,
            1_000_050_000,
        );

        // Segundo snapshot após E-stop físico acionado no SafetyPlane33Dof.
        safety_plane.core_mut().trip_hardware_estop();
        seqlock.publish(make_rt_state(102, false, WatchdogStage::DeEnergized));
        let bundle_estop = TelemetrySampleBundle::from_seqlock(
            &seqlock,
            Some(ProprioceptiveImuSnapshot {
                sequence: 102,
                imu_timestamp_ns: 1_001_000_000,
                ..imu_nominal
            }),
            &safety_plane,
            5,
            1_001_050_000,
        );

        let mut buf_a = Vec::new();
        let mut rec_a = McapTelemetryRecorder::new(&mut buf_a).expect("criação do gravador MCAP");
        rec_a
            .record_snapshot(&bundle_nominal)
            .expect("gravação do snapshot nominal");
        rec_a
            .record_snapshot(&bundle_estop)
            .expect("gravação do snapshot em E-stop");
        let summary_a = rec_a.finalize().expect("finalização MCAP");

        // Determinismo byte-a-byte em segunda gravação idêntica.
        let mut buf_b = Vec::new();
        let mut rec_b = McapTelemetryRecorder::new(&mut buf_b).expect("criação do gravador MCAP");
        rec_b
            .record_snapshot(&bundle_nominal)
            .expect("gravação do snapshot nominal");
        rec_b
            .record_snapshot(&bundle_estop)
            .expect("gravação do snapshot em E-stop");
        let summary_b = rec_b.finalize().expect("finalização MCAP");

        assert_eq!(buf_a, buf_b);
        assert_eq!(summary_a, summary_b);
        assert_eq!(summary_a.message_count, 6);
        assert_eq!(summary_a.schema_count, 3);
        assert_eq!(summary_a.channel_count, 3);
        assert_eq!(&buf_a[..8], &MCAP_MAGIC);
        assert_eq!(&buf_a[buf_a.len() - 8..], &MCAP_MAGIC);

        let decoded = decode_mcap_v0(&buf_a).expect("leitura round-trip MCAP v0 deve ter sucesso");
        assert_eq!(decoded.profile, MCAP_PROFILE);
        assert_eq!(decoded.library, MCAP_LIBRARY);
        assert_eq!(decoded.data_section_crc, summary_a.data_section_crc);
        assert_eq!(decoded.summary_crc, summary_a.summary_crc);
        assert_eq!(decoded.statistics_message_count, 6);
        assert_eq!(decoded.schemas.len(), 3);
        assert_eq!(decoded.channels.len(), 3);

        let joint_msgs = decoded
            .joint_states_messages()
            .expect("decodificação de foxglove.JointStates");
        assert_eq!(joint_msgs.len(), 2);
        assert_eq!(joint_msgs[0].names.len(), DOF_COUNT);
        assert_eq!(joint_msgs[0].positions.len(), DOF_COUNT);
        assert_eq!(joint_msgs[0].velocities.len(), DOF_COUNT);
        assert_eq!(joint_msgs[0].efforts.len(), DOF_COUNT);
        assert_eq!(joint_msgs[0].names[0], "torso_yaw");
        assert_eq!(joint_msgs[0].names[18], "pelvis_yaw");
        assert_eq!(joint_msgs[0].names[32], "right_ankle_roll");
        assert_eq!(joint_msgs[0].error_codes[17], 0x2310);

        let imu_msgs = decoded
            .imu_messages()
            .expect("decodificação de foxglove.Imu");
        assert_eq!(imu_msgs.len(), 2);
        assert_eq!(imu_msgs[0].sequence, 101);
        assert!((imu_msgs[0].accel_norm_mps2 - 9.81).abs() < 1e-12);
        let q = imu_msgs[0].orientation;
        let q_norm = (q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w).sqrt();
        assert!((q_norm - 1.0).abs() < 1e-12);

        let safety_msgs = decoded
            .safety_state_messages()
            .expect("decodificação de /arkhe/safety_state");
        assert_eq!(safety_msgs.len(), 2);
        assert_eq!(safety_msgs[0].watchdog_stage, "NOMINAL");
        assert!(!safety_msgs[0].estop_active);
        assert_eq!(safety_msgs[0].wkc_errors, 2);
        assert_eq!(safety_msgs[0].clamp_activations, 1);

        assert_eq!(safety_msgs[1].watchdog_stage, "DE_ENERGIZED");
        assert!(safety_msgs[1].estop_active);
        assert!(safety_msgs[1].de_energized_latched);
        assert_eq!(safety_msgs[1].wkc_errors, 5);
    }

    #[test]
    fn mcap_decoder_rejects_corrupted_crc_and_non_finite_telemetry() {
        let map = ActuatorMap::humanoid_33dof();
        let safety_plane = SafetyPlane33Dof::new(safety_limits_from_actuator_map(&map));
        let seqlock = TelemetrySeqlock::new(make_rt_state(1, true, WatchdogStage::Nominal));
        let mut bundle = TelemetrySampleBundle::from_seqlock(&seqlock, None, &safety_plane, 0, 100);

        // Rejeita NaN em telemetria articular fail-closed.
        bundle.bus.joints[4].position_rad = f32::NAN;
        let mut scratch = Vec::new();
        let mut rec = McapTelemetryRecorder::new(&mut scratch).expect("gravador");
        assert!(matches!(
            rec.record_snapshot(&bundle),
            Err(McapExportError::NonFiniteTelemetry { .. })
        ));

        // Corrupção de 1 byte na seção de dados deve falhar na verificação de CRC-32.
        let valid_bundle =
            TelemetrySampleBundle::from_seqlock(&seqlock, None, &safety_plane, 0, 200);
        let mut bytes = Vec::new();
        let mut rec_ok = McapTelemetryRecorder::new(&mut bytes).expect("gravador");
        rec_ok.record_snapshot(&valid_bundle).expect("gravação");
        rec_ok.finalize().expect("finalização");

        let mut corrupted = bytes.clone();
        corrupted[MCAP_MAGIC.len() + 12] ^= 0xFF;
        assert!(matches!(
            decode_mcap_v0(&corrupted),
            Err(McapExportError::CrcMismatch {
                section: "data",
                ..
            }) | Err(McapExportError::InvalidContainer(_))
        ));
    }
}
