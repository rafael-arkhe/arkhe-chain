//! Tier proprioceptivo dedicado a 1 kHz: captura IMU, EKF 6-estados + 33-DOF articular e fusão sem alocação (`PC-4`).

use crate::clock::{CaptureTiming, MonotonicClock, TemporalAlignmentValidator};
use crate::lockfree::FixedWords;
use crate::vision::VisionSnapshot;
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Número canônico de graus de liberdade articulares fundidos pelo EKF proprioceptivo.
pub const JOINT_DOF_COUNT: usize = 33;

/// Amostra pura somente-leitura de encoder articular para fusão proprioceptiva 33-DOF,
/// desacoplada de tipos de barramento/controle EtherCAT (`PC-4`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProprioceptiveJointEncoderSample {
    /// Índice canônico da junta (`0..JOINT_DOF_COUNT`).
    pub joint_index: u8,
    /// Posição angular medida pelo encoder em radianos.
    pub position_rad: f32,
    /// Velocidade angular medida pelo encoder em rad/s.
    pub velocity_rad_s: f32,
    /// Torque estimado/medido na junta em N·m.
    pub torque_nm: f32,
    /// Temperatura medida do atuador em °C.
    pub temperature_c: f32,
    /// Código de falha reportado pelo encoder/drive (`0` indica nominal).
    pub error_code: u16,
}

impl ProprioceptiveJointEncoderSample {
    /// Constrói uma amostra nominal inicial para a junta especificada.
    #[inline]
    pub const fn initial(joint_index: u8) -> Self {
        Self {
            joint_index,
            position_rad: 0.0,
            velocity_rad_s: 0.0,
            torque_nm: 0.0,
            temperature_c: 28.0,
            error_code: 0,
        }
    }
}

/// Flag indicando que há snapshot de visão válido associado.
pub const FLAG_VISION_AVAILABLE: u64 = 1 << 0;
/// Flag indicando que o snapshot de visão excedeu o limite de idade (obsoleto).
pub const FLAG_VISION_STALE: u64 = 1 << 1;
/// Flag indicando que a fusão com visão foi rejeitada por skew temporal (`PC-1`).
pub const FLAG_SKEW_REJECTED: u64 = 1 << 2;
/// Flag indicando que a leitura da IMU continha valores não finitos ou fora dos limites físicos (`PC-4`).
pub const FLAG_IMU_INVALID: u64 = 1 << 3;
/// Flag indicando que telemetria articular 33-DOF válida foi fundida no ciclo.
pub const FLAG_JOINTS_AVAILABLE: u64 = 1 << 4;
/// Flag indicando que a telemetria articular 33-DOF foi rejeitada por obsolescência ou skew temporal.
pub const FLAG_JOINTS_STALE: u64 = 1 << 5;
/// Flag indicando que uma ou mais juntas apresentaram leitura não finita, fora de faixa ou código de erro.
pub const FLAG_JOINTS_INVALID: u64 = 1 << 6;
/// Alias para `FLAG_JOINTS_AVAILABLE`: vetor de 33 encoders articulares fundido com sucesso.
pub const FLAG_ENCODERS_AVAILABLE: u64 = FLAG_JOINTS_AVAILABLE;
/// Alias para `FLAG_JOINTS_STALE`: feedback dos 33 encoders rejeitado por obsolescência (> 5 ms).
pub const FLAG_ENCODERS_STALE: u64 = FLAG_JOINTS_STALE;
/// Alias para `FLAG_JOINTS_INVALID`: feedback dos 33 encoders continha valor não finito ou ordenação inválida.
pub const FLAG_ENCODERS_INVALID: u64 = FLAG_JOINTS_INVALID;

/// Limite máximo padrão de deriva/idade aceito para feedback dos 33 encoders (5 ms em ns).
pub const DEFAULT_ENCODER_MAX_STALE_NS: u64 = 5_000_000;

/// Dimensão do vetor de estado fundido 9-DoF: `[px, py, pz, vx, vy, vz, roll, pitch, yaw]`.
pub const FUSION_STATE_DIM: usize = 9;

/// Quantidade máxima de articulações aceitas em uma amostra de encoders articulares genérica.
pub const MAX_JOINT_ENCODERS: usize = 64;

/// Limite físico superior para posição articular em amostras genéricas de fusão 9-DoF (rad).
pub const FUSION_MAX_JOINT_POSITION_RAD: f64 = 100.0;

/// Limite físico superior para velocidade articular em amostras genéricas de fusão 9-DoF (rad/s).
pub const FUSION_MAX_JOINT_VELOCITY_RADPS: f64 = 100.0;

/// Limite físico superior para velocidade linear de odometria articular (m/s).
pub const MAX_ODOMETRY_VELOCITY_MPS: f64 = 25.0;

/// Quantidade máxima de pontos 3D aceitos em uma nuvem Depth/PointCloud/LiDAR por quadro.
pub const MAX_DEPTH_CLOUD_POINTS: usize = 65_536;

/// Alcance mínimo válido (em metros) para pontos 3D de profundidade/LiDAR.
pub const MIN_DEPTH_RANGE_M: f64 = 0.05;

/// Alcance máximo válido (em metros) para pontos 3D de profundidade/LiDAR.
pub const MAX_DEPTH_RANGE_M: f64 = 200.0;

/// Limite físico superior para observação de posição registrada em mundo (m).
pub const MAX_POSE_OBSERVATION_M: f64 = 10_000.0;

/// Janela padrão de frescor máximo para amostras IMU (5 ms em nanossegundos).
pub const DEFAULT_IMU_MAX_AGE_NS: u64 = 5_000_000;

/// Janela padrão de frescor máximo para encoders articulares (10 ms em nanossegundos).
pub const DEFAULT_ENCODER_MAX_AGE_NS: u64 = 10_000_000;

/// Janela padrão de frescor máximo para quadros Depth/PointCloud/LiDAR (100 ms em nanossegundos).
pub const DEFAULT_DEPTH_MAX_AGE_NS: u64 = 100_000_000;

/// Skew futuro máximo tolerado para timestamps monotônicos (2 ms em nanossegundos).
pub const DEFAULT_MAX_FUTURE_SKEW_NS: u64 = 2_000_000;

/// Passo temporal máximo permitido entre amostras IMU consecutivas (100 ms em nanossegundos).
pub const DEFAULT_MAX_STEP_DT_NS: u64 = 100_000_000;

/// Modalidade sensorial participante do grafo/filtro de fusão determinística.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SensorModality {
    Imu,
    JointEncoder,
    DepthCloud,
}

impl fmt::Display for SensorModality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Imu => f.write_str("imu"),
            Self::JointEncoder => f.write_str("joint_encoder"),
            Self::DepthCloud => f.write_str("depth_cloud"),
        }
    }
}

/// Erro fail-closed unificado de fusão sensorial (IMU 6-eixos + 33 encoders articulares + Depth/PointCloud + EKF 9-DoF).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SensorFusionError {
    /// Política de frescor/monotonicidade inválida.
    InvalidPolicy(String),
    /// Valor `NaN` ou `±∞` detectado em campo numérico.
    NonFiniteValue {
        modality: SensorModality,
        field: String,
    },
    /// Valor fora dos limites físicos aceitos.
    OutOfPhysicalBounds {
        modality: SensorModality,
        field: String,
    },
    /// Dimensões inválidas (ex.: vetores vazios, desalinhados ou acima do limite).
    InvalidDimensions {
        modality: SensorModality,
        reason: String,
    },
    /// Carimbo temporal corrompido (`stamped_at_ns < captured_at_ns`).
    CorruptedTiming {
        modality: SensorModality,
        captured_at_ns: u64,
        stamped_at_ns: u64,
    },
    /// Timestamp regressivo ou duplicado violando a ordem monotônica.
    RegressiveTimestamp {
        modality: SensorModality,
        previous_ns: u64,
        received_ns: u64,
    },
    /// Quadro atrasado acima da janela de frescor permitida.
    StaleFrame {
        modality: SensorModality,
        age_ns: u64,
        max_age_ns: u64,
    },
    /// Timestamp adiantado no futuro além do limite de skew tolerado.
    FutureSkewExceeded {
        modality: SensorModality,
        skew_ns: u64,
        max_skew_ns: u64,
    },
    /// Passo temporal `dt_ns` nulo ou acima do máximo permitido.
    InvalidDeltaTime { dt_ns: u64, max_dt_ns: u64 },
    /// Instabilidade numérica detectada (covariância não finita ou não PSD).
    NumericalInstability(String),
    /// Amostra IMU contém `NaN`, `±∞` ou ultrapassa limites físicos de aceleração/giroscópio.
    NonFiniteImu,
    /// Passo temporal `dt_s` inválido (não finito, `<= 0` ou acima do teto físico).
    InvalidDt { dt_s: f64 },
    /// Encoder articular contém valor não finito (`NaN` ou `±∞`).
    NonFiniteEncoder { joint_index: usize, field: String },
    /// Ordem do vetor `[ProprioceptiveJointEncoderSample; 33]` diverge do mapa canônico `0..JOINT_DOF_COUNT`.
    JointOrderMismatch {
        expected_index: usize,
        actual_index: usize,
    },
    /// Feedback dos encoders excedeu o limite de obsolescência (`age_ns > max_stale_ns`).
    StaleEncoderFeedback { age_ns: u64, max_stale_ns: u64 },
    /// Timestamp dos encoders está adiantado além do limite de skew permitido.
    EncoderClockSkew { skew_ns: u64, max_stale_ns: u64 },
    /// Dimensões do `DepthFrame` são nulas ou incompatíveis com o tamanho do buffer.
    InvalidDepthDimensions { width: u16, height: u16, len: usize },
    /// Configuração ou intrínsecos de profundidade inválidos.
    InvalidDepthConfig(String),
    /// Pixel de profundidade não finito (`NaN` ou `±∞`) detectado em modo fail-closed.
    NonFiniteDepthPixel { index: usize },
    /// Proporção de pixels inválidos excedeu o teto fail-closed (> 50%).
    ExcessiveInvalidDepthPixels {
        invalid_count: usize,
        total_count: usize,
    },
    /// Quadro de profundidade excedeu a idade máxima permitida.
    StaleDepthFrame { age_ns: u64, max_age_ns: u64 },
    /// Timestamp do quadro de profundidade adiantado além do skew permitido.
    DepthClockSkew { skew_ns: u64, max_skew_ns: u64 },
    /// Trava interna envenenada detectada em modo fail-closed.
    LockPoisoned(String),
}

impl fmt::Display for SensorFusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "FAIL_CLOSED: política de fusão inválida: {msg}"),
            Self::NonFiniteValue { modality, field } => {
                write!(f, "FAIL_CLOSED: valor não finito em {modality}.{field}")
            }
            Self::OutOfPhysicalBounds { modality, field } => {
                write!(
                    f,
                    "FAIL_CLOSED: valor fora dos limites físicos em {modality}.{field}"
                )
            }
            Self::InvalidDimensions { modality, reason } => {
                write!(f, "FAIL_CLOSED: dimensões inválidas em {modality}: {reason}")
            }
            Self::CorruptedTiming {
                modality,
                captured_at_ns,
                stamped_at_ns,
            } => write!(
                f,
                "FAIL_CLOSED: carimbo temporal corrompido em {modality}: stamped_at_ns ({stamped_at_ns}) < captured_at_ns ({captured_at_ns})"
            ),
            Self::RegressiveTimestamp {
                modality,
                previous_ns,
                received_ns,
            } => write!(
                f,
                "FAIL_CLOSED: timestamp regressivo em {modality}: anterior={previous_ns} ns, recebido={received_ns} ns"
            ),
            Self::StaleFrame {
                modality,
                age_ns,
                max_age_ns,
            } => write!(
                f,
                "FAIL_CLOSED: quadro atrasado em {modality}: idade={age_ns} ns > máximo={max_age_ns} ns"
            ),
            Self::FutureSkewExceeded {
                modality,
                skew_ns,
                max_skew_ns,
            } => write!(
                f,
                "FAIL_CLOSED: skew futuro excedido em {modality}: skew={skew_ns} ns > máximo={max_skew_ns} ns"
            ),
            Self::InvalidDeltaTime { dt_ns, max_dt_ns } => write!(
                f,
                "FAIL_CLOSED: passo temporal dt inválido: {dt_ns} ns (máximo permitido: {max_dt_ns} ns)"
            ),
            Self::NumericalInstability(msg) => {
                write!(f, "FAIL_CLOSED: instabilidade numérica na fusão sensorial: {msg}")
            }
            Self::NonFiniteImu => {
                write!(f, "FAIL_CLOSED: amostra IMU não finita ou fora dos limites físicos")
            }
            Self::InvalidDt { dt_s } => {
                write!(f, "FAIL_CLOSED: passo temporal dt_s inválido ({dt_s})")
            }
            Self::NonFiniteEncoder { joint_index, field } => write!(
                f,
                "FAIL_CLOSED: encoder da junta {joint_index} contém valor não finito em '{field}'"
            ),
            Self::JointOrderMismatch {
                expected_index,
                actual_index,
            } => write!(
                f,
                "FAIL_CLOSED: ordem de junta inválida no vetor 33-DOF (esperado {expected_index}, recebido {actual_index})"
            ),
            Self::StaleEncoderFeedback {
                age_ns,
                max_stale_ns,
            } => write!(
                f,
                "FAIL_CLOSED: feedback de encoders obsoleto (idade={age_ns} ns > limite={max_stale_ns} ns)"
            ),
            Self::EncoderClockSkew {
                skew_ns,
                max_stale_ns,
            } => write!(
                f,
                "FAIL_CLOSED: skew temporal de encoders (skew={skew_ns} ns > limite={max_stale_ns} ns)"
            ),
            Self::InvalidDepthDimensions { width, height, len } => write!(
                f,
                "FAIL_CLOSED: dimensões de profundidade inválidas ({width}x{height}, len={len})"
            ),
            Self::InvalidDepthConfig(reason) => {
                write!(f, "FAIL_CLOSED: configuração de profundidade inválida: {reason}")
            }
            Self::LockPoisoned(reason) => {
                write!(f, "FAIL_CLOSED: trava interna envenenada: {reason}")
            }
            Self::NonFiniteDepthPixel { index } => write!(
                f,
                "FAIL_CLOSED: pixel de profundidade não finito (NaN/Inf) no índice {index}"
            ),
            Self::ExcessiveInvalidDepthPixels {
                invalid_count,
                total_count,
            } => write!(
                f,
                "FAIL_CLOSED: proporção excessiva de pixels inválidos ({invalid_count}/{total_count})"
            ),
            Self::StaleDepthFrame { age_ns, max_age_ns } => write!(
                f,
                "FAIL_CLOSED: quadro de profundidade obsoleto (idade={age_ns} ns > limite={max_age_ns} ns)"
            ),
            Self::DepthClockSkew {
                skew_ns,
                max_skew_ns,
            } => write!(
                f,
                "FAIL_CLOSED: skew temporal de profundidade (skew={skew_ns} ns > limite={max_skew_ns} ns)"
            ),
        }
    }
}

impl std::error::Error for SensorFusionError {}

/// Número de palavras `u64` para serialização lock-free de `JointEncoderVector33` (`1 + 3 * 33 = 100`).
pub const JOINT_ENCODER_VECTOR33_WORDS: usize = 1 + 3 * JOINT_DOF_COUNT;

/// Vetor determinístico de amostras dos 33 encoders articulares
/// carimbado no relógio monotônico comum.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JointEncoderVector33 {
    /// Timestamp monotônico da captura do quadro de 33 DOF (ns).
    pub captured_at_ns: u64,
    /// Telemetria articular canônica das 33 juntas do humanóide.
    #[serde(with = "serde_joint_feedback_33")]
    pub joints: [ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT],
}

mod serde_joint_feedback_33 {
    use super::{ProprioceptiveJointEncoderSample, JOINT_DOF_COUNT};
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(
        arr: &[ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT],
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(JOINT_DOF_COUNT)?;
        for val in arr {
            tup.serialize_element(val)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<[ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FeedbackArray33Visitor;

        impl<'de> Visitor<'de> for FeedbackArray33Visitor {
            type Value = [ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "um arranjo de {JOINT_DOF_COUNT} ProprioceptiveJointEncoderSample"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out =
                    core::array::from_fn(|i| ProprioceptiveJointEncoderSample::initial(i as u8));
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| DeError::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(JOINT_DOF_COUNT, FeedbackArray33Visitor)
    }
}

impl FixedWords<JOINT_ENCODER_VECTOR33_WORDS> for JointEncoderVector33 {
    #[inline]
    fn to_words(&self) -> [u64; JOINT_ENCODER_VECTOR33_WORDS] {
        let mut words = [0u64; JOINT_ENCODER_VECTOR33_WORDS];
        words[0] = self.captured_at_ns;
        for (idx, fb) in self.joints.iter().enumerate() {
            let base = 1 + idx * 3;
            let meta = u64::from(fb.joint_index) | (u64::from(fb.error_code) << 24);
            words[base] = meta;
            words[base + 1] = u64::from(fb.position_rad.to_bits())
                | (u64::from(fb.velocity_rad_s.to_bits()) << 32);
            words[base + 2] =
                u64::from(fb.torque_nm.to_bits()) | (u64::from(fb.temperature_c.to_bits()) << 32);
        }
        words
    }

    #[inline]
    fn from_words(words: &[u64; JOINT_ENCODER_VECTOR33_WORDS]) -> Self {
        let joints = core::array::from_fn(|idx| {
            let base = 1 + idx * 3;
            let meta = words[base];
            let joint_index = (meta & 0xFF) as u8;
            let error_code = ((meta >> 24) & 0xFFFF) as u16;
            let pos_vel = words[base + 1];
            let torque_temp = words[base + 2];
            ProprioceptiveJointEncoderSample {
                joint_index,
                position_rad: f32::from_bits(pos_vel as u32),
                velocity_rad_s: f32::from_bits((pos_vel >> 32) as u32),
                torque_nm: f32::from_bits(torque_temp as u32),
                temperature_c: f32::from_bits((torque_temp >> 32) as u32),
                error_code,
            }
        });
        Self {
            captured_at_ns: words[0],
            joints,
        }
    }
}

impl JointEncoderVector33 {
    /// Constrói um vetor de encoders 33-DOF a partir do timestamp monotônico e das 33 amostras.
    #[inline]
    pub const fn new(
        captured_at_ns: u64,
        joints: [ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT],
    ) -> Self {
        Self {
            captured_at_ns,
            joints,
        }
    }

    /// Valida timestamp não nulo (`captured_at_ns > 0`), ordem canônica das 33 juntas,
    /// finitude (`NaN`/`Inf`) e deriva temporal (`<= max_stale_ns`).
    pub fn validate_against_timestamp(
        &self,
        reference_ns: u64,
        max_stale_ns: u64,
    ) -> Result<(), SensorFusionError> {
        if self.captured_at_ns == 0 {
            return Err(SensorFusionError::StaleEncoderFeedback {
                age_ns: reference_ns,
                max_stale_ns,
            });
        }
        if self.captured_at_ns > reference_ns {
            let skew_ns = self.captured_at_ns - reference_ns;
            if skew_ns > max_stale_ns {
                return Err(SensorFusionError::EncoderClockSkew {
                    skew_ns,
                    max_stale_ns,
                });
            }
        } else {
            let age_ns = reference_ns - self.captured_at_ns;
            if age_ns > max_stale_ns {
                return Err(SensorFusionError::StaleEncoderFeedback {
                    age_ns,
                    max_stale_ns,
                });
            }
        }

        for (idx, fb) in self.joints.iter().enumerate() {
            let actual = usize::from(fb.joint_index);
            if actual != idx {
                return Err(SensorFusionError::JointOrderMismatch {
                    expected_index: idx,
                    actual_index: actual,
                });
            }
            if !fb.position_rad.is_finite() {
                return Err(SensorFusionError::NonFiniteEncoder {
                    joint_index: idx,
                    field: "position_rad".into(),
                });
            }
            if !fb.velocity_rad_s.is_finite() {
                return Err(SensorFusionError::NonFiniteEncoder {
                    joint_index: idx,
                    field: "velocity_rad_s".into(),
                });
            }
            if !fb.torque_nm.is_finite() {
                return Err(SensorFusionError::NonFiniteEncoder {
                    joint_index: idx,
                    field: "torque_nm".into(),
                });
            }
            if !fb.temperature_c.is_finite() {
                return Err(SensorFusionError::NonFiniteEncoder {
                    joint_index: idx,
                    field: "temperature_c".into(),
                });
            }
        }
        Ok(())
    }
}

const fn default_zero_f32_33() -> [f32; JOINT_DOF_COUNT] {
    [0.0; JOINT_DOF_COUNT]
}

mod serde_f32_33 {
    use super::JOINT_DOF_COUNT;
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(arr: &[f32; JOINT_DOF_COUNT], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(JOINT_DOF_COUNT)?;
        for val in arr {
            tup.serialize_element(val)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[f32; JOINT_DOF_COUNT], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Array33Visitor;

        impl<'de> Visitor<'de> for Array33Visitor {
            type Value = [f32; JOINT_DOF_COUNT];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "um arranjo de {JOINT_DOF_COUNT} valores f32")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0.0f32; JOINT_DOF_COUNT];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| DeError::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(JOINT_DOF_COUNT, Array33Visitor)
    }
}

/// Limite físico superior para aceleração linear da IMU (m/s², ~20 g).
pub const MAX_IMU_ACCEL_MPS2: f64 = 200.0;
/// Limite físico superior para velocidade angular da IMU (rad/s).
pub const MAX_IMU_GYRO_RADPS: f64 = 50.0;
/// Limite físico máximo de passo temporal `dt_s` aceito pelo EKF (s).
pub const MAX_PHYSICAL_DT_S: f64 = 1.0;
/// Limite padrão de obsolescência da telemetria articular 33-DOF (5 ms em nanossegundos).
pub const DEFAULT_JOINT_STALE_THRESHOLD_NS: u64 = 5_000_000;
/// Limite físico superior para posição de encoder articular (rad).
pub const MAX_JOINT_POSITION_RAD: f64 = 4.0 * std::f64::consts::PI;
/// Limite físico superior para velocidade de encoder articular (rad/s).
pub const MAX_JOINT_VELOCITY_RADPS: f64 = 50.0;

/// Número de palavras `u64` para serialização lock-free de `FusedProprioceptiveState`:
/// 17 palavras base + 3 metadados articulares/covariância + 33 pares `(pos_f32, vel_f32)` empacotados.
pub const FUSED_STATE_WORDS: usize = 20 + JOINT_DOF_COUNT;

/// Amostra bruta da IMU com carimbo temporal obtido no ponto de captura (`PC-2`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ImuSample {
    /// Sequência monotônica da amostra.
    pub sequence: u64,
    /// Aceleração linear `[ax, ay, az]` em m/s².
    pub accel_mps2: [f64; 3],
    /// Velocidade angular `[gx, gy, gz]` em rad/s.
    pub gyro_radps: [f64; 3],
    /// Metadados de captura e carimbo temporal (`PC-2`).
    pub timing: CaptureTiming,
}

impl ImuSample {
    /// Valida finitude (`is_finite`) e limites físicos de aceleração e giroscópio (`PC-4`).
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.accel_mps2
            .iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_IMU_ACCEL_MPS2)
            && self
                .gyro_radps
                .iter()
                .all(|v| v.is_finite() && v.abs() <= MAX_IMU_GYRO_RADPS)
    }
}

/// Contrato de fonte de amostras IMU com carimbo temporal monotônico no ponto de captura (`PC-1`, `PC-2`).
pub trait ImuFrameSource: Send {
    /// Captura a próxima amostra IMU carimbada no relógio monotônico comum.
    fn next_sample(&mut self, clock: &MonotonicClock) -> ImuSample;
}

/// Contrato de fonte de feedback dos 33 encoders articulares (`JointEncoderVector33`)
/// com carimbo temporal monotônico no relógio comum (`PC-1`, `PC-4`).
pub trait EncoderFrameSource: Send {
    /// Captura o vetor mais recente dos 33 encoders articulares no relógio monotônico comum.
    ///
    /// Retorna `None` quando não há leitura articular disponível no ciclo atual, sinalizando
    /// degradação fail-closed (`FLAG_ENCODERS_STALE`) sem bloquear o loop proprioceptivo de 1 kHz.
    fn next_encoders(&mut self, clock: &MonotonicClock) -> Option<JointEncoderVector33>;
}

/// Adaptador de fonte de encoders 33-DOF baseado em quadros calibrados ou gravados em bancada.
#[derive(Debug, Clone)]
pub struct RecordedEncoderFrameSource {
    frames: Vec<[ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT]>,
    cursor: usize,
}

impl RecordedEncoderFrameSource {
    /// Cria uma fonte de encoders 33-DOF validando ordem canônica e finitude em modo fail-closed.
    pub fn from_frames(
        frames: Vec<[ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT]>,
    ) -> Result<Self, &'static str> {
        if frames.is_empty() {
            return Err("lista de quadros de encoders gravados não pode ser vazia");
        }
        for joints in &frames {
            for (idx, fb) in joints.iter().enumerate() {
                if usize::from(fb.joint_index) != idx {
                    return Err(
                        "quadro de encoders gravado diverge da ordem canônica 0..JOINT_DOF_COUNT",
                    );
                }
                if !fb.position_rad.is_finite()
                    || !fb.velocity_rad_s.is_finite()
                    || !fb.torque_nm.is_finite()
                    || !fb.temperature_c.is_finite()
                {
                    return Err("quadro de encoders gravado contém valor não finito");
                }
            }
        }
        Ok(Self { frames, cursor: 0 })
    }

    /// Cria uma fonte de encoders 33-DOF calibrada em repouso nominal (todas as juntas em zero).
    pub fn calibrated_stationary() -> Self {
        let joints =
            core::array::from_fn(|idx| ProprioceptiveJointEncoderSample::initial(idx as u8));
        Self {
            frames: vec![joints],
            cursor: 0,
        }
    }
}

impl EncoderFrameSource for RecordedEncoderFrameSource {
    #[inline]
    fn next_encoders(&mut self, clock: &MonotonicClock) -> Option<JointEncoderVector33> {
        let joints = self.frames[self.cursor];
        self.cursor = (self.cursor + 1) % self.frames.len();
        Some(JointEncoderVector33::new(clock.now_ns(), joints))
    }
}

/// Adaptador de fonte IMU baseado em amostras calibradas reais ou gravadas em bancada.
#[derive(Debug, Clone)]
pub struct RecordedImuFrameSource {
    adapter: ImuCaptureAdapter,
    samples: Vec<([f64; 3], [f64; 3])>,
    cursor: usize,
}

impl RecordedImuFrameSource {
    /// Cria uma fonte IMU a partir de leituras `(accel_mps2, gyro_radps)` gravadas.
    pub fn from_samples(samples: Vec<([f64; 3], [f64; 3])>) -> Result<Self, &'static str> {
        if samples.is_empty() {
            return Err("lista de amostras IMU gravadas não pode ser vazia");
        }
        for (accel, gyro) in &samples {
            if !accel
                .iter()
                .all(|v| v.is_finite() && v.abs() <= MAX_IMU_ACCEL_MPS2)
                || !gyro
                    .iter()
                    .all(|v| v.is_finite() && v.abs() <= MAX_IMU_GYRO_RADPS)
            {
                return Err(
                    "amostra IMU gravada contém valor não finito ou fora dos limites físicos",
                );
            }
        }
        Ok(Self {
            adapter: ImuCaptureAdapter::new(),
            samples,
            cursor: 0,
        })
    }

    /// Cria uma fonte IMU calibrada em repouso nominal (gravidade em eixo Z, giroscópio nulo).
    pub fn calibrated_stationary() -> Self {
        Self {
            adapter: ImuCaptureAdapter::new(),
            samples: vec![([0.0, 0.0, 9.80665], [0.0, 0.0, 0.0])],
            cursor: 0,
        }
    }

    /// Cria uma fonte IMU calibrada nominal para auditoria e inicialização.
    pub fn calibrated_nominal() -> Self {
        let mut samples = Vec::with_capacity(64);
        for idx in 0..64 {
            let phase = (idx as f64) * 0.09817477042468103;
            samples.push((
                [0.01 * phase.sin(), 0.008 * phase.cos(), 9.80665],
                [0.002 * phase.cos(), -0.002 * phase.sin(), 0.0005],
            ));
        }
        Self {
            adapter: ImuCaptureAdapter::new(),
            samples,
            cursor: 0,
        }
    }
}

impl ImuFrameSource for RecordedImuFrameSource {
    #[inline]
    fn next_sample(&mut self, clock: &MonotonicClock) -> ImuSample {
        let (accel, gyro) = self.samples[self.cursor];
        self.cursor = (self.cursor + 1) % self.samples.len();
        self.adapter.capture(clock, accel, gyro)
    }
}

/// Gerador sintético determinístico de IMU restrito a testes (`test` / `feature = "test-utils"`).
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default)]
pub struct SyntheticImuFrameSource {
    adapter: ImuCaptureAdapter,
    cycles: u64,
}

#[cfg(any(test, feature = "test-utils"))]
impl SyntheticImuFrameSource {
    /// Cria um gerador sintético determinístico de amostras IMU.
    pub fn new() -> Self {
        Self {
            adapter: ImuCaptureAdapter::new(),
            cycles: 0,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ImuFrameSource for SyntheticImuFrameSource {
    #[inline]
    fn next_sample(&mut self, clock: &MonotonicClock) -> ImuSample {
        let phase = (self.cycles as f64) * 0.006283185307179587;
        self.cycles = self.cycles.wrapping_add(1);
        self.adapter.capture(
            clock,
            [0.02 * phase.sin(), 0.015 * phase.cos(), 9.80665],
            [0.005 * phase.cos(), -0.004 * phase.sin(), 0.001],
        )
    }
}

/// Adaptador de captura IMU que carimba o timestamp imediatamente na aquisição (`PC-2`).
#[derive(Debug, Default, Clone)]
pub struct ImuCaptureAdapter {
    next_sequence: u64,
}

impl ImuCaptureAdapter {
    /// Cria um adaptador de captura IMU inicializado no índice zero.
    pub fn new() -> Self {
        Self { next_sequence: 0 }
    }

    /// Captura uma amostra da IMU carimbando-a imediatamente no relógio monotônico comum.
    #[inline]
    pub fn capture(
        &mut self,
        clock: &MonotonicClock,
        accel_mps2: [f64; 3],
        gyro_radps: [f64; 3],
    ) -> ImuSample {
        let timing = clock.stamp_capture();
        self.next_sequence = self.next_sequence.wrapping_add(1);
        ImuSample {
            sequence: self.next_sequence,
            accel_mps2,
            gyro_radps,
            timing,
        }
    }
}

/// Estado estimado pelo filtro EKF proprioceptivo (6 estados IMU + 33 DOF articulares).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EkfState {
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub vz_mps: f64,
    pub covariance_trace: f64,
    #[serde(default)]
    pub encoder_covariance_trace: f64,
    #[serde(with = "serde_f32_33", default = "default_zero_f32_33")]
    pub joint_positions_rad: [f32; JOINT_DOF_COUNT],
    #[serde(with = "serde_f32_33", default = "default_zero_f32_33")]
    pub joint_velocities_rad_s: [f32; JOINT_DOF_COUNT],
    #[serde(default)]
    pub joint_feedback_timestamp_ns: u64,
    #[serde(default)]
    pub joint_valid_mask: u64,
    #[serde(default)]
    pub joint_flags: u64,
}

impl Default for EkfState {
    fn default() -> Self {
        Self {
            roll_rad: 0.0,
            pitch_rad: 0.0,
            yaw_rad: 0.0,
            vx_mps: 0.0,
            vy_mps: 0.0,
            vz_mps: 0.0,
            covariance_trace: 0.0,
            encoder_covariance_trace: 0.0,
            joint_positions_rad: [0.0; JOINT_DOF_COUNT],
            joint_velocities_rad_s: [0.0; JOINT_DOF_COUNT],
            joint_feedback_timestamp_ns: 0,
            joint_valid_mask: 0,
            joint_flags: 0,
        }
    }
}

/// Filtro de Kalman Estendido (EKF) proprioceptivo de 6 estados IMU + 33 DOF articulares em memória fixa na pilha.
///
/// Projetado para executar a 1 kHz sem nenhuma alocação dinâmica no caminho crítico (`PC-4`).
#[derive(Debug, Clone, Copy)]
pub struct ProprioceptiveEkf {
    /// Vetor de estado IMU `[roll, pitch, yaw, vx, vy, vz]`.
    x: [f64; 6],
    /// Matriz de covariância 6x6 da IMU em arranjo fixo.
    p: [[f64; 6]; 6],
    /// Ruído de processo na diagonal da IMU.
    q_diag: [f64; 6],
    /// Ruído de medição de atitude (acelerômetro).
    r_attitude: f64,
    /// Amortecimento de velocidade na atualização de repouso (ZUPT suave).
    velocity_damping: f64,
    /// Posições articulares estimadas `[rad]` para os 33 DOF.
    joint_pos: [f64; JOINT_DOF_COUNT],
    /// Velocidades articulares estimadas `[rad/s]` para os 33 DOF.
    joint_vel: [f64; JOINT_DOF_COUNT],
    /// Variância diagonal de posição articular por DOF.
    joint_pos_var: [f64; JOINT_DOF_COUNT],
    /// Variância diagonal de velocidade articular por DOF.
    joint_vel_var: [f64; JOINT_DOF_COUNT],
    /// Ruído de processo da posição articular.
    q_joint_pos: f64,
    /// Ruído de processo da velocidade articular.
    q_joint_vel: f64,
    /// Ruído de medição do encoder de posição articular.
    r_joint_pos: f64,
    /// Ruído de medição do encoder de velocidade articular.
    r_joint_vel: f64,
    /// Timestamp da última telemetria articular aceita (ns).
    last_joint_timestamp_ns: u64,
    /// Máscara de bits das juntas válidas na última fusão (`0..33`).
    last_joint_valid_mask: u64,
    /// Flags de status articular da última atualização.
    last_joint_flags: u64,
}

impl Default for ProprioceptiveEkf {
    fn default() -> Self {
        Self::new()
    }
}

impl ProprioceptiveEkf {
    /// Inicializa o EKF proprioceptivo com covariância diagonal estável para IMU e 33 DOF.
    pub fn new() -> Self {
        let mut p = [[0.0; 6]; 6];
        for (i, row) in p.iter_mut().enumerate() {
            row[i] = 1e-2;
        }
        Self {
            x: [0.0; 6],
            p,
            q_diag: [1e-5, 1e-5, 1e-5, 1e-4, 1e-4, 1e-4],
            r_attitude: 2.5e-2,
            velocity_damping: 0.995,
            joint_pos: [0.0; JOINT_DOF_COUNT],
            joint_vel: [0.0; JOINT_DOF_COUNT],
            joint_pos_var: [1e-2; JOINT_DOF_COUNT],
            joint_vel_var: [1e-2; JOINT_DOF_COUNT],
            q_joint_pos: 1e-5,
            q_joint_vel: 1e-4,
            r_joint_pos: 5e-4,
            r_joint_vel: 2e-3,
            last_joint_timestamp_ns: 0,
            last_joint_valid_mask: 0,
            last_joint_flags: 0,
        }
    }

    /// Retorna o último timestamp monotônico de encoders fundido com sucesso (ns).
    #[inline]
    pub fn last_encoder_timestamp_ns(&self) -> u64 {
        self.last_joint_timestamp_ns
    }

    /// Retorna o snapshot atual finito do estado EKF (IMU + 33 DOF articulares).
    #[inline]
    pub fn current_state(&self) -> EkfState {
        let mut trace =
            self.p[0][0] + self.p[1][1] + self.p[2][2] + self.p[3][3] + self.p[4][4] + self.p[5][5];
        let mut enc_trace = 0.0;
        let mut joint_positions_rad = [0.0f32; JOINT_DOF_COUNT];
        let mut joint_velocities_rad_s = [0.0f32; JOINT_DOF_COUNT];
        for i in 0..JOINT_DOF_COUNT {
            enc_trace += self.joint_pos_var[i] + self.joint_vel_var[i];
            joint_positions_rad[i] = self.joint_pos[i] as f32;
            joint_velocities_rad_s[i] = self.joint_vel[i] as f32;
        }
        if (self.last_joint_flags & FLAG_JOINTS_AVAILABLE) != 0 {
            trace += enc_trace;
        }
        EkfState {
            roll_rad: self.x[0],
            pitch_rad: self.x[1],
            yaw_rad: self.x[2],
            vx_mps: self.x[3],
            vy_mps: self.x[4],
            vz_mps: self.x[5],
            covariance_trace: trace,
            encoder_covariance_trace: enc_trace,
            joint_positions_rad,
            joint_velocities_rad_s,
            joint_feedback_timestamp_ns: self.last_joint_timestamp_ns,
            joint_valid_mask: self.last_joint_valid_mask,
            joint_flags: self.last_joint_flags,
        }
    }

    /// Executa predição cinemática por giroscópio/acelerômetro e atualização por gravidade
    /// sem alocação dinâmica, com guarda fail-closed contra `NaN`, `±∞` e valores fora de faixa (`PC-4`).
    #[inline]
    pub fn step(&mut self, imu: &ImuSample, dt_s: f64) -> EkfState {
        if !imu.is_valid() || !dt_s.is_finite() || dt_s <= 0.0 || dt_s > MAX_PHYSICAL_DT_S {
            return self.current_state();
        }
        if let Some((next_x, next_p)) = self.compute_imu_candidate(imu, dt_s) {
            self.x = next_x;
            self.p = next_p;
        }
        self.current_state()
    }

    /// Executa fusão conjunta determinística (IMU 6-eixos + vetor `[ProprioceptiveJointEncoderSample; 33]`)
    /// em modo fail-closed: rejeita `NaN`/`Inf`, ordem incorreta das juntas, timestamp nulo (`captured_at_ns == 0`),
    /// feedback obsoleto/desalinhado (`> max_stale_ns`, padrão 5 ms) ou violação de monotonicidade estrita
    /// (`captured_at_ns <= last_joint_timestamp_ns` quando `last_joint_timestamp_ns > 0`, retornando
    /// `SensorFusionError::RegressiveTimestamp`) sem mutar o estado interno.
    pub fn step_with_encoders(
        &mut self,
        imu: &ImuSample,
        encoders: &JointEncoderVector33,
        dt_s: f64,
        now_ns: u64,
        max_stale_ns: u64,
    ) -> Result<EkfState, SensorFusionError> {
        if !imu.is_valid() {
            return Err(SensorFusionError::NonFiniteImu);
        }
        if !dt_s.is_finite() || dt_s <= 0.0 || dt_s > MAX_PHYSICAL_DT_S {
            return Err(SensorFusionError::InvalidDt { dt_s });
        }
        encoders.validate_against_timestamp(now_ns, max_stale_ns)?;
        encoders.validate_against_timestamp(imu.timing.captured_at_ns, max_stale_ns)?;
        if self.last_joint_timestamp_ns > 0
            && encoders.captured_at_ns <= self.last_joint_timestamp_ns
        {
            return Err(SensorFusionError::RegressiveTimestamp {
                modality: SensorModality::JointEncoder,
                previous_ns: self.last_joint_timestamp_ns,
                received_ns: encoders.captured_at_ns,
            });
        }

        let (next_x, next_p) = self
            .compute_imu_candidate(imu, dt_s)
            .ok_or(SensorFusionError::NonFiniteImu)?;

        let dt = dt_s.clamp(1e-5, 0.05);
        let mut next_jpos = self.joint_pos;
        let mut next_jvel = self.joint_vel;
        let mut next_jcov_pos = self.joint_pos_var;
        let mut next_jcov_vel = self.joint_vel_var;

        for i in 0..JOINT_DOF_COUNT {
            let meas_pos = f64::from(encoders.joints[i].position_rad);
            let meas_vel = f64::from(encoders.joints[i].velocity_rad_s);

            let pred_pos = next_jpos[i] + next_jvel[i] * dt;
            let pred_vel = next_jvel[i];
            let pred_cov_pos = next_jcov_pos[i] + self.q_joint_pos * dt * 1_000.0;
            let pred_cov_vel = next_jcov_vel[i] + self.q_joint_vel * dt * 1_000.0;

            let k_pos = pred_cov_pos / (pred_cov_pos + self.r_joint_pos);
            let k_vel = pred_cov_vel / (pred_cov_vel + self.r_joint_vel);

            next_jpos[i] = pred_pos + k_pos * (meas_pos - pred_pos);
            next_jvel[i] = pred_vel + k_vel * (meas_vel - pred_vel);
            next_jcov_pos[i] = (1.0 - k_pos) * pred_cov_pos;
            next_jcov_vel[i] = (1.0 - k_vel) * pred_cov_vel;

            if !next_jpos[i].is_finite()
                || !next_jvel[i].is_finite()
                || !next_jcov_pos[i].is_finite()
                || next_jcov_pos[i] < 0.0
                || !next_jcov_vel[i].is_finite()
                || next_jcov_vel[i] < 0.0
            {
                return Err(SensorFusionError::NonFiniteEncoder {
                    joint_index: i,
                    field: "ekf_update".into(),
                });
            }
        }

        // Commit atômico apenas após todas as validações fail-closed passarem.
        self.x = next_x;
        self.p = next_p;
        self.joint_pos = next_jpos;
        self.joint_vel = next_jvel;
        self.joint_pos_var = next_jcov_pos;
        self.joint_vel_var = next_jcov_vel;
        self.last_joint_timestamp_ns = encoders.captured_at_ns;
        self.last_joint_valid_mask = (1u64 << JOINT_DOF_COUNT) - 1;
        self.last_joint_flags = FLAG_JOINTS_AVAILABLE;

        Ok(self.current_state())
    }

    #[inline]
    fn compute_imu_candidate(
        &self,
        imu: &ImuSample,
        dt_s: f64,
    ) -> Option<([f64; 6], [[f64; 6]; 6])> {
        let dt = dt_s.clamp(1e-5, 0.05);
        let [ax, ay, az] = imu.accel_mps2;
        let [gx, gy, gz] = imu.gyro_radps;

        // 1. Predição de estado: integração de orientação e velocidade linear sobre cópia candidata.
        let mut next_x = self.x;
        let mut next_p = self.p;

        next_x[0] += gx * dt;
        next_x[1] += gy * dt;
        next_x[2] += gz * dt;

        let g = 9.80665;
        let (sin_r, cos_r) = next_x[0].sin_cos();
        let (sin_p, cos_p) = next_x[1].sin_cos();

        let linear_ax = ax + g * sin_p;
        let linear_ay = ay - g * sin_r * cos_p;
        let linear_az = az - g * cos_r * cos_p;

        next_x[3] = (next_x[3] + linear_ax * dt) * self.velocity_damping;
        next_x[4] = (next_x[4] + linear_ay * dt) * self.velocity_damping;
        next_x[5] = (next_x[5] + linear_az * dt) * self.velocity_damping;

        // 2. Predição de covariância P = F P F^T + Q (F próximo da identidade em 1 kHz).
        for i in 0..6 {
            next_p[i][i] += self.q_diag[i] * dt * 1_000.0;
        }

        // 3. Atualização de medição (roll e pitch observados pelo vetor gravidade).
        let accel_norm = (ax * ax + ay * ay + az * az).sqrt();
        if accel_norm.is_finite() && accel_norm > 1.0 {
            let meas_roll = ay.atan2(az);
            let meas_pitch = (-ax).atan2((ay * ay + az * az).sqrt().max(1e-6));

            // Ganho de Kalman escalar por canal de atitude (observação desacoplada).
            let k_roll = next_p[0][0] / (next_p[0][0] + self.r_attitude);
            let k_pitch = next_p[1][1] / (next_p[1][1] + self.r_attitude);

            next_x[0] += k_roll * (meas_roll - next_x[0]);
            next_x[1] += k_pitch * (meas_pitch - next_x[1]);

            next_p[0][0] *= 1.0 - k_roll;
            next_p[1][1] *= 1.0 - k_pitch;
        }

        // Guarda final fail-closed: nunca commita estado ou covariância não finitos.
        let diag_finite = (0..6).all(|i| next_p[i][i].is_finite() && next_p[i][i] >= 0.0);
        if next_x.iter().all(|v| v.is_finite()) && diag_finite {
            Some((next_x, next_p))
        } else {
            None
        }
    }

    /// Executa a fusão proprioceptiva de IMU 6-eixos com os 33 encoders articulares
    /// (`[ProprioceptiveJointEncoderSample; 33]`), validando frescor temporal (`max_joint_age_ns`), finitude e
    /// integridade por junta sem alocação dinâmica (`PC-4`).
    #[inline]
    pub fn update_with_joints(
        &mut self,
        imu: &ImuSample,
        joints: &[ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT],
        joint_timestamp_ns: u64,
        dt_s: f64,
        max_joint_age_ns: u64,
    ) -> EkfState {
        // 1. Executa primeiro o passo de 6 estados da IMU (com guarda fail-closed própria).
        let _ = self.step(imu, dt_s);

        if !dt_s.is_finite() || dt_s <= 0.0 || dt_s > MAX_PHYSICAL_DT_S {
            self.last_joint_flags = FLAG_JOINTS_INVALID;
            return self.current_state();
        }

        // 2. Validação temporal fail-closed: rejeita feedback articular sem timestamp,
        // obsoleto (`age_ns > max_joint_age_ns`) ou adiantado acima do skew permitido.
        let imu_ts = imu.timing.captured_at_ns;
        let age_ns = imu_ts.saturating_sub(joint_timestamp_ns);
        let future_skew_ns = joint_timestamp_ns.saturating_sub(imu_ts);
        if joint_timestamp_ns == 0 || age_ns > max_joint_age_ns || future_skew_ns > max_joint_age_ns
        {
            self.last_joint_flags = FLAG_JOINTS_STALE;
            return self.current_state();
        }

        // 3. Predição e atualização de Kalman diagonal por junta (33 DOF em pilha, zero alocação).
        let dt = dt_s.clamp(1e-5, 0.05);
        let mut next_pos = self.joint_pos;
        let mut next_vel = self.joint_vel;
        let mut next_pos_var = self.joint_pos_var;
        let mut next_vel_var = self.joint_vel_var;
        let mut valid_mask = 0u64;
        let mut any_invalid = false;

        for (i, fb) in joints.iter().enumerate() {
            let pos_meas = f64::from(fb.position_rad);
            let vel_meas = f64::from(fb.velocity_rad_s);
            let joint_ok = usize::from(fb.joint_index) == i
                && fb.error_code == 0
                && pos_meas.is_finite()
                && pos_meas.abs() <= MAX_JOINT_POSITION_RAD
                && vel_meas.is_finite()
                && vel_meas.abs() <= MAX_JOINT_VELOCITY_RADPS;

            if !joint_ok {
                any_invalid = true;
                continue;
            }

            let pred_pos = self.joint_pos[i] + self.joint_vel[i] * dt;
            let pred_vel = self.joint_vel[i];
            let pred_pos_var = self.joint_pos_var[i] + self.q_joint_pos * dt * 1_000.0;
            let pred_vel_var = self.joint_vel_var[i] + self.q_joint_vel * dt * 1_000.0;

            let k_pos = pred_pos_var / (pred_pos_var + self.r_joint_pos);
            let k_vel = pred_vel_var / (pred_vel_var + self.r_joint_vel);

            let upd_pos = pred_pos + k_pos * (pos_meas - pred_pos);
            let upd_vel = pred_vel + k_vel * (vel_meas - pred_vel);
            let upd_pos_var = (1.0 - k_pos) * pred_pos_var;
            let upd_vel_var = (1.0 - k_vel) * pred_vel_var;

            if upd_pos.is_finite()
                && upd_vel.is_finite()
                && upd_pos_var.is_finite()
                && upd_pos_var >= 0.0
                && upd_vel_var.is_finite()
                && upd_vel_var >= 0.0
            {
                next_pos[i] = upd_pos;
                next_vel[i] = upd_vel;
                next_pos_var[i] = upd_pos_var;
                next_vel_var[i] = upd_vel_var;
                valid_mask |= 1u64 << i;
            } else {
                any_invalid = true;
            }
        }

        if valid_mask != 0 {
            self.joint_pos = next_pos;
            self.joint_vel = next_vel;
            self.joint_pos_var = next_pos_var;
            self.joint_vel_var = next_vel_var;
            self.last_joint_timestamp_ns = joint_timestamp_ns;
            self.last_joint_valid_mask = valid_mask;
            self.last_joint_flags = if any_invalid {
                FLAG_JOINTS_AVAILABLE | FLAG_JOINTS_INVALID
            } else {
                FLAG_JOINTS_AVAILABLE
            };
        } else {
            self.last_joint_valid_mask = 0;
            self.last_joint_flags = FLAG_JOINTS_INVALID;
        }

        self.current_state()
    }
}

/// Estado fundido entregue ao canal do MCU central e ao snapshot cognitivo.
///
/// Estrutura de tamanho fixo (`Copy`) serializável em `FUSED_STATE_WORDS` palavras `u64` sem alocação.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FusedProprioceptiveState {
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
    pub nearest_obstacle_distance_m: f64,
    pub flags: u64,
    #[serde(default)]
    pub joint_feedback_timestamp_ns: u64,
    #[serde(default)]
    pub joint_valid_mask: u64,
    #[serde(with = "serde_f32_33", default = "default_zero_f32_33")]
    pub joint_positions_rad: [f32; JOINT_DOF_COUNT],
    #[serde(with = "serde_f32_33", default = "default_zero_f32_33")]
    pub joint_velocities_rad_s: [f32; JOINT_DOF_COUNT],
}

impl Default for FusedProprioceptiveState {
    fn default() -> Self {
        Self {
            sequence: 0,
            imu_timestamp_ns: 0,
            capture_to_timestamp_ns: 0,
            fused_at_ns: 0,
            cycle_latency_ns: 0,
            roll_rad: 0.0,
            pitch_rad: 0.0,
            yaw_rad: 0.0,
            vx_mps: 0.0,
            vy_mps: 0.0,
            vz_mps: 0.0,
            accel_norm_mps2: 0.0,
            covariance_trace: 0.0,
            encoder_timestamp_ns: 0,
            encoder_covariance_trace: 0.0,
            vision_timestamp_ns: 0,
            vision_obstacle_count: 0,
            nearest_obstacle_distance_m: 0.0,
            flags: 0,
            joint_feedback_timestamp_ns: 0,
            joint_valid_mask: 0,
            joint_positions_rad: [0.0; JOINT_DOF_COUNT],
            joint_velocities_rad_s: [0.0; JOINT_DOF_COUNT],
        }
    }
}

impl FusedProprioceptiveState {
    /// Indica se o snapshot de visão associado estava disponível e válido.
    #[inline]
    pub fn vision_available(&self) -> bool {
        (self.flags & FLAG_VISION_AVAILABLE) != 0
    }

    /// Indica se o snapshot de visão foi marcado como obsoleto por idade.
    #[inline]
    pub fn vision_stale(&self) -> bool {
        (self.flags & FLAG_VISION_STALE) != 0
    }

    /// Indica se a fusão temporal com visão foi rejeitada por skew (`PC-1`).
    #[inline]
    pub fn skew_rejected(&self) -> bool {
        (self.flags & FLAG_SKEW_REJECTED) != 0
    }

    /// Indica se a amostra da IMU foi rejeitada por valor não finito ou fora dos limites físicos (`PC-4`).
    #[inline]
    pub fn imu_invalid(&self) -> bool {
        (self.flags & FLAG_IMU_INVALID) != 0
    }

    /// Indica se o vetor de 33 encoders articulares foi fundido com sucesso neste ciclo.
    #[inline]
    pub fn encoders_available(&self) -> bool {
        (self.flags & FLAG_ENCODERS_AVAILABLE) != 0
    }

    /// Indica se o vetor de 33 encoders foi rejeitado por obsolescência (> 5 ms).
    #[inline]
    pub fn encoders_stale(&self) -> bool {
        (self.flags & FLAG_ENCODERS_STALE) != 0
    }

    /// Indica se o vetor de 33 encoders foi rejeitado por não finitude ou ordem inválida.
    #[inline]
    pub fn encoders_invalid(&self) -> bool {
        (self.flags & FLAG_ENCODERS_INVALID) != 0
    }

    /// Indica se telemetria articular 33-DOF válida foi fundida no ciclo.
    #[inline]
    pub fn joints_available(&self) -> bool {
        (self.flags & FLAG_JOINTS_AVAILABLE) != 0
    }

    /// Indica se a telemetria articular 33-DOF foi rejeitada por obsolescência ou skew temporal.
    #[inline]
    pub fn joints_stale(&self) -> bool {
        (self.flags & FLAG_JOINTS_STALE) != 0
    }

    /// Indica se alguma junta apresentou leitura inválida ou código de erro.
    #[inline]
    pub fn joints_invalid(&self) -> bool {
        (self.flags & FLAG_JOINTS_INVALID) != 0
    }
}

impl FixedWords<FUSED_STATE_WORDS> for FusedProprioceptiveState {
    #[inline]
    fn to_words(&self) -> [u64; FUSED_STATE_WORDS] {
        let mut words = [0u64; FUSED_STATE_WORDS];
        words[0] = self.sequence;
        words[1] = self.imu_timestamp_ns;
        words[2] = self.capture_to_timestamp_ns;
        words[3] = self.fused_at_ns;
        words[4] = self.cycle_latency_ns;
        words[5] = self.roll_rad.to_bits();
        words[6] = self.pitch_rad.to_bits();
        words[7] = self.yaw_rad.to_bits();
        words[8] = self.vx_mps.to_bits();
        words[9] = self.vy_mps.to_bits();
        words[10] = self.vz_mps.to_bits();
        words[11] = self.accel_norm_mps2.to_bits();
        words[12] = self.covariance_trace.to_bits();
        words[13] = self.vision_timestamp_ns;
        words[14] = u64::from(self.vision_obstacle_count);
        words[15] = self.nearest_obstacle_distance_m.to_bits();
        words[16] = self.flags;
        words[17] = if self.joint_feedback_timestamp_ns != 0 {
            self.joint_feedback_timestamp_ns
        } else {
            self.encoder_timestamp_ns
        };
        words[18] = self.joint_valid_mask;
        words[19] = self.encoder_covariance_trace.to_bits();
        for i in 0..JOINT_DOF_COUNT {
            let pos_bits = u64::from(self.joint_positions_rad[i].to_bits());
            let vel_bits = u64::from(self.joint_velocities_rad_s[i].to_bits());
            words[20 + i] = pos_bits | (vel_bits << 32);
        }
        words
    }

    #[inline]
    fn from_words(words: &[u64; FUSED_STATE_WORDS]) -> Self {
        let mut joint_positions_rad = [0.0f32; JOINT_DOF_COUNT];
        let mut joint_velocities_rad_s = [0.0f32; JOINT_DOF_COUNT];
        for i in 0..JOINT_DOF_COUNT {
            let packed = words[20 + i];
            joint_positions_rad[i] = f32::from_bits(packed as u32);
            joint_velocities_rad_s[i] = f32::from_bits((packed >> 32) as u32);
        }
        Self {
            sequence: words[0],
            imu_timestamp_ns: words[1],
            capture_to_timestamp_ns: words[2],
            fused_at_ns: words[3],
            cycle_latency_ns: words[4],
            roll_rad: f64::from_bits(words[5]),
            pitch_rad: f64::from_bits(words[6]),
            yaw_rad: f64::from_bits(words[7]),
            vx_mps: f64::from_bits(words[8]),
            vy_mps: f64::from_bits(words[9]),
            vz_mps: f64::from_bits(words[10]),
            accel_norm_mps2: f64::from_bits(words[11]),
            covariance_trace: f64::from_bits(words[12]),
            encoder_timestamp_ns: words[17],
            encoder_covariance_trace: f64::from_bits(words[19]),
            vision_timestamp_ns: words[13],
            vision_obstacle_count: words[14] as u32,
            nearest_obstacle_distance_m: f64::from_bits(words[15]),
            flags: words[16],
            joint_feedback_timestamp_ns: words[17],
            joint_valid_mask: words[18],
            joint_positions_rad,
            joint_velocities_rad_s,
        }
    }
}

/// Funde a estimativa do EKF proprioceptivo com o último snapshot não bloqueante de visão,
/// aplicando verificação de idade (obsolescência) e validação de skew temporal (`PC-1`).
///
/// Executa sem nenhuma alocação dinâmica nem bloqueio.
#[inline]
pub fn fuse_proprioceptive_and_vision(
    imu: &ImuSample,
    ekf_state: &EkfState,
    vision: Option<&VisionSnapshot>,
    now_ns: u64,
    cycle_start_ns: u64,
    vision_stale_threshold_ns: u64,
    skew_validator: &TemporalAlignmentValidator,
) -> FusedProprioceptiveState {
    let mut flags = 0u64;
    let accel_norm_mps2 = if imu.is_valid() {
        let [ax, ay, az] = imu.accel_mps2;
        let norm = (ax * ax + ay * ay + az * az).sqrt();
        if norm.is_finite() {
            norm
        } else {
            flags |= FLAG_IMU_INVALID;
            0.0
        }
    } else {
        flags |= FLAG_IMU_INVALID;
        0.0
    };
    let mut vision_timestamp_ns = 0u64;
    let mut vision_obstacle_count = 0u32;
    let mut nearest_obstacle_distance_m = f64::INFINITY;

    let _ = skew_validator;
    if let Some(snap) = vision {
        vision_timestamp_ns = snap.captured_at_ns;
        let age_ns = now_ns.saturating_sub(snap.captured_at_ns);
        let causal_lag_ns = imu
            .timing
            .captured_at_ns
            .saturating_sub(snap.captured_at_ns);
        let is_stale = !snap.camera_online
            || age_ns > vision_stale_threshold_ns
            || causal_lag_ns > vision_stale_threshold_ns;
        if is_stale {
            flags |= FLAG_VISION_STALE;
        }
        // Separação de skew síncrono (max_skew_ns = 5 ms) vs. latência assíncrona de visão (100 ms):
        // timestamps de visão adiantados em relação à IMU indicam skew de relógio (`PC-1`) e são
        // validados pelo `skew_validator` síncrono; quadros causais de 30 Hz (14–35 ms) são
        // avaliados contra `vision_stale_threshold_ns`.
        if snap.captured_at_ns > imu.timing.captured_at_ns {
            match skew_validator.validate_pair(imu.timing.captured_at_ns, snap.captured_at_ns) {
                Ok(_) if !is_stale => {
                    flags |= FLAG_VISION_AVAILABLE;
                    vision_obstacle_count = snap.obstacle_count;
                    nearest_obstacle_distance_m = snap.nearest_obstacle_distance_m;
                }
                Err(_) => {
                    flags |= FLAG_SKEW_REJECTED;
                }
                Ok(_) => {}
            }
        } else if !is_stale {
            flags |= FLAG_VISION_AVAILABLE;
            vision_obstacle_count = snap.obstacle_count;
            nearest_obstacle_distance_m = snap.nearest_obstacle_distance_m;
        }
    } else {
        flags |= FLAG_VISION_STALE;
    }

    FusedProprioceptiveState {
        sequence: imu.sequence,
        imu_timestamp_ns: imu.timing.captured_at_ns,
        capture_to_timestamp_ns: imu.timing.capture_to_timestamp_ns,
        fused_at_ns: now_ns,
        cycle_latency_ns: now_ns.saturating_sub(cycle_start_ns),
        roll_rad: ekf_state.roll_rad,
        pitch_rad: ekf_state.pitch_rad,
        yaw_rad: ekf_state.yaw_rad,
        vx_mps: ekf_state.vx_mps,
        vy_mps: ekf_state.vy_mps,
        vz_mps: ekf_state.vz_mps,
        accel_norm_mps2,
        covariance_trace: ekf_state.covariance_trace,
        encoder_timestamp_ns: ekf_state.joint_feedback_timestamp_ns,
        encoder_covariance_trace: ekf_state.encoder_covariance_trace,
        vision_timestamp_ns,
        vision_obstacle_count,
        nearest_obstacle_distance_m,
        flags: flags | ekf_state.joint_flags,
        joint_feedback_timestamp_ns: ekf_state.joint_feedback_timestamp_ns,
        joint_valid_mask: ekf_state.joint_valid_mask,
        joint_positions_rad: ekf_state.joint_positions_rad,
        joint_velocities_rad_s: ekf_state.joint_velocities_rad_s,
    }
}

/// Funde em modo fail-closed o estado EKF (IMU 6-eixos + 33 encoders) com o snapshot de visão.
#[allow(clippy::too_many_arguments)]
pub fn fuse_proprioceptive_33dof_and_vision(
    ekf: &mut ProprioceptiveEkf,
    imu: &ImuSample,
    encoders: &JointEncoderVector33,
    dt_s: f64,
    vision: Option<&VisionSnapshot>,
    now_ns: u64,
    cycle_start_ns: u64,
    max_encoder_stale_ns: u64,
    vision_stale_threshold_ns: u64,
    skew_validator: &TemporalAlignmentValidator,
) -> Result<FusedProprioceptiveState, SensorFusionError> {
    let ekf_state = ekf.step_with_encoders(imu, encoders, dt_s, now_ns, max_encoder_stale_ns)?;
    let mut fused = fuse_proprioceptive_and_vision(
        imu,
        &ekf_state,
        vision,
        now_ns,
        cycle_start_ns,
        vision_stale_threshold_ns,
        skew_validator,
    );
    fused.encoder_timestamp_ns = encoders.captured_at_ns;
    fused.joint_feedback_timestamp_ns = encoders.captured_at_ns;
    fused.encoder_covariance_trace = ekf_state.encoder_covariance_trace;
    fused.joint_positions_rad = ekf_state.joint_positions_rad;
    fused.joint_velocities_rad_s = ekf_state.joint_velocities_rad_s;
    fused.flags |= FLAG_ENCODERS_AVAILABLE;
    Ok(fused)
}

/// Política normativa de frescor temporal e monotonicidade para fusão sensorial fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorFreshnessPolicy {
    /// Idade máxima permitida para amostras da IMU em relação a `now_ns` (ns).
    pub imu_max_age_ns: u64,
    /// Idade máxima permitida para amostras de encoders articulares em relação a `now_ns` (ns).
    pub encoder_max_age_ns: u64,
    /// Idade máxima permitida para quadros Depth/PointCloud/LiDAR em relação a `now_ns` (ns).
    pub depth_max_age_ns: u64,
    /// Limite máximo de avanço futuro `captured_at_ns - now_ns` tolerado (ns).
    pub max_future_skew_ns: u64,
    /// Intervalo máximo `dt_ns` aceito entre atualizações consecutivas da IMU (ns).
    pub max_step_dt_ns: u64,
    /// Exige monotonicidade estrita (`t_k > t_{k-1}`) para a IMU; quando `false`, rejeita apenas regressão (`t_k < t_{k-1}`).
    pub require_strictly_monotonic_imu: bool,
}

impl Default for SensorFreshnessPolicy {
    fn default() -> Self {
        Self {
            imu_max_age_ns: DEFAULT_IMU_MAX_AGE_NS,
            encoder_max_age_ns: DEFAULT_ENCODER_MAX_AGE_NS,
            depth_max_age_ns: DEFAULT_DEPTH_MAX_AGE_NS,
            max_future_skew_ns: DEFAULT_MAX_FUTURE_SKEW_NS,
            max_step_dt_ns: DEFAULT_MAX_STEP_DT_NS,
            require_strictly_monotonic_imu: true,
        }
    }
}

impl SensorFreshnessPolicy {
    /// Valida em modo fail-closed todos os parâmetros da política de frescor e monotonicidade.
    pub fn validate(&self) -> Result<(), SensorFusionError> {
        if self.imu_max_age_ns == 0 {
            return Err(SensorFusionError::InvalidPolicy(
                "imu_max_age_ns deve ser maior que zero".into(),
            ));
        }
        if self.encoder_max_age_ns == 0 {
            return Err(SensorFusionError::InvalidPolicy(
                "encoder_max_age_ns deve ser maior que zero".into(),
            ));
        }
        if self.depth_max_age_ns == 0 {
            return Err(SensorFusionError::InvalidPolicy(
                "depth_max_age_ns deve ser maior que zero".into(),
            ));
        }
        if self.max_step_dt_ns == 0 || self.max_step_dt_ns > 1_000_000_000 {
            return Err(SensorFusionError::InvalidPolicy(
                "max_step_dt_ns deve estar no intervalo (0, 1_000_000_000] ns".into(),
            ));
        }
        Ok(())
    }
}

/// Amostra de encoders articulares com velocidade linear derivada da cinemática direta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JointEncoderSample {
    /// Sequência monotônica do quadro de encoders.
    pub sequence: u64,
    /// Metadados de captura e carimbo temporal monotônico (`PC-2`).
    pub timing: CaptureTiming,
    /// Posições articulares em radianos (comprimento `1..=MAX_JOINT_ENCODERS`).
    pub joint_positions_rad: Vec<f64>,
    /// Velocidades articulares em rad/s (deve ter exatamente o mesmo comprimento de `joint_positions_rad`).
    pub joint_velocities_radps: Vec<f64>,
    /// Velocidade linear da base `[vx, vy, vz]` em m/s estimada pelos encoders.
    pub odometry_velocity_mps: [f64; 3],
    /// Variância positiva finita da observação de velocidade linear ((m/s)²).
    pub measurement_variance: f64,
}

/// Amostra de profundidade/nuvem de pontos/LiDAR registrada com observação de pose.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepthCloudSample {
    /// Sequência monotônica do quadro de profundidade/LiDAR.
    pub sequence: u64,
    /// Metadados de captura e carimbo temporal monotônico (`PC-2`).
    pub timing: CaptureTiming,
    /// Pontos 3D `[x, y, z]` em metros no referencial do sensor.
    pub points: Vec<[f64; 3]>,
    /// Observação de posição `[px, py, pz]` em metros no referencial de mundo.
    pub pose_observation_m: [f64; 3],
    /// Observação opcional de guinada (`yaw`) em radianos obtida por registro espacial.
    pub yaw_observation_rad: Option<f64>,
    /// Variância positiva finita da observação de posição (m²).
    pub position_variance_m2: f64,
    /// Quantidade mínima de pontos válidos exigida para aceitar este quadro.
    pub min_valid_points: usize,
}

/// Estado fundido 9-DoF com covariância simétrica positiva semidefinida e digest BLAKE3 determinístico.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FusedPoseState {
    /// Contador monotônico de atualizações aceitas pelo filtro.
    pub sequence: u64,
    /// Timestamp monotônico da última amostra aceita (ns).
    pub timestamp_ns: u64,
    /// Posição estimada `[px, py, pz]` em metros.
    pub position_m: [f64; 3],
    /// Velocidade linear estimada `[vx, vy, vz]` em m/s.
    pub velocity_mps: [f64; 3],
    /// Orientação estimada `[roll, pitch, yaw]` em radianos.
    pub orientation_rad: [f64; 3],
    /// Matriz de covariância 9x9 simétrica positiva semidefinida.
    pub covariance: [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM],
    /// Traço da matriz de covariância (`sum(P[i][i])`).
    pub covariance_trace: f64,
    /// Total de atualizações aceitas da IMU.
    pub imu_updates: u64,
    /// Total de atualizações aceitas de encoders articulares.
    pub encoder_updates: u64,
    /// Total de atualizações aceitas de Depth/PointCloud/LiDAR.
    pub depth_updates: u64,
    /// Total acumulado de quadros rejeitados em modo fail-closed.
    pub rejected_frames: u64,
    /// Último timestamp monotônico aceito da IMU (ns).
    pub last_imu_timestamp_ns: Option<u64>,
    /// Último timestamp monotônico aceito de encoders articulares (ns).
    pub last_encoder_timestamp_ns: Option<u64>,
    /// Último timestamp monotônico aceito de Depth/PointCloud/LiDAR (ns).
    pub last_depth_timestamp_ns: Option<u64>,
    /// Digest BLAKE3 determinístico sobre estado, covariância e contadores.
    pub state_digest: Digest32,
}

/// Contrato de filtro determinístico de fusão sensorial multi-modalidade.
pub trait SensorFusionFilter {
    /// Retorna a política ativa de frescor e monotonicidade.
    fn freshness_policy(&self) -> &SensorFreshnessPolicy;

    /// Retorna o snapshot imutável do estado fundido atual.
    fn state(&self) -> FusedPoseState;

    /// Ingere uma amostra da IMU validando monotonicidade, frescor e limites físicos em modo fail-closed.
    fn ingest_imu(
        &mut self,
        sample: &ImuSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError>;

    /// Ingere uma amostra de encoders articulares validando dimensões, monotonicidade e frescor em modo fail-closed.
    fn ingest_joint_encoder(
        &mut self,
        sample: &JointEncoderSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError>;

    /// Ingere uma nuvem Depth/PointCloud/LiDAR validando pontos, dimensões, monotonicidade e frescor em modo fail-closed.
    fn ingest_depth_cloud(
        &mut self,
        sample: &DepthCloudSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError>;
}

const GRAVITY_MPS2: f64 = 9.80665;
const PSD_PIVOT_EPS: f64 = 1e-12;
const FUSED_POSE_DIGEST_DOMAIN: &[u8] = b"AKG:PERCEPTION:FUSED_POSE:v1\0";

/// Verifica se uma matriz 9x9 é finita, simétrica (dentro de `tolerance`) e positiva semidefinida
/// via fatoração LDLᵀ determinística.
pub fn is_symmetric_psd(
    matrix: &[[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM],
    tolerance: f64,
) -> bool {
    if !tolerance.is_finite() || tolerance < 0.0 {
        return false;
    }
    for (i, row) in matrix.iter().enumerate() {
        for (j, &val) in row.iter().enumerate() {
            if !val.is_finite() {
                return false;
            }
            if (val - matrix[j][i]).abs() > tolerance {
                return false;
            }
        }
        if row[i] < -tolerance {
            return false;
        }
    }

    let mut l = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
    let mut d = [0.0f64; FUSION_STATE_DIM];
    for j in 0..FUSION_STATE_DIM {
        let mut sum = matrix[j][j];
        for k in 0..j {
            sum -= l[j][k] * l[j][k] * d[k];
        }
        if !sum.is_finite() || sum < -tolerance {
            return false;
        }
        d[j] = if sum < 0.0 { 0.0 } else { sum };
        l[j][j] = 1.0;
        for i in (j + 1)..FUSION_STATE_DIM {
            let mut off = matrix[i][j];
            for k in 0..j {
                off -= l[i][k] * l[j][k] * d[k];
            }
            if d[j] > PSD_PIVOT_EPS {
                l[i][j] = off / d[j];
                if !l[i][j].is_finite() {
                    return false;
                }
            } else if off.abs() > tolerance.max(1e-9) {
                return false;
            } else {
                l[i][j] = 0.0;
            }
        }
    }
    true
}

/// Filtro de Kalman Estendido (EKF) determinístico de 9 estados para fusão multi-modalidade
/// (`ImuSample` + `JointEncoderSample` + `DepthCloudSample`) em modo estritamente fail-closed.
#[derive(Debug, Clone)]
pub struct DeterministicSensorFusionEkf {
    policy: SensorFreshnessPolicy,
    x: [f64; FUSION_STATE_DIM],
    p: [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM],
    q_diag_per_sec: [f64; FUSION_STATE_DIM],
    r_attitude_rad2: f64,
    sequence: u64,
    timestamp_ns: u64,
    imu_updates: u64,
    encoder_updates: u64,
    depth_updates: u64,
    rejected_frames: u64,
    last_imu_timestamp_ns: Option<u64>,
    last_encoder_timestamp_ns: Option<u64>,
    last_depth_timestamp_ns: Option<u64>,
}

impl Default for DeterministicSensorFusionEkf {
    fn default() -> Self {
        Self::try_new(SensorFreshnessPolicy::default())
            .expect("política padrão de fusão sensorial deve ser sempre válida")
    }
}

impl DeterministicSensorFusionEkf {
    /// Constrói um novo EKF determinístico validando a política de frescor em modo fail-closed.
    pub fn try_new(policy: SensorFreshnessPolicy) -> Result<Self, SensorFusionError> {
        policy.validate()?;
        let mut p = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
        let init_diag = [
            0.25, 0.25, 0.25, // posição (m²)
            0.10, 0.10, 0.10, // velocidade ((m/s)²)
            0.05, 0.05, 0.10, // orientação (rad²)
        ];
        for (i, &var) in init_diag.iter().enumerate() {
            p[i][i] = var;
        }
        Ok(Self {
            policy,
            x: [0.0; FUSION_STATE_DIM],
            p,
            q_diag_per_sec: [
                1e-3, 1e-3, 1e-3, // posição
                2e-2, 2e-2, 2e-2, // velocidade
                5e-3, 5e-3, 5e-3, // orientação
            ],
            r_attitude_rad2: 2.5e-2,
            sequence: 0,
            timestamp_ns: 0,
            imu_updates: 0,
            encoder_updates: 0,
            depth_updates: 0,
            rejected_frames: 0,
            last_imu_timestamp_ns: None,
            last_encoder_timestamp_ns: None,
            last_depth_timestamp_ns: None,
        })
    }

    fn validate_timing(
        &self,
        modality: SensorModality,
        timing: CaptureTiming,
        now_ns: u64,
        last_ts: Option<u64>,
        max_age_ns: u64,
        strict_monotonic: bool,
    ) -> Result<(), SensorFusionError> {
        if timing.stamped_at_ns < timing.captured_at_ns {
            return Err(SensorFusionError::CorruptedTiming {
                modality,
                captured_at_ns: timing.captured_at_ns,
                stamped_at_ns: timing.stamped_at_ns,
            });
        }
        if timing.captured_at_ns > now_ns {
            let skew_ns = timing.captured_at_ns - now_ns;
            if skew_ns > self.policy.max_future_skew_ns {
                return Err(SensorFusionError::FutureSkewExceeded {
                    modality,
                    skew_ns,
                    max_skew_ns: self.policy.max_future_skew_ns,
                });
            }
        } else {
            let age_ns = now_ns - timing.captured_at_ns;
            if age_ns > max_age_ns {
                return Err(SensorFusionError::StaleFrame {
                    modality,
                    age_ns,
                    max_age_ns,
                });
            }
        }
        if let Some(prev) = last_ts {
            let regressed = if strict_monotonic {
                timing.captured_at_ns <= prev
            } else {
                timing.captured_at_ns < prev
            };
            if regressed {
                return Err(SensorFusionError::RegressiveTimestamp {
                    modality,
                    previous_ns: prev,
                    received_ns: timing.captured_at_ns,
                });
            }
        }
        Ok(())
    }

    fn joseph_scalar_update(
        x: &mut [f64; FUSION_STATE_DIM],
        p: &mut [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM],
        state_idx: usize,
        innovation: f64,
        measurement_var: f64,
    ) -> Result<(), SensorFusionError> {
        if !innovation.is_finite() || !measurement_var.is_finite() || measurement_var <= 0.0 {
            return Err(SensorFusionError::NumericalInstability(
                "inovação ou variância de medição inválida na atualização de Joseph".into(),
            ));
        }
        let s = p[state_idx][state_idx] + measurement_var;
        if !s.is_finite() || s <= PSD_PIVOT_EPS {
            return Err(SensorFusionError::NumericalInstability(
                "inovação escalar S degenerada ou não finita".into(),
            ));
        }

        let mut k = [0.0f64; FUSION_STATE_DIM];
        for i in 0..FUSION_STATE_DIM {
            k[i] = p[i][state_idx] / s;
            if !k[i].is_finite() {
                return Err(SensorFusionError::NumericalInstability(
                    "ganho de Kalman não finito".into(),
                ));
            }
        }

        for i in 0..FUSION_STATE_DIM {
            x[i] += k[i] * innovation;
            if !x[i].is_finite() {
                return Err(SensorFusionError::NumericalInstability(
                    "vetor de estado não finito após atualização".into(),
                ));
            }
        }

        let mut p_tmp = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
        for i in 0..FUSION_STATE_DIM {
            for j in 0..FUSION_STATE_DIM {
                p_tmp[i][j] = p[i][j] - k[i] * p[state_idx][j];
            }
        }
        let mut p_next = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
        for i in 0..FUSION_STATE_DIM {
            for j in 0..FUSION_STATE_DIM {
                p_next[i][j] =
                    p_tmp[i][j] - p_tmp[i][state_idx] * k[j] + k[i] * measurement_var * k[j];
            }
        }
        symmetrize_covariance(&mut p_next);
        if !is_symmetric_psd(&p_next, 1e-9) {
            return Err(SensorFusionError::NumericalInstability(
                "covariância violou simetria/PSD após atualização de Joseph".into(),
            ));
        }
        *p = p_next;
        Ok(())
    }

    fn build_snapshot(&self) -> FusedPoseState {
        let mut trace = 0.0f64;
        for (i, row) in self.p.iter().enumerate() {
            trace += row[i];
        }
        let position_m = [self.x[0], self.x[1], self.x[2]];
        let velocity_mps = [self.x[3], self.x[4], self.x[5]];
        let orientation_rad = [self.x[6], self.x[7], self.x[8]];
        let state_digest = compute_fused_pose_digest(
            self.sequence,
            self.timestamp_ns,
            &self.x,
            &self.p,
            self.imu_updates,
            self.encoder_updates,
            self.depth_updates,
            self.rejected_frames,
        );
        FusedPoseState {
            sequence: self.sequence,
            timestamp_ns: self.timestamp_ns,
            position_m,
            velocity_mps,
            orientation_rad,
            covariance: self.p,
            covariance_trace: trace,
            imu_updates: self.imu_updates,
            encoder_updates: self.encoder_updates,
            depth_updates: self.depth_updates,
            rejected_frames: self.rejected_frames,
            last_imu_timestamp_ns: self.last_imu_timestamp_ns,
            last_encoder_timestamp_ns: self.last_encoder_timestamp_ns,
            last_depth_timestamp_ns: self.last_depth_timestamp_ns,
            state_digest,
        }
    }
}

impl SensorFusionFilter for DeterministicSensorFusionEkf {
    fn freshness_policy(&self) -> &SensorFreshnessPolicy {
        &self.policy
    }

    fn state(&self) -> FusedPoseState {
        self.build_snapshot()
    }

    fn ingest_imu(
        &mut self,
        sample: &ImuSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError> {
        let result = (|| -> Result<([f64; FUSION_STATE_DIM], [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM]), SensorFusionError> {
            self.validate_timing(
                SensorModality::Imu,
                sample.timing,
                now_ns,
                self.last_imu_timestamp_ns,
                self.policy.imu_max_age_ns,
                self.policy.require_strictly_monotonic_imu,
            )?;

            for &v in &sample.accel_mps2 {
                if !v.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::Imu,
                        field: "accel_mps2".into(),
                    });
                }
                if v.abs() > MAX_IMU_ACCEL_MPS2 {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::Imu,
                        field: "accel_mps2".into(),
                    });
                }
            }
            for &v in &sample.gyro_radps {
                if !v.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::Imu,
                        field: "gyro_radps".into(),
                    });
                }
                if v.abs() > MAX_IMU_GYRO_RADPS {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::Imu,
                        field: "gyro_radps".into(),
                    });
                }
            }

            let dt_s = match self.last_imu_timestamp_ns {
                None => 0.0,
                Some(prev) => {
                    let dt_ns = sample.timing.captured_at_ns.saturating_sub(prev);
                    if dt_ns == 0 || dt_ns > self.policy.max_step_dt_ns {
                        return Err(SensorFusionError::InvalidDeltaTime {
                            dt_ns,
                            max_dt_ns: self.policy.max_step_dt_ns,
                        });
                    }
                    (dt_ns as f64) * 1e-9
                }
            };

            let mut next_x = self.x;
            let mut next_p = self.p;
            let [ax, ay, az] = sample.accel_mps2;
            let [gx, gy, gz] = sample.gyro_radps;

            if dt_s > 0.0 {
                next_x[6] = wrap_angle(next_x[6] + gx * dt_s);
                next_x[7] = wrap_angle(next_x[7] + gy * dt_s);
                next_x[8] = wrap_angle(next_x[8] + gz * dt_s);

                let (sin_r, cos_r) = next_x[6].sin_cos();
                let (sin_p, cos_p) = next_x[7].sin_cos();
                let linear_ax = ax + GRAVITY_MPS2 * sin_p;
                let linear_ay = ay - GRAVITY_MPS2 * sin_r * cos_p;
                let linear_az = az - GRAVITY_MPS2 * cos_r * cos_p;

                next_x[0] += next_x[3] * dt_s + 0.5 * linear_ax * dt_s * dt_s;
                next_x[1] += next_x[4] * dt_s + 0.5 * linear_ay * dt_s * dt_s;
                next_x[2] += next_x[5] * dt_s + 0.5 * linear_az * dt_s * dt_s;

                next_x[3] += linear_ax * dt_s;
                next_x[4] += linear_ay * dt_s;
                next_x[5] += linear_az * dt_s;

                let mut f = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
                for (i, row) in f.iter_mut().enumerate() {
                    row[i] = 1.0;
                }
                f[0][3] = dt_s;
                f[1][4] = dt_s;
                f[2][5] = dt_s;

                let mut fp = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
                for i in 0..FUSION_STATE_DIM {
                    for j in 0..FUSION_STATE_DIM {
                        let mut acc = 0.0;
                        for k in 0..FUSION_STATE_DIM {
                            acc += f[i][k] * next_p[k][j];
                        }
                        fp[i][j] = acc;
                    }
                }
                let mut p_pred = [[0.0f64; FUSION_STATE_DIM]; FUSION_STATE_DIM];
                for i in 0..FUSION_STATE_DIM {
                    for j in 0..FUSION_STATE_DIM {
                        let mut acc = 0.0;
                        for k in 0..FUSION_STATE_DIM {
                            acc += fp[i][k] * f[j][k];
                        }
                        p_pred[i][j] = acc;
                    }
                    p_pred[i][i] += self.q_diag_per_sec[i] * dt_s;
                }
                symmetrize_covariance(&mut p_pred);
                next_p = p_pred;
            }

            let accel_norm = (ax * ax + ay * ay + az * az).sqrt();
            if accel_norm.is_finite() && accel_norm > 1.0 {
                let meas_roll = ay.atan2(az);
                let meas_pitch = (-ax).atan2((ay * ay + az * az).sqrt().max(1e-6));
                let roll_innov = wrap_angle(meas_roll - next_x[6]);
                let pitch_innov = wrap_angle(meas_pitch - next_x[7]);
                Self::joseph_scalar_update(
                    &mut next_x,
                    &mut next_p,
                    6,
                    roll_innov,
                    self.r_attitude_rad2,
                )?;
                Self::joseph_scalar_update(
                    &mut next_x,
                    &mut next_p,
                    7,
                    pitch_innov,
                    self.r_attitude_rad2,
                )?;
                next_x[6] = wrap_angle(next_x[6]);
                next_x[7] = wrap_angle(next_x[7]);
            }

            if !next_x.iter().all(|v| v.is_finite()) || !is_symmetric_psd(&next_p, 1e-9) {
                return Err(SensorFusionError::NumericalInstability(
                    "estado ou covariância inválidos após passo IMU".into(),
                ));
            }
            Ok((next_x, next_p))
        })();

        match result {
            Ok((next_x, next_p)) => {
                self.x = next_x;
                self.p = next_p;
                self.sequence += 1;
                self.imu_updates += 1;
                self.last_imu_timestamp_ns = Some(sample.timing.captured_at_ns);
                self.timestamp_ns = self.timestamp_ns.max(sample.timing.captured_at_ns);
                Ok(self.build_snapshot())
            }
            Err(err) => {
                self.rejected_frames += 1;
                Err(err)
            }
        }
    }

    fn ingest_joint_encoder(
        &mut self,
        sample: &JointEncoderSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError> {
        let result = (|| -> Result<([f64; FUSION_STATE_DIM], [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM]), SensorFusionError> {
            self.validate_timing(
                SensorModality::JointEncoder,
                sample.timing,
                now_ns,
                self.last_encoder_timestamp_ns,
                self.policy.encoder_max_age_ns,
                true,
            )?;

            if sample.joint_positions_rad.is_empty() {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::JointEncoder,
                    reason: "joint_positions_rad não pode ser vazio".into(),
                });
            }
            if sample.joint_positions_rad.len() != sample.joint_velocities_radps.len() {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::JointEncoder,
                    reason: format!(
                        "comprimento divergente entre posições ({}) e velocidades ({})",
                        sample.joint_positions_rad.len(),
                        sample.joint_velocities_radps.len()
                    ),
                });
            }
            if sample.joint_positions_rad.len() > MAX_JOINT_ENCODERS {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::JointEncoder,
                    reason: format!(
                        "quantidade de articulações ({}) excede limite ({MAX_JOINT_ENCODERS})",
                        sample.joint_positions_rad.len()
                    ),
                });
            }
            for &pos in &sample.joint_positions_rad {
                if !pos.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::JointEncoder,
                        field: "joint_positions_rad".into(),
                    });
                }
                if pos.abs() > FUSION_MAX_JOINT_POSITION_RAD {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::JointEncoder,
                        field: "joint_positions_rad".into(),
                    });
                }
            }
            for &vel in &sample.joint_velocities_radps {
                if !vel.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::JointEncoder,
                        field: "joint_velocities_radps".into(),
                    });
                }
                if vel.abs() > FUSION_MAX_JOINT_VELOCITY_RADPS {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::JointEncoder,
                        field: "joint_velocities_radps".into(),
                    });
                }
            }
            for &v in &sample.odometry_velocity_mps {
                if !v.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::JointEncoder,
                        field: "odometry_velocity_mps".into(),
                    });
                }
                if v.abs() > MAX_ODOMETRY_VELOCITY_MPS {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::JointEncoder,
                        field: "odometry_velocity_mps".into(),
                    });
                }
            }
            if !sample.measurement_variance.is_finite() {
                return Err(SensorFusionError::NonFiniteValue {
                    modality: SensorModality::JointEncoder,
                    field: "measurement_variance".into(),
                });
            }
            if sample.measurement_variance <= 0.0 {
                return Err(SensorFusionError::OutOfPhysicalBounds {
                    modality: SensorModality::JointEncoder,
                    field: "measurement_variance".into(),
                });
            }

            let mut next_x = self.x;
            let mut next_p = self.p;
            for (axis, &obs_v) in sample.odometry_velocity_mps.iter().enumerate() {
                let state_idx = 3 + axis;
                let innov = obs_v - next_x[state_idx];
                Self::joseph_scalar_update(
                    &mut next_x,
                    &mut next_p,
                    state_idx,
                    innov,
                    sample.measurement_variance,
                )?;
            }
            Ok((next_x, next_p))
        })();

        match result {
            Ok((next_x, next_p)) => {
                self.x = next_x;
                self.p = next_p;
                self.sequence += 1;
                self.encoder_updates += 1;
                self.last_encoder_timestamp_ns = Some(sample.timing.captured_at_ns);
                self.timestamp_ns = self.timestamp_ns.max(sample.timing.captured_at_ns);
                Ok(self.build_snapshot())
            }
            Err(err) => {
                self.rejected_frames += 1;
                Err(err)
            }
        }
    }

    fn ingest_depth_cloud(
        &mut self,
        sample: &DepthCloudSample,
        now_ns: u64,
    ) -> Result<FusedPoseState, SensorFusionError> {
        let result = (|| -> Result<([f64; FUSION_STATE_DIM], [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM]), SensorFusionError> {
            self.validate_timing(
                SensorModality::DepthCloud,
                sample.timing,
                now_ns,
                self.last_depth_timestamp_ns,
                self.policy.depth_max_age_ns,
                true,
            )?;

            if sample.min_valid_points == 0 {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::DepthCloud,
                    reason: "min_valid_points deve ser >= 1".into(),
                });
            }
            if sample.points.len() < sample.min_valid_points {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::DepthCloud,
                    reason: format!(
                        "nuvem possui {} pontos, abaixo do mínimo exigido ({})",
                        sample.points.len(),
                        sample.min_valid_points
                    ),
                });
            }
            if sample.points.len() > MAX_DEPTH_CLOUD_POINTS {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::DepthCloud,
                    reason: format!(
                        "nuvem possui {} pontos, acima do limite ({MAX_DEPTH_CLOUD_POINTS})",
                        sample.points.len()
                    ),
                });
            }

            for pt in &sample.points {
                if !pt.iter().all(|c| c.is_finite()) {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::DepthCloud,
                        field: "points".into(),
                    });
                }
                let range = (pt[0] * pt[0] + pt[1] * pt[1] + pt[2] * pt[2]).sqrt();
                if !range.is_finite() || !(MIN_DEPTH_RANGE_M..=MAX_DEPTH_RANGE_M).contains(&range) {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::DepthCloud,
                        field: "points".into(),
                    });
                }
            }
            for &p_coord in &sample.pose_observation_m {
                if !p_coord.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::DepthCloud,
                        field: "pose_observation_m".into(),
                    });
                }
                if p_coord.abs() > MAX_POSE_OBSERVATION_M {
                    return Err(SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::DepthCloud,
                        field: "pose_observation_m".into(),
                    });
                }
            }
            if !sample.position_variance_m2.is_finite() {
                return Err(SensorFusionError::NonFiniteValue {
                    modality: SensorModality::DepthCloud,
                    field: "position_variance_m2".into(),
                });
            }
            if sample.position_variance_m2 <= 0.0 {
                return Err(SensorFusionError::OutOfPhysicalBounds {
                    modality: SensorModality::DepthCloud,
                    field: "position_variance_m2".into(),
                });
            }
            if let Some(yaw) = sample.yaw_observation_rad {
                if !yaw.is_finite() {
                    return Err(SensorFusionError::NonFiniteValue {
                        modality: SensorModality::DepthCloud,
                        field: "yaw_observation_rad".into(),
                    });
                }
            }

            let mut next_x = self.x;
            let mut next_p = self.p;
            for (axis, &obs_p) in sample.pose_observation_m.iter().enumerate() {
                let innov = obs_p - next_x[axis];
                Self::joseph_scalar_update(
                    &mut next_x,
                    &mut next_p,
                    axis,
                    innov,
                    sample.position_variance_m2,
                )?;
            }
            if let Some(obs_yaw) = sample.yaw_observation_rad {
                let yaw_innov = wrap_angle(obs_yaw - next_x[8]);
                Self::joseph_scalar_update(
                    &mut next_x,
                    &mut next_p,
                    8,
                    yaw_innov,
                    sample.position_variance_m2.max(1e-3),
                )?;
                next_x[8] = wrap_angle(next_x[8]);
            }
            Ok((next_x, next_p))
        })();

        match result {
            Ok((next_x, next_p)) => {
                self.x = next_x;
                self.p = next_p;
                self.sequence += 1;
                self.depth_updates += 1;
                self.last_depth_timestamp_ns = Some(sample.timing.captured_at_ns);
                self.timestamp_ns = self.timestamp_ns.max(sample.timing.captured_at_ns);
                Ok(self.build_snapshot())
            }
            Err(err) => {
                self.rejected_frames += 1;
                Err(err)
            }
        }
    }
}

#[inline]
fn wrap_angle(angle_rad: f64) -> f64 {
    let mut a =
        (angle_rad + std::f64::consts::PI).rem_euclid(std::f64::consts::TAU) - std::f64::consts::PI;
    if a == -0.0 {
        a = 0.0;
    }
    a
}

#[inline]
fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0f64.to_bits()
    } else {
        v.to_bits()
    }
}

fn symmetrize_covariance(p: &mut [[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM]) {
    for i in 0..FUSION_STATE_DIM {
        if p[i][i] < 0.0 && p[i][i] >= -PSD_PIVOT_EPS {
            p[i][i] = 0.0;
        }
        for j in (i + 1)..FUSION_STATE_DIM {
            let avg = 0.5 * (p[i][j] + p[j][i]);
            p[i][j] = avg;
            p[j][i] = avg;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_fused_pose_digest(
    sequence: u64,
    timestamp_ns: u64,
    x: &[f64; FUSION_STATE_DIM],
    p: &[[f64; FUSION_STATE_DIM]; FUSION_STATE_DIM],
    imu_updates: u64,
    encoder_updates: u64,
    depth_updates: u64,
    rejected_frames: u64,
) -> Digest32 {
    let mut payload =
        Vec::with_capacity(64 + FUSION_STATE_DIM * 8 + FUSION_STATE_DIM * FUSION_STATE_DIM * 8);
    payload.extend_from_slice(&sequence.to_le_bytes());
    payload.extend_from_slice(&timestamp_ns.to_le_bytes());
    payload.extend_from_slice(&imu_updates.to_le_bytes());
    payload.extend_from_slice(&encoder_updates.to_le_bytes());
    payload.extend_from_slice(&depth_updates.to_le_bytes());
    payload.extend_from_slice(&rejected_frames.to_le_bytes());
    for &val in x {
        payload.extend_from_slice(&canonical_f64_bits(val).to_le_bytes());
    }
    for row in p {
        for &val in row {
            payload.extend_from_slice(&canonical_f64_bits(val).to_le_bytes());
        }
    }
    Digest32::blake3(FUSED_POSE_DIGEST_DOMAIN, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DEFAULT_MAX_SKEW_NS;
    use crate::vision::DEFAULT_VISION_STALE_THRESHOLD_NS;

    fn make_imu(seq: u64, captured_at_ns: u64, accel: [f64; 3], gyro: [f64; 3]) -> ImuSample {
        ImuSample {
            sequence: seq,
            accel_mps2: accel,
            gyro_radps: gyro,
            timing: CaptureTiming {
                captured_at_ns,
                stamped_at_ns: captured_at_ns + 250,
                capture_to_timestamp_ns: 250,
            },
        }
    }

    fn make_33dof_feedback(
        pos_scale: f32,
        vel_scale: f32,
    ) -> [ProprioceptiveJointEncoderSample; JOINT_DOF_COUNT] {
        core::array::from_fn(|i| ProprioceptiveJointEncoderSample {
            joint_index: i as u8,
            position_rad: pos_scale * ((i as f32) + 1.0) * 0.02,
            velocity_rad_s: vel_scale * (((i as f32) % 5.0) - 2.0) * 0.1,
            torque_nm: 1.5,
            temperature_c: 34.0,
            error_code: 0,
        })
    }

    fn make_encoders(ts_ns: u64, base_pos: f32, base_vel: f32) -> JointEncoderVector33 {
        let joints = core::array::from_fn(|idx| {
            let mut fb = ProprioceptiveJointEncoderSample::initial(idx as u8);
            fb.position_rad = base_pos + (idx as f32) * 0.01;
            fb.velocity_rad_s = base_vel + (idx as f32) * 0.002;
            fb
        });
        JointEncoderVector33::new(ts_ns, joints)
    }

    #[test]
    fn ekf_fuses_imu_and_33_joint_encoders_and_rejects_stale_feedback() {
        let mut ekf = ProprioceptiveEkf::new();
        let joints_nominal = make_33dof_feedback(1.0, 1.0);
        let all_33_mask = (1u64 << JOINT_DOF_COUNT) - 1;

        // 1. Fusão nominal de IMU 6-eixos + 33 encoders articulares em 1 kHz.
        let mut last_state = EkfState::default();
        let mut first_cov = 0.0;
        for step in 1..=25u64 {
            let ts_ns = 1_000_000_000 + step * 1_000_000;
            let imu = make_imu(step, ts_ns, [0.0, 0.98, 9.75], [0.01, -0.005, 0.002]);
            let joint_ts_ns = ts_ns - 400_000; // 0.4 ms de atraso causal (< 5 ms)
            last_state = ekf.update_with_joints(
                &imu,
                &joints_nominal,
                joint_ts_ns,
                0.001,
                DEFAULT_JOINT_STALE_THRESHOLD_NS,
            );
            if step == 1 {
                first_cov = last_state.covariance_trace;
            }
        }

        assert_eq!(last_state.joint_valid_mask, all_33_mask);
        assert_eq!(last_state.joint_flags, FLAG_JOINTS_AVAILABLE);
        assert!(last_state.covariance_trace.is_finite() && last_state.covariance_trace > 0.0);
        assert!(
            last_state.covariance_trace < first_cov,
            "covariância do EKF deve convergir com medições válidas de IMU + 33 DOF"
        );
        assert!(
            last_state.roll_rad.abs() > 0.01,
            "atitude IMU deve refletir inclinação gravitacional lateral"
        );

        for (i, fb) in joints_nominal.iter().enumerate() {
            let pos_err = (last_state.joint_positions_rad[i] - fb.position_rad).abs();
            let vel_err = (last_state.joint_velocities_rad_s[i] - fb.velocity_rad_s).abs();
            assert!(
                pos_err < 0.02,
                "junta {i} deve convergir para posição medida (erro={pos_err})"
            );
            assert!(
                vel_err < 0.02,
                "junta {i} deve convergir para velocidade medida (erro={vel_err})"
            );
        }

        // 2. Propagação em `FusedProprioceptiveState` e roundtrip lock-free `FixedWords`.
        let imu_now = make_imu(26, 1_026_000_000, [0.0, 0.98, 9.75], [0.0, 0.0, 0.0]);
        let skew_validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
        let fused = fuse_proprioceptive_and_vision(
            &imu_now,
            &last_state,
            None,
            1_026_050_000,
            1_026_000_000,
            100_000_000,
            &skew_validator,
        );
        assert!(fused.joints_available());
        assert!(!fused.joints_stale());
        assert!(!fused.joints_invalid());
        assert_eq!(fused.joint_valid_mask, all_33_mask);

        let roundtrip = FusedProprioceptiveState::from_words(&fused.to_words());
        assert_eq!(roundtrip, fused);

        // 3. Rejeição fail-closed de feedback articular obsoleto (> max_joint_age_ns).
        let poisoned_stale = make_33dof_feedback(5.0, -5.0);
        let stale_imu = make_imu(27, 1_050_000_000, [0.0, 0.98, 9.75], [0.0, 0.0, 0.0]);
        let stale_ts = stale_imu.timing.captured_at_ns - (DEFAULT_JOINT_STALE_THRESHOLD_NS + 1);
        let after_stale = ekf.update_with_joints(
            &stale_imu,
            &poisoned_stale,
            stale_ts,
            0.001,
            DEFAULT_JOINT_STALE_THRESHOLD_NS,
        );
        assert_eq!(
            after_stale.joint_flags & FLAG_JOINTS_STALE,
            FLAG_JOINTS_STALE
        );
        assert_eq!(after_stale.joint_flags & FLAG_JOINTS_AVAILABLE, 0);
        assert_eq!(
            after_stale.joint_positions_rad, last_state.joint_positions_rad,
            "feedback obsoleto não deve sobrescrever posições articulares estimadas"
        );
        assert_eq!(
            after_stale.joint_velocities_rad_s, last_state.joint_velocities_rad_s,
            "feedback obsoleto não deve sobrescrever velocidades articulares estimadas"
        );

        let fused_stale = fuse_proprioceptive_and_vision(
            &stale_imu,
            &after_stale,
            None,
            1_050_050_000,
            1_050_000_000,
            100_000_000,
            &skew_validator,
        );
        assert!(fused_stale.joints_stale());
        assert!(!fused_stale.joints_available());

        // 4. Isolamento fail-closed de junta individual com NaN/código de erro.
        let mut partial_fault = joints_nominal;
        partial_fault[7].position_rad = f32::NAN;
        partial_fault[19].error_code = 0x2310;
        let fault_imu = make_imu(28, 1_051_000_000, [0.0, 0.98, 9.75], [0.0, 0.0, 0.0]);
        let after_partial = ekf.update_with_joints(
            &fault_imu,
            &partial_fault,
            1_050_800_000,
            0.001,
            DEFAULT_JOINT_STALE_THRESHOLD_NS,
        );
        assert_ne!(after_partial.joint_flags & FLAG_JOINTS_AVAILABLE, 0);
        assert_ne!(after_partial.joint_flags & FLAG_JOINTS_INVALID, 0);
        assert_eq!(after_partial.joint_valid_mask & (1u64 << 7), 0);
        assert_eq!(after_partial.joint_valid_mask & (1u64 << 19), 0);
        assert!(after_partial.joint_positions_rad[7].is_finite());
        assert!(after_partial.joint_positions_rad[19].is_finite());
    }

    #[test]
    fn ekf_step_with_encoders_and_decoupled_loop_reject_stale_and_nan() {
        let mut ekf = ProprioceptiveEkf::new();
        let validator = TemporalAlignmentValidator::new(DEFAULT_MAX_SKEW_NS);
        let now_ns = 100_000_000u64;
        let imu = make_imu(
            1,
            now_ns - 500_000,
            [0.05, -0.02, 9.80665],
            [0.01, -0.01, 0.005],
        );
        let encoders = make_encoders(now_ns - 1_000_000, 0.25, 0.10);

        let initial_enc_cov = ekf.current_state().encoder_covariance_trace;
        let fused = fuse_proprioceptive_33dof_and_vision(
            &mut ekf,
            &imu,
            &encoders,
            0.001,
            None,
            now_ns,
            now_ns - 10_000,
            DEFAULT_ENCODER_MAX_STALE_NS,
            DEFAULT_VISION_STALE_THRESHOLD_NS,
            &validator,
        )
        .expect("fusão nominal IMU + 33 encoders deve ter sucesso");

        assert!(fused.encoders_available());
        assert_eq!(fused.encoder_timestamp_ns, encoders.captured_at_ns);
        assert!(fused.encoder_covariance_trace > 0.0);
        assert!(fused.encoder_covariance_trace < initial_enc_cov);
        assert!(fused.joint_positions_rad[0] > 0.10);
        assert!(fused.joint_positions_rad[32] > fused.joint_positions_rad[0]);
        assert!(fused.joint_velocities_rad_s[32] > fused.joint_velocities_rad_s[0]);

        // Round-trip lock-free em FixedWords deve preservar todas as 33 juntas.
        let words = fused.to_words();
        let unpacked = FusedProprioceptiveState::from_words(&words);
        assert_eq!(unpacked, fused);

        // Feedback de encoders com idade > 5 ms (6 ms) deve falhar fechado sem alterar estado.
        let before_stale = ekf.current_state();
        let stale_encoders = make_encoders(now_ns - 6_000_000, 1.0, 2.0);
        let err = ekf
            .step_with_encoders(
                &imu,
                &stale_encoders,
                0.001,
                now_ns,
                DEFAULT_ENCODER_MAX_STALE_NS,
            )
            .expect_err("encoders com > 5 ms de idade devem falhar fechado");
        assert_eq!(
            err,
            SensorFusionError::StaleEncoderFeedback {
                age_ns: 6_000_000,
                max_stale_ns: DEFAULT_ENCODER_MAX_STALE_NS,
            }
        );
        assert_eq!(ekf.current_state(), before_stale);

        // Encoder com NaN na junta 17 deve falhar fechado sem corromper o EKF.
        let mut nan_encoders = encoders;
        nan_encoders.joints[17].position_rad = f32::NAN;
        let nan_err = ekf
            .step_with_encoders(
                &imu,
                &nan_encoders,
                0.001,
                now_ns,
                DEFAULT_ENCODER_MAX_STALE_NS,
            )
            .expect_err("encoder com NaN deve falhar fechado");
        assert_eq!(
            nan_err,
            SensorFusionError::NonFiniteEncoder {
                joint_index: 17,
                field: "position_rad".into(),
            }
        );
        assert_eq!(ekf.current_state(), before_stale);

        // DecoupledPerceptionLoop também deve fundir 33-DOF e falhar fechado em feedback obsoleto.
        let mut decoupled = crate::DecoupledPerceptionLoop::default();
        let state = decoupled
            .tick_mcu(&imu, &encoders, now_ns)
            .expect("DecoupledPerceptionLoop deve fundir 33 encoders");
        assert_eq!(state.cycle_index, 1);
        assert_eq!(state.encoder_timestamp_ns, encoders.captured_at_ns);
        assert!(state.joint_positions_rad[32] > state.joint_positions_rad[0]);
        assert!(decoupled.tick_mcu(&imu, &stale_encoders, now_ns).is_err());
    }
}
