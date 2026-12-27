//! Contratos de fusão sensorial determinística multi-modalidade (IMU + encoders articulares +
//! Depth/PointCloud/LiDAR) com timestamps monotônicos e política fail-closed de frescor.

use crate::clock::CaptureTiming;
pub use crate::proprioceptive::ImuSample;
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Dimensão do vetor de estado fundido 9-DoF: `[px, py, pz, vx, vy, vz, roll, pitch, yaw]`.
pub const FUSION_STATE_DIM: usize = 9;

/// Quantidade máxima de articulações aceitas em uma amostra de encoders articulares.
pub const MAX_JOINT_ENCODERS: usize = 64;

/// Limite físico superior para posição articular (rad).
pub const MAX_JOINT_POSITION_RAD: f64 = 100.0;

/// Limite físico superior para velocidade articular (rad/s).
pub const MAX_JOINT_VELOCITY_RADPS: f64 = 100.0;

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

/// Erro fail-closed emitido pela fusão sensorial determinística quando um quadro ou política é inválido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

impl fmt::Display for SensorFusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "política de fusão inválida: {msg}"),
            Self::NonFiniteValue { modality, field } => {
                write!(f, "valor não finito em {modality}.{field}")
            }
            Self::OutOfPhysicalBounds { modality, field } => {
                write!(f, "valor fora dos limites físicos em {modality}.{field}")
            }
            Self::InvalidDimensions { modality, reason } => {
                write!(f, "dimensões inválidas em {modality}: {reason}")
            }
            Self::CorruptedTiming {
                modality,
                captured_at_ns,
                stamped_at_ns,
            } => write!(
                f,
                "carimbo temporal corrompido em {modality}: stamped_at_ns ({stamped_at_ns}) < captured_at_ns ({captured_at_ns})"
            ),
            Self::RegressiveTimestamp {
                modality,
                previous_ns,
                received_ns,
            } => write!(
                f,
                "timestamp regressivo em {modality}: anterior={previous_ns} ns, recebido={received_ns} ns"
            ),
            Self::StaleFrame {
                modality,
                age_ns,
                max_age_ns,
            } => write!(
                f,
                "quadro atrasado em {modality}: idade={age_ns} ns > máximo={max_age_ns} ns"
            ),
            Self::FutureSkewExceeded {
                modality,
                skew_ns,
                max_skew_ns,
            } => write!(
                f,
                "skew futuro excedido em {modality}: skew={skew_ns} ns > máximo={max_skew_ns} ns"
            ),
            Self::InvalidDeltaTime { dt_ns, max_dt_ns } => write!(
                f,
                "passo temporal dt inválido: {dt_ns} ns (máximo permitido: {max_dt_ns} ns)"
            ),
            Self::NumericalInstability(msg) => {
                write!(f, "instabilidade numérica na fusão sensorial: {msg}")
            }
        }
    }
}

impl std::error::Error for SensorFusionError {}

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
