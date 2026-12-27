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

const GRAVITY_MPS2: f64 = 9.80665;
const PSD_PIVOT_EPS: f64 = 1e-12;
const FUSED_POSE_DIGEST_DOMAIN: &[u8] = b"AKG:PERCEPTION:FUSED_POSE:v1\0";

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

    // Fatoração LDLᵀ determinística: todos os pivôs D[k] devem ser >= -tolerance.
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
///
/// Garantias:
/// - Atualização transacional: quadros inválidos, atrasados, regressivos ou numericamente instáveis
///   nunca alteram o vetor de estado nem a covariância.
/// - Covariância 9x9 mantida simétrica positiva semidefinida (PSD) por forma de Joseph + simetrização
///   e verificação LDLᵀ antes de efetivar cada passo.
/// - Execução 100% determinística e sem `unsafe`.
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

        // Forma de Joseph exata para H = e_{state_idx}^T:
        // P_new = (I - K H) P (I - K H)^T + K R K^T.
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
                if v.abs() > crate::proprioceptive::MAX_IMU_ACCEL_MPS2 {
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
                if v.abs() > crate::proprioceptive::MAX_IMU_GYRO_RADPS {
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
                // 1. Predição cinemática de orientação e translação.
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

                // 2. Predição de covariância P = F P F^T + Q(dt), com F_pos_vel = I * dt.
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

            // 3. Atualização de atitude (roll/pitch) pelo vetor gravidade via forma de Joseph.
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
                if pos.abs() > MAX_JOINT_POSITION_RAD {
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
                if vel.abs() > MAX_JOINT_VELOCITY_RADPS {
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
