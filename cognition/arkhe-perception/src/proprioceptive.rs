//! Tier proprioceptivo dedicado a 1 kHz: captura IMU, EKF 6-estados + 33-DOF articular e fusão sem alocação (`PC-4`).

use crate::clock::{CaptureTiming, MonotonicClock, TemporalAlignmentValidator};
use crate::lockfree::FixedWords;
use crate::vision::VisionSnapshot;
use arkhe_ethercat_types::{JointFeedback, DOF_COUNT};
use serde::{Deserialize, Serialize};

/// Número canônico de graus de liberdade articulares fundidos pelo EKF proprioceptivo.
pub const JOINT_DOF_COUNT: usize = DOF_COUNT;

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
/// 17 palavras base + 2 metadados articulares + 33 pares `(pos_f32, vel_f32)` empacotados.
pub const FUSED_STATE_WORDS: usize = 19 + JOINT_DOF_COUNT;

mod serde_dof33 {
    use super::JOINT_DOF_COUNT;
    use serde::{de, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(arr: &[f32; JOINT_DOF_COUNT], s: S) -> Result<S::Ok, S::Error> {
        arr.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<[f32; JOINT_DOF_COUNT], D::Error> {
        let vec = <Vec<f32> as serde::Deserialize>::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<f32>| de::Error::invalid_length(v.len(), &"exatamente 33 elementos"))
    }
}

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
    #[serde(with = "serde_dof33")]
    pub joint_positions_rad: [f32; JOINT_DOF_COUNT],
    #[serde(with = "serde_dof33")]
    pub joint_velocities_rad_s: [f32; JOINT_DOF_COUNT],
    pub joint_feedback_timestamp_ns: u64,
    pub joint_valid_mask: u64,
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
    /// Vetor de estado `[roll, pitch, yaw, vx, vy, vz]`.
    x: [f64; 6],
    /// Matriz de covariância 6x6 em arranjo fixo.
    p: [[f64; 6]; 6],
    /// Ruído de processo na diagonal.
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

    /// Retorna o snapshot atual finito do estado EKF (IMU + 33 DOF articulares).
    #[inline]
    pub fn current_state(&self) -> EkfState {
        let mut trace =
            self.p[0][0] + self.p[1][1] + self.p[2][2] + self.p[3][3] + self.p[4][4] + self.p[5][5];
        if (self.last_joint_flags & FLAG_JOINTS_AVAILABLE) != 0 {
            for i in 0..JOINT_DOF_COUNT {
                trace += self.joint_pos_var[i] + self.joint_vel_var[i];
            }
        }
        let mut joint_positions_rad = [0.0f32; JOINT_DOF_COUNT];
        let mut joint_velocities_rad_s = [0.0f32; JOINT_DOF_COUNT];
        for i in 0..JOINT_DOF_COUNT {
            joint_positions_rad[i] = self.joint_pos[i] as f32;
            joint_velocities_rad_s[i] = self.joint_vel[i] as f32;
        }
        EkfState {
            roll_rad: self.x[0],
            pitch_rad: self.x[1],
            yaw_rad: self.x[2],
            vx_mps: self.x[3],
            vy_mps: self.x[4],
            vz_mps: self.x[5],
            covariance_trace: trace,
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
            self.x = next_x;
            self.p = next_p;
        }

        self.current_state()
    }

    /// Executa a fusão proprioceptiva de IMU 6-eixos com os 33 encoders articulares
    /// (`[JointFeedback; 33]`), validando frescor temporal (`max_joint_age_ns`), finitude e
    /// integridade por junta sem alocação dinâmica (`PC-4`).
    #[inline]
    pub fn update_with_joints(
        &mut self,
        imu: &ImuSample,
        joints: &[JointFeedback; JOINT_DOF_COUNT],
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
            let joint_ok = fb.joint.index() == i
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
    pub vision_timestamp_ns: u64,
    pub vision_obstacle_count: u32,
    pub nearest_obstacle_distance_m: f64,
    pub flags: u64,
    pub joint_feedback_timestamp_ns: u64,
    pub joint_valid_mask: u64,
    #[serde(with = "serde_dof33")]
    pub joint_positions_rad: [f32; JOINT_DOF_COUNT],
    #[serde(with = "serde_dof33")]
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
        words[17] = self.joint_feedback_timestamp_ns;
        words[18] = self.joint_valid_mask;
        for i in 0..JOINT_DOF_COUNT {
            let pos_bits = u64::from(self.joint_positions_rad[i].to_bits());
            let vel_bits = u64::from(self.joint_velocities_rad_s[i].to_bits());
            words[19 + i] = pos_bits | (vel_bits << 32);
        }
        words
    }

    #[inline]
    fn from_words(words: &[u64; FUSED_STATE_WORDS]) -> Self {
        let mut joint_positions_rad = [0.0f32; JOINT_DOF_COUNT];
        let mut joint_velocities_rad_s = [0.0f32; JOINT_DOF_COUNT];
        for i in 0..JOINT_DOF_COUNT {
            let packed = words[19 + i];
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DEFAULT_MAX_SKEW_NS;
    use arkhe_ethercat_types::{Cia402State, JointId};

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

    fn make_33dof_feedback(pos_scale: f32, vel_scale: f32) -> [JointFeedback; JOINT_DOF_COUNT] {
        core::array::from_fn(|i| JointFeedback {
            joint: JointId::ALL[i],
            state: Cia402State::OperationEnabled,
            position_rad: pos_scale * ((i as f32) + 1.0) * 0.02,
            velocity_rad_s: vel_scale * (((i as f32) % 5.0) - 2.0) * 0.1,
            torque_nm: 1.5,
            temperature_c: 34.0,
            error_code: 0,
        })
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
}
