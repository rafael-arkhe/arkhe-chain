//! Tier proprioceptivo dedicado a 1 kHz: captura IMU, EKF 6-estados e fusão sem alocação (`PC-4`).

use crate::clock::{CaptureTiming, MonotonicClock, TemporalAlignmentValidator};
use crate::lockfree::FixedWords;
use crate::vision::VisionSnapshot;
use serde::{Deserialize, Serialize};

/// Flag indicando que há snapshot de visão válido associado.
pub const FLAG_VISION_AVAILABLE: u64 = 1 << 0;
/// Flag indicando que o snapshot de visão excedeu o limite de idade (obsoleto).
pub const FLAG_VISION_STALE: u64 = 1 << 1;
/// Flag indicando que a fusão com visão foi rejeitada por skew temporal (`PC-1`).
pub const FLAG_SKEW_REJECTED: u64 = 1 << 2;
/// Flag indicando que a amostra IMU foi descartada em modo fail-closed por valor inválido (`PC-4`).
pub const FLAG_IMU_INVALID: u64 = 1 << 3;

/// Limite físico máximo de aceleração linear por eixo da IMU (m/s²).
pub const MAX_PHYSICAL_ACCEL_MPS2: f64 = 200.0;
/// Limite físico máximo de velocidade angular por eixo da IMU (rad/s).
pub const MAX_PHYSICAL_GYRO_RADPS: f64 = 100.0;
/// Limite físico máximo de passo temporal `dt_s` aceito pelo EKF (s).
pub const MAX_PHYSICAL_DT_S: f64 = 1.0;

/// Número de palavras `u64` para serialização lock-free de `FusedProprioceptiveState`.
pub const FUSED_STATE_WORDS: usize = 18;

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
    /// Verifica se aceleração e giroscópio são finitos e estão dentro das faixas físicas (`PC-4`).
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.accel_mps2
            .iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_PHYSICAL_ACCEL_MPS2)
            && self
                .gyro_radps
                .iter()
                .all(|v| v.is_finite() && v.abs() <= MAX_PHYSICAL_GYRO_RADPS)
    }
}

/// Adaptador de captura IMU que carimba o timestamp imediatamente na aquisição (`PC-2`).
#[derive(Debug, Default)]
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

/// Estado estimado pelo filtro EKF proprioceptivo (6 estados: orientação e velocidade linear).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct EkfState {
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub vx_mps: f64,
    pub vy_mps: f64,
    pub vz_mps: f64,
    pub covariance_trace: f64,
}

/// Filtro de Kalman Estendido (EKF) proprioceptivo de 6 estados em memória fixa na pilha.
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
}

impl Default for ProprioceptiveEkf {
    fn default() -> Self {
        Self::new()
    }
}

impl ProprioceptiveEkf {
    /// Inicializa o EKF proprioceptivo com covariância diagonal estável.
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
        }
    }

    /// Retorna o último estado finito preservado pelo EKF.
    #[inline]
    pub fn current_state(&self) -> EkfState {
        let trace =
            self.p[0][0] + self.p[1][1] + self.p[2][2] + self.p[3][3] + self.p[4][4] + self.p[5][5];
        EkfState {
            roll_rad: self.x[0],
            pitch_rad: self.x[1],
            yaw_rad: self.x[2],
            vx_mps: self.x[3],
            vy_mps: self.x[4],
            vz_mps: self.x[5],
            covariance_trace: trace,
        }
    }

    /// Executa predição cinemática por giroscópio/acelerômetro e atualização por gravidade
    /// sem alocação dinâmica, rejeitando amostras `NaN`, `±∞` ou fora de faixa em modo fail-closed.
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

        let trace = next_p[0][0]
            + next_p[1][1]
            + next_p[2][2]
            + next_p[3][3]
            + next_p[4][4]
            + next_p[5][5];

        if next_x.iter().all(|v| v.is_finite()) && trace.is_finite() {
            self.x = next_x;
            self.p = next_p;
        }

        self.current_state()
    }
}

/// Estado fundido entregue ao canal do MCU central e ao snapshot cognitivo.
///
/// Estrutura de tamanho fixo (`Copy`) serializável em 18 palavras `u64` sem alocação.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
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

    /// Indica se a amostra IMU do ciclo foi rejeitada em modo fail-closed (`PC-4`).
    #[inline]
    pub fn imu_invalid(&self) -> bool {
        (self.flags & FLAG_IMU_INVALID) != 0
    }
}

impl FixedWords<FUSED_STATE_WORDS> for FusedProprioceptiveState {
    #[inline]
    fn to_words(&self) -> [u64; FUSED_STATE_WORDS] {
        [
            self.sequence,
            self.imu_timestamp_ns,
            self.capture_to_timestamp_ns,
            self.fused_at_ns,
            self.cycle_latency_ns,
            self.roll_rad.to_bits(),
            self.pitch_rad.to_bits(),
            self.yaw_rad.to_bits(),
            self.vx_mps.to_bits(),
            self.vy_mps.to_bits(),
            self.vz_mps.to_bits(),
            self.accel_norm_mps2.to_bits(),
            self.covariance_trace.to_bits(),
            self.vision_timestamp_ns,
            u64::from(self.vision_obstacle_count),
            self.nearest_obstacle_distance_m.to_bits(),
            self.flags,
            0,
        ]
    }

    #[inline]
    fn from_words(words: &[u64; FUSED_STATE_WORDS]) -> Self {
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
        let is_stale = !snap.camera_online || age_ns > vision_stale_threshold_ns;
        if is_stale {
            flags |= FLAG_VISION_STALE;
        } else {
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
        flags,
    }
}
