use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};

pub struct Observation {
    pub input_digest: Digest32,
    pub representation_digest: Digest32,
    pub encoder_attestation: Option<Digest32>,
}

pub fn observe(
    input: &[u8],
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:PERCEPTION:INPUT:v0\0", input);
    let representation_digest = Digest32::blake3(b"AKG:PERCEPTION:REP:v0\0", input);
    let obs = Observation {
        input_digest,
        representation_digest,
        encoder_attestation,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-perception".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: representation_digest,
        evidence_refs: encoder_attestation.into_iter().collect(),
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: format!("perception:{}", representation_digest.to_hex()),
    };
    (obs, record)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProprioceptiveSample {
    pub capture_timestamp_ns: u64,
    pub imu_accel_mps2: f64,
    pub encoder_position_rad: f64,
    pub encoder_velocity_radps: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VisionHint {
    pub capture_timestamp_ns: u64,
    pub obstacle_distance_m: f64,
    pub camera_online: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProprioceptiveEkfState {
    pub cycle_index: u64,
    pub capture_timestamp_ns: u64,
    pub estimated_position_rad: f64,
    pub estimated_velocity_radps: f64,
    pub covariance: f64,
    pub vision_online: bool,
    pub latest_vision_hint: Option<VisionHint>,
}

/// Decoupled 1 kHz proprioceptive EKF loop (PC-3, PC-6).
/// Never blocks on camera frames and continues delivering MCU state when cameras are offline.
#[derive(Debug, Clone)]
pub struct DecoupledPerceptionLoop {
    dt_s: f64,
    process_noise: f64,
    measurement_noise: f64,
    position_rad: f64,
    velocity_radps: f64,
    covariance: f64,
    cycle_index: u64,
    latest_vision: Option<VisionHint>,
}

impl Default for DecoupledPerceptionLoop {
    fn default() -> Self {
        Self::new(0.001, 1e-4, 5e-4)
    }
}

impl DecoupledPerceptionLoop {
    pub fn new(dt_s: f64, process_noise: f64, measurement_noise: f64) -> Self {
        Self {
            dt_s,
            process_noise,
            measurement_noise,
            position_rad: 0.0,
            velocity_radps: 0.0,
            covariance: 1e-2,
            cycle_index: 0,
            latest_vision: None,
        }
    }

    pub fn update_vision_async(&mut self, hint: Option<VisionHint>) {
        self.latest_vision = hint.filter(|h| h.camera_online);
    }

    pub fn tick_mcu(&mut self, sample: ProprioceptiveSample) -> ProprioceptiveEkfState {
        let pred_pos = self.position_rad
            + self.velocity_radps * self.dt_s
            + 0.5 * sample.imu_accel_mps2 * self.dt_s * self.dt_s;
        let pred_vel = self.velocity_radps + sample.imu_accel_mps2 * self.dt_s;
        let pred_cov = self.covariance + self.process_noise;

        if sample.encoder_position_rad.is_finite() && sample.encoder_velocity_radps.is_finite() {
            let gain = pred_cov / (pred_cov + self.measurement_noise);
            self.position_rad = pred_pos + gain * (sample.encoder_position_rad - pred_pos);
            self.velocity_radps = pred_vel + gain * (sample.encoder_velocity_radps - pred_vel);
            self.covariance = (1.0 - gain) * pred_cov;
        } else {
            self.position_rad = pred_pos;
            self.velocity_radps = pred_vel;
            self.covariance = pred_cov;
        }

        self.cycle_index += 1;
        ProprioceptiveEkfState {
            cycle_index: self.cycle_index,
            capture_timestamp_ns: sample.capture_timestamp_ns,
            estimated_position_rad: self.position_rad,
            estimated_velocity_radps: self.velocity_radps,
            covariance: self.covariance,
            vision_online: self.latest_vision.is_some(),
            latest_vision_hint: self.latest_vision,
        }
    }
}
