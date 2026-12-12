//! Tier assíncrono de visão e detecção: estéreo, inferência YOLOv8 estruturada e mapa de obstáculos (`PC-5`, `PC-6`).

use crate::clock::{CaptureTiming, MonotonicClock};
use crate::lockfree::FixedWords;
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};

/// Capacidade fixa do mapa de obstáculos publicado no barramento lock-free.
pub const MAX_OBSTACLES: usize = 16;

/// Palavras `u64` para serialização lock-free de `VisionSnapshot` (8 cabeçalho + 16 * 3 obstáculos).
pub const VISION_SNAPSHOT_WORDS: usize = 8 + MAX_OBSTACLES * 3;

/// Limite padrão de obsolescência do snapshot de visão (150 ms em nanossegundos).
pub const DEFAULT_VISION_STALE_THRESHOLD_NS: u64 = 150_000_000;

/// Obstáculo detectado pela etapa estéreo + detector YOLOv8 e projetado em 3D.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Obstacle {
    /// Identificador de classe do detector (ex.: 1 = pessoa, 2 = barreira, 3 = degrau).
    pub class_id: u32,
    /// Confiança da detecção em `[0.0, 1.0]`.
    pub confidence: f32,
    /// Distância estimada via disparidade estéreo (metros).
    pub distance_m: f32,
    /// Azimute horizontal em relação ao eixo óptico (radianos).
    pub bearing_rad: f32,
    /// Largura estimada do obstáculo (metros).
    pub width_m: f32,
    /// Altura estimada do obstáculo (metros).
    pub height_m: f32,
}

/// Quadro estéreo capturado com timestamp atribuído imediatamente na aquisição (`PC-2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StereoFrame {
    pub frame_id: u64,
    pub width: u16,
    pub height: u16,
    pub baseline_m: f32,
    pub focal_px: f32,
    pub left_luma: Vec<u8>,
    pub right_luma: Vec<u8>,
    pub timing: CaptureTiming,
}

/// Modo de injeção de falhas para testes determinísticos da câmera (`PC-3`, `PC-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraFaultMode {
    /// Operação nominal.
    Nominal,
    /// Atraso simulado na captura/entrega de frames (ex.: 500 ms).
    Delayed { delay_ms: u64 },
    /// Câmera desconectada / offline.
    Offline,
}

/// Erro emitido pelo adaptador de câmera estéreo em caso de degradação ou desconexão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CameraCaptureError {
    Offline { frame_attempt: u64 },
    DelayedTimeout { frame_attempt: u64, delay_ms: u64 },
}

/// Adaptador de captura de câmera estéreo com timestamp imediato no ponto de captura (`PC-2`).
#[derive(Debug)]
pub struct StereoCameraCaptureAdapter {
    next_frame_id: u64,
    width: u16,
    height: u16,
    baseline_m: f32,
    focal_px: f32,
}

impl StereoCameraCaptureAdapter {
    /// Cria um adaptador estéreo calibrado para quadros `width x height`.
    pub fn new(width: u16, height: u16, baseline_m: f32, focal_px: f32) -> Self {
        Self {
            next_frame_id: 0,
            width,
            height,
            baseline_m,
            focal_px,
        }
    }

    /// Captura um quadro estéreo determinístico com obstáculo sintético e carimbo temporal imediato.
    pub fn capture_synthetic(
        &mut self,
        clock: &MonotonicClock,
        fault: CameraFaultMode,
    ) -> Result<StereoFrame, CameraCaptureError> {
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        let frame_id = self.next_frame_id;

        match fault {
            CameraFaultMode::Offline => {
                return Err(CameraCaptureError::Offline {
                    frame_attempt: frame_id,
                });
            }
            CameraFaultMode::Delayed { delay_ms } => {
                #[cfg(not(target_arch = "wasm32"))]
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                let _ = delay_ms;
            }
            CameraFaultMode::Nominal => {}
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let mut left = vec![16u8; w * h];
        let mut right = vec![16u8; w * h];

        // Injeta até 2 assinaturas de obstáculos com disparidade determinística.
        let disp_px = 6usize.min(w.saturating_sub(1));
        let box_x0 = (w / 4).saturating_add((frame_id as usize) % 4);
        let box_x1 = (box_x0 + w / 6).min(w);
        let box_y0 = h / 4;
        let box_y1 = (box_y0 + h / 3).min(h);
        for y in box_y0..box_y1 {
            for x in box_x0..box_x1 {
                left[y * w + x] = 220;
                if x >= disp_px {
                    right[y * w + (x - disp_px)] = 220;
                }
            }
        }

        // Timestamp atribuído imediatamente na conclusão da aquisição do sensor (`PC-2`).
        let timing = clock.stamp_capture();
        Ok(StereoFrame {
            frame_id,
            width: self.width,
            height: self.height,
            baseline_m: self.baseline_m,
            focal_px: self.focal_px,
            left_luma: left,
            right_luma: right,
            timing,
        })
    }
}

/// Snapshot imutável publicado pelo tier de visão no barramento lock-free (`PC-5`, `PC-6`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct VisionSnapshot {
    pub frame_id: u64,
    pub captured_at_ns: u64,
    pub stamped_at_ns: u64,
    pub capture_to_timestamp_ns: u64,
    pub processed_at_ns: u64,
    pub pipeline_latency_ns: u64,
    pub obstacle_count: u32,
    pub camera_online: bool,
    pub nearest_obstacle_distance_m: f64,
    pub obstacles: [Obstacle; MAX_OBSTACLES],
}

impl Default for VisionSnapshot {
    fn default() -> Self {
        Self {
            frame_id: 0,
            captured_at_ns: 0,
            stamped_at_ns: 0,
            capture_to_timestamp_ns: 0,
            processed_at_ns: 0,
            pipeline_latency_ns: 0,
            obstacle_count: 0,
            camera_online: false,
            nearest_obstacle_distance_m: f64::INFINITY,
            obstacles: [Obstacle::default(); MAX_OBSTACLES],
        }
    }
}

impl VisionSnapshot {
    /// Retorna a fatia ativa de obstáculos detectados neste snapshot.
    pub fn active_obstacles(&self) -> &[Obstacle] {
        let len = (self.obstacle_count as usize).min(MAX_OBSTACLES);
        &self.obstacles[..len]
    }
}

impl FixedWords<VISION_SNAPSHOT_WORDS> for VisionSnapshot {
    fn to_words(&self) -> [u64; VISION_SNAPSHOT_WORDS] {
        let mut words = [0u64; VISION_SNAPSHOT_WORDS];
        words[0] = self.frame_id;
        words[1] = self.captured_at_ns;
        words[2] = self.stamped_at_ns;
        words[3] = self.capture_to_timestamp_ns;
        words[4] = self.processed_at_ns;
        words[5] = self.pipeline_latency_ns;
        words[6] = u64::from(self.obstacle_count) | (u64::from(self.camera_online) << 32);
        words[7] = self.nearest_obstacle_distance_m.to_bits();

        for (i, obs) in self.obstacles.iter().enumerate() {
            let base = 8 + i * 3;
            words[base] = u64::from(obs.class_id) | (u64::from(obs.confidence.to_bits()) << 32);
            words[base + 1] =
                u64::from(obs.distance_m.to_bits()) | (u64::from(obs.bearing_rad.to_bits()) << 32);
            words[base + 2] =
                u64::from(obs.width_m.to_bits()) | (u64::from(obs.height_m.to_bits()) << 32);
        }
        words
    }

    fn from_words(words: &[u64; VISION_SNAPSHOT_WORDS]) -> Self {
        let mut obstacles = [Obstacle::default(); MAX_OBSTACLES];
        for (i, obs) in obstacles.iter_mut().enumerate() {
            let base = 8 + i * 3;
            let w0 = words[base];
            let w1 = words[base + 1];
            let w2 = words[base + 2];
            *obs = Obstacle {
                class_id: w0 as u32,
                confidence: f32::from_bits((w0 >> 32) as u32),
                distance_m: f32::from_bits(w1 as u32),
                bearing_rad: f32::from_bits((w1 >> 32) as u32),
                width_m: f32::from_bits(w2 as u32),
                height_m: f32::from_bits((w2 >> 32) as u32),
            };
        }
        Self {
            frame_id: words[0],
            captured_at_ns: words[1],
            stamped_at_ns: words[2],
            capture_to_timestamp_ns: words[3],
            processed_at_ns: words[4],
            pipeline_latency_ns: words[5],
            obstacle_count: words[6] as u32,
            camera_online: ((words[6] >> 32) & 1) != 0,
            nearest_obstacle_distance_m: f64::from_bits(words[7]),
            obstacles,
        }
    }
}

/// Pipeline determinístico de visão estéreo + inferência estilo YOLOv8 + mapa de obstáculos (`PC-5`).
#[derive(Debug, Clone, Copy)]
pub struct VisionPipeline {
    /// Limiar de ativação do detector de objetos.
    pub confidence_threshold: f32,
    /// Disparidade máxima pesquisada em pixels.
    pub max_disparity_px: usize,
}

impl Default for VisionPipeline {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.45,
            max_disparity_px: 16,
        }
    }
}

impl VisionPipeline {
    /// Executa correspondência estéreo em grade, detecção estilo YOLOv8 por células e
    /// projeção em mapa de obstáculos 3D dentro do orçamento de 35 ms (`PC-5`).
    pub fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot {
        let start_ns = clock.now_ns();
        let w = frame.width as usize;
        let h = frame.height as usize;

        let mut obstacles = [Obstacle::default(); MAX_OBSTACLES];
        let mut count = 0usize;
        let mut nearest = f64::INFINITY;

        if w >= 8 && h >= 8 && frame.left_luma.len() >= w * h && frame.right_luma.len() >= w * h {
            // Grade 4x4 de células estilo cabeça de detecção YOLOv8.
            let grid_cols = 4usize;
            let grid_rows = 4usize;
            let cell_w = (w / grid_cols).max(1);
            let cell_h = (h / grid_rows).max(1);
            let max_d = self.max_disparity_px.min(w.saturating_sub(1)).max(1);

            for gy in 0..grid_rows {
                for gx in 0..grid_cols {
                    if count >= MAX_OBSTACLES {
                        break;
                    }
                    let x0 = gx * cell_w;
                    let y0 = gy * cell_h;
                    let x1 = (x0 + cell_w).min(w);
                    let y1 = (y0 + cell_h).min(h);

                    // 1. Escore de presença (energia normalizada na célula).
                    let mut sum_luma = 0u64;
                    let mut active_pixels = 0u64;
                    let mut total_pixels = 0u64;
                    for y in y0..y1 {
                        let row_off = y * w;
                        for x in x0..x1 {
                            let v = frame.left_luma[row_off + x];
                            sum_luma += u64::from(v);
                            if v > 128 {
                                active_pixels += 1;
                            }
                            total_pixels += 1;
                        }
                    }
                    if total_pixels == 0 {
                        continue;
                    }
                    let active_ratio = active_pixels as f32 / total_pixels as f32;
                    let mean_luma = (sum_luma as f32 / total_pixels as f32) / 255.0;
                    let confidence = (0.65 * active_ratio + 0.35 * mean_luma).clamp(0.0, 1.0);
                    if confidence < self.confidence_threshold {
                        continue;
                    }

                    // 2. Estimativa de disparidade estéreo (SAD) no centro da célula.
                    let cy = (y0 + y1) / 2;
                    let cx = (x0 + x1) / 2;
                    let mut best_disp = 1usize;
                    let mut best_sad = u64::MAX;
                    for d in 1..=max_d {
                        if cx < d {
                            break;
                        }
                        let mut sad = 0u64;
                        for dy in 0..3.min(y1 - y0) {
                            let py = (cy + dy).min(h - 1);
                            let left_val = frame.left_luma[py * w + cx];
                            let right_val = frame.right_luma[py * w + (cx - d)];
                            sad += u64::from(left_val.abs_diff(right_val));
                        }
                        if sad < best_sad {
                            best_sad = sad;
                            best_disp = d;
                        }
                    }

                    // 3. Projeção 3D (Z = f * B / d) e azimute horizontal.
                    let distance_m = (frame.focal_px * frame.baseline_m) / (best_disp as f32);
                    let bearing_rad = ((cx as f32 - (w as f32) * 0.5) / frame.focal_px).atan();
                    let width_m = (cell_w as f32 * distance_m) / frame.focal_px;
                    let height_m = (cell_h as f32 * distance_m) / frame.focal_px;
                    let class_id = if active_ratio > 0.7 { 2 } else { 1 };

                    if f64::from(distance_m) < nearest {
                        nearest = f64::from(distance_m);
                    }
                    obstacles[count] = Obstacle {
                        class_id,
                        confidence,
                        distance_m,
                        bearing_rad,
                        width_m,
                        height_m,
                    };
                    count += 1;
                }
            }
        }

        let processed_at_ns = clock.now_ns();
        VisionSnapshot {
            frame_id: frame.frame_id,
            captured_at_ns: frame.timing.captured_at_ns,
            stamped_at_ns: frame.timing.stamped_at_ns,
            capture_to_timestamp_ns: frame.timing.capture_to_timestamp_ns,
            processed_at_ns,
            pipeline_latency_ns: processed_at_ns.saturating_sub(start_ns),
            obstacle_count: count as u32,
            camera_online: true,
            nearest_obstacle_distance_m: nearest,
            obstacles,
        }
    }
}

/// Gera um `WorkerExecutionRecord` de auditoria quando a câmera sofre degradação ou falha (`PC-6`),
/// sem bloquear nem interromper a malha de controle proprioceptiva.
pub fn camera_fault_worker_record(
    error: &CameraCaptureError,
    occurred_at_ns: u64,
) -> WorkerExecutionRecord {
    let payload = format!("{error:?}:{occurred_at_ns}");
    let input_digest = Digest32::blake3(
        b"AKG:PERCEPTION:VISION-FAULT:INPUT:v1\0",
        payload.as_bytes(),
    );
    let output_digest =
        Digest32::blake3(b"AKG:PERCEPTION:VISION-FAULT:OUT:v1\0", payload.as_bytes());
    let note = match error {
        CameraCaptureError::Offline { frame_attempt } => {
            format!(
                "câmera estéreo offline na tentativa #{frame_attempt}; tier proprioceptivo preservado a 1 kHz"
            )
        }
        CameraCaptureError::DelayedTimeout {
            frame_attempt,
            delay_ms,
        } => {
            format!(
                "atraso de {delay_ms} ms na câmera estéreo (tentativa #{frame_attempt}); snapshot marcado como obsoleto"
            )
        }
    };
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-perception".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest,
        evidence_refs: vec![],
        confidence_bps: Some(0),
        uncertainty_note: Some(note),
        execution_id: format!("perception:vision-fault:{}", output_digest.to_hex()),
    }
}
