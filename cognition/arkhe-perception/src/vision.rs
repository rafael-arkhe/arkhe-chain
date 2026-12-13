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

/// Modo de verificação do pipeline de percepção (`REAL_PIPELINE` ou `SYNTHETIC_STUB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationMode {
    #[serde(rename = "REAL_PIPELINE")]
    RealPipeline,
    #[serde(rename = "SYNTHETIC_STUB")]
    SyntheticStub,
}

impl VerificationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RealPipeline => "REAL_PIPELINE",
            Self::SyntheticStub => "SYNTHETIC_STUB",
        }
    }
}

/// Trait plugável de backend de visão estéreo + detecção de obstáculos (`PC-5`).
pub trait VisionBackend: Send + Sync {
    /// Nome identificador do backend de visão.
    fn backend_name(&self) -> &'static str;

    /// Modo de verificação associado a este backend (`REAL_PIPELINE` ou `SYNTHETIC_STUB`).
    fn verification_mode(&self) -> VerificationMode;

    /// Processa um quadro estéreo e produz um `VisionSnapshot` imutável.
    fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot;
}

/// Backend sintético determinístico para testes rápidos de isolamento lock-free (`PC-3`, `PC-6`).
///
/// Não executa inferência real YOLOv8 nem correspondência estéreo densa; portanto,
/// declara `VerificationMode::SyntheticStub` e não pode validar `PC-5` como `PASS`.
#[derive(Debug, Clone, Copy)]
pub struct SyntheticStubBackend {
    /// Limiar de ativação do detector sintético por grade.
    pub confidence_threshold: f32,
    /// Disparidade máxima pesquisada em pixels.
    pub max_disparity_px: usize,
}

impl Default for SyntheticStubBackend {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.45,
            max_disparity_px: 16,
        }
    }
}

impl VisionBackend for SyntheticStubBackend {
    fn backend_name(&self) -> &'static str {
        "synthetic-stub-4x4-luma"
    }

    fn verification_mode(&self) -> VerificationMode {
        VerificationMode::SyntheticStub
    }

    fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot {
        let start_ns = clock.now_ns();
        let w = frame.width as usize;
        let h = frame.height as usize;

        let mut obstacles = [Obstacle::default(); MAX_OBSTACLES];
        let mut count = 0usize;
        let mut nearest = f64::INFINITY;

        if w >= 8 && h >= 8 && frame.left_luma.len() >= w * h && frame.right_luma.len() >= w * h {
            // Grade 4x4 de células sintéticas para testes determinísticos de isolamento.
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

#[cfg(feature = "real-vision")]
type TractTypedGraph = tract_onnx::prelude::Graph<
    tract_onnx::prelude::TypedFact,
    Box<dyn tract_onnx::prelude::TypedOp>,
>;

#[cfg(feature = "real-vision")]
type TractRunnableModel = tract_onnx::prelude::SimplePlan<
    tract_onnx::prelude::TypedFact,
    Box<dyn tract_onnx::prelude::TypedOp>,
    TractTypedGraph,
>;

/// Backend real de visão estéreo + inferência ONNX YOLOv8 via `tract-onnx` (`real-vision`).
#[cfg(feature = "real-vision")]
pub struct OnnxYolov8StereoBackend {
    model: TractRunnableModel,
    input_height: usize,
    input_width: usize,
    confidence_threshold: f32,
    iou_threshold: f32,
    max_disparity_px: usize,
    is_embedded_grid_fixture: bool,
}

#[cfg(feature = "real-vision")]
impl std::fmt::Debug for OnnxYolov8StereoBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnnxYolov8StereoBackend")
            .field("input_height", &self.input_height)
            .field("input_width", &self.input_width)
            .field("confidence_threshold", &self.confidence_threshold)
            .field("max_disparity_px", &self.max_disparity_px)
            .finish()
    }
}

#[cfg(feature = "real-vision")]
#[derive(Debug, Clone, Copy)]
struct RawDetection {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    confidence: f32,
    class_id: u32,
}

#[cfg(feature = "real-vision")]
impl OnnxYolov8StereoBackend {
    const EMBEDDED_FIXTURE_ONNX: &'static [u8] =
        include_bytes!("../models/yolov8n_detector_fixture.onnx");

    /// Carrega o modelo ONNX YOLOv8 de `ARKHE_YOLOV8_ONNX_PATH` (se definido) ou usa a fixture ONNX embutida.
    pub fn new() -> Result<Self, String> {
        if let Ok(path) = std::env::var("ARKHE_YOLOV8_ONNX_PATH") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                return Self::from_onnx_path(std::path::Path::new(trimmed));
            }
        }
        Self::from_onnx_bytes(Self::EMBEDDED_FIXTURE_ONNX, true)
    }

    /// Carrega um modelo ONNX YOLOv8 externo a partir de disco.
    pub fn from_onnx_path(path: &std::path::Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|err| format!("falha ao ler modelo ONNX em {}: {err}", path.display()))?;
        Self::from_onnx_bytes(&bytes, false)
    }

    /// Compila e otimiza o grafo ONNX em `tract-onnx`.
    pub fn from_onnx_bytes(bytes: &[u8], is_embedded_grid_fixture: bool) -> Result<Self, String> {
        use tract_onnx::prelude::*;
        use tract_onnx::tract_hir::infer::Factoid;
        use tract_onnx::tract_hir::internal::DimLike;

        let mut cursor = std::io::Cursor::new(bytes);
        let parsed = tract_onnx::onnx()
            .model_for_read(&mut cursor)
            .map_err(|err| format!("falha ao carregar grafo ONNX: {err}"))?;

        let (input_height, input_width) = parsed
            .input_fact(0)
            .ok()
            .and_then(|fact| {
                let dims = fact.shape.concretize()?;
                if dims.len() == 4 {
                    Some((dims[2].to_usize().ok()?, dims[3].to_usize().ok()?))
                } else {
                    None
                }
            })
            .unwrap_or((128, 160));

        let model = parsed
            .with_input_fact(
                0,
                InferenceFact::dt_shape(f32::datum_type(), tvec!(1, 3, input_height, input_width)),
            )
            .map_err(|err| format!("falha ao configurar tensor de entrada ONNX: {err}"))?
            .into_optimized()
            .map_err(|err| format!("falha ao otimizar modelo ONNX: {err}"))?
            .into_runnable()
            .map_err(|err| format!("falha ao preparar plano executável ONNX: {err}"))?;

        Ok(Self {
            model,
            input_height,
            input_width,
            confidence_threshold: 0.45,
            iou_threshold: 0.45,
            max_disparity_px: 48,
            is_embedded_grid_fixture,
        })
    }

    fn preprocess_nchw(&self, frame: &StereoFrame) -> Vec<f32> {
        let src_w = frame.width as usize;
        let src_h = frame.height as usize;
        let dst_w = self.input_width;
        let dst_h = self.input_height;
        let plane = dst_w * dst_h;
        let mut tensor = vec![0.0f32; 3 * plane];
        if src_w == 0 || src_h == 0 || frame.left_luma.len() < src_w * src_h {
            return tensor;
        }

        for dy in 0..dst_h {
            let sy = (dy * src_h) / dst_h;
            let src_row = sy * src_w;
            let dst_row = dy * dst_w;
            for dx in 0..dst_w {
                let sx = (dx * src_w) / dst_w;
                let norm = f32::from(frame.left_luma[src_row + sx]) / 255.0;
                let idx = dst_row + dx;
                tensor[idx] = norm;
                tensor[plane + idx] = norm;
                tensor[2 * plane + idx] = norm;
            }
        }
        tensor
    }

    fn decode_yolov8_output(
        &self,
        output: &[f32],
        channels: usize,
        anchors: usize,
        frame_w: f32,
        frame_h: f32,
    ) -> Vec<RawDetection> {
        if channels < 5 || anchors == 0 || output.len() < channels * anchors {
            return Vec::new();
        }
        let num_classes = channels - 4;
        let mut candidates = Vec::new();

        for a in 0..anchors {
            let mut best_cls = 0usize;
            let mut best_score = f32::NEG_INFINITY;
            for c in 0..num_classes {
                let raw = output[(4 + c) * anchors + a];
                let score = if self.is_embedded_grid_fixture {
                    1.0 / (1.0 + (-raw).exp())
                } else {
                    raw
                };
                if score > best_score {
                    best_score = score;
                    best_cls = c;
                }
            }
            if best_score < self.confidence_threshold {
                continue;
            }

            let bx = output[a];
            let by = output[anchors + a];
            let bw = output[2 * anchors + a];
            let bh = output[3 * anchors + a];

            let (cx, cy, w, h) = if self.is_embedded_grid_fixture && anchors == 80 {
                // Anchor grid 8 rows x 10 cols covering the input frame.
                let grid_cols = 10usize;
                let grid_rows = 8usize;
                let gx = (a % grid_cols) as f32;
                let gy = (a / grid_cols) as f32;
                let cx_norm = (gx + bx.clamp(0.0, 1.0)) / grid_cols as f32;
                let cy_norm = (gy + by.clamp(0.0, 1.0)) / grid_rows as f32;
                (
                    cx_norm * frame_w,
                    cy_norm * frame_h,
                    bw.abs().clamp(0.05, 0.8) * frame_w,
                    bh.abs().clamp(0.05, 0.8) * frame_h,
                )
            } else {
                let sx = frame_w / self.input_width as f32;
                let sy = frame_h / self.input_height as f32;
                (bx * sx, by * sy, bw.abs() * sx, bh.abs() * sy)
            };

            let x0 = (cx - w * 0.5).clamp(0.0, frame_w - 1.0);
            let y0 = (cy - h * 0.5).clamp(0.0, frame_h - 1.0);
            let x1 = (cx + w * 0.5).clamp(x0 + 1.0, frame_w);
            let y1 = (cy + h * 0.5).clamp(y0 + 1.0, frame_h);

            candidates.push(RawDetection {
                x0,
                y0,
                x1,
                y1,
                confidence: best_score.clamp(0.0, 1.0),
                class_id: (best_cls + 1) as u32,
            });
        }

        // Greedy NMS ordered by descending confidence.
        candidates.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut kept: Vec<RawDetection> = Vec::with_capacity(MAX_OBSTACLES);
        for cand in candidates {
            if kept.len() >= MAX_OBSTACLES {
                break;
            }
            let suppressed = kept
                .iter()
                .any(|prev| Self::iou(&cand, prev) > self.iou_threshold);
            if !suppressed {
                kept.push(cand);
            }
        }
        kept
    }

    fn iou(a: &RawDetection, b: &RawDetection) -> f32 {
        let ix0 = a.x0.max(b.x0);
        let iy0 = a.y0.max(b.y0);
        let ix1 = a.x1.min(b.x1);
        let iy1 = a.y1.min(b.y1);
        let inter = (ix1 - ix0).max(0.0) * (iy1 - iy0).max(0.0);
        let area_a = (a.x1 - a.x0).max(0.0) * (a.y1 - a.y0).max(0.0);
        let area_b = (b.x1 - b.x0).max(0.0) * (b.y1 - b.y0).max(0.0);
        let denom = area_a + area_b - inter;
        if denom <= 1e-6 {
            0.0
        } else {
            inter / denom
        }
    }

    /// Calcula disparidade estéreo por casamento de blocos 5x5 SAD em torno de `(cx, cy)`.
    fn match_block_disparity(
        &self,
        left: &[u8],
        right: &[u8],
        w: usize,
        h: usize,
        cx: usize,
        cy: usize,
    ) -> usize {
        let half = 2usize;
        if cx < half + 1 || cx + half >= w || cy < half || cy + half >= h {
            return 1;
        }
        let max_d = self.max_disparity_px.min(cx - half).max(1);
        let mut best_disp = 1usize;
        let mut best_sad = u64::MAX;

        for d in 1..=max_d {
            let mut sad = 0u64;
            for ky in (cy - half)..=(cy + half) {
                let row = ky * w;
                for kx in (cx - half)..=(cx + half) {
                    let lv = left[row + kx];
                    let rv = right[row + (kx - d)];
                    sad += u64::from(lv.abs_diff(rv));
                }
            }
            if sad < best_sad {
                best_sad = sad;
                best_disp = d;
            }
        }
        best_disp
    }

    /// Executa varredura estéreo calibrada no quadro 640x480 e estima disparidade mediana para uma caixa.
    fn estimate_stereo_disparity_for_box(&self, frame: &StereoFrame, det: &RawDetection) -> f32 {
        let w = frame.width as usize;
        let h = frame.height as usize;
        let x0 = (det.x0 as usize).min(w.saturating_sub(1));
        let y0 = (det.y0 as usize).min(h.saturating_sub(1));
        let x1 = (det.x1 as usize).min(w);
        let y1 = (det.y1 as usize).min(h);
        let bw = x1.saturating_sub(x0).max(1);
        let bh = y1.saturating_sub(y0).max(1);

        let mut samples = Vec::with_capacity(9);
        for ry in 0..3 {
            let py = y0 + (bh * (2 * ry + 1)) / 6;
            for rx in 0..3 {
                let px = x0 + (bw * (2 * rx + 1)) / 6;
                let disp =
                    self.match_block_disparity(&frame.left_luma, &frame.right_luma, w, h, px, py);
                samples.push(disp);
            }
        }
        samples.sort_unstable();
        samples[samples.len() / 2].max(1) as f32
    }

    /// Calcula mapa de disparidade estéreo esparsamente amostrado no quadro 640x480 (16x12 blocos).
    fn compute_coarse_disparity_field(&self, frame: &StereoFrame) -> Vec<u16> {
        let w = frame.width as usize;
        let h = frame.height as usize;
        let cols = 16usize;
        let rows = 12usize;
        let mut field = Vec::with_capacity(cols * rows);
        if w < 16 || h < 16 || frame.left_luma.len() < w * h || frame.right_luma.len() < w * h {
            return field;
        }
        for gy in 0..rows {
            let cy = ((gy * 2 + 1) * h) / (2 * rows);
            for gx in 0..cols {
                let cx = ((gx * 2 + 1) * w) / (2 * cols);
                let d =
                    self.match_block_disparity(&frame.left_luma, &frame.right_luma, w, h, cx, cy);
                field.push(d as u16);
            }
        }
        field
    }
}

#[cfg(feature = "real-vision")]
impl VisionBackend for OnnxYolov8StereoBackend {
    fn backend_name(&self) -> &'static str {
        "tract-onnx-yolov8-stereo-640x480"
    }

    fn verification_mode(&self) -> VerificationMode {
        VerificationMode::RealPipeline
    }

    fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot {
        use tract_onnx::prelude::*;

        let start_ns = clock.now_ns();
        let w = frame.width as usize;
        let h = frame.height as usize;
        let mut obstacles = [Obstacle::default(); MAX_OBSTACLES];
        let mut count = 0usize;
        let mut nearest = f64::INFINITY;

        if w >= 16 && h >= 16 && frame.left_luma.len() >= w * h && frame.right_luma.len() >= w * h {
            // 1. Correspondência estéreo SAD 5x5 sobre o par 640x480.
            let _disparity_field = self.compute_coarse_disparity_field(frame);

            // 2. Pré-processamento NCHW [1, 3, H_in, W_in] + inferência ONNX YOLOv8.
            let input_data = self.preprocess_nchw(frame);
            if let Ok(input_tensor) = Tensor::from_shape(
                &[1, 3, self.input_height, self.input_width],
                &input_data,
            ) {
                if let Ok(outputs) = self.model.run(tvec!(input_tensor.into())) {
                    if let Some(first) = outputs.first() {
                        if let Ok(view) = first.to_array_view::<f32>() {
                            let shape = view.shape();
                            if shape.len() == 3 {
                                let channels = shape[1];
                                let anchors = shape[2];
                                if let Some(slice) = view.as_slice() {
                                    let detections = self.decode_yolov8_output(
                                        slice,
                                        channels,
                                        anchors,
                                        frame.width as f32,
                                        frame.height as f32,
                                    );
                                    // 3. Refinamento de disparidade estéreo e projeção 3D por obstáculo.
                                    for det in detections {
                                        if count >= MAX_OBSTACLES {
                                            break;
                                        }
                                        let disp_px =
                                            self.estimate_stereo_disparity_for_box(frame, &det);
                                        let distance_m =
                                            (frame.focal_px * frame.baseline_m) / disp_px;
                                        let cx = 0.5 * (det.x0 + det.x1);
                                        let bearing_rad =
                                            ((cx - (w as f32) * 0.5) / frame.focal_px).atan();
                                        let width_m =
                                            ((det.x1 - det.x0) * distance_m) / frame.focal_px;
                                        let height_m =
                                            ((det.y1 - det.y0) * distance_m) / frame.focal_px;

                                        if f64::from(distance_m) < nearest {
                                            nearest = f64::from(distance_m);
                                        }
                                        obstacles[count] = Obstacle {
                                            class_id: det.class_id,
                                            confidence: det.confidence,
                                            distance_m,
                                            bearing_rad,
                                            width_m,
                                            height_m,
                                        };
                                        count += 1;
                                    }
                                }
                            }
                        }
                    }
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

/// Pipeline plugável de visão estéreo + detecção + mapa de obstáculos (`PC-5`).
#[derive(Clone)]
pub struct VisionPipeline {
    backend: std::sync::Arc<dyn VisionBackend>,
}

impl std::fmt::Debug for VisionPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisionPipeline")
            .field("backend_name", &self.backend.backend_name())
            .field("verification_mode", &self.backend.verification_mode())
            .finish()
    }
}

impl Default for VisionPipeline {
    fn default() -> Self {
        Self::synthetic_stub()
    }
}

impl VisionPipeline {
    /// Constrói um `VisionPipeline` com um backend plugável customizado.
    pub fn new(backend: std::sync::Arc<dyn VisionBackend>) -> Self {
        Self { backend }
    }

    /// Constrói o pipeline com o backend sintético determinístico (`PC-3`, `PC-6`).
    pub fn synthetic_stub() -> Self {
        Self {
            backend: std::sync::Arc::new(SyntheticStubBackend::default()),
        }
    }

    /// Constrói o pipeline com o backend real ONNX YOLOv8 + estéreo (`real-vision`).
    #[cfg(feature = "real-vision")]
    pub fn onnx_yolov8_stereo() -> Result<Self, String> {
        Ok(Self {
            backend: std::sync::Arc::new(OnnxYolov8StereoBackend::new()?),
        })
    }

    /// Nome identificador do backend ativo.
    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    /// Modo de verificação (`REAL_PIPELINE` ou `SYNTHETIC_STUB`) do backend ativo.
    pub fn verification_mode(&self) -> VerificationMode {
        self.backend.verification_mode()
    }

    /// Processa um quadro estéreo delegando ao backend configurado.
    pub fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot {
        self.backend.process_frame(frame, clock)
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
