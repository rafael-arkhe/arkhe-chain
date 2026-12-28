//! Tier assíncrono de visão e detecção: estéreo calibrado, inferência TensorRT YOLOv8 GPU
//! e mapa de obstáculos 3D (`PC-5`, `PC-6`).
//!
//! Mantém `#![forbid(unsafe_code)]`: a aceleração TensorRT + CUDA em Jetson Orin executa
//! em processo worker isolado sobre IPC JSONL, garantindo que transferências de memória GPU
//! e sincronizações de stream CUDA nunca bloqueiem o loop proprioceptivo de 1 kHz (`PC-3`, `PC-4`).

use crate::clock::{CaptureTiming, MonotonicClock};
use crate::lockfree::FixedWords;
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

/// Capacidade fixa do mapa de obstáculos publicado no barramento lock-free.
pub const MAX_OBSTACLES: usize = 16;

/// Palavras `u64` para serialização lock-free de `VisionSnapshot` (8 cabeçalho + 16 * 3 obstáculos).
pub const VISION_SNAPSHOT_WORDS: usize = 8 + MAX_OBSTACLES * 3;

/// Limite padrão de obsolescência do snapshot de visão (100 ms em nanossegundos).
pub const DEFAULT_VISION_STALE_THRESHOLD_NS: u64 = 100_000_000;

/// Número de slots do anel duplo em memória compartilhada POSIX (`mmap`).
pub const SHM_RING_SLOTS: usize = 2;
/// Tamanho fixo do cabeçalho binário de cada slot em memória compartilhada (alinhado em 64 bytes).
pub const SHM_HEADER_BYTES: usize = 64;
/// Assinatura mágica do cabeçalho binário de quadro estéreo em memória compartilhada.
pub const SHM_MAGIC: [u8; 4] = *b"ARKV";
/// Versão do protocolo binário de memória compartilhada.
pub const SHM_PROTOCOL_VERSION: u32 = 1;
/// Assinatura mágica de notificação binária de solicitação enviada ao worker.
pub const IPC_REQ_MAGIC: [u8; 4] = *b"ARKQ";
/// Assinatura mágica de resposta binária retornada pelo worker.
pub const IPC_RESP_MAGIC: [u8; 4] = *b"ARKR";
/// Tamanho fixo da mensagem binária de notificação de slot (`magic + slot_index + frame_id`).
pub const IPC_REQ_BYTES: usize = 16;
/// Tamanho fixo do cabeçalho de resposta binária (`magic + status + hw_accel + count + inference_ns`).
pub const IPC_RESP_HEADER_BYTES: usize = 24;
/// Tamanho fixo de cada obstáculo serializado em binário (`u32 + 5 * f32`).
pub const IPC_OBSTACLE_BYTES: usize = 24;
/// Limite máximo explícito de bytes para mensagens de erro UTF-8 no protocolo binário `ARKR`.
pub const MAX_IPC_ERROR_BYTES: usize = 4096;
/// Timeout padrão determinístico de leitura IPC do worker GPU (ms).
pub const DEFAULT_IPC_TIMEOUT_MS: u64 = 100;
/// Tamanho fixo do bloco de streaming para cálculo de SHA-256 em `O(1)` espaço (64 KiB).
pub const SHA256_STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Limite máximo explícito de tamanho para artefatos TensorRT `.engine` (2 GiB).
pub const MAX_TENSORRT_ENGINE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Limite máximo explícito de tamanho para modelos ONNX carregados em memória (256 MiB).
pub const MAX_ONNX_MODEL_BYTES: u64 = 256 * 1024 * 1024;
/// Caminho canônico único de escalonamento Ring 0–6 v7 para falhas de cadeia de suprimentos de IA.
/// Inclui `R8` (RFC 3161 Freshness) e `R9` (Policy Validation) antes do fechamento `R3/R4 -> G0`.
pub const RING6_CANONICAL_ESCALATION_PATH: &str =
    "L4 -> RING 6 (R1-R9) [R5->R3/R4, V1/H5->R8, GOV1->R9, R3/R4->G0]";

/// Cabeçalho binário fixo (64 bytes, little-endian) escrito em cada slot do anel duplo `shm`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShmFrameHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub slot_count: u32,
    pub slot_stride: u32,
    pub frame_id: u64,
    pub width: u16,
    pub height: u16,
    pub focal_px: f32,
    pub baseline_m: f32,
    pub left_len: u32,
    pub right_len: u32,
    pub slot_index: u32,
    pub flags: u32,
}

impl ShmFrameHeader {
    /// Codifica o cabeçalho em 64 bytes little-endian sem `unsafe`.
    pub fn to_le_bytes(&self) -> [u8; SHM_HEADER_BYTES] {
        let mut buf = [0u8; SHM_HEADER_BYTES];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.slot_count.to_le_bytes());
        buf[12..16].copy_from_slice(&self.slot_stride.to_le_bytes());
        buf[16..24].copy_from_slice(&self.frame_id.to_le_bytes());
        buf[24..26].copy_from_slice(&self.width.to_le_bytes());
        buf[26..28].copy_from_slice(&self.height.to_le_bytes());
        buf[28..32].copy_from_slice(&self.focal_px.to_le_bytes());
        buf[32..36].copy_from_slice(&self.baseline_m.to_le_bytes());
        buf[36..40].copy_from_slice(&self.left_len.to_le_bytes());
        buf[40..44].copy_from_slice(&self.right_len.to_le_bytes());
        buf[44..48].copy_from_slice(&self.slot_index.to_le_bytes());
        buf[48..52].copy_from_slice(&self.flags.to_le_bytes());
        buf
    }

    /// Decodifica o cabeçalho a partir de 64 bytes little-endian validando assinatura e versão.
    pub fn from_le_bytes(buf: &[u8; SHM_HEADER_BYTES]) -> Result<Self, VisionBackendError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&buf[0..4]);
        let version = u32::from_le_bytes(buf[4..8].try_into().expect("slice de 4 bytes"));
        if magic != SHM_MAGIC || version != SHM_PROTOCOL_VERSION {
            return Err(VisionBackendError::InvalidFrame(
                "cabeçalho binário shm com assinatura ou versão inválida".into(),
            ));
        }
        Ok(Self {
            magic,
            version,
            slot_count: u32::from_le_bytes(buf[8..12].try_into().expect("slice de 4 bytes")),
            slot_stride: u32::from_le_bytes(buf[12..16].try_into().expect("slice de 4 bytes")),
            frame_id: u64::from_le_bytes(buf[16..24].try_into().expect("slice de 8 bytes")),
            width: u16::from_le_bytes(buf[24..26].try_into().expect("slice de 2 bytes")),
            height: u16::from_le_bytes(buf[26..28].try_into().expect("slice de 2 bytes")),
            focal_px: f32::from_le_bytes(buf[28..32].try_into().expect("slice de 4 bytes")),
            baseline_m: f32::from_le_bytes(buf[32..36].try_into().expect("slice de 4 bytes")),
            left_len: u32::from_le_bytes(buf[36..40].try_into().expect("slice de 4 bytes")),
            right_len: u32::from_le_bytes(buf[40..44].try_into().expect("slice de 4 bytes")),
            slot_index: u32::from_le_bytes(buf[44..48].try_into().expect("slice de 4 bytes")),
            flags: u32::from_le_bytes(buf[48..52].try_into().expect("slice de 4 bytes")),
        })
    }
}

/// Limite máximo de tamanho para `dataset_manifest.json` (1 MiB).
pub const MAX_STEREO_MANIFEST_BYTES: u64 = 1_048_576;
/// Limite máximo de bytes para cabeçalho PGM P5 em passada única (4 KiB).
pub const MAX_STEREO_PGM_HEADER_BYTES: usize = 4_096;
/// Largura máxima suportada para quadros estéreo calibrados (pixels).
pub const MAX_STEREO_IMAGE_WIDTH: u16 = 4_096;
/// Altura máxima suportada para quadros estéreo calibrados (pixels).
pub const MAX_STEREO_IMAGE_HEIGHT: u16 = 4_096;
/// Orçamento máximo de bytes de luma por quadro estéreo (16 MiB = 4096 x 4096).
pub const MAX_STEREO_FRAME_BYTES: usize = 16_777_216;
/// Número máximo de pares estéreo permitidos em um único dataset calibrado.
pub const MAX_STEREO_DATASET_FRAMES: usize = 4_096;

/// Erro tipado fechado emitido por `CalibratedStereoDatasetReader` e `StereoCalibration::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StereoDatasetError {
    /// Caminho relativo/absoluto ou symlink escapou do diretório-raiz do dataset.
    PathEscape { path: PathBuf, reason: String },
    /// Arquivo de manifesto ou quadro excedeu o limite de bytes permitido.
    OversizedFile { path: PathBuf, limit_bytes: u64 },
    /// Caminho aponta para diretório, FIFO, dispositivo ou outro arquivo não regular.
    NonRegularFile { path: PathBuf },
    /// Parâmetros intrínsecos/extrínsecos ou estrutura do manifesto inválidos.
    InvalidCalibration { reason: String },
    /// Cabeçalho PGM P5 inválido, truncado, acima de 4 KiB ou incompatível com a calibração.
    InvalidPgmHeader { path: PathBuf, reason: String },
    /// Quantidade de quadros no dataset excede `MAX_STEREO_DATASET_FRAMES`.
    FrameCountExceeded { count: usize, max: usize },
    /// Erro de I/O do sistema de arquivos ao abrir ou ler o dataset.
    Io { path: PathBuf, message: String },
}

impl std::fmt::Display for StereoDatasetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PathEscape { path, reason } => {
                write!(
                    f,
                    "escape de diretório bloqueado para '{}': {reason}",
                    path.display()
                )
            }
            Self::OversizedFile { path, limit_bytes } => {
                write!(
                    f,
                    "arquivo '{}' excede o limite máximo de {limit_bytes} bytes",
                    path.display()
                )
            }
            Self::NonRegularFile { path } => {
                write!(f, "caminho '{}' não é um arquivo regular", path.display())
            }
            Self::InvalidCalibration { reason } => {
                write!(f, "calibração ou manifesto estéreo inválido: {reason}")
            }
            Self::InvalidPgmHeader { path, reason } => {
                write!(
                    f,
                    "cabeçalho PGM P5 inválido em '{}': {reason}",
                    path.display()
                )
            }
            Self::FrameCountExceeded { count, max } => {
                write!(
                    f,
                    "número de quadros do dataset ({count}) excede o limite máximo ({max})"
                )
            }
            Self::Io { path, message } => {
                write!(f, "falha de I/O ao ler '{}': {message}", path.display())
            }
        }
    }
}

impl std::error::Error for StereoDatasetError {}

/// Parâmetros intrínsecos e extrínsecos de câmera estéreo calibrada (`640x480` padrão Orin HIL).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StereoCalibration {
    pub width: u16,
    pub height: u16,
    pub baseline_m: f32,
    pub focal_px: f32,
    pub cx_px: f32,
    pub cy_px: f32,
    pub rectified: bool,
}

impl StereoCalibration {
    /// Valida em modo fail-closed todos os invariantes geométricos e de orçamento da calibração.
    pub fn validate(&self) -> Result<(), StereoDatasetError> {
        if self.width == 0 || self.height == 0 {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "dimensões inválidas ({}x{}): largura e altura devem ser > 0",
                    self.width, self.height
                ),
            });
        }
        if self.width > MAX_STEREO_IMAGE_WIDTH || self.height > MAX_STEREO_IMAGE_HEIGHT {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "dimensões {}x{} excedem o limite máximo {}x{}",
                    self.width, self.height, MAX_STEREO_IMAGE_WIDTH, MAX_STEREO_IMAGE_HEIGHT
                ),
            });
        }
        let expected_bytes = usize::from(self.width)
            .checked_mul(usize::from(self.height))
            .ok_or_else(|| StereoDatasetError::InvalidCalibration {
                reason: "overflow ao calcular tamanho do quadro".into(),
            })?;
        if expected_bytes > MAX_STEREO_FRAME_BYTES {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "quadro com {expected_bytes} bytes excede o orçamento máximo de {MAX_STEREO_FRAME_BYTES} bytes"
                ),
            });
        }
        if !self.baseline_m.is_finite() || self.baseline_m <= 0.0 {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "baseline_m inválido ({}): deve ser finito e > 0",
                    self.baseline_m
                ),
            });
        }
        if !self.focal_px.is_finite() || self.focal_px <= 0.0 {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "focal_px inválido ({}): deve ser finito e > 0",
                    self.focal_px
                ),
            });
        }
        if !self.cx_px.is_finite() || self.cx_px < 0.0 || self.cx_px > f32::from(self.width) {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "cx_px inválido ({}): deve ser finito e estar em [0, {}]",
                    self.cx_px, self.width
                ),
            });
        }
        if !self.cy_px.is_finite() || self.cy_px < 0.0 || self.cy_px > f32::from(self.height) {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: format!(
                    "cy_px inválido ({}): deve ser finito e estar em [0, {}]",
                    self.cy_px, self.height
                ),
            });
        }
        Ok(())
    }
}

impl Default for StereoCalibration {
    fn default() -> Self {
        Self {
            width: 640,
            height: 480,
            baseline_m: 0.12,
            focal_px: 525.0,
            cx_px: 320.0,
            cy_px: 240.0,
            rectified: true,
        }
    }
}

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

impl Obstacle {
    /// Valida em `O(1)` os invariantes numéricos e físicos do obstáculo em modo fail-closed.
    ///
    /// Rejeita `NaN`, `±∞`, confiança fora de `[0.0, 1.0]`, distância não positiva (`<= 0.0`)
    /// e dimensões negativas (`width_m < 0.0` ou `height_m < 0.0`).
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.confidence.is_finite()
            && (0.0..=1.0).contains(&self.confidence)
            && self.distance_m.is_finite()
            && self.distance_m > 0.0
            && self.bearing_rad.is_finite()
            && self.width_m.is_finite()
            && self.width_m >= 0.0
            && self.height_m.is_finite()
            && self.height_m >= 0.0
    }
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
    DatasetIoError { frame_attempt: u64, reason: String },
}

/// Fonte abstrata de quadros estéreo calibrados (`PC-2`, `PC-5`).
pub trait StereoFrameSource: Send {
    fn next_frame(
        &mut self,
        clock: &MonotonicClock,
        fault: CameraFaultMode,
    ) -> Result<StereoFrame, CameraCaptureError>;
}

/// Manifesto de dataset estéreo calibrado em disco (`dataset_manifest.json`) para bancada HIL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StereoDatasetManifest {
    pub calibration: StereoCalibration,
    pub frames: Vec<StereoDatasetFrameEntry>,
}

/// Entrada individual de par estéreo em `dataset_manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StereoDatasetFrameEntry {
    pub left_path: String,
    pub right_path: String,
}

/// Leitor de dataset estéreo calibrado (`640x480` luma bruto ou PGM P5) para bancada Jetson Orin HIL.
#[derive(Debug)]
pub struct CalibratedStereoDatasetReader {
    calibration: StereoCalibration,
    frames: Vec<(Vec<u8>, Vec<u8>)>,
    cursor: usize,
    next_frame_id: u64,
}

impl CalibratedStereoDatasetReader {
    /// Carrega um dataset estéreo calibrado a partir de `<dataset_dir>/dataset_manifest.json`
    /// com confinamento estrito de caminho (`O(D)`), leitura limitada (`O(min(F, L))`) e
    /// parser PGM P5 em passada única (`O(H)`, `H <= 4 KiB`).
    pub fn from_directory(dataset_dir: &Path) -> Result<Self, StereoDatasetError> {
        let canonical_root =
            std::fs::canonicalize(dataset_dir).map_err(|err| StereoDatasetError::Io {
                path: dataset_dir.to_path_buf(),
                message: err.to_string(),
            })?;
        let manifest_path =
            resolve_confined_dataset_path(&canonical_root, "dataset_manifest.json")?;
        let raw_bytes = read_bounded_regular_file(&manifest_path, MAX_STEREO_MANIFEST_BYTES)?;
        let raw =
            String::from_utf8(raw_bytes).map_err(|err| StereoDatasetError::InvalidCalibration {
                reason: format!("manifesto estéreo com UTF-8 inválido: {err}"),
            })?;
        let manifest: StereoDatasetManifest =
            crate::parse_json_str_strict(&raw).map_err(|err| {
                StereoDatasetError::InvalidCalibration {
                    reason: format!("manifesto estéreo inválido: {err}"),
                }
            })?;
        manifest.calibration.validate()?;
        if manifest.frames.is_empty() {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: "dataset estéreo calibrado não contém frames".into(),
            });
        }
        if manifest.frames.len() > MAX_STEREO_DATASET_FRAMES {
            return Err(StereoDatasetError::FrameCountExceeded {
                count: manifest.frames.len(),
                max: MAX_STEREO_DATASET_FRAMES,
            });
        }
        let expected_len =
            usize::from(manifest.calibration.width) * usize::from(manifest.calibration.height);
        let mut loaded = Vec::with_capacity(manifest.frames.len());
        for entry in &manifest.frames {
            let left_path = resolve_confined_dataset_path(&canonical_root, &entry.left_path)?;
            let right_path = resolve_confined_dataset_path(&canonical_root, &entry.right_path)?;
            let left = load_luma_file(
                &left_path,
                manifest.calibration.width,
                manifest.calibration.height,
                expected_len,
            )?;
            let right = load_luma_file(
                &right_path,
                manifest.calibration.width,
                manifest.calibration.height,
                expected_len,
            )?;
            loaded.push((left, right));
        }
        Ok(Self {
            calibration: manifest.calibration,
            frames: loaded,
            cursor: 0,
            next_frame_id: 0,
        })
    }

    /// Constrói um leitor em memória com quadros calibrados pré-carregados (útil em testes e HIL).
    pub fn from_in_memory(
        calibration: StereoCalibration,
        frames: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Self, StereoDatasetError> {
        calibration.validate()?;
        if frames.is_empty() {
            return Err(StereoDatasetError::InvalidCalibration {
                reason: "lista de quadros estéreo vazia".into(),
            });
        }
        if frames.len() > MAX_STEREO_DATASET_FRAMES {
            return Err(StereoDatasetError::FrameCountExceeded {
                count: frames.len(),
                max: MAX_STEREO_DATASET_FRAMES,
            });
        }
        let expected_len = usize::from(calibration.width) * usize::from(calibration.height);
        for (idx, (l, r)) in frames.iter().enumerate() {
            if l.len() != expected_len || r.len() != expected_len {
                return Err(StereoDatasetError::InvalidCalibration {
                    reason: format!(
                        "quadro #{idx} com tamanho incompatível (esperado {expected_len}, recebido {}/{})",
                        l.len(),
                        r.len()
                    ),
                });
            }
        }
        Ok(Self {
            calibration,
            frames,
            cursor: 0,
            next_frame_id: 0,
        })
    }

    pub fn calibration(&self) -> StereoCalibration {
        self.calibration
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }
}

impl StereoFrameSource for CalibratedStereoDatasetReader {
    fn next_frame(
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

        let (left, right) = &self.frames[self.cursor];
        self.cursor = (self.cursor + 1) % self.frames.len();
        let timing = clock.stamp_capture();
        Ok(StereoFrame {
            frame_id,
            width: self.calibration.width,
            height: self.calibration.height,
            baseline_m: self.calibration.baseline_m,
            focal_px: self.calibration.focal_px,
            left_luma: left.clone(),
            right_luma: right.clone(),
            timing,
        })
    }
}

/// Resolve `raw_rel_path` dentro de `canonical_root` em `O(D)`, rejeitando traversal (`..`),
/// caminhos absolutos, prefixos, bytes NUL e symlinks que escapem da raiz do dataset.
fn resolve_confined_dataset_path(
    canonical_root: &Path,
    raw_rel_path: &str,
) -> Result<PathBuf, StereoDatasetError> {
    if raw_rel_path.is_empty() || raw_rel_path.as_bytes().contains(&0) {
        return Err(StereoDatasetError::PathEscape {
            path: PathBuf::from(raw_rel_path),
            reason: "caminho vazio ou contendo byte NUL".into(),
        });
    }
    let rel_path = Path::new(raw_rel_path);
    for component in rel_path.components() {
        match component {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(StereoDatasetError::PathEscape {
                    path: rel_path.to_path_buf(),
                    reason: "caminho absoluto ou componente '..' proibido".into(),
                });
            }
        }
    }
    let candidate = canonical_root.join(rel_path);
    let canonical_target =
        std::fs::canonicalize(&candidate).map_err(|err| StereoDatasetError::Io {
            path: candidate.clone(),
            message: err.to_string(),
        })?;
    if !canonical_target.starts_with(canonical_root) {
        return Err(StereoDatasetError::PathEscape {
            path: rel_path.to_path_buf(),
            reason: "caminho resolvido (incluindo symlink) escapa do diretório do dataset".into(),
        });
    }
    Ok(canonical_target)
}

/// Lê um arquivo regular com limite estrito de bytes (`O(min(F, L))` tempo, `O(L)` espaço),
/// rejeitando arquivos não regulares e aplicando `.take(limit_bytes + 1)` contra TOCTOU/OOM.
fn read_bounded_regular_file(path: &Path, limit_bytes: u64) -> Result<Vec<u8>, StereoDatasetError> {
    let pre_meta = std::fs::metadata(path).map_err(|err| StereoDatasetError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    if !pre_meta.is_file() {
        return Err(StereoDatasetError::NonRegularFile {
            path: path.to_path_buf(),
        });
    }
    if pre_meta.len() > limit_bytes {
        return Err(StereoDatasetError::OversizedFile {
            path: path.to_path_buf(),
            limit_bytes,
        });
    }
    let file = std::fs::File::open(path).map_err(|err| StereoDatasetError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    let fd_meta = file.metadata().map_err(|err| StereoDatasetError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    if !fd_meta.is_file() {
        return Err(StereoDatasetError::NonRegularFile {
            path: path.to_path_buf(),
        });
    }
    if fd_meta.len() > limit_bytes {
        return Err(StereoDatasetError::OversizedFile {
            path: path.to_path_buf(),
            limit_bytes,
        });
    }
    let initial_cap = usize::try_from(fd_meta.len().min(limit_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut bounded = std::io::Read::take(file, limit_bytes.saturating_add(1));
    std::io::Read::read_to_end(&mut bounded, &mut buf).map_err(|err| StereoDatasetError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    if (buf.len() as u64) > limit_bytes {
        return Err(StereoDatasetError::OversizedFile {
            path: path.to_path_buf(),
            limit_bytes,
        });
    }
    Ok(buf)
}

/// Parser PGM P5 estrito em passada única (`O(H)` com `H <= 4 KiB` e `O(1)` espaço auxiliar).
fn parse_pgm_p5_strict(
    path: &Path,
    bytes: &[u8],
    expected_width: u16,
    expected_height: u16,
    expected_len: usize,
) -> Result<Vec<u8>, StereoDatasetError> {
    if bytes.len() < 3
        || bytes[0] != b'P'
        || bytes[1] != b'5'
        || !(bytes[2].is_ascii_whitespace() || bytes[2] == b'#')
    {
        return Err(StereoDatasetError::InvalidPgmHeader {
            path: path.to_path_buf(),
            reason: "assinatura mágica deve ser 'P5' seguida de espaço ou comentário".into(),
        });
    }
    let header_limit = bytes.len().min(MAX_STEREO_PGM_HEADER_BYTES);
    let mut idx = 2usize;
    let mut parsed = [0u32; 3];

    for slot in &mut parsed {
        loop {
            while idx < header_limit && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < header_limit && bytes[idx] == b'#' {
                while idx < header_limit && bytes[idx] != b'\n' {
                    idx += 1;
                }
                if idx >= header_limit {
                    return Err(StereoDatasetError::InvalidPgmHeader {
                        path: path.to_path_buf(),
                        reason: "comentário PGM P5 excede 4 KiB ou não termina com quebra de linha"
                            .into(),
                    });
                }
                idx += 1;
                continue;
            }
            break;
        }
        if idx >= header_limit || !bytes[idx].is_ascii_digit() {
            return Err(StereoDatasetError::InvalidPgmHeader {
                path: path.to_path_buf(),
                reason: "token numérico ausente ou cabeçalho PGM P5 excede 4 KiB".into(),
            });
        }
        let mut value = 0u32;
        while idx < header_limit && bytes[idx].is_ascii_digit() {
            let digit = u32::from(bytes[idx] - b'0');
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| StereoDatasetError::InvalidPgmHeader {
                    path: path.to_path_buf(),
                    reason: "overflow numérico no cabeçalho PGM P5".into(),
                })?;
            idx += 1;
        }
        if idx >= header_limit || !(bytes[idx].is_ascii_whitespace() || bytes[idx] == b'#') {
            return Err(StereoDatasetError::InvalidPgmHeader {
                path: path.to_path_buf(),
                reason: "delimitador inválido após token numérico no cabeçalho PGM P5".into(),
            });
        }
        *slot = value;
    }

    // Especificação Netpbm P5: exatamente um byte de espaço em branco separa `maxval` do raster.
    if idx >= header_limit || !bytes[idx].is_ascii_whitespace() {
        return Err(StereoDatasetError::InvalidPgmHeader {
            path: path.to_path_buf(),
            reason: "separador de espaço único obrigatório após maxval ausente".into(),
        });
    }
    idx += 1;

    let [pgm_width, pgm_height, maxval] = parsed;
    if pgm_width != u32::from(expected_width) || pgm_height != u32::from(expected_height) {
        return Err(StereoDatasetError::InvalidPgmHeader {
            path: path.to_path_buf(),
            reason: format!(
                "dimensões PGM {pgm_width}x{pgm_height} divergem da calibração {expected_width}x{expected_height}"
            ),
        });
    }
    if !(1..=255).contains(&maxval) {
        return Err(StereoDatasetError::InvalidPgmHeader {
            path: path.to_path_buf(),
            reason: format!("maxval PGM inválido ({maxval}): esperado intervalo 1..=255 (8-bit)"),
        });
    }

    let payload = &bytes[idx..];
    if payload.len() != expected_len {
        return Err(StereoDatasetError::InvalidPgmHeader {
            path: path.to_path_buf(),
            reason: format!(
                "tamanho do payload PGM P5 inválido ({} bytes; esperado {expected_len})",
                payload.len()
            ),
        });
    }
    Ok(payload.to_vec())
}

fn load_luma_file(
    path: &Path,
    expected_width: u16,
    expected_height: u16,
    expected_len: usize,
) -> Result<Vec<u8>, StereoDatasetError> {
    let max_file_bytes = (expected_len as u64).saturating_add(MAX_STEREO_PGM_HEADER_BYTES as u64);
    let bytes = read_bounded_regular_file(path, max_file_bytes)?;
    let is_pgm_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pgm"));
    let has_p5_magic = bytes.len() >= 3
        && bytes[0] == b'P'
        && bytes[1] == b'5'
        && (bytes[2].is_ascii_whitespace() || bytes[2] == b'#');

    if is_pgm_ext || has_p5_magic {
        return parse_pgm_p5_strict(path, &bytes, expected_width, expected_height, expected_len);
    }
    if bytes.len() == expected_len {
        return Ok(bytes);
    }
    Err(StereoDatasetError::InvalidPgmHeader {
        path: path.to_path_buf(),
        reason: format!(
            "arquivo de luma bruto com tamanho inválido ({} bytes; esperado {expected_len})",
            bytes.len()
        ),
    })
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

impl StereoFrameSource for StereoCameraCaptureAdapter {
    fn next_frame(
        &mut self,
        clock: &MonotonicClock,
        fault: CameraFaultMode,
    ) -> Result<StereoFrame, CameraCaptureError> {
        self.capture_synthetic(clock, fault)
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
    #[serde(default)]
    pub hardware_accelerated: bool,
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
            hardware_accelerated: false,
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
        words[6] = u64::from(self.obstacle_count)
            | (u64::from(self.camera_online) << 32)
            | (u64::from(self.hardware_accelerated) << 33);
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
            hardware_accelerated: ((words[6] >> 33) & 1) != 0,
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

/// Erro de execução de backend de visão (fail-closed quando hardware TensorRT/GPU indisponível).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisionBackendError {
    HardwareUnavailable(String),
    InvalidFrame(String),
    InferenceFailed(String),
}

impl std::fmt::Display for VisionBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HardwareUnavailable(msg) => {
                write!(f, "hardware TensorRT/GPU indisponível: {msg}")
            }
            Self::InvalidFrame(msg) => write!(f, "quadro estéreo inválido: {msg}"),
            Self::InferenceFailed(msg) => write!(f, "falha de inferência de visão: {msg}"),
        }
    }
}

impl std::error::Error for VisionBackendError {}

/// Saída estruturada de um backend de visão (estéreo + detector YOLOv8).
#[derive(Debug, Clone)]
pub struct VisionInferenceOutput {
    pub obstacles: Vec<Obstacle>,
    pub hardware_accelerated: bool,
}

/// Contrato plugável de backend de visão para `VisionPipeline` (`PC-5`).
pub trait VisionBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_hardware_accelerated(&self) -> bool;
    fn verification_mode(&self) -> VerificationMode;
    fn warmup(&self) -> Result<(), VisionBackendError> {
        Ok(())
    }
    fn infer(&self, frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError>;
}

/// Contrato de pinagem imutável de artefato de IA (`A1/A2/GOV1/GOV3`, Ring 0–6 v7).
///
/// Vincula o artefato carregado a uma revisão imutável de 40 dígitos hexadecimais (`hf_commit_sha`),
/// digest `SHA-256` de 64 dígitos hexadecimais, dual-epoch (`policy_epoch` + `safety_plane_epoch`)
/// e referência de assinatura verificável offline (`H5 -> V2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiArtifactPin {
    pub model_id: String,
    pub hf_commit_sha: String,
    pub expected_sha256: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub signature_ref: String,
}

impl AiArtifactPin {
    /// Valida em modo fail-closed todos os invariantes estruturais do pin de artefato de IA.
    pub fn validate(&self) -> Result<String, VisionBackendError> {
        let model_id = self.model_id.trim();
        if model_id.is_empty() {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: AiArtifactPin sem model_id válido ({RING6_CANONICAL_ESCALATION_PATH})"
            )));
        }
        let commit_sha = self.hf_commit_sha.trim().to_ascii_lowercase();
        if commit_sha.len() != 40
            || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit())
            || commit_sha.bytes().all(|b| b == b'0')
        {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: hf_commit_sha deve ser revisão imutável de 40 caracteres hexadecimais não nulos; recebido '{}' ({RING6_CANONICAL_ESCALATION_PATH})",
                self.hf_commit_sha
            )));
        }
        let normalized_sha256 = normalize_sha256_hex(&self.expected_sha256)?;
        if self.policy_epoch == 0 || self.safety_plane_epoch == 0 {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: dual-epoch obrigatório (policy_epoch={} e safety_plane_epoch={} devem ser >= 1) ({RING6_CANONICAL_ESCALATION_PATH})",
                self.policy_epoch, self.safety_plane_epoch
            )));
        }
        if self.signature_ref.trim().is_empty() {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: AiArtifactPin exige signature_ref verificável offline em H5 -> V2 ({RING6_CANONICAL_ESCALATION_PATH})"
            )));
        }
        Ok(normalized_sha256)
    }
}

/// Valida e normaliza um digest SHA-256 hexadecimal de 64 caracteres (minúsculo e não nulo).
pub fn normalize_sha256_hex(expected_sha256: &str) -> Result<String, VisionBackendError> {
    let trimmed = expected_sha256.trim().to_ascii_lowercase();
    let normalized = trimmed.strip_prefix("0x").unwrap_or(&trimmed);
    if normalized.len() != 64
        || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
        || normalized.bytes().all(|b| b == b'0')
    {
        return Err(VisionBackendError::HardwareUnavailable(format!(
            "FAIL_CLOSED: expected_engine_sha256 inválido (esperados 64 hex não nulos): '{expected_sha256}' ({RING6_CANONICAL_ESCALATION_PATH})"
        )));
    }
    Ok(normalized.to_string())
}

/// Calcula o digest SHA-256 hexadecimal minúsculo de um slice de bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Abre um arquivo regular em modo leitura sem seguir symlinks (`O_NOFOLLOW | O_CLOEXEC` em Unix),
/// validando `file_type().is_file()` sobre o descritor já aberto (sem TOCTOU) e o teto `max_bytes`.
fn open_regular_file_nofollow(
    path: &Path,
    max_bytes: u64,
) -> std::io::Result<(std::fs::File, u64)> {
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path)?;
        if sym_meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "symlink rejeitado em modo fail-closed",
            ));
        }
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    let file = opts.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "caminho não aponta para arquivo regular",
        ));
    }
    let file_len = metadata.len();
    if file_len > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("arquivo excede limite máximo de {max_bytes} bytes ({file_len} bytes)"),
        ));
    }
    Ok((file, file_len))
}

/// Lê um arquivo regular local em streaming (blocos fixos de 64 KiB, `O(1)` espaço auxiliar,
/// sem seguir symlinks e com teto `MAX_TENSORRT_ENGINE_BYTES`) e calcula seu SHA-256 hexadecimal.
pub fn compute_file_sha256_hex(path: &Path) -> Result<String, VisionBackendError> {
    let (mut file, _) =
        open_regular_file_nofollow(path, MAX_TENSORRT_ENGINE_BYTES).map_err(|err| {
            VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: falha ao abrir artefato TensorRT '{}': {err} ({RING6_CANONICAL_ESCALATION_PATH})",
                path.display()
            ))
        })?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; SHA256_STREAM_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;
    loop {
        let read_len = match std::io::Read::read(&mut file, &mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(VisionBackendError::HardwareUnavailable(format!(
                    "FAIL_CLOSED: falha ao ler artefato TensorRT '{}': {err} ({RING6_CANONICAL_ESCALATION_PATH})",
                    path.display()
                )));
            }
        };
        total_bytes = total_bytes.saturating_add(read_len as u64);
        if total_bytes > MAX_TENSORRT_ENGINE_BYTES {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: artefato TensorRT '{}' excedeu o limite máximo de {MAX_TENSORRT_ENGINE_BYTES} bytes durante a leitura ({RING6_CANONICAL_ESCALATION_PATH})",
                path.display()
            )));
        }
        hasher.update(&chunk[..read_len]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Configuração do backend TensorRT YOLOv8 + GPU stereo para Jetson Orin HIL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TensorRtYoloV8Config {
    pub engine_path: PathBuf,
    /// Digest SHA-256 hexadecimal (64 chars) obrigatório do arquivo `.engine` (A2/A4 fail-closed).
    #[serde(default)]
    pub expected_engine_sha256: Option<String>,
    /// Pin completo de cadeia de suprimentos de IA (A1/A2/GOV1/GOV3), opcional quando `expected_engine_sha256` é fornecido.
    #[serde(default)]
    pub artifact_pin: Option<AiArtifactPin>,
    pub worker_command: PathBuf,
    pub confidence_threshold: f32,
    pub max_disparity_px: u16,
    pub gpu_device_id: u32,
    #[serde(default = "default_ipc_timeout_ms")]
    pub ipc_timeout_ms: u64,
    #[serde(default = "default_shm_prefix")]
    pub shm_prefix: String,
}

fn default_ipc_timeout_ms() -> u64 {
    DEFAULT_IPC_TIMEOUT_MS
}

fn default_shm_prefix() -> String {
    "vis".to_string()
}

impl Default for TensorRtYoloV8Config {
    fn default() -> Self {
        Self {
            engine_path: PathBuf::from("/opt/arkhe/models/yolov8n_640x480_fp16.engine"),
            expected_engine_sha256: None,
            artifact_pin: None,
            worker_command: PathBuf::from("scripts/orin_trt_vision_worker.py"),
            confidence_threshold: 0.45,
            max_disparity_px: 64,
            gpu_device_id: 0,
            ipc_timeout_ms: DEFAULT_IPC_TIMEOUT_MS,
            shm_prefix: default_shm_prefix(),
        }
    }
}

#[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
struct WorkerProcessHandle {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    shm: arkhe_perception_posix::PosixShmRegion,
    slot_stride: usize,
    next_slot: usize,
}

#[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
impl Drop for WorkerProcessHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // `self.shm` é liberado logo após o término do processo filho, executando `munmap` e `shm_unlink`.
    }
}

#[cfg(not(all(feature = "posix-ipc", not(target_arch = "wasm32"))))]
struct WorkerProcessHandle;

/// Backend TensorRT YOLOv8 + disparidade estéreo GPU executado em worker isolado no Jetson Orin.
///
/// Mantém `#![forbid(unsafe_code)]`, transfere quadros brutos por anel duplo em memória
/// compartilhada POSIX (`mmap`) sem Base64/JSONL e aplica timeout determinístico via `poll`,
/// isolando completamente GPU / CUDA do loop proprioceptivo de 1 kHz (`PC-3`, `PC-4`).
pub struct TensorRtYoloV8GpuStereoBackend {
    config: TensorRtYoloV8Config,
    verified_engine_sha256: String,
    worker: Mutex<Option<WorkerProcessHandle>>,
}

impl TensorRtYoloV8GpuStereoBackend {
    /// Cria e valida a configuração do backend TensorRT YOLOv8 + GPU stereo (fail-closed A2/A4).
    ///
    /// Exige `expected_engine_sha256` (ou `artifact_pin.expected_sha256`) de 64 dígitos hexadecimais
    /// não nulos e valida o digest SHA-256 real do arquivo `.engine` antes de inicializar o worker.
    pub fn new(config: TensorRtYoloV8Config) -> Result<Self, VisionBackendError> {
        let pin_sha256 = match config.artifact_pin.as_ref() {
            Some(pin) => Some(pin.validate()?),
            None => None,
        };
        let explicit_sha256 = match config.expected_engine_sha256.as_deref() {
            Some(raw) => Some(normalize_sha256_hex(raw)?),
            None => None,
        };
        let expected_sha256 = match (explicit_sha256, pin_sha256) {
            (Some(explicit), Some(pinned)) if explicit != pinned => {
                return Err(VisionBackendError::HardwareUnavailable(format!(
                    "FAIL_CLOSED: expected_engine_sha256 ({explicit}) diverge de artifact_pin.expected_sha256 ({pinned}) ({RING6_CANONICAL_ESCALATION_PATH})"
                )));
            }
            (Some(explicit), _) => explicit,
            (None, Some(pinned)) => pinned,
            (None, None) => {
                return Err(VisionBackendError::HardwareUnavailable(format!(
                    "FAIL_CLOSED: expected_engine_sha256 obrigatório para carregar engine TensorRT '{}' ({RING6_CANONICAL_ESCALATION_PATH})",
                    config.engine_path.display()
                )));
            }
        };

        let actual_sha256 = compute_file_sha256_hex(&config.engine_path)?;
        if actual_sha256 != expected_sha256 {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: divergência de SHA-256 no engine TensorRT '{}': esperado {expected_sha256}, obtido {actual_sha256} ({RING6_CANONICAL_ESCALATION_PATH})",
                config.engine_path.display()
            )));
        }
        if !config.worker_command.is_file() {
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "FAIL_CLOSED: worker TensorRT/GPU ausente: {} ({RING6_CANONICAL_ESCALATION_PATH})",
                config.worker_command.display()
            )));
        }
        Ok(Self {
            config,
            verified_engine_sha256: actual_sha256,
            worker: Mutex::new(None),
        })
    }

    pub fn config(&self) -> &TensorRtYoloV8Config {
        &self.config
    }

    /// Retorna o digest SHA-256 hexadecimal verificado do arquivo `.engine` TensorRT.
    pub fn verified_engine_sha256(&self) -> &str {
        &self.verified_engine_sha256
    }

    #[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
    fn compute_slot_stride(frame_plane_bytes: usize) -> usize {
        let raw = SHM_HEADER_BYTES + frame_plane_bytes.saturating_mul(2);
        // Alinha cada slot à página de 4096 bytes para acesso eficiente em `mmap`.
        raw.div_ceil(4096) * 4096
    }

    #[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
    fn ensure_worker_started(
        &self,
        slot: &mut Option<WorkerProcessHandle>,
        required_stride: usize,
    ) -> Result<(), VisionBackendError> {
        if let Some(handle) = slot.as_ref() {
            if handle.slot_stride >= required_stride {
                return Ok(());
            }
            // Dimensão do quadro aumentou: encerra worker anterior e recria região `shm`.
            *slot = None;
        }

        let total_shm_bytes = required_stride.saturating_mul(SHM_RING_SLOTS);
        let shm = arkhe_perception_posix::PosixShmRegion::create(
            &self.config.shm_prefix,
            total_shm_bytes,
        )
        .map_err(|err| {
            VisionBackendError::HardwareUnavailable(format!(
                "falha ao criar região POSIX shm ({total_shm_bytes} bytes): {err}"
            ))
        })?;

        let mut cmd = if self
            .config
            .worker_command
            .extension()
            .and_then(|s| s.to_str())
            == Some("py")
        {
            let mut c = Command::new("python3");
            c.arg(&self.config.worker_command);
            c
        } else {
            Command::new(&self.config.worker_command)
        };
        cmd.arg("--engine")
            .arg(&self.config.engine_path)
            .arg("--expected-engine-sha256")
            .arg(&self.verified_engine_sha256)
            .arg("--confidence-threshold")
            .arg(format!("{:.4}", self.config.confidence_threshold))
            .arg("--max-disparity")
            .arg(self.config.max_disparity_px.to_string())
            .arg("--shm-name")
            .arg(shm.name())
            .arg("--shm-size")
            .arg(total_shm_bytes.to_string())
            .arg("--slot-stride")
            .arg(required_stride.to_string())
            .env(
                "CUDA_VISIBLE_DEVICES",
                self.config.gpu_device_id.to_string(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|err| {
            VisionBackendError::HardwareUnavailable(format!(
                "falha ao iniciar worker TensorRT/GPU: {err}"
            ))
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            VisionBackendError::HardwareUnavailable("stdin indisponível no worker GPU".into())
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            VisionBackendError::HardwareUnavailable("stdout indisponível no worker GPU".into())
        })?;
        // Aguarda sinal binário de prontidão `ARK0` após o worker mapear o segmento SHM e
        // inicializar a sessão TensorRT/CUDA, separando boot do timeout estrito por quadro.
        let mut ready = [0u8; 4];
        let startup_timeout_ms = self.config.ipc_timeout_ms.max(5_000);
        if let Err(err) = arkhe_perception_posix::read_exact_with_timeout(
            &mut stdout,
            &mut ready,
            startup_timeout_ms,
        ) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "worker TensorRT/GPU falhou durante inicialização SHM/CUDA: {err}"
            )));
        }
        if &ready != b"ARK0" {
            let _ = child.kill();
            let _ = child.wait();
            return Err(VisionBackendError::HardwareUnavailable(format!(
                "assinatura de prontidão IPC inválida do worker GPU: {ready:?}"
            )));
        }
        *slot = Some(WorkerProcessHandle {
            child,
            stdin,
            stdout,
            shm,
            slot_stride: required_stride,
            next_slot: 0,
        });
        Ok(())
    }
}

impl VisionBackend for TensorRtYoloV8GpuStereoBackend {
    fn backend_name(&self) -> &'static str {
        "tensorrt-yolov8-gpu-stereo"
    }

    fn is_hardware_accelerated(&self) -> bool {
        true
    }

    fn verification_mode(&self) -> VerificationMode {
        VerificationMode::RealPipeline
    }

    fn infer(&self, frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
        let expected_len = usize::from(frame.width) * usize::from(frame.height);
        if expected_len == 0
            || frame.left_luma.len() < expected_len
            || frame.right_luma.len() < expected_len
        {
            return Err(VisionBackendError::InvalidFrame(
                "dimensões de quadro estéreo incompatíveis com os buffers de luma".into(),
            ));
        }

        #[cfg(not(all(feature = "posix-ipc", not(target_arch = "wasm32"))))]
        {
            let _ = &self.worker;
            return Err(VisionBackendError::HardwareUnavailable(
                "transporte POSIX shm indisponível neste alvo/build (habilite feature posix-ipc)"
                    .into(),
            ));
        }

        #[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
        {
            let required_stride = Self::compute_slot_stride(expected_len);
            let mut guard = self.worker.lock().map_err(|_| {
                VisionBackendError::InferenceFailed("lock do worker GPU envenenado".into())
            })?;
            self.ensure_worker_started(&mut guard, required_stride)?;

            let timeout_ms = self.config.ipc_timeout_ms.max(1);
            let io_result: Result<(u32, u32, u32, Vec<u8>), VisionBackendError> = (|| {
                let handle = guard.as_mut().expect("worker inicializado");
                let slot_index = (handle.next_slot % SHM_RING_SLOTS) as u32;
                handle.next_slot = handle.next_slot.wrapping_add(1);
                let slot_offset = (slot_index as usize) * handle.slot_stride;

                let header = ShmFrameHeader {
                    magic: SHM_MAGIC,
                    version: SHM_PROTOCOL_VERSION,
                    slot_count: SHM_RING_SLOTS as u32,
                    slot_stride: handle.slot_stride as u32,
                    frame_id: frame.frame_id,
                    width: frame.width,
                    height: frame.height,
                    focal_px: frame.focal_px,
                    baseline_m: frame.baseline_m,
                    left_len: expected_len as u32,
                    right_len: expected_len as u32,
                    slot_index,
                    flags: 0,
                };
                handle
                    .shm
                    .write_at(slot_offset, &header.to_le_bytes())
                    .map_err(|err| {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ao escrever cabeçalho shm: {err}"
                        ))
                    })?;
                handle
                    .shm
                    .write_at(
                        slot_offset + SHM_HEADER_BYTES,
                        &frame.left_luma[..expected_len],
                    )
                    .map_err(|err| {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ao escrever imagem esquerda em shm: {err}"
                        ))
                    })?;
                handle
                    .shm
                    .write_at(
                        slot_offset + SHM_HEADER_BYTES + expected_len,
                        &frame.right_luma[..expected_len],
                    )
                    .map_err(|err| {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ao escrever imagem direita em shm: {err}"
                        ))
                    })?;

                // Notificação binária de 16 bytes (zero Base64 / zero JSON).
                let mut req = [0u8; IPC_REQ_BYTES];
                req[0..4].copy_from_slice(&IPC_REQ_MAGIC);
                req[4..8].copy_from_slice(&slot_index.to_le_bytes());
                req[8..16].copy_from_slice(&frame.frame_id.to_le_bytes());
                handle
                    .stdin
                    .write_all(&req)
                    .and_then(|_| handle.stdin.flush())
                    .map_err(|err| {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ao notificar worker GPU no canal binário: {err}"
                        ))
                    })?;

                let mut resp_hdr = [0u8; IPC_RESP_HEADER_BYTES];
                arkhe_perception_posix::read_exact_with_timeout(
                    &mut handle.stdout,
                    &mut resp_hdr,
                    timeout_ms,
                )
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::UnexpectedEof {
                        VisionBackendError::HardwareUnavailable(format!(
                            "worker TensorRT/GPU encerrou inesperadamente: {err}"
                        ))
                    } else {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ou timeout IPC ao ler cabeçalho binário do worker GPU: {err}"
                        ))
                    }
                })?;

                if resp_hdr[0..4] != IPC_RESP_MAGIC {
                    return Err(VisionBackendError::InferenceFailed(
                        "assinatura mágica inválida na resposta binária do worker GPU".into(),
                    ));
                }
                let status = u32::from_le_bytes(resp_hdr[4..8].try_into().expect("4 bytes"));
                let hw_accel = u32::from_le_bytes(resp_hdr[8..12].try_into().expect("4 bytes"));
                let count_or_len =
                    u32::from_le_bytes(resp_hdr[12..16].try_into().expect("4 bytes"));

                if hw_accel > 1 {
                    return Err(VisionBackendError::InferenceFailed(format!(
                        "campo hw_accel inválido na resposta binária ARKR: {hw_accel} (esperado 0 ou 1)"
                    )));
                }

                let payload_len = if status == 0 {
                    let count = count_or_len as usize;
                    if count > MAX_OBSTACLES {
                        return Err(VisionBackendError::InferenceFailed(format!(
                            "contagem de obstáculos ARKR ({count}) excede o limite máximo ({MAX_OBSTACLES})"
                        )));
                    }
                    count * IPC_OBSTACLE_BYTES
                } else {
                    let err_len = count_or_len as usize;
                    if err_len > MAX_IPC_ERROR_BYTES {
                        return Err(VisionBackendError::InferenceFailed(format!(
                            "tamanho de erro ARKR ({err_len} bytes) excede o limite máximo ({MAX_IPC_ERROR_BYTES} bytes)"
                        )));
                    }
                    err_len
                };
                let mut body = vec![0u8; payload_len];
                if payload_len > 0 {
                    arkhe_perception_posix::read_exact_with_timeout(
                        &mut handle.stdout,
                        &mut body,
                        timeout_ms,
                    )
                    .map_err(|err| {
                        VisionBackendError::InferenceFailed(format!(
                            "falha ou timeout IPC ao ler corpo binário do worker GPU: {err}"
                        ))
                    })?;
                }
                Ok((status, hw_accel, count_or_len, body))
            })();

            let (status, hw_accel, count_or_len, body) = match io_result {
                Ok(parsed) => parsed,
                Err(err) => {
                    // Limpeza determinística: mata o processo filho e remove `/dev/shm/...` via `Drop`.
                    *guard = None;
                    return Err(err);
                }
            };

            if status != 0 {
                let err_msg = String::from_utf8_lossy(&body).trim().to_string();
                let msg = if err_msg.is_empty() {
                    format!("worker TensorRT retornou erro binário status={status}")
                } else {
                    err_msg
                };
                return Err(VisionBackendError::InferenceFailed(msg));
            }

            let count = count_or_len as usize;
            let mut obstacles = Vec::with_capacity(count);
            for chunk in body.as_chunks::<IPC_OBSTACLE_BYTES>().0 {
                let class_id = u32::from_le_bytes(chunk[0..4].try_into().expect("4 bytes"));
                let confidence = f32::from_le_bytes(chunk[4..8].try_into().expect("4 bytes"));
                let distance_m = f32::from_le_bytes(chunk[8..12].try_into().expect("4 bytes"));
                let bearing_rad = f32::from_le_bytes(chunk[12..16].try_into().expect("4 bytes"));
                let width_m = f32::from_le_bytes(chunk[16..20].try_into().expect("4 bytes"));
                let height_m = f32::from_le_bytes(chunk[20..24].try_into().expect("4 bytes"));
                obstacles.push(Obstacle {
                    class_id,
                    confidence,
                    distance_m,
                    bearing_rad,
                    width_m,
                    height_m,
                });
            }

            Ok(VisionInferenceOutput {
                obstacles,
                hardware_accelerated: hw_accel != 0,
            })
        }
    }
}

/// Backend CPU de referência determinístico (usado apenas em testes unitários rápidos de PR,
/// nunca aceito como prova HIL de `jetson-orin-hil` nem para validar `PC-5` como `PASS`).
#[derive(Debug, Clone, Copy)]
pub struct CalibratedCpuReferenceBackend {
    pub confidence_threshold: f32,
    pub max_disparity_px: usize,
}

/// Alias compatível para o backend sintético determinístico de referência em CPU.
pub type SyntheticStubBackend = CalibratedCpuReferenceBackend;

impl Default for CalibratedCpuReferenceBackend {
    fn default() -> Self {
        Self {
            confidence_threshold: 0.45,
            max_disparity_px: 16,
        }
    }
}

impl VisionBackend for CalibratedCpuReferenceBackend {
    fn backend_name(&self) -> &'static str {
        "cpu-reference"
    }

    fn is_hardware_accelerated(&self) -> bool {
        false
    }

    fn verification_mode(&self) -> VerificationMode {
        VerificationMode::SyntheticStub
    }

    fn infer(&self, frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
        let w = frame.width as usize;
        let h = frame.height as usize;
        let mut obstacles = Vec::new();

        if w >= 8 && h >= 8 && frame.left_luma.len() >= w * h && frame.right_luma.len() >= w * h {
            // Grade 4x4 de células sintéticas para testes determinísticos de isolamento.
            let grid_cols = 4usize;
            let grid_rows = 4usize;
            let cell_w = (w / grid_cols).max(1);
            let cell_h = (h / grid_rows).max(1);
            let max_d = self.max_disparity_px.min(w.saturating_sub(1)).max(1);

            for gy in 0..grid_rows {
                for gx in 0..grid_cols {
                    if obstacles.len() >= MAX_OBSTACLES {
                        break;
                    }
                    let x0 = gx * cell_w;
                    let y0 = gy * cell_h;
                    let x1 = (x0 + cell_w).min(w);
                    let y1 = (y0 + cell_h).min(h);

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

                    let distance_m = (frame.focal_px * frame.baseline_m) / (best_disp as f32);
                    let bearing_rad = ((cx as f32 - (w as f32) * 0.5) / frame.focal_px).atan();
                    let width_m = (cell_w as f32 * distance_m) / frame.focal_px;
                    let height_m = (cell_h as f32 * distance_m) / frame.focal_px;
                    let class_id = if active_ratio > 0.7 { 2 } else { 1 };

                    obstacles.push(Obstacle {
                        class_id,
                        confidence,
                        distance_m,
                        bearing_rad,
                        width_m,
                        height_m,
                    });
                }
            }
        }

        Ok(VisionInferenceOutput {
            obstacles,
            hardware_accelerated: false,
        })
    }
}

/// Pipeline de visão estéreo + YOLOv8 + mapa de obstáculos 3D (`PC-5`) com backend plugável.
pub struct VisionPipeline {
    /// Limiar de ativação do detector de objetos.
    pub confidence_threshold: f32,
    /// Disparidade máxima pesquisada em pixels.
    pub max_disparity_px: usize,
    backend: Box<dyn VisionBackend>,
}

impl std::fmt::Debug for VisionPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisionPipeline")
            .field("confidence_threshold", &self.confidence_threshold)
            .field("max_disparity_px", &self.max_disparity_px)
            .field("backend", &self.backend.backend_name())
            .field(
                "hardware_accelerated",
                &self.backend.is_hardware_accelerated(),
            )
            .finish()
    }
}

impl Default for VisionPipeline {
    fn default() -> Self {
        let cpu = CalibratedCpuReferenceBackend::default();
        Self {
            confidence_threshold: cpu.confidence_threshold,
            max_disparity_px: cpu.max_disparity_px,
            backend: Box::new(cpu),
        }
    }
}

impl VisionPipeline {
    /// Constrói um `VisionPipeline` com backend explícito (ex.: `TensorRtYoloV8GpuStereoBackend`).
    pub fn with_backend(
        backend: Box<dyn VisionBackend>,
        confidence_threshold: f32,
        max_disparity_px: usize,
    ) -> Self {
        Self {
            confidence_threshold,
            max_disparity_px,
            backend,
        }
    }

    /// Constrói um `VisionPipeline` com o backend sintético determinístico (`PC-3`, `PC-6`).
    pub fn synthetic_stub() -> Self {
        Self::default()
    }

    /// Constrói um `VisionPipeline` com o backend real ONNX YOLOv8 + estéreo (`real-vision`).
    #[cfg(feature = "real-vision")]
    pub fn onnx_yolov8_stereo() -> Result<Self, String> {
        let backend = OnnxYolov8StereoBackend::new()?;
        let conf = backend.confidence_threshold;
        let max_d = backend.max_disparity_px;
        Ok(Self::with_backend(Box::new(backend), conf, max_d))
    }

    /// Constrói um `VisionPipeline` configurado para TensorRT YOLOv8 + GPU stereo em Jetson Orin.
    pub fn tensorrt_yolov8_gpu_stereo(
        config: TensorRtYoloV8Config,
    ) -> Result<Self, VisionBackendError> {
        let conf = config.confidence_threshold;
        let max_d = usize::from(config.max_disparity_px);
        let backend = TensorRtYoloV8GpuStereoBackend::new(config)?;
        Ok(Self::with_backend(Box::new(backend), conf, max_d))
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    pub fn is_hardware_accelerated(&self) -> bool {
        self.backend.is_hardware_accelerated()
    }

    /// Modo de verificação (`REAL_PIPELINE` ou `SYNTHETIC_STUB`) do backend ativo.
    pub fn verification_mode(&self) -> VerificationMode {
        self.backend.verification_mode()
    }

    /// Pré-aquece o backend (ex.: inicia processo worker TensorRT antes das medições de latência).
    pub fn warmup(&self) -> Result<(), VisionBackendError> {
        self.backend.warmup()
    }

    /// Executa inferência e projeção 3D retornando erro explícito se o backend falhar (fail-closed).
    pub fn process_frame_checked(
        &self,
        frame: &StereoFrame,
        clock: &MonotonicClock,
    ) -> Result<VisionSnapshot, VisionBackendError> {
        let start_ns = clock.now_ns();
        let output = self.backend.infer(frame)?;
        if self.backend.is_hardware_accelerated() && !output.hardware_accelerated {
            return Err(VisionBackendError::HardwareUnavailable(
                "backend exige aceleração de hardware, mas worker retornou hardware_accelerated=false"
                    .into(),
            ));
        }

        let mut obstacles = [Obstacle::default(); MAX_OBSTACLES];
        let mut count = 0usize;
        let mut nearest = f64::INFINITY;
        for obs in output.obstacles.into_iter().take(MAX_OBSTACLES) {
            if !obs.is_valid() || obs.confidence < self.confidence_threshold {
                continue;
            }
            if f64::from(obs.distance_m) < nearest {
                nearest = f64::from(obs.distance_m);
            }
            obstacles[count] = obs;
            count += 1;
        }

        let processed_at_ns = clock.now_ns();
        Ok(VisionSnapshot {
            frame_id: frame.frame_id,
            captured_at_ns: frame.timing.captured_at_ns,
            stamped_at_ns: frame.timing.stamped_at_ns,
            capture_to_timestamp_ns: frame.timing.capture_to_timestamp_ns,
            processed_at_ns,
            pipeline_latency_ns: processed_at_ns.saturating_sub(start_ns),
            obstacle_count: count as u32,
            camera_online: true,
            hardware_accelerated: output.hardware_accelerated,
            nearest_obstacle_distance_m: nearest,
            obstacles,
        })
    }

    /// Executa correspondência estéreo, detecção YOLOv8 e projeção em mapa de obstáculos 3D (`PC-5`).
    pub fn process_frame(&self, frame: &StereoFrame, clock: &MonotonicClock) -> VisionSnapshot {
        match self.process_frame_checked(frame, clock) {
            Ok(snap) => snap,
            Err(_) => {
                let processed_at_ns = clock.now_ns();
                VisionSnapshot {
                    frame_id: frame.frame_id,
                    captured_at_ns: frame.timing.captured_at_ns,
                    stamped_at_ns: frame.timing.stamped_at_ns,
                    capture_to_timestamp_ns: frame.timing.capture_to_timestamp_ns,
                    processed_at_ns,
                    pipeline_latency_ns: 0,
                    obstacle_count: 0,
                    camera_online: false,
                    hardware_accelerated: false,
                    nearest_obstacle_distance_m: f64::INFINITY,
                    obstacles: [Obstacle::default(); MAX_OBSTACLES],
                }
            }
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

    /// Carrega um modelo ONNX YOLOv8 externo a partir de disco com proteção `O_NOFOLLOW` e teto `MAX_ONNX_MODEL_BYTES`.
    pub fn from_onnx_path(path: &std::path::Path) -> Result<Self, String> {
        let (file, file_len) =
            open_regular_file_nofollow(path, MAX_ONNX_MODEL_BYTES).map_err(|err| {
                format!(
                    "FAIL_CLOSED: falha ao abrir modelo ONNX em {}: {err}",
                    path.display()
                )
            })?;
        let initial_cap = usize::try_from(file_len.min(MAX_ONNX_MODEL_BYTES)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(initial_cap);
        let mut bounded = std::io::Read::take(file, MAX_ONNX_MODEL_BYTES.saturating_add(1));
        std::io::Read::read_to_end(&mut bounded, &mut bytes).map_err(|err| {
            format!(
                "FAIL_CLOSED: falha ao ler modelo ONNX em {}: {err}",
                path.display()
            )
        })?;
        if (bytes.len() as u64) > MAX_ONNX_MODEL_BYTES {
            return Err(format!(
                "FAIL_CLOSED: modelo ONNX em {} excede o limite máximo de {MAX_ONNX_MODEL_BYTES} bytes",
                path.display()
            ));
        }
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

    fn is_hardware_accelerated(&self) -> bool {
        false
    }

    fn verification_mode(&self) -> VerificationMode {
        VerificationMode::RealPipeline
    }

    fn infer(&self, frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
        use tract_onnx::prelude::*;

        let w = frame.width as usize;
        let h = frame.height as usize;
        if w < 16 || h < 16 || frame.left_luma.len() < w * h || frame.right_luma.len() < w * h {
            return Err(VisionBackendError::InvalidFrame(
                "dimensões de quadro estéreo insuficientes para ONNX YOLOv8 + estéreo".into(),
            ));
        }

        // 1. Correspondência estéreo SAD 5x5 sobre o par 640x480.
        let _disparity_field = self.compute_coarse_disparity_field(frame);

        // 2. Pré-processamento NCHW [1, 3, H_in, W_in] + inferência ONNX YOLOv8.
        let input_data = self.preprocess_nchw(frame);
        let input_tensor = Tensor::from_shape(
            &[1, 3, self.input_height, self.input_width],
            &input_data,
        )
        .map_err(|err| {
            VisionBackendError::InferenceFailed(format!("falha ao criar tensor de entrada: {err}"))
        })?;
        let outputs = self.model.run(tvec!(input_tensor.into())).map_err(|err| {
            VisionBackendError::InferenceFailed(format!("falha na inferência ONNX YOLOv8: {err}"))
        })?;

        let mut obstacles = Vec::with_capacity(MAX_OBSTACLES);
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
                            if obstacles.len() >= MAX_OBSTACLES {
                                break;
                            }
                            let disp_px = self.estimate_stereo_disparity_for_box(frame, &det);
                            let distance_m = (frame.focal_px * frame.baseline_m) / disp_px;
                            let cx = 0.5 * (det.x0 + det.x1);
                            let bearing_rad = ((cx - (w as f32) * 0.5) / frame.focal_px).atan();
                            let width_m = ((det.x1 - det.x0) * distance_m) / frame.focal_px;
                            let height_m = ((det.y1 - det.y0) * distance_m) / frame.focal_px;

                            obstacles.push(Obstacle {
                                class_id: det.class_id,
                                confidence: det.confidence,
                                distance_m,
                                bearing_rad,
                                width_m,
                                height_m,
                            });
                        }
                    }
                }
            }
        }

        Ok(VisionInferenceOutput {
            obstacles,
            hardware_accelerated: false,
        })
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
        CameraCaptureError::DatasetIoError {
            frame_attempt,
            reason,
        } => {
            format!(
                "falha na fonte estéreo calibrada na tentativa #{frame_attempt} ({reason}); tier proprioceptivo preservado a 1 kHz"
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
        formal_invariant_proof: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_vision_dir(prefix: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");
        dir
    }

    #[test]
    fn tensorrt_backend_rejects_missing_or_mismatched_engine_sha256() {
        let dir = temp_vision_dir("arkhe-vision-sha256");
        let engine_path = dir.join("yolov8n_test.engine");
        let worker_path = dir.join("dummy_worker.py");
        let engine_bytes = b"arkhe-tensorrt-engine-v1-payload";
        std::fs::write(&engine_path, engine_bytes).expect("gravar engine de teste");
        std::fs::write(&worker_path, b"#!/usr/bin/env python3\n").expect("gravar worker de teste");

        let valid_sha256 = sha256_hex(engine_bytes);
        let wrong_sha256 = "f".repeat(64);
        assert_ne!(valid_sha256, wrong_sha256);

        // 1. Fail-closed quando expected_engine_sha256 está ausente.
        let missing_cfg = TensorRtYoloV8Config {
            engine_path: engine_path.clone(),
            expected_engine_sha256: None,
            artifact_pin: None,
            worker_command: worker_path.clone(),
            ..TensorRtYoloV8Config::default()
        };
        let err_missing = match TensorRtYoloV8GpuStereoBackend::new(missing_cfg) {
            Ok(_) => panic!("backend TensorRT deve falhar fechado sem expected_engine_sha256"),
            Err(err) => err,
        };
        assert!(
            matches!(err_missing, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED") && msg.contains("expected_engine_sha256") && msg.contains("L4 -> RING 6 (R1-R9)")),
            "erro inesperado para digest ausente: {err_missing:?}"
        );

        // 2. Fail-closed quando expected_engine_sha256 tem formato inválido ou all-zeros.
        for bad_digest in ["main", "1234", &"0".repeat(64)] {
            let invalid_cfg = TensorRtYoloV8Config {
                engine_path: engine_path.clone(),
                expected_engine_sha256: Some(bad_digest.to_string()),
                worker_command: worker_path.clone(),
                ..TensorRtYoloV8Config::default()
            };
            let err_invalid = match TensorRtYoloV8GpuStereoBackend::new(invalid_cfg) {
                Ok(_) => panic!("backend TensorRT deve rejeitar digest inválido '{bad_digest}'"),
                Err(err) => err,
            };
            assert!(
                matches!(err_invalid, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED")),
                "erro inesperado para digest inválido '{bad_digest}': {err_invalid:?}"
            );
        }

        // 3. Fail-closed quando o digest do arquivo diverge do expected_engine_sha256.
        let mismatch_cfg = TensorRtYoloV8Config {
            engine_path: engine_path.clone(),
            expected_engine_sha256: Some(wrong_sha256),
            worker_command: worker_path.clone(),
            ..TensorRtYoloV8Config::default()
        };
        let err_mismatch = match TensorRtYoloV8GpuStereoBackend::new(mismatch_cfg) {
            Ok(_) => panic!("backend TensorRT deve falhar fechado quando SHA-256 diverge"),
            Err(err) => err,
        };
        assert!(
            matches!(err_mismatch, VisionBackendError::HardwareUnavailable(ref msg) if msg.contains("FAIL_CLOSED") && msg.contains("divergência de SHA-256") && msg.contains("L4 -> RING 6 (R1-R9)")),
            "erro inesperado para divergência de SHA-256: {err_mismatch:?}"
        );

        // 4. Fail-closed quando AiArtifactPin possui revisão mutável ou dual-epoch zerado.
        let bad_pin_cfg = TensorRtYoloV8Config {
            engine_path: engine_path.clone(),
            expected_engine_sha256: Some(valid_sha256.clone()),
            artifact_pin: Some(AiArtifactPin {
                model_id: "arkhe-yolov8n-fp16".into(),
                hf_commit_sha: "main".into(),
                expected_sha256: valid_sha256.clone(),
                policy_epoch: 1,
                safety_plane_epoch: 1,
                signature_ref: "sig:ed25519:h5-v2-test".into(),
            }),
            worker_command: worker_path.clone(),
            ..TensorRtYoloV8Config::default()
        };
        assert!(
            TensorRtYoloV8GpuStereoBackend::new(bad_pin_cfg).is_err(),
            "AiArtifactPin com hf_commit_sha mutável deve falhar fechado"
        );

        let zero_epoch_cfg = TensorRtYoloV8Config {
            engine_path: engine_path.clone(),
            expected_engine_sha256: Some(valid_sha256.clone()),
            artifact_pin: Some(AiArtifactPin {
                model_id: "arkhe-yolov8n-fp16".into(),
                hf_commit_sha: "a".repeat(40),
                expected_sha256: valid_sha256.clone(),
                policy_epoch: 0,
                safety_plane_epoch: 2,
                signature_ref: "sig:ed25519:h5-v2-test".into(),
            }),
            worker_command: worker_path.clone(),
            ..TensorRtYoloV8Config::default()
        };
        assert!(
            TensorRtYoloV8GpuStereoBackend::new(zero_epoch_cfg).is_err(),
            "AiArtifactPin com policy_epoch=0 deve falhar fechado"
        );

        // 5. Digest exato + AiArtifactPin imutável válido é aceito.
        let ok_cfg = TensorRtYoloV8Config {
            engine_path,
            expected_engine_sha256: Some(valid_sha256.clone()),
            artifact_pin: Some(AiArtifactPin {
                model_id: "arkhe-yolov8n-fp16".into(),
                hf_commit_sha: "a".repeat(40),
                expected_sha256: valid_sha256.clone(),
                policy_epoch: 3,
                safety_plane_epoch: 5,
                signature_ref: "sig:ed25519:h5-v2-verified".into(),
            }),
            worker_command: worker_path,
            ..TensorRtYoloV8Config::default()
        };
        let backend =
            TensorRtYoloV8GpuStereoBackend::new(ok_cfg).expect("digest SHA-256 exato deve passar");
        assert_eq!(backend.verified_engine_sha256(), valid_sha256);

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct StaticObstaclesBackend {
        obstacles: Vec<Obstacle>,
    }

    impl VisionBackend for StaticObstaclesBackend {
        fn backend_name(&self) -> &'static str {
            "static-test-backend"
        }

        fn is_hardware_accelerated(&self) -> bool {
            false
        }

        fn verification_mode(&self) -> VerificationMode {
            VerificationMode::SyntheticStub
        }

        fn infer(&self, _frame: &StereoFrame) -> Result<VisionInferenceOutput, VisionBackendError> {
            Ok(VisionInferenceOutput {
                obstacles: self.obstacles.clone(),
                hardware_accelerated: false,
            })
        }
    }

    fn test_stereo_frame(frame_id: u64) -> StereoFrame {
        let width = 8u16;
        let height = 8u16;
        let len = usize::from(width) * usize::from(height);
        StereoFrame {
            frame_id,
            width,
            height,
            baseline_m: 0.12,
            focal_px: 320.0,
            left_luma: vec![128; len],
            right_luma: vec![128; len],
            timing: CaptureTiming {
                captured_at_ns: 1_000,
                stamped_at_ns: 1_100,
                capture_to_timestamp_ns: 100,
            },
        }
    }

    #[test]
    fn vision_pipeline_rejects_non_finite_and_invalid_obstacles() {
        let clock = MonotonicClock::new();
        let frame = test_stereo_frame(1);

        let valid_near = Obstacle {
            class_id: 7,
            confidence: 0.9,
            distance_m: 2.5,
            bearing_rad: 0.1,
            width_m: 0.5,
            height_m: 1.2,
        };
        let valid_zero_dims = Obstacle {
            class_id: 8,
            confidence: 0.5,
            distance_m: 4.0,
            bearing_rad: -0.25,
            width_m: 0.0,
            height_m: 0.0,
        };

        let invalid_cases = vec![
            Obstacle {
                confidence: f32::NAN,
                ..valid_near
            },
            Obstacle {
                confidence: f32::INFINITY,
                ..valid_near
            },
            Obstacle {
                confidence: f32::NEG_INFINITY,
                ..valid_near
            },
            Obstacle {
                confidence: 0.49,
                ..valid_near
            },
            Obstacle {
                distance_m: f32::NAN,
                ..valid_near
            },
            Obstacle {
                distance_m: f32::INFINITY,
                ..valid_near
            },
            Obstacle {
                distance_m: 0.0,
                ..valid_near
            },
            Obstacle {
                distance_m: -1.5,
                ..valid_near
            },
            Obstacle {
                bearing_rad: f32::NAN,
                ..valid_near
            },
            Obstacle {
                bearing_rad: f32::INFINITY,
                ..valid_near
            },
            Obstacle {
                width_m: f32::NAN,
                ..valid_near
            },
            Obstacle {
                width_m: -0.1,
                ..valid_near
            },
            Obstacle {
                height_m: f32::NAN,
                ..valid_near
            },
            Obstacle {
                height_m: -0.2,
                ..valid_near
            },
        ];

        // 1. Apenas obstáculos inválidos devem resultar em snapshot vazio e distância infinita.
        let only_invalid_pipeline = VisionPipeline::with_backend(
            Box::new(StaticObstaclesBackend {
                obstacles: invalid_cases.clone(),
            }),
            0.5,
            16,
        );
        let empty_snap = only_invalid_pipeline
            .process_frame_checked(&frame, &clock)
            .expect("inferência com obstáculos filtrados deve retornar snapshot válido");
        assert_eq!(empty_snap.obstacle_count, 0);
        assert!(empty_snap.nearest_obstacle_distance_m.is_infinite());

        // 2. Mistura de inválidos + válidos deve preservar apenas os válidos.
        let mut mixed = invalid_cases;
        mixed.push(valid_zero_dims);
        mixed.push(valid_near);
        assert_eq!(mixed.len(), MAX_OBSTACLES);
        let mixed_pipeline = VisionPipeline::with_backend(
            Box::new(StaticObstaclesBackend { obstacles: mixed }),
            0.5,
            16,
        );
        let snap = mixed_pipeline
            .process_frame_checked(&frame, &clock)
            .expect("inferência mista deve retornar snapshot válido");
        assert_eq!(snap.obstacle_count, 2);
        assert_eq!(
            snap.nearest_obstacle_distance_m,
            f64::from(valid_near.distance_m)
        );
        assert_eq!(snap.obstacles[0], valid_zero_dims);
        assert_eq!(snap.obstacles[1], valid_near);
    }

    #[cfg(all(feature = "posix-ipc", not(target_arch = "wasm32")))]
    #[test]
    fn tensorrt_backend_rejects_oversized_arkr_count_and_recycles_worker() {
        let dir = temp_vision_dir("arkhe-vision-arkr-bounds");
        let engine_path = dir.join("yolov8n_bounds.engine");
        let worker_path = dir.join("mock_arkr_worker.py");
        let counter_path = dir.join("spawn_count.txt");
        let engine_bytes = b"arkhe-tensorrt-engine-bounds-test";
        std::fs::write(&engine_path, engine_bytes).expect("gravar engine de teste");

        let worker_script = format!(
            r#"#!/usr/bin/env python3
import pathlib
import struct
import sys

counter = pathlib.Path({counter:?})
spawn_n = int(counter.read_text().strip()) + 1 if counter.exists() else 1
counter.write_text(str(spawn_n))

sys.stdout.buffer.write(b"ARK0")
sys.stdout.buffer.flush()

while True:
    req = sys.stdin.buffer.read(16)
    if len(req) < 16:
        break
    if spawn_n == 1:
        # status=0 com count_or_len = MAX_OBSTACLES + 1 (17) viola teto ARKR
        hdr = struct.pack("<4sIIIQ", b"ARKR", 0, 1, 17, 1000)
        body = b"\x00" * (17 * 24)
        sys.stdout.buffer.write(hdr + body)
    elif spawn_n == 2:
        # status=1 com count_or_len = 4097 viola teto de erro ARKR (4096 bytes)
        hdr = struct.pack("<4sIIIQ", b"ARKR", 1, 0, 4097, 1000)
        body = b"E" * 4097
        sys.stdout.buffer.write(hdr + body)
    else:
        # Spawn 3: resposta ARKR válida após reciclagem determinística do worker
        hdr = struct.pack("<4sIIIQ", b"ARKR", 0, 1, 1, 1000)
        body = struct.pack("<Ifffff", 3, 0.85, 3.25, 0.05, 0.6, 1.1)
        sys.stdout.buffer.write(hdr + body)
    sys.stdout.buffer.flush()
"#,
            counter = counter_path.to_string_lossy(),
        );
        std::fs::write(&worker_path, worker_script).expect("gravar mock worker");

        let cfg = TensorRtYoloV8Config {
            engine_path,
            expected_engine_sha256: Some(sha256_hex(engine_bytes)),
            artifact_pin: None,
            worker_command: worker_path,
            shm_prefix: format!("arkhe_test_arkr_{}", std::process::id()),
            ipc_timeout_ms: 2_000,
            ..TensorRtYoloV8Config::default()
        };
        let backend = TensorRtYoloV8GpuStereoBackend::new(cfg).expect("criar backend TensorRT");
        let frame = test_stereo_frame(1);

        // 1. status == 0 com count_or_len > MAX_OBSTACLES deve falhar fechado e reciclar o worker.
        let err_obs = backend
            .infer(&frame)
            .expect_err("count_or_len > MAX_OBSTACLES deve retornar erro");
        assert!(
            matches!(err_obs, VisionBackendError::InferenceFailed(ref msg) if msg.contains("17") && msg.contains("16")),
            "erro inesperado para count_or_len > MAX_OBSTACLES: {err_obs:?}"
        );
        assert!(
            backend.worker.lock().expect("lock worker").is_none(),
            "worker deve ser reciclado (*guard = None) após violação de teto ARKR"
        );

        // 2. status != 0 com count_or_len > 4096 deve falhar fechado e reciclar o worker.
        let err_payload = backend
            .infer(&frame)
            .expect_err("count_or_len > 4096 em resposta de erro deve retornar erro");
        assert!(
            matches!(err_payload, VisionBackendError::InferenceFailed(ref msg) if msg.contains("4097") && msg.contains("4096")),
            "erro inesperado para payload de erro > 4096: {err_payload:?}"
        );
        assert!(
            backend.worker.lock().expect("lock worker").is_none(),
            "worker deve ser reciclado (*guard = None) após payload de erro acima de 4096"
        );

        // 3. Quadro seguinte reinicia o worker limpo e decodifica a resposta sem dessincronização.
        let out = backend
            .infer(&frame)
            .expect("quadro após reciclagem do worker deve suceder sem dessincronização");
        assert!(out.hardware_accelerated);
        assert_eq!(out.obstacles.len(), 1);
        assert_eq!(out.obstacles[0].class_id, 3);
        assert!((out.obstacles[0].distance_m - 3.25).abs() < 1e-6);
        assert_eq!(
            std::fs::read_to_string(&counter_path)
                .expect("ler contador de spawns")
                .trim(),
            "3"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
