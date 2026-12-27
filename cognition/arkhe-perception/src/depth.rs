//! Pipeline determinístico e fail-closed de profundidade (`DepthFrame`) para nuvem de pontos 3D (`PointCloud3D`).

use crate::clock::DEFAULT_MAX_SKEW_NS;
use crate::proprioceptive::SensorFusionError;
use crate::vision::{StereoCalibration, DEFAULT_VISION_STALE_THRESHOLD_NS};
use serde::{Deserialize, Serialize};

/// Idade máxima padrão aceita para um quadro de profundidade (100 ms em nanossegundos).
pub const DEFAULT_DEPTH_MAX_AGE_NS: u64 = DEFAULT_VISION_STALE_THRESHOLD_NS;

/// Proporção máxima tolerada de pixels inválidos em um `DepthFrame` (50%).
pub const MAX_INVALID_DEPTH_RATIO: f64 = 0.50;

/// Parâmetros intrínsecos pinhole para reprojeção 2D -> 3D de mapas de profundidade.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DepthIntrinsics {
    pub fx: f32,
    pub fy: f32,
    pub cx: f32,
    pub cy: f32,
}

impl Default for DepthIntrinsics {
    fn default() -> Self {
        Self::from_stereo_calibration(&StereoCalibration::default())
    }
}

impl DepthIntrinsics {
    /// Constrói intrínsecos pinhole a partir de uma calibração estéreo canônica.
    pub const fn from_stereo_calibration(cal: &StereoCalibration) -> Self {
        Self {
            fx: cal.focal_px,
            fy: cal.focal_px,
            cx: cal.cx_px,
            cy: cal.cy_px,
        }
    }
}

/// Configuração determinística de filtragem de faixa e downsampling por voxel.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DepthFilterConfig {
    /// Profundidade mínima válida em metros (`z_min > 0`).
    pub z_min_m: f32,
    /// Profundidade máxima válida em metros (`z_max > z_min`).
    pub z_max_m: f32,
    /// Aresta cúbica do voxel de downsampling em metros (`> 0`).
    pub voxel_size_m: f32,
    /// Idade máxima tolerada do quadro de profundidade (ns).
    pub max_age_ns: u64,
    /// Skew máximo tolerado para timestamps adiantados (ns).
    pub max_skew_ns: u64,
    /// Proporção máxima permitida de pixels inválidos em `(0.0, 1.0]`.
    pub max_invalid_ratio: f64,
}

impl Default for DepthFilterConfig {
    fn default() -> Self {
        Self {
            z_min_m: 0.20,
            z_max_m: 10.0,
            voxel_size_m: 0.05,
            max_age_ns: DEFAULT_DEPTH_MAX_AGE_NS,
            max_skew_ns: DEFAULT_MAX_SKEW_NS,
            max_invalid_ratio: MAX_INVALID_DEPTH_RATIO,
        }
    }
}

/// Quadro de profundidade calibrado em metros com carimbo temporal monotônico.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepthFrame {
    pub frame_id: u64,
    pub width: u16,
    pub height: u16,
    pub captured_at_ns: u64,
    pub intrinsics: DepthIntrinsics,
    /// Mapa de profundidade em metros (ordem linha-maior, `width * height` elementos).
    pub depth_m: Vec<f32>,
}

/// Ponto 3D em coordenadas da câmera (metros).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point3D {
    pub x_m: f32,
    pub y_m: f32,
    pub z_m: f32,
}

/// Nuvem de pontos 3D determinística após filtragem `[z_min, z_max]` e voxelização.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PointCloud3D {
    pub frame_id: u64,
    pub captured_at_ns: u64,
    pub voxel_size_m: f32,
    pub total_pixels: usize,
    pub valid_pixels: usize,
    pub invalid_pixels: usize,
    pub points: Vec<Point3D>,
}

impl DepthFrame {
    /// Projeta o quadro de profundidade em uma nuvem de pontos 3D voxelizada em modo fail-closed.
    pub fn to_point_cloud(
        &self,
        _now_ns: u64,
        _config: &DepthFilterConfig,
    ) -> Result<PointCloud3D, SensorFusionError> {
        Err(SensorFusionError::InvalidDepthConfig(
            "contrato de interface DepthFrame::to_point_cloud aguardando implementação".into(),
        ))
    }
}
