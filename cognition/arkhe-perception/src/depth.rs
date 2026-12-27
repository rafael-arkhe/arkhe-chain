//! Pipeline determinístico e fail-closed de profundidade (`DepthFrame`) para nuvem de pontos 3D (`PointCloud3D`).

use crate::clock::DEFAULT_MAX_SKEW_NS;
use crate::lockfree::FixedWords;
use crate::proprioceptive::{SensorFusionError, SensorModality, MAX_DEPTH_CLOUD_POINTS};
use crate::vision::{StereoCalibration, DEFAULT_VISION_STALE_THRESHOLD_NS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Número de palavras `u64` para serialização lock-free de `DepthCloudSummary`.
pub const DEPTH_CLOUD_SUMMARY_WORDS: usize = 7;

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

    fn validate(&self) -> Result<(), SensorFusionError> {
        if !self.fx.is_finite()
            || !self.fy.is_finite()
            || !self.cx.is_finite()
            || !self.cy.is_finite()
            || self.fx <= 0.0
            || self.fy <= 0.0
        {
            return Err(SensorFusionError::InvalidDepthConfig(
                "intrínsecos pinhole inválidos (fx/fy devem ser finitos e > 0)".into(),
            ));
        }
        Ok(())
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

impl DepthFilterConfig {
    fn validate(&self) -> Result<(), SensorFusionError> {
        if !self.z_min_m.is_finite()
            || !self.z_max_m.is_finite()
            || self.z_min_m <= 0.0
            || self.z_max_m <= self.z_min_m
        {
            return Err(SensorFusionError::InvalidDepthConfig(
                "faixa [z_min_m, z_max_m] inválida".into(),
            ));
        }
        if !self.voxel_size_m.is_finite() || self.voxel_size_m <= 0.0 {
            return Err(SensorFusionError::InvalidDepthConfig(
                "voxel_size_m deve ser finito e > 0".into(),
            ));
        }
        if !self.max_invalid_ratio.is_finite()
            || self.max_invalid_ratio <= 0.0
            || self.max_invalid_ratio > 1.0
        {
            return Err(SensorFusionError::InvalidDepthConfig(
                "max_invalid_ratio deve estar em (0.0, 1.0]".into(),
            ));
        }
        Ok(())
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

/// Resumo compacto e lock-free de uma nuvem `PointCloud3D` (30 Hz assíncrono),
/// transportável em `AtomicSnapshotBus` sem alocações no caminho crítico de 1 kHz.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DepthCloudSummary {
    pub frame_id: u64,
    pub captured_at_ns: u64,
    pub voxel_size_m: f32,
    pub total_pixels: u32,
    pub valid_pixels: u32,
    pub invalid_pixels: u32,
    pub point_count: u32,
    /// Distância euclidiana finita (em metros) até o ponto mais próximo da nuvem.
    ///
    /// Invariante de contrato: retorna sempre um valor finito; quando `point_count == 0`,
    /// o valor canônico é `0.0` (nunca `+∞` nem `NaN`).
    pub nearest_point_m: f32,
    pub centroid_m: [f32; 3],
}

impl PointCloud3D {
    /// Constrói um resumo compacto e determinístico para publicação lock-free.
    ///
    /// Garante a invariante de finitude de [`DepthCloudSummary::nearest_point_m`],
    /// retornando `0.0` quando `self.points.is_empty()` (`point_count == 0`).
    pub fn summary(&self) -> DepthCloudSummary {
        let mut nearest_m = f64::INFINITY;
        let mut sx = 0.0f64;
        let mut sy = 0.0f64;
        let mut sz = 0.0f64;
        for pt in &self.points {
            let x = f64::from(pt.x_m);
            let y = f64::from(pt.y_m);
            let z = f64::from(pt.z_m);
            let dist = (x * x + y * y + z * z).sqrt();
            if dist < nearest_m {
                nearest_m = dist;
            }
            sx += x;
            sy += y;
            sz += z;
        }
        let (nearest_point_m, centroid_m) = if self.points.is_empty() {
            (0.0, [0.0; 3])
        } else {
            let inv = 1.0 / (self.points.len() as f64);
            (
                nearest_m as f32,
                [(sx * inv) as f32, (sy * inv) as f32, (sz * inv) as f32],
            )
        };
        DepthCloudSummary {
            frame_id: self.frame_id,
            captured_at_ns: self.captured_at_ns,
            voxel_size_m: self.voxel_size_m,
            total_pixels: u32::try_from(self.total_pixels).unwrap_or(u32::MAX),
            valid_pixels: u32::try_from(self.valid_pixels).unwrap_or(u32::MAX),
            invalid_pixels: u32::try_from(self.invalid_pixels).unwrap_or(u32::MAX),
            point_count: u32::try_from(self.points.len()).unwrap_or(u32::MAX),
            nearest_point_m,
            centroid_m,
        }
    }
}

impl FixedWords<DEPTH_CLOUD_SUMMARY_WORDS> for DepthCloudSummary {
    #[inline]
    fn to_words(&self) -> [u64; DEPTH_CLOUD_SUMMARY_WORDS] {
        [
            self.frame_id,
            self.captured_at_ns,
            u64::from(self.total_pixels) | (u64::from(self.valid_pixels) << 32),
            u64::from(self.invalid_pixels) | (u64::from(self.point_count) << 32),
            u64::from(self.voxel_size_m.to_bits())
                | (u64::from(self.nearest_point_m.to_bits()) << 32),
            u64::from(self.centroid_m[0].to_bits())
                | (u64::from(self.centroid_m[1].to_bits()) << 32),
            u64::from(self.centroid_m[2].to_bits()),
        ]
    }

    #[inline]
    fn from_words(words: &[u64; DEPTH_CLOUD_SUMMARY_WORDS]) -> Self {
        Self {
            frame_id: words[0],
            captured_at_ns: words[1],
            total_pixels: words[2] as u32,
            valid_pixels: (words[2] >> 32) as u32,
            invalid_pixels: words[3] as u32,
            point_count: (words[3] >> 32) as u32,
            voxel_size_m: f32::from_bits(words[4] as u32),
            nearest_point_m: f32::from_bits((words[4] >> 32) as u32),
            centroid_m: [
                f32::from_bits(words[5] as u32),
                f32::from_bits((words[5] >> 32) as u32),
                f32::from_bits(words[6] as u32),
            ],
        }
    }
}

type VoxelKey = (i64, i64, i64);

const MIN_VOXEL_INDEX_F64: f64 = i64::MIN as f64;
// `(i64::MAX as f64)` arredonda para `2^63`; exigir `< MAX_VOXEL_INDEX_EXCLUSIVE_F64`
// evita saturação silenciosa na conversão `as i64`.
const MAX_VOXEL_INDEX_EXCLUSIVE_F64: f64 = i64::MAX as f64;

#[inline]
fn quantize_voxel_axis(coord_m: f64, voxel_size_m: f64) -> Option<i64> {
    let scaled = (coord_m / voxel_size_m).floor();
    if !scaled.is_finite()
        || scaled < MIN_VOXEL_INDEX_F64
        || scaled >= MAX_VOXEL_INDEX_EXCLUSIVE_F64
    {
        return None;
    }
    Some(scaled as i64)
}

#[derive(Default)]
struct VoxelAccumulator {
    sx: f64,
    sy: f64,
    sz: f64,
    count: usize,
}

impl DepthFrame {
    /// Projeta o quadro de profundidade em uma nuvem de pontos 3D voxelizada em modo fail-closed.
    ///
    /// Rejeita imediatamente:
    /// - dimensões nulas ou incompatíveis com `depth_m.len()`;
    /// - configuração ou intrínsecos não finitos / fora de faixa;
    /// - quadro obsoleto (`now_ns - captured_at_ns > config.max_age_ns`) ou skew adiantado;
    /// - qualquer pixel `NaN` ou `±∞`;
    /// - proporção de pixels fora de `[z_min_m, z_max_m]` superior a `config.max_invalid_ratio` (padrão 50%).
    pub fn to_point_cloud(
        &self,
        now_ns: u64,
        config: &DepthFilterConfig,
    ) -> Result<PointCloud3D, SensorFusionError> {
        config.validate()?;
        self.intrinsics.validate()?;

        let w = usize::from(self.width);
        let h = usize::from(self.height);
        let total_pixels = w.saturating_mul(h);
        if w == 0 || h == 0 || self.depth_m.len() != total_pixels {
            return Err(SensorFusionError::InvalidDepthDimensions {
                width: self.width,
                height: self.height,
                len: self.depth_m.len(),
            });
        }

        if self.captured_at_ns > now_ns {
            let skew_ns = self.captured_at_ns - now_ns;
            if skew_ns > config.max_skew_ns {
                return Err(SensorFusionError::DepthClockSkew {
                    skew_ns,
                    max_skew_ns: config.max_skew_ns,
                });
            }
        } else {
            let age_ns = now_ns - self.captured_at_ns;
            if age_ns > config.max_age_ns {
                return Err(SensorFusionError::StaleDepthFrame {
                    age_ns,
                    max_age_ns: config.max_age_ns,
                });
            }
        }

        let fx = f64::from(self.intrinsics.fx);
        let fy = f64::from(self.intrinsics.fy);
        let cx = f64::from(self.intrinsics.cx);
        let cy = f64::from(self.intrinsics.cy);
        let voxel_size = f64::from(config.voxel_size_m);

        let mut voxels: BTreeMap<VoxelKey, VoxelAccumulator> = BTreeMap::new();
        let mut valid_pixels = 0usize;
        let mut invalid_pixels = 0usize;

        for (idx, &z_f32) in self.depth_m.iter().enumerate() {
            if !z_f32.is_finite() {
                return Err(SensorFusionError::NonFiniteDepthPixel { index: idx });
            }
            if z_f32 < config.z_min_m || z_f32 > config.z_max_m {
                invalid_pixels += 1;
                continue;
            }

            let u = (idx % w) as f64;
            let v = (idx / w) as f64;
            let z = f64::from(z_f32);
            let x = ((u - cx) * z) / fx;
            let y = ((v - cy) * z) / fy;
            if !x.is_finite() || !y.is_finite() {
                return Err(SensorFusionError::NonFiniteDepthPixel { index: idx });
            }

            let key: VoxelKey = (
                quantize_voxel_axis(x, voxel_size).ok_or_else(|| {
                    SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::DepthCloud,
                        field: format!("voxel_key.x[{idx}]"),
                    }
                })?,
                quantize_voxel_axis(y, voxel_size).ok_or_else(|| {
                    SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::DepthCloud,
                        field: format!("voxel_key.y[{idx}]"),
                    }
                })?,
                quantize_voxel_axis(z, voxel_size).ok_or_else(|| {
                    SensorFusionError::OutOfPhysicalBounds {
                        modality: SensorModality::DepthCloud,
                        field: format!("voxel_key.z[{idx}]"),
                    }
                })?,
            );
            if voxels.len() >= MAX_DEPTH_CLOUD_POINTS && !voxels.contains_key(&key) {
                return Err(SensorFusionError::InvalidDimensions {
                    modality: SensorModality::DepthCloud,
                    reason: format!(
                        "nuvem voxelizada excede teto rígido MAX_DEPTH_CLOUD_POINTS ({MAX_DEPTH_CLOUD_POINTS})"
                    ),
                });
            }
            let acc = voxels.entry(key).or_default();
            acc.sx += x;
            acc.sy += y;
            acc.sz += z;
            acc.count += 1;
            valid_pixels += 1;
        }

        let invalid_ratio = (invalid_pixels as f64) / (total_pixels as f64);
        if invalid_ratio > config.max_invalid_ratio {
            return Err(SensorFusionError::ExcessiveInvalidDepthPixels {
                invalid_count: invalid_pixels,
                total_count: total_pixels,
            });
        }

        let mut points = Vec::with_capacity(voxels.len());
        for (_, acc) in voxels {
            let inv_n = 1.0 / (acc.count as f64);
            points.push(Point3D {
                x_m: (acc.sx * inv_n) as f32,
                y_m: (acc.sy * inv_n) as f32,
                z_m: (acc.sz * inv_n) as f32,
            });
        }

        Ok(PointCloud3D {
            frame_id: self.frame_id,
            captured_at_ns: self.captured_at_ns,
            voxel_size_m: config.voxel_size_m,
            total_pixels,
            valid_pixels,
            invalid_pixels,
            points,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_intrinsics() -> DepthIntrinsics {
        DepthIntrinsics {
            fx: 500.0,
            fy: 500.0,
            cx: 2.0,
            cy: 2.0,
        }
    }

    #[test]
    fn depth_pointcloud_rejects_nan_and_stale_frames_fail_closed() {
        let cfg = DepthFilterConfig {
            z_min_m: 0.25,
            z_max_m: 6.0,
            voxel_size_m: 0.10,
            max_age_ns: 50_000_000,
            max_skew_ns: 5_000_000,
            max_invalid_ratio: 0.50,
        };
        let now_ns = 1_000_000_000u64;

        // 1. Quadro com pixel NaN deve falhar fechado imediatamente.
        let nan_frame = DepthFrame {
            frame_id: 1,
            width: 2,
            height: 2,
            captured_at_ns: now_ns - 1_000_000,
            intrinsics: sample_intrinsics(),
            depth_m: vec![1.0, f32::NAN, 1.5, 2.0],
        };
        assert_eq!(
            nan_frame.to_point_cloud(now_ns, &cfg),
            Err(SensorFusionError::NonFiniteDepthPixel { index: 1 })
        );

        // 2. Quadro com +Inf também falha fechado.
        let inf_frame = DepthFrame {
            depth_m: vec![1.0, 1.2, f32::INFINITY, 2.0],
            ..nan_frame.clone()
        };
        assert_eq!(
            inf_frame.to_point_cloud(now_ns, &cfg),
            Err(SensorFusionError::NonFiniteDepthPixel { index: 2 })
        );

        // 3. Quadro obsoleto (> max_age_ns) falha fechado.
        let stale_frame = DepthFrame {
            frame_id: 2,
            width: 2,
            height: 2,
            captured_at_ns: now_ns - 80_000_000,
            intrinsics: sample_intrinsics(),
            depth_m: vec![1.0, 1.1, 1.2, 1.3],
        };
        assert_eq!(
            stale_frame.to_point_cloud(now_ns, &cfg),
            Err(SensorFusionError::StaleDepthFrame {
                age_ns: 80_000_000,
                max_age_ns: 50_000_000,
            })
        );

        // 4. Quadro com > 50% de pixels inválidos (3 de 4 fora de [z_min, z_max]) falha fechado.
        let noisy_frame = DepthFrame {
            frame_id: 3,
            width: 2,
            height: 2,
            captured_at_ns: now_ns - 1_000_000,
            intrinsics: sample_intrinsics(),
            depth_m: vec![0.0, 0.1, 12.0, 1.5],
        };
        assert_eq!(
            noisy_frame.to_point_cloud(now_ns, &cfg),
            Err(SensorFusionError::ExcessiveInvalidDepthPixels {
                invalid_count: 3,
                total_count: 4,
            })
        );

        // 5. Quadro válido com 25% fora de faixa é aceito e gera nuvem voxelizada determinística.
        let valid_frame = DepthFrame {
            frame_id: 4,
            width: 2,
            height: 2,
            captured_at_ns: now_ns - 2_000_000,
            intrinsics: sample_intrinsics(),
            depth_m: vec![0.0, 2.0, 2.0, 4.0],
        };
        let cloud_a = valid_frame
            .to_point_cloud(now_ns, &cfg)
            .expect("quadro válido deve produzir PointCloud3D");
        let cloud_b = valid_frame
            .to_point_cloud(now_ns, &cfg)
            .expect("voxelização deve ser determinística");
        assert_eq!(cloud_a, cloud_b);
        assert_eq!(cloud_a.total_pixels, 4);
        assert_eq!(cloud_a.valid_pixels, 3);
        assert_eq!(cloud_a.invalid_pixels, 1);
        assert!(!cloud_a.points.is_empty());
        assert!(cloud_a.points.len() <= cloud_a.valid_pixels);
        assert!(cloud_a
            .points
            .iter()
            .all(|p| p.z_m >= cfg.z_min_m && p.z_m <= cfg.z_max_m));

        // 6. Resumo lock-free DepthCloudSummary deve preservar round-trip em FixedWords.
        let summary = cloud_a.summary();
        assert_eq!(summary.frame_id, valid_frame.frame_id);
        assert_eq!(summary.point_count as usize, cloud_a.points.len());
        assert!(summary.nearest_point_m.is_finite() && summary.nearest_point_m > 0.0);
        let roundtrip = DepthCloudSummary::from_words(&summary.to_words());
        assert_eq!(roundtrip, summary);
    }

    #[test]
    fn depth_pointcloud_enforces_max_depth_cloud_points_cap_fail_closed() {
        let cfg = DepthFilterConfig {
            z_min_m: 0.20,
            z_max_m: 20.0,
            voxel_size_m: 0.001,
            max_age_ns: 100_000_000,
            max_skew_ns: 5_000_000,
            max_invalid_ratio: 0.50,
        };
        let now_ns = 1_000_000_000u64;
        // 257 * 256 = 65_792 pixels > MAX_DEPTH_CLOUD_POINTS (65_536) com profundidades distintas -> > 65_536 voxels.
        let width: u16 = 257;
        let height: u16 = 256;
        let total = usize::from(width) * usize::from(height);
        let mut depth_m = Vec::with_capacity(total);
        for i in 0..total {
            depth_m.push(1.0 + (i as f32) * 0.0002);
        }
        let oversized = DepthFrame {
            frame_id: 99,
            width,
            height,
            captured_at_ns: now_ns - 1_000_000,
            intrinsics: DepthIntrinsics {
                fx: 500.0,
                fy: 500.0,
                cx: 128.0,
                cy: 128.0,
            },
            depth_m,
        };
        let err = oversized
            .to_point_cloud(now_ns, &cfg)
            .expect_err("nuvem acima de MAX_DEPTH_CLOUD_POINTS deve falhar fechado");
        assert!(matches!(
            err,
            SensorFusionError::InvalidDimensions {
                modality: SensorModality::DepthCloud,
                ..
            }
        ));
    }
}
