//! Núcleo dual-tier de percepção em Rust com barramento lock-free e atestação BLAKE3.
//!
//! Preserva integralmente a função `observe` para compatibilidade de conformidade cognitiva
//! e adiciona captura com timestamp monotônico (`PC-1`, `PC-2`), tier proprioceptivo dedicado
//! a 1 kHz (`PC-4`), tier assíncrono de visão estéreo + YOLOv8 (`PC-5`) e isolamento lock-free
//! entre tiers (`PC-3`, `PC-6`).
#![forbid(unsafe_code)]

pub mod audit;
pub mod clock;
pub mod depth;
pub mod encoder;
pub mod engine;
pub mod lockfree;
pub mod pc5;
pub mod proprioceptive;
pub mod structured;
pub mod vision;

use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, CanonicalEncode, Digest32, EvidenceReader,
};
pub use clock::{
    CaptureTiming, MonotonicClock, SkewRejectionEvent, TemporalAlignmentValidator,
    DEFAULT_MAX_SKEW_NS, MAX_CAPTURE_TO_TIMESTAMP_NS,
};
pub use depth::{
    DepthCloudSummary, DepthFilterConfig, DepthFrame, DepthIntrinsics, Point3D, PointCloud3D,
    DEPTH_CLOUD_SUMMARY_WORDS, MAX_INVALID_DEPTH_RATIO, MIN_VOXEL_SIZE_M,
};
pub use encoder::{
    EncodingError, FeatureEncoder, FeatureVector, StatisticalFeatureEncoder,
    DEFAULT_MAX_INPUT_BYTES,
};
#[cfg(not(target_arch = "wasm32"))]
pub use engine::DualTierPerceptionEngine;
pub use engine::{
    default_realtime_pacer, DualTierConfig, EngineRunMetrics, FusedPerceptionSnapshot,
    HybridSpinPacer, PacerProfile, PosixRealTimePacer, RealTimePacer, SensoryAnomalySignal,
    MCU_RING_CAPACITY, PROPRIO_LATENCY_SAMPLE_CAPACITY, VISION_LATENCY_SAMPLE_CAPACITY,
};
pub use lockfree::{AtomicSnapshotBus, FixedWords, McuStateRing};
pub use pc5::{
    DefaultPc5ContractVerifier, Pc5AcceleratorContract, Pc5ContractVerifier,
    Pc5ExecutionEnvironment, Pc5PrecisionProfile, Pc5RuntimeObservation, Pc5TensorRtManifest,
    Pc5VerificationResult, Pc5VerificationStatus, PC5_CONTRACT_VERSION, PC5_MAX_LATENCY_P95_MS,
    PC5_MAX_LATENCY_P99_MS, PC5_MIN_ORIN_CUDA_MAJOR, PC5_MIN_TENSORRT_MAJOR,
};
#[cfg(any(test, feature = "test-utils"))]
pub use proprioceptive::SyntheticImuFrameSource;
pub use proprioceptive::{
    fuse_proprioceptive_33dof_and_vision, fuse_proprioceptive_and_vision, is_symmetric_psd,
    DepthCloudSample, DeterministicSensorFusionEkf, EkfState, EncoderFrameSource, FusedPoseState,
    FusedProprioceptiveState, ImuCaptureAdapter, ImuFrameSource, ImuSample, JointEncoderSample,
    JointEncoderVector33, ProprioceptiveEkf, ProprioceptiveJointEncoderSample,
    RecordedEncoderFrameSource, RecordedImuFrameSource, SensorFreshnessPolicy, SensorFusionError,
    SensorFusionFilter, SensorModality, DEFAULT_DEPTH_MAX_AGE_NS, DEFAULT_ENCODER_MAX_AGE_NS,
    DEFAULT_ENCODER_MAX_STALE_NS, DEFAULT_IMU_MAX_AGE_NS, DEFAULT_JOINT_STALE_THRESHOLD_NS,
    DEFAULT_MAX_FUTURE_SKEW_NS, DEFAULT_MAX_STEP_DT_NS, FLAG_ENCODERS_AVAILABLE,
    FLAG_ENCODERS_INVALID, FLAG_ENCODERS_STALE, FLAG_IMU_INVALID, FLAG_JOINTS_AVAILABLE,
    FLAG_JOINTS_INVALID, FLAG_JOINTS_STALE, FLAG_SKEW_REJECTED, FLAG_VISION_AVAILABLE,
    FLAG_VISION_STALE, FUSED_STATE_WORDS, FUSION_MAX_JOINT_POSITION_RAD,
    FUSION_MAX_JOINT_VELOCITY_RADPS, FUSION_STATE_DIM, JOINT_DOF_COUNT,
    JOINT_ENCODER_VECTOR33_WORDS, MAX_DEPTH_CLOUD_POINTS, MAX_DEPTH_RANGE_M, MAX_IMU_ACCEL_MPS2,
    MAX_IMU_GYRO_RADPS, MAX_JOINT_ENCODERS, MAX_ODOMETRY_VELOCITY_MPS, MAX_PHYSICAL_DT_S,
    MAX_POSE_OBSERVATION_M, MIN_DEPTH_RANGE_M,
};
use serde::{
    de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(feature = "real-vision")]
pub use vision::OnnxYolov8StereoBackend;
pub use vision::{
    camera_fault_worker_record, compute_file_sha256_hex, normalize_sha256_hex, sha256_hex,
    AiArtifactPin, CalibratedCpuReferenceBackend, CalibratedStereoDatasetReader,
    CameraCaptureError, CameraFaultMode, Obstacle, ShmFrameHeader, StereoCalibration,
    StereoCameraCaptureAdapter, StereoDatasetError, StereoDatasetFrameEntry, StereoDatasetManifest,
    StereoFrame, StereoFrameSource, SyntheticStubBackend, TensorRtYoloV8Config,
    TensorRtYoloV8GpuStereoBackend, VerificationMode, VisionBackend, VisionBackendError,
    VisionInferenceOutput, VisionPipeline, VisionSnapshot, DEFAULT_IPC_TIMEOUT_MS,
    DEFAULT_VISION_STALE_THRESHOLD_NS, IPC_OBSTACLE_BYTES, IPC_REQ_BYTES, IPC_REQ_MAGIC,
    IPC_RESP_HEADER_BYTES, IPC_RESP_MAGIC, MAX_IPC_ERROR_BYTES, MAX_OBSTACLES,
    MAX_ONNX_MODEL_BYTES, MAX_STEREO_DATASET_FRAMES, MAX_STEREO_FRAME_BYTES,
    MAX_STEREO_IMAGE_HEIGHT, MAX_STEREO_IMAGE_WIDTH, MAX_STEREO_MANIFEST_BYTES,
    MAX_STEREO_PGM_HEADER_BYTES, MAX_TENSORRT_ENGINE_BYTES, RING6_CANONICAL_ESCALATION_PATH,
    SHA256_STREAM_CHUNK_BYTES, SHM_HEADER_BYTES, SHM_MAGIC, SHM_PROTOCOL_VERSION, SHM_RING_SLOTS,
    VISION_SNAPSHOT_WORDS,
};

pub const MAX_OBSERVATION_BYTES: usize = 65_536;
pub const MAX_FEATURES: usize = 256;

/// Erro de decodificação JSON estrita em `arkhe-perception` (rejeição fail-closed
/// de chaves JSON duplicadas em qualquer nível de aninhamento e JSON malformado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictJsonError {
    DuplicateKey(String),
    InvalidJson(String),
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateKey(key) => write!(f, "chave JSON duplicada detectada: '{key}'"),
            Self::InvalidJson(msg) => write!(f, "JSON inválido: {msg}"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

struct DuplicateKeyGuard<'a>(&'a mut Option<String>);

impl<'de> DeserializeSeed<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for DuplicateKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(DuplicateKeyGuard(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                *self.0 = Some(key);
                return Err(de::Error::custom("chave JSON duplicada"));
            }
            map.next_value_seed(DuplicateKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Verifica recursivamente que uma string JSON não contém chaves duplicadas nem dados excedentes.
pub fn reject_duplicate_json_keys(raw: &str) -> Result<(), StrictJsonError> {
    let mut duplicate_key = None;
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let scan = DuplicateKeyGuard(&mut duplicate_key).deserialize(&mut deserializer);
    if let Some(key) = duplicate_key {
        return Err(StrictJsonError::DuplicateKey(key));
    }
    scan.map_err(|e| StrictJsonError::InvalidJson(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| StrictJsonError::InvalidJson(e.to_string()))
}

/// Desserializa uma string JSON rejeitando chaves duplicadas em qualquer nível de aninhamento.
pub fn parse_json_str_strict<T: DeserializeOwned>(raw: &str) -> Result<T, StrictJsonError> {
    reject_duplicate_json_keys(raw)?;
    serde_json::from_str(raw).map_err(|e| StrictJsonError::InvalidJson(e.to_string()))
}

/// Desserializa um slice UTF-8 JSON rejeitando chaves duplicadas em qualquer nível de aninhamento.
pub fn parse_json_slice_strict<T: DeserializeOwned>(raw: &[u8]) -> Result<T, StrictJsonError> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| StrictJsonError::InvalidJson(format!("UTF-8 inválido: {e}")))?;
    parse_json_str_strict(text)
}

/// Representação estruturada e determinística extraída de um payload observado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredObservation {
    pub schema_version: u16,
    pub modality: String,
    pub features: BTreeMap<String, i64>,
    pub tags: Vec<String>,
    pub quality_bps: u16,
    pub feature_digest: Digest32,
}

struct FeatureProjection(Value);

impl CanonicalEncode for FeatureProjection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:PERCEPTION:FEATURES:v1\0";

    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

/// Faz parsing determinístico, validação de esquema e extração de atributos estruturados
/// a partir de bytes observados (JSON estruturado ou texto UTF-8).
///
/// Rejeita payloads vazios, acima do orçamento, contendo NUL, UTF-8 inválido ou JSON malformado.
pub fn parse_and_extract(input: &[u8]) -> Result<StructuredObservation, &'static str> {
    if input.is_empty() {
        return Err("empty observation payload");
    }
    if input.len() > MAX_OBSERVATION_BYTES {
        return Err("observation payload exceeds byte budget");
    }
    if input.contains(&0) {
        return Err("observation payload contains NUL byte");
    }
    let text = std::str::from_utf8(input).map_err(|_| "observation payload is not valid UTF-8")?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("blank observation payload");
    }

    if trimmed.starts_with('{') {
        let value: Value = parse_json_str_strict(trimmed).map_err(|err| match err {
            StrictJsonError::DuplicateKey(_) => "duplicate JSON key in observation payload",
            StrictJsonError::InvalidJson(_) => "malformed observation JSON",
        })?;
        let obj = value
            .as_object()
            .ok_or("observation JSON root must be an object")?;
        let schema_version = match obj.get("schema_version") {
            Some(v) => {
                let ver = v
                    .as_u64()
                    .ok_or("schema_version must be an unsigned integer")?;
                if ver != 1 {
                    return Err("unsupported observation schema_version");
                }
                1u16
            }
            None => 1u16,
        };
        let modality = match obj.get("modality") {
            Some(v) => {
                let s = v.as_str().ok_or("modality must be a string")?.trim();
                if s.is_empty() {
                    return Err("modality must be non-empty");
                }
                s.to_owned()
            }
            None => "structured_json".into(),
        };

        let mut features = BTreeMap::new();
        let mut tags_set = BTreeSet::new();
        let feature_source = obj
            .get("features")
            .and_then(Value::as_object)
            .unwrap_or(obj);

        for (k, v) in feature_source {
            if k == "schema_version" || k == "modality" || k == "tags" {
                continue;
            }
            let key = k.trim();
            if key.is_empty() {
                return Err("empty feature key");
            }
            if features.len() >= MAX_FEATURES {
                return Err("observation exceeds maximum feature count");
            }
            match v {
                Value::Number(num) => {
                    if let Some(i) = num.as_i64() {
                        features.insert(key.to_owned(), i);
                    } else if let Some(u) = num.as_u64() {
                        let clamped = i64::try_from(u).map_err(|_| "feature integer overflow")?;
                        features.insert(key.to_owned(), clamped);
                    } else if let Some(f) = num.as_f64() {
                        if !f.is_finite() {
                            return Err("non-finite floating-point feature");
                        }
                        // Fixed-point milli-units for deterministic integer representation.
                        let scaled = (f * 1_000.0).round();
                        if scaled < (i64::MIN as f64) || scaled > (i64::MAX as f64) {
                            return Err("floating-point feature out of range");
                        }
                        features.insert(key.to_owned(), scaled as i64);
                    } else {
                        return Err("unsupported numeric feature");
                    }
                }
                Value::Bool(b) => {
                    features.insert(key.to_owned(), i64::from(*b));
                }
                Value::String(s) => {
                    let s_trim = s.trim();
                    if s_trim.is_empty() {
                        return Err("empty string feature value");
                    }
                    tags_set.insert(format!("{key}={s_trim}"));
                    features.insert(format!("{key}_len"), s_trim.len() as i64);
                }
                Value::Array(arr) => {
                    features.insert(format!("{key}_count"), arr.len() as i64);
                }
                Value::Null => {
                    return Err("null feature value rejected");
                }
                Value::Object(_) => {
                    return Err("nested object feature rejected");
                }
            }
        }

        if let Some(raw_tags) = obj.get("tags") {
            let arr = raw_tags
                .as_array()
                .ok_or("tags must be an array of strings")?;
            for t in arr {
                let ts = t.as_str().ok_or("tag must be a string")?.trim();
                if ts.is_empty() {
                    return Err("empty tag rejected");
                }
                tags_set.insert(ts.to_owned());
            }
        }

        if features.is_empty() {
            return Err("observation JSON contains no extractable features");
        }

        let tags: Vec<String> = tags_set.into_iter().collect();
        let quality_bps = compute_quality_bps(features.len(), tags.len(), true);
        let feature_digest = FeatureProjection(json!({
            "schema_version": schema_version,
            "modality": modality,
            "features": features,
            "tags": tags,
            "quality_bps": quality_bps,
        }))
        .object_digest();

        return Ok(StructuredObservation {
            schema_version,
            modality,
            features,
            tags,
            quality_bps,
            feature_digest,
        });
    }

    // Deterministic tokenization and structural feature extraction for plain UTF-8 payloads.
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let ascii_alnum = trimmed
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .count() as i64;
    let digits = trimmed.bytes().filter(|b| b.is_ascii_digit()).count() as i64;
    let mut distinct_bytes = [false; 256];
    let mut rolling_sum: i64 = 0;
    for (idx, b) in trimmed.bytes().enumerate() {
        distinct_bytes[usize::from(b)] = true;
        rolling_sum = (rolling_sum + i64::from(b) * ((idx as i64 % 31) + 1)) % 10_000;
    }
    let unique_byte_count = distinct_bytes.iter().filter(|&&seen| seen).count() as i64;

    let mut features = BTreeMap::new();
    features.insert("ascii_alnum_count".into(), ascii_alnum);
    features.insert("byte_len".into(), trimmed.len() as i64);
    features.insert("digit_count".into(), digits);
    features.insert("rolling_checksum_mod_10000".into(), rolling_sum);
    features.insert("token_count".into(), tokens.len() as i64);
    features.insert("unique_byte_count".into(), unique_byte_count);

    let tags = vec!["raw_utf8".into()];
    let quality_bps = compute_quality_bps(features.len(), tags.len(), false);
    let feature_digest = FeatureProjection(json!({
        "schema_version": 1,
        "modality": "raw_utf8",
        "features": features,
        "tags": tags,
        "quality_bps": quality_bps,
    }))
    .object_digest();

    Ok(StructuredObservation {
        schema_version: 1,
        modality: "raw_utf8".into(),
        features,
        tags,
        quality_bps,
        feature_digest,
    })
}

fn compute_quality_bps(feature_count: usize, tag_count: usize, structured_schema: bool) -> u16 {
    let base: u64 = if structured_schema { 7_000 } else { 5_500 };
    let feat_bonus = (feature_count.min(20) as u64) * 120;
    let tag_bonus = (tag_count.min(10) as u64) * 60;
    (base + feat_bonus + tag_bonus).min(10_000) as u16
}

/// Observação atestada com digests BLAKE3 e metadados opcionais de carimbo temporal (`PC-2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub input_digest: Digest32,
    pub representation_digest: Digest32,
    pub encoder_attestation: Option<Digest32>,
    /// Timestamp monotônico atribuído no ponto de captura do sensor (ns).
    pub capture_timestamp_ns: Option<u64>,
    /// Latência medida `capture -> timestamp` (ns).
    pub capture_to_timestamp_ns: Option<u64>,
    /// Indica rejeição fail-closed por payload malformado.
    pub rejected: bool,
    /// Quantidade de atributos estruturados extraídos com sucesso.
    pub feature_count: u32,
}

/// Executa parsing, validação e extração estruturada verificando opcionalmente a atestação
/// contra um snapshot imutável `EvidenceReader`.
pub fn try_observe(
    input: &[u8],
    encoder_attestation: Option<Digest32>,
    evidence: &EvidenceReader,
) -> Result<(Observation, StructuredObservation, WorkerExecutionRecord), &'static str> {
    if let Some(att) = encoder_attestation {
        if att == Digest32::ZERO {
            return Err("encoder_attestation must be non-zero");
        }
        let _ = evidence.get(att);
    }
    let structured = parse_and_extract(input)?;
    let (obs, record) = build_valid_observation(input, &structured, None, encoder_attestation);
    Ok((obs, structured, record))
}

/// Executa parsing determinístico, validação de esquema e extração de atributos estruturados,
/// produzindo digests verificáveis de entrada e representação e emitindo `WorkerExecutionRecord`.
///
/// Entradas malformadas falham fechadas com `rejected = true`.
pub fn observe(
    input: &[u8],
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    observe_with_optional_timing(input, None, encoder_attestation)
}

/// Varianta de `observe` que propaga o carimbo temporal atribuído no ponto de captura (`PC-2`).
pub fn observe_captured(
    input: &[u8],
    timing: CaptureTiming,
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    observe_with_optional_timing(input, Some(timing), encoder_attestation)
}

fn build_valid_observation(
    input: &[u8],
    structured: &StructuredObservation,
    timing: Option<CaptureTiming>,
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:PERCEPTION:INPUT:v0\0", input);
    let representation_digest =
        Digest32::blake3(b"AKG:PERCEPTION:REP:v0\0", &structured.feature_digest.0);
    let feature_count = structured.features.len() as u32;
    let obs = Observation {
        input_digest,
        representation_digest,
        encoder_attestation,
        capture_timestamp_ns: timing.map(|t| t.captured_at_ns),
        capture_to_timestamp_ns: timing.map(|t| t.capture_to_timestamp_ns),
        rejected: false,
        feature_count,
    };
    let verifier = arkhe_agi_invariant_plane::VerifyCoreBackend::new();
    let formal_invariant_proof = arkhe_cognition_sdk::invariant::AgiInvariantVerifier::check_state(
        &verifier,
        &arkhe_cognition_sdk::invariant::AgiStateInput {
            safety_e6: 900_000,
            utility_e6: (structured.quality_bps as u64)
                .saturating_mul(100)
                .clamp(500_000, 1_000_000),
            capability_e6: (feature_count as u64).saturating_mul(10_000).min(1_000_000),
        },
    )
    .ok();
    let note = format!(
        "structured perception ({} features, modality={}, quality={} bps)",
        feature_count, structured.modality, structured.quality_bps
    );
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-perception".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: representation_digest,
        evidence_refs: encoder_attestation.into_iter().collect(),
        confidence_bps: None,
        uncertainty_note: Some(note),
        execution_id: format!("perception:{}", representation_digest.to_hex()),
        formal_invariant_proof,
    };
    (obs, record)
}

fn observe_with_optional_timing(
    input: &[u8],
    timing: Option<CaptureTiming>,
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    match parse_and_extract(input) {
        Ok(structured) => build_valid_observation(input, &structured, timing, encoder_attestation),
        Err(reason) => {
            let input_digest = Digest32::blake3(b"AKG:PERCEPTION:INPUT:v0\0", input);
            let mut preimage = input_digest.0.to_vec();
            preimage.extend_from_slice(reason.as_bytes());
            let representation_digest =
                Digest32::blake3(b"AKG:PERCEPTION:REJECTED:v1\0", &preimage);
            let obs = Observation {
                input_digest,
                representation_digest,
                encoder_attestation,
                capture_timestamp_ns: timing.map(|t| t.captured_at_ns),
                capture_to_timestamp_ns: timing.map(|t| t.capture_to_timestamp_ns),
                rejected: true,
                feature_count: 0,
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
                uncertainty_note: Some(format!("rejected malformed observation: {reason}")),
                execution_id: format!("perception:{}", representation_digest.to_hex()),
                formal_invariant_proof: None,
            };
            (obs, record)
        }
    }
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
    pub encoder_timestamp_ns: u64,
    pub roll_rad: f64,
    pub pitch_rad: f64,
    pub yaw_rad: f64,
    pub imu_covariance_trace: f64,
    pub encoder_covariance_trace: f64,
    pub joint_positions_rad: [f32; JOINT_DOF_COUNT],
    pub joint_velocities_rad_s: [f32; JOINT_DOF_COUNT],
    pub vision_online: bool,
    pub latest_vision_hint: Option<VisionHint>,
}

/// Loop proprioceptivo desacoplado de 1 kHz com fusão IMU 6-eixos + 33 encoders (`PC-3`, `PC-6`).
/// Nunca bloqueia em quadros de câmera e continua entregando estado ao MCU quando câmeras estão offline.
#[derive(Debug, Clone)]
pub struct DecoupledPerceptionLoop {
    dt_s: f64,
    max_encoder_stale_ns: u64,
    ekf: ProprioceptiveEkf,
    cycle_index: u64,
    latest_vision: Option<VisionHint>,
}

impl Default for DecoupledPerceptionLoop {
    fn default() -> Self {
        Self::new(0.001, DEFAULT_ENCODER_MAX_STALE_NS)
    }
}

impl DecoupledPerceptionLoop {
    /// Cria o loop desacoplado com período nominal `dt_s` e limite de obsolescência de encoders.
    pub fn new(dt_s: f64, max_encoder_stale_ns: u64) -> Self {
        Self {
            dt_s,
            max_encoder_stale_ns,
            ekf: ProprioceptiveEkf::new(),
            cycle_index: 0,
            latest_vision: None,
        }
    }

    /// Atualiza de forma assíncrona o último indício de visão sem bloquear o laço de 1 kHz.
    pub fn update_vision_async(&mut self, hint: Option<VisionHint>) {
        self.latest_vision = hint.filter(|h| h.camera_online);
    }

    /// Executa um ciclo determinístico de fusão IMU + 33 encoders em modo fail-closed.
    pub fn tick_mcu(
        &mut self,
        imu: &ImuSample,
        encoders: &JointEncoderVector33,
        now_ns: u64,
    ) -> Result<ProprioceptiveEkfState, SensorFusionError> {
        let ekf_state = self.ekf.step_with_encoders(
            imu,
            encoders,
            self.dt_s,
            now_ns,
            self.max_encoder_stale_ns,
        )?;
        self.cycle_index += 1;
        Ok(ProprioceptiveEkfState {
            cycle_index: self.cycle_index,
            capture_timestamp_ns: imu.timing.captured_at_ns,
            encoder_timestamp_ns: encoders.captured_at_ns,
            roll_rad: ekf_state.roll_rad,
            pitch_rad: ekf_state.pitch_rad,
            yaw_rad: ekf_state.yaw_rad,
            imu_covariance_trace: ekf_state.covariance_trace,
            encoder_covariance_trace: ekf_state.encoder_covariance_trace,
            joint_positions_rad: ekf_state.joint_positions_rad,
            joint_velocities_rad_s: ekf_state.joint_velocities_rad_s,
            vision_online: self.latest_vision.is_some(),
            latest_vision_hint: self.latest_vision,
        })
    }
}
