//! Núcleo dual-tier de percepção em Rust com barramento lock-free e atestação BLAKE3.
//!
//! Preserva integralmente a função `observe` para compatibilidade de conformidade cognitiva
//! e adiciona captura com timestamp monotônico (`PC-1`, `PC-2`), tier proprioceptivo dedicado
//! a 1 kHz (`PC-4`), tier assíncrono de visão estéreo + YOLOv8 (`PC-5`) e isolamento lock-free
//! entre tiers (`PC-3`, `PC-6`).
#![forbid(unsafe_code)]

pub mod audit;
pub mod clock;
pub mod engine;
pub mod lockfree;
pub mod proprioceptive;
pub mod vision;

use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
pub use clock::{
    CaptureTiming, MonotonicClock, SkewRejectionEvent, TemporalAlignmentValidator,
    DEFAULT_MAX_SKEW_NS, MAX_CAPTURE_TO_TIMESTAMP_NS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use engine::DualTierPerceptionEngine;
pub use engine::{DualTierConfig, EngineRunMetrics, FusedPerceptionSnapshot, MCU_RING_CAPACITY};
pub use lockfree::{AtomicSnapshotBus, FixedWords, McuStateRing};
pub use proprioceptive::{
    fuse_proprioceptive_and_vision, EkfState, FusedProprioceptiveState, ImuCaptureAdapter,
    ImuSample, ProprioceptiveEkf, FLAG_SKEW_REJECTED, FLAG_VISION_AVAILABLE, FLAG_VISION_STALE,
    FUSED_STATE_WORDS,
};
pub use vision::{
    camera_fault_worker_record, CameraCaptureError, CameraFaultMode, Obstacle,
    StereoCameraCaptureAdapter, StereoFrame, VisionPipeline, VisionSnapshot,
    DEFAULT_VISION_STALE_THRESHOLD_NS, MAX_OBSTACLES, VISION_SNAPSHOT_WORDS,
};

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
}

/// Calcula digests BLAKE3 de entrada e representação e emite `WorkerExecutionRecord`.
///
/// Mantida intacta para compatibilidade com a suíte de conformidade existente.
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

fn observe_with_optional_timing(
    input: &[u8],
    timing: Option<CaptureTiming>,
    encoder_attestation: Option<Digest32>,
) -> (Observation, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:PERCEPTION:INPUT:v0\0", input);
    let representation_digest = Digest32::blake3(b"AKG:PERCEPTION:REP:v0\0", input);
    let obs = Observation {
        input_digest,
        representation_digest,
        encoder_attestation,
        capture_timestamp_ns: timing.map(|t| t.captured_at_ns),
        capture_to_timestamp_ns: timing.map(|t| t.capture_to_timestamp_ns),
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
