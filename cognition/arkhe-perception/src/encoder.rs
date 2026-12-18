//! Typed `FeatureEncoder` trait and deterministic statistical feature encoder
//! baseline for `arkhe-perception`.
//!
//! Computes deterministic byte-distribution and structural features rather than
//! double-hashing raw input bytes. Strictly adheres to ADR-001 (no signing or
//! execution authority).
use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};
use std::fmt;

const PERCEPTION_INPUT_DOMAIN: &[u8] = b"AKG:PERCEPTION:INPUT:v1\0";
const PERCEPTION_FEATURES_DOMAIN: &[u8] = b"AKG:PERCEPTION:FEATURES:v1\0";

pub const DEFAULT_MAX_INPUT_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureVector {
    pub encoder_id: String,
    pub input_len: usize,
    /// Deterministic Shannon entropy scaled to 0..=10_000 bps (where 10_000 = 8.0 bits/byte).
    pub entropy_bps: u16,
    /// Fraction of printable ASCII bytes (0x20..=0x7E) in basis points.
    pub ascii_printable_bps: u16,
    /// Mean byte value scaled to 0..=10_000 bps.
    pub byte_mean_bps: u16,
    /// 16-bin histogram of high nibbles (`byte >> 4`).
    pub histogram_16: [u32; 16],
    /// Count of whitespace-delimited tokens.
    pub token_count: u32,
    pub input_digest: Digest32,
    /// BLAKE3 digest over the extracted feature representation.
    pub representation_digest: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingError {
    EmptyInput,
    InputTooLarge { max: usize, actual: usize },
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "feature encoder input must not be empty"),
            Self::InputTooLarge { max, actual } => {
                write!(f, "feature encoder input size {actual} exceeds max {max}")
            }
        }
    }
}

impl std::error::Error for EncodingError {}

/// Pure-Rust contract for deterministic sensory/payload feature encoders.
pub trait FeatureEncoder {
    fn encoder_id(&self) -> &'static str;
    fn encode(
        &self,
        input: &[u8],
        encoder_attestation: Option<Digest32>,
    ) -> Result<(FeatureVector, WorkerExecutionRecord), EncodingError>;
}

/// Minimal deterministic statistical feature encoder baseline.
#[derive(Debug, Clone, Copy)]
pub struct StatisticalFeatureEncoder {
    max_input_bytes: usize,
}

impl Default for StatisticalFeatureEncoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_INPUT_BYTES)
    }
}

impl StatisticalFeatureEncoder {
    pub const fn new(max_input_bytes: usize) -> Self {
        Self { max_input_bytes }
    }

    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }
}

impl FeatureEncoder for StatisticalFeatureEncoder {
    fn encoder_id(&self) -> &'static str {
        "arkhe-perception/statistical-feature-encoder/v1"
    }

    fn encode(
        &self,
        input: &[u8],
        encoder_attestation: Option<Digest32>,
    ) -> Result<(FeatureVector, WorkerExecutionRecord), EncodingError> {
        if input.is_empty() {
            return Err(EncodingError::EmptyInput);
        }
        if input.len() > self.max_input_bytes {
            return Err(EncodingError::InputTooLarge {
                max: self.max_input_bytes,
                actual: input.len(),
            });
        }

        let mut byte_counts = [0u32; 256];
        let mut histogram_16 = [0u32; 16];
        let mut printable_count: u64 = 0;
        let mut byte_sum: u64 = 0;
        let mut token_count: u32 = 0;
        let mut in_token = false;

        for &b in input {
            byte_counts[usize::from(b)] += 1;
            histogram_16[usize::from(b >> 4)] += 1;
            byte_sum += u64::from(b);
            if (0x20..=0x7E).contains(&b) {
                printable_count += 1;
            }
            let is_ws = b.is_ascii_whitespace();
            if !is_ws && !in_token {
                token_count = token_count.saturating_add(1);
                in_token = true;
            } else if is_ws {
                in_token = false;
            }
        }

        let n = input.len() as u64;
        let ascii_printable_bps = ((printable_count * 10_000) / n).min(10_000) as u16;
        let byte_mean_bps = ((byte_sum * 10_000) / (n * 255)).min(10_000) as u16;
        let entropy_bps = compute_entropy_bps(&byte_counts, input.len());

        let input_digest = Digest32::blake3(PERCEPTION_INPUT_DOMAIN, input);
        let representation_digest = hash_features(
            self.encoder_id(),
            input.len(),
            entropy_bps,
            ascii_printable_bps,
            byte_mean_bps,
            &histogram_16,
            token_count,
        );

        let features = FeatureVector {
            encoder_id: self.encoder_id().into(),
            input_len: input.len(),
            entropy_bps,
            ascii_printable_bps,
            byte_mean_bps,
            histogram_16,
            token_count,
            input_digest,
            representation_digest,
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
            uncertainty_note: Some(
                "baseline statistical feature encoder; semantic perception not demonstrated".into(),
            ),
            execution_id: format!("perception-feat:{}", representation_digest.to_hex()),
            formal_invariant_proof: None,
        };

        Ok((features, record))
    }
}

fn compute_entropy_bps(counts: &[u32; 256], len: usize) -> u16 {
    if len == 0 {
        return 0;
    }
    let n = len as f64;
    let mut entropy_bits = 0.0f64;
    for &c in counts {
        if c > 0 {
            let p = f64::from(c) / n;
            entropy_bits -= p * p.log2();
        }
    }
    // Max byte entropy is 8.0 bits; map [0.0, 8.0] -> [0, 10_000] bps deterministically.
    let scaled = ((entropy_bits / 8.0) * 10_000.0).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= 10_000.0 {
        10_000
    } else {
        scaled as u16
    }
}

fn hash_features(
    encoder_id: &str,
    input_len: usize,
    entropy_bps: u16,
    ascii_printable_bps: u16,
    byte_mean_bps: u16,
    histogram_16: &[u32; 16],
    token_count: u32,
) -> Digest32 {
    let mut buf = Vec::with_capacity(128);
    let id_bytes = encoder_id.as_bytes();
    buf.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(id_bytes);
    buf.extend_from_slice(&(input_len as u64).to_be_bytes());
    buf.extend_from_slice(&entropy_bps.to_be_bytes());
    buf.extend_from_slice(&ascii_printable_bps.to_be_bytes());
    buf.extend_from_slice(&byte_mean_bps.to_be_bytes());
    for count in histogram_16 {
        buf.extend_from_slice(&count.to_be_bytes());
    }
    buf.extend_from_slice(&token_count.to_be_bytes());
    Digest32::blake3(PERCEPTION_FEATURES_DOMAIN, &buf)
}
