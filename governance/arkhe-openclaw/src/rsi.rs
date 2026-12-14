use arkhe_core::{hash_blake3, hash_domain, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Fixed-point scaling factor (10^6, micro-units) for deterministic integer-only metrics.
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

/// Versioned canonical RSI step-delta schema identifier.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Canonical NIP-01 Nostr event kind for RSI telemetry bindings.
pub const NOSTR_KIND_RSI_EVIDENCE: u64 = 39000;

const WINDING_STEP_DOMAIN: &str = "ARKHE:ANN:WINDING_STEP:v1";
const NOSTR_STATE_DIGEST_DOMAIN: &str = "ARKHE:ANN:NOSTR_STATE_DIGEST:v1";
const RSI_ENVELOPE_DOMAIN: &str = "ARKHE:OPENCLAW:RSI_EVIDENCE_ENVELOPE:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum RsiEvidenceError {
    #[error("envelope de evidências RSI ausente")]
    MissingEvidenceEnvelope,
    #[error("as raízes de confiança RSI não podem estar vazias")]
    EmptyTrustRoots,
    #[error("chave pública não confiável no envelope RSI")]
    UntrustedKey,
    #[error("assinatura Ed25519 inválida no envelope RSI")]
    InvalidSignature,
    #[error("divergência de envelope_digest no envelope RSI")]
    EnvelopeDigestMismatch,
    #[error("versão de esquema não suportada: esperado {expected}, obtido {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },
    #[error("quasi_periodic_modulus inválido: deve ser > 0")]
    InvalidModulus,
    #[error("o pacote de evidências não contém registros de passo")]
    EmptySteps,
    #[error("erro de serialização canônica: {0}")]
    Serialization(String),
    #[error("resumo hexadecimal inválido para {field}: {reason}")]
    InvalidDigest { field: &'static str, reason: String },
    #[error("violação de convergência no passo {step}: {reason}")]
    ConvergenceViolation { step: u64, reason: String },
    #[error("o passo {step} tem step_index inválido: esperado {expected}, obtido {actual}")]
    StepIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de metric_delta_hash no passo {step}")]
    MetricDeltaHashMismatch { step: u64 },
    #[error("divergência de delta_digest no passo {step}")]
    DeltaDigestMismatch { step: u64 },
    #[error("divergência de previous_accumulator_hash no passo {step}")]
    PreviousAccumulatorHashMismatch { step: u64 },
    #[error("divergência de winding_index no passo {step}: esperado {expected}, obtido {actual}")]
    WindingIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de accumulator_hash no passo {step}")]
    AccumulatorHashMismatch { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("telemetria nostr inválida ou não vinculada: {0}")]
    UnsignedOrUnboundTelemetry(String),
}

/// Deterministic fixed-point convergence bounds for per-step neural weight updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceBounds {
    pub max_entropy_fp: u64,
    pub max_loss_delta_fp: i64,
    pub max_weight_norm_fp: u64,
    pub min_entropy_fp: u64,
}

impl Default for ConvergenceBounds {
    fn default() -> Self {
        Self {
            max_entropy_fp: 10 * FIXED_POINT_SCALE,
            max_loss_delta_fp: (FIXED_POINT_SCALE / 10) as i64,
            max_weight_norm_fp: 100 * FIXED_POINT_SCALE,
            min_entropy_fp: 0,
        }
    }
}

/// Fixed-point per-step convergence metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepMetrics {
    pub weight_norm_fp: u64,
    pub loss_delta_fp: i64,
    pub entropy_fp: u64,
}

impl StepMetrics {
    pub const fn new(weight_norm_fp: u64, loss_delta_fp: i64, entropy_fp: u64) -> Self {
        Self {
            weight_norm_fp,
            loss_delta_fp,
            entropy_fp,
        }
    }
}

/// Deterministic winding accumulator for verifiable RSI training trajectories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindingAccumulatorState {
    pub modulus: u64,
    pub max_history: usize,
    pub winding_index: u64,
    pub accumulator_hash: Digest32,
    pub bounds: ConvergenceBounds,
}

impl WindingAccumulatorState {
    pub fn try_new(
        modulus: u64,
        max_history: usize,
        bounds: ConvergenceBounds,
    ) -> Result<Self, RsiEvidenceError> {
        if modulus == 0 {
            return Err(RsiEvidenceError::InvalidModulus);
        }
        let mut seed_input = Vec::with_capacity(8);
        seed_input.extend_from_slice(&modulus.to_be_bytes());
        let genesis = hash_domain(WINDING_STEP_DOMAIN, &seed_input);
        Ok(Self {
            modulus,
            max_history,
            winding_index: 0,
            accumulator_hash: genesis,
            bounds,
        })
    }

    pub fn wind_step(
        &mut self,
        delta: &[u8],
        metrics: &StepMetrics,
    ) -> Result<Digest32, RsiEvidenceError> {
        let next_index = self.winding_index.saturating_add(1);
        if metrics.weight_norm_fp > self.bounds.max_weight_norm_fp {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step: next_index,
                reason: "weight_norm_fp exceeds max_weight_norm_fp".into(),
            });
        }
        if metrics.loss_delta_fp > self.bounds.max_loss_delta_fp {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step: next_index,
                reason: "loss_delta_fp exceeds max_loss_delta_fp".into(),
            });
        }
        if metrics.entropy_fp < self.bounds.min_entropy_fp
            || metrics.entropy_fp > self.bounds.max_entropy_fp
        {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step: next_index,
                reason: "entropy_fp outside configured bounds".into(),
            });
        }

        let delta_digest = hash_blake3(delta);
        let mut step_input = Vec::with_capacity(32 + 32 + 8 + 8);
        step_input.extend_from_slice(self.accumulator_hash.as_bytes());
        step_input.extend_from_slice(delta_digest.as_bytes());
        step_input.extend_from_slice(&next_index.to_be_bytes());
        step_input.extend_from_slice(&(next_index % self.modulus).to_be_bytes());

        self.winding_index = next_index;
        self.accumulator_hash = hash_domain(WINDING_STEP_DOMAIN, &step_input);
        Ok(self.accumulator_hash)
    }
}

/// Canonical v2 step-delta payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiStepDeltaPayload {
    pub effective_rank_e6: i64,
    pub entropy_e6: i64,
    pub grad_norm_e6: i64,
    pub loss_e6: i64,
    pub metric_delta_hash: String,
    pub mode: String,
    pub optimizer: String,
    pub param_delta_hash: String,
    pub purity_e6: i64,
    pub schema_version: String,
    pub script_version: String,
    pub step_index: u64,
    pub visibility_e6: i64,
}

impl RsiStepDeltaPayload {
    pub fn compute_metric_delta_hash(&self) -> Result<Digest32, RsiEvidenceError> {
        let mut clone = self.clone();
        clone.metric_delta_hash = String::new();
        let bytes = serde_json::to_vec(&clone)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_blake3(&bytes))
    }

    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, RsiEvidenceError> {
        serde_json::to_vec(self).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiStepDeltaRecord {
    pub accumulator_hash: String,
    pub delta_digest: String,
    pub payload: RsiStepDeltaPayload,
    pub previous_accumulator_hash: String,
    pub winding_index: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiNostrContent {
    pub accumulator_hash: Option<String>,
    pub delta_bundle_digest: Option<String>,
    pub dim: u64,
    pub effective_rank: f64,
    pub lambda_ratio: Option<f64>,
    pub mode: String,
    pub purity: f64,
    pub s_measure: f64,
    pub schema_version: Option<String>,
    pub state_digest: Option<String>,
    pub timestamp: String,
    pub version: String,
    pub visibility: f64,
}

pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    let mut clone = content.clone();
    clone.state_digest = None;
    let bytes =
        serde_json::to_vec(&clone).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_domain(NOSTR_STATE_DIGEST_DOMAIN, &bytes))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiNostrEvent {
    pub content: RsiNostrContent,
    pub kind: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiEvidenceBundle {
    pub dim: u64,
    pub final_accumulator_hash: String,
    pub mode: String,
    pub n_samples: u64,
    pub nostr_event: RsiNostrEvent,
    pub optimizer: String,
    pub quasi_periodic_modulus: u64,
    pub schema_version: String,
    pub script_version: String,
    pub seed: u64,
    pub steps: Vec<RsiStepDeltaRecord>,
}

/// Pinned trust roots for RSI evidence envelope verification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiTrustRoots {
    pub ed25519_keys: Vec<[u8; 32]>,
}

impl RsiTrustRoots {
    pub fn ed25519_only(keys: Vec<[u8; 32]>) -> Self {
        Self { ed25519_keys: keys }
    }
}

/// Ed25519-signed envelope binding an [`RsiEvidenceBundle`] to its canonical domain-separated digest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedRsiEvidenceEnvelope {
    pub bundle: RsiEvidenceBundle,
    pub envelope_digest: String,
    pub signer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedRsiEvidenceEnvelope {
    pub fn compute_bundle_digest(bundle: &RsiEvidenceBundle) -> Result<Digest32, RsiEvidenceError> {
        let json_bytes = serde_json::to_vec(bundle)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_domain(RSI_ENVELOPE_DOMAIN, &json_bytes))
    }

    pub fn sign_ed25519(
        bundle: RsiEvidenceBundle,
        signing_key: &SigningKey,
    ) -> Result<Self, RsiEvidenceError> {
        let digest = Self::compute_bundle_digest(&bundle)?;
        let sig = signing_key.sign(digest.as_bytes());
        Ok(Self {
            bundle,
            envelope_digest: digest.to_hex(),
            signer_pubkey: signing_key.verifying_key().to_bytes(),
            signature: sig.to_bytes().to_vec(),
        })
    }
}

/// Verifies a [`SignedRsiEvidenceEnvelope`] against pinned trust roots and [`ConvergenceBounds`].
pub fn verify_signed_rsi_evidence_envelope(
    envelope: &SignedRsiEvidenceEnvelope,
    trust_roots: &RsiTrustRoots,
    bounds: ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if trust_roots.ed25519_keys.is_empty() {
        return Err(RsiEvidenceError::EmptyTrustRoots);
    }

    let is_trusted = trust_roots
        .ed25519_keys
        .iter()
        .any(|k| bool::from(k.as_slice().ct_eq(envelope.signer_pubkey.as_slice())));
    if !is_trusted {
        return Err(RsiEvidenceError::UntrustedKey);
    }

    let declared_digest = Digest32::from_hex(&envelope.envelope_digest).map_err(|e| {
        RsiEvidenceError::InvalidDigest {
            field: "envelope_digest",
            reason: e.to_string(),
        }
    })?;
    let recomputed_digest = SignedRsiEvidenceEnvelope::compute_bundle_digest(&envelope.bundle)?;
    if declared_digest != recomputed_digest {
        return Err(RsiEvidenceError::EnvelopeDigestMismatch);
    }

    if envelope.signature.len() != 64 {
        return Err(RsiEvidenceError::InvalidSignature);
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&envelope.signature);
    let sig = Signature::from_bytes(&sig_bytes);
    let vk = VerifyingKey::from_bytes(&envelope.signer_pubkey)
        .map_err(|_| RsiEvidenceError::InvalidSignature)?;
    vk.verify_strict(recomputed_digest.as_bytes(), &sig)
        .map_err(|_| RsiEvidenceError::InvalidSignature)?;

    verify_rsi_evidence_bundle(&envelope.bundle, bounds)
}

fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    bounds: ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.quasi_periodic_modulus == 0 {
        return Err(RsiEvidenceError::InvalidModulus);
    }
    if bundle.steps.is_empty() {
        return Err(RsiEvidenceError::EmptySteps);
    }
    if bundle.nostr_event.kind != NOSTR_KIND_RSI_EVIDENCE {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bounds,
    )?;

    let mut last_delta_digest = Digest32::ZERO;
    for (idx, step) in bundle.steps.iter().enumerate() {
        let expected_step = (idx as u64) + 1;
        if step.payload.step_index != expected_step {
            return Err(RsiEvidenceError::StepIndexMismatch {
                step: expected_step,
                expected: expected_step,
                actual: step.payload.step_index,
            });
        }
        if step.winding_index != expected_step {
            return Err(RsiEvidenceError::WindingIndexMismatch {
                step: expected_step,
                expected: expected_step,
                actual: step.winding_index,
            });
        }
        if step.previous_accumulator_hash != acc.accumulator_hash.to_hex() {
            return Err(RsiEvidenceError::PreviousAccumulatorHashMismatch {
                step: expected_step,
            });
        }
        let expected_metric_hash = step.payload.compute_metric_delta_hash()?.to_hex();
        if step.payload.metric_delta_hash != expected_metric_hash {
            return Err(RsiEvidenceError::MetricDeltaHashMismatch {
                step: expected_step,
            });
        }
        let delta_bytes = step.payload.to_canonical_json_bytes()?;
        let computed_delta_digest = hash_blake3(&delta_bytes);
        if step.delta_digest != computed_delta_digest.to_hex() {
            return Err(RsiEvidenceError::DeltaDigestMismatch {
                step: expected_step,
            });
        }
        last_delta_digest = computed_delta_digest;

        let weight_norm_fp = u64::try_from(step.payload.effective_rank_e6).map_err(|_| {
            RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                reason: "negative effective_rank_e6".into(),
            }
        })?;
        let entropy_fp = u64::try_from(step.payload.entropy_e6).map_err(|_| {
            RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                reason: "negative entropy_e6".into(),
            }
        })?;
        let next_hash = acc.wind_step(
            &delta_bytes,
            &StepMetrics::new(weight_norm_fp, 0, entropy_fp),
        )?;
        if step.accumulator_hash != next_hash.to_hex() {
            return Err(RsiEvidenceError::AccumulatorHashMismatch {
                step: expected_step,
            });
        }
    }

    let final_hex = acc.accumulator_hash.to_hex();
    if bundle.final_accumulator_hash != final_hex {
        return Err(RsiEvidenceError::FinalAccumulatorHashMismatch);
    }

    let content = &bundle.nostr_event.content;
    if content.accumulator_hash.as_deref() != Some(final_hex.as_str()) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_event accumulator_hash mismatch".into(),
        ));
    }
    let expected_state_digest = compute_nostr_state_digest(content)?.to_hex();
    if content.state_digest.as_deref() != Some(expected_state_digest.as_str()) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_event state_digest mismatch".into(),
        ));
    }
    if let Some(ref bundle_digest) = content.delta_bundle_digest {
        let expected_bundle_digest = hash_blake3(last_delta_digest.as_bytes()).to_hex();
        if bundle_digest != &expected_bundle_digest {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "nostr_event delta_bundle_digest mismatch".into(),
            ));
        }
    }

    Ok(acc)
}
