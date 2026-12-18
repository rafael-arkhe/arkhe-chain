use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy as rust_verify_rsi_evidence_bundle_with_policy,
    AnnSpecError, ConvergenceBounds as RustConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError,
    StepMetrics as RustStepMetrics, WindingAccumulatorState as RustWindingAccumulatorState,
    DEFAULT_MAX_GRAD_NORM_FP, FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::Digest32;
use arkhe_rsi_verifier::{
    CanonicalRsiVerifier, RsiEvidenceVerifier, RsiVerificationPolicy as RustVerifierPolicy,
    RsiVerifierError, SignedRsiEvidenceEnvelope, RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION,
};
use ed25519_dalek::{Signature, VerifyingKey};
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(arkhe_ann_py, AnnVerificationError, PyValueError);
create_exception!(
    arkhe_ann_py,
    ConvergenceViolationError,
    AnnVerificationError
);

fn ann_spec_error_to_py(err: AnnSpecError) -> PyErr {
    let variant = match err {
        AnnSpecError::ZeroModulus => "ZeroModulus",
        AnnSpecError::Overflow => "Overflow",
        AnnSpecError::InvalidStep => "InvalidStep",
        AnnSpecError::UnknownPreviousHash => "UnknownPreviousHash",
        AnnSpecError::ConvergenceViolation => "ConvergenceViolation",
        AnnSpecError::NonFiniteMetric => "NonFiniteMetric",
        AnnSpecError::InvalidHistoryLimit => "InvalidHistoryLimit",
    };
    let msg = format!("[{variant}] {err}");
    if matches!(err, AnnSpecError::ConvergenceViolation) {
        ConvergenceViolationError::new_err(msg)
    } else {
        AnnVerificationError::new_err(msg)
    }
}

fn rsi_evidence_error_to_py(err: RsiEvidenceError) -> PyErr {
    match &err {
        RsiEvidenceError::ConvergenceViolation { step, reason } => {
            ConvergenceViolationError::new_err(format!(
                "[ConvergenceViolation] step={step}: {reason}"
            ))
        }
        RsiEvidenceError::StepMetadataMismatch { step, reason } => {
            AnnVerificationError::new_err(format!("[StepMetadataMismatch] step={step}: {reason}"))
        }
        RsiEvidenceError::StepIndexMismatch { step, .. } => {
            AnnVerificationError::new_err(format!(
                "[StepIndexMismatch] step={step}: step_index_mismatch"
            ))
        }
        RsiEvidenceError::MetricDeltaHashMismatch { step } => AnnVerificationError::new_err(
            format!("[MetricDeltaHashMismatch] step={step}: metric_delta_hash_mismatch"),
        ),
        RsiEvidenceError::DeltaDigestMismatch { step } => AnnVerificationError::new_err(format!(
            "[DeltaDigestMismatch] step={step}: delta_digest_mismatch"
        )),
        RsiEvidenceError::PreviousAccumulatorHashMismatch { step } => {
            AnnVerificationError::new_err(format!(
                "[PreviousAccumulatorHashMismatch] step={step}: previous_accumulator_hash_mismatch"
            ))
        }
        RsiEvidenceError::WindingIndexMismatch { step, .. } => AnnVerificationError::new_err(
            format!("[WindingIndexMismatch] step={step}: winding_index_mismatch"),
        ),
        RsiEvidenceError::AccumulatorHashMismatch { step } => AnnVerificationError::new_err(
            format!("[AccumulatorHashMismatch] step={step}: accumulator_hash_mismatch"),
        ),
        RsiEvidenceError::StateTransitionVerificationFailed { step } => {
            AnnVerificationError::new_err(format!(
                "[StateTransitionVerificationFailed] step={step}: state_transition_verification_failed"
            ))
        }
        RsiEvidenceError::PolicyCeilingExceeded { reason } => {
            ConvergenceViolationError::new_err(format!("[PolicyCeilingExceeded] {reason}"))
        }
        RsiEvidenceError::UnsupportedSchemaVersion { .. } => AnnVerificationError::new_err(
            "[UnsupportedSchemaVersion] unsupported_schema_version",
        ),
        RsiEvidenceError::InvalidModulus => {
            AnnVerificationError::new_err("[InvalidModulus] invalid_modulus")
        }
        RsiEvidenceError::EmptySteps => AnnVerificationError::new_err("[EmptySteps] empty_steps"),
        RsiEvidenceError::Serialization(reason) => {
            AnnVerificationError::new_err(format!("[Serialization] {reason}"))
        }
        RsiEvidenceError::InvalidDigest { field, .. } => {
            AnnVerificationError::new_err(format!("[InvalidDigest] invalid_digest:{field}"))
        }
        RsiEvidenceError::FinalAccumulatorHashMismatch => AnnVerificationError::new_err(
            "[FinalAccumulatorHashMismatch] final_accumulator_hash_mismatch",
        ),
        RsiEvidenceError::InvalidNostrKind(_) => {
            AnnVerificationError::new_err("[InvalidNostrKind] invalid_nostr_kind")
        }
        RsiEvidenceError::UnsignedOrUnboundTelemetry(reason) => {
            AnnVerificationError::new_err(format!("[UnsignedOrUnboundTelemetry] {reason}"))
        }
    }
}

fn rsi_verifier_error_to_py(err: RsiVerifierError) -> PyErr {
    match err {
        RsiVerifierError::CanonicalEvidence(inner) => rsi_evidence_error_to_py(inner),
        RsiVerifierError::UnsupportedEnvelopeSchemaVersion { .. } => AnnVerificationError::new_err(
            "[UnsupportedEnvelopeSchemaVersion] unsupported_envelope_schema_version",
        ),
        RsiVerifierError::UnsupportedBundleSchemaVersion { .. } => AnnVerificationError::new_err(
            "[UnsupportedBundleSchemaVersion] unsupported_bundle_schema_version",
        ),
        RsiVerifierError::EmptyTrustRoots => {
            AnnVerificationError::new_err("[EmptyTrustRoots] empty_trust_roots")
        }
        RsiVerifierError::EmptyTrustedNostrPubkeys => {
            AnnVerificationError::new_err("[EmptyTrustedNostrPubkeys] empty_trusted_nostr_pubkeys")
        }
        RsiVerifierError::UnsupportedAttestationScheme { .. } => AnnVerificationError::new_err(
            "[UnsupportedAttestationScheme] unsupported_attestation_scheme",
        ),
        RsiVerifierError::InvalidAttestationKey { .. } => {
            AnnVerificationError::new_err("[InvalidAttestationKey] invalid_attestation_key")
        }
        RsiVerifierError::UntrustedAttestationKey { .. } => {
            AnnVerificationError::new_err("[UntrustedAttestationKey] untrusted_attestation_key")
        }
        RsiVerifierError::InvalidAttestationSignature { .. } => AnnVerificationError::new_err(
            "[InvalidAttestationSignature] invalid_attestation_signature",
        ),
        RsiVerifierError::InvalidEnvelopeDigest { .. } => {
            AnnVerificationError::new_err("[InvalidEnvelopeDigest] invalid_envelope_digest")
        }
        RsiVerifierError::EnvelopeDigestMismatch { .. } => {
            AnnVerificationError::new_err("[EnvelopeDigestMismatch] envelope_digest_mismatch")
        }
        RsiVerifierError::UnexpectedNeuralCertificateInV2 => AnnVerificationError::new_err(
            "[UnexpectedNeuralCertificateInV2] unexpected_neural_certificate_in_v2",
        ),
        RsiVerifierError::MissingNeuralCertificateInV3 => AnnVerificationError::new_err(
            "[MissingNeuralCertificateInV3] missing_neural_abstraction_certificate",
        ),
        RsiVerifierError::InvalidNeuralCertificate { reason } => {
            AnnVerificationError::new_err(format!("[InvalidNeuralCertificate] {reason}"))
        }
        RsiVerifierError::NeuralCertificateDigestMismatch { .. } => AnnVerificationError::new_err(
            "[NeuralCertificateDigestMismatch] certificate_digest_mismatch",
        ),
        RsiVerifierError::EvalVerdictHashMismatch { .. } => {
            AnnVerificationError::new_err("[EvalVerdictHashMismatch] eval_verdict_hash_mismatch")
        }
        RsiVerifierError::Serialization(reason) => {
            AnnVerificationError::new_err(format!("[Serialization] {reason}"))
        }
    }
}

fn parse_digest_hex(field: &str, hex_str: &str) -> PyResult<Digest32> {
    Digest32::from_hex(hex_str).map_err(|_| {
        AnnVerificationError::new_err(format!("[InvalidDigest] invalid_digest:{field}"))
    })
}

#[pyclass(name = "ConvergenceBounds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyConvergenceBounds {
    inner: RustConvergenceBounds,
}

#[pymethods]
impl PyConvergenceBounds {
    #[new]
    #[pyo3(signature = (
        max_weight_norm_fp = 100 * FIXED_POINT_SCALE,
        max_loss_delta_fp = 100_000,
        min_entropy_fp = 0,
        max_entropy_fp = 100 * FIXED_POINT_SCALE,
    ))]
    fn new(
        max_weight_norm_fp: u64,
        max_loss_delta_fp: i64,
        min_entropy_fp: u64,
        max_entropy_fp: u64,
    ) -> PyResult<Self> {
        let inner = RustConvergenceBounds::try_new(
            max_weight_norm_fp,
            max_loss_delta_fp,
            min_entropy_fp,
            max_entropy_fp,
        )
        .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn default_bounds() -> Self {
        Self {
            inner: RustConvergenceBounds::default(),
        }
    }

    #[staticmethod]
    fn default() -> Self {
        Self {
            inner: RustConvergenceBounds::default(),
        }
    }

    #[getter]
    fn max_weight_norm_fp(&self) -> u64 {
        self.inner.max_weight_norm_fp
    }

    #[getter]
    fn max_loss_delta_fp(&self) -> i64 {
        self.inner.max_loss_delta_fp
    }

    #[getter]
    fn min_entropy_fp(&self) -> u64 {
        self.inner.min_entropy_fp
    }

    #[getter]
    fn max_entropy_fp(&self) -> u64 {
        self.inner.max_entropy_fp
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    fn validate_metrics(&self, metrics: &PyStepMetrics) -> PyResult<()> {
        self.inner
            .validate_metrics(&metrics.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn validate_against_policy(&self, policy: &PyConvergenceBounds) -> PyResult<()> {
        self.inner
            .validate_against_policy(&policy.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "ConvergenceBounds(max_weight_norm_fp={}, max_loss_delta_fp={}, min_entropy_fp={}, max_entropy_fp={})",
            self.inner.max_weight_norm_fp,
            self.inner.max_loss_delta_fp,
            self.inner.min_entropy_fp,
            self.inner.max_entropy_fp,
        )
    }
}

#[pyclass(name = "StepMetrics")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyStepMetrics {
    inner: RustStepMetrics,
}

#[pymethods]
impl PyStepMetrics {
    #[new]
    fn new(weight_norm_fp: u64, loss_delta_fp: i64, entropy_fp: u64) -> Self {
        Self {
            inner: RustStepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp),
        }
    }

    #[staticmethod]
    fn from_f64(weight_norm: f64, loss_delta: f64, entropy: f64) -> PyResult<Self> {
        let inner = RustStepMetrics::try_from_f64(weight_norm, loss_delta, entropy)
            .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn weight_norm_fp(&self) -> u64 {
        self.inner.weight_norm_fp
    }

    #[getter]
    fn loss_delta_fp(&self) -> i64 {
        self.inner.loss_delta_fp
    }

    #[getter]
    fn entropy_fp(&self) -> u64 {
        self.inner.entropy_fp
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "StepMetrics(weight_norm_fp={}, loss_delta_fp={}, entropy_fp={})",
            self.inner.weight_norm_fp, self.inner.loss_delta_fp, self.inner.entropy_fp
        )
    }
}

#[pyclass(name = "WindingAccumulatorState")]
#[derive(Clone, Debug)]
pub struct PyWindingAccumulatorState {
    inner: RustWindingAccumulatorState,
}

#[pymethods]
impl PyWindingAccumulatorState {
    #[new]
    #[pyo3(signature = (modulus, max_history = 1024, bounds = None))]
    fn new(
        modulus: u64,
        max_history: usize,
        bounds: Option<&PyConvergenceBounds>,
    ) -> PyResult<Self> {
        let rust_bounds = bounds.map(|b| b.inner).unwrap_or_default();
        let inner = RustWindingAccumulatorState::try_new(modulus, max_history, rust_bounds)
            .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn winding_index(&self) -> u64 {
        self.inner.winding_index()
    }

    #[getter]
    fn accumulator_hash<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.accumulator_hash().as_bytes())
    }

    #[getter]
    fn accumulator_hash_hex(&self) -> String {
        self.inner.accumulator_hash().to_hex()
    }

    #[getter]
    fn quasi_periodic_modulus(&self) -> u64 {
        self.inner.quasi_periodic_modulus()
    }

    #[getter]
    fn max_history(&self) -> usize {
        self.inner.max_history()
    }

    #[getter]
    fn invariant_roots(&self) -> Vec<String> {
        self.inner
            .invariant_roots()
            .iter()
            .map(Digest32::to_hex)
            .collect()
    }

    #[getter]
    fn checkpoint_root_hex(&self) -> String {
        self.inner.checkpoint_root().to_hex()
    }

    #[getter]
    fn convergence_bounds(&self) -> PyConvergenceBounds {
        PyConvergenceBounds {
            inner: self.inner.convergence_bounds(),
        }
    }

    fn wind_step(&mut self, state_delta: &[u8], metrics: &PyStepMetrics) -> PyResult<String> {
        let next = self
            .inner
            .wind_step(state_delta, &metrics.inner)
            .map_err(ann_spec_error_to_py)?;
        Ok(next.to_hex())
    }

    fn verify_state_transition(
        &self,
        previous_hash_hex: &str,
        delta: &[u8],
        expected_hash_hex: &str,
        step: u64,
        metrics: &PyStepMetrics,
    ) -> PyResult<bool> {
        let prev = parse_digest_hex("previous_hash", previous_hash_hex)?;
        let expected = parse_digest_hex("expected_hash", expected_hash_hex)?;
        Ok(self
            .inner
            .verify_state_transition(&prev, delta, &expected, step, &metrics.inner)
            .is_ok())
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    fn validate_with_policy(&self, policy: &PyConvergenceBounds) -> PyResult<()> {
        self.inner
            .validate_with_policy(&policy.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))
    }

    #[staticmethod]
    fn from_json(payload: &str) -> PyResult<Self> {
        let inner: RustWindingAccumulatorState = serde_json::from_str(payload)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
        Ok(Self { inner })
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

/// Verify a canonical `arkhe.rsi.step_delta.v2` JSON bundle using Rust `arkhe-ann-spec`
/// against a mandatory non-empty `trusted_pubkeys` BIP-340 Nostr publisher allowlist.
///
/// Returns the verified `final_accumulator_hash` hex string on success, or raises
/// `AnnVerificationError` / `ConvergenceViolationError` with structured `[Variant] step=N: reason`
/// formatting on failure.
#[pyfunction]
#[pyo3(signature = (
    bundle_json,
    trusted_pubkeys,
    *,
    policy_ceiling = None,
    max_grad_norm_fp = DEFAULT_MAX_GRAD_NORM_FP,
))]
fn verify_rsi_evidence_bundle_json(
    bundle_json: &str,
    trusted_pubkeys: Vec<String>,
    policy_ceiling: Option<PyConvergenceBounds>,
    max_grad_norm_fp: u64,
) -> PyResult<String> {
    let bundle: RsiEvidenceBundle = serde_json::from_str(bundle_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let ceiling = policy_ceiling.map(|b| b.inner).unwrap_or_default();
    let acc = rust_verify_rsi_evidence_bundle_with_policy(
        &bundle,
        ceiling,
        max_grad_norm_fp,
        &trusted_pubkeys,
    )
    .map_err(rsi_evidence_error_to_py)?;
    Ok(acc.accumulator_hash().to_hex())
}

/// Verifica um envelope RSI assinado com Ed25519 (`arkhe.rsi.evidence_envelope.v2` ou `v3`)
/// em modo fail-closed via `arkhe_rsi_verifier::CanonicalRsiVerifier`, validando raízes de
/// confiança Ed25519, chaves públicas Nostr BIP-340 e limites de convergência em ponto fixo.
#[pyfunction]
#[pyo3(signature = (
    envelope_json,
    trusted_ed25519_pubkeys,
    trusted_nostr_pubkeys,
    *,
    policy_ceiling = None,
    max_grad_norm_fp = DEFAULT_MAX_GRAD_NORM_FP,
))]
fn verify_rsi_evidence_envelope_json(
    envelope_json: &str,
    trusted_ed25519_pubkeys: Vec<String>,
    trusted_nostr_pubkeys: Vec<String>,
    policy_ceiling: Option<PyConvergenceBounds>,
    max_grad_norm_fp: u64,
) -> PyResult<String> {
    let envelope: SignedRsiEvidenceEnvelope = serde_json::from_str(envelope_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let mut trust_roots = Vec::with_capacity(trusted_ed25519_pubkeys.len());
    for pk_hex in &trusted_ed25519_pubkeys {
        let trimmed = pk_hex.trim();
        let pk_bytes = hex::decode(trimmed).map_err(|_| {
            AnnVerificationError::new_err("[InvalidAttestationKey] invalid_attestation_key")
        })?;
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            AnnVerificationError::new_err("[InvalidAttestationKey] invalid_attestation_key")
        })?;
        trust_roots.push(pk_arr);
    }

    let ceiling = policy_ceiling.map(|b| b.inner).unwrap_or_default();
    let policy = RustVerifierPolicy::new(trust_roots, trusted_nostr_pubkeys, ceiling)
        .with_max_grad_norm(max_grad_norm_fp);
    let verifier = CanonicalRsiVerifier::new(policy);
    let acc = verifier
        .verify_envelope(&envelope)
        .map_err(rsi_verifier_error_to_py)?;
    Ok(acc.accumulator_hash().to_hex())
}

/// Verify an Ed25519-signed `GateDecisionLease` JSON object issued by the Rust `governance-sidecar`.
#[pyfunction]
#[pyo3(signature = (
    lease_json,
    pinned_sidecar_pubkey_hex,
    *,
    expected_checkpoint_digest = None,
    now_unix = None,
))]
fn verify_gate_decision_lease(
    lease_json: &str,
    pinned_sidecar_pubkey_hex: &str,
    expected_checkpoint_digest: Option<&str>,
    now_unix: Option<u64>,
) -> PyResult<bool> {
    const GATE_LEASE_DOMAIN: &[u8] = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:";

    let pk_bytes = hex::decode(pinned_sidecar_pubkey_hex.trim()).map_err(|e| {
        AnnVerificationError::new_err(format!("[InvalidDigest] sidecar_pubkey: {e}"))
    })?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        AnnVerificationError::new_err("[InvalidDigest] sidecar_pubkey must be 32 bytes")
    })?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
        AnnVerificationError::new_err(format!("[InvalidDigest] invalid Ed25519 key: {e}"))
    })?;

    let val: serde_json::Value = serde_json::from_str(lease_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;

    let lease_id = val
        .get("lease_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing lease_id"))?;
    let runtime_id = val
        .get("runtime_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing runtime_id"))?;
    let checkpoint_digest = val
        .get("checkpoint_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AnnVerificationError::new_err("[Serialization] missing checkpoint_digest")
        })?;
    let evidence_hash = val
        .get("evidence_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing evidence_hash"))?;
    let issued_at = val
        .get("issued_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing issued_at"))?;
    let expires_at = val
        .get("expires_at")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing expires_at"))?;
    let ledger_entry_hash = val
        .get("ledger_entry_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AnnVerificationError::new_err("[Serialization] missing ledger_entry_hash")
        })?;
    let sig_hex = val
        .get("signature_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing signature_hex"))?;
    let decision = val
        .get("decision")
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing decision"))?;
    let allowed = decision
        .get("allowed")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing decision.allowed"))?;
    let action = decision
        .get("action")
        .ok_or_else(|| AnnVerificationError::new_err("[Serialization] missing decision.action"))?;

    if !allowed {
        return Err(AnnVerificationError::new_err(
            "[GateDenied] lease decision.allowed is false",
        ));
    }
    if let Some(expected_cp) = expected_checkpoint_digest {
        if checkpoint_digest != expected_cp {
            return Err(AnnVerificationError::new_err(
                "[CheckpointMismatch] lease checkpoint_digest mismatch",
            ));
        }
    }
    let now = now_unix.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    if now > expires_at {
        return Err(AnnVerificationError::new_err(
            "[LeaseExpired] GateDecisionLease has expired",
        ));
    }

    let payload = serde_json::json!({
        "action": action,
        "allowed": allowed,
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": evidence_hash,
        "expires_at": expires_at,
        "issued_at": issued_at,
        "lease_id": lease_id,
        "ledger_entry_hash": ledger_entry_hash,
        "runtime_id": runtime_id,
    });
    let canonical = serde_json::to_vec(&payload)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(GATE_LEASE_DOMAIN);
    hasher.update(&canonical);
    let digest = hasher.finalize();

    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|e| AnnVerificationError::new_err(format!("[InvalidSignature] {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        AnnVerificationError::new_err("[InvalidSignature] signature must be 64 bytes")
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(digest.as_bytes(), &sig).map_err(|_| {
        AnnVerificationError::new_err("[InvalidSignature] Ed25519 signature verification failed")
    })?;
    Ok(true)
}

#[pyfunction]
#[pyo3(signature = (
    bundle_json,
    trusted_pubkeys,
    *,
    policy_ceiling = None,
    max_grad_norm_fp = DEFAULT_MAX_GRAD_NORM_FP,
))]
fn verify_rsi_evidence_bundle_with_policy(
    bundle_json: &str,
    trusted_pubkeys: Vec<String>,
    policy_ceiling: Option<PyConvergenceBounds>,
    max_grad_norm_fp: u64,
) -> PyResult<PyWindingAccumulatorState> {
    let bundle: RsiEvidenceBundle = serde_json::from_str(bundle_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let ceiling = policy_ceiling.map(|b| b.inner).unwrap_or_default();
    let state = rust_verify_rsi_evidence_bundle_with_policy(
        &bundle,
        ceiling,
        max_grad_norm_fp,
        &trusted_pubkeys,
    )
    .map_err(rsi_evidence_error_to_py)?;
    Ok(PyWindingAccumulatorState { inner: state })
}

#[pymodule]
fn arkhe_ann_py(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SCHEMA_VERSION", RSI_STEP_DELTA_SCHEMA_VERSION)?;
    m.add(
        "RSI_STEP_DELTA_SCHEMA_VERSION",
        RSI_STEP_DELTA_SCHEMA_VERSION,
    )?;
    m.add(
        "RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION",
        RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION,
    )?;
    m.add("FIXED_POINT_SCALE", FIXED_POINT_SCALE)?;
    m.add("DEFAULT_MAX_GRAD_NORM_FP", DEFAULT_MAX_GRAD_NORM_FP)?;
    m.add(
        "AnnVerificationError",
        py.get_type::<AnnVerificationError>(),
    )?;
    m.add(
        "ConvergenceViolationError",
        py.get_type::<ConvergenceViolationError>(),
    )?;
    m.add_class::<PyConvergenceBounds>()?;
    m.add_class::<PyStepMetrics>()?;
    m.add_class::<PyWindingAccumulatorState>()?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_envelope_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_gate_decision_lease, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_with_policy, m)?)?;
    Ok(())
}
