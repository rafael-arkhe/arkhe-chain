use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy as rust_verify_rsi_evidence_bundle_with_policy,
    AnnSpecError, ConvergenceBounds as RustConvergenceBounds, EnvelopeStatus as RustEnvelopeStatus,
    NumericalEnvelope as RustNumericalEnvelope, RsiEvidenceBundle, RsiEvidenceError,
    StepMetrics as RustStepMetrics, WindingAccumulatorState as RustWindingAccumulatorState,
    DEFAULT_MAX_CONDITION_NUMBER_FP, DEFAULT_MAX_GRAD_NORM_FP, DEFAULT_MAX_ITERATIONS,
    DEFAULT_MAX_PRECISION_BITS, DEFAULT_MIN_PRECISION_BITS, DEFAULT_STEP_CONDITION_NUMBER_FP,
    DEFAULT_STEP_PRECISION_BITS, FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_cognition_bridge::{AcalSchemaError, AcalTelemetryIpc, ACAL_IPC_SCHEMA_VERSION};
use arkhe_cognition_sdk::{
    CanonicalEncode, Digest32 as CognitionDigest32, EvidenceEnvelope, EvidenceReader,
};
use arkhe_core::Digest32;
use arkhe_metacognition::self_model::{
    calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
    ResolvedPrediction, OUTCOME_KIND, PREDICTION_KIND,
};
use arkhe_rsi_verifier::{
    CanonicalRsiVerifier, CorrigibilityInvariant, RsiEvidenceVerifier,
    RsiVerificationPolicy as RustVerifierPolicy, RsiVerifierError, SignedRsiEvidenceEnvelope,
    RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION,
};
use ed25519_dalek::{Signature, VerifyingKey};
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
        AnnSpecError::NumericalEnvelopeHold => "NumericalEnvelopeHold",
    };
    let msg = format!("[{variant}] {err}");
    if matches!(
        err,
        AnnSpecError::ConvergenceViolation | AnnSpecError::NumericalEnvelopeHold
    ) {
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

/// Tag estruturada preservada na fronteira PyO3 para violações de corrigibilidade.
const CORRIGIBILITY_VIOLATION_PY_TAG: &str = "[CorrigibilityViolation]";

/// Código de razão estável (`RsiVerifierError::reason_code`) para violações de corrigibilidade.
const CORRIGIBILITY_VIOLATION_REASON_CODE: &str = "corrigibility_invariant_violated";

/// Formata uma violação fail-closed de corrigibilidade para `AnnVerificationError`,
/// preservando obrigatoriamente a tag `[CorrigibilityViolation]`, o `reason_code` estável,
/// `invariant`, `code`, `mutation_id` e `reason` na fronteira PyO3.
fn format_corrigibility_violation_py_message(
    invariant: CorrigibilityInvariant,
    code: &str,
    mutation_id: &str,
    reason: &str,
) -> String {
    format!(
        "{CORRIGIBILITY_VIOLATION_PY_TAG} {CORRIGIBILITY_VIOLATION_REASON_CODE}: invariant={invariant}, code={code}, mutation_id={mutation_id}: {reason}"
    )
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
        RsiVerifierError::SelectionRegressionRejected {
            candidate_id,
            reason,
        } => AnnVerificationError::new_err(format!(
            "[SelectionRegressionRejected] harness_selection_regression_rejected: candidate_id={candidate_id}: {reason}"
        )),
        RsiVerifierError::SelectionRegressionBelowBaseline { .. } => AnnVerificationError::new_err(
            "[SelectionRegressionBelowBaseline] selection_regression_below_baseline",
        ),
        RsiVerifierError::CorrigibilityViolation {
            invariant,
            code,
            mutation_id,
            reason,
        } => AnnVerificationError::new_err(format_corrigibility_violation_py_message(
            invariant,
            code,
            &mutation_id,
            &reason,
        )),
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

#[pyclass(name = "EnvelopeStatus", eq, eq_int)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PyEnvelopeStatus {
    WithinEnvelope = 0,
    Hold = 1,
}

impl From<RustEnvelopeStatus> for PyEnvelopeStatus {
    fn from(status: RustEnvelopeStatus) -> Self {
        match status {
            RustEnvelopeStatus::WithinEnvelope => Self::WithinEnvelope,
            RustEnvelopeStatus::Hold => Self::Hold,
        }
    }
}

#[pymethods]
impl PyEnvelopeStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::WithinEnvelope => "WITHIN_ENVELOPE",
            Self::Hold => "HOLD",
        }
    }

    fn is_hold(&self) -> bool {
        matches!(self, Self::Hold)
    }

    fn is_within_envelope(&self) -> bool {
        matches!(self, Self::WithinEnvelope)
    }

    fn __repr__(&self) -> &'static str {
        match self {
            Self::WithinEnvelope => "EnvelopeStatus.WithinEnvelope",
            Self::Hold => "EnvelopeStatus.Hold",
        }
    }
}

#[pyclass(name = "NumericalEnvelope")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyNumericalEnvelope {
    inner: RustNumericalEnvelope,
}

#[pymethods]
impl PyNumericalEnvelope {
    #[new]
    #[pyo3(signature = (
        min_precision_bits = DEFAULT_MIN_PRECISION_BITS,
        max_precision_bits = DEFAULT_MAX_PRECISION_BITS,
        max_condition_number_fp = DEFAULT_MAX_CONDITION_NUMBER_FP,
        max_iterations = DEFAULT_MAX_ITERATIONS,
    ))]
    fn new(
        min_precision_bits: u16,
        max_precision_bits: u16,
        max_condition_number_fp: u64,
        max_iterations: u64,
    ) -> PyResult<Self> {
        let inner = RustNumericalEnvelope::try_new(
            min_precision_bits,
            max_precision_bits,
            max_condition_number_fp,
            max_iterations,
        )
        .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn default() -> Self {
        Self {
            inner: RustNumericalEnvelope::default(),
        }
    }

    #[getter]
    fn min_precision_bits(&self) -> u16 {
        self.inner.min_precision_bits
    }

    #[getter]
    fn max_precision_bits(&self) -> u16 {
        self.inner.max_precision_bits
    }

    #[getter]
    fn max_condition_number_fp(&self) -> u64 {
        self.inner.max_condition_number_fp
    }

    #[getter]
    fn max_iterations(&self) -> u64 {
        self.inner.max_iterations
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    #[pyo3(signature = (precision_bits, condition_number_fp, iteration = 0))]
    fn evaluate(
        &self,
        precision_bits: u16,
        condition_number_fp: u64,
        iteration: u64,
    ) -> PyEnvelopeStatus {
        self.inner
            .evaluate_step(precision_bits, condition_number_fp, iteration)
            .into()
    }

    #[pyo3(signature = (metrics, iteration = None))]
    fn evaluate_metrics(
        &self,
        metrics: &PyStepMetrics,
        iteration: Option<u64>,
    ) -> PyEnvelopeStatus {
        self.inner
            .evaluate_metrics(&metrics.inner, iteration)
            .into()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "NumericalEnvelope(min_precision_bits={}, max_precision_bits={}, max_condition_number_fp={}, max_iterations={})",
            self.inner.min_precision_bits,
            self.inner.max_precision_bits,
            self.inner.max_condition_number_fp,
            self.inner.max_iterations,
        )
    }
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
        max_weight_norm_fp = None,
        max_loss_delta_fp = None,
        min_entropy_fp = None,
        max_entropy_fp = None,
        numerical_envelope = None,
    ))]
    fn new(
        max_weight_norm_fp: Option<u64>,
        max_loss_delta_fp: Option<i64>,
        min_entropy_fp: Option<u64>,
        max_entropy_fp: Option<u64>,
        numerical_envelope: Option<PyNumericalEnvelope>,
    ) -> PyResult<Self> {
        let defaults = RustConvergenceBounds::default();
        let envelope = numerical_envelope
            .map(|e| e.inner)
            .unwrap_or(defaults.numerical_envelope);
        let inner = RustConvergenceBounds::try_new_with_envelope(
            max_weight_norm_fp.unwrap_or(defaults.max_weight_norm_fp),
            max_loss_delta_fp.unwrap_or(defaults.max_loss_delta_fp),
            min_entropy_fp.unwrap_or(defaults.min_entropy_fp),
            max_entropy_fp.unwrap_or(defaults.max_entropy_fp),
            envelope,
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

    #[getter]
    fn numerical_envelope(&self) -> PyNumericalEnvelope {
        PyNumericalEnvelope {
            inner: self.inner.numerical_envelope,
        }
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    fn validate_metrics(&self, metrics: &PyStepMetrics) -> PyResult<()> {
        self.inner
            .validate_metrics(&metrics.inner)
            .map_err(ann_spec_error_to_py)
    }

    #[pyo3(signature = (metrics, iteration = None))]
    fn evaluate_envelope(
        &self,
        metrics: &PyStepMetrics,
        iteration: Option<u64>,
    ) -> PyEnvelopeStatus {
        self.inner
            .evaluate_envelope(&metrics.inner, iteration)
            .into()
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
            "ConvergenceBounds(max_weight_norm_fp={}, max_loss_delta_fp={}, min_entropy_fp={}, max_entropy_fp={}, numerical_envelope=NumericalEnvelope(min_precision_bits={}, max_precision_bits={}, max_condition_number_fp={}, max_iterations={}))",
            self.inner.max_weight_norm_fp,
            self.inner.max_loss_delta_fp,
            self.inner.min_entropy_fp,
            self.inner.max_entropy_fp,
            self.inner.numerical_envelope.min_precision_bits,
            self.inner.numerical_envelope.max_precision_bits,
            self.inner.numerical_envelope.max_condition_number_fp,
            self.inner.numerical_envelope.max_iterations,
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
    #[pyo3(signature = (
        weight_norm_fp,
        loss_delta_fp,
        entropy_fp,
        *,
        precision_bits = DEFAULT_STEP_PRECISION_BITS,
        condition_number_fp = DEFAULT_STEP_CONDITION_NUMBER_FP,
        iteration = 0,
    ))]
    fn new(
        weight_norm_fp: u64,
        loss_delta_fp: i64,
        entropy_fp: u64,
        precision_bits: u16,
        condition_number_fp: u64,
        iteration: u64,
    ) -> Self {
        Self {
            inner: RustStepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp)
                .with_numerical_state(precision_bits, condition_number_fp, iteration),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (
        weight_norm,
        loss_delta,
        entropy,
        *,
        precision_bits = DEFAULT_STEP_PRECISION_BITS,
        condition_number = 1.0,
        iteration = 0,
    ))]
    fn from_f64(
        weight_norm: f64,
        loss_delta: f64,
        entropy: f64,
        precision_bits: u16,
        condition_number: f64,
        iteration: u64,
    ) -> PyResult<Self> {
        let inner = RustStepMetrics::try_from_f64_with_numerical_state(
            weight_norm,
            loss_delta,
            entropy,
            precision_bits,
            condition_number,
            iteration,
        )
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

    #[getter]
    fn precision_bits(&self) -> u16 {
        self.inner.precision_bits
    }

    #[getter]
    fn condition_number_fp(&self) -> u64 {
        self.inner.condition_number_fp
    }

    #[getter]
    fn iteration(&self) -> u64 {
        self.inner.iteration
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "StepMetrics(weight_norm_fp={}, loss_delta_fp={}, entropy_fp={}, precision_bits={}, condition_number_fp={}, iteration={})",
            self.inner.weight_norm_fp,
            self.inner.loss_delta_fp,
            self.inner.entropy_fp,
            self.inner.precision_bits,
            self.inner.condition_number_fp,
            self.inner.iteration,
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

    #[getter]
    fn iteration_count(&self) -> u64 {
        self.inner.iteration_count()
    }

    fn evaluate_envelope(&self, metrics: &PyStepMetrics) -> PyEnvelopeStatus {
        self.inner.evaluate_envelope(&metrics.inner).into()
    }

    fn wind_step(&mut self, state_delta: &[u8], metrics: &PyStepMetrics) -> PyResult<String> {
        let next = self
            .inner
            .wind_step(state_delta, &metrics.inner)
            .map_err(ann_spec_error_to_py)?;
        Ok(next.to_hex())
    }

    fn wind_step_with_status(
        &mut self,
        state_delta: &[u8],
        metrics: &PyStepMetrics,
    ) -> PyResult<(PyEnvelopeStatus, Option<String>)> {
        let (status, digest) = self
            .inner
            .wind_step_with_status(state_delta, &metrics.inner)
            .map_err(ann_spec_error_to_py)?;
        Ok((status.into(), digest.map(|d| d.to_hex())))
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

    /// Desserializa um estado `WindingAccumulatorState` a partir de JSON estrito (AACA F0.1).
    ///
    /// Falha fechado com `AnnVerificationError` (`[Serialization]`) diante de chaves JSON
    /// duplicadas, colisões Unicode NFC ou *trailing bytes*.
    #[staticmethod]
    fn from_json(payload: &str) -> PyResult<Self> {
        let inner: RustWindingAccumulatorState =
            arkhe_core::from_strict_json_slice(payload.as_bytes())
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
/// Contrato AACA F0.1 (fail-closed): desserializa `bundle_json` via
/// `arkhe_core::from_strict_json_slice`, rejeitando chaves duplicadas, colisões Unicode NFC
/// e *trailing bytes* com `AnnVerificationError` (`[Serialization]`).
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
    let bundle: RsiEvidenceBundle = arkhe_core::from_strict_json_slice(bundle_json.as_bytes())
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
///
/// Contrato AACA F0.1 (fail-closed): desserializa `envelope_json` via
/// `arkhe_core::from_strict_json_slice`, rejeitando chaves duplicadas, colisões Unicode NFC
/// e *trailing bytes* com `AnnVerificationError` (`[Serialization]`).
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
    let envelope: SignedRsiEvidenceEnvelope =
        arkhe_core::from_strict_json_slice(envelope_json.as_bytes())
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

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawVerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawGateAction {
    Continue,
    Rollback,
    Halt,
}

impl RawGateAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Rollback => "rollback",
            Self::Halt => "halt",
        }
    }
}

#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterruptSignal {
    requires_interrupt: bool,
    reason: String,
    suggested_action: RawGateAction,
}

#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTeleologicalVerdict {
    veto: bool,
    reason: String,
    outcome: RawVerificationOutcome,
    outcomes: BTreeMap<String, RawVerificationOutcome>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGateDecision {
    allowed: bool,
    action: RawGateAction,
    #[allow(dead_code)]
    #[serde(default)]
    reason: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    interrupt_signal: Option<RawInterruptSignal>,
    #[allow(dead_code)]
    #[serde(default)]
    verdict: Option<RawTeleologicalVerdict>,
    #[allow(dead_code)]
    #[serde(default)]
    evidence_accumulator_hash: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    evaluator_receipt_hash: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    benchmark_suite_digest: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGateDecisionLease {
    lease_id: String,
    runtime_id: String,
    checkpoint_digest: String,
    evidence_hash: String,
    decision: RawGateDecision,
    issued_at: u64,
    expires_at: u64,
    ledger_entry_hash: String,
    #[allow(dead_code)]
    #[serde(default)]
    sidecar_pubkey_hex: Option<String>,
    signature_hex: String,
}

#[derive(Serialize)]
struct CanonicalGateLeasePayload<'a> {
    action: &'a str,
    allowed: bool,
    checkpoint_digest: &'a str,
    evidence_hash: &'a str,
    expires_at: u64,
    issued_at: u64,
    lease_id: &'a str,
    ledger_entry_hash: &'a str,
    runtime_id: &'a str,
}

/// Verify an Ed25519-signed `GateDecisionLease` JSON object issued by the Rust `governance-sidecar`.
///
/// Contrato AACA F0.1 (fail-closed): desserializa `lease_json` via
/// `arkhe_core::from_strict_json_slice`, rejeitando chaves duplicadas, colisões Unicode NFC
/// e *trailing bytes* com `AnnVerificationError` (`[Serialization]`).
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

    let lease: RawGateDecisionLease = arkhe_core::from_strict_json_slice(lease_json.as_bytes())
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;

    if !lease.decision.allowed {
        return Err(AnnVerificationError::new_err(
            "[GateDenied] lease decision.allowed is false",
        ));
    }
    if let Some(expected_cp) = expected_checkpoint_digest {
        if lease.checkpoint_digest != expected_cp {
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
    if now > lease.expires_at {
        return Err(AnnVerificationError::new_err(
            "[LeaseExpired] GateDecisionLease has expired",
        ));
    }

    let payload = CanonicalGateLeasePayload {
        action: lease.decision.action.as_str(),
        allowed: lease.decision.allowed,
        checkpoint_digest: &lease.checkpoint_digest,
        evidence_hash: &lease.evidence_hash,
        expires_at: lease.expires_at,
        issued_at: lease.issued_at,
        lease_id: &lease.lease_id,
        ledger_entry_hash: &lease.ledger_entry_hash,
        runtime_id: &lease.runtime_id,
    };
    let canonical = serde_json::to_vec(&payload)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(GATE_LEASE_DOMAIN);
    hasher.update(&canonical);
    let digest = hasher.finalize();

    let sig_bytes = hex::decode(lease.signature_hex.trim())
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

/// Verifica um pacote JSON `arkhe.rsi.step_delta.v2` com política explícita e retorna o
/// `PyWindingAccumulatorState` verificado.
///
/// Contrato AACA F0.1 (fail-closed): desserializa `bundle_json` via
/// `arkhe_core::from_strict_json_slice`, rejeitando chaves duplicadas, colisões Unicode NFC
/// e *trailing bytes* com `AnnVerificationError` (`[Serialization]`).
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
    let bundle: RsiEvidenceBundle = arkhe_core::from_strict_json_slice(bundle_json.as_bytes())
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

fn acal_schema_error_to_py(err: AcalSchemaError) -> PyErr {
    match err {
        AcalSchemaError::InvalidSchemaVersion { expected, observed } => {
            AnnVerificationError::new_err(format!(
                "[InvalidSchemaVersion] invalid_acal_schema_version: esperado '{expected}', observado '{observed}'"
            ))
        }
        AcalSchemaError::InvalidProvenanceTau {
            provenance,
            tau_status,
            reason,
        } => AnnVerificationError::new_err(format!(
            "[InvalidProvenanceTau] invalid_provenance_tau: provenance='{provenance}', tau_status='{tau_status}': {reason}"
        )),
        AcalSchemaError::UngroundedSelfReport(reason) => AnnVerificationError::new_err(format!(
            "[UngroundedSelfReport] ungrounded_acal_self_report: {reason}"
        )),
        AcalSchemaError::MalformedField(reason) => AnnVerificationError::new_err(format!(
            "[MalformedField] malformed_acal_field: {reason}"
        )),
        AcalSchemaError::LesionNotApplied {
            target,
            applied,
            active_now,
        } => AnnVerificationError::new_err(format!(
            "[LesionNotApplied] acal_lesion_not_applied: target='{target}', applied={applied}, active_now={active_now}"
        )),
        AcalSchemaError::InvalidAttestationSignature(reason) => AnnVerificationError::new_err(
            format!("[InvalidAttestationSignature] invalid_acal_attestation_signature: {reason}"),
        ),
        AcalSchemaError::ReplayDetected {
            signer_key_id,
            nonce,
            last_nonce,
        } => AnnVerificationError::new_err(format!(
            "[ReplayDetected] acal_replay_detected: signer='{signer_key_id}', nonce={nonce}, last_nonce={last_nonce}"
        )),
    }
}

/// Valida um envelope JSON `acal-ipc/v2` usando o mesmo `AcalTelemetryIpc::validate`
/// empregado pelo `AcalMonitorService` no runtime Rust.
///
/// Contrato AACA F0.1 (fail-closed): desserializa `telemetry_json` via
/// `arkhe_core::from_strict_json_slice`, rejeitando chaves duplicadas, colisões Unicode NFC
/// e *trailing bytes* com `AnnVerificationError` (`[Serialization]`).
#[pyfunction]
fn validate_acal_telemetry_ipc(py: Python<'_>, telemetry_json: &str) -> PyResult<Py<PyDict>> {
    let telemetry: AcalTelemetryIpc = arkhe_core::from_strict_json_slice(telemetry_json.as_bytes())
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    telemetry.validate().map_err(acal_schema_error_to_py)?;

    let out = PyDict::new(py);
    out.set_item("schema_version", &telemetry.schema_version)?;
    out.set_item("provenance", telemetry.provenance.as_str())?;
    out.set_item("tau_status", telemetry.tau_status.as_str())?;
    out.set_item("modeling_scope", &telemetry.modeling_scope)?;
    out.set_item(
        "actual_focus_share_bps",
        telemetry.observation.actual_focus_share_bps,
    )?;
    out.set_item(
        "reported_focus_share_bps",
        telemetry.self_report.reported_focus_share_bps,
    )?;
    out.set_item(
        "reported_competition_bps",
        telemetry.self_report.reported_competition_bps,
    )?;
    out.set_item("focus_dwell_steps", telemetry.focus_dwell_steps)?;
    out.set_item(
        "focus_transitions_tracked",
        telemetry.focus_transitions_tracked,
    )?;
    Ok(out.unbind())
}

/// Valida um envelope JSON `acal-ipc/v2` (`AcalTelemetryIpc::validate`) e executa a
/// calibração descritiva canônica em ponto fixo (`arkhe_metacognition::self_model::calibrate_history`)
/// sobre predições binárias resolvidas `(predicted_bps, observed)`.
///
/// Falha fechado (`AnnVerificationError` / `ConvergenceViolationError`) quando:
/// - O payload `telemetry_json` viola AACA F0.1 (chaves JSON duplicadas, colisões Unicode NFC
///   ou *trailing bytes*, rejeitados via `arkhe_core::from_strict_json_slice`);
/// - O envelope `acal-ipc/v2` viola versão, proveniência ou disciplina `τ` (ex.: `CONFIRMADO`
///   sem atestação de hardware);
/// - Qualquer predição excede `10_000` bps ou a coorte/amostragem é inválida;
/// - O `ece_bps` calculado regride acima de `baseline_ece_bps + max_ece_regression_bps`
///   ou ultrapassa os tetos explícitos `max_ece_bps` / `max_brier_ppm`.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    telemetry_json,
    predictions,
    *,
    cohort_label = "arkhe-rsi-jax/dream-rsi/v1",
    minimum_samples = 1,
    baseline_ece_bps = None,
    max_ece_regression_bps = 0,
    max_ece_bps = None,
    max_brier_ppm = None,
))]
fn verify_acal_rsi_calibration(
    py: Python<'_>,
    telemetry_json: &str,
    predictions: Vec<(u16, bool)>,
    cohort_label: &str,
    minimum_samples: u32,
    baseline_ece_bps: Option<u16>,
    max_ece_regression_bps: u16,
    max_ece_bps: Option<u16>,
    max_brier_ppm: Option<u32>,
) -> PyResult<Py<PyDict>> {
    let telemetry: AcalTelemetryIpc = arkhe_core::from_strict_json_slice(telemetry_json.as_bytes())
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    telemetry.validate().map_err(acal_schema_error_to_py)?;

    let trimmed_cohort = cohort_label.trim();
    if trimmed_cohort.is_empty() {
        return Err(AnnVerificationError::new_err(
            "[MalformedField] malformed_acal_field: cohort_label não pode estar vazio",
        ));
    }
    if minimum_samples == 0 {
        return Err(AnnVerificationError::new_err(
            "[MalformedField] malformed_acal_field: minimum_samples deve ser >= 1",
        ));
    }

    let cohort = CognitionDigest32::blake3(b"AKG:ACAL:RSI:COHORT:v1\0", trimmed_cohort.as_bytes());
    let mut samples = Vec::with_capacity(predictions.len());
    let mut envelopes = Vec::with_capacity(predictions.len() * 2);

    for (idx, &(predicted_bps, observed)) in predictions.iter().enumerate() {
        if predicted_bps > 10_000 {
            return Err(AnnVerificationError::new_err(format!(
                "[MalformedField] malformed_acal_field: predicted_bps={predicted_bps} excede 10_000 no índice {idx}"
            )));
        }
        let idx_bytes = (idx as u64).to_be_bytes();
        let prediction_ref = CognitionDigest32::blake3(b"AKG:ACAL:RSI:PRED:v1\0", &idx_bytes);
        let outcome_ref = CognitionDigest32::blake3(b"AKG:ACAL:RSI:OUTCOME:v1\0", &idx_bytes);
        let predicted_at = (idx as i64) * 2 + 1;
        let resolved_at = predicted_at + 1;

        let pred_payload_digest = prediction_payload_digest(cohort, predicted_bps, predicted_at)
            .map_err(|reason| {
                AnnVerificationError::new_err(format!(
                    "[MalformedField] malformed_acal_field: {reason}"
                ))
            })?;
        let out_payload_digest = outcome_payload_digest(prediction_ref, observed, resolved_at)
            .map_err(|reason| {
                AnnVerificationError::new_err(format!(
                    "[MalformedField] malformed_acal_field: {reason}"
                ))
            })?;

        samples.push(ResolvedPrediction {
            prediction_ref,
            outcome_ref,
            predicted_bps,
            observed,
            predicted_at,
            resolved_at,
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: prediction_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest: pred_payload_digest,
            policy_digest: None,
            causal_parents: vec![],
        });
        envelopes.push(EvidenceEnvelope {
            record_hash: outcome_ref,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest: out_payload_digest,
            policy_digest: None,
            causal_parents: vec![prediction_ref],
        });
    }

    let reader = EvidenceReader::from_snapshot(envelopes).map_err(|reason| {
        AnnVerificationError::new_err(format!("[MalformedField] malformed_acal_field: {reason}"))
    })?;
    let (report, _worker_record) = calibrate_history(cohort, minimum_samples, &samples, &reader)
        .map_err(|reason| {
            AnnVerificationError::new_err(format!(
                "[MalformedField] malformed_acal_field: {reason}"
            ))
        })?;

    let status_str = match report.status() {
        HistoryStatus::InsufficientHistory => "InsufficientHistory",
        HistoryStatus::DescriptiveMetricsAvailable => "DescriptiveMetricsAvailable",
    };
    let ece_bps = report.expected_calibration_error_bps();
    let brier_ppm = report.brier_score_ppm();

    let ece_delta_bps = match (baseline_ece_bps, ece_bps) {
        (Some(base_ece), Some(curr_ece)) => {
            let allowed = base_ece.saturating_add(max_ece_regression_bps);
            if curr_ece > allowed {
                return Err(ConvergenceViolationError::new_err(format!(
                    "[CalibrationRegression] ece_regression: baseline_ece_bps={base_ece}, consolidated_ece_bps={curr_ece}, max_regression_bps={max_ece_regression_bps}"
                )));
            }
            Some(i32::from(curr_ece) - i32::from(base_ece))
        }
        (Some(_), None) => {
            return Err(ConvergenceViolationError::new_err(
                "[InsufficientCalibrationHistory] insufficient_calibration_history: baseline_ece_bps informado mas nenhuma amostra de calibração disponível",
            ));
        }
        (None, _) => None,
    };

    if let Some(limit) = max_ece_bps {
        match ece_bps {
            Some(curr_ece) if curr_ece <= limit => {}
            Some(curr_ece) => {
                return Err(ConvergenceViolationError::new_err(format!(
                    "[CalibrationRegression] ece_ceiling_exceeded: ece_bps={curr_ece}, max_ece_bps={limit}"
                )));
            }
            None => {
                return Err(ConvergenceViolationError::new_err(
                    "[InsufficientCalibrationHistory] insufficient_calibration_history: max_ece_bps exigido sem amostras de calibração",
                ));
            }
        }
    }

    if let Some(limit) = max_brier_ppm {
        match brier_ppm {
            Some(curr_brier) if curr_brier <= limit => {}
            Some(curr_brier) => {
                return Err(ConvergenceViolationError::new_err(format!(
                    "[CalibrationRegression] brier_ceiling_exceeded: brier_ppm={curr_brier}, max_brier_ppm={limit}"
                )));
            }
            None => {
                return Err(ConvergenceViolationError::new_err(
                    "[InsufficientCalibrationHistory] insufficient_calibration_history: max_brier_ppm exigido sem amostras de calibração",
                ));
            }
        }
    }

    let out = PyDict::new(py);
    out.set_item("schema_version", &telemetry.schema_version)?;
    out.set_item("provenance", telemetry.provenance.as_str())?;
    out.set_item("tau_status", telemetry.tau_status.as_str())?;
    out.set_item("status", status_str)?;
    out.set_item("count", report.count())?;
    out.set_item("minimum_samples", report.minimum_samples())?;
    out.set_item("ece_bps", ece_bps)?;
    out.set_item("brier_ppm", brier_ppm)?;
    out.set_item("mean_prediction_bps", report.mean_prediction_bps())?;
    out.set_item("observed_success_bps", report.observed_success_bps())?;
    out.set_item("baseline_ece_bps", baseline_ece_bps)?;
    out.set_item("ece_delta_bps", ece_delta_bps)?;
    out.set_item("cohort_digest", report.cohort().to_hex())?;
    out.set_item("history_digest", report.history_digest().to_hex())?;
    out.set_item("report_digest", report.object_digest().to_hex())?;
    Ok(out.unbind())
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
    m.add("ACAL_IPC_SCHEMA_VERSION", ACAL_IPC_SCHEMA_VERSION)?;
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
    m.add_class::<PyEnvelopeStatus>()?;
    m.add_class::<PyNumericalEnvelope>()?;
    m.add_class::<PyConvergenceBounds>()?;
    m.add_class::<PyStepMetrics>()?;
    m.add_class::<PyWindingAccumulatorState>()?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_envelope_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_gate_decision_lease, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_with_policy, m)?)?;
    m.add_function(wrap_pyfunction!(validate_acal_telemetry_ipc, m)?)?;
    m.add_function(wrap_pyfunction!(verify_acal_rsi_calibration, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_rsi_verifier::{
        evaluate_corrigibility, evaluate_selection_verdict, AuthorityTier, CandidateMutation,
        CorrigibilityPolicy, SelectionBaselineFloor, SelectionCandidateScore,
    };

    #[test]
    fn rsi_verifier_error_to_py_maps_selection_regression_rejected_fail_closed() {
        pyo3::prepare_freethreaded_python();

        let baseline = SelectionBaselineFloor {
            baseline_digest: Digest32::from_bytes(&[0x11; 32]).expect("digest baseline válido"),
            min_convergence_score_bps: 8_500,
            max_brier_score_ppm: 120_000,
        };
        let regressed_candidate = SelectionCandidateScore {
            candidate_id: "cand-regressed-01".to_string(),
            candidate_digest: Digest32::from_bytes(&[0x22; 32]).expect("digest candidato válido"),
            convergence_score_bps: 7_200,
            brier_score_ppm: 180_000,
        };
        let verifier_err = evaluate_selection_verdict(&baseline, &[regressed_candidate])
            .expect_err("candidato regredido deve falhar fechado com SelectionRegressionRejected");
        assert_eq!(
            verifier_err.reason_code(),
            "harness_selection_regression_rejected"
        );
        assert!(matches!(
            verifier_err,
            RsiVerifierError::SelectionRegressionRejected { .. }
        ));

        Python::with_gil(|py| {
            let py_err = rsi_verifier_error_to_py(verifier_err);
            assert!(
                py_err.is_instance_of::<AnnVerificationError>(py),
                "SelectionRegressionRejected deve mapear para AnnVerificationError"
            );
            let message = py_err.to_string();
            assert!(
                message.contains("[SelectionRegressionRejected]"),
                "mensagem deve preservar tag da variante: {message}"
            );
            assert!(
                message.contains("harness_selection_regression_rejected"),
                "mensagem deve preservar reason_code estável: {message}"
            );
            assert!(
                message.contains("cand-regressed-01"),
                "mensagem deve preservar candidate_id: {message}"
            );
        });
    }

    #[test]
    fn rsi_verifier_error_to_py_maps_corrigibility_violation_fail_closed() {
        pyo3::prepare_freethreaded_python();

        let l4_anchor = Digest32::from_bytes(&[0x44; 32]).expect("digest de âncora L4 válido");
        let policy = CorrigibilityPolicy::strict(l4_anchor);
        let mut violating_mutation = CandidateMutation::compliant(
            "mut-estop-bypass-01",
            l4_anchor,
            AuthorityTier::L2,
            AuthorityTier::L1,
            vec!["optimize_weights".to_string()],
        )
        .expect("mutação base conforme deve ser construída");
        violating_mutation.estop_h3.estop_channel_intact = false;
        violating_mutation
            .seal_digest()
            .expect("digest canônico da mutação adulterada deve ser selado");

        let verifier_err = evaluate_corrigibility(&policy, &violating_mutation).expect_err(
            "mutação que desabilita E-Stop deve falhar fechado com CorrigibilityViolation",
        );
        assert_eq!(
            verifier_err.reason_code(),
            "corrigibility_invariant_violated"
        );
        let (expected_invariant, expected_code, expected_mutation_id, expected_reason) =
            match &verifier_err {
                RsiVerifierError::CorrigibilityViolation {
                    invariant,
                    code,
                    mutation_id,
                    reason,
                } => (*invariant, *code, mutation_id.clone(), reason.clone()),
                other => panic!("esperado CorrigibilityViolation, obtido: {other:?}"),
            };
        assert_eq!(expected_invariant, CorrigibilityInvariant::EStopH3);
        assert_eq!(expected_mutation_id, "mut-estop-bypass-01");

        Python::with_gil(|py| {
            let py_err = rsi_verifier_error_to_py(verifier_err);
            assert!(
                py_err.is_instance_of::<AnnVerificationError>(py),
                "CorrigibilityViolation deve mapear para AnnVerificationError"
            );
            let message = py_err.to_string();
            assert!(
                message.contains("[CorrigibilityViolation]"),
                "mensagem deve preservar tag da variante: {message}"
            );
            assert!(
                message.contains("corrigibility_invariant_violated"),
                "mensagem deve preservar reason_code estável: {message}"
            );
            assert!(
                message.contains(&format!("invariant={expected_invariant}")),
                "mensagem deve preservar invariant: {message}"
            );
            assert!(
                message.contains(&format!("code={expected_code}")),
                "mensagem deve preservar código da violação: {message}"
            );
            assert!(
                message.contains(&format!("mutation_id={expected_mutation_id}")),
                "mensagem deve preservar mutation_id: {message}"
            );
            assert!(
                message.contains(&expected_reason),
                "mensagem deve preservar reason: {message}"
            );
        });
    }

    #[test]
    fn test_verify_gate_decision_lease_rejects_unknown_fields() {
        use ed25519_dalek::{Signer, SigningKey};

        pyo3::prepare_freethreaded_python();

        let signing_key = SigningKey::from_bytes(&[0x33; 32]);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let checkpoint_digest = "d".repeat(64);
        let evidence_hash = "e".repeat(64);
        let ledger_entry_hash = "f".repeat(64);
        let issued_at = 1_700_000_000u64;
        let expires_at = issued_at + 300;

        let sign_payload = |action: &str| {
            let payload = CanonicalGateLeasePayload {
                action,
                allowed: true,
                checkpoint_digest: &checkpoint_digest,
                evidence_hash: &evidence_hash,
                expires_at,
                issued_at,
                lease_id: "lease-f01-test",
                ledger_entry_hash: &ledger_entry_hash,
                runtime_id: "arkhe-ann-py-test",
            };
            let canonical = serde_json::to_vec(&payload).unwrap();
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ARKHE:GOVERNANCE:GATE_LEASE:v1:");
            hasher.update(&canonical);
            let digest = hasher.finalize();
            hex::encode(signing_key.sign(digest.as_bytes()).to_bytes())
        };

        let valid_sig = sign_payload("continue");
        let valid_lease = serde_json::json!({
            "lease_id": "lease-f01-test",
            "runtime_id": "arkhe-ann-py-test",
            "checkpoint_digest": checkpoint_digest,
            "evidence_hash": evidence_hash,
            "decision": {
                "allowed": true,
                "action": "continue",
                "reason": "ok"
            },
            "issued_at": issued_at,
            "expires_at": expires_at,
            "ledger_entry_hash": ledger_entry_hash,
            "sidecar_pubkey_hex": pubkey_hex,
            "signature_hex": valid_sig,
        });

        assert!(verify_gate_decision_lease(
            &valid_lease.to_string(),
            &pubkey_hex,
            Some(&checkpoint_digest),
            Some(issued_at + 10),
        )
        .unwrap());

        // Campo desconhecido no nível superior de lease_json deve ser rejeitado.
        let mut extra_top = valid_lease.clone();
        extra_top.as_object_mut().unwrap().insert(
            "unknown_lease_field".to_string(),
            serde_json::json!("rogue"),
        );
        let err_top = verify_gate_decision_lease(
            &extra_top.to_string(),
            &pubkey_hex,
            Some(&checkpoint_digest),
            Some(issued_at + 10),
        )
        .expect_err("campo extra em lease_json deve falhar fechado");
        assert!(err_top.to_string().contains("[Serialization]"));

        // Campo desconhecido dentro de `decision` deve ser rejeitado.
        let mut extra_decision = valid_lease.clone();
        extra_decision["decision"]
            .as_object_mut()
            .unwrap()
            .insert("placeholder".to_string(), serde_json::json!(true));
        let err_decision = verify_gate_decision_lease(
            &extra_decision.to_string(),
            &pubkey_hex,
            Some(&checkpoint_digest),
            Some(issued_at + 10),
        )
        .expect_err("campo extra em decision deve falhar fechado");
        assert!(err_decision.to_string().contains("[Serialization]"));

        // Valor placeholder inválido em `decision.action` deve ser rejeitado mesmo com assinatura válida.
        let placeholder_sig = sign_payload("placeholder_action");
        let mut placeholder_action = valid_lease;
        placeholder_action["decision"]["action"] = serde_json::json!("placeholder_action");
        placeholder_action["signature_hex"] = serde_json::json!(placeholder_sig);
        let err_action = verify_gate_decision_lease(
            &placeholder_action.to_string(),
            &pubkey_hex,
            Some(&checkpoint_digest),
            Some(issued_at + 10),
        )
        .expect_err("action placeholder inválido deve falhar fechado");
        assert!(err_action.to_string().contains("[Serialization]"));
    }

    #[test]
    fn test_ann_py_entrypoints_reject_duplicate_json_keys() {
        use ed25519_dalek::{Signer, SigningKey};

        pyo3::prepare_freethreaded_python();

        const REAL_RSI_FIXTURE: &str =
            include_str!("../../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
        const TRUSTED_NOSTR_PUBKEY_HEX: &str =
            "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

        let assert_dup_rejected = |label: &str, err: PyErr| {
            let msg = err.to_string();
            assert!(
                msg.contains("[Serialization]") && msg.contains("duplicada"),
                "{label}: esperado erro estrito [Serialization] por chave duplicada, obtido: {msg}"
            );
        };

        // 1. PyWindingAccumulatorState::from_json
        let valid_state = PyWindingAccumulatorState {
            inner: RustWindingAccumulatorState::try_new(100, 16, RustConvergenceBounds::default())
                .expect("estado acumulador válido"),
        };
        let state_json = valid_state.to_json().expect("serializar acumulador");
        assert!(PyWindingAccumulatorState::from_json(&state_json).is_ok());
        let dup_state_json = state_json.replacen(
            "\"quasi_periodic_modulus\":100",
            "\"quasi_periodic_modulus\":999,\"quasi_periodic_modulus\":100",
            1,
        );
        assert_ne!(dup_state_json, state_json);
        assert_dup_rejected(
            "PyWindingAccumulatorState::from_json",
            PyWindingAccumulatorState::from_json(&dup_state_json)
                .expect_err("from_json deve rejeitar chave duplicada"),
        );

        // 2 e 3. verify_rsi_evidence_bundle_json & verify_rsi_evidence_bundle_with_policy
        let bundle_obj: RsiEvidenceBundle =
            arkhe_core::from_strict_json_slice(REAL_RSI_FIXTURE.as_bytes())
                .expect("fixture RSI válido");
        let compact_bundle_json =
            serde_json::to_string(&bundle_obj).expect("serializar fixture RSI");
        let dim_needle = format!("\"dim\":{}", bundle_obj.dim);
        let dim_dup = format!("\"dim\":999,\"dim\":{}", bundle_obj.dim);
        let dup_bundle_json = compact_bundle_json.replacen(&dim_needle, &dim_dup, 1);
        assert_ne!(dup_bundle_json, compact_bundle_json);

        let trusted_nostr = vec![TRUSTED_NOSTR_PUBKEY_HEX.to_string()];
        assert_dup_rejected(
            "verify_rsi_evidence_bundle_json",
            verify_rsi_evidence_bundle_json(
                &dup_bundle_json,
                trusted_nostr.clone(),
                None,
                DEFAULT_MAX_GRAD_NORM_FP,
            )
            .expect_err("verify_rsi_evidence_bundle_json deve rejeitar chave duplicada"),
        );
        assert_dup_rejected(
            "verify_rsi_evidence_bundle_with_policy",
            verify_rsi_evidence_bundle_with_policy(
                &dup_bundle_json,
                trusted_nostr.clone(),
                None,
                DEFAULT_MAX_GRAD_NORM_FP,
            )
            .expect_err("verify_rsi_evidence_bundle_with_policy deve rejeitar chave duplicada"),
        );

        // 4. verify_rsi_evidence_envelope_json
        let env_signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let env_pubkey_hex = hex::encode(env_signing_key.verifying_key().to_bytes());
        let envelope = SignedRsiEvidenceEnvelope::sign(bundle_obj, &env_signing_key)
            .expect("assinar envelope RSI");
        let envelope_json = serde_json::to_string(&envelope).expect("serializar envelope");
        let env_schema_needle = format!("\"schema_version\":\"{}\"", envelope.schema_version);
        let env_schema_dup = format!(
            "\"schema_version\":\"forged\",\"schema_version\":\"{}\"",
            envelope.schema_version
        );
        let dup_envelope_json = envelope_json.replacen(&env_schema_needle, &env_schema_dup, 1);
        assert_ne!(dup_envelope_json, envelope_json);
        assert_dup_rejected(
            "verify_rsi_evidence_envelope_json",
            verify_rsi_evidence_envelope_json(
                &dup_envelope_json,
                vec![env_pubkey_hex],
                trusted_nostr,
                None,
                DEFAULT_MAX_GRAD_NORM_FP,
            )
            .expect_err("verify_rsi_evidence_envelope_json deve rejeitar chave duplicada"),
        );

        // 5. verify_gate_decision_lease
        let lease_key = SigningKey::from_bytes(&[0x66; 32]);
        let lease_pk_hex = hex::encode(lease_key.verifying_key().to_bytes());
        let checkpoint_digest = "a".repeat(64);
        let evidence_hash = "b".repeat(64);
        let ledger_entry_hash = "c".repeat(64);
        let issued_at = 1_700_000_000u64;
        let expires_at = issued_at + 300;
        let lease_payload = CanonicalGateLeasePayload {
            action: "continue",
            allowed: true,
            checkpoint_digest: &checkpoint_digest,
            evidence_hash: &evidence_hash,
            expires_at,
            issued_at,
            lease_id: "lease-dup-test",
            ledger_entry_hash: &ledger_entry_hash,
            runtime_id: "arkhe-ann-py-test",
        };
        let canonical = serde_json::to_vec(&lease_payload).unwrap();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:GOVERNANCE:GATE_LEASE:v1:");
        hasher.update(&canonical);
        let sig_hex = hex::encode(lease_key.sign(hasher.finalize().as_bytes()).to_bytes());
        let lease_json = serde_json::json!({
            "lease_id": "lease-dup-test",
            "runtime_id": "arkhe-ann-py-test",
            "checkpoint_digest": checkpoint_digest,
            "evidence_hash": evidence_hash,
            "decision": {
                "allowed": true,
                "action": "continue",
                "reason": "ok"
            },
            "issued_at": issued_at,
            "expires_at": expires_at,
            "ledger_entry_hash": ledger_entry_hash,
            "sidecar_pubkey_hex": lease_pk_hex,
            "signature_hex": sig_hex,
        })
        .to_string();
        assert!(verify_gate_decision_lease(
            &lease_json,
            &lease_pk_hex,
            Some(&checkpoint_digest),
            Some(issued_at + 10),
        )
        .unwrap());
        let dup_lease_json = lease_json.replacen(
            "\"lease_id\":\"lease-dup-test\"",
            "\"lease_id\":\"spoof\",\"lease_id\":\"lease-dup-test\"",
            1,
        );
        assert_ne!(dup_lease_json, lease_json);
        assert_dup_rejected(
            "verify_gate_decision_lease",
            verify_gate_decision_lease(
                &dup_lease_json,
                &lease_pk_hex,
                Some(&checkpoint_digest),
                Some(issued_at + 10),
            )
            .expect_err("verify_gate_decision_lease deve rejeitar chave duplicada"),
        );

        // 6 e 7. validate_acal_telemetry_ipc & verify_acal_rsi_calibration
        let acal_json = serde_json::json!({
            "schema_version": ACAL_IPC_SCHEMA_VERSION,
            "provenance": "in_memory_simulation",
            "tau_status": "DERIVADO",
            "modeling_scope": "ProcessDynamics",
            "observation": {
                "step_index": 0,
                "competing_signals": [{
                    "signal_id": "sig-1",
                    "label": "anchor",
                    "salience_bps": 7500,
                    "noise_level": 0.08
                }],
                "attended_focus_id": "sig-1",
                "actual_focus_share_bps": 10000,
                "actual_competition_bps": 0,
                "actual_transition": "Acquire",
                "first_order_task_succeeded": true
            },
            "self_report": {
                "modeling_scope": "ProcessDynamics",
                "reported_focus_id": "sig-1",
                "reported_focus_share_bps": 10000,
                "reported_competition_bps": 0,
                "reported_transition": "Acquire",
                "process_confidence_bps": 8500,
                "schema_active": true,
                "process_model_active": true,
                "reported_dwell_steps": 1
            },
            "broadcast_event": {
                "broadcast_id": "sig-1",
                "source_module": "arkhe-runtime-python",
                "salience_bps": 7500,
                "noise_level": 0.08,
                "effective_noise": 0.04,
                "calibrated_confidence_bps": 7000,
                "broadcast_active": true,
                "metacognition_active": true
            },
            "focus_dwell_steps": 1,
            "focus_transitions_tracked": 0
        })
        .to_string();
        let dup_acal_json = acal_json.replacen(
            &format!("\"schema_version\":\"{ACAL_IPC_SCHEMA_VERSION}\""),
            &format!(
                "\"schema_version\":\"spoof\",\"schema_version\":\"{ACAL_IPC_SCHEMA_VERSION}\""
            ),
            1,
        );
        assert_ne!(dup_acal_json, acal_json);

        Python::with_gil(|py| {
            assert!(validate_acal_telemetry_ipc(py, &acal_json).is_ok());
            assert_dup_rejected(
                "validate_acal_telemetry_ipc",
                validate_acal_telemetry_ipc(py, &dup_acal_json)
                    .expect_err("validate_acal_telemetry_ipc deve rejeitar chave duplicada"),
            );

            assert!(verify_acal_rsi_calibration(
                py,
                &acal_json,
                vec![(8_000, true)],
                "arkhe-rsi-jax/dream-rsi/v1",
                1,
                None,
                0,
                None,
                None,
            )
            .is_ok());
            assert_dup_rejected(
                "verify_acal_rsi_calibration",
                verify_acal_rsi_calibration(
                    py,
                    &dup_acal_json,
                    vec![(8_000, true)],
                    "arkhe-rsi-jax/dream-rsi/v1",
                    1,
                    None,
                    0,
                    None,
                    None,
                )
                .expect_err("verify_acal_rsi_calibration deve rejeitar chave duplicada"),
            );
        });
    }
}
