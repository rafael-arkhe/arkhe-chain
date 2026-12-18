//! Interface PyO3 de verificação criptográfica RSI (`arkhe-ann-spec` e `arkhe-rsi-verifier`)
//! consolidada na extensão nativa única `arkhe-native`.

#![allow(unused_variables)]

use arkhe_ann_spec::{
    ConvergenceBounds as RustConvergenceBounds, StepMetrics as RustStepMetrics,
    WindingAccumulatorState as RustWindingAccumulatorState, DEFAULT_MAX_GRAD_NORM_FP,
    FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_rsi_verifier::RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION;
use pyo3::create_exception;
use pyo3::exceptions::{PyNotImplementedError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(arkhe_native, AnnVerificationError, PyValueError);
create_exception!(
    arkhe_native,
    ConvergenceViolationError,
    AnnVerificationError
);

#[pyclass(name = "ConvergenceBounds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyConvergenceBounds {
    pub(crate) inner: RustConvergenceBounds,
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
        Err(PyNotImplementedError::new_err(
            "ConvergenceBounds ainda não implementado",
        ))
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
        Err(PyNotImplementedError::new_err(
            "ConvergenceBounds.validate ainda não implementado",
        ))
    }

    fn validate_metrics(&self, _metrics: &PyStepMetrics) -> PyResult<()> {
        Err(PyNotImplementedError::new_err(
            "ConvergenceBounds.validate_metrics ainda não implementado",
        ))
    }

    fn validate_against_policy(&self, _policy: &PyConvergenceBounds) -> PyResult<()> {
        Err(PyNotImplementedError::new_err(
            "ConvergenceBounds.validate_against_policy ainda não implementado",
        ))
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
    pub(crate) inner: RustStepMetrics,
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
    fn from_f64(_weight_norm: f64, _loss_delta: f64, _entropy: f64) -> PyResult<Self> {
        Err(PyNotImplementedError::new_err(
            "StepMetrics.from_f64 ainda não implementado",
        ))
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
    pub(crate) inner: RustWindingAccumulatorState,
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
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState ainda não implementado",
        ))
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
            .map(|d| d.to_hex())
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

    fn wind_step(&mut self, _state_delta: &[u8], _metrics: &PyStepMetrics) -> PyResult<String> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.wind_step ainda não implementado",
        ))
    }

    fn verify_state_transition(
        &self,
        _previous_hash_hex: &str,
        _delta: &[u8],
        _expected_hash_hex: &str,
        _step: u64,
        _metrics: &PyStepMetrics,
    ) -> PyResult<bool> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.verify_state_transition ainda não implementado",
        ))
    }

    fn validate(&self) -> PyResult<()> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.validate ainda não implementado",
        ))
    }

    fn validate_with_policy(&self, _policy: &PyConvergenceBounds) -> PyResult<()> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.validate_with_policy ainda não implementado",
        ))
    }

    fn to_json(&self) -> PyResult<String> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.to_json ainda não implementado",
        ))
    }

    #[staticmethod]
    fn from_json(_payload: &str) -> PyResult<Self> {
        Err(PyNotImplementedError::new_err(
            "WindingAccumulatorState.from_json ainda não implementado",
        ))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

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
    Err(PyNotImplementedError::new_err(
        "verify_rsi_evidence_bundle_json ainda não implementado",
    ))
}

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
    Err(PyNotImplementedError::new_err(
        "verify_rsi_evidence_envelope_json ainda não implementado",
    ))
}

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
    Err(PyNotImplementedError::new_err(
        "verify_gate_decision_lease ainda não implementado",
    ))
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
    Err(PyNotImplementedError::new_err(
        "verify_rsi_evidence_bundle_with_policy ainda não implementado",
    ))
}

pub(crate) fn register(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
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
