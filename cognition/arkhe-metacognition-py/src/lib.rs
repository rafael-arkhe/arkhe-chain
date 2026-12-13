use arkhe_metacognition::{
    compute_weights_hash as rust_compute_weights_hash, GateDecision as RustGateDecision, GateError,
    GatePolicy as RustGatePolicy, GateProposal as RustGateProposal, GateStateSnapshot,
    LedgerEntry as RustLedgerEntry, MetacognitiveGate as RustMetacognitiveGate, WeightSnapshot,
    WeightTensor, DEFAULT_ALLOWED_SCOPES, FORBIDDEN_AUTHORITY_TOKENS, REJECTED_AUTHORITY_VIOLATION,
};
use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList, PyMapping, PyString, PyTuple};
use std::collections::BTreeMap;

fn gate_error_to_py(err: GateError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn extract_non_bool_f64(obj: &Bound<'_, PyAny>, field: &str) -> PyResult<f64> {
    if obj.is_instance_of::<PyBool>() {
        return Err(PyValueError::new_err(format!(
            "invalid real number for '{field}': bool is not permitted"
        )));
    }
    obj.extract::<f64>().map_err(|_| {
        PyValueError::new_err(format!(
            "invalid real number for '{field}': expected float or int"
        ))
    })
}

fn extract_float_vec(obj: &Bound<'_, PyAny>) -> PyResult<Vec<f64>> {
    if obj.is_instance_of::<PyBool>()
        || obj.is_instance_of::<PyString>()
        || obj.is_instance_of::<PyBytes>()
    {
        return Err(PyValueError::new_err(
            "invalid weight data: scalar, str, bytes, or bool is not permitted",
        ));
    }
    let iter = obj
        .try_iter()
        .map_err(|_| PyValueError::new_err("invalid weight data: expected iterable of floats"))?;
    let mut values = Vec::new();
    for item in iter {
        let item = item?;
        if item.is_instance_of::<PyBool>() {
            return Err(PyValueError::new_err(
                "invalid weight data: boolean elements are not permitted",
            ));
        }
        let val = item.extract::<f64>().map_err(|_| {
            PyValueError::new_err("invalid weight data: non-numeric element encountered")
        })?;
        values.push(val);
    }
    Ok(values)
}

fn extract_tensor(obj: &Bound<'_, PyAny>) -> PyResult<WeightTensor> {
    if let Ok(tup) = obj.downcast::<PyTuple>() {
        if tup.len() == 2 {
            let first = tup.get_item(0)?;
            let second = tup.get_item(1)?;
            if !first.is_instance_of::<PyString>() && !first.is_instance_of::<PyBytes>() {
                if let Ok(shape) = first.extract::<Vec<usize>>() {
                    let data = extract_float_vec(&second)?;
                    return Ok(WeightTensor::new(shape, data));
                }
            }
        }
    }
    let data = extract_float_vec(obj)?;
    Ok(WeightTensor::from_vec(data))
}

fn extract_weight_snapshot(obj: &Bound<'_, PyAny>) -> PyResult<WeightSnapshot> {
    if obj.is_none()
        || obj.is_instance_of::<PyBool>()
        || obj.is_instance_of::<PyString>()
        || obj.is_instance_of::<PyBytes>()
    {
        return Err(PyValueError::new_err(
            "invalid weights: expected tensor or mapping of tensors",
        ));
    }
    if let Ok(dict) = obj.downcast::<PyDict>() {
        let mut map = BTreeMap::new();
        for (k, v) in dict.iter() {
            let key: String = k
                .extract()
                .map_err(|_| PyValueError::new_err("invalid weight mapping key: expected str"))?;
            let tensor = extract_tensor(&v)?;
            map.insert(key, tensor);
        }
        return Ok(WeightSnapshot::Mapping(map));
    }
    let tensor = extract_tensor(obj)?;
    Ok(WeightSnapshot::Array(tensor))
}

fn extract_allowed_scopes(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Vec<String>> {
    match obj {
        None => Ok(DEFAULT_ALLOWED_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect()),
        Some(val) => {
            if val.is_none() {
                return Ok(DEFAULT_ALLOWED_SCOPES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect());
            }
            if val.is_instance_of::<PyString>() || val.is_instance_of::<PyBytes>() {
                return Err(PyValueError::new_err(
                    "allowed_scopes must be an iterable of strings, not a bare string",
                ));
            }
            let iter = val.try_iter().map_err(|_| {
                PyValueError::new_err("allowed_scopes must be an iterable of strings")
            })?;
            let mut scopes = Vec::new();
            for item in iter {
                let item = item?;
                let s: String = item
                    .extract()
                    .map_err(|_| PyValueError::new_err("allowed_scopes entries must be strings"))?;
                scopes.push(s);
            }
            Ok(scopes)
        }
    }
}

#[pyclass(frozen, name = "GatePolicy")]
#[derive(Clone, Debug, PartialEq)]
pub struct PyGatePolicy {
    inner: RustGatePolicy,
}

#[pymethods]
impl PyGatePolicy {
    #[new]
    #[pyo3(signature = (
        max_delta_norm = None,
        max_budget_ratio = None,
        max_forgetting_tolerance = None,
        max_cumulative_delta_norm = None,
        allowed_scopes = None,
        delta_tolerance = None,
    ))]
    fn new(
        max_delta_norm: Option<&Bound<'_, PyAny>>,
        max_budget_ratio: Option<&Bound<'_, PyAny>>,
        max_forgetting_tolerance: Option<&Bound<'_, PyAny>>,
        max_cumulative_delta_norm: Option<&Bound<'_, PyAny>>,
        allowed_scopes: Option<&Bound<'_, PyAny>>,
        delta_tolerance: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let max_delta = match max_delta_norm {
            Some(v) => extract_non_bool_f64(v, "max_delta_norm")?,
            None => 5.0,
        };
        let max_budget = match max_budget_ratio {
            Some(v) => extract_non_bool_f64(v, "max_budget_ratio")?,
            None => 0.8,
        };
        let max_forgetting = match max_forgetting_tolerance {
            Some(v) => extract_non_bool_f64(v, "max_forgetting_tolerance")?,
            None => 0.15,
        };
        let max_cumulative = match max_cumulative_delta_norm {
            Some(v) => extract_non_bool_f64(v, "max_cumulative_delta_norm")?,
            None => 10.0,
        };
        let scopes = extract_allowed_scopes(allowed_scopes)?;
        let tol = match delta_tolerance {
            Some(v) => extract_non_bool_f64(v, "delta_tolerance")?,
            None => 1e-6,
        };
        let inner = RustGatePolicy::new(
            max_delta,
            max_budget,
            max_forgetting,
            max_cumulative,
            scopes,
            tol,
        )
        .map_err(gate_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn max_delta_norm(&self) -> f64 {
        self.inner.max_delta_norm()
    }

    #[getter]
    fn max_budget_ratio(&self) -> f64 {
        self.inner.max_budget_ratio()
    }

    #[getter]
    fn max_forgetting_tolerance(&self) -> f64 {
        self.inner.max_forgetting_tolerance()
    }

    #[getter]
    fn max_cumulative_delta_norm(&self) -> f64 {
        self.inner.max_cumulative_delta_norm()
    }

    #[getter]
    fn allowed_scopes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.inner.allowed_scopes())
    }

    #[getter]
    fn delta_tolerance(&self) -> f64 {
        self.inner.delta_tolerance()
    }

    fn to_canonical_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        let scopes = PyList::new(py, self.inner.allowed_scopes())?;
        dict.set_item("allowed_scopes", scopes)?;
        dict.set_item("delta_tolerance", self.inner.delta_tolerance())?;
        dict.set_item("max_budget_ratio", self.inner.max_budget_ratio())?;
        dict.set_item(
            "max_cumulative_delta_norm",
            self.inner.max_cumulative_delta_norm(),
        )?;
        dict.set_item("max_delta_norm", self.inner.max_delta_norm())?;
        dict.set_item(
            "max_forgetting_tolerance",
            self.inner.max_forgetting_tolerance(),
        )?;
        Ok(dict)
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "GatePolicy(max_delta_norm={}, max_budget_ratio={}, max_forgetting_tolerance={}, max_cumulative_delta_norm={}, allowed_scopes={:?}, delta_tolerance={})",
            self.inner.max_delta_norm(),
            self.inner.max_budget_ratio(),
            self.inner.max_forgetting_tolerance(),
            self.inner.max_cumulative_delta_norm(),
            self.inner.allowed_scopes(),
            self.inner.delta_tolerance(),
        )
    }
}

#[pyclass(frozen, name = "GateDecision")]
#[derive(Clone, Debug, PartialEq)]
pub struct PyGateDecision {
    inner: RustGateDecision,
}

#[pymethods]
impl PyGateDecision {
    #[getter]
    fn approved(&self) -> bool {
        self.inner.approved
    }

    #[getter]
    fn status(&self) -> &str {
        &self.inner.status
    }

    #[getter]
    fn recomputed_delta_norm(&self) -> Option<f64> {
        self.inner.recomputed_delta_norm
    }

    #[getter]
    fn model_hash_after(&self) -> Option<&str> {
        self.inner.model_hash_after.as_deref()
    }

    #[getter]
    fn proof_hash(&self) -> &str {
        &self.inner.proof_hash
    }

    fn __iter__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let pair = (self.inner.approved, self.inner.status.as_str()).into_pyobject(py)?;
        pair.into_any().call_method0("__iter__")
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "GateDecision(approved={}, status={:?}, recomputed_delta_norm={:?}, model_hash_after={:?}, proof_hash={:?})",
            self.inner.approved,
            self.inner.status,
            self.inner.recomputed_delta_norm,
            self.inner.model_hash_after,
            self.inner.proof_hash,
        )
    }
}

#[pyclass(frozen, name = "LedgerEntry")]
#[derive(Clone, Debug, PartialEq)]
pub struct PyLedgerEntry {
    inner: RustLedgerEntry,
}

#[pymethods]
impl PyLedgerEntry {
    #[getter]
    fn sequence(&self) -> u64 {
        self.inner.sequence
    }

    #[getter]
    fn proposal_id(&self) -> Option<&str> {
        self.inner.proposal_id.as_deref()
    }

    #[getter]
    fn target_scope(&self) -> Option<&str> {
        self.inner.target_scope.as_deref()
    }

    #[getter]
    fn model_hash_before(&self) -> Option<&str> {
        self.inner.model_hash_before.as_deref()
    }

    #[getter]
    fn model_hash_after(&self) -> Option<&str> {
        self.inner.model_hash_after.as_deref()
    }

    #[getter]
    fn recomputed_delta_norm(&self) -> Option<f64> {
        self.inner.recomputed_delta_norm
    }

    #[getter]
    fn approved(&self) -> bool {
        self.inner.approved
    }

    #[getter]
    fn status(&self) -> &str {
        &self.inner.status
    }

    #[getter]
    fn proof_hash(&self) -> &str {
        &self.inner.proof_hash
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "LedgerEntry(sequence={}, proposal_id={:?}, target_scope={:?}, approved={}, status={:?}, proof_hash={:?})",
            self.inner.sequence,
            self.inner.proposal_id,
            self.inner.target_scope,
            self.inner.approved,
            self.inner.status,
            self.inner.proof_hash,
        )
    }
}

#[pyclass(name = "MetacognitiveGate")]
pub struct PyMetacognitiveGate {
    inner: RustMetacognitiveGate,
}

#[pymethods]
impl PyMetacognitiveGate {
    #[new]
    #[pyo3(signature = (
        max_delta_norm = None,
        max_budget_ratio = None,
        max_forgetting_tolerance = None,
        *,
        max_cumulative_delta_norm = None,
        allowed_scopes = None,
        delta_tolerance = None,
        initial_weights = None,
        initial_model_hash = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        max_delta_norm: Option<&Bound<'_, PyAny>>,
        max_budget_ratio: Option<&Bound<'_, PyAny>>,
        max_forgetting_tolerance: Option<&Bound<'_, PyAny>>,
        max_cumulative_delta_norm: Option<&Bound<'_, PyAny>>,
        allowed_scopes: Option<&Bound<'_, PyAny>>,
        delta_tolerance: Option<&Bound<'_, PyAny>>,
        initial_weights: Option<&Bound<'_, PyAny>>,
        initial_model_hash: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let policy = PyGatePolicy::new(
            max_delta_norm,
            max_budget_ratio,
            max_forgetting_tolerance,
            max_cumulative_delta_norm,
            allowed_scopes,
            delta_tolerance,
        )?;
        let weights_snapshot = match initial_weights {
            Some(w) if !w.is_none() => Some(extract_weight_snapshot(w)?),
            _ => None,
        };
        let model_hash = match initial_model_hash {
            Some(h) if !h.is_none() => {
                let s: String = h.extract().map_err(|_| {
                    PyValueError::new_err("initial_model_hash must be a non-empty string")
                })?;
                Some(s)
            }
            _ => None,
        };
        let inner =
            RustMetacognitiveGate::with_policy(policy.inner, weights_snapshot.as_ref(), model_hash)
                .map_err(gate_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn policy(&self) -> PyGatePolicy {
        PyGatePolicy {
            inner: self.inner.policy().clone(),
        }
    }

    #[getter]
    fn max_delta_norm(&self) -> f64 {
        self.inner.max_delta_norm()
    }

    #[getter]
    fn max_budget_ratio(&self) -> f64 {
        self.inner.max_budget_ratio()
    }

    #[getter]
    fn max_forgetting_tolerance(&self) -> f64 {
        self.inner.max_forgetting_tolerance()
    }

    #[getter]
    fn max_cumulative_delta_norm(&self) -> f64 {
        self.inner.max_cumulative_delta_norm()
    }

    #[getter]
    fn allowed_scopes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.inner.allowed_scopes())
    }

    #[getter]
    fn active_model_hash(&self) -> Option<&str> {
        self.inner.active_model_hash()
    }

    #[getter]
    fn cumulative_delta_norm(&self) -> f64 {
        self.inner.cumulative_delta_norm()
    }

    #[getter]
    fn ledger<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        let entries: Vec<Py<PyLedgerEntry>> = self
            .inner
            .ledger()
            .iter()
            .cloned()
            .map(|entry| Py::new(py, PyLedgerEntry { inner: entry }))
            .collect::<PyResult<_>>()?;
        PyTuple::new(py, entries)
    }

    #[pyo3(signature = (
        proposal_id,
        delta_norm,
        budget_ratio,
        forgetting_estimate,
        weights_before = None,
        weights_after = None,
        model_hash_before = None,
        target_scope = None,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn evaluate_proposal(
        &mut self,
        proposal_id: String,
        delta_norm: f64,
        budget_ratio: f64,
        forgetting_estimate: f64,
        weights_before: Option<&Bound<'_, PyAny>>,
        weights_after: Option<&Bound<'_, PyAny>>,
        model_hash_before: Option<String>,
        target_scope: Option<String>,
    ) -> PyResult<PyGateDecision> {
        let wb = match weights_before {
            Some(w) if !w.is_none() => Some(extract_weight_snapshot(w)?),
            _ => None,
        };
        let wa = match weights_after {
            Some(w) if !w.is_none() => Some(extract_weight_snapshot(w)?),
            _ => None,
        };
        let proposal = RustGateProposal {
            proposal_id,
            delta_norm,
            budget_ratio,
            forgetting_estimate,
            weights_before: wb,
            weights_after: wa,
            model_hash_before,
            target_scope,
        };
        Ok(PyGateDecision {
            inner: self.inner.evaluate_proposal(&proposal),
        })
    }

    #[pyo3(signature = (invalid_snapshot_json, proposal_id = None, target_scope = None))]
    fn record_invalid_proposal(
        &mut self,
        invalid_snapshot_json: &str,
        proposal_id: Option<String>,
        target_scope: Option<String>,
    ) -> PyGateDecision {
        PyGateDecision {
            inner: self.inner.record_invalid_proposal(
                invalid_snapshot_json,
                proposal_id,
                target_scope,
            ),
        }
    }

    fn capture_state<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let state = self.inner.capture_state();
        let dict = PyDict::new(py);
        dict.set_item("active_model_hash", state.active_model_hash)?;
        dict.set_item("cumulative_delta_norm", state.cumulative_delta_norm)?;
        dict.set_item(
            "consumed_proposal_ids",
            PyList::new(py, state.consumed_proposal_ids)?,
        )?;
        dict.set_item(
            "superseded_hashes",
            PyList::new(py, state.superseded_hashes)?,
        )?;
        let transitions = PyList::empty(py);
        for (before, after) in state.approved_transitions {
            transitions.append(PyList::new(py, [before, after])?)?;
        }
        dict.set_item("approved_transitions", transitions)?;
        let ledger = PyList::empty(py);
        for entry in state.ledger {
            let item = PyDict::new(py);
            item.set_item("sequence", entry.sequence)?;
            item.set_item("proposal_id", entry.proposal_id)?;
            item.set_item("target_scope", entry.target_scope)?;
            item.set_item("model_hash_before", entry.model_hash_before)?;
            item.set_item("model_hash_after", entry.model_hash_after)?;
            item.set_item("recomputed_delta_norm", entry.recomputed_delta_norm)?;
            item.set_item("approved", entry.approved)?;
            item.set_item("status", entry.status)?;
            item.set_item("proof_hash", entry.proof_hash)?;
            ledger.append(item)?;
        }
        dict.set_item("ledger", ledger)?;
        Ok(dict)
    }

    fn restore_state(&mut self, state: &Bound<'_, PyAny>) -> PyResult<()> {
        let mapping = state
            .downcast::<PyMapping>()
            .map_err(|_| PyTypeError::new_err("state deve ser um mapeamento"))?;
        if mapping.contains("policy")? || mapping.contains("_policy")? {
            return Err(PyAttributeError::new_err(
                "Política de MetacognitiveGate é imutável após inicialização (MG-6)",
            ));
        }

        let active_obj = mapping.get_item("active_model_hash")?;
        let active_model_hash = if active_obj.is_none() {
            None
        } else {
            let s: String = active_obj.extract().map_err(|_| {
                PyValueError::new_err("active_model_hash inválido no estado restaurado")
            })?;
            Some(s)
        };

        let cumulative_obj = mapping.get_item("cumulative_delta_norm")?;
        let cumulative_delta_norm = extract_non_bool_f64(&cumulative_obj, "cumulative_delta_norm")?;

        let raw_consumed = mapping.get_item("consumed_proposal_ids")?;
        if raw_consumed.is_instance_of::<PyString>() || raw_consumed.is_instance_of::<PyBytes>() {
            return Err(PyValueError::new_err(
                "consumed_proposal_ids inválido no estado restaurado",
            ));
        }
        let mut consumed_proposal_ids = Vec::new();
        for item in raw_consumed.try_iter().map_err(|_| {
            PyValueError::new_err("consumed_proposal_ids inválido no estado restaurado")
        })? {
            let pid: String = item?.extract().map_err(|_| {
                PyValueError::new_err("proposal_id inválido em consumed_proposal_ids")
            })?;
            consumed_proposal_ids.push(pid);
        }

        let raw_superseded = mapping.get_item("superseded_hashes")?;
        if raw_superseded.is_instance_of::<PyString>() || raw_superseded.is_instance_of::<PyBytes>()
        {
            return Err(PyValueError::new_err(
                "superseded_hashes inválido no estado restaurado",
            ));
        }
        let mut superseded_hashes = Vec::new();
        for item in raw_superseded
            .try_iter()
            .map_err(|_| PyValueError::new_err("superseded_hashes inválido no estado restaurado"))?
        {
            let h: String = item?
                .extract()
                .map_err(|_| PyValueError::new_err("hash inválido em superseded_hashes"))?;
            superseded_hashes.push(h);
        }

        let raw_transitions = mapping.get_item("approved_transitions")?;
        if raw_transitions.is_instance_of::<PyString>()
            || raw_transitions.is_instance_of::<PyBytes>()
        {
            return Err(PyValueError::new_err(
                "approved_transitions inválido no estado restaurado",
            ));
        }
        let mut approved_transitions = Vec::new();
        for pair in raw_transitions.try_iter().map_err(|_| {
            PyValueError::new_err("approved_transitions inválido no estado restaurado")
        })? {
            let pair = pair?;
            if pair.is_instance_of::<PyString>() || pair.is_instance_of::<PyBytes>() {
                return Err(PyValueError::new_err(
                    "transição inválida em approved_transitions",
                ));
            }
            let elems: Vec<String> = pair
                .extract()
                .map_err(|_| PyValueError::new_err("transição inválida em approved_transitions"))?;
            if elems.len() != 2 {
                return Err(PyValueError::new_err(
                    "transição inválida em approved_transitions",
                ));
            }
            let mut it = elems.into_iter();
            let before = it.next().expect("checked len == 2");
            let after = it.next().expect("checked len == 2");
            approved_transitions.push((before, after));
        }

        let raw_ledger = mapping.get_item("ledger")?;
        if raw_ledger.is_instance_of::<PyString>() || raw_ledger.is_instance_of::<PyBytes>() {
            return Err(PyValueError::new_err(
                "ledger inválido no estado restaurado",
            ));
        }
        let mut ledger = Vec::new();
        for item in raw_ledger
            .try_iter()
            .map_err(|_| PyValueError::new_err("ledger inválido no estado restaurado"))?
        {
            let item = item?;
            if let Ok(entry_ref) = item.extract::<PyRef<'_, PyLedgerEntry>>() {
                ledger.push(entry_ref.inner.clone());
                continue;
            }
            let entry_map = item
                .downcast::<PyMapping>()
                .map_err(|_| PyValueError::new_err("entrada inválida no ledger restaurado"))?;
            let seq_obj = entry_map.get_item("sequence")?;
            if seq_obj.is_instance_of::<PyBool>() {
                return Err(PyValueError::new_err(
                    "sequence inválido no ledger restaurado",
                ));
            }
            let sequence: u64 = seq_obj
                .extract()
                .map_err(|_| PyValueError::new_err("sequence inválido no ledger restaurado"))?;
            let proposal_id: Option<String> = entry_map.get_item("proposal_id")?.extract()?;
            let target_scope: Option<String> = entry_map.get_item("target_scope")?.extract()?;
            let model_hash_before: Option<String> =
                entry_map.get_item("model_hash_before")?.extract()?;
            let model_hash_after: Option<String> =
                entry_map.get_item("model_hash_after")?.extract()?;
            let recomputed_obj = entry_map.get_item("recomputed_delta_norm")?;
            let recomputed_delta_norm = if recomputed_obj.is_none() {
                None
            } else {
                Some(extract_non_bool_f64(
                    &recomputed_obj,
                    "recomputed_delta_norm",
                )?)
            };
            let approved_obj = entry_map.get_item("approved")?;
            if !approved_obj.is_instance_of::<PyBool>() {
                return Err(PyValueError::new_err(
                    "approved inválido no ledger restaurado",
                ));
            }
            let approved: bool = approved_obj.extract()?;
            let status: String = entry_map
                .get_item("status")?
                .extract()
                .map_err(|_| PyValueError::new_err("status inválido no ledger restaurado"))?;
            let proof_hash: String = entry_map
                .get_item("proof_hash")?
                .extract()
                .map_err(|_| PyValueError::new_err("proof_hash inválido no ledger restaurado"))?;
            ledger.push(RustLedgerEntry {
                sequence,
                proposal_id,
                target_scope,
                model_hash_before,
                model_hash_after,
                recomputed_delta_norm,
                approved,
                status,
                proof_hash,
            });
        }

        self.inner
            .restore_state(GateStateSnapshot {
                active_model_hash,
                cumulative_delta_norm,
                consumed_proposal_ids,
                superseded_hashes,
                approved_transitions,
                ledger,
            })
            .map_err(gate_error_to_py)
    }
}

#[pyfunction]
fn compute_weights_hash(weights: &Bound<'_, PyAny>) -> PyResult<String> {
    let snapshot = extract_weight_snapshot(weights)?;
    rust_compute_weights_hash(&snapshot).map_err(gate_error_to_py)
}

#[pymodule]
fn arkhe_metacognition_py(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "DEFAULT_ALLOWED_SCOPES",
        PyTuple::new(py, DEFAULT_ALLOWED_SCOPES)?,
    )?;
    m.add("REJECTED_AUTHORITY_VIOLATION", REJECTED_AUTHORITY_VIOLATION)?;
    m.add(
        "FORBIDDEN_AUTHORITY_TOKENS",
        PyTuple::new(py, FORBIDDEN_AUTHORITY_TOKENS)?,
    )?;
    m.add_class::<PyGatePolicy>()?;
    m.add_class::<PyGateDecision>()?;
    m.add_class::<PyLedgerEntry>()?;
    m.add_class::<PyMetacognitiveGate>()?;
    m.add_function(wrap_pyfunction!(compute_weights_hash, m)?)?;
    Ok(())
}
