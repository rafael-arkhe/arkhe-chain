//! Extensão PyO3 unificada (`arkhe-native`) acoplada ao workspace Cargo de `arkhe-chain`.
//!
//! Consolida em um único artefato nativo:
//! - `arkhe-core`: digests BLAKE3 separados por domínio e metadados constitucionais;
//! - `arkhe-verify-core`: AKG-MMR-v2 (`arkhe-mmr`) e
//!   atestação RFC-0002 com CBOR canônico, Ed25519 e FIPS 204 ML-DSA-65;
//! - `arkhe-metacognition`: gate metacognitivo MG-1..MG-7 e hash canônico de pesos.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arkhe_core::{Digest32, CONSTITUTIONAL_MANIFEST_SHA256, CONSTITUTIONAL_MANIFEST_VERSION};
use arkhe_metacognition::{
    compute_weights_hash as rust_compute_weights_hash, GateDecision as RustGateDecision, GateError,
    GatePolicy as RustGatePolicy, GateProposal as RustGateProposal, GateStateSnapshot,
    LedgerEntry as RustLedgerEntry, MetacognitiveGate as RustMetacognitiveGate, WeightPayload,
    WeightTensor, DEFAULT_ALLOWED_SCOPES, FORBIDDEN_AUTHORITY_TOKENS, REJECTED_AUTHORITY_VIOLATION,
    REJECTED_UNVERIFIED_FORGETTING,
};
use arkhe_safety_lease_core::{
    derive_evm_proof_hash as rust_derive_evm_proof_hash,
    encode_canonical_signing_bytes_v2 as rust_encode_canonical_signing_bytes_v2, SafetyEpochLease,
    SafetyEpochLeaseVerifier as RustSafetyEpochLeaseVerifier,
    SafetyLeaseError as RustSafetyLeaseError, SharedMemoryLeaseBus as RustSharedMemoryLeaseBus,
    DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_SAFETY_LEASE_BUS_PATH, EVM_HEARTBEAT_PROOF_DOMAIN,
    GOLDEN_VECTORS_V2_JSON, SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION,
    SAFETY_LEASE_BUS_PATH_ENV,
};
use arkhe_tee::co_attestation::{
    derive_co_attestation_report_data_v1 as rust_derive_co_attestation_report_data,
    derive_co_attestation_report_data_with_domain as rust_derive_co_attestation_report_data_with_domain,
    ProofSchemeId as RustProofSchemeId, ProofSchemePolicy as RustProofSchemePolicy,
    ProofSchemeStatus as RustProofSchemeStatus, APPROVED as CO_ATTESTATION_APPROVED,
    CO_ATTESTATION_DOMAIN_V1, CO_ATTESTATION_DOMAIN_V2, PQ_STARK_DOMAIN,
    REJECTED_DEPRECATED_PROOF_SCHEME, REJECTED_INVALID_PROOF, REJECTED_INVALID_TEE_ATTESTATION,
    REJECTED_MISSING_TEE_ATTESTATION, REJECTED_UNSUPPORTED_PROOF_SCHEME,
};
use arkhe_verify_core::attestation::{self, AttestationRecord};
use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof, Mmr as RustMmrV2,
    AKG_MMR_V2_PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_ID, AKG_MMR_V2_PROFILE_VERSION,
};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyList, PyMapping, PyString, PyTuple};

// ---------------------------------------------------------------------------
// arkhe-core: BLAKE3 & domain-separated digests
// ---------------------------------------------------------------------------

#[pyfunction]
fn blake3_bytes<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let digest = blake3::hash(data);
    PyBytes::new(py, digest.as_bytes())
}

#[pyfunction]
fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

#[pyfunction]
fn domain_blake3_hex(domain: &[u8], payload: &[u8]) -> String {
    hex::encode(Digest32::blake3(domain, payload).0)
}

// ---------------------------------------------------------------------------
// arkhe-verify-core: AKG-MMR-v2 (arkhe-mmr)
// ---------------------------------------------------------------------------

fn parse_hash32(bytes: &[u8], field: &str) -> PyResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{field} deve conter exatamente 32 bytes")))
}

#[pyclass(name = "MmrV2")]
pub struct PyMmrV2 {
    inner: RustMmrV2,
}

#[pymethods]
impl PyMmrV2 {
    #[new]
    fn new() -> Self {
        Self {
            inner: RustMmrV2::new(),
        }
    }

    fn append(&mut self, leaf: &[u8]) -> PyResult<u64> {
        Ok(self.inner.append_bytes(leaf))
    }

    #[getter]
    fn leaf_count(&self) -> u64 {
        self.inner.leaf_count()
    }

    fn root<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.root())
    }

    fn root_hex(&self) -> String {
        hex::encode(self.inner.root())
    }

    fn peaks<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for peak in self.inner.peaks() {
            out.append(PyBytes::new(py, &peak))?;
        }
        Ok(out)
    }

    fn inclusion_proof<'py>(
        &self,
        py: Python<'py>,
        leaf_index: usize,
    ) -> PyResult<Bound<'py, PyDict>> {
        let proof = self
            .inner
            .generate_proof(leaf_index)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let d = PyDict::new(py);
        d.set_item("profile", &proof.profile)?;
        d.set_item("leaf_index", proof.leaf_index)?;
        d.set_item("total_leaves", proof.total_leaves)?;
        let hashes = PyList::new(py, proof.hashes_hex())?;
        let directions = PyList::new(py, &proof.directions)?;
        d.set_item("hashes", hashes)?;
        d.set_item("directions", directions)?;
        Ok(d)
    }
}

fn parse_hex_vec(obj: &Bound<'_, PyAny>, field: &str) -> PyResult<Vec<[u8; 32]>> {
    let items: Vec<String> = obj
        .extract()
        .map_err(|_| PyValueError::new_err(format!("{field} deve ser lista de hashes hex")))?;
    let mut out = Vec::with_capacity(items.len());
    for h in items {
        let raw = hex::decode(&h)
            .map_err(|e| PyValueError::new_err(format!("hex inválido em {field}: {e}")))?;
        out.push(parse_hash32(&raw, field)?);
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (leaf, leaf_index, total_leaves, hashes, directions, expected_root_hex, profile=None))]
fn verify_mmr_v2_inclusion(
    leaf: &[u8],
    leaf_index: u64,
    total_leaves: u64,
    hashes: &Bound<'_, PyAny>,
    directions: Vec<String>,
    expected_root_hex: &str,
    profile: Option<String>,
) -> PyResult<bool> {
    let expected_raw = hex::decode(expected_root_hex)
        .map_err(|e| PyValueError::new_err(format!("expected_root_hex inválido: {e}")))?;
    let proof = InclusionProof {
        profile: profile.unwrap_or_else(|| AKG_MMR_V2_PROFILE_ID.to_string()),
        leaf_index,
        total_leaves,
        hashes: parse_hex_vec(hashes, "hashes")?,
        directions,
    };
    let expected_root = parse_hash32(&expected_raw, "expected_root")?;
    Ok(verify_inclusion_proof_bytes_checked(leaf, &proof, &expected_root).is_ok())
}

// ---------------------------------------------------------------------------
// arkhe-verify-core: RFC-0002 Attestation, Ed25519 & ML-DSA-65
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_record(
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> AttestationRecord {
    AttestationRecord {
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
        signature_algorithm,
        signer_public_key,
        signature,
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    }
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
#[allow(clippy::too_many_arguments)]
fn encode_attestation_cbor<'py>(
    py: Python<'py>,
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> Bound<'py, PyBytes> {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
        signature_algorithm,
        signer_public_key,
        signature,
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
    PyBytes::new(py, &rec.to_canonical_cbor())
}

#[pyfunction]
fn decode_attestation_cbor(data: &[u8]) -> PyResult<String> {
    let rec = AttestationRecord::from_canonical_cbor(data)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&rec).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
#[allow(clippy::too_many_arguments)]
fn attestation_digest(
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> String {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
        signature_algorithm,
        signer_public_key,
        signature,
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
    hex::encode(rec.compute_digest().0)
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
#[allow(clippy::too_many_arguments)]
fn attestation_signing_message<'py>(
    py: Python<'py>,
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> Bound<'py, PyBytes> {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
        signature_algorithm,
        signer_public_key,
        signature,
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
    PyBytes::new(py, &rec.signing_message())
}

#[pyfunction]
fn generate_ed25519_keypair<'py>(
    py: Python<'py>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, sk) = attestation::generate_ed25519_keypair()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk)))
}

#[pyfunction]
fn derive_ed25519_public_key<'py>(
    py: Python<'py>,
    secret_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = attestation::derive_ed25519_public_key(secret_key)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &pk))
}

#[pyfunction]
fn sign_ed25519<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = attestation::sign_ed25519(secret_key, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(signature = (public_key, message, signature, trusted_keys))]
fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: Vec<Vec<u8>>,
) -> bool {
    attestation::verify_ed25519(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn generate_mldsa65_keypair<'py>(
    py: Python<'py>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, sk) = attestation::generate_mldsa65_keypair()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk)))
}

#[pyfunction]
fn sign_mldsa65<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = attestation::sign_mldsa65(secret_key, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(signature = (public_key, message, signature, trusted_keys))]
fn verify_mldsa65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: Vec<Vec<u8>>,
) -> bool {
    attestation::verify_mldsa65(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn canonicalize_rfc0002_object<'py>(
    py: Python<'py>,
    object_type: &str,
    json_str: &str,
) -> PyResult<(Bound<'py, PyBytes>, String, Bound<'py, PyBytes>)> {
    let parsed: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (cbor, digest, sig_msg) = attestation::canonicalize_rfc0002_object(object_type, &parsed)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((
        PyBytes::new(py, &cbor),
        hex::encode(digest.0),
        PyBytes::new(py, &sig_msg),
    ))
}

#[pyfunction]
#[pyo3(signature = (case_json, trusted_keys=None))]
fn evaluate_rfc0002_conformance(
    case_json: &str,
    trusted_keys: Option<Vec<Vec<u8>>>,
) -> PyResult<String> {
    let parsed: serde_json::Value =
        serde_json::from_str(case_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let keys = trusted_keys.unwrap_or_default();
    attestation::evaluate_rfc0002_conformance(&parsed, &keys)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

// ---------------------------------------------------------------------------
// arkhe-metacognition: MG-1..MG-7
// ---------------------------------------------------------------------------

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

fn extract_nested_tensor(obj: &Bound<'_, PyAny>) -> PyResult<WeightTensor> {
    if obj.is_instance_of::<PyBool>()
        || obj.is_instance_of::<PyString>()
        || obj.is_instance_of::<PyBytes>()
    {
        return Err(PyValueError::new_err(
            "invalid weight data: scalar, str, bytes, or bool is not permitted",
        ));
    }

    // Suporte direto a arrays NumPy ou objetos compatíveis com `.shape` + `.reshape((-1,)).tolist()`.
    if let (Ok(shape_attr), Ok(reshape_fn)) = (obj.getattr("shape"), obj.getattr("reshape")) {
        if let Ok(dtype_attr) = obj.getattr("dtype") {
            if let Ok(kind_attr) = dtype_attr.getattr("kind") {
                if let Ok(kind_str) = kind_attr.extract::<String>() {
                    if kind_str == "b" {
                        return Err(PyValueError::new_err(
                            "invalid weight data: boolean elements are not permitted",
                        ));
                    }
                }
            }
        }
        let shape: Vec<usize> = shape_attr.extract().map_err(|_| {
            PyValueError::new_err("invalid weight shape: expected sequence of non-negative ints")
        })?;
        let flat_arr = reshape_fn.call1(((-1i32,),))?;
        let flat_list = flat_arr.call_method0("tolist")?;
        let data = extract_float_vec(&flat_list)?;
        return Ok(WeightTensor::with_shape(shape, data));
    }

    let items: Vec<Bound<'_, PyAny>> = obj
        .try_iter()
        .map_err(|_| PyValueError::new_err("invalid weight data: expected iterable of floats"))?
        .collect::<PyResult<_>>()?;
    if items.is_empty() {
        return Ok(WeightTensor::with_shape(vec![0], Vec::new()));
    }

    // Se o primeiro elemento for iterável (e não str/bytes/bool), extrai recursivamente preservando shape.
    let first = &items[0];
    if !first.is_instance_of::<PyBool>()
        && !first.is_instance_of::<PyString>()
        && !first.is_instance_of::<PyBytes>()
        && first.try_iter().is_ok()
    {
        let mut expected_sub_shape: Option<Vec<usize>> = None;
        let mut flat_data = Vec::new();
        for item in &items {
            let sub = extract_nested_tensor(item)?;
            match &expected_sub_shape {
                None => expected_sub_shape = Some(sub.shape.clone()),
                Some(prev) if prev != &sub.shape => {
                    return Err(PyValueError::new_err(
                        "invalid weight data: ragged nested sequences are not permitted",
                    ));
                }
                _ => {}
            }
            flat_data.extend(sub.data);
        }
        let mut shape = vec![items.len()];
        if let Some(sub_shape) = expected_sub_shape {
            shape.extend(sub_shape);
        }
        return Ok(WeightTensor::with_shape(shape, flat_data));
    }

    let mut data = Vec::with_capacity(items.len());
    for item in items {
        if item.is_instance_of::<PyBool>() {
            return Err(PyValueError::new_err(
                "invalid weight data: boolean elements are not permitted",
            ));
        }
        let val = item.extract::<f64>().map_err(|_| {
            PyValueError::new_err("invalid weight data: non-numeric element encountered")
        })?;
        data.push(val);
    }
    Ok(WeightTensor::from_vec(data))
}

fn extract_tensor_vec(obj: &Bound<'_, PyAny>) -> PyResult<WeightTensor> {
    if let Ok(tup) = obj.downcast::<PyTuple>() {
        if tup.len() == 2 {
            let first = tup.get_item(0)?;
            let second = tup.get_item(1)?;
            if !first.is_instance_of::<PyString>() && !first.is_instance_of::<PyBytes>() {
                if let Ok(shape) = first.extract::<Vec<usize>>() {
                    let data = extract_float_vec(&second)?;
                    return Ok(WeightTensor::with_shape(shape, data));
                }
            }
        }
    }
    extract_nested_tensor(obj)
}

fn extract_weight_payload(obj: &Bound<'_, PyAny>) -> PyResult<WeightPayload> {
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
            let tensor = extract_tensor_vec(&v)?;
            map.insert(key, tensor);
        }
        return Ok(WeightPayload::Map(map));
    }
    let tensor = extract_tensor_vec(obj)?;
    Ok(WeightPayload::Vector {
        shape: tensor.shape,
        data: tensor.data,
    })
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
            tol,
            scopes,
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
    fn sequence(&self) -> usize {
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
            Some(w) if !w.is_none() => Some(extract_weight_payload(w)?),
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
        verified_forgetting_estimate = None,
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
        verified_forgetting_estimate: Option<f64>,
    ) -> PyResult<PyGateDecision> {
        let wb = match weights_before {
            Some(w) if !w.is_none() => Some(extract_weight_payload(w)?),
            _ => None,
        };
        let wa = match weights_after {
            Some(w) if !w.is_none() => Some(extract_weight_payload(w)?),
            _ => None,
        };
        let proposal = RustGateProposal {
            proposal_id,
            delta_norm,
            budget_ratio,
            forgetting_estimate,
            verified_forgetting_estimate,
            weights_before: wb,
            weights_after: wa,
            model_hash_before,
            target_scope,
            alignment_metrics: None,
            goal_drift_e6: None,
            preference_consistency: None,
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
                proposal_id.as_deref(),
                target_scope.as_deref(),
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
            let sequence: usize = seq_obj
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
    let payload = extract_weight_payload(weights)?;
    rust_compute_weights_hash(&payload).map_err(gate_error_to_py)
}

// ---------------------------------------------------------------------------
// arkhe-tee: Co-atestação TEE multi-esquema (BN254, BLS12-381, PQ STARK)
// ---------------------------------------------------------------------------

#[pyfunction]
fn derive_co_attestation_report_data<'py>(
    py: Python<'py>,
    scheme_id: &str,
    action_digest: &[u8],
    proof_digest: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = parse_hash32(action_digest, "action_digest")?;
    let proof = parse_hash32(proof_digest, "proof_digest")?;
    let rd = rust_derive_co_attestation_report_data(scheme, &action, &proof);
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn derive_co_attestation_report_data_with_domain<'py>(
    py: Python<'py>,
    domain: &[u8],
    scheme_id: &str,
    action_digest: &[u8],
    proof_digest: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = parse_hash32(action_digest, "action_digest")?;
    let proof = parse_hash32(proof_digest, "proof_digest")?;
    let rd = rust_derive_co_attestation_report_data_with_domain(domain, scheme, &action, &proof);
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn validate_proof_scheme_policy(
    scheme_id: &str,
    status: &str,
    sunset_timestamp: u64,
    requires_tee_co_attestation: bool,
) -> PyResult<()> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let st = RustProofSchemeStatus::from_str(status)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    RustProofSchemePolicy::new(scheme, st, sunset_timestamp, requires_tee_co_attestation)
        .map(|_| ())
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn evaluate_proof_scheme_policy(
    scheme_id: &str,
    status: &str,
    sunset_timestamp: u64,
    requires_tee_co_attestation: bool,
    now_secs: u64,
) -> PyResult<(bool, &'static str)> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let st = RustProofSchemeStatus::from_str(status)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let policy =
        RustProofSchemePolicy::new(scheme, st, sunset_timestamp, requires_tee_co_attestation)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(policy.evaluate(now_secs))
}

// ---------------------------------------------------------------------------
// arkhe-safety-lease-core: SafetyEpochLease v2, SharedMemoryLeaseBus & DITL
// ---------------------------------------------------------------------------

pub const AUTHORITY_TOKEN_DOMAIN: &[u8] = b"ARKHE:SAFETY:AUTHORITY_TOKEN:v1\0";
pub const DITL_APPROVAL_DOMAIN: &[u8] = b"ARKHE:SAFETY:DITL_APPROVAL:v1\0";

pyo3::create_exception!(_native, PySafetyLeaseError, PyValueError);

fn safety_lease_err_to_py(err: RustSafetyLeaseError) -> PyErr {
    PySafetyLeaseError::new_err(err.to_string())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_ed25519_verifying_key_hex(raw_hex: &str, field: &str) -> PyResult<VerifyingKey> {
    let trimmed = raw_hex.trim().strip_prefix("0x").unwrap_or(raw_hex.trim());
    let bytes = hex::decode(trimmed)
        .map_err(|e| PySafetyLeaseError::new_err(format!("{field}: hex inválido ({e})")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        PySafetyLeaseError::new_err(format!("{field}: chave pública Ed25519 deve ter 32 bytes"))
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| PySafetyLeaseError::new_err(format!("{field}: chave Ed25519 inválida ({e})")))
}

fn parse_ed25519_signing_key_hex(raw_hex: &str, field: &str) -> PyResult<SigningKey> {
    let trimmed = raw_hex.trim().strip_prefix("0x").unwrap_or(raw_hex.trim());
    let bytes = hex::decode(trimmed)
        .map_err(|e| PySafetyLeaseError::new_err(format!("{field}: hex inválido ({e})")))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        PySafetyLeaseError::new_err(format!("{field}: chave secreta Ed25519 deve ter 32 bytes"))
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

fn parse_ed25519_signature_hex(raw_hex: &str, field: &str) -> PyResult<Ed25519Signature> {
    let trimmed = raw_hex.trim().strip_prefix("0x").unwrap_or(raw_hex.trim());
    let bytes = hex::decode(trimmed)
        .map_err(|e| PySafetyLeaseError::new_err(format!("{field}: hex inválido ({e})")))?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| {
        PySafetyLeaseError::new_err(format!("{field}: assinatura Ed25519 deve ter 64 bytes"))
    })?;
    Ok(Ed25519Signature::from_bytes(&arr))
}

fn encode_authority_token_signing_bytes_internal(
    token_id: &str,
    subject_did: &str,
    capability_scope: &str,
    epoch_id: u64,
    issued_at_unix_secs: u64,
    ttl_secs: u64,
    stage_ceiling: u8,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        AUTHORITY_TOKEN_DOMAIN.len()
            + 4 * 3
            + token_id.len()
            + subject_did.len()
            + capability_scope.len()
            + 8 * 3
            + 1,
    );
    buf.extend_from_slice(AUTHORITY_TOKEN_DOMAIN);
    buf.extend_from_slice(&(token_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(token_id.as_bytes());
    buf.extend_from_slice(&(subject_did.len() as u32).to_le_bytes());
    buf.extend_from_slice(subject_did.as_bytes());
    buf.extend_from_slice(&(capability_scope.len() as u32).to_le_bytes());
    buf.extend_from_slice(capability_scope.as_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&issued_at_unix_secs.to_le_bytes());
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf.push(stage_ceiling);
    buf
}

fn encode_ditl_approval_signing_bytes_internal(
    token_id: &str,
    operation_id: &str,
    epoch_id: u64,
    key_id: &str,
    approved_at_unix_secs: u64,
    ttl_secs: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DITL_APPROVAL_DOMAIN.len()
            + 4 * 3
            + token_id.len()
            + operation_id.len()
            + key_id.len()
            + 8 * 3,
    );
    buf.extend_from_slice(DITL_APPROVAL_DOMAIN);
    buf.extend_from_slice(&(token_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(token_id.as_bytes());
    buf.extend_from_slice(&(operation_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(operation_id.as_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&(key_id.len() as u32).to_le_bytes());
    buf.extend_from_slice(key_id.as_bytes());
    buf.extend_from_slice(&approved_at_unix_secs.to_le_bytes());
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DitlApprovalEnvelope {
    token_id: String,
    operation_id: String,
    epoch_id: u64,
    key_id: String,
    verifying_key_hex: String,
    approved_at_unix_secs: u64,
    ttl_secs: u64,
    signature_hex: String,
}

fn lease_to_py_dict<'py>(
    py: Python<'py>,
    lease: &SafetyEpochLease,
) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("version", lease.version)?;
    d.set_item("epoch_id", lease.epoch_id)?;
    d.set_item("juno_block_height", lease.juno_block_height)?;
    d.set_item("juno_block_time_secs", lease.juno_block_time_secs)?;
    d.set_item("juno_block_hash", &lease.juno_block_hash)?;
    d.set_item("evm_proof_hash", &lease.evm_proof_hash)?;
    d.set_item("global_estop", lease.global_estop)?;
    d.set_item("safety_veto_active", lease.safety_veto_active)?;
    d.set_item("local_estop_revoked", lease.local_estop_revoked)?;
    d.set_item("revocation_reason", lease.revocation_reason.as_deref())?;
    d.set_item("issued_at_unix_secs", lease.issued_at_unix_secs)?;
    d.set_item("ttl_secs", lease.ttl_secs)?;
    d.set_item("max_clock_skew_secs", lease.max_clock_skew_secs)?;
    d.set_item("threshold", lease.threshold)?;
    Ok(d)
}

#[pyfunction]
fn derive_evm_proof_hash(
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> String {
    hex::encode(rust_derive_evm_proof_hash(
        juno_block_height,
        juno_block_time_secs,
        juno_block_hash,
    ))
}

#[pyfunction]
#[pyo3(signature = (
    version,
    epoch_id,
    juno_block_height,
    juno_block_time_secs,
    juno_block_hash,
    evm_proof_hash,
    global_estop,
    safety_veto_active,
    local_estop_revoked,
    revocation_reason,
    issued_at_unix_secs,
    ttl_secs,
    max_clock_skew_secs,
    threshold
))]
#[allow(clippy::too_many_arguments)]
fn encode_canonical_signing_bytes_v2<'py>(
    py: Python<'py>,
    version: u32,
    epoch_id: u64,
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
    evm_proof_hash: &str,
    global_estop: bool,
    safety_veto_active: bool,
    local_estop_revoked: bool,
    revocation_reason: Option<&str>,
    issued_at_unix_secs: u64,
    ttl_secs: u64,
    max_clock_skew_secs: u64,
    threshold: u32,
) -> Bound<'py, PyBytes> {
    let bytes = rust_encode_canonical_signing_bytes_v2(
        version,
        epoch_id,
        juno_block_height,
        juno_block_time_secs,
        juno_block_hash,
        evm_proof_hash,
        global_estop,
        safety_veto_active,
        local_estop_revoked,
        revocation_reason,
        issued_at_unix_secs,
        ttl_secs,
        max_clock_skew_secs,
        threshold,
    );
    PyBytes::new(py, &bytes)
}

#[pyfunction]
fn sign_safety_lease_v2(lease_json: &str, key_id: &str, secret_key_hex: &str) -> PyResult<String> {
    if key_id.trim().is_empty() {
        return Err(PySafetyLeaseError::new_err("key_id deve ser não vazio"));
    }
    let sk = parse_ed25519_signing_key_hex(secret_key_hex, "secret_key_hex")?;
    let mut lease: SafetyEpochLease = serde_json::from_str(lease_json)
        .map_err(|e| PySafetyLeaseError::new_err(format!("lease_json inválido: {e}")))?;
    lease.sign_with(key_id, &sk);
    serde_json::to_string(&lease)
        .map_err(|e| PySafetyLeaseError::new_err(format!("falha ao serializar lease: {e}")))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn encode_authority_token_signing_bytes<'py>(
    py: Python<'py>,
    token_id: &str,
    subject_did: &str,
    capability_scope: &str,
    epoch_id: u64,
    issued_at_unix_secs: u64,
    ttl_secs: u64,
    stage_ceiling: u8,
) -> Bound<'py, PyBytes> {
    let bytes = encode_authority_token_signing_bytes_internal(
        token_id,
        subject_did,
        capability_scope,
        epoch_id,
        issued_at_unix_secs,
        ttl_secs,
        stage_ceiling,
    );
    PyBytes::new(py, &bytes)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn sign_authority_token(
    token_id: &str,
    subject_did: &str,
    capability_scope: &str,
    epoch_id: u64,
    issued_at_unix_secs: u64,
    ttl_secs: u64,
    stage_ceiling: u8,
    secret_key_hex: &str,
) -> PyResult<String> {
    if token_id.trim().is_empty()
        || subject_did.trim().is_empty()
        || capability_scope.trim().is_empty()
        || capability_scope.trim() == "*"
    {
        return Err(PySafetyLeaseError::new_err(
            "campos de AuthorityToken inválidos ou escopo curinga proibido",
        ));
    }
    if ttl_secs == 0 {
        return Err(PySafetyLeaseError::new_err("ttl_secs deve ser > 0"));
    }
    let sk = parse_ed25519_signing_key_hex(secret_key_hex, "secret_key_hex")?;
    let payload = encode_authority_token_signing_bytes_internal(
        token_id,
        subject_did,
        capability_scope,
        epoch_id,
        issued_at_unix_secs,
        ttl_secs,
        stage_ceiling,
    );
    let sig = sk.sign(&payload);
    Ok(hex::encode(sig.to_bytes()))
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn encode_ditl_approval_signing_bytes<'py>(
    py: Python<'py>,
    token_id: &str,
    operation_id: &str,
    epoch_id: u64,
    key_id: &str,
    approved_at_unix_secs: u64,
    ttl_secs: u64,
) -> Bound<'py, PyBytes> {
    let bytes = encode_ditl_approval_signing_bytes_internal(
        token_id,
        operation_id,
        epoch_id,
        key_id,
        approved_at_unix_secs,
        ttl_secs,
    );
    PyBytes::new(py, &bytes)
}

#[pyfunction]
#[pyo3(signature = (token_id, operation_id, epoch_id, key_id, secret_key_hex, approved_at_unix_secs, ttl_secs=30))]
#[allow(clippy::too_many_arguments)]
fn sign_ditl_approval(
    token_id: &str,
    operation_id: &str,
    epoch_id: u64,
    key_id: &str,
    secret_key_hex: &str,
    approved_at_unix_secs: u64,
    ttl_secs: u64,
) -> PyResult<String> {
    if token_id.trim().is_empty() || operation_id.trim().is_empty() || key_id.trim().is_empty() {
        return Err(PySafetyLeaseError::new_err(
            "token_id, operation_id e key_id devem ser não vazios",
        ));
    }
    if ttl_secs == 0 {
        return Err(PySafetyLeaseError::new_err("ttl_secs deve ser > 0"));
    }
    let sk = parse_ed25519_signing_key_hex(secret_key_hex, "secret_key_hex")?;
    let payload = encode_ditl_approval_signing_bytes_internal(
        token_id,
        operation_id,
        epoch_id,
        key_id,
        approved_at_unix_secs,
        ttl_secs,
    );
    let sig = sk.sign(&payload);
    let envelope = DitlApprovalEnvelope {
        token_id: token_id.to_string(),
        operation_id: operation_id.to_string(),
        epoch_id,
        key_id: key_id.to_string(),
        verifying_key_hex: hex::encode(sk.verifying_key().as_bytes()),
        approved_at_unix_secs,
        ttl_secs,
        signature_hex: hex::encode(sig.to_bytes()),
    };
    serde_json::to_string(&envelope)
        .map_err(|e| PySafetyLeaseError::new_err(format!("falha ao serializar envelope DITL: {e}")))
}

#[pyclass(name = "SharedMemoryLeaseBus")]
#[derive(Clone)]
pub struct PySharedMemoryLeaseBus {
    inner: RustSharedMemoryLeaseBus,
}

#[pymethods]
impl PySharedMemoryLeaseBus {
    #[new]
    fn new(path: &str) -> PyResult<Self> {
        if path.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "caminho de SharedMemoryLeaseBus deve ser não vazio",
            ));
        }
        Ok(Self {
            inner: RustSharedMemoryLeaseBus::new(path),
        })
    }

    #[staticmethod]
    fn from_env() -> Option<Self> {
        RustSharedMemoryLeaseBus::from_env().map(|inner| Self { inner })
    }

    #[getter]
    fn path(&self) -> String {
        self.inner.path().to_string_lossy().into_owned()
    }

    fn write_lease_json(&self, lease_json: &str) -> PyResult<()> {
        let lease: SafetyEpochLease = serde_json::from_str(lease_json)
            .map_err(|e| PySafetyLeaseError::new_err(format!("lease_json inválido: {e}")))?;
        self.inner
            .write_lease(&lease)
            .map_err(safety_lease_err_to_py)
    }

    fn read_lease_json(&self) -> PyResult<String> {
        let lease = self.inner.read_lease().map_err(safety_lease_err_to_py)?;
        serde_json::to_string(&lease)
            .map_err(|e| PySafetyLeaseError::new_err(format!("falha ao serializar lease: {e}")))
    }

    fn invalidate_local(&self, reason: &str) -> PyResult<()> {
        let trimmed = reason.trim();
        let effective = if trimmed.is_empty() {
            "local_estop"
        } else {
            trimmed
        };
        self.inner
            .invalidate_local(effective)
            .map_err(safety_lease_err_to_py)
    }
}

#[pyclass(name = "SafetyLeaseVerifier")]
pub struct PySafetyLeaseVerifier {
    inner: RustSafetyEpochLeaseVerifier,
    trusted_keys: HashMap<String, VerifyingKey>,
    consumed_ditl_approvals: Mutex<HashSet<(String, String, u64)>>,
}

impl PySafetyLeaseVerifier {
    fn from_trusted_map(
        trusted_keys: HashMap<String, VerifyingKey>,
        min_threshold: u32,
        bus_path: Option<String>,
    ) -> PyResult<Self> {
        if trusted_keys.is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "SafetyLeaseVerifier exige ao menos uma chave confiável",
            ));
        }
        let mut inner =
            RustSafetyEpochLeaseVerifier::new(trusted_keys.clone(), min_threshold.max(1));
        if let Some(path) = bus_path {
            if path.trim().is_empty() {
                return Err(PySafetyLeaseError::new_err(
                    "bus_path não pode ser string vazia",
                ));
            }
            inner = inner.with_bus(RustSharedMemoryLeaseBus::new(path));
        }
        Ok(Self {
            inner,
            trusted_keys,
            consumed_ditl_approvals: Mutex::new(HashSet::new()),
        })
    }

    fn verify_lease_json_at_internal(
        &self,
        lease_json: &str,
        now_unix_secs: Option<u64>,
    ) -> Result<SafetyEpochLease, RustSafetyLeaseError> {
        let lease: SafetyEpochLease = serde_json::from_str(lease_json)
            .map_err(|e| RustSafetyLeaseError::Corrupted(e.to_string()))?;
        let now = now_unix_secs.unwrap_or_else(current_unix_secs);
        self.inner.verify_lease_at(&lease, now, Instant::now())?;
        Ok(lease)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_authority_token_internal(
        &self,
        token_id: &str,
        subject_did: &str,
        capability_scope: &str,
        epoch_id: u64,
        issued_at_unix_secs: u64,
        ttl_secs: u64,
        stage_ceiling: u8,
        key_id: &str,
        signature_hex: &str,
        required_scope: &str,
        now_unix_secs: Option<u64>,
    ) -> PyResult<()> {
        if token_id.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: token_id vazio",
            ));
        }
        if subject_did.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: subject_did vazio",
            ));
        }
        if capability_scope.trim().is_empty() || capability_scope.trim() == "*" {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: capability_scope vazio ou curinga proibido",
            ));
        }
        if required_scope.trim().is_empty() || required_scope.trim() == "*" {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: required_scope vazio ou curinga proibido",
            ));
        }
        if capability_scope != required_scope {
            return Err(PySafetyLeaseError::new_err(format!(
                "authority_token_scope_mismatch: required='{required_scope}', got='{capability_scope}'"
            )));
        }
        if ttl_secs == 0 {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_expired: ttl_secs deve ser > 0",
            ));
        }
        let now = now_unix_secs.unwrap_or_else(current_unix_secs);
        if now.saturating_add(DEFAULT_MAX_CLOCK_SKEW_SECS) < issued_at_unix_secs {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: emitido no futuro além da tolerância de relógio",
            ));
        }
        if now >= issued_at_unix_secs.saturating_add(ttl_secs) {
            return Err(PySafetyLeaseError::new_err(format!(
                "authority_token_expired: token '{token_id}' expirado"
            )));
        }
        if key_id.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "authority_token_invalid: key_id ausente",
            ));
        }
        let trusted_vk = self.trusted_keys.get(key_id).ok_or_else(|| {
            PySafetyLeaseError::new_err(format!(
                "authority_token_unknown_key: key_id desconhecido '{key_id}'"
            ))
        })?;
        let signature = parse_ed25519_signature_hex(signature_hex, "signature_hex")?;
        let payload = encode_authority_token_signing_bytes_internal(
            token_id,
            subject_did,
            capability_scope,
            epoch_id,
            issued_at_unix_secs,
            ttl_secs,
            stage_ceiling,
        );
        trusted_vk.verify_strict(&payload, &signature).map_err(|e| {
            PySafetyLeaseError::new_err(format!(
                "authority_token_invalid_signature: assinatura Ed25519 inválida ({e})"
            ))
        })
    }

    fn verify_ditl_approval_internal(
        &self,
        envelope_json: &str,
        expected_token_id: &str,
        expected_operation_id: &str,
        expected_epoch_id: u64,
        now_unix_secs: Option<u64>,
    ) -> PyResult<String> {
        if expected_token_id.trim().is_empty() || expected_operation_id.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_invalid: expected_token_id e expected_operation_id devem ser não vazios",
            ));
        }
        let envelope: DitlApprovalEnvelope = serde_json::from_str(envelope_json).map_err(|e| {
            PySafetyLeaseError::new_err(format!(
                "ditl_approval_invalid: envelope JSON malformado ({e})"
            ))
        })?;
        if envelope.token_id != expected_token_id {
            return Err(PySafetyLeaseError::new_err(format!(
                "ditl_approval_binding_mismatch: token_id esperado='{}', recebido='{}'",
                expected_token_id, envelope.token_id
            )));
        }
        if envelope.operation_id != expected_operation_id {
            return Err(PySafetyLeaseError::new_err(format!(
                "ditl_approval_binding_mismatch: operation_id esperado='{}', recebido='{}'",
                expected_operation_id, envelope.operation_id
            )));
        }
        if envelope.epoch_id != expected_epoch_id {
            return Err(PySafetyLeaseError::new_err(format!(
                "ditl_approval_binding_mismatch: epoch_id esperado={}, recebido={}",
                expected_epoch_id, envelope.epoch_id
            )));
        }
        if envelope.ttl_secs == 0 {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_expired: ttl_secs deve ser > 0",
            ));
        }
        let now = now_unix_secs.unwrap_or_else(current_unix_secs);
        if now.saturating_add(DEFAULT_MAX_CLOCK_SKEW_SECS) < envelope.approved_at_unix_secs {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_invalid: aprovação DITL emitida no futuro",
            ));
        }
        if now
            >= envelope
                .approved_at_unix_secs
                .saturating_add(envelope.ttl_secs)
        {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_expired: envelope DITL expirado",
            ));
        }
        let trusted_vk = self.trusted_keys.get(&envelope.key_id).ok_or_else(|| {
            PySafetyLeaseError::new_err(format!(
                "ditl_approval_unknown_key: key_id desconhecido '{}'",
                envelope.key_id
            ))
        })?;
        let expected_vk_hex = hex::encode(trusted_vk.as_bytes());
        if envelope.verifying_key_hex != expected_vk_hex {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_invalid_signature: verifying_key_hex divergente da chave confiável",
            ));
        }
        let signature = parse_ed25519_signature_hex(&envelope.signature_hex, "signature_hex")?;
        let payload = encode_ditl_approval_signing_bytes_internal(
            &envelope.token_id,
            &envelope.operation_id,
            envelope.epoch_id,
            &envelope.key_id,
            envelope.approved_at_unix_secs,
            envelope.ttl_secs,
        );
        trusted_vk
            .verify_strict(&payload, &signature)
            .map_err(|e| {
                PySafetyLeaseError::new_err(format!(
                    "ditl_approval_invalid_signature: assinatura Ed25519 inválida ({e})"
                ))
            })?;

        let replay_key = (
            envelope.token_id.clone(),
            envelope.operation_id.clone(),
            envelope.epoch_id,
        );
        let mut consumed = self.consumed_ditl_approvals.lock().map_err(|_| {
            PySafetyLeaseError::new_err(
                "ditl_approval_unavailable: trava de estado anti-replay envenenada",
            )
        })?;
        if !consumed.insert(replay_key) {
            return Err(PySafetyLeaseError::new_err(
                "ditl_approval_replay: envelope DITL já consumido para (token_id, operation_id, epoch_id)",
            ));
        }

        let mut digest_input = payload;
        digest_input.extend_from_slice(&signature.to_bytes());
        Ok(hex::encode(
            Digest32::blake3(DITL_APPROVAL_DOMAIN, &digest_input).0,
        ))
    }
}

#[pymethods]
impl PySafetyLeaseVerifier {
    #[new]
    #[pyo3(signature = (trusted_keys, min_threshold=1, bus_path=None))]
    fn new(
        trusted_keys: HashMap<String, String>,
        min_threshold: u32,
        bus_path: Option<String>,
    ) -> PyResult<Self> {
        let mut parsed = HashMap::with_capacity(trusted_keys.len());
        for (key_id, vk_hex) in trusted_keys {
            if key_id.trim().is_empty() {
                return Err(PySafetyLeaseError::new_err("key_id deve ser não vazio"));
            }
            let vk = parse_ed25519_verifying_key_hex(&vk_hex, &key_id)?;
            parsed.insert(key_id, vk);
        }
        Self::from_trusted_map(parsed, min_threshold, bus_path)
    }

    #[staticmethod]
    #[pyo3(signature = (key_id, verifying_key_hex, bus_path=None))]
    fn with_single_key(
        key_id: &str,
        verifying_key_hex: &str,
        bus_path: Option<String>,
    ) -> PyResult<Self> {
        if key_id.trim().is_empty() {
            return Err(PySafetyLeaseError::new_err("key_id deve ser não vazio"));
        }
        let vk = parse_ed25519_verifying_key_hex(verifying_key_hex, key_id)?;
        let mut keys = HashMap::with_capacity(1);
        keys.insert(key_id.to_string(), vk);
        Self::from_trusted_map(keys, 1, bus_path)
    }

    #[getter]
    fn bus_path(&self) -> Option<String> {
        self.inner
            .bus()
            .map(|b| b.path().to_string_lossy().into_owned())
    }

    #[pyo3(signature = (lease_json, now_unix_secs=None))]
    fn verify_lease_at<'py>(
        &self,
        py: Python<'py>,
        lease_json: &str,
        now_unix_secs: Option<u64>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let lease = self
            .verify_lease_json_at_internal(lease_json, now_unix_secs)
            .map_err(safety_lease_err_to_py)?;
        lease_to_py_dict(py, &lease)
    }

    fn verify_from_bus<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let lease = self
            .inner
            .verify_from_bus()
            .map_err(safety_lease_err_to_py)?;
        lease_to_py_dict(py, &lease)
    }

    #[pyo3(signature = (
        token_id,
        subject_did,
        capability_scope,
        epoch_id,
        issued_at_unix_secs,
        ttl_secs,
        stage_ceiling,
        key_id,
        signature_hex,
        required_scope,
        now_unix_secs=None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn verify_authority_token(
        &self,
        token_id: &str,
        subject_did: &str,
        capability_scope: &str,
        epoch_id: u64,
        issued_at_unix_secs: u64,
        ttl_secs: u64,
        stage_ceiling: u8,
        key_id: &str,
        signature_hex: &str,
        required_scope: &str,
        now_unix_secs: Option<u64>,
    ) -> PyResult<()> {
        self.verify_authority_token_internal(
            token_id,
            subject_did,
            capability_scope,
            epoch_id,
            issued_at_unix_secs,
            ttl_secs,
            stage_ceiling,
            key_id,
            signature_hex,
            required_scope,
            now_unix_secs,
        )
    }

    #[pyo3(signature = (envelope_json, expected_token_id, expected_operation_id, expected_epoch_id, now_unix_secs=None))]
    fn verify_ditl_approval(
        &self,
        envelope_json: &str,
        expected_token_id: &str,
        expected_operation_id: &str,
        expected_epoch_id: u64,
        now_unix_secs: Option<u64>,
    ) -> PyResult<String> {
        self.verify_ditl_approval_internal(
            envelope_json,
            expected_token_id,
            expected_operation_id,
            expected_epoch_id,
            now_unix_secs,
        )
    }
}

#[pymodule]
fn _native(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    // arkhe-core constants & hashing
    m.add(
        "CONSTITUTIONAL_MANIFEST_VERSION",
        CONSTITUTIONAL_MANIFEST_VERSION,
    )?;
    m.add(
        "CONSTITUTIONAL_MANIFEST_SHA256",
        CONSTITUTIONAL_MANIFEST_SHA256,
    )?;
    m.add_function(wrap_pyfunction!(blake3_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(blake3_hex, m)?)?;
    m.add_function(wrap_pyfunction!(domain_blake3_hex, m)?)?;

    // arkhe-verify-core AKG-MMR-v2
    m.add("AKG_MMR_V2_PROFILE_ID", AKG_MMR_V2_PROFILE_ID)?;
    m.add("AKG_MMR_V2_PROFILE_VERSION", AKG_MMR_V2_PROFILE_VERSION)?;
    m.add(
        "AKG_MMR_V2_PROFILE_DIGEST_HEX",
        AKG_MMR_V2_PROFILE_DIGEST_HEX,
    )?;
    m.add_class::<PyMmrV2>()?;
    m.add_function(wrap_pyfunction!(verify_mmr_v2_inclusion, m)?)?;

    // arkhe-verify-core RFC-0002 Attestation, Ed25519 & ML-DSA-65
    m.add_function(wrap_pyfunction!(encode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(decode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_digest, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_signing_message, m)?)?;
    m.add_function(wrap_pyfunction!(generate_ed25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(derive_ed25519_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(generate_mldsa65_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(verify_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_rfc0002_object, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_rfc0002_conformance, m)?)?;

    // arkhe-metacognition MG-1..MG-7
    m.add(
        "DEFAULT_ALLOWED_SCOPES",
        PyTuple::new(py, DEFAULT_ALLOWED_SCOPES)?,
    )?;
    m.add("REJECTED_AUTHORITY_VIOLATION", REJECTED_AUTHORITY_VIOLATION)?;
    m.add(
        "REJECTED_UNVERIFIED_FORGETTING",
        REJECTED_UNVERIFIED_FORGETTING,
    )?;
    m.add(
        "FORBIDDEN_AUTHORITY_TOKENS",
        PyTuple::new(py, FORBIDDEN_AUTHORITY_TOKENS)?,
    )?;
    m.add_class::<PyGatePolicy>()?;
    m.add_class::<PyGateDecision>()?;
    m.add_class::<PyLedgerEntry>()?;
    m.add_class::<PyMetacognitiveGate>()?;
    m.add_function(wrap_pyfunction!(compute_weights_hash, m)?)?;

    // arkhe-tee co-attestation
    m.add(
        "CO_ATTESTATION_DOMAIN",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V1),
    )?;
    m.add(
        "CO_ATTESTATION_DOMAIN_V1",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V1),
    )?;
    m.add(
        "CO_ATTESTATION_DOMAIN_V2",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V2),
    )?;
    m.add("PQ_STARK_DOMAIN", PyBytes::new(py, PQ_STARK_DOMAIN))?;
    m.add("CO_ATTESTATION_APPROVED", CO_ATTESTATION_APPROVED)?;
    m.add(
        "REJECTED_DEPRECATED_PROOF_SCHEME",
        REJECTED_DEPRECATED_PROOF_SCHEME,
    )?;
    m.add(
        "REJECTED_MISSING_TEE_ATTESTATION",
        REJECTED_MISSING_TEE_ATTESTATION,
    )?;
    m.add(
        "REJECTED_INVALID_TEE_ATTESTATION",
        REJECTED_INVALID_TEE_ATTESTATION,
    )?;
    m.add(
        "REJECTED_UNSUPPORTED_PROOF_SCHEME",
        REJECTED_UNSUPPORTED_PROOF_SCHEME,
    )?;
    m.add("REJECTED_INVALID_PROOF", REJECTED_INVALID_PROOF)?;
    m.add_function(wrap_pyfunction!(derive_co_attestation_report_data, m)?)?;
    m.add_function(wrap_pyfunction!(
        derive_co_attestation_report_data_with_domain,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(validate_proof_scheme_policy, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_proof_scheme_policy, m)?)?;

    // arkhe-safety-lease-core: SafetyEpochLease v2, SharedMemoryLeaseBus & DITL
    m.add(
        "SAFETY_EPOCH_LEASE_DOMAIN",
        PyBytes::new(py, SAFETY_EPOCH_LEASE_DOMAIN),
    )?;
    m.add("SAFETY_EPOCH_LEASE_VERSION", SAFETY_EPOCH_LEASE_VERSION)?;
    m.add(
        "EVM_HEARTBEAT_PROOF_DOMAIN",
        PyBytes::new(py, EVM_HEARTBEAT_PROOF_DOMAIN),
    )?;
    m.add("DEFAULT_MAX_CLOCK_SKEW_SECS", DEFAULT_MAX_CLOCK_SKEW_SECS)?;
    m.add(
        "DEFAULT_SAFETY_LEASE_BUS_PATH",
        DEFAULT_SAFETY_LEASE_BUS_PATH,
    )?;
    m.add("SAFETY_LEASE_BUS_PATH_ENV", SAFETY_LEASE_BUS_PATH_ENV)?;
    m.add("GOLDEN_VECTORS_V2_JSON", GOLDEN_VECTORS_V2_JSON)?;
    m.add(
        "AUTHORITY_TOKEN_DOMAIN",
        PyBytes::new(py, AUTHORITY_TOKEN_DOMAIN),
    )?;
    m.add(
        "DITL_APPROVAL_DOMAIN",
        PyBytes::new(py, DITL_APPROVAL_DOMAIN),
    )?;
    m.add("SafetyLeaseError", py.get_type::<PySafetyLeaseError>())?;
    m.add_class::<PySharedMemoryLeaseBus>()?;
    m.add_class::<PySafetyLeaseVerifier>()?;
    m.add_function(wrap_pyfunction!(derive_evm_proof_hash, m)?)?;
    m.add_function(wrap_pyfunction!(encode_canonical_signing_bytes_v2, m)?)?;
    m.add_function(wrap_pyfunction!(sign_safety_lease_v2, m)?)?;
    m.add_function(wrap_pyfunction!(encode_authority_token_signing_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sign_authority_token, m)?)?;
    m.add_function(wrap_pyfunction!(encode_ditl_approval_signing_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sign_ditl_approval, m)?)?;

    Ok(())
}

#[cfg(test)]
mod safety_lease_tests {
    use super::*;
    use arkhe_safety_lease_core::SafetyLeaseError as CoreErr;
    use serde::Deserialize;

    #[test]
    fn golden_vectors_v2_and_v1_rejection_via_verifier() {
        #[derive(Deserialize)]
        struct VectorEntry {
            now_unix_secs: u64,
            expected_evm_proof_hash: String,
            canonical_signing_bytes_hex: String,
            lease: SafetyEpochLease,
        }

        #[derive(Deserialize)]
        struct GoldenVectors {
            signer_key_id: String,
            signer_verifying_key_hex: String,
            nominal_none: VectorEntry,
            revoked_some: VectorEntry,
            legacy_v1: VectorEntry,
        }

        let vectors: GoldenVectors =
            serde_json::from_str(GOLDEN_VECTORS_V2_JSON).expect("parse golden vectors v2");
        let vk = parse_ed25519_verifying_key_hex(&vectors.signer_verifying_key_hex, "vk")
            .expect("valid verifying key");
        let mut keys = HashMap::new();
        keys.insert(vectors.signer_key_id.clone(), vk);
        let verifier = PySafetyLeaseVerifier::from_trusted_map(keys, 1, None).unwrap();

        let nominal = &vectors.nominal_none;
        assert_eq!(
            derive_evm_proof_hash(
                nominal.lease.juno_block_height,
                nominal.lease.juno_block_time_secs,
                &nominal.lease.juno_block_hash,
            ),
            nominal.expected_evm_proof_hash
        );
        assert_eq!(
            hex::encode(nominal.lease.canonical_signing_bytes()),
            nominal.canonical_signing_bytes_hex
        );
        let nominal_json = serde_json::to_string(&nominal.lease).unwrap();
        let verified = verifier
            .verify_lease_json_at_internal(&nominal_json, Some(nominal.now_unix_secs))
            .expect("golden nominal v2 lease must verify");
        assert_eq!(verified.epoch_id, nominal.lease.epoch_id);

        // Revoked lease fails with LocalEStopRevoked; stripping revocation fails signature
        let revoked_json = serde_json::to_string(&vectors.revoked_some.lease).unwrap();
        assert!(matches!(
            verifier.verify_lease_json_at_internal(
                &revoked_json,
                Some(vectors.revoked_some.now_unix_secs)
            ),
            Err(CoreErr::LocalEStopRevoked(_))
        ));
        let mut stripped = vectors.revoked_some.lease.clone();
        stripped.local_estop_revoked = false;
        stripped.revocation_reason = None;
        let stripped_json = serde_json::to_string(&stripped).unwrap();
        assert!(matches!(
            verifier.verify_lease_json_at_internal(
                &stripped_json,
                Some(vectors.revoked_some.now_unix_secs)
            ),
            Err(CoreErr::InvalidSignature { .. })
        ));

        // Legacy v1 rejected fail-closed
        let legacy_json = serde_json::to_string(&vectors.legacy_v1.lease).unwrap();
        assert_eq!(
            verifier
                .verify_lease_json_at_internal(&legacy_json, Some(vectors.legacy_v1.now_unix_secs)),
            Err(CoreErr::UnsupportedVersion(1))
        );
    }

    #[test]
    fn shared_memory_bus_invalidation_blocks_immediately() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let now = current_unix_secs();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "arkhe-native-bus-test-{}-{nanos}.json",
            std::process::id()
        ));
        let bus = RustSharedMemoryLeaseBus::new(&path);
        let mut keys = HashMap::new();
        keys.insert("signer-1".to_string(), sk.verifying_key());
        let verifier = PySafetyLeaseVerifier::from_trusted_map(
            keys,
            1,
            Some(path.to_string_lossy().into_owned()),
        )
        .unwrap();

        let proof = derive_evm_proof_hash(2000, now, "blockhash_v2");
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 42,
            juno_block_height: 2000,
            juno_block_time_secs: now,
            juno_block_hash: "blockhash_v2".into(),
            evm_proof_hash: proof,
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: now,
            ttl_secs: 60,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with("signer-1", &sk);
        bus.write_lease(&lease).unwrap();

        let ok = verifier.inner.verify_from_bus().expect("nominal bus lease");
        assert_eq!(ok.epoch_id, 42);

        bus.invalidate_local("local_estop_test").unwrap();
        assert!(matches!(
            verifier.inner.verify_from_bus(),
            Err(CoreErr::LocalEStopRevoked(msg)) if msg == "local_estop_test"
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn authority_token_and_ditl_envelope_verify_and_reject_tampering_and_replay() {
        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let sk_hex = hex::encode(sk.to_bytes());
        let mut keys = HashMap::new();
        keys.insert("issuer-1".to_string(), sk.verifying_key());
        let verifier = PySafetyLeaseVerifier::from_trusted_map(keys, 1, None).unwrap();
        let now = 1_750_000_000u64;

        let sig_hex = sign_authority_token(
            "tok-1",
            "did:arkhe:agent:1",
            "actuate:runtime",
            9,
            now,
            120,
            2,
            &sk_hex,
        )
        .expect("sign token");

        verifier
            .verify_authority_token_internal(
                "tok-1",
                "did:arkhe:agent:1",
                "actuate:runtime",
                9,
                now,
                120,
                2,
                "issuer-1",
                &sig_hex,
                "actuate:runtime",
                Some(now + 10),
            )
            .expect("valid token must verify");

        // Wrong scope fails
        assert!(verifier
            .verify_authority_token_internal(
                "tok-1",
                "did:arkhe:agent:1",
                "actuate:runtime",
                9,
                now,
                120,
                2,
                "issuer-1",
                &sig_hex,
                "actuate:gripper",
                Some(now + 10),
            )
            .is_err());

        // Signed DITL envelope verifies once, rejects binding mismatch and replay
        let env_json = sign_ditl_approval(
            "ephold-1",
            "metacognitive_profile_gate",
            9,
            "issuer-1",
            &sk_hex,
            now,
            30,
        )
        .expect("sign ditl");

        // Wrong epoch fails before consuming
        assert!(verifier
            .verify_ditl_approval_internal(
                &env_json,
                "ephold-1",
                "metacognitive_profile_gate",
                10,
                Some(now + 5),
            )
            .is_err());

        // Valid verification returns 64-char BLAKE3 digest
        let digest = verifier
            .verify_ditl_approval_internal(
                &env_json,
                "ephold-1",
                "metacognitive_profile_gate",
                9,
                Some(now + 5),
            )
            .expect("valid ditl envelope must verify");
        assert_eq!(digest.len(), 64);

        // Replay of the same envelope must fail closed
        assert!(verifier
            .verify_ditl_approval_internal(
                &env_json,
                "ephold-1",
                "metacognitive_profile_gate",
                9,
                Some(now + 6),
            )
            .is_err());
    }
}
