//! Módulo FFI/PyO3 dedicado de co-atestação TEE multi-esquema apoiado por `arkhe-tee`.
//!
//! Expõe derivação determinística de `report_data` (V1 legado BLAKE3, V2 canônico
//! SHA-256 com `workload_id` e V2 com `TrustedBaseManifest`), validação de políticas
//! de esquema de prova e verificação fail-closed de vínculo (`verify_co_attestation_binding`)
//! com rejeição explícita de digests zerados.

use std::str::FromStr;

use arkhe_tee::co_attestation::{
    derive_co_attestation_report_data_v1 as rust_derive_co_attestation_report_data_v1,
    derive_co_attestation_report_data_v2 as rust_derive_co_attestation_report_data_v2,
    derive_co_attestation_report_data_with_domain as rust_derive_co_attestation_report_data_with_domain,
    derive_co_attestation_report_data_with_manifest as rust_derive_co_attestation_report_data_with_manifest,
    derive_co_attestation_report_data_with_workload_bytes as rust_derive_co_attestation_report_data_with_workload_bytes,
    verify_co_attestation_binding as rust_verify_co_attestation_binding,
    ProofSchemeId as RustProofSchemeId, ProofSchemePolicy as RustProofSchemePolicy,
    ProofSchemeStatus as RustProofSchemeStatus, SchemeProofEnvelope as RustSchemeProofEnvelope,
    TeeCoAttestationBundle as RustTeeCoAttestationBundle,
    TrustedBaseManifest as RustTrustedBaseManifest, APPROVED as CO_ATTESTATION_APPROVED,
    CO_ATTESTATION_DOMAIN_V1, CO_ATTESTATION_DOMAIN_V2, CO_ATTESTATION_MANIFEST_DOMAIN,
    PQ_STARK_DOMAIN, REJECTED_DEPRECATED_PROOF_SCHEME, REJECTED_INVALID_PROOF,
    REJECTED_INVALID_TEE_ATTESTATION, REJECTED_MISSING_TEE_ATTESTATION,
    REJECTED_UNSUPPORTED_PROOF_SCHEME,
};
use arkhe_tee::types::{Digest32 as TeeDigest32, ReportData64 as TeeReportData64};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::parse_hash32;

const ZERO_DIGEST_32: [u8; 32] = [0u8; 32];

fn constant_time_eq_64(a: &[u8; 64], b: &[u8; 64]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_nonzero_hash32(bytes: &[u8], field: &str) -> PyResult<[u8; 32]> {
    let parsed = parse_hash32(bytes, field)?;
    if parsed == ZERO_DIGEST_32 {
        return Err(PyValueError::new_err(format!(
            "{field} não pode ser zerado (32 bytes nulos)"
        )));
    }
    Ok(parsed)
}

fn parse_hex32(raw_hex: &str, field: &str) -> PyResult<[u8; 32]> {
    let stripped = raw_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw_hex.trim().strip_prefix("0X"))
        .unwrap_or(raw_hex.trim());
    let decoded = hex::decode(stripped)
        .map_err(|e| PyValueError::new_err(format!("hex inválido em {field}: {e}")))?;
    parse_hash32(&decoded, field)
}

fn parse_nonzero_hex32(raw_hex: &str, field: &str) -> PyResult<[u8; 32]> {
    let parsed = parse_hex32(raw_hex, field)?;
    if parsed == ZERO_DIGEST_32 {
        return Err(PyValueError::new_err(format!(
            "{field} não pode ser zerado (32 bytes nulos)"
        )));
    }
    Ok(parsed)
}

fn parse_report_data64(bytes: &[u8]) -> PyResult<[u8; 64]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err("report_data deve conter exatamente 64 bytes"))
}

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
    let rd = rust_derive_co_attestation_report_data_v2(scheme, &action, &proof);
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn derive_co_attestation_report_data_v1<'py>(
    py: Python<'py>,
    scheme_id: &str,
    action_digest: &[u8],
    proof_digest: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = parse_hash32(action_digest, "action_digest")?;
    let proof = parse_hash32(proof_digest, "proof_digest")?;
    let rd = rust_derive_co_attestation_report_data_v1(scheme, &action, &proof);
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn derive_co_attestation_report_data_with_workload<'py>(
    py: Python<'py>,
    scheme_id: &str,
    action_digest: &[u8],
    proof_digest: &[u8],
    workload_id: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = parse_hash32(action_digest, "action_digest")?;
    let proof = parse_hash32(proof_digest, "proof_digest")?;
    let workload = parse_hash32(workload_id, "workload_id")?;
    let rd = rust_derive_co_attestation_report_data_with_workload_bytes(
        scheme.as_tag().as_bytes(),
        &action,
        &proof,
        &workload,
    );
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn derive_co_attestation_report_data_with_manifest<'py>(
    py: Python<'py>,
    scheme_id: &str,
    action_digest: &[u8],
    proof_digest: &[u8],
    workload_id: &[u8],
    manifest_digest: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = TeeDigest32::from(parse_hash32(action_digest, "action_digest")?);
    let proof = TeeDigest32::from(parse_hash32(proof_digest, "proof_digest")?);
    let workload = TeeDigest32::from(parse_hash32(workload_id, "workload_id")?);
    let manifest = TeeDigest32::from(parse_hash32(manifest_digest, "manifest_digest")?);
    let rd = rust_derive_co_attestation_report_data_with_manifest(
        scheme, &action, &proof, &workload, &manifest,
    );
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
    if domain == CO_ATTESTATION_DOMAIN_V2 {
        return Err(PyValueError::new_err(
            "CO_ATTESTATION_DOMAIN_V2 exige SHA-256 com workload_id via derive_co_attestation_report_data_with_workload",
        ));
    }
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let action = parse_hash32(action_digest, "action_digest")?;
    let proof = parse_hash32(proof_digest, "proof_digest")?;
    let rd = rust_derive_co_attestation_report_data_with_domain(domain, scheme, &action, &proof);
    Ok(PyBytes::new(py, &rd))
}

#[pyfunction]
fn trusted_base_manifest_digest<'py>(
    py: Python<'py>,
    source_hash: &str,
    binary_hash: &str,
    compiler_version: &str,
    axioms_manifest_hash: &str,
    enclave_measurement_hex: &str,
) -> Bound<'py, PyBytes> {
    let manifest = RustTrustedBaseManifest {
        source_hash: source_hash.to_string(),
        binary_hash: binary_hash.to_string(),
        compiler_version: compiler_version.to_string(),
        axioms_manifest_hash: axioms_manifest_hash.to_string(),
        enclave_measurement_hex: enclave_measurement_hex.to_string(),
    };
    let digest = manifest.digest();
    PyBytes::new(py, digest.as_bytes())
}

#[pyfunction]
fn validate_trusted_base_manifest(
    source_hash: &str,
    binary_hash: &str,
    compiler_version: &str,
    axioms_manifest_hash: &str,
    enclave_measurement_hex: &str,
) -> bool {
    let manifest = RustTrustedBaseManifest {
        source_hash: source_hash.to_string(),
        binary_hash: binary_hash.to_string(),
        compiler_version: compiler_version.to_string(),
        axioms_manifest_hash: axioms_manifest_hash.to_string(),
        enclave_measurement_hex: enclave_measurement_hex.to_string(),
    };
    manifest.is_complete()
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

#[pyfunction]
#[pyo3(signature = (
    scheme_id,
    image_id_hex,
    proof_bytes,
    action_digest,
    workload_id,
    report_data,
    source_hash,
    binary_hash,
    compiler_version,
    axioms_manifest_hash,
    enclave_measurement_hex,
    issued_at_secs,
    public_inputs_hex=None,
    manifest_bound_report_data=true
))]
#[allow(clippy::too_many_arguments)]
fn verify_co_attestation_binding(
    scheme_id: &str,
    image_id_hex: &str,
    proof_bytes: &[u8],
    action_digest: &[u8],
    workload_id: &[u8],
    report_data: &[u8],
    source_hash: &str,
    binary_hash: &str,
    compiler_version: &str,
    axioms_manifest_hash: &str,
    enclave_measurement_hex: &str,
    issued_at_secs: u64,
    public_inputs_hex: Option<Vec<String>>,
    manifest_bound_report_data: bool,
) -> PyResult<bool> {
    let scheme =
        RustProofSchemeId::from_str(scheme_id).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let image_id = parse_nonzero_hex32(image_id_hex, "image_id")?;
    let action = parse_nonzero_hash32(action_digest, "action_digest")?;
    let workload = parse_nonzero_hash32(workload_id, "workload_id")?;
    let rd = parse_report_data64(report_data)?;
    let mut public_inputs = Vec::new();
    if let Some(inputs) = &public_inputs_hex {
        public_inputs.reserve(inputs.len());
        for raw in inputs {
            public_inputs.push(TeeDigest32::from(parse_hex32(raw, "public_inputs_hex")?));
        }
    }
    let envelope = RustSchemeProofEnvelope {
        proof_scheme_id: scheme,
        image_id: TeeDigest32::from(image_id),
        proof_bytes: proof_bytes.to_vec(),
        public_inputs,
    };
    let manifest = RustTrustedBaseManifest {
        source_hash: source_hash.to_string(),
        binary_hash: binary_hash.to_string(),
        compiler_version: compiler_version.to_string(),
        axioms_manifest_hash: axioms_manifest_hash.to_string(),
        enclave_measurement_hex: enclave_measurement_hex.to_string(),
    };
    let action_d = TeeDigest32::from(action);
    let workload_d = TeeDigest32::from(workload);

    if manifest_bound_report_data {
        let bundle = RustTeeCoAttestationBundle {
            envelope,
            action_digest: action_d,
            workload_id: workload_d,
            report_data: TeeReportData64::from(rd),
            trusted_base_manifest: manifest,
            issued_at_secs,
        };
        return Ok(rust_verify_co_attestation_binding(&bundle));
    }

    let proof_digest = envelope.proof_digest();
    let manifest_digest = manifest.digest();
    let manifest_rd = rust_derive_co_attestation_report_data_with_manifest(
        scheme,
        &action_d,
        &proof_digest,
        &workload_d,
        &manifest_digest,
    );
    let structural_bundle = RustTeeCoAttestationBundle {
        envelope,
        action_digest: action_d,
        workload_id: workload_d,
        report_data: TeeReportData64::from(manifest_rd),
        trusted_base_manifest: manifest,
        issued_at_secs,
    };
    if !rust_verify_co_attestation_binding(&structural_bundle) {
        return Ok(false);
    }
    let expected_workload_rd = rust_derive_co_attestation_report_data_with_workload_bytes(
        scheme.as_tag().as_bytes(),
        &action,
        proof_digest.as_bytes(),
        &workload,
    );
    Ok(constant_time_eq_64(&rd, &expected_workload_rd))
}

pub(crate) fn register(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "CO_ATTESTATION_DOMAIN",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V2),
    )?;
    m.add(
        "CO_ATTESTATION_DOMAIN_V1",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V1),
    )?;
    m.add(
        "CO_ATTESTATION_DOMAIN_V2",
        PyBytes::new(py, CO_ATTESTATION_DOMAIN_V2),
    )?;
    m.add(
        "CO_ATTESTATION_MANIFEST_DOMAIN",
        PyBytes::new(py, CO_ATTESTATION_MANIFEST_DOMAIN),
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
    m.add_function(wrap_pyfunction!(derive_co_attestation_report_data_v1, m)?)?;
    m.add_function(wrap_pyfunction!(
        derive_co_attestation_report_data_with_workload,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(
        derive_co_attestation_report_data_with_manifest,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(
        derive_co_attestation_report_data_with_domain,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(trusted_base_manifest_digest, m)?)?;
    m.add_function(wrap_pyfunction!(validate_trusted_base_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(validate_proof_scheme_policy, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_proof_scheme_policy, m)?)?;
    m.add_function(wrap_pyfunction!(verify_co_attestation_binding, m)?)?;
    Ok(())
}
