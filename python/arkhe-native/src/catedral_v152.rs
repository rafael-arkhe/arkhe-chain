//! Bindings FFI/PyO3 para o crate canônico `arkhe-catedral-v152`.
//!
//! Expõe os invariantes espectrais I157–I160 (incluindo anti-flatness exata O(n))
//! e entropia construtiva I167 com validação de domínio fail-closed.

use std::collections::BTreeMap;

use arkhe_catedral_v152::{
    godel_threshold as rust_godel_threshold, handover_level as rust_handover_level,
    irreducible_coherence as rust_irreducible_coherence, log2_ceil as rust_log2_ceil,
    try_compute_anti_flatness as rust_compute_anti_flatness,
    try_compute_phi_irr as rust_compute_phi_irr,
    try_constructive_entropy as rust_constructive_entropy,
    try_is_godel_threshold_reached as rust_is_godel_threshold_reached,
    try_organize_in_shells as rust_organize_in_shells,
    try_spectral_entropy as rust_spectral_entropy, CatedralV152Error,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

fn v152_err_to_py(err: CatedralV152Error) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn parse_non_negative_usize(value: i64, field: &str) -> PyResult<usize> {
    if value < 0 {
        return Err(PyValueError::new_err(format!(
            "{field} não pode ser negativo ({value})"
        )));
    }
    usize::try_from(value).map_err(|_| {
        PyValueError::new_err(format!("{field} fora do intervalo suportado ({value})"))
    })
}

#[pyfunction]
fn v152_irreducible_coherence(n: i64) -> PyResult<f64> {
    let n = parse_non_negative_usize(n, "n")?;
    Ok(rust_irreducible_coherence(n))
}

#[pyfunction]
fn v152_godel_threshold(n: i64) -> PyResult<f64> {
    let n = parse_non_negative_usize(n, "n")?;
    Ok(rust_godel_threshold(n))
}

#[pyfunction]
fn v152_compute_phi_irr(spectrum: Vec<f64>) -> PyResult<f64> {
    rust_compute_phi_irr(&spectrum).map_err(v152_err_to_py)
}

#[pyfunction]
fn v152_is_godel_threshold_reached(spectrum: Vec<f64>) -> PyResult<bool> {
    rust_is_godel_threshold_reached(&spectrum).map_err(v152_err_to_py)
}

#[pyfunction]
#[pyo3(signature = (spectrum, alpha = 1.5))]
fn v152_compute_anti_flatness(spectrum: Vec<f64>, alpha: f64) -> PyResult<f64> {
    rust_compute_anti_flatness(&spectrum, alpha).map_err(v152_err_to_py)
}

#[pyfunction]
fn v152_handover_level(idx: i64) -> PyResult<usize> {
    let idx = parse_non_negative_usize(idx, "idx")?;
    Ok(rust_handover_level(idx))
}

#[pyfunction]
fn v152_organize_in_shells(spectrum: Vec<f64>) -> PyResult<BTreeMap<usize, Vec<f64>>> {
    rust_organize_in_shells(&spectrum).map_err(v152_err_to_py)
}

#[pyfunction]
fn v152_log2_ceil(n: i64) -> PyResult<usize> {
    let n = parse_non_negative_usize(n, "n")?;
    Ok(rust_log2_ceil(n))
}

#[pyfunction]
fn v152_spectral_entropy(spectrum: Vec<f64>, n_total: i64) -> PyResult<f64> {
    let n_total = parse_non_negative_usize(n_total, "n_total")?;
    rust_spectral_entropy(&spectrum, n_total).map_err(v152_err_to_py)
}

#[pyfunction]
#[pyo3(signature = (spectrum, n_total, n_handovers, alpha = 1.5))]
fn v152_constructive_entropy(
    spectrum: Vec<f64>,
    n_total: i64,
    n_handovers: i64,
    alpha: f64,
) -> PyResult<f64> {
    let n_total = parse_non_negative_usize(n_total, "n_total")?;
    let n_handovers = parse_non_negative_usize(n_handovers, "n_handovers")?;
    rust_constructive_entropy(&spectrum, n_total, n_handovers, alpha).map_err(v152_err_to_py)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(v152_irreducible_coherence, m)?)?;
    m.add_function(wrap_pyfunction!(v152_godel_threshold, m)?)?;
    m.add_function(wrap_pyfunction!(v152_compute_phi_irr, m)?)?;
    m.add_function(wrap_pyfunction!(v152_is_godel_threshold_reached, m)?)?;
    m.add_function(wrap_pyfunction!(v152_compute_anti_flatness, m)?)?;
    m.add_function(wrap_pyfunction!(v152_handover_level, m)?)?;
    m.add_function(wrap_pyfunction!(v152_organize_in_shells, m)?)?;
    m.add_function(wrap_pyfunction!(v152_log2_ceil, m)?)?;
    m.add_function(wrap_pyfunction!(v152_spectral_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(v152_constructive_entropy, m)?)?;
    Ok(())
}
