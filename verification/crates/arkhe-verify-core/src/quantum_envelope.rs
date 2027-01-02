//! Adaptador de entrada fail-closed para `quantum-execution-envelope.schema.json`.
//!
//! Impede que qualquer consumidor Rust ou Arkhe-OS aceite resultados quânticos
//! sem `execution_regime` válido, sem proveniência íntegra ou como prova de
//! autoridade sem verificação independente.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::parse_json_value_no_duplicate_keys;

/// Versão canônica suportada pelo adaptador de entrada do envelope quântico.
pub const QUANTUM_ENVELOPE_SCHEMA_VERSION: &str = "1.1.0";

/// Regime de execução governado por `schemas/quantum-execution-envelope.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantumExecutionRegime {
    #[serde(rename = "local_aer_ideal")]
    LocalAerIdeal,
    #[serde(rename = "local_aer_noisy")]
    LocalAerNoisy,
    #[serde(rename = "ibm_quantum_qpu")]
    IbmQuantumQpu,
    #[serde(rename = "azure_quantum_qpu")]
    AzureQuantumQpu,
}

impl QuantumExecutionRegime {
    /// Representação textual canônica do regime de execução.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalAerIdeal => "local_aer_ideal",
            Self::LocalAerNoisy => "local_aer_noisy",
            Self::IbmQuantumQpu => "ibm_quantum_qpu",
            Self::AzureQuantumQpu => "azure_quantum_qpu",
        }
    }

    /// Indica se o regime exige `calibration_timestamp` não nulo e `noise_model_applied == true`.
    #[must_use]
    pub const fn requires_calibration_and_noise(self) -> bool {
        !matches!(self, Self::LocalAerIdeal)
    }
}

/// Provedor quântico autorizado no contrato do envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantumProvider {
    #[serde(rename = "qiskit_statevector_sampler")]
    QiskitStatevectorSampler,
    #[serde(rename = "qiskit_aer_simulator")]
    QiskitAerSimulator,
    #[serde(rename = "ibm_quantum_runtime")]
    IbmQuantumRuntime,
    #[serde(rename = "azure_quantum")]
    AzureQuantum,
}

impl QuantumProvider {
    /// Representação textual canônica do provedor.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QiskitStatevectorSampler => "qiskit_statevector_sampler",
            Self::QiskitAerSimulator => "qiskit_aer_simulator",
            Self::IbmQuantumRuntime => "ibm_quantum_runtime",
            Self::AzureQuantum => "azure_quantum",
        }
    }
}

/// Formato canônico de representação intermediária do circuito.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitIrFormat {
    #[serde(rename = "openqasm3")]
    OpenQasm3,
    #[serde(rename = "qir")]
    Qir,
}

impl CircuitIrFormat {
    /// Representação textual canônica do formato IR.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenQasm3 => "openqasm3",
            Self::Qir => "qir",
        }
    }
}

/// Algoritmo da assinatura de proveniência do envelope quântico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceSignatureAlgorithm {
    #[serde(rename = "sha256-envelope-digest-v1")]
    Sha256EnvelopeDigestV1,
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

/// Bloco de assinatura de proveniência dos metadados de circuito.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceSignature {
    pub algorithm: ProvenanceSignatureAlgorithm,
    pub payload_sha256: String,
    pub signature_hex: String,
    pub signer_id: String,
    pub signed_at: String,
}

/// Envelope de execução quântica validado em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuantumExecutionEnvelope {
    pub schema_version: String,
    pub execution_regime: QuantumExecutionRegime,
    pub provider: QuantumProvider,
    pub backend_name: String,
    pub sdk_version: String,
    pub circuit_ir_format: CircuitIrFormat,
    pub circuit_hash: String,
    pub seed: Option<u64>,
    pub shots: u64,
    pub calibration_timestamp: Option<String>,
    pub noise_model_applied: bool,
    pub authority_eligible: bool,
    pub provenance_signature: ProvenanceSignature,
    pub payload: serde_json::Map<String, serde_json::Value>,
}

/// Recibo de verificação independente exigido antes que qualquer decisão de autoridade
/// possa referenciar um artefato derivado de execução quântica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentVerificationReceipt {
    pub verifier_id: String,
    pub evidence_digest_sha256: String,
}

/// Erros fail-closed do adaptador de entrada do envelope quântico.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum QuantumEnvelopeError {
    #[error("FAIL_CLOSED: JSON inválido ou com chaves duplicadas: {0}")]
    InvalidJson(String),
    #[error("FAIL_CLOSED: schema_version não suportada: {0}")]
    UnsupportedSchemaVersion(String),
    #[error("FAIL_CLOSED: execution_regime ausente ou inválido: {0}")]
    MissingOrInvalidExecutionRegime(String),
    #[error("FAIL_CLOSED: authority_eligible deve ser estritamente false")]
    AuthorityEligibleForbidden,
    #[error("FAIL_CLOSED: provedor {provider} incompatível com execution_regime {regime}")]
    ProviderRegimeMismatch {
        regime: &'static str,
        provider: &'static str,
    },
    #[error("FAIL_CLOSED: campo textual obrigatório vazio: {0}")]
    EmptyRequiredField(&'static str),
    #[error("FAIL_CLOSED: circuit_hash inválido ou placeholder trivial: {0}")]
    InvalidCircuitHash(String),
    #[error("FAIL_CLOSED: shots deve ser >= 1, recebido {0}")]
    InvalidShots(u64),
    #[error("FAIL_CLOSED: calibration_timestamp obrigatório para execution_regime {0}")]
    MissingCalibrationTimestamp(&'static str),
    #[error("FAIL_CLOSED: noise_model_applied={noise_model_applied} inválido para {regime}")]
    InvalidNoiseModelFlag {
        regime: &'static str,
        noise_model_applied: bool,
    },
    #[error("FAIL_CLOSED: assinatura de proveniência inválida: {0}")]
    InvalidProvenanceSignature(String),
    #[error(
        "FAIL_CLOSED: integridade do payload violada (payload_sha256 divergente: esperado {expected}, obtido {actual})"
    )]
    PayloadIntegrityMismatch { expected: String, actual: String },
    #[error(
        "FAIL_CLOSED: metadados de perturbação de plasma incompatíveis com execution_regime/noise_model_applied: {0}"
    )]
    PlasmaNoiseRegimeMismatch(String),
    #[error("FAIL_CLOSED: integridade de envelope histórico violada: {0}")]
    HistoricalCircuitHashMismatch(String),
    #[error("FAIL_CLOSED: payload.timing_breakdown inválido: {0}")]
    InvalidTimingBreakdown(String),
    #[error("FAIL_CLOSED: payload.codesign_budget inválido: {0}")]
    InvalidCodesignBudget(String),
    #[error(
        "FAIL_CLOSED: resultado quântico não pode ser aceito como prova de autoridade sem verificação independente"
    )]
    AuthorityProofDeniedWithoutIndependentVerification,
}

/// Tolerância máxima (ms) para a soma das parcelas de `payload.timing_breakdown`.
pub const TIMING_BREAKDOWN_SUM_TOLERANCE_MS: f64 = 1e-6;

const TIMING_COMPONENT_KEYS: [&str; 5] = [
    "t_preparation_ms",
    "t_encoding_ms",
    "t_execution_ms",
    "t_mitigation_ms",
    "t_postprocessing_ms",
];

const REQUIRED_TIMING_KEYS: [&str; 6] = [
    "t_preparation_ms",
    "t_encoding_ms",
    "t_execution_ms",
    "t_mitigation_ms",
    "t_postprocessing_ms",
    "t_total_ms",
];

const REQUIRED_CODESIGN_KEYS: [&str; 8] = [
    "physical_qubits",
    "logical_qubits",
    "code_distance",
    "logical_cycle_time_us",
    "decoder_latency_us",
    "physical_error_rate",
    "erasure_rate",
    "realtime_decode_feasible",
];

fn parse_finite_non_negative_f64(
    value: &serde_json::Value,
    field_name: &str,
) -> Result<f64, String> {
    let serde_json::Value::Number(num) = value else {
        return Err(format!(
            "{field_name} deve ser numérico finito >= 0.0, obtido {value}"
        ));
    };
    let Some(f) = num.as_f64().filter(|v| v.is_finite() && *v >= 0.0) else {
        return Err(format!(
            "{field_name} deve ser numérico finito >= 0.0, obtido {num}"
        ));
    };
    Ok(f)
}

fn validate_timing_breakdown(value: &serde_json::Value) -> Result<(), QuantumEnvelopeError> {
    let Some(obj) = value.as_object() else {
        return Err(QuantumEnvelopeError::InvalidTimingBreakdown(
            "deve ser um objeto JSON".to_string(),
        ));
    };

    for key in REQUIRED_TIMING_KEYS {
        if !obj.contains_key(key) {
            return Err(QuantumEnvelopeError::InvalidTimingBreakdown(format!(
                "campo obrigatório ausente: {key}"
            )));
        }
    }
    for key in obj.keys() {
        if !REQUIRED_TIMING_KEYS.contains(&key.as_str()) {
            return Err(QuantumEnvelopeError::InvalidTimingBreakdown(format!(
                "campo desconhecido rejeitado (additionalProperties=false): {key}"
            )));
        }
    }

    let mut parts_sum = 0.0_f64;
    for key in TIMING_COMPONENT_KEYS {
        let v = parse_finite_non_negative_f64(&obj[key], key)
            .map_err(QuantumEnvelopeError::InvalidTimingBreakdown)?;
        parts_sum += v;
    }
    let t_total_ms = parse_finite_non_negative_f64(&obj["t_total_ms"], "t_total_ms")
        .map_err(QuantumEnvelopeError::InvalidTimingBreakdown)?;

    if (parts_sum - t_total_ms).abs() > TIMING_BREAKDOWN_SUM_TOLERANCE_MS {
        return Err(QuantumEnvelopeError::InvalidTimingBreakdown(format!(
            "soma das parcelas ({parts_sum:.9} ms) diverge de t_total_ms ({t_total_ms:.9} ms) acima da tolerância {TIMING_BREAKDOWN_SUM_TOLERANCE_MS} ms"
        )));
    }
    Ok(())
}

fn validate_codesign_budget(value: &serde_json::Value) -> Result<(), QuantumEnvelopeError> {
    let Some(obj) = value.as_object() else {
        return Err(QuantumEnvelopeError::InvalidCodesignBudget(
            "deve ser um objeto JSON".to_string(),
        ));
    };

    for key in REQUIRED_CODESIGN_KEYS {
        if !obj.contains_key(key) {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "campo obrigatório ausente: {key}"
            )));
        }
    }
    for key in obj.keys() {
        if !REQUIRED_CODESIGN_KEYS.contains(&key.as_str()) {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "campo desconhecido rejeitado (additionalProperties=false): {key}"
            )));
        }
    }

    let physical_qubits = match &obj["physical_qubits"] {
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(v) if v >= 1 => v,
            _ => {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                    "physical_qubits deve ser inteiro >= 1, obtido {n}"
                )));
            }
        },
        other => {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "physical_qubits deve ser inteiro >= 1, obtido {other}"
            )));
        }
    };

    let logical_qubits = match &obj["logical_qubits"] {
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(v) => v,
            None => {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                    "logical_qubits deve ser inteiro >= 0, obtido {n}"
                )));
            }
        },
        other => {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "logical_qubits deve ser inteiro >= 0, obtido {other}"
            )));
        }
    };

    if physical_qubits < logical_qubits {
        return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
            "exige physical_qubits >= logical_qubits (obtido physical_qubits={physical_qubits}, logical_qubits={logical_qubits})"
        )));
    }

    let code_distance = match &obj["code_distance"] {
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(v) if v >= 1 => v,
            _ => {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                    "code_distance deve ser inteiro >= 1, obtido {n}"
                )));
            }
        },
        other => {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "code_distance deve ser inteiro >= 1, obtido {other}"
            )));
        }
    };

    let logical_cycle_time_us = match &obj["logical_cycle_time_us"] {
        serde_json::Value::Null => None,
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(v) if v.is_finite() && v > 0.0 => Some(v),
            _ => {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                    "logical_cycle_time_us deve ser número finito > 0 ou null, obtido {n}"
                )));
            }
        },
        other => {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "logical_cycle_time_us deve ser número finito > 0 ou null, obtido {other}"
            )));
        }
    };

    let decoder_latency_us = match &obj["decoder_latency_us"] {
        serde_json::Value::Null => None,
        other => Some(
            parse_finite_non_negative_f64(other, "decoder_latency_us")
                .map_err(QuantumEnvelopeError::InvalidCodesignBudget)?,
        ),
    };

    let physical_error_rate =
        parse_finite_non_negative_f64(&obj["physical_error_rate"], "physical_error_rate")
            .map_err(QuantumEnvelopeError::InvalidCodesignBudget)?;
    if physical_error_rate > 1.0 {
        return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
            "physical_error_rate deve estar em [0.0, 1.0], obtido {physical_error_rate}"
        )));
    }

    let erasure_rate = parse_finite_non_negative_f64(&obj["erasure_rate"], "erasure_rate")
        .map_err(QuantumEnvelopeError::InvalidCodesignBudget)?;
    if erasure_rate > 1.0 {
        return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
            "erasure_rate deve estar em [0.0, 1.0], obtido {erasure_rate}"
        )));
    }

    let realtime_decode_feasible = match &obj["realtime_decode_feasible"] {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(*b),
        other => {
            return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                "realtime_decode_feasible deve ser booleano ou null, obtido {other}"
            )));
        }
    };

    if logical_qubits >= 1 && code_distance >= 3 && realtime_decode_feasible.is_none() {
        return Err(QuantumEnvelopeError::InvalidCodesignBudget(
            "realtime_decode_feasible é obrigatório (booleano) quando logical_qubits >= 1 e code_distance >= 3"
                .to_string(),
        ));
    }

    match (decoder_latency_us, logical_cycle_time_us) {
        (Some(dec), Some(cyc)) => {
            let expected = dec <= cyc;
            if realtime_decode_feasible != Some(expected) {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(format!(
                    "realtime_decode_feasible ({realtime_decode_feasible:?}) deve coincidir exatamente com decoder_latency_us <= logical_cycle_time_us ({dec} <= {cyc} => {expected})"
                )));
            }
        }
        _ => {
            if realtime_decode_feasible == Some(true) {
                return Err(QuantumEnvelopeError::InvalidCodesignBudget(
                    "realtime_decode_feasible=true exige decoder_latency_us e logical_cycle_time_us explícitos (não nulos)"
                        .to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn is_valid_non_placeholder_sha256(hex_digest: &str) -> bool {
    if hex_digest.len() != 64 {
        return false;
    }
    if !hex_digest
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let first = hex_digest.as_bytes()[0];
    if hex_digest.bytes().all(|b| b == first) {
        return false;
    }
    if hex_digest.starts_with("deadbeef") && hex_digest.ends_with("deadbeef") {
        return false;
    }
    true
}

fn is_valid_hex_range(hex_str: &str, min_len: usize, max_len: usize) -> bool {
    let len = hex_str.len();
    len >= min_len
        && len <= max_len
        && hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_basic_rfc3339(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && (ts.ends_with('Z')
            || (bytes.len() >= 25
                && matches!(bytes[bytes.len() - 6], b'+' | b'-')
                && bytes[bytes.len() - 3] == b':'))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_word_byte(bytes[idx - 1])
}

fn has_word_boundary_after(bytes: &[u8], end_idx: usize) -> bool {
    end_idx >= bytes.len() || !is_word_byte(bytes[end_idx])
}

/// Detecta padrões históricos proibidos (endereços BTC `bc1p`/`bc1q`, `krackpot`, `puzzle 71`)
/// em paridade com `FORBIDDEN_HISTORICAL_PATTERNS` de `arkhe_rf.quantum_envelope`.
fn detect_forbidden_historical_pattern(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let len = bytes.len();

    let mut i = 0;
    while i < len {
        if has_word_boundary_before(bytes, i) {
            if bytes[i..].starts_with(b"bc1p") {
                let mut j = i + 4;
                while j < len && bytes[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j - (i + 4) >= 30 && has_word_boundary_after(bytes, j) {
                    return Some("btc_bech32m_bc1p");
                }
            }
            if bytes[i..].starts_with(b"bc1q") {
                let mut j = i + 4;
                while j < len && bytes[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j - (i + 4) >= 25 && has_word_boundary_after(bytes, j) {
                    return Some("btc_bech32_bc1q");
                }
            }
            if bytes[i..].starts_with(b"krackpot") && has_word_boundary_after(bytes, i + 8) {
                return Some("krackpot_ref");
            }
            if bytes[i..].starts_with(b"puzzle") {
                let mut j = i + 6;
                while j < len
                    && (bytes[j].is_ascii_whitespace() || matches!(bytes[j], b'_' | b'#' | b'-'))
                {
                    j += 1;
                }
                if bytes[j..].starts_with(b"71") && has_word_boundary_after(bytes, j + 2) {
                    return Some("puzzle71_ref");
                }
            }
        }
        i += 1;
    }
    None
}

fn format_jcs_float(value: f64) -> String {
    debug_assert!(value.is_finite());
    if value == 0.0 {
        return "0".to_string();
    }
    if value.fract() == 0.0 && value.abs() < 9_007_199_254_740_992.0 {
        return (value as i64).to_string();
    }

    let sign = if value < 0.0 { "-" } else { "" };
    let sci = format!("{:e}", value.abs());
    let (mantissa, exp_str) = sci
        .split_once('e')
        .expect("format!(\"{:e}\") sempre contém 'e'");
    let exp: i32 = exp_str.parse().expect("expoente válido em {:e}");
    let digits_raw: String = mantissa.chars().filter(|&c| c != '.').collect();
    let digits = digits_raw.trim_end_matches('0');
    let k = digits.len() as i32;
    let n = exp + 1;

    if k <= n && n <= 21 {
        let mut out = String::with_capacity(sign.len() + n as usize);
        out.push_str(sign);
        out.push_str(digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
        out
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{sign}{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        let zeros = "0".repeat((-n) as usize);
        format!("{sign}0.{zeros}{digits}")
    } else {
        let exp_sign = if exp >= 0 { '+' } else { '-' };
        let abs_exp = exp.unsigned_abs();
        if digits.len() == 1 {
            format!("{sign}{digits}e{exp_sign}{abs_exp}")
        } else {
            format!(
                "{sign}{}.{}e{exp_sign}{abs_exp}",
                &digits[..1],
                &digits[1..]
            )
        }
    }
}

fn write_canonical_json_map(map: &serde_json::Map<String, serde_json::Value>, out: &mut String) {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    out.push('{');
    for (idx, k) in keys.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(k).expect("string JSON sempre serializa"));
        out.push(':');
        write_canonical_json_value(&map[k], out);
    }
    out.push('}');
}

fn write_canonical_json_value(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&format_jcs_float(f));
            } else {
                out.push_str(&n.to_string());
            }
        }
        serde_json::Value::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("string JSON sempre serializa"));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json_value(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => write_canonical_json_map(map, out),
    }
}

/// Calcula o digest SHA-256 canônico determinístico do objeto `payload`
/// (chaves ordenadas, UTF-8 sem escapes ASCII, números RFC 8785 / JCS).
#[must_use]
pub fn compute_payload_canonical_sha256(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> String {
    let mut canonical = String::new();
    write_canonical_json_map(payload, &mut canonical);
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// Calcula o digest SHA-256 canônico (JSON com chaves ordenadas, sem espaços e
/// `payload_canonical_sha256` incluído na pré-imagem) dos metadados de proveniência
/// e do objeto `payload` (contrato v1.1.0). Deve coincidir byte-a-byte com o
/// produtor Python (`arkhe_rf.quantum_envelope.compute_provenance_payload_sha256`).
#[must_use]
pub fn compute_provenance_payload_sha256(envelope: &QuantumExecutionEnvelope) -> String {
    let payload_canonical_sha256 = compute_payload_canonical_sha256(&envelope.payload);
    let mut map = serde_json::Map::new();
    map.insert(
        "authority_eligible".to_string(),
        serde_json::Value::Bool(envelope.authority_eligible),
    );
    map.insert(
        "backend_name".to_string(),
        serde_json::Value::String(envelope.backend_name.clone()),
    );
    map.insert(
        "calibration_timestamp".to_string(),
        match &envelope.calibration_timestamp {
            Some(ts) => serde_json::Value::String(ts.clone()),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "circuit_hash".to_string(),
        serde_json::Value::String(envelope.circuit_hash.clone()),
    );
    map.insert(
        "circuit_ir_format".to_string(),
        serde_json::Value::String(envelope.circuit_ir_format.as_str().to_string()),
    );
    map.insert(
        "execution_regime".to_string(),
        serde_json::Value::String(envelope.execution_regime.as_str().to_string()),
    );
    map.insert(
        "noise_model_applied".to_string(),
        serde_json::Value::Bool(envelope.noise_model_applied),
    );
    map.insert(
        "payload_canonical_sha256".to_string(),
        serde_json::Value::String(payload_canonical_sha256),
    );
    map.insert(
        "provider".to_string(),
        serde_json::Value::String(envelope.provider.as_str().to_string()),
    );
    map.insert(
        "schema_version".to_string(),
        serde_json::Value::String(envelope.schema_version.clone()),
    );
    map.insert(
        "sdk_version".to_string(),
        serde_json::Value::String(envelope.sdk_version.clone()),
    );
    map.insert(
        "seed".to_string(),
        match envelope.seed {
            Some(seed) => serde_json::Value::Number(seed.into()),
            None => serde_json::Value::Null,
        },
    );
    map.insert(
        "shots".to_string(),
        serde_json::Value::Number(envelope.shots.into()),
    );

    let mut canonical = String::new();
    write_canonical_json_map(&map, &mut canonical);
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)
}

/// Valida um envelope já desserializado segundo todos os invariantes fail-closed.
pub fn validate_quantum_execution_envelope(
    envelope: &QuantumExecutionEnvelope,
) -> Result<(), QuantumEnvelopeError> {
    if envelope.schema_version != QUANTUM_ENVELOPE_SCHEMA_VERSION {
        return Err(QuantumEnvelopeError::UnsupportedSchemaVersion(
            envelope.schema_version.clone(),
        ));
    }
    if envelope.authority_eligible {
        return Err(QuantumEnvelopeError::AuthorityEligibleForbidden);
    }
    if envelope.backend_name.trim().is_empty() {
        return Err(QuantumEnvelopeError::EmptyRequiredField("backend_name"));
    }
    if envelope.sdk_version.trim().is_empty() {
        return Err(QuantumEnvelopeError::EmptyRequiredField("sdk_version"));
    }
    if envelope.shots == 0 {
        return Err(QuantumEnvelopeError::InvalidShots(0));
    }
    if !is_valid_non_placeholder_sha256(&envelope.circuit_hash) {
        return Err(QuantumEnvelopeError::InvalidCircuitHash(
            envelope.circuit_hash.clone(),
        ));
    }

    let provider_matches = match envelope.execution_regime {
        QuantumExecutionRegime::LocalAerIdeal => matches!(
            envelope.provider,
            QuantumProvider::QiskitStatevectorSampler | QuantumProvider::QiskitAerSimulator
        ),
        QuantumExecutionRegime::LocalAerNoisy => {
            matches!(envelope.provider, QuantumProvider::QiskitAerSimulator)
        }
        QuantumExecutionRegime::IbmQuantumQpu => {
            matches!(envelope.provider, QuantumProvider::IbmQuantumRuntime)
        }
        QuantumExecutionRegime::AzureQuantumQpu => {
            matches!(envelope.provider, QuantumProvider::AzureQuantum)
        }
    };
    if !provider_matches {
        return Err(QuantumEnvelopeError::ProviderRegimeMismatch {
            regime: envelope.execution_regime.as_str(),
            provider: envelope.provider.as_str(),
        });
    }

    let expected_noise = envelope.execution_regime.requires_calibration_and_noise();
    if envelope.noise_model_applied != expected_noise {
        return Err(QuantumEnvelopeError::InvalidNoiseModelFlag {
            regime: envelope.execution_regime.as_str(),
            noise_model_applied: envelope.noise_model_applied,
        });
    }

    match &envelope.calibration_timestamp {
        Some(ts) => {
            if !is_basic_rfc3339(ts) {
                return Err(QuantumEnvelopeError::InvalidProvenanceSignature(format!(
                    "calibration_timestamp fora do formato RFC 3339: {ts}"
                )));
            }
        }
        None if expected_noise => {
            return Err(QuantumEnvelopeError::MissingCalibrationTimestamp(
                envelope.execution_regime.as_str(),
            ));
        }
        None => {}
    }

    let sig = &envelope.provenance_signature;
    if sig.signer_id.trim().is_empty() {
        return Err(QuantumEnvelopeError::EmptyRequiredField(
            "provenance_signature.signer_id",
        ));
    }
    if !is_basic_rfc3339(&sig.signed_at) {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(format!(
            "signed_at fora do formato RFC 3339: {}",
            sig.signed_at
        )));
    }
    if !is_valid_non_placeholder_sha256(&sig.payload_sha256) {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(
            "payload_sha256 inválido ou placeholder".to_string(),
        ));
    }
    if !is_valid_hex_range(&sig.signature_hex, 64, 16_384) {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(
            "signature_hex inválido".to_string(),
        ));
    }

    let mut has_plasma_noise = false;
    if let Some(plasma_val) = envelope.payload.get("plasma_noise") {
        match plasma_val {
            serde_json::Value::Bool(flag) => has_plasma_noise = *flag,
            other => {
                return Err(QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(format!(
                    "payload.plasma_noise deve ser booleano, obtido {other}"
                )));
            }
        }
    }

    let mut has_positive_density_perturb = false;
    if let Some(dp_val) = envelope.payload.get("density_perturb") {
        match dp_val {
            serde_json::Value::Number(num) => {
                let Some(f) = num.as_f64().filter(|v| v.is_finite()) else {
                    return Err(QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(format!(
                        "payload.density_perturb deve ser numérico finito, obtido {num}"
                    )));
                };
                if f < 0.0 {
                    return Err(QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(format!(
                        "payload.density_perturb deve ser >= 0.0, obtido {f}"
                    )));
                }
                has_positive_density_perturb = f > 0.0;
            }
            other => {
                return Err(QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(format!(
                    "payload.density_perturb deve ser numérico finito, obtido {other}"
                )));
            }
        }
    }

    if (has_plasma_noise || has_positive_density_perturb)
        && (envelope.execution_regime != QuantumExecutionRegime::LocalAerNoisy
            || !envelope.noise_model_applied)
    {
        return Err(QuantumEnvelopeError::PlasmaNoiseRegimeMismatch(
            "metadados de perturbação de plasma (plasma_noise/density_perturb > 0) exigem execution_regime='local_aer_noisy' e noise_model_applied=true".to_string(),
        ));
    }

    if let Some(hist_val) = envelope.payload.get("historical_archive") {
        match hist_val {
            serde_json::Value::Bool(true) => {
                let circuit_source = match envelope.payload.get("circuit_source") {
                    Some(serde_json::Value::String(src)) if !src.trim().is_empty() => src,
                    _ => {
                        return Err(QuantumEnvelopeError::HistoricalCircuitHashMismatch(
                            "envelope histórico deve incluir payload.circuit_source não vazio"
                                .to_string(),
                        ));
                    }
                };
                let expected_circuit_hash = hex::encode(Sha256::digest(circuit_source.as_bytes()));
                if envelope.circuit_hash != expected_circuit_hash {
                    return Err(QuantumEnvelopeError::HistoricalCircuitHashMismatch(
                        "divergência entre circuit_hash e SHA-256 de payload.circuit_source"
                            .to_string(),
                    ));
                }
                let serialized = serde_json::to_string(envelope)
                    .map_err(|e| QuantumEnvelopeError::InvalidJson(e.to_string()))?;
                if let Some(label) = detect_forbidden_historical_pattern(&serialized) {
                    return Err(QuantumEnvelopeError::HistoricalCircuitHashMismatch(
                        format!("referência proibida ({label}) detectada no envelope histórico"),
                    ));
                }
            }
            serde_json::Value::Bool(false) => {}
            other => {
                return Err(QuantumEnvelopeError::HistoricalCircuitHashMismatch(
                    format!("payload.historical_archive deve ser booleano, obtido {other}"),
                ));
            }
        }
    }

    if let Some(timing_val) = envelope.payload.get("timing_breakdown") {
        validate_timing_breakdown(timing_val)?;
    }

    if let Some(budget_val) = envelope.payload.get("codesign_budget") {
        validate_codesign_budget(budget_val)?;
    }

    let expected_payload_sha256 = compute_provenance_payload_sha256(envelope);
    if sig.payload_sha256 != expected_payload_sha256 {
        return Err(QuantumEnvelopeError::PayloadIntegrityMismatch {
            expected: expected_payload_sha256,
            actual: sig.payload_sha256.clone(),
        });
    }
    if sig.algorithm == ProvenanceSignatureAlgorithm::Sha256EnvelopeDigestV1
        && sig.signature_hex != expected_payload_sha256
    {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(
            "signature_hex deve coincidir com payload_sha256 em sha256-envelope-digest-v1"
                .to_string(),
        ));
    }

    Ok(())
}

/// Adaptador de entrada estrito para bytes JSON de envelopes quânticos.
///
/// Rejeita chaves duplicadas, ausência ou invalidade de `execution_regime`,
/// `authority_eligible != false`, campos desconhecidos e proveniência adulterada.
pub fn parse_and_validate_quantum_envelope(
    raw_json: &[u8],
) -> Result<QuantumExecutionEnvelope, QuantumEnvelopeError> {
    let value = parse_json_value_no_duplicate_keys(raw_json)
        .map_err(|e| QuantumEnvelopeError::InvalidJson(e.to_string()))?;

    let obj = value
        .as_object()
        .ok_or_else(|| QuantumEnvelopeError::InvalidJson("raiz deve ser um objeto JSON".into()))?;

    match obj.get("execution_regime") {
        Some(serde_json::Value::String(s))
            if matches!(
                s.as_str(),
                "local_aer_ideal" | "local_aer_noisy" | "ibm_quantum_qpu" | "azure_quantum_qpu"
            ) => {}
        Some(other) => {
            return Err(QuantumEnvelopeError::MissingOrInvalidExecutionRegime(
                other.to_string(),
            ));
        }
        None => {
            return Err(QuantumEnvelopeError::MissingOrInvalidExecutionRegime(
                "ausente".to_string(),
            ));
        }
    }

    match obj.get("authority_eligible") {
        Some(serde_json::Value::Bool(false)) => {}
        _ => return Err(QuantumEnvelopeError::AuthorityEligibleForbidden),
    }

    let envelope: QuantumExecutionEnvelope = serde_json::from_value(value)
        .map_err(|e| QuantumEnvelopeError::InvalidJson(e.to_string()))?;

    validate_quantum_execution_envelope(&envelope)?;
    Ok(envelope)
}

/// Barreira explícita de autoridade para consumidores Rust / Arkhe-OS.
///
/// Mesmo um envelope quântico perfeitamente válido (`authority_eligible == false`)
/// NUNCA constitui prova de autoridade por si só. Esta função falha fechado sempre
/// que não houver um recibo válido de verificação independente vinculado ao
/// `payload_sha256` do envelope.
pub fn require_independent_verification_for_authority<'a>(
    envelope: &QuantumExecutionEnvelope,
    independent_receipt: Option<&'a IndependentVerificationReceipt>,
) -> Result<&'a IndependentVerificationReceipt, QuantumEnvelopeError> {
    validate_quantum_execution_envelope(envelope)?;

    let receipt = independent_receipt
        .ok_or(QuantumEnvelopeError::AuthorityProofDeniedWithoutIndependentVerification)?;

    if receipt.verifier_id.trim().is_empty()
        || !is_valid_non_placeholder_sha256(&receipt.evidence_digest_sha256)
        || receipt.evidence_digest_sha256 != envelope.provenance_signature.payload_sha256
    {
        return Err(QuantumEnvelopeError::AuthorityProofDeniedWithoutIndependentVerification);
    }

    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope(
        regime: QuantumExecutionRegime,
        provider: QuantumProvider,
        noise_model_applied: bool,
        calibration_timestamp: Option<&str>,
    ) -> QuantumExecutionEnvelope {
        let circuit_hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let mut env = QuantumExecutionEnvelope {
            schema_version: QUANTUM_ENVELOPE_SCHEMA_VERSION.to_string(),
            execution_regime: regime,
            provider,
            backend_name: "aer_simulator".to_string(),
            sdk_version: "qiskit==2.0.0".to_string(),
            circuit_ir_format: CircuitIrFormat::OpenQasm3,
            circuit_hash: circuit_hash.to_string(),
            seed: Some(42),
            shots: 4096,
            calibration_timestamp: calibration_timestamp.map(ToString::to_string),
            noise_model_applied,
            authority_eligible: false,
            provenance_signature: ProvenanceSignature {
                algorithm: ProvenanceSignatureAlgorithm::Sha256EnvelopeDigestV1,
                payload_sha256: String::new(),
                signature_hex: String::new(),
                signer_id: "arkhe-verify-core-test".to_string(),
                signed_at: "2026-12-29T00:00:00Z".to_string(),
            },
            payload: serde_json::Map::new(),
        };
        let digest = compute_provenance_payload_sha256(&env);
        env.provenance_signature.payload_sha256 = digest.clone();
        env.provenance_signature.signature_hex = digest;
        env
    }

    #[test]
    fn accepts_all_four_governed_execution_regimes() {
        let cases = [
            sample_envelope(
                QuantumExecutionRegime::LocalAerIdeal,
                QuantumProvider::QiskitStatevectorSampler,
                false,
                None,
            ),
            sample_envelope(
                QuantumExecutionRegime::LocalAerNoisy,
                QuantumProvider::QiskitAerSimulator,
                true,
                Some("2026-12-29T00:00:00Z"),
            ),
            sample_envelope(
                QuantumExecutionRegime::IbmQuantumQpu,
                QuantumProvider::IbmQuantumRuntime,
                true,
                Some("2026-12-29T00:00:00Z"),
            ),
            sample_envelope(
                QuantumExecutionRegime::AzureQuantumQpu,
                QuantumProvider::AzureQuantum,
                true,
                Some("2026-12-29T00:00:00Z"),
            ),
        ];

        for env in cases {
            let bytes = serde_json::to_vec(&env).expect("serialização do envelope");
            let parsed =
                parse_and_validate_quantum_envelope(&bytes).expect("envelope válido deve passar");
            assert!(!parsed.authority_eligible);
        }
    }

    #[test]
    fn rejects_missing_or_invalid_execution_regime_fail_closed() {
        let env = sample_envelope(
            QuantumExecutionRegime::LocalAerIdeal,
            QuantumProvider::QiskitAerSimulator,
            false,
            None,
        );
        let mut val = serde_json::to_value(&env).expect("value");
        val.as_object_mut().expect("obj").remove("execution_regime");
        let err = parse_and_validate_quantum_envelope(val.to_string().as_bytes())
            .expect_err("ausência de execution_regime deve falhar fechado");
        assert!(matches!(
            err,
            QuantumEnvelopeError::MissingOrInvalidExecutionRegime(_)
        ));

        val.as_object_mut().expect("obj").insert(
            "execution_regime".to_string(),
            serde_json::Value::String("unverified_simulator".to_string()),
        );
        let err = parse_and_validate_quantum_envelope(val.to_string().as_bytes())
            .expect_err("execution_regime inválido deve falhar fechado");
        assert!(matches!(
            err,
            QuantumEnvelopeError::MissingOrInvalidExecutionRegime(_)
        ));
    }

    #[test]
    fn rejects_authority_eligible_true_or_smuggled_duplicate_key() {
        let mut env = sample_envelope(
            QuantumExecutionRegime::LocalAerIdeal,
            QuantumProvider::QiskitAerSimulator,
            false,
            None,
        );
        env.authority_eligible = true;
        let bytes = serde_json::to_vec(&env).expect("serialize");
        let err = parse_and_validate_quantum_envelope(&bytes)
            .expect_err("authority_eligible=true deve ser rejeitado");
        assert_eq!(err, QuantumEnvelopeError::AuthorityEligibleForbidden);

        // Contrabando de chave duplicada
        let smuggled = r#"{"execution_regime":"local_aer_ideal","authority_eligible":false,"authority_eligible":true}"#;
        let err = parse_and_validate_quantum_envelope(smuggled.as_bytes())
            .expect_err("chave duplicada deve ser rejeitada");
        assert!(matches!(err, QuantumEnvelopeError::InvalidJson(_)));
    }

    #[test]
    fn rejects_placeholder_circuit_hash_and_missing_qpu_calibration() {
        let mut env = sample_envelope(
            QuantumExecutionRegime::LocalAerIdeal,
            QuantumProvider::QiskitAerSimulator,
            false,
            None,
        );
        env.circuit_hash = "0".repeat(64);
        let digest = compute_provenance_payload_sha256(&env);
        env.provenance_signature.payload_sha256 = digest.clone();
        env.provenance_signature.signature_hex = digest;
        let bytes = serde_json::to_vec(&env).expect("serialize");
        let err = parse_and_validate_quantum_envelope(&bytes)
            .expect_err("hash placeholder deve ser rejeitado");
        assert!(matches!(err, QuantumEnvelopeError::InvalidCircuitHash(_)));

        let qpu_missing_cal = sample_envelope(
            QuantumExecutionRegime::IbmQuantumQpu,
            QuantumProvider::IbmQuantumRuntime,
            true,
            None,
        );
        let bytes = serde_json::to_vec(&qpu_missing_cal).expect("serialize");
        let err = parse_and_validate_quantum_envelope(&bytes)
            .expect_err("QPU sem calibration_timestamp deve ser rejeitado");
        assert_eq!(
            err,
            QuantumEnvelopeError::MissingCalibrationTimestamp("ibm_quantum_qpu")
        );
    }

    #[test]
    fn denies_authority_proof_without_matching_independent_verification() {
        let env = sample_envelope(
            QuantumExecutionRegime::IbmQuantumQpu,
            QuantumProvider::IbmQuantumRuntime,
            true,
            Some("2026-12-29T00:00:00Z"),
        );

        let err = require_independent_verification_for_authority(&env, None).expect_err(
            "envelope quântico sem verificador independente não pode conferir autoridade",
        );
        assert_eq!(
            err,
            QuantumEnvelopeError::AuthorityProofDeniedWithoutIndependentVerification
        );

        let wrong_receipt = IndependentVerificationReceipt {
            verifier_id: "arkhe-independent-verifier-v1".to_string(),
            evidence_digest_sha256:
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        };
        let err = require_independent_verification_for_authority(&env, Some(&wrong_receipt))
            .expect_err("recibo com digest divergente ou placeholder deve ser rejeitado");
        assert_eq!(
            err,
            QuantumEnvelopeError::AuthorityProofDeniedWithoutIndependentVerification
        );

        let valid_receipt = IndependentVerificationReceipt {
            verifier_id: "arkhe-independent-verifier-v1".to_string(),
            evidence_digest_sha256: env.provenance_signature.payload_sha256.clone(),
        };
        let accepted = require_independent_verification_for_authority(&env, Some(&valid_receipt))
            .expect("recibo independente vinculado ao payload_sha256 deve ser aceito");
        assert_eq!(accepted.verifier_id, "arkhe-independent-verifier-v1");
    }

    #[test]
    fn test_parses_real_python_emitted_envelope_fixture() {
        // Fixtures JSON verbatim emitidos por
        // `arkhe_rf.quantum_envelope.build_quantum_execution_envelope` e validados
        // contra `schemas/quantum-execution-envelope.schema.json` via `jsonschema`.
        const PYTHON_IDEAL_ENVELOPE_JSON: &str = r#"{
  "schema_version": "1.1.0",
  "execution_regime": "local_aer_ideal",
  "provider": "qiskit_statevector_sampler",
  "backend_name": "statevector_sampler",
  "sdk_version": "qiskit==2.0.0",
  "circuit_ir_format": "openqasm3",
  "circuit_hash": "0804fee4a24dc240ad78525b121a4d0664bf7478e86a0b916cf3ac1663da2b7a",
  "seed": 7,
  "shots": 256,
  "calibration_timestamp": null,
  "noise_model_applied": false,
  "authority_eligible": false,
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "d682910806c5df481cb3e870205dd007610354d1784a8a9cfac296098f4b5a59",
    "signature_hex": "d682910806c5df481cb3e870205dd007610354d1784a8a9cfac296098f4b5a59",
    "signer_id": "arkhe-rf-statevector-sampler",
    "signed_at": "2026-12-29T00:00:00Z"
  },
  "payload": {
    "counts_total": 2,
    "phi_estimated": 0.25
  }
}"#;
        const EXPECTED_IDEAL_SHA256: &str =
            "d682910806c5df481cb3e870205dd007610354d1784a8a9cfac296098f4b5a59";

        const PYTHON_NOISY_ENVELOPE_JSON: &str = r#"{
  "schema_version": "1.1.0",
  "execution_regime": "local_aer_noisy",
  "provider": "qiskit_aer_simulator",
  "backend_name": "aer_simulator",
  "sdk_version": "qiskit==2.0.0",
  "circuit_ir_format": "openqasm3",
  "circuit_hash": "77f83595623d85d9056cf11bd46ac60b3a2ac9b9caef206f7e8e304960ab12fe",
  "seed": 42,
  "shots": 2048,
  "calibration_timestamp": "2026-12-29T00:00:00Z",
  "noise_model_applied": true,
  "authority_eligible": false,
  "provenance_signature": {
    "algorithm": "sha256-envelope-digest-v1",
    "payload_sha256": "61c6aaf4ade8d85a81ef3a7b7875652395c3f4a43e11bbe0550b982ff8fec91a",
    "signature_hex": "61c6aaf4ade8d85a81ef3a7b7875652395c3f4a43e11bbe0550b982ff8fec91a",
    "signer_id": "arkhe-rf-aer-simulator",
    "signed_at": "2026-12-29T00:00:00Z"
  },
  "payload": {
    "counts_total": 4,
    "circuit_name": "bell_pair_noisy"
  }
}"#;
        const EXPECTED_NOISY_SHA256: &str =
            "61c6aaf4ade8d85a81ef3a7b7875652395c3f4a43e11bbe0550b982ff8fec91a";

        let ideal = parse_and_validate_quantum_envelope(PYTHON_IDEAL_ENVELOPE_JSON.as_bytes())
            .expect("fixture ideal emitido pelo Python deve ser aceito em Rust");
        assert_eq!(
            ideal.execution_regime,
            QuantumExecutionRegime::LocalAerIdeal
        );
        assert_eq!(ideal.provider, QuantumProvider::QiskitStatevectorSampler);
        assert!(!ideal.authority_eligible);
        assert_eq!(
            ideal.provenance_signature.payload_sha256,
            EXPECTED_IDEAL_SHA256
        );
        assert_eq!(
            compute_provenance_payload_sha256(&ideal),
            EXPECTED_IDEAL_SHA256
        );

        let noisy = parse_and_validate_quantum_envelope(PYTHON_NOISY_ENVELOPE_JSON.as_bytes())
            .expect("fixture ruidoso emitido pelo Python deve ser aceito em Rust");
        assert_eq!(
            noisy.execution_regime,
            QuantumExecutionRegime::LocalAerNoisy
        );
        assert_eq!(noisy.provider, QuantumProvider::QiskitAerSimulator);
        assert!(!noisy.authority_eligible);
        assert_eq!(
            noisy.provenance_signature.payload_sha256,
            EXPECTED_NOISY_SHA256
        );
        assert_eq!(
            compute_provenance_payload_sha256(&noisy),
            EXPECTED_NOISY_SHA256
        );

        // Teste negativo: adulterar metadado protegido de proveniência no fixture Python deve falhar fechado.
        let tampered = PYTHON_NOISY_ENVELOPE_JSON.replace("\"shots\": 2048", "\"shots\": 4096");
        let err = parse_and_validate_quantum_envelope(tampered.as_bytes())
            .expect_err("adulteração de shots no fixture Python deve invalidar payload_sha256");
        assert!(matches!(
            err,
            QuantumEnvelopeError::PayloadIntegrityMismatch { .. }
        ));
    }

    #[test]
    fn canonical_jcs_float_formatting_matches_rfc8785() {
        assert_eq!(format_jcs_float(0.0), "0");
        assert_eq!(format_jcs_float(-0.0), "0");
        assert_eq!(format_jcs_float(2.0), "2");
        assert_eq!(format_jcs_float(-42.0), "-42");
        assert_eq!(format_jcs_float(0.25), "0.25");
        assert_eq!(format_jcs_float(1e-5), "0.00001");
        assert_eq!(format_jcs_float(1e-6), "0.000001");
        assert_eq!(format_jcs_float(1e-7), "1e-7");
        assert_eq!(format_jcs_float(1.5e-7), "1.5e-7");
        assert_eq!(format_jcs_float(1e20), "100000000000000000000");
        assert_eq!(format_jcs_float(1e21), "1e+21");
        assert_eq!(format_jcs_float(1.9840700575445462), "1.9840700575445462");
    }
}
