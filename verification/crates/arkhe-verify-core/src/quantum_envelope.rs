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
pub const QUANTUM_ENVELOPE_SCHEMA_VERSION: &str = "1.0.0";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observational_payload_sha256: Option<String>,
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
        "FAIL_CLOSED: provenance_signature.observational_payload_sha256 ausente (obrigatório em modo estrito)"
    )]
    MissingObservationalPayloadSha256,
    #[error(
        "FAIL_CLOSED: observational_payload_sha256 divergente: esperado {expected}, obtido {actual}"
    )]
    ObservationalPayloadSha256Mismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: metadados de perturbação de plasma inválidos: {0}")]
    InvalidPlasmaNoiseMetadata(String),
    #[error("FAIL_CLOSED: integridade de arquivo histórico violada: {0}")]
    InvalidHistoricalArchive(String),
    #[error(
        "FAIL_CLOSED: resultado quântico não pode ser aceito como prova de autoridade sem verificação independente"
    )]
    AuthorityProofDeniedWithoutIndependentVerification,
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

/// Calcula o digest SHA-256 canônico (JSON com chaves ordenadas e sem espaços)
/// dos metadados de proveniência do circuito. Deve coincidir byte-a-byte com o
/// produtor Python (`arkhe_rf.quantum_envelope.compute_provenance_payload_sha256`).
#[must_use]
pub fn compute_provenance_payload_sha256(envelope: &QuantumExecutionEnvelope) -> String {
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

    // serde_json::Map usa BTreeMap por padrão -> chaves ordenadas lexicograficamente,
    // e to_string() serializa sem espaços (separadores "," e ":"), igual ao Python.
    let canonical = serde_json::Value::Object(map).to_string();
    let digest = Sha256::digest(canonical.as_bytes());
    hex::encode(digest)
}

fn write_canonical_json_value(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_by_key(|(a, _)| *a);
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical_json_value(v, out);
            }
            out.push('}');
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
        primitive => {
            out.push_str(&primitive.to_string());
        }
    }
}

/// Calcula o digest SHA-256 canônico (JSON com chaves ordenadas em todos os níveis,
/// sem espaços e UTF-8 sem escape ASCII) do objeto `payload` observacional.
/// Deve coincidir byte-a-byte com `arkhe_rf.quantum_envelope.compute_observational_payload_sha256`.
#[must_use]
pub fn compute_observational_payload_sha256(
    payload: &serde_json::Map<String, serde_json::Value>,
) -> String {
    let mut canonical = String::new();
    write_canonical_json_value(&serde_json::Value::Object(payload.clone()), &mut canonical);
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

    let expected_payload_sha256 = compute_provenance_payload_sha256(envelope);
    if sig.payload_sha256 != expected_payload_sha256 {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(format!(
            "payload_sha256 divergente: esperado {expected_payload_sha256}, obtido {}",
            sig.payload_sha256
        )));
    }
    if sig.algorithm == ProvenanceSignatureAlgorithm::Sha256EnvelopeDigestV1
        && sig.signature_hex != expected_payload_sha256
    {
        return Err(QuantumEnvelopeError::InvalidProvenanceSignature(
            "signature_hex deve coincidir com payload_sha256 em sha256-envelope-digest-v1"
                .to_string(),
        ));
    }

    if let Some(actual_obs_sha256) = &sig.observational_payload_sha256 {
        if !is_valid_non_placeholder_sha256(actual_obs_sha256) {
            return Err(QuantumEnvelopeError::InvalidProvenanceSignature(
                "observational_payload_sha256 inválido ou placeholder".to_string(),
            ));
        }
        let expected_obs_sha256 = compute_observational_payload_sha256(&envelope.payload);
        if actual_obs_sha256 != &expected_obs_sha256 {
            return Err(QuantumEnvelopeError::ObservationalPayloadSha256Mismatch {
                expected: expected_obs_sha256,
                actual: actual_obs_sha256.clone(),
            });
        }
    }

    let mut has_plasma_noise = false;
    if let Some(plasma_val) = envelope.payload.get("plasma_noise") {
        match plasma_val {
            serde_json::Value::Bool(flag) => has_plasma_noise = *flag,
            other => {
                return Err(QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(format!(
                    "payload.plasma_noise deve ser booleano, obtido {other}"
                )));
            }
        }
    }

    let mut has_positive_density_perturb = false;
    if let Some(dp_val) = envelope.payload.get("density_perturb") {
        let Some(dp_f64) = dp_val.as_f64().filter(|v| v.is_finite()) else {
            return Err(QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(format!(
                "payload.density_perturb deve ser numérico finito, obtido {dp_val}"
            )));
        };
        if dp_f64 < 0.0 {
            return Err(QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(format!(
                "payload.density_perturb deve ser >= 0.0, obtido {dp_f64}"
            )));
        }
        has_positive_density_perturb = dp_f64 > 0.0;
    }

    if (has_plasma_noise || has_positive_density_perturb)
        && (envelope.execution_regime != QuantumExecutionRegime::LocalAerNoisy
            || !envelope.noise_model_applied)
    {
        return Err(QuantumEnvelopeError::InvalidPlasmaNoiseMetadata(
            "metadados de perturbação de plasma (plasma_noise/density_perturb > 0) exigem execution_regime='local_aer_noisy' e noise_model_applied=true"
                .to_string(),
        ));
    }

    if let Some(hist_val) = envelope.payload.get("historical_archive") {
        let is_historical = match hist_val {
            serde_json::Value::Bool(flag) => *flag,
            other => {
                return Err(QuantumEnvelopeError::InvalidHistoricalArchive(format!(
                    "payload.historical_archive deve ser booleano, obtido {other}"
                )));
            }
        };
        if is_historical {
            let circuit_source = match envelope.payload.get("circuit_source") {
                Some(serde_json::Value::String(src)) if !src.trim().is_empty() => src,
                _ => {
                    return Err(QuantumEnvelopeError::InvalidHistoricalArchive(
                        "envelope histórico deve incluir payload.circuit_source não vazio"
                            .to_string(),
                    ));
                }
            };
            let expected_circuit_hash = hex::encode(Sha256::digest(circuit_source.as_bytes()));
            if envelope.circuit_hash != expected_circuit_hash {
                return Err(QuantumEnvelopeError::InvalidHistoricalArchive(format!(
                    "divergência entre circuit_hash ({}) e SHA-256 de payload.circuit_source ({expected_circuit_hash})",
                    envelope.circuit_hash
                )));
            }
        }
    }

    Ok(())
}

/// Exige modo estrito com `provenance_signature.observational_payload_sha256` presente e íntegro.
pub fn require_bound_observational_payload(
    envelope: &QuantumExecutionEnvelope,
) -> Result<&str, QuantumEnvelopeError> {
    validate_quantum_execution_envelope(envelope)?;
    envelope
        .provenance_signature
        .observational_payload_sha256
        .as_deref()
        .ok_or(QuantumEnvelopeError::MissingObservationalPayloadSha256)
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
                observational_payload_sha256: None,
                signature_hex: String::new(),
                signer_id: "arkhe-verify-core-test".to_string(),
                signed_at: "2026-12-29T00:00:00Z".to_string(),
            },
            payload: serde_json::Map::new(),
        };
        let digest = compute_provenance_payload_sha256(&env);
        let obs_digest = compute_observational_payload_sha256(&env.payload);
        env.provenance_signature.payload_sha256 = digest.clone();
        env.provenance_signature.observational_payload_sha256 = Some(obs_digest);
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
  "schema_version": "1.0.0",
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
    "payload_sha256": "363d4ebc29359ccb81d36f9591e1ba0898853a4806b66b69e1f8dc4c3719f6e2",
    "signature_hex": "363d4ebc29359ccb81d36f9591e1ba0898853a4806b66b69e1f8dc4c3719f6e2",
    "signer_id": "arkhe-rf-statevector-sampler",
    "signed_at": "2026-12-29T00:00:00Z"
  },
  "payload": {
    "counts_total": 2,
    "phi_estimated": 0.25
  }
}"#;
        const EXPECTED_IDEAL_SHA256: &str =
            "363d4ebc29359ccb81d36f9591e1ba0898853a4806b66b69e1f8dc4c3719f6e2";

        const PYTHON_NOISY_ENVELOPE_JSON: &str = r#"{
  "schema_version": "1.0.0",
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
    "payload_sha256": "d3cad5dde94f30233fd32d83ae305ef6caf02b85a17225a761fa69578924d12d",
    "signature_hex": "d3cad5dde94f30233fd32d83ae305ef6caf02b85a17225a761fa69578924d12d",
    "signer_id": "arkhe-rf-aer-simulator",
    "signed_at": "2026-12-29T00:00:00Z"
  },
  "payload": {
    "counts_total": 4,
    "circuit_name": "bell_pair_noisy"
  }
}"#;
        const EXPECTED_NOISY_SHA256: &str =
            "d3cad5dde94f30233fd32d83ae305ef6caf02b85a17225a761fa69578924d12d";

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
            QuantumEnvelopeError::InvalidProvenanceSignature(_)
        ));
    }
}
