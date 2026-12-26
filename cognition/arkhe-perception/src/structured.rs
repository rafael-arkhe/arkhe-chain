//! Validacao deterministica de candidatos estruturados de percepcao via `llguidance`
//! e ancoragem em snapshot imutavel `EvidenceReader`.
//! Sem rede, FFI, relogio ou autoridade de assinatura.

use crate::Observation;
use arkhe_cognition_sdk::{
    worker::WorkerExecutionRecord, Digest32, EvidenceReader, MODEL_CANDIDATE_PAYLOAD_DOMAIN,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const PERCEPTION_CANDIDATE_KIND: &str = "arkhe/model-perception-candidate/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationFact {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerceptionCandidate {
    pub domain: String,
    pub summary: String,
    pub facts: Vec<ObservationFact>,
    pub confidence_bps: u16,
}

/// Esquema JSON canonico compartilhado com trabalhadores externos de inferencia
/// para decodificacao restrita por gramatica (`llguidance`).
pub fn perception_candidate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "domain": { "type": "string", "minLength": 1, "maxLength": 128 },
            "summary": { "type": "string", "minLength": 1, "maxLength": 2048 },
            "facts": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "key": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "value": { "type": "string", "minLength": 1, "maxLength": 512 }
                    },
                    "required": ["key", "value"]
                }
            },
            "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 }
        },
        "required": ["domain", "summary", "facts", "confidence_bps"]
    })
}

/// Digest BLAKE3 deterministico do esquema de percepcao para vinculacao no `HostAdmission`.
pub fn perception_schema_digest() -> Digest32 {
    let bytes = serde_json::to_vec(&perception_candidate_schema())
        .expect("static perception schema serializes");
    Digest32::blake3(b"AKG:PERCEPTION:SCHEMA:v1\0", &bytes)
}

/// Valida os bytes JSON brutos contra um esquema JSON usando `llguidance` em nivel de byte.
pub fn validate_json_with_llguidance(schema: &Value, raw_json: &[u8]) -> Result<(), &'static str> {
    if raw_json.is_empty() {
        return Err("empty candidate payload");
    }
    let env = ApproximateTokEnv::single_byte_env();
    let grammar = TopLevelGrammar::from_json_schema(schema.clone());
    let factory = ParserFactory::new_simple(&env).map_err(|_| "llguidance factory error")?;
    let parser = factory
        .create_parser(grammar)
        .map_err(|_| "invalid llguidance schema")?;
    let mut matcher = Matcher::new(Ok(parser));
    let tokens = env.tokenize_bytes(raw_json);
    matcher
        .consume_tokens(&tokens)
        .map_err(|_| "llguidance grammar violation")?;
    if !matcher.is_accepting().unwrap_or(false) {
        return Err("incomplete grammar-constrained payload");
    }
    Ok(())
}

/// Verifica que um candidato de percepcao produzido por modelo externo foi autenticado
/// pelo host em `EvidenceReader`, conforma-se a gramatica `llguidance` e respeita
/// invariantes semanticos antes de emitir `Observation` e `WorkerExecutionRecord`.
pub fn observe_verified_candidate(
    candidate_ref: Digest32,
    raw_json: &[u8],
    evidence: &EvidenceReader,
) -> Result<(PerceptionCandidate, Observation, WorkerExecutionRecord), &'static str> {
    let envelope =
        evidence.verify_payload(candidate_ref, MODEL_CANDIDATE_PAYLOAD_DOMAIN, raw_json)?;
    if envelope.kind != PERCEPTION_CANDIDATE_KIND {
        return Err("unexpected evidence kind for perception candidate");
    }
    let schema = perception_candidate_schema();
    validate_json_with_llguidance(&schema, raw_json)?;

    let candidate: PerceptionCandidate =
        crate::parse_json_slice_strict(raw_json).map_err(|err| match err {
            crate::StrictJsonError::DuplicateKey(_) => "duplicate JSON key in perception candidate",
            crate::StrictJsonError::InvalidJson(_) => "perception candidate schema mismatch",
        })?;
    if candidate.domain.trim().is_empty()
        || candidate.summary.trim().is_empty()
        || candidate.facts.is_empty()
        || candidate.confidence_bps > 10_000
    {
        return Err("invalid perception candidate bounds");
    }
    for fact in &candidate.facts {
        if fact.key.trim().is_empty() || fact.value.trim().is_empty() {
            return Err("empty perception fact");
        }
    }

    let input_digest = Digest32::blake3(b"AKG:PERCEPTION:INPUT:v1\0", raw_json);
    let canonical_rep =
        serde_json::to_vec(&candidate).map_err(|_| "canonical perception encoding failed")?;
    let representation_digest = Digest32::blake3(b"AKG:PERCEPTION:REP:v1\0", &canonical_rep);
    let uncertainty_bps = 10_000u16.saturating_sub(candidate.confidence_bps);

    let obs = Observation {
        input_digest,
        representation_digest,
        encoder_attestation: Some(candidate_ref),
        capture_timestamp_ns: None,
        capture_to_timestamp_ns: None,
        rejected: false,
        feature_count: candidate.facts.len() as u32,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-perception".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: representation_digest,
        evidence_refs: vec![candidate_ref],
        confidence_bps: Some(candidate.confidence_bps),
        uncertainty_note: Some(format!(
            "llguidance schema-verified perception candidate (uncertainty_bps={uncertainty_bps}); model claim requires downstream verification"
        )),
        execution_id: format!("perception:{}", representation_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((candidate, obs, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};

    #[test]
    fn valid_perception_candidate_passes_llguidance_and_host_admission() {
        let mut host = HostAdmission::default();
        let raw = br#"{"domain":"ops","summary":"CPU load elevated on node-2","facts":[{"key":"node","value":"node-2"},{"key":"cpu_pct","value":"92"}],"confidence_bps":8200}"#;
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2026".into(),
            kind: PERCEPTION_CANDIDATE_KIND.into(),
            grammar_schema_digest: perception_schema_digest(),
            payload_bytes: raw.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (record_hash, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        let (parsed, obs, wer) = observe_verified_candidate(record_hash, raw, &reader).unwrap();
        assert_eq!(parsed.domain, "ops");
        assert_eq!(parsed.facts.len(), 2);
        assert_eq!(obs.encoder_attestation, Some(record_hash));
        assert_eq!(wer.confidence_bps, Some(8200));
        assert_eq!(wer.evidence_refs, vec![record_hash]);
    }

    #[test]
    fn rejects_ungrounded_and_malformed_candidates() {
        let empty_reader = EvidenceReader::from_snapshot(vec![]).unwrap();
        let raw = br#"{"domain":"ops","summary":"ok","facts":[{"key":"k","value":"v"}],"confidence_bps":5000}"#;
        assert_eq!(
            observe_verified_candidate(Digest32::blake3(b"missing", raw), raw, &empty_reader)
                .unwrap_err(),
            "evidence record missing from snapshot"
        );

        let mut host = HostAdmission::default();
        let malformed = br#"<think>reasoning</think>{"domain":"ops","summary":"ok","facts":[{"key":"k","value":"v"}],"confidence_bps":5000}"#;
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2026".into(),
            kind: PERCEPTION_CANDIDATE_KIND.into(),
            grammar_schema_digest: perception_schema_digest(),
            payload_bytes: malformed.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (record_hash, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        assert_eq!(
            observe_verified_candidate(record_hash, malformed, &reader).unwrap_err(),
            "llguidance grammar violation"
        );
    }
}
