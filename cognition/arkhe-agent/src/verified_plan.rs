//! Verificacao deterministica de planos candidatos gerados por modelos externos.
//! Valida esquema JSON via `llguidance`, ancoragem em `EvidenceReader`,
//! pre-condicoes sequenciais e presenca obrigatoria de rollback para passos protegidos.

use crate::{Plan, PlanStep};
use arkhe_cognition_sdk::{
    work::WorkIntent, worker::WorkerExecutionRecord, Digest32, EvidenceReader,
    MODEL_CANDIDATE_PAYLOAD_DOMAIN,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const PLAN_CANDIDATE_KIND: &str = "arkhe/model-plan-candidate/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPlanStep {
    pub step_id: String,
    pub action: String,
    pub protected: bool,
    pub preconditions: Vec<String>,
    pub effects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCandidate {
    pub intent_summary: String,
    pub steps: Vec<VerifiedPlanStep>,
    pub rollback_action: Option<String>,
    pub confidence_bps: u16,
}

/// Esquema JSON canonico para decodificacao restrita por gramatica (`llguidance`) de planos.
pub fn plan_candidate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "intent_summary": { "type": "string", "minLength": 1, "maxLength": 1024 },
            "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "step_id": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "action": { "type": "string", "minLength": 1, "maxLength": 256 },
                        "protected": { "type": "boolean" },
                        "preconditions": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1, "maxLength": 128 }
                        },
                        "effects": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1, "maxLength": 128 }
                        }
                    },
                    "required": ["step_id", "action", "protected", "preconditions", "effects"]
                }
            },
            "rollback_action": {
                "anyOf": [
                    { "type": "string", "minLength": 1, "maxLength": 256 },
                    { "type": "null" }
                ]
            },
            "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 }
        },
        "required": ["intent_summary", "steps", "rollback_action", "confidence_bps"]
    })
}

pub fn plan_schema_digest() -> Digest32 {
    let bytes =
        serde_json::to_vec(&plan_candidate_schema()).expect("static plan schema serializes");
    Digest32::blake3(b"AKG:PLAN:SCHEMA:v1\0", &bytes)
}

pub fn validate_plan_json_with_llguidance(raw_json: &[u8]) -> Result<(), &'static str> {
    if raw_json.is_empty() {
        return Err("empty plan candidate payload");
    }
    let schema = plan_candidate_schema();
    let env = ApproximateTokEnv::single_byte_env();
    let grammar = TopLevelGrammar::from_json_schema(schema);
    let factory = ParserFactory::new_simple(&env).map_err(|_| "llguidance factory error")?;
    let parser = factory
        .create_parser(grammar)
        .map_err(|_| "invalid llguidance plan schema")?;
    let mut matcher = Matcher::new(Ok(parser));
    let tokens = env.tokenize_bytes(raw_json);
    matcher
        .consume_tokens(&tokens)
        .map_err(|_| "llguidance grammar violation")?;
    if !matcher.is_accepting().unwrap_or(false) {
        return Err("incomplete grammar-constrained plan payload");
    }
    Ok(())
}

/// Verifica um candidato de plano ancorado em `EvidenceReader`:
/// 1. Confirma autenticacao de payload em `EvidenceReader` e tipo de evidencia;
/// 2. Valida gramatica JSON com `llguidance`;
/// 3. Verifica unicidade de `step_id`, satisfacao sequencial de pre-condicoes
///    a partir de `initial_facts` e presenca de `rollback_action` quando ha passos protegidos.
pub fn plan_verified(
    intent: &WorkIntent,
    candidate_ref: Digest32,
    raw_json: &[u8],
    initial_facts: &[String],
    evidence: &EvidenceReader,
) -> Result<(Plan, WorkerExecutionRecord), &'static str> {
    let envelope =
        evidence.verify_payload(candidate_ref, MODEL_CANDIDATE_PAYLOAD_DOMAIN, raw_json)?;
    if envelope.kind != PLAN_CANDIDATE_KIND {
        return Err("unexpected evidence kind for plan candidate");
    }
    validate_plan_json_with_llguidance(raw_json)?;

    let candidate: PlanCandidate =
        serde_json::from_slice(raw_json).map_err(|_| "plan candidate schema mismatch")?;
    if candidate.intent_summary.trim().is_empty()
        || candidate.steps.is_empty()
        || candidate.confidence_bps > 10_000
    {
        return Err("invalid plan candidate bounds");
    }

    let mut seen_ids = BTreeSet::new();
    let mut facts: BTreeSet<String> = initial_facts.iter().cloned().collect();
    let mut has_protected = false;
    let mut steps = Vec::with_capacity(candidate.steps.len());

    for step in &candidate.steps {
        if step.step_id.trim().is_empty() || step.action.trim().is_empty() {
            return Err("empty plan step id or action");
        }
        if !seen_ids.insert(step.step_id.clone()) {
            return Err("duplicate plan step id");
        }
        for pre in &step.preconditions {
            if !facts.contains(pre) {
                return Err("plan step precondition not satisfied");
            }
        }
        for eff in &step.effects {
            if eff.trim().is_empty() {
                return Err("empty plan step effect");
            }
            facts.insert(eff.clone());
        }
        if step.protected {
            has_protected = true;
        }
        steps.push(PlanStep {
            step_id: step.step_id.clone(),
            action: step.action.clone(),
            protected: step.protected,
        });
    }

    if has_protected
        && candidate
            .rollback_action
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err("protected plan requires non-empty rollback_action");
    }

    let input_digest = intent.digest();
    let canonical = serde_json::to_vec(&candidate).map_err(|_| "plan encoding failed")?;
    let plan_digest = Digest32::blake3(b"AKG:PLAN:v1\0", &canonical);
    let uncertainty_bps = 10_000u16.saturating_sub(candidate.confidence_bps);

    let plan = Plan { steps, plan_digest };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![candidate_ref],
        confidence_bps: Some(candidate.confidence_bps),
        uncertainty_note: Some(format!(
            "verified plan proposal (preconditions checked, uncertainty_bps={uncertainty_bps}); requires ContainmentGate authorization"
        )),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((plan, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::{
        work::{RequestIdentity, WorkIntentType},
        HostAdmission, UntrustedModelCandidate,
    };

    fn test_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "operator".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32::ZERO,
            parameters_digest: Digest32::ZERO,
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity(Digest32::ZERO),
            claimed_created_at: 1,
        }
    }

    #[test]
    fn accepts_valid_plan_with_satisfied_preconditions_and_rollback() {
        let mut host = HostAdmission::default();
        let raw = br#"{"intent_summary":"drain and publish","steps":[{"step_id":"s1","action":"drain_node","protected":false,"preconditions":["node_healthy"],"effects":["node_drained"]},{"step_id":"s2","action":"publish_release","protected":true,"preconditions":["node_drained"],"effects":["release_published"]}],"rollback_action":"restore_previous_release","confidence_bps":7800}"#;
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (cand_ref, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        let (plan, wer) = plan_verified(
            &test_intent(),
            cand_ref,
            raw,
            &["node_healthy".into()],
            &reader,
        )
        .unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(wer.confidence_bps, Some(7800));
        assert_eq!(wer.evidence_refs, vec![cand_ref]);
    }

    #[test]
    fn rejects_unsatisfied_precondition_and_missing_rollback() {
        let mut host = HostAdmission::default();
        let raw_bad_pre = br#"{"intent_summary":"bad pre","steps":[{"step_id":"s1","action":"publish","protected":true,"preconditions":["missing_fact"],"effects":["done"]}],"rollback_action":"undo","confidence_bps":7000}"#;
        let cand1 = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw_bad_pre.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (ref1, reader1) = host.admit_model_candidate(&cand1, b"", b"").unwrap();
        assert_eq!(
            plan_verified(&test_intent(), ref1, raw_bad_pre, &[], &reader1).unwrap_err(),
            "plan step precondition not satisfied"
        );

        let raw_no_rb = br#"{"intent_summary":"no rollback","steps":[{"step_id":"s1","action":"publish","protected":true,"preconditions":[],"effects":["done"]}],"rollback_action":null,"confidence_bps":7000}"#;
        let cand2 = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw_no_rb.to_vec(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (ref2, reader2) = host.admit_model_candidate(&cand2, b"", b"").unwrap();
        assert_eq!(
            plan_verified(&test_intent(), ref2, raw_no_rb, &[], &reader2).unwrap_err(),
            "protected plan requires non-empty rollback_action"
        );
    }
}
