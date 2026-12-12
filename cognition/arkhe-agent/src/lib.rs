#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{
    work::WorkIntent, worker::WorkerExecutionRecord, CanonicalEncode, Digest32,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub mod budget_pco;
pub mod eval_learning;
pub mod license_pco;
pub mod planner;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub step_id: String,
    pub action: String,
    pub protected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<PlanStep>,
    pub plan_digest: Digest32,
}

struct StepPlanProjection(Value);

impl CanonicalEncode for StepPlanProjection {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:PLAN:v0\0";

    fn unsigned_projection(&self) -> Value {
        self.0.clone()
    }
}

fn validate_steps(steps: &[PlanStep]) -> Result<u32, &'static str> {
    if steps.len() > planner::MAX_ACTIONS {
        return Err("plan exceeds maximum step budget");
    }
    let mut seen_ids = BTreeSet::new();
    let mut protected_count = 0u32;
    for step in steps {
        if step.step_id.is_empty() || step.step_id != step.step_id.trim() {
            return Err("invalid step_id in plan");
        }
        if step.action.is_empty() || step.action != step.action.trim() {
            return Err("invalid action in plan");
        }
        if !seen_ids.insert(step.step_id.as_str()) {
            return Err("duplicate step_id in plan");
        }
        if step.protected {
            protected_count += 1;
        }
    }
    Ok(protected_count)
}

/// Validates a proposed step sequence against structural invariants (non-empty trimmed IDs/actions,
/// unique step IDs, bounded length) and emits a canonical `Plan` and `WorkerExecutionRecord`.
pub fn try_plan(
    intent: &WorkIntent,
    steps: Vec<PlanStep>,
) -> Result<(Plan, WorkerExecutionRecord), &'static str> {
    let protected_count = validate_steps(&steps)?;
    let input_digest = intent.digest();
    let plan_digest = StepPlanProjection(json!({
        "schema": 1,
        "input_digest": input_digest,
        "steps": steps.iter().map(|s| json!({
            "step_id": s.step_id,
            "action": s.action,
            "protected": s.protected,
        })).collect::<Vec<_>>(),
        "protected_steps": protected_count,
    }))
    .object_digest();
    let plan = Plan { steps, plan_digest };
    let note = format!(
        "validated plan ({} steps, {} protected); plan is a proposal, not authorization",
        plan.steps.len(),
        protected_count
    );
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some(note),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
    };
    Ok((plan, record))
}

/// Validates and canonicalizes a proposed step plan without granting execution authority.
/// Malformed steps fail closed with a rejected digest and note.
pub fn plan(intent: &WorkIntent, steps: Vec<PlanStep>) -> (Plan, WorkerExecutionRecord) {
    match try_plan(intent, steps) {
        Ok(valid) => valid,
        Err(reason) => {
            let input_digest = intent.digest();
            let mut preimage = input_digest.0.to_vec();
            preimage.extend_from_slice(reason.as_bytes());
            let plan_digest = Digest32::blake3(b"AKG:PLAN:REJECTED:v1\0", &preimage);
            let plan = Plan {
                steps: vec![],
                plan_digest,
            };
            let record = WorkerExecutionRecord {
                classification: None,
                operation: None,
                module_id: "arkhe-agent".into(),
                module_version: env!("CARGO_PKG_VERSION").into(),
                input_digest,
                output_digest: plan_digest,
                evidence_refs: vec![],
                confidence_bps: None,
                uncertainty_note: Some(format!(
                    "rejected malformed plan ({reason}); plan is a proposal, not authorization"
                )),
                execution_id: format!("agent:{}", plan_digest.to_hex()),
            };
            (plan, record)
        }
    }
}
