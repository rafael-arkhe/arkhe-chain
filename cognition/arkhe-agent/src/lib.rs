#![forbid(unsafe_code)]

use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use arkhe_metacognition::{AccessMarker, BroadcastEvent, BroadcastToMetacognition};

pub mod budget_pco;
pub mod eval_learning;
pub mod planner;
pub mod verified_plan;

pub use planner::{Planner, PlanningError, PlanningTask, TopologicalDagPlanner};

#[derive(Debug, Clone)]
pub struct PlanStep {
    pub step_id: String,
    pub action: String,
    pub protected: bool,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub steps: Vec<PlanStep>,
    pub plan_digest: Digest32,
}

/// Propaga uma proposta de plano (`Plan`) pelo ponto de acoplamento ablatável
/// [`BroadcastToMetacognition`] (protocolo ACAL — PR 1).
///
/// Mantém aderência estrita ao ADR-001: esta função não concede autoridade de
/// execução ou assinatura; apenas encaminha o evento de broadcast para
/// monitoramento metacognitivo.
pub fn broadcast_plan_to_metacognition<M: BroadcastToMetacognition>(
    plan: &Plan,
    monitor: &mut M,
    salience_bps: u16,
    noise_level: f64,
) -> Option<AccessMarker> {
    let event = BroadcastEvent {
        broadcast_id: plan.plan_digest,
        source_module: "arkhe-agent".into(),
        salience_bps,
        noise_level,
        evidence_refs: vec![plan.plan_digest],
    };
    monitor.on_broadcast(&event)
}

pub fn plan(intent: &WorkIntent, steps: Vec<PlanStep>) -> (Plan, WorkerExecutionRecord) {
    let input_digest = intent.digest();
    let repr = steps
        .iter()
        .map(|s| format!("{}:{}:{}", s.step_id, s.action, s.protected))
        .collect::<Vec<_>>()
        .join("|");
    let plan_digest = Digest32::blake3(b"AKG:PLAN:v0\0", repr.as_bytes());
    let plan = Plan { steps, plan_digest };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some("plan is a proposal, not authorization".into()),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
    };
    (plan, record)
}
pub mod license_pco;
