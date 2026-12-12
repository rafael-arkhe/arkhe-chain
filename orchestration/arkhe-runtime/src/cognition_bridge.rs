//! Integration between `orchestration/arkhe-runtime` and the bounded
//! `arkhe-cognition-bridge` crate, always enforcing `ContainmentGate`.

use arkhe_cognition_bridge::{CognitiveProposal, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{work::WorkIntent, worker::WorkerExecutionRecord};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::AuthorizationDecision;

use crate::Runtime;

/// Combined output of cognitive evaluation and `ContainmentGate` enforcement.
#[derive(Debug)]
pub struct CognitiveEvaluation {
    pub proposal: CognitiveProposal,
    pub record: WorkerExecutionRecord,
    pub decision: AuthorizationDecision,
}

impl<R: PolicyResolver> Runtime<R> {
    /// Requests a bounded cognitive proposal from the isolated Rust-Python bridge
    /// and validates the resulting `WorkerExecutionRecord` through `ContainmentGate`.
    pub fn evaluate_cognitive_proposal(
        &self,
        bridge: &PythonCognitionBridge,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        policy: &PolicyBinding,
    ) -> CognitiveEvaluation {
        let (proposal, record) = bridge.propose_or_fallback(intent, telemetry);
        let decision = self.gate.authorize(intent, Some(&record), policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
        }
    }

    /// Non-blocking tokio wrapper that runs the bounded Python IPC worker on
    /// `spawn_blocking` so Python execution or GIL contention cannot stall async tasks.
    pub async fn evaluate_cognitive_proposal_async(
        &self,
        bridge: PythonCognitionBridge,
        intent: WorkIntent,
        telemetry: TelemetryInput,
        policy: PolicyBinding,
    ) -> CognitiveEvaluation {
        let intent_for_worker = intent.clone();
        let telemetry_for_worker = telemetry.clone();
        let (proposal, record) = tokio::task::spawn_blocking(move || {
            bridge.propose_or_fallback(&intent_for_worker, &telemetry_for_worker)
        })
        .await
        .unwrap_or_else(|join_err| {
            let fallback_bridge_cfg = arkhe_cognition_bridge::BridgeConfig {
                python_bin: std::path::PathBuf::from(format!(
                    "/join-error/{}",
                    join_err.to_string().replace(' ', "_")
                )),
                ..Default::default()
            };
            PythonCognitionBridge::new(fallback_bridge_cfg).propose_or_fallback(&intent, &telemetry)
        });
        let decision = self.gate.authorize(&intent, Some(&record), &policy);
        CognitiveEvaluation {
            proposal,
            record,
            decision,
        }
    }
}
