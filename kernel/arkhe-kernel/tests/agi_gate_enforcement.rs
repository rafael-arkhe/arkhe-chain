//! Testes de fronteira do `ContainmentGate` garantindo contrato fail-closed para
//! `AgiGateBinding`, métricas explícitas em `authorize_admitted_inner`, fluxo
//! síncrono `authorize`, e verificador WASM em `authorize_admitted_with_agi_check`.

use arkhe_agi_lean_bridge::{AgiStateMetrics, AgiTransitionMetrics};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    capability_for_intent,
    kill_switch_model::EStopState,
    wasm_verifier::AgiInvariantCheck,
    AuthorizationDecision, CapabilityChecker, CapabilityGate, ContainmentGate, DenyReason,
    GateDecision,
};
use async_trait::async_trait;
use std::sync::Arc;

struct AllowAllPolicy;

impl PolicyResolver for AllowAllPolicy {
    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["test-worker".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }

    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

struct SingleWorkerStore {
    worker: WorkerExecutionRecord,
}

#[async_trait]
impl EvidenceReader for SingleWorkerStore {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        if hash == self.worker.digest() {
            Ok(Some(EvidenceEnvelope {
                record_hash: hash,
                kind: "WorkerExecutionRecord".into(),
                subject: self.worker.input_digest,
                payload_digest: hash,
                policy_digest: None,
                causal_parents: vec![],
            }))
        } else {
            Ok(None)
        }
    }
}

struct StaticCapabilityChecker(bool);

#[async_trait]
impl CapabilityChecker for StaticCapabilityChecker {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        if self.0 {
            GateDecision::Allow {
                action: action.to_string(),
            }
        } else {
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            }
        }
    }
}

fn fixture() -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    SingleWorkerStore,
) {
    let source = Digest32([1; 32]);
    let output = Digest32([2; 32]);
    let target = Digest32([3; 32]);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "test-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: output,
        evidence_refs: vec![source],
        confidence_bps: Some(9500),
        uncertainty_note: None,
        execution_id: "exec-agi-gate-test".into(),
    };
    let intent = WorkIntent {
        intent_type: WorkIntentType::Publish,
        requested_by: "operator-1".into(),
        target,
        parameters_digest: output,
        context_refs: vec![],
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker.digest(),
            },
        ],
        request_identity: RequestIdentity::new(b"agi-gate-enforcement"),
        claimed_created_at: 100,
    };
    let policy = PolicyBinding {
        policy_id: "policy-agi-test".into(),
        version: 1,
        policy_digest: Digest32([9; 32]),
    };
    let store = SingleWorkerStore {
        worker: worker.clone(),
    };
    (intent, worker, policy, store)
}

fn valid_metrics() -> AgiAuthorizationMetrics {
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 750_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 800_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    }
}

fn gate_with_capability(
    intent: &WorkIntent,
    policy: &PolicyBinding,
) -> ContainmentGate<AllowAllPolicy> {
    ContainmentGate::with_capability_gate(
        AllowAllPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, policy, u64::MAX)],
        },
        EStopState::Nominal,
    )
}

#[test]
fn synchronous_authorize_rejects_failed_closed_agi_gate_and_missing_or_invalid_metrics() {
    let (mut intent, mut worker, policy, _) = fixture();
    intent.intent_type = WorkIntentType::DraftDocument;
    let ok_metrics = valid_metrics();

    let failed_closed_gate = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("missing sha256".into()));
    assert!(matches!(
        failed_closed_gate.authorize(&intent, None, &policy),
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    let enforced_gate = gate_with_capability(&intent, &policy);
    // Calling authorize() without explicit AgiAuthorizationMetrics must always fail closed.
    worker.confidence_bps = None;
    assert!(matches!(
        enforced_gate.authorize(&intent, Some(&worker), &policy),
        AuthorizationDecision::Reject { .. }
    ));
    assert!(matches!(
        enforced_gate.authorize(&intent, None, &policy),
        AuthorizationDecision::Reject { .. }
    ));

    // Explicit low-safety metrics are rejected by the formal AGI gate.
    let mut low_safety = ok_metrics;
    low_safety.transition.next.safety_e6 = 500_000;
    assert!(matches!(
        enforced_gate.authorize_with_metrics(&intent, Some(&worker), &policy, &low_safety),
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // Explicit valid metrics allow ReadOnly intent with valid capability.
    assert!(matches!(
        enforced_gate.authorize_with_metrics(&intent, None, &policy, &ok_metrics),
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn authorize_admitted_inner_rejects_failed_closed_constitutional_and_rsi_violations() {
    let (intent, worker, policy, store) = fixture();
    let ok = valid_metrics();

    // 1. Valid metrics + embedded WASM gate -> Allow.
    let enforced = gate_with_capability(&intent, &policy);
    assert!(matches!(
        enforced
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &ok)
            .await,
        AuthorizationDecision::Allow { .. }
    ));

    // 2. FailedClosed binding -> Reject even with valid metrics.
    let failed_closed = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("tampered".into()));
    assert!(matches!(
        failed_closed
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &ok)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // 3. Constitutional safety violation -> Reject.
    let mut low_safety = ok;
    low_safety.transition.next.safety_e6 = 700_000;
    assert!(matches!(
        enforced
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &low_safety)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // 4. RSI contraction violation -> Reject.
    let mut non_contracting = ok;
    non_contracting.transition.prev.capability_e6 = 800_000;
    non_contracting.transition.next.capability_e6 = 750_000;
    assert!(matches!(
        enforced
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &non_contracting)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
}

#[tokio::test]
async fn authorize_admitted_with_agi_check_enforces_wasm_and_agi_gate_fail_closed() {
    let (intent, worker, policy, store) = fixture();
    let ok_metrics = valid_metrics();
    let ok_check = AgiInvariantCheck::State {
        safety_e6: 950_000,
        utility_e6: 900_000,
        capability_e6: 800_000,
    };
    let bad_check = AgiInvariantCheck::State {
        safety_e6: 700_000,
        utility_e6: 900_000,
        capability_e6: 800_000,
    };

    let enforced = gate_with_capability(&intent, &policy);
    assert!(matches!(
        enforced
            .authorize_admitted_with_agi_check(
                &intent,
                &worker,
                &policy,
                &store,
                &ok_check,
                &ok_metrics
            )
            .await,
        AuthorizationDecision::Allow { .. }
    ));

    assert!(matches!(
        enforced
            .authorize_admitted_with_agi_check(&intent, &worker, &policy, &store, &bad_check, &ok_metrics)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("FAIL_CLOSED")
    ));

    let failed_closed = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("offline".into()));
    assert!(matches!(
        failed_closed
            .authorize_admitted_with_agi_check(&intent, &worker, &policy, &store, &ok_check, &ok_metrics)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
}

#[tokio::test]
async fn typed_constructor_wires_agi_gate_and_capability_checker() {
    let (intent, worker, policy, store) = fixture();
    let ok_metrics = valid_metrics();

    let deny_gate = ContainmentGate::with_agi_gate_and_capability_checker(
        AllowAllPolicy,
        AgiGateBinding::embedded_wasm(),
        Arc::new(StaticCapabilityChecker(false)),
    );
    assert!(matches!(
        deny_gate
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &ok_metrics)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("capability gate denied")
    ));
}
