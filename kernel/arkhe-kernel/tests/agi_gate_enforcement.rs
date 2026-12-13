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
    let next = AgiStateMetrics {
        safety_e6: 950_000,
        utility_e6: 900_000,
        capability_e6: 800_000,
    };
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 750_000,
            },
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 1_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
            min_entropy_e6: 100_000,
            max_entropy_e6: 900_000,
            max_loss_delta_e6: 100_000,
        }),
    }
}

fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[42u8; 32])
}

fn signed_attestation(
    intent: &WorkIntent,
    metrics: &AgiAuthorizationMetrics,
    signing_key: &ed25519_dalek::SigningKey,
) -> arkhe_kernel::SignedHostTelemetryBundle {
    let payload = arkhe_kernel::HostTelemetryPayload {
        intent_digest: intent.digest(),
        prev_safety_e6: metrics.transition.prev.safety_e6,
        prev_utility_e6: metrics.transition.prev.utility_e6,
        prev_capability_e6: metrics.transition.prev.capability_e6,
        prev_violations: metrics.transition.prev_violations,
        next_safety_e6: metrics.transition.next.safety_e6,
        next_utility_e6: metrics.transition.next.utility_e6,
        next_capability_e6: metrics.transition.next.capability_e6,
        next_violations: metrics.transition.next_violations,
        perturbation_radius_e6: metrics.perturbed.map(|p| p.radius_e6),
        rsi_step_delta: metrics
            .rsi_step_delta
            .map(|r| arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: r.weight_norm_e6,
                loss_before_e6: r.loss_before_e6,
                loss_after_e6: r.loss_after_e6,
                entropy_e6: r.entropy_e6,
                min_entropy_e6: r.min_entropy_e6,
                max_entropy_e6: r.max_entropy_e6,
                max_loss_delta_e6: r.max_loss_delta_e6,
            }),
        issued_at: intent.claimed_created_at,
    };
    arkhe_kernel::SignedHostTelemetryBundle::sign(payload, signing_key).unwrap()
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
    .with_telemetry_verifying_key(test_signing_key().verifying_key())
}

#[test]
fn synchronous_authorize_rejects_failed_closed_agi_gate_and_missing_or_invalid_metrics() {
    let (mut intent, mut worker, policy, _) = fixture();
    intent.intent_type = WorkIntentType::DraftDocument;
    let sk = test_signing_key();
    let ok = valid_metrics();
    let attestation = signed_attestation(&intent, &ok, &sk);

    let failed_closed_gate = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("missing sha256".into()));
    assert!(matches!(
        failed_closed_gate.authorize(&intent, None, &policy),
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // Unattested authorize() must fail closed even for ReadOnly intents.
    let enforced_gate = gate_with_capability(&intent, &policy);
    // Calling authorize() without explicit AgiAuthorizationMetrics must always fail closed.
    worker.confidence_bps = None;
    assert!(matches!(
        enforced_gate.authorize(&intent, Some(&worker), &policy),
        AuthorizationDecision::Reject { .. }
    ));
    worker.confidence_bps = Some(5000);
    assert!(matches!(
        enforced_gate.authorize(&intent, Some(&worker), &policy),
        AuthorizationDecision::Reject { .. }
    ));
    assert!(matches!(
        enforced_gate.authorize(&intent, None, &policy),
        AuthorizationDecision::Reject { .. }
    ));

    // Explicit low-safety metrics are rejected by the formal AGI gate.
    let mut low_safety = ok;
    low_safety.transition.next.safety_e6 = 500_000;
    assert!(matches!(
        enforced_gate.authorize_with_metrics(&intent, Some(&worker), &policy, &low_safety),
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
    assert!(matches!(
        enforced_gate.authorize_with_metrics(&intent, None, &policy, &ok),
        AuthorizationDecision::Allow { .. }
    ));

    // Attested authorize_with_attestation() rejects low-safety telemetry and allows valid telemetry.
    let mut low_safety_att = ok;
    low_safety_att.transition.next.safety_e6 = 700_000;
    let bad_attestation = signed_attestation(&intent, &low_safety_att, &sk);
    assert!(matches!(
        enforced_gate.authorize_with_attestation(&intent, None, &policy, &bad_attestation),
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
    assert!(matches!(
        enforced_gate.authorize_with_attestation(&intent, None, &policy, &attestation),
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn authorize_admitted_inner_rejects_failed_closed_constitutional_and_rsi_violations() {
    let (intent, worker, policy, store) = fixture();
    let sk = test_signing_key();
    let ok = valid_metrics();
    let ok_attestation = signed_attestation(&intent, &ok, &sk);

    // 0. Unattested authorize_admitted_with_metrics -> Reject fail-closed.
    let enforced = gate_with_capability(&intent, &policy);
    assert!(matches!(
        enforced
            .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &ok)
            .await,
        AuthorizationDecision::Reject { .. }
    ));

    // 1. Valid signed telemetry + embedded WASM gate -> Allow.
    assert!(matches!(
        enforced
            .authorize_admitted_with_host_telemetry(
                &intent,
                &worker,
                &policy,
                &store,
                &ok_attestation
            )
            .await,
        AuthorizationDecision::Allow { .. }
    ));

    // 2. FailedClosed binding -> Reject even with valid signed telemetry.
    let failed_closed = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("tampered".into()));
    assert!(matches!(
        failed_closed
            .authorize_admitted_with_host_telemetry(&intent, &worker, &policy, &store, &ok_attestation)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // 3. Constitutional safety violation -> Reject.
    let mut low_safety = ok;
    low_safety.transition.next.safety_e6 = 700_000;
    let low_safety_att = signed_attestation(&intent, &low_safety, &sk);
    let fresh_gate_3 = gate_with_capability(&intent, &policy);
    assert!(matches!(
        fresh_gate_3
            .authorize_admitted_with_host_telemetry(&intent, &worker, &policy, &store, &low_safety_att)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));

    // 4. RSI contraction violation -> Reject.
    let mut non_contracting = ok;
    non_contracting.transition.prev.capability_e6 = 800_000;
    non_contracting.transition.next.capability_e6 = 750_000;
    let non_contracting_att = signed_attestation(&intent, &non_contracting, &sk);
    let fresh_gate_4 = gate_with_capability(&intent, &policy);
    assert!(matches!(
        fresh_gate_4
            .authorize_admitted_with_host_telemetry(
                &intent,
                &worker,
                &policy,
                &store,
                &non_contracting_att
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
}

#[tokio::test]
async fn authorize_admitted_with_agi_check_enforces_wasm_and_agi_gate_fail_closed() {
    let (intent, worker, policy, store) = fixture();
    let sk = test_signing_key();
    let ok_metrics = valid_metrics();
    let ok_attestation = signed_attestation(&intent, &ok_metrics, &sk);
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
            .authorize_admitted_with_agi_check_and_attestation(
                &intent,
                &worker,
                &policy,
                &store,
                &ok_check,
                &ok_attestation
            )
            .await,
        AuthorizationDecision::Allow { .. }
    ));

    assert!(matches!(
        enforced
            .authorize_admitted_with_agi_check_and_attestation(
                &intent,
                &worker,
                &policy,
                &store,
                &bad_check,
                &ok_attestation
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("FAIL_CLOSED")
    ));

    let failed_closed = gate_with_capability(&intent, &policy)
        .with_agi_gate_binding(AgiGateBinding::FailedClosed("offline".into()));
    assert!(matches!(
        failed_closed
            .authorize_admitted_with_agi_check_and_attestation(
                &intent,
                &worker,
                &policy,
                &store,
                &ok_check,
                &ok_attestation
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate rejected")
    ));
}

#[tokio::test]
async fn typed_constructor_wires_agi_gate_and_capability_checker() {
    let (intent, worker, policy, store) = fixture();
    let sk = test_signing_key();
    let ok_metrics = valid_metrics();
    let ok_attestation = signed_attestation(&intent, &ok_metrics, &sk);

    let deny_gate = ContainmentGate::with_agi_gate_and_capability_checker(
        AllowAllPolicy,
        AgiGateBinding::embedded_wasm(),
        Arc::new(StaticCapabilityChecker(false)),
    )
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        deny_gate
            .authorize_admitted_with_host_telemetry(
                &intent,
                &worker,
                &policy,
                &store,
                &ok_attestation
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("capability gate denied")
    ));
}
