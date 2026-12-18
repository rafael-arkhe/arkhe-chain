use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    capability_for_intent, kill_switch_model::EStopState, AuthorizationDecision, ContainmentGate,
};
use arkhe_runtime::Runtime;
use std::path::PathBuf;

struct AllowAll;
impl PolicyResolver for AllowAll {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

fn sample_intent(claimed_created_at: i64) -> WorkIntent {
    WorkIntent {
        requested_by: "cognitive-operator".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:COG:TARGET", b"doc-42"),
        parameters_digest: Digest32::blake3(b"TEST:COG:PARAMS", b"doc-42"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"cog-bridge-test-1"),
        claimed_created_at,
    }
}

fn sample_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "cognition-bridge-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:COG:POLICY", b"v1"),
    }
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 25.0,
        network_latency: 12.0,
        active_connections: 4.0,
        memory_usage: 40.0,
        external_goal: Some("unit-test".into()),
        ..Default::default()
    }
}

fn fallback_bridge() -> PythonCognitionBridge {
    let mut cfg = BridgeConfig::default();
    cfg.python_bin = PathBuf::from("/nonexistent-python-for-deterministic-fallback");
    PythonCognitionBridge::new(cfg)
}

#[test]
fn evaluate_cognitive_proposal_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();
    let bridge = fallback_bridge();

    // Without capability: ContainmentGate rejects fail-closed.
    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let monitor_denied = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_denied)
        .expect("fallback cognitive evaluation must succeed");
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    // With expired capability: ContainmentGate rejects fail-closed.
    let runtime_expired = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 1_000)],
            },
            EStopState::Nominal,
        ),
    };
    let monitor_expired = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_expired = runtime_expired
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_expired)
        .expect("fallback cognitive evaluation must succeed");
    assert!(matches!(
        eval_expired.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("Expired")
    ));

    // With valid capability: ContainmentGate allows.
    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    };
    let monitor_allowed = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_allowed = runtime_allowed
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_allowed)
        .expect("fallback cognitive evaluation must succeed");
    assert!(matches!(
        eval_allowed.decision,
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn evaluate_cognitive_proposal_async_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();

    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let monitor_denied = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal_async(
            fallback_bridge(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor_denied,
        )
        .await
        .expect("fallback async evaluation must succeed");
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    };
    let monitor_allowed = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_allowed = runtime_allowed
        .evaluate_cognitive_proposal_async(
            fallback_bridge(),
            intent,
            telemetry,
            policy,
            &monitor_allowed,
        )
        .await
        .expect("fallback async evaluation must succeed");
    assert!(matches!(
        eval_allowed.decision,
        AuthorizationDecision::Allow { .. }
    ));
}
