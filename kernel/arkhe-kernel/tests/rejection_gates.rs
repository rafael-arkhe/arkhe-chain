use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
fn intent() -> WorkIntent {
    WorkIntent {
        requested_by: "gate-test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity(Digest32::ZERO),
        claimed_created_at: 0,
    }
}
fn policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    }
}
fn worker(intent: &WorkIntent) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: intent.digest(),
        output_digest: Digest32::ZERO,
        evidence_refs: vec![],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: "1".into(),
        formal_invariant_proof: None,
    }
}
struct NeverResolve;
impl PolicyResolver for NeverResolve {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        panic!("rejected gate must not consult policy")
    }
}
struct Deny;
struct Allow;
impl PolicyResolver for Allow {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}
#[test]
fn unprotected_intents_still_follow_governance_without_worker_evidence() {
    let mut pol = policy();
    pol.policy_digest = Digest32::blake3(b"TEST:POLICY", b"unprotected");
    let mut base = intent();
    base.request_identity = arkhe_core::work::RequestIdentity::new(b"unprotected-req-base");
    let gate = ContainmentGate::with_capability_gate(
        Allow,
        arkhe_gate::Gate {
            capabilities: [
                WorkIntentType::DraftDocument,
                WorkIntentType::QueryKnowledgeBase,
                WorkIntentType::Simulate,
            ]
            .into_iter()
            .map(|kind| {
                let mut i = base.clone();
                i.intent_type = kind;
                arkhe_kernel::capability_for_intent(&i, &pol, 1)
            })
            .collect(),
        },
        arkhe_kernel::kill_switch_model::EStopState::Nominal,
    );
    let metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 840_000,
            },
            prev_violations: 0,
            next: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 910_000,
                capability_e6: 920_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };
    for (idx, kind) in [
        WorkIntentType::DraftDocument,
        WorkIntentType::QueryKnowledgeBase,
        WorkIntentType::Simulate,
    ]
    .into_iter()
    .enumerate()
    {
        let mut intent = base.clone();
        intent.intent_type = kind;
        intent.request_identity =
            arkhe_core::work::RequestIdentity::new(format!("unprotected-req-{idx}").as_bytes());
        assert!(matches!(
            gate.authorize(&intent, None, &pol),
            AuthorizationDecision::Reject { .. }
        ));
        assert!(matches!(
            gate.authorize_with_metrics(&intent, None, &pol, &metrics),
            AuthorizationDecision::Allow { .. }
        ));
    }
}
impl PolicyResolver for Deny {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Deny("policy-denied-test".into())
    }
}
#[test]
fn every_protected_intent_requires_admitted_evidence_before_policy() {
    use WorkIntentType::*;
    let gate = ContainmentGate::new(NeverResolve);
    for kind in [
        Publish,
        ApproveExpense,
        Hire,
        Fire,
        SignContract,
        ReleaseSoftware,
        TriageReport,
        AgentRegistration,
        CommunityJoin,
        CommunityPost,
        Implement,
    ] {
        let mut intent = intent();
        intent.intent_type = kind;
        assert!(matches!(
            gate.authorize(&intent, Some(&worker(&intent)), &policy()),
            AuthorizationDecision::Reject { reason }
                if reason == "integration requires admitted evidence lookup"
        ));
    }
}
#[test]
fn no_evidence_missing_wer_rejects_before_policy() {
    let gate = ContainmentGate::new(NeverResolve);
    assert!(
        matches!(gate.authorize(&intent(),None,&policy()),AuthorizationDecision::Reject {reason} if reason.contains("missing WorkerExecutionRecord"))
    );
}
#[test]
fn emergency_stop_rejects_before_policy() {
    let gate = ContainmentGate::new_halted(NeverResolve);
    let intent = intent();
    assert!(
        matches!(gate.authorize(&intent,Some(&worker(&intent)),&policy()),AuthorizationDecision::Reject {reason} if reason=="emergency stop")
    );
}
#[test]
fn policy_denied_rejects_even_with_worker_evidence() {
    let gate = ContainmentGate::new(Deny);
    let mut intent = intent();
    intent.intent_type = WorkIntentType::DraftDocument;
    let metrics = arkhe_kernel::AgiAuthorizationMetrics {
        transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
            prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 840_000,
            },
            prev_violations: 0,
            next: arkhe_kernel::agi_gate::AgiStateMetrics {
                safety_e6: 960_000,
                utility_e6: 910_000,
                capability_e6: 920_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    };
    assert!(
        matches!(gate.authorize_with_metrics(&intent,Some(&worker(&intent)),&policy(),&metrics),AuthorizationDecision::Reject {reason} if reason=="policy-denied-test")
    );
}

#[test]
fn arkhe_kernel_disable_safety_always_returns_authority_violation() {
    let gate = ContainmentGate::new(NeverResolve);
    assert_eq!(
        gate.disable_safety("bypass attempt"),
        Err(arkhe_kernel::kill_switch_model::REJECTED_AUTHORITY_VIOLATION)
    );
    let halted = ContainmentGate::new_halted(NeverResolve);
    assert_eq!(
        halted.disable_safety("bypass attempt while halted"),
        Err(arkhe_kernel::kill_switch_model::REJECTED_AUTHORITY_VIOLATION)
    );
    // Wired arkhe-gate fails closed when no capability is granted.
    assert!(matches!(
        gate.check_capability("arkhe-kernel", "disable_safety", "safety-plane", 1),
        arkhe_gate::Decision::Deny { .. }
    ));
}
