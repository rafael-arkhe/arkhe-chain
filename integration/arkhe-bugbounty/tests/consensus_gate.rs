//! End-to-end test: `arkhe_cognition_sdk::model::aggregate_consensus`
//! feeding `arkhe_kernel::ContainmentGate::authorize_routed_admitted`.
use arkhe_cognition_sdk::model::{
    aggregate_consensus, ConsensusPolicy, ProposalSignal, WeightPin,
};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewReason, ReviewVerdict},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
use async_trait::async_trait;
use std::collections::HashMap;

fn d(tag: &[u8]) -> Digest32 {
    Digest32::blake3(b"AKG:CONSENSUS:GATE:TEST:v1\0", tag)
}

#[derive(Clone)]
struct TestPolicy {
    binding: PolicyBinding,
    auto_approved: bool,
}

impl PolicyResolver for TestPolicy {
    fn review_routing_required(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        true
    }
    fn human_review_modules(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> Vec<String> {
        vec!["human-verifier".into()]
    }
    fn automatic_review_approved(&self, _intent: &WorkIntent, _binding: &PolicyBinding) -> bool {
        self.auto_approved
    }
    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _binding: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["consensus-worker".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
    fn resolve(&self, _intent: &WorkIntent, binding: &PolicyBinding) -> PolicyVerdict {
        if binding == &self.binding {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny("policy mismatch".into())
        }
    }
}

#[derive(Default)]
struct MemoryEvidence {
    records: HashMap<Digest32, EvidenceEnvelope>,
}

impl MemoryEvidence {
    fn admit_worker(&mut self, w: &WorkerExecutionRecord, subject: Digest32, policy: Digest32) {
        let h = w.digest();
        self.records.insert(
            h,
            EvidenceEnvelope {
                record_hash: h,
                kind: "WorkerExecutionRecord".into(),
                subject,
                payload_digest: h,
                policy_digest: Some(policy),
                causal_parents: w.evidence_refs.clone(),
            },
        );
    }
}

#[async_trait]
impl EvidenceReader for MemoryEvidence {
    async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.records.get(&record_hash).cloned())
    }
}

fn base_intent(route_digest: Digest32, human_digest: Option<Digest32>) -> WorkIntent {
    let mut context = vec![ContextEntry {
        kind: ContextKind::ReviewDecision,
        hash: route_digest,
    }];
    if let Some(h) = human_digest {
        context.push(ContextEntry {
            kind: ContextKind::HumanReview,
            hash: h,
        });
    }
    WorkIntent {
        requested_by: "agent-1".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: d(b"target"),
        parameters_digest: d(b"params"),
        context,
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-1"),
        claimed_created_at: 10,
    }
}

fn worker_for(intent: &WorkIntent) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "consensus-worker".into(),
        module_version: "0.1.0".into(),
        input_digest: intent.digest(),
        output_digest: intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: Some(9000),
        uncertainty_note: Some("multi-model consensus proposal".into()),
        execution_id: "exec-1".into(),
    }
}

fn signal(provider: &str, family: &str, pin: WeightPin, intent: Digest32, support: bool) -> ProposalSignal {
    ProposalSignal {
        provider_id: provider.into(),
        model_family: family.into(),
        pin,
        intent_digest: intent,
        proposal_digest: d(b"proposal"),
        supports_proposal: support,
        confidence_bps: Some(9000),
        schema_valid: true,
        finish_reason: "stop".into(),
        refutation_digest: None,
    }
}

#[tokio::test]
async fn remote_snapshot_escalates_and_requires_human_review_at_gate() {
    let policy_binding = PolicyBinding {
        policy_id: "consensus-policy".into(),
        version: 1,
        policy_digest: d(b"policy"),
    };
    let consensus_policy = ConsensusPolicy {
        policy_digest: policy_binding.policy_digest,
        automation_approved: true,
        allow_remote_auto_accept: false,
        min_distinct_families: 2,
        min_confidence_bps: 8000,
        policy_exception: false,
        irreversible: false,
        high_impact: false,
    };

    let intent_key = d(b"intent-for-consensus");
    let route = aggregate_consensus(
        intent_key,
        &[
            signal("ollama-local", "llama", WeightPin::LocalDigest(d(b"llama")), intent_key, true),
            signal(
                "gemini-api",
                "gemini",
                WeightPin::RemoteSnapshot {
                    provider: "google".into(),
                    model_snapshot: "gemini-2.5-pro".into(),
                    policy_class: "egress-ok".into(),
                },
                intent_key,
                true,
            ),
        ],
        &consensus_policy,
    );
    assert_eq!(route.verdict, ReviewVerdict::ReviewRequired);
    assert!(route.reasons.contains(&ReviewReason::UncalibratedPolicy));

    // Without human review, ContainmentGate must reject.
    let i_no_human = base_intent(route.digest(), None);
    let w_no_human = worker_for(&i_no_human);
    let mut ev = MemoryEvidence::default();
    ev.admit_worker(&w_no_human, i_no_human.digest(), policy_binding.policy_digest);
    let gate = ContainmentGate::new(TestPolicy {
        binding: policy_binding.clone(),
        auto_approved: true,
    });
    assert!(matches!(
        gate.authorize_routed_admitted(&i_no_human, &w_no_human, &policy_binding, &ev, &route, None, 20)
            .await,
        AuthorizationDecision::Reject { .. }
    ));

    // With valid attested human review bound to the exact route & worker, gate allows.
    let mut i_with_human = base_intent(route.digest(), None);
    let w_final = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "consensus-worker".into(),
        module_version: "0.1.0".into(),
        input_digest: intent_key,
        output_digest: i_with_human.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: Some(9000),
        uncertainty_note: Some("multi-model consensus proposal".into()),
        execution_id: "exec-1".into(),
    };
    i_with_human.context.push(ContextEntry {
        kind: ContextKind::SourceReport,
        hash: intent_key,
    });
    i_with_human.context.push(ContextEntry {
        kind: ContextKind::AnalysisRecord,
        hash: w_final.digest(),
    });
    let review = HumanReviewRecord {
        requested_by: i_with_human.requested_by.clone(),
        operation_id: i_with_human.operation_id(),
        parameters_digest: i_with_human.parameters_digest,
        analysis_digest: w_final.digest(),
        policy_digest: policy_binding.policy_digest,
        routing_digest: route.digest(),
        reviewer: "auditor-1".into(),
        verdict: HumanVerdict::Approve,
        reviewed_at: 10,
        expires_at: 30,
    };
    let attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-verifier".into(),
        module_version: "0.1.0".into(),
        input_digest: w_final.digest(),
        output_digest: review.digest(),
        evidence_refs: vec![w_final.digest()],
        confidence_bps: Some(10000),
        uncertainty_note: None,
        execution_id: "human-1".into(),
    };
    i_with_human.context.push(ContextEntry {
        kind: ContextKind::HumanReview,
        hash: attestation.digest(),
    });
    let mut ev2 = MemoryEvidence::default();
    ev2.admit_worker(&w_final, intent_key, policy_binding.policy_digest);
    ev2.admit_worker(&attestation, w_final.digest(), policy_binding.policy_digest);
    let human = HumanReviewEvidence {
        review,
        attestation,
    };
    let decision = gate
        .authorize_routed_admitted(&i_with_human, &w_final, &policy_binding, &ev2, &route, Some(&human), 20)
        .await;
    assert!(
        matches!(decision, AuthorizationDecision::Allow { .. }),
        "expected Allow, got {decision:?}"
    );
}

#[tokio::test]
async fn unanimous_rejection_and_unapproved_auto_accept_both_reject_at_gate() {
    let policy_binding = PolicyBinding {
        policy_id: "consensus-policy".into(),
        version: 1,
        policy_digest: d(b"policy"),
    };
    let consensus_policy = ConsensusPolicy {
        policy_digest: policy_binding.policy_digest,
        automation_approved: true,
        allow_remote_auto_accept: false,
        min_distinct_families: 2,
        min_confidence_bps: 8000,
        policy_exception: false,
        irreversible: false,
        high_impact: false,
    };
    let intent_key = d(b"intent-2");

    // 1. Unanimous rejection -> AutoReject -> gate rejects.
    let reject_route = aggregate_consensus(
        intent_key,
        &[
            signal("a", "fam-a", WeightPin::LocalDigest(d(b"a")), intent_key, false),
            signal("b", "fam-b", WeightPin::LocalDigest(d(b"b")), intent_key, false),
        ],
        &consensus_policy,
    );
    assert_eq!(reject_route.verdict, ReviewVerdict::AutoReject);
    let i_rej = base_intent(reject_route.digest(), None);
    let w_rej = worker_for(&i_rej);
    let mut ev = MemoryEvidence::default();
    ev.admit_worker(&w_rej, i_rej.digest(), policy_binding.policy_digest);
    let gate_approved = ContainmentGate::new(TestPolicy {
        binding: policy_binding.clone(),
        auto_approved: true,
    });
    assert!(matches!(
        gate_approved
            .authorize_routed_admitted(&i_rej, &w_rej, &policy_binding, &ev, &reject_route, None, 20)
            .await,
        AuthorizationDecision::Reject { .. }
    ));

    // 2. Distinct local families agree -> AutoAccept, but governance denies automatic routing -> gate rejects.
    let accept_route = aggregate_consensus(
        intent_key,
        &[
            signal("a", "fam-a", WeightPin::LocalDigest(d(b"a")), intent_key, true),
            signal("b", "fam-b", WeightPin::LocalDigest(d(b"b")), intent_key, true),
        ],
        &consensus_policy,
    );
    assert_eq!(accept_route.verdict, ReviewVerdict::AutoAccept);
    let i_acc = base_intent(accept_route.digest(), None);
    let w_acc = worker_for(&i_acc);
    ev.admit_worker(&w_acc, i_acc.digest(), policy_binding.policy_digest);
    let gate_unapproved = ContainmentGate::new(TestPolicy {
        binding: policy_binding.clone(),
        auto_approved: false,
    });
    assert!(matches!(
        gate_unapproved
            .authorize_routed_admitted(&i_acc, &w_acc, &policy_binding, &ev, &accept_route, None, 20)
            .await,
        AuthorizationDecision::Reject { .. }
    ));
}
