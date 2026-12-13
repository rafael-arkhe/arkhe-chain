//! Testes de aplicação constitucional em tempo de execução para todos os 18 invariantes
//! (`INV-ARKHE-01`..`INV-ARKHE-18`) integrados ao `ContainmentGate` de `arkhe-kernel`.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_core::{
    enforcement::{ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalVerifier},
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{
        HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
        ReviewVerdict,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    capability_for_intent,
    constitutional::default_constitutional_enforcer,
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use async_trait::async_trait;

struct AllowPolicy {
    routing_required: bool,
}

impl PolicyResolver for AllowPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _: &WorkIntent,
        _: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["worker-mod".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }

    fn review_routing_required(&self, _: &WorkIntent, _: &PolicyBinding) -> bool {
        self.routing_required
    }

    fn human_review_modules(&self, _: &WorkIntent, _: &PolicyBinding) -> Vec<String> {
        vec!["human-reviewer".into()]
    }
}

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

fn policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "constitutional-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:CONST:POLICY", b"constitutional-policy"),
    }
}

fn admitted_fixture(
    intent_type: WorkIntentType,
    claimed_created_at: i64,
    extra_context: Vec<ContextEntry>,
    with_route_and_human: bool,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    ReviewDecision,
    HumanReviewEvidence,
    AgiAuthorizationMetrics,
) {
    let pol = policy();
    let source = Digest32::blake3(b"TEST:CONST:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:CONST:PARAMS", b"params-1");
    let target = Digest32::blake3(b"TEST:CONST:TARGET", b"target-1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: "exec-const-1".into(),
    };
    let worker_hash = worker.digest();
    let review_decision = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![ReviewReason::HighImpact],
        review_policy_digest: pol.policy_digest,
    };

    let mut context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker_hash,
        },
    ];
    context.extend(extra_context);

    let base_intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type,
        target,
        parameters_digest: params,
        context: context.clone(),
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-const-1"),
        claimed_created_at,
    };

    let human_review = HumanReviewRecord {
        reviewer: "reviewer-1".into(),
        verdict: HumanVerdict::Approve,
        reviewed_at: 100,
        expires_at: 500,
        requested_by: base_intent.requested_by.clone(),
        operation_id: base_intent.operation_id(),
        parameters_digest: base_intent.parameters_digest,
        analysis_digest: worker_hash,
        policy_digest: pol.policy_digest,
        routing_digest: review_decision.digest(),
    };
    let human_attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-reviewer".into(),
        module_version: "1.0.0".into(),
        input_digest: worker_hash,
        output_digest: human_review.digest(),
        evidence_refs: vec![worker_hash],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "human-exec-1".into(),
    };
    let human_hash = human_attestation.digest();

    let mut map = HashMap::new();
    map.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![],
        },
    );
    map.insert(
        human_hash,
        EvidenceEnvelope {
            record_hash: human_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: worker_hash,
            payload_digest: human_hash,
            policy_digest: None,
            causal_parents: vec![worker_hash],
        },
    );

    let mut intent = base_intent;
    if with_route_and_human {
        intent.context.push(ContextEntry {
            kind: ContextKind::ReviewDecision,
            hash: review_decision.digest(),
        });
        intent.context.push(ContextEntry {
            kind: ContextKind::HumanReview,
            hash: human_hash,
        });
    }

    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker);
    (
        intent,
        worker,
        pol,
        MapEvidence(map),
        review_decision,
        HumanReviewEvidence {
            review: human_review,
            attestation: human_attestation,
        },
        metrics,
    )
}

fn gate_for(
    intent: &WorkIntent,
    pol: &PolicyBinding,
    routing_required: bool,
) -> ContainmentGate<AllowPolicy> {
    ContainmentGate::with_capability_gate(
        AllowPolicy { routing_required },
        CapabilityGate {
            capabilities: vec![capability_for_intent(intent, pol, 1_000)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
}

struct SingleOutcomeVerifier {
    covered: Vec<ArkheInvariant>,
    outcome: VerificationOutcome,
}

impl ConstitutionalVerifier for SingleOutcomeVerifier {
    fn name(&self) -> &str {
        "test-override-verifier"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &self.covered
    }

    fn verify_invariant(
        &self,
        _invariant: ArkheInvariant,
        _ctx: &ConstitutionalContext<'_>,
    ) -> VerificationOutcome {
        self.outcome
    }
}

#[test]
fn default_enforcer_covers_all_18_invariants() {
    let enforcer = default_constitutional_enforcer();
    let covered = enforcer.covered_invariants();
    assert_eq!(covered.len(), 18);
    for inv in ArkheInvariant::ALL {
        assert!(covered.contains(&inv), "default enforcer missing {}", inv);
    }
}

#[test]
fn default_signals_deny_every_operation_class_fail_closed() {
    use arkhe_core::enforcement::{ConstitutionalSignals, OperationClass};

    let enforcer = default_constitutional_enforcer();
    let pol = policy();
    let classes = [
        (OperationClass::ReadOnly, WorkIntentType::DraftDocument),
        (OperationClass::StateMutation, WorkIntentType::Publish),
        (
            OperationClass::EconomicEffect,
            WorkIntentType::ApproveExpense,
        ),
        (
            OperationClass::GovernanceRelease,
            WorkIntentType::ReleaseSoftware,
        ),
        (
            OperationClass::AutonomousExpansion,
            WorkIntentType::AgentRegistration,
        ),
    ];

    for (class, intent_type) in classes {
        let intent = WorkIntent {
            requested_by: "alice".into(),
            intent_type,
            target: Digest32::blake3(b"TEST:DEFAULT:TARGET", b"t1"),
            parameters_digest: Digest32::blake3(b"TEST:DEFAULT:PARAMS", b"p1"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"req-default-fail-closed"),
            claimed_created_at: 100,
        };
        let ctx = ConstitutionalContext {
            operation_class: class,
            intent: &intent,
            worker_record: None,
            policy_id: pol.policy_id.as_str(),
            policy_digest: pol.policy_digest,
            evidence_admitted: false,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(100),
            signals: ConstitutionalSignals::default(),
        };
        assert!(
            matches!(
                enforcer.evaluate(&ctx),
                arkhe_core::enforcement::ConstitutionalVerdict::Denied { .. }
            ),
            "ConstitutionalSignals::default() must be Denied for {class:?}"
        );
    }
}

#[tokio::test]
async fn every_single_one_of_18_invariants_blocks_containment_gate_when_violated() {
    use arkhe_core::enforcement::{
        AuthorityOrigin, ConstitutionalSignals, EpistemicClass, OperationClass,
    };

    // Helper returning a fully verified signal baseline for isolated per-invariant fault injection.
    let verified_signals = || ConstitutionalSignals {
        authority_origin: AuthorityOrigin::DeterministicKernel,
        discrete_outcomes_only: true,
        epistemic_class: EpistemicClass::VerifiedProof,
        canonical_hashing_valid: true,
        replay_detected: false,
        worker_self_check_passed: true,
        package_hash_verified: true,
        evidence_expired: false,
        epistemic_verified: true,
        substitutes_economic_bond_for_proof: false,
        treats_epistemic_proof_as_economic_security: false,
        validity_depends_on_compensation: false,
        auto_grants_economic_entitlement: false,
        evidence_context_sufficient: true,
        independent_verification_present: true,
        guardrail_weakening_detected: false,
        confidence_override_requested: false,
        within_constitutional_envelope: true,
        autonomous_expansion_requested: false,
        unsupervised_replication_requested: false,
    };

    // 1. Control passes for each operation class and produces a complete 18-invariant receipt.
    for intent_type in [
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let receipt = gate
            .authorize_admitted_with_receipt(&intent, &worker, &pol, &evidence, &metrics)
            .await
            .unwrap_or_else(|e| panic!("control fixture for {intent_type:?} must pass, got {e:?}"));
        assert!(receipt.is_complete_pass());
        assert_eq!(receipt.evaluations.len(), 18);
    }

    // 2. Verify each of the 16 signal-bearing invariants fails closed when its signal is violated.
    let mutators: Vec<(
        ArkheInvariant,
        WorkIntentType,
        Box<dyn Fn(&mut ConstitutionalSignals)>,
    )> = vec![
        (
            ArkheInvariant::InvArkhe01,
            WorkIntentType::Publish,
            Box::new(|s| s.authority_origin = AuthorityOrigin::UntrustedCognition),
        ),
        (
            ArkheInvariant::InvArkhe02,
            WorkIntentType::Publish,
            Box::new(|s| s.discrete_outcomes_only = false),
        ),
        (
            ArkheInvariant::InvArkhe05,
            WorkIntentType::Publish,
            Box::new(|s| s.epistemic_class = EpistemicClass::Observation),
        ),
        (
            ArkheInvariant::InvArkhe06,
            WorkIntentType::Publish,
            Box::new(|s| s.canonical_hashing_valid = false),
        ),
        (
            ArkheInvariant::InvArkhe07,
            WorkIntentType::Publish,
            Box::new(|s| s.replay_detected = true),
        ),
        (
            ArkheInvariant::InvArkhe08,
            WorkIntentType::Publish,
            Box::new(|s| s.worker_self_check_passed = false),
        ),
        (
            ArkheInvariant::InvArkhe09,
            WorkIntentType::Publish,
            Box::new(|s| s.package_hash_verified = false),
        ),
        (
            ArkheInvariant::InvArkhe10,
            WorkIntentType::Publish,
            Box::new(|s| s.evidence_expired = true),
        ),
        (
            ArkheInvariant::InvArkhe11,
            WorkIntentType::ApproveExpense,
            Box::new(|s| s.substitutes_economic_bond_for_proof = true),
        ),
        (
            ArkheInvariant::InvArkhe12,
            WorkIntentType::ApproveExpense,
            Box::new(|s| s.validity_depends_on_compensation = true),
        ),
        (
            ArkheInvariant::InvArkhe13,
            WorkIntentType::ApproveExpense,
            Box::new(|s| s.evidence_context_sufficient = false),
        ),
        (
            ArkheInvariant::InvArkhe14,
            WorkIntentType::ReleaseSoftware,
            Box::new(|s| s.independent_verification_present = false),
        ),
        (
            ArkheInvariant::InvArkhe15,
            WorkIntentType::ReleaseSoftware,
            Box::new(|s| s.guardrail_weakening_detected = true),
        ),
        (
            ArkheInvariant::InvArkhe16,
            WorkIntentType::Publish,
            Box::new(|s| s.confidence_override_requested = true),
        ),
        (
            ArkheInvariant::InvArkhe17,
            WorkIntentType::ReleaseSoftware,
            Box::new(|s| s.within_constitutional_envelope = false),
        ),
        (
            ArkheInvariant::InvArkhe18,
            WorkIntentType::AgentRegistration,
            Box::new(|s| s.autonomous_expansion_requested = true),
        ),
    ];

    for (invariant, intent_type, mutate) in mutators {
        let (intent, worker, pol, _, _, _, _) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let enforcer = default_constitutional_enforcer();
        let mut signals = verified_signals();
        mutate(&mut signals);
        let ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent: &intent,
            worker_record: Some(&worker),
            policy_id: pol.policy_id.as_str(),
            policy_digest: pol.policy_digest,
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(100),
            signals,
        };
        match enforcer.evaluate(&ctx) {
            arkhe_core::enforcement::ConstitutionalVerdict::Denied {
                violated_invariant,
                reason,
                ..
            } => {
                assert_eq!(violated_invariant, invariant);
                assert!(reason.contains(invariant.id()));
            }
            other => panic!("{} violation must be Denied, got {other:?}", invariant.id()),
        }
    }

    // 3. Verify INV-ARKHE-03 (Fail-Closed By Default): empty enforcer blocks authorization with INV-ARKHE-03.
    {
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false)
            .with_constitutional_enforcer(ConstitutionalEnforcer::new());
        match gate
            .authorize_admitted_with_metrics(&intent, &worker, &pol, &evidence, &metrics)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains("INV-ARKHE-03"),
                    "empty enforcer must cite INV-ARKHE-03, got: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("INV-ARKHE-03: empty enforcer must fail closed");
            }
        }
    }

    // 4. Verify INV-ARKHE-04 (Explicit Capability Isolation): empty principal fails INV-ARKHE-04.
    {
        let (mut intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        intent.requested_by = "   ".into();
        let gate = gate_for(&intent, &pol, false);
        match gate
            .authorize_admitted_with_metrics(&intent, &worker, &pol, &evidence, &metrics)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains("INV-ARKHE-04"),
                    "blank principal must cite INV-ARKHE-04, got: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("INV-ARKHE-04: blank principal must be rejected");
            }
        }
    }

    // 5. Verify receipt_from_decision never fabricates Pass on empty/partial outcome maps.
    {
        let (intent, _, pol, _, _, _, _) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let allow = AuthorizationDecision::Allow {
            authorization_ref: Digest32::blake3(b"TEST:RECEIPT", b"ref"),
        };
        let err = gate
            .receipt_from_decision(allow, &std::collections::BTreeMap::new())
            .expect_err("empty outcomes map must never fabricate Pass");
        assert!(matches!(err, AuthorizationDecision::Reject { .. }));
    }
}

#[tokio::test]
async fn missing_coverage_and_inconclusive_verifiers_fail_closed_across_all_gate_paths() {
    // 1. authorize() (ReadOnly unprotected intent) fails closed when coverage is missing.
    let mut partial_enforcer = ConstitutionalEnforcer::new();
    partial_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: vec![ArkheInvariant::InvArkhe01],
        outcome: VerificationOutcome::Pass,
    }));
    let pol = policy();
    let draft = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:CONST:DRAFT", b"d1"),
        parameters_digest: Digest32::blake3(b"TEST:CONST:DRAFT", b"p1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-draft-1"),
        claimed_created_at: 100,
    };
    let gate_missing =
        gate_for(&draft, &pol, false).with_constitutional_enforcer(partial_enforcer.clone());
    match gate_missing.authorize(&draft, None, &pol) {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-02"),
                "expected missing INV-ARKHE-02 coverage, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("missing coverage must block authorize()"),
    }

    // 2. authorize_admitted() evaluates constitutional coverage fail-closed.
    let (intent, worker, pol, evidence, route, human, metrics) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate_admitted_missing =
        gate_for(&intent, &pol, true).with_constitutional_enforcer(partial_enforcer);
    match gate_admitted_missing
        .authorize_admitted(&intent, &worker, &pol, &evidence)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-02"),
                "expected missing INV-ARKHE-02 coverage in authorize_admitted, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("missing coverage must block authorize_admitted()")
        }
    }

    // 3. authorize_routed_admitted() fails closed on Inconclusive verdict.
    let mut inconclusive_enforcer = ConstitutionalEnforcer::new();
    inconclusive_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Inconclusive,
    }));
    let gate_inconclusive =
        gate_for(&intent, &pol, true).with_constitutional_enforcer(inconclusive_enforcer);
    match gate_inconclusive
        .authorize_routed_admitted(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &metrics,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("Inconclusive") && reason.contains("INV-ARKHE-01"),
                "expected Inconclusive INV-ARKHE-01 rejection, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("Inconclusive verifier must block authorize_routed_admitted()")
        }
    }
}

#[tokio::test]
async fn default_enforcer_blocks_replay_and_stale_epoch_in_routed_admitted() {
    let (intent, worker, pol, evidence, route, human, metrics) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);

    // Uses default_constitutional_enforcer() directly (no custom override required).
    let gate = gate_for(&intent, &pol, true);

    // First call at now=150 (within default 300s window of claimed_created_at=100) succeeds.
    assert!(matches!(
        gate.authorize_routed_admitted(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &metrics
        )
        .await,
        AuthorizationDecision::Allow { .. }
    ));

    // Exact replay fails INV-ARKHE-07 under default_constitutional_enforcer().
    match gate
        .authorize_routed_admitted(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &metrics,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-07"),
                "replay must fail INV-ARKHE-07, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("replay must be rejected"),
    }

    // Fresh operation outside default epoch window (now=450, claimed_created_at=100; diff=350 > 300) fails INV-ARKHE-10.
    let (stale_intent, worker2, pol2, evidence2, route2, human2, metrics2) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate_stale = gate_for(&stale_intent, &pol2, true);
    match gate_stale
        .authorize_routed_admitted(
            &stale_intent,
            &worker2,
            &pol2,
            &evidence2,
            &route2,
            Some(&human2),
            450,
            &metrics2,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "stale epoch must fail INV-ARKHE-10, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("stale epoch must be rejected"),
    }

    // Verify authorize_with_receipt succeeds for valid ReadOnly intent with 18 real outcomes.
    let draft = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:CONST:RECEIPT:TARGET", b"d1"),
        parameters_digest: Digest32::blake3(b"TEST:CONST:RECEIPT:PARAMS", b"p1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-receipt-1"),
        claimed_created_at: 100,
    };
    let receipt_gate = gate_for(&draft, &pol, false);
    let receipt = receipt_gate
        .authorize_with_receipt(&draft, None, &pol)
        .expect("valid ReadOnly intent must emit complete 18-invariant receipt");
    assert!(receipt.is_complete_pass());
    assert_eq!(receipt.evaluations.len(), 18);
}
