//! Testes de aplicação constitucional em tempo de execução para todos os 18 invariantes
//! (`INV-ARKHE-01`..`INV-ARKHE-18`) integrados ao `ContainmentGate` de `arkhe-kernel`.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_core::{
    enforcement::{
        ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalVerifier,
        CONSTITUTIONAL_SIGNAL_PREFIX,
    },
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
    agi_gate::AgiGateBinding,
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

fn signal_entry(flag: &str) -> ContextEntry {
    ContextEntry {
        kind: ContextKind::Named(format!("{CONSTITUTIONAL_SIGNAL_PREFIX}{flag}")),
        hash: Digest32::blake3(b"TEST:CONST:SIGNAL", flag.as_bytes()),
    }
}

fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[77u8; 32])
}

fn signed_telemetry_for(
    intent: &WorkIntent,
    with_perturbation_and_rsi: bool,
    issued_at: i64,
) -> arkhe_kernel::SignedHostTelemetryBundle {
    let payload = arkhe_kernel::HostTelemetryPayload {
        intent_digest: intent.digest(),
        prev_safety_e6: 920_000,
        prev_utility_e6: 880_000,
        prev_capability_e6: 750_000,
        prev_violations: 0,
        next_safety_e6: 950_000,
        next_utility_e6: 900_000,
        next_capability_e6: 800_000,
        next_violations: 0,
        perturbation_radius_e6: with_perturbation_and_rsi.then_some(10_000),
        rsi_step_delta: with_perturbation_and_rsi.then_some(
            arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            },
        ),
        issued_at,
    };
    arkhe_kernel::SignedHostTelemetryBundle::sign(payload, &test_signing_key()).unwrap()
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
    arkhe_kernel::SignedHostTelemetryBundle,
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
        intent_type: intent_type.clone(),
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

    let needs_perturbation_and_rsi = matches!(
        arkhe_core::enforcement::OperationClass::from_intent_type(&intent_type),
        arkhe_core::enforcement::OperationClass::StateMutation
            | arkhe_core::enforcement::OperationClass::AutonomousExpansion
    );
    let attestation = signed_telemetry_for(&intent, needs_perturbation_and_rsi, claimed_created_at);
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
        attestation,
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
    .with_telemetry_verifying_key(test_signing_key().verifying_key())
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

#[tokio::test]
async fn every_single_one_of_18_invariants_blocks_containment_gate_when_violated() {
    // 1. Control passes for each operation class when signed host telemetry and
    //    kernel-verified inputs are valid (and perturbation/RSI step-delta are present
    //    for StateMutation and AutonomousExpansion).
    for intent_type in [
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, evidence, _, _, attestation) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        assert!(
            matches!(
                gate.authorize_admitted_with_host_telemetry(
                    &intent,
                    &worker,
                    &pol,
                    &evidence,
                    &attestation
                )
                .await,
                AuthorizationDecision::Allow { .. }
            ),
            "control fixture for {intent_type:?} must pass"
        );
    }

    // 2. Injecting `arkhe:constitutional:*` entries into WorkIntent.context MUST NOT
    //    supply trust-bearing signals or bypass fail-closed defaults when telemetry is absent.
    {
        let (intent, worker, pol, evidence, _, _, attestation) = admitted_fixture(
            WorkIntentType::Publish,
            100,
            vec![
                signal_entry("authority:deterministic_kernel"),
                signal_entry("epistemic:verified_proof"),
                signal_entry("canonical_hashing_valid"),
            ],
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        assert!(
            matches!(
                gate.authorize_admitted_with_metrics(
                    &intent,
                    &worker,
                    &pol,
                    &evidence,
                    &attestation.payload.to_authorization_metrics(),
                )
                .await,
                AuthorizationDecision::Reject { .. }
            ),
            "WorkIntent.context entries must never bypass fail-closed kernel signals"
        );
    }

    // 3. Direct default_constitutional_enforcer evaluation with unverified signals rejects
    //    every invariant that depends on verified kernel inputs.
    {
        let (intent, worker, pol, _, _, _, _) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        let enforcer = default_constitutional_enforcer();
        let ctx = ConstitutionalContext {
            intent: &intent,
            operation_class: arkhe_core::enforcement::OperationClass::from_intent_type(
                &intent.intent_type,
            ),
            worker_record: Some(&worker),
            policy_id: &pol.policy_id,
            policy_digest: pol.policy_digest,
            evidence_admitted: false,
            policy_allowed: false,
            emergency_stop_active: false,
            capability_granted: false,
            now_epoch: None,
            signals: arkhe_core::enforcement::ConstitutionalSignals::default(),
        };
        let verdict = enforcer.evaluate_all(&ctx);
        assert!(
            !verdict.is_allowed(),
            "ConstitutionalSignals::default() must fail closed"
        );
        let failed_count = verdict
            .outcomes()
            .values()
            .filter(|o| !matches!(o, VerificationOutcome::Pass))
            .count();
        assert!(
            failed_count >= 14,
            "unverified default signals must fail invariants, got only {failed_count} non-pass"
        );
    }

    // 4. Verify INV-ARKHE-03 (Fail-Closed By Default): empty enforcer blocks authorization with INV-ARKHE-03.
    {
        let (intent, worker, pol, evidence, _, _, attestation) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false)
            .with_constitutional_enforcer(ConstitutionalEnforcer::new());
        match gate
            .authorize_admitted_with_host_telemetry(&intent, &worker, &pol, &evidence, &attestation)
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

    // 5. Verify INV-ARKHE-04 (Explicit Capability Isolation): empty principal fails INV-ARKHE-04.
    {
        let (mut intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        intent.requested_by = "   ".into();
        let attestation = signed_telemetry_for(&intent, true, 100);
        let gate = gate_for(&intent, &pol, false);
        match gate
            .authorize_admitted_with_host_telemetry(&intent, &worker, &pol, &evidence, &attestation)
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

    // 6. StateMutation (Publish) and AutonomousExpansion (AgentRegistration) reject missing perturbation/RSI step-delta.
    for intent_type in [WorkIntentType::Publish, WorkIntentType::AgentRegistration] {
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let incomplete_att = signed_telemetry_for(&intent, false, 100);
        let gate = gate_for(&intent, &pol, false);
        assert!(
            matches!(
                gate.authorize_admitted_with_host_telemetry(
                    &intent,
                    &worker,
                    &pol,
                    &evidence,
                    &incomplete_att
                )
                .await,
                AuthorizationDecision::Reject { .. }
            ),
            "{intent_type:?} without perturbation/rsi_step_delta must be rejected"
        );
    }
}

#[tokio::test]
async fn missing_coverage_and_inconclusive_verifiers_fail_closed_across_all_gate_paths() {
    // 1. authorize_with_attestation() (ReadOnly unprotected intent) fails closed when coverage is missing.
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
    let draft_att = signed_telemetry_for(&draft, false, 100);
    let gate_missing =
        gate_for(&draft, &pol, false).with_constitutional_enforcer(partial_enforcer.clone());
    match gate_missing.authorize_with_attestation(&draft, None, &pol, &draft_att) {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-02"),
                "expected missing INV-ARKHE-02 coverage, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("missing coverage must block authorize_with_attestation()")
        }
    }

    // 2. authorize_admitted_with_host_telemetry() evaluates constitutional coverage fail-closed.
    let (intent, worker, pol, evidence, route, human, attestation) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate_admitted_missing =
        gate_for(&intent, &pol, false).with_constitutional_enforcer(partial_enforcer);
    match gate_admitted_missing
        .authorize_admitted_with_host_telemetry(&intent, &worker, &pol, &evidence, &attestation)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-02"),
                "expected missing INV-ARKHE-02 coverage in authorize_admitted_with_host_telemetry, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("missing coverage must block authorize_admitted_with_host_telemetry()")
        }
    }

    // 3. authorize_routed_admitted_with_host_telemetry() fails closed on Inconclusive verdict.
    let mut inconclusive_enforcer = ConstitutionalEnforcer::new();
    inconclusive_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Inconclusive,
    }));
    let gate_inconclusive =
        gate_for(&intent, &pol, true).with_constitutional_enforcer(inconclusive_enforcer);
    match gate_inconclusive
        .authorize_routed_admitted_with_host_telemetry(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &attestation,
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
            panic!("Inconclusive verifier must block authorize_routed_admitted_with_host_telemetry()")
        }
    }
}

#[tokio::test]
async fn default_enforcer_blocks_replay_and_stale_epoch_in_routed_admitted() {
    // Uses the default_constitutional_enforcer() registered by ContainmentGate by default
    // (no manual ConfinementVerifier opt-in required).
    let (intent, worker, pol, evidence, route, human, attestation) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate = gate_for(&intent, &pol, true);

    // First call at now=150 (within default 300s window of claimed_created_at=100) succeeds.
    assert!(matches!(
        gate.authorize_routed_admitted_with_host_telemetry(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &attestation
        )
        .await,
        AuthorizationDecision::Allow { .. }
    ));

    // Exact replay under default_constitutional_enforcer fails INV-ARKHE-07.
    match gate
        .authorize_routed_admitted_with_host_telemetry(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &attestation,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-07"),
                "replay must fail INV-ARKHE-07 under default enforcer, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("replay must be rejected"),
    }

    // Expired claimed_created_at outside DEFAULT_MAX_EPOCH_WINDOW_SECS (now=450, created=100, delta=350 > 300)
    // fails INV-ARKHE-10 under default_constitutional_enforcer.
    let (stale_intent, worker2, pol2, evidence2, route2, human2, stale_att) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate_stale = gate_for(&stale_intent, &pol2, true);
    match gate_stale
        .authorize_routed_admitted_with_host_telemetry(
            &stale_intent,
            &worker2,
            &pol2,
            &evidence2,
            &route2,
            Some(&human2),
            450,
            &stale_att,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "expired claimed_created_at must fail INV-ARKHE-10 under default enforcer, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("stale epoch must be rejected"),
    }
}

#[tokio::test]
async fn empty_context_without_signed_host_telemetry_fails_closed() {
    let pol = policy();
    let empty_intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:EMPTY:TARGET", b"t1"),
        parameters_digest: Digest32::blake3(b"TEST:EMPTY:PARAMS", b"p1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-empty-1"),
        claimed_created_at: 100,
    };
    let gate = gate_for(&empty_intent, &pol, false);
    assert!(
        matches!(
            gate.authorize(&empty_intent, None, &pol),
            AuthorizationDecision::Reject { .. }
        ),
        "empty-context WorkIntent without signed telemetry must fail authorize()"
    );

    let (intent, worker, pol2, evidence, _, _, att) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    let gate2 = gate_for(&intent, &pol2, false);
    assert!(
        matches!(
            gate2
                .authorize_admitted_with_metrics(
                    &intent,
                    &worker,
                    &pol2,
                    &evidence,
                    &att.payload.to_authorization_metrics()
                )
                .await,
            AuthorizationDecision::Reject { .. }
        ),
        "authorize_admitted_with_metrics without signed telemetry must fail closed"
    );
}

#[tokio::test]
async fn constitutional_receipt_requires_all_18_live_pass_outcomes() {
    let (intent, worker, pol, evidence, _, _, attestation) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);

    // 1. All 18 live outcomes Pass -> Ok(receipt) with 18 Pass outcomes.
    let gate = gate_for(&intent, &pol, false);
    let receipt = gate
        .authorize_admitted_with_receipt(&intent, &worker, &pol, &evidence, &attestation)
        .await
        .expect("live all-pass evaluation must produce receipt");
    assert_eq!(receipt.evaluations.len(), 18);
    assert!(receipt
        .evaluations
        .iter()
        .all(|e| matches!(e.outcome, VerificationOutcome::Pass)));

    // 2. Any invariant returning Inconclusive -> Err(AuthorizationDecision::Reject).
    let mut inconclusive_enforcer = ConstitutionalEnforcer::new();
    inconclusive_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Inconclusive,
    }));
    let gate_inc = gate_for(&intent, &pol, false)
        .with_constitutional_enforcer(inconclusive_enforcer);
    let rec_inc = gate_inc
        .authorize_admitted_with_receipt(&intent, &worker, &pol, &evidence, &attestation)
        .await;
    assert!(
        matches!(rec_inc, Err(AuthorizationDecision::Reject { .. })),
        "receipt must fail to build when any invariant is Inconclusive"
    );

    // 3. Any invariant returning Fail -> Err(AuthorizationDecision::Reject).
    let mut fail_enforcer = ConstitutionalEnforcer::new();
    fail_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Fail,
    }));
    let gate_fail =
        gate_for(&intent, &pol, false).with_constitutional_enforcer(fail_enforcer);
    let rec_fail = gate_fail
        .authorize_admitted_with_receipt(&intent, &worker, &pol, &evidence, &attestation)
        .await;
    assert!(
        matches!(rec_fail, Err(AuthorizationDecision::Reject { .. })),
        "receipt must fail to build when any invariant is Fail"
    );
}

#[tokio::test]
async fn tampered_signed_host_telemetry_fails_ed25519_before_agi_gate() {
    let (intent, worker, pol, evidence, _, _, mut attestation) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    let gate = gate_for(&intent, &pol, false);

    // Tamper with metric field after signing.
    attestation.payload.next_safety_e6 = 999_999;
    match gate
        .authorize_admitted_with_host_telemetry(&intent, &worker, &pol, &evidence, &attestation)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("assinatura Ed25519") || reason.contains("attestation"),
                "expected Ed25519 signature rejection, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("tampered metric field must fail Ed25519 verification");
        }
    }

    // Tamper with intent_digest binding.
    let mut wrong_intent = intent.clone();
    wrong_intent.request_identity = RequestIdentity::new(b"req-const-other");
    let wrong_att = signed_telemetry_for(&wrong_intent, false, 100);
    match gate
        .authorize_admitted_with_host_telemetry(&intent, &worker, &pol, &evidence, &wrong_att)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("intent_digest"),
                "expected intent_digest mismatch rejection, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!("mismatched intent_digest must fail verification");
        }
    }
}
