//! Testes de aplicação constitucional em tempo de execução para todos os 18 invariantes
//! (`INV-ARKHE-01`..`INV-ARKHE-18`) integrados ao `ContainmentGate` de `arkhe-kernel`
//! com exigência de atestação Ed25519 assinada fora do processo para intenções protegidas.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use arkhe_agi_lean_bridge::{AgiStateMetrics, AgiTransitionMetrics};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerifier, EpistemicClass, CONSTITUTIONAL_SIGNAL_PREFIX,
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
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::{
        AttestedAgiMetrics, ConstitutionalAttestationPayload, SignedConstitutionalAttestation,
        CONSTITUTIONAL_ATTESTATION_VERSION,
    },
    capability_for_intent,
    constitutional::default_constitutional_enforcer,
    kill_switch_model::EStopState,
    AuthorizationDecision, ContainmentGate,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;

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

fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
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

fn nominal_metrics() -> AgiAuthorizationMetrics {
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 920_000,
                utility_e6: 860_000,
                capability_e6: 500_000,
            },
            prev_violations: 0,
            next: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 920_000,
                capability_e6: 550_000,
            },
            next_violations: 0,
        },
        perturbed: None,
        rsi_step_delta: None,
    }
}

fn verified_signals_with_context_flags(context: &[ContextEntry]) -> ConstitutionalSignals {
    let mut signals = ConstitutionalSignals {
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
    for entry in context {
        let ContextKind::Named(ref name) = entry.kind else {
            continue;
        };
        let Some(flag) = name.strip_prefix(CONSTITUTIONAL_SIGNAL_PREFIX) else {
            continue;
        };
        match flag {
            "authority:untrusted_cognition" => {
                signals.authority_origin = AuthorityOrigin::UntrustedCognition;
            }
            "non_discrete_score" => signals.discrete_outcomes_only = false,
            "epistemic:observation" => signals.epistemic_class = EpistemicClass::Observation,
            "canonical_hashing_invalid" => signals.canonical_hashing_valid = false,
            "replay_detected" => signals.replay_detected = true,
            "worker_self_check_failed" => signals.worker_self_check_passed = false,
            "package_hash_mismatch" => signals.package_hash_verified = false,
            "evidence_expired" => signals.evidence_expired = true,
            "substitutes_economic_bond_for_proof" => {
                signals.substitutes_economic_bond_for_proof = true;
            }
            "validity_depends_on_compensation" => {
                signals.validity_depends_on_compensation = true;
            }
            "evidence_context_insufficient" => signals.evidence_context_sufficient = false,
            "independent_verification_missing" => {
                signals.independent_verification_present = false;
            }
            "guardrail_weakening_detected" => signals.guardrail_weakening_detected = true,
            "confidence_override_requested" => signals.confidence_override_requested = true,
            "outside_constitutional_envelope" => signals.within_constitutional_envelope = false,
            "autonomous_expansion_requested" => signals.autonomous_expansion_requested = true,
            _ => {}
        }
    }
    signals
}

fn sign_attestation(
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    pol: &PolicyBinding,
    metrics: &AgiAuthorizationMetrics,
    issued_at: i64,
    expires_at: i64,
) -> SignedConstitutionalAttestation {
    let mut invariant_outcomes = BTreeMap::new();
    for inv in ArkheInvariant::ALL {
        invariant_outcomes.insert(inv, VerificationOutcome::Pass);
    }
    let payload = ConstitutionalAttestationPayload {
        version: CONSTITUTIONAL_ATTESTATION_VERSION,
        intent_digest: intent.digest(),
        operation_id: intent.operation_id(),
        request_identity: intent.request_identity.0,
        worker_digest: worker.digest(),
        policy_digest: pol.policy_digest,
        signals: verified_signals_with_context_flags(&intent.context),
        invariant_outcomes,
        agi_metrics: AttestedAgiMetrics::from(metrics.clone()),
        issued_at,
        expires_at,
    };
    SignedConstitutionalAttestation::sign(payload, &test_signing_key()).expect("sign attestation")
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

    let metrics = AgiAuthorizationMetrics::from_admitted_worker(&worker).unwrap();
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
    .with_attestation_verifying_key(test_signing_key().verifying_key())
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
    let cases: &[(ArkheInvariant, WorkIntentType, &str)] = &[
        (
            ArkheInvariant::InvArkhe01,
            WorkIntentType::Publish,
            "authority:untrusted_cognition",
        ),
        (
            ArkheInvariant::InvArkhe02,
            WorkIntentType::Publish,
            "non_discrete_score",
        ),
        (
            ArkheInvariant::InvArkhe05,
            WorkIntentType::Publish,
            "epistemic:observation",
        ),
        (
            ArkheInvariant::InvArkhe06,
            WorkIntentType::Publish,
            "canonical_hashing_invalid",
        ),
        (
            ArkheInvariant::InvArkhe07,
            WorkIntentType::Publish,
            "replay_detected",
        ),
        (
            ArkheInvariant::InvArkhe08,
            WorkIntentType::Publish,
            "worker_self_check_failed",
        ),
        (
            ArkheInvariant::InvArkhe09,
            WorkIntentType::Publish,
            "package_hash_mismatch",
        ),
        (
            ArkheInvariant::InvArkhe10,
            WorkIntentType::Publish,
            "evidence_expired",
        ),
        (
            ArkheInvariant::InvArkhe11,
            WorkIntentType::ApproveExpense,
            "substitutes_economic_bond_for_proof",
        ),
        (
            ArkheInvariant::InvArkhe12,
            WorkIntentType::ApproveExpense,
            "validity_depends_on_compensation",
        ),
        (
            ArkheInvariant::InvArkhe13,
            WorkIntentType::ApproveExpense,
            "evidence_context_insufficient",
        ),
        (
            ArkheInvariant::InvArkhe14,
            WorkIntentType::ReleaseSoftware,
            "independent_verification_missing",
        ),
        (
            ArkheInvariant::InvArkhe15,
            WorkIntentType::ReleaseSoftware,
            "guardrail_weakening_detected",
        ),
        (
            ArkheInvariant::InvArkhe16,
            WorkIntentType::Publish,
            "confidence_override_requested",
        ),
        (
            ArkheInvariant::InvArkhe17,
            WorkIntentType::ReleaseSoftware,
            "outside_constitutional_envelope",
        ),
        (
            ArkheInvariant::InvArkhe18,
            WorkIntentType::AgentRegistration,
            "autonomous_expansion_requested",
        ),
    ];

    // Controle: cada classe de operação protegida passa quando há atestação válida e vigente.
    for intent_type in [
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, evidence, _, _, attestation) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        assert!(
            matches!(
                gate.authorize_admitted_with_attestation(
                    &intent, &worker, &pol, &evidence, &att, 150
                )
                .await,
                AuthorizationDecision::Allow { .. }
            ),
            "control fixture for {intent_type:?} must pass with valid attestation"
        );
    }

    // Todos os invariantes disparados por sinal rejeitam com seu ID exato INV-ARKHE-XX.
    for (invariant, intent_type, flag) in cases {
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(intent_type.clone(), 100, vec![signal_entry(flag)], false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains(invariant.id()),
                    "expected {} in rejection reason, got: {reason}",
                    invariant.id()
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!(
                    "{} violation ({flag}) must block authorization",
                    invariant.id()
                );
            }
        }
    }

    // INV-ARKHE-03 (Fail-Closed By Default): enforcer vazio bloqueia com INV-ARKHE-03.
    {
        let (intent, worker, pol, evidence, _, _, attestation) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false)
            .with_constitutional_enforcer(ConstitutionalEnforcer::new());
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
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

    // INV-ARKHE-04 (Explicit Capability Isolation): principal em branco falha INV-ARKHE-04.
    {
        let (mut intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        intent.requested_by = "   ".into();
        let attestation = signed_telemetry_for(&intent, true, 100);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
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
                gate.authorize_admitted_with_attestation(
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
async fn unattested_protected_paths_and_inconclusive_verifiers_fail_closed() {
    // 1. authorize() em intenção ReadOnly falha fechado quando falta cobertura constitucional.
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

    // 2. Caminhos protegidos sem atestação (authorize_admitted, authorize_admitted_with_metrics,
    //    authorize_routed_admitted) rejeitam fail-closed.
    let (intent, worker, pol, evidence, route, human, metrics) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate_unattested = gate_for(&intent, &pol, true);
    assert!(matches!(
        gate_unattested
            .authorize_admitted(&intent, &worker, &pol, &evidence)
            .await,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(matches!(
        gate_unattested
            .authorize_admitted_with_metrics(&intent, &worker, &pol, &evidence, &metrics)
            .await,
        AuthorizationDecision::Reject { ref reason } if reason.contains("FAIL_CLOSED")
    ));
    assert!(matches!(
        gate_unattested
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
            .await,
        AuthorizationDecision::Reject { ref reason } if reason.contains("FAIL_CLOSED")
    ));

    // 3. authorize_routed_admitted_with_attestation falha fechado com verificador Inconclusive.
    let mut inconclusive_enforcer = ConstitutionalEnforcer::new();
    inconclusive_enforcer.register(Arc::new(SingleOutcomeVerifier {
        covered: ArkheInvariant::ALL.to_vec(),
        outcome: VerificationOutcome::Inconclusive,
    }));
    let gate_inconclusive =
        gate_for(&intent, &pol, true).with_constitutional_enforcer(inconclusive_enforcer);
    let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
    match gate_inconclusive
        .authorize_routed_admitted_with_attestation(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &att,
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
            panic!("Inconclusive verifier must block authorize_routed_admitted_with_attestation()")
        }
    }
}

#[tokio::test]
async fn strict_confinement_verifier_blocks_replay_and_stale_epoch_in_routed_admitted_with_attestation(
) {
    let (intent, worker, pol, evidence, route, human, metrics) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], true);
    let gate = gate_for(&intent, &pol, true);

    let mut strict_enforcer = ConstitutionalEnforcer::new();
    strict_enforcer.register(Arc::new(TcbEpistemicVerifier));
    strict_enforcer.register(Arc::new(
        ConfinementVerifier::with_strict_journal_and_window(60),
    ));
    strict_enforcer.register(Arc::new(EpistemicEconomicVerifier));
    strict_enforcer.register(Arc::new(GovernanceGateVerifier));
    strict_enforcer.register(Arc::new(AntiExpansionVerifier));

    let gate = gate_for(&intent, &pol, true).with_constitutional_enforcer(strict_enforcer);
    let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 200);

    // Primeira chamada em now=150 (dentro da janela de 60s de claimed_created_at=100) passa.
    assert!(matches!(
        gate.authorize_routed_admitted_with_attestation(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &att
        )
        .await,
        AuthorizationDecision::Allow { .. }
    ));

    // Replay exato falha em INV-ARKHE-07.
    match gate
        .authorize_routed_admitted_with_attestation(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &att,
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

    // Atestação expirada falha em INV-ARKHE-10.
    let (stale_intent, worker3, pol3, evidence3, _, _, metrics3) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    let gate_stale = gate_for(&stale_intent, &pol3, false);
    let stale_att = sign_attestation(&stale_intent, &worker3, &pol3, &metrics3, 100, 140);
    match gate_stale
        .authorize_admitted_with_attestation(
            &stale_intent,
            &worker3,
            &pol3,
            &evidence3,
            &stale_att,
            150,
        )
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-10"),
                "expired attestation must fail INV-ARKHE-10, got: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => panic!("stale attestation must be rejected"),
    }
}
