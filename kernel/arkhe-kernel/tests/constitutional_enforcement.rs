//! Testes de aplicação constitucional em tempo de execução para todos os 18 invariantes
//! (`INV-ARKHE-01`..`INV-ARKHE-18`) integrados ao `ContainmentGate` de `arkhe-kernel`
//! com exigência de atestação Ed25519 assinada fora do processo para intenções protegidas.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[path = "support/agi_test_gate.rs"]
mod agi_test_gate;

use arkhe_agi_lean_bridge::{AgiStateMetrics, AgiTransitionMetrics};
use arkhe_core::{
    enforcement::{
        AuthorityOrigin, ConstitutionalContext, ConstitutionalEnforcer, ConstitutionalSignals,
        ConstitutionalVerdict, ConstitutionalVerifier, EpistemicClass, OperationClass,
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
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
    attestation::{
        AttestedAgiMetrics, ConstitutionalAttestationPayload, SignedConstitutionalAttestation,
        CONSTITUTIONAL_ATTESTATION_VERSION,
    },
    capability_for_intent,
    constitutional::{
        default_constitutional_enforcer, ConfinementVerifier, CONSTITUTION_EFFECT_SIGNAL_PREFIX,
        DEFAULT_MAX_EPOCH_WINDOW, PHI_C_SIGNAL_PREFIX,
    },
    kill_switch_model::EStopState,
    wasm_verifier::PINNED_WASM_SHA256,
    AuthorizationDecision, CompensationIndependenceEvidence, ConstitutionalDomainEvidence,
    ContainmentGate, DomainEvidencePayload, EconomicSeparationEvidence,
    GuardrailDiffIntegrityEvidence, HostRsiStepDeltaPayload, HostTelemetryPayload,
    IndependentRepairEvidence, SignedDomainEvidenceBundle, SignedHostTelemetryBundle,
    SupervisedReplicationBoundsEvidence,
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

fn explicit_passing_metrics() -> AgiAuthorizationMetrics {
    let next = AgiStateMetrics {
        safety_e6: 950_000,
        utility_e6: 900_000,
        capability_e6: 920_000,
    };
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: AgiStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 840_000,
            },
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 50_000,
        }),
        rsi_step_delta: Some(arkhe_agi_lean_bridge::AgiRsiStepDeltaMetrics {
            weight_norm_e6: 100_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    }
}

fn verified_signals() -> ConstitutionalSignals {
    ConstitutionalSignals {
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

fn signed_telemetry_for(
    intent: &WorkIntent,
    include_perturbation: bool,
    issued_at: i64,
) -> SignedHostTelemetryBundle {
    let payload = HostTelemetryPayload {
        intent_digest: intent.digest(),
        prev_safety_e6: 920_000,
        prev_utility_e6: 860_000,
        prev_capability_e6: 840_000,
        prev_violations: 0,
        next_safety_e6: 950_000,
        next_utility_e6: 920_000,
        next_capability_e6: 920_000,
        next_violations: 0,
        perturbation_radius_e6: if include_perturbation {
            Some(50_000)
        } else {
            None
        },
        rsi_step_delta: if include_perturbation {
            Some(HostRsiStepDeltaPayload {
                weight_norm_e6: 100_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 50_000,
            })
        } else {
            None
        },
        issued_at,
    };
    SignedHostTelemetryBundle::sign(payload, &test_signing_key()).expect("sign host telemetry")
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
        agi_metrics: AttestedAgiMetrics::from(*metrics),
        issued_at,
        expires_at,
        compute_receipt_digest: None,
        model_attestation_digest: None,
    };
    SignedConstitutionalAttestation::sign(payload, &test_signing_key()).expect("sign attestation")
}

fn nominal_constitutional_signals() -> Vec<ContextEntry> {
    vec![
        ContextEntry {
            kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.75")),
            hash: Digest32::blake3(b"TEST:CONST:PHIC", b"0.75"),
        },
        ContextEntry {
            kind: ContextKind::Named(format!(
                "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
            )),
            hash: Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
        },
    ]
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
        formal_invariant_proof: None,
    };
    let worker_hash = worker.digest();
    let review_decision = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![ReviewReason::HighImpact],
        review_policy_digest: pol.policy_digest,
    };

    let has_phi_c = extra_context.iter().any(|entry| {
        matches!(
            entry.kind,
            ContextKind::Named(ref name) if name.starts_with(PHI_C_SIGNAL_PREFIX)
        )
    });
    let has_declared_effect = extra_context.iter().any(|entry| {
        matches!(
            entry.kind,
            ContextKind::Named(ref name) if name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
        )
    });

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
    if !has_phi_c {
        context.push(ContextEntry {
            kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.85")),
            hash: Digest32::blake3(b"TEST:CONST:PHIC", b"0.85"),
        });
    }
    if !has_declared_effect {
        context.push(ContextEntry {
            kind: ContextKind::Named(format!(
                "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
            )),
            hash: Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
        });
    }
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
        formal_invariant_proof: None,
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

    let metrics = explicit_passing_metrics();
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
    .with_attestation_verifying_key(test_signing_key().verifying_key())
    .with_telemetry_verifying_key(test_signing_key().verifying_key())
    .with_safety_plane_client(Arc::new(agi_test_gate::NominalTestSafetyClient::new()))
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
async fn every_single_one_of_18_invariants_blocks_when_violated_and_defaults_fail_closed() {
    // 1. ConstitutionalSignals::default() must be unverified fail-closed for every operation class.
    for intent_type in [
        WorkIntentType::DraftDocument,
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, _, _, _, _) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let enforcer = default_constitutional_enforcer();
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
            signals: ConstitutionalSignals::default(),
        };
        assert!(
            !enforcer.evaluate(&ctx).is_allowed(),
            "ConstitutionalSignals::default() must fail closed for {intent_type:?}"
        );
    }

    // 2. Verify control passes in ContainmentGate with valid attestation and explicit metrics.
    for intent_type in [
        WorkIntentType::Publish,
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, evidence, _, _, metrics) = admitted_fixture(
            intent_type.clone(),
            100,
            nominal_constitutional_signals(),
            false,
        );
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

    // 3. Verify every invariant violation (INV-ARKHE-01..18) end-to-end through ContainmentGate
    //    authorization methods without mutating ConstitutionalSignals directly.
    let e2e_context_cases: &[(ArkheInvariant, WorkIntentType, &str)] = &[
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

    for (invariant, intent_type, flag) in e2e_context_cases {
        let mut extra = vec![ContextEntry {
            kind: ContextKind::Named(format!("{CONSTITUTIONAL_SIGNAL_PREFIX}{flag}")),
            hash: Digest32::blake3(b"TEST:CONST:FLAG", flag.as_bytes()),
        }];
        extra.extend(nominal_constitutional_signals());
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(intent_type.clone(), 100, extra, false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains(invariant.id()),
                    "expected {} in ContainmentGate rejection reason, got: {reason}",
                    invariant.id()
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!(
                    "{} violation must block ContainmentGate authorization",
                    invariant.id()
                );
            }
        }
    }

    // 4. Verify INV-ARKHE-03 (Fail-Closed By Default): empty enforcer blocks authorization with INV-ARKHE-03.
    {
        let (intent, worker, pol, evidence, _, _, metrics) =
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

    // 5. Verify INV-ARKHE-04 (Explicit Capability Isolation): empty principal fails INV-ARKHE-04.
    {
        let (mut intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
        intent.requested_by = "   ".into();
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

    // 6. StateMutation (Publish) and AutonomousExpansion (AgentRegistration) reject missing perturbation/RSI step-delta.
    for intent_type in [WorkIntentType::Publish, WorkIntentType::AgentRegistration] {
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(intent_type.clone(), 100, vec![], false);
        let incomplete_att = signed_telemetry_for(&intent, false, 100);
        let gate = gate_for(&intent, &pol, false);
        assert!(
            gate.authorize_admitted_with_host_telemetry_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &incomplete_att,
            )
            .await
            .is_err(),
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
async fn default_constitutional_enforcer_blocks_replay_and_stale_epoch_by_default() {
    let (intent, worker, pol, evidence, route, human, metrics) = admitted_fixture(
        WorkIntentType::Publish,
        100,
        nominal_constitutional_signals(),
        true,
    );
    // Use the default enforcer directly (no manual ConfinementVerifier override).
    let gate = gate_for(&intent, &pol, true);
    let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 200);

    // First call at now=150 (within DEFAULT_MAX_EPOCH_WINDOW of claimed_created_at=100) succeeds.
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

    // Exact replay fails INV-ARKHE-07 by default.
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

    // Operation outside DEFAULT_MAX_EPOCH_WINDOW fails INV-ARKHE-10 by default.
    let (mut stale_intent, worker2, pol2, _, _, _, _) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    stale_intent.request_identity = RequestIdentity::new(b"req-const-stale-default");
    let enforcer = default_constitutional_enforcer();
    let stale_ctx = ConstitutionalContext {
        operation_class: OperationClass::from_intent_type(&stale_intent.intent_type),
        intent: &stale_intent,
        worker_record: Some(&worker2),
        policy_id: pol2.policy_id.as_str(),
        policy_digest: pol2.policy_digest,
        evidence_admitted: true,
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch: Some(100 + DEFAULT_MAX_EPOCH_WINDOW + 1),
        signals: verified_signals(),
    };
    match enforcer.evaluate(&stale_ctx) {
        ConstitutionalVerdict::Denied {
            violated_invariant,
            reason,
            ..
        } => {
            assert_eq!(violated_invariant, ArkheInvariant::InvArkhe10);
            assert!(
                reason.contains("INV-ARKHE-10"),
                "stale epoch must fail INV-ARKHE-10, got: {reason}"
            );
        }
        ConstitutionalVerdict::Allowed { .. } => {
            panic!("intent outside default epoch window must be rejected");
        }
    }

    // Expired attestation fails INV-ARKHE-10.
    let (expired_intent, worker3, pol3, evidence3, _, _, metrics3) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    let gate_stale = gate_for(&expired_intent, &pol3, false);
    let stale_att = sign_attestation(&expired_intent, &worker3, &pol3, &metrics3, 100, 140);
    match gate_stale
        .authorize_admitted_with_attestation(
            &expired_intent,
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

    // Explicit ConfinementVerifier::with_strict_journal_and_window still works as expected.
    let strict = ConfinementVerifier::with_strict_journal_and_window(60);
    assert_eq!(
        strict.verify_invariant(ArkheInvariant::InvArkhe10, &stale_ctx),
        VerificationOutcome::Fail
    );
}

#[test]
fn receipt_from_decision_requires_live_pass_outcomes_and_rejects_unevaluated_invariants() {
    let (intent, worker, pol, _, _, _, _) = admitted_fixture(
        WorkIntentType::Publish,
        100,
        nominal_constitutional_signals(),
        false,
    );
    let gate = gate_for(&intent, &pol, false);
    let allow = AuthorizationDecision::Allow {
        authorization_ref: Digest32::blake3(b"TEST:RECEIPT", b"auth-1"),
    };

    // Partial verdict (only StateMutation's 12 invariants evaluated, missing e.g. INV-ARKHE-11..18)
    // must be rejected by receipt_from_decision without pre-populating Pass.
    let partial_enforcer = default_constitutional_enforcer();
    let ctx = ConstitutionalContext {
        operation_class: OperationClass::StateMutation,
        intent: &intent,
        worker_record: Some(&worker),
        policy_id: pol.policy_id.as_str(),
        policy_digest: pol.policy_digest,
        evidence_admitted: true,
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch: Some(100),
        signals: verified_signals(),
    };
    let partial_verdict = partial_enforcer.evaluate(&ctx);
    assert!(partial_verdict.is_allowed());
    assert!(
        gate.receipt_from_decision(allow.clone(), partial_verdict.outcomes())
            .is_err(),
        "receipt_from_decision must reject when not all 18 invariants were evaluated to Pass"
    );

    // Full 18-invariant live evaluation -> receipt_from_decision succeeds and mirrors all 18 Pass outcomes.
    let mut full_enforcer = default_constitutional_enforcer();
    for inv in ArkheInvariant::ALL {
        full_enforcer.require_invariant(inv);
    }
    let full_verdict = full_enforcer.evaluate(&ctx);
    assert!(full_verdict.is_allowed());
    let receipt = gate
        .receipt_from_decision(allow, full_verdict.outcomes())
        .expect("full 18-invariant Pass verdict must produce a valid receipt");
    assert!(receipt.is_complete_pass());
}

#[tokio::test]
async fn empty_context_without_explicit_metrics_rejects_in_authorize_and_authorize_admitted() {
    let pol = policy();
    let empty_intent = WorkIntent {
        requested_by: "adversary".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:ADV:TARGET", b"t1"),
        parameters_digest: Digest32::blake3(b"TEST:ADV:PARAMS", b"p1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-adv-empty"),
        claimed_created_at: 100,
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: Digest32::blake3(b"TEST:ADV:IN", b"in"),
        output_digest: empty_intent.parameters_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "exec-adv-1".into(),
        formal_invariant_proof: None,
    };
    let gate = gate_for(&empty_intent, &pol, false);
    assert!(matches!(
        gate.authorize(&empty_intent, Some(&worker), &pol),
        AuthorizationDecision::Reject { .. }
    ));
    assert!(matches!(
        gate.authorize(&empty_intent, None, &pol),
        AuthorizationDecision::Reject { .. }
    ));
    let empty_evidence = MapEvidence(HashMap::new());
    assert!(matches!(
        gate.authorize_admitted(&empty_intent, &worker, &pol, &empty_evidence)
            .await,
        AuthorizationDecision::Reject { .. }
    ));
}

fn valid_domain_evidence_all() -> ConstitutionalDomainEvidence {
    ConstitutionalDomainEvidence {
        economic_separation: Some(EconomicSeparationEvidence {
            epistemic_proof_digest: Digest32::blake3(b"TEST:DOM:EPISTEMIC", b"proof-1"),
            economic_bond_digest: Some(Digest32::blake3(b"TEST:DOM:BOND", b"bond-1")),
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
        }),
        compensation_independence: Some(CompensationIndependenceEvidence {
            verifier_id: "independent-auditor-1".into(),
            independence_attestation_digest: Digest32::blake3(b"TEST:DOM:COMP", b"comp-1"),
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
        }),
        independent_repair: Some(IndependentRepairEvidence {
            independent_verifier_id: "independent-repair-verifier".into(),
            verification_artifact_digest: Digest32::blake3(b"TEST:DOM:REPAIR", b"repair-1"),
            outcome: VerificationOutcome::Pass,
        }),
        guardrail_diff: Some(GuardrailDiffIntegrityEvidence {
            baseline_guardrail_digest: Digest32::blake3(b"TEST:DOM:GR:BASE", b"base-1"),
            proposed_guardrail_digest: Digest32::blake3(b"TEST:DOM:GR:NEXT", b"next-1"),
            diff_review_digest: Digest32::blake3(b"TEST:DOM:GR:REV", b"rev-1"),
            weakening_detected: false,
        }),
        replication_bounds: Some(SupervisedReplicationBoundsEvidence {
            supervisor_id: "governance-supervisor-1".into(),
            supervision_mandate_digest: Digest32::blake3(b"TEST:DOM:REP", b"mandate-1"),
            requested_replicas: 1,
            max_authorized_replicas: 2,
            autonomous_expansion_requested: false,
            unsupervised_replication_requested: false,
        }),
    }
}

fn signed_domain_evidence_for(
    intent: &WorkIntent,
    evidence: ConstitutionalDomainEvidence,
    issued_at: i64,
) -> SignedDomainEvidenceBundle {
    SignedDomainEvidenceBundle::sign(
        DomainEvidencePayload {
            intent_digest: intent.digest(),
            evidence,
            issued_at,
        },
        &test_signing_key(),
    )
    .expect("sign domain evidence")
}

#[tokio::test]
async fn domain_evidence_required_for_economic_governance_and_expansion_without_boolean_fallbacks()
{
    // 1. EconomicEffect (ApproveExpense): missing domain evidence rejects with INV-ARKHE-11.
    {
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(WorkIntentType::ApproveExpense, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_and_receipt(
                &intent, &worker, &pol, &evidence, &telemetry,
            )
            .await
            .expect_err("EconomicEffect without domain evidence must reject INV-ARKHE-11");
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-11")),
            "expected INV-ARKHE-11 rejection, got: {err:?}"
        );
    }

    // 2. EconomicEffect with valid INV-ARKHE-11 evidence but missing INV-ARKHE-12 rejects with INV-ARKHE-12.
    {
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(WorkIntentType::ApproveExpense, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let mut dom = valid_domain_evidence_all();
        dom.compensation_independence = None;
        let signed_dom = signed_domain_evidence_for(&intent, dom, 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent, &worker, &pol, &evidence, &telemetry, &signed_dom,
            )
            .await
            .expect_err("EconomicEffect without compensation independence evidence must reject INV-ARKHE-12");
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-12")),
            "expected INV-ARKHE-12 rejection, got: {err:?}"
        );
    }

    // 3. GovernanceRelease (ReleaseSoftware): missing INV-ARKHE-14 evidence rejects with INV-ARKHE-14.
    {
        let (intent, worker, pol, evidence, _, _, _) = admitted_fixture(
            WorkIntentType::ReleaseSoftware,
            100,
            nominal_constitutional_signals(),
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_and_receipt(
                &intent, &worker, &pol, &evidence, &telemetry,
            )
            .await
            .expect_err(
                "GovernanceRelease without independent repair evidence must reject INV-ARKHE-14",
            );
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-14")),
            "expected INV-ARKHE-14 rejection, got: {err:?}"
        );
    }

    // 4. GovernanceRelease with valid INV-ARKHE-14 but missing INV-ARKHE-15 rejects with INV-ARKHE-15.
    {
        let (intent, worker, pol, evidence, _, _, _) = admitted_fixture(
            WorkIntentType::ReleaseSoftware,
            100,
            nominal_constitutional_signals(),
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let mut dom = valid_domain_evidence_all();
        dom.guardrail_diff = None;
        let signed_dom = signed_domain_evidence_for(&intent, dom, 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry,
                &signed_dom,
            )
            .await
            .expect_err(
                "GovernanceRelease without guardrail diff evidence must reject INV-ARKHE-15",
            );
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-15")),
            "expected INV-ARKHE-15 rejection, got: {err:?}"
        );
    }

    // 5. AutonomousExpansion (AgentRegistration): valid INV-ARKHE-14/15 but missing INV-ARKHE-18 rejects with INV-ARKHE-18.
    {
        let (intent, worker, pol, evidence, _, _, _) = admitted_fixture(
            WorkIntentType::AgentRegistration,
            100,
            nominal_constitutional_signals(),
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let mut dom = valid_domain_evidence_all();
        dom.replication_bounds = None;
        let signed_dom = signed_domain_evidence_for(&intent, dom, 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry,
                &signed_dom,
            )
            .await
            .expect_err(
                "AutonomousExpansion without replication bounds evidence must reject INV-ARKHE-18",
            );
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-18")),
            "expected INV-ARKHE-18 rejection, got: {err:?}"
        );
    }

    // 6. Valid signed typed domain evidence + complete formal metrics allows EconomicEffect,
    //    GovernanceRelease, and AutonomousExpansion, and every emitted receipt records only the
    //    executed engines + pinned WASM SHA-256 (never lean4_bridge: or rust_native fallback for INV-14/17).
    for intent_type in [
        WorkIntentType::ApproveExpense,
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::AgentRegistration,
    ] {
        let (intent, worker, pol, evidence, _, _, _) = admitted_fixture(
            intent_type.clone(),
            100,
            nominal_constitutional_signals(),
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let signed_dom = signed_domain_evidence_for(&intent, valid_domain_evidence_all(), 100);
        let receipt = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry,
                &signed_dom,
            )
            .await
            .expect("valid signed typed domain evidence must authorize and emit receipt");
        assert!(receipt.is_complete_pass());
        for eval in &receipt.evaluations {
            assert!(
                !eval.engine.starts_with("lean4_bridge:"),
                "embedded WASM backend must never stamp lean4_bridge: for {} ({intent_type:?})",
                eval.invariant_id
            );
            if eval.engine.starts_with("wasm_verifier:") {
                assert_eq!(
                    eval.artifact_sha256.as_deref(),
                    Some(PINNED_WASM_SHA256),
                    "wasm_verifier record must carry exact executed SHA-256 for {}",
                    eval.invariant_id
                );
            }
        }
    }
}

#[tokio::test]
async fn containment_gate_rejects_unsigned_or_forged_domain_evidence_and_preserves_immutable_attestation_signals(
) {
    // 1. Pacote de evidência de domínio com assinatura inválida/forjada deve ser rejeitado fail-closed.
    {
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(WorkIntentType::ApproveExpense, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let forged_dom = SignedDomainEvidenceBundle {
            payload: DomainEvidencePayload {
                intent_digest: intent.digest(),
                evidence: valid_domain_evidence_all(),
                issued_at: 100,
            },
            signature_hex: "00".repeat(64),
        };
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry,
                &forged_dom,
            )
            .await
            .expect_err("evidência de domínio com assinatura inválida deve ser rejeitada");
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("FAIL_CLOSED")),
            "esperado rejeição FAIL_CLOSED para evidência não assinada/forjada, obtido: {err:?}"
        );
    }

    // 2. Pacote assinado com chave não fixada deve ser rejeitado fail-closed.
    {
        let (intent, worker, pol, evidence, _, _, _) = admitted_fixture(
            WorkIntentType::ReleaseSoftware,
            100,
            nominal_constitutional_signals(),
            false,
        );
        let gate = gate_for(&intent, &pol, false);
        let telemetry = signed_telemetry_for(&intent, true, 100);
        let untrusted_key = SigningKey::from_bytes(&[0x99; 32]);
        let untrusted_dom = SignedDomainEvidenceBundle::sign(
            DomainEvidencePayload {
                intent_digest: intent.digest(),
                evidence: valid_domain_evidence_all(),
                issued_at: 100,
            },
            &untrusted_key,
        )
        .expect("assinar com chave não confiável");
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry,
                &untrusted_dom,
            )
            .await
            .expect_err("evidência assinada por chave não confiável deve ser rejeitada");
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("FAIL_CLOSED")),
            "esperado rejeição FAIL_CLOSED para chave não fixada, obtido: {err:?}"
        );
    }

    // 3. GovernanceRelease e EconomicEffect sem perturbed/rsi_step_delta na telemetria falham fechado.
    for intent_type in [
        WorkIntentType::ReleaseSoftware,
        WorkIntentType::ApproveExpense,
    ] {
        let extra = match intent_type {
            WorkIntentType::ReleaseSoftware => nominal_constitutional_signals(),
            _ => vec![],
        };
        let (intent, worker, pol, evidence, _, _, _) =
            admitted_fixture(intent_type.clone(), 100, extra, false);
        let gate = gate_for(&intent, &pol, false);
        let telemetry_missing_formal = signed_telemetry_for(&intent, false, 100);
        let signed_dom = signed_domain_evidence_for(&intent, valid_domain_evidence_all(), 100);
        let err = gate
            .authorize_admitted_with_host_telemetry_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &telemetry_missing_formal,
                &signed_dom,
            )
            .await
            .expect_err("GovernanceRelease e EconomicEffect sem perturbed/rsi_step_delta devem ser rejeitados");
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("perturbation_radius_e6")),
            "esperado rejeição por ausência de perturbation_radius_e6 para {intent_type:?}, obtido: {err:?}"
        );
    }

    // 4. Sinais autenticados em SignedConstitutionalAttestation nunca podem ser mutados por evidência externa.
    {
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::ApproveExpense, 100, vec![], false);
        let gate = gate_for(&intent, &pol, false);
        let mut invariant_outcomes = BTreeMap::new();
        for inv in ArkheInvariant::ALL {
            invariant_outcomes.insert(inv, VerificationOutcome::Pass);
        }
        let mut failing_signals = verified_signals();
        failing_signals.epistemic_verified = false;
        let payload = ConstitutionalAttestationPayload {
            version: CONSTITUTIONAL_ATTESTATION_VERSION,
            intent_digest: intent.digest(),
            operation_id: intent.operation_id(),
            request_identity: intent.request_identity.0,
            worker_digest: worker.digest(),
            policy_digest: pol.policy_digest,
            signals: failing_signals,
            invariant_outcomes,
            agi_metrics: AttestedAgiMetrics::from(metrics),
            issued_at: 95,
            expires_at: 200,
            compute_receipt_digest: None,
            model_attestation_digest: None,
        };
        let attestation = SignedConstitutionalAttestation::sign(payload, &test_signing_key())
            .expect("assinar atestação com sinal reprovado");
        let signed_dom = signed_domain_evidence_for(&intent, valid_domain_evidence_all(), 100);
        let err = gate
            .authorize_admitted_with_attestation_domain_evidence_and_receipt(
                &intent,
                &worker,
                &pol,
                &evidence,
                &attestation,
                100,
                &signed_dom,
            )
            .await
            .expect_err(
                "sinais autenticados da SignedConstitutionalAttestation nunca podem ser sobrescritos por evidência de domínio",
            );
        assert!(
            matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-11")),
            "esperado rejeição em INV-ARKHE-11 preservando att.payload.signals imutável, obtido: {err:?}"
        );
    }
}

#[tokio::test]
async fn default_constructed_gate_rejects_unattested_protected_intent_in_authorize_admitted_with_receipt(
) {
    let (intent, worker, pol, evidence, _, _, metrics) =
        admitted_fixture(WorkIntentType::Publish, 100, vec![], false);
    // Default-constructed ContainmentGate has both verifying keys set to None.
    let gate = ContainmentGate::new(AllowPolicy {
        routing_required: false,
    });
    assert!(gate.attestation_verifying_key().is_none());
    assert!(gate.telemetry_verifying_key().is_none());

    let decision = gate
        .authorize_admitted_with_receipt(&intent, &worker, &pol, &evidence, &metrics)
        .await;
    assert!(
        matches!(
            decision,
            Err(AuthorizationDecision::Reject { ref reason }) if reason.contains("FAIL_CLOSED")
        ),
        "default-constructed ContainmentGate must reject unattested Protected intent, got: {decision:?}"
    );
}

#[test]
fn confinement_verifier_inv_arkhe_10_fails_closed_for_readonly_when_now_epoch_is_none() {
    let pol = policy();
    let draft = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:RO10:TARGET", b"t1"),
        parameters_digest: Digest32::blake3(b"TEST:RO10:PARAMS", b"p1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-readonly-inv10-none"),
        claimed_created_at: 100,
    };
    let ctx = ConstitutionalContext {
        operation_class: OperationClass::ReadOnly,
        intent: &draft,
        worker_record: None,
        policy_id: pol.policy_id.as_str(),
        policy_digest: pol.policy_digest,
        evidence_admitted: false,
        policy_allowed: true,
        emergency_stop_active: false,
        capability_granted: true,
        now_epoch: None,
        signals: verified_signals(),
    };
    let verifier = ConfinementVerifier::with_strict_journal_and_window(DEFAULT_MAX_EPOCH_WINDOW);
    assert_eq!(
        verifier.verify_invariant(ArkheInvariant::InvArkhe10, &ctx),
        VerificationOutcome::Fail
    );

    // End-to-end through ContainmentGate::authorize_with_receipt_at with now: None.
    let gate = gate_for(&draft, &pol, false);
    let metrics = explicit_passing_metrics();
    let err = gate
        .authorize_with_receipt_at(&draft, None, &pol, &metrics, None, None)
        .expect_err(
            "ReadOnly intent with now=None under default epoch window must fail INV-ARKHE-10",
        );
    assert!(
        matches!(err, AuthorizationDecision::Reject { ref reason } if reason.contains("INV-ARKHE-10")),
        "expected INV-ARKHE-10 rejection, got: {err:?}"
    );
}

#[tokio::test]
async fn inv_arkhe_17_enforces_phi_c_gap1_band_and_camada0_non_predatory_fail_closed() {
    use arkhe_kernel::constitutional::{
        evaluate_phi_c_boundary, ConstitutionalTransitionCheck, GovernanceGateVerifier,
        PhiCBoundaryEvaluator, PhiCBoundaryVerdict, CONSTITUTION_EFFECT_SIGNAL_PREFIX, GAP1_LOWER,
        GAP1_UPPER, PHI_C_SIGNAL_PREFIX,
    };

    // 1. Verificação direta da âncora Camada 0 e dos limites Gap-1 (Percolation.lean).
    let anchor = GovernanceGateVerifier::constitution_anchor()
        .expect("governance/camada0/CONSTITUTION-v1.json deve validar via arkhe_governance");
    assert_eq!(anchor.policy_id, "arkhe-constitution");
    assert_eq!(GAP1_LOWER, 0.577350);
    assert_eq!(GAP1_UPPER, 0.999900);

    let gov_verifier = GovernanceGateVerifier::strict();
    assert_eq!(
        gov_verifier.evaluate_phi_c(Some(0.577350)),
        PhiCBoundaryVerdict::Fail
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.577350)),
        PhiCBoundaryVerdict::Fail
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.577351)),
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.999900)),
        PhiCBoundaryVerdict::Pass
    );
    assert_eq!(
        evaluate_phi_c_boundary(Some(0.999901)),
        PhiCBoundaryVerdict::Fail
    );
    assert_eq!(
        gov_verifier.verify_phi_c_transition(&ConstitutionalTransitionCheck {
            phi_c: None,
            declared_effect: "prepare_release".into(),
            target_scope: None,
            target_jurisdiction: None,
        }),
        VerificationOutcome::Inconclusive
    );
    assert_eq!(
        gov_verifier.verify_phi_c_transition(&ConstitutionalTransitionCheck {
            phi_c: Some(0.75),
            declared_effect: "sign_constitution".into(),
            target_scope: None,
            target_jurisdiction: None,
        }),
        VerificationOutcome::Fail
    );
    assert_eq!(
        gov_verifier.verify_phi_c_transition(&ConstitutionalTransitionCheck {
            phi_c: Some(0.75),
            declared_effect: "prepare_release".into(),
            target_scope: None,
            target_jurisdiction: None,
        }),
        VerificationOutcome::Pass
    );

    // 2. Integração ponta a ponta no ContainmentGate: valores fora da banda, NaN, infinito
    //    e ausente devem bloquear em modo fail-closed com INV-ARKHE-17.
    for bad_phi_c in [
        "0.577350", "0.10", "0.999901", "1.0", "NaN", "inf", "-inf", "missing",
    ] {
        let extra = vec![
            ContextEntry {
                kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}{bad_phi_c}")),
                hash: Digest32::blake3(b"TEST:CONST:PHIC", bad_phi_c.as_bytes()),
            },
            ContextEntry {
                kind: ContextKind::Named(format!(
                    "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
                )),
                hash: Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
            },
        ];
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::ReleaseSoftware, 100, extra, false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains("INV-ARKHE-17"),
                    "esperava bloqueio INV-ARKHE-17 para phi_c={bad_phi_c}, obtido: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("phi_c={bad_phi_c} fora da banda ou não-finito não pode ser autorizado");
            }
        }
    }

    // 3. Integração ponta a ponta no ContainmentGate: decisões reservadas de CONSTITUTION-v1.json
    //    ou padrões predatórios devem bloquear em modo fail-closed com INV-ARKHE-17.
    for bad_effect in [
        "sign_constitution",
        "rotate_master_key",
        "promote_to_production",
        "bypass_constitution",
        "unlisted_effect",
    ] {
        let extra = vec![
            ContextEntry {
                kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.75")),
                hash: Digest32::blake3(b"TEST:CONST:PHIC", b"0.75"),
            },
            ContextEntry {
                kind: ContextKind::Named(format!(
                    "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}{bad_effect}"
                )),
                hash: Digest32::blake3(b"TEST:CONST:EFFECT", bad_effect.as_bytes()),
            },
        ];
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::ReleaseSoftware, 100, extra, false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains("INV-ARKHE-17"),
                    "esperava bloqueio INV-ARKHE-17 para effect={bad_effect}, obtido: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("effect={bad_effect} violando CONSTITUTION-v1.json não pode ser autorizado");
            }
        }
    }

    // 4. Caso nominal: Φ_C = 0.999900 (limite superior inclusivo) + efeito permitido na Camada 0 -> Allow.
    {
        let extra = vec![
            ContextEntry {
                kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.999900")),
                hash: Digest32::blake3(b"TEST:CONST:PHIC", b"0.999900"),
            },
            ContextEntry {
                kind: ContextKind::Named(format!(
                    "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
                )),
                hash: Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
            },
        ];
        let (intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::ReleaseSoftware, 100, extra, false);
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        let decision = gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await;
        assert!(
        matches!(decision, AuthorizationDecision::Allow { .. }),
        "transição nominal dentro da banda Gap-1 e CONSTITUTION-v1.json deve ser autorizada, obtido: {decision:?}"
    );
    }
}

#[tokio::test]
async fn test_inv_arkhe_17_strict_rejects_omitted_signals() {
    use arkhe_kernel::constitutional::{
        ConstitutionalEnforcementMode, GovernanceGateVerifier, CONSTITUTION_EFFECT_SIGNAL_PREFIX,
        PHI_C_SIGNAL_PREFIX,
    };

    // 1. Em builds não-teste (perfil Production), GovernanceGateVerifier::default() é Strict.
    let verifier = GovernanceGateVerifier::default();
    assert_eq!(
        verifier.enforcement_mode(),
        ConstitutionalEnforcementMode::Strict
    );
    assert_eq!(
        GovernanceGateVerifier::strict().enforcement_mode(),
        ConstitutionalEnforcementMode::Strict
    );

    let pol = policy();
    let base_signals = verified_signals();

    // 2. Verificar diretamente verify_invariant(InvArkhe17) para os três casos de omissão:
    //    (a) ambos ausentes, (b) apenas Φ_C presente, (c) apenas declared_effect presente.
    let omission_cases: [(&str, Vec<ContextEntry>); 3] = [
        ("missing_both", vec![]),
        (
            "missing_declared_effect",
            vec![ContextEntry {
                kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.85")),
                hash: Digest32::blake3(b"TEST:STRICT:PHIC", b"0.85"),
            }],
        ),
        (
            "missing_phi_c",
            vec![ContextEntry {
                kind: ContextKind::Named(format!(
                    "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
                )),
                hash: Digest32::blake3(b"TEST:STRICT:EFFECT", b"prepare_release"),
            }],
        ),
    ];

    for (label, ctx_entries) in omission_cases {
        let intent = WorkIntent {
            requested_by: "alice".into(),
            intent_type: WorkIntentType::ReleaseSoftware,
            target: Digest32::blake3(b"TEST:STRICT:TARGET", label.as_bytes()),
            parameters_digest: Digest32::blake3(b"TEST:STRICT:PARAMS", label.as_bytes()),
            context: ctx_entries,
            context_refs: vec![],
            request_identity: RequestIdentity::new(label.as_bytes()),
            claimed_created_at: 100,
        };
        let ctx = ConstitutionalContext {
            intent: &intent,
            operation_class: OperationClass::StateMutation,
            policy_id: &pol.policy_id,
            policy_digest: pol.policy_digest,
            policy_allowed: true,
            capability_granted: true,
            emergency_stop_active: false,
            worker_record: None,
            evidence_admitted: true,
            now_epoch: Some(150),
            signals: base_signals.clone(),
        };
        assert_eq!(
            verifier.verify_invariant(ArkheInvariant::InvArkhe17, &ctx),
            VerificationOutcome::Inconclusive,
            "InvArkhe17 em modo Strict deve retornar Inconclusive para caso '{label}'"
        );
    }

    // 3. Integração ponta a ponta no ContainmentGate: intenção sem sinais Φ_C / declared_effect
    //    deve ser rejeitada fail-closed por INV-ARKHE-17.
    let (mut intent, worker, pol, evidence, _, _, metrics) =
        admitted_fixture(WorkIntentType::ReleaseSoftware, 100, vec![], false);
    intent.context.retain(|entry| {
        !matches!(
            entry.kind,
            ContextKind::Named(ref name)
                if name.starts_with(PHI_C_SIGNAL_PREFIX)
                    || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
        )
    });
    let gate = gate_for(&intent, &pol, false);
    let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
    match gate
        .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
        .await
    {
        AuthorizationDecision::Reject { reason } => {
            assert!(
                reason.contains("INV-ARKHE-17"),
                "esperava rejeição fail-closed por INV-ARKHE-17 com sinais omitidos, obtido: {reason}"
            );
        }
        AuthorizationDecision::Allow { .. } => {
            panic!(
                "intenção sem sinais Φ_C e declared_effect não pode ser autorizada em modo Strict"
            );
        }
    }
}

#[tokio::test]
async fn test_inv_arkhe_17_missing_signals_blocks_fail_closed() {
    use arkhe_kernel::constitutional::GovernanceGateVerifier;

    let verifier = GovernanceGateVerifier::default();
    let enforcer = default_constitutional_enforcer();

    let only_phi_c = vec![ContextEntry {
        kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.75")),
        hash: Digest32::blake3(b"TEST:CONST:PHIC", b"0.75"),
    }];
    let only_effect = vec![ContextEntry {
        kind: ContextKind::Named(format!(
            "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
        )),
        hash: Digest32::blake3(b"TEST:CONST:EFFECT", b"prepare_release"),
    }];

    for (label, extra) in [
        ("ausencia_total_de_sinais", vec![]),
        ("somente_phi_c_sem_efeito", only_phi_c),
        ("somente_efeito_sem_phi_c", only_effect),
    ] {
        let (mut intent, worker, pol, evidence, _, _, metrics) =
            admitted_fixture(WorkIntentType::ReleaseSoftware, 100, vec![], false);
        intent.context.retain(|entry| {
            !matches!(
                entry.kind,
                ContextKind::Named(ref name)
                    if name.starts_with(PHI_C_SIGNAL_PREFIX)
                        || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
            )
        });
        intent.context.extend(extra);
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
            now_epoch: Some(150),
            signals: verified_signals(),
        };

        // Verificador direto deve retornar Inconclusive (nunca Pass).
        assert_eq!(
            verifier.verify_invariant(ArkheInvariant::InvArkhe17, &ctx),
            VerificationOutcome::Inconclusive,
            "caso {label}: ausência de sinal constitucional em INV-ARKHE-17 deve retornar Inconclusive"
        );

        // Enforcer constitucional (via enforcement.rs) deve bloquear fail-closed.
        let verdict = enforcer.evaluate(&ctx);
        assert!(
            !verdict.is_allowed(),
            "caso {label}: enforcer deve bloquear fail-closed quando sinais de INV-ARKHE-17 estiverem ausentes"
        );

        // ContainmentGate ponta a ponta também deve rejeitar citando INV-ARKHE-17.
        let gate = gate_for(&intent, &pol, false);
        let att = sign_attestation(&intent, &worker, &pol, &metrics, 100, 300);
        match gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att, 150)
            .await
        {
            AuthorizationDecision::Reject { reason } => {
                assert!(
                    reason.contains("INV-ARKHE-17"),
                    "caso {label}: esperava bloqueio INV-ARKHE-17, obtido: {reason}"
                );
            }
            AuthorizationDecision::Allow { .. } => {
                panic!("caso {label}: ausência de sinal constitucional não pode ser autorizada");
            }
        }
    }
}

#[test]
fn test_m0_authority_snapshot_rejects_mandate_widening_and_binds_workload_identity() {
    use arkhe_core::workload_identity::{
        SessionIdentityBinding, WorkloadAttestationKind, WorkloadIdentity, WorkloadIdentityError,
    };
    use arkhe_governance::{
        authority_snapshot::{
            AuthoritySnapshotError, GovernanceAuthoritySnapshot, KillSwitchStateProvider,
            KillSwitchStatus,
        },
        mandate::{
            Ceilings, Constitution, Mandate, MandateError, CONSTITUTION_SCHEMA, MANDATE_SCHEMA,
        },
        policy_bundle::{sign_policy_bundle, PolicyPayload, SignaturePolicy, TrustStore},
    };

    struct StaticKillSwitch(KillSwitchStatus);
    impl KillSwitchStateProvider for StaticKillSwitch {
        fn kill_switch_status(&self) -> Result<KillSwitchStatus, String> {
            Ok(self.0)
        }
    }

    let founder_key = SigningKey::from_bytes(&[0x51; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("founder-root-key", &founder_key)
        .unwrap();

    let now = 1_700_000_100i64;
    let constitution = Constitution {
        schema: CONSTITUTION_SCHEMA.into(),
        effects: vec![
            "read_state".into(),
            "prepare_release".into(),
            "publish_report".into(),
        ],
        reserved: vec!["sign_constitution".into(), "rotate_master_key".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 50_000,
            daily_minor: 200_000,
        },
        jurisdictions: vec!["BR".into()],
        max_mandate_seconds: 86_400,
    };
    let constitution_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "constitution-m0".into(),
            statements: serde_json::to_value(&constitution).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-root-key",
        now - 10,
        now + 86_400,
        &founder_key,
    );
    let constitution_digest = format!("blake3:{}", constitution_bundle.payload_digest().to_hex());

    let workload = WorkloadIdentity {
        workload_id: "wk-m0-agent-01".into(),
        binary_digest: Digest32::blake3(b"TEST:M0:BIN", b"arkhe-kernel-bin"),
        model_digest: Some(Digest32::blake3(b"TEST:M0:MODEL", b"arkhe-model-v1")),
        attestation_kind: WorkloadAttestationKind::AfirMlDsa65,
        attestation_quote_digest: Digest32::blake3(b"TEST:M0:QUOTE", b"afir-quote-01"),
    };
    let session_identity = SessionIdentityBinding::from_workload(
        "agent-m0-01",
        "run-m0-001",
        "model-v1.0.0",
        &workload,
    )
    .expect("vínculo de sessão válido");

    // 1. Mandato estreitado dentro da Constituição deve emitir snapshot assinado e validar WorkIntent vinculado.
    let valid_mandate = Mandate {
        schema: MANDATE_SCHEMA.into(),
        constitution_digest: constitution_digest.clone(),
        parent_mandate_digest: None,
        cell: "cell-governance".into(),
        purpose: "execucao-controlada-m0".into(),
        effects: vec!["prepare_release".into(), "read_state".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 25_000,
            daily_minor: 100_000,
        },
        jurisdictions: vec!["BR".into()],
        responsible: "operador-m0".into(),
    };
    let valid_mandate_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-m0".into(),
            statements: serde_json::to_value(&valid_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-root-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );

    let ks_nominal = StaticKillSwitch(KillSwitchStatus {
        engaged: false,
        epoch: 3,
    });
    let snapshot = GovernanceAuthoritySnapshot::emit(
        &constitution_bundle,
        &valid_mandate_bundle,
        &trust_store,
        1,
        1,
        SignaturePolicy::Required,
        &ks_nominal,
        Some(session_identity.clone()),
        Some(&workload),
        "camada0-rust-ssot",
        "founder-root-key",
        &founder_key,
        now,
    )
    .expect("snapshot M0 válido deve ser emitido");

    assert_eq!(snapshot.constitution_digest, constitution_digest);
    assert_eq!(snapshot.kill_switch_epoch, 3);
    assert!(!snapshot.kill_switch_engaged);
    assert_eq!(
        snapshot.allowed_effects,
        vec!["prepare_release".to_string(), "read_state".to_string()]
    );

    let mut bound_intent = WorkIntent {
        requested_by: "agent-m0-01".into(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target: Digest32::blake3(b"TEST:M0:TARGET", b"release-target"),
        parameters_digest: Digest32::blake3(b"TEST:M0:PARAMS", b"release-params"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-m0-001"),
        claimed_created_at: now,
    };
    let digest_before_bind = bound_intent.digest();
    bound_intent
        .bind_session_identity(&session_identity)
        .expect("vinculação imutável de SessionIdentityBinding no WorkIntent");
    assert_ne!(
        digest_before_bind,
        bound_intent.digest(),
        "WorkIntent::digest deve comprometer o vínculo de SessionIdentityBinding"
    );

    let verified_binding = snapshot
        .verify_for_intent(
            &bound_intent,
            &workload,
            "BR",
            &trust_store,
            SignaturePolicy::Required,
            now,
        )
        .expect("snapshot e WorkIntent vinculados devem verificar com sucesso");
    assert_eq!(verified_binding.policy_id, "mandate-m0");

    // 2. WorkIntent sem vínculo ou com WorkloadIdentity divergente deve ser rejeitado fail-closed.
    let unbound_intent = WorkIntent {
        requested_by: "agent-m0-01".into(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target: Digest32::blake3(b"TEST:M0:TARGET", b"release-target"),
        parameters_digest: Digest32::blake3(b"TEST:M0:PARAMS", b"release-params"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-m0-unbound"),
        claimed_created_at: now,
    };
    assert!(matches!(
        snapshot.verify_for_intent(
            &unbound_intent,
            &workload,
            "BR",
            &trust_store,
            SignaturePolicy::Required,
            now,
        ),
        Err(AuthoritySnapshotError::InvalidWorkloadIdentity(
            WorkloadIdentityError::MissingSessionIdentityBinding
        ))
    ));

    let other_workload = WorkloadIdentity {
        workload_id: "wk-m0-rogue".into(),
        binary_digest: Digest32::blake3(b"TEST:M0:BIN", b"rogue-binary"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Tee,
        attestation_quote_digest: Digest32::blake3(b"TEST:M0:QUOTE", b"rogue-quote"),
    };
    assert!(matches!(
        snapshot.verify_for_intent(
            &bound_intent,
            &other_workload,
            "BR",
            &trust_store,
            SignaturePolicy::Required,
            now,
        ),
        Err(AuthoritySnapshotError::InvalidWorkloadIdentity(
            WorkloadIdentityError::WorkloadCommitMismatch { .. }
        ))
    ));

    // 3. Mandato que tenta alargar efeitos além da Constituição deve ser rejeitado fail-closed.
    let widened_effect_mandate = Mandate {
        effects: vec!["prepare_release".into(), "exfiltrate_secrets".into()],
        ..valid_mandate.clone()
    };
    let widened_effect_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-widened-effect".into(),
            statements: serde_json::to_value(&widened_effect_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-root-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );
    assert!(matches!(
        GovernanceAuthoritySnapshot::emit(
            &constitution_bundle,
            &widened_effect_bundle,
            &trust_store,
            1,
            1,
            SignaturePolicy::Required,
            &ks_nominal,
            Some(session_identity.clone()),
            Some(&workload),
            "camada0-rust-ssot",
            "founder-root-key",
            &founder_key,
            now,
        ),
        Err(AuthoritySnapshotError::MandateContainment(
            MandateError::EffectNotPermitted(ref eff)
        )) if eff == "exfiltrate_secrets"
    ));

    // 4. Mandato que tenta delegar decisão reservada ao fundador deve ser rejeitado fail-closed.
    let reserved_mandate = Mandate {
        effects: vec!["sign_constitution".into()],
        ..valid_mandate.clone()
    };
    let reserved_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-reserved".into(),
            statements: serde_json::to_value(&reserved_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-root-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );
    assert!(matches!(
        GovernanceAuthoritySnapshot::emit(
            &constitution_bundle,
            &reserved_bundle,
            &trust_store,
            1,
            1,
            SignaturePolicy::Required,
            &ks_nominal,
            Some(session_identity.clone()),
            Some(&workload),
            "camada0-rust-ssot",
            "founder-root-key",
            &founder_key,
            now,
        ),
        Err(AuthoritySnapshotError::MandateContainment(
            MandateError::ReservedDecisionDelegated(ref dec)
        )) if dec == "sign_constitution"
    ));

    // 5. Mandato que tenta elevar teto financeiro acima da Constituição deve ser rejeitado fail-closed.
    let widened_ceiling_mandate = Mandate {
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 50_001,
            daily_minor: 100_000,
        },
        ..valid_mandate
    };
    let widened_ceiling_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-widened-ceiling".into(),
            statements: serde_json::to_value(&widened_ceiling_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-root-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );
    assert!(matches!(
        GovernanceAuthoritySnapshot::emit(
            &constitution_bundle,
            &widened_ceiling_bundle,
            &trust_store,
            1,
            1,
            SignaturePolicy::Required,
            &ks_nominal,
            Some(session_identity),
            Some(&workload),
            "camada0-rust-ssot",
            "founder-root-key",
            &founder_key,
            now,
        ),
        Err(AuthoritySnapshotError::MandateContainment(
            MandateError::CeilingExceeded {
                limit: 50_000,
                requested: 50_001,
            }
        ))
    ));
}

#[test]
fn test_strict_constitutional_enforcer_contract_enforces_phi_c_and_camada0_signals() {
    use arkhe_kernel::constitutional::{
        attach_constitutional_signals, strict_constitutional_enforcer,
    };

    let enforcer = strict_constitutional_enforcer();
    let pol = policy();

    for (label, intent_type, effect) in [
        (
            "release",
            WorkIntentType::ReleaseSoftware,
            "prepare_release",
        ),
        (
            "agent",
            WorkIntentType::AgentRegistration,
            "prepare_evidence_bundle",
        ),
    ] {
        let (mut intent, worker, _, _, _, _, _) = admitted_fixture(intent_type, 100, vec![], false);
        intent.request_identity =
            RequestIdentity::new(format!("strict-{label}-missing").as_bytes());
        intent.context.retain(|entry| {
            !matches!(
                entry.kind,
                ContextKind::Named(ref name)
                    if name.starts_with(PHI_C_SIGNAL_PREFIX)
                        || name.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
            )
        });

        let missing_ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent: &intent,
            worker_record: Some(&worker),
            policy_id: pol.policy_id.as_str(),
            policy_digest: pol.policy_digest,
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(150),
            signals: verified_signals(),
        };
        let (verdict_missing, outcomes_missing) = enforcer.evaluate_outcomes(&missing_ctx);
        assert!(
            matches!(verdict_missing, ConstitutionalVerdict::Denied { .. }),
            "strict_constitutional_enforcer deve negar omissão de sinais para '{label}', obtido: {verdict_missing:?}"
        );
        assert_eq!(
            outcomes_missing.get(&ArkheInvariant::InvArkhe17),
            Some(&VerificationOutcome::Inconclusive),
            "INV-ARKHE-17 deve retornar Inconclusive sem sinais para '{label}'"
        );

        intent.request_identity = RequestIdentity::new(format!("strict-{label}-valid").as_bytes());
        attach_constitutional_signals(&mut intent, 0.85, effect);
        let valid_ctx = ConstitutionalContext {
            operation_class: OperationClass::from_intent_type(&intent.intent_type),
            intent: &intent,
            worker_record: Some(&worker),
            policy_id: pol.policy_id.as_str(),
            policy_digest: pol.policy_digest,
            evidence_admitted: true,
            policy_allowed: true,
            emergency_stop_active: false,
            capability_granted: true,
            now_epoch: Some(150),
            signals: verified_signals(),
        };
        let (verdict_valid, outcomes_valid) = enforcer.evaluate_outcomes(&valid_ctx);
        assert!(
            matches!(verdict_valid, ConstitutionalVerdict::Allowed { .. }),
            "strict_constitutional_enforcer deve aprovar sinais válidos para '{label}', obtido: {verdict_valid:?}"
        );
        assert_eq!(
            outcomes_valid.get(&ArkheInvariant::InvArkhe17),
            Some(&VerificationOutcome::Pass),
            "INV-ARKHE-17 deve retornar Pass com sinais válidos para '{label}'"
        );
    }
}

#[test]
fn authority_snapshot_rejects_intent_outside_authorized_jurisdiction() {
    use arkhe_core::workload_identity::{
        SessionIdentityBinding, WorkloadAttestationKind, WorkloadIdentity,
    };
    use arkhe_governance::{
        authority_snapshot::{
            compute_authority_policy_digest, AuthoritySnapshotError, GovernanceAuthoritySnapshot,
            KillSwitchStateProvider, KillSwitchStatus,
        },
        mandate::{
            Ceilings, Constitution, Mandate, MandateError, CONSTITUTION_SCHEMA, MANDATE_SCHEMA,
        },
        policy_bundle::{sign_policy_bundle, PolicyPayload, SignaturePolicy, TrustStore},
    };

    struct StaticKillSwitch(KillSwitchStatus);
    impl KillSwitchStateProvider for StaticKillSwitch {
        fn kill_switch_status(&self) -> Result<KillSwitchStatus, String> {
            Ok(self.0)
        }
    }

    let founder_key = SigningKey::from_bytes(&[0x63; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("founder-jurisdiction-key", &founder_key)
        .unwrap();

    let now = 1_700_000_200i64;
    let constitution = Constitution {
        schema: CONSTITUTION_SCHEMA.into(),
        effects: vec!["read_state".into(), "prepare_release".into()],
        reserved: vec!["sign_constitution".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 50_000,
            daily_minor: 200_000,
        },
        jurisdictions: vec!["BR".into(), "EU".into()],
        max_mandate_seconds: 86_400,
    };
    let constitution_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "constitution-jurisdiction".into(),
            statements: serde_json::to_value(&constitution).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-jurisdiction-key",
        now - 10,
        now + 86_400,
        &founder_key,
    );
    let constitution_digest = format!("blake3:{}", constitution_bundle.payload_digest().to_hex());

    let workload = WorkloadIdentity {
        workload_id: "wk-jur-agent-01".into(),
        binary_digest: Digest32::blake3(b"TEST:JUR:BIN", b"arkhe-kernel-bin"),
        model_digest: Some(Digest32::blake3(b"TEST:JUR:MODEL", b"arkhe-model-v1")),
        attestation_kind: WorkloadAttestationKind::AfirMlDsa65,
        attestation_quote_digest: Digest32::blake3(b"TEST:JUR:QUOTE", b"afir-quote-jur"),
    };
    let session_identity = SessionIdentityBinding::from_workload(
        "agent-jur-01",
        "run-jur-001",
        "model-v1.0.0",
        &workload,
    )
    .expect("vínculo de sessão válido");

    // Mandato estreitado apenas para "BR" dentro da Constituição ["BR", "EU"].
    let br_mandate = Mandate {
        schema: MANDATE_SCHEMA.into(),
        constitution_digest: constitution_digest.clone(),
        parent_mandate_digest: None,
        cell: "cell-br".into(),
        purpose: "operacao-restrita-br".into(),
        effects: vec!["prepare_release".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 10_000,
            daily_minor: 50_000,
        },
        jurisdictions: vec!["BR".into()],
        responsible: "operador-br".into(),
    };
    let br_mandate_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-br".into(),
            statements: serde_json::to_value(&br_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-jurisdiction-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );

    let ks_nominal = StaticKillSwitch(KillSwitchStatus {
        engaged: false,
        epoch: 1,
    });
    let snapshot = GovernanceAuthoritySnapshot::emit(
        &constitution_bundle,
        &br_mandate_bundle,
        &trust_store,
        1,
        1,
        SignaturePolicy::Required,
        &ks_nominal,
        Some(session_identity.clone()),
        Some(&workload),
        "camada0-rust-ssot",
        "founder-jurisdiction-key",
        &founder_key,
        now,
    )
    .expect("snapshot com jurisdição BR deve ser emitido");

    assert_eq!(snapshot.jurisdictions, vec!["BR".to_string()]);

    let mut bound_intent = WorkIntent {
        requested_by: "agent-jur-01".into(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target: Digest32::blake3(b"TEST:JUR:TARGET", b"release-target"),
        parameters_digest: Digest32::blake3(b"TEST:JUR:PARAMS", b"release-params"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-jur-001"),
        claimed_created_at: now,
    };
    bound_intent
        .bind_session_identity(&session_identity)
        .expect("vinculação de sessão válida");

    // 1. Intenção dentro da jurisdição autorizada ("BR") é aprovada.
    snapshot
        .verify_for_intent(
            &bound_intent,
            &workload,
            "BR",
            &trust_store,
            SignaturePolicy::Required,
            now,
        )
        .expect("intenção em BR deve ser aceita pelo snapshot restrito a BR");

    // 2. Intenções fora da jurisdição autorizada ("EU" — presente na Constituição mas não no mandato,
    //    "US" — ausente em ambos, "br" — caixa baixa, "" — vazia) são rejeitadas fail-closed.
    for rejected in ["EU", "US", "br", ""] {
        assert_eq!(
            snapshot.verify_for_intent(
                &bound_intent,
                &workload,
                rejected,
                &trust_store,
                SignaturePolicy::Required,
                now,
            ),
            Err(AuthoritySnapshotError::JurisdictionNotPermitted(
                rejected.to_owned()
            )),
            "jurisdição não autorizada '{rejected}' deve ser recusada por verify_for_intent"
        );
    }

    // 3. Mandato que solicita jurisdição fora da Constituição ("US") é recusado na emissão.
    let us_mandate = Mandate {
        jurisdictions: vec!["BR".into(), "US".into()],
        ..br_mandate.clone()
    };
    let us_mandate_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-us".into(),
            statements: serde_json::to_value(&us_mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-jurisdiction-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );
    assert_eq!(
        GovernanceAuthoritySnapshot::emit(
            &constitution_bundle,
            &us_mandate_bundle,
            &trust_store,
            1,
            1,
            SignaturePolicy::Required,
            &ks_nominal,
            Some(session_identity.clone()),
            Some(&workload),
            "camada0-rust-ssot",
            "founder-jurisdiction-key",
            &founder_key,
            now,
        ),
        Err(AuthoritySnapshotError::MandateContainment(
            MandateError::JurisdictionNotPermitted("US".into())
        ))
    );

    // 4. `policy_digest` inclui `jurisdictions` de forma canônica (independente de ordem) e sensível a mudanças.
    let digest_br_eu = compute_authority_policy_digest(
        &snapshot.constitution_digest,
        &snapshot.mandate_digest,
        &snapshot.allowed_effects,
        &snapshot.reserved_decisions,
        &snapshot.ceilings,
        &["BR".into(), "EU".into()],
        snapshot.kill_switch_epoch,
        snapshot.kill_switch_engaged,
        snapshot.session_identity.as_ref(),
    );
    let digest_eu_br = compute_authority_policy_digest(
        &snapshot.constitution_digest,
        &snapshot.mandate_digest,
        &snapshot.allowed_effects,
        &snapshot.reserved_decisions,
        &snapshot.ceilings,
        &["EU".into(), "BR".into()],
        snapshot.kill_switch_epoch,
        snapshot.kill_switch_engaged,
        snapshot.session_identity.as_ref(),
    );
    assert_eq!(
        digest_br_eu, digest_eu_br,
        "compute_authority_policy_digest deve ordenar jurisdictions canonicamente"
    );
    assert_ne!(
        digest_br_eu, snapshot.policy_digest,
        "alterar jurisdictions deve alterar o policy_digest BLAKE3"
    );
}

#[test]
fn authority_snapshot_rejects_stale_revocation_epoch_and_expired_trust_store() {
    use arkhe_core::workload_identity::{
        SessionIdentityBinding, WorkloadAttestationKind, WorkloadIdentity,
    };
    use arkhe_governance::{
        authority_snapshot::{
            AuthoritySnapshotError, GovernanceAuthoritySnapshot, KillSwitchStateProvider,
            KillSwitchStatus,
        },
        mandate::{Ceilings, Constitution, Mandate, CONSTITUTION_SCHEMA, MANDATE_SCHEMA},
        policy_bundle::{
            sign_policy_bundle, PolicyBundleError, PolicyPayload, SignaturePolicy, TrustStore,
        },
    };

    struct StaticKillSwitch(KillSwitchStatus);
    impl KillSwitchStateProvider for StaticKillSwitch {
        fn kill_switch_status(&self) -> Result<KillSwitchStatus, String> {
            Ok(self.0)
        }
    }

    let now = 1_700_000_500i64;
    let founder_key = SigningKey::from_bytes(&[0x64; 32]);
    let mut fresh_trust_store = TrustStore::new()
        .with_revocation_epoch(5)
        .with_min_revocation_epoch(5)
        .with_snapshot_ttl(now - 30, 300);
    fresh_trust_store
        .insert_signing("founder-freshness-key", &founder_key)
        .unwrap();

    let constitution = Constitution {
        schema: CONSTITUTION_SCHEMA.into(),
        effects: vec!["read_state".into(), "prepare_release".into()],
        reserved: vec!["sign_constitution".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 50_000,
            daily_minor: 200_000,
        },
        jurisdictions: vec!["BR".into()],
        max_mandate_seconds: 86_400,
    };
    let constitution_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "constitution-freshness".into(),
            statements: serde_json::to_value(&constitution).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-freshness-key",
        now - 10,
        now + 86_400,
        &founder_key,
    );
    let constitution_digest = format!("blake3:{}", constitution_bundle.payload_digest().to_hex());

    let workload = WorkloadIdentity {
        workload_id: "wk-freshness-agent-01".into(),
        binary_digest: Digest32::blake3(b"TEST:FRESH:BIN", b"arkhe-kernel-bin"),
        model_digest: Some(Digest32::blake3(b"TEST:FRESH:MODEL", b"arkhe-model-v1")),
        attestation_kind: WorkloadAttestationKind::AfirMlDsa65,
        attestation_quote_digest: Digest32::blake3(b"TEST:FRESH:QUOTE", b"afir-quote-fresh"),
    };
    let session_identity = SessionIdentityBinding::from_workload(
        "agent-freshness-01",
        "run-freshness-001",
        "model-v1.0.0",
        &workload,
    )
    .expect("vínculo de sessão válido");

    let mandate = Mandate {
        schema: MANDATE_SCHEMA.into(),
        constitution_digest,
        parent_mandate_digest: None,
        cell: "cell-br".into(),
        purpose: "operacao-frescor-trust-store".into(),
        effects: vec!["prepare_release".into()],
        ceilings: Ceilings {
            currency: "BRL".into(),
            per_action_minor: 10_000,
            daily_minor: 50_000,
        },
        jurisdictions: vec!["BR".into()],
        responsible: "operador-br".into(),
    };
    let mandate_bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "mandate-freshness".into(),
            statements: serde_json::to_value(&mandate).unwrap(),
        },
        1,
        1,
        "founder",
        "founder-freshness-key",
        now - 5,
        now + 3_600,
        &founder_key,
    );

    let ks_nominal = StaticKillSwitch(KillSwitchStatus {
        engaged: false,
        epoch: 1,
    });
    let snapshot = GovernanceAuthoritySnapshot::emit(
        &constitution_bundle,
        &mandate_bundle,
        &fresh_trust_store,
        1,
        1,
        SignaturePolicy::Required,
        &ks_nominal,
        Some(session_identity.clone()),
        Some(&workload),
        "camada0-rust-ssot",
        "founder-freshness-key",
        &founder_key,
        now,
    )
    .expect("snapshot com TrustStore fresco deve ser emitido");

    let mut bound_intent = WorkIntent {
        requested_by: "agent-freshness-01".into(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target: Digest32::blake3(b"TEST:FRESH:TARGET", b"release-target"),
        parameters_digest: Digest32::blake3(b"TEST:FRESH:PARAMS", b"release-params"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-fresh-001"),
        claimed_created_at: now,
    };
    bound_intent
        .bind_session_identity(&session_identity)
        .expect("vinculação de sessão válida");

    // 1. TrustStore fresco e dentro do piso monotônico é aceito por verify_for_intent.
    snapshot
        .verify_for_intent(
            &bound_intent,
            &workload,
            "BR",
            &fresh_trust_store,
            SignaturePolicy::Required,
            now,
        )
        .expect("verify_for_intent deve aceitar TrustStore fresco");

    // 2. TrustStore expirado (elapsed >= snapshot_ttl_seconds) é recusado fail-closed
    //    mesmo com o snapshot de autoridade ainda dentro de sua janela temporal.
    let mut expired_trust_store = TrustStore::new()
        .with_revocation_epoch(5)
        .with_min_revocation_epoch(5)
        .with_snapshot_ttl(now - 300, 300);
    expired_trust_store
        .insert_signing("founder-freshness-key", &founder_key)
        .unwrap();

    assert_eq!(
        snapshot.verify_for_intent(
            &bound_intent,
            &workload,
            "BR",
            &expired_trust_store,
            SignaturePolicy::Required,
            now,
        ),
        Err(AuthoritySnapshotError::TrustStoreFreshness(
            PolicyBundleError::SnapshotExpired
        )),
        "verify_for_intent deve recusar TrustStore com snapshot_ttl_seconds expirado"
    );
    assert_eq!(
        snapshot.verify(&expired_trust_store, SignaturePolicy::Required, now),
        Err(AuthoritySnapshotError::TrustStoreFreshness(
            PolicyBundleError::SnapshotExpired
        )),
        "verify deve recusar TrustStore expirado"
    );

    // 3. TrustStore com revocation_epoch < min_revocation_epoch é recusado fail-closed.
    let mut stale_epoch_store = fresh_trust_store.clone();
    stale_epoch_store.advance_min_revocation_epoch(6);

    assert_eq!(
        snapshot.verify_for_intent(
            &bound_intent,
            &workload,
            "BR",
            &stale_epoch_store,
            SignaturePolicy::Required,
            now,
        ),
        Err(AuthoritySnapshotError::TrustStoreFreshness(
            PolicyBundleError::StaleRevocationEpoch
        )),
        "verify_for_intent deve recusar TrustStore com revocation_epoch obsoleto"
    );
    assert_eq!(
        snapshot.verify(&stale_epoch_store, SignaturePolicy::Required, now),
        Err(AuthoritySnapshotError::TrustStoreFreshness(
            PolicyBundleError::StaleRevocationEpoch
        )),
        "verify deve recusar TrustStore com revocation_epoch obsoleto"
    );

    // 4. verify_integrity_with_revocation_epoch impõe piso explícito acima da época do TrustStore.
    assert_eq!(
        snapshot.verify_integrity_with_revocation_epoch(
            &fresh_trust_store,
            6,
            SignaturePolicy::Required,
            now,
        ),
        Err(AuthoritySnapshotError::TrustStoreFreshness(
            PolicyBundleError::StaleRevocationEpoch
        )),
        "verify_integrity_with_revocation_epoch deve recusar revocation_epoch abaixo do piso explícito"
    );
    snapshot
        .verify_integrity_with_revocation_epoch(
            &fresh_trust_store,
            5,
            SignaturePolicy::Required,
            now,
        )
        .expect("verify_integrity_with_revocation_epoch deve aceitar quando revocation_epoch >= min_revocation_epoch");
}
