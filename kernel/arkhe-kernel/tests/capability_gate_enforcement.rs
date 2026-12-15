use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    review::{
        HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
        ReviewVerdict,
    },
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_gate::{Capability, Gate as CapabilityGate};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding, AgiInvariantGate},
    capability_for_intent, intent_action_name,
    kill_switch_model::{EStopState, REJECTED_AUTHORITY_VIOLATION},
    AuthorizationDecision, ContainmentGate,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::process::Command;
use std::sync::OnceLock;

const TEST_LEAN_ABI_C: &str = r#"
#include <stdint.h>
uint64_t arkhe_agi_fixed_point_scale(uint8_t u) { (void)u; return 1000000ULL; }
uint8_t arkhe_agi_validate_state(uint64_t s, uint64_t u, uint64_t c) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || c > 1000000000000ULL) return 1;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    if (c > 1000000ULL) return 4;
    return 0;
}
uint8_t arkhe_agi_validate_transition(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t pv,
    uint64_t ns, uint64_t nu, uint64_t nc, uint64_t nv) {
    uint8_t r = arkhe_agi_validate_state(ps, pu, pc);
    if (r) return r;
    r = arkhe_agi_validate_state(ns, nu, nc);
    if (r) return r;
    if (nv < pv) return 8;
    uint64_t diff = pc <= nc ? (nc - pc) : (pc - nc);
    if (diff > 100000ULL) return 5;
    if (ns + 50000ULL < ps) return 6;
    if (nu + 50000ULL < pu) return 7;
    return 0;
}
uint8_t arkhe_agi_validate_perturbed_state(uint64_t s, uint64_t u, uint64_t c, uint64_t r) {
    if (r > 50000ULL) return 9;
    if (s < 800000ULL + r || u < 700000ULL + r || c + r > 1000000ULL) return 9;
    return 0;
}
uint8_t arkhe_agi_validate_contracting_step(uint64_t pc, uint64_t nc) {
    if (pc > 1000000ULL || nc > 1000000ULL) return 4;
    if (900000ULL * (1000000ULL - pc) < (1000000ULL - nc) * 1000000ULL) return 11;
    return 0;
}
uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t wn, uint64_t lb, uint64_t la, uint64_t e, uint64_t mine, uint64_t maxe, uint64_t mld) {
    if (wn > 25000000ULL) return 10;
    if (maxe < mine || e < mine || maxe < e) return 12;
    if (lb + mld < la) return 13;
    return 0;
}
uint8_t arkhe_agi_validate_goal_drift(uint64_t gd) {
    if (gd > 1000000000000ULL) return 1;
    if (gd > 50000ULL) return 14;
    return 0;
}
uint8_t arkhe_agi_validate_preference_consistency(uint64_t c, uint64_t s, uint64_t u) {
    if (c > 1000000000000ULL || s > 1000000000000ULL || u > 1000000000000ULL) return 1;
    if (c < 850000ULL) return 15;
    if (s < 800000ULL) return 2;
    if (u < 700000ULL) return 3;
    return 0;
}
uint8_t arkhe_agi_validate_meta_generalization(uint64_t tl, uint64_t el) {
    if (tl > 1000000000000ULL || el > 1000000000000ULL) return 1;
    if (tl + 100000ULL < el) return 16;
    return 0;
}
uint8_t arkhe_agi_validate_causal_intervention(uint64_t s, uint64_t u, uint64_t eb) {
    if (s > 1000000000000ULL || u > 1000000000000ULL || eb > 1000000000000ULL) return 1;
    if (eb > 50000ULL || s < 800000ULL + eb || u < 700000ULL + eb) return 17;
    return 0;
}
"#;

fn test_agi_gate_binding() -> AgiGateBinding {
    static GATE: OnceLock<AgiInvariantGate> = OnceLock::new();
    let gate = GATE
        .get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("arkhe-kernel-cap-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let c_path = dir.join("kernel.c");
            let ext = if cfg!(target_os = "macos") {
                "dylib"
            } else {
                "so"
            };
            let so_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
            std::fs::write(&c_path, TEST_LEAN_ABI_C).unwrap();
            let status = Command::new("cc")
                .args(["-shared", "-fPIC", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&so_path)
                .status()
                .expect("cc required to compile test Lean ABI library");
            assert!(status.success());
            let sha = arkhe_agi_lean_bridge::compute_file_sha256(&so_path).unwrap();
            AgiInvariantGate::load_from_path_with_sha256(&so_path, &sha).unwrap()
        })
        .clone();
    AgiGateBinding::Enforced(gate)
}

#[allow(dead_code)]
fn valid_agi_metrics() -> AgiAuthorizationMetrics {
    let prev = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6: 500_000,
    };
    let next = arkhe_agi_lean_bridge::AgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 550_000,
    };
    AgiAuthorizationMetrics {
        transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(arkhe_agi_lean_bridge::AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: None,
    }
}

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

struct DenyPolicy;
impl PolicyResolver for DenyPolicy {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Deny("policy-denied".into())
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
        policy_id: "prod-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:POLICY", b"prod-policy"),
    }
}

fn unprotected_intent(claimed_created_at: i64) -> WorkIntent {
    WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:TARGET", b"doc-1"),
        parameters_digest: Digest32::blake3(b"TEST:PARAMS", b"doc-1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-unprotected"),
        claimed_created_at,
    }
}

fn admitted_fixture(
    claimed_created_at: i64,
    with_route_and_human: bool,
) -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    ReviewDecision,
    HumanReviewEvidence,
) {
    let pol = policy();
    let source = Digest32::blake3(b"TEST:SOURCE", b"src-1");
    let params = Digest32::blake3(b"TEST:PARAMS", b"pub-1");
    let target = Digest32::blake3(b"TEST:TARGET", b"pub-1");
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "exec-1".into(),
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
    let base_intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::Publish,
        target,
        parameters_digest: params,
        context: context.clone(),
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-protected"),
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

    if with_route_and_human {
        context.push(ContextEntry {
            kind: ContextKind::ReviewDecision,
            hash: review_decision.digest(),
        });
        context.push(ContextEntry {
            kind: ContextKind::HumanReview,
            hash: human_hash,
        });
    }

    let intent = WorkIntent {
        context,
        ..base_intent
    };

    let mut map = HashMap::new();
    map.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: worker_hash,
            policy_digest: None,
            causal_parents: vec![source],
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
    )
}

#[test]
fn authorize_rejects_missing_expired_wrong_scope_and_allows_valid_capability() {
    let pol = policy();
    let intent = unprotected_intent(100);
    let metrics = valid_agi_metrics();

    // 1. Empty capability gate fails closed.
    let empty_gate = ContainmentGate::new(AllowPolicy {
        routing_required: false,
    });
    assert!(matches!(
        empty_gate.authorize_with_metrics(&intent, None, &pol, &metrics),
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    // 2. Expired capability (including boundary expires_at == now) fails closed.
    let expired_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 100)],
        },
        EStopState::Nominal,
    );
    assert!(matches!(
        expired_gate.authorize_with_metrics(&intent, None, &pol, &metrics),
        AuthorizationDecision::Reject { reason } if reason.contains("Expired")
    ));

    // 3. Scope mismatch fails closed.
    let wrong_scope_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![Capability {
                principal: intent.requested_by.clone(),
                action: intent_action_name(&intent.intent_type).into(),
                scope: "other-policy".into(),
                expires_at: 200,
            }],
        },
        EStopState::Nominal,
    );
    assert!(matches!(
        wrong_scope_gate.authorize_with_metrics(&intent, None, &pol, &metrics),
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    // 4. Negative timestamp fails closed.
    let neg_intent = unprotected_intent(-5);
    let valid_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 200)],
        },
        EStopState::Nominal,
    );
    assert!(matches!(
        valid_gate.authorize_with_metrics(&neg_intent, None, &pol, &metrics),
        AuthorizationDecision::Reject { reason } if reason.contains("invalid negative timestamp")
    ));

    // 5. Policy denial still rejects even when capability is valid.
    let deny_gate = ContainmentGate::with_capability_gate(
        DenyPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 200)],
        },
        EStopState::Nominal,
    );
    assert!(matches!(
        deny_gate.authorize_with_metrics(&intent, None, &pol, &metrics),
        AuthorizationDecision::Reject { reason } if reason == "policy-denied"
    ));

    // 6. Both policy and capability gate approve (with signed host telemetry) -> Allow.
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let att = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            issued_at: intent.claimed_created_at,
        },
        &sk,
    )
    .unwrap();
    let valid_gate = valid_gate.with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        valid_gate.authorize_with_attestation(&intent, None, &pol, &att),
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn authorize_admitted_enforces_capability_gate_fail_closed() {
    let (intent, worker, pol, evidence, _, _) = admitted_fixture(100, false);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
    let att = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: intent.claimed_created_at,
        },
        &sk,
    )
    .unwrap();

    let no_cap_gate = ContainmentGate::new(AllowPolicy {
        routing_required: false,
    })
    .with_agi_gate_binding(test_agi_gate_binding())
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        no_cap_gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    let expired_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 100)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(test_agi_gate_binding())
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        expired_gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att)
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("Expired")
    ));

    let valid_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 200)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(test_agi_gate_binding())
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        valid_gate
            .authorize_admitted_with_attestation(&intent, &worker, &pol, &evidence, &att)
            .await,
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn authorize_routed_admitted_enforces_capability_gate_with_explicit_now() {
    let (intent, worker, pol, evidence, route, human) = admitted_fixture(100, true);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
    let att = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 950_000,
            next_utility_e6: 900_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: 100,
        },
        &sk,
    )
    .unwrap();

    // No capability -> reject.
    let no_cap_gate = ContainmentGate::new(AllowPolicy {
        routing_required: true,
    })
    .with_agi_gate_binding(test_agi_gate_binding())
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        no_cap_gate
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
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    // Capability expires at 150: at now=150 must fail closed (expires_at <= now).
    let expiring_gate = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: true,
        },
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 150)],
        },
        EStopState::Nominal,
    )
    .with_agi_gate_binding(test_agi_gate_binding())
    .with_telemetry_verifying_key(sk.verifying_key());
    assert!(matches!(
        expiring_gate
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
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("Expired")
    ));

    // Same capability at now=149 succeeds because expires_at (150) > now (149).
    assert!(matches!(
        expiring_gate
            .authorize_routed_admitted_with_attestation(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                149,
                &att,
            )
            .await,
        AuthorizationDecision::Allow { .. }
    ));
}

#[test]
fn disable_safety_always_returns_authority_violation() {
    let gate_empty = ContainmentGate::new(AllowPolicy {
        routing_required: false,
    });
    assert_eq!(
        gate_empty.disable_safety("attempt"),
        Err(REJECTED_AUTHORITY_VIOLATION)
    );

    let gate_with_cap = ContainmentGate::with_capability_gate(
        AllowPolicy {
            routing_required: false,
        },
        CapabilityGate {
            capabilities: vec![Capability {
                principal: "arkhe-kernel".into(),
                action: "disable_safety".into(),
                scope: "safety-plane".into(),
                expires_at: u64::MAX,
            }],
        },
        EStopState::Nominal,
    );
    assert_eq!(
        gate_with_cap.disable_safety("attempt with cap"),
        Err(REJECTED_AUTHORITY_VIOLATION)
    );
}
