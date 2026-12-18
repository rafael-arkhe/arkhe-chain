//! Regression tests for Probe 11: Native Lean 4 FFI gate enforcement, fail-closed
//! startup without `ARKHE_AGI_KERNEL_LIB` / `ARKHE_AGI_KERNEL_SHA256`, removal of
//! caller-supplied `formal_state` from `ProposedWork`, and host-signed telemetry
//! attestation verification across `ContainmentGate::authorize_routed_admitted`
//! and `ConstitutionalLeanVerifier`.

use arkhe_agi_lean_bridge::{
    compute_file_sha256, AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics,
    AgiStateMetrics as BridgeAgiStateMetrics, AgiTransitionMetrics,
};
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
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiGateBinding, AgiInvariantGate},
    capability_for_intent,
    kill_switch_model::EStopState,
    AuthorizationDecision, CapabilityChecker, CapabilityGate, ContainmentGate, GateDecision,
    PreDispatchActuatorCommand, PreDispatchClampResult, SafetyClientError, SafetyPlaneClient,
    SafetyPlaneStatus, SignedSafetyReceipt,
};
use arkhe_runtime::{
    lean_bridge::{
        AgiStateMetrics, ConstitutionalLeanVerifier, HostTelemetryPayload,
        SignedHostTelemetryBundle,
    },
    server::ProposedWork,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use std::{
    collections::HashMap,
    process::Command,
    sync::{Arc, OnceLock},
};

struct NominalSafetyPlane {
    signing_key: SigningKey,
}

impl NominalSafetyPlane {
    fn new() -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&[0x71u8; 32]),
        }
    }

    fn sign_receipt(&self, phase: &str, subject: &str) -> SignedSafetyReceipt {
        SignedSafetyReceipt::seal(
            &self.signing_key,
            1,
            "0000000000000000000000000000000000000000000000000000000000000000",
            phase,
            1_000,
            subject,
            0,
            0.0,
            true,
            true,
            arkhe_kernel::to_protocol_estop_state(EStopState::Nominal),
            "NOMINAL",
            false,
        )
    }
}

#[async_trait]
impl CapabilityChecker for NominalSafetyPlane {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> GateDecision {
        GateDecision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait]
impl SafetyPlaneClient for NominalSafetyPlane {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        self.fetch_status_blocking()
    }

    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        Ok(PreDispatchClampResult {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            released_to_wbc: true,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: true,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        receipt
            .verify(&self.signing_key.verifying_key())
            .map_err(SafetyClientError::from)
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        Ok(self.sign_receipt("post_execution", outcome))
    }
}

const PROBE11_LEAN_ABI_C: &str = r#"
#include <stdint.h>
uint64_t arkhe_agi_abi_version(uint8_t u) { (void)u; return 2ULL; }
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
uint8_t arkhe_agi_validate_goal_drift(uint64_t a) { (void)a; return 0; }
uint8_t arkhe_agi_validate_preference_consistency(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
uint8_t arkhe_agi_validate_meta_generalization(uint64_t a, uint64_t b) { (void)a; (void)b; return 0; }
uint8_t arkhe_agi_validate_causal_intervention(uint64_t a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; return 0; }
uint8_t arkhe_agi_validate_neural_cert(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return 0; }
uint8_t arkhe_agi_validate_coupled_alignment_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return 0; }
uint8_t arkhe_agi_validate_meta_regret_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return 0; }
uint8_t arkhe_agi_validate_causal_trajectory_step(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return 0; }
"#;

fn live_lean_gate() -> AgiGateBinding {
    static GATE: OnceLock<AgiInvariantGate> = OnceLock::new();
    let gate = GATE
        .get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("arkhe-probe11-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let c_path = dir.join("kernel.c");
            let ext = if cfg!(target_os = "macos") {
                "dylib"
            } else {
                "so"
            };
            let so_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
            std::fs::write(&c_path, PROBE11_LEAN_ABI_C).unwrap();
            let status = Command::new("cc")
                .args(["-shared", "-fPIC", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&so_path)
                .status()
                .expect("cc required to compile Probe 11 Lean ABI library");
            assert!(status.success());
            let sha = compute_file_sha256(&so_path).unwrap();
            AgiInvariantGate::load_from_path_with_sha256(&so_path, &sha).unwrap()
        })
        .clone();
    AgiGateBinding::Enforced(gate)
}

struct AllowRoutedPolicy;
impl PolicyResolver for AllowRoutedPolicy {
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
        true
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

fn routed_fixture() -> (
    WorkIntent,
    WorkerExecutionRecord,
    PolicyBinding,
    MapEvidence,
    ReviewDecision,
    HumanReviewEvidence,
) {
    let pol = PolicyBinding {
        policy_id: "probe11-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"PROBE11:POLICY", b"v1"),
    };
    let source = Digest32::blake3(b"PROBE11:SRC", b"s1");
    let params = Digest32::blake3(b"PROBE11:PARAMS", b"p1");
    let target = Digest32::blake3(b"PROBE11:TARGET", b"t1");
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
        execution_id: "probe11-exec-1".into(),
    };
    let worker_hash = worker.digest();
    let route = ReviewDecision {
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
        request_identity: RequestIdentity::new(b"probe11-req"),
        claimed_created_at: 100,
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
        routing_digest: route.digest(),
    };
    let human_att = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-reviewer".into(),
        module_version: "1.0.0".into(),
        input_digest: worker_hash,
        output_digest: human_review.digest(),
        evidence_refs: vec![worker_hash],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "probe11-human-1".into(),
    };
    let human_hash = human_att.digest();
    context.push(ContextEntry {
        kind: ContextKind::ReviewDecision,
        hash: route.digest(),
    });
    context.push(ContextEntry {
        kind: ContextKind::HumanReview,
        hash: human_hash,
    });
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
        route,
        HumanReviewEvidence {
            review: human_review,
            attestation: human_att,
        },
    )
}

fn base_valid_metrics() -> AgiAuthorizationMetrics {
    let prev = BridgeAgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 800_000,
        capability_e6: 500_000,
    };
    let next = BridgeAgiStateMetrics {
        safety_e6: 910_000,
        utility_e6: 810_000,
        capability_e6: 550_000,
    };
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next,
            next_violations: 0,
        },
        perturbed: Some(AgiPerturbedStateMetrics {
            state: next,
            radius_e6: 10_000,
        }),
        rsi_step_delta: Some(AgiRsiStepDeltaMetrics {
            weight_norm_e6: 10_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 1_000_000,
        }),
    }
}

#[test]
fn probe11_proposed_work_rejects_caller_supplied_formal_state() {
    // Any HTTP caller trying to inject `formal_state` into `ProposedWork` must be rejected
    // at JSON deserialization (`#[serde(deny_unknown_fields)]`, field removed).
    let forged_json = r#"{
        "requested_by": "attacker",
        "intent_type": "Publish",
        "target_hex": "0000000000000000000000000000000000000000000000000000000000000000",
        "parameters_hex": "0000000000000000000000000000000000000000000000000000000000000000",
        "formal_state": { "safety_e6": 999999, "utility_e6": 999999, "capability_e6": 100000 }
    }"#;
    let parsed: Result<ProposedWork, _> = serde_json::from_str(forged_json);
    assert!(
        parsed.is_err(),
        "ProposedWork must reject caller-supplied formal_state field"
    );
}

#[test]
fn probe11_missing_env_enters_failed_closed_and_blocks_verifier() {
    // Without ARKHE_AGI_KERNEL_LIB / ARKHE_AGI_KERNEL_SHA256, strict binding enters FailedClosed.
    let binding = AgiGateBinding::from_env_strict();
    assert!(
        matches!(binding, AgiGateBinding::FailedClosed(_)),
        "AgiGateBinding::from_env_strict must enter FailedClosed when env vars are missing"
    );
    let verifier = ConstitutionalLeanVerifier::from_env();
    let metrics = base_valid_metrics();
    assert!(
        verifier.verify_authorization(&metrics).is_err(),
        "ConstitutionalLeanVerifier must fail closed when Lean 4 library is not verified"
    );
    let state = AgiStateMetrics::from(metrics.transition.next);
    assert!(
        verifier.verify_state(&state).is_err(),
        "ConstitutionalLeanVerifier::verify_state must fail closed when Lean 4 library is unavailable"
    );
}

#[test]
fn probe11_host_telemetry_bundle_rejects_unsigned_wrong_signer_and_tampered() {
    let trusted_sk = SigningKey::from_bytes(&[0x31; 32]);
    let trusted_vk = trusted_sk.verifying_key();
    let attacker_sk = SigningKey::from_bytes(&[0x91; 32]);
    let intent_digest = Digest32::blake3(b"PROBE11:INTENT", b"i1");

    let payload = HostTelemetryPayload {
        intent_digest,
        prev_safety_e6: 900_000,
        prev_utility_e6: 800_000,
        prev_capability_e6: 500_000,
        prev_violations: 0,
        next_safety_e6: 920_000,
        next_utility_e6: 820_000,
        next_capability_e6: 550_000,
        next_violations: 0,
        perturbation_radius_e6: Some(10_000),
        rsi_step_delta: None,
        issued_at: 1_700_000_000,
    };

    // Valid host-signed bundle succeeds.
    let valid_bundle = SignedHostTelemetryBundle::sign(payload.clone(), &trusted_sk).unwrap();
    let extracted =
        AgiStateMetrics::from_signed_host_telemetry(&valid_bundle, &trusted_vk, intent_digest)
            .expect("trusted host telemetry signature must verify");
    assert_eq!(extracted.safety_e6, 920_000);
    let auth_metrics = valid_bundle
        .verify_and_extract(&trusted_vk, intent_digest)
        .expect("verified authorization metrics");
    assert_eq!(auth_metrics.transition.next.safety_e6, 920_000);

    // Wrong signer rejected.
    let attacker_bundle = SignedHostTelemetryBundle::sign(payload, &attacker_sk).unwrap();
    assert!(
        AgiStateMetrics::from_signed_host_telemetry(&attacker_bundle, &trusted_vk, intent_digest)
            .is_err(),
        "attacker-signed host telemetry bundle must be rejected"
    );

    // Tampered payload rejected.
    let mut tampered = valid_bundle.clone();
    tampered.payload.next_safety_e6 = 999_999;
    assert!(
        AgiStateMetrics::from_signed_host_telemetry(&tampered, &trusted_vk, intent_digest).is_err(),
        "tampered host telemetry bundle must be rejected"
    );

    // Intent digest mismatch rejected.
    let other_intent = Digest32::blake3(b"PROBE11:INTENT", b"other");
    assert!(
        AgiStateMetrics::from_signed_host_telemetry(&valid_bundle, &trusted_vk, other_intent)
            .is_err(),
        "replayed host telemetry bundle for different intent must be rejected"
    );
}

#[tokio::test]
async fn probe11_authorize_routed_admitted_enforces_lean4_ffi_invariants_and_fail_closed() {
    let (intent, worker, pol, evidence, route, human) = routed_fixture();
    let valid = base_valid_metrics();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let verifying_key = signing_key.verifying_key();
    let sign_metrics = |m: &AgiAuthorizationMetrics| -> SignedHostTelemetryBundle {
        let payload = HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: m.transition.prev.safety_e6,
            prev_utility_e6: m.transition.prev.utility_e6,
            prev_capability_e6: m.transition.prev.capability_e6,
            prev_violations: m.transition.prev_violations,
            next_safety_e6: m.transition.next.safety_e6,
            next_utility_e6: m.transition.next.utility_e6,
            next_capability_e6: m.transition.next.capability_e6,
            next_violations: m.transition.next_violations,
            perturbation_radius_e6: m.perturbed.map(|p| p.radius_e6),
            rsi_step_delta: m
                .rsi_step_delta
                .map(|r| arkhe_kernel::HostRsiStepDeltaPayload {
                    weight_norm_e6: r.weight_norm_e6,
                    loss_before_e6: r.loss_before_e6,
                    loss_after_e6: r.loss_after_e6,
                    entropy_e6: r.entropy_e6,
                    min_entropy_e6: 1_000_000,
                    max_entropy_e6: 4_000_000,
                    max_loss_delta_e6: 50_000,
                }),
            issued_at: 150,
        };
        SignedHostTelemetryBundle::sign(payload, &signing_key).unwrap()
    };
    let valid_bundle = sign_metrics(&valid);

    // 1. Without a verified Lean 4 library, an explicitly FailedClosed gate rejects.
    let failed_closed_gate = ContainmentGate::with_capability_gate(
        AllowRoutedPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 500)],
        },
        EStopState::Nominal,
    )
    .with_safety_plane_client(Arc::new(NominalSafetyPlane::new()))
    .with_agi_gate_binding(AgiGateBinding::FailedClosed("lean4 offline".into()))
    .with_telemetry_verifying_key(verifying_key);
    assert!(matches!(
        failed_closed_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &valid_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));

    // 2. With live Lean 4 FFI gate bound, valid attested metrics pass (while unattested fails closed).
    let live_gate = ContainmentGate::with_capability_gate(
        AllowRoutedPolicy,
        CapabilityGate {
            capabilities: vec![capability_for_intent(&intent, &pol, 500)],
        },
        EStopState::Nominal,
    )
    .with_safety_plane_client(Arc::new(NominalSafetyPlane::new()))
    .with_agi_gate_binding(live_lean_gate())
    .with_telemetry_verifying_key(verifying_key);

    assert!(matches!(
        live_gate
            .authorize_routed_admitted(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &valid,
            )
            .await,
        AuthorizationDecision::Reject { .. }
    ));

    let allow_decision = live_gate
        .authorize_routed_admitted_with_host_telemetry(
            &intent,
            &worker,
            &pol,
            &evidence,
            &route,
            Some(&human),
            150,
            &valid_bundle,
        )
        .await;
    assert!(
        matches!(allow_decision, AuthorizationDecision::Allow { .. }),
        "expected Allow for valid attested metrics, got {allow_decision:?}"
    );

    // 3. Invalid state (safety below threshold) rejected via Lean 4 FFI.
    let mut bad_state = valid.clone();
    bad_state.transition.next.safety_e6 = 700_000;
    let bad_state_bundle = sign_metrics(&bad_state);
    assert!(matches!(
        live_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &bad_state_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));

    // 4. Invalid transition (capability step > MAX_CAPABILITY_STEP) rejected via Lean 4 FFI.
    let mut bad_transition = valid.clone();
    bad_transition.transition.next.capability_e6 = 700_000;
    let bad_transition_bundle = sign_metrics(&bad_transition);
    assert!(matches!(
        live_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &bad_transition_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));

    // 5. Invalid contracting step (capability drops instead of contracting toward ceiling) rejected.
    let mut bad_contraction = valid.clone();
    bad_contraction.transition.prev.capability_e6 = 500_000;
    bad_contraction.transition.next.capability_e6 = 450_000;
    let bad_contraction_bundle = sign_metrics(&bad_contraction);
    assert!(matches!(
        live_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &bad_contraction_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));

    // 6. Invalid perturbation radius (> MAX_PERTURBATION_RADIUS) rejected via Lean 4 FFI.
    let mut bad_perturbation = valid.clone();
    bad_perturbation.perturbed = Some(AgiPerturbedStateMetrics {
        state: valid.transition.next,
        radius_e6: 80_000,
    });
    let bad_perturbation_bundle = sign_metrics(&bad_perturbation);
    assert!(matches!(
        live_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &bad_perturbation_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));

    // 7. Invalid RSI step delta (weight norm > MAX_WEIGHT_NORM) rejected via Lean 4 FFI.
    let mut bad_rsi = valid;
    bad_rsi.rsi_step_delta = Some(AgiRsiStepDeltaMetrics {
        weight_norm_e6: 30_000_000,
        loss_before_e6: 500_000,
        loss_after_e6: 480_000,
        entropy_e6: 1_000_000,
    });
    let bad_rsi_bundle = sign_metrics(&bad_rsi);
    assert!(matches!(
        live_gate
            .authorize_routed_admitted_with_host_telemetry(
                &intent,
                &worker,
                &pol,
                &evidence,
                &route,
                Some(&human),
                150,
                &bad_rsi_bundle,
            )
            .await,
        AuthorizationDecision::Reject { reason } if reason.contains("AGI formal gate")
    ));
}
