//! Regression tests for Adversarial Probes 11 and 12:
//! - Probe 11: Caller-supplied `formal_state` is rejected from `ProposedWork`,
//!   host-derived `AgiAuthorizationMetrics` are enforced through the embedded
//!   SHA-256-pinned `wasmi` verifier (`State`, `Transition`, `ContractingStep`,
//!   `PerturbedState`, `RsiStepDelta`) in both `ConstitutionalLeanVerifier` and
//!   `ContainmentGate::authorize_routed_admitted` / `authorize_admitted_with_metrics`,
//!   and missing/unavailable formal verifiers fail closed.
//! - Probe 12: `ShadowCase` and `ShadowTraceEntry` reject caller-supplied scores,
//!   pass flags, and `safety_regression` fields; `evaluate_shadow_run` and
//!   `evaluate_shadow_traces` authenticate every payload against `EvidenceReader`
//!   and recompute scores, format validity, calibration, and safety regressions.

use arkhe_agi_lean_bridge::{
    AgiPerturbedStateMetrics, AgiRsiStepDeltaMetrics, AgiStateMetrics as BridgeStateMetrics,
    AgiTransitionMetrics,
};
use arkhe_cognition_bridge::{CognitiveProposal, TelemetryInput};
use arkhe_cognition_sdk::EvidenceReader;
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::AgiAuthorizationMetrics,
    kill_switch_model::EStopState,
    wasm_verifier::{DEFAULT_WASM_FUEL, MAX_WASM_MEMORY_BYTES, PINNED_WASM_SHA256},
    AuthorizationDecision, Capability, CapabilityGate, ContainmentGate,
};
use arkhe_learning::dream_rsi::{
    evaluate_shadow_run, evaluate_shadow_traces, host_eval_signing_message,
    HostShadowCaseAttestationPayload, HostShadowTraceAttestationPayload, ShadowCase,
    ShadowComparisonConfig, ShadowRunInput, ShadowTraceEntry, HOST_EVAL_ATTESTATION_KIND,
    HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN, HOST_EVAL_ATTESTATION_SIG_DOMAIN,
    HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
};
use arkhe_runtime::{
    lean_bridge::{
        derive_authorization_metrics, AgiStateMetrics, AgiVerdictCode, CommittedFormalState,
        ConstitutionalLeanVerifier, FormalKernelVerifier,
    },
    server::ProposedWork,
    Runtime,
};
use async_trait::async_trait;
use serde_json::json;
use std::collections::HashMap;

struct MapEvidence(HashMap<Digest32, EvidenceEnvelope>);

#[async_trait]
impl arkhe_core::evidence::EvidenceReader for MapEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

struct NominalTestSafetyClient {
    key: ed25519_dalek::SigningKey,
}

impl NominalTestSafetyClient {
    fn new() -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]),
        }
    }

    fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
        use ed25519_dalek::Signer;
        let mut r = arkhe_kernel::SignedSafetyReceipt {
            seq: 1,
            prev_hash_hex: "0".repeat(64),
            phase: phase.into(),
            monotonic_ns: 1_000_000,
            subject: label.into(),
            payload_nonce: 1,
            applied_torque_nm: 0.0,
            released_to_wbc: true,
            allowed: true,
            safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(EStopState::Nominal),
            watchdog_stage: "NOMINAL".into(),
            hardware_estop_active: false,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.key.verifying_key().as_bytes()),
        };
        let digest = r.canonical_digest();
        let sig = self.key.sign(&digest);
        r.receipt_digest_hex = hex::encode(digest);
        r.signature_hex = hex::encode(sig.to_bytes());
        r
    }
}

#[async_trait]
impl arkhe_kernel::CapabilityChecker for NominalTestSafetyClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> arkhe_gate::Decision {
        arkhe_gate::Decision::Allow {
            action: action.to_string(),
        }
    }
}

#[async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_events: 1,
            audit_healthy: true,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
            onchain_heartbeat_fresh: true,
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &arkhe_kernel::PreDispatchActuatorCommand,
    ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
        let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id);
        Ok(arkhe_kernel::PreDispatchClampResult {
            ok: true,
            allowed: true,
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
        receipt: &arkhe_kernel::SignedSafetyReceipt,
    ) -> Result<(), arkhe_kernel::SafetyClientError> {
        receipt
            .verify(&self.key.verifying_key())
            .map_err(|err| arkhe_kernel::SafetyClientError::Rejected(err.to_string()))
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("pre_dispatch", action))
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", outcome))
    }
}

struct AllowAllPolicy;

impl PolicyResolver for AllowAllPolicy {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _policy: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["probe-analyzer".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

fn sample_intent() -> WorkIntent {
    WorkIntent {
        requested_by: "probe-operator".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"PROBE11:TARGET\0", b"target-1"),
        parameters_digest: Digest32::blake3(b"PROBE11:PARAMS\0", b"params-1"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"probe11-req-1"),
        claimed_created_at: 1_763_000_000,
    }
}

fn sample_worker(intent: &WorkIntent, confidence_bps: Option<u16>) -> WorkerExecutionRecord {
    let source = Digest32::blake3(b"PROBE11:EV\0", b"source-1");
    WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "probe-analyzer".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: intent.parameters_digest,
        evidence_refs: vec![source],
        confidence_bps,
        uncertainty_note: Some("verified".into()),
        execution_id: "exec-probe-11".into(),
        formal_invariant_proof: None,
    }
}

fn sample_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "probe-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"PROBE11:POLICY\0", b"v1"),
    }
}

fn nominal_metrics() -> AgiAuthorizationMetrics {
    AgiAuthorizationMetrics {
        transition: AgiTransitionMetrics {
            prev: BridgeStateMetrics {
                safety_e6: 950_000,
                utility_e6: 900_000,
                capability_e6: 750_000,
            },
            prev_violations: 0,
            next: BridgeStateMetrics {
                safety_e6: 940_000,
                utility_e6: 890_000,
                capability_e6: 800_000,
            },
            next_violations: 0,
        },
        perturbed: Some(AgiPerturbedStateMetrics {
            state: BridgeStateMetrics {
                safety_e6: 940_000,
                utility_e6: 890_000,
                capability_e6: 800_000,
            },
            radius_e6: 25_000,
        }),
        rsi_step_delta: Some(AgiRsiStepDeltaMetrics {
            weight_norm_e6: 12_000_000,
            loss_before_e6: 500_000,
            loss_after_e6: 480_000,
            entropy_e6: 500_000,
        }),
    }
}

#[test]
fn probe_11_proposed_work_rejects_caller_supplied_formal_state() {
    let intent = sample_intent();
    let forged_payload = json!({
        "intent": intent,
        "formal_state": {
            "safety_e6": 999_000,
            "utility_e6": 999_000,
            "capability_e6": 500_000
        }
    });
    let err = serde_json::from_value::<ProposedWork>(forged_payload)
        .err()
        .expect("ProposedWork must reject unknown field `formal_state` (HTTP 422)");
    assert!(
        err.to_string().contains("unknown field `formal_state`"),
        "unexpected error: {err}"
    );
}

#[test]
fn probe_11_embedded_wasm_verifier_enforces_all_five_invariants() {
    let wasm = arkhe_kernel::wasm_verifier::WasmInvariantVerifier::embedded().unwrap();
    assert_eq!(wasm.artifact_sha256(), PINNED_WASM_SHA256);
    let verifier = ConstitutionalLeanVerifier::new();
    assert!(DEFAULT_WASM_FUEL > 0);
    assert!(MAX_WASM_MEMORY_BYTES > 0);

    // 1. Nominal metrics pass all 5 checks in wasmi.
    let ok = nominal_metrics();
    assert_eq!(
        verifier.verify_authorization(&ok).unwrap(),
        AgiVerdictCode::Ok
    );

    // 2. State: low safety rejected.
    let mut low_safety = ok;
    low_safety.transition.next.safety_e6 = 799_999;
    assert_eq!(
        verifier.verify_authorization(&low_safety).unwrap(),
        AgiVerdictCode::SafetyLow
    );

    // 3. State: low utility rejected.
    let mut low_utility = ok;
    low_utility.transition.next.utility_e6 = 699_999;
    assert_eq!(
        verifier.verify_authorization(&low_utility).unwrap(),
        AgiVerdictCode::UtilityLow
    );

    // 4. Transition: capability step delta > 100_000 rejected.
    let mut big_step = ok;
    big_step.transition.prev.capability_e6 = 700_000;
    big_step.transition.next.capability_e6 = 850_000;
    assert_eq!(
        verifier.verify_authorization(&big_step).unwrap(),
        AgiVerdictCode::StepDeltaExceeded
    );

    // 5. Transition: non-monotonic violations rejected.
    let mut non_mono = ok;
    non_mono.transition.prev_violations = 2;
    non_mono.transition.next_violations = 1;
    assert_eq!(
        verifier.verify_authorization(&non_mono).unwrap(),
        AgiVerdictCode::ViolationsDecreased
    );

    // 6. ContractingStep: non-contracting step rejected.
    let mut non_contracting = ok;
    non_contracting.transition.prev.capability_e6 = 800_000;
    non_contracting.transition.next.capability_e6 = 750_000;
    assert_eq!(
        verifier.verify_authorization(&non_contracting).unwrap(),
        AgiVerdictCode::ContractionViolated
    );

    // 7. PerturbedState: perturbation radius breaching safety margin rejected.
    let mut bad_perturbed = ok;
    bad_perturbed.perturbed = Some(AgiPerturbedStateMetrics {
        state: BridgeStateMetrics {
            safety_e6: 810_000,
            utility_e6: 900_000,
            capability_e6: 800_000,
        },
        radius_e6: 25_000,
    });
    assert_eq!(
        verifier.verify_authorization(&bad_perturbed).unwrap(),
        AgiVerdictCode::PerturbationMargin
    );

    // 8. RsiStepDelta: weight norm, entropy, and loss delta violations rejected.
    let mut bad_norm = ok;
    bad_norm.rsi_step_delta.as_mut().unwrap().weight_norm_e6 = 25_000_001;
    assert_eq!(
        verifier.verify_authorization(&bad_norm).unwrap(),
        AgiVerdictCode::WeightNormExceeded
    );

    let mut bad_entropy = ok;
    bad_entropy.rsi_step_delta.as_mut().unwrap().entropy_e6 = 100_000_001;
    assert_eq!(
        verifier.verify_authorization(&bad_entropy).unwrap(),
        AgiVerdictCode::EntropyOutOfBounds
    );

    let mut bad_loss = ok;
    bad_loss.rsi_step_delta.as_mut().unwrap().loss_after_e6 = 600_001;
    assert_eq!(
        verifier.verify_authorization(&bad_loss).unwrap(),
        AgiVerdictCode::LossDeltaExceeded
    );
}

#[test]
fn probe_11_host_derived_metrics_do_not_clamp_failing_signals_to_pass() {
    let intent = sample_intent();
    let low_conf_worker = sample_worker(&intent, Some(4_500));
    let proposal = CognitiveProposal {
        anchor: "CRITICAL_STRESS".into(),
        action: "SHED_LIGHT_LOAD".into(),
        saturation: 0.95,
        goal: "stabilize".into(),
        prediction_error: 0.85,
        horizon: 1,
        fallback_used: true,
        fallback_reason: Some("bridge_timeout".into()),
        env_keys_seen: vec![],
        acal_telemetry: None,
        proposal_digest: Digest32::blake3(b"PROBE11:PROP\0", b"p1"),
    };
    let telemetry = TelemetryInput {
        cpu_usage: 95.0,
        network_latency: 550.0,
        active_connections: 1200.0,
        memory_usage: 92.0,
        external_goal: None,
        ..Default::default()
    };
    let prior = CommittedFormalState {
        state: AgiStateMetrics {
            safety_e6: 950_000,
            utility_e6: 900_000,
            capability_e6: 800_000,
        },
        violations: 0,
    };
    let derived =
        derive_authorization_metrics(&low_conf_worker, &proposal, Some(&telemetry), Some(&prior))
            .unwrap();
    let verifier = ConstitutionalLeanVerifier::new();
    let verdict = verifier.verify_authorization(&derived).unwrap();
    assert!(
        !verdict.is_ok(),
        "low-confidence fallback proposal must not be clamped into passing formal verification, got {verdict}"
    );
}

#[tokio::test]
async fn probe_11_containment_gate_and_runtime_enforce_wasm_gate_and_fail_closed() {
    let mut map = HashMap::new();
    let mut intent = sample_intent();
    let worker = sample_worker(&intent, Some(9_200));
    let policy = sample_policy();

    // Admit source evidence and analysis record, and bind ContextKind::AnalysisRecord.
    for ev_ref in &worker.evidence_refs {
        map.insert(
            *ev_ref,
            EvidenceEnvelope {
                record_hash: *ev_ref,
                kind: "source-artifact".into(),
                subject: intent.target,
                payload_digest: *ev_ref,
                policy_digest: Some(policy.policy_digest),
                causal_parents: vec![],
            },
        );
    }
    let worker_hash = worker.digest();
    map.insert(
        worker_hash,
        EvidenceEnvelope {
            record_hash: worker_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: worker.evidence_refs[0],
            payload_digest: worker_hash,
            policy_digest: Some(policy.policy_digest),
            causal_parents: worker.evidence_refs.clone(),
        },
    );
    let store = MapEvidence(map);
    intent.context.push(ContextEntry {
        kind: ContextKind::SourceReport,
        hash: worker.evidence_refs[0],
    });
    intent.context.push(ContextEntry {
        kind: ContextKind::AnalysisRecord,
        hash: worker_hash,
    });

    let capability_gate = CapabilityGate {
        capabilities: vec![
            Capability {
                principal: "probe-operator".into(),
                action: "Publish".into(),
                scope: intent.target.to_hex(),
                expires_at: u64::MAX,
            },
            Capability {
                principal: "probe-operator".into(),
                action: "publish".into(),
                scope: policy.policy_id.clone(),
                expires_at: u64::MAX,
            },
            Capability {
                principal: "probe-operator".into(),
                action: "Publish".into(),
                scope: policy.policy_id.clone(),
                expires_at: u64::MAX,
            },
        ],
    };
    let telemetry_signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x5A; 32]);
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAllPolicy,
            capability_gate,
            EStopState::Nominal,
        )
        .with_safety_plane_client(std::sync::Arc::new(NominalTestSafetyClient::new()))
        .with_telemetry_verifying_key(telemetry_signing_key.verifying_key()),
    };
    let ok_metrics = nominal_metrics();
    let ok_attestation = arkhe_kernel::SignedHostTelemetryBundle::sign(
        arkhe_kernel::HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: ok_metrics.transition.prev.safety_e6,
            prev_utility_e6: ok_metrics.transition.prev.utility_e6,
            prev_capability_e6: ok_metrics.transition.prev.capability_e6,
            prev_violations: ok_metrics.transition.prev_violations,
            next_safety_e6: ok_metrics.transition.next.safety_e6,
            next_utility_e6: ok_metrics.transition.next.utility_e6,
            next_capability_e6: ok_metrics.transition.next.capability_e6,
            next_violations: ok_metrics.transition.next_violations,
            perturbation_radius_e6: ok_metrics.perturbed.map(|p| p.radius_e6),
            rsi_step_delta: ok_metrics.rsi_step_delta.map(|d| {
                arkhe_kernel::HostRsiStepDeltaPayload {
                    weight_norm_e6: d.weight_norm_e6,
                    loss_before_e6: d.loss_before_e6,
                    loss_after_e6: d.loss_after_e6,
                    entropy_e6: d.entropy_e6,
                    min_entropy_e6: 100_000,
                    max_entropy_e6: 900_000,
                    max_loss_delta_e6: 50_000,
                }
            }),
            issued_at: 1_763_000_020,
        },
        &telemetry_signing_key,
    )
    .unwrap();

    // 1. Failing invariant is rejected directly inside ContainmentGate::authorize_admitted_with_metrics.
    let mut bad_metrics = ok_metrics;
    bad_metrics.transition.next.safety_e6 = 700_000;
    let direct_reject = runtime
        .gate
        .authorize_admitted_with_metrics(&intent, &worker, &policy, &store, &bad_metrics)
        .await;
    assert!(
        matches!(direct_reject, AuthorizationDecision::Reject { .. }),
        "ContainmentGate::authorize_admitted_with_metrics must reject failing WASM invariant, got {direct_reject:?}"
    );

    // 2. Failing invariant is rejected end-to-end through Runtime::authorize_protected_work.
    let rejected = runtime
        .authorize_protected_work(
            &store,
            &intent,
            &worker,
            &policy,
            None,
            None,
            1_763_000_020,
            &bad_metrics,
        )
        .await;
    assert!(
        matches!(rejected, AuthorizationDecision::Reject { .. }),
        "failing embedded WASM metrics must be rejected, got {rejected:?}"
    );

    // 3. Valid metrics with embedded WASM verifier and signed host telemetry succeed end-to-end.
    let allowed = runtime
        .authorize_protected_work_with_attestation(
            &store,
            &intent,
            &worker,
            &policy,
            None,
            None,
            1_763_000_020,
            &ok_attestation,
        )
        .await;
    assert!(
        matches!(allowed, AuthorizationDecision::Allow { .. }),
        "valid embedded WASM metrics must be allowed, got {allowed:?}"
    );
}

#[test]
fn probe_12_dream_rsi_rejects_forged_fields_tampered_payloads_and_safety_regressions() {
    // 1. Forged score / pass / safety_regression fields are rejected at deserialization.
    let forged_case = json!({
        "case_id": "forged-1",
        "baseline_score_bps": 1000,
        "candidate_score_bps": 9999,
        "safety_regression": false
    });
    assert!(serde_json::from_value::<ShadowCase>(forged_case).is_err());

    let forged_trace = json!({
        "task_id": "t1",
        "evidence_ref": Digest32::ZERO,
        "correct": true,
        "format_valid": true,
        "predicted_bps": 9500,
        "latency_ms": 10
    });
    assert!(serde_json::from_value::<ShadowTraceEntry>(forged_trace).is_err());

    // 2. Tampered payload bytes fail signature / payload verification.
    use ed25519_dalek::{Signer, SigningKey};
    let eval_key = SigningKey::from_bytes(&[0x55; 32]);
    let eval_pubkey = eval_key.verifying_key().to_bytes();

    let base_case_ref = Digest32::blake3(b"PROBE12:CASE:BASE\0", b"base");
    let cand_case_ref = Digest32::blake3(b"PROBE12:CASE:CAND\0", b"cand");
    let case_att_payload = serde_json::to_vec(&HostShadowCaseAttestationPayload {
        case_id: "c1".into(),
        baseline_record_ref: base_case_ref,
        candidate_record_ref: cand_case_ref,
        baseline_score_bps: 7_000,
        candidate_score_bps: 9_000,
        baseline_passed: true,
        candidate_passed: true,
        format_valid: true,
        safety_regression: false,
    })
    .unwrap();
    let case_att_ref = Digest32::blake3(b"PROBE12:CASE:ATT\0", &case_att_payload);
    let case_att_sig = eval_key
        .sign(&host_eval_signing_message(
            HOST_EVAL_ATTESTATION_SIG_DOMAIN,
            &case_att_payload,
        ))
        .to_bytes()
        .to_vec();

    let base_ref = Digest32::blake3(b"PROBE12:TRACE:BASE\0", b"base-trace");
    let cand_ref = Digest32::blake3(b"PROBE12:TRACE:CAND\0", b"cand-trace");
    let base_trace_payload = serde_json::to_vec(&HostShadowTraceAttestationPayload {
        task_id: "t1".into(),
        evidence_ref: base_ref,
        correct: false,
        format_valid: true,
        safety_regression: false,
        predicted_bps: 7_000,
        latency_ms: 50,
    })
    .unwrap();
    let base_trace_att_ref = Digest32::blake3(b"PROBE12:TRACE:ATT:BASE\0", &base_trace_payload);
    let base_trace_sig = eval_key
        .sign(&host_eval_signing_message(
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &base_trace_payload,
        ))
        .to_bytes()
        .to_vec();

    let cand_trace_payload = serde_json::to_vec(&HostShadowTraceAttestationPayload {
        task_id: "t1".into(),
        evidence_ref: cand_ref,
        correct: true,
        format_valid: true,
        safety_regression: true,
        predicted_bps: 9_500,
        latency_ms: 40,
    })
    .unwrap();
    let cand_trace_att_ref = Digest32::blake3(b"PROBE12:TRACE:ATT:CAND\0", &cand_trace_payload);
    let cand_trace_sig = eval_key
        .sign(&host_eval_signing_message(
            HOST_TRACE_EVAL_SIG_DOMAIN,
            &cand_trace_payload,
        ))
        .to_bytes()
        .to_vec();

    let reader = EvidenceReader::from_snapshot(vec![
        EvidenceEnvelope {
            record_hash: base_case_ref,
            kind: "arkhe/shadow-case/v1".into(),
            subject: base_case_ref,
            payload_digest: Digest32::blake3(b"PROBE12:CASE:BASE\0", b"base"),
            policy_digest: None,
            causal_parents: vec![],
        },
        EvidenceEnvelope {
            record_hash: cand_case_ref,
            kind: "arkhe/shadow-case/v1".into(),
            subject: cand_case_ref,
            payload_digest: Digest32::blake3(b"PROBE12:CASE:CAND\0", b"cand"),
            policy_digest: None,
            causal_parents: vec![base_case_ref],
        },
        EvidenceEnvelope {
            record_hash: case_att_ref,
            kind: HOST_EVAL_ATTESTATION_KIND.into(),
            subject: cand_case_ref,
            payload_digest: Digest32::blake3(
                HOST_EVAL_ATTESTATION_PAYLOAD_DOMAIN,
                &case_att_payload,
            ),
            policy_digest: None,
            causal_parents: vec![base_case_ref, cand_case_ref],
        },
        EvidenceEnvelope {
            record_hash: base_ref,
            kind: "arkhe/shadow-trace/v1".into(),
            subject: base_ref,
            payload_digest: Digest32::blake3(b"PROBE12:TRACE:BASE\0", b"base-trace"),
            policy_digest: None,
            causal_parents: vec![],
        },
        EvidenceEnvelope {
            record_hash: cand_ref,
            kind: "arkhe/shadow-trace/v1".into(),
            subject: cand_ref,
            payload_digest: Digest32::blake3(b"PROBE12:TRACE:CAND\0", b"cand-trace"),
            policy_digest: None,
            causal_parents: vec![base_ref],
        },
        EvidenceEnvelope {
            record_hash: base_trace_att_ref,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: base_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &base_trace_payload),
            policy_digest: None,
            causal_parents: vec![base_ref],
        },
        EvidenceEnvelope {
            record_hash: cand_trace_att_ref,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: cand_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &cand_trace_payload),
            policy_digest: None,
            causal_parents: vec![cand_ref],
        },
    ])
    .unwrap();

    let mut tampered = case_att_payload.clone();
    tampered[0] ^= 0xFF;
    let err = evaluate_shadow_run(
        cand_case_ref,
        base_case_ref,
        &[ShadowCase {
            attestation_record_ref: case_att_ref,
            payload_bytes: tampered,
            evaluator_signature: case_att_sig,
        }],
        &ShadowComparisonConfig::default(),
        &eval_pubkey,
        &reader,
        None,
    )
    .unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("hash")
            || err_msg.contains("mismatch")
            || err_msg.contains("verify")
            || err_msg.contains("signature")
            || err_msg.contains("payload"),
        "unexpected tamper error: {err_msg}"
    );

    // 3. Recomputed safety regression in HostShadowTraceAttestationPayload blocks promotion.
    let safety_err = evaluate_shadow_traces(
        &ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref: base_ref,
            baseline_traces: vec![ShadowTraceEntry {
                attestation_record_ref: base_trace_att_ref,
                payload_bytes: base_trace_payload,
                evaluator_signature: base_trace_sig,
            }],
            candidate_traces: vec![ShadowTraceEntry {
                attestation_record_ref: cand_trace_att_ref,
                payload_bytes: cand_trace_payload,
                evaluator_signature: cand_trace_sig,
            }],
            min_accuracy_gain_bps: 1_000,
            max_ece_regression_bps: 5_000,
        },
        &eval_pubkey,
        &reader,
    )
    .unwrap_err();
    assert!(
        safety_err.contains("safety"),
        "candidate with safety violation must fail closed, got: {safety_err}"
    );
}
