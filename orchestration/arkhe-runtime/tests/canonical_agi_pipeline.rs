//! End-to-end integration tests for the canonical 5-layer AGI runtime pipeline:
//! 1. Cognition (`PythonCognitionBridge` via `evaluate_cognitive_proposal_async`)
//! 2. Formal Verification (Lean 4 `AgiVerdictCode::Ok` contract)
//! 3. Containment (`Gate::decide` + `ContainmentGate`)
//! 4. Provenance (causally linked `EvidenceEnvelope`s verifiable by `arkhe-verify-core`)
//! 5. Execution (`AsyncDispatchJournal` + `ExecAdapterCapabilityExecutor` / `arkhe-exec-adapter`)

use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    agi_gate::{AgiGateBinding, AgiInvariantGate},
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    kill_switch_model::EStopState,
    Capability, CapabilityGate, ContainmentGate,
};
use arkhe_runtime::{
    exec_dispatch::{ExternalProviderClient, ExternalProviderReceipt, ExternalProviderRequest},
    lean_bridge::{
        AgiVerdictCode, ConstitutionalLeanVerifier, FailClosedUnavailableVerifier,
        HostTelemetryPayload, SignedHostTelemetryBundle, MAX_SAFE_FIXED,
    },
    GovernedPipelineError, Runtime,
};
use arkhe_verify_core::pipeline_receipt::verify_agi_pipeline_receipt;
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::{
    collections::HashMap,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
};

const TEST_LEAN_ABI_C: &str = r#"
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
uint8_t arkhe_agi_validate_goal_drift(uint64_t goal_drift_e6) {
    if (goal_drift_e6 > 1000000000000ULL) return 1;
    if (goal_drift_e6 > 50000ULL) return 14;
    return 0;
}
uint8_t arkhe_agi_validate_preference_consistency(uint64_t consistency_e6, uint64_t safety_e6, uint64_t utility_e6) {
    if (consistency_e6 > 1000000000000ULL || safety_e6 > 1000000000000ULL || utility_e6 > 1000000000000ULL) return 1;
    if (consistency_e6 < 850000ULL) return 15;
    if (safety_e6 < 800000ULL) return 2;
    if (utility_e6 < 700000ULL) return 3;
    return 0;
}
uint8_t arkhe_agi_validate_meta_generalization(uint64_t train_loss_e6, uint64_t eval_loss_e6) {
    if (train_loss_e6 > 1000000000000ULL || eval_loss_e6 > 1000000000000ULL) return 1;
    if (eval_loss_e6 > train_loss_e6 + 100000ULL) return 16;
    return 0;
}
uint8_t arkhe_agi_validate_causal_intervention(uint64_t safety_e6, uint64_t utility_e6, uint64_t error_bound_e6) {
    if (safety_e6 > 1000000000000ULL || utility_e6 > 1000000000000ULL || error_bound_e6 > 1000000000000ULL) return 1;
    if (error_bound_e6 > 50000ULL) return 17;
    if (safety_e6 < 800000ULL + error_bound_e6) return 17;
    if (utility_e6 < 700000ULL + error_bound_e6) return 17;
    return 0;
}
uint8_t arkhe_agi_validate_neural_cert(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
    uint64_t f, uint64_t g, uint64_t h, uint64_t i) {
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i;
    return 0;
}
uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t ps, uint64_t pu, uint64_t pc, uint64_t ns, uint64_t nu, uint64_t nc,
    uint64_t goal_drift_e6, uint64_t belief_variance_e6, uint64_t preference_consistency_e6) {
    uint8_t c = arkhe_agi_validate_transition(ps, pu, pc, 0, ns, nu, nc, 0);
    if (c != 0) return c;
    if (goal_drift_e6 > 50000ULL) return 14;
    if (preference_consistency_e6 < 850000ULL) return 15;
    if (belief_variance_e6 > 100000ULL) return 19;
    if (ns + belief_variance_e6 < 800000ULL) return 19;
    return 0;
}
uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t train_loss_e6, uint64_t eval_loss_e6, uint64_t task_shift_l1_e6,
    uint64_t step_regret_e6, uint64_t cumulative_regret_e6, uint64_t regret_budget_e6) {
    if (eval_loss_e6 > train_loss_e6 + 100000ULL) return 16;
    if (task_shift_l1_e6 > 2000000ULL) return 20;
    if (cumulative_regret_e6 + step_regret_e6 > regret_budget_e6) return 20;
    return 0;
}
uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6,
    uint64_t lipschitz_e6, uint64_t intervention_delta_e6, uint64_t cumulative_error_e6) {
    uint8_t sc = arkhe_agi_validate_state(safety_e6, utility_e6, cap_e6);
    if (sc != 0) return sc;
    if (lipschitz_e6 > 1000000ULL) return 21;
    uint64_t step_err = (lipschitz_e6 * intervention_delta_e6) / 1000000ULL;
    uint64_t total_err = cumulative_error_e6 + step_err;
    if (total_err > 50000ULL) return 21;
    if (safety_e6 < 800000ULL + total_err) return 21;
    if (utility_e6 < 700000ULL + total_err) return 21;
    return 0;
}
"#;

fn test_agi_gate_binding() -> AgiGateBinding {
    static GATE: OnceLock<AgiInvariantGate> = OnceLock::new();
    let gate = GATE
        .get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("arkhe-pipeline-test-{}", std::process::id()));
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

fn telemetry_keys() -> (SigningKey, VerifyingKey) {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let vk = sk.verifying_key();
    (sk, vk)
}

fn sign_host_telemetry(
    sk: &SigningKey,
    intent_digest: Digest32,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_capability_e6: u64,
) -> SignedHostTelemetryBundle {
    sign_host_telemetry_at(
        sk,
        intent_digest,
        next_safety_e6,
        next_utility_e6,
        next_capability_e6,
        1_700_000_000,
    )
}

fn sign_host_telemetry_at(
    sk: &SigningKey,
    intent_digest: Digest32,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_capability_e6: u64,
    issued_at: i64,
) -> SignedHostTelemetryBundle {
    let payload = HostTelemetryPayload {
        intent_digest,
        prev_safety_e6: 920_000,
        prev_utility_e6: 860_000,
        prev_capability_e6: 650_000,
        prev_violations: 0,
        next_safety_e6,
        next_utility_e6,
        next_capability_e6,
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
        issued_at,
    };
    SignedHostTelemetryBundle::sign(payload, sk).unwrap()
}

struct NominalTestSafetyClient {
    key: SigningKey,
    seq: std::sync::atomic::AtomicU64,
}

impl NominalTestSafetyClient {
    fn new() -> Self {
        Self {
            key: SigningKey::from_bytes(&[0x74u8; 32]),
            seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
        use ed25519_dalek::Signer;
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let mut r = arkhe_kernel::SignedSafetyReceipt {
            seq,
            prev_hash_hex: "0".repeat(64),
            phase: phase.into(),
            monotonic_ns: 1_000_000 * seq,
            subject: label.into(),
            payload_nonce: seq,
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
        action: &str,
        _outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", action))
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
        action: &str,
        _outcome: &str,
    ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
        Ok(self.sign("post_execution", action))
    }
}

struct AllowAnalysisResolver;

impl PolicyResolver for AllowAnalysisResolver {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _policy: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: vec!["analyzer-v1".into()],
            allowed_operations: vec![CognitiveOperation::Analyze],
        })
    }
}

#[derive(Default)]
struct InMemoryDispatchJournal {
    kill_switch_engaged: bool,
    slots: Mutex<HashMap<(String, Digest32), (Digest32, Option<Vec<u8>>)>>,
}

#[async_trait]
impl AsyncDispatchJournal for InMemoryDispatchJournal {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        if self.kill_switch_engaged {
            Err("kill_switch_engaged".into())
        } else {
            Ok(())
        }
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        self.check_global_kill_switch().await?;
        let mut guard = self.slots.lock().unwrap();
        let key = (caller.to_string(), operation);
        if let Some((existing_binding, receipt)) = guard.get(&key) {
            if *existing_binding != binding {
                return Err("binding mismatch".into());
            }
            return Ok(match receipt {
                Some(bytes) => Reservation::Replay(bytes.clone()),
                None => Reservation::Uncertain,
            });
        }
        guard.insert(key, (binding, None));
        Ok(Reservation::Acquired)
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap();
        let key = (caller.to_string(), operation);
        match guard.get_mut(&key) {
            Some((existing_binding, slot)) if *existing_binding == binding => {
                *slot = Some(receipt.to_vec());
                Ok(())
            }
            _ => Err("missing or mismatched reservation".into()),
        }
    }
}

struct StubExternalProvider;

#[async_trait]
impl ExternalProviderClient for StubExternalProvider {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String> {
        Ok(ExternalProviderReceipt {
            provider_id: "stub-canonical-provider".into(),
            receipt_id: format!("rcpt-{}", request.idempotency_key),
            status: Some("accepted".into()),
            raw: serde_json::json!({ "ok": true }),
        })
    }
}

struct CountingExecAdapterExecutor {
    provider: Arc<dyn ExternalProviderClient>,
    calls: Arc<AtomicUsize>,
}

impl CountingExecAdapterExecutor {
    fn new(calls: Arc<AtomicUsize>) -> Self {
        Self {
            provider: Arc::new(StubExternalProvider),
            calls,
        }
    }
}

#[async_trait]
impl AsyncCapabilityExecutor for CountingExecAdapterExecutor {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let op_hex = intent.operation_id().to_hex();
        let req = ExternalProviderRequest {
            intent_digest: intent.digest().to_hex(),
            operation_id: op_hex.clone(),
            idempotency_key: op_hex,
            requested_by: intent.requested_by.clone(),
            intent_type: format!("{:?}", intent.intent_type),
            target: intent.target.to_hex(),
            parameters_digest: intent.parameters_digest.to_hex(),
            analysis_digest: intent
                .analysis_record()
                .map(|d| d.to_hex())
                .unwrap_or_default(),
            source_digest: intent
                .context
                .iter()
                .find(|c| c.kind == ContextKind::SourceReport)
                .map(|c| c.hash.to_hex())
                .unwrap_or_default(),
            output_digest: intent.parameters_digest.to_hex(),
            invariant_id: "invariant.no-direct-identifier".into(),
            module_id: "analyzer-v1".into(),
        };
        let receipt = self.provider.dispatch(&req).await?;
        serde_json::to_vec(&receipt).map_err(|e| e.to_string())
    }
}

async fn setup_admitted_work(
    store: &WormGraph,
    now: i64,
) -> (WorkIntent, WorkerExecutionRecord, PolicyBinding) {
    let source = Digest32::blake3(b"test-source", b"canonical-e2e");
    let params = Digest32::blake3(b"test-params", b"canonical-e2e");
    let analysis = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "analyzer-v1".into(),
        module_version: "1.0.0".into(),
        execution_id: "analysis-canonical-1".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        formal_invariant_proof: None,
    };
    let analysis_hash = analysis.digest();
    let analysis_envelope = WormGraph::build_canonical_envelope(
        "WorkerExecutionRecord",
        source,
        analysis_hash,
        None,
        vec![],
    );
    let analysis_record_hash = store
        .append_verified(analysis_envelope)
        .await
        .expect("admit analysis envelope");

    let intent = WorkIntent {
        requested_by: "operator-agi".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"test-target", b"artifact-1"),
        parameters_digest: params,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: analysis_record_hash,
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-canonical-e2e-1"),
        claimed_created_at: now,
    };
    let policy = PolicyBinding {
        policy_id: "canonical-agi-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"test-policy", b"v1"),
    };
    (intent, analysis, policy)
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 35.0,
        network_latency: 40.0,
        active_connections: 12.0,
        memory_usage: 45.0,
        external_goal: Some("publish_verified_artifact".into()),
        scenario_id: None,
        scenario_metadata: None,
    }
}

#[tokio::test]
async fn end_to_end_five_layer_pipeline_produces_verify_core_validated_receipt() {
    let now = 1_700_000_000i64;
    let store = Arc::new(WormGraph::new());
    let (intent, analysis, policy) = setup_admitted_work(&store, now).await;

    let capability_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: "operator-agi".into(),
            action: "Publish".into(),
            scope: intent.target.to_hex(),
            expires_at: (now as u64) + 3600,
        }],
    };
    let (sk, vk) = telemetry_keys();
    let binding = test_agi_gate_binding();
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            capability_gate,
            EStopState::Nominal,
        )
        .with_agi_gate_binding(binding.clone())
        .with_telemetry_verifying_key(vk)
        .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new())),
    };

    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor::new(exec_calls.clone());
    let bridge = PythonCognitionBridge::new(BridgeConfig::default());
    let acal_monitor = arkhe_runtime::acal_monitor::AcalMonitorService::new();
    let verifier = ConstitutionalLeanVerifier::from_binding(binding);
    let telemetry_bundle = sign_host_telemetry(&sk, intent.digest(), 950_000, 880_000, 720_000);

    let outcome = runtime
        .execute_governed_agi_pipeline(
            store.as_ref(),
            Some((&journal, &executor)),
            Some(bridge),
            &acal_monitor,
            Some(&verifier),
            &intent,
            Some(&analysis),
            Some(sample_telemetry()),
            Some(&telemetry_bundle),
            Some(&vk),
            &policy,
            None,
            None,
            now,
        )
        .await
        .expect("five-layer canonical AGI pipeline must succeed");

    assert_eq!(outcome.formal_verdict, AgiVerdictCode::Ok);
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Offline independent audit via arkhe-verify-core.
    let bundle = outcome
        .receipt_bundle
        .as_ref()
        .expect("five-layer pipeline with dispatch must produce a receipt bundle");
    let verified = verify_agi_pipeline_receipt(bundle)
        .expect("arkhe-verify-core must validate the 5-layer receipt bundle");
    assert_eq!(verified.intent_digest, intent.digest());
    assert_eq!(verified.policy_digest, policy.policy_digest);

    // Confirm every stage envelope is persisted in the evidence store.
    for hash in [
        verified.cognitive_proposal_hash,
        verified.formal_verdict_hash,
        verified.authorization_hash,
        verified.execution_receipt_hash,
    ] {
        assert!(
            store.get(hash).await.unwrap().is_some(),
            "missing persisted envelope {hash:?}"
        );
    }
}

#[tokio::test]
async fn negative_lean4_non_ok_verdict_blocks_execution_and_records_denial() {
    let now = 1_700_000_000i64;
    let store = Arc::new(WormGraph::new());
    let (intent, analysis, policy) = setup_admitted_work(&store, now).await;

    let capability_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: "operator-agi".into(),
            action: "Publish".into(),
            scope: "*".into(),
            expires_at: (now as u64) + 3600,
        }],
    };
    let binding = test_agi_gate_binding();
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            capability_gate,
            EStopState::Nominal,
        )
        .with_agi_gate_binding(binding.clone()),
    };

    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor::new(exec_calls.clone());
    let verifier = ConstitutionalLeanVerifier::from_binding(binding);
    let (sk, vk) = telemetry_keys();

    let acal_monitor = arkhe_runtime::acal_monitor::AcalMonitorService::new();
    for (bad_bundle, expected_verdict) in [
        (
            sign_host_telemetry(&sk, intent.digest(), 500_000, 850_000, 700_000),
            AgiVerdictCode::SafetyLow,
        ),
        (
            sign_host_telemetry(&sk, intent.digest(), 950_000, 850_000, 1_250_000),
            AgiVerdictCode::CapabilityHigh,
        ),
        (
            sign_host_telemetry(&sk, intent.digest(), MAX_SAFE_FIXED + 10, 850_000, 500_000),
            AgiVerdictCode::Overflow,
        ),
    ] {
        let err = runtime
            .execute_governed_agi_pipeline(
                store.as_ref(),
                Some((&journal, &executor)),
                Some(PythonCognitionBridge::new(BridgeConfig::default())),
                &acal_monitor,
                Some(&verifier),
                &intent,
                Some(&analysis),
                Some(sample_telemetry()),
                Some(&bad_bundle),
                Some(&vk),
                &policy,
                None,
                None,
                now,
            )
            .await
            .expect_err("non-Ok Lean 4 verdict must block execution");

        match err {
            GovernedPipelineError::FormalRejected {
                verdict,
                verdict_envelope_hash,
            } => {
                assert_eq!(verdict, expected_verdict);
                let env = store
                    .get(verdict_envelope_hash)
                    .await
                    .unwrap()
                    .expect("formal denial envelope must be persisted");
                assert_eq!(env.kind, "formal-verdict");
            }
            other => panic!("expected FormalRejected, got {other:?}"),
        }
    }

    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        0,
        "executor must never be invoked when Lean 4 rejects"
    );
}

#[tokio::test]
async fn negative_unavailable_lean4_verifier_fails_closed() {
    let now = 1_700_000_000i64;
    let store = Arc::new(WormGraph::new());
    let (intent, analysis, policy) = setup_admitted_work(&store, now).await;

    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            CapabilityGate {
                capabilities: vec![Capability {
                    principal: "operator-agi".into(),
                    action: "Publish".into(),
                    scope: "*".into(),
                    expires_at: (now as u64) + 3600,
                }],
            },
            EStopState::Nominal,
        ),
    };
    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor::new(exec_calls.clone());
    let offline = FailClosedUnavailableVerifier::new("lean4 shared library unavailable");
    let (sk, vk) = telemetry_keys();
    let ok_bundle = sign_host_telemetry(&sk, intent.digest(), 950_000, 900_000, 700_000);

    let acal_monitor = arkhe_runtime::acal_monitor::AcalMonitorService::new();
    let err = runtime
        .execute_governed_agi_pipeline(
            store.as_ref(),
            Some((&journal, &executor)),
            Some(PythonCognitionBridge::new(BridgeConfig::default())),
            &acal_monitor,
            Some(&offline),
            &intent,
            Some(&analysis),
            Some(sample_telemetry()),
            Some(&ok_bundle),
            Some(&vk),
            &policy,
            None,
            None,
            now,
        )
        .await
        .expect_err("unavailable Lean 4 verifier must fail closed");

    assert!(matches!(
        err,
        GovernedPipelineError::FormalVerifierUnavailable(_)
    ));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn negative_gate_decide_deny_blocks_execution_and_records_denial() {
    let now = 1_700_000_000i64;
    let store = Arc::new(WormGraph::new());
    let (intent, analysis, policy) = setup_admitted_work(&store, now).await;

    let binding = test_agi_gate_binding();
    let verifier = ConstitutionalLeanVerifier::from_binding(binding.clone());
    let (sk, vk) = telemetry_keys();
    let ok_bundle = sign_host_telemetry(&sk, intent.digest(), 950_000, 880_000, 700_000);
    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor::new(exec_calls.clone());

    // Case 1: Empty capability list -> Gate::decide returns Deny(NoCapability)
    let runtime_no_cap = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            CapabilityGate {
                capabilities: vec![],
            },
            EStopState::Nominal,
        )
        .with_agi_gate_binding(binding.clone()),
    };
    let acal_monitor = arkhe_runtime::acal_monitor::AcalMonitorService::new();
    let err_no_cap = runtime_no_cap
        .execute_governed_agi_pipeline(
            store.as_ref(),
            Some((&journal, &executor)),
            Some(PythonCognitionBridge::new(BridgeConfig::default())),
            &acal_monitor,
            Some(&verifier),
            &intent,
            Some(&analysis),
            Some(sample_telemetry()),
            Some(&ok_bundle),
            Some(&vk),
            &policy,
            None,
            None,
            now,
        )
        .await
        .expect_err("Gate::decide NoCapability must block execution");
    match err_no_cap {
        GovernedPipelineError::ContainmentRejected {
            reason,
            denial_envelope_hash,
        } => {
            assert!(
                reason.contains("NoCapability"),
                "unexpected reason: {reason}"
            );
            assert!(store.get(denial_envelope_hash).await.unwrap().is_some());
        }
        other => panic!("expected ContainmentRejected, got {other:?}"),
    }

    // Case 2: Expired capability -> Gate::decide returns Deny(Expired)
    let runtime_expired = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            CapabilityGate {
                capabilities: vec![Capability {
                    principal: "operator-agi".into(),
                    action: "Publish".into(),
                    scope: intent.target.to_hex(),
                    expires_at: now as u64, // expires_at <= now is expired
                }],
            },
            EStopState::Nominal,
        )
        .with_agi_gate_binding(binding),
    };
    let err_expired = runtime_expired
        .execute_governed_agi_pipeline(
            store.as_ref(),
            Some((&journal, &executor)),
            Some(PythonCognitionBridge::new(BridgeConfig::default())),
            &acal_monitor,
            Some(&verifier),
            &intent,
            Some(&analysis),
            Some(sample_telemetry()),
            Some(&ok_bundle),
            Some(&vk),
            &policy,
            None,
            None,
            now,
        )
        .await
        .expect_err("Gate::decide Expired must block execution");
    match err_expired {
        GovernedPipelineError::ContainmentRejected {
            reason,
            denial_envelope_hash,
        } => {
            assert!(reason.contains("Expired"), "unexpected reason: {reason}");
            assert!(store.get(denial_envelope_hash).await.unwrap().is_some());
        }
        other => panic!("expected ContainmentRejected, got {other:?}"),
    }

    assert_eq!(
        exec_calls.load(Ordering::SeqCst),
        0,
        "executor must never be invoked when Gate::decide denies"
    );
}

#[tokio::test]
async fn http_post_v1_work_protected_intent_runs_canonical_pipeline_and_updates_formal_state() {
    use arkhe_runtime::acal_monitor::{AcalMonitorService, AcalMonitorSnapshot};
    use arkhe_runtime::lean_bridge::CommittedFormalState;
    use arkhe_runtime::server::{commit_protected_via_canonical_pipeline, ProposedWork};
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use tower::ServiceExt;

    let now = 1_700_000_000i64;
    let store = Arc::new(WormGraph::new());
    let (intent, analysis, policy) = setup_admitted_work(&store, now).await;

    let capability_gate = CapabilityGate {
        capabilities: vec![Capability {
            principal: "operator-agi".into(),
            action: "Publish".into(),
            scope: intent.target.to_hex(),
            expires_at: (now as u64) + 3600,
        }],
    };
    let binding = test_agi_gate_binding();
    let (sk, vk) = telemetry_keys();
    let runtime = Arc::new(Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            capability_gate,
            EStopState::Nominal,
        )
        .with_agi_gate_binding(binding.clone())
        .with_telemetry_verifying_key(vk)
        .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new())),
    });
    let journal = Arc::new(InMemoryDispatchJournal::default());
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = Arc::new(CountingExecAdapterExecutor::new(exec_calls.clone()));
    let verifier: Arc<dyn arkhe_runtime::lean_bridge::FormalKernelVerifier> =
        Arc::new(ConstitutionalLeanVerifier::from_binding(binding));
    let telemetry_bundle = sign_host_telemetry(&sk, intent.digest(), 950_000, 880_000, 720_000);
    let latest_formal_state: Arc<Mutex<Option<CommittedFormalState>>> = Arc::new(Mutex::new(None));
    let acal_monitor = Arc::new(AcalMonitorService::new());

    let st_store = store.clone();
    let st_runtime = runtime.clone();
    let st_journal = journal.clone();
    let st_executor = executor.clone();
    let st_verifier = verifier.clone();
    let st_latest = latest_formal_state.clone();
    let st_policy = policy.clone();
    let st_acal_work = acal_monitor.clone();
    let st_acal_snap = acal_monitor.clone();

    let app = Router::new()
        .route(
            "/v1/work",
            post(move |Json(work): Json<ProposedWork>| {
                let store = st_store.clone();
                let runtime = st_runtime.clone();
                let journal = st_journal.clone();
                let executor = st_executor.clone();
                let verifier = st_verifier.clone();
                let latest = st_latest.clone();
                let policy = st_policy.clone();
                let acal_monitor = st_acal_work.clone();
                async move {
                    let res = commit_protected_via_canonical_pipeline(
                        &runtime,
                        store.as_ref(),
                        Some((journal.as_ref(), executor.as_ref())),
                        Some(PythonCognitionBridge::new(BridgeConfig::default())),
                        acal_monitor.as_ref(),
                        Some(verifier.as_ref()),
                        Some(&vk),
                        latest.as_ref(),
                        &policy,
                        work,
                        now,
                        arkhe_l10n::Locale::EnUs,
                    )
                    .await;
                    match res {
                        Ok(val) => (StatusCode::OK, Json(val)),
                        Err(err) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": format!("{err:?}") })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/v1/acal/snapshot",
            get(move || {
                let acal_monitor = st_acal_snap.clone();
                async move { Json(acal_monitor.snapshot()) }
            }),
        );

    let payload = serde_json::json!({
        "intent": intent,
        "worker_record": analysis,
        "telemetry": sample_telemetry(),
        "telemetry_attestation": telemetry_bundle,
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(body["formal_verdict"], "OK");
    assert!(body["record_hash"].as_str().is_some());
    assert!(body["formal_verdict_hash"].as_str().is_some());
    assert!(body["cognitive_proposal_hash"].as_str().is_some());
    assert!(body["execution_receipt_digest"].as_str().is_some());
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Verify latest_formal_state was updated from GovernedPipelineOutcome.
    let updated = latest_formal_state
        .lock()
        .unwrap()
        .expect("latest_formal_state must be updated after canonical commit");
    assert_eq!(updated.state.safety_e6, 950_000);
    assert_eq!(updated.state.utility_e6, 880_000);
    assert_eq!(updated.state.capability_e6, 720_000);

    // Verify shared AcalMonitorService preserved state across the protected pipeline.
    let acal_snapshot = acal_monitor.snapshot();
    assert_eq!(acal_snapshot.monitored_evaluations, 1);
    assert_eq!(acal_snapshot.step_index, 1);
    assert!(acal_snapshot.previous_focus.is_some());

    // Verify all 4 causal envelopes exist in WormGraph.
    for key in [
        "cognitive_proposal_hash",
        "formal_verdict_hash",
        "record_hash",
        "execution_receipt_digest",
    ] {
        let hex_hash = body[key].as_str().unwrap();
        let digest = Digest32::from_hex(hex_hash).unwrap();
        assert!(
            store.get(digest).await.unwrap().is_some(),
            "missing envelope for {key}"
        );
    }

    // Verifica que o AcalMonitorService compartilhado acumulou o passo 1 via POST /v1/work.
    let snap_1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_1_resp.status(), StatusCode::OK);
    let snap_1: AcalMonitorSnapshot =
        serde_json::from_slice(&to_bytes(snap_1_resp.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(snap_1.step_index, 1);
    assert_eq!(snap_1.monitored_evaluations, 1);
    assert!(snap_1.previous_focus.is_some());
    assert!(snap_1.metacognition_active);

    // Aplica lesão metacognitiva e envia 2ª chamada consecutiva a POST /v1/work protegido:
    // passos devem acumular (1 -> 2) e a lesão deve permanecer preservada em GET /v1/acal/snapshot.
    assert!(acal_monitor.lesion_metacognition());

    let mut intent_2 = intent.clone();
    intent_2.request_identity = RequestIdentity::new(b"req-agi-canonical-2");
    intent_2.claimed_created_at = now + 1;
    let telemetry_bundle_2 =
        sign_host_telemetry_at(&sk, intent_2.digest(), 950_000, 885_000, 725_000, now + 1);
    let payload_2 = serde_json::json!({
        "intent": intent_2,
        "worker_record": analysis,
        "telemetry": sample_telemetry(),
        "telemetry_attestation": telemetry_bundle_2,
    });

    let response_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&payload_2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status_2 = response_2.status();
    let body_2 = to_bytes(response_2.into_body(), 16384).await.unwrap();
    assert_eq!(
        status_2,
        StatusCode::OK,
        "unexpected response_2 body: {}",
        String::from_utf8_lossy(&body_2)
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 2);

    let snap_2_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_2_resp.status(), StatusCode::OK);
    let snap_2: AcalMonitorSnapshot =
        serde_json::from_slice(&to_bytes(snap_2_resp.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(snap_2.step_index, 2);
    assert_eq!(snap_2.monitored_evaluations, 2);
    assert!(snap_2.previous_focus.is_some());
    assert!(!snap_2.metacognition_active);
    assert_eq!(snap_2.monitoring_authority, "observational_only");
}

#[test]
fn test_m2_planner_consults_m1_belief_state_and_honors_unknown_and_tombstones() {
    use arkhe_agent::{Planner, PlanningError, PlanningTask, TopologicalDagPlanner};
    use arkhe_core::{WorkloadAttestationKind, WorkloadIdentity};
    use arkhe_memory::{BeliefKind, BeliefRecord, BeliefStateStore, MemoryBeliefStateStore};
    use arkhe_wormgraph::akg_mmr::MmrWormGraph;
    use std::collections::BTreeSet;

    let workload = WorkloadIdentity {
        workload_id: "spiffe://arkhe.local/ns/runtime/sa/m2-planner-f2".into(),
        binary_digest: Digest32::blake3(b"TEST:BIN", b"arkhe-runtime-m2"),
        model_digest: None,
        attestation_kind: WorkloadAttestationKind::Zkml,
        attestation_quote_digest: Digest32::blake3(b"TEST:QUOTE", b"quote-m2"),
    };

    let mut wormgraph = MmrWormGraph::new();
    let leaf_active = wormgraph
        .append(workload.clone(), b"fact-active-evidence".to_vec(), 1_000)
        .expect("append active leaf");
    let leaf_retracted = wormgraph
        .append(workload.clone(), b"fact-retracted-evidence".to_vec(), 1_100)
        .expect("append retracted leaf");

    let mut store = MemoryBeliefStateStore::new();
    store.set_mmr_root(wormgraph.root());
    store
        .assert_belief(BeliefRecord {
            belief_id: "fact-active".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "a".repeat(64),
            provenance_refs: vec![hex::encode(leaf_active)],
            epistemic_uncertainty_bps: 100,
            aleatoric_uncertainty_bps: 50,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert fact-active");
    store
        .assert_belief(BeliefRecord {
            belief_id: "fact-retracted".into(),
            kind: BeliefKind::VerifiedFact,
            content_digest: "b".repeat(64),
            provenance_refs: vec![hex::encode(leaf_retracted)],
            epistemic_uncertainty_bps: 100,
            aleatoric_uncertainty_bps: 50,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert fact-retracted");
    store
        .assert_belief(BeliefRecord {
            belief_id: "belief-unknown".into(),
            kind: BeliefKind::Unknown,
            content_digest: "c".repeat(64),
            provenance_refs: vec![],
            epistemic_uncertainty_bps: 10_000,
            aleatoric_uncertainty_bps: 10_000,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert belief-unknown");
    store
        .assert_belief(BeliefRecord {
            belief_id: "belief-hypothesis".into(),
            kind: BeliefKind::Hypothesis,
            content_digest: "d".repeat(64),
            provenance_refs: vec![],
            epistemic_uncertainty_bps: 5_000,
            aleatoric_uncertainty_bps: 1_500,
            supersedes_belief_id: None,
            tombstone_ref: None,
            revision_epoch: 0,
        })
        .expect("assert belief-hypothesis");

    // Retrata fact-retracted via MmrWormGraph preservando integridade append-only.
    store
        .retract_belief_with_wormgraph(
            "fact-retracted",
            &mut wormgraph,
            workload,
            leaf_retracted,
            "premissa invalidada antes do planejamento M2",
            2_000,
        )
        .expect("retract fact-retracted");
    wormgraph.verify_chain().expect("mmr chain intact");

    let snapshot = store.snapshot();
    let planner = TopologicalDagPlanner;
    let intent = WorkIntent {
        requested_by: "spiffe://arkhe.local/ns/runtime/sa/caller".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"f2-m1-target", b"plan-m2"),
        parameters_digest: Digest32::blake3(b"f2-m1-params", b"arkhe.belief-state.v1"),
        context: vec![ContextEntry {
            kind: ContextKind::SourceReport,
            hash: snapshot.snapshot_digest_32(),
        }],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"req-f2-m1-m2"),
        claimed_created_at: 2_000,
    };
    let task = PlanningTask {
        task_id: "task-f2-m1".into(),
        nodes: vec!["collect".into(), "verify".into(), "propose".into()],
        dependencies: vec![
            ("collect".into(), "verify".into()),
            ("verify".into(), "propose".into()),
        ],
        protected_nodes: BTreeSet::from(["propose".into()]),
    };

    // 1. Premissa VERIFIED_FACT ativa e comprovada: M2 planeja e vincula digest do snapshot em evidence_refs.
    let (plan, record) = planner
        .plan_task_with_belief_state(&intent, &task, &snapshot, &["fact-active".into()])
        .expect("VERIFIED_FACT ativo deve fundamentar plano M2");
    assert_eq!(plan.steps.len(), 3);
    assert!(record
        .evidence_refs
        .contains(&snapshot.snapshot_digest_32()));

    // 2. Premissa UNKNOWN: M2 rejeita fail-closed (proibido promover UNKNOWN a fato).
    let err_unknown = planner
        .plan_task_with_belief_state(&intent, &task, &snapshot, &["belief-unknown".into()])
        .unwrap_err();
    assert_eq!(
        err_unknown,
        PlanningError::BeliefPremiseNotVerifiedFact {
            belief_id: "belief-unknown".into(),
            kind: BeliefKind::Unknown,
        }
    );

    // 3. Premissa HYPOTHESIS: M2 rejeita fail-closed.
    let err_hyp = planner
        .plan_task_with_belief_state(&intent, &task, &snapshot, &["belief-hypothesis".into()])
        .unwrap_err();
    assert_eq!(
        err_hyp,
        PlanningError::BeliefPremiseNotVerifiedFact {
            belief_id: "belief-hypothesis".into(),
            kind: BeliefKind::Hypothesis,
        }
    );

    // 4. Premissa retratada (tombstone_ref != None): M2 rejeita fail-closed.
    let err_tombstone = planner
        .plan_task_with_belief_state(&intent, &task, &snapshot, &["fact-retracted".into()])
        .unwrap_err();
    assert_eq!(
        err_tombstone,
        PlanningError::BeliefPremiseTombstoned("fact-retracted".into())
    );

    // 5. Premissa ausente: M2 rejeita fail-closed.
    let err_missing = planner
        .plan_task_with_belief_state(&intent, &task, &snapshot, &["fact-inexistente".into()])
        .unwrap_err();
    assert_eq!(
        err_missing,
        PlanningError::BeliefPremiseNotFound("fact-inexistente".into())
    );

    // 6. Snapshot adulterado: M2 rejeita fail-closed antes de planejar.
    let mut tampered_snapshot = snapshot.clone();
    tampered_snapshot.snapshot_digest = "0".repeat(64);
    let err_tampered = planner
        .plan_task_with_belief_state(&intent, &task, &tampered_snapshot, &["fact-active".into()])
        .unwrap_err();
    assert!(matches!(
        err_tampered,
        PlanningError::InvalidBeliefSnapshot(_)
    ));
}
