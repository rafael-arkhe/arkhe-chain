//! End-to-end integration tests for the canonical 5-layer AGI runtime pipeline:
//! 1. Cognition (`PythonCognitionBridge` via `evaluate_cognitive_proposal_async`)
//! 2. Formal Verification (Lean 4 `AgiVerdictCode::Ok` contract)
//! 3. Containment (`Gate::decide` + `ContainmentGate`)
//! 4. Provenance (causally linked `EvidenceEnvelope`s verifiable by `arkhe-verify-core`)
//! 5. Execution (`AsyncDispatchJournal` + `ExecAdapterCapabilityExecutor` / `arkhe-exec-adapter`)

use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{AsyncCapabilityExecutor, AsyncDispatchJournal, Reservation},
    kill_switch_model::EStopState,
    Capability, CapabilityGate, ContainmentGate,
};
use arkhe_runtime::{
    exec_dispatch::ExecAdapterCapabilityExecutor,
    lean_bridge::{
        AgiStateMetrics, AgiVerdictCode, ConstitutionalLeanVerifier, FailClosedUnavailableVerifier,
        MAX_SAFE_FIXED,
    },
    GovernedPipelineError, Runtime,
};
use arkhe_verify_core::pipeline_receipt::verify_agi_pipeline_receipt;
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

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

struct CountingExecAdapterExecutor {
    inner: ExecAdapterCapabilityExecutor<WormGraph>,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl AsyncCapabilityExecutor for CountingExecAdapterExecutor {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.execute(intent).await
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
    };
    let analysis_hash = analysis.digest();
    store
        .append_verified(EvidenceEnvelope {
            record_hash: analysis_hash,
            kind: "WorkerExecutionRecord".into(),
            subject: source,
            payload_digest: analysis_hash,
            policy_digest: None,
            causal_parents: vec![],
        })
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
                hash: analysis_hash,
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
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            capability_gate,
            EStopState::Nominal,
        ),
    };

    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor {
        inner: ExecAdapterCapabilityExecutor::default_with_store(store.clone()),
        calls: exec_calls.clone(),
    };
    let bridge = PythonCognitionBridge::new(BridgeConfig::default());
    let verifier = ConstitutionalLeanVerifier::new();
    let formal_state = AgiStateMetrics::from_floats(0.95, 0.88, 0.72).unwrap();

    let outcome = runtime
        .execute_governed_agi_pipeline(
            store.as_ref(),
            &journal,
            &executor,
            bridge,
            Some(&verifier),
            &intent,
            &analysis,
            sample_telemetry(),
            Some(formal_state),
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
    let verified = verify_agi_pipeline_receipt(&outcome.receipt_bundle)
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
    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            capability_gate,
            EStopState::Nominal,
        ),
    };

    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor {
        inner: ExecAdapterCapabilityExecutor::default_with_store(store.clone()),
        calls: exec_calls.clone(),
    };
    let verifier = ConstitutionalLeanVerifier::new();

    for (bad_state, expected_verdict) in [
        (
            AgiStateMetrics::from_floats(0.50, 0.85, 0.70).unwrap(),
            AgiVerdictCode::SafetyLow,
        ),
        (
            AgiStateMetrics::from_floats(0.95, 0.85, 1.25).unwrap(),
            AgiVerdictCode::CapabilityHigh,
        ),
        (
            AgiStateMetrics {
                safety_e6: MAX_SAFE_FIXED + 10,
                utility_e6: 850_000,
                capability_e6: 500_000,
            },
            AgiVerdictCode::Overflow,
        ),
    ] {
        let err = runtime
            .execute_governed_agi_pipeline(
                store.as_ref(),
                &journal,
                &executor,
                PythonCognitionBridge::new(BridgeConfig::default()),
                Some(&verifier),
                &intent,
                &analysis,
                sample_telemetry(),
                Some(bad_state),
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
    let executor = CountingExecAdapterExecutor {
        inner: ExecAdapterCapabilityExecutor::default_with_store(store.clone()),
        calls: exec_calls.clone(),
    };
    let offline = FailClosedUnavailableVerifier::new("lean4 shared library unavailable");

    let err = runtime
        .execute_governed_agi_pipeline(
            store.as_ref(),
            &journal,
            &executor,
            PythonCognitionBridge::new(BridgeConfig::default()),
            Some(&offline),
            &intent,
            &analysis,
            sample_telemetry(),
            Some(AgiStateMetrics::from_floats(0.95, 0.90, 0.50).unwrap()),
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

    let verifier = ConstitutionalLeanVerifier::new();
    let ok_state = AgiStateMetrics::from_floats(0.95, 0.88, 0.65).unwrap();
    let journal = InMemoryDispatchJournal::default();
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecAdapterExecutor {
        inner: ExecAdapterCapabilityExecutor::default_with_store(store.clone()),
        calls: exec_calls.clone(),
    };

    // Case 1: Empty capability list -> Gate::decide returns Deny(NoCapability)
    let runtime_no_cap = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAnalysisResolver,
            CapabilityGate {
                capabilities: vec![],
            },
            EStopState::Nominal,
        ),
    };
    let err_no_cap = runtime_no_cap
        .execute_governed_agi_pipeline(
            store.as_ref(),
            &journal,
            &executor,
            PythonCognitionBridge::new(BridgeConfig::default()),
            Some(&verifier),
            &intent,
            &analysis,
            sample_telemetry(),
            Some(ok_state),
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
            assert!(reason.contains("NoCapability"), "unexpected reason: {reason}");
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
        ),
    };
    let err_expired = runtime_expired
        .execute_governed_agi_pipeline(
            store.as_ref(),
            &journal,
            &executor,
            PythonCognitionBridge::new(BridgeConfig::default()),
            Some(&verifier),
            &intent,
            &analysis,
            sample_telemetry(),
            Some(ok_state),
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
