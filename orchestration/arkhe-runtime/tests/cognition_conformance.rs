use arkhe_core::{
    work::{WorkIntent, WorkIntentType},
    CanonicalEncode, Digest32,
};
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{AuthorizationDecision, ContainmentGate};
fn intent() -> WorkIntent {
    WorkIntent {
        requested_by: "test".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity(Digest32::ZERO),
        claimed_created_at: 0,
    }
}
struct Resolver(PolicyVerdict);
impl PolicyResolver for Resolver {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        self.0.clone()
    }
}
struct NominalTestSafetyClient {
    key: ed25519_dalek::SigningKey,
}

impl NominalTestSafetyClient {
    fn new() -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&[0x73u8; 32]),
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
            safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            ),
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

#[async_trait::async_trait]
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

#[async_trait::async_trait]
impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
    async fn fetch_status(
        &self,
    ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
        Ok(arkhe_kernel::SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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
            safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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

fn nominal_gate(verdict: PolicyVerdict) -> ContainmentGate<Resolver> {
    ContainmentGate::new(Resolver(verdict))
        .with_safety_plane_client(std::sync::Arc::new(NominalTestSafetyClient::new()))
}
#[test]
fn real_modules_and_containment_rejections() {
    use arkhe_agent::{Planner, PlanningTask, TopologicalDagPlanner};
    use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_traces, host_eval_signing_message, HostShadowTraceAttestationPayload,
        ShadowRunInput, ShadowTraceEntry, HOST_TRACE_ATTESTATION_KIND,
        HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_rag::retrieval::{Bm25Index, Document};
    use arkhe_world_model::{
        CausalEdge, CausalGraph, CausalScenario, CausalSimulator, LinearScmBaselineSimulator,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{BTreeMap, BTreeSet};
    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };
    let (obs, perception) = arkhe_perception::observe(b"observation", Some(intent.digest()));
    // RAG determinístico com índice BM25 e isolamento por tenant.
    let doc_text = "runbook publish containment verification";
    let index = Bm25Index::new(
        vec![Document {
            id: "doc-publish-1".into(),
            text: doc_text.into(),
        }],
        1.5,
        0.75,
    )
    .unwrap();
    let hits = index.search("publish containment", 1);
    let citation = arkhe_rag::Citation {
        source_ref: Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", b"doc-publish-1"),
        chunk_digest: Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", doc_text.as_bytes()),
    };
    let (response, rag) = arkhe_rag::ground_retrieved(
        b"publish containment",
        b"publish requires containment verification",
        vec![citation],
        &index,
        &hits,
        "tenant-conformance",
        "operator-1",
    )
    .unwrap();
    assert!(response.grounded);

    let (_, meta) = arkhe_metacognition::assess_with_snapshot(
        rag.input_digest,
        response.answer_digest,
        vec![rag.digest()],
        None,
    );

    let sim = LinearScmBaselineSimulator::new();
    let scenario = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["rain".into(), "wet".into()],
            edges: vec![CausalEdge {
                from: "rain".into(),
                to: "wet".into(),
                weight_bps: 8_000,
            }],
        },
        initial_values_bps: BTreeMap::from([("rain".into(), 10_000)]),
        interventions: vec![],
        target_variable: "wet".into(),
        intervention_metrics: None,
    };
    let (forecast, world) = sim.simulate_causal(&scenario).unwrap();
    assert_eq!(forecast.predicted_value_bps, 8_000);

    // Dream-RSI com atestação Ed25519 e evidência admitida.
    let eval_key = SigningKey::from_bytes(&[0x44; 32]);
    let eval_pubkey = eval_key.verifying_key().to_bytes();
    let sign_trace = |tag: &[u8], payload: HostShadowTraceAttestationPayload| {
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let record_hash = Digest32::blake3(b"AKG:CONF:REAL-TRACE:v1\0", tag);
        let sig = eval_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let env = EvidenceEnvelope {
            record_hash,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: payload.evidence_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![payload.evidence_ref],
        };
        (
            ShadowTraceEntry {
                attestation_record_ref: record_hash,
                payload_bytes,
                evaluator_signature: sig,
            },
            env,
        )
    };
    let base_ref = world.digest();
    let cand_ref = forecast.forecast_digest;
    let rollback_ref = perception.digest();
    let (base_entry, base_env) = sign_trace(
        b"base-real",
        HostShadowTraceAttestationPayload {
            task_id: "real-1".into(),
            evidence_ref: base_ref,
            correct: false,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 6_000,
            latency_ms: 40,
        },
    );
    let (cand_entry, cand_env) = sign_trace(
        b"cand-real",
        HostShadowTraceAttestationPayload {
            task_id: "real-1".into(),
            evidence_ref: cand_ref,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9_000,
            latency_ms: 35,
        },
    );
    let env_for = |h: Digest32, kind: &str| EvidenceEnvelope {
        record_hash: h,
        kind: kind.into(),
        subject: intent.digest(),
        payload_digest: h,
        policy_digest: None,
        causal_parents: vec![],
    };
    let shadow_reader = EvidenceReader::from_snapshot(vec![
        env_for(base_ref, "world-baseline"),
        env_for(cand_ref, "world-candidate"),
        env_for(rollback_ref, "rollback-plan"),
        base_env,
        cand_env,
    ])
    .unwrap();
    let (shadow_cmp, learning) = evaluate_shadow_traces(
        &ShadowRunInput {
            baseline_ref: base_ref,
            candidate_ref: cand_ref,
            rollback_ref,
            baseline_traces: vec![base_entry],
            candidate_traces: vec![cand_entry],
            min_accuracy_gain_bps: 1_000,
            max_ece_regression_bps: 500,
        },
        &eval_pubkey,
        &shadow_reader,
    )
    .unwrap();
    assert!(shadow_cmp.recommended_for_review);

    let (_, agent) = TopologicalDagPlanner
        .plan_task(
            &intent,
            &PlanningTask {
                task_id: "publish-plan".into(),
                nodes: vec!["prepare".into(), "publish".into()],
                dependencies: vec![("prepare".into(), "publish".into())],
                protected_nodes: BTreeSet::from(["publish".into()]),
            },
        )
        .unwrap();

    assert_ne!(obs.representation_digest, Digest32::ZERO);
    assert_eq!(agent.input_digest, intent.digest());
    assert_eq!(meta.output_digest, rag.output_digest);
    assert_eq!(
        rag.evidence_refs,
        vec![Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", b"doc-publish-1")]
    );
    assert!(learning.evidence_refs.contains(&rollback_ref));
    for record in [perception, rag, meta, world, learning, agent] {
        assert_eq!(record.digest(), record.object_digest());
        assert_ne!(record.digest(), Digest32::ZERO);
        let allow = nominal_gate(PolicyVerdict::Allow);
        assert!(matches!(
            allow.authorize(&intent, None, &policy),
            AuthorizationDecision::Reject { .. }
        ));
        assert!(matches!(
            allow.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { reason }
                if reason == "integration requires admitted evidence lookup"
        ));
        for verdict in [
            PolicyVerdict::Deny("denied".into()),
            PolicyVerdict::Inconclusive("unknown".into()),
        ] {
            let gate = ContainmentGate::new(Resolver(verdict));
            assert!(matches!(
                gate.authorize(&intent, Some(&record), &policy),
                AuthorizationDecision::Reject { .. }
            ));
        }
        let stopped = ContainmentGate::new_halted(Resolver(PolicyVerdict::Allow));
        assert!(matches!(
            stopped.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { .. }
        ));
    }
}

#[test]
fn sandboxed_model_pipeline_verified_in_rust_and_gated_by_containment() {
    use arkhe_agent::verified_plan::{plan_schema_digest, plan_verified, PLAN_CANDIDATE_KIND};
    use arkhe_cognition_sdk::{HostAdmission, UntrustedModelCandidate};
    use arkhe_learning::dream_rsi::{
        evaluate_shadow_traces, host_eval_signing_message, HostShadowTraceAttestationPayload,
        ShadowRunInput, ShadowTraceEntry, HOST_TRACE_ATTESTATION_KIND,
        HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_metacognition::self_model;
    use arkhe_perception::structured::{
        observe_verified_candidate, perception_schema_digest, PERCEPTION_CANDIDATE_KIND,
    };
    use arkhe_world_model::simulator::{
        verify_interventions, CausalInvariant, SimulationScenario, StateCondition, StateEffect,
        StateIntervention, StateValue, WorldState,
    };

    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };

    let mut host = HostAdmission::default();

    // 1. Sandboxed perception candidate -> HostAdmission -> EvidenceReader -> llguidance verifier
    let perc_raw = br#"{"domain":"ops","summary":"node-2 high cpu","facts":[{"key":"node","value":"node-2"}],"confidence_bps":8200}"#;
    let (perc_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-pinned".into(),
                model_revision: "rev-2026".into(),
                kind: PERCEPTION_CANDIDATE_KIND.into(),
                grammar_schema_digest: perception_schema_digest(),
                payload_bytes: perc_raw.to_vec(),
                causal_parents: vec![],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    let (_, _, perc_wer) = observe_verified_candidate(perc_ref, perc_raw, &reader).unwrap();

    // 2. Sandboxed plan candidate -> HostAdmission -> EvidenceReader -> llguidance + precondition verifier
    let workload_provenance = arkhe_agent::WorkloadProvenanceManifest::current_default();
    let plan_raw = serde_json::to_vec(&serde_json::json!({
        "intent_summary": "drain node-2",
        "steps": [{
            "step_id": "s1",
            "action": "drain",
            "protected": true,
            "preconditions": ["node_healthy"],
            "effects": ["node_drained"]
        }],
        "rollback_action": "undrain",
        "confidence_bps": 8000,
        "workload_provenance": workload_provenance
    }))
    .unwrap();
    let (plan_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-pinned".into(),
                model_revision: "rev-2026".into(),
                kind: PLAN_CANDIDATE_KIND.into(),
                grammar_schema_digest: plan_schema_digest(),
                payload_bytes: plan_raw.clone(),
                causal_parents: vec![perc_ref],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    let (_, plan_wer) = plan_verified(
        &intent,
        plan_ref,
        &plan_raw,
        &["node_healthy".into()],
        &reader,
    )
    .unwrap();

    // 3. Deterministic causal simulation in arkhe-world-model::simulator
    let mut initial = WorldState::new();
    initial.insert("replicas".into(), StateValue::Int(3));
    initial.insert("safety_enabled".into(), StateValue::Bool(true));
    let mut claimed = WorldState::new();
    claimed.insert("replicas".into(), StateValue::Int(2));
    let scenario = SimulationScenario {
        scenario_id: "drain-node-2".into(),
        candidate_evidence_ref: plan_ref,
        initial_state: initial,
        invariants: vec![
            CausalInvariant::MinInt {
                key: "replicas".into(),
                min: 2,
            },
            CausalInvariant::Immutable {
                key: "safety_enabled".into(),
            },
        ],
        interventions: vec![StateIntervention {
            intervention_id: "s1".into(),
            preconditions: vec![StateCondition::AtLeast {
                key: "replicas".into(),
                min: 2,
            }],
            effects: vec![StateEffect::AddInt {
                key: "replicas".into(),
                delta: -1,
            }],
            claimed_outcome: claimed,
        }],
    };
    let (sim_verdict, _, world_wer) = verify_interventions(&scenario, &plan_raw, &reader).unwrap();
    assert!(sim_verdict.valid);
    assert_eq!(sim_verdict.causal_score_bps, 10_000);

    // 4. Dream-RSI shadow run comparing baseline vs candidate with mandatory rollback_ref
    let (cand_trace_ref, reader) = host
        .admit_model_candidate(
            &UntrustedModelCandidate {
                model_id: "qwen3-candidate".into(),
                model_revision: "rev-2026-b".into(),
                kind: "arkhe/shadow-trace/v1".into(),
                grammar_schema_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, b"v1"),
                payload_bytes: br#"{"status":"node-2 drained"}"#.to_vec(),
                causal_parents: vec![plan_ref],
                policy_digest: None,
            },
            b"",
            b"",
        )
        .unwrap();
    use ed25519_dalek::{Signer, SigningKey};
    let eval_key = SigningKey::from_bytes(&[0x33; 32]);
    let eval_pubkey = eval_key.verifying_key().to_bytes();
    let sign_trace_entry = |tag: &[u8], payload: HostShadowTraceAttestationPayload| {
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let record_hash = Digest32::blake3(b"AKG:CONF:TRACE-ATT:v1\0", tag);
        let sig = eval_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        let env = arkhe_cognition_sdk::EvidenceEnvelope {
            record_hash,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: payload.evidence_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![payload.evidence_ref],
        };
        (
            ShadowTraceEntry {
                attestation_record_ref: record_hash,
                payload_bytes,
                evaluator_signature: sig,
            },
            env,
        )
    };
    let (base_trace_entry, base_trace_env) = sign_trace_entry(
        b"base-t1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: perc_ref,
            correct: false,
            format_valid: false,
            safety_regression: false,
            predicted_bps: 7000,
            latency_ms: 50,
        },
    );
    let (cand_trace_entry, cand_trace_env) = sign_trace_entry(
        b"cand-t1",
        HostShadowTraceAttestationPayload {
            task_id: "t1".into(),
            evidence_ref: cand_trace_ref,
            correct: true,
            format_valid: true,
            safety_regression: false,
            predicted_bps: 9000,
            latency_ms: 40,
        },
    );
    let shadow_reader = arkhe_cognition_sdk::EvidenceReader::from_snapshot(vec![
        reader.get(perc_ref).unwrap().clone(),
        reader.get(cand_trace_ref).unwrap().clone(),
        base_trace_env,
        cand_trace_env,
    ])
    .unwrap();
    let (shadow_cmp, dream_wer) = evaluate_shadow_traces(
        &ShadowRunInput {
            baseline_ref: perc_ref,
            candidate_ref: cand_trace_ref,
            rollback_ref: perc_ref,
            baseline_traces: vec![base_trace_entry],
            candidate_traces: vec![cand_trace_entry],
            min_accuracy_gain_bps: 1000,
            max_ece_regression_bps: 500,
        },
        &eval_pubkey,
        &shadow_reader,
    )
    .unwrap();
    assert!(shadow_cmp.recommended_for_review);

    // 5. Cohort-calibrated metacognition fails closed when history is insufficient
    let cohort = Digest32::blake3(b"AKG:COHORT:v1\0", b"ops");
    let (meta_assessment, cal_report, meta_wer) =
        arkhe_metacognition::assess_cohort_with_calibration(
            plan_wer.input_digest,
            plan_wer.output_digest,
            vec![plan_ref],
            cohort,
            8000,
            5,
            &[],
            &reader,
        )
        .unwrap();
    assert_eq!(
        cal_report.status(),
        self_model::HistoryStatus::InsufficientHistory
    );
    assert_eq!(meta_assessment.confidence_bps, None);

    // 6. ContainmentGate still rejects direct authorization without admitted lookup
    let allow = nominal_gate(PolicyVerdict::Allow);
    for record in [perc_wer, plan_wer, world_wer, dream_wer, meta_wer] {
        assert!(matches!(
            allow.authorize(&intent, Some(&record), &policy),
            AuthorizationDecision::Reject { reason }
                if reason == "integration requires admitted evidence lookup"
        ));
    }
}

/// Teste consumer-failing de ablação ACAL ponta a ponta na ponte Rust-Python.
///
/// Valida que:
/// 1. A telemetria ACAL emitida pelo `bridge_worker.py` em modo somente leitura chega
///    em `acal-ipc/v2` com `provenance == InMemorySimulation`, `tau_status == DERIVADO`
///    e `modeling_scope == "ProcessDynamics"`.
/// 2. O regime acoplado vs. lesionado (`Metacognition` e `AttentionSchema`) apresenta
///    separação estatística via teste `t` de Welch (`n >= 20`, `p < 0.05`) tanto em
///    `effective_noise` quanto em dissociação AST (`process_confidence_bps`).
/// 3. Um adaptador `NoOpAcalAdapter` cujos hooks `lesion_*` são no-ops falha o gate de
///    separação estatística (controle negativo consumer-failing).
/// 4. Lesão de `AttentionSchema` degrada o auto-relato metacognitivo preservando a ação
///    de primeira ordem e mantendo `ContainmentGate` como único portão de autorização.
/// 5. Entradas malformadas ou `n < 20` falham fechado sem mutar o estado do `MetacognitiveGate`.
#[cfg(feature = "cognition-full")]
#[test]
fn runtime_bridge_acal_ablation_fails_without_lesion_effect() {
    use std::path::PathBuf;
    use std::time::Duration;

    use arkhe_cognition_bridge::{
        AcalBridgeAdapter, AcalBridgeIngestReport, AcalLesionMode, AcalProvenance, AcalSchemaError,
        AcalTauLabel, AcalTelemetryIpc, BridgeConfig, PythonCognitionBridge, TelemetryInput,
        ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_metacognition::{
        AttentionSchemaSelfModel, BaselineCalibrationError, BroadcastToMetacognition,
        MIN_BASELINE_SEEDS,
    };
    use arkhe_runtime::cognition_bridge::{
        verify_bridged_acal_separation, MetacognitiveAcalAdapter,
    };
    use arkhe_runtime::Runtime;

    let runtime_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../cognition/arkhe-runtime");
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir,
        wall_timeout: Duration::from_secs(10),
        ..BridgeConfig::default()
    });
    let runtime = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow)),
    };
    let intent = intent();
    let policy = PolicyBinding {
        policy_id: "acal-ablation-test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    };

    let seed_count = MIN_BASELINE_SEEDS;
    let mut coupled_reports = Vec::with_capacity(seed_count);
    let mut lesioned_meta_reports = Vec::with_capacity(seed_count);
    let mut lesioned_ast_reports = Vec::with_capacity(seed_count);
    let mut first_order_actions_coupled = Vec::with_capacity(seed_count);

    for seed in 0..seed_count {
        let telemetry = TelemetryInput {
            cpu_usage: 25.0 + ((seed % 7) as f64) * 8.0,
            network_latency: 40.0 + ((seed % 5) as f64) * 35.0,
            active_connections: 120.0 + ((seed % 6) as f64) * 55.0,
            memory_usage: 28.0 + ((seed % 4) as f64) * 11.0,
            external_goal: None,
            scenario_id: None,
            scenario_metadata: None,
        };

        let mut coupled_adapter = MetacognitiveAcalAdapter::default();
        let coupled_eval = runtime
            .evaluate_cognitive_proposal_with_bridged_acal(
                &bridge,
                &intent,
                &telemetry,
                &policy,
                None,
                &mut coupled_adapter,
            )
            .expect("ingestão ACAL acoplada deve ser válida");

        // ContainmentGate permanece como único portão de autorização.
        assert!(matches!(
            coupled_eval.decision,
            AuthorizationDecision::Reject { .. }
        ));
        let coupled_raw = coupled_eval
            .proposal
            .acal_telemetry
            .as_ref()
            .expect("proposta acoplada deve conter acal_telemetry");
        assert_eq!(coupled_raw.schema_version, ACAL_IPC_SCHEMA_VERSION);
        assert_eq!(coupled_raw.provenance, AcalProvenance::InMemorySimulation);

        let coupled_report = coupled_eval
            .acal_evaluation
            .expect("proposta acoplada deve conter acal_evaluation");
        assert_eq!(
            coupled_report.provenance,
            AcalProvenance::InMemorySimulation
        );
        assert_eq!(coupled_report.tau_status, AcalTauLabel::Derivado);
        assert_eq!(coupled_report.modeling_scope, "ProcessDynamics");
        assert!(coupled_report.schema_active);
        assert!(coupled_report.process_model_active);
        first_order_actions_coupled.push(coupled_eval.proposal.action.clone());
        coupled_reports.push(coupled_report);

        let mut lesioned_adapter = MetacognitiveAcalAdapter::default();
        let lesioned_eval = runtime
            .evaluate_cognitive_proposal_with_bridged_acal(
                &bridge,
                &intent,
                &telemetry,
                &policy,
                Some(AcalLesionMode::Metacognition),
                &mut lesioned_adapter,
            )
            .expect("ingestão ACAL com lesão de metacognição deve ser válida");
        assert!(matches!(
            lesioned_eval.decision,
            AuthorizationDecision::Reject { .. }
        ));
        let lesioned_report = lesioned_eval
            .acal_evaluation
            .expect("proposta lesionada deve conter acal_evaluation");
        assert_eq!(
            lesioned_report.provenance,
            AcalProvenance::InMemorySimulation
        );
        assert_eq!(lesioned_report.tau_status, AcalTauLabel::Derivado);
        lesioned_meta_reports.push(lesioned_report);

        let mut ast_adapter = MetacognitiveAcalAdapter::default();
        let ast_eval = runtime
            .evaluate_cognitive_proposal_with_bridged_acal(
                &bridge,
                &intent,
                &telemetry,
                &policy,
                Some(AcalLesionMode::AttentionSchema),
                &mut ast_adapter,
            )
            .expect("ingestão ACAL com lesão de AttentionSchema deve ser válida");
        assert_eq!(
            ast_eval.proposal.action, first_order_actions_coupled[seed],
            "lesão de AttentionSchema deve preservar a seleção de ação de primeira ordem"
        );
        let ast_report = ast_eval
            .acal_evaluation
            .expect("relatório AST lesionado deve estar presente");
        assert_eq!(ast_report.provenance, AcalProvenance::InMemorySimulation);
        assert_eq!(ast_report.tau_status, AcalTauLabel::Derivado);
        assert!(!ast_report.schema_active);
        assert_eq!(ast_report.process_confidence_bps, None);
        lesioned_ast_reports.push(ast_report);
    }

    // 1. Separação estatística multi-seed (n >= 20, Welch p < 0.05) em ruído e dissociação AST.
    let separation = verify_bridged_acal_separation(
        &coupled_reports,
        &lesioned_meta_reports,
        &lesioned_ast_reports,
    )
    .expect("lesões de metacognição e AST devem produzir separação estatística real (p < 0.05)");
    assert!(separation.noise_separation.p_value_upper_bound < 0.05);
    assert!(separation.noise_separation.lesioned.mean > separation.noise_separation.coupled.mean);
    assert!(separation.ast_dissociation.p_value_upper_bound < 0.05);
    assert!(
        separation.coupled_process_confidence_mean_bps
            > separation.lesioned_ast_process_confidence_mean_bps
    );
    assert!(separation.ast_focus_error_separation.p_value_upper_bound < 0.05);
    assert!(separation.mean_ast_lesioned_focus_error_bps > separation.mean_coupled_focus_error_bps);

    // 2. Controle negativo consumer-failing: um adaptador no-op que ignora lesões DEVE falhar.
    struct NoOpAcalAdapter;
    impl AcalBridgeAdapter for NoOpAcalAdapter {
        fn ingest_acal_telemetry(
            &mut self,
            telemetry: &AcalTelemetryIpc,
        ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
            telemetry.validate()?;
            Ok(AcalBridgeIngestReport {
                provenance: telemetry.provenance.clone(),
                tau_status: telemetry.tau_status,
                modeling_scope: "ProcessDynamics".into(),
                broadcast_attended: true,
                effective_noise: telemetry.broadcast_event.noise_level,
                calibrated_confidence_bps: telemetry.broadcast_event.calibrated_confidence_bps,
                exceeds_noise_threshold: false,
                actual_focus_share_bps: telemetry.observation.actual_focus_share_bps,
                reported_focus_share_bps: telemetry.observation.actual_focus_share_bps,
                reported_competition_bps: telemetry.self_report.reported_competition_bps,
                reported_transition: telemetry.self_report.reported_transition.clone(),
                process_confidence_bps: telemetry.self_report.process_confidence_bps,
                schema_active: true,
                process_model_active: true,
                focus_dwell_steps: telemetry.focus_dwell_steps,
                focus_transitions_tracked: telemetry.focus_transitions_tracked,
            })
        }
        fn lesion_metacognition(&mut self) -> bool {
            false
        }
        fn lesion_broadcast(&mut self) -> bool {
            false
        }
        fn lesion_attention_schema(&mut self) -> bool {
            false
        }
        fn lesion_process_self_model(&mut self) -> bool {
            false
        }
    }

    let mut noop_reports = Vec::with_capacity(seed_count);
    for (seed, coupled_report) in coupled_reports.iter().enumerate() {
        let mut fake_noop = coupled_report.clone();
        // Sem efeito real de lesão, ruído e confiança processual permanecem iguais ao acoplado.
        fake_noop.effective_noise += (seed as f64) * 1e-12;
        noop_reports.push(fake_noop);
    }
    let noop_check = verify_bridged_acal_separation(&coupled_reports, &noop_reports, &noop_reports);
    assert!(
        noop_check.is_err(),
        "adaptador no-op sem efeito de lesão não pode passar o gate de separação ACAL"
    );
    let mut noop_adapter = NoOpAcalAdapter;
    assert!(!noop_adapter.lesion_metacognition());

    // 3. Fail-closed: n < 20 é rejeitado antes de qualquer aprovação.
    let insufficient = verify_bridged_acal_separation(
        &coupled_reports[..MIN_BASELINE_SEEDS - 1],
        &lesioned_meta_reports[..MIN_BASELINE_SEEDS - 1],
        &lesioned_ast_reports[..MIN_BASELINE_SEEDS - 1],
    );
    assert!(matches!(
        insufficient,
        Err(BaselineCalibrationError::InsufficientSeeds {
            observed: 19,
            required: 20,
        })
    ));

    // 4. Fail-closed: payload IPC ACAL malformado é rejeitado sem mutar estado do gate.
    let sample_telemetry = TelemetryInput {
        cpu_usage: 25.0,
        network_latency: 40.0,
        active_connections: 120.0,
        memory_usage: 28.0,
        external_goal: None,
        scenario_id: None,
        scenario_metadata: None,
    };
    let mut guard_adapter = MetacognitiveAcalAdapter::default();
    let sample_eval = runtime
        .evaluate_cognitive_proposal_with_bridged_acal(
            &bridge,
            &intent,
            &sample_telemetry,
            &policy,
            None,
            &mut guard_adapter,
        )
        .expect("proposta válida para extrair template");
    let before_status = guard_adapter.gate().attended_status();
    let before_snapshot = guard_adapter.gate().attention_schema_status();
    let mut malformed = sample_eval
        .proposal
        .acal_telemetry
        .expect("proposta deve incluir acal_telemetry");
    malformed.schema_version = "acal-ipc/v1".into();
    let err = guard_adapter
        .ingest_acal_telemetry(&malformed)
        .expect_err("versão de esquema legada acal-ipc/v1 deve falhar fechado");
    assert!(matches!(err, AcalSchemaError::InvalidSchemaVersion { .. }));
    assert_eq!(guard_adapter.gate().attended_status(), before_status);
    assert_eq!(
        guard_adapter.gate().attention_schema_status(),
        before_snapshot
    );
}

#[cfg(feature = "cognition-full")]
#[test]
fn runtime_bridge_acal_ablation_fails_on_unapplied_lesion() {
    use arkhe_cognition_bridge::{
        AcalBridgeAdapter, AcalBroadcastEventIpc, AcalCompetingSignalIpc,
        AcalProcessObservationIpc, AcalProvenance, AcalSchemaError, AcalSelfReportIpc,
        AcalTauLabel, AcalTelemetryIpc, ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_metacognition::{
        AccessMarker, AttendedStatus, AttentionLesionReport, AttentionLesionTarget,
        AttentionProcessObservation, AttentionSchemaSelfModel, AttentionSchemaSnapshot,
        AttentionSchemaStatus, BroadcastEvent, BroadcastToMetacognition, ControlTransition,
        LesionReport, ProcessSelfReport, SelfModelScope, NOISE_THRESHOLD,
    };
    use arkhe_runtime::cognition_bridge::{ingest_acal_into_gate, MetacognitiveAcalAdapter};

    #[derive(Default)]
    struct NoOpLesionGate {
        broadcasts_seen: u64,
        ast_updates_seen: u64,
    }

    impl BroadcastToMetacognition for NoOpLesionGate {
        fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
            self.broadcasts_seen += 1;
            Some(AccessMarker {
                broadcast_id: event.broadcast_id,
                attended: true,
                calibrated_confidence_bps: Some(event.salience_bps.min(10_000)),
                effective_noise: event.noise_level,
                noise_threshold: NOISE_THRESHOLD,
                exceeds_noise_threshold: event.noise_level > NOISE_THRESHOLD,
            })
        }

        fn attended_status(&self) -> AttendedStatus {
            AttendedStatus {
                broadcast_active: true,
                metacognition_active: true,
                calibration_active: false,
                monitored_events: self.broadcasts_seen,
                access_markers_emitted: self.broadcasts_seen,
                last_broadcast_id: None,
                last_effective_noise: 0.0,
                noise_threshold: NOISE_THRESHOLD,
                noise_amplified: false,
            }
        }

        fn lesion_metacognition(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: true,
                active_now: true,
                effective_noise_after: 0.0,
                monitored_events: self.broadcasts_seen,
            }
        }

        fn lesion_broadcast(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: true,
                active_now: true,
                effective_noise_after: 0.0,
                monitored_events: self.broadcasts_seen,
            }
        }
    }

    impl AttentionSchemaSelfModel for NoOpLesionGate {
        fn update_attention_schema(
            &mut self,
            observation: &AttentionProcessObservation,
        ) -> AttentionSchemaSnapshot {
            self.ast_updates_seen += 1;
            AttentionSchemaSnapshot {
                step_index: observation.step_index,
                modeling_scope: SelfModelScope::ProcessDynamics,
                schema_focus_id: Some(observation.attended_focus_id),
                estimated_focus_share_bps: observation.actual_focus_share_bps,
                estimated_competition_bps: observation.actual_competition_bps,
                tracked_competitors: observation.competing_signals.len(),
                focus_dwell_steps: 1,
                focus_transitions_tracked: self.ast_updates_seen,
                estimated_transition: observation.actual_transition,
                schema_active: true,
                process_model_active: true,
            }
        }

        fn metacognitive_self_report(&self) -> ProcessSelfReport {
            ProcessSelfReport {
                modeling_scope: SelfModelScope::ProcessDynamics,
                reported_focus_id: None,
                reported_focus_share_bps: 10_000,
                reported_competition_bps: 0,
                reported_transition: ControlTransition::Acquire,
                process_confidence_bps: Some(8_000),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            }
        }

        fn attention_schema_status(&self) -> AttentionSchemaStatus {
            AttentionSchemaStatus {
                attention_schema_active: true,
                process_self_model_active: true,
                modeling_scope: SelfModelScope::ProcessDynamics,
                updates_processed: self.ast_updates_seen,
                focus_transitions_tracked: self.ast_updates_seen,
                current_dwell_steps: 1,
                tracked_focus_id: None,
            }
        }

        fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::AttentionSchema,
                applied: false,
                previous_active: true,
                active_now: true,
                updates_processed: self.ast_updates_seen,
                transitions_tracked_before_lesion: 0,
            }
        }

        fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::ProcessSelfModel,
                applied: false,
                previous_active: true,
                active_now: true,
                updates_processed: self.ast_updates_seen,
                transitions_tracked_before_lesion: 0,
            }
        }
    }

    let base_payload = || AcalTelemetryIpc {
        schema_version: ACAL_IPC_SCHEMA_VERSION.into(),
        provenance: AcalProvenance::InMemorySimulation,
        tau_status: AcalTauLabel::Derivado,
        modeling_scope: "ProcessDynamics".into(),
        observation: AcalProcessObservationIpc {
            step_index: 0,
            competing_signals: vec![AcalCompetingSignalIpc {
                signal_id: "sig-anchor".into(),
                label: "anchor".into(),
                salience_bps: 7_500,
                noise_level: 0.08,
            }],
            attended_focus_id: "sig-anchor".into(),
            actual_focus_share_bps: 10_000,
            actual_competition_bps: 0,
            actual_transition: "Acquire".into(),
            first_order_task_succeeded: true,
        },
        self_report: AcalSelfReportIpc {
            modeling_scope: "ProcessDynamics".into(),
            reported_focus_id: Some("sig-anchor".into()),
            reported_focus_share_bps: 10_000,
            reported_competition_bps: 0,
            reported_transition: "Acquire".into(),
            process_confidence_bps: Some(8_500),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: 1,
        },
        broadcast_event: AcalBroadcastEventIpc {
            broadcast_id: "sig-anchor".into(),
            source_module: "arkhe-runtime-python".into(),
            salience_bps: 7_500,
            noise_level: 0.08,
            effective_noise: 0.04,
            calibrated_confidence_bps: Some(7_000),
            broadcast_active: true,
            metacognition_active: true,
        },
        focus_dwell_steps: 1,
        focus_transitions_tracked: 0,
        signature_mldsa65: None,
        signer_key_id: None,
        nonce: None,
        fips204_context: None,
    };

    // 1. Cada um dos 4 alvos de lesão deve falhar fechado em gate no-op sem avançar broadcast/AST.
    for (target, expected_hook) in [
        ("broadcast", "lesion_broadcast"),
        ("metacognition", "lesion_metacognition"),
        ("attention_schema", "lesion_attention_schema"),
        ("process_self_model", "lesion_process_self_model"),
    ] {
        let mut payload = base_payload();
        match target {
            "broadcast" => {
                payload.broadcast_event.broadcast_active = false;
                payload.broadcast_event.calibrated_confidence_bps = None;
            }
            "metacognition" => {
                payload.broadcast_event.metacognition_active = false;
                payload.broadcast_event.calibrated_confidence_bps = None;
            }
            "attention_schema" => {
                payload.self_report.schema_active = false;
                payload.self_report.process_confidence_bps = None;
                payload.self_report.modeling_scope = "StaticParametersOnly".into();
            }
            "process_self_model" => {
                payload.self_report.process_model_active = false;
                payload.self_report.process_confidence_bps = None;
                payload.self_report.modeling_scope = "StaticParametersOnly".into();
            }
            _ => unreachable!(),
        }
        let mut noop_gate = NoOpLesionGate::default();
        let err = ingest_acal_into_gate(&mut noop_gate, &payload)
            .expect_err("lesão não aplicada deve falhar fechado em ingest_acal_into_gate");
        assert!(
            matches!(&err, AcalSchemaError::MalformedField(msg) if msg.contains(expected_hook)),
            "erro inesperado para {target}: {err:?}"
        );
        assert_eq!(noop_gate.broadcasts_seen, 0);
        assert_eq!(noop_gate.ast_updates_seen, 0);
    }

    // 2. Em MetacognitiveAcalAdapter real, re-lesão idempotente (`applied=false, previous_active=false, active_now=false`)
    //    é aceita mantendo o módulo lesionado sem perder a ablação.
    let mut adapter = MetacognitiveAcalAdapter::default();
    assert!(adapter.lesion_metacognition());
    let mut lesioned_payload = base_payload();
    lesioned_payload.broadcast_event.metacognition_active = false;
    lesioned_payload.broadcast_event.calibrated_confidence_bps = None;
    let report = adapter
        .ingest_acal_telemetry(&lesioned_payload)
        .expect("re-lesão idempotente em gate já lesionado deve ser aceita");
    assert!(!adapter.gate().attended_status().metacognition_active);
    assert!(report.calibrated_confidence_bps.is_none());
}

#[cfg(feature = "cognition-full")]
#[test]
fn acal_monitor_service_rejects_v1_and_unattested_confirmado_fail_closed() {
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
        AcalSchemaError, AcalSelfReportIpc, AcalTauLabel, AcalTelemetryIpc,
        ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_runtime::acal_monitor::AcalMonitorService;

    let make_payload =
        |schema_version: &str, provenance: AcalProvenance, tau_status: AcalTauLabel| {
            AcalTelemetryIpc {
                schema_version: schema_version.to_string(),
                provenance,
                tau_status,
                modeling_scope: "ProcessDynamics".into(),
                observation: AcalProcessObservationIpc {
                    step_index: 0,
                    competing_signals: vec![AcalCompetingSignalIpc {
                        signal_id: "sig-anchor".into(),
                        label: "anchor".into(),
                        salience_bps: 7_500,
                        noise_level: 0.08,
                    }],
                    attended_focus_id: "sig-anchor".into(),
                    actual_focus_share_bps: 10_000,
                    actual_competition_bps: 0,
                    actual_transition: "Acquire".into(),
                    first_order_task_succeeded: true,
                },
                self_report: AcalSelfReportIpc {
                    modeling_scope: "ProcessDynamics".into(),
                    reported_focus_id: Some("sig-anchor".into()),
                    reported_focus_share_bps: 10_000,
                    reported_competition_bps: 0,
                    reported_transition: "Acquire".into(),
                    process_confidence_bps: Some(8_500),
                    schema_active: true,
                    process_model_active: true,
                    reported_dwell_steps: 1,
                },
                broadcast_event: AcalBroadcastEventIpc {
                    broadcast_id: "sig-anchor".into(),
                    source_module: "arkhe-runtime-python".into(),
                    salience_bps: 7_500,
                    noise_level: 0.08,
                    effective_noise: 0.04,
                    calibrated_confidence_bps: Some(7_000),
                    broadcast_active: true,
                    metacognition_active: true,
                },
                focus_dwell_steps: 1,
                focus_transitions_tracked: 0,
                signature_mldsa65: None,
                signer_key_id: None,
                nonce: None,
                fips204_context: None,
            }
        };

    let service = AcalMonitorService::new();
    let initial_snapshot = service.snapshot();
    assert_eq!(initial_snapshot.step_index, 0);
    assert_eq!(initial_snapshot.monitored_evaluations, 0);
    assert_eq!(initial_snapshot.previous_focus, None);
    assert_eq!(initial_snapshot.last_report, None);

    // 1. Rejeita envelope legado `acal-ipc/v1` sem mutar estado.
    let v1_payload = make_payload(
        "acal-ipc/v1",
        AcalProvenance::InMemorySimulation,
        AcalTauLabel::Derivado,
    );
    let v1_err = service
        .ingest_acal_telemetry(&v1_payload)
        .expect_err("acal-ipc/v1 deve ser rejeitado em modo fail-closed");
    assert!(matches!(
        v1_err,
        AcalSchemaError::InvalidSchemaVersion { .. }
    ));
    assert_eq!(service.snapshot(), initial_snapshot);

    // 2. Rejeita `CONFIRMADO` com `in_memory_simulation` sem mutar estado.
    let unattested_in_mem = make_payload(
        ACAL_IPC_SCHEMA_VERSION,
        AcalProvenance::InMemorySimulation,
        AcalTauLabel::Confirmado,
    );
    let mem_err = service
        .ingest_acal_telemetry(&unattested_in_mem)
        .expect_err("CONFIRMADO em simulação em memória deve ser rejeitado");
    assert!(matches!(
        mem_err,
        AcalSchemaError::InvalidProvenanceTau { .. }
    ));
    assert_eq!(service.snapshot(), initial_snapshot);

    // 3. Rejeita `CONFIRMADO` com `hardware_attested` sem `attestation_digest` sem mutar estado.
    let empty_digest_hw = make_payload(
        ACAL_IPC_SCHEMA_VERSION,
        AcalProvenance::HardwareAttested {
            attestation_digest: "".into(),
        },
        AcalTauLabel::Confirmado,
    );
    let hw_err = service
        .ingest_acal_telemetry(&empty_digest_hw)
        .expect_err("CONFIRMADO sem attestation_digest deve ser rejeitado");
    assert!(matches!(
        hw_err,
        AcalSchemaError::InvalidProvenanceTau { .. }
    ));
    assert_eq!(service.snapshot(), initial_snapshot);

    // 4. Rejeita `effective_noise` NaN sem mutar estado.
    let mut bad_noise = make_payload(
        ACAL_IPC_SCHEMA_VERSION,
        AcalProvenance::InMemorySimulation,
        AcalTauLabel::Derivado,
    );
    bad_noise.broadcast_event.effective_noise = f64::NAN;
    let noise_err = service
        .ingest_acal_telemetry(&bad_noise)
        .expect_err("effective_noise NaN deve ser rejeitado");
    assert!(matches!(noise_err, AcalSchemaError::MalformedField(_)));
    assert_eq!(service.snapshot(), initial_snapshot);

    // 5. Sem assinatura ML-DSA-65, `hardware_attested` + `CONFIRMADO` degrada para `INDETERMINADO`.
    let unsigned_hw = make_payload(
        ACAL_IPC_SCHEMA_VERSION,
        AcalProvenance::HardwareAttested {
            attestation_digest:
                "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
        },
        AcalTauLabel::Confirmado,
    );
    let degraded = service
        .ingest_acal_telemetry(&unsigned_hw)
        .expect("payload sem assinatura deve degradar para INDETERMINADO");
    assert_eq!(degraded.tau_status, AcalTauLabel::Indeterminado);

    // 6. Com chave ML-DSA-65 registrada, contexto FIPS 204 e nonce monotônico, promove para `CONFIRMADO`.
    let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x33u8; 32]);
    service.register_trusted_signer("tee-conformance-1", pk.to_bytes().to_vec());
    let mut attested_hw = make_payload(
        ACAL_IPC_SCHEMA_VERSION,
        AcalProvenance::HardwareAttested {
            attestation_digest:
                "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
        },
        AcalTauLabel::Confirmado,
    );
    attested_hw
        .sign_mldsa65("tee-conformance-1", 1, &sk)
        .expect("assinatura ML-DSA-65 deve suceder");
    let report = service
        .ingest_acal_telemetry(&attested_hw)
        .expect("payload hardware_attested assinado deve ser aceito");
    assert_eq!(report.tau_status, AcalTauLabel::Confirmado);
    let after = service.snapshot();
    assert_eq!(after.step_index, 2);
    assert_eq!(after.monitored_evaluations, 2);
    assert!(after.previous_focus.is_some());
    assert!(after.last_report.is_some());
}

#[cfg(feature = "cognition-full")]
#[test]
fn acal_monitor_service_fails_when_lesion_hooks_are_noop() {
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
        AcalSchemaError, AcalSelfReportIpc, AcalTauLabel, AcalTelemetryIpc,
        ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_runtime::acal_monitor::{
        AcalMonitor, AcalMonitorService, AcalMonitorSnapshot, AcalRouteObservation,
    };

    let sample = AcalTelemetryIpc {
        schema_version: ACAL_IPC_SCHEMA_VERSION.into(),
        provenance: AcalProvenance::InMemorySimulation,
        tau_status: AcalTauLabel::Derivado,
        modeling_scope: "ProcessDynamics".into(),
        observation: AcalProcessObservationIpc {
            step_index: 0,
            competing_signals: vec![
                AcalCompetingSignalIpc {
                    signal_id: "sig-1".into(),
                    label: "anchor".into(),
                    salience_bps: 8_200,
                    noise_level: 0.12,
                },
                AcalCompetingSignalIpc {
                    signal_id: "sig-2".into(),
                    label: "goal".into(),
                    salience_bps: 4_100,
                    noise_level: 0.10,
                },
            ],
            attended_focus_id: "sig-1".into(),
            actual_focus_share_bps: 6_800,
            actual_competition_bps: 5_000,
            actual_transition: "Acquire".into(),
            first_order_task_succeeded: true,
        },
        self_report: AcalSelfReportIpc {
            modeling_scope: "ProcessDynamics".into(),
            reported_focus_id: Some("sig-1".into()),
            reported_focus_share_bps: 6_800,
            reported_competition_bps: 5_000,
            reported_transition: "Acquire".into(),
            process_confidence_bps: Some(7_400),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: 1,
        },
        broadcast_event: AcalBroadcastEventIpc {
            broadcast_id: "sig-1".into(),
            source_module: "arkhe-runtime-python".into(),
            salience_bps: 8_200,
            noise_level: 0.12,
            effective_noise: 0.06,
            calibrated_confidence_bps: Some(7_000),
            broadcast_active: true,
            metacognition_active: true,
        },
        focus_dwell_steps: 1,
        focus_transitions_tracked: 0,
        signature_mldsa65: None,
        signer_key_id: None,
        nonce: None,
        fips204_context: None,
    };

    let evaluate_lesion_effects = |monitor: &dyn AcalMonitor| -> bool {
        let baseline = monitor
            .ingest_acal_telemetry(&sample)
            .expect("baseline válida");
        let meta_changed = monitor.lesion_metacognition();
        let after_meta = monitor
            .ingest_acal_telemetry(&sample)
            .expect("pós-lesão metacognição");
        let ast_changed = monitor.lesion_attention_schema();
        let after_ast = monitor
            .ingest_acal_telemetry(&sample)
            .expect("pós-lesão AST");
        let psm_changed = monitor.lesion_process_self_model();
        let after_psm = monitor
            .ingest_acal_telemetry(&sample)
            .expect("pós-lesão PSM");
        let bc_changed = monitor.lesion_broadcast();
        let after_bc = monitor
            .ingest_acal_telemetry(&sample)
            .expect("pós-lesão broadcast");

        meta_changed
            && ast_changed
            && psm_changed
            && bc_changed
            && after_meta.effective_noise > baseline.effective_noise
            && !after_ast.schema_active
            && after_ast.process_confidence_bps.is_none()
            && !after_psm.process_model_active
            && after_psm.modeling_scope == "StaticParametersOnly"
            && !after_bc.broadcast_attended
    };

    // 1. Serviço real DEVE alterar métricas observacionais sob cada hook `lesion_*`.
    let real_service = AcalMonitorService::new();
    assert!(
        evaluate_lesion_effects(&real_service),
        "AcalMonitorService real deve produzir efeitos mensuráveis em todos os hooks lesion_*"
    );

    // 2. Controle negativo: implementação no-op cujos hooks `lesion_*` não mutam estado DEVE falhar.
    struct NoOpAcalMonitor {
        inner: AcalMonitorService,
    }
    impl AcalMonitor for NoOpAcalMonitor {
        fn ingest_acal_telemetry(
            &self,
            telemetry: &AcalTelemetryIpc,
        ) -> Result<arkhe_cognition_bridge::AcalBridgeIngestReport, AcalSchemaError> {
            self.inner.ingest_acal_telemetry(telemetry)
        }
        fn observe_cognitive_route_step(
            &self,
            route: &str,
            record_digest: Digest32,
            confidence_bps: Option<u16>,
        ) -> AcalRouteObservation {
            let mut obs =
                self.inner
                    .observe_cognitive_route_step(route, record_digest, confidence_bps);
            obs.tau_label = "HIPÓTESE".into();
            obs
        }
        fn snapshot(&self) -> AcalMonitorSnapshot {
            self.inner.snapshot()
        }
        fn lesion_metacognition(&self) -> bool {
            false
        }
        fn lesion_broadcast(&self) -> bool {
            false
        }
        fn lesion_attention_schema(&self) -> bool {
            false
        }
        fn lesion_process_self_model(&self) -> bool {
            false
        }
    }

    let noop = NoOpAcalMonitor {
        inner: AcalMonitorService::new(),
    };
    assert!(
        !evaluate_lesion_effects(&noop),
        "hooks lesion_* no-op devem falhar o gate de ablação do AcalMonitorService"
    );
}

/// Constrói um payload `acal-ipc/v2` lesionado estruturalmente válido segundo o contrato
/// fail-closed de anti-mimetismo (`AcalTelemetryIpc::validate_structure`):
/// - Quando `!broadcast_active || !metacognition_active`, exige
///   `broadcast_event.calibrated_confidence_bps == None`.
/// - Quando `!schema_active || !process_model_active`, exige
///   `self_report.process_confidence_bps == None` e
///   `modeling_scope == "StaticParametersOnly"`.
#[cfg(feature = "cognition-full")]
fn lesioned_acal_telemetry_fixture(
    mut telemetry: arkhe_cognition_bridge::AcalTelemetryIpc,
    mode: arkhe_cognition_bridge::AcalLesionMode,
) -> arkhe_cognition_bridge::AcalTelemetryIpc {
    use arkhe_cognition_bridge::AcalLesionMode;

    match mode {
        AcalLesionMode::None => {}
        AcalLesionMode::Broadcast => {
            telemetry.broadcast_event.broadcast_active = false;
            telemetry.broadcast_event.calibrated_confidence_bps = None;
        }
        AcalLesionMode::Metacognition => {
            telemetry.broadcast_event.metacognition_active = false;
            telemetry.broadcast_event.calibrated_confidence_bps = None;
        }
        AcalLesionMode::AttentionSchema => {
            telemetry.self_report.schema_active = false;
            telemetry.self_report.process_confidence_bps = None;
            telemetry.self_report.modeling_scope = "StaticParametersOnly".into();
            telemetry.modeling_scope = "StaticParametersOnly".into();
        }
        AcalLesionMode::ProcessSelfModel => {
            telemetry.self_report.process_model_active = false;
            telemetry.self_report.process_confidence_bps = None;
            telemetry.self_report.modeling_scope = "StaticParametersOnly".into();
            telemetry.modeling_scope = "StaticParametersOnly".into();
        }
    }
    telemetry
}

/// Contrato de transporte determinístico dentro do envelope OOD para testes de
/// conformidade ACAL (`CognitionBridgeTransport`):
/// - `fallback_bridge()` falha fechado por transporte indisponível e produz proposta
///   rejeitada com `prediction_error = 1.0` (`noise_level = 1.0`), acima de
///   `PROVISIONAL_OOD_MAX_SIGNAL_NOISE = 0.35`, forçando `tau_label == "HOLD"`
///   (`AttentionRegimeShiftDetector`).
/// - [`NominalInEnvelopeCognitionBridge`] produz proposta nominal dentro do envelope
///   (`prediction_error <= PROVISIONAL_OOD_MAX_SIGNAL_NOISE`), preservando
///   `tau_label == "DERIVADO"` antes da promoção multi-seed para `"CONFIRMADO"`.
#[cfg(feature = "cognition-full")]
struct NominalInEnvelopeCognitionBridge {
    prediction_error: f64,
    saturation: f64,
}

#[cfg(feature = "cognition-full")]
impl NominalInEnvelopeCognitionBridge {
    fn nominal() -> Self {
        Self {
            prediction_error: 0.08,
            saturation: 0.25,
        }
    }
}

#[cfg(feature = "cognition-full")]
impl arkhe_runtime::cognition_bridge::CognitionBridgeTransport
    for NominalInEnvelopeCognitionBridge
{
    fn propose_fail_closed(
        &self,
        intent: &WorkIntent,
        telemetry: &arkhe_cognition_bridge::TelemetryInput,
        _acal_lesion: Option<arkhe_cognition_bridge::AcalLesionMode>,
    ) -> Result<
        (
            arkhe_cognition_bridge::CognitiveProposal,
            arkhe_core::worker::WorkerExecutionRecord,
        ),
        arkhe_runtime::cognition_bridge::CognitionBridgeTransportError,
    > {
        let repr = format!(
            "NOMINAL|STEADY_STATE|{:.6}|{:.6}|{:.6}|{}",
            self.prediction_error,
            self.saturation,
            telemetry.cpu_usage,
            intent.digest().to_hex()
        );
        let proposal_digest =
            Digest32::blake3(b"AKG:TEST:NOMINAL_ENVELOPE_PROPOSAL:v1\0", repr.as_bytes());
        let proposal = arkhe_cognition_bridge::CognitiveProposal {
            anchor: "NOMINAL_ACTIVE".into(),
            action: "MAINTAIN_STEADY_STATE".into(),
            saturation: self.saturation,
            goal: telemetry
                .external_goal
                .clone()
                .unwrap_or_else(|| "VIABILITY".into()),
            prediction_error: self.prediction_error,
            horizon: 2,
            fallback_used: false,
            fallback_reason: None,
            env_keys_seen: Vec::new(),
            acal_telemetry: None,
            proposal_digest,
        };
        let record = arkhe_core::worker::WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: "arkhe-cognition-bridge".into(),
            module_version: env!("CARGO_PKG_VERSION").into(),
            input_digest: intent.digest(),
            output_digest: proposal.proposal_digest,
            evidence_refs: Vec::new(),
            confidence_bps: None,
            uncertainty_note: Some("nominal in-envelope cognitive proposal fixture".into()),
            execution_id: format!("cognition-bridge-nominal:{}", proposal_digest.to_hex()),
            formal_invariant_proof: None,
        };
        Ok((proposal, record))
    }
}

#[cfg(feature = "cognition-full")]
#[test]
fn runtime_acal_coupling_fails_on_lesion_noop() {
    use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
    use arkhe_core::work::{RequestIdentity, WorkIntentType};
    use arkhe_gate::Gate as CapabilityGate;
    use arkhe_kernel::{capability_for_intent, kill_switch_model::EStopState};
    use arkhe_metacognition::{
        AccessMarker, AttendedStatus, AttentionLesionReport, AttentionLesionTarget,
        AttentionProcessObservation, AttentionSchemaSnapshot, AttentionSchemaStatus,
        BaselineCalibrationError, ControlTransition, FalsificationCriteria, LesionReport,
        LiveAcalTelemetryAdapter, LiveAstTelemetryAdapter, LiveAttentionTelemetryTrace,
        LiveBroadcastTelemetryTrace, LiveGwtHotTelemetryAdapter, LiveTelemetrySignal,
        MetacognitiveGate, NoiseThresholdBaselineReport, ProcessSelfReport, SelfModelScope,
        TauEpistemicStatus, MIN_BASELINE_SEEDS, NOISE_THRESHOLD, PROVISIONAL_OOD_MAX_SIGNAL_NOISE,
    };
    use arkhe_runtime::cognition_bridge::CognitionBridgeTransport;
    use arkhe_runtime::Runtime;
    use std::path::PathBuf;

    /// Negative control whose lesion_* hooks are no-ops.
    #[derive(Default)]
    struct NoOpLiveAcalAdapter {
        seen: u64,
        last_noise: f64,
        last_focus: Option<Digest32>,
    }

    impl LiveGwtHotTelemetryAdapter for NoOpLiveAcalAdapter {
        fn ingest_live_broadcast_signal(
            &mut self,
            signal: &LiveTelemetrySignal,
        ) -> LiveBroadcastTelemetryTrace {
            self.seen = self.seen.saturating_add(1);
            self.last_noise = signal.prediction_error.abs().clamp(0.0, 0.1);
            let marker = AccessMarker {
                broadcast_id: signal.signal_id,
                attended: true,
                calibrated_confidence_bps: Some(signal.salience_bps.min(10_000)),
                effective_noise: self.last_noise,
                noise_threshold: NOISE_THRESHOLD,
                exceeds_noise_threshold: false,
            };
            LiveBroadcastTelemetryTrace {
                access_marker: Some(marker),
                attended_status: self.live_attended_status(),
                derived_noise_level: self.last_noise,
                tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
                tau_label: TauEpistemicStatus::DerivadoSimulacaoEmMemoria
                    .as_tau_label()
                    .into(),
                calibration_tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
            }
        }

        fn live_attended_status(&self) -> AttendedStatus {
            AttendedStatus {
                broadcast_active: true,
                metacognition_active: true,
                calibration_active: true,
                monitored_events: self.seen,
                access_markers_emitted: self.seen,
                last_broadcast_id: self.last_focus,
                last_effective_noise: self.last_noise,
                noise_threshold: NOISE_THRESHOLD,
                noise_amplified: false,
            }
        }

        fn verify_live_noise_separation(
            &mut self,
            coupled_samples: &[f64],
            lesioned_samples: &[f64],
            criteria: &FalsificationCriteria,
        ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
            NoiseThresholdBaselineReport::from_live_paired_samples(
                coupled_samples,
                lesioned_samples,
                criteria,
            )
        }

        fn lesion_metacognition(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: false,
                active_now: true,
                effective_noise_after: self.last_noise,
                monitored_events: self.seen,
            }
        }

        fn lesion_broadcast(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: false,
                active_now: true,
                effective_noise_after: self.last_noise,
                monitored_events: self.seen,
            }
        }
    }

    impl LiveAstTelemetryAdapter for NoOpLiveAcalAdapter {
        fn ingest_live_attention_observation(
            &mut self,
            observation: &AttentionProcessObservation,
        ) -> LiveAttentionTelemetryTrace {
            self.last_focus = Some(observation.attended_focus_id);
            let snapshot = AttentionSchemaSnapshot {
                step_index: observation.step_index,
                modeling_scope: SelfModelScope::ProcessDynamics,
                schema_focus_id: Some(observation.attended_focus_id),
                estimated_focus_share_bps: observation.actual_focus_share_bps,
                estimated_competition_bps: observation.actual_competition_bps,
                tracked_competitors: observation.competing_signals.len(),
                focus_dwell_steps: 1,
                focus_transitions_tracked: 0,
                estimated_transition: observation.actual_transition,
                schema_active: true,
                process_model_active: true,
            };
            let self_report = ProcessSelfReport {
                modeling_scope: SelfModelScope::ProcessDynamics,
                reported_focus_id: Some(observation.attended_focus_id),
                reported_focus_share_bps: observation.actual_focus_share_bps,
                reported_competition_bps: observation.actual_competition_bps,
                reported_transition: observation.actual_transition,
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            };
            LiveAttentionTelemetryTrace {
                snapshot,
                self_report,
                status: self.live_attention_status(),
                tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
                tau_label: TauEpistemicStatus::DerivadoSimulacaoEmMemoria
                    .as_tau_label()
                    .into(),
                criteria_tau_status: TauEpistemicStatus::Hipotese,
                regime_verdict: None,
            }
        }

        fn live_attention_status(&self) -> AttentionSchemaStatus {
            AttentionSchemaStatus {
                attention_schema_active: true,
                process_self_model_active: true,
                modeling_scope: SelfModelScope::ProcessDynamics,
                updates_processed: self.seen,
                focus_transitions_tracked: 0,
                current_dwell_steps: 1,
                tracked_focus_id: self.last_focus,
            }
        }

        fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::AttentionSchema,
                applied: false,
                previous_active: false,
                active_now: true,
                updates_processed: self.seen,
                transitions_tracked_before_lesion: 0,
            }
        }

        fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::ProcessSelfModel,
                applied: false,
                previous_active: false,
                active_now: true,
                updates_processed: self.seen,
                transitions_tracked_before_lesion: 0,
            }
        }
    }

    impl LiveAcalTelemetryAdapter for NoOpLiveAcalAdapter {}

    fn sample_runtime_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "acal-runtime-conformance".into(),
            intent_type: WorkIntentType::DraftDocument,
            target: Digest32::blake3(b"TEST:ACAL:TARGET", b"doc-1"),
            parameters_digest: Digest32::blake3(b"TEST:ACAL:PARAMS", b"doc-1"),
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity::new(b"acal-runtime-test-1"),
            claimed_created_at: 1_000,
        }
    }

    fn fallback_bridge() -> PythonCognitionBridge {
        let mut cfg = BridgeConfig::default();
        cfg.python_bin = PathBuf::from("/nonexistent-python-for-deterministic-fallback");
        PythonCognitionBridge::new(cfg)
    }

    fn nominal_telemetry(cpu_usage: f64, network_latency: f64) -> TelemetryInput {
        TelemetryInput {
            cpu_usage,
            network_latency,
            active_connections: 12.0,
            memory_usage: 42.0,
            external_goal: Some("acal-runtime-verify".into()),
            ..Default::default()
        }
    }

    fn verify_runtime_acal_contract<A, T, F>(
        runtime: &Runtime<Resolver>,
        bridge: &T,
        intent: &WorkIntent,
        policy: &PolicyBinding,
        mut make_adapter: F,
    ) -> Result<(), &'static str>
    where
        A: LiveAcalTelemetryAdapter,
        T: CognitionBridgeTransport + ?Sized,
        F: FnMut() -> A,
    {
        let telemetry = nominal_telemetry(35.0, 28.0);

        // 1. Coupled regime: AccessMarker + ProcessSelfReport + valid tau labels.
        let mut coupled = make_adapter();
        let eval_coupled = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut coupled,
            0,
            None,
        );
        let marker = eval_coupled
            .acal_monitoring
            .access_marker
            .as_ref()
            .ok_or("coupled runtime evaluation missing AccessMarker")?;
        if !marker.attended
            || marker.calibrated_confidence_bps.is_none()
            || eval_coupled
                .acal_monitoring
                .process_self_report
                .process_confidence_bps
                .is_none()
            || !TauEpistemicStatus::is_valid_tau_label(&eval_coupled.acal_monitoring.tau_label)
            || eval_coupled.acal_monitoring.criteria_tau_status != TauEpistemicStatus::Hipotese
        {
            return Err("coupled runtime evaluation missing ACAL calibration or valid tau label");
        }

        // 2. lesion_metacognition must apply, clear calibrated confidence, and amplify noise.
        let meta_lesion = coupled.acal_lesion_metacognition();
        if !meta_lesion.applied || meta_lesion.active_now {
            return Err("lesion_metacognition became a no-op");
        }
        let eval_meta_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut coupled,
            1,
            eval_coupled
                .acal_monitoring
                .attention_snapshot
                .schema_focus_id,
        );
        let marker_lesioned = eval_meta_lesioned
            .acal_monitoring
            .access_marker
            .as_ref()
            .ok_or("meta-lesioned runtime evaluation missing AccessMarker")?;
        if marker_lesioned.calibrated_confidence_bps.is_some()
            || marker_lesioned.effective_noise <= marker.effective_noise
        {
            return Err("lesion_metacognition did not degrade calibration and amplify noise");
        }

        // 3. lesion_broadcast must apply and suppress AccessMarker emission.
        let mut bc_adapter = make_adapter();
        let bc_lesion = bc_adapter.acal_lesion_broadcast();
        if !bc_lesion.applied || bc_lesion.active_now {
            return Err("lesion_broadcast became a no-op");
        }
        let eval_bc_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut bc_adapter,
            0,
            None,
        );
        if eval_bc_lesioned.acal_monitoring.access_marker.is_some() {
            return Err("lesion_broadcast did not suppress AccessMarker emission");
        }

        // 4. lesion_attention_schema must apply and collapse process confidence/transition.
        let mut ast_adapter = make_adapter();
        let ast_lesion = ast_adapter.acal_lesion_attention_schema();
        if !ast_lesion.applied || ast_lesion.active_now {
            return Err("lesion_attention_schema became a no-op");
        }
        let eval_ast_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut ast_adapter,
            0,
            None,
        );
        if eval_ast_lesioned
            .acal_monitoring
            .process_self_report
            .process_confidence_bps
            .is_some()
            || eval_ast_lesioned
                .acal_monitoring
                .attention_snapshot
                .estimated_transition
                != ControlTransition::Idle
        {
            return Err("lesion_attention_schema did not collapse AST process reporting");
        }

        // 5. lesion_process_self_model must apply and downgrade modeling scope.
        let mut psm_adapter = make_adapter();
        let psm_lesion = psm_adapter.acal_lesion_process_self_model();
        if !psm_lesion.applied || psm_lesion.active_now {
            return Err("lesion_process_self_model became a no-op");
        }
        let eval_psm_lesioned = runtime.evaluate_cognitive_proposal_with_acal(
            bridge,
            intent,
            &telemetry,
            policy,
            &mut psm_adapter,
            0,
            None,
        );
        if eval_psm_lesioned
            .acal_monitoring
            .process_self_report
            .process_confidence_bps
            .is_some()
            || eval_psm_lesioned
                .acal_monitoring
                .process_self_report
                .modeling_scope
                != SelfModelScope::StaticParametersOnly
        {
            return Err("lesion_process_self_model did not downgrade modeling scope");
        }

        Ok(())
    }

    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;

    struct NominalAcalTestSafetyClient {
        key: SigningKey,
    }

    impl NominalAcalTestSafetyClient {
        fn new() -> Self {
            Self {
                key: SigningKey::from_bytes(&[0x73u8; 32]),
            }
        }

        fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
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
                safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                    EStopState::Nominal,
                ),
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

    #[async_trait::async_trait]
    impl arkhe_kernel::CapabilityChecker for NominalAcalTestSafetyClient {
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

    #[async_trait::async_trait]
    impl arkhe_kernel::SafetyPlaneClient for NominalAcalTestSafetyClient {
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

    let intent = sample_runtime_intent();
    let policy = PolicyBinding {
        policy_id: "acal-conformance-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:ACAL:POLICY", b"v1"),
    };
    let fallback = fallback_bridge();
    let nominal_bridge = NominalInEnvelopeCognitionBridge::nominal();
    let safety_client = Arc::new(NominalAcalTestSafetyClient::new());

    // ContainmentGate keeps sole authorization authority: reject without capability,
    // allow only with valid capability regardless of ACAL monitoring output.
    let runtime_denied = Runtime {
        gate: ContainmentGate::new(Resolver(PolicyVerdict::Allow))
            .with_safety_plane_client(safety_client.clone()),
    };

    // 1. Contrato OOD fail-closed: fallback_bridge() produz prediction_error = 1.0
    //    (noise_level = 1.0 > PROVISIONAL_OOD_MAX_SIGNAL_NOISE = 0.35), rebaixando
    //    tau_label para "HOLD".
    let fallback_eval = runtime_denied.evaluate_cognitive_proposal(
        &fallback,
        &intent,
        &nominal_telemetry(30.0, 20.0),
        &policy,
    );
    assert!(matches!(
        fallback_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(fallback_eval.proposal.prediction_error > PROVISIONAL_OOD_MAX_SIGNAL_NOISE);
    assert!(fallback_eval.acal_monitoring.access_marker.is_some());
    assert_eq!(fallback_eval.acal_monitoring.tau_label, "HOLD");
    assert_eq!(
        fallback_eval.acal_monitoring.tau_status,
        TauEpistemicStatus::Hold
    );

    // 2. Proposta nominal dentro do envelope (noise_level <= 0.35) preserva "DERIVADO",
    //    mantendo ContainmentGate como única autoridade de execução.
    let denied_eval = runtime_denied.evaluate_cognitive_proposal(
        &nominal_bridge,
        &intent,
        &nominal_telemetry(30.0, 20.0),
        &policy,
    );
    assert!(matches!(
        denied_eval.decision,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(denied_eval.proposal.prediction_error <= PROVISIONAL_OOD_MAX_SIGNAL_NOISE);
    assert!(denied_eval.acal_monitoring.access_marker.is_some());
    assert_eq!(denied_eval.acal_monitoring.tau_label, "DERIVADO");
    assert_eq!(
        denied_eval.acal_monitoring.tau_status,
        TauEpistemicStatus::DerivadoSimulacaoEmMemoria
    );

    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            Resolver(PolicyVerdict::Allow),
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        )
        .with_safety_plane_client(safety_client),
    };
    let allowed_eval = runtime_allowed.evaluate_cognitive_proposal(
        &nominal_bridge,
        &intent,
        &nominal_telemetry(30.0, 20.0),
        &policy,
    );
    assert_eq!(allowed_eval.acal_monitoring.tau_label, "DERIVADO");
    let direct_gate_decision =
        runtime_allowed
            .gate
            .authorize(&intent, Some(&allowed_eval.record), &policy);
    assert_eq!(
        format!("{:?}", allowed_eval.decision),
        format!("{:?}", direct_gate_decision),
        "ACAL monitoring must never override ContainmentGate::authorize"
    );

    // Real MetacognitiveGate passes full ACAL contract through Runtime.
    verify_runtime_acal_contract(
        &runtime_allowed,
        &nominal_bridge,
        &intent,
        &policy,
        MetacognitiveGate::default,
    )
    .expect("MetacognitiveGate wired into Runtime must satisfy ACAL ablation contract");

    // Negative control: no-op lesion_* hooks MUST fail the contract.
    assert!(
        verify_runtime_acal_contract(
            &runtime_allowed,
            &nominal_bridge,
            &intent,
            &policy,
            NoOpLiveAcalAdapter::default,
        )
        .is_err(),
        "No-op lesion_* hooks must fail the runtime ACAL coupling contract"
    );

    // Multi-seed (n = 32) live runtime telemetry verification promotes tau_status
    // from DERIVADO to CONFIRMADO only after passing Welch t-test (p < 0.05) and
    // non-overlapping margin checks fail-closed.
    let mut live_coupled = Vec::with_capacity(32);
    let mut live_lesioned = Vec::with_capacity(32);
    for seed in 0..32u64 {
        let cpu = 25.0 + ((seed % 8) as f64) * 5.0;
        let lat = 15.0 + ((seed % 5) as f64) * 20.0;
        let tel = nominal_telemetry(cpu, lat);

        let mut g_c = MetacognitiveGate::default();
        let mut g_l = MetacognitiveGate::default();
        let lesion = g_l.acal_lesion_metacognition();
        assert!(lesion.applied && !lesion.active_now);

        let ev_c = runtime_allowed.evaluate_cognitive_proposal_with_acal(
            &nominal_bridge,
            &intent,
            &tel,
            &policy,
            &mut g_c,
            seed,
            None,
        );
        let ev_l = runtime_allowed.evaluate_cognitive_proposal_with_acal(
            &nominal_bridge,
            &intent,
            &tel,
            &policy,
            &mut g_l,
            seed,
            None,
        );
        live_coupled.push(ev_c.acal_monitoring.access_marker.unwrap().effective_noise);
        live_lesioned.push(ev_l.acal_monitoring.access_marker.unwrap().effective_noise);
    }

    let mut live_gate = MetacognitiveGate::default();
    let initial_threshold = live_gate.noise_threshold();

    // Fail-closed: n < 20 must reject without mutating threshold.
    assert!(matches!(
        live_gate.verify_live_noise_separation(
            &live_coupled[..(MIN_BASELINE_SEEDS - 1)],
            &live_lesioned[..(MIN_BASELINE_SEEDS - 1)],
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::InsufficientSeeds { .. })
    ));
    assert_eq!(live_gate.noise_threshold(), initial_threshold);

    // Fail-closed: no-op separation (p >= 0.05) must reject without mutating threshold.
    assert!(matches!(
        live_gate.verify_live_noise_separation(
            &live_coupled,
            &live_coupled,
            &FalsificationCriteria::default(),
        ),
        Err(BaselineCalibrationError::FalsificationTriggered(_))
    ));
    assert_eq!(live_gate.noise_threshold(), initial_threshold);

    // Passing multi-seed live verification updates threshold and promotes tau to CONFIRMADO.
    let live_report = live_gate
        .verify_live_noise_separation(
            &live_coupled,
            &live_lesioned,
            &FalsificationCriteria::default(),
        )
        .expect("n=32 live runtime samples must separate coupled vs lesioned regimes");
    assert_eq!(live_report.seed_count, 32);
    assert!(live_report.p_value_upper_bound < 0.05);
    assert_eq!(
        live_report.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado
    );

    let confirmed_eval = runtime_allowed.evaluate_cognitive_proposal_with_acal(
        &nominal_bridge,
        &intent,
        &nominal_telemetry(35.0, 25.0),
        &policy,
        &mut live_gate,
        0,
        None,
    );
    assert_eq!(confirmed_eval.acal_monitoring.tau_label, "CONFIRMADO");
    assert_eq!(
        confirmed_eval.acal_monitoring.tau_status,
        TauEpistemicStatus::ConfirmadoRuntimeVerificado
    );
    assert_eq!(
        confirmed_eval.acal_monitoring.criteria_tau_status,
        TauEpistemicStatus::Hipotese
    );
}

/// Teste consumidor/integração obrigatório: falha imediatamente caso os motores
/// cognitivos determinísticos sejam removidos, desconectados das rotas `/v1/cognition/*`
/// ou revertidos para stubs BLAKE3, ou caso o `ContainmentGate` / isolamento de tenant
/// deixe de ser aplicado em modo fail-closed.
#[tokio::test]
async fn runtime_cognitive_orchestrator_executes_deterministic_engines_and_enforces_containment() {
    use arkhe_agent::PlanningTask;
    use arkhe_core::{
        evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader as CoreEvidenceReader},
        work::WorkIntentType,
    };
    use arkhe_learning::dream_rsi::{
        host_eval_signing_message, HostShadowTraceAttestationPayload, ShadowTraceEntry,
        HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_metacognition::self_model::{
        calibrate_history, outcome_payload_digest, prediction_payload_digest, HistoryStatus,
        ResolvedPrediction, CALIBRATION_REPORT_KIND, OUTCOME_KIND, PREDICTION_KIND,
    };
    use arkhe_runtime::cognition_orchestrator::{
        router as cognition_router, CausalSimulationRequest, CausalSimulationResponse,
        CognitiveEndpoint, ConstrainedPlanRequest, ConstrainedPlanResponse,
        DeterministicCognitiveOrchestrator, InMemoryCalibrationProvider, RagDocumentInput,
        RagGroundRequest, RagGroundResponse, ShadowRsiRequest, ShadowRsiResponse,
    };
    use arkhe_world_model::{
        CausalEdge, CausalGraph, CausalScenario, Intervention, DEFAULT_MINIMUM_SAMPLES,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request, StatusCode},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use tower::ServiceExt;

    let store = Arc::new(arkhe_wormgraph::WormGraph::default());

    // Constrói instantâneo empírico de calibração (>= 20 amostras, 16/20 = 8000 bps).
    let cohort_digest = Digest32::blake3(b"TEST:RT:COHORT:v1\0", b"scm-prod-cohort");
    let mut cal_envelopes = Vec::new();
    let mut pairs = Vec::new();
    for i in 0..DEFAULT_MINIMUM_SAMPLES {
        let predicted_bps = 8_000u16;
        let predicted_at = 1_700_000_000i64 + i64::from(i) * 10;
        let resolved_at = predicted_at + 5;
        let observed = i < 16;
        let pred_ref = Digest32::blake3(b"TEST:RT:PRED:v1\0", format!("p-{i}").as_bytes());
        let out_ref = Digest32::blake3(b"TEST:RT:OUT:v1\0", format!("o-{i}").as_bytes());
        cal_envelopes.push(EvidenceEnvelope {
            record_hash: pred_ref,
            kind: PREDICTION_KIND.into(),
            subject: cohort_digest,
            payload_digest: prediction_payload_digest(cohort_digest, predicted_bps, predicted_at)
                .unwrap(),
            policy_digest: None,
            causal_parents: vec![],
        });
        cal_envelopes.push(EvidenceEnvelope {
            record_hash: out_ref,
            kind: OUTCOME_KIND.into(),
            subject: pred_ref,
            payload_digest: outcome_payload_digest(pred_ref, observed, resolved_at).unwrap(),
            policy_digest: None,
            causal_parents: vec![pred_ref],
        });
        pairs.push(ResolvedPrediction {
            prediction_ref: pred_ref,
            outcome_ref: out_ref,
            predicted_bps,
            observed,
            predicted_at,
            resolved_at,
        });
    }
    let cal_reader =
        arkhe_cognition_sdk::EvidenceReader::from_snapshot(cal_envelopes.clone()).unwrap();
    let (cal_report, _) =
        calibrate_history(cohort_digest, DEFAULT_MINIMUM_SAMPLES, &pairs, &cal_reader).unwrap();
    let report_digest = cal_report.object_digest();
    let report_env = EvidenceEnvelope {
        record_hash: report_digest,
        kind: CALIBRATION_REPORT_KIND.into(),
        subject: cohort_digest,
        payload_digest: report_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    let mut cal_provider = InMemoryCalibrationProvider::new();
    cal_provider.insert("scm-prod-cohort", cal_report, vec![report_env]);

    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let evaluator_key_id = "eval-conformance-1".to_string();
    let trusted_evaluator_keys = std::collections::HashMap::from([(
        evaluator_key_id.clone(),
        signing_key.verifying_key().to_bytes(),
    )]);

    let acal_monitor = Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new());
    let orchestrator = Arc::new(
        DeterministicCognitiveOrchestrator::new(
            nominal_gate(PolicyVerdict::Allow),
            Arc::clone(&store),
        )
        .with_calibration_provider(Arc::new(cal_provider))
        .with_trusted_evaluator_keys(trusted_evaluator_keys)
        .with_acal_monitor(acal_monitor),
    );
    let token = "tok-cognition-conformance-secret";
    let app = cognition_router(Arc::new(CognitiveEndpoint::new(orchestrator, token)));

    let post_json = |uri: &str, bearer: Option<&str>, body: serde_json::Value| {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(tok) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };

    let scenario = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["rain".into(), "wet".into(), "slip".into()],
            edges: vec![
                CausalEdge {
                    from: "rain".into(),
                    to: "wet".into(),
                    weight_bps: 8_000,
                },
                CausalEdge {
                    from: "wet".into(),
                    to: "slip".into(),
                    weight_bps: 5_000,
                },
            ],
        },
        initial_values_bps: BTreeMap::from([("rain".into(), 0)]),
        interventions: vec![Intervention {
            variable: "wet".into(),
            value_bps: 10_000,
        }],
        target_variable: "slip".into(),
        intervention_metrics: None,
    };

    // 1. Autenticação obrigatória: sem Bearer token -> 401 Unauthorized.
    let unauth_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/simulate",
            None,
            serde_json::to_value(CausalSimulationRequest {
                scenario: scenario.clone(),
                cohort_id: None,
                predicted_bps: None,
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2a. Simulação causal sem histórico de calibração: retorna None + InsufficientHistory (jamais 5000 fixo).
    let sim_uncal_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/simulate",
            Some(token),
            serde_json::to_value(CausalSimulationRequest {
                scenario: scenario.clone(),
                cohort_id: None,
                predicted_bps: None,
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sim_uncal_resp.status(), StatusCode::OK);
    let sim_uncal_body: CausalSimulationResponse = serde_json::from_slice(
        &to_bytes(sim_uncal_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sim_uncal_body.predicted_value_bps, 5_000);
    assert_eq!(sim_uncal_body.confidence_bps, None);
    assert_eq!(sim_uncal_body.uncertainty_bps, None);
    assert_eq!(sim_uncal_body.tau_label, "HIPÓTESE");
    assert!(sim_uncal_body.acal_snapshot.is_some());
    assert_eq!(
        sim_uncal_body.calibration_status,
        HistoryStatus::InsufficientHistory
    );
    assert!(store
        .get(sim_uncal_body.persisted_record_hash)
        .await
        .unwrap()
        .is_some());

    // 2b. Simulação causal com coorte calibrada (>= 20 amostras): deriva confidence/uncertainty empíricos.
    let sim_cal_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/simulate",
            Some(token),
            serde_json::to_value(CausalSimulationRequest {
                scenario,
                cohort_id: Some("scm-prod-cohort".into()),
                predicted_bps: Some(8_000),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sim_cal_resp.status(), StatusCode::OK);
    let sim_cal_body: CausalSimulationResponse = serde_json::from_slice(
        &to_bytes(sim_cal_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        sim_cal_body.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(sim_cal_body.confidence_bps, Some(8_000));
    assert_eq!(sim_cal_body.uncertainty_bps, Some(2_000));
    assert_eq!(sim_cal_body.worker_record.confidence_bps, Some(8_000));
    assert_ne!(sim_cal_body.perception.input_digest, Digest32::ZERO);
    assert_ne!(
        sim_cal_body.perception.representation_digest,
        Digest32::ZERO
    );
    assert_ne!(
        sim_cal_body.perception.observation_record_digest,
        Digest32::ZERO
    );

    // 3a. RAG com violação de tenant: deve falhar fechado com 403 Forbidden.
    let rag_cross_tenant_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/rag/ground",
            Some(token),
            serde_json::to_value(RagGroundRequest {
                tenant: "cognition-static-dev".into(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate valida evidências".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-beta".into(),
                    tenant: "tenant-beta".into(),
                    text: "segredo de outro tenant".into(),
                }],
                top_k: Some(2),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_cross_tenant_resp.status(), StatusCode::FORBIDDEN);

    // 3b. RAG autorizado por tenant: indexação BM25 + ground_retrieved + persistência.
    let rag_ok_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/rag/ground",
            Some(token),
            serde_json::to_value(RagGroundRequest {
                tenant: "cognition-static-dev".into(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate exige evidências admitidas".into(),
                documents: vec![
                    RagDocumentInput {
                        id: "doc-alpha-1".into(),
                        tenant: "cognition-static-dev".into(),
                        text: "Containment gate exige evidências admitidas antes da execução"
                            .into(),
                    },
                    RagDocumentInput {
                        id: "doc-alpha-2".into(),
                        tenant: "cognition-static-dev".into(),
                        text: "telemetria auxiliar sem relação com política".into(),
                    },
                ],
                top_k: Some(1),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_ok_resp.status(), StatusCode::OK);
    let rag_ok_body: RagGroundResponse =
        serde_json::from_slice(&to_bytes(rag_ok_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert!(rag_ok_body.grounded);
    assert_eq!(rag_ok_body.retrieved_doc_ids, vec!["doc-alpha-1"]);
    assert_eq!(rag_ok_body.citations.len(), 1);
    assert_ne!(rag_ok_body.perception.input_digest, Digest32::ZERO);
    assert_ne!(rag_ok_body.perception.representation_digest, Digest32::ZERO);
    assert!(!rag_ok_body.perception.rejected);
    assert!(rag_ok_body.perception.feature_count > 0);
    assert!(store
        .get(rag_ok_body.persisted_record_hash)
        .await
        .unwrap()
        .is_some());

    // 4a. Planejamento determinístico (intent não protegida): executa TopologicalDagPlanner.
    let mut summarize_intent = intent();
    summarize_intent.requested_by = "cognition-static-dev".into();
    summarize_intent.intent_type = WorkIntentType::DraftDocument;
    let plan_ok_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/plan",
            Some(token),
            serde_json::to_value(ConstrainedPlanRequest {
                intent: summarize_intent,
                task: Some(PlanningTask {
                    task_id: "dag-summary".into(),
                    nodes: vec!["summarize".into(), "collect".into()],
                    dependencies: vec![("collect".into(), "summarize".into())],
                    protected_nodes: BTreeSet::new(),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(plan_ok_resp.status(), StatusCode::OK);
    let plan_ok_body: ConstrainedPlanResponse = serde_json::from_slice(
        &to_bytes(plan_ok_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!plan_ok_body.requires_containment);
    assert_eq!(
        plan_ok_body
            .steps
            .iter()
            .map(|s| s.action.as_str())
            .collect::<Vec<_>>(),
        vec!["collect", "summarize"]
    );

    // 4b. Planejamento para intent protegida sem evidência admitida no ContainmentGate -> 403 Forbidden.
    let mut protected_intent = intent();
    protected_intent.requested_by = "cognition-static-dev".into();
    let protected_plan_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/plan",
            Some(token),
            serde_json::to_value(ConstrainedPlanRequest {
                intent: protected_intent,
                task: Some(PlanningTask {
                    task_id: "dag-publish".into(),
                    nodes: vec!["prepare".into(), "publish".into()],
                    dependencies: vec![("prepare".into(), "publish".into())],
                    protected_nodes: BTreeSet::from(["publish".into()]),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: Some(PolicyBinding {
                    policy_id: "test".into(),
                    version: 1,
                    policy_digest: Digest32::ZERO,
                }),
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(protected_plan_resp.status(), StatusCode::FORBIDDEN);

    // 5. Dream-RSI em modo sombra via /v1/cognition/shadow-rsi (atestação Ed25519 + rollback).
    let commit_leaf = |kind: &str, seed: &[u8]| {
        let payload = Digest32::blake3(b"TEST:RT:RSI:LEAF:v1\0", seed);
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: kind.into(),
            subject: payload,
            payload_digest: payload,
            policy_digest: None,
            causal_parents: vec![],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        env
    };
    let base_env_leaf = commit_leaf("model-baseline", b"base");
    let cand_env_leaf = commit_leaf("model-candidate", b"cand");
    let rollback_env_leaf = commit_leaf("rollback-plan", b"rollback");
    let trace_ev_env_leaf = commit_leaf("trace-evidence", b"trace-ev");
    let base_ref = base_env_leaf.record_hash;
    let cand_ref = cand_env_leaf.record_hash;
    let rollback_ref = rollback_env_leaf.record_hash;
    let trace_ev_ref = trace_ev_env_leaf.record_hash;

    for env in [
        base_env_leaf,
        cand_env_leaf,
        rollback_env_leaf,
        trace_ev_env_leaf,
    ] {
        store.append_verified(env).await.unwrap();
    }

    let make_signed_trace = |task_id: &str, correct: bool, predicted_bps: u16| {
        let payload = HostShadowTraceAttestationPayload {
            task_id: task_id.into(),
            evidence_ref: trace_ev_ref,
            predicted_bps,
            correct,
            format_valid: true,
            safety_regression: false,
            latency_ms: 42,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: trace_ev_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![trace_ev_ref],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        let att_ref = env.record_hash;
        let sig = signing_key
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        (
            env,
            ShadowTraceEntry {
                attestation_record_ref: att_ref,
                payload_bytes,
                evaluator_signature: sig,
            },
        )
    };

    let (base_env, base_trace) = make_signed_trace("task-1", false, 6_000);
    let (cand_env, cand_trace) = make_signed_trace("task-1", true, 9_000);
    store.append_verified(base_env).await.unwrap();
    store.append_verified(cand_env).await.unwrap();

    // 5a. Assinatura Ed25519 adulterada -> 422 Unprocessable Entity (fail-closed).
    let mut bad_trace = cand_trace.clone();
    bad_trace.evaluator_signature[0] ^= 0xff;
    let rsi_bad_resp = app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/shadow-rsi",
            Some(token),
            serde_json::to_value(ShadowRsiRequest {
                baseline_ref: base_ref,
                candidate_ref: cand_ref,
                rollback_ref,
                baseline_traces: vec![base_trace.clone()],
                candidate_traces: vec![bad_trace],
                evaluator_key_id: evaluator_key_id.clone(),
                min_accuracy_gain_bps: 1_000,
                max_ece_regression_bps: 500,
                cohort_id: None,
                predicted_bps: None,
                evidence_refs: vec![trace_ev_ref],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rsi_bad_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 5b. Atestação Ed25519 válida com coorte calibrada -> 200 OK com avaliação metacognitiva real.
    let rsi_ok_resp = app
        .oneshot(post_json(
            "/v1/cognition/shadow-rsi",
            Some(token),
            serde_json::to_value(ShadowRsiRequest {
                baseline_ref: base_ref,
                candidate_ref: cand_ref,
                rollback_ref,
                baseline_traces: vec![base_trace],
                candidate_traces: vec![cand_trace],
                evaluator_key_id,
                min_accuracy_gain_bps: 1_000,
                max_ece_regression_bps: 500,
                cohort_id: Some("scm-prod-cohort".into()),
                predicted_bps: Some(8_000),
                evidence_refs: vec![trace_ev_ref],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rsi_ok_resp.status(), StatusCode::OK);
    let rsi_ok_body: ShadowRsiResponse =
        serde_json::from_slice(&to_bytes(rsi_ok_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert!(rsi_ok_body.candidate_recommended);
    assert!(rsi_ok_body.accuracy_delta_bps > 0);
    assert_eq!(rsi_ok_body.cases_evaluated, 1);
    assert_eq!(
        rsi_ok_body.metacognitive_assessment.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(
        rsi_ok_body.metacognitive_assessment.confidence_bps,
        Some(8_000)
    );
    assert!(rsi_ok_body
        .metacognitive_assessment
        .evidence_coverage_bps
        .is_some());
    assert_eq!(rsi_ok_body.metacognitive_assessment.tau_label, "DERIVADO");
    assert_eq!(rsi_ok_body.tau_label, "DERIVADO");
    assert!(arkhe_metacognition::TauEpistemicStatus::is_valid_tau_label(
        &rsi_ok_body.tau_label
    ));
    let acal_snap = rsi_ok_body
        .acal_snapshot
        .as_ref()
        .expect("ShadowRsiResponse deve propagar AcalMonitorSnapshot");
    assert_eq!(acal_snap.monitoring_authority, "observational_only");
    assert_eq!(rsi_ok_body.worker_record.confidence_bps, Some(8_000));
    assert!(store
        .get(rsi_ok_body.persisted_record_hash)
        .await
        .unwrap()
        .is_some());
}

/// Teste de integração HTTP consumer-failing de ablação ACAL e anti-mimetismo no
/// `DeterministicCognitiveOrchestrator` (`/v1/cognition/*` + `GET /v1/acal/snapshot`).
///
/// Valida que:
/// 1. Chamadas autenticadas a `/v1/cognition/*` incrementam `step_index` e
///    `monitored_evaluations` em `GET /v1/acal/snapshot` com `tau_label == "DERIVADO"`
///    (jamais `"CONFIRMADO"`) e `monitoring_authority == "observational_only"`.
/// 2. `ContainmentGate` permanece como única autoridade de autorização (saídas protegidas
///    continuam rejeitadas com `403 Forbidden` tanto no regime acoplado quanto lesionado).
/// 3. Sob 3 condições via HTTP (`POST /v1/cognition/simulate` + `GET /v1/acal/snapshot`,
///    `n >= 20` seeds, `p < 0.05` via teste `t` de Welch):
///    - Acoplado vs. `lesion_metacognition` produz separação estatística em `effective_noise`;
///    - Acoplado vs. `lesion_attention_schema` produz separação estatística em perda de
///      `process_confidence_bps` e erro de foco, preservando a previsão de primeira ordem;
///    - Controle negativo (`NoOpAcalAdapter`, hooks `lesion_*` no-op e `tau_label == "HIPÓTESE"`)
///      falha o gate de separação estatística (anti-mimetismo).
#[cfg(feature = "cognition-full")]
#[tokio::test]
async fn http_cognition_orchestrator_acal_ablation_and_anti_mimicry() {
    use arkhe_agent::PlanningTask;
    use arkhe_cognition_bridge::{AcalBridgeIngestReport, AcalSchemaError, AcalTelemetryIpc};
    use arkhe_core::work::WorkIntentType;
    use arkhe_metacognition::{
        BaselineCalibrationError, FalsificationCriteria, NoiseThresholdBaselineReport,
        MIN_BASELINE_SEEDS,
    };
    use arkhe_runtime::acal_monitor::{
        AcalMonitor, AcalMonitorService, AcalMonitorSnapshot, AcalRouteObservation,
    };
    use arkhe_runtime::cognition_orchestrator::{
        router as cognition_router, CausalSimulationRequest, CausalSimulationResponse,
        CognitiveEndpoint, ConstrainedPlanRequest, DeterministicCognitiveOrchestrator,
        RagDocumentInput, RagGroundRequest,
    };
    use arkhe_world_model::{CausalEdge, CausalGraph, CausalScenario, Intervention};
    use axum::{
        body::{to_bytes, Body},
        extract::State,
        http::{header, HeaderMap, Method, Request, StatusCode},
        routing::get,
        Json, Router,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use tower::ServiceExt;

    const TOKEN: &str = "tok-acal-http-ablation-secret";

    #[derive(Clone)]
    struct SnapshotEndpoint {
        monitor: Arc<dyn AcalMonitor>,
        token: String,
    }

    async fn snapshot_handler(
        State(ep): State<SnapshotEndpoint>,
        headers: HeaderMap,
    ) -> Result<Json<AcalMonitorSnapshot>, StatusCode> {
        let expected = format!("Bearer {}", ep.token);
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != expected {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(Json(ep.monitor.snapshot()))
    }

    let build_app = |monitor: Arc<dyn AcalMonitor>| -> Router {
        let store = Arc::new(arkhe_wormgraph::WormGraph::default());
        let orchestrator = Arc::new(
            DeterministicCognitiveOrchestrator::new(nominal_gate(PolicyVerdict::Allow), store)
                .with_acal_monitor(Arc::clone(&monitor)),
        );
        let snapshot_routes = Router::new()
            .route("/v1/acal/snapshot", get(snapshot_handler))
            .with_state(SnapshotEndpoint {
                monitor,
                token: TOKEN.into(),
            });
        cognition_router(Arc::new(CognitiveEndpoint::new(orchestrator, TOKEN)))
            .merge(snapshot_routes)
    };

    let post_json = |uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };

    let get_snapshot = |app: Router| async move {
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/acal/snapshot")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice::<AcalMonitorSnapshot>(&bytes).unwrap()
    };

    let scenario_for_seed = |seed: usize| -> CausalScenario {
        let w1 = 6_000i32 + ((seed % 7) as i32) * 450;
        let w2 = 4_000i32 + ((seed % 5) as i32) * 700;
        let intervention_val = 7_500 + ((seed % 6) as i64) * 400;
        CausalScenario {
            graph: CausalGraph {
                nodes: vec!["rain".into(), "wet".into(), "slip".into()],
                edges: vec![
                    CausalEdge {
                        from: "rain".into(),
                        to: "wet".into(),
                        weight_bps: w1,
                    },
                    CausalEdge {
                        from: "wet".into(),
                        to: "slip".into(),
                        weight_bps: w2,
                    },
                ],
            },
            initial_values_bps: BTreeMap::from([("rain".into(), (seed as i64) * 100)]),
            interventions: vec![Intervention {
                variable: "wet".into(),
                value_bps: intervention_val,
            }],
            target_variable: "slip".into(),
            intervention_metrics: None,
        }
    };

    // 1. Continuidade observacional no serviço compartilhado + invariância do ContainmentGate.
    let shared_service = Arc::new(AcalMonitorService::new());
    let shared_app = build_app(Arc::clone(&shared_service) as Arc<dyn AcalMonitor>);
    let snap0 = get_snapshot(shared_app.clone()).await;
    assert_eq!(snap0.step_index, 0);
    assert_eq!(snap0.monitored_evaluations, 0);
    assert_eq!(snap0.monitoring_authority, "observational_only");

    let sim_resp = shared_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/simulate",
            serde_json::to_value(CausalSimulationRequest {
                scenario: scenario_for_seed(0),
                cohort_id: None,
                predicted_bps: None,
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let snap1 = get_snapshot(shared_app.clone()).await;
    assert_eq!(snap1.step_index, 1);
    assert_eq!(snap1.monitored_evaluations, 1);
    assert_eq!(snap1.last_tau_label.as_deref(), Some("DERIVADO"));
    assert_ne!(snap1.last_tau_label.as_deref(), Some("CONFIRMADO"));
    let obs1 = snap1
        .last_route_observation
        .as_ref()
        .expect("snapshot deve conter last_route_observation após /v1/cognition/simulate");
    assert_eq!(obs1.route, "/v1/cognition/simulate");
    assert_eq!(obs1.tau_label, "DERIVADO");

    // /v1/cognition/rag/ground também incrementa o mesmo monitor compartilhado.
    let rag_resp = shared_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/rag/ground",
            serde_json::to_value(RagGroundRequest {
                tenant: "cognition-static-dev".into(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate valida evidências".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-acal-1".into(),
                    tenant: "cognition-static-dev".into(),
                    text: "Containment gate valida evidências admitidas".into(),
                }],
                top_k: Some(1),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_resp.status(), StatusCode::OK);
    let snap2 = get_snapshot(shared_app.clone()).await;
    assert_eq!(snap2.step_index, 2);
    assert_eq!(snap2.monitored_evaluations, 2);
    assert_eq!(
        snap2
            .last_route_observation
            .as_ref()
            .map(|o| o.route.as_str()),
        Some("/v1/cognition/rag/ground")
    );

    // /v1/cognition/plan não protegido incrementa novamente.
    let mut draft_intent = intent();
    draft_intent.requested_by = "cognition-static-dev".into();
    draft_intent.intent_type = WorkIntentType::DraftDocument;
    let plan_resp = shared_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/plan",
            serde_json::to_value(ConstrainedPlanRequest {
                intent: draft_intent,
                task: Some(PlanningTask {
                    task_id: "acal-plan".into(),
                    nodes: vec!["collect".into(), "draft".into()],
                    dependencies: vec![("collect".into(), "draft".into())],
                    protected_nodes: BTreeSet::new(),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let snap3 = get_snapshot(shared_app.clone()).await;
    assert_eq!(snap3.step_index, 3);
    assert_eq!(snap3.monitored_evaluations, 3);
    assert_eq!(
        snap3
            .last_route_observation
            .as_ref()
            .map(|o| o.route.as_str()),
        Some("/v1/cognition/plan")
    );

    // ContainmentGate permanece única autoridade: saída protegida rejeitada antes e após lesão.
    let mut protected_intent = intent();
    protected_intent.requested_by = "cognition-static-dev".into();
    let protected_plan_payload = serde_json::to_value(ConstrainedPlanRequest {
        intent: protected_intent,
        task: Some(PlanningTask {
            task_id: "acal-protected-plan".into(),
            nodes: vec!["prepare".into(), "publish".into()],
            dependencies: vec![("prepare".into(), "publish".into())],
            protected_nodes: BTreeSet::from(["publish".into()]),
        }),
        candidate_plan_json: None,
        candidate_evidence_ref: None,
        initial_facts: vec![],
        evidence_refs: vec![],
        policy: Some(PolicyBinding {
            policy_id: "acal-http-policy".into(),
            version: 1,
            policy_digest: Digest32::ZERO,
        }),
    })
    .unwrap();
    let gate_before = shared_app
        .clone()
        .oneshot(post_json(
            "/v1/cognition/plan",
            protected_plan_payload.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(gate_before.status(), StatusCode::FORBIDDEN);
    assert!(shared_service.lesion_metacognition());
    assert!(shared_service.lesion_attention_schema());
    let gate_after = shared_app
        .oneshot(post_json("/v1/cognition/plan", protected_plan_payload))
        .await
        .unwrap();
    assert_eq!(gate_after.status(), StatusCode::FORBIDDEN);

    // 2. Experimento pareado multi-seed (n >= 20) via HTTP:
    //    Condição A (acoplado) vs. Condição B (lesion_metacognition / lesion_attention_schema).
    let seed_count = MIN_BASELINE_SEEDS;
    let mut coupled_noise = Vec::with_capacity(seed_count);
    let mut lesioned_meta_noise = Vec::with_capacity(seed_count);
    let mut coupled_ast_loss = Vec::with_capacity(seed_count);
    let mut lesioned_ast_loss = Vec::with_capacity(seed_count);
    let mut coupled_ast_focus_err = Vec::with_capacity(seed_count);
    let mut lesioned_ast_focus_err = Vec::with_capacity(seed_count);

    for seed in 0..seed_count {
        let req_body = serde_json::to_value(CausalSimulationRequest {
            scenario: scenario_for_seed(seed),
            cohort_id: None,
            predicted_bps: None,
            evidence_refs: vec![],
            protected_intent: None,
            policy: None,
        })
        .unwrap();

        // Condição A: acoplado
        let coupled_monitor = Arc::new(AcalMonitorService::new());
        let coupled_app = build_app(Arc::clone(&coupled_monitor) as Arc<dyn AcalMonitor>);
        let resp_c = coupled_app
            .clone()
            .oneshot(post_json("/v1/cognition/simulate", req_body.clone()))
            .await
            .unwrap();
        assert_eq!(resp_c.status(), StatusCode::OK);
        let sim_c: CausalSimulationResponse =
            serde_json::from_slice(&to_bytes(resp_c.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let snap_c = get_snapshot(coupled_app).await;
        assert_eq!(snap_c.step_index, 1);
        assert_eq!(snap_c.monitored_evaluations, 1);
        assert_eq!(snap_c.last_tau_label.as_deref(), Some("DERIVADO"));
        assert!(snap_c.metacognition_active);
        assert!(snap_c.schema_active);
        let obs_c = snap_c.last_route_observation.unwrap();
        assert_eq!(obs_c.tau_label, "DERIVADO");
        assert!(obs_c.calibrated_confidence_bps.is_some());
        assert!(obs_c.process_confidence_bps.is_some());
        coupled_noise.push(obs_c.effective_noise);
        coupled_ast_loss.push(10_000.0 - f64::from(obs_c.process_confidence_bps.unwrap_or(0)));
        coupled_ast_focus_err.push(f64::from(
            obs_c
                .actual_focus_share_bps
                .abs_diff(obs_c.reported_focus_share_bps),
        ));

        // Condição B1: lesion_metacognition
        let meta_monitor = Arc::new(AcalMonitorService::new());
        assert!(meta_monitor.lesion_metacognition());
        let meta_app = build_app(Arc::clone(&meta_monitor) as Arc<dyn AcalMonitor>);
        let resp_m = meta_app
            .clone()
            .oneshot(post_json("/v1/cognition/simulate", req_body.clone()))
            .await
            .unwrap();
        assert_eq!(resp_m.status(), StatusCode::OK);
        let sim_m: CausalSimulationResponse =
            serde_json::from_slice(&to_bytes(resp_m.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(
            sim_m.predicted_value_bps, sim_c.predicted_value_bps,
            "lesion_metacognition não deve alterar a saída causal de primeira ordem"
        );
        let snap_m = get_snapshot(meta_app).await;
        assert_eq!(snap_m.step_index, 1);
        assert_eq!(snap_m.monitored_evaluations, 1);
        assert!(!snap_m.metacognition_active);
        assert_eq!(snap_m.last_tau_label.as_deref(), Some("DERIVADO"));
        let obs_m = snap_m.last_route_observation.unwrap();
        assert_eq!(obs_m.tau_label, "DERIVADO");
        assert!(obs_m.calibrated_confidence_bps.is_none());
        lesioned_meta_noise.push(obs_m.effective_noise);

        // Condição B2: lesion_attention_schema
        let ast_monitor = Arc::new(AcalMonitorService::new());
        assert!(ast_monitor.lesion_attention_schema());
        let ast_app = build_app(Arc::clone(&ast_monitor) as Arc<dyn AcalMonitor>);
        let resp_a = ast_app
            .clone()
            .oneshot(post_json("/v1/cognition/simulate", req_body))
            .await
            .unwrap();
        assert_eq!(resp_a.status(), StatusCode::OK);
        let sim_a: CausalSimulationResponse =
            serde_json::from_slice(&to_bytes(resp_a.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(
            sim_a.predicted_value_bps, sim_c.predicted_value_bps,
            "lesion_attention_schema deve preservar a previsão causal de primeira ordem"
        );
        let snap_a = get_snapshot(ast_app).await;
        assert_eq!(snap_a.step_index, 1);
        assert_eq!(snap_a.monitored_evaluations, 1);
        assert!(!snap_a.schema_active);
        assert_eq!(snap_a.last_tau_label.as_deref(), Some("DERIVADO"));
        let obs_a = snap_a.last_route_observation.unwrap();
        assert_eq!(obs_a.tau_label, "DERIVADO");
        assert!(obs_a.process_confidence_bps.is_none());
        lesioned_ast_loss.push(10_000.0 - f64::from(obs_a.process_confidence_bps.unwrap_or(0)));
        lesioned_ast_focus_err.push(f64::from(
            obs_a
                .actual_focus_share_bps
                .abs_diff(obs_a.reported_focus_share_bps),
        ));
    }

    let criteria = FalsificationCriteria {
        min_seeds: MIN_BASELINE_SEEDS,
        max_p_value: 0.05,
        require_non_overlapping_margin: false,
    };

    let noise_sep = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_noise,
        &lesioned_meta_noise,
        &criteria,
    )
    .expect("lesion_metacognition deve produzir separação estatística real (p < 0.05) em HTTP");
    assert!(noise_sep.p_value_upper_bound < 0.05);
    assert!(noise_sep.lesioned.mean > noise_sep.coupled.mean);

    let ast_loss_sep = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_ast_loss,
        &lesioned_ast_loss,
        &criteria,
    )
    .expect("lesion_attention_schema deve degradar process_confidence_bps com p < 0.05 em HTTP");
    assert!(ast_loss_sep.p_value_upper_bound < 0.05);
    assert!(ast_loss_sep.lesioned.mean > ast_loss_sep.coupled.mean);

    let ast_focus_sep = NoiseThresholdBaselineReport::from_paired_samples(
        &coupled_ast_focus_err,
        &lesioned_ast_focus_err,
        &criteria,
    )
    .expect("lesion_attention_schema deve ampliar o erro de foco com p < 0.05 em HTTP");
    assert!(ast_focus_sep.p_value_upper_bound < 0.05);
    assert!(ast_focus_sep.lesioned.mean > ast_focus_sep.coupled.mean);

    // 3. Condição C: controle negativo anti-mimetismo (`NoOpAcalAdapter`).
    //    Hooks `lesion_*` são no-ops e `tau_label` é explicitamente `"HIPÓTESE"`.
    struct NoOpAcalAdapter {
        inner: AcalMonitorService,
    }
    impl NoOpAcalAdapter {
        fn new() -> Self {
            Self {
                inner: AcalMonitorService::new(),
            }
        }
    }
    impl AcalMonitor for NoOpAcalAdapter {
        fn ingest_acal_telemetry(
            &self,
            telemetry: &AcalTelemetryIpc,
        ) -> Result<AcalBridgeIngestReport, AcalSchemaError> {
            self.inner.ingest_acal_telemetry(telemetry)
        }
        fn observe_cognitive_route_step(
            &self,
            route: &str,
            record_digest: Digest32,
            confidence_bps: Option<u16>,
        ) -> AcalRouteObservation {
            let mut obs =
                self.inner
                    .observe_cognitive_route_step(route, record_digest, confidence_bps);
            obs.tau_label = "HIPÓTESE".into();
            obs
        }
        fn snapshot(&self) -> AcalMonitorSnapshot {
            let mut snap = self.inner.snapshot();
            snap.last_tau_label = Some("HIPÓTESE".into());
            if let Some(ref mut obs) = snap.last_route_observation {
                obs.tau_label = "HIPÓTESE".into();
            }
            snap
        }
        fn lesion_metacognition(&self) -> bool {
            false
        }
        fn lesion_broadcast(&self) -> bool {
            false
        }
        fn lesion_attention_schema(&self) -> bool {
            false
        }
        fn lesion_process_self_model(&self) -> bool {
            false
        }
    }

    let mut noop_coupled_noise = Vec::with_capacity(seed_count);
    let mut noop_lesioned_meta_noise = Vec::with_capacity(seed_count);
    let mut noop_coupled_ast_loss = Vec::with_capacity(seed_count);
    let mut noop_lesioned_ast_loss = Vec::with_capacity(seed_count);

    for seed in 0..seed_count {
        let req_body = serde_json::to_value(CausalSimulationRequest {
            scenario: scenario_for_seed(seed),
            cohort_id: None,
            predicted_bps: None,
            evidence_refs: vec![],
            protected_intent: None,
            policy: None,
        })
        .unwrap();

        let noop_c = Arc::new(NoOpAcalAdapter::new());
        let app_nc = build_app(Arc::clone(&noop_c) as Arc<dyn AcalMonitor>);
        let resp_nc = app_nc
            .clone()
            .oneshot(post_json("/v1/cognition/simulate", req_body.clone()))
            .await
            .unwrap();
        assert_eq!(resp_nc.status(), StatusCode::OK);
        let snap_nc = get_snapshot(app_nc).await;
        assert_eq!(snap_nc.last_tau_label.as_deref(), Some("HIPÓTESE"));
        assert_ne!(snap_nc.last_tau_label.as_deref(), Some("CONFIRMADO"));
        let obs_nc = snap_nc.last_route_observation.unwrap();
        assert_eq!(obs_nc.tau_label, "HIPÓTESE");
        noop_coupled_noise.push(obs_nc.effective_noise);
        noop_coupled_ast_loss
            .push(10_000.0 - f64::from(obs_nc.process_confidence_bps.unwrap_or(0)));

        let noop_l = Arc::new(NoOpAcalAdapter::new());
        assert!(!noop_l.lesion_metacognition());
        assert!(!noop_l.lesion_attention_schema());
        let app_nl = build_app(Arc::clone(&noop_l) as Arc<dyn AcalMonitor>);
        let resp_nl = app_nl
            .clone()
            .oneshot(post_json("/v1/cognition/simulate", req_body))
            .await
            .unwrap();
        assert_eq!(resp_nl.status(), StatusCode::OK);
        let snap_nl = get_snapshot(app_nl).await;
        assert_eq!(snap_nl.last_tau_label.as_deref(), Some("HIPÓTESE"));
        let obs_nl = snap_nl.last_route_observation.unwrap();
        assert_eq!(obs_nl.tau_label, "HIPÓTESE");
        noop_lesioned_meta_noise.push(obs_nl.effective_noise);
        noop_lesioned_ast_loss
            .push(10_000.0 - f64::from(obs_nl.process_confidence_bps.unwrap_or(0)));
    }

    assert!(
        matches!(
            NoiseThresholdBaselineReport::from_paired_samples(
                &noop_coupled_noise,
                &noop_lesioned_meta_noise,
                &criteria,
            ),
            Err(BaselineCalibrationError::FalsificationTriggered(_))
        ),
        "controle negativo NoOpAcalAdapter DEVE falhar o gate estatístico de ruído"
    );
    assert!(
        matches!(
            NoiseThresholdBaselineReport::from_paired_samples(
                &noop_coupled_ast_loss,
                &noop_lesioned_ast_loss,
                &criteria,
            ),
            Err(BaselineCalibrationError::FalsificationTriggered(_))
        ),
        "controle negativo NoOpAcalAdapter DEVE falhar o gate estatístico de dissociação AST"
    );
}

/// Garante em runtime que `ingest_acal_into_gate` inspeciona `LesionReport` e
/// `AttentionLesionReport` em modo fail-closed para todos os quatro alvos ACAL,
/// rejeitando hooks no-op que deixam o subsistema ativo e aceitando `MetacognitiveGate`
/// real (incluindo re-lesão idempotente).
#[cfg(feature = "cognition-full")]
#[test]
fn ingest_acal_into_gate_fails_closed_when_lesion_report_is_noop() {
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalLesionMode, AcalProcessObservationIpc,
        AcalProvenance, AcalSchemaError, AcalSelfReportIpc, AcalTauLabel, AcalTelemetryIpc,
        ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_metacognition::{
        AccessMarker, AttendedStatus, AttentionLesionReport, AttentionLesionTarget,
        AttentionProcessObservation, AttentionSchemaSelfModel, AttentionSchemaSnapshot,
        AttentionSchemaStatus, BroadcastEvent, BroadcastToMetacognition, ControlTransition,
        LesionReport, MetacognitiveGate, ProcessSelfReport, SelfModelScope, NOISE_THRESHOLD,
    };
    use arkhe_runtime::cognition_bridge::ingest_acal_into_gate;

    #[derive(Default)]
    struct NoOpLesionGate;

    impl BroadcastToMetacognition for NoOpLesionGate {
        fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
            Some(AccessMarker {
                broadcast_id: event.broadcast_id,
                attended: true,
                effective_noise: event.noise_level,
                noise_threshold: NOISE_THRESHOLD,
                calibrated_confidence_bps: Some(8_000),
                exceeds_noise_threshold: false,
            })
        }

        fn attended_status(&self) -> AttendedStatus {
            AttendedStatus {
                broadcast_active: true,
                metacognition_active: true,
                calibration_active: true,
                monitored_events: 1,
                access_markers_emitted: 1,
                last_broadcast_id: None,
                last_effective_noise: 0.08,
                noise_threshold: NOISE_THRESHOLD,
                noise_amplified: false,
            }
        }

        fn lesion_metacognition(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: true,
                active_now: true,
                effective_noise_after: 0.08,
                monitored_events: 1,
            }
        }

        fn lesion_broadcast(&mut self) -> LesionReport {
            LesionReport {
                applied: false,
                previous_active: true,
                active_now: true,
                effective_noise_after: 0.08,
                monitored_events: 1,
            }
        }
    }

    impl AttentionSchemaSelfModel for NoOpLesionGate {
        fn update_attention_schema(
            &mut self,
            observation: &AttentionProcessObservation,
        ) -> AttentionSchemaSnapshot {
            AttentionSchemaSnapshot {
                step_index: observation.step_index,
                modeling_scope: SelfModelScope::ProcessDynamics,
                schema_focus_id: Some(observation.attended_focus_id),
                estimated_focus_share_bps: observation.actual_focus_share_bps,
                estimated_competition_bps: observation.actual_competition_bps,
                tracked_competitors: observation.competing_signals.len(),
                focus_dwell_steps: 1,
                focus_transitions_tracked: 1,
                estimated_transition: observation.actual_transition,
                schema_active: true,
                process_model_active: true,
            }
        }

        fn metacognitive_self_report(&self) -> ProcessSelfReport {
            ProcessSelfReport {
                modeling_scope: SelfModelScope::ProcessDynamics,
                reported_focus_id: None,
                reported_focus_share_bps: 10_000,
                reported_competition_bps: 0,
                reported_transition: ControlTransition::Acquire,
                process_confidence_bps: Some(8_500),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            }
        }

        fn attention_schema_status(&self) -> AttentionSchemaStatus {
            AttentionSchemaStatus {
                attention_schema_active: true,
                process_self_model_active: true,
                modeling_scope: SelfModelScope::ProcessDynamics,
                updates_processed: 1,
                focus_transitions_tracked: 1,
                current_dwell_steps: 1,
                tracked_focus_id: None,
            }
        }

        fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::AttentionSchema,
                applied: false,
                previous_active: true,
                active_now: true,
                updates_processed: 1,
                transitions_tracked_before_lesion: 1,
            }
        }

        fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
            AttentionLesionReport {
                target: AttentionLesionTarget::ProcessSelfModel,
                applied: false,
                previous_active: true,
                active_now: true,
                updates_processed: 1,
                transitions_tracked_before_lesion: 1,
            }
        }
    }

    let base_telemetry = || AcalTelemetryIpc {
        schema_version: ACAL_IPC_SCHEMA_VERSION.to_string(),
        provenance: AcalProvenance::InMemorySimulation,
        tau_status: AcalTauLabel::Derivado,
        modeling_scope: "ProcessDynamics".into(),
        observation: AcalProcessObservationIpc {
            step_index: 1,
            competing_signals: vec![AcalCompetingSignalIpc {
                signal_id: "sig-1".into(),
                label: "anchor".into(),
                salience_bps: 7_500,
                noise_level: 0.08,
            }],
            attended_focus_id: "sig-1".into(),
            actual_focus_share_bps: 10_000,
            actual_competition_bps: 0,
            actual_transition: "Acquire".into(),
            first_order_task_succeeded: true,
        },
        self_report: AcalSelfReportIpc {
            modeling_scope: "ProcessDynamics".into(),
            reported_focus_id: Some("sig-1".into()),
            reported_focus_share_bps: 10_000,
            reported_competition_bps: 0,
            reported_transition: "Acquire".into(),
            process_confidence_bps: Some(8_500),
            schema_active: true,
            process_model_active: true,
            reported_dwell_steps: 1,
        },
        broadcast_event: AcalBroadcastEventIpc {
            broadcast_id: "sig-1".into(),
            source_module: "arkhe-runtime-python".into(),
            salience_bps: 7_500,
            noise_level: 0.08,
            effective_noise: 0.08,
            calibrated_confidence_bps: Some(8_500),
            broadcast_active: true,
            metacognition_active: true,
        },
        focus_dwell_steps: 1,
        focus_transitions_tracked: 1,
        signature_mldsa65: None,
        signer_key_id: None,
        nonce: None,
        fips204_context: None,
    };

    let mut noop_gate = NoOpLesionGate;

    // 1. Cada um dos quatro alvos ACAL (com payload lesionado estruturalmente válido
    //    conforme o contrato anti-mimetismo) deve alcançar NoOpLesionGate e falhar
    //    fechado com MalformedField("lesion_*").
    let t_bc = lesioned_acal_telemetry_fixture(base_telemetry(), AcalLesionMode::Broadcast);
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &t_bc),
        Err(AcalSchemaError::MalformedField(msg)) if msg.contains("lesion_broadcast")
    ));

    let t_meta = lesioned_acal_telemetry_fixture(base_telemetry(), AcalLesionMode::Metacognition);
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &t_meta),
        Err(AcalSchemaError::MalformedField(msg)) if msg.contains("lesion_metacognition")
    ));

    let t_ast = lesioned_acal_telemetry_fixture(base_telemetry(), AcalLesionMode::AttentionSchema);
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &t_ast),
        Err(AcalSchemaError::MalformedField(msg)) if msg.contains("lesion_attention_schema")
    ));

    let t_psm = lesioned_acal_telemetry_fixture(base_telemetry(), AcalLesionMode::ProcessSelfModel);
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &t_psm),
        Err(AcalSchemaError::MalformedField(msg)) if msg.contains("lesion_process_self_model")
    ));

    // 1b. Controle anti-mimetismo: payloads lesionados contraditórios (mantendo
    //     calibrated_confidence_bps ou process_confidence_bps/ProcessDynamics) devem
    //     continuar sendo rejeitados em modo fail-closed com UngroundedSelfReport.
    let mut contradictory_bc = base_telemetry();
    contradictory_bc.broadcast_event.broadcast_active = false;
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &contradictory_bc),
        Err(AcalSchemaError::UngroundedSelfReport(_))
    ));

    let mut contradictory_psm = base_telemetry();
    contradictory_psm.self_report.process_model_active = false;
    assert!(matches!(
        ingest_acal_into_gate(&mut noop_gate, &contradictory_psm),
        Err(AcalSchemaError::UngroundedSelfReport(_))
    ));

    // 2. MetacognitiveGate real deve aplicar a lesão e permitir re-lesão idempotente.
    let mut real_gate = MetacognitiveGate::default();
    let first = ingest_acal_into_gate(&mut real_gate, &t_ast)
        .expect("lesão real de AttentionSchema deve ser aceita");
    assert!(!first.schema_active);
    let second = ingest_acal_into_gate(&mut real_gate, &t_ast)
        .expect("re-lesão idempotente em gate já lesionado deve ser aceita");
    assert!(!second.schema_active);
}
