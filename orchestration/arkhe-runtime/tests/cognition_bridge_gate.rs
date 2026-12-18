use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    capability_for_intent, kill_switch_model::EStopState, AuthorizationDecision, ContainmentGate,
};
use arkhe_runtime::Runtime;
use std::path::PathBuf;

struct AllowAll;
impl PolicyResolver for AllowAll {
    fn resolve(&self, _: &WorkIntent, _: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }
}

fn sample_intent(claimed_created_at: i64) -> WorkIntent {
    WorkIntent {
        requested_by: "cognitive-operator".into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:COG:TARGET", b"doc-42"),
        parameters_digest: Digest32::blake3(b"TEST:COG:PARAMS", b"doc-42"),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"cog-bridge-test-1"),
        claimed_created_at,
    }
}

fn sample_policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "cognition-bridge-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"TEST:COG:POLICY", b"v1"),
    }
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 25.0,
        network_latency: 12.0,
        active_connections: 4.0,
        memory_usage: 40.0,
        external_goal: Some("unit-test".into()),
        ..Default::default()
    }
}

fn fallback_bridge() -> PythonCognitionBridge {
    let mut cfg = BridgeConfig::default();
    cfg.python_bin = PathBuf::from("/nonexistent-python-for-deterministic-fallback");
    PythonCognitionBridge::new(cfg)
}

#[test]
fn evaluate_cognitive_proposal_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();
    let bridge = fallback_bridge();

    // Without capability: ContainmentGate rejects fail-closed.
    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let eval_denied =
        runtime_denied.evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    // With expired capability: ContainmentGate rejects fail-closed.
    let runtime_expired = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 1_000)],
            },
            EStopState::Nominal,
        ),
    };
    let eval_expired =
        runtime_expired.evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        eval_expired.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("Expired")
    ));

    // With valid capability: ContainmentGate allows.
    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    };
    let eval_allowed =
        runtime_allowed.evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        eval_allowed.decision,
        AuthorizationDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn evaluate_cognitive_proposal_async_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();

    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal_async(
            fallback_bridge(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
        )
        .await;
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { reason } if reason.contains("NoCapability")
    ));

    let runtime_allowed = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    };
    let eval_allowed = runtime_allowed
        .evaluate_cognitive_proposal_async(fallback_bridge(), intent, telemetry, policy)
        .await;
    assert!(matches!(
        eval_allowed.decision,
        AuthorizationDecision::Allow { .. }
    ));
}

#[cfg(feature = "cognition-full")]
#[tokio::test]
async fn evaluate_cognitive_proposal_async_persists_acal_state_and_rejects_malformed_ipc() {
    use arkhe_cognition_bridge::AcalSchemaError;
    use arkhe_metacognition::ControlTransition;
    use arkhe_runtime::acal_monitor::AcalMonitorService;
    use arkhe_runtime::server::build_acal_observation_summary;
    use std::time::Duration;

    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry_1 = sample_telemetry();
    let mut telemetry_2 = sample_telemetry();
    telemetry_2.cpu_usage = 55.0;
    telemetry_2.network_latency = 45.0;

    let runtime = Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    };
    let monitor = AcalMonitorService::new();
    assert_eq!(monitor.snapshot().step_index, 0);
    assert_eq!(monitor.snapshot().previous_focus, None);

    // 1. Duas chamadas consecutivas devem incrementar step_index monotonicamente e preservar previous_focus.
    let eval1 = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            fallback_bridge(),
            intent.clone(),
            telemetry_1,
            policy.clone(),
            &monitor,
        )
        .await
        .expect("primeira avaliação deve suceder");
    assert_eq!(eval1.acal_monitoring.attention_snapshot.step_index, 0);
    assert_eq!(
        eval1
            .acal_monitoring
            .attention_snapshot
            .estimated_transition,
        ControlTransition::Acquire
    );
    let snap1 = monitor.snapshot();
    assert_eq!(snap1.step_index, 1);
    assert!(snap1.previous_focus.is_some());

    let eval2 = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            fallback_bridge(),
            intent.clone(),
            telemetry_2,
            policy.clone(),
            &monitor,
        )
        .await
        .expect("segunda avaliação deve suceder");
    assert_eq!(eval2.acal_monitoring.attention_snapshot.step_index, 1);
    assert_ne!(
        eval2.acal_monitoring.attention_snapshot.estimated_transition,
        ControlTransition::Acquire,
        "segunda requisição consecutiva deve preservar previous_focus em vez de reiniciar como Acquire"
    );
    let snap2 = monitor.snapshot();
    assert_eq!(snap2.step_index, 2);
    assert!(snap2.previous_focus.is_some());

    // 2. Verifica que server.rs não descarta eval.acal_evaluation / eval.acal_monitoring.
    let (digest1, summary1) = build_acal_observation_summary(&eval1);
    let (digest2, summary2) = build_acal_observation_summary(&eval2);
    assert_ne!(digest1, Digest32::ZERO);
    assert_ne!(digest2, Digest32::ZERO);
    assert_ne!(digest1, digest2);
    assert_eq!(summary1["acal_monitoring"]["step_index"], 0);
    assert_eq!(summary2["acal_monitoring"]["step_index"], 1);
    assert_eq!(summary2["authority"], "observational_only");

    // 3. Controle negativo fail-closed: worker emitindo CONFIRMADO não atestado ou schema malformado
    //    deve retornar Err(AcalSchemaError) SEM mutar monitor.snapshot().
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let unique_id = std::process::id();
    let temp_dir = std::env::temp_dir().join(format!("arkhe_acal_malformed_test_{unique_id}"));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário de teste");

    let write_fake_worker = |module_name: &str, tau_status: &str, schema_version: &str| {
        let script = format!(
            r#"import json, sys
_ = sys.stdin.read()
resp = {{
    "anchor": "NOMINAL_ACTIVE",
    "action": "MAINTAIN_STEADY_STATE",
    "saturation": 0.25,
    "goal": "VIABILITY",
    "prediction_error": 0.05,
    "horizon": 2,
    "acal_telemetry": {{
        "schema_version": "{schema_version}",
        "provenance": "in_memory_simulation",
        "tau_status": "{tau_status}",
        "modeling_scope": "ProcessDynamics",
        "observation": {{
            "step_index": 0,
            "competing_signals": [{{
                "signal_id": "sig-0",
                "label": "anchor",
                "salience_bps": 7000,
                "noise_level": 0.08
            }}],
            "attended_focus_id": "sig-0",
            "actual_focus_share_bps": 7000,
            "actual_competition_bps": 2000,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True
        }},
        "self_report": {{
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-0",
            "reported_focus_share_bps": 7000,
            "reported_competition_bps": 2000,
            "reported_transition": "Acquire",
            "process_confidence_bps": 8000,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1
        }},
        "broadcast_event": {{
            "broadcast_id": "sig-0",
            "source_module": "fake-worker",
            "salience_bps": 7000,
            "noise_level": 0.08,
            "effective_noise": 0.04,
            "calibrated_confidence_bps": 6500,
            "broadcast_active": True,
            "metacognition_active": True
        }},
        "focus_dwell_steps": 1,
        "focus_transitions_tracked": 0
    }}
}}
sys.stdout.write(json.dumps(resp))
"#
        );
        std::fs::write(temp_dir.join(format!("{module_name}.py")), script)
            .expect("deve escrever worker temporário");
    };

    write_fake_worker("fake_confirmado_worker", "CONFIRMADO", "acal-ipc/v2");
    write_fake_worker("fake_bad_schema_worker", "DERIVADO", "acal-ipc/v1");

    let snap_before_err = monitor.snapshot();
    let confirmed_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: python_bin.clone(),
        runtime_dir: temp_dir.clone(),
        worker_module: "fake_confirmado_worker".into(),
        wall_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    });
    let err_confirmed = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            confirmed_bridge,
            intent.clone(),
            sample_telemetry(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("CONFIRMADO não atestado via IPC deve falhar fechado");
    assert!(matches!(
        err_confirmed,
        AcalSchemaError::InvalidProvenanceTau { .. }
    ));
    assert_eq!(monitor.snapshot(), snap_before_err);

    let malformed_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir: temp_dir.clone(),
        worker_module: "fake_bad_schema_worker".into(),
        wall_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    });
    let err_malformed = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            malformed_bridge,
            intent,
            sample_telemetry(),
            policy,
            &monitor,
        )
        .await
        .expect_err("schema_version legado acal-ipc/v1 via IPC deve falhar fechado");
    assert!(matches!(
        err_malformed,
        AcalSchemaError::InvalidSchemaVersion { .. }
    ));
    assert_eq!(monitor.snapshot(), snap_before_err);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn acal_monitor_service_preserves_state_across_async_http_evaluations() {
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::active_policy::ACTIVE_POLICY_SCHEMA;
    use arkhe_runtime::acal_monitor::AcalMonitorService;
    use arkhe_runtime::policy::RuntimePolicyResolver;
    use arkhe_runtime::server::{build_router, LiveState};
    use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use ed25519_dalek::SigningKey;
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tower::ServiceExt;

    let intent_1 = sample_intent(1_000);
    let mut intent_2 = sample_intent(1_001);
    intent_2.target = Digest32::blake3(b"TEST:COG:TARGET", b"doc-43");
    let telemetry_1 = sample_telemetry();
    let mut telemetry_2 = sample_telemetry();
    telemetry_2.cpu_usage = 62.0;
    telemetry_2.network_latency = 85.0;

    let signer = SigningKey::from_bytes(&[0x31; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("acal-test-key", signer.verifying_key().to_bytes())
        .expect("trust store deve aceitar chave de teste");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "cognition-bridge-policy".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["DraftDocument", "Simulate"],
                "review_required_intents": [],
                "allowed_worker_modules": ["arkhe-cognition-bridge"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": [],
                "automatic_review_approved": true
            }),
        },
        1,
        1,
        "arkhe-governance",
        "acal-test-key",
        0,
        i64::MAX / 2,
        &signer,
    );
    let (resolver, policy) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, 100)
            .expect("bundle assinado de teste deve verificar");
    let gate = ContainmentGate::with_capability_gate(
        resolver,
        CapabilityGate {
            capabilities: vec![
                capability_for_intent(&intent_1, &policy, 2_000),
                capability_for_intent(&intent_2, &policy, 2_000),
            ],
        },
        EStopState::Nominal,
    );
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_test",
            "tenant-acal-test",
        )
        .expect("lazy PgWormGraph deve inicializar offline"),
    );
    let monitor = Arc::new(AcalMonitorService::new());
    let state = Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy: policy.clone(),
        token: "acal-test-bearer-token".into(),
        actor: "cognitive-operator".into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: Some(fallback_bridge()),
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        calibration: None,
        cognition_orchestrator: None,
        acal_monitor: Arc::clone(&monitor),
    });

    assert_eq!(state.acal_snapshot().step_index, 0);
    assert_eq!(state.acal_snapshot().previous_focus, None);

    // 1ª avaliação assíncrona usando o AcalMonitorService compartilhado em LiveState.
    let eval_1 = state
        .runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            fallback_bridge(),
            intent_1,
            telemetry_1,
            policy.clone(),
            state.acal_monitor.as_ref(),
        )
        .await
        .expect("1ª avaliação assíncrona ACAL deve suceder");
    assert!(matches!(
        eval_1.decision,
        AuthorizationDecision::Reject { .. } | AuthorizationDecision::Allow { .. }
    ));
    let snap_1 = state.acal_snapshot();
    assert_eq!(snap_1.step_index, 1);
    assert_eq!(snap_1.monitored_evaluations, 1);
    assert!(snap_1.previous_focus.is_some());
    assert!(snap_1.metacognition_active);

    // Lesão aplicada no monitor compartilhado deve persistir na 2ª avaliação consecutiva.
    assert!(state.acal_monitor.lesion_metacognition());

    // 2ª avaliação assíncrona consecutiva: step_index deve avançar e previous_focus persistir.
    let _eval_2 = state
        .runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            fallback_bridge(),
            intent_2,
            telemetry_2,
            policy,
            state.acal_monitor.as_ref(),
        )
        .await
        .expect("2ª avaliação assíncrona ACAL deve suceder");
    let snap_2 = state.acal_snapshot();
    assert_eq!(snap_2.step_index, 2);
    assert_eq!(snap_2.monitored_evaluations, 2);
    assert!(snap_2.previous_focus.is_some());
    assert!(!snap_2.metacognition_active);

    // 3ª avaliação via pipeline protegido `execute_governed_agi_pipeline` usando o mesmo
    // `state.acal_monitor` compartilhado: comprova que o caminho protegido não usa monitor efêmero.
    struct TestEvidenceStore;
    #[async_trait::async_trait]
    impl arkhe_core::evidence::EvidenceReader for TestEvidenceStore {
        async fn get(
            &self,
            _record_hash: Digest32,
        ) -> Result<Option<arkhe_core::evidence::EvidenceEnvelope>, String> {
            Ok(None)
        }
    }
    #[async_trait::async_trait]
    impl arkhe_core::evidence::EvidenceCommitter for TestEvidenceStore {
        async fn append_verified(
            &self,
            envelope: arkhe_core::evidence::EvidenceEnvelope,
        ) -> Result<Digest32, String> {
            Ok(envelope.record_hash)
        }
    }
    #[async_trait::async_trait]
    impl arkhe_runtime::ProtectedWorkStore for TestEvidenceStore {}

    let mut intent_3 = sample_intent(1_002);
    intent_3.target = Digest32::blake3(b"TEST:COG:TARGET", b"doc-44");
    let pipeline_err = state
        .runtime
        .execute_governed_agi_pipeline::<
            _,
            dyn arkhe_kernel::broker::AsyncDispatchJournal,
            dyn arkhe_kernel::broker::AsyncCapabilityExecutor,
        >(
            &TestEvidenceStore,
            None,
            Some(fallback_bridge()),
            state.acal_monitor.as_ref(),
            None,
            &intent_3,
            None,
            Some(sample_telemetry()),
            None,
            None,
            &state.policy,
            None,
            None,
            1_002,
        )
        .await
        .expect_err("sem atestação de telemetria a camada 2 deve falhar fechado após a camada 1");
    assert!(matches!(
        pipeline_err,
        arkhe_runtime::GovernedPipelineError::TelemetryAttestationRejected(_)
    ));

    let snap_3 = state.acal_snapshot();
    assert_eq!(snap_3.step_index, 3);
    assert_eq!(snap_3.monitored_evaluations, 3);
    assert!(snap_3.previous_focus.is_some());
    assert!(!snap_3.metacognition_active);

    // Valida exposição do snapshot observacional via rota HTTP em `server.rs`
    // e roundtrip tipado com `arkhe_runtime_client::AcalSnapshotResponse`.
    let app = build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", "Bearer acal-test-bearer-token")
                .body(Body::empty())
                .expect("requisição HTTP válida"),
        )
        .await
        .expect("router HTTP deve responder");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("leitura do corpo HTTP");
    let typed: arkhe_runtime_client::AcalSnapshotResponse =
        serde_json::from_slice(&body).expect("JSON observacional válido para SDK");
    assert_eq!(typed.step_index, 3);
    assert_eq!(typed.monitored_evaluations, 3);
    assert!(typed.previous_focus.is_some());
    assert!(!typed.metacognition_active);
    assert_eq!(typed.monitoring_authority, "observational_only");
    let json: Value = serde_json::from_slice(&body).expect("JSON observacional válido");
    assert_eq!(json["step_index"], 3);
    assert_eq!(json["monitored_evaluations"], 3);
    assert!(json["previous_focus"].is_string());
    assert_eq!(json["metacognition_active"], false);
    assert_eq!(json["monitoring_authority"], "observational_only");
}
