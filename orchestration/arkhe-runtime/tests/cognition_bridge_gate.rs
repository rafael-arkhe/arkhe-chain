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
use arkhe_runtime::cognition_bridge::CognitionBridgeTransportError;
use arkhe_runtime::Runtime;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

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

static TEST_SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn resolve_python_bin() -> PathBuf {
    if let Ok(bin) = std::env::var("ARKHE_PYTHON_BIN") {
        if !bin.trim().is_empty() {
            return PathBuf::from(bin);
        }
    }
    for candidate in ["/usr/bin/python3", "/bin/python3"] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return path;
        }
    }
    PathBuf::from("python3")
}

/// Servidor Unix Domain Socket real para testes de integração de alta vazão,
/// respondendo com envelopes `acal-ipc/v2` válidos (`DERIVADO`, `in_memory_simulation`)
/// sobre o transporte real `PythonCognitionBridge::invoke_sidecar_unix`.
struct ControlledUnixSidecar {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ControlledUnixSidecar {
    fn start_valid_v2() -> Self {
        Self::start_with_acal(true)
    }

    fn start_proposal_only() -> Self {
        Self::start_with_acal(false)
    }

    fn start_with_acal(include_acal_telemetry: bool) -> Self {
        let seq = TEST_SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed);
        let socket_path = std::env::temp_dir().join(format!(
            "arkhe_cog_gate_sidecar_{}_{}.sock",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)
            .expect("deve vincular UnixListener para sidecar cognitivo controlado");

        let response_bytes = if include_acal_telemetry {
            let payload = serde_json::json!({
                "anchor": "NOMINAL_ACTIVE",
                "action": "MAINTAIN_STEADY_STATE",
                "saturation": 0.25,
                "goal": "VIABILITY",
                "prediction_error": 0.05,
                "horizon": 2,
                "acal_telemetry": {
                    "schema_version": "acal-ipc/v2",
                    "provenance": "in_memory_simulation",
                    "tau_status": "DERIVADO",
                    "modeling_scope": "ProcessDynamics",
                    "observation": {
                        "step_index": 0,
                        "competing_signals": [{
                            "signal_id": "sig-sidecar-0",
                            "label": "anchor",
                            "salience_bps": 7200,
                            "noise_level": 0.08
                        }],
                        "attended_focus_id": "sig-sidecar-0",
                        "actual_focus_share_bps": 7200,
                        "actual_competition_bps": 2100,
                        "actual_transition": "Acquire",
                        "first_order_task_succeeded": true
                    },
                    "self_report": {
                        "modeling_scope": "ProcessDynamics",
                        "reported_focus_id": "sig-sidecar-0",
                        "reported_focus_share_bps": 7200,
                        "reported_competition_bps": 2100,
                        "reported_transition": "Acquire",
                        "process_confidence_bps": 7900,
                        "schema_active": true,
                        "process_model_active": true,
                        "reported_dwell_steps": 1
                    },
                    "broadcast_event": {
                        "broadcast_id": "sig-sidecar-0",
                        "source_module": "controlled-unix-sidecar",
                        "salience_bps": 7200,
                        "noise_level": 0.08,
                        "effective_noise": 0.04,
                        "calibrated_confidence_bps": 7100,
                        "broadcast_active": true,
                        "metacognition_active": true
                    },
                    "focus_dwell_steps": 1,
                    "focus_transitions_tracked": 0
                }
            });
            format!(
                "{}\n",
                serde_json::to_string(&payload).expect("JSON válido")
            )
            .into_bytes()
        } else {
            let payload = serde_json::json!({
                "anchor": "NOMINAL_ACTIVE",
                "action": "MAINTAIN_STEADY_STATE",
                "saturation": 0.25,
                "goal": "VIABILITY",
                "prediction_error": 0.05,
                "horizon": 2
            });
            format!(
                "{}\n",
                serde_json::to_string(&payload).expect("JSON válido")
            )
            .into_bytes()
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut line = String::new();
                let read_ok = {
                    let mut reader = BufReader::new(&stream);
                    reader.read_line(&mut line).is_ok()
                };
                if !read_ok || line.trim().is_empty() {
                    continue;
                }
                let _ = stream.write_all(&response_bytes);
                let _ = stream.flush();
            }
        });

        Self {
            socket_path,
            stop,
            handle: Some(handle),
        }
    }

    fn bridge(&self) -> PythonCognitionBridge {
        PythonCognitionBridge::new(BridgeConfig {
            sidecar_socket: Some(self.socket_path.clone()),
            wall_timeout: Duration::from_secs(2),
            ..BridgeConfig::default()
        })
    }
}

impl Drop for ControlledUnixSidecar {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[test]
fn evaluate_cognitive_proposal_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();
    let sidecar = ControlledUnixSidecar::start_valid_v2();
    let bridge = sidecar.bridge();

    // Sem capacidade / métricas formais: ContainmentGate rejeita fail-closed.
    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let eval_denied =
        runtime_denied.evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { .. }
    ));

    // Com capacidade expirada: ContainmentGate rejeita fail-closed.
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
        AuthorizationDecision::Reject { .. }
    ));

    // Mesmo com proposta válida via IPC, ContainmentGate sem métricas formais/safety plane
    // permanece fail-closed (propostas cognitivas nunca carregam autoridade de execução).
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
        AuthorizationDecision::Reject { .. }
    ));
    assert!(!eval_allowed.proposal.fallback_used);
}

#[tokio::test]
async fn evaluate_cognitive_proposal_async_enforces_capability_gate_end_to_end() {
    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();
    let sidecar = ControlledUnixSidecar::start_valid_v2();

    let runtime_denied = Runtime {
        gate: ContainmentGate::new(AllowAll),
    };
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal_async(
            sidecar.bridge(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
        )
        .await;
    assert!(matches!(
        eval_denied.decision,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(!eval_denied.proposal.fallback_used);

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
        .evaluate_cognitive_proposal_async(sidecar.bridge(), intent, telemetry, policy)
        .await;
    assert!(matches!(
        eval_allowed.decision,
        AuthorizationDecision::Reject { .. }
    ));
    assert!(!eval_allowed.proposal.fallback_used);
}

#[cfg(feature = "cognition-full")]
#[tokio::test]
async fn evaluate_cognitive_proposal_async_persists_acal_state_and_rejects_malformed_ipc() {
    use arkhe_cognition_bridge::AcalSchemaError;
    use arkhe_metacognition::{AcalBenchmarkScenario, ControlTransition};
    use arkhe_runtime::acal_monitor::AcalMonitorService;
    use arkhe_runtime::server::build_acal_observation_summary;
    use std::time::{Duration, Instant};

    let bench_scenario = AcalBenchmarkScenario::canonical();
    bench_scenario
        .validate()
        .expect("contrato AcalBenchmarkScenario canônico deve ser válido");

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

    let sidecar = ControlledUnixSidecar::start_proposal_only();

    // 1. Duas chamadas consecutivas devem incrementar step_index monotonicamente e preservar previous_focus.
    let eval1 = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            sidecar.bridge(),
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
            sidecar.bridge(),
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
    let snap_started = Instant::now();
    let snap2 = monitor.snapshot();
    let snap_elapsed_us = snap_started.elapsed().as_micros() as u64;
    bench_scenario
        .observe_budget
        .check_latency_us(snap_elapsed_us, snap_elapsed_us)
        .expect("snapshot observacional ACAL deve respeitar o orçamento de latência do contrato");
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
    //    deve retornar Err(CognitionBridgeTransportError::ProtocolViolation(AcalSchemaError)) SEM mutar monitor.snapshot().
    let python_bin = resolve_python_bin();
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
        CognitionBridgeTransportError::ProtocolViolation(
            AcalSchemaError::InvalidProvenanceTau { .. }
        )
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
        CognitionBridgeTransportError::ProtocolViolation(
            AcalSchemaError::InvalidSchemaVersion { .. }
        )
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
    let sidecar = ControlledUnixSidecar::start_valid_v2();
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
        cognition_bridge: Some(sidecar.bridge()),
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        #[cfg(feature = "cognition-full")]
        cognitive_surface: None,
        #[cfg(feature = "cognition-full")]
        calibration: None,
        #[cfg(feature = "cognition-full")]
        cognition_orchestrator: None,
        trusted_evaluator_keys: std::collections::HashMap::new(),
        acal_monitor: Arc::clone(&monitor),
        agi_protocol_verifier: None,
    });

    assert_eq!(state.acal_snapshot().step_index, 0);
    assert_eq!(state.acal_snapshot().previous_focus, None);

    // 1ª avaliação assíncrona usando o AcalMonitorService compartilhado em LiveState.
    let eval_1 = state
        .runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            sidecar.bridge(),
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
            sidecar.bridge(),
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
            Some(sidecar.bridge()),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acal_monitor_concurrent_latency_budget_and_fail_closed_under_load() {
    use arkhe_cognition_bridge::{
        AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalProcessObservationIpc, AcalProvenance,
        AcalSchemaError, AcalSelfReportIpc, AcalTauLabel, AcalTelemetryIpc,
        ACAL_IPC_SCHEMA_VERSION,
    };
    use arkhe_runtime::acal_monitor::{
        AcalLatencyPercentiles, AcalMonitorPort, AcalMonitorService,
    };
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::sync::Barrier;

    let build_ipc =
        |schema_version: &str, tau_status: AcalTauLabel, focus_id: &str| AcalTelemetryIpc {
            schema_version: schema_version.into(),
            provenance: AcalProvenance::InMemorySimulation,
            tau_status,
            modeling_scope: "ProcessDynamics".into(),
            observation: AcalProcessObservationIpc {
                step_index: 0,
                competing_signals: vec![
                    AcalCompetingSignalIpc {
                        signal_id: focus_id.into(),
                        label: "anchor".into(),
                        salience_bps: 8_100,
                        noise_level: 0.09,
                    },
                    AcalCompetingSignalIpc {
                        signal_id: "sig-secondary".into(),
                        label: "goal".into(),
                        salience_bps: 3_600,
                        noise_level: 0.11,
                    },
                ],
                attended_focus_id: focus_id.into(),
                actual_focus_share_bps: 6_900,
                actual_competition_bps: 4_400,
                actual_transition: "Acquire".into(),
                first_order_task_succeeded: true,
            },
            self_report: AcalSelfReportIpc {
                modeling_scope: "ProcessDynamics".into(),
                reported_focus_id: Some(focus_id.into()),
                reported_focus_share_bps: 6_900,
                reported_competition_bps: 4_400,
                reported_transition: "Acquire".into(),
                process_confidence_bps: Some(7_600),
                schema_active: true,
                process_model_active: true,
                reported_dwell_steps: 1,
            },
            broadcast_event: AcalBroadcastEventIpc {
                broadcast_id: focus_id.into(),
                source_module: "arkhe-runtime-load-test".into(),
                salience_bps: 8_100,
                noise_level: 0.09,
                effective_noise: 0.05,
                calibrated_confidence_bps: Some(7_200),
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

    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let runtime = Arc::new(Runtime {
        gate: ContainmentGate::with_capability_gate(
            AllowAll,
            CapabilityGate {
                capabilities: vec![capability_for_intent(&intent, &policy, 2_000)],
            },
            EStopState::Nominal,
        ),
    });
    let monitor = Arc::new(AcalMonitorService::new());

    const WRITER_TASKS: usize = 4;
    const WRITER_ITERS: usize = 16;
    const READER_TASKS: usize = 4;
    const READER_ITERS: usize = 256;
    const ADVERSARIAL_TASKS: usize = 2;
    const ADVERSARIAL_ITERS: usize = 32;

    let barrier = Arc::new(Barrier::new(
        WRITER_TASKS + READER_TASKS + ADVERSARIAL_TASKS,
    ));

    // 1. Escritores concorrentes: alternam evaluate_cognitive_proposal_async_with_monitor e ingest_acal_telemetry.
    let sidecar = ControlledUnixSidecar::start_valid_v2();
    let mut writer_handles = Vec::with_capacity(WRITER_TASKS);
    for worker_idx in 0..WRITER_TASKS {
        let rt = Arc::clone(&runtime);
        let mon = Arc::clone(&monitor);
        let bar = Arc::clone(&barrier);
        let base_intent = intent.clone();
        let base_policy = policy.clone();
        let bridge_template = sidecar.bridge();
        let valid_ipc = build_ipc(
            ACAL_IPC_SCHEMA_VERSION,
            AcalTauLabel::Derivado,
            &format!("sig-worker-{worker_idx}"),
        );
        writer_handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(WRITER_ITERS);
            bar.wait().await;
            for iter in 0..WRITER_ITERS {
                let started = Instant::now();
                if iter % 2 == 0 {
                    let mut telemetry = sample_telemetry();
                    telemetry.cpu_usage = 20.0 + ((worker_idx * 7 + iter) % 50) as f64;
                    telemetry.network_latency = 10.0 + ((worker_idx * 5 + iter) % 40) as f64;
                    let eval = rt
                        .evaluate_cognitive_proposal_async_with_monitor(
                            bridge_template.clone(),
                            base_intent.clone(),
                            telemetry,
                            base_policy.clone(),
                            mon.as_ref(),
                        )
                        .await
                        .expect("avaliação cognitiva concorrente válida deve suceder");
                    assert!(matches!(
                        eval.decision,
                        AuthorizationDecision::Allow { .. } | AuthorizationDecision::Reject { .. }
                    ));
                } else {
                    mon.ingest_acal_telemetry(&valid_ipc)
                        .expect("ingestão ACAL IPC v2 concorrente válida deve suceder");
                }
                latencies_us.push(started.elapsed().as_micros() as u64);
            }
            latencies_us
        }));
    }

    // 2. Leitores concorrentes: exercitam snapshot() e snapshot_shared() sem bloquear escritas.
    let mut reader_handles = Vec::with_capacity(READER_TASKS);
    for _ in 0..READER_TASKS {
        let mon = Arc::clone(&monitor);
        let bar = Arc::clone(&barrier);
        reader_handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(READER_ITERS);
            let mut last_step = 0u64;
            let mut unexpected_ablations = 0usize;
            bar.wait().await;
            for iter in 0..READER_ITERS {
                let started = Instant::now();
                let snap = if iter % 2 == 0 {
                    mon.snapshot_shared()
                } else {
                    Arc::new(mon.snapshot())
                };
                latencies_us.push(started.elapsed().as_micros() as u64);

                assert_eq!(snap.monitoring_authority, "observational_only");
                assert!(
                    snap.step_index >= last_step,
                    "step_index deve ser monotônico entre leituras concorrentes ({} < {})",
                    snap.step_index,
                    last_step
                );
                last_step = snap.step_index;
                if !snap.schema_active
                    || !snap.process_model_active
                    || !snap.broadcast_active
                    || !snap.metacognition_active
                {
                    unexpected_ablations += 1;
                }
                if iter % 32 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            (latencies_us, unexpected_ablations)
        }));
    }

    // 3. Tarefas adversariais concorrentes: envelopes inválidos devem falhar fechado (100%) sem mutar estado.
    let mut adversarial_handles = Vec::with_capacity(ADVERSARIAL_TASKS);
    for _ in 0..ADVERSARIAL_TASKS {
        let mon = Arc::clone(&monitor);
        let bar = Arc::clone(&barrier);
        let v1_ipc = build_ipc("acal-ipc/v1", AcalTauLabel::Derivado, "sig-legacy");
        let unattested_confirmado =
            build_ipc(ACAL_IPC_SCHEMA_VERSION, AcalTauLabel::Confirmado, "sig-tau");
        adversarial_handles.push(tokio::spawn(async move {
            let mut rejected = 0usize;
            bar.wait().await;
            for iter in 0..ADVERSARIAL_ITERS {
                let res = if iter % 2 == 0 {
                    mon.ingest_acal_telemetry(&v1_ipc)
                } else {
                    mon.ingest_acal_telemetry(&unattested_confirmado)
                };
                match res {
                    Err(
                        AcalSchemaError::InvalidSchemaVersion { .. }
                        | AcalSchemaError::InvalidProvenanceTau { .. },
                    ) => {
                        rejected += 1;
                    }
                    other => {
                        panic!("envelope ACAL inválido deveria falhar fechado, obteve {other:?}")
                    }
                }
            }
            rejected
        }));
    }

    let mut observe_samples_us = Vec::with_capacity(WRITER_TASKS * WRITER_ITERS);
    for handle in writer_handles {
        observe_samples_us.extend(handle.await.expect("writer task não deve entrar em pânico"));
    }

    let mut snapshot_samples_us = Vec::with_capacity(READER_TASKS * READER_ITERS);
    let mut total_unexpected_ablations = 0usize;
    for handle in reader_handles {
        let (samples, ablations) = handle.await.expect("reader task não deve entrar em pânico");
        snapshot_samples_us.extend(samples);
        total_unexpected_ablations += ablations;
    }

    let mut total_rejected = 0usize;
    for handle in adversarial_handles {
        total_rejected += handle
            .await
            .expect("adversarial task não deve entrar em pânico");
    }

    let total_adversarial = ADVERSARIAL_TASKS * ADVERSARIAL_ITERS;
    let total_reads = READER_TASKS * READER_ITERS;
    let fail_closed_rejection_rate_bps = ((total_rejected * 10_000) / total_adversarial) as u16;
    let unexpected_ablation_rate_bps = ((total_unexpected_ablations * 10_000) / total_reads) as u16;

    let snap_pct = AcalLatencyPercentiles::from_samples_us(&snapshot_samples_us)
        .expect("amostras de snapshot não podem estar vazias");
    let obs_pct = AcalLatencyPercentiles::from_samples_us(&observe_samples_us)
        .expect("amostras de observação não podem estar vazias");

    // Validação via contrato AcalMonitorPort + AcalLatencyBudget.
    let port: &dyn AcalMonitorPort = monitor.as_ref();
    let budget = port.latency_budget();
    budget
        .validate_under_load(
            &snap_pct,
            &obs_pct,
            fail_closed_rejection_rate_bps,
            unexpected_ablation_rate_bps,
        )
        .unwrap_or_else(|err| {
            panic!(
                "orçamento de latência/fail-closed ACAL violado: {err} | snapshot={snap_pct:?} | observe={obs_pct:?}"
            )
        });

    // Contabilidade exata: apenas as 64 observações válidas mutaram o estado; 0 vazamentos das 64 rejeições.
    let final_snap = port.snapshot_shared();
    let expected_valid_writes = (WRITER_TASKS * WRITER_ITERS) as u64;
    assert_eq!(final_snap.step_index, expected_valid_writes);
    assert_eq!(final_snap.monitored_evaluations, expected_valid_writes);
    assert!(final_snap.previous_focus.is_some());
    assert!(final_snap.last_report.is_some());

    // Controles negativos do contrato AcalLatencyBudget (fail-closed contra regressões).
    assert!(
        budget
            .validate_under_load(&snap_pct, &obs_pct, 9_500, 0)
            .is_err(),
        "taxa de rejeição fail-closed abaixo de 100% deve violar o orçamento"
    );
    assert!(
        budget
            .validate_under_load(&snap_pct, &obs_pct, 10_000, 100)
            .is_err(),
        "ablação inesperada acima de 0 bps deve violar o orçamento"
    );
    let blown_snap = AcalLatencyPercentiles {
        sample_count: snap_pct.sample_count,
        p50_us: snap_pct.p50_us,
        p95_us: budget.max_snapshot_p95_us,
        p99_us: budget.max_snapshot_p99_us + 1,
    };
    assert!(
        budget
            .validate_under_load(&blown_snap, &obs_pct, 10_000, 0)
            .is_err(),
        "snapshot p99 acima do orçamento deve falhar fechado"
    );
}

#[tokio::test]
async fn bridge_fails_closed_on_real_serialization_and_timeout_errors() {
    use arkhe_cognition_bridge::{AcalSchemaError, AcalTauLabel};
    use arkhe_runtime::acal_monitor::AcalMonitorService;

    let intent = sample_intent(1_000);
    let policy = sample_policy();
    let telemetry = sample_telemetry();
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
    let initial_snapshot = monitor.snapshot();

    let python_bin = resolve_python_bin();
    let temp_dir = std::env::temp_dir().join(format!(
        "arkhe_cognition_bridge_fail_closed_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário de workers");

    // Worker 1: emite payload JSON/IPC truncado.
    std::fs::write(
        temp_dir.join("truncated_json_worker.py"),
        r#"import sys
_ = sys.stdin.read()
sys.stdout.write('{"anchor": "NOMINAL_ACTIVE", "action": "MAINTAIN_STEADY_STATE", "acal_telemetry": {"schema_version": "acal-ipc/v2"')
sys.stdout.flush()
"#,
    )
    .expect("deve escrever truncated_json_worker.py");

    // Worker 2: excede o wall_timeout configurado.
    std::fs::write(
        temp_dir.join("slow_timeout_worker.py"),
        r#"import sys, time
_ = sys.stdin.read()
time.sleep(2.0)
sys.stdout.write('{"anchor":"NOMINAL_ACTIVE","action":"MAINTAIN_STEADY_STATE","saturation":0.2,"goal":"VIABILITY","prediction_error":0.05,"horizon":1}')
sys.stdout.flush()
"#,
    )
    .expect("deve escrever slow_timeout_worker.py");

    // Worker 3: viola contrato acal-ipc/v2 (schema legado acal-ipc/v1).
    std::fs::write(
        temp_dir.join("legacy_v1_worker.py"),
        r#"import json, sys
_ = sys.stdin.read()
resp = {
    "anchor": "NOMINAL_ACTIVE",
    "action": "MAINTAIN_STEADY_STATE",
    "saturation": 0.25,
    "goal": "VIABILITY",
    "prediction_error": 0.05,
    "horizon": 2,
    "acal_telemetry": {
        "schema_version": "acal-ipc/v1",
        "provenance": "in_memory_simulation",
        "tau_status": "DERIVADO",
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": 0,
            "competing_signals": [{
                "signal_id": "sig-0",
                "label": "anchor",
                "salience_bps": 7000,
                "noise_level": 0.08
            }],
            "attended_focus_id": "sig-0",
            "actual_focus_share_bps": 7000,
            "actual_competition_bps": 2000,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-0",
            "reported_focus_share_bps": 7000,
            "reported_competition_bps": 2000,
            "reported_transition": "Acquire",
            "process_confidence_bps": 8000,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1
        },
        "broadcast_event": {
            "broadcast_id": "sig-0",
            "source_module": "legacy-worker",
            "salience_bps": 7000,
            "noise_level": 0.08,
            "effective_noise": 0.04,
            "calibrated_confidence_bps": 6500,
            "broadcast_active": True,
            "metacognition_active": True
        },
        "focus_dwell_steps": 1,
        "focus_transitions_tracked": 0
    }
}
sys.stdout.write(json.dumps(resp))
"#,
    )
    .expect("deve escrever legacy_v1_worker.py");

    // Worker 4: controle positivo acal-ipc/v2 válido (DERIVADO).
    std::fs::write(
        temp_dir.join("valid_v2_worker.py"),
        r#"import json, sys
_ = sys.stdin.read()
resp = {
    "anchor": "NOMINAL_ACTIVE",
    "action": "MAINTAIN_STEADY_STATE",
    "saturation": 0.25,
    "goal": "VIABILITY",
    "prediction_error": 0.05,
    "horizon": 2,
    "acal_telemetry": {
        "schema_version": "acal-ipc/v2",
        "provenance": "in_memory_simulation",
        "tau_status": "DERIVADO",
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": 0,
            "competing_signals": [{
                "signal_id": "sig-valid-0",
                "label": "anchor",
                "salience_bps": 7200,
                "noise_level": 0.08
            }],
            "attended_focus_id": "sig-valid-0",
            "actual_focus_share_bps": 7200,
            "actual_competition_bps": 2100,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-valid-0",
            "reported_focus_share_bps": 7200,
            "reported_competition_bps": 2100,
            "reported_transition": "Acquire",
            "process_confidence_bps": 7900,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1
        },
        "broadcast_event": {
            "broadcast_id": "sig-valid-0",
            "source_module": "valid-v2-worker",
            "salience_bps": 7200,
            "noise_level": 0.08,
            "effective_noise": 0.04,
            "calibrated_confidence_bps": 7100,
            "broadcast_active": True,
            "metacognition_active": True
        },
        "focus_dwell_steps": 1,
        "focus_transitions_tracked": 0
    }
}
sys.stdout.write(json.dumps(resp))
"#,
    )
    .expect("deve escrever valid_v2_worker.py");

    // 1. Payload JSON/IPC truncado -> CognitionBridgeTransportError::Serialization (sem fallback).
    let truncated_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: python_bin.clone(),
        runtime_dir: temp_dir.clone(),
        worker_module: "truncated_json_worker".into(),
        wall_timeout: Duration::from_secs(3),
        ..BridgeConfig::default()
    });
    let err_trunc = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            truncated_bridge.clone(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("payload JSON/IPC truncado deve falhar fechado sem fallback silencioso");
    assert!(
        err_trunc.is_serialization(),
        "erro esperado: Serialization, observado: {err_trunc:?}"
    );
    assert_eq!(
        monitor.snapshot(),
        initial_snapshot,
        "erro de serialização não pode mutar o AcalMonitorService"
    );
    let rejected_trunc = runtime
        .evaluate_cognitive_proposal_async(
            truncated_bridge,
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
        )
        .await;
    assert!(matches!(
        rejected_trunc.decision,
        AuthorizationDecision::Reject { ref reason } if reason.contains("fail-closed")
    ));
    assert!(rejected_trunc.acal_evaluation.is_none());
    assert!(rejected_trunc.proposal.acal_telemetry.is_none());

    // 2. Timeout real do processo controlado -> CognitionBridgeTransportError::Timeout (sem fallback).
    let timeout_limit = Duration::from_millis(120);
    let timeout_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: python_bin.clone(),
        runtime_dir: temp_dir.clone(),
        worker_module: "slow_timeout_worker".into(),
        wall_timeout: timeout_limit,
        ..BridgeConfig::default()
    });
    let err_timeout = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            timeout_bridge.clone(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("worker que excede wall_timeout deve falhar fechado com Timeout");
    assert!(
        matches!(err_timeout, CognitionBridgeTransportError::Timeout(d) if d == timeout_limit),
        "erro esperado: Timeout({timeout_limit:?}), observado: {err_timeout:?}"
    );
    assert_eq!(
        monitor.snapshot(),
        initial_snapshot,
        "timeout não pode mutar o AcalMonitorService"
    );
    let rejected_timeout =
        runtime.evaluate_cognitive_proposal(&timeout_bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        rejected_timeout.decision,
        AuthorizationDecision::Reject { ref reason } if reason.contains("fail-closed")
    ));
    assert!(rejected_timeout.acal_evaluation.is_none());

    // 3. Violação de protocolo acal-ipc/v2 -> CognitionBridgeTransportError::ProtocolViolation(AcalSchemaError).
    let legacy_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: python_bin.clone(),
        runtime_dir: temp_dir.clone(),
        worker_module: "legacy_v1_worker".into(),
        wall_timeout: Duration::from_secs(3),
        ..BridgeConfig::default()
    });
    let err_proto = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            legacy_bridge,
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("schema acal-ipc/v1 deve falhar fechado com ProtocolViolation");
    assert!(matches!(
        err_proto,
        CognitionBridgeTransportError::ProtocolViolation(
            AcalSchemaError::InvalidSchemaVersion { .. }
        )
    ));
    assert_eq!(monitor.snapshot(), initial_snapshot);

    // 4. Caminho de binário inexistente (antigo padrão permissivo fallback_bridge) -> Unavailable (fail-closed).
    let nonexistent_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: PathBuf::from("/nonexistent-cognition-bridge-binary"),
        wall_timeout: Duration::from_secs(1),
        ..BridgeConfig::default()
    });
    let err_unavail = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            nonexistent_bridge.clone(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("binário inexistente não pode mais mascarar falha via fallback silencioso");
    assert!(
        matches!(err_unavail, CognitionBridgeTransportError::Unavailable(_)),
        "erro esperado: Unavailable, observado: {err_unavail:?}"
    );
    assert_eq!(monitor.snapshot(), initial_snapshot);
    let rejected_unavail =
        runtime.evaluate_cognitive_proposal(&nonexistent_bridge, &intent, &telemetry, &policy);
    assert!(matches!(
        rejected_unavail.decision,
        AuthorizationDecision::Reject { ref reason } if reason.contains("fail-closed")
    ));

    // 5. Controle positivo real: worker acal-ipc/v2 válido (DERIVADO) ingere sem promover CONFIRMADO.
    let valid_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir: temp_dir.clone(),
        worker_module: "valid_v2_worker".into(),
        wall_timeout: Duration::from_secs(3),
        ..BridgeConfig::default()
    });
    let valid_eval = runtime
        .evaluate_cognitive_proposal_async_with_monitor(
            valid_bridge,
            intent,
            telemetry,
            policy,
            &monitor,
        )
        .await
        .expect("worker acal-ipc/v2 válido deve ser ingerido corretamente");
    let report = valid_eval
        .acal_evaluation
        .expect("relatório ACAL deve estar presente no controle positivo");
    assert_eq!(report.tau_status, AcalTauLabel::Derivado);
    assert_eq!(monitor.snapshot().step_index, 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}
