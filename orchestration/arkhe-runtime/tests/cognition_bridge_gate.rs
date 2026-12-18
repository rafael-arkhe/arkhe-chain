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
    let monitor_denied = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_denied)
        .expect("fallback cognitive evaluation must succeed");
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
    let monitor_expired = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_expired = runtime_expired
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_expired)
        .expect("fallback cognitive evaluation must succeed");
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
    let monitor_allowed = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_allowed = runtime_allowed
        .evaluate_cognitive_proposal(&bridge, &intent, &telemetry, &policy, &monitor_allowed)
        .expect("fallback cognitive evaluation must succeed");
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
    let monitor_denied = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_denied = runtime_denied
        .evaluate_cognitive_proposal_async(
            fallback_bridge(),
            intent.clone(),
            telemetry.clone(),
            policy.clone(),
            &monitor_denied,
        )
        .await
        .expect("fallback async evaluation must succeed");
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
    let monitor_allowed = arkhe_runtime::cognition_bridge::PersistentAcalMonitor::default();
    let eval_allowed = runtime_allowed
        .evaluate_cognitive_proposal_async(
            fallback_bridge(),
            intent,
            telemetry,
            policy,
            &monitor_allowed,
        )
        .await
        .expect("fallback async evaluation must succeed");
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
    use arkhe_runtime::cognition_bridge::PersistentAcalMonitor;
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
    let monitor = PersistentAcalMonitor::default();
    assert_eq!(monitor.step_index(), 0);
    assert_eq!(monitor.previous_focus(), None);

    // 1. Duas chamadas consecutivas devem incrementar step_index monotonicamente e preservar previous_focus.
    let eval1 = runtime
        .evaluate_cognitive_proposal_async(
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
    assert_eq!(monitor.step_index(), 1);
    let focus_after_first = monitor
        .previous_focus()
        .expect("previous_focus deve ser persistido após a primeira requisição");

    let eval2 = runtime
        .evaluate_cognitive_proposal_async(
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
    assert_eq!(monitor.step_index(), 2);
    assert!(monitor.previous_focus().is_some());
    assert_eq!(
        focus_after_first,
        eval1
            .acal_monitoring
            .attention_snapshot
            .schema_focus_id
            .unwrap()
    );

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
    //    deve retornar Err(AcalSchemaError) SEM mutar monitor.step_index() ou previous_focus().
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

    write_fake_worker("fake_confirmado_worker", "CONFIRMADO", "acal-ipc/v1");
    write_fake_worker("fake_bad_schema_worker", "DERIVADO", "acal-ipc/v0-invalid");

    let focus_before_err = monitor.previous_focus();
    let confirmed_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin: python_bin.clone(),
        runtime_dir: temp_dir.clone(),
        worker_module: "fake_confirmado_worker".into(),
        wall_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    });
    let err_confirmed = runtime
        .evaluate_cognitive_proposal_async(
            confirmed_bridge,
            intent.clone(),
            sample_telemetry(),
            policy.clone(),
            &monitor,
        )
        .await
        .expect_err("CONFIRMADO não atestado via IPC deve falhar fechado");
    assert_eq!(err_confirmed, AcalSchemaError::UnattestedConfirmedTau);
    assert_eq!(monitor.step_index(), 2);
    assert_eq!(monitor.previous_focus(), focus_before_err);

    let malformed_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir: temp_dir.clone(),
        worker_module: "fake_bad_schema_worker".into(),
        wall_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    });
    let err_malformed = runtime
        .evaluate_cognitive_proposal_async(
            malformed_bridge,
            intent,
            sample_telemetry(),
            policy,
            &monitor,
        )
        .await
        .expect_err("schema_version inválido via IPC deve falhar fechado");
    assert!(matches!(
        err_malformed,
        AcalSchemaError::InvalidSchemaVersion { .. }
    ));
    assert_eq!(monitor.step_index(), 2);
    assert_eq!(monitor.previous_focus(), focus_before_err);

    let _ = std::fs::remove_dir_all(&temp_dir);
}
