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

    // Valida exposição do snapshot observacional via rota HTTP em `server.rs`.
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
    let json: Value = serde_json::from_slice(&body).expect("JSON observacional válido");
    assert_eq!(json["step_index"], 2);
    assert_eq!(json["monitored_evaluations"], 2);
    assert!(json["previous_focus"].is_string());
    assert_eq!(json["monitoring_authority"], "observational_only");
}
