//! Teste E2E consumidor de métricas Prometheus ACAL no servidor HTTP do `arkhe-runtime`.
//!
//! Dispara avaliações válidas, payload inválido (`ACAL_SCHEMA_INVALID`) e ablação
//! de módulo cognitivo contra o router HTTP real de `arkhe-runtime`, verificando
//! a exportação e os valores das séries canônicas `arkhe_acal_*` em `GET /metrics`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::{
    policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore},
    PolicyBinding,
};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA, capability_for_intent, kill_switch_model::EStopState,
    ContainmentGate,
};
use arkhe_observability::{
    ACAL_ABLATION_MODULE_ACTIVE_METRIC, ACAL_CALIBRATION_ERROR_METRIC,
    ACAL_METACOGNITIVE_NOISE_METRIC, ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
    ACAL_TAU_DECISIONS_TOTAL_METRIC,
};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    policy::RuntimePolicyResolver,
    server::{build_router, LiveState},
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tower::ServiceExt;

const TEST_BEARER_TOKEN: &str = "acal-e2e-metrics-secret-token";
const TEST_ACTOR: &str = "cognitive-e2e-operator";

fn sample_intent(tag: &[u8], claimed_created_at: i64) -> WorkIntent {
    WorkIntent {
        requested_by: TEST_ACTOR.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:ACAL:METRICS:TARGET", tag),
        parameters_digest: Digest32::blake3(b"TEST:ACAL:METRICS:PARAMS", tag),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(tag),
        claimed_created_at,
    }
}

fn sample_telemetry(cpu_usage: f64) -> TelemetryInput {
    TelemetryInput {
        cpu_usage,
        network_latency: 18.0,
        active_connections: 6.0,
        memory_usage: 42.0,
        external_goal: Some("acal-metrics-e2e".into()),
        ..Default::default()
    }
}

fn build_test_policy(
    intents: &[WorkIntent],
) -> (PolicyBinding, ContainmentGate<RuntimePolicyResolver>) {
    let signer = SigningKey::from_bytes(&[0x5A; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("acal-metrics-test-key", signer.verifying_key().to_bytes())
        .expect("trust store deve aceitar chave de teste");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "acal-metrics-e2e-policy".into(),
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
        "acal-metrics-test-key",
        0,
        i64::MAX / 2,
        &signer,
    );
    let (resolver, policy) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, 100)
            .expect("bundle assinado de teste deve verificar");
    let capabilities = intents
        .iter()
        .map(|intent| capability_for_intent(intent, &policy, 2_000))
        .collect();
    let gate = ContainmentGate::with_capability_gate(
        resolver,
        CapabilityGate { capabilities },
        EStopState::Nominal,
    );
    (policy, gate)
}

fn build_state(
    bridge: PythonCognitionBridge,
    monitor: Arc<AcalMonitorService>,
    intents: &[WorkIntent],
) -> Arc<LiveState> {
    let (policy, gate) = build_test_policy(intents);
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_acal_metrics_test",
            "tenant-acal-metrics-e2e",
        )
        .expect("lazy PgWormGraph deve inicializar offline"),
    );
    Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token: TEST_BEARER_TOKEN.into(),
        actor: TEST_ACTOR.into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: Some(bridge),
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        calibration: None,
        cognition_orchestrator: None,
        acal_monitor: monitor,
    })
}

fn fallback_bridge() -> PythonCognitionBridge {
    let mut cfg = BridgeConfig::default();
    cfg.python_bin = PathBuf::from("/nonexistent-python-for-deterministic-fallback");
    PythonCognitionBridge::new(cfg)
}

fn find_metric_value(
    metrics_body: &str,
    metric_name: &str,
    required_labels: &[&str],
) -> Option<f64> {
    for line in metrics_body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !trimmed.starts_with(metric_name) {
            continue;
        }
        let rest = &trimmed[metric_name.len()..];
        if !rest.starts_with('{') && !rest.starts_with(' ') {
            continue;
        }
        if required_labels.iter().all(|label| trimmed.contains(label)) {
            if let Some(raw_val) = trimmed.split_whitespace().last() {
                if let Ok(val) = raw_val.parse::<f64>() {
                    return Some(val);
                }
            }
        }
    }
    None
}

async fn scrape_metrics(app: &axum::Router) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("requisição /metrics válida"),
        )
        .await
        .expect("router HTTP deve servir /metrics");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024)
        .await
        .expect("leitura do corpo /metrics");
    String::from_utf8(bytes.to_vec()).expect("UTF-8 válido em /metrics")
}

#[tokio::test]
async fn acal_runtime_exports_calibration_ablation_and_schema_invalid_metrics_on_prometheus_scrape()
{
    let valid_intent = sample_intent(b"acal-metrics-valid-1", 1_000);
    let invalid_intent = sample_intent(b"acal-metrics-invalid-1", 1_001);
    let intents = vec![valid_intent.clone(), invalid_intent.clone()];

    // 1. Dispara avaliação válida via POST /v1/work contra o servidor HTTP real.
    //    Mesmo sem PostgreSQL ativo, a avaliação ACAL e o registro de métricas ocorrem
    //    antes do commit em `PgWormGraph`.
    let monitor = Arc::new(AcalMonitorService::new());
    let valid_state = build_state(fallback_bridge(), Arc::clone(&monitor), &intents);
    let valid_app = build_router(valid_state);

    let valid_payload = json!({
        "intent": valid_intent,
        "telemetry": sample_telemetry(31.5),
    });
    let valid_resp = valid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(valid_payload.to_string()))
                .expect("requisição POST /v1/work válida"),
        )
        .await
        .expect("router HTTP deve responder ao POST /v1/work");
    assert!(
        matches!(
            valid_resp.status(),
            StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
        ),
        "status inesperado em avaliação válida: {}",
        valid_resp.status()
    );

    // Confirma via GET /v1/acal/snapshot que a avaliação observacional avançou no monitor.
    let snap_resp = valid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .body(Body::empty())
                .expect("requisição GET /v1/acal/snapshot válida"),
        )
        .await
        .expect("router HTTP deve servir /v1/acal/snapshot");
    assert_eq!(snap_resp.status(), StatusCode::OK);
    let snap_bytes = to_bytes(snap_resp.into_body(), 64 * 1024)
        .await
        .expect("leitura de /v1/acal/snapshot");
    let snap_json: Value = serde_json::from_slice(&snap_bytes).expect("JSON válido");
    assert_eq!(snap_json["step_index"], 1);

    // 2. Dispara payload ACAL inválido (`schema_version = acal-ipc/v1`) via POST /v1/work
    //    e confirma rejeição fail-closed `422 ACAL_SCHEMA_INVALID` com incremento de métrica.
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let temp_dir = std::env::temp_dir().join(format!(
        "arkhe_acal_metrics_e2e_worker_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário");

    let worker_script = r#"import json, sys
_ = sys.stdin.read()
resp = {
    "anchor": "NOMINAL_ACTIVE",
    "action": "MAINTAIN_STEADY_STATE",
    "saturation": 0.22,
    "goal": "VIABILITY",
    "prediction_error": 0.14,
    "horizon": 2,
    "acal_telemetry": {
        "schema_version": "acal-ipc/v1",
        "provenance": "in_memory_simulation",
        "tau_status": "DERIVADO",
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": 0,
            "competing_signals": [{
                "signal_id": "sig-bad-schema",
                "label": "anchor",
                "salience_bps": 7200,
                "noise_level": 0.18
            }],
            "attended_focus_id": "sig-bad-schema",
            "actual_focus_share_bps": 7400,
            "actual_competition_bps": 1800,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-bad-schema",
            "reported_focus_share_bps": 7300,
            "reported_competition_bps": 1800,
            "reported_transition": "Acquire",
            "process_confidence_bps": 8100,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1
        },
        "broadcast_event": {
            "broadcast_id": "sig-bad-schema",
            "source_module": "python_worker_fake",
            "salience_bps": 7200,
            "noise_level": 0.18,
            "effective_noise": 0.18,
            "calibrated_confidence_bps": 8200,
            "broadcast_active": True,
            "metacognition_active": True
        },
        "focus_dwell_steps": 1,
        "focus_transitions_tracked": 1
    }
}
sys.stdout.write(json.dumps(resp))
"#;
    std::fs::write(temp_dir.join("acal_bad_worker.py"), worker_script)
        .expect("deve gravar worker Python temporário");

    let bad_bridge = PythonCognitionBridge::new(BridgeConfig {
        python_bin,
        runtime_dir: temp_dir.clone(),
        worker_module: "acal_bad_worker".into(),
        wall_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    });
    let invalid_state = build_state(bad_bridge, Arc::clone(&monitor), &intents);
    let invalid_app = build_router(invalid_state);

    let invalid_payload = json!({
        "intent": invalid_intent,
        "telemetry": sample_telemetry(48.0),
    });
    let invalid_resp = invalid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(invalid_payload.to_string()))
                .expect("requisição POST /v1/work inválida"),
        )
        .await
        .expect("router HTTP deve rejeitar payload ACAL inválido");
    assert_eq!(invalid_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let err_bytes = to_bytes(invalid_resp.into_body(), 64 * 1024)
        .await
        .expect("leitura do erro 422");
    let err_json: Value = serde_json::from_slice(&err_bytes).expect("JSON de erro válido");
    assert_eq!(err_json["code"], "ACAL_SCHEMA_INVALID");

    // 3. Desativa um módulo de ablação (`metacognition`) no monitor compartilhado.
    assert!(
        monitor.lesion_metacognition(),
        "lesion_metacognition deve transicionar módulo de ativo (1) para inativo (0)"
    );

    // 4. Faz scrape em GET /metrics e verifica presença, valores e baixa cardinalidade.
    let metrics_body = scrape_metrics(&valid_app).await;

    let cal_err = find_metric_value(
        &metrics_body,
        ACAL_CALIBRATION_ERROR_METRIC,
        &[r#"service="arkhe-runtime""#],
    )
    .expect("arkhe_acal_calibration_error deve estar presente em GET /metrics");
    assert!(
        (0.0..=1.0).contains(&cal_err),
        "erro de calibração fora de [0.0, 1.0]: {cal_err}"
    );

    let noise = find_metric_value(
        &metrics_body,
        ACAL_METACOGNITIVE_NOISE_METRIC,
        &[r#"service="arkhe-runtime""#],
    )
    .expect("arkhe_acal_metacognitive_noise deve estar presente em GET /metrics");
    assert!(
        (0.0..=1.0).contains(&noise),
        "ruído metacognitivo fora de [0.0, 1.0]: {noise}"
    );

    let meta_active = find_metric_value(
        &metrics_body,
        ACAL_ABLATION_MODULE_ACTIVE_METRIC,
        &[r#"service="arkhe-runtime""#, r#"module="metacognition""#],
    )
    .expect("arkhe_acal_ablation_module_active{module=\"metacognition\"} deve estar presente");
    assert_eq!(
        meta_active, 0.0,
        "módulo metacognition lesionado deve exportar 0"
    );

    for active_mod in ["attention_schema", "process_self_model", "broadcast"] {
        let mod_label = format!(r#"module="{active_mod}""#);
        let val = find_metric_value(
            &metrics_body,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[r#"service="arkhe-runtime""#, &mod_label],
        )
        .unwrap_or_else(|| {
            panic!("arkhe_acal_ablation_module_active{{{mod_label}}} deve estar presente")
        });
        assert_eq!(val, 1.0, "módulo {active_mod} ativo deve exportar 1");
    }

    let rejections = find_metric_value(
        &metrics_body,
        ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
        &[
            r#"service="arkhe-runtime""#,
            r#"reason="invalid_schema_version""#,
        ],
    )
    .expect(
        "arkhe_acal_schema_rejections_total{reason=\"invalid_schema_version\"} deve estar presente",
    );
    assert!(
        rejections >= 1.0,
        "esperado >= 1 rejeição ACAL_SCHEMA_INVALID, observado {rejections}"
    );

    let tau_decisions = find_metric_value(
        &metrics_body,
        ACAL_TAU_DECISIONS_TOTAL_METRIC,
        &[r#"service="arkhe-runtime""#],
    )
    .expect("arkhe_acal_tau_decisions_total deve estar presente em GET /metrics");
    assert!(
        tau_decisions >= 1.0,
        "esperado >= 1 decisão tau registrada, observado {tau_decisions}"
    );

    // Garante ausência de vazamento de segredos ou alta cardinalidade nos rótulos.
    for forbidden in [
        TEST_BEARER_TOKEN,
        TEST_ACTOR,
        "sig-bad-schema",
        "acal-ipc/v1",
    ] {
        assert!(
            !metrics_body.contains(forbidden),
            "GET /metrics vazou token/identificador proibido: {forbidden}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}
