//! Teste E2E de exposição Prometheus (`GET /metrics`) para séries `arkhe_acal_*`
//! no `arkhe-runtime` após chamadas HTTP reais (`POST /v1/work` e `GET /v1/acal/snapshot`),
//! validando tanto as séries canônicas de SLO (`arkhe-observability`) quanto os contadores
//! e histogramas de telemetria ACAL, sem mocks que ocultem o recorder compartilhado.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arkhe_cognition_bridge::{BridgeConfig, PythonCognitionBridge, TelemetryInput};
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_gate::Gate as CapabilityGate;
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA, capability_for_intent, kill_switch_model::EStopState,
    ContainmentGate,
};
use arkhe_observability::{
    ACAL_ABLATION_MODULE_ACTIVE_METRIC, ACAL_CALIBRATION_ERROR_METRIC,
    ACAL_METACOGNITIVE_NOISE_METRIC, ACAL_MODULE_ATTR, ACAL_OOD_DISTANCE_METRIC,
    ACAL_OOD_HOLD_TOTAL_METRIC, ACAL_OTLP_METER_NAME, ACAL_OTLP_REQUIRED_ATTRIBUTES,
    ACAL_REASON_ATTR, ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC, ACAL_SERVICE_ATTR, ACAL_STATUS_ATTR,
    ACAL_TAU_DECISIONS_TOTAL_METRIC,
};
use arkhe_runtime::{
    acal_monitor::{
        AcalMonitorService, ACAL_SERVICE_LABEL, ERROR_CODE_ACAL_SCHEMA_INVALID, LABEL_ERROR_CODE,
        LABEL_MODULE, LABEL_REASON, LABEL_SERVICE, LABEL_TAU_STATUS, METRIC_ACAL_ABLATION_FLAG,
        METRIC_ACAL_CALIBRATION_ERROR_BPS, METRIC_ACAL_DERIVED_NOISE,
        METRIC_ACAL_EVALUATIONS_TOTAL, METRIC_ACAL_LESIONS_TOTAL,
        METRIC_ACAL_PROCESS_CONFIDENCE_BPS, METRIC_ACAL_SCHEMA_INVALID_TOTAL,
        METRIC_ACAL_STEP_INDEX, METRIC_ACAL_TAU_STATUS, MODULE_BROADCAST_ACTIVE,
        MODULE_METACOGNITION_ACTIVE, MODULE_PROCESS_MODEL_ACTIVE, MODULE_SCHEMA_ACTIVE,
    },
    http_auth::JtiReplayCache,
    policy::RuntimePolicyResolver,
    server::{build_router, LiveState},
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use opentelemetry::global;
use opentelemetry_sdk::metrics::{
    data::{AggregatedMetrics, MetricData},
    InMemoryMetricExporter, SdkMeterProvider,
};
use serde_json::{json, Value};
use tower::ServiceExt;

const TEST_BEARER_TOKEN: &str = "acal-metrics-e2e-bearer-token";
const TEST_ACTOR: &str = "cognitive-operator";

/// Serializa testes deste binário que compartilham o recorder global Prometheus e o MeterProvider OTLP.
fn metrics_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn sample_intent(nonce: &[u8], claimed_created_at: i64) -> WorkIntent {
    WorkIntent {
        requested_by: TEST_ACTOR.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:ACAL:METRICS:TARGET", nonce),
        parameters_digest: Digest32::blake3(b"TEST:ACAL:METRICS:PARAMS", nonce),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(nonce),
        claimed_created_at,
    }
}

fn sample_telemetry() -> TelemetryInput {
    TelemetryInput {
        cpu_usage: 24.0,
        network_latency: 14.0,
        active_connections: 6.0,
        memory_usage: 38.0,
        external_goal: Some("acal-metrics-e2e".into()),
        ..Default::default()
    }
}

fn write_acal_worker_with_prediction_error(
    dir: &Path,
    module_name: &str,
    schema_version: &str,
    tau_status: &str,
    actual_focus_share_bps: u16,
    reported_focus_share_bps: u16,
    prediction_error: f64,
) {
    let script = format!(
        r#"import json, sys
_ = sys.stdin.read()
resp = {{
    "anchor": "NOMINAL_ACTIVE",
    "action": "MAINTAIN_STEADY_STATE",
    "saturation": 0.20,
    "goal": "VIABILITY",
    "prediction_error": {prediction_error},
    "horizon": 2,
    "acal_telemetry": {{
        "schema_version": "{schema_version}",
        "provenance": "in_memory_simulation",
        "tau_status": "{tau_status}",
        "modeling_scope": "ProcessDynamics",
        "observation": {{
            "step_index": 0,
            "competing_signals": [{{
                "signal_id": "sig-primary",
                "label": "anchor",
                "salience_bps": 7500,
                "noise_level": 0.08
            }}],
            "attended_focus_id": "sig-primary",
            "actual_focus_share_bps": {actual_focus_share_bps},
            "actual_competition_bps": 1500,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True
        }},
        "self_report": {{
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": "sig-primary",
            "reported_focus_share_bps": {reported_focus_share_bps},
            "reported_competition_bps": 1500,
            "reported_transition": "Acquire",
            "process_confidence_bps": 8200,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1
        }},
        "broadcast_event": {{
            "broadcast_id": "sig-primary",
            "source_module": "acal-metrics-e2e-worker",
            "salience_bps": 7500,
            "noise_level": 0.08,
            "effective_noise": 0.04,
            "calibrated_confidence_bps": 6800,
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
    std::fs::write(dir.join(format!("{module_name}.py")), script)
        .expect("deve gravar worker Python temporário de teste ACAL");
}

fn write_acal_worker(
    dir: &Path,
    module_name: &str,
    schema_version: &str,
    tau_status: &str,
    actual_focus_share_bps: u16,
    reported_focus_share_bps: u16,
) {
    write_acal_worker_with_prediction_error(
        dir,
        module_name,
        schema_version,
        tau_status,
        actual_focus_share_bps,
        reported_focus_share_bps,
        0.04,
    );
}

fn build_live_state(
    intents: &[WorkIntent],
    bridge: PythonCognitionBridge,
    monitor: Arc<AcalMonitorService>,
) -> Arc<LiveState> {
    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("acal-metrics-key", signer.verifying_key().to_bytes())
        .expect("trust store deve aceitar chave de teste");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "acal-metrics-policy".into(),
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
        "acal-metrics-key",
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
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_test",
            "tenant-acal-metrics",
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
        jti_replay_cache: Arc::new(JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        calibration: None,
        cognition_orchestrator: None,
        #[cfg(feature = "cognition-full")]
        cognitive_surface: None,
        trusted_evaluator_keys: std::collections::HashMap::new(),
        acal_monitor: monitor,
        agi_protocol_verifier: None,
    })
}

async fn scrape_prometheus(app: &axum::Router) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .expect("requisição GET /metrics válida"),
        )
        .await
        .expect("scrape GET /metrics deve responder");
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 512 * 1024)
        .await
        .expect("corpo Prometheus deve ser legível");
    String::from_utf8(bytes.to_vec()).expect("saída Prometheus deve ser UTF-8 válida")
}

/// Busca o valor numérico de uma amostra Prometheus cujo nome e conjunto exato de
/// labels obrigatórios coincidem (independente da ordem dos labels na linha).
fn prometheus_sample_value(
    metrics_text: &str,
    metric_name: &str,
    required_labels: &[(&str, &str)],
) -> Option<f64> {
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix(metric_name) else {
            continue;
        };
        if let Some(after_brace) = rest.strip_prefix('{') {
            let Some((labels_str, value_part)) = after_brace.split_once('}') else {
                continue;
            };
            let matched_all = required_labels.iter().all(|(k, v)| {
                let needle = format!("{k}=\"{v}\"");
                labels_str.split(',').any(|pair| pair.trim() == needle)
            });
            if matched_all {
                if let Some(val_token) = value_part.split_whitespace().next() {
                    if let Ok(parsed) = val_token.parse::<f64>() {
                        return Some(parsed);
                    }
                }
            }
        } else if required_labels.is_empty() {
            if let Some(val_token) = rest.split_whitespace().next() {
                if let Ok(parsed) = val_token.parse::<f64>() {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

#[tokio::test]
async fn acal_runtime_exports_calibration_ablation_and_schema_invalid_metrics_on_prometheus_scrape()
{
    let _guard = metrics_test_lock().lock().await;
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let temp_dir =
        std::env::temp_dir().join(format!("arkhe_acal_metrics_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário");

    write_acal_worker(
        &temp_dir,
        "acal_valid_worker",
        "acal-ipc/v2",
        "DERIVADO",
        7_500,
        7_000,
    );
    write_acal_worker(
        &temp_dir,
        "acal_bad_version_worker",
        "acal-ipc/v1",
        "DERIVADO",
        7_500,
        7_500,
    );
    write_acal_worker(
        &temp_dir,
        "acal_bad_tau_worker",
        "acal-ipc/v2",
        "CONFIRMADO",
        7_500,
        7_500,
    );

    let intent_valid = sample_intent(b"acal-e2e-valid-1", 1_000);
    let intent_bad_version = sample_intent(b"acal-e2e-bad-ver-2", 1_001);
    let intent_bad_tau = sample_intent(b"acal-e2e-bad-tau-3", 1_002);
    let all_intents = vec![
        intent_valid.clone(),
        intent_bad_version.clone(),
        intent_bad_tau.clone(),
    ];

    let make_bridge = |module_name: &str| {
        PythonCognitionBridge::new(BridgeConfig {
            python_bin: python_bin.clone(),
            runtime_dir: temp_dir.clone(),
            worker_module: module_name.into(),
            wall_timeout: Duration::from_secs(5),
            ..BridgeConfig::default()
        })
    };

    // 1. Chamada HTTP real POST /v1/work com envelope acal-ipc/v2 válido.
    let monitor = Arc::new(AcalMonitorService::new());
    let valid_state = build_live_state(
        &all_intents,
        make_bridge("acal_valid_worker"),
        Arc::clone(&monitor),
    );
    let valid_app = build_router(valid_state);

    let work_body = serde_json::to_vec(&json!({
        "intent": intent_valid,
        "telemetry": sample_telemetry(),
    }))
    .expect("payload ProposedWork deve serializar");

    let work_resp = valid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(work_body))
                .expect("requisição POST /v1/work válida"),
        )
        .await
        .expect("POST /v1/work deve responder");
    // Em ambiente offline sem Postgres vivo, a persistência retorna 503 após a
    // avaliação cognitiva e emissão das métricas ACAL; jamais deve ser 422.
    assert_ne!(
        work_resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "envelope acal-ipc/v2 válido não pode ser rejeitado como ACAL_SCHEMA_INVALID"
    );

    let metrics_after_valid = scrape_prometheus(&valid_app).await;

    let eval_count = prometheus_sample_value(
        &metrics_after_valid,
        METRIC_ACAL_EVALUATIONS_TOTAL,
        &[
            (LABEL_SERVICE, ACAL_SERVICE_LABEL),
            (LABEL_TAU_STATUS, "DERIVADO"),
        ],
    )
    .unwrap_or_else(|| {
        panic!(
            "esperava métrica {METRIC_ACAL_EVALUATIONS_TOTAL} em /metrics:\n{metrics_after_valid}"
        )
    });
    assert!(
        eval_count >= 1.0,
        "arkhe_acal_evaluations_total{{tau_status=\"DERIVADO\"}} deve ser >= 1, obtido {eval_count}"
    );

    assert_eq!(
        prometheus_sample_value(
            &metrics_after_valid,
            METRIC_ACAL_TAU_STATUS,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_TAU_STATUS, "DERIVADO"),
            ],
        ),
        Some(1.0),
        "arkhe_acal_tau_status deve marcar DERIVADO=1:\n{metrics_after_valid}"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_valid,
            METRIC_ACAL_TAU_STATUS,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_TAU_STATUS, "CONFIRMADO"),
            ],
        ),
        Some(0.0),
        "arkhe_acal_tau_status deve marcar CONFIRMADO=0"
    );

    let calib_count = prometheus_sample_value(
        &metrics_after_valid,
        &format!("{METRIC_ACAL_CALIBRATION_ERROR_BPS}_count"),
        &[
            (LABEL_SERVICE, ACAL_SERVICE_LABEL),
            (LABEL_TAU_STATUS, "DERIVADO"),
        ],
    )
    .unwrap_or_else(|| {
        panic!(
            "esperava histograma {METRIC_ACAL_CALIBRATION_ERROR_BPS}_count em /metrics:\n{metrics_after_valid}"
        )
    });
    assert!(calib_count >= 1.0);

    let noise_count = prometheus_sample_value(
        &metrics_after_valid,
        &format!("{METRIC_ACAL_DERIVED_NOISE}_count"),
        &[
            (LABEL_SERVICE, ACAL_SERVICE_LABEL),
            (LABEL_TAU_STATUS, "DERIVADO"),
        ],
    )
    .unwrap_or_else(|| {
        panic!(
            "esperava histograma {METRIC_ACAL_DERIVED_NOISE}_count em /metrics:\n{metrics_after_valid}"
        )
    });
    assert!(noise_count >= 1.0);

    // Séries canônicas de SLO de `arkhe-observability`.
    let cal_err = prometheus_sample_value(
        &metrics_after_valid,
        ACAL_CALIBRATION_ERROR_METRIC,
        &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
    )
    .expect("arkhe_acal_calibration_error deve estar presente em GET /metrics");
    assert!(
        (0.0..=1.0).contains(&cal_err),
        "erro de calibração fora de [0.0, 1.0]: {cal_err}"
    );

    let noise = prometheus_sample_value(
        &metrics_after_valid,
        ACAL_METACOGNITIVE_NOISE_METRIC,
        &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
    )
    .expect("arkhe_acal_metacognitive_noise deve estar presente em GET /metrics");
    assert!(
        (0.0..=1.0).contains(&noise),
        "ruído metacognitivo fora de [0.0, 1.0]: {noise}"
    );

    let tau_decisions = prometheus_sample_value(
        &metrics_after_valid,
        ACAL_TAU_DECISIONS_TOTAL_METRIC,
        &[(LABEL_SERVICE, ACAL_SERVICE_LABEL), ("status", "DERIVADO")],
    )
    .expect(
        "arkhe_acal_tau_decisions_total{status=\"DERIVADO\"} deve estar presente em GET /metrics",
    );
    assert!(
        tau_decisions >= 1.0,
        "esperado >= 1 decisão tau DERIVADO registrada, observado {tau_decisions}"
    );

    assert!(
        prometheus_sample_value(
            &metrics_after_valid,
            METRIC_ACAL_PROCESS_CONFIDENCE_BPS,
            &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
        )
        .is_some(),
        "esperava gauge {METRIC_ACAL_PROCESS_CONFIDENCE_BPS} em /metrics"
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_valid,
            METRIC_ACAL_STEP_INDEX,
            &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
        )
        .unwrap_or(0.0)
            >= 1.0,
        "arkhe_acal_step_index deve avançar para >= 1"
    );

    for module in [
        MODULE_SCHEMA_ACTIVE,
        MODULE_PROCESS_MODEL_ACTIVE,
        MODULE_BROADCAST_ACTIVE,
        MODULE_METACOGNITION_ACTIVE,
    ] {
        assert_eq!(
            prometheus_sample_value(
                &metrics_after_valid,
                METRIC_ACAL_ABLATION_FLAG,
                &[(LABEL_SERVICE, ACAL_SERVICE_LABEL), (LABEL_MODULE, module)],
            ),
            Some(1.0),
            "módulo {module} deve iniciar ativo (=1) em /metrics"
        );
    }
    for canonical_mod in [
        "attention_schema",
        "process_self_model",
        "broadcast",
        "metacognition",
    ] {
        assert_eq!(
            prometheus_sample_value(
                &metrics_after_valid,
                ACAL_ABLATION_MODULE_ACTIVE_METRIC,
                &[
                    (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                    (LABEL_MODULE, canonical_mod),
                ],
            ),
            Some(1.0),
            "módulo canônico {canonical_mod} deve iniciar ativo (=1) em /metrics"
        );
    }

    // 2. Aplica ablações reais e confirma via GET /v1/acal/snapshot + GET /metrics.
    assert!(monitor.lesion_attention_schema());
    assert!(monitor.lesion_metacognition());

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
        .expect("GET /v1/acal/snapshot deve responder");
    assert_eq!(snap_resp.status(), StatusCode::OK);
    let snap_json: Value = serde_json::from_slice(
        &to_bytes(snap_resp.into_body(), 64 * 1024)
            .await
            .expect("corpo snapshot deve ser legível"),
    )
    .expect("snapshot deve ser JSON válido");
    assert_eq!(snap_json["schema_active"], json!(false));
    assert_eq!(snap_json["metacognition_active"], json!(false));
    assert_eq!(snap_json["broadcast_active"], json!(true));
    assert_eq!(snap_json["process_model_active"], json!(true));

    let metrics_after_lesion = scrape_prometheus(&valid_app).await;
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            METRIC_ACAL_ABLATION_FLAG,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, MODULE_SCHEMA_ACTIVE),
            ],
        ),
        Some(0.0),
        "schema_active deve refletir 0 após lesão AST:\n{metrics_after_lesion}"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            METRIC_ACAL_ABLATION_FLAG,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, MODULE_METACOGNITION_ACTIVE),
            ],
        ),
        Some(0.0),
        "metacognition_active deve refletir 0 após lesão HOT:\n{metrics_after_lesion}"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            METRIC_ACAL_ABLATION_FLAG,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, MODULE_BROADCAST_ACTIVE),
            ],
        ),
        Some(1.0)
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, "attention_schema"),
            ],
        ),
        Some(0.0),
        "arkhe_acal_ablation_module_active{{module=\"attention_schema\"}} deve refletir 0 após lesão AST"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, "metacognition"),
            ],
        ),
        Some(0.0),
        "arkhe_acal_ablation_module_active{{module=\"metacognition\"}} deve refletir 0 após lesão HOT"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, "broadcast"),
            ],
        ),
        Some(1.0)
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_after_lesion,
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, "process_self_model"),
            ],
        ),
        Some(1.0)
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_lesion,
            METRIC_ACAL_LESIONS_TOTAL,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, MODULE_SCHEMA_ACTIVE),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_lesion,
            METRIC_ACAL_LESIONS_TOTAL,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_MODULE, MODULE_METACOGNITION_ACTIVE),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0
    );

    // 3. Rejeições HTTP fail-closed ACAL_SCHEMA_INVALID (versão v1 + CONFIRMADO não atestado).
    let bad_version_app = build_router(build_live_state(
        &all_intents,
        make_bridge("acal_bad_version_worker"),
        Arc::new(AcalMonitorService::new()),
    ));
    let bad_ver_resp = bad_version_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_bad_version,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work (v1) deve responder");
    assert_eq!(bad_ver_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_ver_json: Value =
        serde_json::from_slice(&to_bytes(bad_ver_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(bad_ver_json["code"], json!("ACAL_SCHEMA_INVALID"));

    let bad_tau_app = build_router(build_live_state(
        &all_intents,
        make_bridge("acal_bad_tau_worker"),
        Arc::new(AcalMonitorService::new()),
    ));
    let bad_tau_resp = bad_tau_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_bad_tau,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work (CONFIRMADO não atestado) deve responder");
    assert_eq!(bad_tau_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_tau_json: Value =
        serde_json::from_slice(&to_bytes(bad_tau_resp.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(bad_tau_json["code"], json!("ACAL_SCHEMA_INVALID"));

    let metrics_after_rejections = scrape_prometheus(&bad_tau_app).await;
    assert!(
        prometheus_sample_value(
            &metrics_after_rejections,
            METRIC_ACAL_SCHEMA_INVALID_TOTAL,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_ERROR_CODE, ERROR_CODE_ACAL_SCHEMA_INVALID),
                (LABEL_REASON, "invalid_schema_version"),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0,
        "esperava arkhe_acal_schema_invalid_total com reason=\"invalid_schema_version\":\n{metrics_after_rejections}"
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_rejections,
            METRIC_ACAL_SCHEMA_INVALID_TOTAL,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_ERROR_CODE, ERROR_CODE_ACAL_SCHEMA_INVALID),
                (LABEL_REASON, "invalid_provenance_tau"),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0,
        "esperava arkhe_acal_schema_invalid_total com reason=\"invalid_provenance_tau\":\n{metrics_after_rejections}"
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_rejections,
            ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_REASON, "invalid_schema_version"),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0,
        "esperava arkhe_acal_schema_rejections_total com reason=\"invalid_schema_version\":\n{metrics_after_rejections}"
    );
    assert!(
        prometheus_sample_value(
            &metrics_after_rejections,
            ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_REASON, "invalid_provenance_tau"),
            ],
        )
        .unwrap_or(0.0)
            >= 1.0,
        "esperava arkhe_acal_schema_rejections_total com reason=\"invalid_provenance_tau\":\n{metrics_after_rejections}"
    );

    // Garante ausência de vazamento de segredos ou alta cardinalidade nos rótulos.
    for forbidden in [TEST_BEARER_TOKEN, TEST_ACTOR, "sig-primary", "acal-ipc/v1"] {
        assert!(
            !metrics_after_rejections.contains(forbidden),
            "GET /metrics vazou token/identificador proibido: {forbidden}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn acal_metrics_exported_via_otlp_meter_match_slo_rules() {
    let _guard = metrics_test_lock().lock().await;
    let metric_exporter = InMemoryMetricExporter::default();
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter.clone())
        .build();
    global::set_meter_provider(meter_provider.clone());

    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let temp_dir = std::env::temp_dir().join(format!(
        "arkhe_acal_metrics_otlp_e2e_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário OTLP");

    write_acal_worker(
        &temp_dir,
        "acal_otlp_valid_worker",
        "acal-ipc/v2",
        "DERIVADO",
        7_500,
        7_000,
    );
    write_acal_worker(
        &temp_dir,
        "acal_otlp_bad_version_worker",
        "acal-ipc/v1",
        "DERIVADO",
        7_500,
        7_500,
    );
    write_acal_worker(
        &temp_dir,
        "acal_otlp_bad_tau_worker",
        "acal-ipc/v2",
        "CONFIRMADO",
        7_500,
        7_500,
    );

    let intent_valid = sample_intent(b"acal-otlp-e2e-valid-1", 2_000);
    let intent_bad_version = sample_intent(b"acal-otlp-e2e-bad-ver-2", 2_001);
    let intent_bad_tau = sample_intent(b"acal-otlp-e2e-bad-tau-3", 2_002);
    let all_intents = vec![
        intent_valid.clone(),
        intent_bad_version.clone(),
        intent_bad_tau.clone(),
    ];

    let make_bridge = |module_name: &str| {
        PythonCognitionBridge::new(BridgeConfig {
            python_bin: python_bin.clone(),
            runtime_dir: temp_dir.clone(),
            worker_module: module_name.into(),
            wall_timeout: Duration::from_secs(5),
            ..BridgeConfig::default()
        })
    };

    // 1. Execução real POST /v1/work com envelope acal-ipc/v2 válido.
    let monitor = Arc::new(AcalMonitorService::new());
    let valid_app = build_router(build_live_state(
        &all_intents,
        make_bridge("acal_otlp_valid_worker"),
        Arc::clone(&monitor),
    ));
    let work_resp = valid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_valid,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work válido deve responder");
    assert_ne!(work_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Lesões reais nos módulos AST e HOT.
    assert!(monitor.lesion_attention_schema());
    assert!(monitor.lesion_metacognition());

    // 3. Rejeições fail-closed ACAL_SCHEMA_INVALID (versão v1 + CONFIRMADO não atestado).
    let bad_version_app = build_router(build_live_state(
        &all_intents,
        make_bridge("acal_otlp_bad_version_worker"),
        Arc::clone(&monitor),
    ));
    let bad_ver_resp = bad_version_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_bad_version,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work (v1) deve responder");
    assert_eq!(bad_ver_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let bad_tau_app = build_router(build_live_state(
        &all_intents,
        make_bridge("acal_otlp_bad_tau_worker"),
        Arc::clone(&monitor),
    ));
    let bad_tau_resp = bad_tau_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_bad_tau,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work (CONFIRMADO) deve responder");
    assert_eq!(bad_tau_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Flush do MeterProvider OTLP e inspeção estruturada das 5 séries arkhe_acal_*.
    meter_provider
        .force_flush()
        .expect("force_flush do SdkMeterProvider deve concluir");
    let finished = metric_exporter
        .get_finished_metrics()
        .expect("InMemoryMetricExporter deve retornar métricas coletadas");

    let mut f64_gauges: std::collections::BTreeMap<(String, Vec<(String, String)>), f64> =
        std::collections::BTreeMap::new();
    let mut u64_counters: std::collections::BTreeMap<(String, Vec<(String, String)>), u64> =
        std::collections::BTreeMap::new();

    for rm in &finished {
        for sm in rm.scope_metrics() {
            if sm.scope().name() != ACAL_OTLP_METER_NAME {
                continue;
            }
            for metric in sm.metrics() {
                let name = metric.name().to_string();
                match metric.data() {
                    AggregatedMetrics::F64(MetricData::Gauge(gauge)) => {
                        for dp in gauge.data_points() {
                            let mut attrs: Vec<(String, String)> = dp
                                .attributes()
                                .map(|kv| {
                                    (kv.key.as_str().to_string(), kv.value.as_str().to_string())
                                })
                                .collect();
                            attrs.sort();
                            f64_gauges.insert((name.clone(), attrs), dp.value());
                        }
                    }
                    AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                        assert!(
                            sum.is_monotonic(),
                            "contador OTLP {name} deve ser monotônico para exportação Prometheus"
                        );
                        for dp in sum.data_points() {
                            let mut attrs: Vec<(String, String)> = dp
                                .attributes()
                                .map(|kv| {
                                    (kv.key.as_str().to_string(), kv.value.as_str().to_string())
                                })
                                .collect();
                            attrs.sort();
                            let entry = u64_counters.entry((name.clone(), attrs)).or_insert(0);
                            *entry = (*entry).max(dp.value());
                        }
                    }
                    other => {
                        panic!("agregação OTLP inesperada para {name}: {other:?}");
                    }
                }
            }
        }
    }

    let lookup_gauge = |metric: &str, labels: &[(&str, &str)]| -> Option<f64> {
        let mut attrs: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        attrs.sort();
        f64_gauges.get(&(metric.to_string(), attrs)).copied()
    };
    let lookup_counter = |metric: &str, labels: &[(&str, &str)]| -> Option<u64> {
        let mut attrs: Vec<(String, String)> = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        attrs.sort();
        u64_counters.get(&(metric.to_string(), attrs)).copied()
    };

    let cal_err = lookup_gauge(
        ACAL_CALIBRATION_ERROR_METRIC,
        &[(ACAL_SERVICE_ATTR, ACAL_SERVICE_LABEL)],
    )
    .unwrap_or_else(|| {
        panic!("ausente no exporter OTLP: {ACAL_CALIBRATION_ERROR_METRIC}; gauges={f64_gauges:?}")
    });
    assert!(
        (0.0..=1.0).contains(&cal_err),
        "arkhe_acal_calibration_error fora de [0.0, 1.0]: {cal_err}"
    );

    let noise = lookup_gauge(
        ACAL_METACOGNITIVE_NOISE_METRIC,
        &[(ACAL_SERVICE_ATTR, ACAL_SERVICE_LABEL)],
    )
    .unwrap_or_else(|| {
        panic!("ausente no exporter OTLP: {ACAL_METACOGNITIVE_NOISE_METRIC}; gauges={f64_gauges:?}")
    });
    assert!(
        (0.0..=1.0).contains(&noise),
        "arkhe_acal_metacognitive_noise fora de [0.0, 1.0]: {noise}"
    );

    for (module, expected_value) in [
        ("attention_schema", 0.0),
        ("metacognition", 0.0),
        ("broadcast", 1.0),
        ("process_self_model", 1.0),
    ] {
        let actual = lookup_gauge(
            ACAL_ABLATION_MODULE_ACTIVE_METRIC,
            &[
                (ACAL_SERVICE_ATTR, ACAL_SERVICE_LABEL),
                (ACAL_MODULE_ATTR, module),
            ],
        )
        .unwrap_or_else(|| {
            panic!(
                "ausente no exporter OTLP: {ACAL_ABLATION_MODULE_ACTIVE_METRIC}{{module=\"{module}\"}}; gauges={f64_gauges:?}"
            )
        });
        assert_eq!(
            actual, expected_value,
            "valor divergente em {ACAL_ABLATION_MODULE_ACTIVE_METRIC}{{module=\"{module}\"}}"
        );
    }

    for reason in ["invalid_schema_version", "invalid_provenance_tau"] {
        let count = lookup_counter(
            ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
            &[
                (ACAL_SERVICE_ATTR, ACAL_SERVICE_LABEL),
                (ACAL_REASON_ATTR, reason),
            ],
        )
        .unwrap_or_else(|| {
            panic!(
                "ausente no exporter OTLP: {ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC}{{reason=\"{reason}\"}}; counters={u64_counters:?}"
            )
        });
        assert!(
            count >= 1,
            "esperava >= 1 em {ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC}{{reason=\"{reason}\"}}"
        );
    }

    let tau_count = lookup_counter(
        ACAL_TAU_DECISIONS_TOTAL_METRIC,
        &[
            (ACAL_SERVICE_ATTR, ACAL_SERVICE_LABEL),
            (ACAL_STATUS_ATTR, "DERIVADO"),
        ],
    )
    .unwrap_or_else(|| {
        panic!(
            "ausente no exporter OTLP: {ACAL_TAU_DECISIONS_TOTAL_METRIC}{{status=\"DERIVADO\"}}; counters={u64_counters:?}"
        )
    });
    assert!(tau_count >= 1);

    // 5. Confirma que não houve vazamento de alta cardinalidade / segredos no payload OTLP.
    let otlp_debug = format!("{finished:?}");
    for forbidden in [TEST_BEARER_TOKEN, TEST_ACTOR, "sig-primary", "acal-ipc/v1"] {
        assert!(
            !otlp_debug.contains(forbidden),
            "exporter OTLP vazou token/identificador proibido: {forbidden}"
        );
    }

    // 6. Valida paridade 1:1 com ops/prometheus/otel-collector.yaml e ops/prometheus/slo-rules.yml.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("deve resolver raiz do workspace arkhe-chain")
        .to_path_buf();

    let otel_collector_yaml =
        std::fs::read_to_string(repo_root.join("ops/prometheus/otel-collector.yaml"))
            .expect("deve ler ops/prometheus/otel-collector.yaml");
    for required_attr in ACAL_OTLP_REQUIRED_ATTRIBUTES {
        let delete_stmt = format!("delete_key(attributes, \"{required_attr}\")");
        assert!(
            !otel_collector_yaml.contains(&delete_stmt),
            "transform/drop_high_cardinality_metrics não pode remover o atributo ACAL `{required_attr}`"
        );
    }

    let slo_rules_yml = std::fs::read_to_string(repo_root.join("ops/prometheus/slo-rules.yml"))
        .expect("deve ler ops/prometheus/slo-rules.yml");
    for slo_metric in [
        ACAL_CALIBRATION_ERROR_METRIC,
        ACAL_METACOGNITIVE_NOISE_METRIC,
        ACAL_ABLATION_MODULE_ACTIVE_METRIC,
        ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
    ] {
        assert!(
            slo_rules_yml.contains(slo_metric),
            "ops/prometheus/slo-rules.yml deve referenciar `{slo_metric}`"
        );
    }

    meter_provider
        .shutdown()
        .expect("shutdown do SdkMeterProvider deve concluir");
    let _ = std::fs::remove_dir_all(&temp_dir);
}

/// Extrai os blocos YAML de cada job sob `scrape_configs:` em `prometheus.yml`.
fn parse_prometheus_scrape_jobs(
    prometheus_yaml: &str,
) -> std::collections::BTreeMap<String, String> {
    let mut jobs = std::collections::BTreeMap::<String, Vec<String>>::new();
    let mut in_scrape_configs = false;
    let mut current_job: Option<String> = None;

    for raw_line in prometheus_yaml.lines() {
        let line = raw_line.trim_end_matches('\r');
        let without_comment = line.split('#').next().unwrap_or("");
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = without_comment.len() - without_comment.trim_start_matches(' ').len();
        if indent == 0 {
            in_scrape_configs = trimmed == "scrape_configs:";
            current_job = None;
            continue;
        }
        if !in_scrape_configs {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- job_name:") {
            let name = rest.trim().trim_matches(&['"', '\''][..]).to_string();
            current_job = Some(name.clone());
            jobs.entry(name)
                .or_default()
                .push(without_comment.to_string());
        } else if let Some(ref name) = current_job {
            jobs.entry(name.clone())
                .or_default()
                .push(without_comment.to_string());
        }
    }

    jobs.into_iter()
        .map(|(k, lines)| (k, lines.join("\n")))
        .collect()
}

/// Extrai todos os identificadores `arkhe_acal_*` referenciados no grupo
/// `arkhe_acal_slo_rules` de `ops/prometheus/slo-rules.yml`.
fn extract_acal_slo_metrics(slo_rules_yaml: &str) -> BTreeSet<String> {
    let mut in_acal_group = false;
    let mut acal_block = String::new();

    for raw_line in slo_rules_yaml.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- name:") {
            let group_name = rest.trim().trim_matches(&['"', '\''][..]);
            if group_name == "arkhe_acal_slo_rules" {
                in_acal_group = true;
                continue;
            } else if in_acal_group {
                break;
            }
        }
        if in_acal_group {
            acal_block.push_str(line);
            acal_block.push('\n');
        }
    }

    let mut metrics = BTreeSet::new();
    let bytes = acal_block.as_bytes();
    let prefix = b"arkhe_acal_";
    let mut idx = 0;
    while idx + prefix.len() <= bytes.len() {
        if &bytes[idx..idx + prefix.len()] == prefix {
            let prev_is_ident =
                idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            if !prev_is_ident {
                let mut end = idx + prefix.len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                metrics.insert(acal_block[idx..end].to_string());
                idx = end;
                continue;
            }
        }
        idx += 1;
    }
    metrics
}

#[tokio::test]
async fn prometheus_live_config_scrapes_runtime_acal_metrics() {
    let _guard = metrics_test_lock().lock().await;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("CARGO_MANIFEST_DIR deve estar em orchestration/arkhe-runtime")
        .to_path_buf();

    let prom_path = repo_root.join("ops/prometheus/prometheus.yml");
    let slo_path = repo_root.join("ops/prometheus/slo-rules.yml");
    let prom_yaml = std::fs::read_to_string(&prom_path)
        .expect("ops/prometheus/prometheus.yml deve existir e ser legível");
    let slo_yaml = std::fs::read_to_string(&slo_path)
        .expect("ops/prometheus/slo-rules.yml deve existir e ser legível");

    // 1. Valida que ops/prometheus/prometheus.yml declara scrape ativo para runtime:8080
    //    e mcp:8787 em /metrics preservando honor_labels: true.
    let jobs = parse_prometheus_scrape_jobs(&prom_yaml);
    let runtime_job = jobs.get("arkhe-runtime").expect(
        "ops/prometheus/prometheus.yml deve declarar scrape job `arkhe-runtime` apontando para runtime:8080",
    );
    assert!(
        runtime_job.contains("runtime:8080"),
        "job `arkhe-runtime` deve coletar target `runtime:8080`:\n{runtime_job}"
    );
    assert!(
        runtime_job
            .lines()
            .any(|l| l.trim() == "honor_labels: true"),
        "job `arkhe-runtime` deve preservar `honor_labels: true` para manter service=\"arkhe-runtime\":\n{runtime_job}"
    );
    assert!(
        !runtime_job.contains("metrics_path:")
            || runtime_job
                .lines()
                .any(|l| l.trim() == "metrics_path: /metrics"),
        "job `arkhe-runtime` deve apontar para `/metrics`:\n{runtime_job}"
    );

    let mcp_job = jobs.get("arkhe-provenance-mcp").expect(
        "ops/prometheus/prometheus.yml deve declarar scrape job `arkhe-provenance-mcp` apontando para mcp:8787",
    );
    assert!(
        mcp_job.contains("mcp:8787"),
        "job `arkhe-provenance-mcp` deve coletar target `mcp:8787`:\n{mcp_job}"
    );
    assert!(
        mcp_job.lines().any(|l| l.trim() == "honor_labels: true"),
        "job `arkhe-provenance-mcp` deve preservar `honor_labels: true`:\n{mcp_job}"
    );
    assert!(
        !mcp_job.contains("metrics_path:")
            || mcp_job
                .lines()
                .any(|l| l.trim() == "metrics_path: /metrics"),
        "job `arkhe-provenance-mcp` deve apontar para `/metrics`:\n{mcp_job}"
    );

    // 2. Extrai todas as séries arkhe_acal_* referenciadas por arkhe_acal_slo_rules.
    let slo_metrics = extract_acal_slo_metrics(&slo_yaml);
    assert!(
        !slo_metrics.is_empty(),
        "arkhe_acal_slo_rules deve referenciar séries arkhe_acal_* em ops/prometheus/slo-rules.yml"
    );
    for expected in [
        ACAL_ABLATION_MODULE_ACTIVE_METRIC,
        ACAL_CALIBRATION_ERROR_METRIC,
        ACAL_METACOGNITIVE_NOISE_METRIC,
        ACAL_OOD_DISTANCE_METRIC,
        ACAL_OOD_HOLD_TOTAL_METRIC,
        ACAL_SCHEMA_REJECTIONS_TOTAL_METRIC,
    ] {
        assert!(
            slo_metrics.contains(expected),
            "esperava métrica {expected} no grupo arkhe_acal_slo_rules; extraídas: {slo_metrics:?}"
        );
    }

    // 3. Exercita o runtime real (avaliação válida + rejeição fail-closed) e verifica que
    //    GET /metrics (sem token, igual ao scrape do Prometheus live) expõe todas as séries
    //    referenciadas em arkhe_acal_slo_rules com service="arkhe-runtime".
    let python_bin = std::env::var("ARKHE_PYTHON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("python3"));
    let temp_dir = std::env::temp_dir().join(format!(
        "arkhe_acal_prometheus_contract_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("deve criar diretório temporário");

    write_acal_worker(
        &temp_dir,
        "acal_prom_valid_worker",
        "acal-ipc/v2",
        "DERIVADO",
        7_500,
        7_100,
    );
    write_acal_worker(
        &temp_dir,
        "acal_prom_invalid_worker",
        "acal-ipc/v1",
        "DERIVADO",
        7_500,
        7_500,
    );
    write_acal_worker_with_prediction_error(
        &temp_dir,
        "acal_prom_ood_shift_worker",
        "acal-ipc/v2",
        "DERIVADO",
        7_500,
        7_100,
        0.85,
    );

    let intent_valid = sample_intent(b"acal-prom-contract-valid-1", 1_100);
    let intent_invalid = sample_intent(b"acal-prom-contract-invalid-2", 1_101);
    let intent_ood = sample_intent(b"acal-prom-contract-ood-3", 1_102);
    let intents = vec![
        intent_valid.clone(),
        intent_invalid.clone(),
        intent_ood.clone(),
    ];

    let make_bridge = |module_name: &str| {
        PythonCognitionBridge::new(BridgeConfig {
            python_bin: python_bin.clone(),
            runtime_dir: temp_dir.clone(),
            worker_module: module_name.into(),
            wall_timeout: Duration::from_secs(5),
            ..BridgeConfig::default()
        })
    };

    let valid_app = build_router(build_live_state(
        &intents,
        make_bridge("acal_prom_valid_worker"),
        Arc::new(AcalMonitorService::new()),
    ));
    let valid_resp = valid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_valid,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work válido deve responder");
    assert_ne!(valid_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let invalid_app = build_router(build_live_state(
        &intents,
        make_bridge("acal_prom_invalid_worker"),
        Arc::new(AcalMonitorService::new()),
    ));
    let invalid_resp = invalid_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_invalid,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work inválido deve responder");
    assert_eq!(invalid_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Verifica também que um shift OOD em POST /v1/work aciona rebaixamento fail-closed
    // para HOLD no snapshot e exporta arkhe_acal_ood_distance + arkhe_acal_ood_hold_total.
    let ood_monitor = Arc::new(AcalMonitorService::new());
    let ood_app = build_router(build_live_state(
        &intents,
        make_bridge("acal_prom_ood_shift_worker"),
        Arc::clone(&ood_monitor),
    ));
    let ood_resp = ood_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {TEST_BEARER_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "intent": intent_ood,
                        "telemetry": sample_telemetry(),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("POST /v1/work com shift OOD deve responder");
    assert_ne!(ood_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let ood_snapshot = ood_monitor.snapshot();
    assert_eq!(
        ood_snapshot.last_tau_label.as_deref(),
        Some("HOLD"),
        "POST /v1/work sob desvio OOD deve rebaixar tau_status para HOLD em modo fail-closed"
    );
    assert_eq!(
        ood_snapshot
            .regime_shift
            .as_ref()
            .map(|shift| shift.state.as_str()),
        Some("hold_ood"),
        "snapshot ACAL deve registrar regime_shift.state = \"hold_ood\" após shift OOD em POST /v1/work"
    );

    let metrics_payload = scrape_prometheus(&valid_app).await;
    for metric_name in &slo_metrics {
        let sample = prometheus_sample_value(
            &metrics_payload,
            metric_name,
            &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
        );
        assert!(
            sample.is_some(),
            "métrica `{metric_name}` referenciada em `arkhe_acal_slo_rules` não foi encontrada com service=\"{ACAL_SERVICE_LABEL}\" em GET /metrics:\n{metrics_payload}"
        );
    }
    let ood_hold_total = prometheus_sample_value(
        &metrics_payload,
        ACAL_OOD_HOLD_TOTAL_METRIC,
        &[(LABEL_SERVICE, ACAL_SERVICE_LABEL)],
    )
    .expect("arkhe_acal_ood_hold_total deve estar presente após transição OOD HOLD");
    assert!(
        ood_hold_total >= 1.0,
        "arkhe_acal_ood_hold_total deve ser >= 1 após shift OOD via POST /v1/work, obtido {ood_hold_total}"
    );
    assert_eq!(
        prometheus_sample_value(
            &metrics_payload,
            METRIC_ACAL_TAU_STATUS,
            &[
                (LABEL_SERVICE, ACAL_SERVICE_LABEL),
                (LABEL_TAU_STATUS, "HOLD"),
            ],
        ),
        Some(1.0),
        "arkhe_acal_tau_status deve marcar HOLD=1 após shift OOD em POST /v1/work:\n{metrics_payload}"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
