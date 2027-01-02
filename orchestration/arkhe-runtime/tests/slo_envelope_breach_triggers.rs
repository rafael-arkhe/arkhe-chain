//! Teste de integração consumidor dos gatilhos estruturados de breach do envelope de SLO
//! em `arkhe-runtime`.
//!
//! Valida ponta a ponta:
//! 1. Exaustão do orçamento de taxa de erro HTTP 5xx emite [`SloBreachEvent`] estruturado
//!    (`ErrorRateBudgetExceeded`), evento JSON `slo_envelope_breach`, cabeçalho
//!    `x-arkhe-slo-state` e incrementa `arkhe_slo_envelope_breach_total{kind,action}` no `/metrics`.
//! 2. Exaustão do orçamento de latência p99 emite [`SloBreachEvent`] estruturado
//!    (`LatencyBudgetExceeded`), evento JSON `slo_envelope_breach` e incrementa
//!    `arkhe_slo_envelope_breach_total{kind,action}` no `/metrics`.
//! 3. Em estado `Hold` com `enforce_hold_fail_closed = true`, novas requisições de trabalho
//!    são bloqueadas em `503 Service Unavailable` (`SLO_ENVELOPE_HOLD`) enquanto `/healthz`
//!    e `/metrics` permanecem acessíveis.

use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA, kill_switch_model::EStopState, CapabilityGate,
    ContainmentGate,
};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    http_auth::{FencingEpochGuard, JtiReplayCache},
    http_error::PROBLEM_JSON_CONTENT_TYPE,
    http_routes::instrument_with_metrics,
    policy::RuntimePolicyResolver,
    readiness_barrier::{PostCrashReconciliationBarrier, RuntimeReadinessGate},
    server::{
        apply_slo_envelope_layer, build_router, build_router_with_readiness_and_slo_guard,
        slo_envelope_health_check, LiveState, SloBreachKind, SloEnvelopeAction, SloEnvelopeConfig,
        SloEnvelopeGuard, SloEnvelopeState, HEADER_SLO_STATE, METRIC_SLO_ENVELOPE_BREACH_TOTAL,
        SLO_BREACH_EVENT_NAME, SLO_ENVELOPE_HEALTH_COMPONENT,
    },
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    routing::get,
    Router,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tower::ServiceExt;

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";
const TEST_ACTOR: &str = "slo-breach-test-actor";

fn build_test_live_state() -> Arc<LiveState> {
    let signer = SigningKey::from_bytes(&[0x33; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("slo-test-key", signer.verifying_key().to_bytes())
        .expect("chave de teste deve ser registrada");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "slo-envelope-policy".into(),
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
        "slo-test-key",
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
            capabilities: Vec::new(),
        },
        EStopState::Nominal,
    );
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_slo_test",
            "tenant-slo-breach",
        )
        .expect("lazy PgWormGraph deve inicializar offline"),
    );

    Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token: TEST_TOKEN.into(),
        actor: TEST_ACTOR.into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: None,
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
        #[cfg(feature = "cognition-full")]
        cognitive_surface: None,
        #[cfg(feature = "cognition-full")]
        calibration: None,
        #[cfg(feature = "cognition-full")]
        cognition_orchestrator: None,
        trusted_evaluator_keys: HashMap::new(),
        acal_monitor: Arc::new(AcalMonitorService::new()),
        agi_protocol_verifier: None,
    })
}

async fn scrape_metrics(app: &Router) -> String {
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

fn prometheus_counter_value(metrics_body: &str, kind: &str, action: &str) -> u64 {
    let kind_label = format!("kind=\"{kind}\"");
    let action_label = format!("action=\"{action}\"");
    metrics_body
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with(METRIC_SLO_ENVELOPE_BREACH_TOTAL)
                && trimmed.contains(&kind_label)
                && trimmed.contains(&action_label)
            {
                trimmed
                    .split_whitespace()
                    .last()
                    .and_then(|raw| raw.parse::<f64>().ok())
                    .map(|val| val as u64)
            } else {
                None
            }
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn emits_structured_breach_event_and_degrades_on_slo_budget_exhaustion() {
    // 1. Exaustão do orçamento de taxa de erro 5xx no router real do arkhe-runtime.
    let state = build_test_live_state();
    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(
        health_registry,
        Arc::new(PostCrashReconciliationBarrier::no_dispatch_pipeline()),
    ));
    let error_guard = Arc::new(SloEnvelopeGuard::new(SloEnvelopeConfig {
        window_size: 4,
        min_samples: 2,
        latency_p99_budget_ms: 5_000.0,
        latency_p99_hold_ms: 10_000.0,
        error_rate_budget: 0.20,
        error_rate_hold: 0.60,
        enforce_hold_fail_closed: true,
    }));

    let runtime_app =
        build_router_with_readiness_and_slo_guard(state, readiness_gate, Arc::clone(&error_guard));

    let before_metrics = scrape_metrics(&runtime_app).await;
    let before_error_degraded =
        prometheus_counter_value(&before_metrics, "error_rate_budget_exceeded", "degraded");
    let before_error_hold =
        prometheus_counter_value(&before_metrics, "error_rate_budget_exceeded", "hold");

    // Amostra 1: 200 OK via /v1/acal/snapshot -> ainda nominal.
    let ok_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp
            .headers()
            .get(HEADER_SLO_STATE)
            .and_then(|v| v.to_str().ok()),
        Some(SloEnvelopeState::Nominal.as_str())
    );

    // Amostra 2: 503 via GET /v1/health (PgWormGraph lazy offline retorna 503) -> taxa 0.50 (> 0.20, <= 0.60) => Degraded.
    let err_resp_1 = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_resp_1.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        err_resp_1
            .headers()
            .get(HEADER_SLO_STATE)
            .and_then(|v| v.to_str().ok()),
        Some(SloEnvelopeState::Degraded.as_str()),
        "violação do orçamento de taxa de erro deve sinalizar Degraded no cabeçalho HTTP"
    );
    assert_eq!(error_guard.state(), SloEnvelopeState::Degraded);

    // Amostra 3: segundo 503 -> taxa 2/3 ~= 0.667 (> 0.60) => Hold.
    let err_resp_2 = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_resp_2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        err_resp_2
            .headers()
            .get(HEADER_SLO_STATE)
            .and_then(|v| v.to_str().ok()),
        Some(SloEnvelopeState::Hold.as_str()),
        "esgotamento crítico da taxa de erro deve escalar para Hold"
    );
    assert_eq!(error_guard.state(), SloEnvelopeState::Hold);

    // Em estado Hold com enforce_hold_fail_closed = true, nova chamada de trabalho é bloqueada fail-closed (503).
    let held_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(held_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        held_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    assert_eq!(
        held_resp
            .headers()
            .get(HEADER_SLO_STATE)
            .and_then(|v| v.to_str().ok()),
        Some(SloEnvelopeState::Hold.as_str())
    );
    let held_body = to_bytes(held_resp.into_body(), 64 * 1024).await.unwrap();
    let held_json: Value = serde_json::from_slice(&held_body).unwrap();
    assert_eq!(held_json["type"], "urn:arkhe:problem:slo-envelope-hold");
    assert_eq!(held_json["title"], "Service Unavailable");
    assert_eq!(held_json["status"], 503);
    assert_eq!(held_json["code"], "SLO_ENVELOPE_HOLD");
    assert!(
        held_json["detail"]
            .as_str()
            .is_some_and(|d| !d.is_empty() && d.contains("HOLD")),
        "detail RFC 9457 deve descrever o bloqueio HOLD, obtido: {held_json}"
    );
    assert_eq!(held_json["error_code"], "SLO_ENVELOPE_HOLD");
    assert_eq!(held_json["slo_state"], SloEnvelopeState::Hold.as_str());

    // Sondas /healthz e /metrics permanecem acessíveis mesmo em estado Hold.
    let healthz_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(healthz_resp.status(), StatusCode::OK);

    // Verifica eventos estruturados emitidos para erro 5xx.
    let error_events = error_guard.recent_breaches();
    assert!(
        error_events.iter().any(|e| {
            e.kind == SloBreachKind::ErrorRateBudgetExceeded
                && e.action == SloEnvelopeAction::Degraded
                && e.observed > e.budget
        }),
        "deve emitir SloBreachEvent ErrorRateBudgetExceeded/Degraded; obtidos: {error_events:?}"
    );
    assert!(
        error_events.iter().any(|e| {
            e.kind == SloBreachKind::ErrorRateBudgetExceeded
                && e.action == SloEnvelopeAction::Hold
                && e.observed > e.budget
        }),
        "deve emitir SloBreachEvent ErrorRateBudgetExceeded/Hold; obtidos: {error_events:?}"
    );
    for json_ev in error_guard.recent_json_events() {
        assert_eq!(json_ev["event"], SLO_BREACH_EVENT_NAME);
        assert!(json_ev["observed"].as_f64().unwrap() > json_ev["budget"].as_f64().unwrap());
        assert!(json_ev["monotonic_ms"].is_u64());
    }

    let after_error_metrics = scrape_metrics(&runtime_app).await;
    assert!(
        prometheus_counter_value(&after_error_metrics, "error_rate_budget_exceeded", "degraded")
            > before_error_degraded,
        "contador arkhe_slo_envelope_breach_total{{kind=\"error_rate_budget_exceeded\",action=\"degraded\"}} deve incrementar"
    );
    assert!(
        prometheus_counter_value(&after_error_metrics, "error_rate_budget_exceeded", "hold")
            > before_error_hold,
        "contador arkhe_slo_envelope_breach_total{{kind=\"error_rate_budget_exceeded\",action=\"hold\"}} deve incrementar"
    );

    // 2. Exaustão do orçamento de latência p99 via middleware do arkhe-runtime.
    let latency_guard = Arc::new(SloEnvelopeGuard::new(SloEnvelopeConfig {
        window_size: 4,
        min_samples: 2,
        latency_p99_budget_ms: 10.0,
        latency_p99_hold_ms: 1_000.0,
        error_rate_budget: 0.50,
        error_rate_hold: 0.90,
        enforce_hold_fail_closed: false,
    }));
    let slow_router = instrument_with_metrics(
        apply_slo_envelope_layer(
            Router::new().route(
                "/v1/slow-probe",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    StatusCode::OK
                }),
            ),
            Arc::clone(&latency_guard),
        ),
        "arkhe-runtime",
    );

    let before_latency_degraded = prometheus_counter_value(
        &scrape_metrics(&slow_router).await,
        "latency_budget_exceeded",
        "degraded",
    );

    for _ in 0..2 {
        let resp = slow_router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/slow-probe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    assert_eq!(latency_guard.state(), SloEnvelopeState::Degraded);
    let latency_events = latency_guard.recent_breaches();
    assert!(
        latency_events.iter().any(|e| {
            e.kind == SloBreachKind::LatencyBudgetExceeded
                && e.action == SloEnvelopeAction::Degraded
                && e.observed > e.budget
        }),
        "deve emitir SloBreachEvent LatencyBudgetExceeded/Degraded; obtidos: {latency_events:?}"
    );

    let after_latency_metrics = scrape_metrics(&slow_router).await;
    assert!(
        prometheus_counter_value(&after_latency_metrics, "latency_budget_exceeded", "degraded")
            > before_latency_degraded,
        "contador arkhe_slo_envelope_breach_total{{kind=\"latency_budget_exceeded\",action=\"degraded\"}} deve incrementar"
    );
}

struct EnvRestoreGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvRestoreGuard {
    fn new(keys: &[&'static str]) -> Self {
        let saved = keys
            .iter()
            .map(|&key| (key, std::env::var(key).ok()))
            .collect();
        Self { saved }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        for (key, previous) in &self.saved {
            match previous {
                Some(val) => std::env::set_var(key, val),
                None => std::env::remove_var(key),
            }
        }
    }
}

async fn fetch_readyz(app: &Router) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .expect("requisição GET /readyz válida"),
        )
        .await
        .expect("sonda GET /readyz deve responder");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("corpo JSON de /readyz deve ser legível");
    let json_body: Value =
        serde_json::from_slice(&body).expect("resposta de /readyz deve ser JSON válido");
    (status, json_body)
}

#[tokio::test]
async fn readyz_returns_503_when_slo_envelope_enters_hold_and_config_loads_from_env() {
    const ENV_KEYS: &[&str] = &[
        "ARKHE_SLO_WINDOW_SIZE",
        "ARKHE_SLO_MIN_SAMPLES",
        "ARKHE_SLO_LATENCY_P99_BUDGET_MS",
        "ARKHE_SLO_LATENCY_P99_HOLD_MS",
        "ARKHE_SLO_ERROR_RATE_BUDGET",
        "ARKHE_SLO_ERROR_RATE_HOLD",
        "ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED",
    ];
    let _env_guard = EnvRestoreGuard::new(ENV_KEYS);
    for key in ENV_KEYS {
        std::env::remove_var(key);
    }

    // 1. Valores ausentes retornam os defaults determinísticos.
    assert_eq!(SloEnvelopeConfig::from_env(), SloEnvelopeConfig::default());

    // 2. Valores inválidos sofrem sanitização com fallback seguro para defaults.
    std::env::set_var("ARKHE_SLO_WINDOW_SIZE", "0");
    std::env::set_var("ARKHE_SLO_MIN_SAMPLES", "invalido");
    std::env::set_var("ARKHE_SLO_LATENCY_P99_BUDGET_MS", "-10");
    std::env::set_var("ARKHE_SLO_LATENCY_P99_HOLD_MS", "NaN");
    std::env::set_var("ARKHE_SLO_ERROR_RATE_BUDGET", "1.5");
    std::env::set_var("ARKHE_SLO_ERROR_RATE_HOLD", "-0.2");
    std::env::set_var("ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED", "talvez");
    assert_eq!(SloEnvelopeConfig::from_env(), SloEnvelopeConfig::default());

    // 3. Carregamento explícito via ambiente incluindo ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED=true.
    std::env::set_var("ARKHE_SLO_WINDOW_SIZE", "4");
    std::env::set_var("ARKHE_SLO_MIN_SAMPLES", "2");
    std::env::set_var("ARKHE_SLO_LATENCY_P99_BUDGET_MS", "5000");
    std::env::set_var("ARKHE_SLO_LATENCY_P99_HOLD_MS", "10000");
    std::env::set_var("ARKHE_SLO_ERROR_RATE_BUDGET", "0.20");
    std::env::set_var("ARKHE_SLO_ERROR_RATE_HOLD", "0.60");
    std::env::set_var("ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED", "true");

    let env_config = SloEnvelopeConfig::from_env();
    assert_eq!(env_config.window_size, 4);
    assert_eq!(env_config.min_samples, 2);
    assert!((env_config.latency_p99_budget_ms - 5_000.0).abs() < f64::EPSILON);
    assert!((env_config.latency_p99_hold_ms - 10_000.0).abs() < f64::EPSILON);
    assert!((env_config.error_rate_budget - 0.20).abs() < f64::EPSILON);
    assert!((env_config.error_rate_hold - 0.60).abs() < f64::EPSILON);
    assert!(env_config.enforce_hold_fail_closed);

    // 4. Router com HealthRegistry saudável + slo_envelope_health_check:
    //    /readyz deve retornar 200 OK em Nominal e Degraded, e 503 em Hold.
    let state = build_test_live_state();
    let slo_guard = Arc::new(SloEnvelopeGuard::new(env_config));
    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true))
            .with_check(slo_envelope_health_check(Arc::clone(&slo_guard))),
    );
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(
        health_registry,
        Arc::new(PostCrashReconciliationBarrier::no_dispatch_pipeline()),
    ));
    let runtime_app = build_router_with_readiness_and_slo_guard(
        Arc::clone(&state),
        readiness_gate,
        Arc::clone(&slo_guard),
    );

    // Estado Nominal -> /readyz 200 OK com slo_envelope = ready.
    let (status_nominal, body_nominal) = fetch_readyz(&runtime_app).await;
    assert_eq!(status_nominal, StatusCode::OK);
    assert_eq!(body_nominal["ready"], true);
    assert_eq!(
        body_nominal["components"][SLO_ENVELOPE_HEALTH_COMPONENT],
        "ready"
    );

    // Amostra 1 (200 OK) + Amostra 2 (503) -> taxa 0.50 => Degraded, /readyz ainda 200 OK.
    let ok_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let err_resp_1 = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_resp_1.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(slo_guard.state(), SloEnvelopeState::Degraded);

    let (status_degraded, body_degraded) = fetch_readyz(&runtime_app).await;
    assert_eq!(
        status_degraded,
        StatusCode::OK,
        "/readyz deve permanecer 200 OK enquanto o envelope está apenas Degraded"
    );
    assert_eq!(body_degraded["ready"], true);
    assert_eq!(
        body_degraded["components"][SLO_ENVELOPE_HEALTH_COMPONENT],
        "ready"
    );

    // Amostra 3 (segundo 503) -> taxa 2/3 ~= 0.667 (> 0.60) => Hold.
    let err_resp_2 = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/health")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_resp_2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(slo_guard.state(), SloEnvelopeState::Hold);

    // Em Hold: /readyz retorna 503 Service Unavailable com componente slo_envelope degradado.
    let (status_hold, body_hold) = fetch_readyz(&runtime_app).await;
    assert_eq!(
        status_hold,
        StatusCode::SERVICE_UNAVAILABLE,
        "/readyz deve retornar 503 Service Unavailable quando SloEnvelopeGuard está em Hold"
    );
    assert_eq!(body_hold["ready"], false);
    assert_eq!(
        body_hold["components"][SLO_ENVELOPE_HEALTH_COMPONENT],
        "unavailable"
    );

    // /healthz e /metrics permanecem 200 OK mesmo em Hold.
    let healthz_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(healthz_resp.status(), StatusCode::OK);
    let _metrics_body = scrape_metrics(&runtime_app).await;

    // 5. Wiring real de build_router: carrega SloEnvelopeConfig::from_env() e registra
    //    slo_envelope no HealthRegistry de /readyz.
    let wired_app = build_router(state);
    let (_, wired_initial_body) = fetch_readyz(&wired_app).await;
    assert_eq!(
        wired_initial_body["components"][SLO_ENVELOPE_HEALTH_COMPONENT], "ready",
        "build_router deve registrar o componente slo_envelope como ready inicialmente"
    );

    // Gera 1x 200 + 2x 503 no build_router para forçar Hold segundo as vars de ambiente ativas.
    let _ = wired_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    for _ in 0..2 {
        let _ = wired_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/health")
                    .header("authorization", format!("Bearer {TEST_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
    }

    // Fail-closed ativo via ARKHE_SLO_ENFORCE_HOLD_FAIL_CLOSED=true no build_router.
    let wired_held = wired_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wired_held.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (wired_hold_status, wired_hold_body) = fetch_readyz(&wired_app).await;
    assert_eq!(wired_hold_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        wired_hold_body["components"][SLO_ENVELOPE_HEALTH_COMPONENT], "unavailable",
        "build_router deve refletir SloEnvelopeState::Hold como unavailable no /readyz"
    );
}

#[tokio::test]
async fn slo_envelope_hold_blocks_work_and_keeps_probes_available() {
    let state = build_test_live_state();
    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(
        health_registry,
        Arc::new(PostCrashReconciliationBarrier::no_dispatch_pipeline()),
    ));
    let slo_guard = Arc::new(SloEnvelopeGuard::new(SloEnvelopeConfig {
        window_size: 4,
        min_samples: 2,
        latency_p99_budget_ms: 5_000.0,
        latency_p99_hold_ms: 10_000.0,
        error_rate_budget: 0.20,
        error_rate_hold: 0.60,
        enforce_hold_fail_closed: true,
    }));
    let runtime_app =
        build_router_with_readiness_and_slo_guard(state, readiness_gate, Arc::clone(&slo_guard));

    // Força transição para Hold via 2 amostras 5xx consecutivas (taxa 1.0 > 0.60).
    for _ in 0..2 {
        let _ = slo_guard.record_sample(1.0, true);
    }
    assert_eq!(slo_guard.state(), SloEnvelopeState::Hold);

    // Requisição de trabalho é bloqueada fail-closed em 503 com envelope RFC 9457.
    let held_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/acal/snapshot")
                .header("authorization", format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(held_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        held_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE),
        "bloqueio SLO_ENVELOPE_HOLD deve emitir Content-Type: application/problem+json"
    );
    assert_eq!(
        held_resp
            .headers()
            .get(HEADER_SLO_STATE)
            .and_then(|v| v.to_str().ok()),
        Some(SloEnvelopeState::Hold.as_str())
    );

    let held_body = to_bytes(held_resp.into_body(), 64 * 1024).await.unwrap();
    let held_json: Value = serde_json::from_slice(&held_body).unwrap();
    assert_eq!(held_json["type"], "urn:arkhe:problem:slo-envelope-hold");
    assert_eq!(held_json["title"], "Service Unavailable");
    assert_eq!(held_json["status"], 503);
    assert_eq!(held_json["code"], "SLO_ENVELOPE_HOLD");
    assert!(
        held_json["detail"]
            .as_str()
            .is_some_and(|d| !d.is_empty() && d.contains("HOLD")),
        "detail RFC 9457 ausente ou inesperado: {held_json}"
    );
    assert_eq!(held_json["error_code"], "SLO_ENVELOPE_HOLD");
    assert_eq!(held_json["slo_state"], SloEnvelopeState::Hold.as_str());
    assert_eq!(held_json["error"], held_json["detail"]);
    assert_eq!(held_json["message"], held_json["detail"]);

    // Sondas /healthz e /metrics permanecem disponíveis em 200 OK durante Hold.
    let healthz_resp = runtime_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(healthz_resp.status(), StatusCode::OK);
    let _metrics_body = scrape_metrics(&runtime_app).await;
}
