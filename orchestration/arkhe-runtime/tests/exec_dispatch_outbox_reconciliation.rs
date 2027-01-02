//! Teste de integração consumidor do outbox durável (`DurableDispatchOutbox`) e
//! transição `Prepare -> Execute -> RECONCILIATION_REQUIRED` em `exec_dispatch.rs`.
//!
//! Falha imediatamente se o outbox for removido ou contornado em
//! `ExecAdapterCapabilityExecutor`:
//! 1. Verifica em voo (dentro do handler HTTP) que `Prepare -> Execute` já foi
//!    persistido no outbox sob `WorkIntent::operation_id().to_hex()`;
//! 2. Verifica que timeout HTTP e erro HTTP 500 ambíguo transitam o outbox para
//!    `EffectLedgerState::ReconciliationRequired`, sobrevivem à reabertura do
//!    arquivo pós-restart, bloqueiam reenvio duplicado (0 chamadas HTTP extras)
//!    e mantêm `/readyz` em `503 Service Unavailable` até reconciliação explícita;
//! 3. Verifica que sucesso HTTP transita `Execute -> Commit` e que reexecuções
//!    posteriores retornam replay idempotente sem novo envio HTTP.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA, broker::AsyncCapabilityExecutor,
    kill_switch_model::EStopState, CapabilityGate, ContainmentGate,
};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    control_plane::InMemoryBrokerDispatchEnqueue,
    effect_ledger::{EffectLedgerState, EffectLedgerTransitionRecord},
    exec_dispatch::{
        compute_provider_receipt_digest, deterministic_idempotency_key, load_outbox_file,
        DispatchOutboxEntry, DispatchOutboxError, DurableDispatchOutbox,
        ExecAdapterCapabilityExecutor, ExternalProviderReceipt, ExternalProviderRequest,
        FileDurableDispatchOutbox, HttpExternalProviderClient, HttpExternalProviderConfig,
        HttpProviderEndpointConfig, OutboxReconciliationSource, OutboxStorageFormat,
        OutboxWalCompactionConfig, OutboxWalFaultHook, OutboxWalFaultPoint,
    },
    http_auth::{FencingEpochGuard, JtiReplayCache},
    policy::RuntimePolicyResolver,
    readiness_barrier::{
        health_and_readyz_router, PostCrashReconciliationBarrier, PostCrashReconciliationSource,
        RuntimeReadinessGate, DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED,
        POST_CRASH_RECONCILIATION_COMPONENT,
    },
    server::{build_router, build_router_with_readiness, LiveDispatchPipeline, LiveState},
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    routing::post,
    Json, Router,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tower::ServiceExt;

#[derive(Default)]
struct InMemoryEvidenceStore {
    envelopes: Mutex<BTreeMap<Digest32, EvidenceEnvelope>>,
}

#[async_trait]
impl EvidenceCommitter for InMemoryEvidenceStore {
    async fn append_verified(&self, evidence: EvidenceEnvelope) -> Result<Digest32, String> {
        let hash = evidence.record_hash;
        self.envelopes.lock().unwrap().insert(hash, evidence);
        Ok(hash)
    }
}

fn local_intent(principal: &str, request_key: &[u8]) -> WorkIntent {
    let source = Digest32::blake3(b"TEST:OUTBOX:SRC\0", request_key);
    let params = Digest32::blake3(b"TEST:OUTBOX:PARAMS\0", request_key);
    WorkIntent {
        requested_by: principal.into(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32::blake3(b"TEST:OUTBOX:TARGET\0", b"local-draft-target"),
        parameters_digest: params,
        context: vec![ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source,
        }],
        context_refs: vec![source],
        request_identity: RequestIdentity::new(request_key),
        claimed_created_at: 1_700_000_000,
    }
}

fn temp_outbox_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "arkhe-exec-outbox-{label}-{}.json",
        uuid::Uuid::new_v4()
    ))
}

#[derive(Clone, Copy)]
enum ProviderBehavior {
    Accept,
    FailHttp500,
    DelaySecs(u64),
}

#[derive(Clone)]
struct ObservedCall {
    idempotency_key: Option<String>,
    traceparent: Option<String>,
    tracestate: Option<String>,
    outbox_state_during_http: Option<EffectLedgerState>,
    outbox_transitions_during_http: Vec<(EffectLedgerState, EffectLedgerState)>,
}

#[derive(Clone)]
struct MockProviderState {
    expected_token: String,
    behavior: Arc<Mutex<ProviderBehavior>>,
    outbox: Arc<dyn DurableDispatchOutbox>,
    calls: Arc<Mutex<Vec<ObservedCall>>>,
}

async fn mock_provider_handler(
    State(state): State<MockProviderState>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let expected_auth = format!("Bearer {}", state.expected_token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected_auth.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        );
    }

    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let traceparent = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let tracestate = headers
        .get("tracestate")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Inspeciona o outbox ENQUANTO a requisição HTTP está em voo:
    // se o outbox fosse removido ou atualizado apenas após o HTTP, isso falharia.
    let (outbox_state_during_http, outbox_transitions_during_http) =
        if let Some(ref key) = idempotency_key {
            match state.outbox.get_entry(key).await.expect("consulta outbox") {
                Some(entry) => (
                    Some(entry.state),
                    entry
                        .transitions
                        .iter()
                        .map(|t| (t.from_state, t.to_state))
                        .collect(),
                ),
                None => (None, Vec::new()),
            }
        } else {
            (None, Vec::new())
        };

    state.calls.lock().unwrap().push(ObservedCall {
        idempotency_key: idempotency_key.clone(),
        traceparent,
        tracestate,
        outbox_state_during_http,
        outbox_transitions_during_http,
    });

    let behavior = *state.behavior.lock().unwrap();
    match behavior {
        ProviderBehavior::Accept => (
            StatusCode::OK,
            Json(json!({
                "receipt_id": format!("rcpt-ok-{}", idempotency_key.unwrap_or_default()),
                "status": "settled",
                "provider_ref": "ext-ok-1"
            })),
        ),
        ProviderBehavior::FailHttp500 => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "ambiguous upstream failure"})),
        ),
        ProviderBehavior::DelaySecs(secs) => {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            (
                StatusCode::OK,
                Json(json!({"receipt_id": "late-receipt", "status": "delayed"})),
            )
        }
    }
}

async fn spawn_mock_provider(
    token: &str,
    behavior: Arc<Mutex<ProviderBehavior>>,
    outbox: Arc<dyn DurableDispatchOutbox>,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<ObservedCall>>>,
    tokio::task::JoinHandle<()>,
) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let state = MockProviderState {
        expected_token: token.into(),
        behavior,
        outbox,
        calls: calls.clone(),
    };
    let app = Router::new()
        .route("/execute", post(mock_provider_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, calls, handle)
}

fn build_http_client(
    addr: std::net::SocketAddr,
    token: &str,
    timeout_secs: u64,
) -> Arc<HttpExternalProviderClient> {
    let mut providers = BTreeMap::new();
    providers.insert(
        "DraftDocument".into(),
        HttpProviderEndpointConfig {
            provider_id: "mock-draft-provider".into(),
            endpoint_url: format!("http://{addr}/execute"),
            bearer_token: token.into(),
            timeout_secs,
        },
    );
    Arc::new(
        HttpExternalProviderClient::new_with_client(
            HttpExternalProviderConfig { providers },
            reqwest::Client::new(),
            true,
        )
        .expect("cliente HTTP loopback de teste deve construir"),
    )
}

async fn probe_readyz(outbox: Arc<dyn DurableDispatchOutbox>) -> (StatusCode, Value) {
    let health = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(Arc::new(
        OutboxReconciliationSource::new(outbox),
    )));
    let gate = Arc::new(RuntimeReadinessGate::new(health, barrier));
    let router = health_and_readyz_router(gate);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

#[tokio::test]
async fn exec_dispatch_records_prepare_to_execute_before_http_and_marks_reconciliation_required_on_timeout(
) {
    let outbox_path = temp_outbox_path("timeout");
    let token = "host-provider-secret-token-timeout-01";
    let outbox = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let behavior = Arc::new(Mutex::new(ProviderBehavior::DelaySecs(3)));
    let (addr, calls, server_handle) =
        spawn_mock_provider(token, behavior.clone(), outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 1);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox.clone());

    let intent = local_intent("alice", b"req-outbox-timeout-1");
    let expected_key = deterministic_idempotency_key(&intent);
    assert_eq!(expected_key, intent.operation_id().to_hex());

    // 1. Timeout HTTP deve falhar fechado com DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED.
    let err = executor
        .execute(&intent)
        .await
        .expect_err("timeout do provedor deve falhar fechado");
    assert!(
        err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED),
        "erro deve expor DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED, obtido: {err}"
    );
    assert!(
        err.contains("transport/timeout error"),
        "erro deve preservar diagnóstico de timeout, obtido: {err}"
    );

    // 2. Verifica que Prepare -> Execute JÁ estava persistido no outbox antes do término do HTTP.
    {
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].idempotency_key.as_deref(),
            Some(expected_key.as_str())
        );
        assert_eq!(
            recorded[0].outbox_state_during_http,
            Some(EffectLedgerState::Execute),
            "outbox deve estar em Execute antes da chamada HTTP"
        );
        assert_eq!(
            recorded[0].outbox_transitions_during_http,
            vec![(EffectLedgerState::Prepare, EffectLedgerState::Execute)]
        );
    }

    // 3. Simula reinício pós-crash reabrindo FileDurableDispatchOutbox do disco.
    let reopened = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let entry = reopened
        .get_entry(&expected_key)
        .await
        .unwrap()
        .expect("entrada deve persistir em disco pós-restart");
    assert_eq!(entry.state, EffectLedgerState::ReconciliationRequired);
    assert_eq!(entry.fence, 2);
    let transitions: Vec<(EffectLedgerState, EffectLedgerState)> = entry
        .transitions
        .iter()
        .map(|t| (t.from_state, t.to_state))
        .collect();
    assert_eq!(
        transitions,
        vec![
            (EffectLedgerState::Prepare, EffectLedgerState::Execute),
            (
                EffectLedgerState::Execute,
                EffectLedgerState::ReconciliationRequired
            ),
        ]
    );

    // 4. Barreira /readyz deve responder 503 enquanto houver entrada em RECONCILIATION_REQUIRED.
    let (status_blocked, body_blocked) = probe_readyz(reopened.clone()).await;
    assert_eq!(status_blocked, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_blocked["ready"], json!(false));
    assert_eq!(
        body_blocked["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(1)
    );
    assert_eq!(
        body_blocked["reconciliation_barrier"]["state_code"],
        json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );

    // 5. Tentativa de reenvio após reinício (mesmo com provedor saudável) DEVE ser bloqueada
    //    sem disparar uma segunda requisição HTTP duplicada.
    *behavior.lock().unwrap() = ProviderBehavior::Accept;
    let restarted_executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(reopened.clone());
    let retry_err = restarted_executor
        .execute(&intent)
        .await
        .expect_err("reenvio duplicado sem reconciliação deve ser bloqueado fail-closed");
    assert!(
        retry_err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED),
        "erro de reenvio bloqueado deve citar DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED, obtido: {retry_err}"
    );
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "nenhuma chamada HTTP duplicada pode ser disparada enquanto em RECONCILIATION_REQUIRED"
    );

    // 6. Após reconciliação explícita para Commit, /readyz volta a 200 OK e reexecução
    //    retorna o recibo reconciliado sem novo envio HTTP.
    let reconciled_receipt = ExternalProviderReceipt {
        provider_id: "mock-draft-provider".into(),
        receipt_id: "reconciled-rcpt-1".into(),
        status: Some("reconciled".into()),
        raw: json!({"reconciled_by": "operator"}),
    };
    let committed = reopened
        .mark_committed(&expected_key, &reconciled_receipt)
        .await
        .expect("reconciliação RECONCILIATION_REQUIRED -> Commit deve suceder");
    assert_eq!(committed.state, EffectLedgerState::Commit);
    assert_eq!(committed.fence, 3);

    let (status_ready, body_ready) = probe_readyz(reopened.clone()).await;
    assert_eq!(status_ready, StatusCode::OK);
    assert_eq!(body_ready["ready"], json!(true));
    assert_eq!(
        body_ready["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(0)
    );

    let replayed_bytes = restarted_executor
        .execute(&intent)
        .await
        .expect("operação reconciliada em Commit deve retornar replay idempotente");
    let replayed_json: Value = serde_json::from_slice(&replayed_bytes).unwrap();
    assert_eq!(replayed_json["provider_receipt_id"], "reconciled-rcpt-1");
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "replay de Commit não pode disparar nova chamada HTTP"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn exec_dispatch_marks_reconciliation_required_on_ambiguous_http_500_and_blocks_duplicate_retry(
) {
    let outbox_path = temp_outbox_path("http500");
    let token = "host-provider-secret-token-http500-02";
    let outbox = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let behavior = Arc::new(Mutex::new(ProviderBehavior::FailHttp500));
    let (addr, calls, server_handle) =
        spawn_mock_provider(token, behavior.clone(), outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent = local_intent("bob", b"req-outbox-http500-1");
    let key = deterministic_idempotency_key(&intent);

    let err = executor
        .execute(&intent)
        .await
        .expect_err("HTTP 500 ambíguo deve falhar fechado");
    assert!(
        err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED),
        "erro deve conter DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED, obtido: {err}"
    );
    assert!(
        err.contains("HTTP 500"),
        "erro deve preservar status HTTP 500, obtido: {err}"
    );

    let entry = outbox.get_entry(&key).await.unwrap().unwrap();
    assert_eq!(entry.state, EffectLedgerState::ReconciliationRequired);
    assert_eq!(calls.lock().unwrap().len(), 1);

    // Reenvio duplicado bloqueado mesmo se provedor voltar a aceitar.
    *behavior.lock().unwrap() = ProviderBehavior::Accept;
    let retry_err = executor
        .execute(&intent)
        .await
        .expect_err("reenvio duplicado após HTTP 500 deve ser bloqueado");
    assert!(retry_err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED));
    assert_eq!(calls.lock().unwrap().len(), 1);

    // Reconciliação para Compensate libera /readyz e continua bloqueando reenvio.
    let compensated = outbox
        .mark_compensated(&key, "efeito confirmado ausente no provedor após auditoria")
        .await
        .expect("transição RECONCILIATION_REQUIRED -> Compensate deve suceder");
    assert_eq!(compensated.state, EffectLedgerState::Compensate);

    let (status_ready, _) = probe_readyz(outbox.clone()).await;
    assert_eq!(status_ready, StatusCode::OK);

    let comp_err = executor
        .execute(&intent)
        .await
        .expect_err("operação compensada não pode ser reenviada");
    assert!(comp_err.contains("já compensada"));
    assert_eq!(calls.lock().unwrap().len(), 1);

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn exec_dispatch_happy_path_commits_and_replays_idempotently_without_duplicate_http() {
    use tracing::Instrument;
    static TELEMETRY_INIT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    TELEMETRY_INIT
        .get_or_init(|| async {
            let _ = arkhe_telemetry::init("arkhe-runtime-test", "info").await;
        })
        .await;

    let outbox_path = temp_outbox_path("commit");
    let token = "host-provider-secret-token-commit-03";
    let outbox = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent = local_intent("carol", b"req-outbox-commit-1");
    let key = deterministic_idempotency_key(&intent);

    let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let mut incoming_trace = HashMap::new();
    incoming_trace.insert(
        "traceparent".to_string(),
        format!("00-{parent_trace_id}-00f067aa0ba902b7-01"),
    );
    incoming_trace.insert("tracestate".to_string(), "arkhe=exec-dispatch".to_string());
    let dispatch_span = tracing::info_span!("test.exec_dispatch.happy_path");
    arkhe_telemetry::restore_parent(&dispatch_span, &incoming_trace);

    let first_bytes = executor
        .execute(&intent)
        .instrument(dispatch_span)
        .await
        .expect("despacho HTTP 200 deve confirmar Commit");
    let first_json: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(first_json["idempotency_key"], key);
    assert_eq!(first_json["provider_receipt_id"], format!("rcpt-ok-{key}"));

    let entry = outbox.get_entry(&key).await.unwrap().unwrap();
    assert_eq!(entry.state, EffectLedgerState::Commit);
    assert!(entry.receipt_digest.is_some());
    {
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let received_tp = recorded[0]
            .traceparent
            .as_deref()
            .expect("provedor externo deve receber cabeçalho W3C traceparent");
        assert!(
            received_tp.starts_with(&format!("00-{parent_trace_id}-")),
            "traceparent recebido deve preservar o trace_id pai, obtido: {received_tp}"
        );
        assert_eq!(
            recorded[0].tracestate.as_deref(),
            Some("arkhe=exec-dispatch"),
            "provedor externo deve receber cabeçalho W3C tracestate"
        );
    }

    // Segunda execução retorna o mesmo recibo sem chamar o provedor novamente.
    let second_bytes = executor
        .execute(&intent)
        .await
        .expect("replay de Commit deve suceder sem novo HTTP");
    assert_eq!(first_bytes, second_bytes);
    assert_eq!(calls.lock().unwrap().len(), 1);

    let (status_ready, body_ready) = probe_readyz(outbox.clone()).await;
    assert_eq!(status_ready, StatusCode::OK);
    assert_eq!(
        body_ready["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(0)
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvVarGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvVarGuard {
    fn capture(keys: &[&'static str]) -> Self {
        let saved = keys.iter().map(|&k| (k, std::env::var(k).ok())).collect();
        Self { saved }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn build_test_live_state(pipeline: Arc<LiveDispatchPipeline>) -> Arc<LiveState> {
    let signer = SigningKey::from_bytes(&[0x44; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("outbox-readyz-key", signer.verifying_key().to_bytes())
        .expect("chave de teste deve ser registrada");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "outbox-readyz-policy".into(),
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
        "outbox-readyz-key",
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
            "postgres://arkhe:arkhe@127.0.0.1:1/arkhe_outbox_readyz_test",
            "tenant-outbox-readyz",
        )
        .expect("pool preguiçoso offline deve inicializar"),
    );

    Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token: "0123456789abcdef0123456789abcdef".into(),
        actor: "agent-outbox-readyz".into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: Some(pipeline),
        cognition_bridge: None,
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(Mutex::new(None)),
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

async fn get_readyz(app: &Router) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .expect("requisição /readyz válida"),
        )
        .await
        .expect("router deve responder /readyz");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 16 * 1024)
        .await
        .expect("corpo JSON de /readyz legível");
    let body: Value = serde_json::from_slice(&bytes).expect("JSON válido em /readyz");
    (status, body)
}

#[tokio::test]
async fn from_env_rejects_in_memory_outbox_with_http_provider_and_readyz_blocks_on_pending_outbox()
{
    let outbox_path = temp_outbox_path("from-env-readyz");
    let providers_json = json!({
        "providers": {
            "DraftDocument": {
                "provider_id": "prod-http-provider",
                "endpoint_url": "https://provider.arkhe.example/execute",
                "bearer_token": "prod-secret-token-at-least-16-bytes",
                "timeout_secs": 15
            }
        }
    })
    .to_string();

    // 1. Fail-closed: provedor HTTP externo configurado sem ARKHE_EXEC_OUTBOX_PATH deve falhar.
    {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvVarGuard::capture(&[
            "ARKHE_EXEC_PROVIDERS_PATH",
            "ARKHE_EXEC_PROVIDERS_JSON",
            "ARKHE_EXEC_OUTBOX_PATH",
        ]);
        std::env::remove_var("ARKHE_EXEC_PROVIDERS_PATH");
        std::env::set_var("ARKHE_EXEC_PROVIDERS_JSON", &providers_json);
        std::env::remove_var("ARKHE_EXEC_OUTBOX_PATH");

        let store = Arc::new(InMemoryEvidenceStore::default());
        let err = match ExecAdapterCapabilityExecutor::from_env_with_store(store.clone()) {
            Ok(_) => panic!(
                "from_env_with_store não pode aceitar provedor HTTP externo sem ARKHE_EXEC_OUTBOX_PATH"
            ),
            Err(err) => err,
        };
        assert!(
            err.contains("FAIL_CLOSED") && err.contains("ARKHE_EXEC_OUTBOX_PATH"),
            "erro fail-closed inesperado: {err}"
        );

        // Espaços em branco também devem falhar fechado.
        std::env::set_var("ARKHE_EXEC_OUTBOX_PATH", "   ");
        let err_blank = match ExecAdapterCapabilityExecutor::from_env_with_store(store.clone()) {
            Ok(_) => panic!("ARKHE_EXEC_OUTBOX_PATH em branco deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err_blank.contains("FAIL_CLOSED") && err_blank.contains("ARKHE_EXEC_OUTBOX_PATH"),
            "erro fail-closed inesperado para caminho em branco: {err_blank}"
        );

        // Com ARKHE_EXEC_OUTBOX_PATH válido, a construção deve suceder.
        std::env::set_var("ARKHE_EXEC_OUTBOX_PATH", outbox_path.to_str().unwrap());
        let configured_executor = ExecAdapterCapabilityExecutor::from_env_with_store(store)
            .expect("from_env_with_store com ARKHE_EXEC_OUTBOX_PATH válido deve suceder");
        assert_eq!(
            configured_executor
                .reconciliation_source()
                .pending_reconciliation_count()
                .await
                .unwrap(),
            0
        );
    }

    // 2. Acoplamento ao /readyz via LiveDispatchPipeline + FileDurableDispatchOutbox + build_router.
    let token = "host-provider-secret-token-readyz-04";
    let outbox = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let behavior = Arc::new(Mutex::new(ProviderBehavior::FailHttp500));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent = local_intent("dave", b"req-outbox-readyz-router-1");
    let key = deterministic_idempotency_key(&intent);
    let err = executor
        .execute(&intent)
        .await
        .expect_err("HTTP 500 ambíguo deve marcar RECONCILIATION_REQUIRED no outbox");
    assert!(err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED));

    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let pipeline = Arc::new(
        LiveDispatchPipeline::async_daemon("tenant-outbox-readyz", queue)
            .with_outbox_reconciliation(executor.reconciliation_source()),
    );
    let state = build_test_live_state(Arc::clone(&pipeline));

    // 2a. Verifica que build_router conecta automaticamente state.dispatch (incluindo
    //     OutboxReconciliationSource) ao CompositePostCrashReconciliationSource em /readyz.
    let router_default = build_router(Arc::clone(&state));
    let (status_default_blocked, body_default_blocked) = get_readyz(&router_default).await;
    assert_eq!(status_default_blocked, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_default_blocked["ready"], json!(false));
    assert_eq!(
        body_default_blocked["components"][POST_CRASH_RECONCILIATION_COMPONENT],
        json!("unavailable")
    );
    assert_eq!(
        body_default_blocked["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(1)
    );
    assert_eq!(
        body_default_blocked["reconciliation_barrier"]["state_code"],
        json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );

    // 2b. Verifica transição completa 503 -> 200 OK com evidence_store saudável e a mesma
    //     LiveDispatchPipeline acoplada ao outbox durável.
    let healthy_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(
        Arc::clone(&pipeline) as Arc<dyn PostCrashReconciliationSource>
    ));
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(healthy_registry, barrier));
    let router_healthy_store = build_router_with_readiness(state, readiness_gate);

    let (status_blocked, body_blocked) = get_readyz(&router_healthy_store).await;
    assert_eq!(status_blocked, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_blocked["ready"], json!(false));
    assert_eq!(
        body_blocked["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(1)
    );
    assert_eq!(
        body_blocked["reconciliation_barrier"]["state_code"],
        json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );

    // 3. Reconcilia a entrada no outbox: /readyz deve liberar para 200 OK.
    let reconciled_receipt = ExternalProviderReceipt {
        provider_id: "mock-draft-provider".into(),
        receipt_id: "reconciled-readyz-rcpt-1".into(),
        status: Some("reconciled".into()),
        raw: json!({"reconciled_by": "operator"}),
    };
    outbox
        .mark_committed(&key, &reconciled_receipt)
        .await
        .expect("reconciliação RECONCILIATION_REQUIRED -> Commit deve suceder");

    let (_, body_default_cleared) = get_readyz(&router_default).await;
    assert_eq!(
        body_default_cleared["components"][POST_CRASH_RECONCILIATION_COMPONENT],
        json!("ready")
    );
    assert_eq!(
        body_default_cleared["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(0)
    );

    let (status_ready, body_ready) = get_readyz(&router_healthy_store).await;
    assert_eq!(status_ready, StatusCode::OK);
    assert_eq!(body_ready["ready"], json!(true));
    assert_eq!(
        body_ready["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(0)
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_dispatch_wal_actor_concurrent_non_blocking_compaction_and_post_restart_replay() {
    let outbox_path = temp_outbox_path("wal-concurrent");
    let token = "host-provider-secret-token-wal-05";
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(
            &outbox_path,
            OutboxWalCompactionConfig {
                min_obsolete_records: 4,
            },
        )
        .expect("outbox WAL deve abrir"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 5);
    let executor = Arc::new(
        ExecAdapterCapabilityExecutor::default_with_store(store.clone())
            .with_provider(client.clone())
            .with_outbox(outbox.clone()),
    );

    // 1. Dispara 12 intenções distintas concorrentemente enquanto uma tarefa paralela
    //    consulta o outbox (evidenciando ausência de bloqueio de worker Tokio).
    let intents: Vec<WorkIntent> = (0..12)
        .map(|i| {
            local_intent(
                "concurrent-agent",
                format!("req-wal-concurrent-{i}").as_bytes(),
            )
        })
        .collect();

    let probe_outbox = Arc::clone(&outbox);
    let probe_task = tokio::spawn(async move {
        let mut observed_polls = 0usize;
        for _ in 0..20 {
            let _ = DurableDispatchOutbox::pending_reconciliation_count(probe_outbox.as_ref())
                .await
                .expect("consulta concorrente ao actor WAL não pode falhar");
            observed_polls += 1;
            tokio::task::yield_now().await;
        }
        observed_polls
    });

    let mut handles = Vec::with_capacity(intents.len());
    for intent in intents.clone() {
        let exec = Arc::clone(&executor);
        handles.push(tokio::spawn(async move { exec.execute(&intent).await }));
    }

    let mut first_receipts = Vec::with_capacity(intents.len());
    for handle in handles {
        let bytes = handle
            .await
            .expect("tarefa concorrente não pode sofrer panic")
            .expect("despacho concorrente deve confirmar Commit");
        first_receipts.push(bytes);
    }
    assert_eq!(probe_task.await.unwrap(), 20);
    assert_eq!(calls.lock().unwrap().len(), intents.len());

    // 2. Verifica formato NDJSON append-only em disco e que a compactação periódica
    //    reduziu o número de linhas abaixo das 24 transições totais (12 Execute + 12 Commit).
    let loaded = load_outbox_file(&outbox_path).expect("WAL NDJSON deve recarregar");
    assert_eq!(loaded.format, OutboxStorageFormat::AppendOnlyWal);
    assert_eq!(loaded.entries.len(), intents.len());
    assert!(
        loaded.wal_record_count < intents.len() * 2,
        "compactação periódica deve manter wal_record_count ({}) abaixo das {} transições brutas",
        loaded.wal_record_count,
        intents.len() * 2
    );

    // 3. Simula reinício pós-restart reabrindo o outbox a partir do WAL em disco e
    //    valida replay idempotente concorrente com 0 chamadas HTTP adicionais.
    drop(executor);
    drop(outbox);
    let reopened = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path).expect("reabertura pós-restart deve suceder"),
    );
    assert_eq!(
        DurableDispatchOutbox::pending_reconciliation_count(reopened.as_ref())
            .await
            .unwrap(),
        0
    );

    let restarted_executor = Arc::new(
        ExecAdapterCapabilityExecutor::default_with_store(store)
            .with_provider(client)
            .with_outbox(reopened.clone()),
    );

    let mut replay_handles = Vec::with_capacity(intents.len());
    for (idx, intent) in intents.into_iter().enumerate() {
        let exec = Arc::clone(&restarted_executor);
        let expected = first_receipts[idx].clone();
        replay_handles.push(tokio::spawn(async move {
            let replayed = exec
                .execute(&intent)
                .await
                .expect("replay pós-restart deve suceder");
            assert_eq!(replayed, expected);
        }));
    }
    for handle in replay_handles {
        handle.await.unwrap();
    }
    assert_eq!(
        calls.lock().unwrap().len(),
        12,
        "replay pós-restart não pode disparar nenhuma chamada HTTP adicional"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn exec_dispatch_wal_actor_loads_legacy_json_snapshot_upgrades_atomically_and_rejects_corrupt_wal(
) {
    let outbox_path = temp_outbox_path("legacy-upgrade");

    let intent_committed = local_intent("legacy-alice", b"req-legacy-committed-1");
    let key_committed = deterministic_idempotency_key(&intent_committed);
    let receipt_committed = ExternalProviderReceipt {
        provider_id: "legacy-provider".into(),
        receipt_id: "legacy-rcpt-1".into(),
        status: Some("settled".into()),
        raw: json!({"source": "legacy-snapshot"}),
    };
    let receipt_digest = compute_provider_receipt_digest(&receipt_committed).unwrap();

    let make_req = |intent: &WorkIntent, key: &str| ExternalProviderRequest {
        intent_digest: intent.digest().to_hex(),
        operation_id: key.to_owned(),
        idempotency_key: key.to_owned(),
        requested_by: intent.requested_by.clone(),
        intent_type: format!("{:?}", intent.intent_type),
        target: intent.target.to_hex(),
        parameters_digest: intent.parameters_digest.to_hex(),
        analysis_digest: Digest32::blake3(b"TEST:LEGACY:ANALYSIS\0", key.as_bytes()).to_hex(),
        source_digest: Digest32::blake3(b"TEST:LEGACY:SRC\0", key.as_bytes()).to_hex(),
        output_digest: Digest32::blake3(b"TEST:LEGACY:OUT\0", key.as_bytes()).to_hex(),
        invariant_id: "invariant.no-direct-identifier".into(),
        module_id: "arkhe-exec-adapter-host".into(),
    };

    let intent_pending = local_intent("legacy-bob", b"req-legacy-pending-2");
    let key_pending = deterministic_idempotency_key(&intent_pending);

    let mut legacy_map = BTreeMap::new();
    legacy_map.insert(
        key_committed.clone(),
        DispatchOutboxEntry {
            idempotency_key: key_committed.clone(),
            state: EffectLedgerState::Commit,
            fence: 2,
            request: make_req(&intent_committed, &key_committed),
            receipt_digest: Some(receipt_digest.clone()),
            receipt: Some(receipt_committed),
            reason: None,
            transitions: vec![
                EffectLedgerTransitionRecord::new(
                    &key_committed,
                    EffectLedgerState::Prepare,
                    EffectLedgerState::Execute,
                    1,
                    None,
                    None,
                )
                .unwrap(),
                EffectLedgerTransitionRecord::new(
                    &key_committed,
                    EffectLedgerState::Execute,
                    EffectLedgerState::Commit,
                    2,
                    Some(receipt_digest),
                    None,
                )
                .unwrap(),
            ],
        },
    );
    legacy_map.insert(
        key_pending.clone(),
        DispatchOutboxEntry {
            idempotency_key: key_pending.clone(),
            state: EffectLedgerState::ReconciliationRequired,
            fence: 2,
            request: make_req(&intent_pending, &key_pending),
            receipt_digest: None,
            receipt: None,
            reason: Some("timeout legado antes da migração WAL".into()),
            transitions: vec![
                EffectLedgerTransitionRecord::new(
                    &key_pending,
                    EffectLedgerState::Prepare,
                    EffectLedgerState::Execute,
                    1,
                    None,
                    None,
                )
                .unwrap(),
                EffectLedgerTransitionRecord::new(
                    &key_pending,
                    EffectLedgerState::Execute,
                    EffectLedgerState::ReconciliationRequired,
                    2,
                    None,
                    Some("timeout legado antes da migração WAL".into()),
                )
                .unwrap(),
            ],
        },
    );

    // 1. Persiste snapshot JSON legado (pretty-printed) em disco e valida detecção retrocompatível.
    fs::write(
        &outbox_path,
        serde_json::to_vec_pretty(&legacy_map).unwrap(),
    )
    .unwrap();
    let pre_loaded = load_outbox_file(&outbox_path).expect("snapshot JSON legado deve carregar");
    assert_eq!(pre_loaded.format, OutboxStorageFormat::LegacyJsonSnapshot);
    assert_eq!(pre_loaded.entries.len(), 2);

    // 2. Abre o actor WAL sobre o snapshot legado, verifica leitura e reconcilia a entrada pendente
    //    (acionando upgrade atômico para NDJSON WAL).
    let outbox = FileDurableDispatchOutbox::open(&outbox_path)
        .expect("FileDurableDispatchOutbox deve abrir snapshot JSON legado");
    assert_eq!(
        DurableDispatchOutbox::pending_reconciliation_count(&outbox)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        outbox
            .get_entry(&key_committed)
            .await
            .unwrap()
            .unwrap()
            .state,
        EffectLedgerState::Commit
    );

    let reconciled_receipt = ExternalProviderReceipt {
        provider_id: "legacy-provider".into(),
        receipt_id: "legacy-reconciled-2".into(),
        status: Some("reconciled".into()),
        raw: json!({"migrated": true}),
    };
    let updated = outbox
        .mark_committed(&key_pending, &reconciled_receipt)
        .await
        .expect("transição sobre snapshot legado deve migrar atomicamente para WAL NDJSON");
    assert_eq!(updated.state, EffectLedgerState::Commit);
    assert_eq!(updated.fence, 3);
    drop(outbox);

    // 3. Reabre após upgrade e verifica formato WAL NDJSON e preservação de ambas as entradas.
    let post_loaded = load_outbox_file(&outbox_path).expect("arquivo migrado deve ser WAL NDJSON");
    assert_eq!(post_loaded.format, OutboxStorageFormat::AppendOnlyWal);
    assert_eq!(post_loaded.entries.len(), 2);

    let reopened = FileDurableDispatchOutbox::open(&outbox_path).unwrap();
    assert_eq!(
        DurableDispatchOutbox::pending_reconciliation_count(&reopened)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        reopened
            .get_entry(&key_pending)
            .await
            .unwrap()
            .unwrap()
            .fence,
        3
    );
    drop(reopened);

    // 4. Fail-closed: linha WAL corrompida deve impedir a reabertura.
    let mut corrupted = fs::read_to_string(&outbox_path).unwrap();
    corrupted.push_str("{\"kind\":\"upsert_entry\",\"schema_version\":1,\"entry\":{TRUNCATED\n");
    fs::write(&outbox_path, corrupted).unwrap();
    let err = FileDurableDispatchOutbox::open(&outbox_path)
        .expect_err("WAL NDJSON corrompido deve falhar fechado na abertura");
    assert!(
        matches!(err, DispatchOutboxError::Storage(_)),
        "esperado DispatchOutboxError::Storage, obtido: {err:?}"
    );

    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn durability_profile_replicated_control_plane_rejects_local_wal_for_f3_in_outbox_and_federation(
) {
    use arkhe_runtime::{
        exec_dispatch::{
            DurabilityBackend, DurabilityPolicy, DurabilityProfile, FailureClass,
            ENV_DURABILITY_PROFILE, WAL_FSYNC_LOCAL_BACKEND,
        },
        federation_wal::{WalQuarantineLedgerStore, WalSeamS7AuthorityStore},
    };

    let outbox_path = temp_outbox_path("durability-f3");

    // 1. ReplicatedControlPlane rejeita FileDurableDispatchOutbox (WAL_fsync_local) para F3.
    let err = FileDurableDispatchOutbox::open_with_profile(
        &outbox_path,
        DurabilityProfile::ReplicatedControlPlane,
    )
    .expect_err("ReplicatedControlPlane deve rejeitar WAL_fsync_local isolado para F3");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("FAIL_CLOSED")
            && err_msg.contains(WAL_FSYNC_LOCAL_BACKEND)
            && err_msg.contains("F3"),
        "erro fail-closed inesperado: {err_msg}"
    );

    // 2. ReplicatedControlPlane rejeita WALs locais de federação (quarentena e Seam S7) para F3.
    let q_err = WalQuarantineLedgerStore::open_ephemeral_with_profile(
        DurabilityProfile::ReplicatedControlPlane,
    )
    .err()
    .expect("WalQuarantineLedgerStore deve rejeitar WAL_fsync_local sob ReplicatedControlPlane");
    assert!(q_err.to_string().contains(WAL_FSYNC_LOCAL_BACKEND));

    let s7_err = WalSeamS7AuthorityStore::open_ephemeral_with_profile(
        DurabilityProfile::ReplicatedControlPlane,
    )
    .err()
    .expect("WalSeamS7AuthorityStore deve rejeitar WAL_fsync_local sob ReplicatedControlPlane");
    assert!(s7_err.to_string().contains(WAL_FSYNC_LOCAL_BACKEND));

    // 3. ReplicatedControlPlane aceita backend replicado em quórum; SingleNodeDev aceita WAL local.
    assert!(DurabilityProfile::ReplicatedControlPlane
        .validate_backend(
            DurabilityBackend::ReplicatedQuorum,
            FailureClass::F3,
            "FileDurableDispatchOutbox"
        )
        .is_ok());
    let single_node = FileDurableDispatchOutbox::open_with_profile(
        &outbox_path,
        DurabilityProfile::SingleNodeDev,
    )
    .expect("SingleNodeDev deve aceitar FileDurableDispatchOutbox");
    drop(single_node);

    // 4. Integração via variável de ambiente em ExecAdapterCapabilityExecutor::from_env_with_store.
    let providers_json = json!({
        "providers": {
            "DraftDocument": {
                "provider_id": "prod-http-provider",
                "endpoint_url": "https://provider.arkhe.example/execute",
                "bearer_token": "prod-secret-token-at-least-16-bytes",
                "timeout_secs": 15
            }
        }
    })
    .to_string();
    {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvVarGuard::capture(&[
            "ARKHE_EXEC_PROVIDERS_PATH",
            "ARKHE_EXEC_PROVIDERS_JSON",
            "ARKHE_EXEC_OUTBOX_PATH",
            ENV_DURABILITY_PROFILE,
        ]);
        std::env::remove_var("ARKHE_EXEC_PROVIDERS_PATH");
        std::env::set_var("ARKHE_EXEC_PROVIDERS_JSON", &providers_json);
        std::env::set_var("ARKHE_EXEC_OUTBOX_PATH", outbox_path.to_str().unwrap());
        std::env::set_var(ENV_DURABILITY_PROFILE, "replicated_control_plane");

        let store = Arc::new(InMemoryEvidenceStore::default());
        let env_err = match ExecAdapterCapabilityExecutor::from_env_with_store(store) {
            Ok(_) => panic!(
                "from_env_with_store deve falhar fechado quando ARKHE_DURABILITY_PROFILE=replicated_control_plane usa WAL local"
            ),
            Err(err) => err,
        };
        assert!(
            env_err.contains(WAL_FSYNC_LOCAL_BACKEND) && env_err.contains("F3"),
            "erro fail-closed de ambiente inesperado: {env_err}"
        );
    }

    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn federation_coordinator_rejects_local_wal_in_replicated_control_plane_profile() {
    use arkhe_federation_proto::MtlsMaterials;
    use arkhe_runtime::{
        emergent_aggregator::EmergentPolicyBudget,
        federation::{
            FederationConfig, FederationCoordinator, FederationError, RegionalHubEndpoint,
            DEFAULT_CASCADE_REVOCATION_SLA_MS,
        },
        federation_wal::{DurabilityProfile, ENV_DURABILITY_PROFILE, WAL_FSYNC_LOCAL_BACKEND},
    };
    use std::time::Duration;

    let build_cfg = |durability_profile: Option<DurabilityProfile>| {
        let verifier_key = SigningKey::from_bytes(&[0x61; 32]);
        let runtime_key = SigningKey::from_bytes(&[0x62; 32]);
        let gateway_key = SigningKey::from_bytes(&[0x63; 32]);
        let cognition_key = SigningKey::from_bytes(&[0x64; 32]);
        FederationConfig {
            instance_id: "runtime-db-t27-integration".into(),
            region_id: "sa-east-1".into(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-db-t27-0".into(),
                region_id: "sa-east-1".into(),
                cognition_url: "https://127.0.0.1:50051".into(),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: cognition_key.verifying_key(),
                verifier_url: "https://127.0.0.1:50052".into(),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: verifier_key.verifying_key(),
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: verifier_key.verifying_key(),
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![verifier_key.verifying_key()],
            gateway_verifying_key: gateway_key.verifying_key(),
            runtime_signing_key: runtime_key,
            mtls: MtlsMaterials {
                ca_cert_pem: b"ca".to_vec(),
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
            },
            tenant_id: "tenant-db-t27".into(),
            rpc_timeout: Duration::from_secs(2),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: Vec::new(),
            correlated_audit_path: None,
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
            local_workload_identity: None,
            trusted_workloads: Vec::new(),
            durability_profile,
        }
    };

    // 1. Config explícita ReplicatedControlPlane deve rejeitar WAL_fsync_local fail-closed.
    let explicit_err =
        FederationCoordinator::try_new(build_cfg(Some(DurabilityProfile::ReplicatedControlPlane)))
            .err()
            .expect(
                "FederationCoordinator deve rejeitar WAL_fsync_local em ReplicatedControlPlane",
            );
    assert!(
        matches!(
            explicit_err,
            FederationError::AuditSinkFailed(ref msg)
                if msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                    && msg.contains("DB-ASI-I03")
                    && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
        ),
        "erro fail-closed inesperado em config explícita: {explicit_err:?}"
    );

    // 2. Resolução via ARKHE_DURABILITY_PROFILE=replicated_control_plane com durability_profile=None.
    {
        let _lock = ENV_LOCK.lock().unwrap();
        let _guard = EnvVarGuard::capture(&[ENV_DURABILITY_PROFILE]);
        std::env::set_var(ENV_DURABILITY_PROFILE, "replicated_control_plane");

        let env_err = FederationCoordinator::try_new(build_cfg(None))
            .err()
            .expect(
                "FederationCoordinator deve rejeitar WAL_fsync_local via ARKHE_DURABILITY_PROFILE=replicated_control_plane",
            );
        assert!(
            matches!(
                env_err,
                FederationError::AuditSinkFailed(ref msg)
                    if msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                        && msg.contains("DB-ASI-I03")
                        && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
            ),
            "erro fail-closed inesperado via env: {env_err:?}"
        );
    }
}

#[tokio::test]
async fn fencing_epoch_guard_tuple_rejects_stale_commit_seq_with_err_stale_commit_seq_over_http() {
    use arkhe_runtime::http_auth::{
        auth_middleware, AuthenticatedActor, HttpAuthConfig, ERR_STALE_COMMIT_SEQ,
        HEADER_COMMIT_SEQ, HEADER_FENCING_EPOCH,
    };
    use axum::{extract::Extension, http::header::AUTHORIZATION, middleware::from_fn_with_state};

    let config = Arc::new(HttpAuthConfig::static_dev(
        "tuple-consumer-secret-token",
        "consumer-tenant",
    ));
    let app = Router::new()
        .route(
            "/mutate",
            post(
                |Extension(auth): Extension<AuthenticatedActor>| async move {
                    Json(json!({
                        "actor": auth.actor,
                        "protocol_epoch": auth.fencing_epoch,
                        "commit_seq": auth.commit_seq,
                    }))
                },
            ),
        )
        .layer(from_fn_with_state(config, auth_middleware));

    // 1. Primeira requisição com (protocol_epoch=10, commit_seq=5) é aceita.
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mutate")
                .header(AUTHORIZATION, "Bearer tuple-consumer-secret-token")
                .header(HEADER_FENCING_EPOCH, "10")
                .header(HEADER_COMMIT_SEQ, "5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body: Value =
        serde_json::from_slice(&to_bytes(ok_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(ok_body["protocol_epoch"], json!(10));
    assert_eq!(ok_body["commit_seq"], json!(5));

    // 2. Requisição com commit_seq regressivo (10, 4) é rejeitada com 409 ERR_STALE_COMMIT_SEQ.
    let stale_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mutate")
                .header(AUTHORIZATION, "Bearer tuple-consumer-secret-token")
                .header(HEADER_FENCING_EPOCH, "10")
                .header(HEADER_COMMIT_SEQ, "4")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    let stale_body: Value =
        serde_json::from_slice(&to_bytes(stale_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(stale_body["code"], json!(ERR_STALE_COMMIT_SEQ));
    assert_eq!(stale_body["protocol_epoch"], json!(10));
    assert_eq!(stale_body["presented_commit_seq"], json!(4));
    assert_eq!(stale_body["last_accepted_commit_seq"], json!(5));

    // 3. Avanço para nova época (11, 1) sucede.
    let next_epoch_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mutate")
                .header(AUTHORIZATION, "Bearer tuple-consumer-secret-token")
                .header(HEADER_FENCING_EPOCH, "11")
                .header(HEADER_COMMIT_SEQ, "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(next_epoch_resp.status(), StatusCode::OK);
}

struct FailingReconciliationSource {
    error_message: String,
}

#[async_trait]
impl PostCrashReconciliationSource for FailingReconciliationSource {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        Err(self.error_message.clone())
    }
}

async fn probe_readyz_with_source(
    source: Arc<dyn PostCrashReconciliationSource>,
) -> (StatusCode, Value) {
    let health = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(source));
    let gate = Arc::new(RuntimeReadinessGate::new(health, barrier));
    let router = health_and_readyz_router(gate);
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

fn single_shot_fault_hook(
    target: OutboxWalFaultPoint,
    reason: &'static str,
) -> (OutboxWalFaultHook, Arc<Mutex<Vec<OutboxWalFaultPoint>>>) {
    let triggered = Arc::new(Mutex::new(Vec::new()));
    let triggered_clone = Arc::clone(&triggered);
    let hook: OutboxWalFaultHook = Arc::new(move |point| {
        if point == target {
            let mut guard = triggered_clone.lock().unwrap();
            if guard.is_empty() {
                guard.push(point);
                return Err(reason.to_owned());
            }
        }
        Ok(())
    });
    (hook, triggered)
}

#[tokio::test]
async fn test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges() {
    let outbox_path = temp_outbox_path("crash-mid-recovery");
    let token = "host-provider-secret-token-crash-06";
    let low_compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 2,
    };

    // 1. Fase A: crash determinístico no meio da escrita da compactação (CompactionMidWrite).
    let (mid_write_hook, mid_write_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::CompactionMidWrite { records_written: 1 },
        "crash simulado no meio da compactação do WAL",
    );
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &outbox_path,
            low_compaction,
            Some(mid_write_hook),
        )
        .expect("abertura inicial do outbox WAL deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, calls, server_handle) =
        spawn_mock_provider(token, behavior.clone(), outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("crash-alice", b"req-crash-commit-1");
    let key_1 = deterministic_idempotency_key(&intent_1);
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve confirmar Commit");

    // intent_2 falha com HTTP 500 e aciona compactação (obsolete_records == 2),
    // disparando CompactionMidWrite após o append já ter sido persistido em disco.
    *behavior.lock().unwrap() = ProviderBehavior::FailHttp500;
    let intent_2 = local_intent("crash-bob", b"req-crash-pending-2");
    let key_2 = deterministic_idempotency_key(&intent_2);
    let mid_write_err = executor
        .execute(&intent_2)
        .await
        .expect_err("CompactionMidWrite deve falhar fechado durante compactação");
    assert!(
        mid_write_err.contains("CompactionMidWrite"),
        "erro deve registrar o ponto CompactionMidWrite, obtido: {mid_write_err}"
    );
    assert_eq!(
        *mid_write_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::CompactionMidWrite { records_written: 1 }]
    );

    // Simula queda abrupta do processo e reabertura limpa do WAL.
    drop(executor);
    drop(outbox);

    let wal_bytes_after_mid_write = fs::read(&outbox_path).unwrap();
    let reopened_after_mid_write = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path)
            .expect("WAL principal deve permanecer íntegro após crash em CompactionMidWrite"),
    );
    assert_eq!(
        reopened_after_mid_write
            .get_entry(&key_1)
            .await
            .unwrap()
            .unwrap()
            .state,
        EffectLedgerState::Commit
    );
    assert_eq!(
        reopened_after_mid_write
            .get_entry(&key_2)
            .await
            .unwrap()
            .unwrap()
            .state,
        EffectLedgerState::ReconciliationRequired
    );

    // Passividade de /readyz (Nível 3): deve permanecer 503 sem mutar o WAL em disco.
    let (status_mid_write, body_mid_write) = probe_readyz(reopened_after_mid_write.clone()).await;
    assert_eq!(status_mid_write, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_mid_write["ready"], json!(false));
    assert_eq!(
        body_mid_write["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(1)
    );
    assert_eq!(
        body_mid_write["reconciliation_barrier"]["state_code"],
        json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );
    assert_eq!(
        fs::read(&outbox_path).unwrap(),
        wal_bytes_after_mid_write,
        "sonda /readyz deve ser estritamente passiva e não mutar o WAL"
    );
    drop(reopened_after_mid_write);

    // 2. Fase B: crash determinístico imediatamente antes do rename atômico (CompactionBeforeRename).
    let (before_rename_hook, before_rename_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::CompactionBeforeRename,
        "crash simulado imediatamente antes do rename atômico do WAL",
    );
    let outbox_before_rename = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &outbox_path,
            low_compaction,
            Some(before_rename_hook),
        )
        .expect("reabertura com hook CompactionBeforeRename deve suceder"),
    );
    *behavior.lock().unwrap() = ProviderBehavior::Accept;
    let exec_before_rename = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox_before_rename.clone());

    let calls_before_intent_3 = calls.lock().unwrap().len();
    let intent_3 = local_intent("crash-carol", b"req-crash-before-rename-3");
    let key_3 = deterministic_idempotency_key(&intent_3);
    let before_rename_err = exec_before_rename
        .execute(&intent_3)
        .await
        .expect_err("CompactionBeforeRename deve falhar fechado antes do rename");
    assert!(
        before_rename_err.contains("CompactionBeforeRename"),
        "erro deve registrar CompactionBeforeRename, obtido: {before_rename_err}"
    );
    assert_eq!(
        *before_rename_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::CompactionBeforeRename]
    );
    assert_eq!(
        calls.lock().unwrap().len(),
        calls_before_intent_3,
        "falha durante begin_execute não pode disparar chamada HTTP externa"
    );

    drop(exec_before_rename);
    drop(outbox_before_rename);

    let reopened_after_before_rename = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path)
            .expect("WAL deve reabrir após crash em CompactionBeforeRename"),
    );
    assert_eq!(
        reopened_after_before_rename
            .get_entry(&key_3)
            .await
            .unwrap()
            .unwrap()
            .state,
        EffectLedgerState::Execute
    );
    let (status_before_rename, body_before_rename) =
        probe_readyz(reopened_after_before_rename.clone()).await;
    assert_eq!(status_before_rename, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body_before_rename["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(2)
    );
    drop(reopened_after_before_rename);

    // 3. Fase C: crash determinístico imediatamente após o rename atômico (CompactionAfterRename).
    let (after_rename_hook, after_rename_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::CompactionAfterRename,
        "crash simulado imediatamente após rename atômico do WAL",
    );
    let outbox_after_rename = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &outbox_path,
            low_compaction,
            Some(after_rename_hook),
        )
        .expect("reabertura com hook CompactionAfterRename deve suceder"),
    );
    let after_rename_err = outbox_after_rename
        .mark_compensated(&key_3, "compensado após crash pré-rename sem envio externo")
        .await
        .expect_err("CompactionAfterRename deve falhar fechado após o rename");
    assert!(
        matches!(after_rename_err, DispatchOutboxError::Storage(ref msg) if msg.contains("CompactionAfterRename")),
        "esperado DispatchOutboxError::Storage com CompactionAfterRename, obtido: {after_rename_err:?}"
    );
    assert_eq!(
        *after_rename_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::CompactionAfterRename]
    );
    drop(outbox_after_rename);

    // Como o rename atômico já foi concluído, o WAL reaberto deve estar compactado e convergente.
    let loaded_after_rename =
        load_outbox_file(&outbox_path).expect("WAL compactado pós-rename deve carregar");
    assert_eq!(
        loaded_after_rename.format,
        OutboxStorageFormat::AppendOnlyWal
    );
    assert_eq!(loaded_after_rename.entries.len(), 3);
    assert_eq!(loaded_after_rename.wal_record_count, 3);
    assert_eq!(loaded_after_rename.obsolete_records, 0);
    assert_eq!(
        loaded_after_rename.entries[&key_1].state,
        EffectLedgerState::Commit
    );
    assert_eq!(
        loaded_after_rename.entries[&key_2].state,
        EffectLedgerState::ReconciliationRequired
    );
    assert_eq!(
        loaded_after_rename.entries[&key_3].state,
        EffectLedgerState::Compensate
    );

    // 4. Fase D: crash determinístico durante recovery (RecoveryAfterRecord e RecoveryBeforeReady).
    let wal_bytes_before_recovery_faults = fs::read(&outbox_path).unwrap();
    let (recovery_record_hook, recovery_record_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::RecoveryAfterRecord { record_index: 2 },
        "crash simulado no meio do replay de recovery do WAL",
    );
    let recovery_record_err = FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
        &outbox_path,
        low_compaction,
        Some(recovery_record_hook),
    )
    .expect_err("crash em RecoveryAfterRecord deve falhar fechado na abertura");
    assert!(
        matches!(recovery_record_err, DispatchOutboxError::Storage(ref msg) if msg.contains("RecoveryAfterRecord")),
        "esperado DispatchOutboxError::Storage com RecoveryAfterRecord, obtido: {recovery_record_err:?}"
    );
    assert_eq!(
        *recovery_record_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::RecoveryAfterRecord { record_index: 2 }]
    );

    // Falha de recovery exposta à barreira /readyz deve manter 503 Unavailable fail-closed.
    let (status_recovery_fail, body_recovery_fail) =
        probe_readyz_with_source(Arc::new(FailingReconciliationSource {
            error_message: recovery_record_err.to_string(),
        }))
        .await;
    assert_eq!(status_recovery_fail, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_recovery_fail["ready"], json!(false));
    assert_eq!(
        body_recovery_fail["components"][POST_CRASH_RECONCILIATION_COMPONENT],
        json!("unavailable")
    );
    assert_eq!(
        body_recovery_fail["reconciliation_barrier"]["state_code"],
        json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
    );

    let (recovery_ready_hook, recovery_ready_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::RecoveryBeforeReady,
        "crash simulado ao finalizar recovery do WAL",
    );
    let recovery_ready_err = FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
        &outbox_path,
        low_compaction,
        Some(recovery_ready_hook),
    )
    .expect_err("crash em RecoveryBeforeReady deve falhar fechado na abertura");
    assert!(
        matches!(recovery_ready_err, DispatchOutboxError::Storage(ref msg) if msg.contains("RecoveryBeforeReady")),
        "esperado DispatchOutboxError::Storage com RecoveryBeforeReady, obtido: {recovery_ready_err:?}"
    );
    assert_eq!(
        *recovery_ready_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::RecoveryBeforeReady]
    );
    assert_eq!(
        fs::read(&outbox_path).unwrap(),
        wal_bytes_before_recovery_faults,
        "falhas de recovery não podem mutar o WAL em disco"
    );

    // 5. Fase E: truncamento parcial mid-record (fail-closed consistente em reaberturas repetidas).
    let truncated_mid_record =
        &wal_bytes_before_recovery_faults[..wal_bytes_before_recovery_faults.len() - 25];
    fs::write(&outbox_path, truncated_mid_record).unwrap();
    for _ in 0..3 {
        let err = FileDurableDispatchOutbox::open(&outbox_path)
            .expect_err("WAL truncado no meio de um registro deve falhar fechado");
        assert!(
            matches!(err, DispatchOutboxError::Storage(_)),
            "esperado DispatchOutboxError::Storage para WAL truncado, obtido: {err:?}"
        );
    }
    assert_eq!(fs::read(&outbox_path).unwrap(), truncated_mid_record);

    // 6. Fase F: truncamento parcial em fronteira de registro (perda da linha Commit final,
    //    preservando entrada em Execute) + reabertura repetida verificando convergência lógica
    //    (Nível 1) e passividade da barreira /readyz (Nível 3).
    fs::write(&outbox_path, &wal_bytes_before_recovery_faults).unwrap();
    let outbox_no_compact = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(
            &outbox_path,
            OutboxWalCompactionConfig {
                min_obsolete_records: 64,
            },
        )
        .expect("reabertura do WAL íntegro deve suceder"),
    );
    let exec_no_compact = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox_no_compact.clone());
    let intent_4 = local_intent("crash-dave", b"req-crash-trunc-boundary-4");
    let key_4 = deterministic_idempotency_key(&intent_4);
    exec_no_compact
        .execute(&intent_4)
        .await
        .expect("intent_4 deve confirmar Commit antes do truncamento em fronteira");
    drop(exec_no_compact);
    drop(outbox_no_compact);

    let full_wal_text = fs::read_to_string(&outbox_path).unwrap();
    let wal_lines: Vec<&str> = full_wal_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        wal_lines.len(),
        5,
        "esperadas 3 linhas compactadas + Execute e Commit de intent_4"
    );
    let mut prefix_wal = wal_lines[..4].join("\n");
    prefix_wal.push('\n');
    fs::write(&outbox_path, &prefix_wal).unwrap();
    // Simula queda antes da ancoragem do 5º registro (Commit), sincronizando o sidecar
    // ao prefixo de 4 registros efetivamente confirmados antes do crash.
    let prefix_anchor = arkhe_runtime::exec_dispatch::compute_outbox_wal_tail_anchor(&prefix_wal)
        .expect("âncora do prefixo de 4 registros deve ser válida");
    fs::write(
        arkhe_runtime::exec_dispatch::OutboxWalTailAnchor::sidecar_path(&outbox_path),
        serde_json::to_vec(&prefix_anchor).unwrap(),
    )
    .unwrap();

    let expected_snapshot =
        load_outbox_file(&outbox_path).expect("prefixo válido do WAL deve recarregar");
    assert_eq!(expected_snapshot.entries.len(), 4);
    assert_eq!(
        expected_snapshot.entries[&key_4].state,
        EffectLedgerState::Execute
    );

    // Reabertura repetida (5 ciclos) deve convergir logicamente ao mesmo mapa de entradas
    // e manter /readyz passivamente bloqueado em 503 Service Unavailable.
    for _ in 0..5 {
        let loaded = load_outbox_file(&outbox_path).expect("reabertura repetida deve suceder");
        assert_eq!(
            loaded.entries, expected_snapshot.entries,
            "convergência lógica (Nível 1) violada entre reaberturas repetidas"
        );
        let reopened = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
        let (status, body) = probe_readyz(reopened.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["ready"], json!(false));
        assert_eq!(
            body["reconciliation_barrier"]["pending_reconciliation_count"],
            json!(2)
        );
        assert_eq!(
            body["reconciliation_barrier"]["state_code"],
            json!(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED)
        );
        assert_eq!(
            fs::read_to_string(&outbox_path).unwrap(),
            prefix_wal,
            "reabertura repetida e /readyz não podem mutar o WAL em disco"
        );
        drop(reopened);
    }

    // Reenvio de intent_4 (preso em Execute após truncamento parcial) deve ser bloqueado
    // fail-closed com 0 chamadas HTTP extras.
    let reopened_final = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let restarted_executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(reopened_final.clone());
    let calls_before_retry = calls.lock().unwrap().len();
    let retry_err = restarted_executor
        .execute(&intent_4)
        .await
        .expect_err("reenvio de entrada presa em Execute após truncamento deve falhar fechado");
    assert!(
        retry_err.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED),
        "erro deve citar DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED, obtido: {retry_err}"
    );
    assert_eq!(
        calls.lock().unwrap().len(),
        calls_before_retry,
        "reenvio bloqueado não pode disparar nova chamada HTTP"
    );

    // 7. Após reconciliação explícita de todas as pendências (key_2 e key_4), /readyz libera 200 OK.
    for (pending_key, rcpt_id) in [(&key_2, "rcpt-reconciled-2"), (&key_4, "rcpt-reconciled-4")] {
        let receipt = ExternalProviderReceipt {
            provider_id: "mock-draft-provider".into(),
            receipt_id: rcpt_id.into(),
            status: Some("reconciled".into()),
            raw: json!({"reconciled_after_crash": true}),
        };
        reopened_final
            .mark_committed(pending_key, &receipt)
            .await
            .expect("reconciliação pós-crash para Commit deve suceder");
    }
    drop(restarted_executor);
    drop(reopened_final);

    let reconciled_reopened = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let (status_ready, body_ready) = probe_readyz(reconciled_reopened).await;
    assert_eq!(status_ready, StatusCode::OK);
    assert_eq!(body_ready["ready"], json!(true));
    assert_eq!(
        body_ready["reconciliation_barrier"]["pending_reconciliation_count"],
        json!(0)
    );
    assert!(body_ready["reconciliation_barrier"]["state_code"].is_null());

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(
        arkhe_runtime::exec_dispatch::OutboxWalTailAnchor::sidecar_path(&outbox_path),
    );
}

#[tokio::test]
async fn outbox_wal_tail_suppression_is_detected_fail_closed() {
    use arkhe_runtime::exec_dispatch::{
        compute_outbox_wal_tail_anchor, verify_outbox_wal_tail_continuity, ERR_WAL_TAIL_SUPPRESSION,
    };

    let outbox_path = temp_outbox_path("db-t02-wal-tail-suppression");
    let token = "host-provider-secret-token-db-t02-07";
    let no_compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 64,
    };
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, no_compaction)
            .expect("abertura inicial do WAL do outbox deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("db-t02-alice", b"req-db-t02-wal-1");
    let intent_2 = local_intent("db-t02-bob", b"req-db-t02-wal-2");
    let key_2 = deterministic_idempotency_key(&intent_2);
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve confirmar Commit no WAL");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve confirmar Commit no WAL");
    drop(executor);
    drop(outbox);

    // 1. Calcula âncora da cauda sobre o WAL íntegro (4 registros: Execute+Commit x 2).
    let intact_wal = fs::read_to_string(&outbox_path).unwrap();
    let anchor = compute_outbox_wal_tail_anchor(&intact_wal)
        .expect("âncora da cauda deve ser calculada sobre WAL íntegro");
    assert_eq!(anchor.expected_wal_record_count, 4);
    assert_eq!(anchor.tail_idempotency_key, key_2);
    assert_eq!(anchor.tail_fence, 2);

    // 2. Verificação no WAL íntegro deve suceder.
    let verified = verify_outbox_wal_tail_continuity(&outbox_path, &anchor)
        .expect("WAL íntegro deve passar na guarda de continuidade da cauda");
    assert_eq!(verified.wal_record_count, 4);
    assert_eq!(verified.entries[&key_2].state, EffectLedgerState::Commit);

    // 3. DB-T02: supressão silenciosa do último registro da cauda do WAL deve falhar fechado.
    let lines: Vec<&str> = intact_wal
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4);
    let mut suppressed_tail = lines[..3].join("\n");
    suppressed_tail.push('\n');
    fs::write(&outbox_path, &suppressed_tail).unwrap();

    // Mesmo que load_outbox_file veja JSON sintaticamente válido no prefixo, a guarda de cauda
    // DEVE detectar imediatamente a supressão com ERR_WAL_TAIL_SUPPRESSION.
    let err = verify_outbox_wal_tail_continuity(&outbox_path, &anchor)
        .expect_err("supressão silenciosa da cauda do WAL deve falhar fechado");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("FAIL_CLOSED") && err_msg.contains(ERR_WAL_TAIL_SUPPRESSION),
        "erro esperado com FAIL_CLOSED e {ERR_WAL_TAIL_SUPPRESSION}, obtido: {err_msg}"
    );

    // 4. Substituição silenciosa da cauda (mesma contagem de linhas, conteúdo divergente) também
    //    deve falhar fechado por divergência do digest encadeado.
    let mut replaced_tail = lines[..3].join("\n");
    replaced_tail.push('\n');
    replaced_tail.push_str(lines[0]);
    replaced_tail.push('\n');
    fs::write(&outbox_path, &replaced_tail).unwrap();
    let replace_err = verify_outbox_wal_tail_continuity(&outbox_path, &anchor)
        .expect_err("substituição silenciosa da cauda deve falhar fechado");
    assert!(
        replace_err.to_string().contains(ERR_WAL_TAIL_SUPPRESSION)
            || matches!(replace_err, DispatchOutboxError::Storage(_)),
        "substituição silenciosa da cauda deve ser rejeitada, obtido: {replace_err}"
    );

    // 5. Restaura WAL íntegro e confirma que novos appends após a âncora continuam válidos.
    fs::write(&outbox_path, &intact_wal).unwrap();
    let reopened = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, no_compaction)
            .expect("WAL restaurado deve reabrir"),
    );
    let restarted_executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(reopened);
    let intent_3 = local_intent("db-t02-carol", b"req-db-t02-wal-3");
    restarted_executor
        .execute(&intent_3)
        .await
        .expect("intent_3 após âncora deve confirmar Commit");
    let extended = verify_outbox_wal_tail_continuity(&outbox_path, &anchor)
        .expect("novos appends válidos após a âncora devem preservar continuidade");
    assert_eq!(extended.wal_record_count, 6);

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
}

#[tokio::test]
async fn probabilistic_filter_corruption_triggers_err_db_asi_filter_corruption_and_authoritative_fallback(
) {
    use arkhe_runtime::exec_dispatch::{
        ChecksummedBloomFilter, FilterLookupOutcome, ERR_DB_ASI_FILTER_CORRUPTION,
    };

    let outbox_path = temp_outbox_path("db-t14b-bloom-corruption");
    let token = "host-provider-secret-token-db-t14b-08";
    let outbox = Arc::new(FileDurableDispatchOutbox::open(&outbox_path).unwrap());
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent_present = local_intent("db-t14b-alice", b"req-db-t14b-present-1");
    let key_present = deterministic_idempotency_key(&intent_present);
    executor
        .execute(&intent_present)
        .await
        .expect("registro autoritativo deve ser confirmado no outbox");

    let authoritative_snapshot = load_outbox_file(&outbox_path)
        .expect("storage autoritativo do outbox deve carregar")
        .entries;
    assert!(authoritative_snapshot.contains_key(&key_present));

    // 1. Constrói filtro probabilístico com checksum BLAKE3 e valida caminho íntegro.
    let mut filter = ChecksummedBloomFilter::new(256, 3).expect("filtro Bloom válido");
    filter.insert(&key_present);
    assert_eq!(filter.may_contain(&key_present), Ok(true));

    let hit = filter.lookup_with_authoritative_fallback(&key_present, |k| {
        authoritative_snapshot.get(k).cloned()
    });
    assert!(
        matches!(hit, FilterLookupOutcome::AuthoritativeHit(ref entry) if entry.state == EffectLedgerState::Commit),
        "filtro íntegro deve confirmar registro autoritativo, obtido: {hit:?}"
    );

    let absent_outcome = filter
        .lookup_with_authoritative_fallback("non-existent-key-db-t14b", |k| {
            authoritative_snapshot.get(k).cloned()
        });
    assert!(
        matches!(
            absent_outcome,
            FilterLookupOutcome::ConfirmedAbsent | FilterLookupOutcome::FalsePositiveCleared
        ),
        "chave ausente nunca pode produzir hit fantasma, obtido: {absent_outcome:?}"
    );

    // 2. DB-T14b: corrompe um bit da chave existente sem atualizar o checksum
    //    (simulando falso negativo silencioso por bit-rot / adulteração).
    let target_bit = filter.probe_positions(&key_present)[0];
    filter.flip_bit_without_rechecksum(target_bit);

    let err = filter
        .may_contain(&key_present)
        .expect_err("corrupção de bits no filtro deve falhar fechado via checksum");
    assert_eq!(err.code, ERR_DB_ASI_FILTER_CORRUPTION);
    assert!(
        err.to_string().contains("FAIL_CLOSED")
            && err.to_string().contains(ERR_DB_ASI_FILTER_CORRUPTION),
        "erro deve citar FAIL_CLOSED e {ERR_DB_ASI_FILTER_CORRUPTION}, obtido: {err}"
    );

    // 3. Fallback autoritativo obrigatório recupera o registro existente sem falso negativo silencioso.
    let fallback = filter.lookup_with_authoritative_fallback(&key_present, |k| {
        authoritative_snapshot.get(k).cloned()
    });
    match fallback {
        FilterLookupOutcome::CorruptionDetectedFallback {
            error,
            authoritative_value,
        } => {
            assert_eq!(error.code, ERR_DB_ASI_FILTER_CORRUPTION);
            let recovered = authoritative_value
                .expect("fallback autoritativo deve recuperar registro existente no outbox");
            assert_eq!(recovered.idempotency_key, key_present);
            assert_eq!(recovered.state, EffectLedgerState::Commit);
        }
        other => panic!(
            "esperado FilterLookupOutcome::CorruptionDetectedFallback com registro recuperado, obtido: {other:?}"
        ),
    }

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(
        arkhe_runtime::exec_dispatch::OutboxWalTailAnchor::sidecar_path(&outbox_path),
    );
}

#[tokio::test]
async fn outbox_reopen_detects_wal_tail_suppression_via_persisted_anchor() {
    use arkhe_runtime::exec_dispatch::{
        compute_outbox_wal_tail_anchor, OutboxWalTailAnchor, ERR_WAL_TAIL_SUPPRESSION,
    };

    let outbox_path = temp_outbox_path("db-t02-reopen-persisted-anchor");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t02-reopen-09";
    let no_compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 64,
    };

    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, no_compaction)
            .expect("abertura inicial do outbox durável deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("db-t02-reopen-alice", b"req-db-t02-reopen-1");
    let intent_2 = local_intent("db-t02-reopen-bob", b"req-db-t02-reopen-2");
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve confirmar Commit");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve confirmar Commit");
    drop(executor);
    drop(outbox);

    // 1. Confirma que o sidecar de âncora foi persistido atomicamente pelo OutboxWalActor
    //    e coincide com o digest encadeado calculado sobre o WAL íntegro.
    assert!(
        anchor_path.exists(),
        "sidecar de âncora da cauda deve existir após appends duráveis"
    );
    let intact_wal = fs::read_to_string(&outbox_path).unwrap();
    let expected_anchor = compute_outbox_wal_tail_anchor(&intact_wal).unwrap();
    let persisted_anchor: OutboxWalTailAnchor =
        serde_json::from_str(&fs::read_to_string(&anchor_path).unwrap()).unwrap();
    assert_eq!(persisted_anchor, expected_anchor);
    assert_eq!(persisted_anchor.expected_wal_record_count, 4);

    // 2. Suprime silenciosamente a última linha do WAL (mantendo NDJSON sintaticamente válido)
    //    e reabre via FileDurableDispatchOutbox::open esperando erro fail-closed ERR_WAL_TAIL_SUPPRESSION.
    let lines: Vec<&str> = intact_wal
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4);
    let mut suppressed_tail = lines[..3].join("\n");
    suppressed_tail.push('\n');
    fs::write(&outbox_path, &suppressed_tail).unwrap();

    let reopen_err = FileDurableDispatchOutbox::open(&outbox_path)
        .expect_err("reabertura com cauda do WAL suprimida deve falhar fechado");
    let reopen_err_msg = reopen_err.to_string();
    assert!(
        reopen_err_msg.contains("FAIL_CLOSED") && reopen_err_msg.contains(ERR_WAL_TAIL_SUPPRESSION),
        "erro esperado com FAIL_CLOSED e {ERR_WAL_TAIL_SUPPRESSION}, obtido: {reopen_err_msg}"
    );

    // 3. Restaura o WAL íntegro, força compactação e verifica que supressão pós-compactação
    //    também é detectada na reabertura via sidecar atualizado atomicamente.
    fs::write(&outbox_path, &intact_wal).unwrap();
    let compacted_outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(
            &outbox_path,
            OutboxWalCompactionConfig {
                min_obsolete_records: 1,
            },
        )
        .expect("reabertura com WAL íntegro deve suceder"),
    );
    let compacted_executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(compacted_outbox.clone());
    let intent_3 = local_intent("db-t02-reopen-carol", b"req-db-t02-reopen-3");
    compacted_executor
        .execute(&intent_3)
        .await
        .expect("intent_3 deve confirmar Commit e acionar compactação atômica");
    drop(compacted_executor);
    drop(compacted_outbox);

    let compacted_wal = fs::read_to_string(&outbox_path).unwrap();
    let compacted_lines: Vec<&str> = compacted_wal
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        compacted_lines.len(),
        3,
        "WAL compactado deve conter exatamente 3 entradas vivas"
    );
    let mut suppressed_compacted = compacted_lines[..2].join("\n");
    suppressed_compacted.push('\n');
    fs::write(&outbox_path, &suppressed_compacted).unwrap();

    let post_compact_err = FileDurableDispatchOutbox::open(&outbox_path)
        .expect_err("supressão da cauda após compactação deve falhar fechado na reabertura");
    assert!(
        post_compact_err.to_string().contains("FAIL_CLOSED")
            && post_compact_err
                .to_string()
                .contains(ERR_WAL_TAIL_SUPPRESSION),
        "erro pós-compactação deve citar FAIL_CLOSED e {ERR_WAL_TAIL_SUPPRESSION}, obtido: {post_compact_err}"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_lookup_uses_checksummed_bloom_filter_with_authoritative_fallback() {
    use arkhe_runtime::exec_dispatch::{
        FilterLookupOutcome, OutboxWalTailAnchor, ERR_DB_ASI_FILTER_CORRUPTION,
    };

    let outbox_path = temp_outbox_path("db-t14b-actor-bloom-lookup");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t14b-actor-10";
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(
            &outbox_path,
            OutboxWalCompactionConfig {
                min_obsolete_records: 2,
            },
        )
        .expect("abertura do outbox com filtro Bloom deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("db-t14b-actor-alice", b"req-db-t14b-actor-1");
    let key_1 = deterministic_idempotency_key(&intent_1);
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve ser persistido e indexado no ChecksummedBloomFilter");

    // 1. Caminho íntegro: consulta diagnóstica passa pelo ChecksummedBloomFilter no OutboxWalActor.
    let hit = outbox
        .lookup_entry_with_filter_diagnostics(&key_1)
        .await
        .expect("consulta diagnóstica íntegra deve suceder");
    assert!(
        matches!(hit, FilterLookupOutcome::AuthoritativeHit(ref entry) if entry.idempotency_key == key_1 && entry.state == EffectLedgerState::Commit),
        "esperado AuthoritativeHit para chave persistida, obtido: {hit:?}"
    );

    let absent = outbox
        .lookup_entry_with_filter_diagnostics("non-existent-key-actor-db-t14b")
        .await
        .expect("consulta diagnóstica de chave ausente deve suceder");
    assert!(
        matches!(
            absent,
            FilterLookupOutcome::ConfirmedAbsent | FilterLookupOutcome::FalsePositiveCleared
        ),
        "chave ausente nunca pode produzir hit fantasma, obtido: {absent:?}"
    );

    // 2. Injeta corrupção de 1 bit no ChecksummedBloomFilter do OutboxWalActor sem recomputar checksum.
    let _flipped_bit = outbox
        .inject_bloom_filter_bit_corruption(&key_1)
        .await
        .expect("injeção de corrupção no filtro Bloom do actor deve suceder");

    // 3. Consulta diagnóstica detecta ERR_DB_ASI_FILTER_CORRUPTION e executa fallback autoritativo.
    let corrupted_outcome = outbox
        .lookup_entry_with_filter_diagnostics(&key_1)
        .await
        .expect("consulta diagnóstica com corrupção deve retornar outcome de fallback");
    match corrupted_outcome {
        FilterLookupOutcome::CorruptionDetectedFallback {
            error,
            authoritative_value,
        } => {
            assert_eq!(error.code, ERR_DB_ASI_FILTER_CORRUPTION);
            let recovered = authoritative_value
                .expect("fallback autoritativo deve recuperar entrada existente do outbox");
            assert_eq!(recovered.idempotency_key, key_1);
            assert_eq!(recovered.state, EffectLedgerState::Commit);
        }
        other => panic!(
            "esperado FilterLookupOutcome::CorruptionDetectedFallback com ERR_DB_ASI_FILTER_CORRUPTION, obtido: {other:?}"
        ),
    }

    // 4. Caminho padrão get_entry() também executa fallback autoritativo sem falso negativo silencioso.
    let entry_via_get = outbox
        .get_entry(&key_1)
        .await
        .expect("get_entry deve suceder via fallback autoritativo")
        .expect("get_entry nunca pode produzir falso negativo silencioso sob corrupção do filtro");
    assert_eq!(entry_via_get.idempotency_key, key_1);
    assert_eq!(entry_via_get.state, EffectLedgerState::Commit);

    // 5. Compactação atômica (obsolete_records == 2) reconstrói o ChecksummedBloomFilter limpo.
    let intent_2 = local_intent("db-t14b-actor-bob", b"req-db-t14b-actor-2");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve acionar compactação e reconstruir o filtro Bloom");
    let healed = outbox
        .lookup_entry_with_filter_diagnostics(&key_1)
        .await
        .expect("consulta após compactação deve suceder");
    assert!(
        matches!(healed, FilterLookupOutcome::AuthoritativeHit(ref entry) if entry.idempotency_key == key_1),
        "após compact_atomic o ChecksummedBloomFilter deve estar reconstruído e íntegro, obtido: {healed:?}"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_bloom_filter_builds_linearly_and_detects_block_corruption_in_constant_time() {
    use arkhe_runtime::exec_dispatch::{
        ChecksummedBloomFilter, FilterLookupOutcome, OutboxWalTailAnchor,
        ERR_DB_ASI_FILTER_CORRUPTION,
    };
    use std::time::Instant;

    const ENTRY_COUNT: usize = 5_000;
    let target_bits = (ENTRY_COUNT * 16).next_multiple_of(8);
    let expected_blocks = (target_bits / 8).div_ceil(ChecksummedBloomFilter::BLOCK_BYTES);

    let keys: Vec<String> = (0..ENTRY_COUNT)
        .map(|i| Digest32::blake3(b"TEST:BLOOM:SCALE\0", &i.to_le_bytes()).to_hex())
        .collect();

    // 1. Construção em lote O(N) para N = 5.000 entradas (incluindo bloco final parcial de 16 bytes).
    let build_start = Instant::now();
    let mut filter =
        ChecksummedBloomFilter::from_keys(target_bits, 4, keys.iter().map(String::as_str))
            .expect("construção em lote do ChecksummedBloomFilter deve suceder");
    let build_elapsed = build_start.elapsed();
    assert_eq!(filter.block_count(), expected_blocks);
    assert!(
        build_elapsed < Duration::from_secs(5),
        "construção em lote O(N) para N={ENTRY_COUNT} excedeu o limite linear esperado: {build_elapsed:?}"
    );
    filter
        .verify_integrity()
        .expect("filtro recém-construído deve passar na auditoria completa de integridade");

    // 2. Detecção de bit-flip em qualquer bloco (primeiro, intermediário e último bloco parcial)
    //    via verify_block_integrity(), verify_integrity(), may_contain() e fallback autoritativo.
    let authoritative_map: BTreeMap<&str, usize> = keys
        .iter()
        .enumerate()
        .map(|(idx, k)| (k.as_str(), idx))
        .collect();

    for &corrupted_block in &[0usize, expected_blocks / 2, expected_blocks - 1] {
        let affected_key =
            keys.iter()
                .find(|key| {
                    filter.probe_positions(key).into_iter().any(|pos| {
                        (pos / 8) / ChecksummedBloomFilter::BLOCK_BYTES == corrupted_block
                    })
                })
                .expect("deve existir chave sondando o bloco alvo");
        let unaffected_key =
            keys.iter()
                .find(|key| {
                    filter.probe_positions(key).into_iter().all(|pos| {
                        (pos / 8) / ChecksummedBloomFilter::BLOCK_BYTES != corrupted_block
                    })
                })
                .expect("deve existir chave sem sobreposição com o bloco corrompido");

        let flip_bit = corrupted_block * ChecksummedBloomFilter::BLOCK_BYTES * 8;
        filter.flip_bit_without_rechecksum(flip_bit);

        // Auditoria de bloco e auditoria completa devem rejeitar com ERR_DB_ASI_FILTER_CORRUPTION.
        let block_err = filter
            .verify_block_integrity(corrupted_block)
            .expect_err("bloco corrompido deve falhar em verify_block_integrity");
        assert_eq!(block_err.code, ERR_DB_ASI_FILTER_CORRUPTION);

        let full_err = filter
            .verify_integrity()
            .expect_err("auditoria completa deve detectar corrupção em qualquer bloco");
        assert_eq!(full_err.code, ERR_DB_ASI_FILTER_CORRUPTION);

        // Chave sondando o bloco corrompido falha fechado e aciona fallback autoritativo.
        let probe_err = filter
            .may_contain(affected_key)
            .expect_err("may_contain deve falhar fechado ao sondar bloco corrompido");
        assert_eq!(probe_err.code, ERR_DB_ASI_FILTER_CORRUPTION);

        let fallback = filter.lookup_with_authoritative_fallback(affected_key, |k| {
            authoritative_map.get(k).copied()
        });
        match fallback {
            FilterLookupOutcome::CorruptionDetectedFallback {
                error,
                authoritative_value,
            } => {
                assert_eq!(error.code, ERR_DB_ASI_FILTER_CORRUPTION);
                assert_eq!(
                    authoritative_value,
                    authoritative_map.get(affected_key.as_str()).copied(),
                    "fallback autoritativo deve recuperar valor exato para o bloco {corrupted_block}"
                );
            }
            other => panic!(
                "esperado CorruptionDetectedFallback para bloco {corrupted_block}, obtido: {other:?}"
            ),
        }

        // Verificação em O(1): chave cujos blocos sondados estão íntegros continua respondendo
        // sem varrer o bloco corrompido não relacionado.
        assert_eq!(
            filter.may_contain(unaffected_key),
            Ok(true),
            "chave com blocos sondados íntegros deve responder em O(1) sem varrer bloco {corrupted_block}"
        );

        // Restaura o bit invertido antes da próxima iteração.
        filter.flip_bit_without_rechecksum(flip_bit);
        filter
            .verify_block_integrity(corrupted_block)
            .expect("restauração do bit deve restabelecer integridade do bloco");
    }

    // 3. Integração ponta a ponta no consumidor FileDurableDispatchOutbox com N = 5.000 entradas:
    //    FileDurableDispatchOutbox::open reconstrói o filtro via build_outbox_bloom_filter() em O(N),
    //    detecta bit-flip via ERR_DB_ASI_FILTER_CORRUPTION e executa fallback autoritativo.
    let outbox_path = temp_outbox_path("db-t14b-scale-5000");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);

    let mut persisted_entries = BTreeMap::new();
    for key in &keys {
        let receipt = ExternalProviderReceipt {
            provider_id: "scale-provider".into(),
            receipt_id: format!("rcpt-{key}"),
            status: Some("settled".into()),
            raw: json!({"ok": true}),
        };
        let receipt_digest = compute_provider_receipt_digest(&receipt)
            .expect("digest de recibo sintético deve ser válido");
        persisted_entries.insert(
            key.clone(),
            DispatchOutboxEntry {
                idempotency_key: key.clone(),
                state: EffectLedgerState::Commit,
                fence: 2,
                request: ExternalProviderRequest {
                    intent_digest: key.clone(),
                    operation_id: key.clone(),
                    idempotency_key: key.clone(),
                    requested_by: "scale-tester".into(),
                    intent_type: "DraftDocument".into(),
                    target: "scale-target".into(),
                    parameters_digest: "00".repeat(32),
                    analysis_digest: "11".repeat(32),
                    source_digest: "22".repeat(32),
                    output_digest: "33".repeat(32),
                    invariant_id: "INV-ARKHE-14".into(),
                    module_id: "arkhe-runtime".into(),
                },
                receipt_digest: Some(receipt_digest.clone()),
                receipt: Some(receipt),
                reason: None,
                transitions: vec![
                    EffectLedgerTransitionRecord::new(
                        key,
                        EffectLedgerState::Prepare,
                        EffectLedgerState::Execute,
                        1,
                        None,
                        None,
                    )
                    .unwrap(),
                    EffectLedgerTransitionRecord::new(
                        key,
                        EffectLedgerState::Execute,
                        EffectLedgerState::Commit,
                        2,
                        Some(receipt_digest),
                        None,
                    )
                    .unwrap(),
                ],
            },
        );
    }
    fs::write(
        &outbox_path,
        serde_json::to_string(&persisted_entries)
            .expect("serialização do snapshot de 5.000 entradas"),
    )
    .expect("gravação do snapshot de 5.000 entradas");

    let open_start = Instant::now();
    let outbox = FileDurableDispatchOutbox::open(&outbox_path)
        .expect("abertura do FileDurableDispatchOutbox com 5.000 entradas deve suceder");
    let open_elapsed = open_start.elapsed();
    assert!(
        open_elapsed < Duration::from_secs(5),
        "abertura do outbox com N={ENTRY_COUNT} (build_outbox_bloom_filter) excedeu limite linear: {open_elapsed:?}"
    );

    let sample_key = &keys[ENTRY_COUNT / 2];
    let hit = outbox
        .lookup_entry_with_filter_diagnostics(sample_key)
        .await
        .expect("consulta diagnóstica em outbox de 5.000 entradas deve suceder");
    assert!(
        matches!(hit, FilterLookupOutcome::AuthoritativeHit(ref entry) if entry.idempotency_key == *sample_key),
        "esperado AuthoritativeHit para chave persistida, obtido: {hit:?}"
    );

    let _flipped = outbox
        .inject_bloom_filter_bit_corruption(sample_key)
        .await
        .expect("injeção de corrupção de 1 bit no filtro do actor deve suceder");

    let corrupted = outbox
        .lookup_entry_with_filter_diagnostics(sample_key)
        .await
        .expect("consulta diagnóstica sob corrupção deve retornar fallback");
    match corrupted {
        FilterLookupOutcome::CorruptionDetectedFallback {
            error,
            authoritative_value,
        } => {
            assert_eq!(error.code, ERR_DB_ASI_FILTER_CORRUPTION);
            let recovered = authoritative_value
                .expect("fallback autoritativo deve recuperar entrada de 5.000 registros");
            assert_eq!(recovered.idempotency_key, *sample_key);
            assert_eq!(recovered.state, EffectLedgerState::Commit);
        }
        other => panic!(
            "esperado CorruptionDetectedFallback com ERR_DB_ASI_FILTER_CORRUPTION, obtido: {other:?}"
        ),
    }

    let via_get = outbox
        .get_entry(sample_key)
        .await
        .expect("get_entry deve suceder via fallback autoritativo")
        .expect("get_entry nunca pode retornar falso negativo silencioso");
    assert_eq!(via_get.idempotency_key, *sample_key);

    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_reopen_rejects_missing_tail_anchor_sidecar_on_non_empty_wal_fail_closed() {
    use arkhe_runtime::exec_dispatch::{OutboxWalTailAnchor, ERR_WAL_TAIL_SUPPRESSION};

    let outbox_path = temp_outbox_path("db-t02-missing-sidecar");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t02-missing-11";
    let no_compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 64,
    };

    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, no_compaction)
            .expect("abertura inicial do outbox durável deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("db-t02-missing-alice", b"req-db-t02-missing-1");
    let intent_2 = local_intent("db-t02-missing-bob", b"req-db-t02-missing-2");
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve confirmar Commit");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve confirmar Commit");
    drop(executor);
    drop(outbox);

    assert!(
        anchor_path.exists(),
        "sidecar de âncora deve existir após appends duráveis"
    );

    // 1. Remove o sidecar .anchor.json de um WAL AppendOnlyWal não vazio:
    //    reabertura DEVE falhar fechado com FAIL_CLOSED e ERR_WAL_TAIL_SUPPRESSION.
    fs::remove_file(&anchor_path).expect("remoção do sidecar de teste deve suceder");
    assert!(!anchor_path.exists());

    let err_missing_only = FileDurableDispatchOutbox::open(&outbox_path)
        .expect_err("WAL não vazio sem sidecar .anchor.json deve falhar fechado na reabertura");
    let err_missing_msg = err_missing_only.to_string();
    assert!(
        matches!(err_missing_only, DispatchOutboxError::Storage(_))
            && err_missing_msg.contains("FAIL_CLOSED")
            && err_missing_msg.contains(ERR_WAL_TAIL_SUPPRESSION),
        "erro esperado com FAIL_CLOSED e {ERR_WAL_TAIL_SUPPRESSION}, obtido: {err_missing_msg}"
    );

    // 2. Ataque combinado DB-T02: deletar .anchor.json + truncar a cauda do WAL não pode
    //    contornar a detecção de supressão da cauda.
    let intact_wal = fs::read_to_string(&outbox_path).unwrap();
    let lines: Vec<&str> = intact_wal
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4);
    let mut truncated_wal = lines[..3].join("\n");
    truncated_wal.push('\n');
    fs::write(&outbox_path, &truncated_wal).unwrap();

    let err_combined = FileDurableDispatchOutbox::open(&outbox_path)
        .expect_err("truncamento da cauda sem sidecar deve falhar fechado na reabertura");
    let err_combined_msg = err_combined.to_string();
    assert!(
        matches!(err_combined, DispatchOutboxError::Storage(_))
            && err_combined_msg.contains("FAIL_CLOSED")
            && err_combined_msg.contains(ERR_WAL_TAIL_SUPPRESSION),
        "erro combinado esperado com FAIL_CLOSED e {ERR_WAL_TAIL_SUPPRESSION}, obtido: {err_combined_msg}"
    );

    // 3. Arquivo vazio/inexistente sem sidecar continua permitido.
    let empty_path = temp_outbox_path("db-t02-empty-no-sidecar");
    let empty_outbox = FileDurableDispatchOutbox::open(&empty_path)
        .expect("outbox inexistente/vazio sem sidecar deve abrir normalmente");
    drop(empty_outbox);

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
    let _ = fs::remove_file(&empty_path);
}

#[tokio::test]
async fn outbox_append_partial_anchor_failure_preserves_wal_and_anchor_consistency() {
    use arkhe_runtime::exec_dispatch::{compute_outbox_wal_tail_anchor, OutboxWalTailAnchor};

    let outbox_path = temp_outbox_path("db-t02-partial-anchor-failure");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t02-partial-12";
    let no_compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 64,
    };

    // 1. Grava intent_1 normalmente (2 registros no WAL + âncora persistida).
    let initial_outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, no_compaction)
            .expect("abertura inicial do outbox durável deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, calls, server_handle) =
        spawn_mock_provider(token, behavior, initial_outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let initial_executor = ExecAdapterCapabilityExecutor::default_with_store(store.clone())
        .with_provider(client.clone())
        .with_outbox(initial_outbox.clone());

    let intent_1 = local_intent("db-t02-partial-alice", b"req-db-t02-partial-1");
    let key_1 = deterministic_idempotency_key(&intent_1);
    initial_executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve confirmar Commit");
    drop(initial_executor);
    drop(initial_outbox);

    let wal_before_fault = fs::read_to_string(&outbox_path).unwrap();
    let anchor_before_fault: OutboxWalTailAnchor =
        serde_json::from_str(&fs::read_to_string(&anchor_path).unwrap()).unwrap();
    assert_eq!(anchor_before_fault.expected_wal_record_count, 2);

    // 2. Reabre com falha determinística após file.sync_data() e antes da persistência do sidecar.
    let (fault_hook, fault_hits) = single_shot_fault_hook(
        OutboxWalFaultPoint::AfterAppendSyncBeforeAnchorPersist,
        "falha simulada na persistência atômica do sidecar de âncora",
    );
    let faulty_outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &outbox_path,
            no_compaction,
            Some(fault_hook),
        )
        .expect("reabertura com hook AfterAppendSyncBeforeAnchorPersist deve suceder"),
    );
    let faulty_executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(faulty_outbox.clone());

    let intent_2 = local_intent("db-t02-partial-bob", b"req-db-t02-partial-2");
    let key_2 = deterministic_idempotency_key(&intent_2);
    let calls_before = calls.lock().unwrap().len();

    let partial_err = faulty_executor
        .execute(&intent_2)
        .await
        .expect_err("falha após sync_data antes do sidecar deve falhar fechado");
    assert!(
        partial_err.contains("AfterAppendSyncBeforeAnchorPersist"),
        "erro deve citar AfterAppendSyncBeforeAnchorPersist, obtido: {partial_err}"
    );
    assert_eq!(
        *fault_hits.lock().unwrap(),
        vec![OutboxWalFaultPoint::AfterAppendSyncBeforeAnchorPersist]
    );
    assert_eq!(
        calls.lock().unwrap().len(),
        calls_before,
        "falha no begin_execute não pode disparar chamada HTTP externa"
    );

    // 3. Confirma rollback atômico do WAL em disco, do sidecar e do estado em memória.
    assert_eq!(
        fs::read_to_string(&outbox_path).unwrap(),
        wal_before_fault,
        "WAL em disco deve ser truncado de volta ao offset anterior após falha do sidecar"
    );
    let anchor_after_fault: OutboxWalTailAnchor =
        serde_json::from_str(&fs::read_to_string(&anchor_path).unwrap()).unwrap();
    assert_eq!(anchor_after_fault, anchor_before_fault);
    assert!(
        faulty_outbox.get_entry(&key_2).await.unwrap().is_none(),
        "entrada revertida não pode permanecer em memória após falha do sidecar"
    );

    // 4. Escrita subsequente no MESMO actor vivo deve manter wal_record_count e
    //    tail_chain_digest 100% sincronizados com o WAL em disco e o sidecar.
    faulty_executor
        .execute(&intent_2)
        .await
        .expect("reenvio de intent_2 após rollback atômico deve confirmar Commit");
    drop(faulty_executor);
    drop(faulty_outbox);

    let wal_after_retry = fs::read_to_string(&outbox_path).unwrap();
    let expected_anchor_after_retry = compute_outbox_wal_tail_anchor(&wal_after_retry)
        .expect("WAL após escrita subsequente deve ser válido");
    let persisted_anchor_after_retry: OutboxWalTailAnchor =
        serde_json::from_str(&fs::read_to_string(&anchor_path).unwrap()).unwrap();
    assert_eq!(persisted_anchor_after_retry, expected_anchor_after_retry);
    assert_eq!(persisted_anchor_after_retry.expected_wal_record_count, 4);

    // 5. Reabertura do outbox a partir do disco deve passar em verify_outbox_wal_tail_continuity.
    let reopened = FileDurableDispatchOutbox::open(&outbox_path)
        .expect("reabertura após rollback atômico e nova escrita deve suceder");
    assert_eq!(
        reopened.get_entry(&key_1).await.unwrap().unwrap().state,
        EffectLedgerState::Commit
    );
    assert_eq!(
        reopened.get_entry(&key_2).await.unwrap().unwrap().state,
        EffectLedgerState::Commit
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_bloom_filter_false_positive_clears_against_authoritative_storage() {
    use arkhe_runtime::exec_dispatch::{
        ChecksummedBloomFilter, FilterLookupOutcome, OutboxWalTailAnchor,
    };

    // DB-T14 (DB-ASI-I14, DB-ASI-I10 / TM-DB-10):
    // 1. Persiste uma entrada real no storage autoritativo do outbox (FileDurableDispatchOutbox).
    let outbox_path = temp_outbox_path("db-t14-bloom-false-positive");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t14-fp-14";
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path)
            .expect("abertura do outbox durável para DB-T14 deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let persisted_intent = local_intent("db-t14-alice", b"req-db-t14-persisted-1");
    let persisted_key = deterministic_idempotency_key(&persisted_intent);
    executor
        .execute(&persisted_intent)
        .await
        .expect("entrada persistida deve confirmar Commit no outbox autoritativo");

    let absent_key = "db-t14-absent-key-never-persisted";
    assert!(
        outbox
            .get_entry(absent_key)
            .await
            .expect("consulta autoritativa no outbox deve suceder")
            .is_none(),
        "chave ausente não pode existir no storage autoritativo do outbox"
    );

    // 2. Satura deterministicamente um ChecksummedBloomFilter compacto (64 bits, k=4)
    //    inserindo chaves distintas (incluindo persisted_key, nunca absent_key) até
    //    forçar um falso positivo genuíno: may_contain(absent_key) == Ok(true).
    let mut compact_filter =
        ChecksummedBloomFilter::new(64, 4).expect("construção do filtro compacto de 64 bits");
    compact_filter.insert(&persisted_key);

    let mut saturated = false;
    for idx in 0..512usize {
        let filler_key = format!("db-t14-saturate-key-{idx}");
        assert_ne!(filler_key, absent_key);
        compact_filter.insert(&filler_key);
        if compact_filter
            .may_contain(absent_key)
            .expect("filtro íntegro não deve reportar corrupção")
        {
            saturated = true;
            break;
        }
    }
    assert!(
        saturated,
        "filtro compacto de 64 bits deve saturar deterministicamente para produzir falso positivo"
    );
    compact_filter.verify_integrity().expect(
        "filtro saturado deve manter integridade de checksum intacta (falso positivo puro)",
    );
    assert_eq!(compact_filter.may_contain(absent_key), Ok(true));

    // 3. Carrega o snapshot autoritativo do outbox em disco e confirma que
    //    lookup_with_authoritative_fallback(absent_key, ...) consulta o storage autoritativo
    //    e limpa o falso positivo retornando FilterLookupOutcome::FalsePositiveCleared (zero leitura fantasma).
    let authoritative_entries = load_outbox_file(&outbox_path)
        .expect("storage autoritativo do outbox deve ser legível")
        .entries;
    assert!(authoritative_entries.contains_key(&persisted_key));
    assert!(!authoritative_entries.contains_key(absent_key));

    let mut authoritative_lookups = 0usize;
    let fp_outcome = compact_filter.lookup_with_authoritative_fallback(absent_key, |k| {
        authoritative_lookups += 1;
        authoritative_entries.get(k).cloned()
    });
    assert_eq!(
        authoritative_lookups, 1,
        "falso positivo do filtro Bloom deve obrigatoriamente disparar consulta ao storage autoritativo"
    );
    assert!(
        matches!(fp_outcome, FilterLookupOutcome::FalsePositiveCleared),
        "esperado FilterLookupOutcome::FalsePositiveCleared (zero leitura fantasma), obtido: {fp_outcome:?}"
    );

    // 4. Controle positivo no mesmo filtro saturado: chave realmente persistida retorna AuthoritativeHit.
    let hit_outcome = compact_filter.lookup_with_authoritative_fallback(&persisted_key, |k| {
        authoritative_entries.get(k).cloned()
    });
    assert!(
        matches!(
            hit_outcome,
            FilterLookupOutcome::AuthoritativeHit(ref entry)
                if entry.idempotency_key == persisted_key && entry.state == EffectLedgerState::Commit
        ),
        "chave realmente persistida deve retornar AuthoritativeHit, obtido: {hit_outcome:?}"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_actor_bloom_false_positive_clears_via_authoritative_store() {
    use arkhe_runtime::exec_dispatch::{FilterLookupOutcome, OutboxWalTailAnchor};

    let outbox_path = temp_outbox_path("db-t14-actor-bloom-false-positive");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t14-actor-11";
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path)
            .expect("abertura do outbox com filtro Bloom deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    let intent_1 = local_intent("db-t14-actor-alice", b"req-db-t14-actor-1");
    let key_1 = deterministic_idempotency_key(&intent_1);
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve ser persistido e indexado no ChecksummedBloomFilter");

    let absent_key = "absent-key-db-t14-false-positive-target";
    assert!(
        outbox
            .get_entry(absent_key)
            .await
            .expect("get_entry inicial para chave ausente deve suceder")
            .is_none(),
        "chave ausente não pode existir antes da saturação do filtro Bloom"
    );

    // 1. Satura os bits de sondagem de `absent_key` no ChecksummedBloomFilter interno do actor
    //    mantendo checksums BLAKE3 válidos, sem inserir a chave no armazenamento autoritativo.
    let saturated_bits = outbox
        .saturate_bloom_filter_for_key(absent_key)
        .await
        .expect("saturação determinística do filtro Bloom para chave ausente deve suceder");
    assert!(
        saturated_bits > 0,
        "saturação deve marcar ao menos um bit de sondagem no filtro Bloom"
    );

    // 2. Consulta diagnóstica confirma falso positivo descartado contra o storage autoritativo
    //    (sem erro de corrupção e sem leitura fantasma).
    let outcome = outbox
        .lookup_entry_with_filter_diagnostics(absent_key)
        .await
        .expect("consulta diagnóstica após saturação deve suceder");
    assert_eq!(
        outcome,
        FilterLookupOutcome::FalsePositiveCleared,
        "falso positivo no filtro Bloom íntegro deve retornar FalsePositiveCleared via storage autoritativo"
    );

    // 3. Caminho padrão get_entry() retorna None sem leitura fantasma.
    let entry_via_get = outbox
        .get_entry(absent_key)
        .await
        .expect("get_entry após saturação deve suceder");
    assert!(
        entry_via_get.is_none(),
        "get_entry nunca pode retornar leitura fantasma em falso positivo do filtro Bloom"
    );

    // 4. Chave existente permanece íntegra e saturação sobre chave existente falha fechado.
    let existing_outcome = outbox
        .lookup_entry_with_filter_diagnostics(&key_1)
        .await
        .expect("consulta diagnóstica de chave existente deve suceder");
    assert!(
        matches!(
            existing_outcome,
            FilterLookupOutcome::AuthoritativeHit(ref entry)
                if entry.idempotency_key == key_1 && entry.state == EffectLedgerState::Commit
        ),
        "chave existente deve continuar retornando AuthoritativeHit, obtido: {existing_outcome:?}"
    );
    let err_existing = outbox
        .saturate_bloom_filter_for_key(&key_1)
        .await
        .expect_err("saturação de falso positivo sobre chave existente deve falhar fechado");
    assert!(
        err_existing.to_string().contains("FAIL_CLOSED"),
        "erro esperado com prefixo FAIL_CLOSED, obtido: {err_existing}"
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn outbox_wal_truncation_blocked_above_min_checkpoint_and_replication_ack_seq() {
    use arkhe_runtime::exec_dispatch::{OutboxWalTailAnchor, ERR_UNSAFE_RECLAIM_SEQ};

    let outbox_path = temp_outbox_path("db-t22-wal-truncation-barrier");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t22-19";
    let compaction = OutboxWalCompactionConfig {
        min_obsolete_records: 100,
    };
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open_with_compaction(&outbox_path, compaction)
            .expect("abertura do outbox com compactação sob demanda deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    // Gera 2 operações completas (Prepare->Execute + Execute->Commit = 4 registros WAL, 2 obsoletos).
    let intent_1 = local_intent("db-t22-alice", b"req-db-t22-1");
    let intent_2 = local_intent("db-t22-bob", b"req-db-t22-2");
    let key_1 = deterministic_idempotency_key(&intent_1);
    let key_2 = deterministic_idempotency_key(&intent_2);
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve ser efetivado no outbox");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve ser efetivado no outbox");

    let pre_loaded = load_outbox_file(&outbox_path).expect("carregar WAL pré-compactação");
    assert_eq!(pre_loaded.format, OutboxStorageFormat::AppendOnlyWal);
    assert_eq!(pre_loaded.entries.len(), 2);
    assert_eq!(pre_loaded.wal_record_count, 4);
    assert_eq!(pre_loaded.obsolete_records, 2);
    let wal_bytes_before = fs::read(&outbox_path).expect("ler bytes originais do WAL");
    let anchor_bytes_before = fs::read(&anchor_path).expect("ler bytes originais do sidecar");

    // 1. Bloqueio quando requested_truncate_seq > checkpoint_seq (checkpoint_seq < replication_ack_seq).
    let err_above_checkpoint = outbox
        .compact_wal_bounded(4, 3, 10)
        .await
        .expect_err("truncamento WAL acima de checkpoint_seq deve falhar fechado");
    assert!(
        matches!(
            &err_above_checkpoint,
            DispatchOutboxError::UnsafeWalTruncation(msg)
                if msg.contains("FAIL_CLOSED") && msg.contains(ERR_UNSAFE_RECLAIM_SEQ)
        ),
        "esperado UnsafeWalTruncation com FAIL_CLOSED e ERR_UNSAFE_RECLAIM_SEQ, obtido: {err_above_checkpoint:?}"
    );
    assert_eq!(
        fs::read(&outbox_path).expect("ler WAL após bloqueio #1"),
        wal_bytes_before,
        "WAL em disco deve permanecer byte-a-byte intacto quando truncamento é bloqueado"
    );
    assert_eq!(
        fs::read(&anchor_path).expect("ler sidecar após bloqueio #1"),
        anchor_bytes_before,
        "sidecar .anchor.json deve permanecer byte-a-byte intacto quando truncamento é bloqueado"
    );

    // 2. Bloqueio quando requested_truncate_seq > replication_ack_seq (replication_ack_seq < checkpoint_seq).
    let err_above_repl = outbox
        .compact_wal_bounded(4, 10, 2)
        .await
        .expect_err("truncamento WAL acima de replication_ack_seq deve falhar fechado");
    assert!(
        matches!(
            &err_above_repl,
            DispatchOutboxError::UnsafeWalTruncation(msg)
                if msg.contains("FAIL_CLOSED") && msg.contains(ERR_UNSAFE_RECLAIM_SEQ)
        ),
        "esperado UnsafeWalTruncation com FAIL_CLOSED e ERR_UNSAFE_RECLAIM_SEQ, obtido: {err_above_repl:?}"
    );
    assert_eq!(
        fs::read(&outbox_path).expect("ler WAL após bloqueio #2"),
        wal_bytes_before,
        "WAL em disco deve permanecer intacto quando replication_ack_seq segura a barreira"
    );

    // 3. Controle positivo: requested_truncate_seq == min(checkpoint_seq, replication_ack_seq) permite compactação.
    let safe_seq = outbox.compact_wal_bounded(4, 4, 6).await.expect(
        "truncamento WAL na fronteira segura min(checkpoint_seq, replication_ack_seq) deve suceder",
    );
    assert_eq!(safe_seq, 4);

    let post_loaded = load_outbox_file(&outbox_path).expect("carregar WAL pós-compactação");
    assert_eq!(post_loaded.format, OutboxStorageFormat::AppendOnlyWal);
    assert_eq!(post_loaded.entries.len(), 2);
    assert_eq!(post_loaded.wal_record_count, 2);
    assert_eq!(post_loaded.obsolete_records, 0);

    // 4. Reabertura do outbox pós-compactação confirma integridade das entradas e da âncora da cauda.
    drop(executor);
    drop(outbox);
    let reopened = FileDurableDispatchOutbox::open_with_compaction(&outbox_path, compaction)
        .expect("reabertura do outbox após compactação segura deve suceder");
    assert_eq!(
        reopened
            .get_entry(&key_1)
            .await
            .expect("consultar key_1 pós-compactação")
            .map(|e| e.state),
        Some(EffectLedgerState::Commit)
    );
    assert_eq!(
        reopened
            .get_entry(&key_2)
            .await
            .expect("consultar key_2 pós-compactação")
            .map(|e| e.state),
        Some(EffectLedgerState::Commit)
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}

#[tokio::test]
async fn sync_replica_lag_and_log_prefix_divergence_excluded_from_quorum_fail_closed() {
    use arkhe_core::Digest32;
    use arkhe_runtime::exec_dispatch::{
        verify_sync_replica_quorum, ExcludedSyncReplica, OutboxWalTailAnchor, PrimaryLogState,
        SyncReplicaExclusionReason, SyncReplicaQuorumError, SyncReplicaStatus,
        ERR_DB_ASI_EPOCH_REGRESSION,
    };

    let outbox_path = temp_outbox_path("db-t25-sync-replica-quorum");
    let anchor_path = OutboxWalTailAnchor::sidecar_path(&outbox_path);
    let token = "host-provider-secret-token-db-t25-21";
    let outbox = Arc::new(
        FileDurableDispatchOutbox::open(&outbox_path)
            .expect("abertura do outbox durável deve suceder"),
    );
    let behavior = Arc::new(Mutex::new(ProviderBehavior::Accept));
    let (addr, _calls, server_handle) = spawn_mock_provider(token, behavior, outbox.clone()).await;

    let store = Arc::new(InMemoryEvidenceStore::default());
    let client = build_http_client(addr, token, 2);
    let executor = ExecAdapterCapabilityExecutor::default_with_store(store)
        .with_provider(client)
        .with_outbox(outbox.clone());

    // Efetiva operações reais para derivar commit_seq e tail_chain_digest autoritativos do WAL.
    let intent_1 = local_intent("db-t25-primary-1", b"req-db-t25-1");
    let intent_2 = local_intent("db-t25-primary-2", b"req-db-t25-2");
    executor
        .execute(&intent_1)
        .await
        .expect("intent_1 deve ser efetivado no outbox");
    executor
        .execute(&intent_2)
        .await
        .expect("intent_2 deve ser efetivado no outbox");

    let loaded = load_outbox_file(&outbox_path).expect("carregar WAL autoritativo do primário");
    assert_eq!(loaded.format, OutboxStorageFormat::AppendOnlyWal);
    assert!(loaded.wal_record_count >= 4);

    let primary = PrimaryLogState {
        protocol_epoch: 5,
        commit_seq: loaded.wal_record_count as u64,
        log_prefix_digest: loaded.tail_chain_digest,
    };

    // Produz digest divergente invertendo 1 bit do prefixo autoritativo do WAL.
    let mut tampered_bytes = primary.log_prefix_digest.0;
    tampered_bytes[0] ^= 0x01;
    let divergent_digest = Digest32(tampered_bytes);

    // 1. Injeção combinada: 1 réplica saudável, 1 réplica com lag acima do contrato (lag=2 > max=0),
    // 1 réplica com prefixo de log divergente e 1 réplica com regressão de época (epoch=4 < 5).
    // Com required_quorum=2, o quórum DEVE falhar fechado com ERR_DB_ASI_EPOCH_REGRESSION.
    let degraded_replicas = vec![
        SyncReplicaStatus {
            replica_id: "replica-healthy-a".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-lagging".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq - 2,
            log_prefix_digest: primary.log_prefix_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-divergent".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: divergent_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-stale-epoch".into(),
            protocol_epoch: primary.protocol_epoch - 1,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
    ];

    let quorum_err = verify_sync_replica_quorum(&primary, &degraded_replicas, 0, 2)
        .expect_err("réplicas defasadas/divergentes não podem satisfazer quórum síncrono");
    let err_msg = quorum_err.to_string();
    assert!(
        err_msg.contains("FAIL_CLOSED") && err_msg.contains(ERR_DB_ASI_EPOCH_REGRESSION),
        "erro deve conter FAIL_CLOSED e {ERR_DB_ASI_EPOCH_REGRESSION}, recebido: {err_msg}"
    );
    assert_eq!(
        quorum_err,
        SyncReplicaQuorumError::QuorumNotMet {
            required_quorum: 2,
            accepted_replicas: vec!["replica-healthy-a".into()],
            excluded_replicas: vec![
                ExcludedSyncReplica {
                    replica_id: "replica-lagging".into(),
                    reason: SyncReplicaExclusionReason::LagExceedsContract {
                        lag: 2,
                        max_allowed_lag: 0,
                    },
                },
                ExcludedSyncReplica {
                    replica_id: "replica-divergent".into(),
                    reason: SyncReplicaExclusionReason::LogPrefixDivergence {
                        expected_digest: primary.log_prefix_digest,
                        actual_digest: divergent_digest,
                    },
                },
                ExcludedSyncReplica {
                    replica_id: "replica-stale-epoch".into(),
                    reason: SyncReplicaExclusionReason::EpochMismatch {
                        primary_epoch: 5,
                        replica_epoch: 4,
                    },
                },
            ],
        }
    );

    // 2. Réplica à frente do primário (split-brain) e replica_id duplicado (Sybil) também falham fechado.
    let ahead_replicas = vec![SyncReplicaStatus {
        replica_id: "replica-ahead".into(),
        protocol_epoch: primary.protocol_epoch,
        commit_seq: primary.commit_seq + 1,
        log_prefix_digest: primary.log_prefix_digest,
    }];
    let ahead_err = verify_sync_replica_quorum(&primary, &ahead_replicas, 0, 1)
        .expect_err("réplica à frente do primário deve ser excluída fail-closed");
    assert!(matches!(
        ahead_err,
        SyncReplicaQuorumError::QuorumNotMet {
            ref excluded_replicas,
            ..
        } if excluded_replicas.len() == 1
            && matches!(
                excluded_replicas[0].reason,
                SyncReplicaExclusionReason::ReplicaAheadOfPrimary { .. }
            )
    ));
    assert!(ahead_err.to_string().contains(ERR_DB_ASI_EPOCH_REGRESSION));

    let duplicate_replicas = vec![
        SyncReplicaStatus {
            replica_id: "replica-dup".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-dup".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
    ];
    let dup_err = verify_sync_replica_quorum(&primary, &duplicate_replicas, 0, 2)
        .expect_err("replica_id duplicado não pode inflar quórum síncrono");
    assert!(matches!(
        dup_err,
        SyncReplicaQuorumError::InvalidContract(_)
    ));
    assert!(dup_err.to_string().contains(ERR_DB_ASI_EPOCH_REGRESSION));

    // 3. Controle positivo: 2 réplicas saudáveis atingem quórum enquanto a réplica divergente
    // permanece excluída (nunca contabilizada no quórum síncrono).
    let recovered_replicas = vec![
        SyncReplicaStatus {
            replica_id: "replica-healthy-a".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-healthy-b".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: primary.log_prefix_digest,
        },
        SyncReplicaStatus {
            replica_id: "replica-divergent".into(),
            protocol_epoch: primary.protocol_epoch,
            commit_seq: primary.commit_seq,
            log_prefix_digest: divergent_digest,
        },
    ];
    let report = verify_sync_replica_quorum(&primary, &recovered_replicas, 0, 2)
        .expect("quórum de 2 réplicas saudáveis deve suceder excluindo a réplica divergente");
    assert_eq!(report.required_quorum, 2);
    assert_eq!(
        report.accepted_replicas,
        vec![
            "replica-healthy-a".to_string(),
            "replica-healthy-b".to_string()
        ]
    );
    assert_eq!(
        report.excluded_replicas,
        vec![ExcludedSyncReplica {
            replica_id: "replica-divergent".into(),
            reason: SyncReplicaExclusionReason::LogPrefixDivergence {
                expected_digest: primary.log_prefix_digest,
                actual_digest: divergent_digest,
            },
        }]
    );

    server_handle.abort();
    let _ = fs::remove_file(&outbox_path);
    let _ = fs::remove_file(&anchor_path);
}
