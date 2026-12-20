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
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::broker::AsyncCapabilityExecutor;
use arkhe_runtime::{
    effect_ledger::EffectLedgerState,
    exec_dispatch::{
        deterministic_idempotency_key, DurableDispatchOutbox, ExecAdapterCapabilityExecutor,
        ExternalProviderReceipt, FileDurableDispatchOutbox, HttpExternalProviderClient,
        HttpExternalProviderConfig, HttpProviderEndpointConfig, OutboxReconciliationSource,
    },
    readiness_barrier::{
        health_and_readyz_router, PostCrashReconciliationBarrier, RuntimeReadinessGate,
        DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED,
    },
};
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    routing::post,
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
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

    let first_bytes = executor
        .execute(&intent)
        .await
        .expect("despacho HTTP 200 deve confirmar Commit");
    let first_json: Value = serde_json::from_slice(&first_bytes).unwrap();
    assert_eq!(first_json["idempotency_key"], key);
    assert_eq!(first_json["provider_receipt_id"], format!("rcpt-ok-{key}"));

    let entry = outbox.get_entry(&key).await.unwrap().unwrap();
    assert_eq!(entry.state, EffectLedgerState::Commit);
    assert!(entry.receipt_digest.is_some());
    assert_eq!(calls.lock().unwrap().len(), 1);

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
