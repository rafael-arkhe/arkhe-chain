//! Teste de integração consumidor da barreira fail-closed de prontidão (`/readyz`)
//! pós-crash em `arkhe-runtime`.
//!
//! Valida o ciclo completo:
//! 1. Reinício pós-crash com entrada pendente em `DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED`;
//! 2. `/readyz` responde `503 Service Unavailable` (fail-closed) com diagnóstico claro em `pt-BR`;
//! 3. Após reconciliar todas as entradas pendentes, `/readyz` transita para `200 OK`.

use arkhe_core::{work::WorkIntent, Digest32};
use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_kernel::{
    active_policy::ACTIVE_POLICY_SCHEMA,
    broker::{
        AsyncCapabilityExecutor, AsyncDispatchJournal, ReconciliationOutcome, Reservation,
        UpstreamStatus,
    },
    kill_switch_model::EStopState,
    CapabilityGate, ContainmentGate,
};
use arkhe_runtime::{
    acal_monitor::AcalMonitorService,
    control_plane::{BrokerDispatchEnqueue, InMemoryBrokerDispatchEnqueue},
    http_auth::JtiReplayCache,
    policy::RuntimePolicyResolver,
    readiness_barrier::{
        health_and_readyz_router, is_pending_reconciliation_state, PostCrashReconciliationBarrier,
        PostCrashReconciliationSource, RuntimeReadinessGate,
        DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED, POST_CRASH_RECONCILIATION_COMPONENT,
    },
    server::{
        build_router_with_readiness, reconcile_uncertain_dispatch, LiveDispatchPipeline, LiveState,
    },
    Runtime,
};
use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

fn build_restarted_runtime_router(
    queue: Arc<InMemoryBrokerDispatchEnqueue>,
    evidence_store_ready: bool,
) -> Router {
    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert("readyz-test-key", signer.verifying_key().to_bytes())
        .expect("chave de teste deve ser registrada");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "readyz-barrier-policy".into(),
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
        "readyz-test-key",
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
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_readyz_test",
            "tenant-readyz-crash",
        )
        .expect("lazy PgWormGraph deve inicializar offline"),
    );

    let pipeline = Arc::new(LiveDispatchPipeline::async_daemon(
        "tenant-readyz-crash",
        queue,
    ));
    let health_registry = Arc::new(HealthRegistry::new("arkhe-runtime").with_check(
        SyncHealthCheck::new("evidence_store", move || evidence_store_ready),
    ));
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(
        Arc::clone(&pipeline) as Arc<dyn PostCrashReconciliationSource>
    ));
    let readiness_gate = Arc::new(RuntimeReadinessGate::new(health_registry, barrier));

    let state = Arc::new(LiveState {
        runtime: Runtime { gate },
        store,
        policy,
        token: "0123456789abcdef0123456789abcdef".into(),
        actor: "agent-readyz-test".into(),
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
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        #[cfg(feature = "cognition-full")]
        cognitive_surface: None,
        #[cfg(feature = "cognition-full")]
        calibration: None,
        #[cfg(feature = "cognition-full")]
        cognition_orchestrator: None,
        trusted_evaluator_keys: HashMap::new(),
        acal_monitor: Arc::new(AcalMonitorService::new()),
        agi_protocol_verifier: None,
    });

    build_router_with_readiness(state, readiness_gate)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .expect("requisição HTTP válida"),
        )
        .await
        .expect("router deve responder");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 16 * 1024)
        .await
        .expect("corpo JSON legível");
    let body: Value = serde_json::from_slice(&bytes).expect("JSON válido");
    (status, body)
}

#[tokio::test]
async fn readyz_blocks_after_crash_restart_until_pending_reconciliation_is_cleared() {
    // 1. Estado persistido antes do crash com uma entrada pendente em
    //    DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED.
    let persisted_queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let op_id = Digest32::blake3(b"arkhe-test-op:", b"crash-op-1");
    persisted_queue.set_status(
        "agent-readyz-test",
        op_id,
        DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED,
        1,
        1,
        None,
        Some("crash durante execução externa; reconciliação obrigatória".into()),
    );

    // 2. Simula reinício pós-crash instanciando o router do arkhe-runtime sobre
    //    a fila persistida já contendo a entrada pendente.
    let app = build_restarted_runtime_router(Arc::clone(&persisted_queue), true);

    // /healthz (vivacidade) continua 200 OK mesmo com /readyz bloqueado.
    let (healthz_status, healthz_body) = get_json(&app, "/healthz").await;
    assert_eq!(healthz_status, StatusCode::OK);
    assert_eq!(healthz_body["alive"], true);

    // /readyz DEVE falhar fechado (503 Service Unavailable) enquanto houver pendência.
    let (status_blocked, body_blocked) = get_json(&app, "/readyz").await;
    assert_eq!(status_blocked, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_blocked["ready"], false);
    assert_eq!(body_blocked["status"], "unavailable");
    assert_eq!(body_blocked["components"]["evidence_store"], "ready");
    assert_eq!(
        body_blocked["components"][POST_CRASH_RECONCILIATION_COMPONENT],
        "unavailable"
    );
    assert_eq!(
        body_blocked["reconciliation_barrier"]["pending_reconciliation_count"],
        1
    );
    assert_eq!(
        body_blocked["reconciliation_barrier"]["state_code"],
        DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED
    );
    let diagnostic = body_blocked["diagnostic"]
        .as_str()
        .expect("diagnóstico em pt-BR deve estar presente");
    assert!(
        diagnostic.contains(DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED),
        "diagnóstico deve citar o estado pendente: {diagnostic}"
    );
    assert!(
        diagnostic.contains("reconciliação"),
        "diagnóstico deve estar em pt-BR: {diagnostic}"
    );

    // 3. Reconcilia a entrada pendente para o estado terminal COMPLETED.
    persisted_queue.set_status(
        "agent-readyz-test",
        op_id,
        "COMPLETED",
        1,
        2,
        Some(b"reconciled-receipt-v1"),
        None,
    );

    // 4. Após zerar as pendências, /readyz deve transitar para 200 OK.
    let (status_ready, body_ready) = get_json(&app, "/readyz").await;
    assert_eq!(status_ready, StatusCode::OK);
    assert_eq!(body_ready["ready"], true);
    assert_eq!(body_ready["status"], "ready");
    assert_eq!(body_ready["components"]["evidence_store"], "ready");
    assert_eq!(
        body_ready["components"][POST_CRASH_RECONCILIATION_COMPONENT],
        "ready"
    );
    assert_eq!(
        body_ready["reconciliation_barrier"]["pending_reconciliation_count"],
        0
    );
    assert!(body_ready["reconciliation_barrier"]["state_code"].is_null());
    assert!(body_ready["diagnostic"].is_null());
}

#[derive(Clone)]
struct PersistedSlot {
    status: String,
    fence: u64,
    receipt: Option<Vec<u8>>,
}

#[derive(Default)]
struct CrashRecoveryJournal {
    slots: Mutex<HashMap<(String, Digest32), PersistedSlot>>,
}

impl CrashRecoveryJournal {
    fn seed_slot(&self, caller: &str, op: Digest32, status: &str, fence: u64) {
        self.slots.lock().unwrap().insert(
            (caller.to_owned(), op),
            PersistedSlot {
                status: status.to_owned(),
                fence,
                receipt: None,
            },
        );
    }
}

#[async_trait::async_trait]
impl PostCrashReconciliationSource for CrashRecoveryJournal {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        let guard = self.slots.lock().unwrap();
        Ok(guard
            .values()
            .filter(|slot| is_pending_reconciliation_state(&slot.status))
            .count())
    }
}

#[async_trait::async_trait]
impl AsyncDispatchJournal for CrashRecoveryJournal {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        Ok(())
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        _binding: Digest32,
    ) -> Result<Reservation, String> {
        let guard = self.slots.lock().unwrap();
        match guard.get(&(caller.to_owned(), operation)) {
            Some(PersistedSlot {
                status,
                receipt: Some(r),
                ..
            }) if status == "COMPLETED" => Ok(Reservation::Replay(r.clone())),
            Some(_) => Ok(Reservation::Uncertain),
            None => Ok(Reservation::Acquired),
        }
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        _binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap();
        if let Some(slot) = guard.get_mut(&(caller.to_owned(), operation)) {
            slot.status = "COMPLETED".into();
            slot.fence += 1;
            slot.receipt = Some(receipt.to_vec());
            Ok(())
        } else {
            Err("slot ausente".into())
        }
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        _binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap();
        let slot = guard
            .get_mut(&(caller.to_owned(), operation))
            .ok_or_else(|| "slot ausente".to_string())?;
        if slot.fence != expected_fence {
            return Err("fence divergente".into());
        }
        slot.status = "COMPLETED".into();
        slot.fence += 1;
        slot.receipt = Some(receipt.to_vec());
        Ok(())
    }

    async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        _binding: Digest32,
        expected_fence: u64,
        _reason: &str,
    ) -> Result<(), String> {
        let mut guard = self.slots.lock().unwrap();
        let slot = guard
            .get_mut(&(caller.to_owned(), operation))
            .ok_or_else(|| "slot ausente".to_string())?;
        if slot.fence != expected_fence {
            return Err("fence divergente".into());
        }
        slot.status = "RECONCILIATION_REQUIRED".into();
        slot.fence += 1;
        Ok(())
    }
}

struct ConfirmedUpstreamExecutor;

#[async_trait::async_trait]
impl AsyncCapabilityExecutor for ConfirmedUpstreamExecutor {
    async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        panic!("reconciliação pós-crash nunca deve re-executar efeito externo");
    }

    async fn probe_status(
        &self,
        _caller: &str,
        _operation: Digest32,
        _binding: Digest32,
    ) -> Option<Result<UpstreamStatus, String>> {
        Some(Ok(UpstreamStatus::Completed(
            b"upstream-confirmed-receipt".to_vec(),
        )))
    }
}

#[tokio::test]
async fn readyz_requires_zero_pending_entries_across_multiple_uncertain_slots() {
    let journal = Arc::new(CrashRecoveryJournal::default());
    let op_1 = Digest32::blake3(b"arkhe-crash:", b"slot-uncertain");
    let op_2 = Digest32::blake3(b"arkhe-crash:", b"slot-reconcil-req");
    let binding = Digest32::blake3(b"arkhe-binding:", b"b1");

    // Simula 2 slots persistidos após crash: um UNCERTAIN e um RECONCILIATION_REQUIRED.
    journal.seed_slot("agent-a", op_1, "UNCERTAIN", 1);
    journal.seed_slot("agent-a", op_2, "RECONCILIATION_REQUIRED", 2);

    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(
        Arc::clone(&journal) as Arc<dyn PostCrashReconciliationSource>
    ));
    let app = health_and_readyz_router(Arc::new(RuntimeReadinessGate::new(
        health_registry,
        barrier,
    )));

    // Com 2 entradas pendentes -> 503.
    let (status_2, body_2) = get_json(&app, "/readyz").await;
    assert_eq!(status_2, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_2["ready"], false);
    assert_eq!(
        body_2["reconciliation_barrier"]["pending_reconciliation_count"],
        2
    );
    assert!(body_2["diagnostic"]
        .as_str()
        .unwrap()
        .contains("2 entradas pendentes"));

    // Reconcilia apenas a primeira entrada via reconciliador canônico.
    let outcome = reconcile_uncertain_dispatch(
        journal.as_ref(),
        &ConfirmedUpstreamExecutor,
        "agent-a",
        op_1,
        binding,
        1,
        2,
    )
    .await
    .expect("reconciliação do primeiro slot deve concluir");
    assert!(matches!(outcome, ReconciliationOutcome::Completed(_)));

    // Ainda resta 1 entrada pendente -> /readyz DEVE continuar em 503.
    let (status_1, body_1) = get_json(&app, "/readyz").await;
    assert_eq!(status_1, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_1["ready"], false);
    assert_eq!(
        body_1["reconciliation_barrier"]["pending_reconciliation_count"],
        1
    );

    // Reconcilia a segunda entrada.
    journal
        .complete_reconciled("agent-a", op_2, binding, 2, b"manual-reconciled-receipt")
        .await
        .expect("reconciliação manual do segundo slot deve concluir");

    // Zero pendências -> /readyz transita para 200 OK.
    let (status_0, body_0) = get_json(&app, "/readyz").await;
    assert_eq!(status_0, StatusCode::OK);
    assert_eq!(body_0["ready"], true);
    assert_eq!(
        body_0["reconciliation_barrier"]["pending_reconciliation_count"],
        0
    );
}

#[tokio::test]
async fn readyz_fails_closed_when_reconciliation_queue_errors_without_leaking_secrets() {
    struct FailingBrokerQueue;

    #[async_trait::async_trait]
    impl BrokerDispatchEnqueue for FailingBrokerQueue {
        async fn enqueue(
            &self,
            _job: &arkhe_runtime::control_plane::FencedDispatchJob,
        ) -> Result<arkhe_runtime::control_plane::EnqueuedDispatch, String> {
            Err("postgres://arkhe:super-secret-password@db:5432/prod".into())
        }

        async fn status(
            &self,
            _requested_by: &str,
            _operation_id: Digest32,
        ) -> Result<Option<arkhe_runtime::control_plane::DispatchStatusView>, String> {
            Err("postgres://arkhe:super-secret-password@db:5432/prod".into())
        }
    }

    let pipeline = Arc::new(LiveDispatchPipeline::async_daemon(
        "tenant-fail-closed",
        Arc::new(FailingBrokerQueue),
    ));
    let health_registry = Arc::new(
        HealthRegistry::new("arkhe-runtime")
            .with_check(SyncHealthCheck::new("evidence_store", || true)),
    );
    let barrier = Arc::new(PostCrashReconciliationBarrier::new(
        pipeline as Arc<dyn PostCrashReconciliationSource>,
    ));
    let app = health_and_readyz_router(Arc::new(RuntimeReadinessGate::new(
        health_registry,
        barrier,
    )));

    let (status, body) = get_json(&app, "/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["ready"], false);
    assert_eq!(
        body["reconciliation_barrier"]["state_code"],
        DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED
    );
    assert!(!body.to_string().contains("super-secret-password"));
    assert!(body["diagnostic"].as_str().unwrap().contains("fail-closed"));
}
