use arkhe_core::Digest32;
use arkhe_runtime::control_plane::{
    BrokerDispatchEnqueue, FencedDispatchJob, InMemoryBrokerDispatchEnqueue,
};
use serde_json::json;
use std::sync::Arc;

fn make_job(
    tenant: &str,
    op_byte: u8,
    closed_mandate: Option<Digest32>,
    authenticated_nonce: Option<Digest32>,
) -> FencedDispatchJob {
    FencedDispatchJob {
        tenant_id: tenant.to_owned(),
        requested_by: "agent-prod".into(),
        operation_id: Digest32([op_byte; 32]),
        authorization_ref: Digest32([op_byte.wrapping_add(1); 32]),
        policy_digest: Digest32([0x10; 32]),
        admission_digest: Digest32([op_byte.wrapping_add(2); 32]),
        action: "ap2_payment".into(),
        scope: "pix".into(),
        required_channels: vec!["network".into()],
        payload: json!({ "op": op_byte }),
        closed_mandate,
        authenticated_nonce,
    }
}

#[tokio::test]
async fn in_memory_enqueue_enforces_closed_mandate_and_nonce_uniqueness() {
    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let shared_mandate = Digest32([0xAA; 32]);
    let shared_nonce = Digest32([0xBB; 32]);

    let j1 = make_job(
        "tenant-prod",
        0x01,
        Some(shared_mandate),
        Some(shared_nonce),
    );
    let admitted = queue
        .enqueue(&j1)
        .await
        .expect("first enqueue must succeed");
    assert_eq!(admitted.state, "READY");
    assert_eq!(admitted.fence, 0);

    // Idempotent replay with identical operation_id and bindings succeeds.
    let replayed = queue
        .enqueue(&j1)
        .await
        .expect("idempotent replay must succeed");
    assert_eq!(replayed.operation_id, admitted.operation_id);
    assert_eq!(queue.list_jobs().len(), 1);

    // Different operation_id reusing the same closed mandate fails atomically.
    let conflict_mandate = make_job(
        "tenant-prod",
        0x02,
        Some(shared_mandate),
        Some(Digest32([0xCC; 32])),
    );
    let err = queue
        .enqueue(&conflict_mandate)
        .await
        .expect_err("reused closed mandate must be rejected");
    assert!(err.contains("closed mandate"));
    assert_eq!(queue.list_jobs().len(), 1);

    // Different operation_id reusing the same authenticated nonce fails atomically.
    let conflict_nonce = make_job(
        "tenant-prod",
        0x03,
        Some(Digest32([0xDD; 32])),
        Some(shared_nonce),
    );
    let err = queue
        .enqueue(&conflict_nonce)
        .await
        .expect_err("reused authenticated nonce must be rejected");
    assert!(err.contains("authenticated nonce"));
    assert_eq!(queue.list_jobs().len(), 1);

    // Status endpoint view reflects READY state and empty receipt before daemon runs.
    let status = queue
        .status("agent-prod", j1.operation_id)
        .await
        .unwrap()
        .expect("status must exist");
    assert_eq!(status.state, "READY");
    assert!(status.execution_receipt_digest.is_none());
    assert!(!status.reconciliation_escalated);
}

#[tokio::test]
#[ignore = "requires live PostgreSQL via ARKHE_TEST_DATABASE_URL"]
async fn postgres_concurrent_enqueue_and_work_status_e2e() {
    use arkhe_core::{
        review::{
            HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
            ReviewVerdict,
        },
        work::{ContextEntry, ContextKind, WorkIntent, WorkIntentType},
        worker::{CognitiveOperation, WorkerExecutionRecord},
    };
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::{
        active_policy::ACTIVE_POLICY_SCHEMA,
        agi_gate::{AgiAuthorizationMetrics, AgiGateBinding},
        ContainmentGate,
    };
    use arkhe_runtime::{
        control_plane::PgBrokerDispatchEnqueue,
        lean_bridge::{
            AgiBridgeError, AgiStateMetrics, AgiVerdictCode, FormalKernelVerifier,
            HostTelemetryPayload, SignedHostTelemetryBundle,
        },
        policy::RuntimePolicyResolver,
        server::{build_router, LiveDispatchPipeline, LiveState},
        Runtime,
    };

    struct AllowTestFormalVerifier;
    impl FormalKernelVerifier for AllowTestFormalVerifier {
        fn verify_state(&self, _state: &AgiStateMetrics) -> Result<AgiVerdictCode, AgiBridgeError> {
            Ok(AgiVerdictCode::Ok)
        }
        fn verify_authorization(
            &self,
            _metrics: &AgiAuthorizationMetrics,
        ) -> Result<AgiVerdictCode, AgiBridgeError> {
            Ok(AgiVerdictCode::Ok)
        }
    }
    use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ed25519_dalek::SigningKey;
    use serde_json::Value;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("ARKHE_TEST_DATABASE_URL must be set for ignored PostgreSQL tests");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect test PostgreSQL");

    let tenant = format!("tenant-async-race-{}", uuid::Uuid::new_v4());
    let enqueue = Arc::new(
        PgBrokerDispatchEnqueue::from_pool(pool.clone(), &tenant)
            .await
            .expect("init PgBrokerDispatchEnqueue"),
    );

    // 1. Concurrent PostgreSQL enqueue race with conflicting closed mandate & authenticated nonce.
    let shared_mandate = Digest32([0x91; 32]);
    let shared_nonce = Digest32([0x92; 32]);

    let j1 = make_job(
        &tenant,
        0x11,
        Some(shared_mandate),
        Some(Digest32([0xA1; 32])),
    );
    let j2 = make_job(
        &tenant,
        0x12,
        Some(shared_mandate),
        Some(Digest32([0xA2; 32])),
    );
    let (r1, r2) = tokio::join!(enqueue.enqueue(&j1), enqueue.enqueue(&j2));
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "exactly one concurrent closed-mandate enqueue must succeed: r1={r1:?}, r2={r2:?}"
    );

    let j3 = make_job(
        &tenant,
        0x21,
        Some(Digest32([0xB1; 32])),
        Some(shared_nonce),
    );
    let j4 = make_job(
        &tenant,
        0x22,
        Some(Digest32([0xB2; 32])),
        Some(shared_nonce),
    );
    let (r3, r4) = tokio::join!(enqueue.enqueue(&j3), enqueue.enqueue(&j4));
    assert!(
        r3.is_ok() ^ r4.is_ok(),
        "exactly one concurrent authenticated-nonce enqueue must succeed: r3={r3:?}, r4={r4:?}"
    );

    // Verify zero duplicate broker_daemon_dispatches rows: exactly 2 rows total for this tenant.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_broker_enqueue")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM broker_daemon_dispatches WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(count, 2, "must have exactly 2 rows (zero duplicates)");

    // 2. End-to-end /v1/work + GET /v1/work/dispatch/{operation_id} with LiveDispatchPipeline::async_daemon
    //    (arkhe-runtime holds ZERO external credentials or local receipt signing keys).
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let policy_signer = SigningKey::from_bytes(&[0x42; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("prod-policy-key", &policy_signer)
        .unwrap();
    let source_hash = Digest32([0x76; 32]);
    let params_hash = Digest32([0x78; 32]);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "analyzer-v1".into(),
        module_version: "1.0.0".into(),
        input_digest: source_hash,
        output_digest: params_hash,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "exec-async-e2e-1".into(),
        formal_invariant_proof: None,
    };
    store.commit_verified_worker(&worker).await.unwrap();

    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "pol-async-pg".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Publish"],
                "review_required_intents": ["Publish"],
                "allowed_worker_modules": ["analyzer-v1"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": ["human-review-v1"],
                "automatic_review_approved": false
            }),
        },
        1,
        1,
        "arkhe-governance",
        "prod-policy-key",
        now - 60,
        now + 3600,
        &policy_signer,
    );
    let (resolver, policy) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, now).unwrap();
    let route = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![ReviewReason::HighImpact],
        review_policy_digest: policy.policy_digest,
    };
    let mut intent = WorkIntent {
        requested_by: "agent-prod".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([0x77; 32]),
        parameters_digest: params_hash,
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity::new(uuid::Uuid::new_v4().as_bytes()),
        claimed_created_at: now,
    };
    let human_record = HumanReviewRecord {
        reviewer: "reviewer-1".into(),
        verdict: HumanVerdict::Approve,
        requested_by: "agent-prod".into(),
        operation_id: intent.operation_id(),
        parameters_digest: params_hash,
        analysis_digest: worker.digest(),
        policy_digest: policy.policy_digest,
        routing_digest: route.digest(),
        reviewed_at: now - 5,
        expires_at: now + 600,
    };
    let human_attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-review-v1".into(),
        module_version: "1.0.0".into(),
        input_digest: worker.digest(),
        output_digest: human_record.digest(),
        evidence_refs: vec![worker.digest()],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "human-review-async-1".into(),
        formal_invariant_proof: None,
    };
    store
        .commit_verified_worker(&human_attestation)
        .await
        .unwrap();
    intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source_hash,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: worker.digest(),
        },
        ContextEntry {
            kind: ContextKind::ReviewDecision,
            hash: route.digest(),
        },
        ContextEntry {
            kind: ContextKind::HumanReview,
            hash: human_attestation.digest(),
        },
    ];
    let telem_sk = SigningKey::from_bytes(&[0x53; 32]);
    let state = Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::with_capability_gate(
                resolver,
                arkhe_gate::Gate {
                    capabilities: vec![arkhe_kernel::capability_for_intent(
                        &intent,
                        &policy,
                        (now + 3600) as u64,
                    )],
                },
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            )
            .with_agi_gate_binding(AgiGateBinding::embedded_wasm()),
        },
        store,
        policy,
        token: "0123456789abcdef0123456789abcdef".into(),
        actor: "agent-prod".into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: Some(Arc::new(LiveDispatchPipeline::async_daemon(
            tenant.clone(),
            enqueue.clone(),
        ))),
        cognition_bridge: None,
        formal_verifier: Some(Arc::new(AllowTestFormalVerifier)),
        telemetry_verifying_key: Some(telem_sk.verifying_key()),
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
        acal_monitor: Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new()),
    });
    let app = build_router(state.clone());
    let telem_attestation = SignedHostTelemetryBundle::sign(
        HostTelemetryPayload {
            intent_digest: intent.digest(),
            prev_safety_e6: 920_000,
            prev_utility_e6: 880_000,
            prev_capability_e6: 750_000,
            prev_violations: 0,
            next_safety_e6: 920_000,
            next_utility_e6: 880_000,
            next_capability_e6: 800_000,
            next_violations: 0,
            perturbation_radius_e6: None,
            rsi_step_delta: None,
            issued_at: now,
        },
        &telem_sk,
    )
    .unwrap();
    let probe_decision = state
        .runtime
        .authorize_protected_work(
            state.store.as_ref(),
            &intent,
            &worker,
            &state.policy,
            Some(&route),
            Some(&arkhe_core::review::HumanReviewEvidence {
                review: human_record.clone(),
                attestation: human_attestation.clone(),
            }),
            now,
            &telem_attestation.payload.to_authorization_metrics(),
        )
        .await;
    assert!(
        matches!(
            probe_decision,
            arkhe_kernel::AuthorizationDecision::Allow { .. }
        ),
        "ContainmentGate rejected: {probe_decision:?}"
    );
    let body = json!({
        "intent": intent,
        "worker_record": worker,
        "review_decision": route,
        "human_review": HumanReviewEvidence {
            review: human_record,
            attestation: human_attestation,
        },
        "telemetry_attestation": telem_attestation,
        "required_channels": ["network"],
        "payload": { "amount_cents": 4200, "currency": "BRL" },
        "closed_mandate_hex": hex::encode([0xE1u8; 32]),
        "authenticated_nonce_hex": hex::encode([0xE2u8; 32]),
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let resp_bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected /v1/work status {status}: {}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let v: Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(v["dispatch_mode"], json!("async"));
    assert_eq!(v["dispatch_state"], json!("READY"));
    assert_eq!(v["fence"], json!(0));
    let op_id_hex = v["operation_id"].as_str().unwrap().to_owned();
    assert_eq!(
        v["status_url"],
        json!(format!("/v1/work/dispatch/{op_id_hex}"))
    );
    assert!(v["admission_digest"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let op_id_bytes = hex::decode(&op_id_hex).unwrap();

    // Simulate arkhe-broker-daemon executing READY -> LEASED -> RUNNING -> SUCCEEDED under arkhe_broker_execute.
    let raw_receipt = b"signed-daemon-receipt-bytes-v1";
    let expected_receipt_digest = Digest32::blake3(
        arkhe_verify_core::pipeline_receipt::EXECUTION_RECEIPT_ENVELOPE_DOMAIN,
        raw_receipt,
    );
    let mut tx2 = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
        .execute(&mut *tx2)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx2)
        .await
        .unwrap();
    let owner_token = uuid::Uuid::new_v4();
    sqlx::query(
        "UPDATE broker_daemon_dispatches
         SET state = 'LEASED',
             attempts = 1,
             fence = 1,
             owner_token = $1,
             lease_until = NOW() + INTERVAL '30 seconds',
             updated_at = NOW()
         WHERE tenant_id = $2 AND requested_by = $3 AND operation_id = $4",
    )
    .bind(owner_token)
    .bind(&tenant)
    .bind("agent-prod")
    .bind(op_id_bytes.as_slice())
    .execute(&mut *tx2)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE broker_daemon_dispatches
         SET state = 'RUNNING',
             updated_at = NOW()
         WHERE tenant_id = $1 AND requested_by = $2 AND operation_id = $3",
    )
    .bind(&tenant)
    .bind("agent-prod")
    .bind(op_id_bytes.as_slice())
    .execute(&mut *tx2)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE broker_daemon_dispatches
         SET state = 'SUCCEEDED',
             owner_token = NULL,
             lease_until = NULL,
             result = $1,
             receipt = $2,
             updated_at = NOW()
         WHERE tenant_id = $3 AND requested_by = $4 AND operation_id = $5",
    )
    .bind(json!({"signed": true}))
    .bind(raw_receipt.as_slice())
    .bind(&tenant)
    .bind("agent-prod")
    .bind(op_id_bytes.as_slice())
    .execute(&mut *tx2)
    .await
    .unwrap();
    tx2.commit().await.unwrap();

    // GET /v1/work/dispatch/{operation_id} returns SUCCEEDED with the daemon's signed execution_receipt_digest!
    let status_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/work/dispatch/{op_id_hex}"))
                .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_bytes = axum::body::to_bytes(status_resp.into_body(), 65536)
        .await
        .unwrap();
    let status_json: Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_json["operation_id"], json!(op_id_hex));
    assert_eq!(status_json["state"], json!("SUCCEEDED"));
    assert_eq!(status_json["fence"], json!(1));
    assert_eq!(
        status_json["execution_receipt_digest"],
        json!(expected_receipt_digest.to_hex())
    );
    assert_eq!(
        status_json["execution_receipt_hex"],
        json!(hex::encode(raw_receipt))
    );
    assert_eq!(status_json["reconciliation_escalated"], json!(false));
}
