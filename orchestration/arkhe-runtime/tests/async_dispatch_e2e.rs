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
        agi_protocol_envelope: None,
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

    struct NominalTestSafetyClient {
        key: ed25519_dalek::SigningKey,
    }

    impl NominalTestSafetyClient {
        fn new() -> Self {
            Self {
                key: ed25519_dalek::SigningKey::from_bytes(&[0x73u8; 32]),
            }
        }

        fn sign(&self, phase: &str, label: &str) -> arkhe_kernel::SignedSafetyReceipt {
            use ed25519_dalek::Signer;
            let mut r = arkhe_kernel::SignedSafetyReceipt {
                seq: 1,
                prev_hash_hex: "0".repeat(64),
                phase: phase.into(),
                monotonic_ns: 1_000_000,
                subject: label.into(),
                payload_nonce: 1,
                applied_torque_nm: 0.0,
                released_to_wbc: true,
                allowed: true,
                safety_state: arkhe_kernel::safety_client::to_protocol_estop_state(
                    arkhe_kernel::kill_switch_model::EStopState::Nominal,
                ),
                watchdog_stage: "NOMINAL".into(),
                hardware_estop_active: false,
                receipt_digest_hex: String::new(),
                signature_hex: String::new(),
                verifying_key_hex: hex::encode(self.key.verifying_key().as_bytes()),
            };
            let digest = r.canonical_digest();
            let sig = self.key.sign(&digest);
            r.receipt_digest_hex = hex::encode(digest);
            r.signature_hex = hex::encode(sig.to_bytes());
            r
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::CapabilityChecker for NominalTestSafetyClient {
        async fn check_capability(
            &self,
            _principal: &str,
            action: &str,
            _scope: &str,
            _now: u64,
        ) -> arkhe_gate::Decision {
            arkhe_gate::Decision::Allow {
                action: action.to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::SafetyPlaneClient for NominalTestSafetyClient {
        async fn fetch_status(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            Ok(arkhe_kernel::SafetyPlaneStatus {
                ok: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                sto_latched: false,
                quick_stop_latched: false,
                audit_events: 1,
                audit_healthy: true,
                external_heartbeat_fresh: true,
                external_heartbeat_ttl_remaining_secs: Some(30),
                onchain_heartbeat_fresh: true,
            })
        }

        async fn check_pre_dispatch_clamp(
            &self,
            cmd: &arkhe_kernel::PreDispatchActuatorCommand,
        ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
            let receipt = self.sign("pre_dispatch_clamp", &cmd.joint_id);
            Ok(arkhe_kernel::PreDispatchClampResult {
                ok: true,
                allowed: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
                watchdog_level: "HEALTHY".into(),
                watchdog_stage: Some("NOMINAL".into()),
                hardware_estop_active: false,
                released_to_wbc: true,
                applied_torque_nm: cmd.torque_nm,
                pre_token_clamp_applied: true,
                receipt: Some(receipt),
            })
        }

        fn verify_signed_receipt(
            &self,
            receipt: &arkhe_kernel::SignedSafetyReceipt,
        ) -> Result<(), arkhe_kernel::SafetyClientError> {
            receipt
                .verify(&self.key.verifying_key())
                .map_err(|err| arkhe_kernel::SafetyClientError::Rejected(err.to_string()))
        }

        async fn pre_dispatch(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("pre_dispatch", action))
        }

        async fn record_post_execution(
            &self,
            _intent_digest: &str,
            action: &str,
            _outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("post_execution", action))
        }

        fn pre_dispatch_blocking(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("pre_dispatch", action))
        }

        fn record_post_execution_blocking(
            &self,
            _intent_digest: &str,
            action: &str,
            _outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign("post_execution", action))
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
            .with_agi_gate_binding(AgiGateBinding::embedded_wasm())
            .with_safety_plane_client(Arc::new(NominalTestSafetyClient::new()))
            .with_telemetry_verifying_key(telem_sk.verifying_key()),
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
        agi_protocol_verifier: None,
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
            perturbation_radius_e6: Some(10_000),
            rsi_step_delta: Some(arkhe_kernel::HostRsiStepDeltaPayload {
                weight_norm_e6: 1_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 500_000,
                min_entropy_e6: 100_000,
                max_entropy_e6: 900_000,
                max_loss_delta_e6: 100_000,
            }),
            issued_at: now,
        },
        &telem_sk,
    )
    .unwrap();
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

#[tokio::test]
async fn work_route_propagates_and_verifies_agi_protocol_dispatch_envelope_e2e() {
    use arkhe_core::work::{WorkIntent, WorkIntentType};
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::{active_policy::ACTIVE_POLICY_SCHEMA, ContainmentGate};
    use arkhe_runtime::{
        policy::RuntimePolicyResolver,
        server::{build_router, LiveDispatchPipeline, LiveState},
        Runtime,
    };
    use arkhe_runtime_client::agi_protocol::{
        build_scoped_dispatch_envelope, IdentityLifecycleState, StatefulAgiProtocolVerifier,
    };
    use arkhe_wormgraph::{postgres::PgWormGraph, retention::RetentionPolicy};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ed25519_dalek::SigningKey;
    use serde_json::Value;
    use tower::ServiceExt;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let now_ms = (now as u64) * 1_000;

    let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let mut trust = TrustStore::new();
    trust
        .insert_signing("root-agi-env", &signing_key)
        .expect("inserir chave de confiança");
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "pol-agi-env-e2e".into(),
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
        "root-agi-env",
        now - 60,
        now + 3600,
        &signing_key,
    );
    let (resolver, policy) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust, 1, None, now).unwrap();

    let queue = Arc::new(InMemoryBrokerDispatchEnqueue::default());
    let store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_offline_agi_env",
            "tenant-prod",
        )
        .expect("lazy PgWormGraph deve inicializar offline"),
    );

    let state = Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(resolver),
        },
        store,
        policy,
        token: "0123456789abcdef0123456789abcdef".into(),
        actor: "agent-prod".into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: Some(Arc::new(LiveDispatchPipeline::async_daemon(
            "tenant-prod",
            queue.clone(),
        ))),
        cognition_bridge: None,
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
        acal_monitor: Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new()),
        agi_protocol_verifier: Some(Arc::new(StatefulAgiProtocolVerifier::new())),
    });
    let app = build_router(state);

    let protected_intent = WorkIntent {
        requested_by: "agent-prod".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([0x77; 32]),
        parameters_digest: Digest32([0x78; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity::new(uuid::Uuid::new_v4().as_bytes()),
        claimed_created_at: now,
    };

    let post_work = |body: Value| {
        let app = app.clone();
        async move {
            let resp = app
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
            let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
            (status, json)
        }
    };

    // 1. Efeito protegido SEM agi_protocol_envelope -> 403 UNVERIFIED_IDENTITY_SCOPE.
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], json!("UNVERIFIED_IDENTITY_SCOPE"));
    assert!(queue.list_jobs().is_empty());

    // 2. Envelope com P8 fora de VERIFIED_IN_SCOPE -> 403 UNVERIFIED_IDENTITY_SCOPE.
    let mut bad_p8 = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-rt-001",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        5,
    );
    bad_p8.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Authenticated;
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
        "agi_protocol_envelope": bad_p8,
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], json!("UNVERIFIED_IDENTITY_SCOPE"));
    assert!(queue.list_jobs().is_empty());

    // 2b. Envelope válido mas com canonical_agent_id != ator autenticado -> 403 UNVERIFIED_IDENTITY_SCOPE.
    let wrong_actor = build_scoped_dispatch_envelope(
        "impostor-agent",
        "auth-dec-rt-wrong-actor",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        5,
    );
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
        "agi_protocol_envelope": wrong_actor,
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], json!("UNVERIFIED_IDENTITY_SCOPE"));
    assert!(queue.list_jobs().is_empty());

    // 3. Envelope válido (P8 VERIFIED_IN_SCOPE + P7 HLC(now_ms, 2) + P6 generation_epoch=5):
    //    deve passar pela fronteira de verificação AGI em POST /v1/work (sem 403)
    //    e registrar a fronteira causal + geração no verificador com estado.
    let valid_env = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-rt-002",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        2,
        5,
    );
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
        "agi_protocol_envelope": valid_env,
    }))
    .await;
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "envelope P8->P7-HLC->P6 válido não deve ser bloqueado com 403: {resp}"
    );

    // 4. HLC regressivo após envelope válido -> 403 CAUSAL_FRONTIER_BROKEN.
    let regressive_hlc = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-rt-003",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        1,
        5,
    );
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
        "agi_protocol_envelope": regressive_hlc,
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], json!("CAUSAL_FRONTIER_BROKEN"));

    // 5. generation_epoch obsoleto (4 < 5) -> 403 INTENT_FENCE_STALE.
    let stale_gen = build_scoped_dispatch_envelope(
        "agent-prod",
        "auth-dec-rt-004",
        "prod-api",
        "publish",
        "tenant-prod",
        now_ms,
        3,
        4,
    );
    let (status, resp) = post_work(json!({
        "intent": protected_intent,
        "payload": { "amount_cents": 4200 },
        "agi_protocol_envelope": stale_gen,
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resp["code"], json!("INTENT_FENCE_STALE"));

    // 6. Propagação do AgiProtocolDispatchEnvelope no FencedDispatchJob enfileirado para o broker.
    let mut fenced_job = make_job("tenant-prod", 0x55, None, None);
    fenced_job.agi_protocol_envelope = Some(valid_env.clone());
    let admitted = queue
        .enqueue(&fenced_job)
        .await
        .expect("enqueue de FencedDispatchJob com envelope deve suceder");
    assert_eq!(admitted.state, "READY");
    let queued_jobs = queue.list_jobs();
    assert_eq!(queued_jobs.len(), 1);
    assert_eq!(
        queued_jobs[0].agi_protocol_envelope.as_ref(),
        Some(&valid_env)
    );
}
