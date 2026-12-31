#![cfg(feature = "postgres-integration")]
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader, WorkEvidenceCommitter},
    work::{WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use arkhe_governance::{DevPolicyResolver, PolicyBinding};
use arkhe_kernel::ContainmentGate;
use arkhe_runtime::{Runtime, WorkCommitError};
use arkhe_wormgraph::postgres::PgWormGraph;
use std::sync::Arc;
fn intent() -> WorkIntent {
    WorkIntent {
        requested_by: "local-operator".into(),
        intent_type: WorkIntentType::Simulate,
        target: Digest32::ZERO,
        parameters_digest: Digest32::ZERO,
        context: vec![],
        context_refs: vec![],
        request_identity: arkhe_core::work::RequestIdentity::new(uuid::Uuid::new_v4().as_bytes()),
        claimed_created_at: 0,
    }
}
fn worker(i: &WorkIntent) -> WorkerExecutionRecord {
    use arkhe_agent::{Planner, PlanningTask, TopologicalDagPlanner};
    let task = PlanningTask {
        task_id: "postgres-live-simulate".into(),
        nodes: vec!["simulate".into()],
        dependencies: vec![],
        protected_nodes: std::collections::BTreeSet::new(),
    };
    TopologicalDagPlanner.plan_task(i, &task).unwrap().1
}
fn policy() -> PolicyBinding {
    PolicyBinding {
        policy_id: "test".into(),
        version: 1,
        policy_digest: Digest32::ZERO,
    }
}
#[tokio::test]
async fn postgres_atomic_admission_isolation_replay_and_reconnect() {
    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("real non-admin PostgreSQL URL is required");
    let tenant = format!("test-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());
    let other = PgWormGraph::connect(&url, &format!("other-{tenant}"))
        .await
        .unwrap();
    let runtime = Runtime {
        gate: ContainmentGate::new(DevPolicyResolver),
    };
    let i = intent();
    let w = worker(&i);
    let p = policy();
    let hash = runtime
        .commit_proposed_work(store.as_ref(), &i, &w, &p)
        .await
        .unwrap();
    let envelope = store.get(hash).await.unwrap().unwrap();
    assert_eq!(envelope.subject, i.digest());
    assert_eq!(envelope.payload_digest, w.digest());
    assert_eq!(
        store
            .canonical_object("WorkIntent", i.digest())
            .await
            .unwrap(),
        Some(i.canonical_bytes())
    );
    assert_eq!(
        store
            .canonical_object("WorkerExecutionRecord", w.digest())
            .await
            .unwrap(),
        Some(w.canonical_bytes())
    );
    assert!(other.get(hash).await.unwrap().is_none());
    assert!(other
        .canonical_object("WorkIntent", i.digest())
        .await
        .unwrap()
        .is_none());
    let mut jobs = vec![];
    for _ in 0..8 {
        let store = store.clone();
        let i = i.clone();
        let w = w.clone();
        jobs.push(tokio::spawn(async move {
            Runtime {
                gate: ContainmentGate::new(DevPolicyResolver),
            }
            .commit_proposed_work(store.as_ref(), &i, &w, &policy())
            .await
            .unwrap()
        }));
    }
    for job in jobs {
        assert_eq!(job.await.unwrap(), hash);
    }
    let reconnect = PgWormGraph::connect(&url, &tenant).await.unwrap();
    assert_eq!(reconnect.get(hash).await.unwrap(), Some(envelope.clone()));
    // Any metadata conflict, not only a different payload, must be rejected.
    let mut conflict = envelope.clone();
    conflict.kind = "tampered".into();
    assert!(store.append_verified(conflict).await.is_err());
    assert_eq!(store.get(hash).await.unwrap(), Some(envelope));
    // Add a real parent link and verify it survives a connection change.
    let mut child = intent();
    child.context_refs = vec![hash];
    let mut cw = worker(&child);
    cw.evidence_refs = vec![hash];
    let ch = runtime
        .commit_proposed_work(store.as_ref(), &child, &cw, &p)
        .await
        .unwrap();
    assert_eq!(
        reconnect.get(ch).await.unwrap().unwrap().causal_parents,
        vec![hash]
    );
    // Object inserts occur before parent validation inside the transaction.
    // A missing evidence parent must roll back both objects, not just the envelope.
    let broken = intent();
    let mut bw = worker(&broken);
    bw.evidence_refs = vec![Digest32::ZERO];
    assert!(matches!(
        runtime
            .commit_proposed_work(store.as_ref(), &broken, &bw, &p)
            .await,
        Err(WorkCommitError::Storage(_))
    ));
    assert!(store
        .canonical_object("WorkIntent", broken.digest())
        .await
        .unwrap()
        .is_none());
    assert!(store
        .canonical_object("WorkerExecutionRecord", bw.digest())
        .await
        .unwrap()
        .is_none());
    // The same parent cannot be imported into another tenant by its hash.
    let mut cross = intent();
    cross.context_refs = vec![hash];
    let crossw = worker(&cross);
    assert!(runtime
        .commit_proposed_work(&other, &cross, &crossw, &p)
        .await
        .is_err());
    assert!(other
        .canonical_object("WorkIntent", cross.digest())
        .await
        .unwrap()
        .is_none());
    let mut protected = intent();
    protected.intent_type = WorkIntentType::Publish;
    let pw = worker(&protected);
    assert!(matches!(
        runtime
            .commit_proposed_work(store.as_ref(), &protected, &pw, &p)
            .await,
        Err(WorkCommitError::Rejected(_))
    ));
    assert!(store
        .canonical_object("WorkIntent", protected.digest())
        .await
        .unwrap()
        .is_none());
    let mismatch = intent();
    assert!(matches!(
        runtime
            .commit_proposed_work(store.as_ref(), &mismatch, &w, &p)
            .await,
        Err(WorkCommitError::Rejected(_))
    ));
    // Exercise PostgreSQL permissions through the real login, not an admin connection.
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    for table in ["work_objects", "wormgraph_records"] {
        for op in [
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
            format!("UPDATE {table} SET tenant_id='tampered'"),
        ] {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("SET LOCAL ROLE arkhe_append")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("SELECT set_config('app.tenant_id',$1,true)")
                .bind(&tenant)
                .execute(&mut *tx)
                .await
                .unwrap();
            let err = sqlx::query(sqlx::AssertSqlSafe(op))
                .execute(&mut *tx)
                .await
                .unwrap_err();
            assert_eq!(
                err.as_database_error().unwrap().code().as_deref(),
                Some("42501")
            );
            tx.rollback().await.unwrap();
        }
    }
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    let missing = sqlx::query("SELECT count(*) FROM wormgraph_records")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        missing.as_database_error().unwrap().code().as_deref(),
        Some("42501")
    );
    tx.rollback().await.unwrap();
    // Query without an application tenant predicate: PostgreSQL itself must hide A.
    for table in ["work_objects", "wormgraph_records"] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('app.tenant_id',$1,true)")
            .bind(format!("other-{tenant}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let count: i64 = match table {
            "work_objects" => sqlx::query_scalar("SELECT count(*) FROM work_objects")
                .fetch_one(&mut *tx)
                .await
                .unwrap(),
            "wormgraph_records" => sqlx::query_scalar("SELECT count(*) FROM wormgraph_records")
                .fetch_one(&mut *tx)
                .await
                .unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(
            count, 0,
            "RLS must enforce isolation without WHERE tenant_id"
        );
        let statement = if table == "work_objects" {
            "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) VALUES($1,'WorkIntent',decode(repeat('ef',32),'hex'),decode('01','hex'))"
        } else {
            "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,decode(repeat('ef',32),'hex'),'{}'::jsonb)"
        };
        let err = sqlx::query(statement)
            .bind(&tenant)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
        tx.rollback().await.unwrap();
    }
    let admin = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL")
        .expect("admin URL required to verify runtime refuses elevated credentials");
    assert!(PgWormGraph::connect(&admin, &tenant).await.is_err());
    // Tenant context is transaction-local: no pool/session leakage after commit.
    let context: Option<String> =
        sqlx::query_scalar("SELECT current_setting('app.tenant_id',true)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(context.is_none_or(|s| s.is_empty()));
}
struct Unavailable;
#[async_trait::async_trait]
impl WorkEvidenceCommitter for Unavailable {
    async fn commit_work(
        &self,
        _: &WorkIntent,
        _: &WorkerExecutionRecord,
        _: EvidenceEnvelope,
    ) -> Result<Digest32, String> {
        Err("offline".into())
    }
}
#[tokio::test]
async fn no_receipt_when_evidence_store_is_unavailable() {
    let runtime = Runtime {
        gate: ContainmentGate::new(DevPolicyResolver),
    };
    let i = intent();
    assert!(matches!(
        runtime
            .commit_proposed_work(&Unavailable, &i, &worker(&i), &policy())
            .await,
        Err(WorkCommitError::Storage(_))
    ));
}

#[tokio::test]
async fn postgres_signed_policy_v1_work_dispatch_replay_and_reconciliation() {
    use arkhe_core::{
        review::{
            HumanReviewEvidence, HumanReviewRecord, HumanVerdict, ReviewDecision, ReviewReason,
            ReviewVerdict,
        },
        work::{ContextEntry, ContextKind, RequestIdentity},
        worker::CognitiveOperation,
    };
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::{
        active_policy::ACTIVE_POLICY_SCHEMA,
        broker::{
            AsyncCapabilityExecutor, CapabilityBroker, CapabilityExecutor, DispatchJournal,
            ReconciliationOutcome, Reservation, UpstreamStatus,
        },
    };
    use arkhe_runtime::{
        pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
        policy::RuntimePolicyResolver,
        server::{build_router, LiveDispatchPipeline, LiveState},
    };
    use arkhe_verify_core::{
        action_proof::{self, ActionProof, Checkpoint, Mandate, Trust, PROFILE},
        mmr::{profile::AKG_MMR_V2_PROFILE_DIGEST_HEX, Mmr},
    };
    use arkhe_wormgraph::retention::RetentionPolicy;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("real non-admin PostgreSQL URL is required");
    let tenant = format!("pg-broker-{}", uuid::Uuid::new_v4());
    let other_tenant = format!("pg-broker-other-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let policy_signer = SigningKey::from_bytes(&[42u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("prod-policy-key", &policy_signer)
        .unwrap();

    // 1. Unsigned / empty-trust / rolled-back bundles fail closed.
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "prod-v1".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Publish", "ApproveExpense"],
                "review_required_intents": ["Publish"],
                "allowed_worker_modules": ["analyzer-v1"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": ["human-review-v1"],
                "automatic_review_approved": false
            }),
        },
        2,
        1,
        "arkhe-governance",
        "prod-policy-key",
        now - 60,
        now + 3600,
        &policy_signer,
    );
    let mut unsigned = bundle.clone();
    unsigned.signature = None;
    assert!(
        RuntimePolicyResolver::from_signed_bundle(unsigned, trust_store.clone(), 2, None, now)
            .is_err()
    );
    assert!(RuntimePolicyResolver::from_signed_bundle(
        bundle.clone(),
        TrustStore::new(),
        2,
        None,
        now
    )
    .is_err());
    assert!(RuntimePolicyResolver::from_signed_bundle(
        bundle.clone(),
        trust_store.clone(),
        3,
        None,
        now
    )
    .is_err());

    let (resolver, policy_binding) = RuntimePolicyResolver::from_signed_bundle(
        bundle.clone(),
        trust_store.clone(),
        2,
        None,
        now,
    )
    .unwrap();

    // 2. PgDispatchJournal: kill switch fails closed until initialized & disengaged.
    let journal = PgDispatchJournal::connect(&url, &tenant, PgInitialKillSwitchMode::Halted)
        .await
        .unwrap();
    assert!(journal.check_global_kill_switch().is_err());
    let active_ks = journal
        .disengage_global_kill_switch("ops-lead", "verified production rollout", now)
        .await
        .unwrap();
    assert!(!active_ks.engaged);
    assert_eq!(active_ks.epoch, 1);

    // 3. Wire live HTTP /v1/work router with signed policy + PgDispatchJournal + executor.
    struct CountingExecutor(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl AsyncCapabilityExecutor for CountingExecutor {
        async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(format!("executed:{}", intent.operation_id().to_hex()).into_bytes())
        }
    }

    struct AllowAllTestWarden;

    #[async_trait::async_trait]
    impl arkhe_warden::WardenClient for AllowAllTestWarden {
        async fn check_grant(
            &self,
            request: &arkhe_warden::CheckGrantRequest,
        ) -> Result<arkhe_warden::GrantCheckDecision, arkhe_warden::WardenError> {
            Ok(arkhe_warden::GrantCheckDecision::Allow {
                epoch: 1,
                checked_at_unix: request.now_unix,
            })
        }

        async fn revoke_grant(
            &self,
            _grant_id: &str,
            _principal: &str,
            _reason: &str,
        ) -> Result<arkhe_warden::RevokedGrantRecord, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn engage_halt(
            &self,
            _reason: &str,
        ) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn reset_with_signed_order(
            &self,
            _signed_order: &arkhe_warden::SignedWardenOrder,
        ) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn record_outcome(
            &self,
            _order_id: &str,
            _target_address: &str,
            _outcome: arkhe_warden::KillHookOutcome,
            _detail: &str,
        ) -> Result<arkhe_warden::OutcomeReportRecord, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn check_zombie_bounds(&self) -> Result<usize, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn check_zombie_bound(
            &self,
            _order_id: &str,
            _target_address: &str,
            _age_ms: u64,
        ) -> Result<(), arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn status(&self) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }

        async fn health(&self) -> Result<arkhe_warden::WardenHaltState, arkhe_warden::WardenError> {
            Err(arkhe_warden::WardenError::Protocol(
                "unused in test fixture".into(),
            ))
        }
    }

    let exec_calls = Arc::new(AtomicUsize::new(0));
    let token = "0123456789abcdef0123456789abcdef".to_string();
    let app = build_router(Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(resolver),
        },
        store: store.clone(),
        policy: policy_binding.clone(),
        token: token.clone(),
        actor: "local-operator".into(),
        delegation_key: None,
        allow_static_dev_token: true,
        retention: RetentionPolicy::default(),
        dispatch: Some(Arc::new(LiveDispatchPipeline::legacy_sync(
            Arc::new(journal),
            Arc::new(CountingExecutor(exec_calls.clone())),
            Arc::new(AllowAllTestWarden),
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
        agi_protocol_verifier: None,
    }));

    // Admit analysis record & human review attestation in PgWormGraph.
    let source_hash = Digest32([10u8; 32]);
    let params_hash = Digest32([20u8; 32]);
    let analysis_worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "analyzer-v1".into(),
        module_version: "1.0.0".into(),
        input_digest: source_hash,
        output_digest: params_hash,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "exec-publish-1".into(),
        formal_invariant_proof: None,
    };
    store
        .commit_verified_worker(&analysis_worker)
        .await
        .unwrap();

    let route = ReviewDecision {
        verdict: ReviewVerdict::ReviewRequired,
        reasons: vec![ReviewReason::HighImpact],
        review_policy_digest: policy_binding.policy_digest,
    };
    let req_id = RequestIdentity::new(uuid::Uuid::new_v4().as_bytes());
    let mut publish_intent = WorkIntent {
        requested_by: "local-operator".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32([30u8; 32]),
        parameters_digest: params_hash,
        context: vec![],
        context_refs: vec![],
        request_identity: req_id,
        claimed_created_at: now,
    };
    let human_record = HumanReviewRecord {
        reviewer: "reviewer-1".into(),
        verdict: HumanVerdict::Approve,
        requested_by: "local-operator".into(),
        operation_id: publish_intent.operation_id(),
        parameters_digest: params_hash,
        analysis_digest: analysis_worker.digest(),
        policy_digest: policy_binding.policy_digest,
        routing_digest: route.digest(),
        reviewed_at: now - 5,
        expires_at: now + 600,
    };
    let human_attestation = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Decide),
        module_id: "human-review-v1".into(),
        module_version: "1.0.0".into(),
        input_digest: analysis_worker.digest(),
        output_digest: human_record.digest(),
        evidence_refs: vec![analysis_worker.digest()],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: "human-review-exec-1".into(),
        formal_invariant_proof: None,
    };
    store
        .commit_verified_worker(&human_attestation)
        .await
        .unwrap();

    publish_intent.context = vec![
        ContextEntry {
            kind: ContextKind::SourceReport,
            hash: source_hash,
        },
        ContextEntry {
            kind: ContextKind::AnalysisRecord,
            hash: analysis_worker.digest(),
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

    let body = json!({
        "intent": publish_intent,
        "worker_record": analysis_worker,
        "review_decision": route,
        "human_review": HumanReviewEvidence {
            review: human_record,
            attestation: human_attestation,
        }
    });

    // Submit protected Publish intent via /v1/work -> 200 OK with authorization & execution receipt.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let resp_json: Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(resp_json["record_hash"].as_str().is_some());
    let first_receipt = resp_json["execution_receipt_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Replay identical WorkIntent -> returns persisted receipt without calling executor again.
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let resp2_bytes = axum::body::to_bytes(resp2.into_body(), 65536)
        .await
        .unwrap();
    let resp2_json: Value = serde_json::from_slice(&resp2_bytes).unwrap();
    assert_eq!(
        resp2_json["execution_receipt_digest"].as_str().unwrap(),
        first_receipt
    );
    assert_eq!(exec_calls.load(Ordering::SeqCst), 1);

    // Unlisted protected intent (SignContract) -> HTTP 403.
    let mut unlisted_intent = publish_intent.clone();
    unlisted_intent.intent_type = WorkIntentType::SignContract;
    let unlisted_body = json!({
        "intent": unlisted_intent,
        "worker_record": analysis_worker,
    });
    let resp3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/work")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&unlisted_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::FORBIDDEN);

    // 4. Test nonce reuse & closed AP2 mandate rejection + FORCE RLS isolation on PgDispatchJournal.
    let mut j1 = PgDispatchJournal::connect(&url, &tenant, PgInitialKillSwitchMode::Open)
        .await
        .unwrap();
    let op_a = Digest32([0xA1; 32]);
    let op_b = Digest32([0xB2; 32]);
    let bind_a = Digest32([0xC3; 32]);
    let nonce = Digest32([0xD4; 32]);
    assert!(matches!(
        j1.reserve_authenticated("op-user", op_a, bind_a, nonce)
            .unwrap(),
        Reservation::Acquired
    ));
    // Reusing the same nonce on a different operation fails closed.
    assert!(j1
        .reserve_authenticated("op-user", op_b, bind_a, nonce)
        .is_err());

    // Closed AP2 mandate consumption fails closed on reuse across operations.
    let op_pay1 = Digest32([0xE1; 32]);
    let op_pay2 = Digest32([0xE2; 32]);
    let closed_mandate = Digest32([0xF3; 32]);
    assert!(matches!(
        j1.reserve_payment("op-user", op_pay1, bind_a, closed_mandate, None)
            .unwrap(),
        Reservation::Acquired
    ));
    assert!(j1
        .reserve_payment("op-user", op_pay2, bind_a, closed_mandate, None)
        .is_err());

    // Tenant isolation: another tenant cannot see tenant's uncertain dispatches.
    let other_journal =
        PgDispatchJournal::connect(&url, &other_tenant, PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
    assert!(other_journal
        .list_uncertain_dispatches_async()
        .await
        .unwrap()
        .is_empty());

    // 5. Simulate executor crash after reservation -> UNCERTAIN -> probe resolution & manual escalation.
    let (resolver_broker, _) = RuntimePolicyResolver::from_signed_bundle(
        bundle.clone(),
        trust_store.clone(),
        2,
        None,
        now,
    )
    .unwrap();
    let expense_intent = WorkIntent {
        requested_by: "local-operator".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([0x55; 32]),
        parameters_digest: params_hash,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source_hash,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: analysis_worker.digest(),
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(uuid::Uuid::new_v4().as_bytes()),
        claimed_created_at: now,
    };
    let mkey = SigningKey::from_bytes(&[11; 32]);
    let lkey = SigningKey::from_bytes(&[12; 32]);
    let mandate = Mandate {
        profile: PROFILE.into(),
        requested_by: expense_intent.requested_by.clone(),
        intent_type: expense_intent.intent_type.clone(),
        operation_id: expense_intent.operation_id(),
        target: expense_intent.target,
        policy_digest: policy_binding.policy_digest,
        allowed_parameters: vec![expense_intent.parameters_digest],
        issued_at: now - 10,
        expires_at: now + 600,
    };
    let mpayload = action_proof::mandate_bytes(&mandate).unwrap();
    let mmr = Mmr::from_raw_leaves(std::slice::from_ref(&mpayload));
    let root = mmr.root();
    let inclusion_proof = mmr.generate_proof(0).unwrap();
    let checkpoint = Checkpoint {
        profile_digest: AKG_MMR_V2_PROFILE_DIGEST_HEX.into(),
        root,
        leaf_count: 1,
        issued_at: now - 1,
    };
    let proof = ActionProof {
        mandate,
        mandate_signature: mkey.sign(&mpayload).to_bytes().to_vec(),
        checkpoint_signature: lkey
            .sign(&action_proof::checkpoint_bytes(&checkpoint).unwrap())
            .to_bytes()
            .to_vec(),
        checkpoint: checkpoint.clone(),
        leaf_index: 0,
        proof: inclusion_proof,
    };
    let trust = Trust {
        mandate_key: mkey.verifying_key(),
        log_key: lkey.verifying_key(),
        policy_digest: policy_binding.policy_digest,
        checkpoint,
        now,
        max_checkpoint_age: 60,
    };

    struct CrashThenProbe {
        calls: Arc<AtomicUsize>,
        probe_result: Option<Result<UpstreamStatus, String>>,
    }
    impl CapabilityExecutor for CrashThenProbe {
        fn execute(&mut self, _: &WorkIntent) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err("simulated crash after reservation".into())
        }
        fn probe_status(
            &mut self,
            _: &str,
            _: Digest32,
            _: Digest32,
        ) -> Option<Result<UpstreamStatus, String>> {
            self.probe_result.clone()
        }
    }

    let crash_calls = Arc::new(AtomicUsize::new(0));
    let mut broker = CapabilityBroker::new(
        ContainmentGate::new(resolver_broker),
        PgDispatchJournal::connect(&url, &tenant, PgInitialKillSwitchMode::Open)
            .await
            .unwrap(),
        CrashThenProbe {
            calls: crash_calls.clone(),
            probe_result: Some(Ok(UpstreamStatus::Completed(b"pg-probed-receipt".to_vec()))),
        },
    );
    assert!(broker
        .execute(
            &expense_intent,
            &analysis_worker,
            &policy_binding,
            store.as_ref(),
            &proof,
            &trust,
        )
        .await
        .is_err());
    // Blind retry is blocked.
    assert!(broker
        .execute(
            &expense_intent,
            &analysis_worker,
            &policy_binding,
            store.as_ref(),
            &proof,
            &trust,
        )
        .await
        .is_err());
    assert_eq!(crash_calls.load(Ordering::SeqCst), 1);

    let uncertain = broker
        .journal()
        .list_uncertain_dispatches_async()
        .await
        .unwrap();
    let slot = uncertain
        .iter()
        .find(|u| u.operation_id == expense_intent.operation_id())
        .expect("crashed dispatch must remain UNCERTAIN in PostgreSQL");
    assert_eq!(slot.status, "UNCERTAIN");
    assert_eq!(slot.fence, 1);

    let reconciled = broker
        .reconcile_uncertain(
            &slot.caller,
            slot.operation_id,
            slot.binding_digest,
            slot.fence,
            2,
        )
        .unwrap();
    assert_eq!(
        reconciled,
        ReconciliationOutcome::Completed(b"pg-probed-receipt".to_vec())
    );
    // Replay now returns the reconciled receipt without calling execute again.
    let replayed = broker
        .execute(
            &expense_intent,
            &analysis_worker,
            &policy_binding,
            store.as_ref(),
            &proof,
            &trust,
        )
        .await
        .unwrap();
    assert_eq!(replayed, b"pg-probed-receipt");
    assert_eq!(crash_calls.load(Ordering::SeqCst), 1);

    // Escalate an indeterminate UNCERTAIN slot into manual_reconciliation_requests.
    let (resolver_escalate, _) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 2, None, now).unwrap();
    let mut broker_esc = CapabilityBroker::new(
        ContainmentGate::new(resolver_escalate),
        PgDispatchJournal::connect(&url, &tenant, PgInitialKillSwitchMode::Open)
            .await
            .unwrap(),
        CrashThenProbe {
            calls: Arc::new(AtomicUsize::new(0)),
            probe_result: Some(Ok(UpstreamStatus::Indeterminate(
                "provider 504 timeout".into(),
            ))),
        },
    );
    let escalated = broker_esc
        .reconcile_uncertain("op-user", op_a, bind_a, 1, 2)
        .unwrap();
    assert_eq!(
        escalated,
        ReconciliationOutcome::EscalatedToManual {
            reason: "provider 504 timeout".into()
        }
    );

    // Confirm row exists in manual_reconciliation_requests under FORCE RLS.
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    let manual_reason: String = sqlx::query_scalar(
        "SELECT reason FROM manual_reconciliation_requests
         WHERE tenant_id = $1 AND requested_by = 'op-user' AND operation_id = $2",
    )
    .bind(&tenant)
    .bind(op_a.0.to_vec())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(manual_reason, "provider 504 timeout");
}

#[cfg(feature = "cognition-full")]
#[tokio::test]
async fn cognitive_http_surface_mounts_when_enabled_and_fails_closed_on_missing_auth() {
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::active_policy::ACTIVE_POLICY_SCHEMA;
    use arkhe_learning::dream_rsi::{
        host_eval_signing_message, HostShadowTraceAttestationPayload, ShadowTraceEntry,
        HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_runtime::{
        calibration::CalibrationProjectionService,
        cognition_orchestrator::{CognitiveHttpMode, CognitiveHttpSurface},
        http_auth::HttpAuthPolicy,
        policy::RuntimePolicyResolver,
        server::{build_router, LiveState},
    };
    use arkhe_runtime_client::{sign_delegated_runtime_token, DelegatedRuntimeTokenClaims};
    use arkhe_wormgraph::retention::RetentionPolicy;
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request, StatusCode},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    // 1. Parsing fail-closed de ARKHE_COGNITION_HTTP_MODE.
    assert_eq!(
        CognitiveHttpMode::from_env_value(None).unwrap(),
        CognitiveHttpMode::Disabled
    );
    assert_eq!(
        CognitiveHttpMode::from_env_value(Some("disabled")).unwrap(),
        CognitiveHttpMode::Disabled
    );
    assert_eq!(
        CognitiveHttpMode::from_env_value(Some("enabled")).unwrap(),
        CognitiveHttpMode::Enabled
    );
    assert!(CognitiveHttpMode::from_env_value(Some("unexpected-mode")).is_err());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let policy_signer = SigningKey::from_bytes(&[0x77; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("cognition-surface-key", &policy_signer)
        .unwrap();
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "cognition-surface-policy".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Simulate", "Publish"],
                "review_required_intents": [],
                "allowed_worker_modules": ["world-model-scm", "agent-planner", "dream-rsi-shadow", "rag-bm25"],
                "allowed_worker_operations": ["Analyze", "Decide"],
                "human_review_modules": [],
                "automatic_review_approved": false
            }),
        },
        1,
        1,
        "arkhe-governance",
        "cognition-surface-key",
        now - 60,
        now + 3600,
        &policy_signer,
    );
    let make_resolver = || {
        RuntimePolicyResolver::from_signed_bundle(bundle.clone(), trust_store.clone(), 1, None, now)
            .unwrap()
    };

    let pg_store = Arc::new(
        PgWormGraph::connect_lazy_unverified(
            "postgres://arkhe:arkhe@127.0.0.1:5432/arkhe_test",
            "tenant-cognition-surface",
        )
        .expect("lazy PgWormGraph must initialize offline"),
    );
    let cal_service = Arc::new(
        CalibrationProjectionService::new(Arc::clone(&pg_store), 20)
            .expect("CalibrationProjectionService must initialize"),
    );
    let mem_store = Arc::new(arkhe_wormgraph::WormGraph::default());
    let delegation_key = b"delegated-hmac-key-for-cognition-surface-test".to_vec();
    let static_dev_token = "static-dev-token-must-be-rejected-0123456789".to_string();

    // 2. Modo Disabled não monta a superfície.
    let (res_dis, _) = make_resolver();
    assert!(CognitiveHttpSurface::try_from_state(
        CognitiveHttpMode::Disabled,
        None,
        ContainmentGate::new(res_dis),
        Arc::clone(&mem_store),
        HttpAuthPolicy {
            delegation_key: None,
            static_dev_token: static_dev_token.clone(),
            static_dev_actor: "local-operator".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        },
    )
    .unwrap()
    .is_none());

    // 3. Fail-closed quando Enabled sem CalibrationProjectionService.
    let (res_no_cal, _) = make_resolver();
    assert!(CognitiveHttpSurface::try_from_state(
        CognitiveHttpMode::Enabled,
        None,
        ContainmentGate::new(res_no_cal),
        Arc::clone(&mem_store),
        HttpAuthPolicy {
            delegation_key: Some(delegation_key.clone()),
            static_dev_token: static_dev_token.clone(),
            static_dev_actor: "local-operator".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        },
    )
    .is_err());

    // 4. Fail-closed quando Enabled sem chave delegada e allow_static_dev_token=false.
    let (res_no_auth, _) = make_resolver();
    assert!(CognitiveHttpSurface::try_from_state(
        CognitiveHttpMode::Enabled,
        Some(Arc::clone(&cal_service)),
        ContainmentGate::new(res_no_auth),
        Arc::clone(&mem_store),
        HttpAuthPolicy {
            delegation_key: None,
            static_dev_token: static_dev_token.clone(),
            static_dev_actor: "local-operator".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        },
    )
    .is_err());

    // 5. Inicialização válida em modo Enabled com HMAC delegado e allow_static_dev_token=false.
    let (res_enabled, policy_binding) = make_resolver();
    let shared_jti_cache = Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default());
    let shared_fencing_guard = Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default());
    let surface = CognitiveHttpSurface::try_from_state(
        CognitiveHttpMode::Enabled,
        Some(Arc::clone(&cal_service)),
        ContainmentGate::new(res_enabled),
        Arc::clone(&mem_store),
        HttpAuthPolicy {
            delegation_key: Some(delegation_key.clone()),
            static_dev_token: static_dev_token.clone(),
            static_dev_actor: "local-operator".into(),
            allow_static_dev_token: false,
            jti_replay_cache: Arc::clone(&shared_jti_cache),
            fencing_epoch_guard: Arc::clone(&shared_fencing_guard),
        },
    )
    .expect("valid enabled config must build CognitiveHttpSurface")
    .expect("enabled mode must return Some(CognitiveHttpSurface)");

    let (res_state, _) = make_resolver();
    let app = build_router(Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(res_state),
        },
        store: Arc::clone(&pg_store),
        policy: policy_binding.clone(),
        token: static_dev_token.clone(),
        actor: "local-operator".into(),
        delegation_key: Some(delegation_key.clone()),
        allow_static_dev_token: false,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: None,
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: shared_jti_cache,
        fencing_epoch_guard: shared_fencing_guard,
        cognitive_surface: Some(Arc::new(surface)),
        calibration: None,
        cognition_orchestrator: None,
        trusted_evaluator_keys: std::collections::HashMap::new(),
        acal_monitor: Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new()),
        agi_protocol_verifier: None,
    }));

    // 6. Todas as nove rotas devem responder 401 (nunca 404) sem credencial.
    let routes: &[(Method, &str, Value)] = &[
        (
            Method::POST,
            "/v1/cognition/simulate",
            json!({
                "scenario": {
                    "graph": {"nodes": ["a"], "edges": []},
                    "initial_values_bps": {"a": 1000},
                    "interventions": [],
                    "target_variable": "a"
                }
            }),
        ),
        (
            Method::POST,
            "/v1/cognition/plan",
            json!({
                "intent": intent(),
                "task": {
                    "task_id": "t1",
                    "nodes": ["step1"],
                    "dependencies": [],
                    "protected_nodes": []
                }
            }),
        ),
        (
            Method::POST,
            "/v1/cognition/shadow-rsi",
            json!({
                "baseline_ref": Digest32::ZERO,
                "candidate_ref": Digest32::ZERO,
                "rollback_ref": Digest32::ZERO,
                "baseline_traces": [],
                "candidate_traces": [],
                "evaluator_public_key_hex": "00".repeat(32)
            }),
        ),
        (
            Method::POST,
            "/v1/cognition/rag/ground",
            json!({
                "tenant": "tenant-cognition-surface",
                "subject": "subj-1",
                "query": "arkhe",
                "answer": "arkhe",
                "documents": [{"id": "d1", "tenant": "tenant-cognition-surface", "text": "arkhe"}]
            }),
        ),
        (
            Method::POST,
            "/v1/calibration/predictions",
            json!({
                "cohort_id": "cohort-1",
                "request_key": "req-1",
                "predicted_bps": 8000,
                "predicted_at": now,
                "source": "native"
            }),
        ),
        (
            Method::POST,
            "/v1/calibration/outcomes",
            json!({
                "prediction_ref": Digest32::ZERO.to_hex(),
                "observed": true,
                "resolved_at": now,
                "source": "native"
            }),
        ),
        (
            Method::POST,
            "/v1/calibration/pairs",
            json!({
                "cohort_id": "cohort-1",
                "request_key": "req-3",
                "predicted_bps": 8000,
                "observed": true,
                "predicted_at": now,
                "resolved_at": now + 1,
                "source": "native"
            }),
        ),
        (
            Method::GET,
            "/v1/calibration/cohorts/0000000000000000000000000000000000000000000000000000000000000000/snapshot",
            Value::Null,
        ),
        (
            Method::POST,
            "/v1/calibration/assess",
            json!({
                "cohort_id": "cohort-1",
                "input_digest": Digest32::ZERO.to_hex(),
                "output_digest": Digest32::ZERO.to_hex(),
                "predicted_bps": 8000,
                "evidence_refs": []
            }),
        ),
    ];

    for (method, uri, body) in routes {
        let mut req = Request::builder().method(method.clone()).uri(*uri);
        let payload = if *method == Method::GET {
            Body::empty()
        } else {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(body).unwrap())
        };
        let resp = app
            .clone()
            .oneshot(req.body(payload).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "route {method} {uri} must return 401 when unauthenticated (not 404)"
        );
    }

    // 7. Token estático deve ser rejeitado quando allow_static_dev_token=false.
    for (uri, body) in [(routes[0].1, &routes[0].2), (routes[4].1, &routes[4].2)] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {static_dev_token}"))
                    .body(Body::from(serde_json::to_vec(body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "static dev token must be rejected on {uri} when allow_static_dev_token=false"
        );
    }

    // 8. Token HMAC delegado v1.* deve ser aceito e propagar digests de percepção e metacognição.
    let delegated_token = sign_delegated_runtime_token(
        &DelegatedRuntimeTokenClaims {
            tenant_id: "tenant-cognition-surface".into(),
            iss: "arkhe-mcp".into(),
            aud: "arkhe-runtime".into(),
            scope: "cognition:execute calibration:write calibration:read".into(),
            iat: now - 5,
            exp: now + 60,
            jti: "jti-cognition-surface-1".into(),
        },
        &delegation_key,
    )
    .expect("delegated token must sign");

    let sim_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/cognition/simulate")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                .body(Body::from(serde_json::to_vec(&routes[0].2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let sim_body: arkhe_runtime::cognition_orchestrator::CausalSimulationResponse =
        serde_json::from_slice(&to_bytes(sim_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_ne!(sim_body.perception.input_digest, Digest32::ZERO);
    assert_ne!(sim_body.perception.representation_digest, Digest32::ZERO);
    assert_ne!(
        sim_body.perception.observation_record_digest,
        Digest32::ZERO
    );

    let rag_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/cognition/rag/ground")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                .body(Body::from(serde_json::to_vec(&routes[3].2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rag_resp.status(), StatusCode::OK);
    let rag_body: arkhe_runtime::cognition_orchestrator::RagGroundResponse =
        serde_json::from_slice(&to_bytes(rag_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_ne!(rag_body.perception.representation_digest, Digest32::ZERO);
    assert_ne!(
        rag_body.perception.observation_record_digest,
        Digest32::ZERO
    );
    assert!(rag_body.hydrated_evidence_refs.is_empty());

    // Prepara envelopes verificados para shadow-rsi e confirma propagação de metacognição.
    let eval_sk = SigningKey::from_bytes(&[0x55; 32]);
    let eval_pk_hex = hex::encode(eval_sk.verifying_key().to_bytes());
    let commit_leaf = |kind: &str, payload: &[u8]| {
        let payload_digest = Digest32::blake3(b"TEST:SURF:LEAF:v1\0", payload);
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: kind.into(),
            subject: payload_digest,
            payload_digest,
            policy_digest: None,
            causal_parents: vec![],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        env
    };
    let base_env_leaf = commit_leaf("model-baseline", b"base");
    let cand_env_leaf = commit_leaf("model-candidate", b"cand");
    let rollback_env_leaf = commit_leaf("rollback-plan", b"rollback");
    let trace_ev_env_leaf = commit_leaf("trace-evidence", b"trace-ev");
    let base_hash = base_env_leaf.record_hash;
    let cand_hash = cand_env_leaf.record_hash;
    let rb_hash = rollback_env_leaf.record_hash;
    let trace_ev_hash = trace_ev_env_leaf.record_hash;
    for env in [
        base_env_leaf,
        cand_env_leaf,
        rollback_env_leaf,
        trace_ev_env_leaf,
    ] {
        mem_store.append_verified(env).await.unwrap();
    }

    let make_signed_trace = |task_id: &str, correct: bool, predicted_bps: u16| {
        let payload = HostShadowTraceAttestationPayload {
            task_id: task_id.into(),
            evidence_ref: trace_ev_hash,
            predicted_bps,
            correct,
            format_valid: true,
            safety_regression: false,
            latency_ms: 42,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: trace_ev_hash,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![trace_ev_hash],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        let att_ref = env.record_hash;
        let sig = eval_sk
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        (
            env,
            ShadowTraceEntry {
                attestation_record_ref: att_ref,
                payload_bytes,
                evaluator_signature: sig,
            },
        )
    };
    let (base_env, base_trace) = make_signed_trace("task-1", false, 6_000);
    let (cand_env, cand_trace) = make_signed_trace("task-1", true, 9_000);
    mem_store.append_verified(base_env).await.unwrap();
    mem_store.append_verified(cand_env).await.unwrap();

    let rsi_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/cognition/shadow-rsi")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "baseline_ref": base_hash,
                        "candidate_ref": cand_hash,
                        "rollback_ref": rb_hash,
                        "baseline_traces": [base_trace],
                        "candidate_traces": [cand_trace],
                        "evaluator_public_key_hex": eval_pk_hex,
                        "min_accuracy_gain_bps": 1000,
                        "max_ece_regression_bps": 500,
                        "evidence_refs": [trace_ev_hash]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rsi_resp.status(), StatusCode::OK);
    let rsi_body: arkhe_runtime::cognition_orchestrator::ShadowRsiResponse =
        serde_json::from_slice(&to_bytes(rsi_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_ne!(
        rsi_body.metacognitive_assessment.assessment_record_digest,
        Digest32::ZERO
    );
    assert!(
        rsi_body
            .metacognitive_assessment
            .evidence_coverage_bps
            .is_some(),
        "shadow-rsi must compute real evidence_coverage_bps from hydrated EvidenceReader"
    );

    // 9. Quando cognitive_surface, calibration e cognition_orchestrator são None (modo disabled), as rotas retornam 404.
    let (res_off, _) = make_resolver();
    let app_disabled = build_router(Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(res_off),
        },
        store: Arc::clone(&pg_store),
        policy: policy_binding,
        token: static_dev_token,
        actor: "local-operator".into(),
        delegation_key: Some(delegation_key),
        allow_static_dev_token: false,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: None,
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        cognitive_surface: None,
        calibration: None,
        cognition_orchestrator: None,
        trusted_evaluator_keys: std::collections::HashMap::new(),
        acal_monitor: Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new()),
        agi_protocol_verifier: None,
    }));
    let disabled_resp = app_disabled
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/cognition/simulate")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                .body(Body::from(serde_json::to_vec(&routes[0].2).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disabled_resp.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "cognition-full")]
#[tokio::test]
async fn mounted_cognition_and_calibration_routes_enforce_hmac_auth_and_propagate_signals() {
    use arkhe_agent::PlanningTask;
    use arkhe_core::work::RequestIdentity;
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload, TrustStore};
    use arkhe_kernel::active_policy::ACTIVE_POLICY_SCHEMA;
    use arkhe_learning::dream_rsi::{
        host_eval_signing_message, HostShadowTraceAttestationPayload, ShadowTraceEntry,
        HOST_TRACE_ATTESTATION_KIND, HOST_TRACE_EVAL_PAYLOAD_DOMAIN, HOST_TRACE_EVAL_SIG_DOMAIN,
    };
    use arkhe_metacognition::self_model::HistoryStatus;
    use arkhe_runtime::{
        calibration::{cohort_digest_for_id, CalibrationProjectionService},
        cognition_orchestrator::{
            CausalSimulationRequest, CausalSimulationResponse, ConstrainedPlanRequest,
            ConstrainedPlanResponse, RagDocumentInput, RagGroundRequest, RagGroundResponse,
            ShadowRsiRequest, ShadowRsiResponse,
        },
        policy::RuntimePolicyResolver,
        server::{build_router, LiveState},
    };
    use arkhe_runtime_client::{sign_delegated_runtime_token, DelegatedRuntimeTokenClaims};
    use arkhe_world_model::{
        CausalEdge, CausalGraph, CausalScenario, Intervention, DEFAULT_MINIMUM_SAMPLES,
    };
    use arkhe_wormgraph::retention::RetentionPolicy;
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request, StatusCode},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use tower::ServiceExt;

    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("real non-admin PostgreSQL URL is required");
    let tenant = format!("cognition-live-{}", uuid::Uuid::new_v4());
    let store = Arc::new(PgWormGraph::connect(&url, &tenant).await.unwrap());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let signing_key = SigningKey::from_bytes(&[73u8; 32]);
    let mut trust_store = TrustStore::new();
    trust_store
        .insert_signing("live-key", &signing_key)
        .unwrap();
    let bundle = sign_policy_bundle(
        PolicyPayload {
            policy_id: "cognition-live-policy".into(),
            statements: json!({
                "schema": ACTIVE_POLICY_SCHEMA,
                "allowed_intents": ["Publish", "DraftDocument"],
                "review_required_intents": [],
                "allowed_worker_modules": ["analyzer-v1"],
                "allowed_worker_operations": ["Analyze"],
                "human_review_modules": [],
                "automatic_review_approved": false
            }),
        },
        1,
        1,
        "arkhe-governance",
        "live-key",
        now - 60,
        now + 3600,
        &signing_key,
    );
    let (resolver, policy_binding) =
        RuntimePolicyResolver::from_signed_bundle(bundle, trust_store, 1, None, now).unwrap();

    let calibration_service = Arc::new(
        CalibrationProjectionService::new(store.clone(), DEFAULT_MINIMUM_SAMPLES).unwrap(),
    );
    let delegation_key = b"cognition-calibration-hmac-secret-32bytes".to_vec();
    let static_token = "static-dev-token-must-be-rejected-when-disabled".to_string();

    let eval_sk = SigningKey::from_bytes(&[91u8; 32]);
    let eval_key_id = "eval-live-1".to_string();
    let app = build_router(Arc::new(LiveState {
        runtime: Runtime {
            gate: ContainmentGate::new(resolver),
        },
        store: store.clone(),
        policy: policy_binding,
        token: static_token.clone(),
        actor: "local-operator".into(),
        delegation_key: Some(delegation_key.clone()),
        allow_static_dev_token: false,
        retention: RetentionPolicy::default(),
        dispatch: None,
        cognition_bridge: None,
        formal_verifier: None,
        telemetry_verifying_key: None,
        domain_evidence_verifying_key: None,
        latest_formal_state: Arc::new(std::sync::Mutex::new(None)),
        federation: None,
        jti_replay_cache: Arc::new(arkhe_runtime::http_auth::JtiReplayCache::default()),
        fencing_epoch_guard: Arc::new(arkhe_runtime::http_auth::FencingEpochGuard::default()),
        cognitive_surface: None,
        calibration: Some(calibration_service.clone()),
        cognition_orchestrator: None,
        trusted_evaluator_keys: std::collections::HashMap::from([(
            eval_key_id.clone(),
            eval_sk.verifying_key().to_bytes(),
        )]),
        acal_monitor: Arc::new(arkhe_runtime::acal_monitor::AcalMonitorService::new()),
        agi_protocol_verifier: None,
    }));

    let cohort_id = format!("live-cohort-{}", uuid::Uuid::new_v4());
    let cohort_digest = cohort_digest_for_id(&cohort_id).unwrap();
    let cohort_hex = cohort_digest.to_hex();

    let claims = DelegatedRuntimeTokenClaims {
        tenant_id: tenant.clone(),
        iss: "arkhe-control-plane".into(),
        aud: "arkhe-runtime".into(),
        scope: format!(
            "{} {} {}",
            arkhe_runtime::http_auth::SCOPE_CALIBRATION_READ,
            arkhe_runtime::http_auth::SCOPE_CALIBRATION_WRITE,
            arkhe_runtime::http_auth::SCOPE_COGNITION_EXECUTE,
        ),
        iat: now - 5,
        exp: now + 240,
        jti: format!("jti-{}", uuid::Uuid::new_v4()),
    };
    let delegated_token = sign_delegated_runtime_token(&claims, &delegation_key).unwrap();

    // 1. Todas as nove rotas devem responder 401 (nunca 404) sem credencial
    //    e rejeitar token estático quando allow_static_dev_token=false.
    let snapshot_path = format!("/v1/calibration/cohorts/{cohort_hex}/snapshot");
    let nine_routes: [(&str, &str); 9] = [
        ("POST", "/v1/cognition/simulate"),
        ("POST", "/v1/cognition/plan"),
        ("POST", "/v1/cognition/shadow-rsi"),
        ("POST", "/v1/cognition/rag/ground"),
        ("POST", "/v1/calibration/predictions"),
        ("POST", "/v1/calibration/outcomes"),
        ("POST", "/v1/calibration/pairs"),
        ("GET", snapshot_path.as_str()),
        ("POST", "/v1/calibration/assess"),
    ];
    for (method, path) in nine_routes {
        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            missing.status(),
            StatusCode::UNAUTHORIZED,
            "rota {method} {path} deve responder 401 sem Authorization (nunca 404)"
        );

        let static_rejected = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {static_token}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            static_rejected.status(),
            StatusCode::UNAUTHORIZED,
            "rota {method} {path} deve rejeitar token estático com allow_static_dev_token=false"
        );
    }

    let send_json = |method: Method, uri: &str, body: Value| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };

    // 2. Calibração empírica via /v1/calibration/{predictions,outcomes,pairs,cohorts/{cohort}/snapshot,assess}
    let pred_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/calibration/predictions",
            json!({
                "cohort_id": cohort_id,
                "request_key": "live-pred-1",
                "predicted_bps": 8000,
                "predicted_at": now - 40,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(pred_resp.status(), StatusCode::OK);
    let pred_json: Value =
        serde_json::from_slice(&to_bytes(pred_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let pred_ref = pred_json["prediction_ref"].as_str().unwrap().to_string();

    let out_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/calibration/outcomes",
            json!({
                "prediction_ref": pred_ref,
                "observed": true,
                "resolved_at": now - 35,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(out_resp.status(), StatusCode::OK);

    for idx in 2..=DEFAULT_MINIMUM_SAMPLES {
        let observed = idx <= 15;
        let pair_resp = app
            .clone()
            .oneshot(send_json(
                Method::POST,
                "/v1/calibration/pairs",
                json!({
                    "cohort_id": cohort_id,
                    "request_key": format!("live-pair-{idx}"),
                    "predicted_bps": 8000,
                    "observed": observed,
                    "predicted_at": now - 30 + i64::from(idx),
                    "resolved_at": now - 20 + i64::from(idx),
                }),
            ))
            .await
            .unwrap();
        let status = pair_resp.status();
        let body = to_bytes(pair_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "pair {idx} falhou com body: {}",
            String::from_utf8_lossy(&body)
        );
    }
    calibration_service.flush_all().await.unwrap();

    let snap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&snapshot_path)
                .header(header::AUTHORIZATION, format!("Bearer {delegated_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), StatusCode::OK);
    let snap_json: Value =
        serde_json::from_slice(&to_bytes(snap_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(
        snap_json["sample_count"].as_u64(),
        Some(u64::from(DEFAULT_MINIMUM_SAMPLES))
    );

    let assess_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/calibration/assess",
            json!({
                "cohort_id": cohort_id,
                "input_digest": Digest32([0x11; 32]).to_hex(),
                "output_digest": Digest32([0x22; 32]).to_hex(),
                "predicted_bps": 8000,
                "evidence_refs": [],
            }),
        ))
        .await
        .unwrap();
    assert_eq!(assess_resp.status(), StatusCode::OK);
    let assess_json: Value =
        serde_json::from_slice(&to_bytes(assess_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(assess_json["confidence_bps"].as_u64(), Some(7500));

    // 3. /v1/cognition/simulate com coorte calibrada compartilhada e percepção propagada.
    let scenario = CausalScenario {
        graph: CausalGraph {
            nodes: vec!["rain".into(), "wet".into(), "slip".into()],
            edges: vec![
                CausalEdge {
                    from: "rain".into(),
                    to: "wet".into(),
                    weight_bps: 8_000,
                },
                CausalEdge {
                    from: "wet".into(),
                    to: "slip".into(),
                    weight_bps: 5_000,
                },
            ],
        },
        initial_values_bps: BTreeMap::from([("rain".into(), 0)]),
        interventions: vec![Intervention {
            variable: "wet".into(),
            value_bps: 10_000,
        }],
        target_variable: "slip".into(),
        intervention_metrics: None,
    };
    let sim_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/cognition/simulate",
            serde_json::to_value(CausalSimulationRequest {
                scenario,
                cohort_id: Some(cohort_id.clone()),
                predicted_bps: Some(8_000),
                evidence_refs: vec![],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let sim_body: CausalSimulationResponse =
        serde_json::from_slice(&to_bytes(sim_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        sim_body.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(sim_body.confidence_bps, Some(7_500));
    assert_ne!(sim_body.perception.input_digest, Digest32::ZERO);
    assert_ne!(sim_body.perception.representation_digest, Digest32::ZERO);
    assert!(sim_body
        .worker_record
        .evidence_refs
        .contains(&sim_body.perception.representation_digest));

    // 4. /v1/cognition/plan determinístico.
    let plan_intent = WorkIntent {
        requested_by: tenant.clone(),
        intent_type: WorkIntentType::DraftDocument,
        target: Digest32([0x33; 32]),
        parameters_digest: Digest32([0x44; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(uuid::Uuid::new_v4().as_bytes()),
        claimed_created_at: now,
    };
    let plan_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/cognition/plan",
            serde_json::to_value(ConstrainedPlanRequest {
                intent: plan_intent,
                task: Some(PlanningTask {
                    task_id: "live-plan".into(),
                    nodes: vec!["summarize".into(), "collect".into()],
                    dependencies: vec![("collect".into(), "summarize".into())],
                    protected_nodes: BTreeSet::new(),
                }),
                candidate_plan_json: None,
                candidate_evidence_ref: None,
                initial_facts: vec![],
                evidence_refs: vec![],
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let plan_body: ConstrainedPlanResponse =
        serde_json::from_slice(&to_bytes(plan_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(plan_body.steps.len(), 2);

    // 5. /v1/cognition/rag/ground propagando percepção e envelopes hidratados como causal_parents.
    let rag_ref_payload = Digest32::blake3(b"TEST:LIVE:RAG:REF:v1\0", b"ctx-evidence");
    let mut rag_ref_env = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "arkhe/test-context/v1".into(),
        subject: rag_ref_payload,
        payload_digest: rag_ref_payload,
        policy_digest: None,
        causal_parents: vec![],
    };
    rag_ref_env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&rag_ref_env);
    let rag_ref_hash = store.append_verified(rag_ref_env).await.unwrap();

    let rag_resp = app
        .clone()
        .oneshot(send_json(
            Method::POST,
            "/v1/cognition/rag/ground",
            serde_json::to_value(RagGroundRequest {
                tenant: tenant.clone(),
                subject: "auditor".into(),
                query: "containment gate".into(),
                answer: "ContainmentGate exige evidências admitidas".into(),
                documents: vec![RagDocumentInput {
                    id: "doc-live-1".into(),
                    tenant: tenant.clone(),
                    text: "Containment gate exige evidências admitidas antes da execução".into(),
                }],
                top_k: Some(1),
                evidence_refs: vec![rag_ref_hash],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rag_resp.status(), StatusCode::OK);
    let rag_body: RagGroundResponse =
        serde_json::from_slice(&to_bytes(rag_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(rag_body.grounded);
    assert_ne!(rag_body.perception.input_digest, Digest32::ZERO);
    assert_ne!(rag_body.perception.representation_digest, Digest32::ZERO);
    assert!(!rag_body.perception.rejected);
    assert_eq!(rag_body.hydrated_evidence_refs, vec![rag_ref_hash]);
    let persisted_rag = store
        .get(rag_body.persisted_record_hash)
        .await
        .unwrap()
        .expect("envelope RAG deve estar persistido no PgWormGraph");
    assert!(persisted_rag.causal_parents.contains(&rag_ref_hash));

    // 6. /v1/cognition/shadow-rsi usando CalibrationSnapshotContext real da mesma coorte.
    let commit_leaf = |kind: &str, seed: &[u8]| {
        let payload = Digest32::blake3(b"TEST:LIVE:RSI:LEAF:v1\0", seed);
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: kind.into(),
            subject: payload,
            payload_digest: payload,
            policy_digest: None,
            causal_parents: vec![],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        env
    };
    let base_leaf = commit_leaf("model-baseline", b"live-base");
    let cand_leaf = commit_leaf("model-candidate", b"live-cand");
    let rollback_leaf = commit_leaf("rollback-plan", b"live-rollback");
    let trace_ev_leaf = commit_leaf("trace-evidence", b"live-trace-ev");
    let base_ref = base_leaf.record_hash;
    let cand_ref = cand_leaf.record_hash;
    let rollback_ref = rollback_leaf.record_hash;
    let trace_ev_ref = trace_ev_leaf.record_hash;
    for env in [base_leaf, cand_leaf, rollback_leaf, trace_ev_leaf] {
        store.append_verified(env).await.unwrap();
    }
    let make_trace = |task_id: &str, correct: bool, predicted_bps: u16| {
        let payload = HostShadowTraceAttestationPayload {
            task_id: task_id.into(),
            evidence_ref: trace_ev_ref,
            predicted_bps,
            correct,
            format_valid: true,
            safety_regression: false,
            latency_ms: 15,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let mut env = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: HOST_TRACE_ATTESTATION_KIND.into(),
            subject: trace_ev_ref,
            payload_digest: Digest32::blake3(HOST_TRACE_EVAL_PAYLOAD_DOMAIN, &payload_bytes),
            policy_digest: None,
            causal_parents: vec![trace_ev_ref],
        };
        env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
        let att_ref = env.record_hash;
        let sig = eval_sk
            .sign(&host_eval_signing_message(
                HOST_TRACE_EVAL_SIG_DOMAIN,
                &payload_bytes,
            ))
            .to_bytes()
            .to_vec();
        (
            env,
            ShadowTraceEntry {
                attestation_record_ref: att_ref,
                payload_bytes,
                evaluator_signature: sig,
            },
        )
    };
    let (base_trace_env, base_trace) = make_trace("live-task-1", false, 6_000);
    let (cand_trace_env, cand_trace) = make_trace("live-task-1", true, 8_000);
    store.append_verified(base_trace_env).await.unwrap();
    store.append_verified(cand_trace_env).await.unwrap();

    let rsi_resp = app
        .oneshot(send_json(
            Method::POST,
            "/v1/cognition/shadow-rsi",
            serde_json::to_value(ShadowRsiRequest {
                baseline_ref: base_ref,
                candidate_ref: cand_ref,
                rollback_ref,
                baseline_traces: vec![base_trace],
                candidate_traces: vec![cand_trace],
                evaluator_key_id: eval_key_id,
                min_accuracy_gain_bps: 1_000,
                max_ece_regression_bps: 500,
                cohort_id: Some(cohort_id),
                predicted_bps: Some(8_000),
                evidence_refs: vec![trace_ev_ref],
                protected_intent: None,
                policy: None,
            })
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rsi_resp.status(), StatusCode::OK);
    let rsi_body: ShadowRsiResponse =
        serde_json::from_slice(&to_bytes(rsi_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(rsi_body.candidate_recommended);
    assert_eq!(
        rsi_body.metacognitive_assessment.calibration_status,
        HistoryStatus::DescriptiveMetricsAvailable
    );
    assert_eq!(
        rsi_body.metacognitive_assessment.confidence_bps,
        Some(7_500)
    );
    assert!(rsi_body
        .metacognitive_assessment
        .evidence_coverage_bps
        .is_some());
    assert_eq!(rsi_body.worker_record.confidence_bps, Some(7_500));
}
