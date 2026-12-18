use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, WorkEvidenceCommitter},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_wormgraph::postgres::PgWormGraph;
use sqlx::PgPool;

fn digest(seed: u64) -> Digest32 {
    Digest32::blake3(b"TEST:WORMGRAPH:BATCH:v1\0", &seed.to_le_bytes())
}

fn make_intent(seed: u64, context_refs: Vec<Digest32>) -> WorkIntent {
    let mut id_bytes = [0u8; 16];
    id_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    WorkIntent {
        requested_by: "test-operator".into(),
        intent_type: WorkIntentType::Simulate,
        target: digest(seed ^ 0x1001),
        parameters_digest: digest(seed ^ 0x2002),
        context: vec![],
        context_refs,
        request_identity: RequestIdentity::new(&id_bytes),
        claimed_created_at: 1_700_000_000,
    }
}

fn make_worker(
    intent: &WorkIntent,
    seed: u64,
    evidence_refs: Vec<Digest32>,
) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "batch-test-worker".into(),
        module_version: "1.0.0".into(),
        input_digest: intent.digest(),
        output_digest: digest(seed ^ 0x3003),
        evidence_refs,
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: format!("exec-{seed}"),
        formal_invariant_proof: None,
    }
}

struct StatTracker {
    admin: Option<PgPool>,
}

#[derive(Debug, Default)]
struct StatementCounts {
    parent_exists: i64,
    parent_count_any: i64,
    envelope_select: i64,
    work_object_select: i64,
}

impl StatTracker {
    async fn connect(runtime_url: &str) -> Self {
        let admin_url = std::env::var("ARKHE_MEMO_TEST_ADMIN_URL")
            .or_else(|_| std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL"))
            .ok()
            .or_else(|| {
                // Derive admin URL by swapping runtime user to postgres on localhost tests.
                runtime_url.split_once("://").and_then(|(scheme, rest)| {
                    rest.split_once('@')
                        .map(|(_, host)| format!("{scheme}://postgres@{host}"))
                })
            });
        let Some(url) = admin_url else {
            return Self { admin: None };
        };
        let Ok(pool) = PgPool::connect(&url).await else {
            return Self { admin: None };
        };
        let enabled = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pg_stat_statements")
            .fetch_one(&pool)
            .await
            .is_ok();
        if enabled {
            Self { admin: Some(pool) }
        } else {
            pool.close().await;
            Self { admin: None }
        }
    }

    async fn reset(&self) {
        if let Some(admin) = &self.admin {
            sqlx::query("SELECT pg_stat_statements_reset()")
                .execute(admin)
                .await
                .unwrap();
        }
    }

    async fn counts(&self) -> Option<StatementCounts> {
        let admin = self.admin.as_ref()?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT s.query, s.calls
             FROM pg_stat_statements s
             JOIN pg_roles r ON r.oid = s.userid
             WHERE r.rolname IN ('arkhe_append', 'arkhe_read')
               AND s.query NOT LIKE '%pg_stat_statements%'",
        )
        .fetch_all(admin)
        .await
        .unwrap();

        let mut counts = StatementCounts::default();
        for (query, calls) in rows {
            let normalized = query.to_ascii_lowercase();
            if normalized.contains("select exists") && normalized.contains("wormgraph_records") {
                counts.parent_exists += calls;
            }
            if normalized.contains("select count(*)") && normalized.contains("wormgraph_records") {
                counts.parent_count_any += calls;
            }
            if normalized.contains("select envelope from wormgraph_records") {
                counts.envelope_select += calls;
            }
            if normalized.contains("select canonical_bytes from work_objects") {
                counts.work_object_select += calls;
            }
        }
        Some(counts)
    }

    async fn close(self) {
        if let Some(admin) = self.admin {
            admin.close().await;
        }
    }
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL with migrated storage roles"]
async fn postgres_batches_parent_checks_and_refetches_only_on_conflict() {
    let url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL must point to a migrated test database");
    let tenant = format!("tenant-batch-{}", std::process::id());
    let graph = PgWormGraph::connect(&url, &tenant).await.unwrap();
    let tracker = StatTracker::connect(&url).await;

    if std::env::var("ARKHE_TEST_REQUIRE_PG_STAT_STATEMENTS")
        .ok()
        .as_deref()
        == Some("1")
    {
        assert!(
            tracker.admin.is_some(),
            "pg_stat_statements must be enabled when ARKHE_TEST_REQUIRE_PG_STAT_STATEMENTS=1"
        );
    }

    // 1. Fresh insert with empty parents: 0 parent queries and 0 envelope refetch queries.
    tracker.reset().await;
    let mut parents = Vec::new();
    for i in 1..=10u64 {
        let h = digest(100 + i);
        graph
            .append_verified(EvidenceEnvelope {
                record_hash: h,
                kind: "seed-parent".into(),
                subject: Digest32::ZERO,
                payload_digest: h,
                policy_digest: None,
                causal_parents: vec![],
            })
            .await
            .unwrap();
        parents.push(h);
    }
    if let Some(counts) = tracker.counts().await {
        assert_eq!(
            counts.parent_exists, 0,
            "must not use per-parent SELECT EXISTS"
        );
        assert_eq!(
            counts.parent_count_any, 0,
            "empty parents must execute 0 queries"
        );
        assert_eq!(
            counts.envelope_select, 0,
            "fresh envelope inserts must skip SELECT envelope"
        );
    }

    // 2. Duplicate parent digests succeed in a single batched ANY($2) query.
    let mut dup_parents = parents.clone();
    dup_parents.extend_from_slice(&parents[..5]);
    let child_env = EvidenceEnvelope {
        record_hash: digest(200),
        kind: "batched-child".into(),
        subject: Digest32::ZERO,
        payload_digest: digest(201),
        policy_digest: None,
        causal_parents: dup_parents.clone(),
    };
    tracker.reset().await;
    graph.append_verified(child_env.clone()).await.unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(counts.parent_exists, 0);
        assert_eq!(
            counts.parent_count_any, 1,
            "non-empty parents must execute exactly 1 query"
        );
        assert_eq!(
            counts.envelope_select, 0,
            "fresh insert must skip SELECT envelope"
        );
    }

    // 3. Idempotent replay succeeds and triggers conflict-only refetch; conflicting payload fails.
    tracker.reset().await;
    graph.append_verified(child_env.clone()).await.unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(
            counts.envelope_select, 1,
            "idempotent replay must refetch envelope on conflict"
        );
    }

    let mut conflicting_env = child_env.clone();
    conflicting_env.kind = "tampered-kind".into();
    let err = graph.append_verified(conflicting_env).await.unwrap_err();
    assert_eq!(err, "same record_hash bound to different envelope");

    // 4. Missing parent digest fails with exact error message.
    let mut missing_parents = parents.clone();
    missing_parents.push(digest(999_999));
    let missing_err = graph
        .append_verified(EvidenceEnvelope {
            record_hash: digest(202),
            kind: "missing-parent-test".into(),
            subject: Digest32::ZERO,
            payload_digest: digest(203),
            policy_digest: None,
            causal_parents: missing_parents,
        })
        .await
        .unwrap_err();
    assert_eq!(
        missing_err,
        "evidence parent is not readable in this tenant"
    );

    // 5. commit_work deduplicates parent checks across context_refs and causal_parents,
    //    and skips all canonical_bytes and envelope refetches on fresh writes.
    let work_intent = make_intent(300, dup_parents.clone());
    let work_worker = make_worker(&work_intent, 300, dup_parents.clone());
    let work_env = EvidenceEnvelope {
        record_hash: digest(301),
        kind: "work-authorization".into(),
        subject: work_intent.digest(),
        payload_digest: work_worker.digest(),
        policy_digest: Some(digest(1)),
        causal_parents: dup_parents.clone(),
    };
    tracker.reset().await;
    graph
        .commit_work(&work_intent, &work_worker, work_env.clone())
        .await
        .unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(counts.parent_exists, 0);
        assert_eq!(
            counts.parent_count_any, 1,
            "commit_work must verify overlapping context_refs/causal_parents only once"
        );
        assert_eq!(
            counts.work_object_select, 0,
            "fresh insert_object must skip SELECT canonical_bytes"
        );
        assert_eq!(
            counts.envelope_select, 0,
            "fresh insert_envelope must skip SELECT envelope"
        );
    }

    // Idempotent replay of commit_work succeeds and checks stored objects/envelope.
    tracker.reset().await;
    graph
        .commit_work(&work_intent, &work_worker, work_env)
        .await
        .unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(counts.work_object_select, 2);
        assert_eq!(counts.envelope_select, 1);
    }

    // 6. commit_protected_work deduplicates overlapping parents and skips refetches on fresh write.
    let prot_intent = make_intent(400, parents[..5].to_vec());
    let prot_env = EvidenceEnvelope {
        record_hash: digest(401),
        kind: "work-authorization".into(),
        subject: prot_intent.digest(),
        payload_digest: digest(402),
        policy_digest: Some(digest(1)),
        causal_parents: parents[..5].to_vec(),
    };
    tracker.reset().await;
    graph
        .commit_protected_work(&prot_intent, prot_env.clone())
        .await
        .unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(counts.parent_exists, 0);
        assert_eq!(counts.parent_count_any, 1);
        assert_eq!(counts.work_object_select, 0);
        assert_eq!(counts.envelope_select, 0);
    }

    // Disjoint causal_parents in commit_protected_work checks context_refs once and unverified causal_parents once.
    let prot_disjoint_intent = make_intent(410, parents[..3].to_vec());
    let prot_disjoint_env = EvidenceEnvelope {
        record_hash: digest(411),
        kind: "work-authorization".into(),
        subject: prot_disjoint_intent.digest(),
        payload_digest: digest(412),
        policy_digest: Some(digest(1)),
        causal_parents: parents[2..6].to_vec(),
    };
    tracker.reset().await;
    graph
        .commit_protected_work(&prot_disjoint_intent, prot_disjoint_env)
        .await
        .unwrap();
    if let Some(counts) = tracker.counts().await {
        assert_eq!(counts.parent_exists, 0);
        assert_eq!(counts.parent_count_any, 2);
        assert_eq!(counts.work_object_select, 0);
        assert_eq!(counts.envelope_select, 0);
    }

    // 7. Conflicting work_objects bytes for an existing WorkIntent digest trigger conflict-only
    //    refetch and return the exact error string.
    let conflict_intent = make_intent(500, parents[..1].to_vec());
    let conflict_env = EvidenceEnvelope {
        record_hash: digest(501),
        kind: "work-authorization".into(),
        subject: conflict_intent.digest(),
        payload_digest: digest(502),
        policy_digest: Some(digest(1)),
        causal_parents: parents[..1].to_vec(),
    };
    let runtime_pool = PgPool::connect(&url).await.unwrap();
    let mut tx = runtime_pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
         VALUES($1,'WorkIntent',$2,$3)",
    )
    .bind(&tenant)
    .bind(conflict_intent.digest().0.to_vec())
    .bind(b"conflicting-canonical-bytes".as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    runtime_pool.close().await;

    tracker.reset().await;
    let obj_conflict_err = graph
        .commit_protected_work(&conflict_intent, conflict_env)
        .await
        .unwrap_err();
    assert_eq!(
        obj_conflict_err,
        "object digest already bound to different canonical bytes"
    );
    if let Some(counts) = tracker.counts().await {
        assert_eq!(
            counts.work_object_select, 1,
            "conflicting work_objects insert must refetch canonical_bytes once"
        );
    }

    tracker.close().await;
}
