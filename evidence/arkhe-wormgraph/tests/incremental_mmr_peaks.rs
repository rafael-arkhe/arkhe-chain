use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, WorkEvidenceCommitter},
    formal_proof::{LicenseOutput, LicenseProof, ProofCarryingOutput},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_verify_core::{
    memo_reconciliation::MemoBundle, mmr::Mmr, reconciliation::Trust,
};
use arkhe_wormgraph::{
    postgres::{memo::MemoPackage, PgWormGraph},
    regenerate::{rebuild, DEFAULT_STREAM_ID},
};
use sqlx::PgPool;
use std::time::{SystemTime, UNIX_EPOCH};

fn digest(seed: u64) -> Digest32 {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&seed.to_be_bytes());
    Digest32(out)
}

fn make_intent(seed: u8, intent_type: WorkIntentType, context_refs: Vec<Digest32>) -> WorkIntent {
    WorkIntent {
        requested_by: "operator-inc".into(),
        intent_type,
        target: Digest32([seed; 32]),
        parameters_digest: Digest32([seed.wrapping_add(1); 32]),
        context: vec![],
        context_refs,
        request_identity: RequestIdentity::new(&[seed; 16]),
        claimed_created_at: 1_700_000_000,
    }
}

fn make_worker(
    intent: &WorkIntent,
    seed: u8,
    evidence_refs: Vec<Digest32>,
) -> WorkerExecutionRecord {
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "worker-inc".into(),
        module_version: "1.0.0".into(),
        input_digest: intent.digest(),
        output_digest: Digest32([seed; 32]),
        evidence_refs,
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: format!("exec-inc-{seed}"),
        formal_invariant_proof: None,
    }
}

fn make_proof(worker: &WorkerExecutionRecord, intent: &WorkIntent) -> ProofCarryingOutput {
    ProofCarryingOutput::License(Box::new(LicenseProof {
        checker: "arkhe/spdx23-obligations/v1".into(),
        policy_digest: Digest32([0xBB; 32]),
        spec_digest: Digest32([0xCC; 32]),
        intent_digest: intent.digest(),
        worker_digest: worker.digest(),
        input: None,
        output: LicenseOutput {
            compatible: true,
            sbom_digest: Digest32([0xDD; 32]),
            artifact_digest: Digest32([0xEE; 32]),
        },
        zk_receipt: None,
        tee_receipt: None,
    }))
}

fn memo_fixture(nonce: &[u8]) -> MemoPackage {
    let mut p = MemoPackage {
        bundle: serde_json::from_str::<MemoBundle>(include_str!("fixtures/memo/bundle.json"))
            .unwrap(),
        local_trust: serde_json::from_str::<Trust>(include_str!("fixtures/memo/trust.json"))
            .unwrap(),
    };
    let r = &mut p.bundle.reconciliation.record;
    r.intent.request_identity = RequestIdentity::new(nonce);
    r.input.operation_id = r.intent.operation_id();
    r.intent.parameters_digest = r.input.digest();
    r.decision = arkhe_verify_core::reconciliation::evaluate(&r.input).unwrap();
    r.worker.input_digest = r.input.digest();
    r.worker.output_digest = r.decision.digest();
    p.local_trust.expected_intent = r.intent.digest();
    let mmr = Mmr::from_raw_leaves(&[r.leaf_bytes()]);
    let root = mmr.root();
    let proof = mmr.generate_proof(0).unwrap();
    p.local_trust.root = root;
    p.local_trust.leaf_count = 1;
    p.bundle.reconciliation.leaf_index = 0;
    p.bundle.reconciliation.proof = proof;
    p
}

fn unique_tenant(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{}-{nanos}", std::process::id())
}

async fn reset_pg_stat_statements(admin: &PgPool) -> bool {
    sqlx::query("SELECT pg_stat_statements_reset()")
        .execute(admin)
        .await
        .is_ok()
}

async fn count_full_history_scans(admin: &PgPool) -> i64 {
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

    let mut full_scans = 0i64;
    for (query, calls) in rows {
        let q = query.to_ascii_lowercase();
        // Any unbounded scan of wormgraph_records ordered by append_sequence ASC (the old memo/rebuild path)
        if q.contains("from wormgraph_records")
            && q.contains("order by append_sequence asc")
            && !q.contains("append_sequence >")
        {
            full_scans += calls;
        }
    }
    full_scans
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL and ARKHE_TEST_ADMIN_DATABASE_URL"]
async fn mixed_non_memo_and_memo_commits_maintain_exact_incremental_checkpoints_without_full_scans()
{
    let runtime_url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL is required");
    let admin_url = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL")
        .expect("ARKHE_TEST_ADMIN_DATABASE_URL is required");
    let tenant = unique_tenant("tenant-inc-mixed");

    let graph = PgWormGraph::connect(&runtime_url, &tenant).await.unwrap();
    let admin = PgPool::connect(&admin_url).await.unwrap();
    let has_stats = reset_pg_stat_statements(&admin).await;

    let mut all_hashes = Vec::new();

    // 1. Non-memo append_verified (leaf 1)
    let h1 = digest(1001);
    graph
        .append_verified(EvidenceEnvelope {
            record_hash: h1,
            kind: "seed".into(),
            subject: Digest32::ZERO,
            payload_digest: h1,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();
    all_hashes.push(h1);

    // 2. Non-memo commit_verified_worker (leaf 2)
    let base_intent = make_intent(10, WorkIntentType::DraftDocument, vec![h1]);
    let mut worker = make_worker(&base_intent, 11, vec![h1]);
    worker.input_digest = h1;
    let h2 = graph.commit_verified_worker(&worker).await.unwrap();
    all_hashes.push(h2);

    // 3. Non-memo commit_protected_work (leaf 3)
    let protected_intent = make_intent(20, WorkIntentType::Publish, vec![h2]);
    let h3 = digest(3003);
    graph
        .commit_protected_work(
            &protected_intent,
            EvidenceEnvelope {
                record_hash: h3,
                kind: "work-authorization".into(),
                subject: protected_intent.digest(),
                payload_digest: digest(3004),
                policy_digest: Some(digest(3005)),
                causal_parents: vec![h2],
            },
        )
        .await
        .unwrap();
    all_hashes.push(h3);

    // 4. Non-memo commit_formal_proof (leaf 4)
    let pco = make_proof(&worker, &base_intent);
    let h4 = graph.commit_formal_proof(&worker, h2, &pco).await.unwrap();
    all_hashes.push(h4);

    // 5. Non-memo commit_work (leaf 5)
    let work_intent = make_intent(30, WorkIntentType::DraftDocument, vec![h1]);
    let work_worker = make_worker(&work_intent, 31, vec![h1]);
    let h5 = digest(5005);
    graph
        .commit_work(
            &work_intent,
            &work_worker,
            EvidenceEnvelope {
                record_hash: h5,
                kind: "work-authorization".into(),
                subject: work_intent.digest(),
                payload_digest: work_worker.digest(),
                policy_digest: Some(digest(5006)),
                causal_parents: vec![h1],
            },
        )
        .await
        .unwrap();
    all_hashes.push(h5);

    // 6. Memo observation commit on top of mixed non-memo leaves (leaf 6)
    let memo1 = memo_fixture(b"inc-memo-1");
    let receipt1 = graph.commit_memo_observation(&memo1).await.unwrap();
    assert_eq!(receipt1.graph_leaf_count, 6);
    all_hashes.push(receipt1.record_hash);

    // 7. Second memo observation commit (leaf 7 - multi-peak: 4 + 2 + 1 = 3 peaks)
    let memo2 = memo_fixture(b"inc-memo-2");
    let receipt2 = graph.commit_memo_observation(&memo2).await.unwrap();
    assert_eq!(receipt2.graph_leaf_count, 7);
    all_hashes.push(receipt2.record_hash);

    // 8. Idempotent replay of leaf 1 must succeed and not alter latest checkpoint.
    graph
        .append_verified(EvidenceEnvelope {
            record_hash: h1,
            kind: "seed".into(),
            subject: Digest32::ZERO,
            payload_digest: h1,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();

    // Verify ZERO full-history scans occurred across all 7 commits + replay.
    if has_stats {
        assert_eq!(
            count_full_history_scans(&admin).await,
            0,
            "incremental commit paths must never execute unbounded ORDER BY seq ASC scans"
        );
    }

    // Verify every single checkpoint 1..=7 exists and matches full rebuild() bit-for-bit.
    for n in 1..=all_hashes.len() {
        let expected = rebuild(&all_hashes[..n]).unwrap();
        let loaded = graph
            .load_checkpoint(DEFAULT_STREAM_ID, n as u64)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("missing checkpoint at leaf_count={n}"));
        assert_eq!(loaded.leaf_count, expected.leaf_count);
        assert_eq!(loaded.mmr_size, expected.mmr_size);
        assert_eq!(
            loaded.root, expected.root,
            "root mismatch at leaf_count={n}"
        );
        assert_eq!(
            loaded.peaks, expected.peaks,
            "peaks mismatch at leaf_count={n}"
        );
        assert_eq!(loaded.covered_up_to, all_hashes[n - 1]);
    }

    let latest = graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest.leaf_count, 7);

    admin.close().await;
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL and ARKHE_TEST_ADMIN_DATABASE_URL"]
async fn legacy_tenant_without_checkpoints_catches_up_then_runs_incrementally() {
    let runtime_url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL is required");
    let admin_url = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL")
        .expect("ARKHE_TEST_ADMIN_DATABASE_URL is required");
    let tenant = unique_tenant("tenant-inc-legacy");

    let graph = PgWormGraph::connect(&runtime_url, &tenant).await.unwrap();
    let admin = PgPool::connect(&admin_url).await.unwrap();

    // Seed 3 legacy rows directly into wormgraph_records without mmr_checkpoints.
    let mut all_hashes = Vec::new();
    for i in 1..=3u64 {
        let h = digest(9000 + i);
        let env = EvidenceEnvelope {
            record_hash: h,
            kind: "legacy".into(),
            subject: Digest32::ZERO,
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        };
        let json = serde_json::to_value(&env).unwrap();
        sqlx::query(
            "INSERT INTO wormgraph_records(tenant_id, record_hash, envelope) VALUES($1, $2, $3)",
        )
        .bind(&tenant)
        .bind(h.0.as_slice())
        .bind(&json)
        .execute(&admin)
        .await
        .unwrap();
        all_hashes.push(h);
    }

    // Confirm no checkpoints exist yet.
    assert!(graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .is_none());

    // Leaf 4 triggers legacy catch-up and persists leaf_count=4 checkpoint.
    let h4 = digest(9004);
    graph
        .append_verified(EvidenceEnvelope {
            record_hash: h4,
            kind: "post-migration".into(),
            subject: Digest32::ZERO,
            payload_digest: h4,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();
    all_hashes.push(h4);

    let cp4 = graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .unwrap();
    let expected4 = rebuild(&all_hashes).unwrap();
    assert_eq!(cp4.leaf_count, 4);
    assert_eq!(cp4.root, expected4.root);
    assert_eq!(cp4.peaks, expected4.peaks);

    // Leaf 5 must now run on the O(1) incremental path with zero full scans.
    let has_stats = reset_pg_stat_statements(&admin).await;
    let h5 = digest(9005);
    graph
        .append_verified(EvidenceEnvelope {
            record_hash: h5,
            kind: "incremental-after-catchup".into(),
            subject: Digest32::ZERO,
            payload_digest: h5,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();
    all_hashes.push(h5);

    if has_stats {
        assert_eq!(count_full_history_scans(&admin).await, 0);
    }

    let cp5 = graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .unwrap();
    let expected5 = rebuild(&all_hashes).unwrap();
    assert_eq!(cp5.leaf_count, 5);
    assert_eq!(cp5.root, expected5.root);
    assert_eq!(cp5.peaks, expected5.peaks);

    admin.close().await;
}
