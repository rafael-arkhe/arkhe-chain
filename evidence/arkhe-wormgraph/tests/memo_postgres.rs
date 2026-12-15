use arkhe_core::work::RequestIdentity;
use arkhe_verify_core::{
    memo_reconciliation::MemoBundle, mmr::Mmr, reconciliation::Trust,
};
use arkhe_wormgraph::postgres::{
    memo::{verify_export, MemoPackage, MemoStorageReceipt},
    PgWormGraph,
};
use sqlx::PgPool;
use std::{
    io::BufRead,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn fixture() -> MemoPackage {
    MemoPackage {
        bundle: serde_json::from_str::<MemoBundle>(include_str!("fixtures/memo/bundle.json"))
            .unwrap(),
        local_trust: serde_json::from_str::<Trust>(include_str!("fixtures/memo/trust.json"))
            .unwrap(),
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start_writer(tenant: &str) -> Process {
    let exe =
        std::env::var("ARKHE_MEMO_EXAMPLE_BINARY").expect("build memo_persistence example first");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/memo");
    Process(
        Command::new(exe)
            .arg("commit-hold")
            .arg(root.join("bundle.json"))
            .arg(root.join("trust.json"))
            .env("ARKHE_MEMO_TENANT", tenant)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    )
}
fn receive_commit(process: &mut Process) -> MemoStorageReceipt {
    let stdout = process.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = std::io::BufReader::new(stdout).read_line(&mut line);
        let _ = send.send((result.is_ok(), line));
    });
    let (ok, line) = receive
        .recv_timeout(Duration::from_secs(20))
        .expect("writer commit deadline");
    assert!(ok && !line.is_empty(), "writer did not report commit");
    serde_json::from_str(&line).unwrap()
}
fn refreshed(mut p: MemoPackage, nonce: Option<&[u8]>, changed_document: bool) -> MemoPackage {
    let r = &mut p.bundle.reconciliation.record;
    if let Some(nonce) = nonce {
        r.intent.request_identity = RequestIdentity::new(nonce);
    }
    if changed_document {
        r.input.invoices[0].document.push(b'!');
    }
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

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL, restricted runtime role and memo_persistence binary"]
async fn real_postgres_commit_kill_reopen_rollback_and_tenant_isolation() {
    let url = std::env::var("ARKHE_MEMO_DATABASE_URL").unwrap();
    let admin_url = std::env::var("ARKHE_MEMO_TEST_ADMIN_URL").unwrap();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("memo-committed-{unique}");
    let mut child = start_writer(&tenant);
    let receipt = receive_commit(&mut child);
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    println!("PASS writer forcibly terminated after committed receipt");

    let graph = PgWormGraph::connect(&url, &tenant).await.unwrap();
    let export = graph
        .export_memo_observation(receipt.record_hash)
        .await
        .unwrap();
    assert!(verify_export(&export, &export.graph).is_ok());
    let expected = serde_json::to_vec(&fixture()).unwrap();
    assert_eq!(export.package_bytes, expected);
    let replay = graph.commit_memo_observation(&fixture()).await.unwrap();
    assert_eq!(replay.record_hash, receipt.record_hash);
    assert_eq!(replay.graph_leaf_count, 1);
    assert!(graph
        .commit_memo_observation(&refreshed(fixture(), None, true))
        .await
        .is_err());
    println!(
        "PASS reopened package byte equality, verification, idempotency and operation conflict"
    );

    // Grow to three leaves and recover an older retained checkpoint as well.
    graph
        .commit_memo_observation(&refreshed(fixture(), Some(b"second"), false))
        .await
        .unwrap();
    let third = graph
        .commit_memo_observation(&refreshed(fixture(), Some(b"third"), false))
        .await
        .unwrap();
    assert_eq!(third.graph_leaf_count, 3);
    let third_export = graph
        .export_memo_observation(third.record_hash)
        .await
        .unwrap();
    assert!(verify_export(&third_export, &third_export.graph).is_ok());
    assert!(verify_export(
        &graph
            .export_memo_observation(receipt.record_hash)
            .await
            .unwrap(),
        &export.graph
    )
    .is_ok());
    let mut wrong_pin = third_export.graph.clone();
    wrong_pin.root[0] ^= 1;
    assert!(verify_export(&third_export, &wrong_pin).is_err());
    let mut tampered = third_export.clone();
    tampered.package_bytes[0] ^= 1;
    assert!(verify_export(&tampered, &third_export.graph).is_err());
    let mut wrong_index = third_export.clone();
    wrong_index.leaf_index = u64::MAX;
    assert!(verify_export(&wrong_index, &third_export.graph).is_err());
    let other = PgWormGraph::connect(&url, &format!("memo-other-{unique}"))
        .await
        .unwrap();
    assert!(other
        .export_memo_observation(receipt.record_hash)
        .await
        .is_err());
    println!("PASS three-leaf graph, old checkpoint, tamper rejection and cross-tenant isolation");

    let admin = PgPool::connect(&admin_url).await.unwrap();
    let runtime = PgPool::connect(&url).await.unwrap();
    let mut isolation = runtime.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *isolation)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut isolation, &format!("memo-other-{unique}"))
        .await
        .unwrap();
    // No application tenant predicate: visibility must be restricted by SQL RLS.
    let hidden: i64 =
        sqlx::query_scalar("SELECT count(*) FROM memo_observation_packages WHERE record_hash=$1")
            .bind(receipt.record_hash.0.to_vec())
            .fetch_one(&mut *isolation)
            .await
            .unwrap();
    assert_eq!(hidden, 0);
    isolation.commit().await.unwrap();
    println!("PASS direct SQL read without tenant predicate is isolated by RLS");
    let mut tx = runtime.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
        .await
        .unwrap();
    assert!(sqlx::query(
        "UPDATE memo_observation_packages SET package_bytes=package_bytes WHERE tenant_id=$1"
    )
    .bind(&tenant)
    .execute(&mut *tx)
    .await
    .is_err());
    tx.rollback().await.unwrap();
    println!("PASS runtime append role cannot mutate stored packages");

    // Test-only trigger in the isolated DB pauses AFTER envelope/checkpoint insert,
    // BEFORE package insert, while all changes are still in the same transaction.
    sqlx::query("CREATE FUNCTION memo_test_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id LIKE 'memo-uncommitted-%' THEN PERFORM pg_sleep(5); END IF; RETURN NEW; END $$")
        .execute(&admin).await.unwrap();
    sqlx::query("CREATE TRIGGER memo_test_pause BEFORE INSERT ON memo_observation_packages FOR EACH ROW EXECUTE FUNCTION memo_test_pause()")
        .execute(&admin).await.unwrap();
    let uncommitted = format!("memo-uncommitted-{unique}");
    let mut before_commit = start_writer(&uncommitted);
    let deadline = Instant::now();
    let backend_pid: i32 = loop {
        let pid: Option<i32> = sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND wait_event='PgSleep' AND query LIKE 'INSERT INTO memo_observation_packages%' LIMIT 1")
            .fetch_optional(&admin).await.unwrap();
        if let Some(pid) = pid {
            break pid;
        }
        assert!(
            deadline.elapsed() < Duration::from_secs(20),
            "did not observe uncommitted write"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    before_commit.0.kill().unwrap();
    before_commit.0.wait().unwrap();
    let deadline = Instant::now();
    loop {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)")
                .bind(backend_pid)
                .fetch_one(&admin)
                .await
                .unwrap();
        if !exists {
            break;
        }
        assert!(
            deadline.elapsed() < Duration::from_secs(15),
            "killed writer backend did not close"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for table in [
        "memo_observation_packages",
        "wormgraph_records",
        "mmr_checkpoints",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE tenant_id=$1"
        )))
        .bind(&uncommitted)
        .fetch_one(&admin)
        .await
        .unwrap();
        assert_eq!(count, 0, "partial state in {table}");
    }
    println!("PASS killed uncommitted writer leaves zero package/envelope/checkpoint rows");
    admin.close().await;
    runtime.close().await;
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL and restricted runtime role"]
async fn incremental_commit_memo_observation_avoids_full_history_scan() {
    use arkhe_core::{
        evidence::{EvidenceCommitter, EvidenceEnvelope},
        Digest32,
    };
    use arkhe_wormgraph::regenerate::{rebuild, DEFAULT_STREAM_ID};

    let url = std::env::var("ARKHE_MEMO_DATABASE_URL").unwrap();
    let admin_url = std::env::var("ARKHE_MEMO_TEST_ADMIN_URL").unwrap();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("memo-inc-reg-{unique}");
    let graph = PgWormGraph::connect(&url, &tenant).await.unwrap();
    let admin = PgPool::connect(&admin_url).await.unwrap();

    // Seed 500 historical wormgraph_records rows and then commit 1 memo observation
    // to establish a checkpoint at 501 leaves.
    const SEED_COUNT: usize = 500;
    for i in 0..SEED_COUNT {
        let mut hash_bytes = [0u8; 32];
        hash_bytes[0..8].copy_from_slice(&(i as u64).to_be_bytes());
        hash_bytes[8..24].copy_from_slice(&unique.to_be_bytes());
        let record_hash = Digest32(hash_bytes);
        graph
            .append_verified(EvidenceEnvelope {
                record_hash,
                kind: "seed-record".into(),
                subject: Digest32::ZERO,
                payload_digest: record_hash,
                policy_digest: None,
                causal_parents: vec![],
            })
            .await
            .unwrap();
    }
    let first_receipt = graph
        .commit_memo_observation(&refreshed(fixture(), Some(b"inc-seed-0"), false))
        .await
        .unwrap();
    assert_eq!(first_receipt.graph_leaf_count, (SEED_COUNT + 1) as u64);

    // Seed interleaved rows for another tenant after covered_seq so the planner sees a
    // realistic multi-tenant append_sequence distribution and chooses wormgraph_records_tenant_seq_idx.
    let other_tenant = format!("memo-inc-other-{unique}");
    let other_graph = PgWormGraph::connect(&url, &other_tenant).await.unwrap();
    for i in 0..200usize {
        let mut hash_bytes = [0u8; 32];
        hash_bytes[0] = 0xAA;
        hash_bytes[1..9].copy_from_slice(&(i as u64).to_be_bytes());
        hash_bytes[9..25].copy_from_slice(&unique.to_be_bytes());
        let record_hash = Digest32(hash_bytes);
        other_graph
            .append_verified(EvidenceEnvelope {
                record_hash,
                kind: "other-tenant-seed".into(),
                subject: Digest32::ZERO,
                payload_digest: record_hash,
                policy_digest: None,
                causal_parents: vec![],
            })
            .await
            .unwrap();
    }

    // Refresh planner statistics and visibility map so EXPLAIN (ANALYZE, BUFFERS) chooses indexes accurately.
    sqlx::query("VACUUM ANALYZE wormgraph_records")
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query("ANALYZE mmr_checkpoints")
        .execute(&admin)
        .await
        .unwrap();

    // Verify EXPLAIN (ANALYZE, BUFFERS) on the delta query uses wormgraph_records_tenant_seq_idx.
    let covered_seq: i64 = sqlx::query_scalar(
        "SELECT append_sequence FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
    )
    .bind(&tenant)
    .bind(first_receipt.record_hash.0.as_slice())
    .fetch_one(&admin)
    .await
    .unwrap();
    let explain_rows: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (ANALYZE, BUFFERS) \
         SELECT record_hash FROM wormgraph_records \
         WHERE tenant_id=$1 AND append_sequence > $2 \
         ORDER BY append_sequence ASC \
         LIMIT 999500",
    )
    .bind(&tenant)
    .bind(covered_seq)
    .fetch_all(&admin)
    .await
    .unwrap();
    let plan = explain_rows.join("\n");
    println!("EXPLAIN wormgraph_records delta query:\n{plan}");
    assert!(
        plan.contains("wormgraph_records_tenant_seq_idx"),
        "expected delta query to use wormgraph_records_tenant_seq_idx, got:\n{plan}"
    );

    // Snapshot table scan counters, perform 5 consecutive memo commits, and assert
    // wormgraph_records is NOT full-scanned (O(1) delta reads per commit, not O(N)).
    tokio::time::sleep(Duration::from_millis(600)).await;
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&admin)
        .await
        .unwrap();
    let (seq_before, idx_before): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(seq_tup_read, 0), COALESCE(idx_tup_fetch, 0) \
         FROM pg_stat_user_tables WHERE relname = 'wormgraph_records'",
    )
    .fetch_one(&admin)
    .await
    .unwrap();

    for step in 1..=5usize {
        let nonce = format!("inc-step-{step}");
        let receipt = graph
            .commit_memo_observation(&refreshed(fixture(), Some(nonce.as_bytes()), false))
            .await
            .unwrap();
        assert_eq!(receipt.graph_leaf_count, (SEED_COUNT + 1 + step) as u64);
    }

    // Flush stats and check delta tuple reads on wormgraph_records.
    tokio::time::sleep(Duration::from_millis(600)).await;
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&admin)
        .await
        .unwrap();
    let (seq_after, idx_after): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(seq_tup_read, 0), COALESCE(idx_tup_fetch, 0) \
         FROM pg_stat_user_tables WHERE relname = 'wormgraph_records'",
    )
    .fetch_one(&admin)
    .await
    .unwrap();

    let seq_delta = seq_after - seq_before;
    let idx_delta = idx_after - idx_before;
    println!(
        "PASS 5 consecutive commit_memo_observation calls at N={SEED_COUNT}: seq_tup_read_delta={seq_delta}, idx_tup_fetch_delta={idx_delta}"
    );
    assert_eq!(
        seq_delta, 0,
        "commit_memo_observation performed sequential scan on wormgraph_records"
    );
    assert!(
        idx_delta < 100,
        "commit_memo_observation fetched {idx_delta} tuples across 5 commits (expected O(1) per commit, not O(N) >= {})",
        SEED_COUNT * 5
    );

    // Verify the final incremental checkpoint matches a full rebuild over all 506 leaves bit-for-bit.
    let all_raw: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT record_hash FROM wormgraph_records WHERE tenant_id=$1 ORDER BY append_sequence ASC",
    )
    .bind(&tenant)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(all_raw.len(), SEED_COUNT + 6);
    let all_hashes: Vec<Digest32> = all_raw
        .into_iter()
        .map(|b| Digest32(b.try_into().unwrap()))
        .collect();
    let expected_snapshot = rebuild(&all_hashes).unwrap();
    let latest_cp = graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(latest_cp.leaf_count, expected_snapshot.leaf_count);
    assert_eq!(latest_cp.mmr_size, expected_snapshot.mmr_size);
    assert_eq!(latest_cp.root, expected_snapshot.root);
    assert_eq!(latest_cp.peaks, expected_snapshot.peaks);
    assert_eq!(latest_cp.covered_up_to, *all_hashes.last().unwrap());

    admin.close().await;
}
