use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, WorkEvidenceCommitter},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use arkhe_wormgraph::postgres::PgWormGraph;
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use std::{
    net::SocketAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct LatencyStats {
    queries_after_begin: usize,
    p50_ms: f64,
    p95_ms: f64,
    lock_p50_ms: f64,
    lock_p95_ms: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn compute_stats(
    queries_after_begin: usize,
    mut total: Vec<f64>,
    mut lock: Vec<f64>,
) -> LatencyStats {
    total.sort_by(|a, b| a.total_cmp(b));
    lock.sort_by(|a, b| a.total_cmp(b));
    LatencyStats {
        queries_after_begin,
        p50_ms: percentile(&total, 50.0),
        p95_ms: percentile(&total, 95.0),
        lock_p50_ms: percentile(&lock, 50.0),
        lock_p95_ms: percentile(&lock, 95.0),
    }
}

/// Minimal TCP proxy that injects `one_way_delay` on every client->server and
/// server->client packet burst to simulate cross-AZ / managed PostgreSQL RTT.
async fn start_rtt_proxy(upstream: &str, one_way_delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream = upstream.to_string();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(&upstream).await else {
                    return;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (mut cr, mut cw) = client.into_split();
                let (mut sr, mut sw) = server.into_split();
                let c2s = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = cr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if !one_way_delay.is_zero() {
                            tokio::time::sleep(one_way_delay).await;
                        }
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let s2c = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if !one_way_delay.is_zero() {
                            tokio::time::sleep(one_way_delay).await;
                        }
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let _ = tokio::join!(c2s, s2c);
            });
        }
    });
    addr
}

async fn begin_append<'a>(pool: &'a PgPool, tenant: &str) -> Transaction<'a, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch', '', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

async fn baseline_require_parents(
    tx: &mut Transaction<'_, Postgres>,
    tenant: &str,
    refs: &[Digest32],
) -> usize {
    for parent in refs {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2)",
        )
        .bind(tenant)
        .bind(parent.0.to_vec())
        .fetch_one(&mut **tx)
        .await
        .unwrap();
        assert!(exists);
    }
    refs.len()
}

async fn baseline_insert_object<T: CanonicalEncode>(
    tx: &mut Transaction<'_, Postgres>,
    tenant: &str,
    kind: &str,
    object: &T,
) -> usize {
    let bytes = object.canonical_bytes();
    let digest = object.object_digest();
    sqlx::query(
        "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
         VALUES($1,$2,$3,$4) ON CONFLICT (tenant_id,object_type,object_digest) DO NOTHING",
    )
    .bind(tenant)
    .bind(kind)
    .bind(digest.0.to_vec())
    .bind(&bytes)
    .execute(&mut **tx)
    .await
    .unwrap();
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT canonical_bytes FROM work_objects \
         WHERE tenant_id=$1 AND object_type=$2 AND object_digest=$3",
    )
    .bind(tenant)
    .bind(kind)
    .bind(digest.0.to_vec())
    .fetch_one(&mut **tx)
    .await
    .unwrap();
    assert_eq!(stored, bytes);
    2
}

async fn baseline_commit_work(
    pool: &PgPool,
    tenant: &str,
    intent: &WorkIntent,
    worker: &WorkerExecutionRecord,
    evidence: &EvidenceEnvelope,
) -> (usize, f64, f64) {
    let start = Instant::now();
    let mut tx = begin_append(pool, tenant).await;
    let mut q = 0usize;
    q += baseline_require_parents(&mut tx, tenant, &intent.context_refs).await;
    q += baseline_insert_object(&mut tx, tenant, "WorkIntent", intent).await;
    q += baseline_insert_object(&mut tx, tenant, "WorkerExecutionRecord", worker).await;

    let lock_start = Instant::now();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("arkhe:wormgraph:{tenant}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    q += 1;
    q += baseline_require_parents(&mut tx, tenant, &evidence.causal_parents).await;
    let json = serde_json::to_value(evidence).unwrap();
    sqlx::query(
        "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,$2,$3) \
         ON CONFLICT (tenant_id,record_hash) DO NOTHING",
    )
    .bind(tenant)
    .bind(evidence.record_hash.0.to_vec())
    .bind(&json)
    .execute(&mut *tx)
    .await
    .unwrap();
    q += 1;
    let stored: serde_json::Value = sqlx::query_scalar(
        "SELECT envelope FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
    )
    .bind(tenant)
    .bind(evidence.record_hash.0.to_vec())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(stored, json);
    q += 1;
    tx.commit().await.unwrap();
    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    let lock_ms = lock_start.elapsed().as_secs_f64() * 1000.0;
    (q, total_ms, lock_ms)
}

async fn baseline_commit_protected_work(
    pool: &PgPool,
    tenant: &str,
    intent: &WorkIntent,
    evidence: &EvidenceEnvelope,
) -> (usize, f64, f64) {
    let start = Instant::now();
    let mut tx = begin_append(pool, tenant).await;
    let mut q = 0usize;
    q += baseline_require_parents(&mut tx, tenant, &intent.context_refs).await;
    q += baseline_insert_object(&mut tx, tenant, "WorkIntent", intent).await;

    let lock_start = Instant::now();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(format!("arkhe:wormgraph:{tenant}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    q += 1;
    q += baseline_require_parents(&mut tx, tenant, &evidence.causal_parents).await;
    let json = serde_json::to_value(evidence).unwrap();
    sqlx::query(
        "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,$2,$3) \
         ON CONFLICT (tenant_id,record_hash) DO NOTHING",
    )
    .bind(tenant)
    .bind(evidence.record_hash.0.to_vec())
    .bind(&json)
    .execute(&mut *tx)
    .await
    .unwrap();
    q += 1;
    let stored: serde_json::Value = sqlx::query_scalar(
        "SELECT envelope FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
    )
    .bind(tenant)
    .bind(evidence.record_hash.0.to_vec())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(stored, json);
    q += 1;
    tx.commit().await.unwrap();
    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    let lock_ms = lock_start.elapsed().as_secs_f64() * 1000.0;
    (q, total_ms, lock_ms)
}

fn make_work_case(
    id: u64,
    parents: &[Digest32],
) -> (WorkIntent, WorkerExecutionRecord, EvidenceEnvelope) {
    let nonce = id.to_le_bytes();
    let intent = WorkIntent {
        requested_by: "bench-op".into(),
        intent_type: WorkIntentType::Simulate,
        target: Digest32::blake3(b"bench-target", &nonce),
        parameters_digest: Digest32::blake3(b"bench-params", &nonce),
        context: vec![],
        context_refs: parents.to_vec(),
        request_identity: RequestIdentity::new(&nonce),
        claimed_created_at: 1_700_000_000,
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "bench-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: intent.digest(),
        output_digest: Digest32::blake3(b"bench-out", &nonce),
        evidence_refs: parents.to_vec(),
        confidence_bps: Some(9_900),
        uncertainty_note: None,
        execution_id: format!("bench-exec-{id}"),
        formal_invariant_proof: None,
    };
    let env = EvidenceEnvelope {
        record_hash: Digest32::blake3(b"bench-env", &nonce),
        kind: "work-authorization".into(),
        subject: intent.digest(),
        payload_digest: worker.digest(),
        policy_digest: Some(Digest32([0xAA; 32])),
        causal_parents: parents.to_vec(),
    };
    (intent, worker, env)
}

fn make_protected_case(id: u64, parents: &[Digest32]) -> (WorkIntent, EvidenceEnvelope) {
    let nonce = id.to_le_bytes();
    let intent = WorkIntent {
        requested_by: "bench-op".into(),
        intent_type: WorkIntentType::Publish,
        target: Digest32::blake3(b"bench-ptarget", &nonce),
        parameters_digest: Digest32::blake3(b"bench-pparams", &nonce),
        context: vec![],
        context_refs: parents.to_vec(),
        request_identity: RequestIdentity::new(&nonce),
        claimed_created_at: 1_700_000_000,
    };
    let env = EvidenceEnvelope {
        record_hash: Digest32::blake3(b"bench-penv", &nonce),
        kind: "work-authorization".into(),
        subject: intent.digest(),
        payload_digest: Digest32::blake3(b"bench-ppayload", &nonce),
        policy_digest: Some(Digest32([0xBB; 32])),
        causal_parents: parents.to_vec(),
    };
    (intent, env)
}

async fn run_suite(
    label: &str,
    url: &str,
    tenant: &str,
    parents_pool: &[Digest32],
    iters: usize,
    seq_base: u64,
) {
    let graph = PgWormGraph::connect(url, tenant).await.unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(url)
        .await
        .unwrap();

    println!("\n=== {label} ({iters} iterations per case) ===");
    println!(
        "{:<22} {:>7} {:>8} {:>9} {:>9} {:>11} {:>11}",
        "Operation", "Parents", "SQL/tx", "p50 (ms)", "p95 (ms)", "lock p50", "lock p95"
    );

    let mut seq = seq_base;
    for &pcount in &[0usize, 5, 20, 50] {
        let parents = &parents_pool[..pcount];

        // Baseline commit_work
        let mut b_tot = Vec::with_capacity(iters);
        let mut b_lock = Vec::with_capacity(iters);
        let mut b_q = 0;
        for _ in 0..iters {
            seq += 1;
            let (i, w, e) = make_work_case(seq, parents);
            let (q, tot, lck) = baseline_commit_work(&pool, tenant, &i, &w, &e).await;
            b_q = q;
            b_tot.push(tot);
            b_lock.push(lck);
        }
        let bs = compute_stats(b_q, b_tot, b_lock);
        println!(
            "{:<22} {:>7} {:>8} {:>9.2} {:>9.2} {:>11.2} {:>11.2}",
            "commit_work (base)",
            pcount,
            bs.queries_after_begin,
            bs.p50_ms,
            bs.p95_ms,
            bs.lock_p50_ms,
            bs.lock_p95_ms
        );

        // Consolidated commit_work
        let mut c_tot = Vec::with_capacity(iters);
        let mut c_lock = Vec::with_capacity(iters);
        for _ in 0..iters {
            seq += 1;
            let (i, w, e) = make_work_case(seq, parents);
            let start = Instant::now();
            graph.commit_work(&i, &w, e).await.unwrap();
            let tot = start.elapsed().as_secs_f64() * 1000.0;
            c_tot.push(tot);

            // Measure exact advisory-lock upper bound: time from invoking the single
            // PL/pgSQL function until COMMIT releases pg_advisory_xact_lock.
            seq += 1;
            let (i2, w2, e2) = make_work_case(seq, parents);
            let mut tx = begin_append(&pool, tenant).await;
            let ctx: Vec<&[u8]> = i2.context_refs.iter().map(|d| d.0.as_slice()).collect();
            let par: Vec<&[u8]> = e2.causal_parents.iter().map(|d| d.0.as_slice()).collect();
            let ib = i2.canonical_bytes();
            let id = i2.object_digest();
            let wb = w2.canonical_bytes();
            let wd = w2.object_digest();
            let env_json = serde_json::to_value(&e2).unwrap();
            let lock_start = Instant::now();
            sqlx::query("SELECT public.arkhe_wormgraph_commit_work($1,$2,$3,$4,$5,$6,$7,$8,$9)")
                .bind(tenant)
                .bind(&ctx)
                .bind(id.0.as_slice())
                .bind(&ib)
                .bind(wd.0.as_slice())
                .bind(&wb)
                .bind(e2.record_hash.0.as_slice())
                .bind(&env_json)
                .bind(&par)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            c_lock.push(lock_start.elapsed().as_secs_f64() * 1000.0);
        }
        let cs = compute_stats(1, c_tot, c_lock);
        println!(
            "{:<22} {:>7} {:>8} {:>9.2} {:>9.2} {:>11.2} {:>11.2}",
            "commit_work (fn)",
            pcount,
            cs.queries_after_begin,
            cs.p50_ms,
            cs.p95_ms,
            cs.lock_p50_ms,
            cs.lock_p95_ms
        );
    }

    for &pcount in &[1usize, 5, 20, 50] {
        let parents = &parents_pool[..pcount];

        let mut b_tot = Vec::with_capacity(iters);
        let mut b_lock = Vec::with_capacity(iters);
        let mut b_q = 0;
        for _ in 0..iters {
            seq += 1;
            let (i, e) = make_protected_case(seq, parents);
            let (q, tot, lck) = baseline_commit_protected_work(&pool, tenant, &i, &e).await;
            b_q = q;
            b_tot.push(tot);
            b_lock.push(lck);
        }
        let bs = compute_stats(b_q, b_tot, b_lock);
        println!(
            "{:<22} {:>7} {:>8} {:>9.2} {:>9.2} {:>11.2} {:>11.2}",
            "protected_work (base)",
            pcount,
            bs.queries_after_begin,
            bs.p50_ms,
            bs.p95_ms,
            bs.lock_p50_ms,
            bs.lock_p95_ms
        );

        let mut c_tot = Vec::with_capacity(iters);
        let mut c_lock = Vec::with_capacity(iters);
        for _ in 0..iters {
            seq += 1;
            let (i, e) = make_protected_case(seq, parents);
            let start = Instant::now();
            graph.commit_protected_work(&i, e).await.unwrap();
            let tot = start.elapsed().as_secs_f64() * 1000.0;
            c_tot.push(tot);

            seq += 1;
            let (i2, e2) = make_protected_case(seq, parents);
            let mut tx = begin_append(&pool, tenant).await;
            let ctx: Vec<&[u8]> = i2.context_refs.iter().map(|d| d.0.as_slice()).collect();
            let par: Vec<&[u8]> = e2.causal_parents.iter().map(|d| d.0.as_slice()).collect();
            let ib = i2.canonical_bytes();
            let id = i2.object_digest();
            let env_json = serde_json::to_value(&e2).unwrap();
            let lock_start = Instant::now();
            sqlx::query(
                "SELECT public.arkhe_wormgraph_commit_protected_work($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(tenant)
            .bind(&ctx)
            .bind(id.0.as_slice())
            .bind(&ib)
            .bind(e2.record_hash.0.as_slice())
            .bind(&env_json)
            .bind(&par)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            c_lock.push(lock_start.elapsed().as_secs_f64() * 1000.0);
        }
        let cs = compute_stats(1, c_tot, c_lock);
        println!(
            "{:<22} {:>7} {:>8} {:>9.2} {:>9.2} {:>11.2} {:>11.2}",
            "protected_work (fn)",
            pcount,
            cs.queries_after_begin,
            cs.p50_ms,
            cs.p95_ms,
            cs.lock_p50_ms,
            cs.lock_p95_ms
        );
    }

    pool.close().await;
}

#[tokio::main]
async fn main() {
    let base_url = std::env::var("ARKHE_BENCH_DATABASE_URL")
        .expect("ARKHE_BENCH_DATABASE_URL must point to a migrated test database");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("bench-{}-{nanos}", std::process::id());

    // Seed 50 parent records directly over local connection.
    let seed_graph = PgWormGraph::connect(&base_url, &tenant).await.unwrap();
    let mut parents = Vec::with_capacity(50);
    for i in 0u8..50 {
        let h = Digest32::blake3(b"bench-parent", &[i]);
        seed_graph
            .append_verified(EvidenceEnvelope {
                record_hash: h,
                kind: "bench-seed".into(),
                subject: Digest32::ZERO,
                payload_digest: h,
                policy_digest: None,
                causal_parents: vec![],
            })
            .await
            .unwrap();
        parents.push(h);
    }

    // 1. Local (0ms added RTT)
    run_suite(
        "Local (0ms added RTT)",
        &base_url,
        &tenant,
        &parents,
        20,
        1_000_000,
    )
    .await;

    // 2. Simulated 4ms RTT (2ms each way, typical cross-AZ PostgreSQL)
    let proxy_addr = start_rtt_proxy("127.0.0.1:5432", Duration::from_millis(2)).await;
    let proxied_url = base_url.replace("127.0.0.1:5432", &proxy_addr.to_string());
    run_suite(
        "Simulated Cross-AZ (~4ms RTT)",
        &proxied_url,
        &tenant,
        &parents,
        10,
        2_000_000,
    )
    .await;
}
