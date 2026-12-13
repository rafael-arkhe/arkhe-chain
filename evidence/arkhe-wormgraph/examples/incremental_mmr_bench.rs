use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use arkhe_verify_core::mmr::inclusion::{
    build_append_root_and_proof_from_peaks, build_root_and_proof,
};
use arkhe_wormgraph::{
    postgres::PgWormGraph,
    regenerate::{advance_peaks, rebuild, DEFAULT_STREAM_ID},
};
use sqlx::{PgPool, Row};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn digest(seed: u64) -> Digest32 {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&seed.to_be_bytes());
    Digest32(out)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize(label: &str, mut samples_ms: Vec<f64>) {
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let mean = samples_ms.iter().sum::<f64>() / samples_ms.len() as f64;
    let p50 = percentile(&samples_ms, 50.0);
    let p95 = percentile(&samples_ms, 95.0);
    println!("| {label} | {mean:.3} ms | {p50:.3} ms | {p95:.3} ms |");
}

#[tokio::main]
async fn main() {
    let runtime_url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL is required");
    let admin_url = std::env::var("ARKHE_TEST_ADMIN_DATABASE_URL")
        .expect("ARKHE_TEST_ADMIN_DATABASE_URL is required");

    let seed_leaves: usize = std::env::var("ARKHE_BENCH_LEAVES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let iters: usize = std::env::var("ARKHE_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("bench-inc-mmr-{}-{nanos}", std::process::id());
    let admin = PgPool::connect(&admin_url).await.unwrap();
    let runtime_pool = PgPool::connect(&runtime_url).await.unwrap();
    let graph = PgWormGraph::connect(&runtime_url, &tenant).await.unwrap();

    // 1. Seed `seed_leaves` records in wormgraph_records + initial mmr_checkpoints row.
    let t_seed = Instant::now();
    let mut hashes = Vec::with_capacity(seed_leaves);
    let mut raw_hashes: Vec<Vec<u8>> = Vec::with_capacity(seed_leaves);
    let mut envs: Vec<serde_json::Value> = Vec::with_capacity(seed_leaves);
    for i in 1..=seed_leaves as u64 {
        let h = digest(i);
        hashes.push(h);
        raw_hashes.push(h.0.to_vec());
        envs.push(
            serde_json::to_value(EvidenceEnvelope {
                record_hash: h,
                kind: "bench-seed".into(),
                subject: Digest32::ZERO,
                payload_digest: h,
                policy_digest: None,
                causal_parents: vec![],
            })
            .unwrap(),
        );
    }

    sqlx::query(
        "INSERT INTO wormgraph_records(tenant_id, record_hash, envelope)
         SELECT $1, h, e FROM UNNEST($2::bytea[], $3::jsonb[]) AS t(h, e)",
    )
    .bind(&tenant)
    .bind(&raw_hashes)
    .bind(&envs)
    .execute(&admin)
    .await
    .unwrap();

    let seed_snapshot = rebuild(&hashes).unwrap();
    let profile_bytes = hex::decode(arkhe_mmr::PROFILE_DIGEST_HEX).unwrap();
    let seed_peaks: Vec<Vec<u8>> = seed_snapshot.peaks.iter().map(|p| p.0.to_vec()).collect();
    sqlx::query(
        "INSERT INTO mmr_checkpoints(
            tenant_id, stream_id, leaf_count, mmr_size, mmr_root, peaks,
            profile_digest, covered_up_to_hash
         ) VALUES($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&tenant)
    .bind(DEFAULT_STREAM_ID)
    .bind(seed_snapshot.leaf_count as i64)
    .bind(seed_snapshot.mmr_size as i64)
    .bind(seed_snapshot.root.0.as_slice())
    .bind(&seed_peaks)
    .bind(&profile_bytes)
    .bind(hashes.last().unwrap().0.as_slice())
    .execute(&admin)
    .await
    .unwrap();
    println!(
        "Seeded {seed_leaves} leaves in {:.1} ms (peaks={})",
        t_seed.elapsed().as_secs_f64() * 1000.0,
        seed_snapshot.peaks.len()
    );

    // 2. Benchmark BEFORE: full write tx (commit_envelope + full-history scan + rebuild + insert checkpoint + commit) at 10,000 leaves.
    let mut baseline_memo_ms = Vec::with_capacity(iters);
    let mut baseline_wer_proof_ms = Vec::with_capacity(iters);
    for iter in 0..iters as u64 {
        let h = digest(100_000 + iter);
        let env = EvidenceEnvelope {
            record_hash: h,
            kind: "bench-before".into(),
            subject: Digest32::ZERO,
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        };
        let json = serde_json::to_value(&env).unwrap();
        let empty_parents: Vec<&[u8]> = vec![];

        let start = Instant::now();
        let mut tx = runtime_pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
            .await
            .unwrap();
        sqlx::query("SELECT public.arkhe_wormgraph_commit_envelope($1, $2, $3, $4)")
            .bind(&tenant)
            .bind(h.0.as_slice())
            .bind(&json)
            .bind(&empty_parents)
            .execute(&mut *tx)
            .await
            .unwrap();
        let rows = sqlx::query(
            "SELECT record_hash FROM wormgraph_records WHERE tenant_id=$1 ORDER BY append_sequence ASC",
        )
        .bind(&tenant)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let fetched: Vec<Digest32> = rows
            .iter()
            .map(|r| Digest32(r.get::<Vec<u8>, _>("record_hash").try_into().unwrap()))
            .collect();
        let snap = rebuild(&fetched).unwrap();
        let peaks_raw: Vec<Vec<u8>> = snap.peaks.iter().map(|p| p.0.to_vec()).collect();
        sqlx::query(
            "INSERT INTO mmr_checkpoints(
                tenant_id, stream_id, leaf_count, mmr_size, mmr_root, peaks,
                profile_digest, covered_up_to_hash
             ) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (tenant_id, stream_id, leaf_count) DO NOTHING",
        )
        .bind(&tenant)
        .bind(DEFAULT_STREAM_ID)
        .bind(snap.leaf_count as i64)
        .bind(snap.mmr_size as i64)
        .bind(snap.root.0.as_slice())
        .bind(&peaks_raw)
        .bind(&profile_bytes)
        .bind(h.0.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        baseline_memo_ms.push(start.elapsed().as_secs_f64() * 1000.0);

        let p_start = Instant::now();
        let leaves: Vec<Vec<u8>> = fetched.iter().map(|h| h.0.to_vec()).collect();
        let (_root, _proof) = build_root_and_proof(&leaves, leaves.len() - 1).unwrap();
        baseline_wer_proof_ms.push(p_start.elapsed().as_secs_f64() * 1000.0);
    }

    // Reload latest peaks after BEFORE loop so AFTER CPU proof tracks exact leaf count.
    let latest_after_before = graph
        .load_latest_checkpoint(DEFAULT_STREAM_ID)
        .await
        .unwrap()
        .unwrap();

    // 3. Benchmark AFTER (incremental WormGraph commit with checkpoint coordinator).
    let mut inc_wormgraph_ms = Vec::with_capacity(iters);
    let mut inc_proof_ms = Vec::with_capacity(iters);
    let mut cur_peaks: Vec<[u8; 32]> = latest_after_before.peaks.iter().map(|p| p.0).collect();
    let mut cur_count = latest_after_before.leaf_count as usize;
    for i in 0..iters as u64 {
        let h = digest(200_000 + i);
        let env = EvidenceEnvelope {
            record_hash: h,
            kind: "bench-inc".into(),
            subject: Digest32::ZERO,
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        };
        let start = Instant::now();
        graph.append_verified(env).await.unwrap();
        inc_wormgraph_ms.push(start.elapsed().as_secs_f64() * 1000.0);

        // Incremental O(log N) proof + peak advance (Portable WER / export_checkpoint path)
        let p_start = Instant::now();
        let (_root, _proof) =
            build_append_root_and_proof_from_peaks(cur_count, &cur_peaks, &h.0).unwrap();
        let prev_d32: Vec<Digest32> = cur_peaks.iter().copied().map(Digest32).collect();
        let next_snap = advance_peaks(cur_count as u64, &prev_d32, h).unwrap();
        cur_peaks = next_snap.peaks.into_iter().map(|p| p.0).collect();
        cur_count += 1;
        inc_proof_ms.push(p_start.elapsed().as_secs_f64() * 1000.0);
    }

    // 4. Benchmark non-memo envelope-only SQL commit (without checkpoint coordinator) to isolate added RTT.
    let tenant_raw = format!("bench-raw-env-{}-{nanos}", std::process::id());
    let mut raw_env_only_ms = Vec::with_capacity(iters);
    for i in 0..iters as u64 {
        let h = digest(500_000 + i);
        let env = EvidenceEnvelope {
            record_hash: h,
            kind: "bench-raw".into(),
            subject: Digest32::ZERO,
            payload_digest: h,
            policy_digest: None,
            causal_parents: vec![],
        };
        let json = serde_json::to_value(&env).unwrap();
        let empty_parents: Vec<&[u8]> = vec![];
        let start = Instant::now();
        let mut tx = runtime_pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, &tenant_raw)
            .await
            .unwrap();
        sqlx::query("SELECT public.arkhe_wormgraph_commit_envelope($1, $2, $3, $4)")
            .bind(&tenant_raw)
            .bind(h.0.as_slice())
            .bind(&json)
            .bind(&empty_parents)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        raw_env_only_ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }

    println!();
    println!("| Benchmark ({seed_leaves} leaves, {iters} iters) | Mean | p50 | p95 |");
    println!("|---|---:|---:|---:|");
    summarize(
        "BEFORE: Full scan + rebuild() (memo/checkpoint)",
        baseline_memo_ms,
    );
    summarize(
        "AFTER: PgWormGraph incremental commit + advance_peaks()",
        inc_wormgraph_ms,
    );
    summarize(
        "BEFORE: Full build_root_and_proof() CPU (10k leaves)",
        baseline_wer_proof_ms,
    );
    summarize(
        "AFTER: Incremental build_append_root_and_proof_from_peaks() + advance_peaks() CPU",
        inc_proof_ms,
    );
    summarize(
        "REFERENCE: Non-memo envelope commit without checkpoint coordinator",
        raw_env_only_ms,
    );

    admin.close().await;
    runtime_pool.close().await;
}
