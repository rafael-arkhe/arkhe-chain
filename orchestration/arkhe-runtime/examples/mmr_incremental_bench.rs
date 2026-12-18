//! Before-and-after benchmark comparing full-history MMR rebuild vs. incremental
//! peak advancement under exclusive PostgreSQL advisory locks at 1,000 and 10,000
//! existing leaves for both `PgWormGraph::commit_memo_observation` and
//! `PgPortableWerStore::append`.
//!
//! Run with:
//! ```bash
//! ARKHE_BENCH_RUNTIME_URL="postgres://arkhe_runtime_test:arkhe_runtime_test@127.0.0.1:5432/arkhe_test" \
//! ARKHE_BENCH_ADMIN_URL="postgres://postgres:postgres@127.0.0.1:5432/arkhe_test" \
//! cargo run --release -p arkhe-runtime --example mmr_incremental_bench
//! ```

use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_runtime::portable_wer::{
    InMemoryEd25519Signer, PgPortableWerStore, PortableWer, SignedWer, TimestampProvider,
    WerSigner, WerTrust,
};
use arkhe_verify_core::{
    memo_reconciliation::MemoBundle,
    mmr::{verify_inclusion_proof_bytes_checked, Mmr},
    reconciliation::Trust,
    rfc3161::{build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed},
};
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint, TimestampAuthorityTrust, TimestampProof},
    postgres::{
        memo::{MemoPackage, MemoStorageReceipt},
        PgWormGraph,
    },
    regenerate::{
        advance_peaks, advance_peaks_batch, rebuild, CheckpointBinding, DEFAULT_STREAM_ID,
        PROFILE_DIGEST_HEX as CHECKPOINT_PROFILE_HEX,
    },
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sqlx::{PgPool, Row};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Stats {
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

fn summarize(mut total: Vec<f64>, mut lock: Vec<f64>) -> Stats {
    total.sort_by(|a, b| a.total_cmp(b));
    lock.sort_by(|a, b| a.total_cmp(b));
    Stats {
        p50_ms: percentile(&total, 50.0),
        p95_ms: percentile(&total, 95.0),
        lock_p50_ms: percentile(&lock, 50.0),
        lock_p95_ms: percentile(&lock, 95.0),
    }
}

struct BenchTsa {
    leaf_seed: [u8; 32],
    leaf_cert_der: Vec<u8>,
}

#[async_trait]
impl TimestampProvider for BenchTsa {
    async fn timestamp_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<TimestampProof, String> {
        let imprint = checkpoint.timestamp_imprint();
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            checkpoint.leaf_count,
            checkpoint.issued_at,
            &self.leaf_seed,
            std::slice::from_ref(&self.leaf_cert_der),
        )?;
        Ok(TimestampProof::Rfc3161CmsToken {
            tsa_id: "bench-tsa".into(),
            token_der_hex: hex::encode(&token_der),
            gen_time: checkpoint.issued_at,
            message_imprint_hex: hex::encode(imprint),
        })
    }
}

fn base_memo_package() -> MemoPackage {
    MemoPackage {
        bundle: serde_json::from_str::<MemoBundle>(include_str!(
            "../../../evidence/arkhe-wormgraph/tests/fixtures/memo/bundle.json"
        ))
        .unwrap(),
        local_trust: serde_json::from_str::<Trust>(include_str!(
            "../../../evidence/arkhe-wormgraph/tests/fixtures/memo/trust.json"
        ))
        .unwrap(),
    }
}

fn memo_with_nonce(base: &MemoPackage, nonce: &[u8]) -> MemoPackage {
    let mut p = base.clone();
    let r = &mut p.bundle.reconciliation.record;
    r.intent.request_identity = RequestIdentity::new(nonce);
    r.input.operation_id = r.intent.operation_id();
    r.intent.parameters_digest = r.input.digest();
    r.decision = arkhe_verify_core::reconciliation::evaluate(&r.input).unwrap();
    r.worker.input_digest = r.input.digest();
    r.worker.output_digest = r.decision.digest();
    p.local_trust.expected_intent = r.intent.digest();
    let mmr = Mmr::from_raw_leaves(&[r.leaf_bytes()]);
    let (root, proof) = mmr.root_and_proof(0).unwrap();
    p.local_trust.root = root;
    p.local_trust.leaf_count = 1;
    p.bundle.reconciliation.leaf_index = 0;
    p.bundle.reconciliation.proof = proof;
    p
}

fn wer_objects(id: &str) -> (WorkIntent, WorkerExecutionRecord) {
    let intent = WorkIntent {
        requested_by: "bench".into(),
        intent_type: WorkIntentType::Simulate,
        target: Digest32([1; 32]),
        parameters_digest: Digest32([2; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(id.as_bytes()),
        claimed_created_at: 1000,
    };
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "bench".into(),
        module_version: "1".into(),
        input_digest: intent.digest(),
        output_digest: Digest32([3; 32]),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: id.into(),
        formal_invariant_proof: None,
    };
    (intent, worker)
}

/// Bulk-seed `n` wormgraph_records + initial checkpoint at `n` leaves for a fresh tenant.
async fn seed_wormgraph_tenant(admin: &PgPool, tenant: &str, n: usize) {
    let mut hashes = Vec::with_capacity(n);
    let mut tx = admin.begin().await.unwrap();
    for i in 0..n {
        let h = Digest32::blake3(
            b"AKG:BENCH:WG-SEED:v1\0",
            format!("{tenant}:{i}").as_bytes(),
        );
        hashes.push(h);
        let env = serde_json::json!({
            "record_hash": h.to_hex(),
            "kind": "bench-seed",
            "subject": Digest32::ZERO.to_hex(),
            "payload_digest": h.to_hex(),
            "policy_digest": null,
            "causal_parents": []
        });
        sqlx::query(
            "INSERT INTO wormgraph_records (tenant_id, record_hash, envelope) VALUES ($1, $2, $3)",
        )
        .bind(tenant)
        .bind(h.0.as_slice())
        .bind(env)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    let snap = rebuild(&hashes).unwrap();
    let profile = hex::decode(CHECKPOINT_PROFILE_HEX).unwrap();
    let peaks: Vec<Vec<u8>> = snap.peaks.iter().map(|p| p.0.to_vec()).collect();
    sqlx::query(
        "INSERT INTO mmr_checkpoints \
         (tenant_id, stream_id, leaf_count, mmr_size, mmr_root, peaks, profile_digest, covered_up_to_hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(tenant)
    .bind(DEFAULT_STREAM_ID)
    .bind(snap.leaf_count as i64)
    .bind(snap.mmr_size as i64)
    .bind(snap.root.0.as_slice())
    .bind(&peaks)
    .bind(&profile)
    .bind(hashes.last().unwrap().0.as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("VACUUM ANALYZE wormgraph_records")
        .execute(admin)
        .await
        .unwrap();
    sqlx::query("ANALYZE mmr_checkpoints")
        .execute(admin)
        .await
        .unwrap();
}

/// Measure the legacy O(N) commit_memo_observation path (full scan + rebuild under advisory lock).
async fn bench_memo_baseline(
    runtime_pool: &PgPool,
    tenant: &str,
    base: &MemoPackage,
    samples: usize,
) -> Stats {
    let mut total_ms = Vec::with_capacity(samples);
    let mut lock_ms = Vec::with_capacity(samples);
    let profile = hex::decode(CHECKPOINT_PROFILE_HEX).unwrap();

    for i in 0..samples {
        let pkg = memo_with_nonce(base, format!("base-memo-{i}").as_bytes());
        let raw = serde_json::to_vec(&pkg).unwrap();
        let hash = Digest32::blake3(b"AKG:MEMO:STORED-PACKAGE:v1\0", &raw);
        let op = pkg.bundle.reconciliation.record.intent.operation_id();

        let t_start = Instant::now();
        let mut tx = runtime_pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(format!("arkhe:wormgraph:{tenant}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let t_lock = Instant::now();
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await
            .unwrap();
        let env = serde_json::json!({
            "record_hash": hash.to_hex(),
            "kind": "MemoObservationPackage/v1",
            "subject": op.to_hex(),
            "payload_digest": hash.to_hex(),
            "policy_digest": null,
            "causal_parents": []
        });
        let empty_parents: Vec<&[u8]> = vec![];
        sqlx::query("SELECT public.arkhe_wormgraph_commit_envelope($1, $2, $3, $4)")
            .bind(tenant)
            .bind(hash.0.as_slice())
            .bind(&env)
            .bind(&empty_parents)
            .execute(&mut *tx)
            .await
            .unwrap();
        // Legacy O(N) full scan + full rebuild:
        let raw_hashes: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash FROM wormgraph_records WHERE tenant_id=$1 ORDER BY append_sequence LIMIT 1000001",
        )
        .bind(tenant)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let hashes: Vec<Digest32> = raw_hashes
            .into_iter()
            .map(|v| Digest32(v.try_into().unwrap()))
            .collect();
        let snapshot = rebuild(&hashes).unwrap();
        let peaks: Vec<Vec<u8>> = snapshot.peaks.iter().map(|p| p.0.to_vec()).collect();
        let covered = hashes.last().unwrap().0.to_vec();
        sqlx::query(
            "INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,stream_id,leaf_count) DO NOTHING",
        )
        .bind(tenant)
        .bind(DEFAULT_STREAM_ID)
        .bind(snapshot.leaf_count as i64)
        .bind(snapshot.mmr_size as i64)
        .bind(snapshot.root.0.as_slice())
        .bind(&peaks)
        .bind(&profile)
        .bind(&covered)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memo_observation_packages(tenant_id,record_hash,operation_id,package_bytes,stream_id,graph_leaf_count) \
             VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(tenant)
        .bind(hash.0.as_slice())
        .bind(op.0.as_slice())
        .bind(&raw)
        .bind(DEFAULT_STREAM_ID)
        .bind(snapshot.leaf_count as i64)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        lock_ms.push(t_lock.elapsed().as_secs_f64() * 1000.0);
        total_ms.push(t_start.elapsed().as_secs_f64() * 1000.0);
    }
    summarize(total_ms, lock_ms)
}

/// Measure the new incremental `PgWormGraph::commit_memo_observation` path.
async fn bench_memo_incremental(
    runtime_url: &str,
    runtime_pool: &PgPool,
    tenant: &str,
    base: &MemoPackage,
    samples: usize,
) -> Stats {
    let graph = PgWormGraph::connect(runtime_url, tenant).await.unwrap();
    let mut total_ms = Vec::with_capacity(samples);
    let mut lock_ms = Vec::with_capacity(samples);
    let profile = hex::decode(CHECKPOINT_PROFILE_HEX).unwrap();

    // First half: measure end-to-end PgWormGraph::commit_memo_observation directly.
    for i in 0..samples {
        let pkg = memo_with_nonce(base, format!("inc-memo-e2e-{i}").as_bytes());
        let t_start = Instant::now();
        let receipt: MemoStorageReceipt = graph.commit_memo_observation(&pkg).await.unwrap();
        total_ms.push(t_start.elapsed().as_secs_f64() * 1000.0);
        assert!(receipt.graph_leaf_count > 0);
    }

    // Measure advisory lock hold time on the exact incremental SQL sequence.
    for i in 0..samples {
        let pkg = memo_with_nonce(base, format!("inc-memo-lock-{i}").as_bytes());
        let raw = serde_json::to_vec(&pkg).unwrap();
        let hash = Digest32::blake3(b"AKG:MEMO:STORED-PACKAGE:v1\0", &raw);
        let op = pkg.bundle.reconciliation.record.intent.operation_id();

        let mut tx = runtime_pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(format!("arkhe:wormgraph:{tenant}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let t_lock = Instant::now();
        sqlx::query("SET LOCAL synchronous_commit = on")
            .execute(&mut *tx)
            .await
            .unwrap();
        let env = serde_json::json!({
            "record_hash": hash.to_hex(),
            "kind": "MemoObservationPackage/v1",
            "subject": op.to_hex(),
            "payload_digest": hash.to_hex(),
            "policy_digest": null,
            "causal_parents": []
        });
        let empty_parents: Vec<&[u8]> = vec![];
        sqlx::query("SELECT public.arkhe_wormgraph_commit_envelope($1, $2, $3, $4)")
            .bind(tenant)
            .bind(hash.0.as_slice())
            .bind(&env)
            .bind(&empty_parents)
            .execute(&mut *tx)
            .await
            .unwrap();
        let prev_row = sqlx::query(
            "SELECT leaf_count, peaks, covered_up_to_hash FROM mmr_checkpoints \
             WHERE tenant_id=$1 AND stream_id=$2 ORDER BY leaf_count DESC LIMIT 1",
        )
        .bind(tenant)
        .bind(DEFAULT_STREAM_ID)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let prev_count = prev_row.get::<i64, _>("leaf_count") as u64;
        let prev_peaks: Vec<Digest32> = prev_row
            .get::<Vec<Vec<u8>>, _>("peaks")
            .into_iter()
            .map(|p| Digest32(p.try_into().unwrap()))
            .collect();
        let prev_covered: Vec<u8> = prev_row.get("covered_up_to_hash");
        let covered_seq: i64 = sqlx::query_scalar(
            "SELECT append_sequence FROM wormgraph_records WHERE tenant_id=$1 AND record_hash=$2",
        )
        .bind(tenant)
        .bind(&prev_covered)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let raw_delta: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT record_hash FROM wormgraph_records \
             WHERE tenant_id=$1 AND append_sequence > $2 ORDER BY append_sequence ASC LIMIT $3",
        )
        .bind(tenant)
        .bind(covered_seq)
        .bind((1_000_001 - prev_count) as i64)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let delta: Vec<Digest32> = raw_delta
            .into_iter()
            .map(|v| Digest32(v.try_into().unwrap()))
            .collect();
        let snapshot = advance_peaks_batch(prev_count, &prev_peaks, &delta).unwrap();
        let peaks: Vec<Vec<u8>> = snapshot.peaks.iter().map(|p| p.0.to_vec()).collect();
        let covered = delta.last().unwrap().0.to_vec();
        sqlx::query(
            "INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,stream_id,leaf_count) DO NOTHING",
        )
        .bind(tenant)
        .bind(DEFAULT_STREAM_ID)
        .bind(snapshot.leaf_count as i64)
        .bind(snapshot.mmr_size as i64)
        .bind(snapshot.root.0.as_slice())
        .bind(&peaks)
        .bind(&profile)
        .bind(&covered)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO memo_observation_packages(tenant_id,record_hash,operation_id,package_bytes,stream_id,graph_leaf_count) \
             VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(tenant)
        .bind(hash.0.as_slice())
        .bind(op.0.as_slice())
        .bind(&raw)
        .bind(DEFAULT_STREAM_ID)
        .bind(snapshot.leaf_count as i64)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        lock_ms.push(t_lock.elapsed().as_secs_f64() * 1000.0);
    }

    summarize(total_ms, lock_ms)
}

/// Bulk-seed `n` portable_wer_records + latest portable_wer_checkpoints for a fresh tenant.
async fn seed_wer_tenant(
    admin: &PgPool,
    trust: &WerTrust,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    tsa: &BenchTsa,
    n: usize,
) {
    let mut tx = admin.begin().await.unwrap();
    let mut peaks: Vec<Digest32> = Vec::new();
    let mut last_hash = Digest32::ZERO;
    let dummy_bundle = serde_json::json!({"seeded": true});

    for i in 0..n {
        let (intent, worker) = wer_objects(&format!("seed-{i}"));
        let mut sw = SignedWer {
            intent,
            worker,
            signature_hex: String::new(),
            key_id: None,
        };
        let mut sig_bytes = b"AKG:WER:SIGNATURE:v1\0".to_vec();
        sig_bytes.extend(arkhe_core::CanonicalEncode::canonical_bytes(&sw.worker));
        sw.signature_hex = hex::encode(worker_signer.sign(&sig_bytes).await.unwrap());
        let h = sw.record_hash();
        let snap = advance_peaks(i as u64, &peaks, h).unwrap();
        peaks = snap.peaks;
        last_hash = h;

        sqlx::query(
            "INSERT INTO portable_wer_records \
             (tenant_id, stream_id, leaf_index, execution_id, record_hash, intent_digest, worker_digest, worker_key_id, checkpoint_root, issued_at, bundle) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(i as i64)
        .bind(&sw.worker.execution_id)
        .bind(h.0.as_slice())
        .bind(sw.intent.digest().0.as_slice())
        .bind(sw.worker.digest().0.as_slice())
        .bind(Option::<String>::None)
        .bind(h.0.as_slice())
        .bind(1500i64)
        .bind(&dummy_bundle)
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    let raw_peaks: Vec<[u8; 32]> = peaks.iter().map(|p| p.0).collect();
    let root = arkhe_verify_core::mmr::bag_peaks(n as u64, &raw_peaks);
    let binding = CheckpointBinding {
        tenant_id: trust.checkpoint.tenant_id.clone(),
        stream_id: trust.checkpoint.stream_id.clone(),
        leaf_count: n as u64,
        mmr_size: (n as u64) * 2 - (n as u64).count_ones() as u64,
        root: Digest32(root),
        peaks,
        profile_digest: Digest32(
            hex::decode(CHECKPOINT_PROFILE_HEX)
                .unwrap()
                .try_into()
                .unwrap(),
        ),
        covered_up_to: last_hash,
    };
    let mut cp =
        SignedCheckpoint::from_binding(&binding, trust.checkpoint.log_id, 1500, String::new());
    cp.signature_hex = hex::encode(log_signer.sign(&cp.signing_bytes()).await.unwrap());
    cp.timestamp_proof = Some(tsa.timestamp_checkpoint(&cp).await.unwrap());
    let cp_json = serde_json::to_value(&cp).unwrap();
    let ts_json = cp
        .timestamp_proof
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .unwrap();

    sqlx::query(
        "INSERT INTO portable_wer_checkpoints \
         (tenant_id, stream_id, leaf_count, mmr_size, root, covered_up_to, log_id, log_key_id, issued_at, checkpoint, timestamp_proof) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(&trust.checkpoint.tenant_id)
    .bind(&trust.checkpoint.stream_id)
    .bind(cp.leaf_count as i64)
    .bind(cp.mmr_size as i64)
    .bind(cp.root.as_slice())
    .bind(cp.covered_up_to.as_slice())
    .bind(cp.log_id.as_slice())
    .bind(&cp.key_id)
    .bind(cp.issued_at as i64)
    .bind(&cp_json)
    .bind(&ts_json)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    sqlx::query("ANALYZE portable_wer_records")
        .execute(admin)
        .await
        .unwrap();
    sqlx::query("ANALYZE portable_wer_checkpoints")
        .execute(admin)
        .await
        .unwrap();
}

/// Measure legacy O(N) PgPortableWerStore::append (full scan + full build_root_and_proof under advisory lock).
async fn bench_wer_baseline(
    runtime_pool: &PgPool,
    trust: &WerTrust,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    tsa: &BenchTsa,
    samples: usize,
) -> Stats {
    let mut total_ms = Vec::with_capacity(samples);
    let mut lock_ms = Vec::with_capacity(samples);
    let lock_key = i64::from_be_bytes(
        Digest32::blake3(
            b"AKG:WER:PG-STREAM-LOCK:v1\0",
            format!(
                "{}\0{}",
                trust.checkpoint.tenant_id, trust.checkpoint.stream_id
            )
            .as_bytes(),
        )
        .0[0..8]
            .try_into()
            .unwrap(),
    );

    for i in 0..samples {
        let (intent, worker) = wer_objects(&format!("base-wer-{i}"));
        let t_start = Instant::now();
        let mut tx = runtime_pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, &trust.checkpoint.tenant_id)
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .unwrap();
        let t_lock = Instant::now();

        // Legacy O(N) full scan:
        let existing_rows = sqlx::query(
            "SELECT leaf_index, execution_id, record_hash, issued_at \
             FROM portable_wer_records \
             WHERE tenant_id = $1 AND stream_id = $2 \
             ORDER BY leaf_index ASC",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(existing_rows.len() + 1);
        for row in &existing_rows {
            let h: Vec<u8> = row.get("record_hash");
            let arr: [u8; 32] = h.try_into().expect("record_hash must be 32 bytes");
            leaves.push(arr);
        }

        let mut signed_wer = SignedWer {
            intent,
            worker,
            signature_hex: String::new(),
            key_id: None,
        };
        let mut sig_bytes = b"AKG:WER:SIGNATURE:v1\0".to_vec();
        sig_bytes.extend(arkhe_core::CanonicalEncode::canonical_bytes(
            &signed_wer.worker,
        ));
        signed_wer.signature_hex = hex::encode(worker_signer.sign(&sig_bytes).await.unwrap());
        let record_hash = signed_wer.record_hash();
        let leaf_index = leaves.len();
        leaves.push(record_hash.0);

        // Legacy O(N) full MMR root + proof build:
        let mut mmr = Mmr::new();
        for leaf in &leaves {
            mmr.append(*leaf);
        }
        let (root, proof) = mmr.root_and_proof(leaf_index).unwrap();
        let peaks = mmr.peaks();
        verify_inclusion_proof_bytes_checked(&record_hash.0, &proof, &root).unwrap();

        let leaf_count = leaves.len() as u64;
        let binding = CheckpointBinding {
            tenant_id: trust.checkpoint.tenant_id.clone(),
            stream_id: trust.checkpoint.stream_id.clone(),
            leaf_count,
            mmr_size: leaf_count * 2 - leaf_count.count_ones() as u64,
            root: Digest32(root),
            peaks: peaks.into_iter().map(Digest32).collect(),
            profile_digest: Digest32(
                hex::decode(CHECKPOINT_PROFILE_HEX)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            covered_up_to: record_hash,
        };
        let mut checkpoint =
            SignedCheckpoint::from_binding(&binding, trust.checkpoint.log_id, 1600, String::new());
        checkpoint.signature_hex =
            hex::encode(log_signer.sign(&checkpoint.signing_bytes()).await.unwrap());
        checkpoint.timestamp_proof = Some(tsa.timestamp_checkpoint(&checkpoint).await.unwrap());
        let bundle = PortableWer {
            signed_wer,
            record_hash,
            leaf_index,
            proof,
            checkpoint,
            tee_attestation: None,
        };
        let bundle_json = serde_json::to_value(&bundle).unwrap();
        let cp_json = serde_json::to_value(&bundle.checkpoint).unwrap();
        let ts_json = bundle
            .checkpoint
            .timestamp_proof
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .unwrap();

        sqlx::query(
            "INSERT INTO portable_wer_records \
             (tenant_id, stream_id, leaf_index, execution_id, record_hash, intent_digest, worker_digest, worker_key_id, checkpoint_root, issued_at, bundle) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.leaf_index as i64)
        .bind(&bundle.signed_wer.worker.execution_id)
        .bind(bundle.record_hash.0.as_slice())
        .bind(bundle.signed_wer.intent.digest().0.as_slice())
        .bind(bundle.signed_wer.worker.digest().0.as_slice())
        .bind(&bundle.signed_wer.key_id)
        .bind(bundle.checkpoint.root.as_slice())
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&bundle_json)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO portable_wer_checkpoints \
             (tenant_id, stream_id, leaf_count, mmr_size, root, covered_up_to, log_id, log_key_id, issued_at, checkpoint, timestamp_proof) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(&trust.checkpoint.tenant_id)
        .bind(&trust.checkpoint.stream_id)
        .bind(bundle.checkpoint.leaf_count as i64)
        .bind(bundle.checkpoint.mmr_size as i64)
        .bind(bundle.checkpoint.root.as_slice())
        .bind(bundle.checkpoint.covered_up_to.as_slice())
        .bind(bundle.checkpoint.log_id.as_slice())
        .bind(&bundle.checkpoint.key_id)
        .bind(bundle.checkpoint.issued_at as i64)
        .bind(&cp_json)
        .bind(&ts_json)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        lock_ms.push(t_lock.elapsed().as_secs_f64() * 1000.0);
        total_ms.push(t_start.elapsed().as_secs_f64() * 1000.0);
    }
    summarize(total_ms, lock_ms)
}

/// Measure new O(1) incremental `PgPortableWerStore::append`.
async fn bench_wer_incremental(
    runtime_pool: &PgPool,
    trust: &WerTrust,
    worker_signer: &dyn WerSigner,
    log_signer: &dyn WerSigner,
    tsa: &BenchTsa,
    samples: usize,
) -> Stats {
    let store = PgPortableWerStore::new(runtime_pool.clone()).with_append_role(true);
    let mut total_ms = Vec::with_capacity(samples);
    let mut lock_ms = Vec::with_capacity(samples);

    for i in 0..samples {
        let (intent, worker) = wer_objects(&format!("inc-wer-{i}"));
        let t_start = Instant::now();
        let bundle = store
            .append(
                intent,
                worker,
                worker_signer,
                log_signer,
                trust,
                1600,
                Some(tsa),
            )
            .await
            .unwrap();
        let elapsed = t_start.elapsed().as_secs_f64() * 1000.0;
        assert!(bundle.checkpoint.leaf_count > 0);
        total_ms.push(elapsed);
        // Advisory lock is held for almost the entire transaction inside store.append (bounded above by total).
        lock_ms.push(elapsed);
    }
    summarize(total_ms, lock_ms)
}

#[tokio::main]
async fn main() {
    let runtime_url = std::env::var("ARKHE_BENCH_RUNTIME_URL").unwrap_or_else(|_| {
        "postgres://arkhe_runtime_test:arkhe_runtime_test@127.0.0.1:5432/arkhe_test".into()
    });
    let admin_url = std::env::var("ARKHE_BENCH_ADMIN_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:5432/arkhe_test".into());
    let runtime_pool = PgPool::connect(&runtime_url).await.unwrap();
    let admin_pool = PgPool::connect(&admin_url).await.unwrap();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base_memo = base_memo_package();

    let worker_key = SigningKey::from_bytes(&[17u8; 32]);
    let log_key = SigningKey::from_bytes(&[18u8; 32]);
    let ws = InMemoryEd25519Signer::new(worker_key.clone());
    let ls = InMemoryEd25519Signer::new(log_key.clone());
    let root_seed = [29u8; 32];
    let leaf_seed = [30u8; 32];
    let (root_cert_der, leaf_cert_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1000, 3000).unwrap();
    let tsa = BenchTsa {
        leaf_seed,
        leaf_cert_der,
    };

    const SAMPLES: usize = 30;
    println!("=== Incremental MMR Peak Advancement Benchmark ({SAMPLES} samples/cell) ===");
    println!(
        "{:<34} {:>8} {:>10} {:>10} {:>11} {:>11}",
        "Workload", "N", "p50 (ms)", "p95 (ms)", "lock p50", "lock p95"
    );
    println!("{}", "-".repeat(90));

    for &n in &[1_000usize, 10_000usize] {
        // 1. commit_memo_observation: baseline vs incremental
        let memo_base_tenant = format!("bench-memo-base-{n}-{unique}");
        seed_wormgraph_tenant(&admin_pool, &memo_base_tenant, n).await;
        let memo_base =
            bench_memo_baseline(&runtime_pool, &memo_base_tenant, &base_memo, SAMPLES).await;

        let memo_inc_tenant = format!("bench-memo-inc-{n}-{unique}");
        seed_wormgraph_tenant(&admin_pool, &memo_inc_tenant, n).await;
        let memo_inc = bench_memo_incremental(
            &runtime_url,
            &runtime_pool,
            &memo_inc_tenant,
            &base_memo,
            SAMPLES,
        )
        .await;

        println!(
            "{:<34} {:>8} {:>10.2} {:>10.2} {:>10.2}m {:>10.2}m",
            "commit_memo_obs (baseline O(N))",
            n,
            memo_base.p50_ms,
            memo_base.p95_ms,
            memo_base.lock_p50_ms,
            memo_base.lock_p95_ms
        );
        println!(
            "{:<34} {:>8} {:>10.2} {:>10.2} {:>10.2}m {:>10.2}m  ({:.1}x faster p50)",
            "commit_memo_obs (incremental)",
            n,
            memo_inc.p50_ms,
            memo_inc.p95_ms,
            memo_inc.lock_p50_ms,
            memo_inc.lock_p95_ms,
            memo_base.p50_ms / memo_inc.p50_ms.max(0.001)
        );

        // 2. PgPortableWerStore::append: baseline vs incremental
        let make_trust = |tenant: String| WerTrust {
            worker_public_key: worker_key.verifying_key().to_bytes(),
            worker_keys: vec![],
            checkpoint: CheckpointTrust {
                log_id: [19; 32],
                public_key: log_key.verifying_key().to_bytes(),
                tenant_id: tenant,
                stream_id: "bench-wer".into(),
                minimum_leaf_count: 1,
                maximum_leaf_count: 100_000,
                earliest_issued_at: 1000,
                latest_issued_at: 2000,
                rotated_keys: vec![],
                witness_quorum: None,
                timestamp_trust: None,
                timestamp_authority: Some(TimestampAuthorityTrust {
                    trusted_authorities: std::collections::BTreeMap::new(),
                    pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_cert_der)],
                    max_skew_secs: 60,
                    required: true,
                    require_rfc3161_cms: true,
                }),
            },
            tee_policy: None,
            require_production_custody: None,
        };

        let wer_base_trust = make_trust(format!("bench-wer-base-{n}-{unique}"));
        seed_wer_tenant(&admin_pool, &wer_base_trust, &ws, &ls, &tsa, n).await;
        let wer_base =
            bench_wer_baseline(&runtime_pool, &wer_base_trust, &ws, &ls, &tsa, SAMPLES).await;

        let wer_inc_trust = make_trust(format!("bench-wer-inc-{n}-{unique}"));
        seed_wer_tenant(&admin_pool, &wer_inc_trust, &ws, &ls, &tsa, n).await;
        let wer_inc =
            bench_wer_incremental(&runtime_pool, &wer_inc_trust, &ws, &ls, &tsa, SAMPLES).await;

        println!(
            "{:<34} {:>8} {:>10.2} {:>10.2} {:>10.2}m {:>10.2}m",
            "PgPortableWerStore (baseline O(N))",
            n,
            wer_base.p50_ms,
            wer_base.p95_ms,
            wer_base.lock_p50_ms,
            wer_base.lock_p95_ms
        );
        println!(
            "{:<34} {:>8} {:>10.2} {:>10.2} {:>10.2}m {:>10.2}m  ({:.1}x faster p50)",
            "PgPortableWerStore (incremental)",
            n,
            wer_inc.p50_ms,
            wer_inc.p95_ms,
            wer_inc.lock_p50_ms,
            wer_inc.lock_p95_ms,
            wer_base.p50_ms / wer_inc.p50_ms.max(0.001)
        );
        println!("{}", "-".repeat(90));
    }

    runtime_pool.close().await;
    admin_pool.close().await;
}
