use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, WorkEvidenceCommitter},
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    CanonicalEncode, Digest32,
};
use arkhe_sql::mmr::profile::PROFILE_DIGEST_HEX;
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint, WitnessQuorumTrust},
    fencing::promote_after_external_anchor,
    postgres::PgWormGraph,
    regenerate::rebuild,
    replica::{ReplicaBundle, ReplicaTrust},
};
use ed25519_dalek::{Signer, SigningKey};
use sqlx::PgPool;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL with distinct aws_writer/azure_writer logins"]
async fn storage_fences_old_login_and_export_recovers_contents() {
    let admin = PgPool::connect(&std::env::var("ARKHE_TEST_FENCE_ADMIN_URL").unwrap())
        .await
        .unwrap();
    let aws_url = std::env::var("ARKHE_TEST_FENCE_AWS_URL").unwrap();
    let azure_url = std::env::var("ARKHE_TEST_FENCE_AZURE_URL").unwrap();
    let tenant = format!("fence-{}", std::process::id());
    sqlx::query("INSERT INTO wormgraph_writer_fence VALUES($1,1,'aws_writer')")
        .bind(&tenant)
        .execute(&admin)
        .await
        .unwrap();
    let aws = PgWormGraph::connect_fenced(&aws_url, &tenant, "wormgraph", 1)
        .await
        .unwrap();
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "test".into(),
        module_version: "1".into(),
        input_digest: Digest32([1; 32]),
        output_digest: Digest32([2; 32]),
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: None,
        execution_id: tenant.clone(),
        formal_invariant_proof: None,
    };
    aws.commit_verified_worker(&worker).await.unwrap();
    let mmr = rebuild(&[worker.digest()]).unwrap();
    let pool = PgPool::connect(&aws_url).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch','1',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) VALUES($1,'wormgraph',1,1,$2,$3,$4,$5)")
        .bind(&tenant).bind(mmr.root.0.to_vec()).bind(vec![mmr.peaks[0].0.to_vec()]).bind(hex::decode(PROFILE_DIGEST_HEX).unwrap()).bind(worker.digest().0.to_vec()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let binding = aws
        .load_latest_checkpoint("wormgraph")
        .await
        .unwrap()
        .unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let witness_key_1 = SigningKey::from_bytes(&[17; 32]);
    let witness_key_2 = SigningKey::from_bytes(&[18; 32]);
    let mut cp = SignedCheckpoint::from_binding(&binding, [9; 32], 1500, String::new());
    cp.signature_hex = hex::encode(key.sign(&cp.signing_bytes()).to_bytes());
    cp.witness_signatures = vec![
        cp.sign_witness(&witness_key_1),
        cp.sign_witness(&witness_key_2),
    ];
    let mut bundle = aws.export_replica_snapshot(cp).await.unwrap();
    bundle.signature_hex = hex::encode(key.sign(&bundle.signing_bytes()).to_bytes());
    let trust = ReplicaTrust {
        minimum_writer_epoch: 1,
        checkpoint: CheckpointTrust {
            log_id: [9; 32],
            public_key: key.verifying_key().to_bytes(),
            tenant_id: tenant.clone(),
            stream_id: "wormgraph".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    witness_key_1.verifying_key().to_bytes(),
                    witness_key_2.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: None,
        },
    };
    assert!(bundle.verify(&trust).is_ok());
    let raw = serde_json::to_vec(&bundle).unwrap();
    let decoded: ReplicaBundle = serde_json::from_slice(&raw).unwrap();
    assert!(decoded.verify(&trust).is_ok());
    let mut inflight = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *inflight)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut inflight, &tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch','1',true)")
        .execute(&mut *inflight)
        .await
        .unwrap();
    sqlx::query("INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) SELECT tenant_id,record_hash,envelope FROM wormgraph_records WHERE tenant_id=$1 ON CONFLICT DO NOTHING")
        .bind(&tenant).execute(&mut *inflight).await.unwrap();
    let spawn_promotion = || {
        let pool = admin.clone();
        let b = bundle.clone();
        let t = trust.clone();
        tokio::spawn(
            async move { promote_after_external_anchor(&pool, &b, &t, "azure_writer").await },
        )
    };
    let one = spawn_promotion();
    let two = spawn_promotion();
    let mut observed_lock = false;
    for _ in 0..200 {
        observed_lock=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE query LIKE 'UPDATE wormgraph_writer_fence%' AND wait_event_type='Lock')")
            .fetch_one(&admin).await.unwrap();
        if observed_lock {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        observed_lock,
        "promotion must wait for admitted old transaction"
    );
    inflight.commit().await.unwrap();
    let first = one.await.unwrap();
    let second = two.await.unwrap();
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    assert!(aws.commit_verified_worker(&worker).await.is_err());
    let spoof = PgWormGraph::connect_fenced(&aws_url, &tenant, "wormgraph", 2)
        .await
        .unwrap();
    assert!(spoof.commit_verified_worker(&worker).await.is_err());
    let unfenced = PgWormGraph::connect(&azure_url, &tenant).await.unwrap();
    assert!(unfenced.commit_verified_worker(&worker).await.is_err());
    let azure = PgWormGraph::connect_fenced(&azure_url, &tenant, "wormgraph", 2)
        .await
        .unwrap();
    assert!(azure.commit_verified_worker(&worker).await.is_ok());
    // Hash-only journal rows are legal admission transports, not recoverable snapshots.
    let hash = Digest32([6; 32]);
    azure
        .append_verified(EvidenceEnvelope {
            record_hash: hash,
            kind: "WorkerExecutionRecord".into(),
            subject: Digest32::ZERO,
            payload_digest: hash,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();
    assert!(
        promote_after_external_anchor(&admin, &bundle, &trust, "aws_writer")
            .await
            .is_err()
    );
    let mut stale = bundle.clone();
    stale.writer_epoch = 2;
    stale.signature_hex = hex::encode(key.sign(&stale.signing_bytes()).to_bytes());
    assert!(
        promote_after_external_anchor(&admin, &stale, &trust, "aws_writer")
            .await
            .is_err()
    );
    let current: i64 =
        sqlx::query_scalar("SELECT epoch FROM wormgraph_writer_fence WHERE tenant_id=$1")
            .bind(&tenant)
            .fetch_one(&admin)
            .await
            .unwrap();
    assert_eq!(
        current, 2,
        "failed prefix gate must roll back epoch/owner update"
    );
    // Publish the two-record checkpoint, then export must reject missing payload bytes.
    let mmr2 = rebuild(&[worker.digest(), hash]).unwrap();
    let az_pool = PgPool::connect(&azure_url).await.unwrap();
    let mut tx = az_pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch','2',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO mmr_checkpoints(tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash) VALUES($1,'wormgraph',2,$2,$3,$4,$5,$6)")
        .bind(&tenant).bind(mmr2.mmr_size as i64).bind(mmr2.root.0.to_vec()).bind(mmr2.peaks.iter().map(|p|p.0.to_vec()).collect::<Vec<_>>())
        .bind(hex::decode(PROFILE_DIGEST_HEX).unwrap()).bind(hash.0.to_vec()).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let binding = azure
        .load_latest_checkpoint("wormgraph")
        .await
        .unwrap()
        .unwrap();
    let mut cp = SignedCheckpoint::from_binding(&binding, [9; 32], 1500, String::new());
    cp.signature_hex = hex::encode(key.sign(&cp.signing_bytes()).to_bytes());
    assert!(
        azure.export_replica_snapshot(cp).await.is_err(),
        "hash-only prefix must not become a recoverable snapshot"
    );
    admin.close().await;
}

async fn content_table_scan_count(admin: &PgPool) -> i64 {
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(admin)
        .await
        .unwrap();
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(seq_scan + idx_scan), 0)::bigint \
         FROM pg_stat_user_tables \
         WHERE relname IN ('work_objects', 'memo_observation_packages')",
    )
    .fetch_one(admin)
    .await
    .unwrap()
}

async fn pg_stat_statements_installed(admin: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements')",
    )
    .fetch_one(admin)
    .await
    .unwrap()
}

async fn pg_stat_statements_content_calls(admin: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(calls), 0)::bigint \
         FROM pg_stat_statements \
         WHERE query ILIKE '%FROM work_objects%' \
            OR query ILIKE '%FROM memo_observation_packages%'",
    )
    .fetch_one(admin)
    .await
    .unwrap()
}

fn make_test_intent(id: u32) -> WorkIntent {
    let mut target = [0u8; 32];
    target[..4].copy_from_slice(&id.to_be_bytes());
    let mut params = [0x10u8; 32];
    params[..4].copy_from_slice(&id.to_be_bytes());
    let mut nonce = [0x20u8; 16];
    nonce[..4].copy_from_slice(&id.to_be_bytes());
    WorkIntent {
        requested_by: "replica-batch-test".into(),
        intent_type: WorkIntentType::Simulate,
        target: Digest32(target),
        parameters_digest: Digest32(params),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(&nonce),
        claimed_created_at: 1_700_000_000 + i64::from(id),
    }
}

fn make_test_worker(input_digest: Digest32, id: u32, tag: &str) -> WorkerExecutionRecord {
    let mut out = [0x30u8; 32];
    out[..4].copy_from_slice(&id.to_be_bytes());
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "replica-batch-worker".into(),
        module_version: "1".into(),
        input_digest,
        output_digest: Digest32(out),
        evidence_refs: vec![],
        confidence_bps: Some(9_900),
        uncertainty_note: None,
        execution_id: format!("{tag}-{id}"),
        formal_invariant_proof: None,
    }
}

async fn insert_checkpoint(pool: &PgPool, tenant: &str, hashes: &[Digest32], epoch: &str) {
    let mmr = rebuild(hashes).unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch', $1, true)")
        .bind(epoch)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO mmr_checkpoints(\
             tenant_id,stream_id,leaf_count,mmr_size,mmr_root,peaks,profile_digest,covered_up_to_hash\
         ) VALUES($1,'wormgraph',$2,$3,$4,$5,$6,$7)",
    )
    .bind(tenant)
    .bind(hashes.len() as i64)
    .bind(mmr.mmr_size as i64)
    .bind(mmr.root.0.to_vec())
    .bind(mmr.peaks.iter().map(|p| p.0.to_vec()).collect::<Vec<_>>())
    .bind(hex::decode(arkhe_mmr::PROFILE_DIGEST_HEX).unwrap())
    .bind(hashes.last().unwrap().0.to_vec())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated migrated PostgreSQL with distinct aws_writer/azure_writer logins"]
async fn export_replica_snapshot_batches_mixed_content_reads_and_rejects_missing_payloads() {
    const TOTAL_RECORDS: usize = 1_000;

    let admin = PgPool::connect(&std::env::var("ARKHE_TEST_FENCE_ADMIN_URL").unwrap())
        .await
        .unwrap();
    let aws_url = std::env::var("ARKHE_TEST_FENCE_AWS_URL").unwrap();
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tenant = format!("replica-batch-{}-{unique}", std::process::id());
    sqlx::query("INSERT INTO wormgraph_writer_fence VALUES($1, 1, 'aws_writer')")
        .bind(&tenant)
        .execute(&admin)
        .await
        .unwrap();

    let aws = PgWormGraph::connect_fenced(&aws_url, &tenant, "wormgraph", 1)
        .await
        .unwrap();
    let aws_pool = PgPool::connect(&aws_url).await.unwrap();

    let mut all_hashes = Vec::with_capacity(TOTAL_RECORDS);

    // Record 0: WorkerExecutionRecord via commit_verified_worker + anchor checkpoint leaf_count=1
    // so memo_observation_packages can reference (tenant_id, 'wormgraph', 1).
    let first_worker = make_test_worker(Digest32([1; 32]), 0, &tenant);
    aws.commit_verified_worker(&first_worker).await.unwrap();
    all_hashes.push(first_worker.digest());
    insert_checkpoint(&aws_pool, &tenant, &all_hashes, "1").await;

    // Records 1 & 2: two work-authorization records sharing the exact same WorkIntent digest.
    let shared_intent = make_test_intent(1);
    let shared_worker_a = make_test_worker(shared_intent.digest(), 1, &tenant);
    let shared_worker_b = make_test_worker(shared_intent.digest(), 2, &tenant);
    let shared_hash_a = Digest32::blake3(b"AKG:TEST:AUTH:v1\0", b"shared-auth-a");
    let shared_hash_b = Digest32::blake3(b"AKG:TEST:AUTH:v1\0", b"shared-auth-b");
    let shared_env_a = EvidenceEnvelope {
        record_hash: shared_hash_a,
        kind: "work-authorization".into(),
        subject: shared_intent.digest(),
        payload_digest: shared_worker_a.digest(),
        policy_digest: Some(Digest32([0xAA; 32])),
        causal_parents: vec![],
    };
    let shared_env_b = EvidenceEnvelope {
        record_hash: shared_hash_b,
        kind: "work-authorization".into(),
        subject: shared_intent.digest(),
        payload_digest: shared_worker_b.digest(),
        policy_digest: Some(Digest32([0xAA; 32])),
        causal_parents: vec![],
    };
    aws.commit_work(&shared_intent, &shared_worker_a, shared_env_a)
        .await
        .unwrap();
    aws.commit_work(&shared_intent, &shared_worker_b, shared_env_b)
        .await
        .unwrap();
    all_hashes.push(shared_hash_a);
    all_hashes.push(shared_hash_b);

    // Seed remaining 997 mixed records (WorkerExecutionRecord, work-authorization with shared
    // WorkIntent pool, and MemoObservationPackage/v1) in a single fenced transaction.
    let intent_pool: Vec<WorkIntent> = (0..10u32).map(|k| make_test_intent(100 + k)).collect();
    let mut tx = aws_pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, &tenant)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('arkhe.writer_epoch', '1', true)")
        .execute(&mut *tx)
        .await
        .unwrap();

    for intent in &intent_pool {
        sqlx::query(
            "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
             VALUES($1,'WorkIntent',$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(&tenant)
        .bind(intent.object_digest().0.as_slice())
        .bind(intent.canonical_bytes())
        .execute(&mut *tx)
        .await
        .unwrap();
    }

    let mut sample_memo_digest = None;
    for i in 3..TOTAL_RECORDS {
        let idx = i as u32;
        match i % 3 {
            0 => {
                let worker = make_test_worker(Digest32([0x40; 32]), idx, &tenant);
                let digest = worker.digest();
                let env = EvidenceEnvelope {
                    record_hash: digest,
                    kind: "WorkerExecutionRecord".into(),
                    subject: Digest32::ZERO,
                    payload_digest: digest,
                    policy_digest: None,
                    causal_parents: vec![],
                };
                sqlx::query(
                    "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
                     VALUES($1,'WorkerExecutionRecord',$2,$3)",
                )
                .bind(&tenant)
                .bind(digest.0.as_slice())
                .bind(worker.canonical_bytes())
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,$2,$3)",
                )
                .bind(&tenant)
                .bind(digest.0.as_slice())
                .bind(serde_json::to_value(&env).unwrap())
                .execute(&mut *tx)
                .await
                .unwrap();
                all_hashes.push(digest);
            }
            1 => {
                let intent = &intent_pool[i % intent_pool.len()];
                let worker = make_test_worker(intent.digest(), idx, &tenant);
                let record_hash =
                    Digest32::blake3(b"AKG:TEST:AUTH:v1\0", format!("auth-{idx}").as_bytes());
                let env = EvidenceEnvelope {
                    record_hash,
                    kind: "work-authorization".into(),
                    subject: intent.digest(),
                    payload_digest: worker.digest(),
                    policy_digest: Some(Digest32([0xBB; 32])),
                    causal_parents: vec![],
                };
                sqlx::query(
                    "INSERT INTO work_objects(tenant_id,object_type,object_digest,canonical_bytes) \
                     VALUES($1,'WorkerExecutionRecord',$2,$3)",
                )
                .bind(&tenant)
                .bind(worker.object_digest().0.as_slice())
                .bind(worker.canonical_bytes())
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,$2,$3)",
                )
                .bind(&tenant)
                .bind(record_hash.0.as_slice())
                .bind(serde_json::to_value(&env).unwrap())
                .execute(&mut *tx)
                .await
                .unwrap();
                all_hashes.push(record_hash);
            }
            _ => {
                let package_bytes =
                    format!("{{\"memo_index\":{idx},\"tenant\":\"{tenant}\"}}").into_bytes();
                let record_hash = Digest32::blake3(b"AKG:MEMO:STORED-PACKAGE:v1\0", &package_bytes);
                let op_id = Digest32::blake3(b"AKG:TEST:MEMO:OP:v1\0", &idx.to_be_bytes());
                let env = EvidenceEnvelope {
                    record_hash,
                    kind: "MemoObservationPackage/v1".into(),
                    subject: op_id,
                    payload_digest: record_hash,
                    policy_digest: None,
                    causal_parents: vec![],
                };
                sqlx::query(
                    "INSERT INTO wormgraph_records(tenant_id,record_hash,envelope) VALUES($1,$2,$3)",
                )
                .bind(&tenant)
                .bind(record_hash.0.as_slice())
                .bind(serde_json::to_value(&env).unwrap())
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO memo_observation_packages(\
                         tenant_id,record_hash,operation_id,package_bytes,stream_id,graph_leaf_count\
                     ) VALUES($1,$2,$3,$4,'wormgraph',1)",
                )
                .bind(&tenant)
                .bind(record_hash.0.as_slice())
                .bind(op_id.0.as_slice())
                .bind(&package_bytes)
                .execute(&mut *tx)
                .await
                .unwrap();
                if sample_memo_digest.is_none() {
                    sample_memo_digest = Some((record_hash, package_bytes));
                }
                all_hashes.push(record_hash);
            }
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(all_hashes.len(), TOTAL_RECORDS);

    insert_checkpoint(&aws_pool, &tenant, &all_hashes, "1").await;
    let binding = aws
        .load_latest_checkpoint("wormgraph")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(binding.leaf_count, TOTAL_RECORDS as u64);

    let key = SigningKey::from_bytes(&[7; 32]);
    let witness_key_1 = SigningKey::from_bytes(&[17; 32]);
    let witness_key_2 = SigningKey::from_bytes(&[18; 32]);
    let mut cp = SignedCheckpoint::from_binding(&binding, [9; 32], 1500, String::new());
    cp.signature_hex = hex::encode(key.sign(&cp.signing_bytes()).to_bytes());
    cp.witness_signatures = vec![
        cp.sign_witness(&witness_key_1),
        cp.sign_witness(&witness_key_2),
    ];

    // Wait for prior setup connections to flush table-scan stats before sampling the baseline.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    aws.health().await.unwrap();

    let has_pg_stat_statements = pg_stat_statements_installed(&admin).await;
    if has_pg_stat_statements {
        sqlx::query("SELECT pg_stat_statements_reset()")
            .execute(&admin)
            .await
            .unwrap();
    }
    let scans_before = content_table_scan_count(&admin).await;

    let started = Instant::now();
    let mut bundle = aws.export_replica_snapshot(cp).await.unwrap();
    let export_elapsed = started.elapsed();

    // PostgreSQL batches backend stats flushes up to ~500ms; poll until the export scans flush.
    let mut content_table_scans = 0;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let _ = aws.health().await;
        content_table_scans = content_table_scan_count(&admin).await - scans_before;
        if content_table_scans > 0 {
            break;
        }
    }
    let content_stmt_calls = if has_pg_stat_statements {
        Some(pg_stat_statements_content_calls(&admin).await)
    } else {
        None
    };
    println!(
        "export_replica_snapshot({TOTAL_RECORDS} mixed records): elapsed={:.2}ms, table_scans={content_table_scans}, pg_stat_statements_calls={content_stmt_calls:?}",
        export_elapsed.as_secs_f64() * 1000.0
    );

    assert_eq!(bundle.records.len(), TOTAL_RECORDS);
    // Verify exact contents ordering and shared WorkIntent preservation on records 1 and 2.
    for rec in [&bundle.records[1], &bundle.records[2]] {
        assert_eq!(rec.envelope.kind, "work-authorization");
        assert_eq!(rec.contents.len(), 2);
        assert_eq!(rec.contents[0].kind, "WorkerExecutionRecord");
        assert_eq!(rec.contents[1].kind, "WorkIntent");
        assert_eq!(rec.contents[1].digest, shared_intent.digest());
        assert_eq!(rec.contents[1].bytes, shared_intent.canonical_bytes());
    }

    bundle.signature_hex = hex::encode(key.sign(&bundle.signing_bytes()).to_bytes());
    let trust = ReplicaTrust {
        minimum_writer_epoch: 1,
        checkpoint: CheckpointTrust {
            log_id: [9; 32],
            public_key: key.verifying_key().to_bytes(),
            tenant_id: tenant.clone(),
            stream_id: "wormgraph".into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 2_000,
            earliest_issued_at: 1000,
            latest_issued_at: 2000,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    witness_key_1.verifying_key().to_bytes(),
                    witness_key_2.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: None,
        },
    };
    let reader = bundle.verify(&trust).unwrap();
    assert_eq!(
        reader.canonical_object("WorkerExecutionRecord", first_worker.digest()),
        Some(first_worker.canonical_bytes().as_slice())
    );
    assert_eq!(
        reader.canonical_object("WorkIntent", shared_intent.digest()),
        Some(shared_intent.canonical_bytes().as_slice())
    );
    let (memo_hash, memo_bytes) = sample_memo_digest.unwrap();
    assert_eq!(
        reader.canonical_object("MemoObservationPackage/v1", memo_hash),
        Some(memo_bytes.as_slice())
    );

    // Content queries must stay bounded by chunk count (at most 3 for 1,000 records).
    assert!(
        (1..=3).contains(&content_table_scans),
        "expected 1..=3 content table scans for {TOTAL_RECORDS} records, got {content_table_scans}"
    );
    if let Some(calls) = content_stmt_calls {
        assert!(
            (1..=3).contains(&calls),
            "expected 1..=3 content SQL queries for {TOTAL_RECORDS} records, got {calls}"
        );
    }

    // Fail-closed: missing work_objects payload must be rejected.
    let missing_wer = Digest32([0xE1; 32]);
    aws.append_verified(EvidenceEnvelope {
        record_hash: missing_wer,
        kind: "WorkerExecutionRecord".into(),
        subject: Digest32::ZERO,
        payload_digest: missing_wer,
        policy_digest: None,
        causal_parents: vec![],
    })
    .await
    .unwrap();
    all_hashes.push(missing_wer);
    insert_checkpoint(&aws_pool, &tenant, &all_hashes, "1").await;
    let missing_binding = aws
        .load_latest_checkpoint("wormgraph")
        .await
        .unwrap()
        .unwrap();
    let mut missing_cp =
        SignedCheckpoint::from_binding(&missing_binding, [9; 32], 1500, String::new());
    missing_cp.signature_hex = hex::encode(key.sign(&missing_cp.signing_bytes()).to_bytes());
    assert!(
        aws.export_replica_snapshot(missing_cp).await.is_err(),
        "missing work_objects payload must fail closed"
    );

    // Fail-closed: missing memo_observation_packages payload must also be rejected.
    let memo_tenant = format!("replica-missing-memo-{}-{unique}", std::process::id());
    sqlx::query("INSERT INTO wormgraph_writer_fence VALUES($1, 1, 'aws_writer')")
        .bind(&memo_tenant)
        .execute(&admin)
        .await
        .unwrap();
    let memo_aws = PgWormGraph::connect_fenced(&aws_url, &memo_tenant, "wormgraph", 1)
        .await
        .unwrap();
    let missing_memo = Digest32([0xE2; 32]);
    memo_aws
        .append_verified(EvidenceEnvelope {
            record_hash: missing_memo,
            kind: "MemoObservationPackage/v1".into(),
            subject: Digest32([0xE3; 32]),
            payload_digest: missing_memo,
            policy_digest: None,
            causal_parents: vec![],
        })
        .await
        .unwrap();
    insert_checkpoint(&aws_pool, &memo_tenant, &[missing_memo], "1").await;
    let missing_memo_binding = memo_aws
        .load_latest_checkpoint("wormgraph")
        .await
        .unwrap()
        .unwrap();
    let mut missing_memo_cp =
        SignedCheckpoint::from_binding(&missing_memo_binding, [9; 32], 1500, String::new());
    missing_memo_cp.signature_hex =
        hex::encode(key.sign(&missing_memo_cp.signing_bytes()).to_bytes());
    assert!(
        memo_aws
            .export_replica_snapshot(missing_memo_cp)
            .await
            .is_err(),
        "missing memo_observation_packages payload must fail closed"
    );

    aws_pool.close().await;
    admin.close().await;
}
