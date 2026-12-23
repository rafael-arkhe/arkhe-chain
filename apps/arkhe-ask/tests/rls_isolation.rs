mod support;

use arkhe_ask::{
    custody::{CustodyBatchRecord, CustodyReceiptStore, ReceiptStatus, SealedReceiptUpdate},
    events::{EventPublisher, VerifiedEvent},
    pipeline::{ChunkStore, CitationProof, Embedder},
    providers::pgvector::PgVectorStore,
};
use arkhe_core::Digest32;
use arkhe_wormgraph::anchor::{SignedCheckpoint, TimestampProof};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};

struct UnitEmbedder;

#[async_trait]
impl Embedder for UnitEmbedder {
    async fn embed(&self, _: &str) -> Result<Vec<f32>, String> {
        let mut v = vec![0.0; 1536];
        v[0] = 1.0;
        Ok(v)
    }
}

struct RecordingPublisher {
    published: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl EventPublisher for RecordingPublisher {
    async fn publish(&self, event: &VerifiedEvent) -> Result<(), String> {
        self.published
            .lock()
            .unwrap()
            .push(event.proof.tenant_id.clone());
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL with arkhe_ask_app non-superuser role"]
async fn rls_enforces_cross_tenant_isolation_and_relay_least_privilege() {
    let (journal, admin, schema) = support::fixture().await;
    let pool = journal.pool();

    // 1. Verify RLS + FORCE RLS are active on chunks, ask_verified_outbox,
    //    ask_custody_receipts, and ask_kafka_quarantine, and assert via a
    //    default-deny catalog scan that no unlisted table in `schema` omits
    //    FORCE ROW LEVEL SECURITY, policies, or PUBLIC privilege revocation.
    for table in [
        "chunks",
        "ask_verified_outbox",
        "ask_custody_receipts",
        "ask_kafka_quarantine",
    ] {
        let (rls, force_rls): (bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relname = $2",
        )
        .bind(&schema)
        .bind(table)
        .fetch_one(&admin)
        .await
        .unwrap();
        assert!(rls, "{table} must have ENABLE ROW LEVEL SECURITY");
        assert!(force_rls, "{table} must have FORCE ROW LEVEL SECURITY");
    }

    let exempt_tables = [
        "ask_proof_anchors",
        "ask_kafka_cursors",
        "ask_custody_batches",
    ];
    let catalog_tables: Vec<(String, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT \
             c.relname, \
             c.relrowsecurity, \
             c.relforcerowsecurity, \
             EXISTS ( \
                 SELECT 1 FROM pg_policies p \
                 WHERE p.schemaname = n.nspname AND p.tablename = c.relname \
             ) AS has_policies, \
             has_table_privilege( \
                 'public', \
                 c.oid, \
                 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' \
             ) AS has_public_grants \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 \
           AND c.relkind IN ('r', 'p') \
           AND c.relname <> '_sqlx_migrations' \
         ORDER BY c.relname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert!(
        !catalog_tables.is_empty(),
        "test schema {schema} must contain migrated tables"
    );
    for (table, rls, force_rls, has_policies, has_public_grants) in &catalog_tables {
        if exempt_tables.contains(&table.as_str()) {
            continue;
        }
        assert!(
            *rls && *force_rls,
            "unlisted table {schema}.{table} must enforce ENABLE + FORCE ROW LEVEL SECURITY (relrowsecurity={rls}, relforcerowsecurity={force_rls})"
        );
        assert!(
            *has_policies,
            "unlisted table {schema}.{table} must define at least one RLS policy"
        );
        assert!(
            !*has_public_grants,
            "unlisted table {schema}.{table} must not grant privileges to PUBLIC"
        );
    }
    // 2. Verify all four runtime roles enforce NOSUPERUSER NOBYPASSRLS NOINHERIT.
    for role in [
        "arkhe_ask_app",
        "arkhe_ask_relay",
        "arkhe_ask_custody_worker",
        "arkhe_ask_quarantine_worker",
    ] {
        let (rolsuper, rolbypassrls, rolinherit): (bool, bool, bool) = sqlx::query_as(
            "SELECT rolsuper, rolbypassrls, rolinherit FROM pg_roles WHERE rolname = $1",
        )
        .bind(role)
        .fetch_one(&admin)
        .await
        .unwrap();
        assert!(
            !rolsuper && !rolbypassrls && !rolinherit,
            "role {role} must be NOSUPERUSER NOBYPASSRLS NOINHERIT"
        );
    }

    if std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL").is_ok() {
        let (rolname, rolsuper, rolbypassrls, rolinherit): (String, bool, bool, bool) =
            sqlx::query_as(
                "SELECT rolname, rolsuper, rolbypassrls, rolinherit \
                 FROM pg_roles WHERE rolname = current_user",
            )
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(
            !rolsuper && !rolbypassrls && !rolinherit,
            "application role {rolname} must be NOSUPERUSER NOBYPASSRLS NOINHERIT"
        );
    }

    // 3. Seed two tenants through production APIs + a legacy NULL-tenant chunk via admin.
    let store = PgVectorStore::new(pool.clone(), Arc::new(UnitEmbedder));
    store
        .insert("tenant-a", "doc-1", "Tenant A confidential data")
        .await
        .unwrap();
    store
        .insert("tenant-b", "doc-1", "Tenant B confidential data")
        .await
        .unwrap();

    // Simulate a legacy pre-002 row with NULL tenant_id while preserving NOT VALID constraint.
    let legacy_vec = pgvector::Vector::from(UnitEmbedder.embed("legacy").await.unwrap());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {schema}.chunks DROP CONSTRAINT chunks_tenant_required"
    )))
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO {schema}.chunks (tenant_id, id, text, embedding) VALUES (NULL, 'legacy-1', 'Unassigned legacy data', $1)"
    )))
    .bind(legacy_vec)
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {schema}.chunks ADD CONSTRAINT chunks_tenant_required CHECK (tenant_id IS NOT NULL AND btrim(tenant_id) <> '') NOT VALID"
    )))
    .execute(&admin)
    .await
    .unwrap();

    // Exercise record_and_seal and enqueue_with_receipt under arkhe_ask_app.
    let proof_seal = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test-seal", b"tenant-a"),
    };
    assert!(journal
        .record_and_seal(&proof_seal)
        .await
        .unwrap()
        .is_none());

    let ev_a = VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"tenant-a"),
    });
    let ev_b = VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-b".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"tenant-b"),
    });
    journal.enqueue_with_receipt(&ev_a).await.unwrap();
    journal.enqueue_with_receipt(&ev_b).await.unwrap();

    // Exercise empty tenant_id rejection under arkhe_ask_app.
    let empty_proof = CitationProof {
        tenant_id: "   ".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"empty"),
    };
    #[allow(deprecated)]
    let empty_record_and_seal_res = journal.record_and_seal(&empty_proof).await;
    assert!(
        empty_record_and_seal_res.is_err(),
        "record_and_seal must reject empty tenant_id"
    );
    assert!(
        journal
            .enqueue_with_receipt(&VerifiedEvent::new(empty_proof))
            .await
            .is_err(),
        "enqueue_with_receipt must reject empty tenant_id"
    );

    // 4. Unscoped queries without app.tenant_id must fail closed under ask_assert_tenant().
    let unscoped_chunks: Result<Vec<(String,)>, _> = sqlx::query_as("SELECT id FROM chunks")
        .fetch_all(pool)
        .await;
    assert!(
        unscoped_chunks.is_err(),
        "unscoped SELECT on chunks must fail closed when app.tenant_id is unset"
    );

    let unscoped_outbox: Result<Vec<(String,)>, _> =
        sqlx::query_as("SELECT event_id FROM ask_verified_outbox")
            .fetch_all(pool)
            .await;
    assert!(
        unscoped_outbox.is_err(),
        "unscoped SELECT on ask_verified_outbox must fail closed when app.tenant_id is unset"
    );

    let unscoped_receipts: Result<Vec<(String,)>, _> =
        sqlx::query_as("SELECT receipt_id FROM ask_custody_receipts")
            .fetch_all(pool)
            .await;
    assert!(
        unscoped_receipts.is_err(),
        "unscoped SELECT on ask_custody_receipts must fail closed when app.tenant_id is unset"
    );

    // 5. Cross-tenant SELECT isolation on chunks, ask_verified_outbox, and ask_custody_receipts,
    //    plus legacy NULL row invisibility.
    let mut tx = journal.rls_pool().begin_tenant("tenant-a").await.unwrap();
    let visible_chunks: Vec<(String, String)> = sqlx::query_as("SELECT tenant_id, id FROM chunks")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(
        visible_chunks,
        vec![("tenant-a".to_string(), "doc-1".to_string())],
        "tenant-a must see only its own chunk and never tenant-b or NULL tenant_id rows"
    );

    let visible_outbox: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT tenant_id FROM ask_verified_outbox")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    assert_eq!(
        visible_outbox,
        vec![("tenant-a".to_string(),)],
        "tenant-a must see only its own outbox rows"
    );

    let visible_receipts: Vec<(String, String)> =
        sqlx::query_as("SELECT tenant_id, receipt_id FROM ask_custody_receipts")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    assert_eq!(
        visible_receipts,
        vec![("tenant-a".to_string(), ev_a.event_id.clone())],
        "tenant-a must see only its own custody receipt rows"
    );

    // 6. Cross-tenant INSERT must be rejected by WITH CHECK on all RLS tables.
    let cross_insert_chunk = sqlx::query(
        "INSERT INTO chunks (tenant_id, id, text, embedding) VALUES ('tenant-b', 'forged', 'evil', $1)",
    )
    .bind(pgvector::Vector::from(
        UnitEmbedder.embed("evil").await.unwrap(),
    ))
    .execute(tx.conn())
    .await;
    assert!(
        cross_insert_chunk.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into chunks"
    );
    tx.rollback().await.unwrap();

    let mut tx = journal.rls_pool().begin_tenant("tenant-a").await.unwrap();
    let cross_insert_outbox = sqlx::query(
        "INSERT INTO ask_verified_outbox (event_id, tenant_id, payload, trace_context) \
         VALUES ('forged-event', 'tenant-b', '{}'::jsonb, '{}'::jsonb)",
    )
    .execute(tx.conn())
    .await;
    assert!(
        cross_insert_outbox.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into ask_verified_outbox"
    );
    tx.rollback().await.unwrap();

    let mut tx = journal.rls_pool().begin_tenant("tenant-a").await.unwrap();
    let cross_insert_receipt = sqlx::query(
        "INSERT INTO ask_custody_receipts (receipt_id, tenant_id, status, record_digest_hex, payload, envelope) \
         VALUES ('forged-receipt', 'tenant-b', 'pending', '00', '{}'::jsonb, '{}'::jsonb)",
    )
    .execute(tx.conn())
    .await;
    assert!(
        cross_insert_receipt.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into ask_custody_receipts"
    );
    tx.rollback().await.unwrap();

    // 7. Production retrieve() and get_receipt() only return the caller's tenant.
    let retrieved_a = store.retrieve("tenant-a", "query", 10).await.unwrap();
    assert_eq!(retrieved_a.len(), 1);
    assert_eq!(retrieved_a[0].tenant_id, "tenant-a");
    assert_eq!(retrieved_a[0].text, "Tenant A confidential data");

    assert!(journal
        .get_receipt("tenant-a", &ev_a.event_id)
        .await
        .unwrap()
        .is_some());
    assert!(
        journal
            .get_receipt("tenant-a", &ev_b.event_id)
            .await
            .unwrap()
            .is_none(),
        "tenant-a must not be able to read tenant-b's custody receipt"
    );

    // 8. Outbox relay polls across both tenants via SET LOCAL ROLE arkhe_ask_relay
    //    without superuser privileges, and arkhe_ask_relay cannot read chunks or custody tables.
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 3);
    let published = Arc::new(Mutex::new(Vec::new()));
    let publisher = RecordingPublisher {
        published: Arc::clone(&published),
    };
    assert!(journal.relay_once(&publisher).await.unwrap());
    assert!(journal.relay_once(&publisher).await.unwrap());
    assert!(journal.relay_once(&publisher).await.unwrap());
    assert!(!journal.relay_once(&publisher).await.unwrap());
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);
    let mut seen = published.lock().unwrap().clone();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            "tenant-a".to_string(),
            "tenant-a".to_string(),
            "tenant-b".to_string(),
        ]
    );

    for forbidden_table in [
        "chunks",
        "ask_custody_receipts",
        "ask_custody_batches",
        "ask_kafka_quarantine",
    ] {
        let mut tx = journal.rls_pool().begin_relay().await.unwrap();
        let res: Result<Vec<(i64,)>, _> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {forbidden_table}"
        )))
        .fetch_all(tx.conn())
        .await;
        assert!(
            res.is_err(),
            "arkhe_ask_relay must not have SELECT privileges on {forbidden_table}"
        );
        tx.rollback().await.unwrap();
    }

    // 9. Custody worker operations succeed under SET LOCAL ROLE arkhe_ask_custody_worker,
    //    arkhe_ask_app cannot directly mutate ask_custody_batches, and
    //    arkhe_ask_custody_worker cannot read chunks or ask_verified_outbox.
    let pending_receipts = journal.list_pending_receipts(10).await.unwrap();
    assert_eq!(pending_receipts.len(), 2);

    let batch_id = "rls-test-batch-1".to_string();
    let checkpoint = SignedCheckpoint {
        tenant_id: "global".into(),
        stream_id: "ask-custody".into(),
        leaf_count: 2,
        mmr_size: 3,
        root: [0xAA; 32],
        peaks: vec![[0xAA; 32]],
        profile_digest: [0xBB; 32],
        covered_up_to: [0xCC; 32],
        log_id: [0xDD; 32],
        issued_at: 1_700_000_000,
        signature_hex: "00".repeat(64),
        key_id: Some("rls-test-key".into()),
        witness_signatures: Vec::new(),
        external_timestamp: None,
        timestamp_proof: Some(TimestampProof::Rfc3161CmsToken {
            tsa_id: "rls-test-tsa@1".into(),
            token_der_hex: "3000".into(),
            gen_time: 1_700_000_000,
            message_imprint_hex: "00".repeat(32),
        }),
    };
    let batch = CustodyBatchRecord {
        batch_id: batch_id.clone(),
        status: ReceiptStatus::Sealed,
        policy_digest_hex: "11".repeat(32),
        leaf_count: 2,
        checkpoint,
        ots_proof_hex: Some("22".repeat(16)),
        ots_pending_commitment_hex: Some("33".repeat(32)),
        ots_calendar_url: Some("https://calendar.example.invalid".into()),
        ots_bitcoin_block_height: None,
        ots_bitcoin_merkle_root_hex: None,
        rekor_witness: None,
    };
    let mut test_mmr = arkhe_wormgraph::akg_mmr::Mmr::new();
    for pending in &pending_receipts {
        test_mmr.append(pending.event.envelope().unwrap().record_hash.0);
    }
    let updates: Vec<SealedReceiptUpdate> = pending_receipts
        .iter()
        .enumerate()
        .map(|(idx, pending)| SealedReceiptUpdate {
            receipt_id: pending.receipt_id.clone(),
            envelope: pending.event.envelope().unwrap(),
            leaf_index: idx,
            leaf_count: 2,
            mmr_inclusion_steps: test_mmr.generate_proof(idx).unwrap(),
        })
        .collect();
    journal.commit_sealed_batch(&batch, &updates).await.unwrap();

    let pending_ots = journal.list_pending_ots_batches(10).await.unwrap();
    assert_eq!(pending_ots.len(), 1);
    assert_eq!(pending_ots[0].batch_id, batch_id);

    journal
        .mark_batch_anchored(&batch_id, &"44".repeat(16), 880_000, &"55".repeat(32))
        .await
        .unwrap();
    assert!(journal
        .list_pending_ots_batches(10)
        .await
        .unwrap()
        .is_empty());

    let anchored_a = journal
        .get_receipt("tenant-a", &ev_a.event_id)
        .await
        .unwrap()
        .expect("tenant-a anchored receipt visible");
    assert_eq!(anchored_a.status, ReceiptStatus::Anchored);
    assert_eq!(
        anchored_a.bundle.as_ref().map(|b| b.batch_id.as_str()),
        Some(batch_id.as_str())
    );
    assert!(journal
        .get_receipt("tenant-a", &ev_b.event_id)
        .await
        .unwrap()
        .is_none());

    // Direct INSERT into ask_custody_batches under arkhe_ask_app must be denied.
    let direct_batch_insert = sqlx::query(
        "INSERT INTO ask_custody_batches (batch_id, status, policy_digest, leaf_count, checkpoint) \
         VALUES ('forged-batch', 'sealed', '00', 1, '{}'::jsonb)",
    )
    .execute(pool)
    .await;
    assert!(
        direct_batch_insert.is_err(),
        "arkhe_ask_app must not have direct INSERT privileges on ask_custody_batches"
    );

    for forbidden_table in ["chunks", "ask_verified_outbox", "ask_kafka_quarantine"] {
        let mut tx = journal.rls_pool().begin_custody_worker().await.unwrap();
        let res: Result<Vec<(i64,)>, _> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {forbidden_table}"
        )))
        .fetch_all(tx.conn())
        .await;
        assert!(
            res.is_err(),
            "arkhe_ask_custody_worker must not have SELECT privileges on {forbidden_table}"
        );
        tx.rollback().await.unwrap();
    }

    // 10. Kafka quarantine isolation: ask_kafka_quarantine enforces FORCE RLS
    //     default-deny; arkhe_ask_app (with or without app.tenant_id) cannot
    //     query or insert directly and cannot invoke ask_quarantine_record/count
    //     without SET LOCAL ROLE arkhe_ask_quarantine_worker. Under the worker
    //     role, only the audited SECURITY DEFINER RPCs and cursor advance succeed,
    //     while direct table access to ask_kafka_quarantine and tenant/custody
    //     tables remains denied.
    let direct_quarantine_select: Result<(i64,), _> =
        sqlx::query_as("SELECT COUNT(*) FROM ask_kafka_quarantine")
            .fetch_one(pool)
            .await;
    assert!(
        direct_quarantine_select.is_err(),
        "arkhe_ask_app must not have direct SELECT privileges on ask_kafka_quarantine"
    );

    let direct_quarantine_insert = sqlx::query(
        "INSERT INTO ask_kafka_quarantine \
         (topic, partition, kafka_offset, error_reason, error_detail) \
         VALUES ('rls-forged-topic', 0, 0, 'invalid_json', 'forged')",
    )
    .execute(pool)
    .await;
    assert!(
        direct_quarantine_insert.is_err(),
        "arkhe_ask_app must not have direct INSERT privileges on ask_kafka_quarantine"
    );

    let mut tenant_tx = journal.rls_pool().begin_tenant("tenant-a").await.unwrap();
    let tenant_quarantine_select: Result<Vec<(i64,)>, _> =
        sqlx::query_as("SELECT COUNT(*) FROM ask_kafka_quarantine")
            .fetch_all(tenant_tx.conn())
            .await;
    assert!(
        tenant_quarantine_select.is_err(),
        "tenant-scoped arkhe_ask_app session must not read ask_kafka_quarantine"
    );
    tenant_tx.rollback().await.unwrap();

    let unscoped_rpc_record = sqlx::query(
        "SELECT ask_quarantine_record('forged-topic', 0, 1, NULL, NULL, '{}'::jsonb, 'forged', 'no role')",
    )
    .execute(pool)
    .await;
    assert!(
        unscoped_rpc_record.is_err(),
        "arkhe_ask_app must not execute ask_quarantine_record without SET LOCAL ROLE arkhe_ask_quarantine_worker"
    );

    let unscoped_rpc_count: Result<(i64,), _> = sqlx::query_as("SELECT ask_quarantine_count()")
        .fetch_one(pool)
        .await;
    assert!(
        unscoped_rpc_count.is_err(),
        "arkhe_ask_app must not execute ask_quarantine_count without SET LOCAL ROLE arkhe_ask_quarantine_worker"
    );

    assert_eq!(journal.quarantine_row_count().await.unwrap(), 0);

    let mut sys_tx = journal.rls_pool().begin_system().await.unwrap();
    sqlx::query(
        "INSERT INTO ask_kafka_cursors (topic, partition, next_offset) \
         VALUES ('rls-quarantine-topic', 0, 0)",
    )
    .execute(sys_tx.conn())
    .await
    .unwrap();
    sys_tx.commit().await.unwrap();

    // Under SET LOCAL ROLE arkhe_ask_quarantine_worker, the audited SECURITY DEFINER RPCs
    // and atomic cursor advance succeed while direct table access remains denied.
    let mut qtx = journal.rls_pool().begin_quarantine_worker().await.unwrap();
    sqlx::query(
        "SELECT ask_quarantine_record('rls-quarantine-topic', 0, 0, $1, $2, '{}'::jsonb, 'invalid_json', 'malformed payload')",
    )
    .bind(b"k".as_slice())
    .bind(b"{bad".as_slice())
    .execute(qtx.conn())
    .await
    .expect("arkhe_ask_quarantine_worker must execute ask_quarantine_record");
    let cursor_update = sqlx::query(
        "UPDATE ask_kafka_cursors SET next_offset = 1 \
         WHERE topic = 'rls-quarantine-topic' AND next_offset = 0",
    )
    .execute(qtx.conn())
    .await
    .unwrap();
    assert_eq!(cursor_update.rows_affected(), 1);
    qtx.commit().await.unwrap();
    assert_eq!(journal.quarantine_row_count().await.unwrap(), 1);

    for forbidden_table in [
        "ask_kafka_quarantine",
        "chunks",
        "ask_verified_outbox",
        "ask_custody_receipts",
        "ask_custody_batches",
    ] {
        let mut tx = journal.rls_pool().begin_quarantine_worker().await.unwrap();
        let res: Result<Vec<(i64,)>, _> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {forbidden_table}"
        )))
        .fetch_all(tx.conn())
        .await;
        assert!(
            res.is_err(),
            "arkhe_ask_quarantine_worker must not have SELECT privileges on {forbidden_table}"
        );
        tx.rollback().await.unwrap();
    }

    support::cleanup(&journal, admin, schema).await;
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL with ARKHE_ASK_ADMIN_DATABASE_URL"]
async fn sqlx_migrate_applies_all_migrations_on_clean_schema() {
    let admin_url = std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("ARKHE_ASK_ADMIN_DATABASE_URL or DATABASE_URL must be set");
    let admin = sqlx::PgPool::connect(&admin_url).await.unwrap();
    sqlx::query("CREATE EXTENSION IF NOT EXISTS vector")
        .execute(&admin)
        .await
        .unwrap();

    let schema = format!("ask_sqlx_migrate_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();

    let set_path = format!("SET search_path TO {schema}, public");
    let admin_scoped = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let set_path = set_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(set_path))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&admin_url)
        .await
        .unwrap();

    // Exercises apps/arkhe-ask/src/providers/pgvector.rs `sqlx::migrate!("./migrations")`
    // on a completely clean schema and verifies idempotent re-execution.
    let store = PgVectorStore::new(admin_scoped.clone(), Arc::new(UnitEmbedder));
    store.migrate().await.unwrap();
    store.migrate().await.unwrap();

    let versions: Vec<(i64, bool)> =
        sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version ASC")
            .fetch_all(&admin_scoped)
            .await
            .unwrap();
    assert_eq!(
        versions,
        vec![
            (1, true),
            (2, true),
            (3, true),
            (4, true),
            (5, true),
            (6, true),
            (7, true),
        ],
        "expected unique versions 1..=7 to apply cleanly via embedded sqlx migrations"
    );

    admin_scoped.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL with arkhe_ask_app non-superuser role"]
async fn test_partitioned_chunks_preserves_force_rls_and_tenant_pruning() {
    let (journal, admin, schema) = support::fixture().await;
    let pool = journal.pool();

    // 1. Verify `chunks` is HASH-partitioned (`relkind = 'p'`) with 16 child partitions
    //    (`chunks_p00`..`chunks_p15`), all enforcing ENABLE + FORCE ROW LEVEL SECURITY,
    //    `tenant_isolation_chunks` policy, zero PUBLIC grants, and local HNSW indexes
    //    with explicit `m = 16, ef_construction = 128`.
    let (parent_kind, parent_rls, parent_force_rls): (String, bool, bool) = sqlx::query_as(
        "SELECT c.relkind::text, c.relrowsecurity, c.relforcerowsecurity \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relname = 'chunks'",
    )
    .bind(&schema)
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(
        parent_kind, "p",
        "chunks must be a partitioned table (relkind = 'p')"
    );
    assert!(
        parent_rls && parent_force_rls,
        "chunks parent must enforce ENABLE + FORCE ROW LEVEL SECURITY"
    );

    let partitions: Vec<(String, bool, bool, bool, bool)> = sqlx::query_as(
        "SELECT \
             child.relname, \
             child.relrowsecurity, \
             child.relforcerowsecurity, \
             EXISTS ( \
                 SELECT 1 FROM pg_policies p \
                 WHERE p.schemaname = n.nspname \
                   AND p.tablename = child.relname \
                   AND p.policyname = 'tenant_isolation_chunks' \
             ) AS has_policy, \
             has_table_privilege( \
                 'public', \
                 child.oid, \
                 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' \
             ) AS has_public_grants \
         FROM pg_inherits inh \
         JOIN pg_class parent ON parent.oid = inh.inhparent \
         JOIN pg_class child ON child.oid = inh.inhrelid \
         JOIN pg_namespace n ON n.oid = parent.relnamespace \
         WHERE n.nspname = $1 AND parent.relname = 'chunks' \
         ORDER BY child.relname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(
        partitions.len(),
        16,
        "chunks must have exactly 16 initial HASH partitions"
    );
    for (part_name, rls, force_rls, has_policy, has_public_grants) in &partitions {
        assert!(
            *rls && *force_rls,
            "partition {part_name} must enforce ENABLE + FORCE ROW LEVEL SECURITY"
        );
        assert!(
            *has_policy,
            "partition {part_name} must have tenant_isolation_chunks policy"
        );
        assert!(
            !*has_public_grants,
            "partition {part_name} must not grant privileges to PUBLIC"
        );
    }

    let hnsw_indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT indexname, indexdef \
         FROM pg_indexes \
         WHERE schemaname = $1 \
           AND tablename LIKE 'chunks_p%' \
           AND indexdef LIKE '%USING hnsw%' \
         ORDER BY indexname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(
        hnsw_indexes.len(),
        16,
        "each of the 16 chunks partitions must have a local HNSW index"
    );
    for (idx_name, idx_def) in &hnsw_indexes {
        assert!(
            idx_def.contains("m='16'") && idx_def.contains("ef_construction='128'"),
            "HNSW index {idx_name} must specify m=16 and ef_construction=128: {idx_def}"
        );
    }

    // 2. Verify outbox cleanup removed redundant partial indexes (including legacy
    //    ask_verified_claimable_idx) and dead lease columns.
    let outbox_partial_indexes: Vec<(String,)> = sqlx::query_as(
        "SELECT indexname FROM pg_indexes \
         WHERE schemaname = $1 \
           AND tablename = 'ask_verified_outbox' \
           AND indexdef LIKE '%published_at IS NULL%' \
         ORDER BY indexname",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(
        outbox_partial_indexes,
        vec![("ask_verified_claimable_custody_idx".to_string(),)],
        "only ask_verified_claimable_custody_idx must remain as published_at IS NULL partial index on ask_verified_outbox"
    );

    let dead_columns: Vec<(String,)> = sqlx::query_as(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = $1 \
           AND table_name = 'ask_verified_outbox' \
           AND column_name IN ('lease_expires_at', 'lease_owner')",
    )
    .bind(&schema)
    .fetch_all(&admin)
    .await
    .unwrap();
    assert!(
        dead_columns.is_empty(),
        "dead lease columns must be dropped from ask_verified_outbox: {dead_columns:?}"
    );

    // 3. Seed chunks across multiple tenants and verify EXPLAIN partition pruning by tenant_id
    //    and strict cross-tenant isolation under FORCE RLS.
    let store = PgVectorStore::new(pool.clone(), Arc::new(UnitEmbedder));
    for (tenant, id, text) in [
        ("tenant-alpha", "doc-1", "Alpha confidential record"),
        ("tenant-beta", "doc-1", "Beta confidential record"),
        ("tenant-gamma", "doc-1", "Gamma confidential record"),
    ] {
        store.insert(tenant, id, text).await.unwrap();
    }

    let query_vec = pgvector::Vector::from(UnitEmbedder.embed("probe").await.unwrap());
    let mut tx = journal
        .rls_pool()
        .begin_tenant("tenant-alpha")
        .await
        .unwrap();
    let plan_rows: Vec<(String,)> = sqlx::query_as(
        "EXPLAIN (COSTS OFF) \
         SELECT tenant_id, id, text \
         FROM chunks \
         WHERE tenant_id = 'tenant-alpha' \
         ORDER BY embedding <=> $1 \
         LIMIT 5",
    )
    .bind(query_vec)
    .fetch_all(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let plan = plan_rows
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    let scanned_partitions: Vec<&str> = partitions
        .iter()
        .map(|(name, ..)| name.as_str())
        .filter(|name| plan.contains(name))
        .collect();
    assert_eq!(
        scanned_partitions.len(),
        1,
        "EXPLAIN must prune to exactly 1 hash partition for tenant_id='tenant-alpha', got {scanned_partitions:?} in:\n{plan}"
    );

    let alpha_rows = store.retrieve("tenant-alpha", "probe", 10).await.unwrap();
    assert_eq!(alpha_rows.len(), 1);
    assert_eq!(alpha_rows[0].tenant_id, "tenant-alpha");
    assert_eq!(alpha_rows[0].text, "Alpha confidential record");

    let beta_rows = store.retrieve("tenant-beta", "probe", 10).await.unwrap();
    assert_eq!(beta_rows.len(), 1);
    assert_eq!(beta_rows[0].tenant_id, "tenant-beta");
    assert_eq!(beta_rows[0].text, "Beta confidential record");

    // Unscoped query without app.tenant_id must still fail closed on partitioned chunks.
    let unscoped: Result<Vec<(String,)>, _> = sqlx::query_as("SELECT id FROM chunks")
        .fetch_all(pool)
        .await;
    assert!(
        unscoped.is_err(),
        "unscoped SELECT on partitioned chunks must fail closed"
    );

    // Cross-tenant INSERT must still be rejected by WITH CHECK on partitioned chunks.
    let mut tx = journal
        .rls_pool()
        .begin_tenant("tenant-alpha")
        .await
        .unwrap();
    let cross_insert = sqlx::query(
        "INSERT INTO chunks (tenant_id, id, text, embedding) VALUES ('tenant-beta', 'forged', 'evil', $1)",
    )
    .bind(pgvector::Vector::from(
        UnitEmbedder.embed("evil").await.unwrap(),
    ))
    .execute(tx.conn())
    .await;
    assert!(
        cross_insert.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into partitioned chunks"
    );
    tx.rollback().await.unwrap();

    support::cleanup(&journal, admin, schema).await;
}

static PG_POOLING_ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_rls_pool_transaction_pooling_disables_statement_cache() {
    use arkhe_ask::events::{
        DbPoolConfig, PgPoolConfig, DEFAULT_PG_STATEMENT_CACHE_CAPACITY, ENV_PG_TRANSACTION_POOLING,
    };
    use arkhe_ask::providers::pgvector::pgvector_connect_options;

    let _guard = PG_POOLING_ENV_LOCK.lock().unwrap();

    struct EnvRestore(Option<String>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var(ENV_PG_TRANSACTION_POOLING, v),
                None => std::env::remove_var(ENV_PG_TRANSACTION_POOLING),
            }
        }
    }
    let _restore = EnvRestore(std::env::var(ENV_PG_TRANSACTION_POOLING).ok());
    let url = "postgres://arkhe:arkhe-dev@pgbouncer:6432/arkhe";

    let assert_cache_capacity =
        |opts: &sqlx::postgres::PgConnectOptions, expected: usize, ctx: &str| {
            let debug = format!("{opts:?}");
            let expected_field = format!("statement_cache_capacity: {expected}");
            assert!(
                debug.contains(&expected_field),
                "{ctx}: expected `{expected_field}` in PgConnectOptions debug output, got: {debug}"
            );
        };

    // Without transaction pooling enabled, prepared statement cache stays active.
    std::env::remove_var(ENV_PG_TRANSACTION_POOLING);
    let http_default = DbPoolConfig::http_from_env();
    let worker_default = DbPoolConfig::worker_from_env();
    let pg_default = PgPoolConfig::from_env();
    assert_eq!(
        http_default.statement_cache_capacity,
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY
    );
    assert_eq!(
        worker_default.statement_cache_capacity,
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY
    );
    assert_eq!(
        pg_default.statement_cache_capacity,
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY
    );
    assert_cache_capacity(
        &http_default.connect_options(url).unwrap(),
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        "HTTP DbPoolConfig default",
    );
    assert_cache_capacity(
        &pgvector_connect_options(url).unwrap(),
        DEFAULT_PG_STATEMENT_CACHE_CAPACITY,
        "LazyPgVectorStore default",
    );

    // With ARKHE_PG_TRANSACTION_POOLING=true (PgBouncer pool_mode = transaction),
    // statement_cache_capacity MUST be 0 on all pools and pgvector connections.
    std::env::set_var(ENV_PG_TRANSACTION_POOLING, "true");
    let http_pooled = DbPoolConfig::http_from_env();
    let worker_pooled = DbPoolConfig::worker_from_env();
    let pg_pooled = PgPoolConfig::from_env();
    assert_eq!(http_pooled.statement_cache_capacity, 0);
    assert_eq!(worker_pooled.statement_cache_capacity, 0);
    assert_eq!(pg_pooled.statement_cache_capacity, 0);
    assert_cache_capacity(
        &http_pooled.connect_options(url).unwrap(),
        0,
        "HTTP DbPoolConfig under PgBouncer transaction pooling",
    );
    assert_cache_capacity(
        &worker_pooled.connect_options(url).unwrap(),
        0,
        "worker DbPoolConfig under PgBouncer transaction pooling",
    );
    assert_cache_capacity(
        &pg_pooled.connect_options(url).unwrap(),
        0,
        "PgPoolConfig under PgBouncer transaction pooling",
    );
    assert_cache_capacity(
        &pgvector_connect_options(url).unwrap(),
        0,
        "LazyPgVectorStore under PgBouncer transaction pooling",
    );
}

#[test]
fn split_pg_pools_config_disables_statement_cache_for_pgbouncer() {
    use arkhe_ask::events::{
        SplitPgPoolsConfig, DEFAULT_PG_STATEMENT_CACHE_CAPACITY, ENV_PG_TRANSACTION_POOLING,
    };

    let _guard = PG_POOLING_ENV_LOCK.lock().unwrap();

    struct EnvRestore(Option<String>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            match &self.0 {
                Some(v) => std::env::set_var(ENV_PG_TRANSACTION_POOLING, v),
                None => std::env::remove_var(ENV_PG_TRANSACTION_POOLING),
            }
        }
    }
    let _restore = EnvRestore(std::env::var(ENV_PG_TRANSACTION_POOLING).ok());
    let url = "postgres://arkhe:arkhe-dev@arkhe-postgres-pooler-rw:6432/arkhe";
    let cfg = SplitPgPoolsConfig::default();

    std::env::remove_var(ENV_PG_TRANSACTION_POOLING);
    let default_opts = cfg
        .connect_options(url)
        .expect("SplitPgPoolsConfig::connect_options deve aceitar URL válida");
    let default_debug = format!("{default_opts:?}");
    let expected_default =
        format!("statement_cache_capacity: {DEFAULT_PG_STATEMENT_CACHE_CAPACITY}");
    assert!(
        default_debug.contains(&expected_default),
        "SplitPgPoolsConfig padrão deve aplicar `{expected_default}`, obtido: {default_debug}"
    );

    std::env::set_var(ENV_PG_TRANSACTION_POOLING, "true");
    let pooled_opts = cfg
        .connect_options(url)
        .expect("SplitPgPoolsConfig::connect_options deve aceitar URL sob transaction pooling");
    let pooled_debug = format!("{pooled_opts:?}");
    assert!(
        pooled_debug.contains("statement_cache_capacity: 0"),
        "SplitPgPoolsConfig sob PgBouncer transaction pooling deve definir statement_cache_capacity: 0, obtido: {pooled_debug}"
    );
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL with arkhe_ask_app non-superuser role"]
async fn test_kafka_quarantine_redacts_sensitive_headers_and_purges_expired() {
    use arkhe_ask::events::{serialize_kafka_headers, REDACTED_KAFKA_HEADER_VALUE};
    use std::collections::BTreeMap;

    let (journal, admin, schema) = support::fixture().await;
    let pool = journal.pool();

    // 1. Sensitive headers must be redacted before persistence into ask_kafka_quarantine.
    let mut raw_headers = BTreeMap::new();
    raw_headers.insert(
        "Authorization".to_string(),
        b"Bearer top-secret-token".to_vec(),
    );
    raw_headers.insert("cookie".to_string(), b"session=secret-cookie".to_vec());
    raw_headers.insert("x-api-key".to_string(), b"key-secret-value".to_vec());
    raw_headers.insert("traceparent".to_string(), b"00-trace-id-01".to_vec());
    let sanitized_headers = serialize_kafka_headers(&raw_headers);

    assert_eq!(
        sanitized_headers["Authorization"].as_str(),
        Some(REDACTED_KAFKA_HEADER_VALUE)
    );
    assert_eq!(
        sanitized_headers["cookie"].as_str(),
        Some(REDACTED_KAFKA_HEADER_VALUE)
    );
    assert_eq!(
        sanitized_headers["x-api-key"].as_str(),
        Some(REDACTED_KAFKA_HEADER_VALUE)
    );
    assert_eq!(
        sanitized_headers["traceparent"].as_str(),
        Some("00-trace-id-01")
    );

    // 2. Unscoped arkhe_ask_app must not execute ask_quarantine_purge_expired directly.
    let unscoped_purge: Result<(i64,), _> =
        sqlx::query_as("SELECT ask_quarantine_purge_expired(NOW())")
            .fetch_one(pool)
            .await;
    assert!(
        unscoped_purge.is_err(),
        "arkhe_ask_app must not execute ask_quarantine_purge_expired without SET LOCAL ROLE arkhe_ask_quarantine_worker"
    );

    // 3. Persist two quarantined records under arkhe_ask_quarantine_worker.
    let mut qtx = journal.rls_pool().begin_quarantine_worker().await.unwrap();
    for (offset, detail) in [(10i64, "expired-row"), (11i64, "active-row")] {
        sqlx::query(
            "SELECT ask_quarantine_record('rls-retention-topic', 0, $1, $2, $3, $4, 'invalid_json', $5)",
        )
        .bind(offset)
        .bind(b"key".as_slice())
        .bind(b"{bad".as_slice())
        .bind(&sanitized_headers)
        .bind(detail)
        .execute(qtx.conn())
        .await
        .expect("arkhe_ask_quarantine_worker must execute ask_quarantine_record");
    }
    qtx.commit().await.unwrap();
    assert_eq!(journal.quarantine_row_count().await.unwrap(), 2);

    // Verify stored headers contain no raw secret values and backdate offset 10 past TTL.
    let (stored_headers,): (serde_json::Value,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT headers FROM {schema}.ask_kafka_quarantine WHERE topic = 'rls-retention-topic' AND kafka_offset = 10"
    )))
    .fetch_one(&admin)
    .await
    .unwrap();
    let stored_str = stored_headers.to_string();
    assert!(!stored_str.contains("top-secret-token"));
    assert!(!stored_str.contains("secret-cookie"));
    assert!(!stored_str.contains("key-secret-value"));
    assert_eq!(
        stored_headers["Authorization"].as_str(),
        Some(REDACTED_KAFKA_HEADER_VALUE)
    );

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_kafka_quarantine \
         SET expires_at = to_timestamp(1_000_000) \
         WHERE topic = 'rls-retention-topic' AND kafka_offset = 10"
    )))
    .execute(&admin)
    .await
    .unwrap();

    // 4. Purge at a timestamp past offset 10's expires_at but before offset 11's 30-day TTL.
    let deleted = journal.purge_expired_quarantine(1_000_001).await.unwrap();
    assert_eq!(
        deleted, 1,
        "exactly one expired quarantine row must be purged"
    );
    assert_eq!(journal.quarantine_row_count().await.unwrap(), 1);

    // Second purge at the same timestamp is idempotent.
    let deleted_again = journal.purge_expired_quarantine(1_000_001).await.unwrap();
    assert_eq!(deleted_again, 0);

    support::cleanup(&journal, admin, schema).await;
}

#[tokio::test]
#[ignore = "requires live pgvector PostgreSQL with arkhe_ask_app non-superuser role"]
async fn test_quarantine_purge_worker_executes_scheduled_sweep_and_respects_shutdown() {
    use arkhe_ask::events::{run_quarantine_purge_loop, QuarantinePurgeConfig};
    use arkhe_supervisor::WorkerSupervisor;
    use std::time::Duration;

    let (journal, admin, schema) = support::fixture().await;
    let journal = Arc::new(journal);

    // 1. Inserir três registros na quarentena:
    //    - offset 100: já expirado antes do início do worker (varredura inicial)
    //    - offset 101: expira após o início do worker (varredura periódica subsequente)
    //    - offset 102: ativo (TTL de 30 dias, não deve ser expurgado)
    let mut qtx = journal.rls_pool().begin_quarantine_worker().await.unwrap();
    for (offset, detail) in [
        (100i64, "initial-expired-row"),
        (101i64, "later-expired-row"),
        (102i64, "active-row"),
    ] {
        sqlx::query(
            "SELECT ask_quarantine_record('rls-purger-worker-topic', 0, $1, $2, $3, '{}'::jsonb, 'invalid_json', $4)",
        )
        .bind(offset)
        .bind(b"key".as_slice())
        .bind(b"{bad".as_slice())
        .bind(detail)
        .execute(qtx.conn())
        .await
        .expect("arkhe_ask_quarantine_worker deve gravar registros em quarentena");
    }
    qtx.commit().await.unwrap();
    assert_eq!(journal.quarantine_row_count().await.unwrap(), 3);

    // Retroagir expires_at do offset 100 para o passado.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_kafka_quarantine \
         SET expires_at = to_timestamp(1_000_000) \
         WHERE topic = 'rls-purger-worker-topic' AND kafka_offset = 100"
    )))
    .execute(&admin)
    .await
    .unwrap();

    // 2. Registrar o worker `kafka_quarantine_purger` no WorkerSupervisor com intervalo curto.
    let cfg = QuarantinePurgeConfig::new(Duration::from_millis(50))
        .expect("intervalo de 50ms deve ser válido");
    let mut supervisor = WorkerSupervisor::new(Duration::from_secs(5));
    let worker_journal = Arc::clone(&journal);
    supervisor.spawn("kafka_quarantine_purger", move |shutdown| async move {
        run_quarantine_purge_loop(worker_journal, cfg, shutdown).await;
    });

    // Aguardar varredura inicial expurgar o offset 100.
    let mut initial_swept = false;
    for _ in 0..40 {
        if journal.quarantine_row_count().await.unwrap() == 2 {
            initial_swept = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        initial_swept,
        "worker kafka_quarantine_purger deve expurgar o registro expirado na varredura agendada"
    );

    // 3. Expirar o offset 101 após o início e validar que o tick periódico subsequente o expurga.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {schema}.ask_kafka_quarantine \
         SET expires_at = to_timestamp(1_000_000) \
         WHERE topic = 'rls-purger-worker-topic' AND kafka_offset = 101"
    )))
    .execute(&admin)
    .await
    .unwrap();

    let mut periodic_swept = false;
    for _ in 0..40 {
        if journal.quarantine_row_count().await.unwrap() == 1 {
            periodic_swept = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        periodic_swept,
        "worker kafka_quarantine_purger deve continuar executando varreduras periódicas para registros que expiram em runtime"
    );

    // 4. Encerramento limpo via sinal de shutdown do supervisor.
    let report = supervisor.drain().await;
    assert!(
        report.is_clean(),
        "worker kafka_quarantine_purger deve encerrar de forma limpa no shutdown (timed_out={:?}, panicked={:?})",
        report.timed_out,
        report.panicked
    );

    // O registro ativo (offset 102) permanece preservado.
    assert_eq!(journal.quarantine_row_count().await.unwrap(), 1);

    support::cleanup(&journal, admin, schema).await;
}
