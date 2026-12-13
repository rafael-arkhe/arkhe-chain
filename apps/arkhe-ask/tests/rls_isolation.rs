mod support;

use arkhe_ask::{
    events::{EventPublisher, VerifiedEvent},
    pipeline::{ChunkStore, CitationProof, Embedder},
    providers::pgvector::PgVectorStore,
};
use arkhe_core::Digest32;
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

    // 1. Verify RLS + FORCE RLS are active on chunks, ask_verified_outbox, and ask_custody_receipts.
    for table in ["chunks", "ask_verified_outbox", "ask_custody_receipts"] {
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

    // 2. When ARKHE_ASK_ADMIN_DATABASE_URL is configured (CI), assert the app
    //    role has NOSUPERUSER NOBYPASSRLS so RLS cannot be bypassed.
    if std::env::var("ARKHE_ASK_ADMIN_DATABASE_URL").is_ok() {
        let (rolname, rolsuper, rolbypassrls): (String, bool, bool) = sqlx::query_as(
            "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(
            !rolsuper && !rolbypassrls,
            "application role {rolname} must be NOSUPERUSER NOBYPASSRLS"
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
    journal.enqueue(&ev_a).await.unwrap();
    journal.enqueue(&ev_b).await.unwrap();

    // Exercise record_and_seal and enqueue_with_receipt under arkhe_ask_app,
    // including empty tenant_id rejection.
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

    let sealed_proof_a = CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"tenant-a-sealed"),
    };
    #[allow(deprecated)]
    let sealed_a_res = journal.record_and_seal(&sealed_proof_a).await.unwrap();
    assert!(sealed_a_res.is_none());

    let receipt_ev_a = VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-a".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"tenant-a-receipt"),
    });
    let receipt_ev_b = VerifiedEvent::new(CitationProof {
        tenant_id: "tenant-b".into(),
        evidence_ids: vec!["doc-1".into()],
        record_digest: Digest32::blake3(b"rls-test", b"tenant-b-receipt"),
    });
    journal.enqueue_with_receipt(&receipt_ev_a).await.unwrap();
    journal.enqueue_with_receipt(&receipt_ev_b).await.unwrap();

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
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', 'tenant-a', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let visible_chunks: Vec<(String, String)> = sqlx::query_as("SELECT tenant_id, id FROM chunks")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        visible_chunks,
        vec![("tenant-a".to_string(), "doc-1".to_string())],
        "tenant-a must see only its own chunk and never tenant-b or NULL tenant_id rows"
    );

    let visible_outbox: Vec<(String,)> =
        sqlx::query_as("SELECT tenant_id FROM ask_verified_outbox")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        visible_outbox,
        vec![
            ("tenant-a".to_string(),),
            ("tenant-a".to_string(),),
            ("tenant-a".to_string(),),
        ],
        "tenant-a must see only its own outbox rows"
    );

    let visible_receipts: Vec<(String, String)> =
        sqlx::query_as("SELECT tenant_id, receipt_id FROM ask_custody_receipts")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        visible_receipts,
        vec![("tenant-a".to_string(), receipt_ev_a.event_id.clone())],
        "tenant-a must see only its own custody receipt rows"
    );

    // 6. Cross-tenant INSERT must be rejected by WITH CHECK.
    let cross_insert_chunk = sqlx::query(
        "INSERT INTO chunks (tenant_id, id, text, embedding) VALUES ('tenant-b', 'forged', 'evil', $1)",
    )
    .bind(pgvector::Vector::from(
        UnitEmbedder.embed("evil").await.unwrap(),
    ))
    .execute(&mut *tx)
    .await;
    assert!(
        cross_insert_chunk.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into chunks"
    );
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', 'tenant-a', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let cross_insert_outbox = sqlx::query(
        "INSERT INTO ask_verified_outbox (event_id, tenant_id, payload, trace_context) \
         VALUES ('forged-event', 'tenant-b', '{}'::jsonb, '{}'::jsonb)",
    )
    .execute(&mut *tx)
    .await;
    assert!(
        cross_insert_outbox.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into ask_verified_outbox"
    );
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', 'tenant-a', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let cross_insert_receipt = sqlx::query(
        "INSERT INTO ask_custody_receipts (receipt_id, tenant_id, status, record_digest_hex, payload, envelope) \
         VALUES ('forged-receipt', 'tenant-b', 'pending', '00', '{}'::jsonb, '{}'::jsonb)",
    )
    .execute(&mut *tx)
    .await;
    assert!(
        cross_insert_receipt.is_err(),
        "WITH CHECK must reject cross-tenant INSERT into ask_custody_receipts"
    );
    tx.rollback().await.unwrap();

    // 7. Production retrieve() only returns the caller's tenant.
    let retrieved_a = store.retrieve("tenant-a", "query", 10).await.unwrap();
    assert_eq!(retrieved_a.len(), 1);
    assert_eq!(retrieved_a[0].tenant_id, "tenant-a");
    assert_eq!(retrieved_a[0].text, "Tenant A confidential data");

    // 8. Outbox relay polls across both tenants via SET LOCAL ROLE arkhe_ask_relay
    //    without superuser privileges, and arkhe_ask_relay cannot read chunks.
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 5);
    let published = Arc::new(Mutex::new(Vec::new()));
    let publisher = RecordingPublisher {
        published: Arc::clone(&published),
    };
    for _ in 0..5 {
        assert!(journal.relay_once(&publisher).await.unwrap());
    }
    assert!(!journal.relay_once(&publisher).await.unwrap());
    assert_eq!(journal.pending_outbox_count().await.unwrap(), 0);
    let mut seen = published.lock().unwrap().clone();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            "tenant-a".to_string(),
            "tenant-a".to_string(),
            "tenant-a".to_string(),
            "tenant-b".to_string(),
            "tenant-b".to_string(),
        ]
    );

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_ask_relay")
        .execute(&mut *tx)
        .await
        .unwrap();
    let relay_chunks: Result<Vec<(String,)>, _> = sqlx::query_as("SELECT id FROM chunks")
        .fetch_all(&mut *tx)
        .await;
    assert!(
        relay_chunks.is_err(),
        "arkhe_ask_relay must not have SELECT privileges on chunks"
    );
    tx.rollback().await.unwrap();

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
