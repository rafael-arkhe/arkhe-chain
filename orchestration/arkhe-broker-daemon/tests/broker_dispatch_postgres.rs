//! PostgreSQL integration test verifying `PgBrokerDispatchStore::claim` uses
//! tenant-leading partial indexes on `broker_daemon_dispatches` (no `Seq Scan`)
//! and batch-expires leases into `broker_execution_events` in a single CTE.
//!
//! Run only against a disposable PostgreSQL cluster: this test creates a
//! database and login role.

use arkhe_broker_daemon::queue::{BrokerDispatchStore, PgBrokerDispatchStore};
use arkhe_core::Digest32;
use sqlx::{PgPool, Row};

async fn setup_test_db() -> (PgPool, PgPool, String) {
    let admin_url = std::env::var("ARKHE_TEST_BROKER_ADMIN_DATABASE_URL")
        .or_else(|_| std::env::var("ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL"))
        .expect(
            "disposable PostgreSQL admin URL required (ARKHE_TEST_BROKER_ADMIN_DATABASE_URL or ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL)",
        );
    let setup = PgPool::connect(&admin_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let database = format!("broker_dispatch_test_{suffix}");
    let login = format!("broker_login_{suffix}");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&setup)
        .await
        .unwrap();
    let (base_url, _) = admin_url
        .rsplit_once('/')
        .expect("test URL must contain a database path");
    let url = format!("{base_url}/{database}");
    setup.close().await;

    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("../../storage/sql/migrations")
        .run(&pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {login} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
    )))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT arkhe_broker_enqueue, arkhe_broker_execute TO {login}"
    )))
    .execute(&pool)
    .await
    .unwrap();

    let runtime_url = url.replace("postgres@", &format!("{login}@"));
    assert_ne!(
        runtime_url, url,
        "test URL must contain postgres@ for safe login substitution"
    );
    let runtime = PgPool::connect(&runtime_url).await.unwrap();
    (pool, runtime, runtime_url)
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_BROKER_ADMIN_DATABASE_URL or ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn claim_uses_partial_indexes_and_batch_expires_leases() {
    let (pool, runtime, runtime_url) = setup_test_db().await;
    let tenant = "broker-perf-tenant";
    let actor = "broker-perf-actor";

    // Seed 10,000 terminal SUCCEEDED rows in broker_admissions and broker_daemon_dispatches.
    let mut tx = pool.begin().await.unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, tenant)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO broker_admissions(
             tenant_id, requested_by, operation_id, policy_digest, authorization_ref,
             action, scope, required_channels, payload, admission_digest
         )
         SELECT $1, 'hist-actor-' || (i % 5), decode(lpad(to_hex(i), 64, '0'), 'hex'),
                decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'),
                'http.post', 'sandbox', '[\"Network\"]'::jsonb, '{}'::jsonb,
                decode(repeat('33', 32), 'hex')
         FROM generate_series(1, 10000) AS i",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(
             tenant_id, requested_by, operation_id, state, attempts, fence
         )
         SELECT $1, 'hist-actor-' || (i % 5), decode(lpad(to_hex(i), 64, '0'), 'hex'),
                'SUCCEEDED', 1, 1
         FROM generate_series(1, 10000) AS i",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Seed 50 expired leases: 25 RUNNING (-> UNCERTAIN) and 25 max-attempt LEASED (-> DEAD).
    sqlx::query(
        "INSERT INTO broker_admissions(
             tenant_id, requested_by, operation_id, policy_digest, authorization_ref,
             action, scope, required_channels, payload, admission_digest
         )
         SELECT $1, $2, decode(lpad(to_hex(20000 + i), 64, '0'), 'hex'),
                decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'),
                'http.post', 'sandbox', '[\"Network\"]'::jsonb, '{}'::jsonb,
                decode(repeat('33', 32), 'hex')
         FROM generate_series(1, 50) AS i",
    )
    .bind(tenant)
    .bind(actor)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(
             tenant_id, requested_by, operation_id, state, attempts, fence, owner_token, lease_until
         )
         SELECT $1, $2, decode(lpad(to_hex(20000 + i), 64, '0'), 'hex'),
                CASE WHEN i % 2 = 0 THEN 'RUNNING' ELSE 'LEASED' END,
                3, 1, gen_random_uuid(), clock_timestamp() - interval '5 seconds'
         FROM generate_series(1, 50) AS i",
    )
    .bind(tenant)
    .bind(actor)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Seed 1 READY job (earlier available_at) and 1 reclaimable expired LEASED job (attempts = 1).
    let ready_op = Digest32([0x44; 32]);
    let reclaim_op = Digest32([0x55; 32]);
    for (op, action) in [(ready_op, "ready.action"), (reclaim_op, "reclaim.action")] {
        sqlx::query(
            "INSERT INTO broker_admissions(
                 tenant_id, requested_by, operation_id, policy_digest, authorization_ref,
                 action, scope, required_channels, payload, admission_digest
             ) VALUES ($1, $2, $3, $4, $5, $6, 'sandbox', '[\"Network\"]'::jsonb, '{\"ok\":true}'::jsonb, $7)",
        )
        .bind(tenant)
        .bind(actor)
        .bind(op.0.as_slice())
        .bind([0x11u8; 32].as_slice())
        .bind([0x22u8; 32].as_slice())
        .bind(action)
        .bind([0x33u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(
             tenant_id, requested_by, operation_id, state, attempts, fence, available_at
         ) VALUES ($1, $2, $3, 'READY', 0, 0, clock_timestamp() - interval '10 seconds')",
    )
    .bind(tenant)
    .bind(actor)
    .bind(ready_op.0.as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(
             tenant_id, requested_by, operation_id, state, attempts, fence,
             owner_token, lease_until, available_at
         ) VALUES (
             $1, $2, $3, 'LEASED', 1, 2,
             gen_random_uuid(),
             clock_timestamp() - interval '5 seconds',
             clock_timestamp() - interval '2 seconds'
         )",
    )
    .bind(tenant)
    .bind(actor)
    .bind(reclaim_op.0.as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    sqlx::query("VACUUM ANALYZE broker_daemon_dispatches")
        .execute(&pool)
        .await
        .unwrap();

    // Verify EXPLAIN (ANALYZE, BUFFERS) plans under arkhe_broker_execute + tenant RLS.
    let explain_queries = [
        (
            "broker_expiration_cte",
            "EXPLAIN (ANALYZE, BUFFERS)
             WITH expired AS (
                 UPDATE broker_daemon_dispatches
                 SET state = CASE WHEN state = 'RUNNING' THEN 'UNCERTAIN' ELSE 'DEAD' END,
                     owner_token = NULL,
                     lease_until = NULL,
                     result = '\"lease expired\"'::jsonb,
                     updated_at = clock_timestamp()
                 WHERE tenant_id = arkhe_assert_tenant()
                   AND state IN ('LEASED', 'RUNNING')
                   AND lease_until <= statement_timestamp()
                   AND (state = 'RUNNING' OR (state = 'LEASED' AND attempts >= 3))
                 RETURNING tenant_id, requested_by, operation_id, fence, state
             )
             INSERT INTO broker_execution_events(
                 tenant_id, requested_by, operation_id, event_id, fence, state, details
             )
             SELECT tenant_id, requested_by, operation_id, gen_random_uuid(), fence, state,
                    '{\"reason\":\"lease expired; requires reconciliation\"}'::jsonb
             FROM expired",
        ),
        (
            "broker_candidate_select",
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT requested_by, operation_id
             FROM broker_daemon_dispatches
             WHERE tenant_id = arkhe_assert_tenant()
               AND attempts < 3
               AND available_at <= statement_timestamp()
               AND (state IN ('READY', 'RETRY') OR (state = 'LEASED' AND lease_until <= statement_timestamp()))
             ORDER BY available_at, operation_id
             FOR UPDATE SKIP LOCKED
             LIMIT 1",
        ),
    ];

    for (label, sql) in explain_queries {
        let mut tx = runtime.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        let rows = sqlx::query(sql).fetch_all(&mut *tx).await.unwrap();
        let plan: String = rows
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan.contains("Seq Scan"),
            "{label} chose Seq Scan instead of partial index:\n{plan}"
        );
        assert!(
            plan.contains("idx_broker_daemon_dispatches_"),
            "{label} did not use a broker_daemon_dispatches partial index:\n{plan}"
        );
        tx.rollback().await.unwrap();
    }

    // Run PgBrokerDispatchStore::claim and verify batch expiration + READY claim.
    let store = PgBrokerDispatchStore::connect(&runtime_url, tenant)
        .await
        .unwrap();
    let first = store.claim(30).await.unwrap().expect("expected READY job");
    assert_eq!(first.operation_id, ready_op);
    assert_eq!(first.action, "ready.action");
    assert_eq!(first.fence, 1);
    assert_eq!(first.attempts, 1);

    let (uncertain_count, dead_count, expired_event_count, leased_event_count): (
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM broker_daemon_dispatches WHERE state = 'UNCERTAIN'),
            (SELECT count(*) FROM broker_daemon_dispatches WHERE state = 'DEAD'),
            (SELECT count(*) FROM broker_execution_events WHERE state IN ('UNCERTAIN', 'DEAD')),
            (SELECT count(*) FROM broker_execution_events WHERE state = 'LEASED')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(uncertain_count, 25);
    assert_eq!(dead_count, 25);
    assert_eq!(expired_event_count, 50);
    assert_eq!(leased_event_count, 1);

    // Verify expired LEASED job with attempts < 3 is reclaimed on the next claim with monotonic fence.
    let second = store
        .claim(30)
        .await
        .unwrap()
        .expect("expected reclaimable expired LEASED job");
    assert_eq!(second.operation_id, reclaim_op);
    assert_eq!(second.action, "reclaim.action");
    assert_eq!(second.fence, 3);
    assert_eq!(second.attempts, 2);

    // No further claimable jobs remain.
    assert!(store.claim(30).await.unwrap().is_none());

    runtime.close().await;
    pool.close().await;
}
