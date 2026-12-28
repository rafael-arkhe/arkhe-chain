//! PostgreSQL integration test verifying `PgBrokerDispatchStore::claim` uses
//! tenant-leading partial indexes on `broker_daemon_dispatches` (no `Seq Scan`)
//! and batch-expires leases into `broker_execution_events` in a single CTE.
//!
//! Run only against a disposable PostgreSQL cluster: this test creates a
//! database and login role.

use arkhe_broker_daemon::queue::{
    BrokerDispatchStore, PersistentRiskLedger, PgBrokerDispatchStore,
};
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

#[tokio::test]
#[ignore = "requires ARKHE_TEST_BROKER_ADMIN_DATABASE_URL or ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn risk_ledger_hot_paths_use_partial_indexes() {
    let (pool, runtime, _runtime_url) = setup_test_db().await;
    let tenant = "broker-risk-perf-tenant";
    let channel_id = "pix-br";
    let currency = "BRL";
    let window_seconds: i64 = 3600;
    let current_window_start: i64 = 1_766_800_800;

    // Popula histórico append-only (entradas RELEASED na janela atual e SETTLED em janelas antigas)
    // para garantir que o planejador do PostgreSQL escolha os índices parciais.
    let mut tx = pool.begin().await.unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, tenant)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO broker_ap2_risk_ledger(
             tenant_id, channel_id, currency, operation_id, requested_by,
             amount_minor, status, window_start_unix, window_seconds
         )
         SELECT $1, $2, $3, decode(lpad(to_hex(i), 64, '0'), 'hex'), 'hist-actor',
                1000, 'RELEASED', $4, $5
         FROM generate_series(1, 5000) AS i",
    )
    .bind(tenant)
    .bind(channel_id)
    .bind(currency)
    .bind(current_window_start)
    .bind(window_seconds)
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO broker_ap2_risk_ledger(
             tenant_id, channel_id, currency, operation_id, requested_by,
             amount_minor, status, window_start_unix, window_seconds
         )
         SELECT $1, $2, $3, decode(lpad(to_hex(10000 + i), 64, '0'), 'hex'), 'hist-actor',
                2500, 'SETTLED', $4 - ($5 * (1 + (i % 100))), $5
         FROM generate_series(1, 5000) AS i",
    )
    .bind(tenant)
    .bind(channel_id)
    .bind(currency)
    .bind(current_window_start)
    .bind(window_seconds)
    .execute(&mut *tx)
    .await
    .unwrap();

    let active_reserved_op = Digest32([0x66; 32]);
    let active_settled_op = Digest32([0x77; 32]);
    sqlx::query(
        "INSERT INTO broker_ap2_risk_ledger(
             tenant_id, channel_id, currency, operation_id, requested_by,
             amount_minor, status, window_start_unix, window_seconds
         ) VALUES
             ($1, $2, $3, $4, 'active-actor', 1500, 'RESERVED', $6, $7),
             ($1, $2, $3, $5, 'active-actor', 2000, 'SETTLED', $6, $7)",
    )
    .bind(tenant)
    .bind(channel_id)
    .bind(currency)
    .bind(active_reserved_op.0.as_slice())
    .bind(active_settled_op.0.as_slice())
    .bind(current_window_start)
    .bind(window_seconds)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    sqlx::query("VACUUM ANALYZE broker_ap2_risk_ledger")
        .execute(&pool)
        .await
        .unwrap();

    // Hot path 1: agregação de exposição da janela (reserve_exposure / current_exposure).
    {
        let mut tx = runtime.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        let rows = sqlx::query(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT
                 COALESCE(SUM(CASE WHEN status = 'RESERVED' THEN amount_minor ELSE 0 END), 0)::bigint,
                 COALESCE(SUM(CASE WHEN status = 'SETTLED' THEN amount_minor ELSE 0 END), 0)::bigint
              FROM broker_ap2_risk_ledger
              WHERE tenant_id = arkhe_assert_tenant()
                AND channel_id = $1
                AND currency = $2
                AND window_start_unix = $3
                AND window_seconds = $4
                AND status IN ('RESERVED', 'SETTLED')",
        )
        .bind(channel_id)
        .bind(currency)
        .bind(current_window_start)
        .bind(window_seconds)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let plan: String = rows
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan.contains("Seq Scan"),
            "risk_ledger_window_exposure escolheu Seq Scan em vez do índice parcial:\n{plan}"
        );
        assert!(
            plan.contains("idx_broker_ap2_risk_ledger_window_exposure"),
            "risk_ledger_window_exposure não utilizou idx_broker_ap2_risk_ledger_window_exposure:\n{plan}"
        );
        tx.rollback().await.unwrap();
    }

    // Hot path 2: reconciliação por operation_id (reconcile_succeeded / reconcile_failed).
    {
        let mut tx = runtime.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        let rows = sqlx::query(
            "EXPLAIN (ANALYZE, BUFFERS)
             UPDATE broker_ap2_risk_ledger
              SET status = 'SETTLED',
                  updated_at = clock_timestamp()
              WHERE tenant_id = arkhe_assert_tenant()
                AND operation_id = $1
                AND status = 'RESERVED'",
        )
        .bind(active_reserved_op.0.as_slice())
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let plan: String = rows
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan.contains("Seq Scan"),
            "risk_ledger_reconcile_reserved_op escolheu Seq Scan em vez do índice parcial:\n{plan}"
        );
        assert!(
            plan.contains("idx_broker_ap2_risk_ledger_reserved_op"),
            "risk_ledger_reconcile_reserved_op não utilizou idx_broker_ap2_risk_ledger_reserved_op:\n{plan}"
        );
        tx.rollback().await.unwrap();
    }

    runtime.close().await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_BROKER_ADMIN_DATABASE_URL or ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn drawdown_reset_audits_uses_covering_index_without_seq_scan() {
    let (pool, runtime, runtime_url) = setup_test_db().await;
    let tenant = "broker-drawdown-perf-tenant";
    let target_channel = "pix-br-target";
    let currency = "BRL";

    // Popula histórico append-only em múltiplos canais para garantir que o planejador
    // do PostgreSQL escolha o índice B-Tree covering em vez de Seq Scan.
    let mut tx = pool.begin().await.unwrap();
    arkhe_sql::tenant::set_tenant(&mut tx, tenant)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO broker_ap2_risk_drawdown_resets(
             tenant_id, channel_id, currency, operator_id, reason,
             reset_at_unix, previous_drawdown_minor
         )
         SELECT $1, 'hist-channel-' || (i % 50), $2, 'ops-hist-' || (i % 5),
                'revisao-historica-' || i, 1766800000 + i, 5000 + i
         FROM generate_series(1, 10000) AS i",
    )
    .bind(tenant)
    .bind(currency)
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO broker_ap2_risk_drawdown_resets(
             tenant_id, channel_id, currency, operator_id, reason,
             reset_at_unix, previous_drawdown_minor
         ) VALUES
             ($1, $2, $3, 'ops-alice', 'aprovacao-comite-1', 1766900001, 12000),
             ($1, $2, $3, 'ops-bob', 'aprovacao-comite-2', 1766900002, 24000)",
    )
    .bind(tenant)
    .bind(target_channel)
    .bind(currency)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    sqlx::query("VACUUM ANALYZE broker_ap2_risk_drawdown_resets")
        .execute(&pool)
        .await
        .unwrap();

    {
        let mut tx = runtime.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
            .execute(&mut *tx)
            .await
            .unwrap();
        arkhe_sql::tenant::set_tenant(&mut tx, tenant)
            .await
            .unwrap();
        let rows = sqlx::query(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT operator_id, reason, reset_at_unix, previous_drawdown_minor
             FROM broker_ap2_risk_drawdown_resets
             WHERE tenant_id = arkhe_assert_tenant()
               AND channel_id = $1
               AND currency = $2
             ORDER BY id ASC",
        )
        .bind(target_channel)
        .bind(currency)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        let plan: String = rows
            .iter()
            .map(|r| r.get::<String, _>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !plan.contains("Seq Scan"),
            "drawdown_reset_audits escolheu Seq Scan em vez do índice covering:\n{plan}"
        );
        assert!(
            plan.contains("idx_broker_ap2_risk_drawdown_resets_channel_covering"),
            "drawdown_reset_audits não utilizou idx_broker_ap2_risk_drawdown_resets_channel_covering:\n{plan}"
        );
        assert!(
            plan.contains("Index Only Scan"),
            "drawdown_reset_audits não realizou Index Only Scan após VACUUM ANALYZE:\n{plan}"
        );
        tx.rollback().await.unwrap();
    }

    let store = PgBrokerDispatchStore::connect(&runtime_url, tenant)
        .await
        .unwrap();
    let audits = store
        .drawdown_reset_audits(tenant, target_channel, currency)
        .await
        .unwrap();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].operator_id, "ops-alice");
    assert_eq!(audits[0].reason, "aprovacao-comite-1");
    assert_eq!(audits[0].reset_at_unix, 1_766_900_001);
    assert_eq!(audits[0].previous_drawdown_minor, 12_000);
    assert_eq!(audits[1].operator_id, "ops-bob");
    assert_eq!(audits[1].reason, "aprovacao-comite-2");
    assert_eq!(audits[1].reset_at_unix, 1_766_900_002);
    assert_eq!(audits[1].previous_drawdown_minor, 24_000);

    runtime.close().await;
    pool.close().await;
}
