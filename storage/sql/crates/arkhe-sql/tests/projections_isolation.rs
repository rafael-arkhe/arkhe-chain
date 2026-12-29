use arkhe_sql::{
    idempotency::claim,
    models::usage_event::UsageEvent,
    pool::connect,
    projections::{list_daily, list_daily_in_range, TENANT_USAGE_DAILY_VIEW},
    repositories::usage_repo,
    tenant::set_tenant,
};
use chrono::{TimeZone, Utc};
use uuid::Uuid;

fn test_database_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("postgres-integration requires a migrated real PostgreSQL database")
}

async fn seed_usage_event(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    started_at: chrono::DateTime<Utc>,
    cost_usd: &str,
) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_append")
        .execute(&mut *tx)
        .await
        .unwrap();
    set_tenant(&mut tx, tenant_id).await.unwrap();
    let op_key = format!("usage-key-{}", Uuid::now_v7());
    let req_digest = [0x11u8; 32];
    let operation_id = claim(&mut tx, tenant_id, "projection_test", &op_key, &req_digest)
        .await
        .unwrap();

    let event = UsageEvent {
        request_id: UsageEvent::new_request_id(),
        operation_id,
        tenant_id: tenant_id.to_string(),
        tool_name: "verify".to_string(),
        started_at,
        duration_ms: 42,
        result: "PASS".to_string(),
        policy_digest: Some(vec![0x22u8; 32]),
        evidence_hash: Some(vec![0x33u8; 32]),
        estimated_cost_usd: cost_usd.to_string(),
        billable_units: 1,
    };
    usage_repo::insert(&mut tx, &event).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn test_tenant_usage_daily_utc_normalization_independent_of_session_timezone() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    let run_id = Uuid::now_v7();
    let tenant = format!("tenant-utc-{run_id}");

    // 2026-12-29T01:30:00Z corresponde a 2026-12-28 22:30:00 em America/Sao_Paulo (UTC-3).
    // A agregação diária DEVE truncar em UTC -> 2026-12-29T00:00:00Z mesmo sob TimeZone != UTC.
    let ts_utc = Utc.with_ymd_and_hms(2026, 12, 29, 1, 30, 0).unwrap();
    seed_usage_event(&pool, &tenant, ts_utc, "2.500000").await;

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL TIME ZONE 'America/Sao_Paulo'")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .unwrap();
    set_tenant(&mut tx, &tenant).await.unwrap();

    let expected_day_utc = Utc.with_ymd_and_hms(2026, 12, 29, 0, 0, 0).unwrap();
    let rows = list_daily(&mut tx).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tenant_id, tenant);
    assert_eq!(rows[0].day, expected_day_utc);
    assert_eq!(rows[0].operations, 1);
    assert_eq!(rows[0].cost_usd, "2.500000");

    let ranged = list_daily_in_range(&mut tx, Some(expected_day_utc), Some(expected_day_utc))
        .await
        .unwrap();
    assert_eq!(ranged.len(), 1);
    assert_eq!(ranged[0].day, expected_day_utc);

    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn test_tenant_usage_daily_range_filter_and_cross_tenant_isolation() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    let run_id = Uuid::now_v7();
    let tenant_a = format!("tenant-range-a-{run_id}");
    let tenant_b = format!("tenant-range-b-{run_id}");

    let day1 = Utc.with_ymd_and_hms(2026, 12, 28, 10, 0, 0).unwrap();
    let day2 = Utc.with_ymd_and_hms(2026, 12, 29, 10, 0, 0).unwrap();
    let day1_utc = Utc.with_ymd_and_hms(2026, 12, 28, 0, 0, 0).unwrap();
    let day2_utc = Utc.with_ymd_and_hms(2026, 12, 29, 0, 0, 0).unwrap();

    seed_usage_event(&pool, &tenant_a, day1, "1.250000").await;
    seed_usage_event(&pool, &tenant_a, day2, "3.750000").await;
    seed_usage_event(&pool, &tenant_b, day2, "9.500000").await;

    // Sem app.tenant_id ativo, falha fechado.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = list_daily_in_range(&mut tx, Some(day1_utc), Some(day2_utc))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("app.tenant_id is not set"),
            "list_daily_in_range sem tenant deveria falhar fechado, obtido: {err}"
        );
        tx.rollback().await.unwrap();
    }

    // Com tenant_a ativo e filtro [day2, day2], retorna apenas a linha de day2 do tenant_a.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let rows = list_daily_in_range(&mut tx, Some(day2_utc), Some(day2_utc))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].tenant_id, tenant_a);
        assert_eq!(rows[0].day, day2_utc);
        assert_eq!(rows[0].cost_usd, "3.750000");

        let all_a = list_daily_in_range(&mut tx, Some(day1_utc), Some(day2_utc))
            .await
            .unwrap();
        assert_eq!(all_a.len(), 2);
        assert!(all_a.iter().all(|row| row.tenant_id == tenant_a));

        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn test_projection_views_reject_arkhe_append_and_preserve_security_options() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    // Papel arkhe_append não deve ter privilégio de leitura nas views de projeção.
    for (view_name, sql) in [
        (
            "tenant_usage_daily",
            "SELECT * FROM public.tenant_usage_daily",
        ),
        (
            "verification_outcomes",
            "SELECT * FROM public.verification_outcomes",
        ),
    ] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = sqlx::query(sql).execute(&mut *tx).await.unwrap_err();
        assert!(
            err.to_string().contains("permission denied"),
            "arkhe_append não deveria conseguir ler {view_name}, obtido: {err}"
        );
        tx.rollback().await.unwrap();
    }

    // View tenant_usage_daily mantém relkind='v', security_invoker=true e security_barrier=true.
    let (relkind, reloptions): (String, Vec<String>) = sqlx::query_as(
        r#"
        SELECT c.relkind::text, COALESCE(c.reloptions, ARRAY[]::text[])
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = $1
        "#,
    )
    .bind(TENANT_USAGE_DAILY_VIEW)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(relkind, "v");
    assert!(reloptions.iter().any(|opt| opt == "security_invoker=true"));
    assert!(reloptions.iter().any(|opt| opt == "security_barrier=true"));
}
