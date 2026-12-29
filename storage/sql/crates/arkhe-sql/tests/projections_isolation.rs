use arkhe_sql::{
    idempotency::claim,
    models::{usage_event::UsageEvent, verification_record::VerificationRecord},
    pool::connect,
    projections::tenant_usage::{
        query_tenant_usage_daily, query_verification_outcomes, refresh,
        refresh_verification_outcomes,
    },
    repositories::{usage_repo, verification_repo},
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

async fn seed_verification_record(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    policy_byte: u8,
    result: &str,
) {
    let mut tx = pool.begin().await.unwrap();
    set_tenant(&mut tx, tenant_id).await.unwrap();

    let unique_seed = Uuid::now_v7();
    let intent_digest = blake3::hash(format!("intent-{tenant_id}-{unique_seed}").as_bytes())
        .as_bytes()
        .to_vec();
    let record_hash = blake3::hash(format!("record-{tenant_id}-{unique_seed}").as_bytes())
        .as_bytes()
        .to_vec();
    let policy_digest = vec![policy_byte; 32];

    sqlx::query(
        r#"
        INSERT INTO intents (intent_digest, tenant_id, canonical_bytes)
        VALUES ($1, $2, $3)
        "#,
    )
    .bind(&intent_digest)
    .bind(tenant_id)
    .bind(b"canonical-intent".as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();

    let record = VerificationRecord {
        record_hash,
        tenant_id: tenant_id.to_string(),
        intent_digest,
        policy_digest,
        result: result.to_string(),
        canonical_bytes: b"canonical-record".to_vec(),
        created_at: Utc::now(),
    };
    verification_repo::insert(&mut tx, &record).await.unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn test_projections_reject_direct_select_and_enforce_tenant_isolation() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    let run_id = Uuid::now_v7();
    let tenant_a = format!("tenant-proj-a-{run_id}");
    let tenant_b = format!("tenant-proj-b-{run_id}");

    let day_a = Utc.with_ymd_and_hms(2026, 12, 29, 10, 0, 0).unwrap();
    let day_b = Utc.with_ymd_and_hms(2026, 12, 29, 14, 0, 0).unwrap();

    seed_usage_event(&pool, &tenant_a, day_a, "1.250000").await;
    seed_usage_event(&pool, &tenant_b, day_b, "9.500000").await;
    seed_verification_record(&pool, &tenant_a, 0xAA, "PASS").await;
    seed_verification_record(&pool, &tenant_b, 0xBB, "FAIL").await;

    refresh(&pool).await.unwrap();
    refresh_verification_outcomes(&pool).await.unwrap();

    // 1. Papel arkhe_read deve receber permission denied em SELECT direto nas MVs.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let usage_err = sqlx::query("SELECT * FROM public.tenant_usage_daily")
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(
            usage_err.to_string().contains("permission denied"),
            "SELECT direto em tenant_usage_daily deveria falhar com permission denied, obtido: {usage_err}"
        );
        tx.rollback().await.unwrap();
    }

    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let outcomes_err = sqlx::query("SELECT * FROM public.verification_outcomes")
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(
            outcomes_err.to_string().contains("permission denied"),
            "SELECT direto em verification_outcomes deveria falhar com permission denied, obtido: {outcomes_err}"
        );
        tx.rollback().await.unwrap();
    }

    // 2. Sem app.tenant_id ativo, ambas as RPCs devem falhar em modo fail-closed.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let err = query_tenant_usage_daily(&mut tx, None, None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("app.tenant_id is not set"),
            "RPC arkhe_query_tenant_usage_daily sem tenant deveria falhar fechado, obtido: {err}"
        );
        tx.rollback().await.unwrap();
    }

    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let err = query_verification_outcomes(&mut tx).await.unwrap_err();
        assert!(
            err.to_string().contains("app.tenant_id is not set"),
            "RPC arkhe_query_verification_outcomes sem tenant deveria falhar fechado, obtido: {err}"
        );
        tx.rollback().await.unwrap();
    }

    // 3. Com tenant A ativo sob arkhe_read, RPCs retornam apenas linhas do tenant A.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let from = Utc.with_ymd_and_hms(2026, 12, 29, 0, 0, 0).unwrap();
        let to = Utc.with_ymd_and_hms(2026, 12, 30, 0, 0, 0).unwrap();
        let usage_rows = query_tenant_usage_daily(&mut tx, Some(from), Some(to))
            .await
            .unwrap();
        assert_eq!(usage_rows.len(), 1);
        assert_eq!(usage_rows[0].tenant_id, tenant_a);
        assert_eq!(usage_rows[0].operations, 1);
        assert_eq!(usage_rows[0].cost, "1.250000");

        let outcome_rows = query_verification_outcomes(&mut tx).await.unwrap();
        assert_eq!(outcome_rows.len(), 1);
        assert_eq!(outcome_rows[0].tenant_id, tenant_a);
        assert_eq!(outcome_rows[0].policy_digest, vec![0xAAu8; 32]);
        assert_eq!(outcome_rows[0].result, "PASS");
        assert_eq!(outcome_rows[0].n, 1);

        tx.rollback().await.unwrap();
    }

    // 4. Com tenant B ativo sob arkhe_read, RPCs retornam apenas linhas do tenant B.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_b).await.unwrap();

        let usage_rows = query_tenant_usage_daily(&mut tx, None, None).await.unwrap();
        assert_eq!(usage_rows.len(), 1);
        assert_eq!(usage_rows[0].tenant_id, tenant_b);
        assert_eq!(usage_rows[0].operations, 1);
        assert_eq!(usage_rows[0].cost, "9.500000");

        let outcome_rows = query_verification_outcomes(&mut tx).await.unwrap();
        assert_eq!(outcome_rows.len(), 1);
        assert_eq!(outcome_rows[0].tenant_id, tenant_b);
        assert_eq!(outcome_rows[0].policy_digest, vec![0xBBu8; 32]);
        assert_eq!(outcome_rows[0].result, "FAIL");
        assert_eq!(outcome_rows[0].n, 1);

        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn test_verification_outcomes_refresh_concurrently_succeeds() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    let run_id = Uuid::now_v7();
    let tenant = format!("tenant-vo-refresh-{run_id}");

    seed_verification_record(&pool, &tenant, 0x10, "PASS").await;
    seed_verification_record(&pool, &tenant, 0x10, "PASS").await;
    seed_verification_record(&pool, &tenant, 0x10, "FAIL").await;

    // Primeiro REFRESH MATERIALIZED VIEW CONCURRENTLY (valida índice único verification_outcomes_pk).
    refresh_verification_outcomes(&pool).await.unwrap();

    // Insere novo registro e executa segundo REFRESH CONCURRENTLY sobre MV já populada.
    seed_verification_record(&pool, &tenant, 0x10, "PASS").await;
    refresh_verification_outcomes(&pool).await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .unwrap();
    set_tenant(&mut tx, &tenant).await.unwrap();

    let outcomes = query_verification_outcomes(&mut tx).await.unwrap();
    assert_eq!(outcomes.len(), 2);

    let pass_count_mv = outcomes
        .iter()
        .find(|row| row.result == "PASS")
        .map(|row| row.n)
        .unwrap_or(0);
    let fail_count_mv = outcomes
        .iter()
        .find(|row| row.result == "FAIL")
        .map(|row| row.n)
        .unwrap_or(0);

    let pass_count_src: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.verification_records WHERE tenant_id = $1 AND result = 'PASS'",
    )
    .bind(&tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let fail_count_src: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.verification_records WHERE tenant_id = $1 AND result = 'FAIL'",
    )
    .bind(&tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    assert_eq!(pass_count_mv, 3);
    assert_eq!(pass_count_mv, pass_count_src);
    assert_eq!(fail_count_mv, 1);
    assert_eq!(fail_count_mv, fail_count_src);

    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn test_tenant_usage_daily_utc_normalization_independent_of_session_timezone() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    let run_id = Uuid::now_v7();
    let tenant = format!("tenant-utc-{run_id}");

    // 2026-12-29T01:30:00Z corresponde a 2026-12-28 22:30:00 em America/Sao_Paulo (UTC-3).
    // A agregação diária DEVE truncar em UTC -> 2026-12-29T00:00:00Z.
    let ts_utc = Utc.with_ymd_and_hms(2026, 12, 29, 1, 30, 0).unwrap();
    seed_usage_event(&pool, &tenant, ts_utc, "2.500000").await;

    // Executa o refresh em uma conexão com TimeZone != UTC (America/Sao_Paulo).
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("SET TIME ZONE 'America/Sao_Paulo'")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("REFRESH MATERIALIZED VIEW CONCURRENTLY public.tenant_usage_daily")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("RESET TIME ZONE")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_read")
        .execute(&mut *tx)
        .await
        .unwrap();
    set_tenant(&mut tx, &tenant).await.unwrap();

    let expected_day_utc = Utc.with_ymd_and_hms(2026, 12, 29, 0, 0, 0).unwrap();
    let rows = query_tenant_usage_daily(&mut tx, Some(expected_day_utc), Some(expected_day_utc))
        .await
        .unwrap();

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].day, expected_day_utc);
    assert_eq!(rows[0].operations, 1);
    assert_eq!(rows[0].cost, "2.500000");

    tx.rollback().await.unwrap();
}
