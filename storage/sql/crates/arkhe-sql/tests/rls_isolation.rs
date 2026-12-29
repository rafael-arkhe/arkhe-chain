use arkhe_sql::{
    idempotency::claim,
    models::{usage_event::UsageEvent, verification_record::VerificationRecord},
    pool::connect,
    projections::{
        list_daily, list_verification_outcomes, TENANT_USAGE_DAILY_VIEW, VERIFICATION_OUTCOMES_VIEW,
    },
    repositories::{usage_repo, verification_repo},
    tenant::set_tenant,
};
use chrono::Utc;
use uuid::Uuid;

fn test_database_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("postgres-integration requires a migrated real PostgreSQL database")
}

#[tokio::test]
async fn missing_tenant_context_fails_loudly() {
    let url = test_database_url();
    let pool = connect(&url, 2).await.unwrap();
    let mut tx = pool.begin().await.unwrap();

    let err = sqlx::query("SELECT arkhe_assert_tenant()")
        .execute(&mut *tx)
        .await
        .unwrap_err();

    assert!(err.to_string().contains("app.tenant_id is not set"));
}

#[tokio::test]
async fn tenant_context_can_be_transaction_local() {
    let url = test_database_url();
    let pool = connect(&url, 2).await.unwrap();
    let mut tx = pool.begin().await.unwrap();

    set_tenant(&mut tx, "tenant-a").await.unwrap();

    let tid: String = sqlx::query_scalar("SELECT arkhe_assert_tenant()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();

    assert_eq!(tid, "tenant-a");
}

#[tokio::test]
async fn test_security_invoker_views_enforce_base_rls() {
    let pool = connect(&test_database_url(), 4).await.unwrap();

    // 1. Verificar metadados no catálogo: views convencionais (`relkind = 'v'`) com
    //    `security_invoker=true`, `security_barrier=true`, sem privilégios para PUBLIC
    //    e com `SELECT` concedido a `arkhe_read`.
    for view_name in [TENANT_USAGE_DAILY_VIEW, VERIFICATION_OUTCOMES_VIEW] {
        let (relkind, reloptions, public_select, read_select): (String, Vec<String>, bool, bool) =
            sqlx::query_as(
                r#"
            SELECT
                c.relkind::text,
                COALESCE(c.reloptions, ARRAY[]::text[]),
                has_table_privilege('public', c.oid, 'SELECT'),
                has_table_privilege('arkhe_read', c.oid, 'SELECT')
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = $1
            "#,
            )
            .bind(view_name)
            .fetch_one(&pool)
            .await
            .unwrap();

        assert_eq!(
            relkind, "v",
            "{view_name} deve ser View convencional (relkind='v'), não Materialized View"
        );
        assert!(
            reloptions.iter().any(|opt| opt == "security_invoker=true"),
            "{view_name} deve declarar security_invoker=true; reloptions={reloptions:?}"
        );
        assert!(
            reloptions.iter().any(|opt| opt == "security_barrier=true"),
            "{view_name} deve declarar security_barrier=true; reloptions={reloptions:?}"
        );
        assert!(
            !public_select,
            "{view_name} não deve conceder SELECT para PUBLIC"
        );
        assert!(
            read_select,
            "{view_name} deve conceder SELECT para arkhe_read"
        );
    }

    // Verificar existência dos índices compostos nas tabelas base.
    let usage_idx_def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'usage_events' AND indexname = 'usage_events_tenant_started_idx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        usage_idx_def.contains("(tenant_id, started_at"),
        "índice composto em usage_events(tenant_id, started_at) ausente: {usage_idx_def}"
    );

    let verification_idx_def: String = sqlx::query_scalar(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'verification_records' AND indexname = 'verification_records_policy_result_idx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        verification_idx_def.contains("(tenant_id, policy_digest, result)"),
        "índice composto em verification_records(tenant_id, policy_digest, result) ausente: {verification_idx_def}"
    );

    // 2. Semear registros isolados para tenant_a e tenant_b via `arkhe_append`.
    let run_id = Uuid::now_v7();
    let tenant_a = format!("tenant-invoker-a-{run_id}");
    let tenant_b = format!("tenant-invoker-b-{run_id}");
    let now = Utc::now();

    let digest_a_req = *blake3::hash(format!("req-a-{run_id}").as_bytes()).as_bytes();
    let digest_b_req = *blake3::hash(format!("req-b-{run_id}").as_bytes()).as_bytes();
    let intent_a = blake3::hash(format!("intent-a-{run_id}").as_bytes())
        .as_bytes()
        .to_vec();
    let intent_b = blake3::hash(format!("intent-b-{run_id}").as_bytes())
        .as_bytes()
        .to_vec();
    let record_a = blake3::hash(format!("record-a-{run_id}").as_bytes())
        .as_bytes()
        .to_vec();
    let record_b = blake3::hash(format!("record-b-{run_id}").as_bytes())
        .as_bytes()
        .to_vec();
    let policy_a = [0x11u8; 32].to_vec();
    let policy_b = [0x22u8; 32].to_vec();

    // Seed tenant A
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let op_a = claim(
            &mut tx,
            &tenant_a,
            "verify",
            &format!("idem-a-1-{run_id}"),
            &digest_a_req,
        )
        .await
        .unwrap();
        usage_repo::insert(
            &mut tx,
            &UsageEvent {
                request_id: UsageEvent::new_request_id(),
                operation_id: op_a,
                tenant_id: tenant_a.clone(),
                tool_name: "arkhe-verify".to_string(),
                started_at: now,
                duration_ms: 42,
                result: "PASS".to_string(),
                policy_digest: Some(policy_a.clone()),
                evidence_hash: None,
                estimated_cost_usd: "1.250000".to_string(),
                billable_units: 10,
            },
        )
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO intents (intent_digest, tenant_id, canonical_bytes) VALUES ($1, $2, $3)",
        )
        .bind(&intent_a)
        .bind(&tenant_a)
        .bind(&[0x01u8][..])
        .execute(&mut *tx)
        .await
        .unwrap();

        verification_repo::insert(
            &mut tx,
            &VerificationRecord {
                record_hash: record_a,
                tenant_id: tenant_a.clone(),
                intent_digest: intent_a,
                policy_digest: policy_a.clone(),
                result: "PASS".to_string(),
                canonical_bytes: vec![0x01],
                created_at: now,
            },
        )
        .await
        .unwrap();

        tx.commit().await.unwrap();
    }

    // Seed tenant B
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_b).await.unwrap();

        let op_b = claim(
            &mut tx,
            &tenant_b,
            "verify",
            &format!("idem-b-1-{run_id}"),
            &digest_b_req,
        )
        .await
        .unwrap();
        usage_repo::insert(
            &mut tx,
            &UsageEvent {
                request_id: UsageEvent::new_request_id(),
                operation_id: op_b,
                tenant_id: tenant_b.clone(),
                tool_name: "arkhe-verify".to_string(),
                started_at: now,
                duration_ms: 84,
                result: "FAIL".to_string(),
                policy_digest: Some(policy_b.clone()),
                evidence_hash: None,
                estimated_cost_usd: "2.500000".to_string(),
                billable_units: 20,
            },
        )
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO intents (intent_digest, tenant_id, canonical_bytes) VALUES ($1, $2, $3)",
        )
        .bind(&intent_b)
        .bind(&tenant_b)
        .bind(&[0x02u8][..])
        .execute(&mut *tx)
        .await
        .unwrap();

        verification_repo::insert(
            &mut tx,
            &VerificationRecord {
                record_hash: record_b,
                tenant_id: tenant_b.clone(),
                intent_digest: intent_b,
                policy_digest: policy_b.clone(),
                result: "FAIL".to_string(),
                canonical_bytes: vec![0x02],
                created_at: now,
            },
        )
        .await
        .unwrap();

        tx.commit().await.unwrap();
    }

    // 3. `arkhe_read` com contexto de `tenant_a` enxerga exclusivamente linhas de `tenant_a`
    //    com frescor imediato (sem REFRESH MATERIALIZED VIEW).
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let daily = list_daily(&mut tx).await.unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].tenant_id, tenant_a);
        assert_eq!(daily[0].operations, 1);
        assert_eq!(daily[0].cost_usd, "1.250000");

        let outcomes = list_verification_outcomes(&mut tx).await.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].tenant_id, tenant_a);
        assert_eq!(outcomes[0].policy_digest, policy_a);
        assert_eq!(outcomes[0].result, "PASS");
        assert_eq!(outcomes[0].count, 1);
    }

    // 4. `arkhe_read` com contexto de `tenant_b` enxerga exclusivamente linhas de `tenant_b`.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_b).await.unwrap();

        let daily = list_daily(&mut tx).await.unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].tenant_id, tenant_b);
        assert_eq!(daily[0].operations, 1);
        assert_eq!(daily[0].cost_usd, "2.500000");

        let outcomes = list_verification_outcomes(&mut tx).await.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].tenant_id, tenant_b);
        assert_eq!(outcomes[0].policy_digest, policy_b);
        assert_eq!(outcomes[0].result, "FAIL");
        assert_eq!(outcomes[0].count, 1);
    }

    // 5. Modo fail-closed: `arkhe_read` sem tenant configurado falha explicitamente em ambas as views.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let err = list_daily(&mut tx).await.unwrap_err();
        assert!(
            err.to_string().contains("app.tenant_id is not set"),
            "tenant_usage_daily deveria falhar fechado sem tenant: {err}"
        );
    }
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();

        let err = list_verification_outcomes(&mut tx).await.unwrap_err();
        assert!(
            err.to_string().contains("app.tenant_id is not set"),
            "verification_outcomes deveria falhar fechado sem tenant: {err}"
        );
    }

    // 6. Frescor imediato: segunda inserção em `usage_events` reflete imediatamente em `tenant_usage_daily`.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_append")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let digest_a_req2 = *blake3::hash(format!("req-a-2-{run_id}").as_bytes()).as_bytes();
        let op_a2 = claim(
            &mut tx,
            &tenant_a,
            "verify",
            &format!("idem-a-2-{run_id}"),
            &digest_a_req2,
        )
        .await
        .unwrap();
        usage_repo::insert(
            &mut tx,
            &UsageEvent {
                request_id: UsageEvent::new_request_id(),
                operation_id: op_a2,
                tenant_id: tenant_a.clone(),
                tool_name: "arkhe-verify".to_string(),
                started_at: now,
                duration_ms: 15,
                result: "PASS".to_string(),
                policy_digest: Some(policy_a.clone()),
                evidence_hash: None,
                estimated_cost_usd: "0.750000".to_string(),
                billable_units: 5,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE arkhe_read")
            .execute(&mut *tx)
            .await
            .unwrap();
        set_tenant(&mut tx, &tenant_a).await.unwrap();

        let daily = list_daily(&mut tx).await.unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].tenant_id, tenant_a);
        assert_eq!(daily[0].operations, 2);
        assert_eq!(daily[0].cost_usd, "2.000000");
    }
}
