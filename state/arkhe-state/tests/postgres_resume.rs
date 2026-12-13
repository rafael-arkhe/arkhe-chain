use arkhe_state::{
    journal::{DispatchStatus, Tx},
    resume_journal, Resume,
};
use sqlx::PgPool;

#[tokio::test]
#[ignore]
async fn postgres_journal_resume_reads_fenced_dispatch_state_without_reexecution() {
    let url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .expect("real non-admin PostgreSQL URL is required");
    let pool = PgPool::connect(&url).await.unwrap();
    let tenant = format!("state-resume-{}", std::process::id());

    let uncertain_op = [0x11u8; 32];
    let completed_op = [0x22u8; 32];
    let binding = [0x33u8; 32];

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_broker_enqueue")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    for op in [uncertain_op, completed_op] {
        sqlx::query(
            "INSERT INTO broker_admissions(
                tenant_id, requested_by, operation_id, policy_digest, authorization_ref,
                action, scope, required_channels, payload, admission_digest
             ) VALUES ($1, 'worker-a', $2, $3, $3, 'publish', 'prod', '[\"Network\"]'::jsonb, '{}'::jsonb, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(&tenant)
        .bind(op.to_vec())
        .bind(binding.to_vec())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE arkhe_broker_execute")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(tenant_id, requested_by, operation_id, state, attempts, fence)
         VALUES($1, 'worker-a', $2, 'UNCERTAIN', 1, 2)
         ON CONFLICT DO NOTHING",
    )
    .bind(&tenant)
    .bind(uncertain_op.to_vec())
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO broker_daemon_dispatches(tenant_id, requested_by, operation_id, state, attempts, fence, receipt)
         VALUES($1, 'worker-a', $2, 'SUCCEEDED', 1, 3, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(&tenant)
    .bind(completed_op.to_vec())
    .bind(b"done".to_vec())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let resumed = resume_journal(&pool, &tenant).await.unwrap();
    let Resume::Journal(state) = resumed else {
        panic!("expected Resume::Journal, got {resumed:?}");
    };
    assert_eq!(state.tenant_id, tenant);
    assert_eq!(state.highest_fence, Tx(3));
    assert!(state.should_skip_execution("worker-a", &uncertain_op));
    assert!(state.should_skip_execution("worker-a", &completed_op));
    assert!(!state.should_skip_execution("worker-a", &[0x99u8; 32]));
    let uncertain: Vec<_> = state.uncertain_dispatches().collect();
    assert_eq!(uncertain.len(), 1);
    assert_eq!(uncertain[0].operation_id, uncertain_op);
    assert_eq!(uncertain[0].fence, Tx(2));
    assert_eq!(uncertain[0].status, DispatchStatus::Uncertain);
}
