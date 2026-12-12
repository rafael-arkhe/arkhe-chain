//! Tests for host-isolated `HostPaymentExecutor` and multi-node PostgreSQL
//! `PgDispatchJournal` coordination with `FORCE RLS`, atomic combined
//! `closed_mandate_id` + nonce consumption, and singleton global kill switch.
use arkhe_core::{
    work::{RequestIdentity, WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_kernel::broker::{CapabilityExecutor, DispatchJournal, Reservation};
use arkhe_runtime::{
    broker_service::{HostPaymentConfig, HostPaymentExecutor},
    pg_broker::{PgDispatchJournal, PgInitialKillSwitchMode},
};
use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::Barrier;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_payment_executor_isolates_provider_credentials() {
    assert!(HostPaymentConfig::new("", None, "secret-api-key-0123456789").is_err());
    assert!(HostPaymentConfig::new("ap2", None, "too-short").is_err());
    assert!(HostPaymentConfig::new(
        "ap2",
        Some("http://evil.example.com/pay".into()),
        "secret-api-key-0123456789"
    )
    .is_err());

    let secret = "super-secret-provider-credential-99999";
    let cfg = HostPaymentConfig::new("ap2-settlement", None, secret).unwrap();
    let mut exec = HostPaymentExecutor::new(cfg).unwrap();
    let intent = WorkIntent {
        requested_by: "agent-1".into(),
        intent_type: WorkIntentType::ApproveExpense,
        target: Digest32([1; 32]),
        parameters_digest: Digest32([2; 32]),
        context: vec![],
        context_refs: vec![],
        request_identity: RequestIdentity::new(b"op-1"),
        claimed_created_at: 0,
    };
    let receipt = exec.execute(&intent).unwrap();
    let receipt_str = String::from_utf8(receipt).unwrap();
    assert!(receipt_str.contains("\"status\":\"dispatched\""));
    assert!(
        !receipt_str.contains(secret),
        "raw provider credential must never appear in execution receipt"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL pointing only to a disposable PostgreSQL cluster"]
async fn multi_node_pg_broker_atomic_mandate_nonce_and_kill_switch() {
    let admin_url = std::env::var("ARKHE_TEST_PREVIEW_ADMIN_DATABASE_URL")
        .expect("disposable PostgreSQL admin URL required");
    let setup = PgPool::connect(&admin_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let database = format!("broker_test_{suffix}");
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

    let admin_pool = PgPool::connect(&url).await.unwrap();
    sqlx::migrate!("../../storage/sql/migrations")
        .run(&admin_pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {login} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT arkhe_append, arkhe_read, arkhe_broker TO {login}"
    )))
    .execute(&admin_pool)
    .await
    .unwrap();

    // Privileged admin role must be rejected fail-closed.
    assert!(
        PgDispatchJournal::connect(&url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .is_err()
    );

    let runtime_url = url.replace("postgres@", &format!("{login}@"));
    assert_ne!(runtime_url, url);

    // Conservative startup starts halted until operator disengages.
    let mut node_a =
        PgDispatchJournal::connect(&runtime_url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .unwrap();
    let mut node_b =
        PgDispatchJournal::connect(&runtime_url, "tenant-a", PgInitialKillSwitchMode::Halted)
            .await
            .unwrap();

    let op = Digest32([10; 32]);
    let binding = Digest32([11; 32]);
    let closed_mandate = Digest32([12; 32]);
    let nonce = Digest32([13; 32]);

    assert!(node_a
        .reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
        .is_err());

    // Disengage global kill switch on node A; node B observes it immediately.
    let ks = node_a
        .disengage_global_kill_switch("sec-ops", "maintenance complete", 1_000)
        .await
        .unwrap();
    assert!(!ks.engaged);
    assert_eq!(ks.epoch, 1);
    assert!(node_b.check_global_kill_switch_async().await.is_ok());

    // Two concurrent broker nodes race on the exact same payment operation.
    let barrier = Arc::new(Barrier::new(2));
    let url_1 = runtime_url.clone();
    let url_2 = runtime_url.clone();
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = tokio::spawn(async move {
        let mut j = PgDispatchJournal::connect(&url_1, "tenant-a", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b1.wait().await;
        let acquired = matches!(
            j.reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
                .unwrap(),
            Reservation::Acquired
        );
        if acquired {
            j.complete("agent-1", op, binding, b"pg-receipt-1").unwrap();
        }
        acquired
    });
    let t2 = tokio::spawn(async move {
        let mut j = PgDispatchJournal::connect(&url_2, "tenant-a", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
        b2.wait().await;
        let acquired = matches!(
            j.reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
                .unwrap(),
            Reservation::Acquired
        );
        if acquired {
            j.complete("agent-1", op, binding, b"pg-receipt-1").unwrap();
        }
        acquired
    });
    let wins = usize::from(t1.await.unwrap()) + usize::from(t2.await.unwrap());
    assert_eq!(wins, 1, "exactly one broker node may acquire the slot");

    // Replaying the same closed_mandate under a different operation fails.
    assert!(node_b
        .reserve_payment_authenticated(
            "agent-1",
            Digest32([20; 32]),
            binding,
            closed_mandate,
            Digest32([21; 32]),
        )
        .is_err());

    // Replaying the same authenticated nonce under a different mandate/op fails.
    assert!(node_b
        .reserve_payment_authenticated(
            "agent-1",
            Digest32([22; 32]),
            binding,
            Digest32([23; 32]),
            nonce,
        )
        .is_err());

    // Re-engaging kill switch on node B immediately blocks node A.
    let ks = node_b
        .engage_global_kill_switch("sec-ops", "incident-42", 2_000)
        .await
        .unwrap();
    assert!(ks.engaged);
    assert_eq!(ks.epoch, 2);
    assert!(node_a.check_global_kill_switch_async().await.is_err());

    let audit = node_a.kill_switch_audit_log().await.unwrap();
    assert_eq!(audit.len(), 3); // init halt + disengage + engage

    // RLS isolation: tenant-b cannot see tenant-a kill switch or dispatches.
    let mut tenant_b =
        PgDispatchJournal::connect(&runtime_url, "tenant-b", PgInitialKillSwitchMode::Open)
            .await
            .unwrap();
    assert!(matches!(
        tenant_b
            .reserve_payment_authenticated("agent-1", op, binding, closed_mandate, nonce)
            .unwrap(),
        Reservation::Acquired
    ));

    admin_pool.close().await;
}
