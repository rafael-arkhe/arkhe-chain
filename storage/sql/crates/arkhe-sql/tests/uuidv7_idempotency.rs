use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_sql::{error::ArkheSqlError, idempotency::claim, pool::connect, tenant::set_tenant};
use uuid::{Uuid, Variant, Version};

fn test_database_url() -> String {
    std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .expect("postgres-integration requires a migrated real PostgreSQL database")
}

fn extract_uuidv7_timestamp_ms(id: Uuid) -> u64 {
    let bytes = id.as_bytes();
    ((u64::from(bytes[0])) << 40)
        | ((u64::from(bytes[1])) << 32)
        | ((u64::from(bytes[2])) << 24)
        | ((u64::from(bytes[3])) << 16)
        | ((u64::from(bytes[4])) << 8)
        | u64::from(bytes[5])
}

#[tokio::test]
async fn arkhe_uuidv7_sql_function_generates_rfc9562_v7_and_orders_chronologically() {
    let pool = connect(&test_database_url(), 2).await.unwrap();

    let first: Uuid = sqlx::query_scalar("SELECT public.arkhe_uuidv7()")
        .fetch_one(&pool)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2)).await;
    let second: Uuid = sqlx::query_scalar("SELECT public.arkhe_uuidv7()")
        .fetch_one(&pool)
        .await
        .unwrap();

    for id in [first, second] {
        assert_eq!(id.get_version(), Some(Version::SortRand));
        assert_eq!(id.get_version_num(), 7);
        assert_eq!(id.get_variant(), Variant::RFC4122);
    }

    assert!(
        second > first,
        "arkhe_uuidv7() deve gerar UUIDs cronologicamente crescentes: {first} < {second}"
    );

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ts_ms = extract_uuidv7_timestamp_ms(second);
    assert!(
        now_ms.abs_diff(ts_ms) < 60_000,
        "timestamp embutido no UUIDv7 ({ts_ms}) divergiu do relógio atual ({now_ms})"
    );
}

#[tokio::test]
async fn idempotency_keys_sql_default_generates_uuidv7_for_external_clients() {
    let pool = connect(&test_database_url(), 2).await.unwrap();
    let mut tx = pool.begin().await.unwrap();

    let tenant = format!("tenant-uuidv7-default-{}", Uuid::now_v7());
    let key = format!("key-{}", Uuid::now_v7());
    let digest = [0x42u8; 32];

    set_tenant(&mut tx, &tenant).await.unwrap();

    // Simula cliente SQL externo que omite `operation_id` e depende do DEFAULT arkhe_uuidv7().
    let operation_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO idempotency_keys
            (tenant_id, operation_type, idempotency_key, request_digest)
        VALUES ($1, $2, $3, $4)
        RETURNING operation_id
        "#,
    )
    .bind(&tenant)
    .bind("external_sql_op")
    .bind(&key)
    .bind(&digest[..])
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    assert_eq!(operation_id.get_version(), Some(Version::SortRand));
    assert_eq!(operation_id.get_version_num(), 7);
    assert_eq!(operation_id.get_variant(), Variant::RFC4122);
}

#[tokio::test]
async fn arkhe_sql_claim_generates_and_replays_uuidv7() {
    let pool = connect(&test_database_url(), 2).await.unwrap();
    let mut tx = pool.begin().await.unwrap();

    let tenant = format!("tenant-uuidv7-claim-{}", Uuid::now_v7());
    let key = format!("key-{}", Uuid::now_v7());
    let digest = [0x11u8; 32];
    let other_digest = [0x22u8; 32];

    set_tenant(&mut tx, &tenant).await.unwrap();

    let created_id = claim(&mut tx, &tenant, "verify", &key, &digest)
        .await
        .unwrap();
    assert_eq!(created_id.get_version(), Some(Version::SortRand));
    assert_eq!(created_id.get_version_num(), 7);
    assert_eq!(created_id.get_variant(), Variant::RFC4122);

    let replayed_id = claim(&mut tx, &tenant, "verify", &key, &digest)
        .await
        .unwrap();
    assert_eq!(replayed_id, created_id);

    let conflict = claim(&mut tx, &tenant, "verify", &key, &other_digest)
        .await
        .unwrap_err();
    assert!(matches!(conflict, ArkheSqlError::IdempotencyConflict));
}
