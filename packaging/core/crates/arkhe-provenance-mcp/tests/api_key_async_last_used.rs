//! PostgreSQL RLS integration and concurrency tests for `ApiKeyStore`:
//! 1. Verifies concurrent `verify_secret` calls for the same API key acquire zero
//!    PostgreSQL row write locks (even while an exclusive `SELECT ... FOR UPDATE`
//!    lock is held on that row) and defer `last_used_at` updates to `flush_last_used`.
//! 2. Verifies multi-tenant prefix-collision lookups without `x-arkhe-tenant` probe
//!    candidate tenants concurrently under `FORCE ROW LEVEL SECURITY` and preserve
//!    exact `VerifiedApiKey` / `VerifyKeyError` results.

use arkhe_provenance_mcp::api_keys::{CreateApiKeyRequest, VerifyKeyError};
use arkhe_provenance_mcp::ApiKeyStore;
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use std::sync::Arc;
use std::time::Duration as StdDuration;

fn sha256_hex(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

#[tokio::test]
#[ignore = "requires DATABASE_URL with cloud api_keys RLS migrations applied"]
async fn pg_concurrent_verify_acquires_zero_row_write_locks_and_batches_last_used_flush() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run PostgreSQL api_keys tests");
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .expect("connect to postgres");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tenant_id = format!("pg-lockfree-{suffix}");
    let store = Arc::new(ApiKeyStore::new());
    let created = store
        .create(
            Some(&pool),
            &tenant_id,
            "seat-1",
            &CreateApiKeyRequest {
                name: "concurrent-bench-key".into(),
                seat: Some("seat-1".into()),
                scopes: Some(vec!["verify:read".into()]),
                environment: Some("test".into()),
                expires_in_days: Some(30),
                expires_at: None,
            },
        )
        .await
        .expect("create api key in postgres");

    // Hold an exclusive row write lock on the API key row in a separate transaction.
    // If verify_secret executed any synchronous UPDATE on this row, every concurrent
    // verification would stall and time out behind this FOR UPDATE lock.
    let mut lock_tx = pool.begin().await.expect("begin lock tx");
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_id)
        .execute(&mut *lock_tx)
        .await
        .expect("set tenant on lock tx");
    let locked_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE id = $1 FOR UPDATE")
        .bind(&created.key.id)
        .fetch_one(&mut *lock_tx)
        .await
        .expect("acquire FOR UPDATE lock on api_keys row");
    assert_eq!(locked_id, created.key.id);

    let base_now = Utc::now();
    let start = tokio::time::Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..16i64 {
        let store = Arc::clone(&store);
        let pool = pool.clone();
        let tenant = tenant_id.clone();
        let secret = created.secret.clone();
        let ts = base_now + Duration::milliseconds(i * 10);
        tasks.spawn(async move {
            tokio::time::timeout(
                StdDuration::from_secs(2),
                store.verify_secret(Some(&pool), Some(&tenant), &secret, ts),
            )
            .await
            .expect("verify_secret must not block on FOR UPDATE row lock")
        });
    }

    while let Some(res) = tasks.join_next().await {
        let verified = res.unwrap().expect("key must verify cleanly");
        assert_eq!(verified.id, created.key.id);
        assert_eq!(verified.tenant_id, tenant_id);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < StdDuration::from_secs(2),
        "16 concurrent verifications must complete without row-lock stalls (elapsed={elapsed:?})"
    );

    // Release the exclusive lock and verify last_used_at is still NULL in PostgreSQL.
    lock_tx.rollback().await.expect("release lock tx");

    let mut check_tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_id)
        .execute(&mut *check_tx)
        .await
        .unwrap();
    let last_used_before: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT last_used_at FROM api_keys WHERE id = $1")
            .bind(&created.key.id)
            .fetch_one(&mut *check_tx)
            .await
            .unwrap();
    drop(check_tx);
    assert_eq!(
        last_used_before, None,
        "last_used_at must remain NULL in PostgreSQL before async flush"
    );
    assert_eq!(store.pending_last_used_len(), 1);

    // Now flush coalesced updates under SET LOCAL app.tenant_id and verify persistence.
    let report = store.flush_last_used(Some(&pool)).await;
    assert_eq!(report.flushed, 1);
    assert_eq!(report.tenants, 1);
    assert_eq!(report.failed_tenants, 0);
    assert_eq!(store.pending_last_used_len(), 0);

    let mut verify_tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_id)
        .execute(&mut *verify_tx)
        .await
        .unwrap();
    let row = sqlx::query("SELECT last_used_at FROM api_keys WHERE id = $1")
        .bind(&created.key.id)
        .fetch_one(&mut *verify_tx)
        .await
        .unwrap();
    let last_used_after: Option<DateTime<Utc>> = row.get("last_used_at");
    drop(verify_tx);
    assert!(
        last_used_after.is_some(),
        "last_used_at must be persisted in PostgreSQL after flush_last_used"
    );
}

#[tokio::test]
#[ignore = "requires DATABASE_URL with cloud api_keys RLS migrations applied"]
async fn pg_multi_tenant_prefix_collision_probes_concurrently_under_rls() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set to run PostgreSQL api_keys tests");
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&url)
        .await
        .expect("connect to postgres");

    let suffix = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let prefix_tag = format!("{:04x}", (suffix as u64) & 0xffff);
    let shared_prefix = format!("ark_test_{prefix_tag}");
    assert_eq!(shared_prefix.len(), 13);

    let store = ApiKeyStore::new().with_max_concurrent_tenant_probes(4);
    let now = Utc::now();

    let mut secrets = Vec::new();
    for i in 0..6usize {
        let tenant_id = format!("pg-prefix-{suffix}-{i}");
        let key_id = format!("key_pg_prefix_{suffix}_{i}");
        let secret = format!("{shared_prefix}{i:044x}");
        let secret_hash = sha256_hex(&secret);
        let status = match i {
            3 => "revoked",
            _ => "active",
        };
        let expires_at = if i == 4 {
            Some(now - Duration::minutes(5))
        } else {
            None
        };

        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(&tenant_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO api_keys \
             (id, tenant_id, seat, display_name, key_prefix, secret_hash, scopes, status, created_at, expires_at) \
             VALUES ($1, $2, 'seat-1', 'collision-test', $3, $4, ARRAY['verify:read']::text[], $5, $6, $7)",
        )
        .bind(&key_id)
        .bind(&tenant_id)
        .bind(&shared_prefix)
        .bind(&secret_hash)
        .bind(status)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        // Populate prefix index via list() just like normal runtime discovery.
        let listed = store.list(Some(&pool), &tenant_id).await.unwrap();
        assert_eq!(listed.len(), 1);
        secrets.push((tenant_id, key_id, secret));
    }

    // Active key on tenant 5 with x-arkhe-tenant omitted.
    let verified = store
        .verify_secret(Some(&pool), None, &secrets[5].2, now)
        .await
        .expect("tenant 5 active key must verify without tenant hint");
    assert_eq!(verified.tenant_id, secrets[5].0);
    assert_eq!(verified.id, secrets[5].1);

    // Revoked key on tenant 3 with x-arkhe-tenant omitted.
    let revoked_err = store
        .verify_secret(Some(&pool), None, &secrets[3].2, now)
        .await
        .unwrap_err();
    assert_eq!(revoked_err, VerifyKeyError::Revoked);

    // Expired key on tenant 4 with x-arkhe-tenant omitted.
    let expired_err = store
        .verify_secret(Some(&pool), None, &secrets[4].2, now)
        .await
        .unwrap_err();
    assert_eq!(expired_err, VerifyKeyError::Expired);

    // Unknown secret with the same 13-char prefix.
    let unknown_secret = format!("{shared_prefix}{:044x}", 9999usize);
    let invalid_err = store
        .verify_secret(Some(&pool), None, &unknown_secret, now)
        .await
        .unwrap_err();
    assert_eq!(invalid_err, VerifyKeyError::Invalid);
}
